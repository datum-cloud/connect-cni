// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Reconciling SDK state and assignment changes (work package 8), against
//! the conformance test provider at contract 0.1.

mod common;

use common::env::{Env, PEER};
use datum_connect_conformance::H3Mode;
use serde_json::{Value, json};

fn peer() -> std::net::Ipv6Addr {
    PEER.parse().unwrap()
}

fn attachment<'a>(i: &'a Value, ctr: &str) -> &'a Value {
    i["attachments"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["containerID"] == ctr)
        .expect("attachment")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_transient_disconnect_and_the_http2_fallback_keep_the_attachment() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    env.profile("ded", "attachment", |_| {});
    let p = env
        .connector("ded", "c0", "2001:db8:10::/96", &["2001:db8:ff::/48"])
        .await;
    let _d = env.start_daemon();
    let a = env.sandbox("a").await;
    let r = env.add("n", "ded", "ctr-a", &a).await;

    // The session ends; the SDK reconnects with the same assignment.
    assert!(p.end_session());
    env.eventually(10, "reconnect", || async {
        let i = env.inspect().await;
        attachment(&i, "ctr-a")["stats"]["reconnects"].as_u64() >= Some(1)
            && attachment(&i, "ctr-a")["sdkState"] == "up"
    })
    .await;
    env.check("n", "ded", "ctr-a", &a, r.ok()).await.ok();
    a.udp_exchange(r.address(), peer(), b"back".to_vec())
        .await
        .unwrap();

    // HTTP/3 refused: the SDK falls back to HTTP/2, which is healthy.
    p.set_h3(H3Mode::Refuse(503));
    assert!(p.end_session());
    env.eventually(15, "fallback", || async {
        attachment(&env.inspect().await, "ctr-a")["sdkState"] == "fallback"
    })
    .await;
    env.check("n", "ded", "ctr-a", &a, r.ok()).await.ok();
    a.udp_exchange(r.address(), peer(), b"h2".to_vec())
        .await
        .unwrap();
    assert!(attachment(&env.inspect().await, "ctr-a")["health"]["needsRecreate"].is_null());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_withdrawn_route_or_moved_prefix_marks_a_dedicated_attachment_for_recreation() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    env.profile("ded", "attachment", |v| {
        v["routes"]["permitted"] = json!(["2001:db8::/32"])
    });
    let p0 = env
        .connector(
            "ded",
            "c0",
            "2001:db8:10::/96",
            &["2001:db8:fe::/48", "2001:db8:ff::/48"],
        )
        .await;
    let p1 = env
        .connector("ded", "c1", "2001:db8:11::/96", &["2001:db8:ff::/48"])
        .await;
    let _d = env.start_daemon();
    let (a, b) = (env.sandbox("a").await, env.sandbox("b").await);
    let ra = env.add("n", "ded", "ctr-a", &a).await;
    let rb = env.add("n", "ded", "ctr-b", &b).await;
    // Connectors are leased in order.
    assert_eq!(attachment(&env.inspect().await, "ctr-a")["connector"], "c0");
    let (pa, pb) = (&p0, &p1);
    assert_eq!(
        ra.ok()["routes"],
        json!([{"dst": "2001:db8:fe::/48"}, {"dst": "2001:db8:ff::/48"}])
    );

    // The provider withdraws a route a's result lists.
    pa.advertise(vec!["2001:db8:ff::/48".parse().unwrap()]);
    env.eventually(10, "route withdrawal noticed", || async {
        attachment(&env.inspect().await, "ctr-a")["health"]["needsRecreate"].is_string()
    })
    .await;
    let c = env.check("n", "ded", "ctr-a", &a, ra.ok()).await;
    assert_eq!(c.err_code(), 104);
    assert!(
        c.out["details"].as_str().unwrap().contains("withdrew"),
        "{}",
        c.out
    );
    let routes: Vec<_> = a
        .routes()
        .await
        .into_iter()
        .filter(|r| r.ours)
        .map(|r| r.dst.to_string())
        .collect();
    assert_eq!(
        routes,
        vec!["2001:db8:ff::/48"],
        "only the withdrawn route was removed"
    );

    // b's provider moves its prefix: b's address is no longer assigned.
    pb.assign(Some("2001:db8:71::/96".parse().unwrap()));
    env.eventually(10, "prefix change noticed", || async {
        attachment(&env.inspect().await, "ctr-b")["health"]["needsRecreate"]
            .as_str()
            .is_some_and(|s| s.contains("address changed"))
    })
    .await;
    assert_eq!(
        env.check("n", "ded", "ctr-b", &b, rb.ok()).await.err_code(),
        104
    );
    // DEL still cleans up an attachment marked for recreation.
    env.del("n", "ded", "ctr-b", &b.path_str()).await.ok();
    assert!(!b.has_link("net1").await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_prefix_withdraws_shared_members_and_new_members_use_it() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    env.profile("sh", "node", |_| {});
    let p = env
        .connector("sh", "c0", "2001:db8:20::/96", &["2001:db8:ff::/48"])
        .await;
    let _d = env.start_daemon();
    let (a, b, c) = (
        env.sandbox("a").await,
        env.sandbox("b").await,
        env.sandbox("c").await,
    );
    let ra = env.add("n", "sh", "ctr-a", &a).await;
    let rb = env.add("n", "sh", "ctr-b", &b).await;

    p.assign(Some("2001:db8:77::/96".parse().unwrap()));
    env.eventually(10, "members withdrawn", || async {
        env.inspect().await["tunnels"][0]["withdrawn"]
            .as_object()
            .is_some_and(|w| w.len() == 2)
    })
    .await;
    for (sb, r, ctr) in [(&a, &ra, "ctr-a"), (&b, &rb, "ctr-b")] {
        let chk = env.check("n", "sh", ctr, sb, r.ok()).await;
        assert_eq!(chk.err_code(), 104, "{}", chk.out);
        assert!(
            chk.out["details"]
                .as_str()
                .unwrap()
                .contains("outside the new assignment")
        );
    }
    // New members get addresses from the new prefix and forward.
    let rc = env.add("n", "sh", "ctr-c", &c).await;
    assert!(
        "2001:db8:77::/96"
            .parse::<ipnet::Ipv6Net>()
            .unwrap()
            .contains(&rc.address()),
        "{}",
        rc.out
    );
    c.udp_exchange(rc.address(), peer(), b"new".to_vec())
        .await
        .unwrap();
    env.check("n", "sh", "ctr-c", &c, rc.ok()).await.ok();

    // A withdrawn route marks every member, the new one included.
    p.advertise(vec!["2001:db8:fe::/48".parse().unwrap()]);
    env.eventually(10, "route withdrawal noticed", || async {
        env.inspect().await["tunnels"][0]["withdrawn"]
            .as_object()
            .is_some_and(|w| w.len() == 3)
    })
    .await;
    assert_eq!(
        env.check("n", "sh", "ctr-c", &c, rc.ok()).await.err_code(),
        104
    );
    for (sb, ctr) in [(&a, "ctr-a"), (&b, "ctr-b"), (&c, "ctr-c")] {
        env.del("n", "sh", ctr, &sb.path_str()).await.ok();
    }
    assert_eq!(env.inspect().await["tunnels"], json!([]));
}

/// The routes a CNI result lists, as strings.
fn result_routes(r: &Value) -> Vec<String> {
    r["routes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["dst"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn newly_advertised_routes_reach_new_shared_members() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    env.profile("sh", "node", |v| {
        v["routes"]["permitted"] = json!(["2001:db8::/32"])
    });
    let p = env
        .connector("sh", "c0", "2001:db8:20::/96", &["2001:db8:ff::/48"])
        .await;
    let _d = env.start_daemon();
    let tunnel_routes = || async {
        env.inspect().await["tunnels"][0]["routes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let (a, b, c, d) = (
        env.sandbox("a").await,
        env.sandbox("b").await,
        env.sandbox("c").await,
        env.sandbox("d").await,
    );
    let ra = env.add("n", "sh", "ctr-a", &a).await;
    assert_eq!(result_routes(ra.ok()), ["2001:db8:ff::/48"]);

    // Addition: the provider advertises a second permitted route.
    p.advertise(vec![
        "2001:db8:fe::/48".parse().unwrap(),
        "2001:db8:ff::/48".parse().unwrap(),
    ]);
    env.eventually(10, "added route installed", || async {
        tunnel_routes().await == ["2001:db8:fe::/48", "2001:db8:ff::/48"]
    })
    .await;
    // The existing member's committed result is unchanged and still holds.
    env.check("n", "sh", "ctr-a", &a, ra.ok()).await.ok();
    let rb = env.add("n", "sh", "ctr-b", &b).await;
    assert_eq!(
        result_routes(rb.ok()),
        ["2001:db8:fe::/48", "2001:db8:ff::/48"]
    );
    b.udp_exchange(rb.address(), peer(), b"added".to_vec())
        .await
        .unwrap();

    // Replacement: the provider swaps the original route for another.
    p.advertise(vec![
        "2001:db8:fe::/48".parse().unwrap(),
        "2001:db8:fd::/48".parse().unwrap(),
    ]);
    env.eventually(10, "replacement installed", || async {
        tunnel_routes().await == ["2001:db8:fd::/48", "2001:db8:fe::/48"]
    })
    .await;
    let rc = env.add("n", "sh", "ctr-c", &c).await;
    assert_eq!(
        result_routes(rc.ok()),
        ["2001:db8:fd::/48", "2001:db8:fe::/48"]
    );
    env.check("n", "sh", "ctr-c", &c, rc.ok()).await.ok();

    // Re-advertisement: the withdrawn route comes back.
    p.advertise(vec![
        "2001:db8:fd::/48".parse().unwrap(),
        "2001:db8:fe::/48".parse().unwrap(),
        "2001:db8:ff::/48".parse().unwrap(),
    ]);
    env.eventually(10, "re-advertised route installed", || async {
        tunnel_routes().await == ["2001:db8:fd::/48", "2001:db8:fe::/48", "2001:db8:ff::/48"]
    })
    .await;
    // The member that joined before stays as committed.
    env.check("n", "sh", "ctr-c", &c, rc.ok()).await.ok();
    let rd = env.add("n", "sh", "ctr-d", &d).await;
    assert_eq!(
        result_routes(rd.ok()),
        ["2001:db8:fd::/48", "2001:db8:fe::/48", "2001:db8:ff::/48"]
    );
    d.udp_exchange(rd.address(), peer(), b"back".to_vec())
        .await
        .unwrap();

    for (sb, ctr) in [(&a, "ctr-a"), (&b, "ctr-b"), (&c, "ctr-c"), (&d, "ctr-d")] {
        env.del("n", "sh", ctr, &sb.path_str()).await.ok();
    }
    assert_eq!(env.inspect().await["tunnels"], json!([]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_credential_is_terminal() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    env.profile("ded", "attachment", |_| {});
    env.profile("sh", "node", |_| {});
    let pd = env
        .connector("ded", "c0", "2001:db8:10::/96", &["2001:db8:ff::/48"])
        .await;
    let ps = env
        .connector("sh", "s0", "2001:db8:20::/96", &["2001:db8:ff::/48"])
        .await;
    let _d = env.start_daemon();
    let (a, b, c) = (
        env.sandbox("a").await,
        env.sandbox("b").await,
        env.sandbox("c").await,
    );
    let ra = env.add("n-ded", "ded", "ctr-a", &a).await;
    let rb = env.add("n-sh", "sh", "ctr-b", &b).await;
    for p in [&pd, &ps] {
        p.rotate_token("someone-else");
        assert!(p.end_session());
    }
    env.eventually(15, "revocation noticed", || async {
        let i = env.inspect().await;
        attachment(&i, "ctr-a")["health"]["needsRecreate"]
            .as_str()
            .is_some_and(|s| s.contains("revoked"))
            && i["tunnels"][0]["needsRecreate"]
                .as_str()
                .is_some_and(|s| s.contains("revoked"))
    })
    .await;
    assert_eq!(
        env.check("n-ded", "ded", "ctr-a", &a, ra.ok())
            .await
            .err_code(),
        104
    );
    assert_eq!(
        env.check("n-sh", "sh", "ctr-b", &b, rb.ok())
            .await
            .err_code(),
        104
    );
    // A failed shared tunnel takes no new member.
    assert_eq!(env.add("n-sh", "sh", "ctr-c", &c).await.err_code(), 103);
    let i = env.inspect().await.to_string();
    assert!(
        !i.contains("token-") && !i.contains("someone-else"),
        "diagnostics leaked a credential"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_burst_of_assignment_changes_converges_from_the_snapshot() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    env.profile("ded", "attachment", |v| {
        v["routes"]["permitted"] = json!(["2001:db8::/32"])
    });
    let p = env
        .connector("ded", "c0", "2001:db8:10::/96", &["2001:db8:ff::/48"])
        .await;
    let _d = env.start_daemon();
    let a = env.sandbox("a").await;
    let r = env.add("n", "ded", "ctr-a", &a).await;
    // Far more updates than the SDK's 16-event buffer, all compatible, then
    // one that withdraws the route.
    for i in 0..60u16 {
        p.advertise(vec![
            "2001:db8:ff::/48".parse().unwrap(),
            format!("2001:db8:{:x}::/48", 0x100 + i).parse().unwrap(),
        ]);
    }
    p.advertise(vec!["2001:db8:fe::/48".parse().unwrap()]);
    env.eventually(10, "withdrawal noticed after the burst", || async {
        attachment(&env.inspect().await, "ctr-a")["health"]["needsRecreate"].is_string()
    })
    .await;
    assert_eq!(
        env.check("n", "ded", "ctr-a", &a, r.ok()).await.err_code(),
        104
    );
}

/// The routing namespace of the only shared tunnel.
fn routing_namespace(env: &Env) -> connect_cni::netns::Netns {
    let mut dirs: Vec<_> = std::fs::read_dir(env.path("state/netns"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(dirs.len(), 1, "{dirs:?}");
    connect_cni::netns::Netns::open(dirs.remove(0)).expect("open the routing namespace")
}

#[tokio::test(flavor = "multi_thread")]
async fn shared_check_verifies_the_outbound_tunnel_path() {
    if !common::enabled() {
        return;
    }
    use connect_cni::netlink;
    const TUN: &str = "ctun0";
    let env = Env::new().await;
    env.profile("sh", "node", |v| {
        v["routes"]["permitted"] = json!(["2001:db8:fe::/48", "2001:db8:ff::/48"]);
    });
    env.connector(
        "sh",
        "c0",
        "2001:db8:20::/96",
        &["2001:db8:fe::/48", "2001:db8:ff::/48"],
    )
    .await;
    let _d = env.start_daemon();
    let a = env.sandbox("a").await;
    let r = env.add("n", "sh", "ctr-a", &a).await;
    let rns = routing_namespace(&env);
    let degraded = |chk: common::env::Run, want: &str| {
        assert_eq!(chk.err_code(), 104, "{}", chk.out);
        let details = chk.out["details"].as_str().unwrap_or_default();
        assert!(details.contains(want), "want {want:?} in {}", chk.out);
    };

    // Healthy.
    env.check("n", "sh", "ctr-a", &a, r.ok()).await.ok();

    // A required outbound route goes missing.
    let dst: ipnet::Ipv6Net = "2001:db8:fe::/48".parse().unwrap();
    rns.run_async(move || async move {
        let h = netlink::connect()?;
        let l = netlink::link(&h, TUN).await?.expect("TUN");
        netlink::delete_route(&h, dst, l.index).await
    })
    .await
    .unwrap();
    degraded(
        env.check("n", "sh", "ctr-a", &a, r.ok()).await,
        "outbound route 2001:db8:fe::/48 via ctun0 is missing",
    );

    // Put back, healthy again.
    let restore = || async {
        rns.run_async(|| async {
            let h = netlink::connect()?;
            let l = netlink::link(&h, TUN).await?.expect("TUN");
            netlink::set_up(&h, l.index).await?;
            for dst in ["2001:db8:fe::/48", "2001:db8:ff::/48"] {
                let spec = netlink::RouteSpec {
                    dst: dst.parse().unwrap(),
                    oif: l.index,
                    via: None,
                    src: None,
                    metric: None,
                };
                netlink::add_route(&h, spec).await?;
            }
            Ok(())
        })
        .await
        .unwrap();
    };
    restore().await;
    env.check("n", "sh", "ctr-a", &a, r.ok()).await.ok();

    // The routing-namespace TUN goes down.
    rns.run_async(|| async {
        let h = netlink::connect()?;
        let l = netlink::link(&h, TUN).await?.expect("TUN");
        h.link()
            .set(
                rtnetlink::LinkUnspec::new_with_index(l.index)
                    .down()
                    .build(),
            )
            .execute()
            .await
            .map_err(std::io::Error::other)
    })
    .await
    .unwrap();
    degraded(
        env.check("n", "sh", "ctr-a", &a, r.ok()).await,
        "routing-namespace TUN ctun0 is down",
    );
    restore().await;
    env.check("n", "sh", "ctr-a", &a, r.ok()).await.ok();

    // The routing-namespace TUN is gone.
    rns.run_async(|| async {
        let h = netlink::connect()?;
        netlink::delete_link(&h, TUN).await
    })
    .await
    .unwrap();
    // The client loses its device too and may report that first, so either
    // reason will do.
    let chk = env.check("n", "sh", "ctr-a", &a, r.ok()).await;
    assert_eq!(chk.err_code(), 104, "{}", chk.out);
    let why = format!("{} {}", chk.out["msg"], chk.out["details"]);
    assert!(
        why.contains("routing-namespace TUN ctun0 is missing") || why.contains("shared tunnel is"),
        "{}",
        chk.out
    );
    env.del("n", "sh", "ctr-a", &a.path_str()).await.ok();
}
