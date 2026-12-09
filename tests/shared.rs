// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Node mode (work packages 1 and 5) and isolation (6), against the
//! conformance test provider.

mod common;

use std::collections::BTreeSet;
use std::net::Ipv6Addr;
use std::time::Duration;

use common::env::{Env, PEER};
use datum_connect_conformance::H3Mode;
use serde_json::{Value, json};

fn peer() -> Ipv6Addr {
    PEER.parse().unwrap()
}

/// Work package 1: one SDK client and one delegated prefix carry two
/// workloads with their own /128s, in both directions, at once. Writes the
/// evidence record to `target/evidence/prefix-routing-local.json`.
#[tokio::test(flavor = "multi_thread")]
async fn wp1_one_prefix_carries_two_workloads_both_ways() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    env.profile("sh", "node", |_| {});
    let p = env
        .connector("sh", "c0", "2001:db8:20::/96", &["2001:db8:ff::/48"])
        .await;
    let _d = env.start_daemon();
    let a = env.sandbox("a").await;
    let b = env.sandbox("b").await;
    let ra = env.add("sh-net", "sh", "ctr-a", &a).await;
    let rb = env.add("sh-net", "sh", "ctr-b", &b).await;
    let (aa, ab) = (ra.address(), rb.address());
    let prefix: ipnet::Ipv6Net = "2001:db8:20::/96".parse().unwrap();
    assert!(prefix.contains(&aa) && prefix.contains(&ab) && aa != ab);
    assert_eq!(ra.ok()["ips"][0]["gateway"], "fe80::1");
    assert_eq!(
        ra.ok()["routes"],
        json!([{"dst": "2001:db8:ff::/48", "gw": "fe80::1"}])
    );

    // One logical tunnel.
    let i = env.inspect().await;
    assert_eq!(i["tunnels"].as_array().unwrap().len(), 1);
    assert_eq!(i["tunnels"][0]["members"].as_object().unwrap().len(), 2);
    assert_eq!(env.leases("sh"), 1);

    // Each workload initiates.
    let (got, from) = a
        .udp_exchange(aa, peer(), b"from-a".to_vec())
        .await
        .unwrap();
    assert_eq!((got.as_slice(), from), (&b"from-a"[..], peer()));
    let (got, _) = b
        .udp_exchange(ab, peer(), b"from-b".to_vec())
        .await
        .unwrap();
    assert_eq!(got, b"from-b");
    let sources: BTreeSet<Ipv6Addr> = p.received().iter().map(|x| common::addrs(x).0).collect();
    assert_eq!(
        sources,
        BTreeSet::from([aa, ab]),
        "the provider sees each workload's own source"
    );

    // The VPC side initiates to each while both are attached.
    for (sb, addr, msg) in [(&a, aa, &b"to-a"[..]), (&b, ab, &b"to-b"[..])] {
        let listen = sb.udp_listen(addr, 5000);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(p.inject(common::udp_packet(peer(), addr, 6000, 5000, msg)));
        let (got, from) = tokio::task::spawn_blocking(move || listen.join().unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!((got.as_slice(), from), (msg, peer()));
    }

    let evidence = json!({
        "scenario": "prefix-routing: two workloads, one SDK client, one delegated prefix",
        "provider": "datum-connect-conformance test provider (local, in-process)",
        "sdk": format!("datum-connect {} contract {} at connect-rust 66f97eb", datum_connect::SDK_VERSION, datum_connect::CONTRACT_VERSION),
        "assignment": {"prefix": prefix, "client": i["tunnels"][0]["clientAddress"], "workloads": [aa, ab]},
        "method": "UDP from each workload to a VPC address, echoed back; provider-injected UDP to each workload while both attached",
        "observedSources": sources,
        "outcome": "pass",
    });
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/evidence");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("prefix-routing-local.json"),
        serde_json::to_vec_pretty(&evidence).unwrap(),
    )
    .unwrap();

    // Removing one withdraws only its forwarding.
    env.del("sh-net", "sh", "ctr-a", &a.path_str()).await.ok();
    assert!(!a.has_link("net1").await);
    let (got, _) = b.udp_exchange(ab, peer(), b"after".to_vec()).await.unwrap();
    assert_eq!(got, b"after");
    env.check("sh-net", "sh", "ctr-b", &b, rb.ok()).await.ok();
    // The last member's delete stops the tunnel and releases everything.
    env.del("sh-net", "sh", "ctr-b", &b.path_str()).await.ok();
    assert_eq!(env.inspect().await["tunnels"], json!([]));
    assert_eq!(env.leases("sh"), 0);
    assert_eq!(
        std::fs::read_dir(env.path("state/netns")).unwrap().count(),
        0
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_cannot_send_as_a_sibling_and_local_forwarding_follows_the_profile() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    // The advertisement covers the delegated prefixes, so members route
    // siblings' addresses toward the routing namespace.
    let wide = |v: &mut serde_json::Value| v["routes"]["permitted"] = json!(["2001:db8::/32"]);
    env.profile("deny", "node", wide);
    env.profile("allow", "node", |v| {
        wide(v);
        v["localForwarding"] = json!("allow");
    });
    let pd = env
        .connector("deny", "d0", "2001:db8:30::/96", &["2001:db8::/32"])
        .await;
    let _pa = env
        .connector("allow", "a0", "2001:db8:31::/96", &["2001:db8::/32"])
        .await;
    let _d = env.start_daemon();

    let (a, b) = (env.sandbox("a").await, env.sandbox("b").await);
    let aa = env.add("deny-net", "deny", "ctr-a", &a).await.address();
    let ab = env.add("deny-net", "deny", "ctr-b", &b).await.address();

    // A workload that claims its sibling's address gets nothing through.
    a.add_address("net1", ab).await;
    let before = pd.received().len();
    a.udp_send(ab, peer(), b"spoofed".to_vec()).await.unwrap();
    a.udp_send(aa, peer(), b"genuine".to_vec()).await.unwrap();
    // UDP only: the workload answers the echo of its genuine packet with an
    // ICMPv6 port unreachable, which is not under test.
    let udp_sources = || -> Vec<_> {
        pd.received()[before..]
            .iter()
            .filter(|x| x[6] == 17)
            .map(|x| common::addrs(x).0)
            .collect()
    };
    // Wait for the genuine packet. The spoofed one went first on the same
    // path, so had it passed it would be there by then.
    env.eventually(5, "the genuine packet reached the provider", || async {
        udp_sources().contains(&aa)
    })
    .await;
    let after = udp_sources();
    assert_eq!(
        after,
        vec![aa],
        "only the genuine packet reached the provider"
    );

    // Denied local forwarding: b never hears a.
    let listen = b.udp_listen(ab, 5001);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let s = a.udp_send(aa, ab, b"local".to_vec()).await;
    let heard = tokio::task::spawn_blocking(move || listen.join().unwrap())
        .await
        .unwrap();
    assert!(
        s.is_err() || heard.is_err(),
        "denied local forwarding delivered a packet"
    );

    // Allowed local forwarding: c hears d, without the tunnel.
    let (c, dd) = (env.sandbox("c").await, env.sandbox("d").await);
    let ac = env.add("allow-net", "allow", "ctr-c", &c).await.address();
    let ad = env.add("allow-net", "allow", "ctr-d", &dd).await.address();
    let listen = dd.udp_listen(ad, 4000);
    tokio::time::sleep(Duration::from_millis(100)).await;
    c.udp_send(ac, ad, b"local".to_vec()).await.unwrap();
    let (got, from) = tokio::task::spawn_blocking(move || listen.join().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!((got.as_slice(), from), (&b"local"[..], ac));
}

#[tokio::test(flavor = "multi_thread")]
async fn prefix_exhaustion_is_reported_cleanly() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    env.profile("small", "node", |v| v["maxMembers"] = json!(2));
    env.connector("small", "c0", "2001:db8:40::/96", &["2001:db8:ff::/48"])
        .await;
    let _d = env.start_daemon();
    let sbs = [
        env.sandbox("a").await,
        env.sandbox("b").await,
        env.sandbox("c").await,
    ];
    env.add("small-net", "small", "ctr-a", &sbs[0]).await.ok();
    env.add("small-net", "small", "ctr-b", &sbs[1]).await.ok();
    let r = env.add("small-net", "small", "ctr-c", &sbs[2]).await;
    assert_eq!(r.err_code(), 101, "{}", r.out);
    assert!(r.out["msg"].as_str().unwrap().contains("no address left"));
    assert!(!sbs[2].has_link("net1").await);
    assert_eq!(env.records(), 2);
    assert_eq!(
        env.inspect().await["tunnels"][0]["members"]
            .as_object()
            .unwrap()
            .len(),
        2
    );
    // The failed join leaves the populated tunnel and its lease alone.
    assert_eq!(env.inspect().await["tunnels"][0]["phase"], "active");
    assert_eq!(env.leases("small"), 1);
    assert_eq!(env.routing_namespaces(), 1);
    // Existing members still forward.
    let a = env.inspect().await["attachments"][0]["address"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let which = if env.inspect().await["attachments"][0]["containerID"] == "ctr-a" {
        &sbs[0]
    } else {
        &sbs[1]
    };
    which.udp_exchange(a, peer(), b"ok".to_vec()).await.unwrap();
}

/// An assignment with no member address (a /127 or /128) fails the first
/// ADD, and that ADD releases the tunnel it started: the client, the routing
/// namespace and the connector lease.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_first_join_releases_the_tunnel_it_started() {
    if !common::enabled() {
        return;
    }
    for (i, prefix) in ["2001:db8:41::/127", "2001:db8:42::/128"]
        .into_iter()
        .enumerate()
    {
        let env = Env::new().await;
        env.profile("tiny", "node", |_| {});
        env.connector("tiny", "c0", prefix, &["2001:db8:ff::/48"])
            .await;
        let _d = env.start_daemon();
        let sb = env.sandbox(&format!("t{i}")).await;
        let r = env.add("tiny-net", "tiny", "ctr-a", &sb).await;
        assert_eq!(r.err_code(), 101, "{prefix}: {}", r.out);
        assert!(
            r.out["msg"].as_str().unwrap().contains("no address left"),
            "{prefix}: {}",
            r.out
        );
        assert!(!sb.has_link("net1").await, "{prefix}");
        assert_eq!(env.records(), 0, "{prefix}");
        assert_eq!(env.inspect().await["tunnels"], json!([]), "{prefix}");
        assert_eq!(env.leases("tiny"), 0, "{prefix}");
        assert_eq!(env.routing_namespaces(), 0, "{prefix}");

        // DEL after the failed ADD has nothing left to release.
        env.del("tiny-net", "tiny", "ctr-a", &sb.path_str())
            .await
            .ok();
        assert_eq!(env.inspect().await["tunnels"], json!([]), "{prefix}");
        assert_eq!(env.leases("tiny"), 0, "{prefix}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_adds_and_a_racing_last_delete_keep_one_tunnel_and_unique_addresses() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    env.profile("race", "node", |_| {});
    env.connector("race", "c0", "2001:db8:50::/96", &["2001:db8:ff::/48"])
        .await;
    let _d = env.start_daemon();
    let mut sbs = Vec::new();
    for i in 0..7 {
        sbs.push(env.sandbox(&format!("s{i}")).await);
    }

    // Six concurrent first members start exactly one tunnel.
    let ids: Vec<String> = (0..6).map(|i| format!("ctr-{i}")).collect();
    let paths: Vec<String> = sbs.iter().map(|s| s.path_str()).collect();
    let adds = (0..6).map(|i| env.add("race-net", "race", &ids[i], &sbs[i]));
    let results = futures_util::future::join_all(adds).await;
    let addrs: BTreeSet<Ipv6Addr> = results.iter().map(|r| r.address()).collect();
    assert_eq!(addrs.len(), 6, "addresses are unique");
    let i = env.inspect().await;
    assert_eq!(i["tunnels"].as_array().unwrap().len(), 1);
    assert_eq!(env.leases("race"), 1);

    // Every member leaves while a new one joins.
    let dels = (0..6).map(|i| env.del("race-net", "race", &ids[i], &paths[i]));
    let (dels, add) = tokio::join!(
        futures_util::future::join_all(dels),
        env.add("race-net", "race", "ctr-6", &sbs[6])
    );
    for d in &dels {
        d.ok();
    }
    let a6 = add.address();
    let i = env.inspect().await;
    let tunnels = i["tunnels"].as_array().unwrap();
    assert_eq!(tunnels.len(), 1, "{i}");
    assert_eq!(tunnels[0]["members"].as_object().unwrap().len(), 1);
    assert_eq!(env.leases("race"), 1);
    let (got, _) = sbs[6]
        .udp_exchange(a6, peer(), b"alive".to_vec())
        .await
        .unwrap();
    assert_eq!(got, b"alive");
    env.del("race-net", "race", "ctr-6", &sbs[6].path_str())
        .await
        .ok();
    assert_eq!(env.inspect().await["tunnels"], json!([]));
    assert_eq!(env.leases("race"), 0);
}

/// Work package 6: an advertisement of `::/0` alone leaves primary routing
/// intact; with consent the tunnel's default is preferred and the primary
/// default stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_default_route_needs_consent_and_never_replaces_the_primary() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    let any = |v: &mut serde_json::Value| v["routes"]["permitted"] = json!(["::/0"]);
    env.profile("noconsent", "node", any);
    env.profile("consent", "attachment", |v| {
        any(v);
        v["routes"]["defaultRoute"] = json!(true);
    });
    env.connector("noconsent", "n0", "2001:db8:60::/96", &["::/0"])
        .await;
    env.connector("consent", "y0", "2001:db8:61::/96", &["::/0"])
        .await;
    let _d = env.start_daemon();

    let a = env.sandbox("a").await;
    a.add_primary().await;
    let eth0 = a.index("eth0").await;
    let r = env.add("nc-net", "noconsent", "ctr-a", &a).await;
    // An empty route set is valid: the workload has its address and no
    // route into the tunnel.
    assert_eq!(r.ok()["routes"], json!([]));
    assert_eq!(a.default_routes().await, vec![(Some(eth0), false)]);
    env.check("nc-net", "noconsent", "ctr-a", &a, r.ok())
        .await
        .ok();

    let b = env.sandbox("b").await;
    b.add_primary().await;
    let eth0 = b.index("eth0").await;
    let r = env.add("c-net", "consent", "ctr-b", &b).await;
    assert_eq!(r.ok()["routes"], json!([{"dst": "::/0"}]));
    let net1 = b.index("net1").await;
    let mut defaults = b.default_routes().await;
    defaults.sort();
    let mut want = vec![(Some(eth0), false), (Some(net1), true)];
    want.sort();
    assert_eq!(
        defaults, want,
        "the primary default stays beside the tunnel's"
    );
    env.del("c-net", "consent", "ctr-b", &b.path_str())
        .await
        .ok();
    assert_eq!(b.default_routes().await, vec![(Some(eth0), false)]);
    assert!(b.has_link("eth0").await, "unrelated interfaces survive DEL");
}

/// Shared ADD reports the pod end of the veth with its hardware address and
/// empty DNS settings as an object, for both CNI versions.
#[tokio::test(flavor = "multi_thread")]
async fn shared_add_reports_the_veth_mac_and_an_empty_dns_object() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    env.profile("sh", "node", |_| {});
    let _p = env
        .connector("sh", "c0", "2001:db8:20::/96", &["2001:db8:ff::/48"])
        .await;
    let _d = env.start_daemon();
    for (i, version) in ["1.0.0", "1.1.0"].into_iter().enumerate() {
        let sb = env.sandbox(&format!("v{i}")).await;
        let container = format!("ctr-v{i}");
        let r = env
            .plugin(
                "ADD",
                "sh-net",
                "sh",
                &container,
                "net1",
                &sb.path_str(),
                json!({"cniVersion": version}),
            )
            .await;
        let out = r.ok();
        assert_eq!(out["cniVersion"], version);
        let mac = sb.mac("net1").await.expect("the veth has a MAC");
        assert_eq!(out["interfaces"][0]["mac"], mac.as_str());
        assert_eq!(out["dns"], json!({}));
        env.del("sh-net", "sh", &container, &sb.path_str())
            .await
            .ok();
    }
}

fn tunnel_state(i: &Value) -> Option<String> {
    i["tunnels"][0]["sdkState"].as_str().map(str::to_owned)
}

fn tunnel_members(i: &Value) -> usize {
    i["tunnels"][0]["members"]
        .as_object()
        .map_or(0, |m| m.len())
}

/// Only a shared tunnel whose client forwards on its current assignment
/// admits a new member or reports capacity: not while the provider is
/// unreachable, nor while a restarted daemon's client reconnects. A healthy
/// HTTP/2 fallback forwards, so it admits.
#[tokio::test(flavor = "multi_thread")]
async fn only_a_forwarding_shared_tunnel_admits_members_or_reports_capacity() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    env.profile("sh", "node", |_| {});
    let p = env
        .connector("sh", "c0", "2001:db8:20::/96", &["2001:db8:ff::/48"])
        .await;
    let d = env.start_daemon();
    let a = env.sandbox("a").await;
    let ra = env.add("n", "sh", "ctr-a", &a).await;
    env.plugin("STATUS", "n", "sh", "", "", "", json!({}))
        .await
        .ok();

    // Disconnected: the provider stops answering on either transport.
    p.set_h3(H3Mode::Unanswered);
    p.refuse(Some((503, vec![])));
    assert!(p.end_session());
    env.eventually(10, "shared tunnel disconnected", || async {
        !matches!(
            tunnel_state(&env.inspect().await).as_deref(),
            Some("up" | "fallback")
        )
    })
    .await;
    let r = env.plugin("STATUS", "n", "sh", "", "", "", json!({})).await;
    assert_eq!(r.err_code(), 50, "a disconnected tunnel has no capacity");
    let x = env.sandbox("x").await;
    let r = env.add("n", "sh", "ctr-x", &x).await;
    assert_eq!(r.err_code(), 11, "{}", r.out);
    assert!(!x.has_link("net1").await);
    assert_eq!(tunnel_members(&env.inspect().await), 1);
    assert_eq!(
        env.check("n", "sh", "ctr-a", &a, ra.ok()).await.err_code(),
        104
    );

    // Restarting: the daemon comes back while the provider is still
    // unreachable, so its client reconnects.
    d.crash();
    let _d = env.start_daemon();
    env.eventually(10, "shared tunnel restarted", || async {
        tunnel_state(&env.inspect().await).is_some()
    })
    .await;
    let r = env.plugin("STATUS", "n", "sh", "", "", "", json!({})).await;
    assert_eq!(r.err_code(), 50, "a restarting tunnel has no capacity");
    let r = env.add("n", "sh", "ctr-x", &x).await;
    assert_eq!(r.err_code(), 11, "{}", r.out);
    assert!(!x.has_link("net1").await);
    assert_eq!(tunnel_members(&env.inspect().await), 1);

    // A healthy fallback: HTTP/3 is refused and HTTP/2 forwards.
    p.set_h3(H3Mode::Refuse(503));
    p.refuse(None);
    env.eventually(30, "shared tunnel on the fallback", || async {
        tunnel_state(&env.inspect().await).as_deref() == Some("fallback")
    })
    .await;
    env.plugin("STATUS", "n", "sh", "", "", "", json!({}))
        .await
        .ok();
    let b = env.sandbox("b").await;
    let rb = env.add("n", "sh", "ctr-b", &b).await;
    b.udp_exchange(rb.address(), peer(), b"fallback".to_vec())
        .await
        .unwrap();

    // Forwarding on the preferred path again.
    p.set_h3(H3Mode::Normal);
    assert!(p.end_session());
    env.eventually(30, "shared tunnel up", || async {
        tunnel_state(&env.inspect().await).as_deref() == Some("up")
    })
    .await;
    env.plugin("STATUS", "n", "sh", "", "", "", json!({}))
        .await
        .ok();
    let rx = env.add("n", "sh", "ctr-x", &x).await;
    x.udp_exchange(rx.address(), peer(), b"up".to_vec())
        .await
        .unwrap();
    env.check("n", "sh", "ctr-a", &a, ra.ok()).await.ok();
    assert_eq!(tunnel_members(&env.inspect().await), 3);
    for (sb, ctr) in [(&a, "ctr-a"), (&b, "ctr-b"), (&x, "ctr-x")] {
        env.del("n", "sh", ctr, &sb.path_str()).await.ok();
    }
    assert_eq!(env.inspect().await["tunnels"], json!([]));
}
