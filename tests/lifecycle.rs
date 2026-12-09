// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The CNI lifecycle and crash recovery (work package 7), and profile
//! selection (2), against the conformance test provider.

mod common;

use std::time::Duration;

use common::Sandbox;
use common::env::{Env, PEER, run_plugin};
use connect_cni::journal::{
    AttachmentRecord, Phase, Resource, Store, attachment_key, peer_ifname, staging_ifname,
};
use connect_cni::netns::Netns;
use serde_json::json;

fn peer() -> std::net::Ipv6Addr {
    PEER.parse().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_reply_replays_and_delete_tolerates_repeats_and_vanished_sandboxes() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    env.profile("ded", "attachment", |_| {});
    env.connector("ded", "c0", "2001:db8:10::/96", &["2001:db8:ff::/48"])
        .await;
    let _d = env.start_daemon();
    let a = env.sandbox("a").await;
    let first = env.add("n", "ded", "ctr-a", &a).await;
    let again = env.add("n", "ded", "ctr-a", &a).await;
    assert_eq!(
        first.ok(),
        again.ok(),
        "a retried ADD returns the committed result"
    );
    assert_eq!(env.leases("ded"), 1);
    assert_eq!(env.records(), 1);

    let path = a.path_str();
    a.remove().await;
    env.del("n", "ded", "ctr-a", &path).await.ok();
    env.del("n", "ded", "ctr-a", &path).await.ok();
    env.del("n", "ded", "ctr-a", "").await.ok();
    assert_eq!(env.leases("ded"), 0);
    assert_eq!(env.records(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reused_namespace_path_is_never_changed() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    env.profile("ded", "attachment", |_| {});
    env.connector("ded", "c0", "2001:db8:10::/96", &["2001:db8:ff::/48"])
        .await;
    let _d = env.start_daemon();
    let a = env.sandbox("pod").await;
    env.add("n", "ded", "ctr-a", &a).await.ok();
    a.remove().await;

    // Another pod's namespace now lives at the same path, with an interface
    // of the same name that belongs to someone else.
    let other = env.sandbox("pod").await;
    other
        .ns
        .run_async(|| async {
            let h = connect_cni::netlink::connect()?;
            h.link()
                .add(rtnetlink::LinkDummy::new("net1").build())
                .execute()
                .await
                .map_err(std::io::Error::other)
        })
        .await
        .unwrap();
    env.del("n", "ded", "ctr-a", &other.path_str()).await.ok();
    assert!(
        other.has_link("net1").await,
        "DEL must not touch a namespace that reused the path"
    );
    assert_eq!(env.leases("ded"), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn gc_collects_only_stale_attachments_of_the_requested_network() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    env.profile("ded", "attachment", |_| {});
    for (i, prefix) in ["2001:db8:10::/96", "2001:db8:11::/96", "2001:db8:12::/96"]
        .iter()
        .enumerate()
    {
        env.connector("ded", &format!("c{i}"), prefix, &["2001:db8:ff::/48"])
            .await;
    }
    let _d = env.start_daemon();
    let (s1, s2, s3) = (
        env.sandbox("s1").await,
        env.sandbox("s2").await,
        env.sandbox("s3").await,
    );
    s2.add_primary().await;
    let a1 = env.add("net-a", "ded", "ctr-1", &s1).await.address();
    env.add("net-a", "ded", "ctr-2", &s2).await.ok();
    let a3 = env.add("net-b", "ded", "ctr-3", &s3).await.address();

    let gc = env
        .plugin(
            "GC",
            "net-a",
            "ded",
            "",
            "",
            "",
            json!({"cni.dev/valid-attachments": [{"containerID": "ctr-1", "ifname": "net1"}]}),
        )
        .await;
    gc.ok();
    assert!(!s2.has_link("net1").await);
    assert!(
        s2.has_link("eth0").await,
        "GC leaves unrelated interfaces alone"
    );
    assert_eq!(env.leases("ded"), 2);
    s1.udp_exchange(a1, peer(), b"1".to_vec()).await.unwrap();
    s3.udp_exchange(a3, peer(), b"3".to_vec()).await.unwrap();
    // GC needs CNI 1.1.
    let old = env
        .plugin(
            "GC",
            "net-a",
            "ded",
            "",
            "",
            "",
            json!({"cniVersion": "1.0.0"}),
        )
        .await;
    assert_eq!(old.err_code(), 1);

    let missing = env
        .plugin("GC", "net-a", "ded", "", "", "", json!({}))
        .await;
    assert_eq!(missing.err_code(), 7);
    assert!(s1.has_link("net1").await);
    env.plugin(
        "GC",
        "net-a",
        "ded",
        "",
        "",
        "",
        json!({"cni.dev/valid-attachments": []}),
    )
    .await
    .ok();
    assert!(!s1.has_link("net1").await);
    assert!(s3.has_link("net1").await);
    assert_eq!(env.leases("ded"), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn profile_selection_is_authorized_validated_and_exclusive() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    env.profile("teamb", "attachment", |v| {
        v["authorization"]["namespaces"] = json!(["team-b"])
    });
    env.profile("othernet", "attachment", |v| {
        v["authorization"]["networks"] = json!(["other"])
    });
    env.profile("dup1", "attachment", |v| {
        v["connectors"]["poolDir"] = json!("/srv/shared-pool")
    });
    env.profile("dup2", "node", |v| {
        v["connectors"]["poolDir"] = json!("/srv/shared-pool")
    });
    std::fs::write(
        env.path("profiles/broken.json"),
        r#"{"name":"broken","mode":"sideways"}"#,
    )
    .unwrap();
    env.connector("teamb", "c0", "2001:db8:10::/96", &["2001:db8:ff::/48"])
        .await;
    env.connector("othernet", "c1", "2001:db8:11::/96", &["2001:db8:ff::/48"])
        .await;
    let _d = env.start_daemon();
    let a = env.sandbox("a").await;

    for (profile, code) in [
        ("teamb", 100),
        ("othernet", 100),
        ("missing", 7),
        ("broken", 7),
        ("dup1", 7),
        ("dup2", 7),
    ] {
        let r = env.add("n", profile, "ctr-a", &a).await;
        assert_eq!(r.err_code(), code, "{profile}: {}", r.out);
        assert!(!a.has_link("net1").await, "{profile} left an interface");
    }
    let dup = env.add("n", "dup1", "ctr-a", &a).await;
    assert!(
        dup.out["details"]
            .as_str()
            .unwrap()
            .contains("also named by dup2"),
        "{}",
        dup.out
    );
    assert_eq!(env.records(), 0);
    assert_eq!(env.leases("teamb") + env.leases("othernet"), 0);
    // A configuration that tries to carry a credential is refused outright.
    let r = env
        .plugin(
            "ADD",
            "n",
            "teamb",
            "ctr-a",
            "net1",
            &a.path_str(),
            json!({"credential": "x"}),
        )
        .await;
    assert_eq!(r.err_code(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dedicated_pool_exhausts_and_a_failed_add_leaks_nothing() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    env.profile("one", "attachment", |v| {
        v["startupTimeoutSeconds"] = json!(2)
    });
    let p = env
        .connector("one", "c0", "2001:db8:10::/96", &["2001:db8:ff::/48"])
        .await;
    let _d = env.start_daemon();
    let (a, b) = (env.sandbox("a").await, env.sandbox("b").await);
    env.add("n", "one", "ctr-a", &a).await.ok();
    let r = env.add("n", "one", "ctr-b", &b).await;
    assert_eq!(r.err_code(), 101);
    assert!(!b.has_link("net1").await);
    env.del("n", "one", "ctr-a", &a.path_str()).await.ok();

    // A provider that refuses: the startup deadline expires, and the ADD
    // leaves neither an interface nor a lease.
    p.refuse(Some((503, vec![])));
    let r = env.add("n", "one", "ctr-b", &b).await;
    assert_eq!(r.err_code(), 102, "{}", r.out);
    assert!(!b.has_link("net1").await);
    assert_eq!(env.leases("one"), 0);
    assert_eq!(env.records(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_profile_edit_leaves_live_attachments_on_their_revision_and_mode() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    env.profile("p", "node", |_| {});
    env.connector("p", "c0", "2001:db8:20::/96", &["2001:db8:ff::/48"])
        .await;
    env.connector("p", "c1", "2001:db8:21::/96", &["2001:db8:ff::/48"])
        .await;
    let _d = env.start_daemon();
    let (a, b) = (env.sandbox("a").await, env.sandbox("b").await);
    let ra = env.add("n", "p", "ctr-a", &a).await;

    // The edit changes the mode: new attachments are dedicated, the live one
    // stays a member of its shared tunnel until it is deleted.
    env.profile("p", "attachment", |_| {});
    let rb = env.add("n", "p", "ctr-b", &b).await;
    let i = env.inspect().await;
    let modes: Vec<_> = i["attachments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| (x["containerID"].clone(), x["mode"].clone()))
        .collect();
    assert!(
        modes.contains(&(json!("ctr-a"), json!("node")))
            && modes.contains(&(json!("ctr-b"), json!("attachment"))),
        "{modes:?}"
    );
    assert_eq!(env.leases("p"), 2);
    a.udp_exchange(ra.address(), peer(), b"a".to_vec())
        .await
        .unwrap();
    b.udp_exchange(rb.address(), peer(), b"b".to_vec())
        .await
        .unwrap();
    env.check("n", "p", "ctr-a", &a, ra.ok()).await.ok();
    env.del("n", "p", "ctr-a", &a.path_str()).await.ok();
    assert_eq!(
        env.inspect().await["tunnels"],
        json!([]),
        "the old revision's tunnel stopped with its last member"
    );
    b.udp_exchange(rb.address(), peer(), b"b".to_vec())
        .await
        .unwrap();
    assert_eq!(env.leases("p"), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_daemon_crash_after_commit_resumes_every_tunnel() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    env.profile("ded", "attachment", |_| {});
    env.profile("sh", "node", |_| {});
    env.connector("ded", "d0", "2001:db8:10::/96", &["2001:db8:ff::/48"])
        .await;
    env.connector("sh", "s0", "2001:db8:20::/96", &["2001:db8:ff::/48"])
        .await;
    let d = env.start_daemon();
    let (a, b, c) = (
        env.sandbox("a").await,
        env.sandbox("b").await,
        env.sandbox("c").await,
    );
    let ra = env.add("n-ded", "ded", "ctr-a", &a).await;
    let rb = env.add("n-sh", "sh", "ctr-b", &b).await;
    let rc = env.add("n-sh", "sh", "ctr-c", &c).await;
    d.crash();

    // The interfaces and forwarding state outlive the daemon.
    assert!(a.has_link("net1").await && b.has_link("net1").await);
    let _d = env.start_daemon();
    env.eventually(10, "tunnels up after restart", || async {
        let i = env.inspect().await;
        i["attachments"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|x| x["mode"] == "attachment")
            .all(|x| x["sdkState"] == "up")
            && i["tunnels"]
                .as_array()
                .unwrap()
                .iter()
                .all(|x| x["sdkState"] == "up")
    })
    .await;
    for (sb, r, msg) in [(&a, &ra, "a"), (&b, &rb, "b"), (&c, &rc, "c")] {
        let (got, _) = sb
            .udp_exchange(r.address(), peer(), msg.as_bytes().to_vec())
            .await
            .unwrap();
        assert_eq!(got, msg.as_bytes());
    }
    env.check("n-ded", "ded", "ctr-a", &a, ra.ok()).await.ok();
    env.check("n-sh", "sh", "ctr-b", &b, rb.ok()).await.ok();
    // A retried ADD after the restart gets the committed result.
    assert_eq!(env.add("n-sh", "sh", "ctr-c", &c).await.ok(), rc.ok());
    assert_eq!(env.leases("ded") + env.leases("sh"), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_daemon_crash_during_add_is_reversed_on_restart() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    env.profile("ded", "attachment", |_| {});
    env.profile("sh", "node", |_| {});
    let pd = env
        .connector("ded", "d0", "2001:db8:10::/96", &["2001:db8:ff::/48"])
        .await;
    let ps = env
        .connector("sh", "s0", "2001:db8:20::/96", &["2001:db8:ff::/48"])
        .await;
    pd.refuse(Some((503, vec![])));
    ps.refuse(Some((503, vec![])));
    let d = env.start_daemon();
    let (a, b) = (env.sandbox("a").await, env.sandbox("b").await);
    let adds = tokio::spawn({
        let (pa, pb, sock) = (a.path_str(), b.path_str(), env.socket());
        async move {
            let conf = |profile: &str| json!({"cniVersion": "1.1.0", "name": format!("n-{profile}"), "type": "connect-cni", "profile": profile, "socket": sock});
            let env_for = |ctr: &str, ns: &str| {
                vec![
                    ("CNI_COMMAND", "ADD".to_owned()),
                    ("CNI_CONTAINERID", ctr.to_owned()),
                    ("CNI_IFNAME", "net1".to_owned()),
                    ("CNI_NETNS", ns.to_owned()),
                    ("CNI_ARGS", "K8S_POD_NAMESPACE=team-a".to_owned()),
                ]
            };
            tokio::join!(
                run_plugin(env_for("ctr-a", &pa), conf("ded")),
                run_plugin(env_for("ctr-b", &pb), conf("sh"))
            )
        }
    });
    // Wait until both are mid-ADD with resources and leases taken.
    env.eventually(10, "both ADDs holding resources", || async {
        a.has_link("net1").await && env.leases("ded") == 1 && env.leases("sh") == 1
    })
    .await;
    d.crash();
    let (ra, rb) = adds.await.unwrap();
    assert_ne!(ra.code, 0);
    assert_ne!(rb.code, 0);
    assert_eq!(env.records(), 2, "the journal kept both interrupted ADDs");

    let _d = env.start_daemon();
    assert_eq!(env.records(), 0);
    assert_eq!(env.leases("ded") + env.leases("sh"), 0);
    assert!(!a.has_link("net1").await);
    assert_eq!(
        std::fs::read_dir(env.path("state/netns")).unwrap().count(),
        0
    );

    // With the provider back, the same attachments succeed.
    pd.refuse(None);
    ps.refuse(None);
    env.add("n-ded", "ded", "ctr-a", &a).await.ok();
    env.add("n-sh", "sh", "ctr-b", &b).await.ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_crash_before_any_resource_and_orphaned_leases_are_cleaned() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    env.profile("ded", "attachment", |_| {});
    env.connector("ded", "c0", "2001:db8:10::/96", &["2001:db8:ff::/48"])
        .await;
    env.connector("ded", "c1", "2001:db8:11::/96", &["2001:db8:ff::/48"])
        .await;
    // The journal as a crash right after the intent and lease left it, and
    // a lease nothing records.
    let store = connect_cni::journal::Store::open(env.path("state")).unwrap();
    let profile = connect_cni::profile::Profile::parse(
        &std::fs::read_to_string(env.path("profiles/ded.json")).unwrap(),
    )
    .unwrap();
    let pool = connect_cni::pool::Pool::new(&profile, &env.node, &store.leases_dir());
    let key = connect_cni::journal::attachment_key("n", "ctr-x", "net1");
    let c = pool.acquire(&format!("attachment:{key}")).unwrap();
    pool.acquire("attachment:nobody").unwrap();
    store
        .put_attachment(&connect_cni::journal::AttachmentRecord {
            key: key.clone(),
            network: "n".into(),
            container_id: "ctr-x".into(),
            ifname: "net1".into(),
            phase: connect_cni::journal::Phase::Adding,
            netns_path: "/nonexistent".into(),
            netns_id: connect_cni::netns::NsId {
                dev: 0,
                ino: 0,
                cookie: 0,
            },
            revision: profile.revision(),
            mode: profile.mode,
            profile,
            connector: Some(c),
            tunnel: None,
            address: None,
            routes: vec![],
            resources: vec![],
            result: None,
            health: Default::default(),
            created: 0,
        })
        .unwrap();
    assert_eq!(env.leases("ded"), 2);
    let _d = env.start_daemon();
    assert_eq!(env.records(), 0);
    assert_eq!(env.leases("ded"), 0);
}

/// Writes the record an ADD of `net1` interrupted before it recorded its
/// interface leaves: phase `Adding` with only the pending resource.
fn interrupted(
    env: &Env,
    network: &str,
    profile: &str,
    container: &str,
    sb: &Sandbox,
    tunnel: Option<String>,
    resource: Resource,
) {
    let store = Store::open(env.path("state")).unwrap();
    let profile = connect_cni::profile::Profile::parse(
        &std::fs::read_to_string(env.path(&format!("profiles/{profile}.json"))).unwrap(),
    )
    .unwrap();
    store
        .put_attachment(&AttachmentRecord {
            key: attachment_key(network, container, "net1"),
            network: network.into(),
            container_id: container.into(),
            ifname: "net1".into(),
            phase: Phase::Adding,
            netns_path: sb.path_str(),
            netns_id: connect_cni::daemon::ns_identity(&sb.path_str()).unwrap(),
            revision: profile.revision(),
            mode: profile.mode,
            profile,
            connector: None,
            tunnel,
            address: None,
            routes: vec![],
            resources: vec![resource],
            result: None,
            health: Default::default(),
            created: 0,
        })
        .unwrap();
}

/// Creates a persistent TUN named `name` in `ns`, as ADD does, and returns
/// its index.
async fn tun_in(ns: &Netns, name: &str) -> u32 {
    let name = name.to_owned();
    ns.run_async(move || async move {
        drop(connect_cni::tun::create(&name)?);
        let h = connect_cni::netlink::connect()?;
        Ok(connect_cni::netlink::link(&h, &name)
            .await?
            .expect("tun")
            .index)
    })
    .await
    .unwrap()
}

/// Gives `ns` an interface named `name` that connect-cni did not create.
async fn foreign_in(ns: &Netns, name: &str) {
    let name = name.to_owned();
    ns.run_async(move || async move {
        let h = connect_cni::netlink::connect()?;
        h.link()
            .add(rtnetlink::LinkDummy::new(&name).build())
            .execute()
            .await
            .map_err(std::io::Error::other)
    })
    .await
    .unwrap()
}

async fn has_link_in(ns: &Netns, name: &str) -> bool {
    let name = name.to_owned();
    ns.run_async(move || async move {
        let h = connect_cni::netlink::connect()?;
        Ok(connect_cni::netlink::link(&h, &name).await?.is_some())
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dedicated_add_interrupted_at_tun_creation_is_reclaimed_on_restart() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    env.profile("ded", "attachment", |_| {});
    for (c, prefix) in [("c0", "2001:db8:10::/96"), ("c1", "2001:db8:11::/96")] {
        env.connector("ded", c, prefix, &["2001:db8:ff::/48"]).await;
    }
    let (a, b, c) = (
        env.sandbox("a").await,
        env.sandbox("b").await,
        env.sandbox("c").await,
    );
    let staging = |ctr: &str| staging_ifname(&attachment_key("n", ctr, "net1"));

    // Stopped after the kernel created the TUN, before its index was
    // recorded: it still has its staging name.
    tun_in(&a.ns, &staging("ctr-a")).await;
    interrupted(
        &env,
        "n",
        "ded",
        "ctr-a",
        &a,
        None,
        Resource::PendingTun {
            staging: staging("ctr-a"),
            ifname: "net1".into(),
            index: None,
        },
    );
    // Stopped after the rename, before the journal recorded the TUN: only
    // its recorded index ties net1 to the ADD.
    let index = tun_in(&b.ns, &staging("ctr-b")).await;
    b.ns.run_async(move || async move {
        let h = connect_cni::netlink::connect()?;
        connect_cni::netlink::rename_link(&h, index, "net1").await
    })
    .await
    .unwrap();
    interrupted(
        &env,
        "n",
        "ded",
        "ctr-b",
        &b,
        None,
        Resource::PendingTun {
            staging: staging("ctr-b"),
            ifname: "net1".into(),
            index: Some(index),
        },
    );
    // net1 was already in the sandbox; the ADD's TUN couldn't take its
    // name and the ADD stopped before reversing.
    foreign_in(&c.ns, "net1").await;
    let index = tun_in(&c.ns, &staging("ctr-c")).await;
    interrupted(
        &env,
        "n",
        "ded",
        "ctr-c",
        &c,
        None,
        Resource::PendingTun {
            staging: staging("ctr-c"),
            ifname: "net1".into(),
            index: Some(index),
        },
    );

    let _d = env.start_daemon();
    assert_eq!(env.records(), 0);
    assert!(!a.has_link(&staging("ctr-a")).await && !a.has_link("net1").await);
    assert!(!b.has_link(&staging("ctr-b")).await && !b.has_link("net1").await);
    assert!(!c.has_link(&staging("ctr-c")).await);
    assert!(c.has_link("net1").await, "the existing interface stays");

    // The names are free again: the same attachments succeed.
    env.add("n", "ded", "ctr-a", &a).await.ok();
    env.add("n", "ded", "ctr-b", &b).await.ok();
    // An ADD that meets the existing interface fails and leaves it.
    env.del("n", "ded", "ctr-a", &a.path_str()).await.ok();
    assert_eq!(env.add("n", "ded", "ctr-c", &c).await.err_code(), 7);
    assert!(c.has_link("net1").await);
    assert!(!c.has_link(&staging("ctr-c")).await);
    assert_eq!(env.records(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shared_add_interrupted_at_veth_creation_is_reclaimed_on_restart() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    env.profile("sh", "node", |_| {});
    env.connector("sh", "s0", "2001:db8:20::/96", &["2001:db8:ff::/48"])
        .await;
    let d = env.start_daemon();
    let z = env.sandbox("z").await;
    env.add("n", "sh", "ctr-z", &z).await.ok();
    d.crash();

    let store = Store::open(env.path("state")).unwrap();
    let t = store.tunnels().unwrap().pop().expect("the shared tunnel");
    let rns = Netns::open(&t.netns_path).unwrap();
    let (a, b, c) = (
        env.sandbox("a").await,
        env.sandbox("b").await,
        env.sandbox("c").await,
    );
    let peer = |ctr: &str| peer_ifname(&attachment_key("n", ctr, "net1"));
    let pending = |ctr: &str| Resource::PendingVeth {
        ifname: "net1".into(),
        peer: peer(ctr),
    };

    // Stopped after the pair was made and its end moved to the routing
    // namespace, before the journal recorded it.
    {
        let (p, rns_fd) = (peer("ctr-a"), rns.try_clone().unwrap());
        a.ns.run_async(move || async move {
            use std::os::fd::AsRawFd;
            let h = connect_cni::netlink::connect()?;
            connect_cni::netlink::add_veth(&h, "net1", &p, rns_fd.as_raw_fd()).await
        })
        .await
        .unwrap();
    }
    interrupted(
        &env,
        "n",
        "sh",
        "ctr-a",
        &a,
        Some(t.key.clone()),
        pending("ctr-a"),
    );
    // Stopped before the end was moved: both are in the sandbox.
    {
        let p = peer("ctr-b");
        b.ns.run_async(move || async move {
            let h = connect_cni::netlink::connect()?;
            h.link()
                .add(rtnetlink::LinkVeth::new("net1", &p).build())
                .execute()
                .await
                .map_err(std::io::Error::other)
        })
        .await
        .unwrap();
    }
    interrupted(
        &env,
        "n",
        "sh",
        "ctr-b",
        &b,
        Some(t.key.clone()),
        pending("ctr-b"),
    );
    // net1 was already in the sandbox, so nothing was created.
    foreign_in(&c.ns, "net1").await;
    interrupted(
        &env,
        "n",
        "sh",
        "ctr-c",
        &c,
        Some(t.key.clone()),
        pending("ctr-c"),
    );

    let _d = env.start_daemon();
    assert_eq!(env.records(), 1, "only the committed member stays");
    assert!(!a.has_link("net1").await && !has_link_in(&rns, &peer("ctr-a")).await);
    assert!(!b.has_link("net1").await && !b.has_link(&peer("ctr-b")).await);
    assert!(c.has_link("net1").await, "the existing interface stays");
    assert!(
        z.has_link("net1").await,
        "the committed member keeps its veth"
    );

    // A restarted daemon's shared tunnel admits members only once its
    // client forwards on its assignment, and answers ADD with try again
    // later until then (docs/configuration.md).
    env.eventually(10, "the restarted shared tunnel forwards", || async {
        matches!(
            env.inspect().await["tunnels"][0]["sdkState"].as_str(),
            Some("up" | "fallback")
        )
    })
    .await;

    // The names are free again: the same attachments succeed.
    env.add("n", "sh", "ctr-a", &a).await.ok();
    env.add("n", "sh", "ctr-b", &b).await.ok();
    // An ADD that meets the existing interface fails and leaves it.
    assert_eq!(env.add("n", "sh", "ctr-c", &c).await.err_code(), 7);
    assert!(c.has_link("net1").await);
    assert_eq!(env.records(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_disconnected_caller_and_overlapping_add_del_stay_consistent() {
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

    // The caller goes away mid-ADD; the daemon still commits, and the
    // runtime's retry gets the result.
    p.refuse(Some((503, vec![])));
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_connect-cni"))
        .env("CNI_COMMAND", "ADD")
        .env("CNI_CONTAINERID", "ctr-a")
        .env("CNI_IFNAME", "net1")
        .env("CNI_NETNS", a.path_str())
        .env("CNI_ARGS", "K8S_POD_NAMESPACE=team-a")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let conf = json!({"cniVersion": "1.1.0", "name": "n", "type": "connect-cni", "profile": "ded", "socket": env.socket()});
        child
            .stdin
            .take()
            .unwrap()
            .write_all(conf.to_string().as_bytes())
            .unwrap();
    }
    env.eventually(10, "ADD in progress", || async { a.has_link("net1").await })
        .await;
    child.kill().unwrap();
    let _ = child.wait();
    p.refuse(None);
    env.eventually(15, "commit after the caller left", || async {
        env.inspect().await["attachments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["phase"] == "committed")
    })
    .await;
    let r = env.add("n", "ded", "ctr-a", &a).await;
    a.udp_exchange(r.address(), peer(), b"x".to_vec())
        .await
        .unwrap();

    // ADD and DEL of one attachment, overlapping: whatever order they run
    // in, the end state is whole.
    let path = a.path_str();
    for round in 0..4 {
        let (add, del) = tokio::join!(
            env.add("n", "ded", "ctr-a", &a),
            env.del("n", "ded", "ctr-a", &path)
        );
        del.ok();
        let exists = env.records() == 1;
        assert_eq!(
            a.has_link("net1").await,
            exists,
            "round {round}: interface and record disagree"
        );
        assert_eq!(
            env.leases("ded"),
            usize::from(exists),
            "round {round}: lease and record disagree"
        );
        if exists {
            add.ok();
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn status_reports_readiness() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    let _d = env.start_daemon();
    let r = env
        .plugin("STATUS", "n", "ded", "", "", "", json!({}))
        .await;
    assert_eq!(r.err_code(), 50, "no profile: not available");
    env.profile("ded", "attachment", |_| {});
    let r = env
        .plugin("STATUS", "n", "ded", "", "", "", json!({}))
        .await;
    assert_eq!(r.err_code(), 50, "empty pool: not available");
    env.connector("ded", "d0", "2001:db8:10::/96", &["2001:db8:ff::/48"])
        .await;
    env.plugin("STATUS", "n", "ded", "", "", "", json!({}))
        .await
        .ok();
    let r = env
        .plugin("STATUS", "n", "other", "", "", "", json!({}))
        .await;
    assert_eq!(
        r.err_code(),
        50,
        "another ready profile cannot serve this network"
    );
    let sb = env.sandbox("status").await;
    env.add("n", "ded", "status", &sb).await.ok();
    let r = env
        .plugin("STATUS", "n", "ded", "", "", "", json!({}))
        .await;
    assert_eq!(r.err_code(), 50, "the only grant is leased");

    env.profile("shared", "node", |p| p["maxMembers"] = json!(2));
    env.connector("shared", "s0", "2001:db8:20::/96", &["2001:db8:ff::/48"])
        .await;
    let first = env.sandbox("first").await;
    let second = env.sandbox("second").await;
    env.add("s", "shared", "first", &first).await.ok();
    env.plugin("STATUS", "s", "shared", "", "", "", json!({}))
        .await
        .ok();
    env.add("s", "shared", "second", &second).await.ok();
    let r = env
        .plugin("STATUS", "s", "shared", "", "", "", json!({}))
        .await;
    assert_eq!(r.err_code(), 50, "the shared tunnel is full");
    let v = env.plugin("VERSION", "n", "", "", "", "", json!({})).await;
    assert_eq!(v.ok()["cniVersion"], "1.1.0");
    tokio::time::sleep(Duration::from_millis(10)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sandboxes_deleted_without_del_are_reaped_live_and_after_a_crash() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    env.profile("ded", "attachment", |_| {});
    env.profile("sh", "node", |_| {});
    env.connector("ded", "d0", "2001:db8:10::/96", &["2001:db8:ff::/48"])
        .await;
    env.connector("ded", "d1", "2001:db8:11::/96", &["2001:db8:ff::/48"])
        .await;
    env.connector("sh", "s0", "2001:db8:20::/96", &["2001:db8:ff::/48"])
        .await;
    let d = env.start_daemon();
    let (a, b, c) = (
        env.sandbox("a").await,
        env.sandbox("b").await,
        env.sandbox("c").await,
    );
    env.add("n-ded", "ded", "ctr-a", &a).await.ok();
    env.add("n-sh", "sh", "ctr-b", &b).await.ok();
    let rc = env.add("n-sh", "sh", "ctr-c", &c).await;

    // The running daemon reaps pods that vanish without DEL. The shared
    // tunnel keeps its remaining member.
    a.remove().await;
    b.remove().await;
    env.eventually(10, "vanished pods reaped", || async {
        env.records() == 1 && env.leases("ded") == 0
    })
    .await;
    c.udp_exchange(rc.address(), peer(), b"c".to_vec())
        .await
        .unwrap();
    // A late DEL for a reaped attachment still succeeds.
    env.del("n-ded", "ded", "ctr-a", "").await.ok();

    // A pod that vanishes while the daemon is down is reaped on restart,
    // and the shared tunnel's last member takes the tunnel with it.
    let e = env.sandbox("e").await;
    env.add("n-ded", "ded", "ctr-e", &e).await.ok();
    d.crash();
    e.remove().await;
    c.remove().await;
    let _d = env.start_daemon();
    env.eventually(10, "reaped after restart", || async { env.records() == 0 })
        .await;
    assert_eq!(env.leases("ded") + env.leases("sh"), 0);
    assert_eq!(env.inspect().await["tunnels"], json!([]));
}
