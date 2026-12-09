// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Attachment mode (work package 4), with route policy (6), against the
//! conformance test provider.

mod common;

use std::net::Ipv6Addr;

use common::env::{Env, PEER};
use serde_json::json;

#[tokio::test(flavor = "multi_thread")]
async fn two_pods_get_their_own_connectors_and_survive_each_other() {
    if !common::enabled() {
        return;
    }
    let env = Env::new().await;
    env.profile("ded", "attachment", |_| {});
    let p0 = env
        .connector("ded", "c0", "2001:db8:10::/96", &["2001:db8:ff::/48"])
        .await;
    let p1 = env
        .connector("ded", "c1", "2001:db8:11::/96", &["2001:db8:ff::/48"])
        .await;
    let _d = env.start_daemon();
    let a = env.sandbox("a").await;
    let b = env.sandbox("b").await;

    let ra = env.add("ded-net", "ded", "ctr-a", &a).await;
    let rb = env.add("ded-net", "ded", "ctr-b", &b).await;
    let (aa, ab) = (ra.address(), rb.address());
    assert_ne!(aa, ab);
    assert_eq!(ra.ok()["interfaces"][0]["name"], "net1");
    assert_eq!(ra.ok()["interfaces"][0]["mtu"], 1280);
    assert_eq!(ra.ok()["interfaces"][0]["sandbox"], a.path_str());
    assert_eq!(ra.ok()["routes"], json!([{"dst": "2001:db8:ff::/48"}]));
    assert_eq!(ra.ok()["cniVersion"], "1.1.0");
    // A TUN has no hardware address, and connect-cni sets no DNS.
    assert!(ra.ok()["interfaces"][0].get("mac").is_none());
    assert_eq!(ra.ok()["dns"], json!({}));

    let inspect = env.inspect().await;
    let connectors: Vec<_> = inspect["attachments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["connector"].clone())
        .collect();
    assert_eq!(connectors.len(), 2);
    assert_ne!(connectors[0], connectors[1]);
    assert!(
        !inspect.to_string().contains("token-"),
        "inspect leaked a credential"
    );

    // Traffic crosses each pod's own tunnel after the plugin exited.
    let peer: Ipv6Addr = PEER.parse().unwrap();
    let r = a.udp_exchange(aa, peer, b"hello-a".to_vec()).await;
    if r.is_err() {
        for p in p0.received() {
            eprintln!(
                "p0 got {:?} len {} next {}",
                common::addrs(&p),
                p.len(),
                p[6]
            );
        }
        let i = env.inspect().await;
        for x in i["attachments"].as_array().unwrap() {
            eprintln!("stats {} {}", x["containerID"], x["stats"]);
        }
    }
    let (got, from) = r.unwrap();
    assert_eq!((got.as_slice(), from), (&b"hello-a"[..], peer));
    let (got, _) = b.udp_exchange(ab, peer, b"hello-b".to_vec()).await.unwrap();
    assert_eq!(got, b"hello-b");
    // Each provider saw only its own pod's source.
    let srcs = |p: &datum_connect_conformance::TestProvider| -> Vec<Ipv6Addr> {
        p.received().iter().map(|x| common::addrs(x).0).collect()
    };
    let (s0, s1) = (srcs(&p0), srcs(&p1));
    let (mine, other) = if s0.contains(&aa) { (s0, s1) } else { (s1, s0) };
    assert!(mine.iter().all(|s| *s == aa), "{mine:?}");
    assert!(other.iter().all(|s| *s == ab), "{other:?}");

    // CHECK passes with the runtime's result, fails with a different one.
    env.check("ded-net", "ded", "ctr-a", &a, ra.ok()).await.ok();
    let mut wrong = ra.ok().clone();
    wrong["ips"][0]["address"] = json!("2001:db8:10::99/128");
    assert_eq!(
        env.check("ded-net", "ded", "ctr-a", &a, &wrong)
            .await
            .err_code(),
        104
    );

    // Deleting one leaves the other reachable.
    env.del("ded-net", "ded", "ctr-a", &a.path_str()).await.ok();
    assert!(!a.has_link("net1").await);
    assert_eq!(env.leases("ded"), 1);
    let (got, _) = b.udp_exchange(ab, peer, b"still".to_vec()).await.unwrap();
    assert_eq!(got, b"still");
    env.check("ded-net", "ded", "ctr-b", &b, rb.ok()).await.ok();
    // Repeated DEL is fine.
    env.del("ded-net", "ded", "ctr-a", &a.path_str()).await.ok();
    env.del("ded-net", "ded", "ctr-b", &b.path_str()).await.ok();
    assert_eq!(env.leases("ded"), 0);
    assert_eq!(env.records(), 0);
}
