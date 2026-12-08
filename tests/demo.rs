// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The mixed-mode demonstration (work package 9), at namespace level: two
//! pods through one node profile and one through a dedicated profile on one
//! node, then the node profile again on a second node.

mod common;

use std::collections::BTreeSet;

use common::env::{Env, PEER, VPC};
use datum_connect_conformance::H3Mode;
use serde_json::json;

fn peer() -> std::net::Ipv6Addr {
    PEER.parse().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn mixed_modes_on_two_nodes() {
    if !common::enabled() {
        return;
    }
    let node_a = Env::new().await;
    let node_b = node_a.second_node("node-b").await;
    let pools = node_a.path("pools");
    // One profile document for every node; each node's pool comes from its
    // name.
    let shared = json!({
        "name": "vpc-shared",
        "mode": "node",
        "vpc": VPC,
        "endpoint": {"authority": "overridden.invalid"},
        "connectors": {"poolDir": format!("{}/${{NODE_NAME}}/vpc-shared", pools.display())},
        "routes": {"permitted": ["2001:db8:ff::/48"]},
        "authorization": {"namespaces": ["team-a"], "networks": ["vpc-shared"]},
        "startupTimeoutSeconds": 10,
    });
    let dedicated = json!({
        "name": "vpc-dedicated",
        "mode": "attachment",
        "vpc": VPC,
        "endpoint": {"authority": "overridden.invalid"},
        "connectors": {"poolDir": format!("{}/${{NODE_NAME}}/vpc-dedicated", pools.display())},
        "routes": {"permitted": ["2001:db8:ff::/48"]},
        "authorization": {"namespaces": ["team-a"], "networks": ["vpc-dedicated"]},
        "startupTimeoutSeconds": 10,
    });
    for env in [&node_a, &node_b] {
        env.raw_profile("vpc-shared", &shared);
        env.raw_profile("vpc-dedicated", &dedicated);
    }
    let shared_a = node_a
        .connector_in(
            &pools.join("node-a/vpc-shared"),
            "sa0",
            "2001:db8:a0::/96",
            &["2001:db8:ff::/48"],
        )
        .await;
    node_a
        .connector_in(
            &pools.join("node-a/vpc-dedicated"),
            "da0",
            "2001:db8:a1::/96",
            &["2001:db8:ff::/48"],
        )
        .await;
    node_a
        .connector_in(
            &pools.join("node-b/vpc-shared"),
            "sb0",
            "2001:db8:b0::/96",
            &["2001:db8:ff::/48"],
        )
        .await;
    std::fs::write(pools.join("node-a/vpc-shared/.node"), "node-a").unwrap();
    std::fs::write(pools.join("node-b/vpc-shared/.node"), "node-b").unwrap();

    let _da = node_a.start_daemon();
    let _db = node_b.start_daemon();
    let (p1, p2, p3) = (
        node_a.sandbox("p1").await,
        node_a.sandbox("p2").await,
        node_a.sandbox("p3").await,
    );
    for p in [&p1, &p2, &p3] {
        p.add_primary().await;
    }
    let r1 = node_a.add("vpc-shared", "vpc-shared", "pod-1", &p1).await;
    let r2 = node_a.add("vpc-shared", "vpc-shared", "pod-2", &p2).await;
    let r3 = node_a
        .add("vpc-dedicated", "vpc-dedicated", "pod-3", &p3)
        .await;
    let addrs: BTreeSet<_> = [r1.address(), r2.address(), r3.address()].into();
    assert_eq!(addrs.len(), 3, "three distinct addresses");
    let i = node_a.inspect().await;
    let tunnels = i["tunnels"].as_array().unwrap().len()
        + i["attachments"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|x| x["mode"] == "attachment")
            .count();
    assert_eq!(tunnels, 2, "two logical tunnels on node-a");
    for (sb, r) in [(&p1, &r1), (&p2, &r2), (&p3, &r3)] {
        sb.udp_exchange(r.address(), peer(), b"reach".to_vec())
            .await
            .unwrap();
    }

    // One shared member leaves; the other keeps forwarding.
    node_a
        .del("vpc-shared", "vpc-shared", "pod-1", &p1.path_str())
        .await
        .ok();
    p2.udp_exchange(r2.address(), peer(), b"still".to_vec())
        .await
        .unwrap();

    // The shared tunnel is interrupted; the dedicated pod is unaffected.
    shared_a.set_h3(H3Mode::Unanswered);
    shared_a.refuse(Some((503, vec![])));
    shared_a.end_session();
    node_a
        .eventually(10, "shared tunnel down", || async {
            node_a.inspect().await["tunnels"][0]["sdkState"] != "up"
        })
        .await;
    assert!(
        p2.udp_exchange(r2.address(), peer(), b"x".to_vec())
            .await
            .is_err()
    );
    p3.udp_exchange(r3.address(), peer(), b"dedicated".to_vec())
        .await
        .unwrap();
    assert_eq!(
        node_a
            .check("vpc-shared", "vpc-shared", "pod-2", &p2, r2.ok())
            .await
            .err_code(),
        104
    );
    node_a
        .check("vpc-dedicated", "vpc-dedicated", "pod-3", &p3, r3.ok())
        .await
        .ok();
    shared_a.set_h3(H3Mode::Normal);
    shared_a.refuse(None);
    node_a
        .eventually(15, "shared tunnel back", || async {
            node_a.inspect().await["tunnels"][0]["sdkState"] == "up"
        })
        .await;
    p2.udp_exchange(r2.address(), peer(), b"back".to_vec())
        .await
        .unwrap();

    // The node profile on a second node has its own connector.
    let q1 = node_b.sandbox("q1").await;
    let rq = node_b.add("vpc-shared", "vpc-shared", "pod-q1", &q1).await;
    q1.udp_exchange(rq.address(), peer(), b"node-b".to_vec())
        .await
        .unwrap();
    let ta = node_a.inspect().await["tunnels"][0]["connector"].clone();
    let tb = node_b.inspect().await["tunnels"][0]["connector"].clone();
    assert_eq!(
        (ta, tb),
        (json!("sa0"), json!("sb0")),
        "one independent connector per active node"
    );

    // Primary routing stayed intact throughout.
    for p in [&p2, &p3] {
        let eth0 = p.index("eth0").await;
        assert_eq!(p.default_routes().await, vec![(Some(eth0), false)]);
    }
}
