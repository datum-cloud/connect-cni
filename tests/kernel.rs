// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The kernel layer on its own: namespaces, persistent TUNs, veths, routes
//! and rules. See `common` for how these run.

mod common;

use std::net::Ipv6Addr;

use connect_cni::netlink::{self, RouteSpec, RuleKind, RuleSpec};
use connect_cni::netns::{self, Netns};
use connect_cni::tun;

#[tokio::test(flavor = "multi_thread")]
async fn persistent_tun_survives_its_descriptor_and_reattaches() {
    if !common::enabled() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let pod = common::Sandbox::new(dir.path(), "pod").await;
    let host_id = Netns::current().unwrap().id().unwrap();
    assert_ne!(pod.ns.id().unwrap(), host_id);

    let fd = pod.ns.run(|| tun::create("net1")).await.unwrap();
    assert!(pod.has_link("net1").await);
    // Not in the host namespace.
    let h = netlink::connect().unwrap();
    assert!(netlink::link(&h, "net1").await.unwrap().is_none());

    // A second create of the same name fails.
    assert!(pod.ns.run(|| tun::create("net1")).await.is_err());
    drop(fd);
    // Persistent: still there without the descriptor, and reopenable.
    assert!(pod.has_link("net1").await);
    let _fd2 = pod.ns.run(|| tun::reattach("net1")).await.unwrap();

    let addr: Ipv6Addr = "2001:db8:1::1".parse().unwrap();
    pod.ns
        .run_async(move || async move {
            let h = netlink::connect()?;
            let l = netlink::link(&h, "net1").await?.expect("net1");
            netlink::quiet_ipv6("net1")?;
            netlink::set_mtu_up(&h, l.index, 1280).await?;
            netlink::add_address(&h, l.index, addr, 128).await?;
            netlink::add_address(&h, l.index, addr, 128).await?;
            let spec = RouteSpec {
                dst: "2001:db8:ff::/48".parse().unwrap(),
                oif: l.index,
                via: None,
                src: Some(addr),
                metric: None,
            };
            netlink::add_route(&h, spec).await?;
            // Idempotent.
            netlink::add_route(&h, spec).await?;
            let l = netlink::link(&h, "net1").await?.expect("net1");
            assert_eq!(l.mtu, Some(1280));
            assert!(
                netlink::addresses(&h, l.index)
                    .await?
                    .contains(&(addr, 128))
            );
            Ok(())
        })
        .await
        .unwrap();
    let routes = pod.routes().await;
    assert!(
        routes
            .iter()
            .any(|r| r.ours && r.dst == "2001:db8:ff::/48".parse().unwrap())
    );

    pod.ns
        .run_async(|| async {
            let h = netlink::connect()?;
            let l = netlink::link(&h, "net1").await?.expect("net1");
            netlink::delete_route(&h, "2001:db8:ff::/48".parse().unwrap(), l.index).await?;
            netlink::delete_link(&h, "net1").await?;
            netlink::delete_link(&h, "net1").await
        })
        .await
        .unwrap();
    assert!(!pod.has_link("net1").await);
    pod.remove().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn veth_rules_and_namespace_identity() {
    if !common::enabled() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let pod = common::Sandbox::new(dir.path(), "pod").await;
    let router = common::Sandbox::new(dir.path(), "router").await;
    let router_ns = router.ns.try_clone().unwrap();

    pod.ns
        .run_async(move || async move {
            use std::os::fd::AsRawFd;
            let h = netlink::connect()?;
            netlink::add_veth(&h, "net1", "ccp-test", router_ns.as_raw_fd()).await
        })
        .await
        .unwrap();
    assert!(pod.has_link("net1").await);
    assert!(router.has_link("ccp-test").await);

    let rule = RuleSpec {
        priority: 2000,
        iif: "ccp-test".into(),
        src: Some("2001:db8:1::2/128".parse().unwrap()),
        dst: None,
        kind: RuleKind::Main,
    };
    let deny = RuleSpec {
        priority: 2100,
        iif: "ccp-test".into(),
        src: None,
        dst: None,
        kind: RuleKind::Prohibit,
    };
    let (r1, r2) = (rule.clone(), deny.clone());
    let got = router
        .ns
        .run_async(move || async move {
            let h = netlink::connect()?;
            netlink::add_rule(&h, &r1).await?;
            netlink::add_rule(&h, &r1).await?;
            netlink::add_rule(&h, &r2).await?;
            let got = netlink::rules(&h).await?;
            netlink::delete_rules(&h, "ccp-test").await?;
            assert!(netlink::rules(&h).await?.is_empty());
            Ok(got)
        })
        .await
        .unwrap();
    assert_eq!(got.len(), 2, "{got:?}");
    assert!(got.contains(&rule) && got.contains(&deny));

    // Identity: the path reopens to the same namespace until it is removed,
    // and a reused path is told apart.
    let id = pod.ns.id().unwrap();
    let path = pod.path_str();
    assert!(netns::reopen(&path, id).unwrap().is_some());
    pod.remove().await;
    assert!(netns::reopen(&path, id).unwrap().is_none());
    // The pod's veth end went with its namespace, and took the peer along.
    // The kernel tears namespaces down asynchronously.
    let mut gone = false;
    for _ in 0..50 {
        if !router.has_link("ccp-test").await {
            gone = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(gone, "peer outlived the pod namespace");
    let reused = common::Sandbox::new(dir.path(), "pod").await;
    assert_ne!(reused.ns.id().unwrap(), id);
    assert!(netns::reopen(&path, id).unwrap().is_none());
    reused.remove().await;
    router.remove().await;
}
