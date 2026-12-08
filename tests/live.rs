// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! A live traffic test against a real MASQUE provider, for an environment
//! you are authorized to test in. It skips unless `CONNECT_CNI_LIVE=1`; run
//! it with `scripts/live-test.sh`, which gives it a network namespace with a
//! route out.
//!
//! Two pods share one node tunnel and a third has its own. Each pings the
//! target through its attachment. The shared pods' addresses are not the
//! tunnel's client address, so their replies prove the provider routes the
//! whole assigned prefix, which shared mode depends on.
//!
//! Settings, from the environment:
//!
//! | Variable | Meaning |
//! | --- | --- |
//! | `CONNECT_CNI_LIVE_DIR` | holds `shared/` and `dedicated/` grant pools and, optionally, `ca.crt` |
//! | `CONNECT_CNI_LIVE_VPC` | the grants' VPC, `namespace/name` |
//! | `CONNECT_CNI_LIVE_AUTHORITY` | the provider's authority |
//! | `CONNECT_CNI_LIVE_ADDRESS` | where to connect, `host:port` (optional) |
//! | `CONNECT_CNI_LIVE_SERVER_NAME` | the TLS server name (optional) |
//! | `CONNECT_CNI_LIVE_TRANSPORT` | `auto` (default), `h3` or `h2` |
//! | `CONNECT_CNI_LIVE_ROUTE` | the route the grants allow, which covers the target |
//! | `CONNECT_CNI_LIVE_TARGET` | an address in the VPC that answers ICMPv6 echo |
//! | `CONNECT_CNI_LIVE_PINGS` | echo requests per pod (default 10) |
//!
//! It writes what it observed to `target/evidence/live-traffic.json`.

mod common;

use std::net::Ipv6Addr;
use std::path::PathBuf;
use std::time::Duration;

use common::env::Env;
use connect_cni::daemon::DaemonConfig;
use serde_json::{Value, json};

fn var(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}

fn need(k: &str) -> String {
    var(k).unwrap_or_else(|| panic!("set {k}"))
}

/// Pings `dst` from `src` inside `sb`, and returns (sent, received).
async fn ping(sb: &common::Sandbox, src: Ipv6Addr, dst: Ipv6Addr, count: u32) -> (u32, u32) {
    let out = sb
        .ns
        .run(move || {
            std::process::Command::new("ping")
                .args(["-6", "-n", "-c", &count.to_string(), "-i", "0.3", "-W", "2"])
                .args(["-I", &src.to_string(), &dst.to_string()])
                .output()
        })
        .await
        .expect("run ping");
    let text = String::from_utf8_lossy(&out.stdout);
    eprintln!("{text}");
    // "10 packets transmitted, 10 received, 0% packet loss, ..."
    let line = text
        .lines()
        .find(|l| l.contains("packets transmitted"))
        .unwrap_or_default();
    let num = |word: &str| -> u32 {
        line.split(',')
            .find(|p| p.contains(word))
            .and_then(|p| p.split_whitespace().next())
            .and_then(|n| n.parse().ok())
            .unwrap_or(0)
    };
    (num("transmitted"), num("received"))
}

#[tokio::test(flavor = "multi_thread")]
async fn live_traffic_through_shared_and_dedicated_attachments() {
    if std::env::var("CONNECT_CNI_LIVE").as_deref() != Ok("1") {
        eprintln!("skipping: set CONNECT_CNI_LIVE=1 (scripts/live-test.sh)");
        return;
    }
    if !common::enabled() {
        return;
    }
    let dir = PathBuf::from(need("CONNECT_CNI_LIVE_DIR"));
    let vpc = need("CONNECT_CNI_LIVE_VPC");
    let route = need("CONNECT_CNI_LIVE_ROUTE");
    let target: Ipv6Addr = need("CONNECT_CNI_LIVE_TARGET").parse().expect("target");
    let pings: u32 = var("CONNECT_CNI_LIVE_PINGS").map_or(10, |v| v.parse().expect("pings"));
    let mut endpoint = json!({"authority": need("CONNECT_CNI_LIVE_AUTHORITY")});
    if let Some(a) = var("CONNECT_CNI_LIVE_ADDRESS") {
        endpoint["address"] = json!(a);
    }
    if let Some(s) = var("CONNECT_CNI_LIVE_SERVER_NAME") {
        endpoint["serverName"] = json!(s);
    }
    if let Some(t) = var("CONNECT_CNI_LIVE_TRANSPORT") {
        endpoint["transport"] = json!(t);
    }
    if dir.join("ca.crt").exists() {
        endpoint["rootCaFile"] = json!(dir.join("ca.crt"));
    }

    let env = Env::new().await;
    for (name, mode, pool) in [
        ("live-shared", "node", "shared"),
        ("live-dedicated", "attachment", "dedicated"),
    ] {
        env.raw_profile(
            name,
            &json!({
                "name": name,
                "mode": mode,
                "vpc": vpc,
                "endpoint": endpoint,
                "connectors": {"poolDir": dir.join(pool)},
                "routes": {"permitted": [route]},
                "authorization": {"namespaces": ["team-a"]},
                // A new session can see 503s for a while as the provider
                // releases an earlier one.
                "startupTimeoutSeconds": 90,
            }),
        );
    }
    let _d = env.start_daemon_with(DaemonConfig {
        endpoint_override: None,
        reconcile_interval: Duration::from_secs(5),
        ..env.config()
    });

    let add = |network: &'static str, ctr: &'static str, sb: String| {
        let env = &env;
        async move {
            env.plugin(
                "ADD",
                network,
                network,
                ctr,
                "net1",
                &sb,
                json!({"timeoutSeconds": 120}),
            )
            .await
        }
    };

    let (s1, s2, d1) = (
        env.sandbox("s1").await,
        env.sandbox("s2").await,
        env.sandbox("d1").await,
    );
    let r1 = add("live-shared", "pod-s1", s1.path_str()).await;
    let r2 = add("live-shared", "pod-s2", s2.path_str()).await;
    let r3 = add("live-dedicated", "pod-d1", d1.path_str()).await;
    let (a1, a2, a3) = (r1.address(), r2.address(), r3.address());

    let inspect = env.inspect().await;
    let tunnel = &inspect["tunnels"][0];
    let prefix: ipnet::Ipv6Net = tunnel["prefix"]
        .as_str()
        .expect("shared prefix")
        .parse()
        .unwrap();
    let client: Ipv6Addr = tunnel["clientAddress"]
        .as_str()
        .expect("client address")
        .parse()
        .unwrap();
    assert!(prefix.contains(&a1) && prefix.contains(&a2));
    assert!(a1 != client && a2 != client && a1 != a2);

    let mut results = Vec::new();
    for (pod, sb, addr, mode) in [
        ("pod-s1", &s1, a1, "node"),
        ("pod-s2", &s2, a2, "node"),
        ("pod-d1", &d1, a3, "attachment"),
    ] {
        let (sent, got) = ping(sb, addr, target, pings).await;
        results.push(json!({
            "pod": pod, "mode": mode, "address": addr,
            "echoSent": sent, "echoReceived": got,
        }));
    }
    let after = env.inspect().await;

    // No credential reaches diagnostics.
    for pool in ["shared", "dedicated"] {
        for f in std::fs::read_dir(dir.join(pool)).unwrap().flatten() {
            let g: Value = serde_json::from_slice(&std::fs::read(f.path()).unwrap()).unwrap();
            if let Some(c) = g["credential"].as_str() {
                assert!(
                    !after.to_string().contains(c),
                    "inspect leaked a credential"
                );
            }
        }
    }

    let sdk_states: Vec<Value> = after["attachments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            json!({"container": a["containerID"], "mode": a["mode"], "sdkState": a["sdkState"], "stats": a["stats"]})
        })
        .chain(
            after["tunnels"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| json!({"tunnel": t["key"], "sdkState": t["sdkState"], "stats": t["stats"]})),
        )
        .collect();
    let evidence = json!({
        "transport": var("CONNECT_CNI_LIVE_TRANSPORT").unwrap_or_else(|| "auto".into()),
        "target": target,
        "sharedPrefix": prefix,
        "sharedClientAddress": client,
        "dedicatedResult": r3.ok(),
        "results": results,
        "sdk": sdk_states,
    });
    let out = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/evidence");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(
        out.join("live-traffic.json"),
        serde_json::to_vec_pretty(&evidence).unwrap(),
    )
    .unwrap();
    eprintln!("{}", serde_json::to_string_pretty(&evidence).unwrap());

    // Clean up through the plugin, as a runtime would.
    for (net, ctr, sb) in [
        ("live-shared", "pod-s1", &s1),
        ("live-shared", "pod-s2", &s2),
        ("live-dedicated", "pod-d1", &d1),
    ] {
        env.plugin("DEL", net, net, ctr, "net1", &sb.path_str(), json!({}))
            .await
            .ok();
    }
    let end = env.inspect().await;
    assert_eq!(end["tunnels"], json!([]));
    assert_eq!(end["attachments"], json!([]));
    assert_eq!(env.leases("live-shared") + env.leases("live-dedicated"), 0);

    for r in &results {
        assert!(
            r["echoReceived"].as_u64() > Some(0),
            "no echo reply through {}: {r}",
            r["pod"]
        );
    }
}
