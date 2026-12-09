// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! CNI protocol fixtures for every supported version: what VERSION answers,
//! and the shape of the ADD results both attachment modes produce. Unlike the
//! namespace tests, these need no privileges and run in `cargo test`.

use std::collections::HashMap;
use std::path::PathBuf;

use connect_cni::cni::{self, CniResult, Dns, Interface, IpConfig, Route, SUPPORTED_VERSIONS};
use connect_cni::plugin;
use serde_json::{Value, json};

const VERSIONS: &[&str] = &["1.0.0", "1.1.0"];

fn fixture(version: &str, name: &str) -> Vec<u8> {
    let p: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests/fixtures/protocol",
        version,
        name,
    ]
    .iter()
    .collect();
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn fixture_json(version: &str, name: &str) -> Value {
    serde_json::from_slice(&fixture(version, name)).unwrap()
}

fn version_run(stdin: &[u8]) -> plugin::Outcome {
    let env: HashMap<&str, &str> = HashMap::from([("CNI_COMMAND", "VERSION")]);
    plugin::run(|k| env.get(k).map(|v| (*v).to_owned()), &mut &stdin[..])
}

#[test]
fn every_fixture_version_is_supported() {
    assert_eq!(SUPPORTED_VERSIONS, VERSIONS);
}

#[test]
fn version_echoes_the_requested_version_and_lists_both() {
    for v in VERSIONS {
        let o = version_run(&fixture(v, "version-request.json"));
        assert_eq!(o.code, 0, "{v}");
        assert_eq!(
            o.stdout.unwrap(),
            fixture_json(v, "version-result.json"),
            "{v}"
        );
    }
}

#[test]
fn version_falls_back_to_the_preferred_version() {
    let want = json!({"cniVersion": cni::CNI_VERSION, "supportedVersions": VERSIONS});
    for stdin in [&b""[..], b"{}", b"not json", br#"{"cniVersion":"0.4.0"}"#] {
        let o = version_run(stdin);
        assert_eq!(o.code, 0);
        assert_eq!(
            o.stdout.unwrap(),
            want,
            "{}",
            String::from_utf8_lossy(stdin)
        );
    }
}

fn shared_result() -> CniResult {
    let ll = "fe80::1".parse().unwrap();
    CniResult {
        cni_version: cni::CNI_VERSION.into(),
        interfaces: vec![Interface {
            name: "net1".into(),
            mac: Some(cni::format_mac(&[0x02, 0x00, 0x5e, 0x00, 0x53, 0x01])),
            mtu: Some(1280),
            sandbox: Some("/var/run/netns/example".into()),
        }],
        ips: vec![IpConfig {
            address: "2001:db8:20::2/128".parse().unwrap(),
            interface: 0,
            gateway: Some(ll),
        }],
        routes: vec![Route {
            dst: "2001:db8:ff::/48".parse().unwrap(),
            gw: Some(ll),
        }],
        dns: Dns::default(),
    }
}

fn dedicated_result() -> CniResult {
    CniResult {
        cni_version: cni::CNI_VERSION.into(),
        interfaces: vec![Interface {
            name: "net1".into(),
            mac: None,
            mtu: Some(1280),
            sandbox: Some("/var/run/netns/example".into()),
        }],
        ips: vec![IpConfig {
            address: "2001:db8:10::2/128".parse().unwrap(),
            interface: 0,
            gateway: None,
        }],
        routes: vec![Route {
            dst: "2001:db8:ff::/48".parse().unwrap(),
            gw: None,
        }],
        dns: Dns::default(),
    }
}

#[test]
fn add_results_match_the_fixtures() {
    for v in VERSIONS {
        for (name, r) in [
            ("add-result-shared.json", shared_result()),
            ("add-result-dedicated.json", dedicated_result()),
        ] {
            let got = serde_json::to_value(r.with_version(v)).unwrap();
            assert_eq!(got, fixture_json(v, name), "{v} {name}");
            assert_eq!(got["dns"], json!({}), "{v} {name}: dns is an object");
            // A fixture reads back to the same result.
            let back: CniResult = serde_json::from_value(got).unwrap();
            assert_eq!(back, r.with_version(v));
        }
    }
}

#[test]
fn a_result_journaled_with_null_dns_still_loads() {
    let mut old = fixture_json("1.1.0", "add-result-dedicated.json");
    old["dns"] = Value::Null;
    let r: CniResult = serde_json::from_value(old).unwrap();
    assert_eq!(r.dns, Dns::default());
    assert_eq!(serde_json::to_value(&r).unwrap()["dns"], json!({}));
}
