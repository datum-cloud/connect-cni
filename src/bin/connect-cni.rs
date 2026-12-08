// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! `connect-cni`: the CNI plugin. Run by a container runtime with
//! `CNI_COMMAND` set; run by hand, `connect-cni inspect` shows the daemon's
//! attachments and tunnels.

use std::io::Write;
use std::process::ExitCode;
use std::time::Duration;

use connect_cni::ipc::{DEFAULT_SOCKET, Op, Request, Response};
use connect_cni::plugin;

fn daemon_command(op: Op, args: &[String]) -> ExitCode {
    let socket = args
        .iter()
        .find_map(|a| a.strip_prefix("--socket=").map(str::to_owned))
        .or_else(|| {
            args.windows(2)
                .find(|w| w[0] == "--socket")
                .map(|w| w[1].clone())
        })
        .or_else(|| std::env::var("CONNECT_CNI_SOCKET").ok())
        .unwrap_or_else(|| DEFAULT_SOCKET.into());
    let req = Request {
        op,
        cni_version: String::new(),
        network: String::new(),
        profile: None,
        container_id: String::new(),
        ifname: String::new(),
        netns: String::new(),
        args: Default::default(),
        prev_result: None,
        valid_attachments: None,
        timeout_ms: 10_000,
    };
    match plugin::exchange(socket.as_ref(), &req, None, Duration::from_secs(10)) {
        Ok(Response::Ok { output: Some(v) }) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            ExitCode::SUCCESS
        }
        Ok(Response::Ok { output: None }) => ExitCode::SUCCESS,
        Ok(Response::Error { error }) => {
            eprintln!("connect-cni: {error}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("connect-cni: {e}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    if std::env::var_os("CNI_COMMAND").is_none() {
        let args: Vec<String> = std::env::args().skip(1).collect();
        return match args.first().map(String::as_str) {
            Some("inspect") => daemon_command(Op::Inspect, &args[1..]),
            Some("ping") => daemon_command(Op::Ping, &args[1..]),
            Some("ready") => daemon_command(Op::Ready, &args[1..]),
            Some("version") => {
                println!(
                    "connect-cni {} (Datum Connect SDK {}, contract {})",
                    env!("CARGO_PKG_VERSION"),
                    datum_connect::SDK_VERSION,
                    datum_connect::CONTRACT_VERSION
                );
                ExitCode::SUCCESS
            }
            _ => {
                eprintln!(
                    "connect-cni is a CNI plugin: a container runtime runs it with CNI_COMMAND set.\n\nBy hand:\n  connect-cni inspect [--socket PATH]   show attachments and tunnels\n  connect-cni ping [--socket PATH]      check the daemon socket\n  connect-cni ready [--socket PATH]     check node readiness\n  connect-cni version"
                );
                ExitCode::from(2)
            }
        };
    }
    let out = plugin::run(|k| std::env::var(k).ok(), &mut std::io::stdin().lock());
    if let Some(v) = out.stdout {
        let mut stdout = std::io::stdout().lock();
        let _ = writeln!(stdout, "{v}");
        let _ = stdout.flush();
    }
    ExitCode::from(out.code)
}
