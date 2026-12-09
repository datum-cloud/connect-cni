// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The `connect-cni` plugin: one CNI invocation, handed to the daemon.
//!
//! It answers VERSION itself. For every other operation it reads the
//! configuration and environment, opens the sandbox namespace, passes the
//! descriptor to the daemon over its socket, and prints the daemon's answer.
//! Results and errors go to stdout as the CNI specification requires;
//! diagnostics go to stderr. Every wait is bounded.

use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use serde_json::Value;

use crate::cni::{self, CniError, Code, Command, NetConf};
use crate::ipc::{self, Op, Request, Response};
use crate::netns::Netns;

/// The default time the plugin waits for the daemon.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

/// What the plugin prints, and how it exits.
#[derive(Debug)]
pub struct Outcome {
    /// The JSON for stdout, if any.
    pub stdout: Option<Value>,
    /// The exit code.
    pub code: u8,
}

fn fail(e: CniError, version: &str) -> Outcome {
    Outcome {
        stdout: Some(e.to_json(version)),
        code: 1,
    }
}

/// Runs one CNI invocation with the given environment lookup and stdin.
pub fn run(env: impl Fn(&str) -> Option<String>, stdin: &mut dyn Read) -> Outcome {
    let Some(cmd) = env("CNI_COMMAND").and_then(|c| Command::parse(&c)) else {
        return fail(
            CniError::new(
                Code::InvalidEnvironment,
                "CNI_COMMAND is missing or unknown",
            ),
            cni::CNI_VERSION,
        );
    };
    let mut input = Vec::new();
    if let Err(e) = stdin.read_to_end(&mut input) {
        return fail(
            CniError::new(Code::Io, "cannot read stdin").with_details(e),
            cni::CNI_VERSION,
        );
    }
    if cmd == Command::Version {
        return Outcome {
            stdout: Some(cni::version_json(&input)),
            code: 0,
        };
    }
    let conf = match NetConf::parse(&input) {
        Ok(c) => c,
        Err(e) => return fail(e, cni::CNI_VERSION),
    };
    let version = conf.cni_version.clone();
    if let Err(e) = conf.check_version(cmd) {
        return fail(e, &version);
    }
    if conf.plugin_type != cni::PLUGIN_TYPE {
        return fail(
            CniError::new(
                Code::InvalidConfig,
                format!("type is {:?}, not {}", conf.plugin_type, cni::PLUGIN_TYPE),
            ),
            &version,
        );
    }
    match call(cmd, &conf, &env) {
        Ok(out) => Outcome {
            stdout: if cmd == Command::Add { out } else { None },
            code: 0,
        },
        Err(e) => fail(e, &version),
    }
}

fn socket_path(conf_socket: Option<&str>, env: &impl Fn(&str) -> Option<String>) -> PathBuf {
    conf_socket
        .map(str::to_owned)
        .or_else(|| env("CONNECT_CNI_SOCKET"))
        .unwrap_or_else(|| ipc::DEFAULT_SOCKET.to_owned())
        .into()
}

fn call(
    cmd: Command,
    conf: &NetConf,
    env: &impl Fn(&str) -> Option<String>,
) -> Result<Option<Value>, CniError> {
    let var = |k: &str| env(k).unwrap_or_default();
    let args = cni::parse_args(&var("CNI_ARGS"))?;
    let netns_path = var("CNI_NETNS");
    let netns = match cmd {
        Command::Add | Command::Check => {
            if netns_path.is_empty() {
                return Err(CniError::new(
                    Code::InvalidEnvironment,
                    format!("{cmd} needs CNI_NETNS"),
                ));
            }
            Some(Netns::open(&netns_path).map_err(|e| {
                CniError::new(Code::UnknownContainer, "cannot open the sandbox namespace")
                    .with_details(format!("{netns_path}: {e}"))
            })?)
        }
        // DEL tolerates a namespace that is already gone.
        Command::Del if !netns_path.is_empty() => Netns::open(&netns_path).ok(),
        _ => None,
    };
    let timeout = conf
        .timeout_seconds
        .map(Duration::from_secs)
        .unwrap_or(DEFAULT_TIMEOUT);
    let req = Request {
        op: Op::Cni(cmd),
        cni_version: conf.cni_version.clone(),
        network: conf.name.clone(),
        profile: conf.profile.clone(),
        container_id: var("CNI_CONTAINERID"),
        ifname: var("CNI_IFNAME"),
        netns: netns_path,
        args,
        prev_result: conf.prev_result.clone(),
        valid_attachments: conf.valid_attachments.clone(),
        timeout_ms: timeout.as_millis() as u64,
    };
    let path = socket_path(conf.socket.as_deref(), env);
    let resp =
        exchange(&path, &req, netns.as_ref().map(|n| n.as_raw_fd()), timeout).map_err(|e| {
            let code = if cmd == Command::Status {
                Code::NotAvailable
            } else {
                Code::TryAgainLater
            };
            CniError::new(code, "connect-cnid is unavailable").with_details(e)
        })?;
    match resp {
        Response::Ok { output } => Ok(output),
        Response::Error { error } => Err(error),
    }
}

/// Sends `req` to the daemon at `path` and waits up to `timeout`.
pub fn exchange(
    path: &std::path::Path,
    req: &Request,
    netns: Option<std::os::fd::RawFd>,
    timeout: Duration,
) -> std::io::Result<Response> {
    let mut s = UnixStream::connect(path)
        .map_err(|e| std::io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    ipc::call(&mut s, req, netns).map_err(|e| match e.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("no answer within {}s", timeout.as_secs()),
        ),
        _ => e,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn run_with(vars: &[(&str, &str)], stdin: &str) -> Outcome {
        let m: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        run(|k| m.get(k).cloned(), &mut stdin.as_bytes())
    }

    #[test]
    fn version_is_answered_locally() {
        let o = run_with(&[("CNI_COMMAND", "VERSION")], r#"{"cniVersion":"1.1.0"}"#);
        assert_eq!(o.code, 0);
        assert_eq!(o.stdout.unwrap()["supportedVersions"][1], "1.1.0");
        let o = run_with(&[("CNI_COMMAND", "VERSION")], r#"{"cniVersion":"1.0.0"}"#);
        let out = o.stdout.unwrap();
        assert_eq!(out["cniVersion"], "1.0.0");
        assert_eq!(
            out["supportedVersions"],
            serde_json::json!(["1.0.0", "1.1.0"])
        );
    }

    #[test]
    fn an_unavailable_daemon_is_retryable_and_status_says_not_available() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("none.sock");
        let conf = format!(
            r#"{{"cniVersion":"1.1.0","name":"n","type":"connect-cni","profile":"p","socket":"{}"}}"#,
            sock.display()
        );
        let o = run_with(&[("CNI_COMMAND", "STATUS")], &conf);
        assert_eq!(o.code, 1);
        assert_eq!(o.stdout.unwrap()["code"], 50);
        let o = run_with(
            &[
                ("CNI_COMMAND", "DEL"),
                ("CNI_CONTAINERID", "c"),
                ("CNI_IFNAME", "net1"),
            ],
            &conf,
        );
        assert_eq!(o.stdout.unwrap()["code"], 11);
    }

    #[test]
    fn add_needs_a_namespace() {
        let o = run_with(
            &[
                ("CNI_COMMAND", "ADD"),
                ("CNI_CONTAINERID", "c"),
                ("CNI_IFNAME", "net1"),
            ],
            r#"{"cniVersion":"1.1.0","name":"n","type":"connect-cni","profile":"p"}"#,
        );
        assert_eq!(o.stdout.unwrap()["code"], 4);
    }

    #[test]
    fn a_wrong_type_or_version_is_refused() {
        let o = run_with(
            &[("CNI_COMMAND", "DEL")],
            r#"{"cniVersion":"1.1.0","name":"n","type":"bridge"}"#,
        );
        assert_eq!(o.stdout.unwrap()["code"], 7);
        let o = run_with(
            &[("CNI_COMMAND", "GC")],
            r#"{"cniVersion":"1.0.0","name":"n","type":"connect-cni"}"#,
        );
        assert_eq!(o.stdout.unwrap()["code"], 1);
    }

    #[test]
    fn an_expired_deadline_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("slow.sock");
        // A listener that accepts and never answers.
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let _keep = std::thread::spawn(move || {
            let conns: Vec<_> = l.incoming().take(1).collect();
            std::thread::sleep(Duration::from_secs(5));
            drop(conns);
        });
        let req = Request {
            op: Op::Cni(Command::Status),
            cni_version: "1.1.0".into(),
            network: "n".into(),
            profile: None,
            container_id: String::new(),
            ifname: String::new(),
            netns: String::new(),
            args: Default::default(),
            prev_result: None,
            valid_attachments: None,
            timeout_ms: 0,
        };
        let start = std::time::Instant::now();
        let err = exchange(&sock, &req, None, Duration::from_millis(300)).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(3));
    }
}
