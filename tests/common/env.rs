// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! A test environment: a state and profile directory, connector pools, one
//! conformance test provider per connector, daemons that can be stopped or
//! crashed, and the real plugin binary.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use connect_cni::daemon::{Daemon, DaemonConfig};
use connect_cni::tunnel::{EndpointOverride, EndpointResolver};
use datum_connect_conformance::{ProviderOptions, TestProvider};
use serde_json::{Value, json};

use super::Sandbox;

pub const VPC: &str = "tenant-a/vpc-a";
pub const PEER: &str = "2001:db8:ff::9";

/// The providers, by connector.
#[derive(Default)]
pub struct Fleet(Mutex<HashMap<String, Arc<TestProvider>>>);

impl Fleet {
    pub fn get(&self, connector: &str) -> Option<Arc<TestProvider>> {
        self.0.lock().unwrap().get(connector).cloned()
    }
}

pub struct Env {
    pub dir: tempfile::TempDir,
    pub fleet: Arc<Fleet>,
    pub node: String,
}

/// What one plugin run printed.
#[derive(Debug)]
pub struct Run {
    pub code: i32,
    pub out: Value,
}

impl Run {
    pub fn ok(&self) -> &Value {
        assert_eq!(self.code, 0, "plugin failed: {}", self.out);
        &self.out
    }

    pub fn err_code(&self) -> u64 {
        assert_ne!(self.code, 0, "plugin succeeded: {}", self.out);
        self.out["code"].as_u64().unwrap_or(0)
    }

    /// The single address in a result.
    pub fn address(&self) -> std::net::Ipv6Addr {
        let a = self.ok()["ips"][0]["address"]
            .as_str()
            .expect("address")
            .to_owned();
        a.split('/').next().unwrap().parse().unwrap()
    }
}

/// One daemon "process": its own runtime, so dropping it without the
/// graceful path is a crash.
pub struct DaemonProc {
    stop: Option<tokio::sync::oneshot::Sender<bool>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl DaemonProc {
    /// A graceful stop: SDK clients stop, attachments stay.
    pub fn stop(mut self) {
        self.finish(true);
    }

    /// A crash: no cleanup code runs.
    pub fn crash(mut self) {
        self.finish(false);
    }

    fn finish(&mut self, graceful: bool) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(graceful);
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for DaemonProc {
    fn drop(&mut self) {
        self.finish(true);
    }
}

impl Env {
    pub async fn new() -> Env {
        super::host_loopback_up().await;
        let dir = tempfile::tempdir().unwrap();
        for d in ["state", "profiles", "pools", "run"] {
            std::fs::create_dir_all(dir.path().join(d)).unwrap();
        }
        Env {
            dir,
            fleet: Arc::default(),
            node: "node-a".into(),
        }
    }

    /// A second node beside `self`: its own state, profiles and socket, the
    /// same providers.
    pub async fn second_node(&self, node: &str) -> Env {
        let mut e = Env::new().await;
        e.fleet = self.fleet.clone();
        e.node = node.into();
        e
    }

    /// Writes a pool's grant for a connector `self.fleet` already serves or
    /// that [`Self::connector_in`] starts.
    pub async fn connector_in(
        &self,
        pool_dir: &std::path::Path,
        connector: &str,
        prefix: &str,
        routes: &[&str],
    ) -> Arc<TestProvider> {
        let token = format!("token-{connector}");
        let p = Arc::new(
            TestProvider::start(ProviderOptions {
                token: token.clone(),
                vpc: VPC.into(),
                prefix: prefix.parse().unwrap(),
                routes: routes.iter().map(|r| r.parse().unwrap()).collect(),
                ..Default::default()
            })
            .await
            .expect("start provider"),
        );
        std::fs::create_dir_all(pool_dir).unwrap();
        std::fs::write(
            pool_dir.join(format!("{connector}.json")),
            json!({"credential": token, "vpc": VPC}).to_string(),
        )
        .unwrap();
        self.fleet
            .0
            .lock()
            .unwrap()
            .insert(connector.to_owned(), p.clone());
        p
    }

    /// Writes a profile document as is.
    pub fn raw_profile(&self, name: &str, v: &Value) {
        std::fs::write(
            self.path(&format!("profiles/{name}.json")),
            serde_json::to_vec_pretty(v).unwrap(),
        )
        .unwrap();
    }

    pub fn path(&self, p: &str) -> PathBuf {
        self.dir.path().join(p)
    }

    pub fn socket(&self) -> PathBuf {
        self.path("run/connect-cnid.sock")
    }

    /// Writes a profile. `tweak` edits the JSON before it is written.
    pub fn profile(&self, name: &str, mode: &str, tweak: impl FnOnce(&mut Value)) {
        let mut v = json!({
            "name": name,
            "mode": mode,
            "vpc": VPC,
            "endpoint": {"authority": "overridden.invalid"},
            "connectors": {"poolDir": self.path(&format!("pools/{name}"))},
            "routes": {"permitted": ["2001:db8:ff::/48"]},
            "authorization": {"namespaces": ["team-a"]},
            "startupTimeoutSeconds": 10,
        });
        tweak(&mut v);
        std::fs::create_dir_all(self.path(&format!("pools/{name}"))).unwrap();
        std::fs::write(
            self.path(&format!("profiles/{name}.json")),
            serde_json::to_vec_pretty(&v).unwrap(),
        )
        .unwrap();
    }

    /// Starts a provider for one connector of `profile` and writes its grant.
    pub async fn connector(
        &self,
        profile: &str,
        connector: &str,
        prefix: &str,
        routes: &[&str],
    ) -> Arc<TestProvider> {
        let token = format!("token-{profile}-{connector}");
        let p = TestProvider::start(ProviderOptions {
            token: token.clone(),
            vpc: VPC.into(),
            prefix: prefix.parse().unwrap(),
            routes: routes.iter().map(|r| r.parse().unwrap()).collect(),
            ..Default::default()
        })
        .await
        .expect("start provider");
        let p = Arc::new(p);
        std::fs::write(
            self.path(&format!("pools/{profile}/{connector}.json")),
            json!({"credential": token, "vpc": VPC}).to_string(),
        )
        .unwrap();
        self.fleet
            .0
            .lock()
            .unwrap()
            .insert(connector.to_owned(), p.clone());
        p
    }

    pub fn config(&self) -> DaemonConfig {
        let fleet = self.fleet.clone();
        let resolver: EndpointResolver = Arc::new(move |_profile: &str, connector: &str| {
            fleet.get(connector).map(|p| EndpointOverride {
                authority: Some(p.authority()),
                address: Some(format!("127.0.0.1:{}", p.port())),
                root_ca_pem: Some(p.root_ca_pem().as_bytes().to_vec()),
            })
        });
        DaemonConfig {
            state_dir: self.path("state"),
            profile_dir: self.path("profiles"),
            socket: self.socket(),
            node: self.node.clone(),
            reconcile_interval: Duration::from_millis(300),
            endpoint_override: Some(resolver),
        }
    }

    /// Starts a daemon: recovery, then serving.
    pub fn start_daemon(&self) -> DaemonProc {
        self.start_daemon_with(self.config())
    }

    /// Starts a daemon with `cfg` instead of [`Self::config`].
    pub fn start_daemon_with(&self, cfg: DaemonConfig) -> DaemonProc {
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<bool>();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                // A stopped or crashed daemon here is a thread, not a
                // process: its runtime drops the tasks that keep it, and
                // with them its lock on the state directory, shortly after
                // the thread ends. Wait for that, as a replacement process
                // would wait for the old one to exit.
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                let d = loop {
                    match Daemon::new(cfg.clone()) {
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                && std::time::Instant::now() < deadline =>
                        {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                        r => break r.unwrap(),
                    }
                };
                d.recover().await.unwrap();
                let l = d.bind().unwrap();
                let _ = ready_tx.send(());
                let (graceful_tx, graceful_rx) = tokio::sync::oneshot::channel::<()>();
                let serve = d.serve(l, async {
                    let _ = graceful_rx.await;
                });
                tokio::pin!(serve);
                tokio::select! {
                    _ = &mut serve => {}
                    g = stop_rx => {
                        if g.unwrap_or(true) {
                            let _ = graceful_tx.send(());
                            serve.await;
                        }
                        // A crash drops `serve` and, below, the runtime,
                        // with every task, uncleaned.
                    }
                }
            });
            rt.shutdown_background();
        });
        ready_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("daemon ready");
        DaemonProc {
            stop: Some(stop_tx),
            thread: Some(thread),
        }
    }

    pub async fn sandbox(&self, name: &str) -> Sandbox {
        std::fs::create_dir_all(self.path("netns")).unwrap();
        Sandbox::new(&self.path("netns"), name).await
    }

    /// Runs the plugin binary.
    #[allow(clippy::too_many_arguments)]
    pub async fn plugin(
        &self,
        cmd: &str,
        network: &str,
        profile: &str,
        container: &str,
        ifname: &str,
        netns: &str,
        extra: Value,
    ) -> Run {
        let mut conf = json!({
            "cniVersion": "1.1.0",
            "name": network,
            "type": "connect-cni",
            "profile": profile,
            "socket": self.socket(),
            "timeoutSeconds": 20,
        });
        if let Value::Object(m) = extra {
            for (k, v) in m {
                conf[k] = v;
            }
        }
        let env = vec![
            ("CNI_COMMAND", cmd.to_owned()),
            ("CNI_CONTAINERID", container.to_owned()),
            ("CNI_IFNAME", ifname.to_owned()),
            ("CNI_NETNS", netns.to_owned()),
            (
                "CNI_ARGS",
                "IgnoreUnknown=1;K8S_POD_NAMESPACE=team-a;K8S_POD_NAME=p".to_owned(),
            ),
            ("CNI_PATH", "/opt/cni/bin".to_owned()),
        ];
        run_plugin(env, conf).await
    }

    pub async fn add(&self, network: &str, profile: &str, container: &str, sb: &Sandbox) -> Run {
        self.plugin(
            "ADD",
            network,
            profile,
            container,
            "net1",
            &sb.path_str(),
            json!({}),
        )
        .await
    }

    pub async fn del(&self, network: &str, profile: &str, container: &str, netns: &str) -> Run {
        self.plugin("DEL", network, profile, container, "net1", netns, json!({}))
            .await
    }

    pub async fn check(
        &self,
        network: &str,
        profile: &str,
        container: &str,
        sb: &Sandbox,
        prev: &Value,
    ) -> Run {
        self.plugin(
            "CHECK",
            network,
            profile,
            container,
            "net1",
            &sb.path_str(),
            json!({"prevResult": prev}),
        )
        .await
    }

    /// The daemon's inspect output.
    pub async fn inspect(&self) -> Value {
        let sock = self.socket();
        tokio::task::spawn_blocking(move || {
            let req = connect_cni::ipc::Request {
                op: connect_cni::ipc::Op::Inspect,
                cni_version: String::new(),
                network: String::new(),
                profile: None,
                container_id: String::new(),
                ifname: String::new(),
                netns: String::new(),
                args: Default::default(),
                prev_result: None,
                valid_attachments: None,
                timeout_ms: 0,
            };
            match connect_cni::plugin::exchange(&sock, &req, None, Duration::from_secs(10)).unwrap()
            {
                connect_cni::ipc::Response::Ok { output } => output.unwrap(),
                e => panic!("{e:?}"),
            }
        })
        .await
        .unwrap()
    }

    /// The leases held for `profile`.
    pub fn leases(&self, profile: &str) -> usize {
        std::fs::read_dir(self.path(&format!("state/leases/{profile}")))
            .map(|d| d.count())
            .unwrap_or(0)
    }

    /// The routing namespaces the daemon holds for shared tunnels.
    pub fn routing_namespaces(&self) -> usize {
        std::fs::read_dir(self.path("state/netns"))
            .map(|d| d.count())
            .unwrap_or(0)
    }

    /// The journal's attachment records.
    pub fn records(&self) -> usize {
        std::fs::read_dir(self.path("state/attachments"))
            .map(|d| {
                d.filter_map(Result::ok)
                    .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
                    .count()
            })
            .unwrap_or(0)
    }

    /// Waits up to `secs` for `f` to hold.
    pub async fn eventually<F, Fut>(&self, secs: u64, what: &str, mut f: F)
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let end = tokio::time::Instant::now() + Duration::from_secs(secs);
        while tokio::time::Instant::now() < end {
            if f().await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("timed out waiting for {what}");
    }
}

pub async fn run_plugin(env: Vec<(&'static str, String)>, conf: Value) -> Run {
    tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_connect-cni"))
            .envs(env)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .expect("run plugin");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(conf.to_string().as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        Run {
            code: out.status.code().unwrap_or(-1),
            out: if text.trim().is_empty() {
                Value::Null
            } else {
                serde_json::from_str(&text).unwrap_or(Value::String(text.into_owned()))
            },
        }
    })
    .await
    .unwrap()
}
