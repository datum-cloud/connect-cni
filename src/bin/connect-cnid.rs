// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! `connect-cnid`: the connect-cni node daemon, and the installer that puts
//! the plugin on a node.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use connect_cni::daemon::{Daemon, DaemonConfig};
use connect_cni::ipc::DEFAULT_SOCKET;
use tracing::{error, info};

const USAGE: &str = "usage: connect-cnid [--state-dir DIR] [--profile-dir DIR] [--socket PATH] [--node NAME] [--reconcile-seconds N]
       connect-cnid install-cni [DIR]

  --state-dir DIR         journal, leases and routing namespaces (default /var/lib/connect-cni)
  --profile-dir DIR       network profiles, one <name>.json each (default /etc/connect-cni/profiles)
  --socket PATH           the plugin's socket (default /run/connect-cni/connect-cnid.sock)
  --node NAME             this node's name (default $NODE_NAME, else the hostname)
  --reconcile-seconds N   how often assignments are reconciled besides events (default 30)

install-cni copies the connect-cni plugin that ships next to connect-cnid
into DIR (default /host/opt/cni/bin) and exits.

Logs go to stderr; set RUST_LOG to change the level (default info).";

/// The plugin binary's name, in the image and in the CNI binary directory.
const PLUGIN: &str = "connect-cni";

/// Parses the arguments after `install-cni`: at most one directory.
fn parse_install(args: impl IntoIterator<Item = String>) -> Result<PathBuf, String> {
    let mut dir = None;
    for arg in args {
        if arg == "-h" || arg == "--help" {
            return Err(String::new());
        }
        if arg.starts_with('-') {
            return Err(format!("unknown argument {arg:?}"));
        }
        if dir.replace(PathBuf::from(arg)).is_some() {
            return Err("install-cni takes one directory".to_owned());
        }
    }
    Ok(dir.unwrap_or_else(|| "/host/opt/cni/bin".into()))
}

/// Installs `src` as `dir/connect-cni` with mode 0755, creating `dir`. The
/// copy goes to a hidden file in `dir` that is synced and then renamed over
/// the old plugin, so a runtime executing the plugin meanwhile runs the old
/// or the new binary, never a partial one.
fn install_plugin(src: &Path, dir: &Path) -> io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".{PLUGIN}.tmp"));
    let dst = dir.join(PLUGIN);
    let result = (|| {
        fs::copy(src, &tmp)?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
        fs::File::open(&tmp)?.sync_all()?;
        fs::rename(&tmp, &dst)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map(|()| dst)
}

/// Runs `connect-cnid install-cni`, taking the plugin from the directory
/// that holds this executable.
fn install_cni(args: impl IntoIterator<Item = String>) -> ExitCode {
    let dir = match parse_install(args) {
        Ok(d) => d,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("connect-cnid: {e}");
            }
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let src = match std::env::current_exe() {
        Ok(exe) => exe.with_file_name(PLUGIN),
        Err(e) => {
            eprintln!("connect-cnid: cannot find this executable: {e}");
            return ExitCode::FAILURE;
        }
    };
    match install_plugin(&src, &dir) {
        Ok(dst) => {
            println!("installed {} as {}", src.display(), dst.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!(
                "connect-cnid: cannot install {} into {}: {e}",
                src.display(),
                dir.display()
            );
            ExitCode::FAILURE
        }
    }
}

/// Parses `args`, taking each flag's value either as the next argument or
/// after `=`.
fn parse(args: impl IntoIterator<Item = String>) -> Result<DaemonConfig, String> {
    let mut cfg = DaemonConfig {
        state_dir: "/var/lib/connect-cni".into(),
        profile_dir: "/etc/connect-cni/profiles".into(),
        socket: DEFAULT_SOCKET.into(),
        node: std::env::var("NODE_NAME")
            .ok()
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| {
                nix::unistd::gethostname()
                    .map(|h| h.to_string_lossy().into_owned())
                    .unwrap_or_else(|_| "localhost".into())
            }),
        reconcile_interval: Duration::from_secs(30),
        endpoint_override: None,
    };
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let (a, mut inline) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k.to_owned(), Some(v.to_owned())),
            _ => (arg, None),
        };
        let mut val = || {
            inline
                .take()
                .or_else(|| args.next())
                .ok_or_else(|| format!("{a} needs a value"))
        };
        match a.as_str() {
            "--state-dir" => cfg.state_dir = PathBuf::from(val()?),
            "--profile-dir" => cfg.profile_dir = PathBuf::from(val()?),
            "--socket" => cfg.socket = PathBuf::from(val()?),
            "--node" => cfg.node = val()?,
            "--reconcile-seconds" => {
                let n: u64 = val()?
                    .parse()
                    .map_err(|_| "--reconcile-seconds needs a number".to_owned())?;
                cfg.reconcile_interval = Duration::from_secs(n.max(1));
            }
            "-h" | "--help" => return Err(String::new()),
            other => return Err(format!("unknown argument {other:?}")),
        }
        if inline.is_some() {
            return Err(format!("{a} takes no value"));
        }
    }
    Ok(cfg)
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = std::env::args().skip(1).peekable();
    if args.peek().is_some_and(|a| a == "install-cni") {
        return install_cni(args.skip(1));
    }
    let cfg = match parse(args) {
        Ok(c) => c,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("connect-cnid: {e}");
            }
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        // No color codes in container logs and journals.
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    info!(
        ?cfg,
        version = env!("CARGO_PKG_VERSION"),
        sdk = datum_connect::SDK_VERSION,
        contract = datum_connect::CONTRACT_VERSION,
        "starting"
    );

    let daemon = match Daemon::new(cfg) {
        Ok(d) => d,
        Err(e) => {
            error!(error = %e, "cannot open or take ownership of the state directory");
            return ExitCode::FAILURE;
        }
    };
    // Reconcile before serving, so no lease or address is reused early.
    if let Err(e) = daemon.recover().await {
        error!(error = %e, "cannot recover daemon state");
        return ExitCode::FAILURE;
    }
    let listener = match daemon.bind() {
        Ok(l) => l,
        Err(e) => {
            error!(error = %e, "cannot bind the socket");
            return ExitCode::FAILURE;
        }
    };
    info!("serving");
    daemon
        .serve(listener, async {
            let mut term =
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                    Ok(s) => s,
                    Err(_) => return std::future::pending().await,
                };
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        })
        .await;
    info!("stopped; attachments stay in place for the next start");
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn flags_take_their_value_after_a_space_or_an_equals_sign() {
        let c = parse(args(&[
            "--state-dir=/s",
            "--profile-dir",
            "/p",
            "--socket=/r/x.sock",
            "--node",
            "n=1",
            "--reconcile-seconds=5",
        ]))
        .unwrap();
        assert_eq!(c.state_dir, PathBuf::from("/s"));
        assert_eq!(c.profile_dir, PathBuf::from("/p"));
        assert_eq!(c.socket, PathBuf::from("/r/x.sock"));
        assert_eq!(c.node, "n=1");
        assert_eq!(c.reconcile_interval, Duration::from_secs(5));
    }

    #[test]
    fn bad_arguments_are_refused() {
        assert!(parse(args(&["--socket"])).is_err());
        assert!(parse(args(&["--bogus=1"])).is_err());
        assert!(parse(args(&["--help=x"])).is_err());
        assert!(parse(args(&["--reconcile-seconds=x"])).is_err());
        assert_eq!(parse(args(&["-h"])).unwrap_err(), "");
    }

    #[test]
    fn install_cni_takes_at_most_one_directory() {
        assert_eq!(
            parse_install(args(&[])).unwrap(),
            PathBuf::from("/host/opt/cni/bin")
        );
        assert_eq!(parse_install(args(&["/d"])).unwrap(), PathBuf::from("/d"));
        assert!(parse_install(args(&["/d", "/e"])).is_err());
        assert!(parse_install(args(&["--dir=/d"])).is_err());
        assert_eq!(parse_install(args(&["--help"])).unwrap_err(), "");
    }

    #[test]
    fn install_replaces_the_plugin_with_an_executable_copy() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::write(&src, b"new").unwrap();
        fs::set_permissions(&src, fs::Permissions::from_mode(0o600)).unwrap();
        let dir = tmp.path().join("cni/bin");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(PLUGIN), b"old").unwrap();

        let dst = install_plugin(&src, &dir).unwrap();

        assert_eq!(dst, dir.join(PLUGIN));
        assert_eq!(fs::read(&dst).unwrap(), b"new");
        assert_eq!(
            fs::metadata(&dst).unwrap().permissions().mode() & 0o777,
            0o755
        );
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [PLUGIN]);
    }

    #[test]
    fn a_failed_install_leaves_the_old_plugin_and_no_temporary_file() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("bin");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(PLUGIN), b"old").unwrap();

        assert!(install_plugin(&tmp.path().join("missing"), &dir).is_err());

        assert_eq!(fs::read(dir.join(PLUGIN)).unwrap(), b"old");
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [PLUGIN]);
    }
}
