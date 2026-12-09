// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The node daemon, `connect-cnid`.
//!
//! It owns everything that outlives one CNI invocation: profiles, connector
//! leases, SDK clients, the attachment journal and the routing namespaces of
//! shared tunnels. Operations on one attachment are serialized by an
//! attachment lock, and changes to one shared tunnel's membership by a
//! tunnel lock, always taken in that order.

mod dedicated;
mod monitor;
mod podnet;
mod recovery;
mod shared;

use std::collections::{BTreeSet, HashMap};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg};
use serde_json::{Value, json};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::OwnedMutexGuard;
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::cni::{self, CniError, CniResult, Code, Command};
use crate::ipc::{self, Op, Request, Response};
use crate::journal::{AttachmentRecord, Health, Phase, Resource, Store, attachment_key, now};
use crate::netns::{self, Netns, NsId};
use crate::profile::{Mode, ProfileSet};
use crate::tunnel::{EndpointResolver, Sdk};

/// How the daemon is set up.
#[derive(Clone)]
pub struct DaemonConfig {
    /// The state directory: journal, leases, routing namespaces.
    pub state_dir: PathBuf,
    /// The profile directory.
    pub profile_dir: PathBuf,
    /// The socket the plugin connects to.
    pub socket: PathBuf,
    /// This node's name, for pool directories and fencing.
    pub node: String,
    /// How often each tunnel's assignment is compared with the committed
    /// results, besides on every event.
    pub reconcile_interval: Duration,
    /// Tests only: per-connector endpoint overrides.
    pub endpoint_override: Option<EndpointResolver>,
}

impl std::fmt::Debug for DaemonConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonConfig")
            .field("state_dir", &self.state_dir)
            .field("profile_dir", &self.profile_dir)
            .field("socket", &self.socket)
            .field("node", &self.node)
            .finish_non_exhaustive()
    }
}

/// A running SDK client and the task that watches it.
pub(crate) struct Running {
    pub(crate) sdk: Sdk,
    pub(crate) monitor: Option<JoinHandle<()>>,
}

impl Running {
    pub(crate) async fn stop(self) {
        if let Some(m) = self.monitor {
            m.abort();
        }
        self.sdk.stop().await;
    }
}

#[derive(Default)]
pub(crate) struct Live {
    pub(crate) attachments: HashMap<String, Running>,
    pub(crate) tunnels: HashMap<String, Running>,
}

#[derive(Default)]
struct Locks(Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>);

impl Locks {
    fn mutex(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        // Drop locks nobody holds or waits for.
        map.retain(|_, m| Arc::strong_count(m) > 1);
        map.entry(key.to_owned()).or_default().clone()
    }

    async fn lock(&self, key: &str) -> OwnedMutexGuard<()> {
        self.mutex(key).lock_owned().await
    }

    /// The lock on `key`, or `None` while someone else holds it.
    fn try_lock(&self, key: &str) -> Option<OwnedMutexGuard<()>> {
        self.mutex(key).try_lock_owned().ok()
    }
}

pub(crate) struct Inner {
    pub(crate) cfg: DaemonConfig,
    pub(crate) store: Store,
    attach_locks: Locks,
    tunnel_locks: Locks,
    pub(crate) live: Mutex<Live>,
    /// The exclusive lock on the state directory, held for the daemon's
    /// lifetime and released by the kernel when the process exits.
    _owner: Flock<File>,
}

impl Inner {
    pub(crate) fn live(&self) -> std::sync::MutexGuard<'_, Live> {
        self.live.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) async fn lock_attachment(&self, key: &str) -> OwnedMutexGuard<()> {
        self.attach_locks.lock(key).await
    }

    /// The attachment lock on `key`, or `None` while an operation holds it.
    pub(crate) fn try_lock_attachment(&self, key: &str) -> Option<OwnedMutexGuard<()>> {
        self.attach_locks.try_lock(key)
    }

    pub(crate) async fn lock_tunnel(&self, key: &str) -> OwnedMutexGuard<()> {
        self.tunnel_locks.lock(key).await
    }

    pub(crate) fn profiles(&self) -> Result<ProfileSet, CniError> {
        ProfileSet::load(&self.cfg.profile_dir, &self.cfg.node).map_err(|e| {
            CniError::new(Code::NotAvailable, "profile directory is unreadable").with_details(e)
        })
    }

    pub(crate) fn put(&self, rec: &AttachmentRecord) -> Result<(), CniError> {
        self.store
            .put_attachment(rec)
            .map_err(|e| internal("write the journal", e))
    }
}

/// A journal or kernel failure.
pub(crate) fn internal(what: &str, e: impl std::fmt::Display) -> CniError {
    CniError::new(Code::Internal, what.to_owned()).with_details(e)
}

/// The file in the state directory whose exclusive lock marks the daemon
/// that owns the directory.
const OWNER_LOCK: &str = "daemon.lock";

/// Takes the exclusive, non-blocking lock that makes the calling daemon the
/// only owner of the state directory `root`. Fails with
/// [`io::ErrorKind::WouldBlock`] while another daemon holds it. The kernel
/// drops the lock when its holder exits, however it exits, so a replacement
/// can always take over.
fn own_state_dir(root: &Path) -> io::Result<Flock<File>> {
    let path = root.join(OWNER_LOCK);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)?;
    Flock::lock(file, FlockArg::LockExclusiveNonblock).map_err(|(_, errno)| {
        if errno == Errno::EWOULDBLOCK {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                format!(
                    "another connect-cnid owns the state directory {} (it holds the lock on {})",
                    root.display(),
                    path.display()
                ),
            )
        } else {
            io::Error::other(format!("cannot lock {}: {errno}", path.display()))
        }
    })
}

/// The daemon.
#[derive(Clone)]
pub struct Daemon {
    inner: Arc<Inner>,
}

impl Daemon {
    /// A daemon with `cfg`. Opens the state directory and takes exclusive
    /// ownership of it, so it fails, before any recovery or socket binding,
    /// while another daemon owns the same directory.
    pub fn new(cfg: DaemonConfig) -> io::Result<Daemon> {
        let store = Store::open(&cfg.state_dir)?;
        let owner = own_state_dir(store.root())?;
        Ok(Daemon {
            inner: Arc::new(Inner {
                cfg,
                store,
                attach_locks: Locks::default(),
                tunnel_locks: Locks::default(),
                live: Mutex::new(Live::default()),
                _owner: owner,
            }),
        })
    }

    /// Reconciles the journal with the kernel after a start: finishes or
    /// reverses interrupted operations and restarts committed tunnels.
    pub async fn recover(&self) -> io::Result<()> {
        recovery::recover(&self.inner).await
    }

    /// Binds the socket, readable by the daemon's user only.
    pub fn bind(&self) -> io::Result<UnixListener> {
        use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
        let path = &self.inner.cfg.socket;
        if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(dir)?;
        }
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(path)?,
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "socket path is occupied by a non-socket file",
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let l = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        Ok(l)
    }

    /// Serves connections until `shutdown` completes, then stops every SDK
    /// client. Attachments and their kernel state stay: a restarted daemon
    /// picks them up again.
    pub async fn serve(
        &self,
        listener: UnixListener,
        shutdown: impl std::future::Future<Output = ()>,
    ) {
        tokio::pin!(shutdown);
        let reaper = {
            let inner = self.inner.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(inner.cfg.reconcile_interval);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tick.tick().await;
                    reap(&inner).await;
                }
            })
        };
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                conn = listener.accept() => match conn {
                    Ok((stream, _)) => {
                        let d = self.clone();
                        tokio::spawn(async move { d.connection(stream).await });
                    }
                    Err(e) => warn!(error = %e, "accept failed"),
                },
            }
        }
        // Wait for any reap in progress to reach a lock-free point: aborting
        // only lands at an await, and every journal step is atomic.
        reaper.abort();
        let _ = reaper.await;
        self.stop_clients().await;
    }

    /// Stops every SDK client without changing any attachment.
    pub async fn stop_clients(&self) {
        let running: Vec<Running> = {
            let mut live = self.inner.live();
            let a: Vec<Running> = live.attachments.drain().map(|(_, r)| r).collect();
            let t: Vec<Running> = live.tunnels.drain().map(|(_, r)| r).collect();
            a.into_iter().chain(t).collect()
        };
        for r in running {
            r.stop().await;
        }
    }

    async fn connection(&self, mut stream: UnixStream) {
        let allowed = match stream.peer_cred() {
            Ok(c) => c.uid() == 0 || c.uid() == nix::unistd::geteuid().as_raw(),
            Err(_) => false,
        };
        if !allowed {
            warn!("refusing a connection from another user");
            let _ = ipc::write_response(
                &mut stream,
                &Response::Error {
                    error: CniError::new(Code::Unauthorized, "caller is not root"),
                },
            )
            .await;
            return;
        }
        let read =
            tokio::time::timeout(Duration::from_secs(10), ipc::read_request(&mut stream)).await;
        let (req, fd) = match read {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                warn!(error = %e, "bad request");
                return;
            }
            Err(_) => {
                warn!("request not received in time");
                return;
            }
        };
        let resp = self.handle(req, fd).await;
        // The result is committed before this write: a caller that went away
        // gets it again on a retried ADD.
        if let Err(e) = ipc::write_response(&mut stream, &resp).await {
            warn!(error = %e, "caller went away before the answer");
        }
    }

    /// Handles one request.
    pub async fn handle(&self, req: Request, fd: Option<OwnedFd>) -> Response {
        let r = match req.op {
            Op::Inspect => self.inspect().map(Some),
            Op::Ping => Ok(None),
            Op::Ready => self.ready().map(|()| None),
            Op::Cni(cmd) => self.cni(cmd, &req, fd).await,
        };
        match r {
            Ok(output) => Response::Ok { output },
            Err(error) => {
                info!(op = ?req.op, container = %req.container_id, error = %error, "request failed");
                Response::Error { error }
            }
        }
    }

    async fn cni(
        &self,
        cmd: Command,
        req: &Request,
        fd: Option<OwnedFd>,
    ) -> Result<Option<Value>, CniError> {
        let version = if req.cni_version.is_empty() {
            cni::CNI_VERSION
        } else {
            &req.cni_version
        };
        match cmd {
            Command::Add => self.add(req, fd).await.map(|r| {
                Some(serde_json::to_value(r.with_version(version)).unwrap_or(Value::Null))
            }),
            Command::Del => self.del(req, fd).await.map(|()| None),
            Command::Check => self.check(req, fd).await.map(|()| None),
            Command::Status => self.status(req).await.map(|()| None),
            Command::Gc => self.gc(req).await.map(|()| None),
            // The plugin answers VERSION itself; this serves direct callers
            // of the socket with the same answer.
            Command::Version => Ok(Some(cni::version_answer(Some(version)))),
        }
    }

    fn identity(req: &Request) -> Result<String, CniError> {
        if req.container_id.is_empty() {
            return Err(CniError::new(
                Code::InvalidEnvironment,
                "CNI_CONTAINERID is required",
            ));
        }
        if !cni::valid_ifname(&req.ifname) {
            return Err(CniError::new(
                Code::InvalidEnvironment,
                format!("CNI_IFNAME {:?} is not a valid interface name", req.ifname),
            ));
        }
        if req.network.is_empty() {
            return Err(CniError::new(
                Code::InvalidConfig,
                "network name is required",
            ));
        }
        Ok(attachment_key(&req.network, &req.container_id, &req.ifname))
    }

    fn startup_deadline(req: &Request, profile_timeout: Duration) -> Duration {
        if req.timeout_ms == 0 {
            return profile_timeout;
        }
        // Leave the plugin time to receive the answer.
        let budget = Duration::from_millis(req.timeout_ms).saturating_sub(Duration::from_secs(2));
        profile_timeout.min(budget).max(Duration::from_secs(1))
    }

    async fn add(&self, req: &Request, fd: Option<OwnedFd>) -> Result<CniResult, CniError> {
        let key = Self::identity(req)?;
        let fd = fd.ok_or_else(|| {
            CniError::new(
                Code::InvalidEnvironment,
                "ADD needs the sandbox namespace (CNI_NETNS)",
            )
        })?;
        let ns = Netns::from_fd(fd).map_err(|e| {
            CniError::new(
                Code::InvalidEnvironment,
                "CNI_NETNS is not a network namespace",
            )
            .with_details(e)
        })?;
        let ns_id = ns.id().map_err(|e| internal("identify the sandbox", e))?;
        // Recovery and garbage collection must be able to reopen this path
        // from the daemon's mount namespace after the request descriptor closes.
        match netns::reopen(&req.netns, ns_id) {
            Ok(Some(_)) => {}
            other => {
                let detail = match other {
                    Err(e) => format!("{}: {e}", req.netns),
                    _ => format!("{} does not resolve to the supplied namespace", req.netns),
                };
                return Err(CniError::new(
                    Code::InvalidEnvironment,
                    "the daemon cannot reopen CNI_NETNS",
                )
                .with_details(detail));
            }
        }
        let inner = &self.inner;
        let _guard = inner.lock_attachment(&key).await;

        if let Some(mut old) = inner
            .store
            .attachment(&key)
            .map_err(|e| internal("read the journal", e))?
        {
            if old.phase == Phase::Committed && old.netns_id == ns_id {
                // A retry after a lost answer: the same sandbox gets the same
                // result.
                if let Some(r) = &old.result {
                    info!(key, "returning the committed result again");
                    return Ok(r.clone());
                }
            }
            // An interrupted ADD or DEL, or a record for a sandbox that is
            // gone: reverse it first.
            info!(key, phase = ?old.phase, "reversing an earlier attempt");
            teardown(inner, &mut old, None).await?;
            inner
                .store
                .remove_attachment(&key)
                .map_err(|e| internal("write the journal", e))?;
        }

        let profile_name = req
            .profile
            .as_deref()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| {
                CniError::new(
                    Code::InvalidConfig,
                    "network configuration names no profile",
                )
            })?;
        let profiles = inner.profiles()?;
        let profile = profiles.get(profile_name)?.clone();
        profile.authorize(&req.network, &req.args)?;

        let mut rec = AttachmentRecord {
            key: key.clone(),
            network: req.network.clone(),
            container_id: req.container_id.clone(),
            ifname: req.ifname.clone(),
            phase: Phase::Adding,
            netns_path: req.netns.clone(),
            netns_id: ns_id,
            revision: profile.revision(),
            mode: profile.mode,
            profile: profile.clone(),
            connector: None,
            tunnel: None,
            address: None,
            routes: vec![],
            resources: vec![],
            result: None,
            health: Health::default(),
            created: now(),
        };
        inner.put(&rec)?;
        let deadline = Self::startup_deadline(req, profile.startup_timeout());
        let added = match profile.mode {
            Mode::Attachment => dedicated::add(inner, &mut rec, &ns, deadline).await,
            Mode::Node => shared::add(inner, &mut rec, &ns, deadline).await,
        };
        let result = match added {
            Ok(r) => r,
            Err(e) => {
                warn!(key, error = %e, "ADD failed; reversing");
                if let Err(te) = teardown(inner, &mut rec, Some(&ns)).await {
                    warn!(key, error = %te, "reversing a failed ADD failed; the journal keeps it for retry");
                    return Err(e);
                }
                let _ = inner.store.remove_attachment(&key);
                return Err(e);
            }
        };
        rec.result = Some(result.clone());
        rec.phase = Phase::Committed;
        inner.put(&rec)?;
        info!(key, profile = %profile.name, mode = %profile.mode, address = ?rec.address, "attachment committed");
        Ok(result)
    }

    async fn del(&self, req: &Request, fd: Option<OwnedFd>) -> Result<(), CniError> {
        let key = Self::identity(req)?;
        let inner = &self.inner;
        let _guard = inner.lock_attachment(&key).await;
        delete_locked(inner, &key, fd).await
    }

    async fn check(&self, req: &Request, fd: Option<OwnedFd>) -> Result<(), CniError> {
        let key = Self::identity(req)?;
        let inner = &self.inner;
        let _guard = inner.lock_attachment(&key).await;
        let rec = inner
            .store
            .attachment(&key)
            .map_err(|e| internal("read the journal", e))?
            .filter(|r| r.phase == Phase::Committed)
            .ok_or_else(|| CniError::new(Code::UnknownContainer, "no committed attachment"))?;
        let result = rec
            .result
            .as_ref()
            .ok_or_else(|| CniError::new(Code::Internal, "committed attachment has no result"))?;
        if let Some(prev) = &req.prev_result
            && !result.matches(prev)
        {
            return Err(CniError::new(
                Code::Degraded,
                "the runtime's result differs from the committed result",
            ));
        }
        if let Some(why) = &rec.health.needs_recreate {
            return Err(
                CniError::new(Code::Degraded, "attachment must be recreated").with_details(why),
            );
        }
        let ns = match fd {
            Some(fd) => Netns::from_fd(fd).ok(),
            None => netns::reopen(&rec.netns_path, rec.netns_id).ok().flatten(),
        };
        let ns =
            ns.ok_or_else(|| CniError::new(Code::UnknownContainer, "sandbox namespace is gone"))?;
        if ns.id().ok() != Some(rec.netns_id) {
            return Err(CniError::new(
                Code::UnknownContainer,
                "sandbox namespace is not the one attached",
            ));
        }
        match rec.mode {
            Mode::Attachment => dedicated::check(inner, &rec, &ns).await,
            Mode::Node => shared::check(inner, &rec, &ns).await,
        }
    }

    fn check_state_writable(&self) -> Result<(), CniError> {
        self.inner.store.writable().map_err(|e| {
            CniError::new(Code::NotAvailable, "state directory is not writable").with_details(e)
        })
    }

    fn ready(&self) -> Result<(), CniError> {
        self.check_state_writable()?;
        let set = self.inner.profiles()?;
        if set.profiles.is_empty() {
            return Err(CniError::new(
                Code::NotAvailable,
                "no valid profile on this node",
            ));
        }
        Ok(())
    }

    async fn status(&self, req: &Request) -> Result<(), CniError> {
        self.check_state_writable()?;
        let unavailable = |details: &dyn std::fmt::Display| {
            CniError::new(
                Code::NotAvailable,
                "the requested network cannot accept attachments",
            )
            .with_details(details)
        };
        let name = req
            .profile
            .as_deref()
            .filter(|name| !name.is_empty())
            .ok_or_else(|| unavailable(&"no profile was specified"))?;
        let profiles = self.inner.profiles()?;
        let profile = profiles.get(name).map_err(|e| unavailable(&e))?;
        let networks = &profile.authorization.networks;
        if !networks.is_empty() && !networks.contains(&req.network) {
            return Err(unavailable(&"the profile does not allow this network"));
        }
        let capacity = match profile.mode {
            Mode::Attachment => crate::pool::Pool::new(
                profile,
                &self.inner.cfg.node,
                &self.inner.store.leases_dir(),
            )
            .has_capacity(),
            Mode::Node => shared::has_capacity(&self.inner, profile).await,
        }
        .map_err(|e| unavailable(&e))?;
        if !capacity {
            return Err(unavailable(&"no connector or shared address is available"));
        }
        Ok(())
    }

    async fn gc(&self, req: &Request) -> Result<(), CniError> {
        if req.network.is_empty() {
            return Err(CniError::new(
                Code::InvalidConfig,
                "network name is required",
            ));
        }
        let attachments = req.valid_attachments.as_ref().ok_or_else(|| {
            CniError::new(Code::InvalidConfig, "GC requires cni.dev/valid-attachments")
        })?;
        let valid: BTreeSet<_> = attachments
            .iter()
            .map(|v| (v.container_id.clone(), v.ifname.clone()))
            .collect();
        let records = self
            .inner
            .store
            .attachments()
            .map_err(|e| internal("read the journal", e))?;
        let mut first_err = None;
        for r in records {
            if r.network != req.network
                || valid.contains(&(r.container_id.clone(), r.ifname.clone()))
            {
                continue;
            }
            info!(key = %r.key, container = %r.container_id, "collecting a stale attachment");
            let _guard = self.inner.lock_attachment(&r.key).await;
            if let Err(e) = delete_locked(&self.inner, &r.key, None).await {
                warn!(key = %r.key, error = %e, "collecting failed");
                first_err.get_or_insert(e);
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    /// Deletes committed attachments whose sandbox namespace is gone: its
    /// path no longer exists, or now holds another namespace. A runtime that
    /// deleted a pod without DEL, and has no CNI GC, would otherwise leak the
    /// attachment's connector or shared-tunnel membership. A later DEL finds
    /// no record and succeeds. A namespace that can't be checked, for any
    /// other reason, is left alone.
    ///
    /// It also retries every record left in `Adding` or `Deleting`: an ADD
    /// whose reversal failed, or a DEL, GC or reap whose teardown failed, for
    /// example on a lease release error. Each pass retries until the
    /// teardown finishes. This is safe because every operation holds the
    /// attachment lock from the moment it writes `Adding` or `Deleting` until
    /// it commits or removes the record. A record in either phase whose lock
    /// is free is therefore abandoned, and tearing it down is what a retried
    /// DEL would do. A record whose lock is held belongs to an operation in
    /// progress and is skipped without waiting, so a slow ADD can't stall the
    /// pass or startup recovery. The next pass looks at it again.
    pub async fn reap(&self) {
        reap(&self.inner).await;
    }

    /// Every attachment and tunnel, with the SDK's live state, and never a
    /// credential. A journal that can't be read is an error, never an empty
    /// inventory.
    pub fn inspect(&self) -> Result<Value, CniError> {
        let inner = &self.inner;
        let attachments = inner
            .store
            .attachments()
            .map_err(|e| internal("read the attachment journal", e))?;
        let tunnels = inner
            .store
            .tunnels()
            .map_err(|e| internal("read the tunnel journal", e))?;
        let live = inner.live();
        let attachments: Vec<Value> = attachments
            .into_iter()
            .map(|r| {
                let run = live.attachments.get(&r.key);
                let sdk = run.map(|x| x.sdk.client().state().to_string());
                let stats = run.map(|x| {
                    let s = x.sdk.client().stats();
                    json!({"packetsOut": s.packets_out, "packetsIn": s.packets_in, "dropped": s.dropped, "reconnects": s.reconnects})
                });
                json!({
                    "key": r.key,
                    "network": r.network,
                    "containerID": r.container_id,
                    "ifname": r.ifname,
                    "phase": r.phase,
                    "profile": r.profile.name,
                    "revision": r.revision,
                    "mode": r.mode,
                    "connector": r.connector,
                    "tunnel": r.tunnel,
                    "address": r.address,
                    "routes": r.routes,
                    "sdkState": sdk,
                    "stats": stats,
                    "health": r.health,
                })
            })
            .collect();
        let tunnels: Vec<Value> = tunnels
            .into_iter()
            .map(|t| {
                let run = live.tunnels.get(&t.key);
                json!({
                    "key": t.key,
                    "phase": t.phase,
                    "profile": t.profile.name,
                    "revision": t.revision,
                    "connector": t.connector,
                    "prefix": t.prefix,
                    "clientAddress": t.client_address,
                    "routes": t.routes,
                    "members": t.members,
                    "withdrawn": t.withdrawn,
                    "needsRecreate": t.needs_recreate,
                    "sdkState": run.map(|x| x.sdk.client().state().to_string()),
                    "stats": run.map(|x| {
                        let s = x.sdk.client().stats();
                        json!({"packetsOut": s.packets_out, "packetsIn": s.packets_in, "dropped": s.dropped, "reconnects": s.reconnects})
                    }),
                })
            })
            .collect();
        Ok(json!({"node": inner.cfg.node, "attachments": attachments, "tunnels": tunnels}))
    }
}

/// Deletes the attachment `key`, holding its lock. A missing record is a
/// finished delete.
async fn delete_locked(inner: &Arc<Inner>, key: &str, fd: Option<OwnedFd>) -> Result<(), CniError> {
    let Some(mut rec) = inner
        .store
        .attachment(key)
        .map_err(|e| internal("read the journal", e))?
    else {
        return Ok(());
    };
    rec.phase = Phase::Deleting;
    inner.put(&rec)?;
    let ns = fd.and_then(|fd| Netns::from_fd(fd).ok());
    teardown(inner, &mut rec, ns.as_ref()).await?;
    inner
        .store
        .remove_attachment(key)
        .map_err(|e| internal("write the journal", e))?;
    info!(key, "attachment deleted");
    Ok(())
}

pub(crate) async fn reap(inner: &Arc<Inner>) {
    let records = match inner.store.attachments() {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, "cannot read the journal; nothing reaped");
            return;
        }
    };
    let sandbox_gone =
        |r: &AttachmentRecord| matches!(netns::reopen(&r.netns_path, r.netns_id), Ok(None));
    for r in records {
        if r.phase == Phase::Committed && !sandbox_gone(&r) {
            continue;
        }
        let _guard = if r.phase == Phase::Committed {
            inner.lock_attachment(&r.key).await
        } else if let Some(guard) = inner.try_lock_attachment(&r.key) {
            guard
        } else {
            info!(key = %r.key, phase = ?r.phase, "attachment is busy; retrying on the next pass");
            continue;
        };
        // Recheck under the lock: a DEL or a replacing ADD may have run. A
        // record that is not committed once the lock is free belongs to a
        // DEL, GC, reap or failed ADD whose teardown stopped on an error,
        // and is finished here.
        match inner.store.attachment(&r.key) {
            Ok(Some(cur))
                if cur.netns_id == r.netns_id
                    && (cur.phase != Phase::Committed || sandbox_gone(&cur)) =>
            {
                if cur.phase == Phase::Committed {
                    info!(key = %r.key, container = %r.container_id, "sandbox is gone; deleting its attachment");
                } else {
                    info!(key = %r.key, container = %r.container_id, phase = ?cur.phase, "retrying an unfinished teardown");
                }
            }
            _ => continue,
        }
        if let Err(e) = delete_locked(inner, &r.key, None).await {
            warn!(key = %r.key, error = %e, "reaping failed; will retry");
        }
    }
}

/// The sandbox namespace of `rec`: `given` when it is the recorded
/// namespace, otherwise the recorded path, verified. `Ok(None)` only when
/// the namespace is confirmed gone; an error means it could not be checked.
pub(crate) fn sandbox(rec: &AttachmentRecord, given: Option<&Netns>) -> io::Result<Option<Netns>> {
    if let Some(ns) = given
        && ns.id().ok() == Some(rec.netns_id)
        && let Ok(ns) = ns.try_clone()
    {
        return Ok(Some(ns));
    }
    netns::reopen(&rec.netns_path, rec.netns_id)
}

/// Whether `rec` still records an interface inside its sandbox.
fn owns_sandbox_links(rec: &AttachmentRecord) -> bool {
    rec.resources.iter().any(|r| {
        matches!(
            r,
            Resource::PodTun { .. }
                | Resource::Veth { .. }
                | Resource::PendingTun { .. }
                | Resource::PendingVeth { .. }
        )
    })
}

/// Removes everything `rec` owns, in reverse order of creation: SDK client
/// or tunnel membership, kernel resources, then the connector lease. Each
/// step updates the record, so an interrupted teardown resumes where it
/// stopped.
///
/// A sandbox that can't be checked is not taken as gone while the record
/// still owns an interface in it: the teardown fails and leaves the record,
/// with its lease, for a retry.
pub(crate) async fn teardown(
    inner: &Arc<Inner>,
    rec: &mut AttachmentRecord,
    given: Option<&Netns>,
) -> Result<(), CniError> {
    let ns = match sandbox(rec, given) {
        Ok(ns) => ns,
        Err(e) if owns_sandbox_links(rec) => return Err(internal("reopen the sandbox", e)),
        Err(e) => {
            warn!(key = %rec.key, error = %e, "cannot reopen the sandbox; nothing in it remains to remove");
            None
        }
    };
    match rec.mode {
        Mode::Attachment => dedicated::teardown(inner, rec, ns.as_ref()).await,
        Mode::Node => shared::teardown(inner, rec, ns.as_ref()).await,
    }
}

/// The identity a test can compare with a namespace.
pub fn ns_identity(path: &str) -> io::Result<NsId> {
    Netns::open(path)?.id()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn config(path: &std::path::Path) -> DaemonConfig {
        DaemonConfig {
            state_dir: path.join("state"),
            profile_dir: path.join("profiles"),
            socket: path.join("run/connect-cnid.sock"),
            node: "test".into(),
            reconcile_interval: Duration::from_secs(30),
            endpoint_override: None,
        }
    }

    fn daemon(path: &std::path::Path) -> Daemon {
        Daemon::new(config(path)).unwrap()
    }

    /// Set to a directory, makes [`lock_holder`] own `<dir>/state` and wait
    /// to be killed.
    const LOCK_HOLDER_ENV: &str = "CONNECT_CNI_TEST_LOCK_HOLDER";
    const LOCK_HELD: &str = "connect-cni-test-lock-held";

    /// Not a test on its own: the child process of
    /// [`a_crashed_owner_releases_the_state_directory`].
    #[test]
    fn lock_holder() {
        let Some(dir) = std::env::var_os(LOCK_HOLDER_ENV) else {
            return;
        };
        let _daemon = daemon(std::path::Path::new(&dir));
        println!("{LOCK_HELD}");
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }

    #[tokio::test]
    async fn a_second_daemon_fails_before_recovery_or_binding_and_the_owner_keeps_serving() {
        let dir = tempfile::tempdir().unwrap();
        let first = daemon(dir.path());
        let listener = first.bind().unwrap();
        let socket = first.inner.cfg.socket.clone();
        let inode = |p: &std::path::Path| {
            std::os::unix::fs::MetadataExt::ino(&std::fs::symlink_metadata(p).unwrap())
        };
        let before = inode(&socket);

        // Same state directory and socket: refused before a Daemon exists, so
        // it can neither recover the journal nor replace the socket.
        let err = Daemon::new(config(dir.path())).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert!(err.to_string().contains("state directory"), "{err}");
        // Same state directory, another socket: refused too.
        let mut other = config(dir.path());
        other.socket = dir.path().join("run/other.sock");
        assert_eq!(
            Daemon::new(other).err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(!dir.path().join("run/other.sock").exists());

        // The owner's socket is untouched and still accepts connections.
        assert_eq!(inode(&socket), before);
        let _client = UnixStream::connect(&socket).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();

        // Once the owner is gone, a replacement takes over.
        drop(listener);
        drop(first);
        let replacement = daemon(dir.path());
        replacement.recover().await.unwrap();
        drop(replacement.bind().unwrap());
    }

    /// Kills and reaps the child, so a failed assertion leaves no lock
    /// holder behind.
    struct KillOnDrop(std::process::Child);

    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn a_crashed_owner_releases_the_state_directory() {
        use std::io::BufRead;

        let dir = tempfile::tempdir().unwrap();
        let mut child = KillOnDrop(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "daemon::tests::lock_holder",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(LOCK_HOLDER_ENV, dir.path())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        );
        let mut lines = std::io::BufReader::new(child.0.stdout.take().unwrap()).lines();
        assert!(
            lines.any(|l| l.is_ok_and(|l| l.contains(LOCK_HELD))),
            "the lock holder exited without taking the lock"
        );

        // Another process owns the directory.
        assert_eq!(
            Daemon::new(config(dir.path())).err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );

        // SIGKILL runs no cleanup; the kernel still drops the lock.
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        daemon(dir.path());
    }

    #[tokio::test]
    async fn binding_preserves_the_existing_parent_and_non_socket_files() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon(dir.path());
        let socket = &daemon.inner.cfg.socket;
        let parent = socket.parent().unwrap();
        std::fs::create_dir(parent).unwrap();
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(socket, "existing file").unwrap();
        assert_eq!(
            daemon.bind().unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read_to_string(socket).unwrap(), "existing file");

        std::fs::remove_file(socket).unwrap();
        let listener = daemon.bind().unwrap();
        assert_eq!(
            std::fs::metadata(parent).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            std::fs::metadata(socket).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(listener);
    }

    #[tokio::test]
    async fn recovery_preserves_leases_when_either_inventory_is_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon(dir.path());
        let store = &daemon.inner.store;
        let pool = store.leases_dir().join("test");
        std::fs::create_dir(&pool).unwrap();
        let lease = pool.join("connector");
        std::fs::write(&lease, "incomplete lease").unwrap();
        let namespace = store.netns_dir().join("test");
        std::fs::write(&namespace, "").unwrap();

        for inventory in ["attachments", "tunnels"] {
            let record = store.root().join(inventory).join("invalid.json");
            std::fs::write(&record, "{").unwrap();
            assert_eq!(
                daemon.recover().await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert!(lease.is_file());
            assert!(namespace.is_file());
            std::fs::remove_file(record).unwrap();
        }
    }

    fn inspect_request() -> Request {
        Request {
            op: Op::Inspect,
            cni_version: cni::CNI_VERSION.into(),
            network: String::new(),
            profile: None,
            container_id: String::new(),
            ifname: String::new(),
            netns: String::new(),
            args: Default::default(),
            prev_result: None,
            valid_attachments: None,
            timeout_ms: 0,
        }
    }

    #[tokio::test]
    async fn inspect_reports_an_empty_inventory() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon(dir.path());
        match daemon.handle(inspect_request(), None).await {
            Response::Ok {
                output: Some(output),
            } => {
                assert_eq!(output["attachments"], json!([]));
                assert_eq!(output["tunnels"], json!([]));
            }
            response => panic!("expected an empty inventory, got {response:?}"),
        }
    }

    #[tokio::test]
    async fn inspect_reports_an_unreadable_inventory() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon(dir.path());
        let store = &daemon.inner.store;
        for (inventory, what) in [
            ("attachments", "read the attachment journal"),
            ("tunnels", "read the tunnel journal"),
        ] {
            let record = store.root().join(inventory).join("invalid.json");
            std::fs::write(&record, "{").unwrap();
            match daemon.handle(inspect_request(), None).await {
                Response::Error { error } => {
                    assert_eq!(error.code, Code::Internal);
                    assert_eq!(error.msg, what);
                }
                response => panic!("expected an inventory error, got {response:?}"),
            }
            std::fs::remove_file(record).unwrap();
        }
    }

    const NETWORK: &str = "test";
    const CONTAINER: &str = "ctr";
    const IFNAME: &str = "net1";
    const CONNECTOR: &str = "c0";

    fn key() -> String {
        attachment_key(NETWORK, CONTAINER, IFNAME)
    }

    /// A committed attachment in `mode` whose sandbox was at `netns_path`.
    fn committed(mode: Mode, netns_path: &str, resources: Vec<Resource>) -> AttachmentRecord {
        let profile = crate::profile::tests::example("ded", mode);
        AttachmentRecord {
            key: key(),
            network: NETWORK.into(),
            container_id: CONTAINER.into(),
            ifname: IFNAME.into(),
            phase: Phase::Committed,
            netns_path: netns_path.into(),
            netns_id: NsId {
                dev: 1,
                ino: 2,
                cookie: 3,
            },
            revision: profile.revision(),
            mode,
            profile,
            connector: None,
            tunnel: None,
            address: None,
            routes: vec![],
            resources,
            result: None,
            health: Health::default(),
            created: now(),
        }
    }

    fn lease_path(daemon: &Daemon) -> PathBuf {
        daemon.inner.store.leases_dir().join("ded").join(CONNECTOR)
    }

    fn write_lease(daemon: &Daemon) {
        let path = lease_path(daemon);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let lease = crate::pool::Lease {
            profile: "ded".into(),
            connector: CONNECTOR.into(),
            owner: dedicated::owner(&key()),
            node: "test".into(),
            acquired: 0,
        };
        std::fs::write(&path, serde_json::to_vec(&lease).unwrap()).unwrap();
    }

    async fn del(daemon: &Daemon) -> Response {
        let req = Request {
            op: Op::Cni(Command::Del),
            cni_version: cni::CNI_VERSION.into(),
            network: NETWORK.into(),
            profile: Some("ded".into()),
            container_id: CONTAINER.into(),
            ifname: IFNAME.into(),
            netns: String::new(),
            args: Default::default(),
            prev_result: None,
            valid_attachments: None,
            timeout_ms: 0,
        };
        daemon.handle(req, None).await
    }

    fn assert_internal_error(response: Response) {
        match response {
            Response::Error { error } => assert_eq!(error.code, Code::Internal),
            response => panic!("expected the teardown to fail, got {response:?}"),
        }
    }

    fn assert_ok(response: Response) {
        assert!(
            matches!(response, Response::Ok { output: None }),
            "expected success, got {response:?}"
        );
    }

    fn record(daemon: &Daemon) -> Option<AttachmentRecord> {
        daemon.inner.store.attachment(&key()).unwrap()
    }

    #[tokio::test]
    async fn the_reaper_retries_a_delete_after_a_lease_release_error() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon(dir.path());
        // The sandbox is gone: an empty path is confirmed absence.
        let mut rec = committed(Mode::Attachment, "", vec![]);
        rec.connector = Some(CONNECTOR.into());
        daemon.inner.put(&rec).unwrap();
        // A lease that can't be read makes the release fail.
        let lease = lease_path(&daemon);
        std::fs::create_dir_all(&lease).unwrap();

        assert_internal_error(del(&daemon).await);
        let rec = record(&daemon).expect("the failed DEL keeps the record");
        assert_eq!(rec.phase, Phase::Deleting);
        assert_eq!(rec.connector.as_deref(), Some(CONNECTOR));

        daemon.reap().await;
        assert!(
            record(&daemon).is_some(),
            "the error persists, so does the record"
        );

        // The release succeeds once the error clears.
        std::fs::remove_dir(&lease).unwrap();
        write_lease(&daemon);
        daemon.reap().await;
        assert!(record(&daemon).is_none(), "the reaper finished the delete");
        assert!(!lease.exists(), "the reaper released the lease");

        assert_ok(del(&daemon).await);
        assert_ok(del(&daemon).await);
    }

    #[tokio::test]
    async fn the_reaper_reverses_an_add_whose_reversal_failed() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon(dir.path());
        let mut rec = committed(
            Mode::Attachment,
            "",
            vec![Resource::PodTun {
                ifname: IFNAME.into(),
            }],
        );
        rec.phase = Phase::Adding;
        rec.connector = Some(CONNECTOR.into());
        daemon.inner.put(&rec).unwrap();
        write_lease(&daemon);

        daemon.reap().await;
        assert!(record(&daemon).is_none(), "the reaper reversed the ADD");
        assert!(
            !lease_path(&daemon).exists(),
            "the reaper released the lease"
        );
        assert_ok(del(&daemon).await);
    }

    #[tokio::test]
    async fn the_reaper_skips_an_unfinished_attachment_while_it_is_busy() {
        for phase in [Phase::Adding, Phase::Deleting] {
            let dir = tempfile::tempdir().unwrap();
            let daemon = daemon(dir.path());
            let mut rec = committed(Mode::Attachment, "", vec![]);
            rec.phase = phase;
            rec.connector = Some(CONNECTOR.into());
            daemon.inner.put(&rec).unwrap();
            write_lease(&daemon);

            // An operation in progress holds the lock; the pass must not
            // wait for it.
            let busy = daemon.inner.lock_attachment(&key()).await;
            tokio::time::timeout(Duration::from_secs(5), daemon.reap())
                .await
                .expect("the reaper does not wait for a busy attachment");
            let kept = record(&daemon).expect("a busy record is left alone");
            assert_eq!(kept.phase, phase);
            assert!(lease_path(&daemon).is_file(), "the lease is kept");

            drop(busy);
            daemon.reap().await;
            assert!(record(&daemon).is_none(), "the next pass finishes it");
            assert!(!lease_path(&daemon).exists());
        }
    }

    #[tokio::test]
    async fn an_unreadable_sandbox_keeps_its_attachment_until_it_can_be_checked() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon(dir.path());
        // A path under a regular file fails with ENOTDIR: neither present
        // nor confirmed gone.
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, "").unwrap();
        let path = blocker.join("ns");
        let resources = vec![Resource::PodTun {
            ifname: IFNAME.into(),
        }];
        let mut rec = committed(Mode::Attachment, path.to_str().unwrap(), resources.clone());
        rec.connector = Some(CONNECTOR.into());
        daemon.inner.put(&rec).unwrap();
        write_lease(&daemon);

        assert_internal_error(del(&daemon).await);
        let rec = record(&daemon).expect("the failed DEL keeps the record");
        assert_eq!(rec.phase, Phase::Deleting);
        assert_eq!(rec.resources, resources, "the TUN is still recorded");
        assert_eq!(rec.connector.as_deref(), Some(CONNECTOR));
        assert!(lease_path(&daemon).is_file(), "the lease is kept");

        daemon.reap().await;
        assert_eq!(record(&daemon).unwrap().resources, resources);
        assert!(lease_path(&daemon).is_file());

        // The path is now confirmed gone, and the TUN went with it.
        std::fs::remove_file(&blocker).unwrap();
        daemon.reap().await;
        assert!(record(&daemon).is_none(), "the reaper finished the delete");
        assert!(
            !lease_path(&daemon).exists(),
            "the reaper released the lease"
        );

        assert_ok(del(&daemon).await);
        assert_ok(del(&daemon).await);
    }

    #[tokio::test]
    async fn an_unreadable_sandbox_keeps_an_interrupted_add_with_a_pending_interface() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon(dir.path());
        let blocker = dir.path().join("blocker");
        let path = blocker.join("ns");
        for (mode, pending) in [
            (
                Mode::Attachment,
                Resource::PendingTun {
                    staging: crate::journal::staging_ifname(&key()),
                    ifname: IFNAME.into(),
                    index: Some(7),
                },
            ),
            (
                Mode::Node,
                Resource::PendingVeth {
                    ifname: IFNAME.into(),
                    peer: crate::journal::peer_ifname(&key()),
                },
            ),
        ] {
            std::fs::write(&blocker, "").unwrap();
            let mut rec = committed(mode, path.to_str().unwrap(), vec![pending.clone()]);
            rec.phase = Phase::Adding;
            daemon.inner.put(&rec).unwrap();

            // The interface ADD may have created can't be checked, so the
            // record that names it stays.
            daemon.reap().await;
            let kept = record(&daemon).expect("the interrupted ADD is kept");
            assert_eq!(kept.resources, vec![pending], "{mode:?}");

            std::fs::remove_file(&blocker).unwrap();
            daemon.reap().await;
            assert!(
                record(&daemon).is_none(),
                "{mode:?}: the reaper finished it"
            );
        }
    }

    #[tokio::test]
    async fn an_unreadable_routing_namespace_keeps_the_membership_for_retry() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon(dir.path());
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, "").unwrap();
        let profile = crate::profile::tests::example("ded", Mode::Node);
        let other = attachment_key(NETWORK, "other", IFNAME);
        let tunnel = crate::journal::TunnelRecord {
            key: "tunnel".into(),
            phase: crate::journal::TunnelPhase::Active,
            revision: profile.revision(),
            profile,
            connector: None,
            netns_path: blocker.join("rns").to_str().unwrap().into(),
            tun: "tun0".into(),
            prefix: None,
            client_address: None,
            routes: vec![],
            members: [
                (key(), "2001:db8::1".parse().unwrap()),
                (other.clone(), "2001:db8::2".parse().unwrap()),
            ]
            .into(),
            withdrawn: Default::default(),
            needs_recreate: None,
        };
        daemon.inner.store.put_tunnel(&tunnel).unwrap();
        let resources = vec![Resource::Veth {
            ifname: IFNAME.into(),
            peer: "peer0".into(),
        }];
        // The sandbox is gone; only the routing namespace can't be checked.
        let mut rec = committed(Mode::Node, "", resources.clone());
        rec.tunnel = Some(tunnel.key.clone());
        daemon.inner.put(&rec).unwrap();

        assert_internal_error(del(&daemon).await);
        let rec = record(&daemon).expect("the failed DEL keeps the record");
        assert_eq!(rec.phase, Phase::Deleting);
        assert_eq!(rec.resources, resources, "the veth is still recorded");
        let t = daemon.inner.store.tunnel(&tunnel.key).unwrap().unwrap();
        assert!(t.members.contains_key(&key()), "the membership is kept");

        daemon.reap().await;
        assert_eq!(record(&daemon).unwrap().resources, resources);

        std::fs::remove_file(&blocker).unwrap();
        daemon.reap().await;
        assert!(record(&daemon).is_none(), "the reaper finished the delete");
        let t = daemon.inner.store.tunnel(&tunnel.key).unwrap().unwrap();
        assert!(!t.members.contains_key(&key()));
        assert!(t.members.contains_key(&other));

        assert_ok(del(&daemon).await);
    }

    #[tokio::test]
    async fn add_refuses_a_namespace_invisible_to_the_daemon() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon(dir.path());
        let fd = std::fs::File::open("/proc/thread-self/ns/net").unwrap();
        let req = Request {
            op: Op::Cni(Command::Add),
            cni_version: cni::CNI_VERSION.into(),
            network: "test".into(),
            profile: Some("test".into()),
            container_id: "test".into(),
            ifname: "net1".into(),
            netns: dir.path().join("hidden").to_string_lossy().into_owned(),
            args: Default::default(),
            prev_result: None,
            valid_attachments: None,
            timeout_ms: 0,
        };
        match daemon.handle(req, Some(fd.into())).await {
            Response::Error { error } => assert_eq!(error.code, Code::InvalidEnvironment),
            response => panic!("expected an invalid namespace path, got {response:?}"),
        }
        assert!(daemon.inner.store.attachments().unwrap().is_empty());
    }
}
