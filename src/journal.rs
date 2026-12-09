// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The daemon's persistent state: attachment and tunnel records, written
//! atomically so a crash leaves either the old or the new record.
//!
//! An attachment record is written before anything is allocated for it
//! (phase `Adding`), updated as each resource is created, and moved to
//! `Committed` with the exact result before ADD is acknowledged. DEL moves it
//! to `Deleting` and removes it once every resource is gone.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ipnet::Ipv6Net;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cni::CniResult;
use crate::netns::NsId;
use crate::profile::{Mode, Profile, hex};

/// Where an attachment is in its lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    /// ADD started; resources may be partly created.
    Adding,
    /// ADD finished and its result was returned, or is ready to return.
    Committed,
    /// DEL started.
    Deleting,
}

/// A kernel resource an attachment owns, so recovery and DEL remove exactly
/// what was created.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Resource {
    /// A persistent TUN in the pod namespace (attachment mode).
    PodTun {
        /// Its name.
        ifname: String,
    },
    /// A TUN that ADD is creating in the pod namespace (attachment mode),
    /// recorded before it exists. It is created as `staging`, a name only
    /// this attachment uses, its `index` is recorded, and only then is it
    /// renamed to `ifname`. Removal takes the link named `staging` or the
    /// link at `index`, never an interface ADD did not create.
    PendingTun {
        /// The name it is created under: [`staging_ifname`].
        staging: String,
        /// The name it is renamed to.
        ifname: String,
        /// Its index once created.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        index: Option<u32>,
    },
    /// A veth pair that ADD is creating (node mode), recorded before it
    /// exists. Removal goes through `peer`, a name only this attachment
    /// uses, in the pod or routing namespace; removing it removes both
    /// ends. A pod interface named `ifname` is never removed directly.
    PendingVeth {
        /// The pod end.
        ifname: String,
        /// The routing-namespace end: [`peer_ifname`].
        peer: String,
    },
    /// A veth pair: `ifname` in the pod namespace, `peer` in the tunnel's
    /// routing namespace (node mode). Removing either end removes both.
    Veth {
        /// The pod end.
        ifname: String,
        /// The routing-namespace end.
        peer: String,
    },
    /// The return route and source rules for the member in the routing
    /// namespace (node mode).
    MemberForwarding {
        /// The member's address.
        address: Ipv6Addr,
        /// The routing-namespace veth end.
        peer: String,
    },
}

/// The attachment's health, as CHECK and diagnostics report it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Health {
    /// Why the committed result can't be honored any more, if so. The
    /// workload must be recreated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub needs_recreate: Option<String>,
    /// The last failure seen, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// One attachment: network name, container ID and interface name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentRecord {
    /// The record's key, from the identity.
    pub key: String,
    /// The CNI network name.
    pub network: String,
    /// The container ID.
    pub container_id: String,
    /// The interface name in the sandbox.
    pub ifname: String,
    /// The lifecycle phase.
    pub phase: Phase,
    /// The sandbox namespace path, to reopen after a restart.
    pub netns_path: String,
    /// The sandbox namespace's identity, checked before every change.
    pub netns_id: NsId,
    /// The profile as it was when the attachment was created.
    pub profile: Profile,
    /// That profile's revision.
    pub revision: String,
    /// The profile's mode then.
    pub mode: Mode,
    /// The leased connector (attachment mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connector: Option<String>,
    /// The tunnel it is a member of (node mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<String>,
    /// The workload's address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<Ipv6Addr>,
    /// The routes installed in the sandbox.
    #[serde(default)]
    pub routes: Vec<Ipv6Net>,
    /// The kernel resources it owns.
    #[serde(default)]
    pub resources: Vec<Resource>,
    /// The committed result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<CniResult>,
    /// Health.
    #[serde(default)]
    pub health: Health,
    /// When the record was created, in Unix seconds.
    pub created: u64,
}

/// The lifecycle of a shared tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunnelPhase {
    /// Its first member is starting it.
    Starting,
    /// Up and taking members.
    Active,
    /// Its last member left; it is being torn down.
    Stopping,
}

/// A shared (node-mode) tunnel: one per node, profile and revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelRecord {
    /// Its key: profile name and revision.
    pub key: String,
    /// The phase.
    pub phase: TunnelPhase,
    /// The profile it was started with.
    pub profile: Profile,
    /// That profile's revision.
    pub revision: String,
    /// The leased connector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connector: Option<String>,
    /// The routing namespace's bind-mount path.
    pub netns_path: String,
    /// The TUN's name inside the routing namespace.
    pub tun: String,
    /// The delegated prefix the members' addresses come from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<Ipv6Net>,
    /// The SDK client's own address, never given to a member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_address: Option<Ipv6Addr>,
    /// The routes installed toward the TUN.
    #[serde(default)]
    pub routes: Vec<Ipv6Net>,
    /// Members: attachment key to address.
    #[serde(default)]
    pub members: BTreeMap<String, Ipv6Addr>,
    /// Members whose forwarding was withdrawn after an assignment change,
    /// with why. They must be recreated.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub withdrawn: BTreeMap<String, String>,
    /// Why the tunnel can't honor its members' results, if so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub needs_recreate: Option<String>,
}

/// The key of an attachment.
pub fn attachment_key(network: &str, container_id: &str, ifname: &str) -> String {
    let mut h = Sha256::new();
    for part in [network, container_id, ifname] {
        h.update(part.as_bytes());
        h.update([0]);
    }
    hex(&h.finalize())[..24].to_owned()
}

/// The name an attachment's TUN is created under before it is renamed to
/// the requested interface name. It is derived from the attachment key, so
/// a link with this name in the sandbox belongs to that attachment.
pub fn staging_ifname(key: &str) -> String {
    format!("cs{}", &key[..12])
}

/// The routing-namespace end of a member's veth, derived from the
/// attachment key.
pub fn peer_ifname(key: &str) -> String {
    format!("cc{}", &key[..12])
}

/// The key of a shared tunnel.
pub fn tunnel_key(profile: &str, revision: &str) -> String {
    format!("{profile}.{revision}")
}

/// Unix seconds now.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The state directory.
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

impl Store {
    /// Opens (and creates) the state directory, readable by root only.
    pub fn open(root: impl Into<PathBuf>) -> io::Result<Store> {
        let root = root.into();
        for sub in ["attachments", "tunnels", "leases", "netns"] {
            fs::create_dir_all(root.join(sub))?;
        }
        set_mode(&root, 0o700)?;
        Ok(Store { root })
    }

    /// The root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Where leases live.
    pub fn leases_dir(&self) -> PathBuf {
        self.root.join("leases")
    }

    /// Where routing-namespace bind mounts live.
    pub fn netns_dir(&self) -> PathBuf {
        self.root.join("netns")
    }

    fn attachment_path(&self, key: &str) -> PathBuf {
        self.root.join("attachments").join(format!("{key}.json"))
    }

    fn tunnel_path(&self, key: &str) -> PathBuf {
        self.root.join("tunnels").join(format!("{key}.json"))
    }

    /// Reads an attachment.
    pub fn attachment(&self, key: &str) -> io::Result<Option<AttachmentRecord>> {
        read_json(&self.attachment_path(key))
    }

    /// Writes an attachment.
    pub fn put_attachment(&self, r: &AttachmentRecord) -> io::Result<()> {
        write_json(&self.attachment_path(&r.key), r)
    }

    /// Removes an attachment.
    pub fn remove_attachment(&self, key: &str) -> io::Result<()> {
        remove(&self.attachment_path(key))
    }

    /// Every attachment.
    pub fn attachments(&self) -> io::Result<Vec<AttachmentRecord>> {
        list(&self.root.join("attachments"))
    }

    /// Reads a tunnel.
    pub fn tunnel(&self, key: &str) -> io::Result<Option<TunnelRecord>> {
        read_json(&self.tunnel_path(key))
    }

    /// Writes a tunnel.
    pub fn put_tunnel(&self, r: &TunnelRecord) -> io::Result<()> {
        write_json(&self.tunnel_path(&r.key), r)
    }

    /// Removes a tunnel.
    pub fn remove_tunnel(&self, key: &str) -> io::Result<()> {
        remove(&self.tunnel_path(key))
    }

    /// Every tunnel.
    pub fn tunnels(&self) -> io::Result<Vec<TunnelRecord>> {
        list(&self.root.join("tunnels"))
    }

    /// Whether new records can be written: STATUS's check.
    pub fn writable(&self) -> io::Result<()> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let probe = self.root.join(format!(
            ".probe-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        write_bytes(&probe, b"ok")?;
        fs::remove_file(probe)
    }
}

fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

fn read_json<T: DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    match fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).map(Some).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {e}", path.display()),
            )
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn write_json<T: Serialize>(path: &Path, v: &T) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(v).map_err(io::Error::other)?;
    write_bytes(path, &bytes)
}

/// Writes `bytes` to `path` atomically: a temporary file, fsync, rename,
/// and an fsync of the directory.
pub fn write_bytes(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(
        ".{}.tmp",
        path.file_name()
            .map(|n| n.to_string_lossy())
            .unwrap_or_default()
    ));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    File::open(dir)?.sync_all()
}

fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    }
    if let Some(dir) = path.parent() {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

fn list<T: DeserializeOwned>(dir: &Path) -> io::Result<Vec<T>> {
    let entries = fs::read_dir(dir)?.collect::<io::Result<Vec<_>>>()?;
    let mut paths: Vec<_> = entries
        .into_iter()
        .map(|e| e.path())
        .filter(|p| {
            p.extension().is_some_and(|e| e == "json")
                && !p
                    .file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with('.'))
        })
        .collect();
    paths.sort();
    let mut out = Vec::new();
    for p in paths {
        if let Some(v) = read_json(&p)? {
            out.push(v);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::tests::example;

    fn record(store_key: &str) -> AttachmentRecord {
        AttachmentRecord {
            key: store_key.into(),
            network: "n".into(),
            container_id: "c".into(),
            ifname: "net1".into(),
            phase: Phase::Adding,
            netns_path: "/var/run/netns/x".into(),
            netns_id: NsId {
                dev: 4,
                ino: 4026532000,
                cookie: 1,
            },
            profile: example("p", Mode::Attachment),
            revision: "r".into(),
            mode: Mode::Attachment,
            connector: None,
            tunnel: None,
            address: None,
            routes: vec![],
            resources: vec![Resource::PodTun {
                ifname: "net1".into(),
            }],
            result: None,
            health: Health::default(),
            created: now(),
        }
    }

    #[test]
    fn keys_separate_their_parts() {
        assert_ne!(
            attachment_key("ab", "c", "d"),
            attachment_key("a", "bc", "d")
        );
        assert_eq!(attachment_key("a", "b", "c").len(), 24);
    }

    #[test]
    fn records_round_trip_and_list() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("state")).unwrap();
        let r = record("k1");
        store.put_attachment(&r).unwrap();
        assert_eq!(store.attachment("k1").unwrap(), Some(r.clone()));
        let mut r2 = record("k2");
        r2.phase = Phase::Committed;
        store.put_attachment(&r2).unwrap();
        assert_eq!(store.attachments().unwrap().len(), 2);
        store.remove_attachment("k1").unwrap();
        store.remove_attachment("k1").unwrap();
        assert_eq!(store.attachment("k1").unwrap(), None);
        store.writable().unwrap();
    }

    #[test]
    fn a_torn_temporary_file_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        fs::write(dir.path().join("attachments/.k.json.tmp"), "{").unwrap();
        assert!(store.attachments().unwrap().is_empty());
    }
}
