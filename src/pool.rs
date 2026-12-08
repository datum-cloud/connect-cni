// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Connector supply: a node-exclusive pool of pre-provisioned connectors.
//!
//! Each file `<connector>.json` in a profile's pool directory is one
//! connector's grant: `{"credential": "...", "vpc": "ns/name"}`, the format
//! the SDK's `GrantSource` reads. Replacing a file's content rotates that
//! connector's credential: the SDK reads it again on every connection
//! attempt.
//!
//! A lease is a file created with `O_EXCL` under the state directory, so two
//! owners can never hold one connector, even across a daemon restart. An
//! optional `.node` file in the pool fences it to one node: a daemon on any
//! other node refuses to lease from it. The daemon never reads a grant's
//! credential itself; it only checks that the grant names the profile's VPC.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::cni::{CniError, Code};
use crate::profile::Profile;

/// Who holds a lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Lease {
    /// The profile.
    pub profile: String,
    /// The connector.
    pub connector: String,
    /// The owner: `attachment:<key>` or `tunnel:<key>`.
    pub owner: String,
    /// The node.
    pub node: String,
    /// When it was taken, in Unix seconds.
    pub acquired: u64,
}

#[derive(Deserialize)]
struct GrantVpc {
    #[serde(default)]
    vpc: Option<String>,
}

/// A profile's pool on this node.
#[derive(Debug, Clone)]
pub struct Pool {
    profile: String,
    vpc: String,
    dir: PathBuf,
    leases: PathBuf,
    node: String,
}

impl Pool {
    /// The pool for `profile` on `node`, with leases under `leases_root`.
    pub fn new(profile: &Profile, node: &str, leases_root: &Path) -> Pool {
        Pool {
            profile: profile.name.clone(),
            vpc: profile.vpc.clone(),
            dir: profile.pool_dir(node),
            leases: leases_root.join(&profile.name),
            node: node.to_owned(),
        }
    }

    /// The grant file of `connector`.
    pub fn grant_path(&self, connector: &str) -> PathBuf {
        self.dir.join(format!("{connector}.json"))
    }

    fn lease_path(&self, connector: &str) -> PathBuf {
        self.leases.join(connector)
    }

    fn check_fence(&self) -> Result<(), CniError> {
        match fs::read_to_string(self.dir.join(".node")) {
            Ok(n) if n.trim() == self.node => Ok(()),
            Ok(n) => Err(CniError::new(
                Code::InvalidConfig,
                format!(
                    "connector pool for profile {:?} is fenced to node {:?}, not {:?}",
                    self.profile,
                    n.trim(),
                    self.node
                ),
            )),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_err("read the pool fence", e)),
        }
    }

    /// The connectors in the pool, sorted.
    pub fn connectors(&self) -> Result<Vec<String>, CniError> {
        let entries = fs::read_dir(&self.dir).map_err(|e| {
            CniError::new(
                Code::InvalidConfig,
                format!(
                    "connector pool for profile {:?} is unreadable",
                    self.profile
                ),
            )
            .with_details(e)
        })?;
        let mut out: Vec<String> = entries
            .filter_map(Result::ok)
            .filter_map(|e| {
                let p = e.path();
                if p.extension()? != "json" {
                    return None;
                }
                let stem = p.file_stem()?.to_string_lossy().into_owned();
                valid_connector(&stem).then_some(stem)
            })
            .collect();
        out.sort();
        Ok(out)
    }

    /// Checks for an eligible unleased grant without reserving it.
    pub(crate) fn has_capacity(&self) -> Result<bool, CniError> {
        self.check_fence()?;
        for connector in self.connectors()? {
            match fs::symlink_metadata(self.lease_path(&connector)) {
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(io_err("check the lease", e)),
            }
            if self.grant_matches_vpc(&connector)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Leases a free connector to `owner`. Fails with [`Code::Exhausted`]
    /// when every connector is leased.
    pub fn acquire(&self, owner: &str) -> Result<String, CniError> {
        self.check_fence()?;
        fs::create_dir_all(&self.leases).map_err(|e| io_err("create the lease directory", e))?;
        let connectors = self.connectors()?;
        for c in &connectors {
            if !self.grant_matches_vpc(c)? {
                continue;
            }
            match self.try_lease(c, owner) {
                Ok(true) => return Ok(c.clone()),
                Ok(false) => continue,
                Err(e) => return Err(io_err("write a lease", e)),
            }
        }
        Err(CniError::new(
            Code::Exhausted,
            format!(
                "no free connector for profile {:?} on node {:?}",
                self.profile, self.node
            ),
        )
        .with_details(match connectors.len() {
            0 => format!("the pool {} holds no connector grants", self.dir.display()),
            n => format!("{n} connectors, all leased"),
        }))
    }

    fn grant_matches_vpc(&self, connector: &str) -> Result<bool, CniError> {
        let path = self.grant_path(connector);
        warn_if_exposed(&self.profile, connector, &path);
        let text = fs::read_to_string(&path).map_err(|e| io_err("read a grant", e))?;
        if !text.trim_start().starts_with('{') {
            // A bare credential names no VPC.
            return Ok(true);
        }
        // Only the VPC is decoded; the credential is never kept.
        match serde_json::from_str::<GrantVpc>(&text) {
            Ok(GrantVpc { vpc: Some(v) }) if !v.is_empty() && v != self.vpc => {
                tracing::warn!(
                    profile = %self.profile,
                    connector,
                    "skipping a connector whose grant names another VPC"
                );
                Ok(false)
            }
            Ok(_) => Ok(true),
            Err(_) => {
                tracing::warn!(profile = %self.profile, connector, "skipping a malformed grant");
                Ok(false)
            }
        }
    }

    fn try_lease(&self, connector: &str, owner: &str) -> io::Result<bool> {
        let lease = Lease {
            profile: self.profile.clone(),
            connector: connector.to_owned(),
            owner: owner.to_owned(),
            node: self.node.clone(),
            acquired: crate::journal::now(),
        };
        let mut f = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.lease_path(connector))
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Ok(false),
            Err(e) => return Err(e),
        };
        f.write_all(&serde_json::to_vec(&lease).map_err(io::Error::other)?)?;
        f.sync_all()?;
        Ok(true)
    }

    /// The lease on `connector`, if any.
    pub fn lease(&self, connector: &str) -> io::Result<Option<Lease>> {
        match fs::read(self.lease_path(connector)) {
            Ok(b) => Ok(serde_json::from_slice(&b).ok()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Releases `connector` if `owner` holds it. Releasing a connector that
    /// is not leased, or leased to someone else, changes nothing.
    pub fn release(&self, connector: &str, owner: &str) -> io::Result<()> {
        match self.lease(connector)? {
            Some(l) if l.owner == owner => match fs::remove_file(self.lease_path(connector)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
            _ => Ok(()),
        }
    }

    /// Every lease held for this profile.
    pub fn leases(&self) -> io::Result<Vec<Lease>> {
        let mut out = Vec::new();
        let rd = match fs::read_dir(&self.leases) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e),
        };
        for e in rd.filter_map(Result::ok) {
            if let Some(l) = self.lease(&e.file_name().to_string_lossy())? {
                out.push(l);
            }
        }
        Ok(out)
    }
}

fn valid_connector(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('.')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Whether a file mode lets anyone but its owner read or write it.
fn mode_is_exposed(mode: u32) -> bool {
    mode & 0o077 != 0
}

/// Warns when a grant file is readable or writable by group or others. It
/// only warns: a Secret volume, which the operations guide allows, mounts
/// files 0644 unless its `defaultMode` says otherwise.
fn warn_if_exposed(profile: &str, connector: &str, path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        let mode = meta.permissions().mode() & 0o777;
        if mode_is_exposed(mode) {
            tracing::warn!(
                profile,
                connector,
                mode = format_args!("{mode:04o}"),
                "grant file is accessible to group or others; set it to 0600"
            );
        }
    }
}

fn io_err(what: &str, e: io::Error) -> CniError {
    CniError::new(Code::Io, format!("connector pool: {what}")).with_details(e)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::Mode;
    use crate::profile::tests::example;

    fn setup(n: usize) -> (tempfile::TempDir, Pool) {
        let dir = tempfile::tempdir().unwrap();
        let pool_dir = dir.path().join("pool");
        fs::create_dir_all(&pool_dir).unwrap();
        for i in 0..n {
            fs::write(
                pool_dir.join(format!("c{i}.json")),
                r#"{"credential":"secret","vpc":"tenant/vpc-a"}"#,
            )
            .unwrap();
        }
        let mut p = example("p", Mode::Attachment);
        p.connectors.pool_dir = pool_dir;
        let pool = Pool::new(&p, "node-1", &dir.path().join("leases"));
        (dir, pool)
    }

    #[test]
    fn leases_are_exclusive_and_exhaust() {
        let (_d, pool) = setup(2);
        let a = pool.acquire("attachment:a").unwrap();
        let b = pool.acquire("attachment:b").unwrap();
        assert_ne!(a, b);
        let err = pool.acquire("attachment:c").unwrap_err();
        assert_eq!(err.code, Code::Exhausted);
        assert!(!err.to_string().contains("secret"));
        // Someone else's release changes nothing.
        pool.release(&a, "attachment:b").unwrap();
        assert_eq!(
            pool.acquire("attachment:c").unwrap_err().code,
            Code::Exhausted
        );
        pool.release(&a, "attachment:a").unwrap();
        assert_eq!(pool.acquire("attachment:c").unwrap(), a);
        assert_eq!(pool.leases().unwrap().len(), 2);
    }

    #[test]
    fn a_pool_fenced_to_another_node_is_refused() {
        let (_d, pool) = setup(1);
        fs::write(pool.dir.join(".node"), "node-2\n").unwrap();
        assert_eq!(pool.acquire("x").unwrap_err().code, Code::InvalidConfig);
        fs::write(pool.dir.join(".node"), "node-1\n").unwrap();
        pool.acquire("x").unwrap();
    }

    #[test]
    fn a_grant_for_another_vpc_is_skipped() {
        let (_d, pool) = setup(0);
        fs::write(
            pool.grant_path("wrong"),
            r#"{"credential":"s","vpc":"other/vpc"}"#,
        )
        .unwrap();
        assert_eq!(pool.acquire("x").unwrap_err().code, Code::Exhausted);
        fs::write(pool.grant_path("bare"), "token").unwrap();
        assert_eq!(pool.acquire("x").unwrap(), "bare");
    }

    #[test]
    fn concurrent_acquires_never_share() {
        let (_d, pool) = setup(8);
        let handles: Vec<_> = (0..16)
            .map(|i| {
                let pool = pool.clone();
                std::thread::spawn(move || pool.acquire(&format!("o{i}")).ok())
            })
            .collect();
        let mut got: Vec<String> = handles
            .into_iter()
            .filter_map(|h| h.join().unwrap())
            .collect();
        assert_eq!(got.len(), 8);
        got.sort();
        got.dedup();
        assert_eq!(got.len(), 8);
    }

    #[test]
    fn only_owner_only_modes_are_private() {
        for mode in [0o600, 0o400, 0o700] {
            assert!(!mode_is_exposed(mode), "{mode:o}");
        }
        for mode in [0o644, 0o640, 0o604, 0o660, 0o666] {
            assert!(mode_is_exposed(mode), "{mode:o}");
        }
    }
}
