// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Startup reconciliation: the journal against the kernel.
//!
//! 1. Attachments caught mid-ADD or mid-DEL are reversed: everything they
//!    recorded is removed and their leases released.
//! 2. Shared tunnels without committed members are stopped; the rest are
//!    restarted on their persistent TUN.
//! 3. Committed dedicated attachments whose sandbox still exists, verified
//!    by namespace identity, are restarted on their persistent TUN.
//! 4. Committed attachments whose sandbox is gone are deleted, as the
//!    serving daemon's reaper does.
//! 5. Leases and routing namespaces nothing records are released.
//!
//! Nothing is reused before this finishes: the daemon serves requests only
//! afterwards.

use std::collections::BTreeSet;
use std::io;
use std::sync::Arc;

use tracing::{info, warn};

use super::{Inner, dedicated, shared, teardown};
use crate::journal::{Phase, TunnelPhase};
use crate::netns;
use crate::pool::Lease;
use crate::profile::Mode;

pub(crate) async fn recover(inner: &Arc<Inner>) -> io::Result<()> {
    let records = inner.store.attachments()?;
    // Validate both inventories before touching resources.
    inner.store.tunnels()?;

    for mut rec in records
        .iter()
        .filter(|r| r.phase != Phase::Committed)
        .cloned()
    {
        let _g = inner.lock_attachment(&rec.key).await;
        info!(key = %rec.key, phase = ?rec.phase, "reversing an interrupted operation");
        match teardown(inner, &mut rec, None).await {
            Ok(()) => {
                inner.store.remove_attachment(&rec.key)?;
            }
            Err(e) => warn!(key = %rec.key, error = %e, "reversing failed; DEL or GC will retry"),
        }
    }

    let committed: Vec<_> = inner
        .store
        .attachments()?
        .into_iter()
        .filter(|r| r.phase == Phase::Committed)
        .collect();

    for mut t in inner.store.tunnels()? {
        let _g = inner.lock_tunnel(&t.key).await;
        let members: BTreeSet<&str> = committed
            .iter()
            .filter(|r| r.tunnel.as_deref() == Some(t.key.as_str()))
            .map(|r| r.key.as_str())
            .collect();
        let before = t.members.len();
        t.members.retain(|k, _| members.contains(k.as_str()));
        t.withdrawn.retain(|k, _| members.contains(k.as_str()));
        if t.phase != TunnelPhase::Active || t.members.is_empty() {
            info!(tkey = %t.key, "stopping a shared tunnel with no members");
            if let Err(e) = shared::stop_unused(inner, t).await {
                warn!(error = %e, "stopping failed");
            }
            continue;
        }
        if t.members.len() != before {
            let _ = inner.store.put_tunnel(&t);
        }
        if let Err(e) = shared::restart(inner, &mut t).await {
            warn!(tkey = %t.key, error = %e, "shared tunnel can't be restarted; its members must be recreated");
            t.needs_recreate = Some(format!("restart failed: {e}"));
            let _ = inner.store.put_tunnel(&t);
        }
    }

    for mut rec in committed.into_iter().filter(|r| r.mode == Mode::Attachment) {
        let _g = inner.lock_attachment(&rec.key).await;
        // A sandbox that is gone is reaped below; one that can't be read is
        // left for DEL, GC or a later reap.
        if let Ok(Some(ns)) = netns::reopen(&rec.netns_path, rec.netns_id)
            && let Err(e) = dedicated::restart(inner, &mut rec, &ns).await
        {
            warn!(key = %rec.key, error = %e, "dedicated tunnel can't be restarted");
            rec.health.needs_recreate = Some(format!("restart failed: {e}"));
            let _ = inner.put(&rec);
        }
    }

    super::reap(inner).await;
    release_orphans(inner)
}

fn release_orphans(inner: &Inner) -> io::Result<()> {
    let attachments: BTreeSet<String> = inner
        .store
        .attachments()?
        .into_iter()
        .map(|r| r.key)
        .collect();
    let tunnels = inner.store.tunnels()?;
    let tunnel_keys: BTreeSet<String> = tunnels.iter().map(|t| t.key.clone()).collect();

    let leases = inner.store.leases_dir();
    for profile in std::fs::read_dir(&leases)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
    {
        for f in std::fs::read_dir(profile.path())
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
        {
            let Ok(bytes) = std::fs::read(f.path()) else {
                continue;
            };
            let owned = match serde_json::from_slice::<Lease>(&bytes) {
                Ok(l) => match l.owner.split_once(':') {
                    Some(("attachment", k)) => attachments.contains(k),
                    Some(("tunnel", k)) => tunnel_keys.contains(k),
                    _ => false,
                },
                Err(_) => false,
            };
            if !owned {
                info!(lease = %f.path().display(), "releasing a lease nothing records");
                let _ = std::fs::remove_file(f.path());
            }
        }
    }

    let referenced: BTreeSet<String> = tunnels.into_iter().map(|t| t.netns_path).collect();
    for f in std::fs::read_dir(inner.store.netns_dir())
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
    {
        let p = f.path();
        if !referenced.contains(&p.to_string_lossy().into_owned()) {
            info!(netns = %p.display(), "removing a routing namespace nothing records");
            let _ = netns::remove_persistent(&p);
        }
    }
    Ok(())
}
