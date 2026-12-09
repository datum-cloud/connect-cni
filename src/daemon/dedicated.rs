// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Attachment mode: each attachment leases its own connector and runs its
//! own SDK client on a TUN inside the sandbox.

use std::sync::Arc;
use std::time::Duration;

use tracing::{info, warn};

use super::podnet::{self, LinkPlan};
use super::{Inner, Running, internal, monitor};
use crate::cni::{CniError, CniResult, Code, Interface, IpConfig, Route};
use crate::journal::{AttachmentRecord, Resource, staging_ifname};
use crate::netlink;
use crate::netns::Netns;
use crate::pool::Pool;
use crate::routes;
use crate::tun;
use crate::tunnel::Sdk;

pub(crate) fn owner(key: &str) -> String {
    format!("attachment:{key}")
}

fn pool(inner: &Inner, rec: &AttachmentRecord) -> Pool {
    Pool::new(&rec.profile, &inner.cfg.node, &inner.store.leases_dir())
}

pub(crate) fn start_sdk(
    inner: &Arc<Inner>,
    rec: &AttachmentRecord,
    tun_fd: std::os::fd::OwnedFd,
) -> Result<(Sdk, datum_connect::Events), CniError> {
    let connector = rec
        .connector
        .as_deref()
        .ok_or_else(|| CniError::new(Code::Internal, "attachment has no connector"))?;
    let over = inner
        .cfg
        .endpoint_override
        .as_ref()
        .and_then(|f| f(&rec.profile.name, connector));
    Sdk::start(
        &rec.profile,
        &pool(inner, rec).grant_path(connector),
        tun_fd,
        over,
    )
}

pub(crate) fn plan(rec: &AttachmentRecord, mtu: u32) -> Result<LinkPlan, CniError> {
    Ok(LinkPlan {
        ifname: rec.ifname.clone(),
        mtu,
        link_local: None,
        address: rec
            .address
            .ok_or_else(|| CniError::new(Code::Internal, "attachment has no address"))?,
        routes: rec.routes.clone(),
        via: None,
    })
}

pub(crate) async fn add(
    inner: &Arc<Inner>,
    rec: &mut AttachmentRecord,
    ns: &Netns,
    deadline: Duration,
) -> Result<CniResult, CniError> {
    let connector = pool(inner, rec).acquire(&owner(&rec.key))?;
    rec.connector = Some(connector.clone());
    inner.put(rec)?;

    let fd = create_tun(inner, rec, ns).await?;

    let (sdk, mut events) = start_sdk(inner, rec, fd)?;
    let network = match sdk.wait_up(&mut events, deadline).await {
        Ok(n) => n,
        Err(e) => {
            sdk.stop().await;
            return Err(e);
        }
    };
    let wanted = routes::effective(&network.routes, &rec.profile.routes);
    rec.address = Some(network.address);
    rec.routes = wanted;
    let mut p = plan(rec, u32::from(network.mtu))?;
    let configured = {
        let p = p.clone();
        ns.run_async(move || async move {
            let h = netlink::connect()?;
            podnet::configure(&h, &p).await
        })
        .await
    };
    let installed = match configured {
        Ok(i) => i,
        Err(e) => {
            sdk.stop().await;
            return Err(internal("configure the TUN", e));
        }
    };
    rec.routes = installed.clone();
    p.routes = installed.clone();
    inner.put(rec)?;

    let monitor = monitor::spawn_attachment(inner.clone(), rec.key.clone(), events);
    inner.live().attachments.insert(
        rec.key.clone(),
        Running {
            sdk,
            monitor: Some(monitor),
        },
    );
    info!(key = %rec.key, connector, address = %network.address, "dedicated tunnel up");
    Ok(CniResult {
        cni_version: crate::cni::CNI_VERSION.into(),
        interfaces: vec![Interface {
            name: rec.ifname.clone(),
            mac: None,
            mtu: Some(p.mtu),
            sandbox: Some(rec.netns_path.clone()),
        }],
        ips: vec![IpConfig {
            address: ipnet::Ipv6Net::new(network.address, 128)
                .map_err(|e| internal("address", e))?,
            interface: 0,
            gateway: None,
        }],
        routes: installed
            .into_iter()
            .map(|dst| Route { dst, gw: None })
            .collect(),
        dns: Default::default(),
    })
}

/// Creates the attachment's persistent TUN so that every point at which ADD
/// can stop leaves a record that identifies it. The TUN is made under the
/// attachment's staging name, recorded with its index, and only then renamed
/// to the requested name, so recovery never mistakes an interface that was
/// already in the sandbox for its own.
async fn create_tun(
    inner: &Arc<Inner>,
    rec: &mut AttachmentRecord,
    ns: &Netns,
) -> Result<std::os::fd::OwnedFd, CniError> {
    let staging = staging_ifname(&rec.key);
    rec.resources.push(Resource::PendingTun {
        staging: staging.clone(),
        ifname: rec.ifname.clone(),
        index: None,
    });
    inner.put(rec)?;

    let (fd, index) = {
        let staging = staging.clone();
        ns.run_async(move || async move {
            let fd = tun::create(&staging)?;
            let h = netlink::connect()?;
            let l = netlink::link(&h, &staging)
                .await?
                .ok_or_else(|| std::io::Error::other(format!("{staging} vanished")))?;
            Ok((fd, l.index))
        })
        .await
        .map_err(|e| internal("create the TUN", e))?
    };
    for r in &mut rec.resources {
        if let Resource::PendingTun { index: i, .. } = r {
            *i = Some(index);
        }
    }
    inner.put(rec)?;

    let ifname = rec.ifname.clone();
    ns.run_async(move || async move {
        let h = netlink::connect()?;
        netlink::rename_link(&h, index, &ifname).await
    })
    .await
    .map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists
            || matches!(e.raw_os_error(), Some(libc::EBUSY) | Some(libc::EEXIST))
        {
            CniError::new(
                Code::InvalidConfig,
                format!("interface {} already exists in the sandbox", rec.ifname),
            )
        } else {
            internal("name the TUN", e)
        }
    })?;
    rec.resources
        .retain(|r| !matches!(r, Resource::PendingTun { .. }));
    rec.resources.push(Resource::PodTun {
        ifname: rec.ifname.clone(),
    });
    inner.put(rec)?;
    Ok(fd)
}

pub(crate) async fn check(
    inner: &Arc<Inner>,
    rec: &AttachmentRecord,
    ns: &Netns,
) -> Result<(), CniError> {
    let forwarding = {
        let live = inner.live();
        match live.attachments.get(&rec.key) {
            Some(r) if r.sdk.forwarding() => None,
            Some(r) => Some(format!("tunnel is {}", r.sdk.client().state())),
            None => Some("tunnel is not running".to_owned()),
        }
    };
    if let Some(why) = forwarding {
        return Err(CniError::new(Code::Degraded, why));
    }
    let mtu = rec
        .result
        .as_ref()
        .and_then(|r| r.interfaces.first())
        .and_then(|i| i.mtu)
        .unwrap_or(u32::from(datum_connect::INNER_MTU));
    let p = plan(rec, mtu)?;
    let problems = ns
        .run_async(move || async move {
            let h = netlink::connect()?;
            podnet::verify(&h, &p).await
        })
        .await
        .map_err(|e| internal("inspect the sandbox", e))?;
    if !problems.is_empty() {
        return Err(
            CniError::new(Code::Degraded, "sandbox state differs from the result")
                .with_details(problems.join("; ")),
        );
    }
    Ok(())
}

pub(crate) async fn teardown(
    inner: &Arc<Inner>,
    rec: &mut AttachmentRecord,
    ns: Option<&Netns>,
) -> Result<(), CniError> {
    let running = inner.live().attachments.remove(&rec.key);
    if let Some(r) = running {
        r.stop().await;
    }
    for res in rec.resources.clone().into_iter().rev() {
        // Without the namespace the TUN went with it.
        match (&res, ns) {
            (Resource::PodTun { ifname }, Some(ns)) => {
                let name = ifname.clone();
                ns.run_async(move || async move {
                    let h = netlink::connect()?;
                    netlink::delete_link(&h, &name).await
                })
                .await
                .map_err(|e| internal("remove the TUN", e))?;
            }
            (
                Resource::PendingTun {
                    staging,
                    ifname,
                    index,
                },
                Some(ns),
            ) => {
                let (staging, ifname, index) = (staging.clone(), ifname.clone(), *index);
                ns.run_async(move || async move {
                    let h = netlink::connect()?;
                    remove_pending_tun(&h, &staging, &ifname, index).await
                })
                .await
                .map_err(|e| internal("remove the TUN", e))?;
            }
            _ => {}
        }
        rec.resources.retain(|r| r != &res);
        inner.put(rec)?;
    }
    if let Some(c) = rec.connector.take() {
        pool(inner, rec)
            .release(&c, &owner(&rec.key))
            .map_err(|e| internal("release the connector", e))?;
        inner.put(rec)?;
    }
    Ok(())
}

/// Removes a TUN that ADD may have been creating: the link at the recorded
/// index if it still carries one of the two names ADD gave it, otherwise
/// the link named `staging`. An interface that was in the sandbox before ADD
/// has neither the staging name nor the recorded index, so it stays.
async fn remove_pending_tun(
    h: &rtnetlink::Handle,
    staging: &str,
    ifname: &str,
    index: Option<u32>,
) -> std::io::Result<()> {
    if let Some(i) = index
        && let Some(name) = netlink::link_name(h, i).await?
        && (name == staging || name == ifname)
    {
        return netlink::delete_link_index(h, i).await;
    }
    netlink::delete_link(h, staging).await
}

/// Restarts a committed attachment's client after a daemon restart. The
/// TUN is persistent, so the sandbox kept its interface and configuration.
pub(crate) async fn restart(
    inner: &Arc<Inner>,
    rec: &mut AttachmentRecord,
    ns: &Netns,
) -> Result<(), CniError> {
    let ifname = rec.ifname.clone();
    let fd = ns
        .run_async(move || async move {
            let h = netlink::connect()?;
            if netlink::link(&h, &ifname).await?.is_none() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("{ifname} is gone"),
                ));
            }
            tun::reattach(&ifname)
        })
        .await
        .map_err(|e| internal("reopen the TUN", e))?;
    let (sdk, events) = start_sdk(inner, rec, fd)?;
    let monitor = monitor::spawn_attachment(inner.clone(), rec.key.clone(), events);
    inner.live().attachments.insert(
        rec.key.clone(),
        Running {
            sdk,
            monitor: Some(monitor),
        },
    );
    warn!(key = %rec.key, "dedicated tunnel restarted after a daemon restart");
    Ok(())
}
