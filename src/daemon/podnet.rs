// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Kernel configuration both data paths share. Every function here runs on a
//! namespace worker thread (inside `Netns::run_async`).

use std::io;
use std::net::Ipv6Addr;

use ipnet::Ipv6Net;
use rtnetlink::Handle;

use crate::netlink::{self, RouteSpec};

/// The routing namespace's end of every member veth.
pub(crate) const ROUTER_LL: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
/// The pod's end of its member veth.
pub(crate) const POD_LL: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);

/// What to configure on a workload-facing link.
#[derive(Debug, Clone)]
pub(crate) struct LinkPlan {
    pub(crate) ifname: String,
    pub(crate) mtu: u32,
    /// A link-local address to add as /64, if any.
    pub(crate) link_local: Option<Ipv6Addr>,
    /// The workload's address, added as /128.
    pub(crate) address: Ipv6Addr,
    /// Destinations to route through the link.
    pub(crate) routes: Vec<Ipv6Net>,
    /// The next hop, if not on-link.
    pub(crate) via: Option<Ipv6Addr>,
}

/// The metric of a consented default-like route: below the kernel's 1024,
/// so it takes precedence over the workload's primary default route, which
/// stays in place.
pub(crate) const CONSENTED_DEFAULT_METRIC: u32 = 512;

fn default_like(dst: &Ipv6Net) -> bool {
    dst.prefix_len() < crate::routes::BROADEST_WITHOUT_CONSENT
}

/// Configures a link and returns the routes actually installed. A route to
/// a destination that another interface already serves is skipped: the
/// workload's primary and cluster routing stays as it was. Default-like
/// routes are the exception: the route policy installs them only with the
/// profile's consent, and then beside the primary route with a lower
/// metric, never in its place.
pub(crate) async fn configure(h: &Handle, p: &LinkPlan) -> io::Result<Vec<Ipv6Net>> {
    let l = netlink::link(h, &p.ifname)
        .await?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no link {}", p.ifname)))?;
    netlink::quiet_ipv6(&p.ifname)?;
    netlink::set_mtu_up(h, l.index, p.mtu).await?;
    if let Some(ll) = p.link_local {
        netlink::add_address(h, l.index, ll, 64).await?;
    }
    netlink::add_address(h, l.index, p.address, 128).await?;
    let others: Vec<Ipv6Net> = netlink::routes(h)
        .await?
        .into_iter()
        .filter(|r| r.oif != Some(l.index))
        .map(|r| r.dst)
        .collect();
    let mut installed = Vec::new();
    for dst in &p.routes {
        if others.contains(dst) && !default_like(dst) {
            tracing::info!(ifname = %p.ifname, %dst, "skipping a route another interface already serves");
            continue;
        }
        netlink::add_route(
            h,
            RouteSpec {
                dst: *dst,
                oif: l.index,
                via: p.via,
                src: Some(p.address),
                metric: default_like(dst).then_some(CONSENTED_DEFAULT_METRIC),
            },
        )
        .await?;
        installed.push(*dst);
    }
    Ok(installed)
}

/// What CHECK finds wrong with a configured link, or nothing.
pub(crate) async fn verify(h: &Handle, p: &LinkPlan) -> io::Result<Vec<String>> {
    let mut problems = Vec::new();
    let Some(l) = netlink::link(h, &p.ifname).await? else {
        return Ok(vec![format!("interface {} is missing", p.ifname)]);
    };
    if !l.up {
        problems.push(format!("interface {} is down", p.ifname));
    }
    if l.mtu != Some(p.mtu) {
        problems.push(format!(
            "interface {} has MTU {:?}, not {}",
            p.ifname, l.mtu, p.mtu
        ));
    }
    let addrs = netlink::addresses(h, l.index).await?;
    if !addrs.contains(&(p.address, 128)) {
        problems.push(format!("address {}/128 is missing", p.address));
    }
    let routes = netlink::routes(h).await?;
    for dst in &p.routes {
        let ok = routes
            .iter()
            .any(|r| r.ours && r.dst == *dst && r.oif == Some(l.index) && r.via == p.via);
        if !ok {
            problems.push(format!("route {dst} is missing"));
        }
    }
    Ok(problems)
}

/// Removes connect-cni's routes to `dsts` through the link `ifname`.
pub(crate) async fn withdraw(h: &Handle, ifname: &str, dsts: &[Ipv6Net]) -> io::Result<()> {
    let Some(l) = netlink::link(h, ifname).await? else {
        return Ok(());
    };
    for d in dsts {
        netlink::delete_route(h, *d, l.index).await?;
    }
    Ok(())
}
