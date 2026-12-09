// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Node mode: one SDK client per node, profile and revision, on a TUN in a
//! routing namespace the daemon owns. Each member gets a /128 from the
//! client's delegated prefix and a veth into the routing namespace.
//!
//! In the routing namespace, policy rules on each member's veth accept only
//! the member's own source address (and, unless the profile allows local
//! forwarding, nothing addressed to the prefix), before the main table
//! sends the packet into the TUN. Return packets reach the member through
//! its /128 route. The first member starts the tunnel; the last member's
//! delete stops it, under the tunnel lock, so a concurrent add either joins
//! before the stop or starts a new tunnel after it.

use std::net::Ipv6Addr;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;

use datum_connect::{Network, State};
use ipnet::Ipv6Net;
use tracing::{info, warn};

use super::podnet::{self, LinkPlan, POD_LL, ROUTER_LL};
use super::{Inner, Running, internal, monitor};
use crate::cni::{CniError, CniResult, Code, Interface, IpConfig, Route};
use crate::journal::{
    AttachmentRecord, Resource, TunnelPhase, TunnelRecord, peer_ifname, tunnel_key,
};
use crate::netlink::{self, RouteSpec, RuleKind, RuleSpec};
use crate::netns::{self, Netns};
use crate::pool::Pool;
use crate::profile::{LocalForwarding, Profile};
use crate::routes;
use crate::tun;
use crate::tunnel::{self, Sdk};

/// The TUN's name inside a routing namespace.
pub(crate) const TUN: &str = "ctun0";

const MTU: u32 = datum_connect::INNER_MTU as u32;

pub(crate) fn owner(tkey: &str) -> String {
    format!("tunnel:{tkey}")
}

/// The routing-namespace end of a member's veth.
pub(crate) fn peer_name(key: &str) -> String {
    peer_ifname(key)
}

/// Why the assignment `prefix`, with the client's own `client_address`,
/// can't carry a member at `addr`, if it can't.
pub(crate) fn displaced(
    prefix: Ipv6Net,
    client_address: Option<Ipv6Addr>,
    addr: Ipv6Addr,
) -> Option<String> {
    (!routes::is_member_address(prefix, addr) || Some(addr) == client_address)
        .then(|| format!("member address {addr} is outside the new assignment {prefix}"))
}

fn pool(inner: &Inner, profile: &Profile) -> Pool {
    Pool::new(profile, &inner.cfg.node, &inner.store.leases_dir())
}

fn member_address(t: &TunnelRecord, prefix: Ipv6Net) -> Option<Ipv6Addr> {
    if t.members.len() >= t.profile.max_members as usize {
        return None;
    }
    let mut taken = routes::taken(t.members.values());
    taken.extend(t.client_address);
    routes::allocate(prefix, &taken)
}

/// A running client's state and its current network, if any.
type Snapshot = (State, Option<Network>);

fn snapshot(inner: &Inner, tkey: &str) -> Option<Snapshot> {
    inner.live().tunnels.get(tkey).map(|r| {
        let c = r.sdk.client();
        (c.state(), c.network())
    })
}

/// Why an active shared tunnel can't take a new member, or `None` if it
/// can. Its client must be running, forwarding (up or on a fallback path),
/// and holding the assignment the journal records: a client that is
/// reconnecting, restarting or on a changed assignment the monitor has not
/// reconciled yet must not hand out addresses.
fn not_admitting(t: &TunnelRecord, live: Option<&Snapshot>) -> Option<String> {
    let Some((state, network)) = live else {
        return Some("shared tunnel is not running".into());
    };
    if !tunnel::forwards(*state) {
        return Some(format!("shared tunnel is {state}"));
    }
    match network {
        Some(n) if t.prefix == Some(n.prefix) && t.client_address == Some(n.address) => None,
        Some(n) => Some(format!(
            "shared tunnel assignment changed to {} and is not reconciled yet",
            n.prefix
        )),
        None => Some("shared tunnel has no assignment".into()),
    }
}

pub(crate) async fn has_capacity(inner: &Inner, profile: &Profile) -> Result<bool, CniError> {
    let key = tunnel_key(&profile.name, &profile.revision());
    let _guard = inner.lock_tunnel(&key).await;
    if let Some(tunnel) = inner
        .store
        .tunnel(&key)
        .map_err(|e| internal("read the journal", e))?
        && tunnel.phase == TunnelPhase::Active
    {
        if let Some(live) = snapshot(inner, &key) {
            return Ok(tunnel.needs_recreate.is_none()
                && not_admitting(&tunnel, Some(&live)).is_none()
                && tunnel
                    .prefix
                    .and_then(|prefix| member_address(&tunnel, prefix))
                    .is_some());
        }
        if !tunnel.members.is_empty() {
            return Ok(false);
        }
    }
    pool(inner, profile).has_capacity()
}

fn put_tunnel(inner: &Inner, t: &TunnelRecord) -> Result<(), CniError> {
    inner
        .store
        .put_tunnel(t)
        .map_err(|e| internal("write the journal", e))
}

/// The rules on a member's veth, in priority order.
pub(crate) fn member_rules(
    peer: &str,
    address: std::net::Ipv6Addr,
    prefix: Ipv6Net,
    local: LocalForwarding,
) -> Vec<RuleSpec> {
    let mut v = Vec::new();
    if local == LocalForwarding::Deny {
        v.push(RuleSpec {
            priority: 1000,
            iif: peer.into(),
            src: None,
            dst: Some(prefix),
            kind: RuleKind::Prohibit,
        });
    }
    v.push(RuleSpec {
        priority: 1100,
        iif: peer.into(),
        src: Some(Ipv6Net::new(address, 128).unwrap_or_default()),
        dst: None,
        kind: RuleKind::Main,
    });
    v.push(RuleSpec {
        priority: 1200,
        iif: peer.into(),
        src: None,
        dst: None,
        kind: RuleKind::Prohibit,
    });
    v
}

fn pod_routes(t: &TunnelRecord, prefix: Ipv6Net) -> Vec<Ipv6Net> {
    let mut r = t.routes.clone();
    if t.profile.local_forwarding == LocalForwarding::Allow
        && !r.iter().any(|x| x.contains(&prefix))
    {
        r.push(prefix);
    }
    r
}

fn start_sdk(
    inner: &Arc<Inner>,
    t: &TunnelRecord,
    fd: std::os::fd::OwnedFd,
) -> Result<(Sdk, datum_connect::Events), CniError> {
    let connector = t
        .connector
        .as_deref()
        .ok_or_else(|| CniError::new(Code::Internal, "tunnel has no connector"))?;
    let over = inner
        .cfg
        .endpoint_override
        .as_ref()
        .and_then(|f| f(&t.profile.name, connector));
    Sdk::start(
        &t.profile,
        &pool(inner, &t.profile).grant_path(connector),
        fd,
        over,
    )
}

/// The active tunnel for the profile, started if needed. Holds no lock: the
/// caller holds the tunnel lock.
async fn ensure(
    inner: &Arc<Inner>,
    profile: &Profile,
    tkey: &str,
    deadline: Duration,
) -> Result<TunnelRecord, CniError> {
    if let Some(t) = inner
        .store
        .tunnel(tkey)
        .map_err(|e| internal("read the journal", e))?
    {
        let running = inner.live().tunnels.contains_key(tkey);
        match t.phase {
            TunnelPhase::Active if running => return Ok(t),
            TunnelPhase::Active if !t.members.is_empty() => {
                return Err(
                    CniError::new(Code::TryAgainLater, "shared tunnel is not running")
                        .with_details(t.needs_recreate.unwrap_or_default()),
                );
            }
            _ => {
                info!(tkey, phase = ?t.phase, "clearing a leftover shared tunnel");
                stop(inner, t).await?;
            }
        }
    }
    create(inner, profile, tkey, deadline).await
}

async fn create(
    inner: &Arc<Inner>,
    profile: &Profile,
    tkey: &str,
    deadline: Duration,
) -> Result<TunnelRecord, CniError> {
    let mut t = TunnelRecord {
        key: tkey.to_owned(),
        phase: TunnelPhase::Starting,
        profile: profile.clone(),
        revision: profile.revision(),
        connector: None,
        netns_path: inner
            .store
            .netns_dir()
            .join(tkey)
            .to_string_lossy()
            .into_owned(),
        tun: TUN.into(),
        prefix: None,
        client_address: None,
        routes: vec![],
        members: Default::default(),
        withdrawn: Default::default(),
        needs_recreate: None,
    };
    put_tunnel(inner, &t)?;
    match start_tunnel(inner, &mut t, deadline).await {
        Ok(()) => Ok(t),
        Err(e) => {
            warn!(tkey, error = %e, "shared tunnel failed to start; reversing");
            if let Err(se) = stop(inner, t).await {
                warn!(tkey, error = %se, "reversing the shared tunnel failed");
            }
            Err(e)
        }
    }
}

async fn start_tunnel(
    inner: &Arc<Inner>,
    t: &mut TunnelRecord,
    deadline: Duration,
) -> Result<(), CniError> {
    let connector = pool(inner, &t.profile).acquire(&owner(&t.key))?;
    t.connector = Some(connector);
    put_tunnel(inner, t)?;

    let path = std::path::PathBuf::from(&t.netns_path);
    netns::remove_persistent(&path).map_err(|e| internal("clear the routing namespace", e))?;
    let rns = netns::create_persistent(&path)
        .await
        .map_err(|e| internal("create the routing namespace", e))?;
    let fd = rns
        .run_async(|| async {
            let h = netlink::connect()?;
            if let Some(lo) = netlink::link(&h, "lo").await? {
                netlink::set_up(&h, lo.index).await?;
            }
            netlink::sysctl("net/ipv6/conf/all/forwarding", "1")?;
            netlink::sysctl("net/ipv6/conf/default/accept_dad", "0")?;
            tun::create(TUN)
        })
        .await
        .map_err(|e| internal("prepare the routing namespace", e))?;

    let (sdk, mut events) = start_sdk(inner, t, fd)?;
    let network = match sdk.wait_up(&mut events, deadline).await {
        Ok(n) => n,
        Err(e) => {
            sdk.stop().await;
            return Err(e);
        }
    };
    let wanted = routes::effective(&network.routes, &t.profile.routes);
    let installed = {
        let wanted = wanted.clone();
        rns.run_async(move || async move {
            let h = netlink::connect()?;
            let l = netlink::link(&h, TUN)
                .await?
                .ok_or_else(|| std::io::Error::other("TUN vanished"))?;
            netlink::quiet_ipv6(TUN)?;
            netlink::set_mtu_up(&h, l.index, MTU).await?;
            for dst in &wanted {
                netlink::add_route(
                    &h,
                    RouteSpec {
                        dst: *dst,
                        oif: l.index,
                        via: None,
                        src: None,
                        metric: None,
                    },
                )
                .await?;
            }
            Ok(wanted)
        })
        .await
    };
    let installed = match installed {
        Ok(i) => i,
        Err(e) => {
            sdk.stop().await;
            return Err(internal("configure the routing namespace", e));
        }
    };
    t.prefix = Some(network.prefix);
    t.client_address = Some(network.address);
    t.routes = installed;
    t.phase = TunnelPhase::Active;
    put_tunnel(inner, t)?;
    let m = monitor::spawn_tunnel(inner.clone(), t.key.clone(), events);
    inner.live().tunnels.insert(
        t.key.clone(),
        Running {
            sdk,
            monitor: Some(m),
        },
    );
    info!(tkey = %t.key, prefix = %network.prefix, "shared tunnel up");
    Ok(())
}

/// Stops a shared tunnel and releases everything it holds, then removes
/// its record.
async fn stop(inner: &Arc<Inner>, mut t: TunnelRecord) -> Result<(), CniError> {
    t.phase = TunnelPhase::Stopping;
    put_tunnel(inner, &t)?;
    let running = inner.live().tunnels.remove(&t.key);
    if let Some(r) = running {
        r.stop().await;
    }
    let path = std::path::PathBuf::from(&t.netns_path);
    if let Ok(rns) = Netns::open(&path) {
        let _ = rns
            .run_async(|| async {
                let h = netlink::connect()?;
                netlink::delete_link(&h, TUN).await
            })
            .await;
    }
    netns::remove_persistent(&path).map_err(|e| internal("remove the routing namespace", e))?;
    if let Some(c) = t.connector.take() {
        pool(inner, &t.profile)
            .release(&c, &owner(&t.key))
            .map_err(|e| internal("release the connector", e))?;
    }
    inner
        .store
        .remove_tunnel(&t.key)
        .map_err(|e| internal("write the journal", e))?;
    info!(tkey = %t.key, "shared tunnel stopped");
    Ok(())
}

/// The tunnel's prefix and a free member address in it, if the tunnel can
/// take a new member. `live` is its client's snapshot: the client must be
/// forwarding on the tunnel's assignment.
fn admit(t: &TunnelRecord, live: Option<&Snapshot>) -> Result<(Ipv6Net, Ipv6Addr), CniError> {
    if let Some(why) = &t.needs_recreate {
        return Err(CniError::new(Code::TunnelFailed, "shared tunnel failed").with_details(why));
    }
    if let Some(why) = not_admitting(t, live) {
        return Err(
            CniError::new(Code::TryAgainLater, "shared tunnel is not forwarding").with_details(why),
        );
    }
    let prefix = t
        .prefix
        .ok_or_else(|| CniError::new(Code::Internal, "shared tunnel has no prefix"))?;
    let address = member_address(t, prefix).ok_or_else(|| {
        CniError::new(
            Code::Exhausted,
            format!(
                "no address left in {prefix} for profile {:?}",
                t.profile.name
            ),
        )
        .with_details(format!("{} members", t.members.len()))
    })?;
    Ok((prefix, address))
}

/// Stops a tunnel that a failed join leaves without members, so its client,
/// routing namespace and connector lease don't outlive the ADD. A tunnel
/// with members keeps running.
async fn release_unused(inner: &Arc<Inner>, t: TunnelRecord) {
    if !t.members.is_empty() {
        return;
    }
    let tkey = t.key.clone();
    info!(tkey, "first join failed; stopping the unused shared tunnel");
    if let Err(e) = stop(inner, t).await {
        // The record stays Stopping; the next ADD or recovery clears it.
        warn!(tkey, error = %e, "stopping the unused shared tunnel failed");
    }
}

pub(crate) async fn add(
    inner: &Arc<Inner>,
    rec: &mut AttachmentRecord,
    ns: &Netns,
    deadline: Duration,
) -> Result<CniResult, CniError> {
    let tkey = tunnel_key(&rec.profile.name, &rec.revision);
    let _tlock = inner.lock_tunnel(&tkey).await;
    let mut t = ensure(inner, &rec.profile, &tkey, deadline).await?;
    let live = snapshot(inner, &tkey);
    let joined = admit(&t, live.as_ref()).and_then(|(prefix, address)| {
        t.members.insert(rec.key.clone(), address);
        put_tunnel(inner, &t).map(|()| (prefix, address))
    });
    let (prefix, address) = match joined {
        Ok(j) => j,
        Err(e) => {
            // The attachment never became a member, so its teardown won't
            // reach the tunnel: stop it here if nobody else uses it.
            t.members.remove(&rec.key);
            release_unused(inner, t).await;
            return Err(e);
        }
    };
    rec.tunnel = Some(tkey.clone());
    rec.address = Some(address);
    inner.put(rec)?;

    let peer = peer_name(&rec.key);
    let rns = Netns::open(&t.netns_path).map_err(|e| internal("open the routing namespace", e))?;
    let rns_fd = rns
        .try_clone()
        .map_err(|e| internal("open the routing namespace", e))?;
    // Recorded before the pair exists, so an interruption after the kernel
    // creates it still leaves a record of it for recovery.
    rec.resources.push(Resource::PendingVeth {
        ifname: rec.ifname.clone(),
        peer: peer.clone(),
    });
    inner.put(rec)?;
    // The pod end's hardware address goes in the result.
    let mac = {
        let (ifname, peer) = (rec.ifname.clone(), peer.clone());
        ns.run_async(move || async move {
            let h = netlink::connect()?;
            netlink::add_veth(&h, &ifname, &peer, rns_fd.as_raw_fd()).await?;
            Ok(netlink::link(&h, &ifname).await?.and_then(|l| l.mac))
        })
        .await
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists
                || e.raw_os_error() == Some(libc::EEXIST)
            {
                CniError::new(
                    Code::InvalidConfig,
                    format!("interface {} already exists in the sandbox", rec.ifname),
                )
            } else {
                internal("create the veth", e)
            }
        })?
    };
    rec.resources
        .retain(|r| !matches!(r, Resource::PendingVeth { .. }));
    rec.resources.push(Resource::Veth {
        ifname: rec.ifname.clone(),
        peer: peer.clone(),
    });
    inner.put(rec)?;

    let rules = member_rules(&peer, address, prefix, t.profile.local_forwarding);
    {
        let peer = peer.clone();
        rns.run_async(move || async move {
            let h = netlink::connect()?;
            let l = netlink::link(&h, &peer)
                .await?
                .ok_or_else(|| std::io::Error::other("veth peer vanished"))?;
            netlink::quiet_ipv6(&peer)?;
            netlink::set_mtu_up(&h, l.index, MTU).await?;
            netlink::add_address(&h, l.index, ROUTER_LL, 64).await?;
            // Source ownership first: the member is usable only once its
            // rules are in place.
            for r in &rules {
                netlink::add_rule(&h, r).await?;
            }
            netlink::add_route(
                &h,
                RouteSpec {
                    dst: Ipv6Net::new(address, 128).unwrap_or_default(),
                    oif: l.index,
                    via: Some(POD_LL),
                    src: None,
                    metric: None,
                },
            )
            .await
        })
        .await
        .map_err(|e| internal("configure the member's forwarding", e))?;
    }
    rec.resources.push(Resource::MemberForwarding {
        address,
        peer: peer.clone(),
    });
    inner.put(rec)?;

    let plan = LinkPlan {
        ifname: rec.ifname.clone(),
        mtu: MTU,
        link_local: Some(POD_LL),
        address,
        routes: pod_routes(&t, prefix),
        via: Some(ROUTER_LL),
    };
    let installed = ns
        .run_async(move || async move {
            let h = netlink::connect()?;
            podnet::configure(&h, &plan).await
        })
        .await
        .map_err(|e| internal("configure the sandbox", e))?;
    rec.routes = installed.clone();
    inner.put(rec)?;
    info!(key = %rec.key, tkey, %address, "member joined the shared tunnel");
    Ok(CniResult {
        cni_version: crate::cni::CNI_VERSION.into(),
        interfaces: vec![Interface {
            name: rec.ifname.clone(),
            mac,
            mtu: Some(MTU),
            sandbox: Some(rec.netns_path.clone()),
        }],
        ips: vec![IpConfig {
            address: Ipv6Net::new(address, 128).map_err(|e| internal("address", e))?,
            interface: 0,
            gateway: Some(ROUTER_LL),
        }],
        routes: installed
            .into_iter()
            .map(|dst| Route {
                dst,
                gw: Some(ROUTER_LL),
            })
            .collect(),
        dns: Default::default(),
    })
}

/// What is wrong with a shared tunnel's outbound path in its routing
/// namespace: the TUN `tun`, given as its index and whether it is up, must
/// exist and be up, and carry a route to each of `want`. `ours` holds the
/// destination and output interface of each route connect-cni installed.
fn outbound_problems(
    tun: &str,
    link: Option<(u32, bool)>,
    want: &[Ipv6Net],
    ours: &[(Ipv6Net, Option<u32>)],
) -> Vec<String> {
    let Some((index, up)) = link else {
        // Its routes went with it.
        return vec![format!("routing-namespace TUN {tun} is missing")];
    };
    let mut p = Vec::new();
    if !up {
        p.push(format!("routing-namespace TUN {tun} is down"));
    }
    for dst in want {
        if !ours.contains(&(*dst, Some(index))) {
            p.push(format!("outbound route {dst} via {tun} is missing"));
        }
    }
    p
}

pub(crate) async fn check(
    inner: &Arc<Inner>,
    rec: &AttachmentRecord,
    ns: &Netns,
) -> Result<(), CniError> {
    let tkey = rec
        .tunnel
        .clone()
        .ok_or_else(|| CniError::new(Code::Internal, "member has no tunnel"))?;
    let address = rec
        .address
        .ok_or_else(|| CniError::new(Code::Internal, "member has no address"))?;
    let t = inner
        .store
        .tunnel(&tkey)
        .map_err(|e| internal("read the journal", e))?
        .ok_or_else(|| CniError::new(Code::Degraded, "shared tunnel is gone"))?;
    if let Some(why) = t.withdrawn.get(&rec.key).or(t.needs_recreate.as_ref()) {
        return Err(
            CniError::new(Code::Degraded, "attachment must be recreated").with_details(why),
        );
    }
    if let Some(why) = t
        .prefix
        .and_then(|p| displaced(p, t.client_address, address))
    {
        // Withdrawing its forwarding failed and is being retried.
        return Err(
            CniError::new(Code::Degraded, "attachment must be recreated")
                .with_details(format!("{why}; withdrawing its forwarding is pending")),
        );
    }
    if t.members.get(&rec.key) != Some(&address) {
        return Err(CniError::new(
            Code::Degraded,
            "shared tunnel does not list this member",
        ));
    }
    let state = {
        let live = inner.live();
        live.tunnels
            .get(&tkey)
            .map(|r| (r.sdk.forwarding(), r.sdk.client().state()))
    };
    match state {
        Some((true, _)) => {}
        Some((false, s)) => {
            return Err(CniError::new(
                Code::Degraded,
                format!("shared tunnel is {s}"),
            ));
        }
        None => {
            return Err(CniError::new(
                Code::Degraded,
                "shared tunnel is not running",
            ));
        }
    }
    let prefix = t
        .prefix
        .ok_or_else(|| CniError::new(Code::Internal, "shared tunnel has no prefix"))?;
    let plan = LinkPlan {
        ifname: rec.ifname.clone(),
        mtu: MTU,
        link_local: Some(POD_LL),
        address,
        routes: rec.routes.clone(),
        via: Some(ROUTER_LL),
    };
    let mut problems = ns
        .run_async(move || async move {
            let h = netlink::connect()?;
            podnet::verify(&h, &plan).await
        })
        .await
        .map_err(|e| internal("inspect the sandbox", e))?;
    let peer = peer_name(&rec.key);
    let want_rules = member_rules(&peer, address, prefix, t.profile.local_forwarding);
    let (tun_name, want_routes) = (t.tun.clone(), t.routes.clone());
    let rns = Netns::open(&t.netns_path).map_err(|e| internal("open the routing namespace", e))?;
    let router_problems = rns
        .run_async(move || async move {
            let h = netlink::connect()?;
            let have_routes = netlink::routes(&h).await?;
            // The outbound path: the TUN, up, carrying every route the
            // tunnel serves.
            let tun_link = netlink::link(&h, &tun_name).await?;
            let mut p = outbound_problems(
                &tun_name,
                tun_link.as_ref().map(|l| (l.index, l.up)),
                &want_routes,
                &have_routes
                    .iter()
                    .filter(|r| r.ours)
                    .map(|r| (r.dst, r.oif))
                    .collect::<Vec<_>>(),
            );
            let Some(l) = netlink::link(&h, &peer).await? else {
                p.push(format!("routing-namespace end {peer} is missing"));
                return Ok(p);
            };
            let ret = Ipv6Net::new(address, 128).unwrap_or_default();
            if !have_routes
                .iter()
                .any(|r| r.ours && r.dst == ret && r.oif == Some(l.index) && r.via == Some(POD_LL))
            {
                p.push(format!("return route {ret} is missing"));
            }
            let have = netlink::rules(&h).await?;
            for r in &want_rules {
                if !have.contains(r) {
                    p.push(format!("rule {} on {} is missing", r.priority, r.iif));
                }
            }
            Ok(p)
        })
        .await
        .map_err(|e| internal("inspect the routing namespace", e))?;
    problems.extend(router_problems);
    if !problems.is_empty() {
        return Err(
            CniError::new(Code::Degraded, "forwarding state differs from the result")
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
    let Some(tkey) = rec.tunnel.clone() else {
        // Never joined a tunnel: nothing in a routing namespace.
        return Ok(());
    };
    let _tlock = inner.lock_tunnel(&tkey).await;
    let t = inner
        .store
        .tunnel(&tkey)
        .map_err(|e| internal("read the journal", e))?;
    // A routing namespace that can't be checked is not taken as gone while
    // the record still owns something in it: fail and keep it for a retry.
    let rns = match t.as_ref().map(|t| netns::open_existing(&t.netns_path)) {
        None => None,
        Some(Ok(rns)) => rns,
        Some(Err(e))
            if rec.resources.iter().any(|r| {
                matches!(
                    r,
                    Resource::MemberForwarding { .. }
                        | Resource::Veth { .. }
                        | Resource::PendingVeth { .. }
                )
            }) =>
        {
            return Err(internal("open the routing namespace", e));
        }
        Some(Err(e)) => {
            warn!(key = %rec.key, error = %e, "cannot open the routing namespace; nothing in it remains to remove");
            None
        }
    };
    for res in rec.resources.clone().into_iter().rev() {
        match &res {
            Resource::MemberForwarding { address, peer } => {
                if let Some(rns) = &rns {
                    let (address, peer) = (*address, peer.clone());
                    rns.run_async(move || async move {
                        let h = netlink::connect()?;
                        netlink::delete_rules(&h, &peer).await?;
                        if let Some(l) = netlink::link(&h, &peer).await? {
                            netlink::delete_route(
                                &h,
                                Ipv6Net::new(address, 128).unwrap_or_default(),
                                l.index,
                            )
                            .await?;
                        }
                        Ok(())
                    })
                    .await
                    .map_err(|e| internal("remove the member's forwarding", e))?;
                }
            }
            Resource::Veth { ifname, peer } => {
                if let Some(rns) = &rns {
                    let peer = peer.clone();
                    rns.run_async(move || async move {
                        let h = netlink::connect()?;
                        netlink::delete_link(&h, &peer).await
                    })
                    .await
                    .map_err(|e| internal("remove the veth", e))?;
                }
                if let Some(ns) = ns {
                    let ifname = ifname.clone();
                    ns.run_async(move || async move {
                        let h = netlink::connect()?;
                        netlink::delete_link(&h, &ifname).await
                    })
                    .await
                    .map_err(|e| internal("remove the veth", e))?;
                }
            }
            Resource::PendingVeth { peer, .. } => {
                // Only the peer's name is this attachment's own: removing
                // it removes both ends, wherever the pair got to.
                if let Some(rns) = &rns {
                    let peer = peer.clone();
                    rns.run_async(move || async move {
                        let h = netlink::connect()?;
                        netlink::delete_link(&h, &peer).await
                    })
                    .await
                    .map_err(|e| internal("remove the veth", e))?;
                }
                if let Some(ns) = ns {
                    let peer = peer.clone();
                    ns.run_async(move || async move {
                        let h = netlink::connect()?;
                        netlink::delete_link(&h, &peer).await
                    })
                    .await
                    .map_err(|e| internal("remove the veth", e))?;
                }
            }
            Resource::PodTun { .. } | Resource::PendingTun { .. } => {}
        }
        rec.resources.retain(|r| r != &res);
        inner.put(rec)?;
    }
    if let Some(mut t) = t {
        t.members.remove(&rec.key);
        t.withdrawn.remove(&rec.key);
        if t.members.is_empty() {
            info!(tkey, "last member left; stopping the shared tunnel");
            stop(inner, t).await?;
        } else {
            put_tunnel(inner, &t)?;
        }
    }
    rec.tunnel = None;
    inner.put(rec)?;
    Ok(())
}

/// Restarts an active shared tunnel's client after a daemon restart. The
/// routing namespace and TUN are persistent, so members kept forwarding
/// state.
pub(crate) async fn restart(inner: &Arc<Inner>, t: &mut TunnelRecord) -> Result<(), CniError> {
    let rns = Netns::open(&t.netns_path).map_err(|e| internal("open the routing namespace", e))?;
    let fd = rns
        .run_async(|| async {
            let h = netlink::connect()?;
            if netlink::link(&h, TUN).await?.is_none() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "routing-namespace TUN is gone",
                ));
            }
            tun::reattach(TUN)
        })
        .await
        .map_err(|e| internal("reopen the routing-namespace TUN", e))?;
    let (sdk, events) = start_sdk(inner, t, fd)?;
    let m = monitor::spawn_tunnel(inner.clone(), t.key.clone(), events);
    inner.live().tunnels.insert(
        t.key.clone(),
        Running {
            sdk,
            monitor: Some(m),
        },
    );
    warn!(tkey = %t.key, "shared tunnel restarted after a daemon restart");
    Ok(())
}

/// Stops a shared tunnel that has no members, for recovery.
pub(crate) async fn stop_unused(inner: &Arc<Inner>, t: TunnelRecord) -> Result<(), CniError> {
    stop(inner, t).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::Mode;
    use crate::profile::tests::example;

    fn net(s: &str) -> Ipv6Net {
        s.parse().unwrap()
    }

    fn want() -> Vec<Ipv6Net> {
        vec![net("2001:db8:fe::/48"), net("2001:db8:ff::/48")]
    }

    #[test]
    fn a_healthy_outbound_path_has_no_problems() {
        let ours = [
            (net("2001:db8:fe::/48"), Some(7)),
            (net("2001:db8:ff::/48"), Some(7)),
        ];
        assert!(outbound_problems(TUN, Some((7, true)), &want(), &ours).is_empty());
    }

    #[test]
    fn a_missing_tun_is_reported_alone() {
        assert_eq!(
            outbound_problems(TUN, None, &want(), &[]),
            vec!["routing-namespace TUN ctun0 is missing"]
        );
    }

    #[test]
    fn a_down_tun_is_reported() {
        let ours = [
            (net("2001:db8:fe::/48"), Some(7)),
            (net("2001:db8:ff::/48"), Some(7)),
        ];
        assert_eq!(
            outbound_problems(TUN, Some((7, false)), &want(), &ours),
            vec!["routing-namespace TUN ctun0 is down"]
        );
    }

    #[test]
    fn a_missing_route_is_reported() {
        let ours = [(net("2001:db8:ff::/48"), Some(7))];
        assert_eq!(
            outbound_problems(TUN, Some((7, true)), &want(), &ours),
            vec!["outbound route 2001:db8:fe::/48 via ctun0 is missing"]
        );
    }

    #[test]
    fn a_route_through_another_interface_does_not_count() {
        let ours = [
            (net("2001:db8:fe::/48"), Some(9)),
            (net("2001:db8:ff::/48"), Some(7)),
        ];
        assert_eq!(
            outbound_problems(TUN, Some((7, true)), &want(), &ours),
            vec!["outbound route 2001:db8:fe::/48 via ctun0 is missing"]
        );
    }

    fn active() -> TunnelRecord {
        let profile = example("sh", Mode::Node);
        TunnelRecord {
            key: "sh-rev".into(),
            phase: TunnelPhase::Active,
            revision: profile.revision(),
            profile,
            connector: Some("c0".into()),
            netns_path: "/run/netns/test".into(),
            tun: TUN.into(),
            prefix: Some(net("2001:db8:20::/96")),
            client_address: Some("2001:db8:20::1".parse().unwrap()),
            routes: vec![net("2001:db8:ff::/48")],
            members: [("a".to_owned(), "2001:db8:20::2".parse().unwrap())].into(),
            withdrawn: Default::default(),
            needs_recreate: None,
        }
    }

    fn current() -> Network {
        Network::new(
            net("2001:db8:20::/96"),
            "2001:db8:20::1".parse().unwrap(),
            vec![net("2001:db8:ff::/48")],
        )
    }

    #[test]
    fn a_forwarding_client_on_its_assignment_admits() {
        let t = active();
        assert_eq!(not_admitting(&t, Some(&(State::Up, Some(current())))), None);
        assert_eq!(
            not_admitting(&t, Some(&(State::Fallback, Some(current())))),
            None,
            "a healthy fallback forwards"
        );
    }

    #[test]
    fn a_client_that_is_not_forwarding_does_not_admit() {
        let t = active();
        assert_eq!(
            not_admitting(&t, None).as_deref(),
            Some("shared tunnel is not running")
        );
        // Disconnected: reconnecting after the provider went away. The SDK
        // reports no network then, but the state alone must decide.
        for state in [State::Down, State::Connecting] {
            assert_eq!(
                not_admitting(&t, Some(&(state, None))),
                Some(format!("shared tunnel is {state}"))
            );
            assert!(not_admitting(&t, Some(&(state, Some(current())))).is_some());
        }
        // Restarting: a client started again after a daemon restart and not
        // up yet.
        assert!(not_admitting(&t, Some(&(State::Connecting, None))).is_some());
        for state in [State::Revoked, State::Replaced, State::Incompatible] {
            assert!(not_admitting(&t, Some(&(state, None))).is_some());
        }
    }

    #[test]
    fn a_forwarding_client_needs_a_current_assignment() {
        let t = active();
        assert_eq!(
            not_admitting(&t, Some(&(State::Up, None))).as_deref(),
            Some("shared tunnel has no assignment")
        );
        let moved = Network::new(
            net("2001:db8:77::/96"),
            "2001:db8:77::1".parse().unwrap(),
            vec![net("2001:db8:ff::/48")],
        );
        assert!(
            not_admitting(&t, Some(&(State::Up, Some(moved))))
                .unwrap()
                .contains("not reconciled")
        );
        let readdressed = Network::new(
            net("2001:db8:20::/96"),
            "2001:db8:20::9".parse().unwrap(),
            vec![net("2001:db8:ff::/48")],
        );
        assert!(not_admitting(&t, Some(&(State::Fallback, Some(readdressed)))).is_some());
    }
}
