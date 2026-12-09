// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The netlink operations the data paths use. Every function acts in the
//! namespace of the thread that opened the [`Handle`], so callers run them
//! inside [`crate::netns::Netns::run_async`].
//!
//! Routes and rules carry connect-cni's own protocol number, so what it
//! installed can be told apart from everything else and removed exactly.

use std::net::{IpAddr, Ipv6Addr};
use std::os::fd::RawFd;

use futures_util::{StreamExt, TryStreamExt};
use ipnet::Ipv6Net;
use rtnetlink::packet_core::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
};
use rtnetlink::packet_route::RouteNetlinkMessage;
use rtnetlink::packet_route::address::{AddressAttribute, AddressFlags, AddressHeaderFlags};
use rtnetlink::packet_route::link::{LinkAttribute, LinkFlags};
use rtnetlink::packet_route::route::{
    RouteAddress, RouteAttribute, RouteMessage, RouteProtocol, RouteScope,
};
use rtnetlink::packet_route::rule::{RuleAction, RuleAttribute, RuleMessage};
use rtnetlink::{Handle, IpVersion, LinkUnspec, LinkVeth, RouteMessageBuilder};

/// The protocol number on connect-cni's routes and rules.
pub const PROTOCOL: u8 = 243;

const ENODEV: i32 = 19;
const ESRCH: i32 = 3;
const EEXIST: i32 = 17;
const ENOENT: i32 = 2;
const EADDRNOTAVAIL: i32 = 99;

/// The main routing table.
pub const MAIN_TABLE: u32 = 254;

fn errno(e: &rtnetlink::Error) -> Option<i32> {
    match e {
        rtnetlink::Error::NetlinkError(m) => Some(-m.raw_code()),
        _ => None,
    }
}

fn io(what: impl std::fmt::Display, e: rtnetlink::Error) -> std::io::Error {
    match errno(&e) {
        Some(n) => std::io::Error::new(
            std::io::Error::from_raw_os_error(n).kind(),
            format!("{what}: {}", std::io::Error::from_raw_os_error(n)),
        ),
        None => std::io::Error::other(format!("{what}: {e}")),
    }
}

/// Opens a netlink connection in the current thread's namespace. The
/// connection task runs on the current runtime.
pub fn connect() -> std::io::Result<Handle> {
    let (conn, handle, _) = rtnetlink::new_connection()?;
    tokio::spawn(conn);
    Ok(handle)
}

/// What a link looks like.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// Its index.
    pub index: u32,
    /// Its MTU.
    pub mtu: Option<u32>,
    /// Whether it is administratively up.
    pub up: bool,
    /// Its hardware address, formatted as in a CNI result, if it has one.
    pub mac: Option<String>,
}

/// The link named `name`, if it exists.
pub async fn link(h: &Handle, name: &str) -> std::io::Result<Option<Link>> {
    match h
        .link()
        .get()
        .match_name(name.to_owned())
        .execute()
        .try_next()
        .await
    {
        Ok(Some(m)) => Ok(Some(Link {
            index: m.header.index,
            mtu: m.attributes.iter().find_map(|a| match a {
                LinkAttribute::Mtu(m) => Some(*m),
                _ => None,
            }),
            up: m.header.flags.contains(LinkFlags::Up),
            mac: m.attributes.iter().find_map(|a| match a {
                LinkAttribute::Address(octets) if !octets.is_empty() => {
                    Some(crate::cni::format_mac(octets))
                }
                _ => None,
            }),
        })),
        Ok(None) => Ok(None),
        Err(e) if errno(&e) == Some(ENODEV) => Ok(None),
        Err(e) => Err(io(format_args!("find link {name}"), e)),
    }
}

/// Sets a link's MTU and brings it up.
pub async fn set_mtu_up(h: &Handle, index: u32, mtu: u32) -> std::io::Result<()> {
    h.link()
        .set(LinkUnspec::new_with_index(index).mtu(mtu).up().build())
        .execute()
        .await
        .map_err(|e| io("set MTU and up", e))
}

/// Brings a link up.
pub async fn set_up(h: &Handle, index: u32) -> std::io::Result<()> {
    h.link()
        .set(LinkUnspec::new_with_index(index).up().build())
        .execute()
        .await
        .map_err(|e| io("bring link up", e))
}

/// Brings a link down, so it neither sends nor receives.
pub async fn set_down(h: &Handle, index: u32) -> std::io::Result<()> {
    h.link()
        .set(LinkUnspec::new_with_index(index).down().build())
        .execute()
        .await
        .map_err(|e| io("bring link down", e))
}

/// Deletes the link named `name`. A missing link is not an error.
pub async fn delete_link(h: &Handle, name: &str) -> std::io::Result<()> {
    let Some(l) = link(h, name).await? else {
        return Ok(());
    };
    match h.link().del(l.index).execute().await {
        Ok(()) => Ok(()),
        Err(e) if errno(&e) == Some(ENODEV) => Ok(()),
        Err(e) => Err(io(format_args!("delete link {name}"), e)),
    }
}

/// The name of the link at `index`, if one exists.
pub async fn link_name(h: &Handle, index: u32) -> std::io::Result<Option<String>> {
    match h.link().get().match_index(index).execute().try_next().await {
        Ok(Some(m)) => Ok(m.attributes.into_iter().find_map(|a| match a {
            LinkAttribute::IfName(n) => Some(n),
            _ => None,
        })),
        Ok(None) => Ok(None),
        Err(e) if errno(&e) == Some(ENODEV) => Ok(None),
        Err(e) => Err(io(format_args!("find link {index}"), e)),
    }
}

/// Renames the link at `index`, which must be down. Fails with
/// `AlreadyExists` if `name` is taken.
pub async fn rename_link(h: &Handle, index: u32, name: &str) -> std::io::Result<()> {
    h.link()
        .set(
            LinkUnspec::new_with_index(index)
                .name(name.to_owned())
                .build(),
        )
        .execute()
        .await
        .map_err(|e| io(format_args!("rename link {index} to {name}"), e))
}

/// Deletes the link at `index`. A missing link is not an error.
pub async fn delete_link_index(h: &Handle, index: u32) -> std::io::Result<()> {
    match h.link().del(index).execute().await {
        Ok(()) => Ok(()),
        Err(e) if errno(&e) == Some(ENODEV) => Ok(()),
        Err(e) => Err(io(format_args!("delete link {index}"), e)),
    }
}

/// Creates a veth pair `name`/`peer` here and moves `peer` into the
/// namespace open on `peer_ns`.
pub async fn add_veth(h: &Handle, name: &str, peer: &str, peer_ns: RawFd) -> std::io::Result<()> {
    h.link()
        .add(LinkVeth::new(name, peer).build())
        .execute()
        .await
        .map_err(|e| io(format_args!("create veth {name}"), e))?;
    let Some(p) = link(h, peer).await? else {
        return Err(std::io::Error::other("veth peer vanished"));
    };
    h.link()
        .set(
            LinkUnspec::new_with_index(p.index)
                .setns_by_fd(peer_ns)
                .build(),
        )
        .execute()
        .await
        .map_err(|e| io(format_args!("move {peer}"), e))
}

/// Writes a sysctl under `/proc/sys`, in the current thread's namespace.
pub fn sysctl(path: &str, value: &str) -> std::io::Result<()> {
    std::fs::write(format!("/proc/sys/{path}"), value)
        .map_err(|e| std::io::Error::new(e.kind(), format!("sysctl {path}: {e}")))
}

/// Turns off DAD, router advertisements and the automatic link-local
/// address on an interface, so a static address is usable at once, nothing
/// else configures it, and it sends no traffic of its own.
pub fn quiet_ipv6(ifname: &str) -> std::io::Result<()> {
    for (k, v) in [
        ("disable_ipv6", "0"),
        ("accept_dad", "0"),
        ("accept_ra", "0"),
        // No automatic link-local address, so the link sends no router
        // solicitation or MLD report from one. On a TUN those reach the SDK,
        // which drops them for a source outside the prefix. connect-cni
        // assigns the link-locals it routes through itself.
        ("addr_gen_mode", "1"),
    ] {
        sysctl(&format!("net/ipv6/conf/{ifname}/{k}"), v)?;
    }
    Ok(())
}

/// Adds `addr/plen` to the link without DAD. An address already there is
/// fine.
pub async fn add_address(h: &Handle, index: u32, addr: Ipv6Addr, plen: u8) -> std::io::Result<()> {
    let mut add = h.address().add(index, IpAddr::V6(addr), plen);
    let msg = add.message_mut();
    msg.header.flags |= AddressHeaderFlags::Nodad;
    msg.attributes
        .push(AddressAttribute::Flags(AddressFlags::Nodad));
    match add.execute().await {
        Ok(()) => Ok(()),
        Err(e) if errno(&e) == Some(EEXIST) => Ok(()),
        Err(e) => Err(io(format_args!("add address {addr}/{plen}"), e)),
    }
}

/// The IPv6 addresses on a link.
pub async fn addresses(h: &Handle, index: u32) -> std::io::Result<Vec<(Ipv6Addr, u8)>> {
    let msgs: Vec<_> = h
        .address()
        .get()
        .set_link_index_filter(index)
        .execute()
        .try_collect()
        .await
        .map_err(|e| io("list addresses", e))?;
    Ok(msgs
        .into_iter()
        .filter(|m| m.header.index == index)
        .filter_map(|m| {
            let plen = m.header.prefix_len;
            m.attributes.into_iter().find_map(|a| match a {
                AddressAttribute::Address(IpAddr::V6(a)) => Some((a, plen)),
                _ => None,
            })
        })
        .collect())
}

/// Removes `addr` from a link. A missing address is fine.
pub async fn delete_address(h: &Handle, index: u32, addr: Ipv6Addr) -> std::io::Result<()> {
    let msgs: Vec<_> = h
        .address()
        .get()
        .set_link_index_filter(index)
        .execute()
        .try_collect()
        .await
        .map_err(|e| io("list addresses", e))?;
    for m in msgs {
        let ours = m.header.index == index
            && m.attributes
                .iter()
                .any(|a| matches!(a, AddressAttribute::Address(IpAddr::V6(x)) if *x == addr));
        if ours {
            match h.address().del(m).execute().await {
                Ok(()) => {}
                Err(e) if errno(&e) == Some(EADDRNOTAVAIL) => {}
                Err(e) => return Err(io(format_args!("delete address {addr}"), e)),
            }
        }
    }
    Ok(())
}

/// One IPv6 route in the main table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteEntry {
    /// The destination.
    pub dst: Ipv6Net,
    /// The output interface.
    pub oif: Option<u32>,
    /// The next hop.
    pub via: Option<Ipv6Addr>,
    /// Whether connect-cni installed it.
    pub ours: bool,
    msg: RouteMessage,
}

/// The IPv6 unicast routes in the main table.
pub async fn routes(h: &Handle) -> std::io::Result<Vec<RouteEntry>> {
    let msgs: Vec<RouteMessage> = h
        .route()
        .get(RouteMessageBuilder::<Ipv6Addr>::new().build())
        .execute()
        .try_collect()
        .await
        .map_err(|e| io("list routes", e))?;
    Ok(msgs
        .into_iter()
        .filter_map(|m| {
            let table = m
                .attributes
                .iter()
                .find_map(|a| match a {
                    RouteAttribute::Table(t) => Some(*t),
                    _ => None,
                })
                .unwrap_or(u32::from(m.header.table));
            if table != MAIN_TABLE {
                return None;
            }
            let addr = m
                .attributes
                .iter()
                .find_map(|a| match a {
                    RouteAttribute::Destination(RouteAddress::Inet6(a)) => Some(*a),
                    _ => None,
                })
                .unwrap_or(Ipv6Addr::UNSPECIFIED);
            let dst = Ipv6Net::new(addr, m.header.destination_prefix_length).ok()?;
            Some(RouteEntry {
                dst,
                oif: m.attributes.iter().find_map(|a| match a {
                    RouteAttribute::Oif(i) => Some(*i),
                    _ => None,
                }),
                via: m.attributes.iter().find_map(|a| match a {
                    RouteAttribute::Gateway(RouteAddress::Inet6(g)) => Some(*g),
                    _ => None,
                }),
                ours: m.header.protocol == RouteProtocol::Other(PROTOCOL),
                msg: m,
            })
        })
        .collect())
}

/// How to reach a destination.
#[derive(Debug, Clone, Copy)]
pub struct RouteSpec {
    /// The destination.
    pub dst: Ipv6Net,
    /// The output interface.
    pub oif: u32,
    /// The next hop, if not on-link.
    pub via: Option<Ipv6Addr>,
    /// The preferred source.
    pub src: Option<Ipv6Addr>,
    /// The metric, when not the kernel's default (1024 for IPv6).
    pub metric: Option<u32>,
}

/// Adds a route beside any existing route, never in place of one. A route
/// already there through the same interface is fine: only connect-cni puts
/// routes on its interfaces.
pub async fn add_route(h: &Handle, r: RouteSpec) -> std::io::Result<()> {
    let mut b = RouteMessageBuilder::<Ipv6Addr>::new()
        .destination_prefix(r.dst.network(), r.dst.prefix_len())
        .output_interface(r.oif)
        .protocol(RouteProtocol::Other(PROTOCOL));
    b = match r.via {
        Some(g) => b.gateway(g).scope(RouteScope::Universe),
        None => b.scope(RouteScope::Link),
    };
    if let Some(s) = r.src {
        b = b.pref_source(s);
    }
    if let Some(m) = r.metric {
        b = b.priority(m);
    }
    let mut req = NetlinkMessage::from(RouteNetlinkMessage::NewRoute(b.build()));
    // No NLM_F_REPLACE: for IPv6 that would replace another interface's route
    // to the same destination. No NLM_F_EXCL: that would refuse a route
    // beside it.
    req.header.flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE;
    let mut resp = h
        .clone()
        .request(req)
        .map_err(|e| io(format_args!("route {}", r.dst), e))?;
    while let Some(m) = resp.next().await {
        if let NetlinkPayload::Error(e) = m.payload {
            let err = rtnetlink::Error::NetlinkError(e);
            if errno(&err) == Some(EEXIST) {
                return Ok(());
            }
            return Err(io(format_args!("route {}", r.dst), err));
        }
    }
    Ok(())
}

/// Removes connect-cni's routes to `dst` through `oif`. Missing routes are
/// fine.
pub async fn delete_route(h: &Handle, dst: Ipv6Net, oif: u32) -> std::io::Result<()> {
    for r in routes(h).await? {
        if r.ours && r.dst == dst && r.oif == Some(oif) {
            match h.route().del(r.msg).execute().await {
                Ok(()) => {}
                Err(e) if matches!(errno(&e), Some(ESRCH) | Some(ENOENT)) => {}
                Err(e) => return Err(io(format_args!("remove route {dst}"), e)),
            }
        }
    }
    Ok(())
}

/// What a rule does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleKind {
    /// Look up the main table.
    Main,
    /// Drop with an ICMP "administratively prohibited".
    Prohibit,
}

/// A policy rule for packets arriving on one interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSpec {
    /// Its priority: lower runs first.
    pub priority: u32,
    /// The input interface.
    pub iif: String,
    /// Match the source.
    pub src: Option<Ipv6Net>,
    /// Match the destination.
    pub dst: Option<Ipv6Net>,
    /// What it does.
    pub kind: RuleKind,
}

/// Adds a rule. An identical rule already there is fine.
pub async fn add_rule(h: &Handle, r: &RuleSpec) -> std::io::Result<()> {
    if rules(h).await?.contains(r) {
        return Ok(());
    }
    let mut req = h
        .rule()
        .add()
        .v6()
        .input_interface(r.iif.clone())
        .priority(r.priority);
    if let Some(s) = r.src {
        req = req.source_prefix(s.network(), s.prefix_len());
    }
    if let Some(d) = r.dst {
        req = req.destination_prefix(d.network(), d.prefix_len());
    }
    req = match r.kind {
        RuleKind::Main => req.table_id(MAIN_TABLE).action(RuleAction::ToTable),
        RuleKind::Prohibit => req.action(RuleAction::Prohibit),
    };
    req.message_mut()
        .attributes
        .push(RuleAttribute::Protocol(RouteProtocol::Other(PROTOCOL)));
    req.execute()
        .await
        .map_err(|e| io(format_args!("add rule on {}", r.iif), e))
}

async fn rule_messages(h: &Handle) -> std::io::Result<Vec<RuleMessage>> {
    h.rule()
        .get(IpVersion::V6)
        .execute()
        .try_collect()
        .await
        .map_err(|e| io("list rules", e))
}

fn parse_rule(m: &RuleMessage) -> Option<RuleSpec> {
    let mut iif = None;
    let mut priority = 0;
    let mut src = None;
    let mut dst = None;
    let mut ours = false;
    let mut table = u32::from(m.header.table);
    for a in &m.attributes {
        match a {
            RuleAttribute::Iifname(n) => iif = Some(n.clone()),
            RuleAttribute::Priority(p) => priority = *p,
            RuleAttribute::Source(IpAddr::V6(s)) => src = Ipv6Net::new(*s, m.header.src_len).ok(),
            RuleAttribute::Destination(IpAddr::V6(d)) => {
                dst = Ipv6Net::new(*d, m.header.dst_len).ok()
            }
            RuleAttribute::Protocol(RouteProtocol::Other(p)) if *p == PROTOCOL => ours = true,
            RuleAttribute::Table(t) => table = *t,
            _ => {}
        }
    }
    if !ours {
        return None;
    }
    let kind = match m.header.action {
        RuleAction::Prohibit => RuleKind::Prohibit,
        RuleAction::ToTable if table == MAIN_TABLE => RuleKind::Main,
        _ => return None,
    };
    Some(RuleSpec {
        priority,
        iif: iif?,
        src,
        dst,
        kind,
    })
}

/// connect-cni's IPv6 rules.
pub async fn rules(h: &Handle) -> std::io::Result<Vec<RuleSpec>> {
    Ok(rule_messages(h)
        .await?
        .iter()
        .filter_map(parse_rule)
        .collect())
}

/// Removes connect-cni's rules for packets arriving on `iif`.
pub async fn delete_rules(h: &Handle, iif: &str) -> std::io::Result<()> {
    for m in rule_messages(h).await? {
        if parse_rule(&m).is_some_and(|r| r.iif == iif) {
            match h.rule().del(m).execute().await {
                Ok(()) => {}
                Err(e) if matches!(errno(&e), Some(ENOENT) | Some(ESRCH)) => {}
                Err(e) => return Err(io(format_args!("remove rule on {iif}"), e)),
            }
        }
    }
    Ok(())
}
