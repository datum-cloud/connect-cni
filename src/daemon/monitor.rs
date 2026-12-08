// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Watching SDK clients and reconciling their assignment with committed
//! results.
//!
//! A monitor reads its client's events and, on a timer, the client's live
//! network snapshot, so a lagging subscriber still converges. A reconnect
//! that keeps the assignment, or a move to the HTTP/2 fallback, changes
//! nothing. When a new prefix excludes a member's address, the address
//! moves, or the provider withdraws a route a result lists, the affected
//! forwarding is withdrawn and the attachment is marked for recreation:
//! CHECK then fails and diagnostics say why. A terminal state (revoked,
//! replaced, incompatible) marks every attachment on the client.

use std::sync::Arc;

use datum_connect::{Events, Network, State};
use ipnet::Ipv6Net;
use tokio::task::JoinHandle;
use tracing::{info, warn};

use super::Inner;
use super::podnet;
use crate::journal::{Phase, TunnelPhase};
use crate::netlink;
use crate::netns::{self, Netns};
use crate::routes;

#[derive(Clone, Copy)]
enum Target<'a> {
    Attachment(&'a str),
    Tunnel(&'a str),
}

fn client_of(inner: &Inner, t: Target<'_>) -> Option<datum_connect::Client> {
    let live = inner.live();
    match t {
        Target::Attachment(k) => live.attachments.get(k).map(|r| r.sdk.client().clone()),
        Target::Tunnel(k) => live.tunnels.get(k).map(|r| r.sdk.client().clone()),
    }
}

async fn watch(inner: Arc<Inner>, key: String, mut events: Events, tunnel: bool) {
    let mut tick = tokio::time::interval(inner.cfg.reconcile_interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    fn target(k: &str, tunnel: bool) -> Target<'_> {
        if tunnel {
            Target::Tunnel(k)
        } else {
            Target::Attachment(k)
        }
    }
    let target = |k| target(k, tunnel);
    loop {
        let (state, network, error) = tokio::select! {
            e = events.recv() => match e {
                Some(e) => (e.state, e.network, e.error.map(|e| e.to_string())),
                None => return,
            },
            _ = tick.tick() => {
                let Some(c) = client_of(&inner, target(&key)) else { continue };
                (c.state(), c.network(), None)
            }
        };
        match state {
            State::Up | State::Fallback => {
                if let Some(n) = network {
                    reconcile(&inner, target(&key), &n).await;
                }
            }
            s if s.is_terminal() => {
                let why = format!(
                    "tunnel {s}{}",
                    error.map(|e| format!(": {e}")).unwrap_or_default()
                );
                warn!(key, why, "tunnel ended for good");
                mark_failed(&inner, target(&key), why).await;
                return;
            }
            State::Down => {
                if let Some(e) = error {
                    note_error(&inner, target(&key), e).await;
                }
            }
            _ => {}
        }
    }
}

/// Watches a dedicated attachment's client.
pub(crate) fn spawn_attachment(inner: Arc<Inner>, key: String, events: Events) -> JoinHandle<()> {
    tokio::spawn(watch(inner, key, events, false))
}

/// Watches a shared tunnel's client.
pub(crate) fn spawn_tunnel(inner: Arc<Inner>, key: String, events: Events) -> JoinHandle<()> {
    tokio::spawn(watch(inner, key, events, true))
}

async fn note_error(inner: &Arc<Inner>, t: Target<'_>, e: String) {
    if let Target::Attachment(key) = t {
        let _g = inner.lock_attachment(key).await;
        if let Ok(Some(mut rec)) = inner.store.attachment(key)
            && rec.phase == Phase::Committed
            && rec.health.last_error.as_ref() != Some(&e)
        {
            rec.health.last_error = Some(e);
            let _ = inner.put(&rec);
        }
    }
}

async fn mark_failed(inner: &Arc<Inner>, t: Target<'_>, why: String) {
    match t {
        Target::Attachment(key) => {
            let _g = inner.lock_attachment(key).await;
            if let Ok(Some(mut rec)) = inner.store.attachment(key)
                && rec.phase == Phase::Committed
            {
                rec.health.needs_recreate.get_or_insert(why);
                let _ = inner.put(&rec);
            }
        }
        Target::Tunnel(key) => {
            let _g = inner.lock_tunnel(key).await;
            if let Ok(Some(mut tr)) = inner.store.tunnel(key) {
                tr.needs_recreate.get_or_insert(why);
                let _ = inner.store.put_tunnel(&tr);
            }
        }
    }
}

/// Routes in `committed` that no route in `wanted` covers.
fn withdrawn(committed: &[Ipv6Net], wanted: &[Ipv6Net]) -> Vec<Ipv6Net> {
    committed
        .iter()
        .filter(|c| !wanted.iter().any(|w| w.contains(*c)))
        .copied()
        .collect()
}

async fn reconcile(inner: &Arc<Inner>, t: Target<'_>, n: &Network) {
    match t {
        Target::Attachment(key) => reconcile_attachment(inner, key, n).await,
        Target::Tunnel(key) => reconcile_tunnel(inner, key, n).await,
    }
}

async fn reconcile_attachment(inner: &Arc<Inner>, key: &str, n: &Network) {
    let _g = inner.lock_attachment(key).await;
    let Ok(Some(mut rec)) = inner.store.attachment(key) else {
        return;
    };
    if rec.phase != Phase::Committed {
        return;
    }
    let mut changed = rec.health.last_error.take().is_some();
    if rec.health.needs_recreate.is_none() {
        let (gone, why) = if Some(n.address) != rec.address {
            (
                rec.routes.clone(),
                Some(format!(
                    "assigned address changed from {} to {}",
                    rec.address.map(|a| a.to_string()).unwrap_or_default(),
                    n.address
                )),
            )
        } else {
            let wanted = routes::effective(&n.routes, &rec.profile.routes);
            let gone = withdrawn(&rec.routes, &wanted);
            let why = (!gone.is_empty()).then(|| format!("provider withdrew {}", list(&gone)));
            (gone, why)
        };
        if let Some(why) = why {
            warn!(key, why, "attachment can no longer honor its result");
            if let Some(ns) = netns::reopen(&rec.netns_path, rec.netns_id).ok().flatten() {
                let ifname = rec.ifname.clone();
                if let Err(e) = ns
                    .run_async(move || async move {
                        let h = netlink::connect()?;
                        podnet::withdraw(&h, &ifname, &gone).await
                    })
                    .await
                {
                    warn!(key, error = %e, "withdrawing routes failed");
                }
            }
            rec.health.needs_recreate = Some(why);
            changed = true;
        }
    }
    if changed {
        let _ = inner.put(&rec);
    }
}

fn list(v: &[Ipv6Net]) -> String {
    v.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

async fn reconcile_tunnel(inner: &Arc<Inner>, tkey: &str, n: &Network) {
    let _g = inner.lock_tunnel(tkey).await;
    let Ok(Some(mut t)) = inner.store.tunnel(tkey) else {
        return;
    };
    if t.phase != TunnelPhase::Active {
        return;
    }
    let mut changed = false;

    // Members the new assignment can't carry.
    if t.prefix != Some(n.prefix) || t.client_address != Some(n.address) {
        info!(tkey, old = ?t.prefix, new = %n.prefix, "shared tunnel assignment changed");
        for (key, addr) in t.members.clone() {
            if t.withdrawn.contains_key(&key) {
                continue;
            }
            if !routes::is_member_address(n.prefix, addr) || addr == n.address {
                let why = format!(
                    "member address {addr} is outside the new assignment {}",
                    n.prefix
                );
                withdraw_member(&t.netns_path, &key, addr).await;
                t.withdrawn.insert(key, why);
            }
        }
        t.prefix = Some(n.prefix);
        t.client_address = Some(n.address);
        changed = true;
    }

    // Routes the provider no longer advertises.
    let wanted = routes::effective(&n.routes, &t.profile.routes);
    let gone = withdrawn(&t.routes, &wanted);
    if !gone.is_empty() {
        warn!(tkey, routes = %list(&gone), "provider withdrew routes the shared tunnel serves");
        if let Ok(rns) = Netns::open(&t.netns_path) {
            let g = gone.clone();
            let _ = rns
                .run_async(move || async move {
                    let h = netlink::connect()?;
                    podnet::withdraw(&h, super::shared::TUN, &g).await
                })
                .await;
        }
        let why = format!("provider withdrew {}", list(&gone));
        for key in t.members.keys() {
            t.withdrawn
                .entry(key.clone())
                .or_insert_with(|| why.clone());
        }
        t.routes.retain(|r| !gone.contains(r));
        changed = true;
    }
    if changed {
        let _ = inner.store.put_tunnel(&t);
    }
}

/// Removes a member's return route and source rules in the routing
/// namespace, so nothing is forwarded to or from its address.
async fn withdraw_member(netns_path: &str, key: &str, addr: std::net::Ipv6Addr) {
    let Ok(rns) = Netns::open(netns_path) else {
        return;
    };
    let peer = format!("cc{}", &key[..12]);
    let r = rns
        .run_async(move || async move {
            let h = netlink::connect()?;
            netlink::delete_rules(&h, &peer).await?;
            if let Some(l) = netlink::link(&h, &peer).await? {
                netlink::delete_route(&h, Ipv6Net::new(addr, 128).unwrap_or_default(), l.index)
                    .await?;
            }
            Ok(())
        })
        .await;
    if let Err(e) = r {
        warn!(key, error = %e, "withdrawing a member failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn withdrawn_routes() {
        let n = |s: &str| s.parse::<Ipv6Net>().unwrap();
        assert!(withdrawn(&[n("2001:db8:ff::/48")], &[n("2001:db8::/32")]).is_empty());
        assert_eq!(
            withdrawn(
                &[n("2001:db8:ff::/48"), n("2001:db8:fe::/48")],
                &[n("2001:db8:ff::/48")]
            ),
            vec![n("2001:db8:fe::/48")]
        );
    }
}
