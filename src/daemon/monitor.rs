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
//! CHECK then fails and diagnostics say why. A route the provider newly
//! advertises is installed on an active shared tunnel, so members that join
//! later receive it; existing members' results don't change. A terminal
//! state (revoked, replaced, incompatible) marks every attachment on the
//! client.

use std::collections::BTreeMap;
use std::net::Ipv6Addr;
use std::sync::Arc;

use datum_connect::{Events, Network, State};
use ipnet::Ipv6Net;
use tokio::task::JoinHandle;
use tracing::{info, warn};

use super::Inner;
use super::podnet;
use super::shared;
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

/// Routes in `wanted` that `installed` doesn't list. `wanted` comes from
/// [`routes::effective`], so it holds no route another one covers.
fn advertised(installed: &[Ipv6Net], wanted: &[Ipv6Net]) -> Vec<Ipv6Net> {
    wanted
        .iter()
        .filter(|w| !installed.contains(w))
        .copied()
        .collect()
}

/// Installs `dsts` toward the TUN in a shared tunnel's routing namespace
/// and returns those it installed. A route that fails stays out, so the
/// next reconcile retries it.
async fn install_tun_routes(netns_path: &str, dsts: Vec<Ipv6Net>) -> Vec<Ipv6Net> {
    let rns = match Netns::open(netns_path) {
        Ok(rns) => rns,
        Err(e) => {
            warn!(error = %e, "opening the routing namespace failed");
            return vec![];
        }
    };
    let r = rns
        .run_async(move || async move {
            let h = netlink::connect()?;
            let l = netlink::link(&h, super::shared::TUN)
                .await?
                .ok_or_else(|| std::io::Error::other("TUN vanished"))?;
            let mut done = Vec::new();
            for dst in dsts {
                let spec = netlink::RouteSpec {
                    dst,
                    oif: l.index,
                    via: None,
                    src: None,
                    metric: None,
                };
                match netlink::add_route(&h, spec).await {
                    Ok(()) => done.push(dst),
                    Err(e) => warn!(%dst, error = %e, "installing a route failed; will retry"),
                }
            }
            Ok(done)
        })
        .await;
    r.unwrap_or_else(|e| {
        warn!(error = %e, "installing routes failed; will retry");
        vec![]
    })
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

    // Members the new assignment can't carry. A member whose withdrawal
    // failed stays pending and is retried on the next pass.
    if t.prefix != Some(n.prefix) || t.client_address != Some(n.address) {
        info!(tkey, old = ?t.prefix, new = %n.prefix, "shared tunnel assignment changed");
        t.prefix = Some(n.prefix);
        t.client_address = Some(n.address);
        changed = true;
    }
    let mut dp = RoutingNs(&t.netns_path);
    let done =
        withdraw_displaced(&mut dp, &t.members, &t.withdrawn, n.prefix, Some(n.address)).await;
    changed |= !done.is_empty();
    t.withdrawn.extend(done);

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
        mark_carried(
            &t.members,
            &mut t.withdrawn,
            n.prefix,
            Some(n.address),
            &why,
        );
        t.routes.retain(|r| !gone.contains(r));
        changed = true;
    }

    // Routes the provider now advertises that the tunnel doesn't carry yet.
    // New members get them; existing members' results stay as committed.
    let added = advertised(&t.routes, &wanted);
    if !added.is_empty() {
        info!(tkey, routes = %list(&added), "provider advertised new routes for the shared tunnel");
        let installed = install_tun_routes(&t.netns_path, added).await;
        if !installed.is_empty() {
            t.routes.extend(installed);
            t.routes.sort();
            changed = true;
        }
    }
    if changed {
        let _ = inner.store.put_tunnel(&t);
    }
}

/// Members of a shared tunnel that the assignment `prefix` (with the
/// client's own `client_address`) can't carry and that aren't withdrawn yet,
/// with why.
fn pending_withdrawals(
    members: &BTreeMap<String, Ipv6Addr>,
    withdrawn: &BTreeMap<String, String>,
    prefix: Ipv6Net,
    client_address: Option<Ipv6Addr>,
) -> Vec<(String, Ipv6Addr, String)> {
    members
        .iter()
        .filter(|(k, _)| !withdrawn.contains_key(*k))
        .filter_map(|(k, a)| {
            shared::displaced(prefix, client_address, *a).map(|why| (k.clone(), *a, why))
        })
        .collect()
}

/// Marks every member the assignment still carries as withdrawn, with
/// `why`, unless it already is. A member still pending withdrawal is left
/// out, so recording it can't hide a failed withdrawal from the retry.
fn mark_carried(
    members: &BTreeMap<String, Ipv6Addr>,
    withdrawn: &mut BTreeMap<String, String>,
    prefix: Ipv6Net,
    client_address: Option<Ipv6Addr>,
    why: &str,
) {
    for (key, addr) in members {
        if shared::displaced(prefix, client_address, *addr).is_none() {
            withdrawn
                .entry(key.clone())
                .or_insert_with(|| why.to_owned());
        }
    }
}

/// Withdraws every pending member and returns those it withdrew, with why.
/// A member whose withdrawal fails is left out, so it stays pending; the
/// others, and members the assignment still carries, are untouched.
async fn withdraw_displaced(
    dp: &mut impl MemberDataplane,
    members: &BTreeMap<String, Ipv6Addr>,
    withdrawn: &BTreeMap<String, String>,
    prefix: Ipv6Net,
    client_address: Option<Ipv6Addr>,
) -> BTreeMap<String, String> {
    let mut done = BTreeMap::new();
    for (key, addr, why) in pending_withdrawals(members, withdrawn, prefix, client_address) {
        match withdraw_member(dp, &shared::peer_name(&key), addr).await {
            Ok(()) => {
                done.insert(key, why);
            }
            Err(e) => warn!(key, error = %e, "withdrawing a member failed; will retry"),
        }
    }
    done
}

/// The kernel steps that withdraw a shared member, in its tunnel's routing
/// namespace.
trait MemberDataplane {
    /// Stops the member's veth end from forwarding anything. A missing
    /// link already forwards nothing.
    async fn disable(&mut self, peer: &str) -> std::io::Result<()>;
    /// Removes the member's return route.
    async fn remove_return_route(&mut self, peer: &str, addr: Ipv6Addr) -> std::io::Result<()>;
    /// Removes the policy rules that restrict what the member may send.
    async fn remove_restrictions(&mut self, peer: &str) -> std::io::Result<()>;
}

/// Withdraws one member. Its veth stops forwarding before the rules that
/// restrict its traffic go, so it is never up and unrestricted; if
/// disabling fails, nothing else is removed.
async fn withdraw_member(
    dp: &mut impl MemberDataplane,
    peer: &str,
    addr: Ipv6Addr,
) -> std::io::Result<()> {
    dp.disable(peer).await?;
    dp.remove_return_route(peer, addr).await?;
    dp.remove_restrictions(peer).await
}

/// The real dataplane: a shared tunnel's routing namespace.
struct RoutingNs<'a>(&'a str);

impl RoutingNs<'_> {
    async fn run<F, Fut>(&self, f: F) -> std::io::Result<()>
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = std::io::Result<()>>,
    {
        Netns::open(self.0)?.run_async(f).await
    }
}

impl MemberDataplane for RoutingNs<'_> {
    async fn disable(&mut self, peer: &str) -> std::io::Result<()> {
        let peer = peer.to_owned();
        self.run(move || async move {
            let h = netlink::connect()?;
            match netlink::link(&h, &peer).await? {
                Some(l) => netlink::set_down(&h, l.index).await,
                None => Ok(()),
            }
        })
        .await
    }

    async fn remove_return_route(&mut self, peer: &str, addr: Ipv6Addr) -> std::io::Result<()> {
        let peer = peer.to_owned();
        self.run(move || async move {
            let h = netlink::connect()?;
            match netlink::link(&h, &peer).await? {
                Some(l) => {
                    netlink::delete_route(&h, Ipv6Net::new(addr, 128).unwrap_or_default(), l.index)
                        .await
                }
                None => Ok(()),
            }
        })
        .await
    }

    async fn remove_restrictions(&mut self, peer: &str) -> std::io::Result<()> {
        let peer = peer.to_owned();
        self.run(move || async move {
            let h = netlink::connect()?;
            netlink::delete_rules(&h, &peer).await
        })
        .await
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

    /// Records the kernel steps in order and fails those listed.
    #[derive(Default)]
    struct Fake {
        steps: Vec<String>,
        fail: Vec<String>,
    }

    impl Fake {
        fn step(&mut self, s: String) -> std::io::Result<()> {
            if self.fail.contains(&s) {
                return Err(std::io::Error::other(format!("{s} failed")));
            }
            self.steps.push(s);
            Ok(())
        }
    }

    impl MemberDataplane for Fake {
        async fn disable(&mut self, peer: &str) -> std::io::Result<()> {
            self.step(format!("disable {peer}"))
        }
        async fn remove_return_route(&mut self, peer: &str, _: Ipv6Addr) -> std::io::Result<()> {
            self.step(format!("route {peer}"))
        }
        async fn remove_restrictions(&mut self, peer: &str) -> std::io::Result<()> {
            self.step(format!("rules {peer}"))
        }
    }

    // Keys are hashes in practice; the peer name takes their first 12
    // characters.
    const KEEP: &str = "keep00000000-key";
    const MOVE: &str = "move00000000-key";
    const FAIL: &str = "fail00000000-key";

    fn members() -> BTreeMap<String, Ipv6Addr> {
        [
            (KEEP, "2001:db8:1::10"),
            (MOVE, "2001:db8:2::10"),
            (FAIL, "2001:db8:2::11"),
        ]
        .into_iter()
        .map(|(k, a)| (k.to_owned(), a.parse().unwrap()))
        .collect()
    }

    fn new_prefix() -> Ipv6Net {
        "2001:db8:1::/96".parse().unwrap()
    }

    #[tokio::test]
    async fn forwarding_is_disabled_before_restrictions_are_removed() {
        let mut dp = Fake::default();
        withdraw_member(&mut dp, "ccpeer", "2001:db8::10".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(dp.steps, ["disable ccpeer", "route ccpeer", "rules ccpeer"]);
    }

    #[tokio::test]
    async fn restrictions_stay_when_forwarding_cant_be_disabled() {
        let mut dp = Fake {
            fail: vec!["disable ccpeer".into()],
            ..Default::default()
        };
        withdraw_member(&mut dp, "ccpeer", "2001:db8::10".parse().unwrap())
            .await
            .unwrap_err();
        assert!(dp.steps.is_empty(), "{:?}", dp.steps);
    }

    #[tokio::test]
    async fn failed_cleanup_stays_pending_and_is_retried() {
        let members = members();
        let mut withdrawn = BTreeMap::new();
        let fail_peer = shared::peer_name(FAIL);
        let mut dp = Fake {
            fail: vec![format!("rules {fail_peer}")],
            ..Default::default()
        };
        let done = withdraw_displaced(&mut dp, &members, &withdrawn, new_prefix(), None).await;
        assert_eq!(done.keys().collect::<Vec<_>>(), [MOVE]);
        // Forwarding was disabled even though removing its rules failed.
        assert!(dp.steps.contains(&format!("disable {fail_peer}")));
        withdrawn.extend(done);

        let pending = pending_withdrawals(&members, &withdrawn, new_prefix(), None);
        assert_eq!(
            pending.iter().map(|p| p.0.as_str()).collect::<Vec<_>>(),
            [FAIL]
        );

        // The next pass retries only the pending member.
        let mut dp = Fake::default();
        let done = withdraw_displaced(&mut dp, &members, &withdrawn, new_prefix(), None).await;
        assert_eq!(done.keys().collect::<Vec<_>>(), [FAIL]);
        assert!(done[FAIL].contains("outside the new assignment"));
        assert!(
            dp.steps.iter().all(|s| s.ends_with(&fail_peer)),
            "{:?}",
            dp.steps
        );
        withdrawn.extend(done);
        assert!(pending_withdrawals(&members, &withdrawn, new_prefix(), None).is_empty());
    }

    #[tokio::test]
    async fn unaffected_members_keep_their_forwarding() {
        let members = members();
        let mut dp = Fake::default();
        let done =
            withdraw_displaced(&mut dp, &members, &BTreeMap::new(), new_prefix(), None).await;
        assert!(!done.contains_key(KEEP));
        let keep_peer = shared::peer_name(KEEP);
        assert!(
            dp.steps.iter().all(|s| !s.ends_with(&keep_peer)),
            "{:?}",
            dp.steps
        );
    }

    #[tokio::test]
    async fn a_member_on_the_client_address_is_withdrawn() {
        let members = members();
        let client = members[KEEP];
        let pending = pending_withdrawals(&members, &BTreeMap::new(), new_prefix(), Some(client));
        assert!(pending.iter().any(|p| p.0 == KEEP));
    }

    #[tokio::test]
    async fn a_route_withdrawal_does_not_hide_a_failed_member_withdrawal() {
        let members = members();
        let fail_peer = shared::peer_name(FAIL);
        let mut dp = Fake {
            fail: vec![format!("disable {fail_peer}")],
            ..Default::default()
        };
        let mut withdrawn =
            withdraw_displaced(&mut dp, &members, &BTreeMap::new(), new_prefix(), None).await;
        // The provider withdraws a route in the same pass.
        mark_carried(
            &members,
            &mut withdrawn,
            new_prefix(),
            None,
            "provider withdrew",
        );
        assert_eq!(withdrawn[KEEP], "provider withdrew");
        assert!(withdrawn[MOVE].contains("outside the new assignment"));
        assert!(!withdrawn.contains_key(FAIL));
        let pending = pending_withdrawals(&members, &withdrawn, new_prefix(), None);
        assert_eq!(
            pending.iter().map(|p| p.0.as_str()).collect::<Vec<_>>(),
            [FAIL]
        );
    }

    #[test]
    fn a_member_outside_the_assignment_is_displaced() {
        let prefix = new_prefix();
        let inside: Ipv6Addr = "2001:db8:1::10".parse().unwrap();
        assert!(shared::displaced(prefix, None, inside).is_none());
        assert!(shared::displaced(prefix, Some(inside), inside).is_some());
        assert!(shared::displaced(prefix, None, "2001:db8:2::10".parse().unwrap()).is_some());
    }

    #[test]
    fn advertised_routes() {
        let n = |s: &str| s.parse::<Ipv6Net>().unwrap();
        let (ff, fe) = (n("2001:db8:ff::/48"), n("2001:db8:fe::/48"));
        // Nothing new.
        assert!(advertised(&[ff], &[ff]).is_empty());
        // Addition.
        assert_eq!(advertised(&[ff], &[fe, ff]), vec![fe]);
        // Replacement, once the withdrawn route is gone from the record.
        assert_eq!(advertised(&[], &[fe]), vec![fe]);
        // Re-advertisement of a route withdrawn earlier.
        assert_eq!(advertised(&[fe], &[fe, ff]), vec![ff]);
        // A broader route that now covers an installed one.
        assert_eq!(
            advertised(&[ff], &[n("2001:db8::/32")]),
            vec![n("2001:db8::/32")]
        );
    }
}
