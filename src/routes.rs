// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Route policy and shared-mode address allocation.
//!
//! The routes installed for an attachment are the intersection of what the
//! provider advertises and what the profile permits, minus what the profile
//! excludes. Without the profile's default-route consent, a default route,
//! or any route broad enough to stand in for one, is never installed, so an
//! advertisement of `::/0` alone leaves the workload's primary routing alone.

use std::collections::BTreeSet;
use std::net::Ipv6Addr;

use ipnet::Ipv6Net;

use crate::profile::RoutePolicy;

/// Routes shorter than this are default-like: they need the profile's
/// default-route consent, like `::/0` itself.
pub const BROADEST_WITHOUT_CONSENT: u8 = 16;

/// The routes to install: advertised ∩ permitted, minus excluded, minus
/// default-like routes unless consented, without duplicates or routes
/// another one already covers. Sorted.
pub fn effective(advertised: &[Ipv6Net], policy: &RoutePolicy) -> Vec<Ipv6Net> {
    let mut out: Vec<Ipv6Net> = Vec::new();
    for a in advertised.iter().map(Ipv6Net::trunc) {
        for p in policy.permitted.iter().map(Ipv6Net::trunc) {
            let i = if p.contains(&a) {
                a
            } else if a.contains(&p) {
                p
            } else {
                continue;
            };
            for piece in subtract_all(i, &policy.excluded) {
                if piece.prefix_len() < BROADEST_WITHOUT_CONSENT && !policy.default_route {
                    continue;
                }
                out.push(piece);
            }
        }
    }
    minimal(out)
}

/// Removes duplicates and routes another route in the set covers.
fn minimal(mut v: Vec<Ipv6Net>) -> Vec<Ipv6Net> {
    v.sort_by_key(|n| (n.prefix_len(), n.network()));
    let mut out: Vec<Ipv6Net> = Vec::new();
    for n in v {
        if !out.iter().any(|o| o.contains(&n)) {
            out.push(n);
        }
    }
    out.sort();
    out
}

/// `net` minus every prefix in `excluded`, as the fewest prefixes.
fn subtract_all(net: Ipv6Net, excluded: &[Ipv6Net]) -> Vec<Ipv6Net> {
    let mut pieces = vec![net];
    for e in excluded.iter().map(Ipv6Net::trunc) {
        pieces = pieces.into_iter().flat_map(|p| subtract(p, e)).collect();
    }
    pieces
}

fn subtract(net: Ipv6Net, e: Ipv6Net) -> Vec<Ipv6Net> {
    if e.contains(&net) {
        return vec![];
    }
    if !net.contains(&e) {
        return vec![net];
    }
    // e is strictly inside net: keep the half without e whole, recurse into
    // the other.
    let mut out = Vec::new();
    let mut cur = net;
    while cur.prefix_len() < e.prefix_len() {
        let Ok(halves) = cur.subnets(cur.prefix_len() + 1) else {
            break;
        };
        let halves: Vec<Ipv6Net> = halves.collect();
        let (with, without) = if halves[0].contains(&e) {
            (halves[0], halves[1])
        } else {
            (halves[1], halves[0])
        };
        out.push(without);
        cur = with;
    }
    out.sort();
    out
}

/// The address the SDK client itself uses in `prefix`: the first after the
/// prefix's own, or the prefix's own for a /128.
pub fn client_address(prefix: Ipv6Net) -> Ipv6Addr {
    let base = u128::from(prefix.network());
    if prefix.prefix_len() < 128 {
        Ipv6Addr::from(base + 1)
    } else {
        prefix.network()
    }
}

/// Allocates the lowest free member address in `prefix`. The prefix's own
/// address, the client's address and every address in `taken` are never
/// handed out. `None` when no address is left. The caller caps members.
pub fn allocate(prefix: Ipv6Net, taken: &BTreeSet<Ipv6Addr>) -> Option<Ipv6Addr> {
    if prefix.prefix_len() >= 127 {
        return None;
    }
    let base = u128::from(prefix.network());
    let size: u128 = if prefix.prefix_len() == 0 {
        u128::MAX
    } else {
        1u128 << (128 - prefix.prefix_len())
    };
    // Members start at base+2; look one past every taken address at most.
    let limit = size.min(2 + taken.len() as u128 + 1);
    (2..limit)
        .map(|i| Ipv6Addr::from(base + i))
        .find(|a| !taken.contains(a))
}

/// Whether `addr` is a valid member address in `prefix`.
pub fn is_member_address(prefix: Ipv6Net, addr: Ipv6Addr) -> bool {
    prefix.contains(&addr) && addr != prefix.network() && addr != client_address(prefix)
}

/// The members' addresses as a set.
pub fn taken<'a>(addrs: impl IntoIterator<Item = &'a Ipv6Addr>) -> BTreeSet<Ipv6Addr> {
    addrs.into_iter().copied().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Ipv6Net {
        s.parse().unwrap()
    }

    fn policy(permitted: &[&str], excluded: &[&str], default_route: bool) -> RoutePolicy {
        RoutePolicy {
            permitted: permitted.iter().map(|s| n(s)).collect(),
            excluded: excluded.iter().map(|s| n(s)).collect(),
            default_route,
        }
    }

    #[test]
    fn intersection_takes_the_narrower_side() {
        let p = policy(&["2001:db8:ff::/48", "2001:db8:aa:1::/64"], &[], false);
        let adv = [
            n("2001:db8:ff:1::/64"),
            n("2001:db8:aa::/48"),
            n("2001:db8:bb::/48"),
        ];
        assert_eq!(
            effective(&adv, &p),
            vec![n("2001:db8:aa:1::/64"), n("2001:db8:ff:1::/64")]
        );
    }

    #[test]
    fn empty_sets_are_valid() {
        assert!(effective(&[], &policy(&["::/0"], &[], true)).is_empty());
        assert!(effective(&[n("2001:db8::/32")], &policy(&[], &[], false)).is_empty());
    }

    #[test]
    fn default_route_needs_consent() {
        let adv = [n("::/0")];
        assert!(effective(&adv, &policy(&["::/0"], &[], false)).is_empty());
        assert_eq!(
            effective(&adv, &policy(&["::/0"], &[], true)),
            vec![n("::/0")]
        );
        // A route broad enough to replace the default needs it too.
        assert!(effective(&[n("::/1"), n("8000::/1")], &policy(&["::/0"], &[], false)).is_empty());
        // Narrow routes under a ::/0 permit are fine without it.
        assert_eq!(
            effective(
                &[n("::/0"), n("2001:db8:ff::/48")],
                &policy(&["::/0"], &[], false)
            ),
            vec![n("2001:db8:ff::/48")]
        );
    }

    #[test]
    fn excluded_ranges_are_carved_out() {
        let p = policy(&["2001:db8::/32"], &["2001:db8:8000::/33"], false);
        assert_eq!(
            effective(&[n("2001:db8::/32")], &p),
            vec![n("2001:db8::/33")]
        );
        let p = policy(&["2001:db8::/32"], &["2001:db8::/32"], false);
        assert!(effective(&[n("2001:db8::/32")], &p).is_empty());
        let p = policy(&["2001:db8::/32"], &["2001:db8:0:1::/64"], false);
        let got = effective(&[n("2001:db8::/32")], &p);
        assert_eq!(got.len(), 32);
        assert!(got.iter().all(|g| !g.contains(&n("2001:db8:0:1::/64"))));
        assert!(got.iter().any(|g| g.contains(&n("2001:db8:ffff::/48"))));
    }

    #[test]
    fn covered_routes_collapse() {
        let p = policy(&["2001:db8::/32"], &[], false);
        assert_eq!(
            effective(
                &[n("2001:db8:1::/48"), n("2001:db8::/32"), n("2001:db8::/32")],
                &p
            ),
            vec![n("2001:db8::/32")]
        );
    }

    #[test]
    fn allocation_skips_reserved_addresses() {
        let prefix = n("2001:db8:1::/96");
        let mut t = BTreeSet::from([client_address(prefix)]);
        let a = allocate(prefix, &t).unwrap();
        assert_eq!(a, "2001:db8:1::2".parse::<Ipv6Addr>().unwrap());
        t.insert(a);
        let b = allocate(prefix, &t).unwrap();
        assert_eq!(b, "2001:db8:1::3".parse::<Ipv6Addr>().unwrap());
        t.remove(&a);
        t.insert(b);
        assert_eq!(allocate(prefix, &t), Some(a));
        assert!(!is_member_address(prefix, client_address(prefix)));
        assert!(!is_member_address(prefix, prefix.network()));
        assert!(is_member_address(prefix, a));
    }

    #[test]
    fn allocation_exhausts() {
        // A /126 has four addresses: the prefix's, the client's and two.
        let prefix = n("2001:db8:1::/126");
        let mut t = BTreeSet::from([client_address(prefix)]);
        for _ in 0..2 {
            t.insert(allocate(prefix, &t).unwrap());
        }
        assert_eq!(allocate(prefix, &t), None);
        assert_eq!(allocate(n("2001:db8::1/128"), &BTreeSet::new()), None);
        assert_eq!(allocate(n("2001:db8::/127"), &BTreeSet::new()), None);
    }
}
