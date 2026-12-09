// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Helpers for the namespace integration tests.
//!
//! These tests change network namespaces, so they need CAP_NET_ADMIN and
//! CAP_SYS_ADMIN. They never need host root: `task test:ns` runs them inside
//! a new user, network and mount namespace (`unshare -rnm`), where they own
//! everything they touch. Without `CONNECT_CNI_NS_TESTS=1` they skip.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

pub mod env;

use std::net::{Ipv6Addr, SocketAddrV6, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::Duration;

use connect_cni::netns::{self, Netns};

/// Whether the namespace tests may run here.
pub fn enabled() -> bool {
    if std::env::var("CONNECT_CNI_NS_TESTS").as_deref() != Ok("1") {
        eprintln!("skipping: set CONNECT_CNI_NS_TESTS=1 inside `unshare -rnm` (task test:ns)");
        return false;
    }
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_test_writer()
        .try_init();
    true
}

/// Brings up loopback in the test's own namespace, where the providers
/// listen.
pub async fn host_loopback_up() {
    let h = connect_cni::netlink::connect().expect("netlink");
    if let Some(lo) = connect_cni::netlink::link(&h, "lo").await.expect("lo") {
        connect_cni::netlink::set_up(&h, lo.index)
            .await
            .expect("lo up");
    }
}

/// A namespace standing in for a pod sandbox, bind-mounted like a
/// runtime's `/var/run/netns/<id>`.
pub struct Sandbox {
    pub path: PathBuf,
    pub ns: Netns,
}

impl Sandbox {
    pub async fn new(dir: &Path, name: &str) -> Sandbox {
        let path = dir.join(name);
        let ns = netns::create_persistent(&path)
            .await
            .expect("create sandbox");
        ns.run_async(|| async {
            let h = connect_cni::netlink::connect()?;
            if let Some(lo) = connect_cni::netlink::link(&h, "lo").await? {
                connect_cni::netlink::set_up(&h, lo.index).await?;
            }
            Ok(())
        })
        .await
        .expect("loopback up");
        Sandbox { path, ns }
    }

    pub fn path_str(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }

    /// Sends one UDP datagram from `src` to `dst` and waits for one reply
    /// on the same socket. Returns the reply's payload and sender. Both
    /// ends use port 4000: the test provider's echo swaps addresses, not
    /// ports.
    pub async fn udp_exchange(
        &self,
        src: Ipv6Addr,
        dst: Ipv6Addr,
        payload: Vec<u8>,
    ) -> std::io::Result<(Vec<u8>, Ipv6Addr)> {
        self.ns
            .run(move || {
                let s = UdpSocket::bind(SocketAddrV6::new(src, 4000, 0, 0))?;
                s.set_read_timeout(Some(Duration::from_secs(5)))?;
                s.send_to(&payload, SocketAddrV6::new(dst, 4000, 0, 0))?;
                let mut buf = [0u8; 2048];
                let (n, from) = s.recv_from(&mut buf)?;
                let from = match from {
                    std::net::SocketAddr::V6(a) => *a.ip(),
                    std::net::SocketAddr::V4(_) => Ipv6Addr::UNSPECIFIED,
                };
                Ok((buf[..n].to_vec(), from))
            })
            .await
    }

    /// Sends a datagram from `src` without waiting for an answer.
    pub async fn udp_send(
        &self,
        src: Ipv6Addr,
        dst: Ipv6Addr,
        payload: Vec<u8>,
    ) -> std::io::Result<()> {
        self.ns
            .run(move || {
                let s = UdpSocket::bind(SocketAddrV6::new(src, 0, 0, 0))?;
                s.send_to(&payload, SocketAddrV6::new(dst, 4000, 0, 0))?;
                Ok(())
            })
            .await
    }

    /// Binds a UDP socket on `addr:port` in the sandbox and waits for one
    /// datagram.
    pub fn udp_listen(
        &self,
        addr: Ipv6Addr,
        port: u16,
    ) -> std::thread::JoinHandle<std::io::Result<(Vec<u8>, Ipv6Addr)>> {
        let ns = self.ns.try_clone().expect("clone ns");
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let h = std::thread::spawn(move || {
            nix::sched::setns(&ns, nix::sched::CloneFlags::CLONE_NEWNET)?;
            let s = UdpSocket::bind(SocketAddrV6::new(addr, port, 0, 0));
            let s = match s {
                Ok(s) => {
                    let _ = ready_tx.send(());
                    s
                }
                Err(e) => {
                    let _ = ready_tx.send(());
                    return Err(e);
                }
            };
            s.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut buf = [0u8; 2048];
            let (n, from) = s.recv_from(&mut buf)?;
            let from = match from {
                std::net::SocketAddr::V6(a) => *a.ip(),
                std::net::SocketAddr::V4(_) => Ipv6Addr::UNSPECIFIED,
            };
            Ok((buf[..n].to_vec(), from))
        });
        let _ = ready_rx.recv_timeout(Duration::from_secs(5));
        h
    }

    /// The sandbox's IPv6 routes in the main table.
    pub async fn routes(&self) -> Vec<connect_cni::netlink::RouteEntry> {
        self.ns
            .run_async(|| async {
                let h = connect_cni::netlink::connect()?;
                connect_cni::netlink::routes(&h).await
            })
            .await
            .expect("list routes")
    }

    /// Whether a link exists in the sandbox.
    pub async fn has_link(&self, name: &str) -> bool {
        let name = name.to_owned();
        self.ns
            .run_async(move || async move {
                let h = connect_cni::netlink::connect()?;
                Ok(connect_cni::netlink::link(&h, &name).await?.is_some())
            })
            .await
            .expect("find link")
    }

    /// A link's hardware address in the sandbox, as a CNI result writes it.
    pub async fn mac(&self, name: &str) -> Option<String> {
        let name = name.to_owned();
        self.ns
            .run_async(move || async move {
                let h = connect_cni::netlink::connect()?;
                Ok(connect_cni::netlink::link(&h, &name)
                    .await?
                    .and_then(|l| l.mac))
            })
            .await
            .expect("find link")
    }

    /// Gives the sandbox a stand-in primary network: a dummy `eth0` with
    /// `fd00:10::5/64` and a default route through `fd00:10::1`.
    pub async fn add_primary(&self) {
        self.ns
            .run_async(|| async {
                let h = connect_cni::netlink::connect()?;
                h.link()
                    .add(rtnetlink::LinkDummy::new("eth0").build())
                    .execute()
                    .await
                    .map_err(std::io::Error::other)?;
                let l = connect_cni::netlink::link(&h, "eth0").await?.expect("eth0");
                connect_cni::netlink::quiet_ipv6("eth0")?;
                connect_cni::netlink::set_up(&h, l.index).await?;
                connect_cni::netlink::add_address(&h, l.index, "fd00:10::5".parse().unwrap(), 64)
                    .await?;
                h.route()
                    .add(
                        rtnetlink::RouteMessageBuilder::<Ipv6Addr>::new()
                            .output_interface(l.index)
                            .gateway("fd00:10::1".parse().unwrap())
                            .build(),
                    )
                    .execute()
                    .await
                    .map_err(std::io::Error::other)
            })
            .await
            .expect("primary network");
    }

    /// The sandbox's default routes, as (interface index, metric).
    pub async fn default_routes(&self) -> Vec<(Option<u32>, bool)> {
        self.routes()
            .await
            .into_iter()
            .filter(|r| r.dst.prefix_len() == 0)
            .map(|r| (r.oif, r.ours))
            .collect()
    }

    /// The index of a link in the sandbox.
    pub async fn index(&self, name: &str) -> u32 {
        let name = name.to_owned();
        self.ns
            .run_async(move || async move {
                let h = connect_cni::netlink::connect()?;
                Ok(connect_cni::netlink::link(&h, &name)
                    .await?
                    .expect("link")
                    .index)
            })
            .await
            .unwrap()
    }

    /// Adds an address to an interface in the sandbox, as a workload with
    /// CAP_NET_ADMIN could.
    pub async fn add_address(&self, ifname: &str, addr: Ipv6Addr) {
        let ifname = ifname.to_owned();
        self.ns
            .run_async(move || async move {
                let h = connect_cni::netlink::connect()?;
                let l = connect_cni::netlink::link(&h, &ifname)
                    .await?
                    .expect("link");
                connect_cni::netlink::add_address(&h, l.index, addr, 128).await
            })
            .await
            .expect("add address");
    }

    pub async fn remove(self) {
        drop(self.ns);
        netns::remove_persistent(&self.path).expect("remove sandbox");
    }
}

/// Builds a raw IPv6/UDP packet from `src:sport` to `dst:dport`.
pub fn udp_packet(src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let mut p = Vec::with_capacity(40 + udp_len);
    p.extend_from_slice(&[0x60, 0, 0, 0]);
    p.extend_from_slice(&(udp_len as u16).to_be_bytes());
    p.push(17);
    p.push(64);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    p.extend_from_slice(&sport.to_be_bytes());
    p.extend_from_slice(&dport.to_be_bytes());
    p.extend_from_slice(&(udp_len as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(payload);
    // UDP over IPv6 needs a checksum.
    let mut sum: u32 = 0;
    let mut add = |b: &[u8]| {
        for c in b.chunks(2) {
            let w = if c.len() == 2 {
                u16::from_be_bytes([c[0], c[1]])
            } else {
                u16::from(c[0]) << 8
            };
            sum += u32::from(w);
        }
    };
    add(&src.octets());
    add(&dst.octets());
    add(&(udp_len as u32).to_be_bytes());
    add(&[0, 0, 0, 17]);
    add(&p[40..]);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let mut ck = !(sum as u16);
    if ck == 0 {
        ck = 0xffff;
    }
    p[46..48].copy_from_slice(&ck.to_be_bytes());
    p
}

/// The source and destination of an IPv6 packet.
pub fn addrs(p: &[u8]) -> (Ipv6Addr, Ipv6Addr) {
    let mut s = [0u8; 16];
    let mut d = [0u8; 16];
    s.copy_from_slice(&p[8..24]);
    d.copy_from_slice(&p[24..40]);
    (Ipv6Addr::from(s), Ipv6Addr::from(d))
}
