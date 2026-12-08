// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Persistent TUN interfaces, framed as the SDK's `Device::from_fd` needs:
//! `IFF_TUN | IFF_NO_PI`, without `IFF_VNET_HDR`.
//!
//! The interface is persistent, so it outlives the descriptor: after a
//! daemon restart the daemon opens it again by name in the same namespace
//! and the workload keeps its interface. It must be called on a thread that
//! is in the target namespace (see [`crate::netns::Netns::run`]).

use std::fs::OpenOptions;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;

const IFF_TUN: i16 = 0x0001;
const IFF_NO_PI: i16 = 0x1000;
const IFF_TUN_EXCL: i16 = -0x8000; // 0x8000 as i16
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const TUNSETPERSIST: libc::c_ulong = 0x4004_54cb;

#[repr(C)]
struct IfReq {
    name: [u8; libc::IFNAMSIZ],
    flags: i16,
    _pad: [u8; 22],
}

fn ifreq(name: &str, flags: i16) -> io::Result<IfReq> {
    if name.is_empty() || name.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bad interface name",
        ));
    }
    let mut req = IfReq {
        name: [0; libc::IFNAMSIZ],
        flags,
        _pad: [0; 22],
    };
    req.name[..name.len()].copy_from_slice(name.as_bytes());
    Ok(req)
}

fn open_tun(name: &str, flags: i16) -> io::Result<OwnedFd> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC)
        .open("/dev/net/tun")?;
    let mut req = ifreq(name, flags)?;
    // SAFETY: TUNSETIFF reads and writes a struct ifreq, which IfReq lays
    // out exactly, and the descriptor is open.
    #[allow(unsafe_code)]
    let r = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &mut req) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file.into())
}

/// Creates a persistent TUN named `name` and returns a descriptor on it.
/// Fails with `EBUSY` or `EEXIST` if the name is taken.
pub fn create(name: &str) -> io::Result<OwnedFd> {
    let fd = open_tun(name, IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL)?;
    // SAFETY: TUNSETPERSIST takes an integer argument.
    #[allow(unsafe_code)]
    let r = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETPERSIST as _, 1 as libc::c_ulong) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// Opens the existing persistent TUN named `name`. The caller checks it
/// exists first: opening a missing name would create it.
pub fn reattach(name: &str) -> io::Result<OwnedFd> {
    open_tun(name, IFF_TUN | IFF_NO_PI)
}
