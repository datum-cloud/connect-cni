// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! connect-cni: a CNI interface plugin and node daemon that give Linux
//! workloads a secondary IPv6 interface on a Datum Galactic VPC, through the
//! Datum Connect SDK.
//!
//! The short-lived `connect-cni` plugin hands each CNI request, with the
//! sandbox's namespace descriptor, to the long-lived `connect-cnid` daemon,
//! which owns credentials, connector leases, SDK clients and the attachment
//! journal.

#![deny(unsafe_code)]

pub mod cni;
pub mod daemon;
pub mod ipc;
pub mod journal;
pub mod netlink;
pub mod netns;
pub mod plugin;
pub mod pool;
pub mod profile;
pub mod routes;
pub mod tun;
pub mod tunnel;
