// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The protocol between the `connect-cni` plugin and the `connect-cnid`
//! daemon, over a Unix socket only root can reach.
//!
//! A connection carries one request and one response. The request starts
//! with one marker byte, `F` with the sandbox namespace descriptor attached
//! as `SCM_RIGHTS`, or `N` without one. Then each side sends one frame: a
//! 4-byte big-endian length and that many bytes of JSON.

use std::collections::BTreeMap;
use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream as StdStream;

use nix::sys::socket::{ControlMessage, ControlMessageOwned, MsgFlags, recvmsg, sendmsg};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::UnixStream;

use crate::cni::{CniError, Command, ValidAttachment};

/// The default socket path.
pub const DEFAULT_SOCKET: &str = "/run/connect-cni/connect-cnid.sock";

/// The largest frame either side accepts.
pub const MAX_FRAME: usize = 1 << 20;

/// What the daemon is asked.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Request {
    /// The requested CNI operation or daemon diagnostic.
    pub op: Op,
    /// The configuration's CNI version.
    #[serde(default)]
    pub cni_version: String,
    /// The CNI network name.
    #[serde(default)]
    pub network: String,
    /// The profile the configuration names.
    #[serde(default)]
    pub profile: Option<String>,
    /// The container ID.
    #[serde(default)]
    pub container_id: String,
    /// The interface name.
    #[serde(default)]
    pub ifname: String,
    /// The sandbox path, as the runtime gave it.
    #[serde(default)]
    pub netns: String,
    /// `CNI_ARGS`, parsed.
    #[serde(default)]
    pub args: BTreeMap<String, String>,
    /// CHECK: the runtime's cached result.
    #[serde(default)]
    pub prev_result: Option<Value>,
    /// GC: the attachments the runtime still holds.
    #[serde(default)]
    pub valid_attachments: Option<Vec<ValidAttachment>>,
    /// How long the plugin will wait, in milliseconds.
    #[serde(default)]
    pub timeout_ms: u64,
}

/// A daemon operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Op {
    /// A CNI operation.
    Cni(Command),
    /// Report every attachment and tunnel, without secrets.
    Inspect,
    /// Check that the daemon is serving requests.
    Ping,
    /// Check node-wide readiness after startup recovery.
    Ready,
}

/// What the daemon answers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum Response {
    /// Success, with the output to print, if any.
    Ok {
        /// The JSON to print on stdout.
        #[serde(default)]
        output: Option<Value>,
    },
    /// Failure.
    Error {
        /// The CNI error.
        error: CniError,
    },
}

fn too_big() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "frame too large")
}

/// The plugin's side: sends `req` with `netns` attached and waits for the
/// answer. The stream's timeouts bound every step.
pub fn call(stream: &mut StdStream, req: &Request, netns: Option<RawFd>) -> io::Result<Response> {
    let marker: [u8; 1] = [if netns.is_some() { b'F' } else { b'N' }];
    let iov = [IoSlice::new(&marker)];
    let fds: Vec<RawFd> = netns.into_iter().collect();
    let cmsgs: Vec<ControlMessage<'_>> = if fds.is_empty() {
        vec![]
    } else {
        vec![ControlMessage::ScmRights(&fds)]
    };
    sendmsg::<()>(
        stream.as_raw_fd(),
        &iov,
        &cmsgs,
        MsgFlags::MSG_NOSIGNAL,
        None,
    )
    .map_err(io::Error::from)?;
    let body = serde_json::to_vec(req).map_err(io::Error::other)?;
    if body.len() > MAX_FRAME {
        return Err(too_big());
    }
    stream.write_all(&(body.len() as u32).to_be_bytes())?;
    stream.write_all(&body)?;
    let mut len = [0u8; 4];
    stream.read_exact(&mut len)?;
    let n = u32::from_be_bytes(len) as usize;
    if n > MAX_FRAME {
        return Err(too_big());
    }
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf)?;
    serde_json::from_slice(&buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// The daemon's side: reads the marker byte, with the descriptor if one
/// came, then the request.
pub async fn read_request(stream: &mut UnixStream) -> io::Result<(Request, Option<OwnedFd>)> {
    let fd = stream.as_raw_fd();
    let (marker, received) = stream
        .async_io(Interest::READABLE, || {
            let mut byte = [0u8; 1];
            let mut iov = [IoSliceMut::new(&mut byte)];
            let mut space = nix::cmsg_space!([RawFd; 4]);
            let msg = recvmsg::<()>(fd, &mut iov, Some(&mut space), MsgFlags::MSG_CMSG_CLOEXEC)
                .map_err(io::Error::from)?;
            if msg.bytes == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let mut fds: Vec<OwnedFd> = Vec::new();
            for c in msg.cmsgs().map_err(io::Error::from)? {
                if let ControlMessageOwned::ScmRights(rs) = c {
                    for r in rs {
                        // SAFETY: SCM_RIGHTS installed `r` in this process
                        // for us; nothing else owns it.
                        #[allow(unsafe_code)]
                        fds.push(unsafe { OwnedFd::from_raw_fd(r) });
                    }
                }
            }
            Ok((byte[0], fds))
        })
        .await?;
    let mut fds = received.into_iter();
    let netns = match marker {
        b'F' => Some(fds.next().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "descriptor marker without a descriptor",
            )
        })?),
        b'N' => None,
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "bad marker")),
    };
    // Extra descriptors are dropped (closed) here.
    let n = stream.read_u32().await? as usize;
    if n > MAX_FRAME {
        return Err(too_big());
    }
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf).await?;
    let req =
        serde_json::from_slice(&buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok((req, netns))
}

/// The daemon's side: sends the answer.
pub async fn write_response(stream: &mut UnixStream, resp: &Response) -> io::Result<()> {
    let body = serde_json::to_vec(resp).map_err(io::Error::other)?;
    stream.write_u32(body.len() as u32).await?;
    stream.write_all(&body).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_request_carries_its_descriptor() {
        let (a, b) = StdStream::pair().unwrap();
        b.set_nonblocking(true).unwrap();
        let mut server = UnixStream::from_std(b).unwrap();
        let req = Request {
            op: Op::Cni(Command::Add),
            cni_version: "1.1.0".into(),
            network: "n".into(),
            profile: Some("p".into()),
            container_id: "c".into(),
            ifname: "net1".into(),
            netns: "/proc/self/ns/net".into(),
            args: BTreeMap::new(),
            prev_result: None,
            valid_attachments: None,
            timeout_ms: 1000,
        };
        let sent = req.clone();
        let client = std::thread::spawn(move || {
            let mut a = a;
            let ns = std::fs::File::open("/proc/self/ns/net").unwrap();
            call(&mut a, &sent, Some(ns.as_raw_fd())).unwrap()
        });
        let (got, fd) = read_request(&mut server).await.unwrap();
        assert_eq!(got, req);
        let fd = fd.expect("descriptor");
        let ns = crate::netns::Netns::from_fd(fd).unwrap();
        assert_eq!(
            ns.id().unwrap(),
            crate::netns::Netns::open("/proc/self/ns/net")
                .unwrap()
                .id()
                .unwrap()
        );
        write_response(&mut server, &Response::Ok { output: None })
            .await
            .unwrap();
        assert_eq!(client.join().unwrap(), Response::Ok { output: None });
    }

    #[tokio::test]
    async fn a_closed_caller_is_an_error_not_a_hang() {
        let (a, b) = StdStream::pair().unwrap();
        b.set_nonblocking(true).unwrap();
        let mut server = UnixStream::from_std(b).unwrap();
        drop(a);
        assert!(read_request(&mut server).await.is_err());
    }
}
