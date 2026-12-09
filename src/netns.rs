// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Network namespaces: opening them, telling them apart, and running work
//! inside one.
//!
//! Work inside a namespace runs on a dedicated OS thread that enters the
//! namespace and exits when the work is done, so no other thread, and none
//! of the SDK's sockets, ever runs in a workload's namespace.

use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use nix::sched::{CloneFlags, setns, unshare};
use serde::{Deserialize, Serialize};

/// `NSFS_MAGIC`: the filesystem every namespace file is on.
const NSFS_MAGIC: i64 = 0x6e73_6673;

/// What identifies a namespace. The device and inode of its namespace file
/// tell live namespaces apart, but the kernel reuses inode numbers once a
/// namespace is gone, so a reused path can show the same inode. The netns
/// cookie (`SO_NETNS_COOKIE`, Linux 5.14) is never reused, so it decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NsId {
    /// The nsfs device.
    pub dev: u64,
    /// The namespace's inode.
    pub ino: u64,
    /// The namespace's cookie: unique for the life of the system.
    #[serde(default)]
    pub cookie: u64,
}

/// `SO_NETNS_COOKIE`.
const SO_NETNS_COOKIE: libc::c_int = 71;

/// The cookie of the namespace the calling thread is in.
fn current_cookie() -> io::Result<u64> {
    let sock = nix::sys::socket::socket(
        nix::sys::socket::AddressFamily::Unix,
        nix::sys::socket::SockType::Datagram,
        nix::sys::socket::SockFlag::SOCK_CLOEXEC,
        None,
    )
    .map_err(io::Error::from)?;
    let mut cookie: u64 = 0;
    let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
    // SAFETY: SO_NETNS_COOKIE writes a u64 into the buffer, whose size we
    // pass; the socket is open.
    #[allow(unsafe_code)]
    let r = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_NETNS_COOKIE,
            (&mut cookie as *mut u64).cast(),
            &mut len,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cookie)
}

impl std::fmt::Display for NsId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "net:[{}]", self.ino)
    }
}

/// An open network namespace.
#[derive(Debug)]
pub struct Netns {
    file: File,
}

impl Netns {
    /// Opens the namespace at `path`, such as `/var/run/netns/x` or
    /// `/proc/<pid>/ns/net`. Fails unless it is a namespace file.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Netns> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(path.as_ref())?;
        Self::from_file(file)
    }

    /// Uses an open descriptor, such as one the plugin passed. Fails unless
    /// it is a namespace file.
    pub fn from_fd(fd: OwnedFd) -> io::Result<Netns> {
        Self::from_file(File::from(fd))
    }

    fn from_file(file: File) -> io::Result<Netns> {
        let st = nix::sys::statfs::fstatfs(&file).map_err(io::Error::from)?;
        #[allow(clippy::unnecessary_cast)]
        if st.filesystem_type().0 as i64 != NSFS_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a namespace file",
            ));
        }
        Ok(Netns { file })
    }

    /// The namespace this thread is in.
    pub fn current() -> io::Result<Netns> {
        Self::open("/proc/thread-self/ns/net")
    }

    /// Its identity. Reading the cookie enters the namespace on a
    /// short-lived thread.
    pub fn id(&self) -> io::Result<NsId> {
        let m = self.file.metadata()?;
        // This thread's own namespace needs no setns, which would need
        // privileges even here.
        let own = std::fs::metadata("/proc/thread-self/ns/net")?;
        if own.dev() == m.dev() && own.ino() == m.ino() {
            return Ok(NsId {
                dev: m.dev(),
                ino: m.ino(),
                cookie: current_cookie()?,
            });
        }
        let fd = self.file.as_fd();
        let cookie = std::thread::scope(|s| {
            s.spawn(|| {
                setns(fd, CloneFlags::CLONE_NEWNET).map_err(io::Error::from)?;
                current_cookie()
            })
            .join()
            .map_err(|_| io::Error::other("namespace worker panicked"))?
        })?;
        Ok(NsId {
            dev: m.dev(),
            ino: m.ino(),
            cookie,
        })
    }

    /// Another handle to the same namespace.
    pub fn try_clone(&self) -> io::Result<Netns> {
        Ok(Netns {
            file: self.file.try_clone()?,
        })
    }

    /// Runs `f` on a new OS thread inside this namespace and returns its
    /// result. The thread exits afterwards.
    pub async fn run<T, F>(&self, f: F) -> io::Result<T>
    where
        T: Send + 'static,
        F: FnOnce() -> io::Result<T> + Send + 'static,
    {
        let ns = self.try_clone()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("connect-cni-netns".into())
            .spawn(move || {
                let r = setns(ns.file.as_fd(), CloneFlags::CLONE_NEWNET)
                    .map_err(io::Error::from)
                    .and_then(|()| f());
                let _ = tx.send(r);
            })?;
        rx.await
            .map_err(|_| io::Error::other("namespace worker panicked"))?
    }

    /// Runs the future `f` makes on a new OS thread inside this namespace,
    /// on a runtime of its own, and returns its result.
    pub async fn run_async<T, F, Fut>(&self, f: F) -> io::Result<T>
    where
        T: Send + 'static,
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = io::Result<T>>,
    {
        self.run(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(f())
        })
        .await
    }
}

impl AsFd for Netns {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

impl AsRawFd for Netns {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.file.as_raw_fd()
    }
}

/// Creates a new network namespace that outlives the daemon, bind-mounted
/// at `path`, and returns it. Its loopback is brought up by the caller.
pub async fn create_persistent(path: &Path) -> io::Result<Netns> {
    let path = path.to_owned();
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("connect-cni-netns-create".into())
        .spawn(move || {
            let r = (|| -> io::Result<Netns> {
                OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .mode(0o400)
                    .open(&path)?;
                unshare(CloneFlags::CLONE_NEWNET).map_err(io::Error::from)?;
                let src = format!("/proc/self/task/{}/ns/net", nix::unistd::gettid());
                nix::mount::mount(
                    Some(src.as_str()),
                    &path,
                    None::<&str>,
                    nix::mount::MsFlags::MS_BIND,
                    None::<&str>,
                )
                .map_err(io::Error::from)?;
                Netns::open(&path)
            })();
            let _ = tx.send(r);
        })?;
    rx.await
        .map_err(|_| io::Error::other("namespace worker panicked"))?
}

/// Unmounts and removes a namespace made by [`create_persistent`]. The
/// namespace goes away once nothing else holds it. A missing path is not an
/// error.
pub fn remove_persistent(path: &Path) -> io::Result<()> {
    match nix::mount::umount2(path, nix::mount::MntFlags::MNT_DETACH) {
        Ok(()) | Err(nix::errno::Errno::EINVAL) | Err(nix::errno::Errno::ENOENT) => {}
        Err(e) => return Err(e.into()),
    }
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Reopens the namespace at `path` and checks it is still `expected`.
/// `Ok(None)` when the path is gone or now names another namespace: the
/// workload's namespace no longer exists, and nothing may be changed
/// through that path.
pub fn reopen(path: &str, expected: NsId) -> io::Result<Option<Netns>> {
    match open_existing(path)? {
        Some(ns) if ns.id()? == expected => Ok(Some(ns)),
        _ => Ok(None),
    }
}

/// Opens the namespace at `path`. `Ok(None)` only when the path is empty,
/// does not exist or no longer holds a namespace. Any other error, such as
/// running out of descriptors or permission, says nothing about whether the
/// namespace exists and is returned.
pub fn open_existing(path: &str) -> io::Result<Option<Netns>> {
    if path.is_empty() {
        return Ok(None);
    }
    match Netns::open(path) {
        Ok(ns) => Ok(Some(ns)),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::InvalidInput
            ) || e.raw_os_error() == Some(libc::ENOENT) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}
