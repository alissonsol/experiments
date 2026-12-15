//! Requirements: APP-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42dae5af-f96f-4651-b642-79035c13dcf4
//!
//! `SOCK_SEQPACKET` Unix socket transport (design 4.1, 8): bind a path or
//! take the socket from systemd socket activation (`LISTEN_FDS`), accept
//! connections, read the peer credentials (`SO_PEERCRED`) and exchange
//! packets asynchronously through `tokio::io::unix::AsyncFd`.

use crate::server::{PacketConn, PacketListener};
use async_trait::async_trait;
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::sys::socket::{
    AddressFamily, Backlog, MsgFlags, SockFlag, SockType, UnixAddr, accept4, bind, connect,
    getsockopt, listen, recv, send, socket, sockopt,
};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use tokio::io::unix::AsyncFd;

fn nix_err(e: nix::Error) -> io::Error {
    io::Error::from(e)
}

/// Registers an owned descriptor with the tokio reactor.
fn register(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
    // SAFETY: `OwnedFd` owns a valid, open descriptor, always returns the
    // same raw descriptor from `as_raw_fd`, and closes it only when dropped,
    // which happens when the `AsyncFd` itself is dropped.
    #[allow(unsafe_code)]
    let registered = unsafe { AsyncFd::register(fd) };
    registered.map_err(io::Error::from)
}

fn new_socket() -> io::Result<OwnedFd> {
    socket(
        AddressFamily::Unix,
        SockType::SeqPacket,
        SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
        None,
    )
    .map_err(nix_err)
}

/// Listening `SOCK_SEQPACKET` socket.
#[derive(Debug)]
pub struct SeqPacketListener {
    fd: AsyncFd<OwnedFd>,
}

impl SeqPacketListener {
    /// Binds `path` (a stale socket file is replaced; any other existing
    /// file is an error) with permissions `mode` and optional group `gid`.
    pub fn bind(path: &Path, mode: u32, gid: Option<u32>) -> io::Result<Self> {
        match std::fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_socket() => std::fs::remove_file(path)?,
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} exists and is not a socket", path.display()),
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let fd = new_socket()?;
        let addr = UnixAddr::new(path).map_err(nix_err)?;
        bind(fd.as_raw_fd(), &addr).map_err(nix_err)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
        if let Some(g) = gid {
            nix::unistd::chown(path, None, Some(nix::unistd::Gid::from_raw(g))).map_err(nix_err)?;
        }
        listen(&fd, Backlog::new(64).map_err(nix_err)?).map_err(nix_err)?;
        Ok(SeqPacketListener { fd: register(fd)? })
    }

    /// Takes the first socket passed by systemd (`LISTEN_FDS`/`LISTEN_PID`),
    /// verifying that it is a `SOCK_SEQPACKET` socket.
    pub fn from_systemd() -> io::Result<Option<Self>> {
        let mut fds = sd_notify::listen_fds()?;
        let Some(raw) = fds.next() else {
            return Ok(None);
        };
        // SAFETY: systemd passes the listening sockets as file descriptors
        // starting at SD_LISTEN_FDS_START (3) and `listen_fds` verified
        // LISTEN_PID is this process. The descriptor is owned by this process
        // and taken exactly once here, so wrapping it in an OwnedFd is sound.
        #[allow(unsafe_code)]
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let ty = getsockopt(&fd, sockopt::SockType).map_err(nix_err)?;
        if ty != SockType::SeqPacket {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "socket-activated descriptor is not SOCK_SEQPACKET",
            ));
        }
        let flags = fcntl(&fd, FcntlArg::F_GETFL).map_err(nix_err)?;
        let flags = OFlag::from_bits_truncate(flags) | OFlag::O_NONBLOCK;
        fcntl(&fd, FcntlArg::F_SETFL(flags)).map_err(nix_err)?;
        Ok(Some(SeqPacketListener { fd: register(fd)? }))
    }
}

#[async_trait]
impl PacketListener for SeqPacketListener {
    type Conn = SeqPacketConn;

    async fn accept(&self) -> io::Result<SeqPacketConn> {
        loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|inner| {
                accept4(
                    inner.get_ref(),
                    SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
                )
                .map_err(nix_err)
            }) {
                Ok(res) => return SeqPacketConn::from_fd(res?),
                Err(_would_block) => continue,
            }
        }
    }
}

/// Connected `SOCK_SEQPACKET` socket.
#[derive(Debug)]
pub struct SeqPacketConn {
    fd: AsyncFd<OwnedFd>,
}

impl SeqPacketConn {
    fn from_fd(fd: OwnedFd) -> io::Result<Self> {
        Ok(SeqPacketConn { fd: register(fd)? })
    }

    /// Connects to the socket at `path` (client side).
    pub fn connect(path: &Path) -> io::Result<Self> {
        let fd = new_socket()?;
        let addr = UnixAddr::new(path).map_err(nix_err)?;
        connect(fd.as_raw_fd(), &addr).map_err(nix_err)?;
        Self::from_fd(fd)
    }
}

#[async_trait]
impl PacketConn for SeqPacketConn {
    fn peer_uid(&self) -> io::Result<u32> {
        getsockopt(self.fd.get_ref(), sockopt::PeerCredentials)
            .map(|c| c.uid())
            .map_err(nix_err)
    }

    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|inner| {
                recv(inner.get_ref().as_raw_fd(), buf, MsgFlags::empty()).map_err(nix_err)
            }) {
                Ok(res) => return res,
                Err(_would_block) => continue,
            }
        }
    }

    async fn send(&self, buf: &[u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.fd.writable().await?;
            match guard.try_io(|inner| {
                send(inner.get_ref().as_raw_fd(), buf, MsgFlags::MSG_NOSIGNAL).map_err(nix_err)
            }) {
                Ok(res) => return res,
                Err(_would_block) => continue,
            }
        }
    }
}
