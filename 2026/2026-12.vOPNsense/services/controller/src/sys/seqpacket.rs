//! Requirements: APP-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42664111-30b7-4ece-af79-38e2a5307d2b
//!
//! Client side of the privileged helper socket: a blocking
//! `SOCK_SEQPACKET` connection per request, run on the blocking pool with
//! send/receive timeouts. Framing and correlation live in
//! [`crate::privileged_client`].

use crate::privileged_client::{
    PacketIo, PrivError, PrivilegedPort, exchange, into_result, timeout_for,
};
use async_trait::async_trait;
use nix::sys::socket::{
    AddressFamily, MsgFlags, SockFlag, SockType, UnixAddr, connect, recv, send, setsockopt, socket,
    sockopt,
};
use nix::sys::time::TimeVal;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;
use vop_contracts::privileged::{PrivOutput, PrivRequest};

struct Conn(OwnedFd);

impl PacketIo for Conn {
    fn send_packet(&mut self, buf: &[u8]) -> io::Result<usize> {
        send(self.0.as_raw_fd(), buf, MsgFlags::MSG_NOSIGNAL).map_err(io::Error::from)
    }
    fn recv_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        recv(self.0.as_raw_fd(), buf, MsgFlags::empty()).map_err(io::Error::from)
    }
}

fn open(path: &Path, timeout: Duration) -> io::Result<Conn> {
    let fd = socket(
        AddressFamily::Unix,
        SockType::SeqPacket,
        SockFlag::SOCK_CLOEXEC,
        None,
    )
    .map_err(io::Error::from)?;
    let tv = TimeVal::new(
        i64::try_from(timeout.as_secs()).unwrap_or(i64::MAX),
        i64::from(timeout.subsec_micros()),
    );
    setsockopt(&fd, sockopt::ReceiveTimeout, &tv).map_err(io::Error::from)?;
    setsockopt(&fd, sockopt::SendTimeout, &tv).map_err(io::Error::from)?;
    let addr = UnixAddr::new(path).map_err(io::Error::from)?;
    connect(fd.as_raw_fd(), &addr).map_err(io::Error::from)?;
    Ok(Conn(fd))
}

/// The real helper at a socket path.
#[derive(Debug, Clone)]
pub struct SeqpacketPrivileged {
    path: PathBuf,
}

impl SeqpacketPrivileged {
    /// Client of the helper listening at `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        SeqpacketPrivileged { path: path.into() }
    }
}

#[async_trait]
impl PrivilegedPort for SeqpacketPrivileged {
    async fn call(&self, req: PrivRequest) -> Result<PrivOutput, PrivError> {
        let path = self.path.clone();
        let timeout = timeout_for(&req.op);
        tokio::task::spawn_blocking(move || {
            let mut conn = open(&path, timeout)
                .map_err(|e| PrivError::Unavailable(format!("{}: {e}", path.display())))?;
            let resp = exchange(&mut conn, &req)?;
            into_result(&req, resp)
        })
        .await
        .map_err(|e| PrivError::Unavailable(e.to_string()))?
    }
}
