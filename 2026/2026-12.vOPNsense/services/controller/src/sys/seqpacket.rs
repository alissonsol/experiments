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
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use vop_contracts::privileged::{PrivOutput, PrivRequest};

struct Conn {
    fd: OwnedFd,
    deadline: Instant,
    cancelled: CancellationToken,
}

impl Conn {
    // SO_RCVTIMEO and SO_SNDTIMEO apply to each syscall. Bound the entire
    // request, including blocking-pool queueing, connect and all chunks.
    fn remaining(&self) -> io::Result<TimeVal> {
        if self.cancelled.is_cancelled() {
            return Err(io::Error::other("helper call cancelled"));
        }
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.as_micros() == 0 {
            // A zero timeval would turn the kernel timeout off.
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(TimeVal::new(
            i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
            i64::from(left.subsec_micros()),
        ))
    }
}

impl PacketIo for Conn {
    fn send_packet(&mut self, buf: &[u8]) -> io::Result<usize> {
        setsockopt(&self.fd, sockopt::SendTimeout, &self.remaining()?).map_err(io::Error::from)?;
        send(self.fd.as_raw_fd(), buf, MsgFlags::MSG_NOSIGNAL).map_err(io::Error::from)
    }
    fn recv_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        setsockopt(&self.fd, sockopt::ReceiveTimeout, &self.remaining()?)
            .map_err(io::Error::from)?;
        recv(self.fd.as_raw_fd(), buf, MsgFlags::empty()).map_err(io::Error::from)
    }
}

fn open(path: &Path, deadline: Instant, cancelled: CancellationToken) -> io::Result<Conn> {
    let fd = socket(
        AddressFamily::Unix,
        SockType::SeqPacket,
        SockFlag::SOCK_CLOEXEC,
        None,
    )
    .map_err(io::Error::from)?;
    let conn = Conn {
        fd,
        deadline,
        cancelled,
    };
    setsockopt(&conn.fd, sockopt::SendTimeout, &conn.remaining()?).map_err(io::Error::from)?;
    let addr = UnixAddr::new(path).map_err(io::Error::from)?;
    connect(conn.fd.as_raw_fd(), &addr).map_err(io::Error::from)?;
    Ok(conn)
}

/// A restarting helper can briefly leave no listener at the socket path.
/// Only retry opening the connection, before any request bytes are sent.
fn connect_helper<T>(
    mut attempt: impl FnMut() -> io::Result<T>,
    delays: &[Duration],
) -> io::Result<T> {
    for delay in delays {
        match attempt() {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::Interrupted
                ) =>
            {
                std::thread::sleep(*delay);
            }
            result => return result,
        }
    }
    attempt()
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
        let deadline = Instant::now() + timeout_for(&req.op);
        // Dropping a spawn_blocking join handle does not cancel queued work.
        // Do not submit a mutation after the caller has already given up.
        let cancelled = CancellationToken::new();
        let _guard = cancelled.clone().drop_guard();
        let task = tokio::task::spawn_blocking(move || {
            let mut conn = connect_helper(
                || open(&path, deadline, cancelled.clone()),
                &[Duration::from_millis(50), Duration::from_millis(100)],
            )
            .map_err(|e| PrivError::Unavailable(format!("{}: {e}", path.display())))?;
            let resp = exchange(&mut conn, &req)?;
            into_result(&req, resp)
        });
        tokio::time::timeout_at(deadline.into(), task)
            .await
            .map_err(|_| {
                PrivError::Unavailable("helper deadline expired, operation outcome unknown".into())
            })?
            .map_err(|e| PrivError::Unavailable(e.to_string()))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::socket::socketpair;
    use vop_contracts::privileged::PrivOp;

    #[test]
    fn only_transient_connection_setup_failures_are_retried() {
        use io::ErrorKind::*;
        let delays = [Duration::ZERO; 2];
        let mut attempts = [Err(NotFound.into()), Err(ConnectionRefused.into()), Ok(7)].into_iter();
        assert_eq!(
            connect_helper(|| attempts.next().expect("bounded"), &delays).expect("connected"),
            7
        );
        for (kind, expected) in [
            (Interrupted, 3),
            (ConnectionRefused, 3),
            (PermissionDenied, 1),
            (InvalidInput, 1),
            (TimedOut, 1),
        ] {
            let mut count = 0;
            let result: io::Result<()> = connect_helper(
                || {
                    count += 1;
                    Err(kind.into())
                },
                &delays,
            );
            assert_eq!(result.expect_err("unavailable").kind(), kind);
            assert_eq!(count, expected);
        }
    }

    #[test]
    fn expired_or_cancelled_work_does_not_reach_the_peer() {
        let (fd, peer) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::SOCK_CLOEXEC,
        )
        .expect("local pair");
        let mut c = Conn {
            fd,
            deadline: Instant::now(),
            cancelled: CancellationToken::new(),
        };
        let mut buf = [0u8; 32];
        assert_eq!(
            c.send_packet(b"expired").expect_err("deadline").kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            c.recv_packet(&mut buf).expect_err("deadline").kind(),
            io::ErrorKind::TimedOut
        );
        c.deadline = Instant::now() + Duration::from_secs(5);
        c.send_packet(b"request").expect("send");
        let n = recv(peer.as_raw_fd(), &mut buf, MsgFlags::MSG_DONTWAIT).expect("request");
        assert_eq!(&buf[..n], b"request");
        send(peer.as_raw_fd(), b"reply", MsgFlags::MSG_NOSIGNAL).expect("reply");
        let n = c.recv_packet(&mut buf).expect("receive");
        assert_eq!(&buf[..n], b"reply");
        c.cancelled.cancel();
        assert!(c.send_packet(b"cancelled").is_err());
        assert!(c.recv_packet(&mut buf).is_err());
        assert_eq!(
            recv(peer.as_raw_fd(), &mut buf, MsgFlags::MSG_DONTWAIT),
            Err(nix::errno::Errno::EAGAIN)
        );
    }

    #[tokio::test]
    async fn missing_socket_is_unavailable() {
        let dir = tempfile::tempdir().expect("tmp");
        let helper = SeqpacketPrivileged::new(dir.path().join("missing.sock"));
        let error = helper
            .call(PrivRequest::new(PrivOp::HostForwardingStatus, None))
            .await
            .expect_err("missing");
        assert!(matches!(error, PrivError::Unavailable(m) if m.contains("missing.sock")));
    }
}
