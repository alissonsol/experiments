//! Requirements: AV-001, AV-004, FAIL-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4287bd93-30fb-4391-b0fe-2c019aa32cdc
//!
//! One-shot ICAP exchange over loopback TCP, used by the c-icap overlay's
//! self-check ([`crate::cicap_overlay`]): send a request, read the answer
//! until the server closes, the caller's completeness test succeeds, the
//! size cap is reached or the timeout expires. The request and the parsing
//! of the answer are pure code in `cicap_overlay`.

use super::SysError;
use async_trait::async_trait;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Sends one ICAP request and returns the raw answer.
#[async_trait]
pub trait IcapExchange: Send + Sync {
    /// Connects to `addr` (loopback only), writes `request` and reads until
    /// EOF, `complete(answer so far)`, `max` bytes or `timeout`. A timeout
    /// with nothing read is an error; otherwise what was read is returned.
    async fn exchange(
        &self,
        addr: SocketAddr,
        request: &[u8],
        timeout: Duration,
        max: usize,
        complete: for<'a> fn(&'a [u8]) -> bool,
    ) -> Result<Vec<u8>, SysError>;
}

/// The production exchange over `tokio::net::TcpStream`.
#[derive(Debug, Clone, Copy, Default)]
pub struct TcpIcapExchange;

#[async_trait]
impl IcapExchange for TcpIcapExchange {
    async fn exchange(
        &self,
        addr: SocketAddr,
        request: &[u8],
        timeout: Duration,
        max: usize,
        complete: for<'a> fn(&'a [u8]) -> bool,
    ) -> Result<Vec<u8>, SysError> {
        let io = |source: std::io::Error| SysError::Io {
            path: addr.to_string(),
            source,
        };
        if !addr.ip().is_loopback() {
            return Err(SysError::InvalidArgument(addr.to_string()));
        }
        let deadline = tokio::time::Instant::now() + timeout;
        let timed_out = || SysError::Timeout {
            program: format!("ICAP {addr}"),
            secs: timeout.as_secs(),
        };
        let mut s = tokio::time::timeout_at(deadline, tokio::net::TcpStream::connect(addr))
            .await
            .map_err(|_| timed_out())?
            .map_err(io)?;
        tokio::time::timeout_at(deadline, async {
            s.write_all(request).await?;
            s.flush().await
        })
        .await
        .map_err(|_| timed_out())?
        .map_err(io)?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match tokio::time::timeout_at(deadline, s.read(&mut chunk)).await {
                Err(_) if buf.is_empty() => return Err(timed_out()),
                Err(_) | Ok(Ok(0)) => break,
                Ok(Err(e)) => return Err(io(e)),
                Ok(Ok(n)) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() >= max || complete(&buf) {
                        break;
                    }
                }
            }
        }
        Ok(buf)
    }
}
