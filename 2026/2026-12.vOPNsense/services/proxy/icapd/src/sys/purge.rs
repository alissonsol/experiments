//! Requirements: AV-006, AV-003, CACHE-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 424ffd8e-a20f-481c-8d02-d37ea61d41db
//!
//! Squid `PURGE` client (design 17.4): `PURGE <url> HTTP/1.1` to Squid on
//! localhost (allowed by `acl PURGE method PURGE` + `http_access allow
//! localhost PURGE` in the vOPNsense include). `200` (purged) and `404`
//! (not cached) are success.

use std::net::SocketAddr;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::verdicts::{CachePurger, PurgeError};

/// Purger talking to Squid.
#[derive(Debug, Clone)]
pub struct SquidPurger {
    addr: SocketAddr,
    timeout: Duration,
}

impl SquidPurger {
    /// Purger for Squid at `addr` (must be loopback).
    pub fn new(addr: SocketAddr, timeout: Duration) -> Self {
        SquidPurger { addr, timeout }
    }
}

/// Validates the URL and builds the request bytes.
pub fn purge_request(url: &str) -> Result<Vec<u8>, PurgeError> {
    if url.is_empty()
        || url.len() > 8192
        || url.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || !url.contains("://")
    {
        return Err(PurgeError("invalid URL".into()));
    }
    let host = url
        .split("://")
        .nth(1)
        .and_then(|r| r.split(['/', '?', '#']).next())
        .unwrap_or("");
    Ok(format!(
        "PURGE {url} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes())
}

/// Interprets Squid's status line.
pub fn purge_status(reply: &[u8]) -> Result<(), PurgeError> {
    let line = reply.split(|b| *b == b'\n').next().unwrap_or(&[]);
    let text = String::from_utf8_lossy(line);
    match text.split_whitespace().nth(1) {
        Some("200") | Some("404") => Ok(()),
        Some(code) => Err(PurgeError(format!("squid answered {code}"))),
        None => Err(PurgeError("no status from squid".into())),
    }
}

#[async_trait]
impl CachePurger for SquidPurger {
    async fn purge(&self, url: &str) -> Result<(), PurgeError> {
        if !self.addr.ip().is_loopback() {
            return Err(PurgeError("purge address must be loopback".into()));
        }
        let req = purge_request(url)?;
        let fut = async {
            let mut s = TcpStream::connect(self.addr)
                .await
                .map_err(|e| PurgeError(e.to_string()))?;
            s.write_all(&req)
                .await
                .map_err(|e| PurgeError(e.to_string()))?;
            let mut buf = vec![0u8; 512];
            let n = s
                .read(&mut buf)
                .await
                .map_err(|e| PurgeError(e.to_string()))?;
            purge_status(&buf[..n])
        };
        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| PurgeError("timeout".into()))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn request_and_status() {
        let r = String::from_utf8(purge_request("https://h.example/a?b").unwrap()).unwrap();
        assert!(r.starts_with("PURGE https://h.example/a?b HTTP/1.1\r\nHost: h.example\r\n"));
        assert!(purge_request("http://h/a b").is_err());
        assert!(purge_request("noscheme").is_err());
        assert!(purge_status(b"HTTP/1.1 200 OK\r\n").is_ok());
        assert!(purge_status(b"HTTP/1.1 404 Not Found\r\n").is_ok());
        assert!(purge_status(b"HTTP/1.1 403 Forbidden\r\n").is_err());
        assert!(purge_status(b"").is_err());
    }

    #[tokio::test]
    async fn against_local_server() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; 1024];
            let _ = s.read(&mut buf).await.unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        SquidPurger::new(addr, Duration::from_secs(5))
            .purge("http://h/x")
            .await
            .unwrap();
        let remote = SquidPurger::new("192.0.2.1:3128".parse().unwrap(), Duration::from_secs(1));
        assert!(remote.purge("http://h/x").await.is_err());
    }
}
