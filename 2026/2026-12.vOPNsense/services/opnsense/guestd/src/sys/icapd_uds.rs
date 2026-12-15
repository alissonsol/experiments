//! Requirements: AV-002, AV-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4264af95-fa5d-484c-994a-ca5deea8b996
//!
//! HTTP/1.1 client of the `vop-icapd` local control socket
//! (`/var/run/vopnsense/icapd-control.sock`), used for the effective-limits
//! probe and the quarantine operations that `vop-icapd` owns.

use super::{ControlRequest, ControlResponse, IcapdControl, SysError};
use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use std::path::PathBuf;
use std::time::Duration;

/// Maximum accepted response body (the control API returns small JSON).
pub const MAX_RESPONSE: usize = 8 * 1024 * 1024;

/// True when a failed connect proves that no `vop-icapd` listens (the
/// socket file is missing or nobody accepts on it). Every other failure,
/// including any failure after the connect succeeded, is a peer error.
pub fn connect_means_not_running(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
    )
}

/// Unix-socket client.
#[derive(Debug, Clone)]
pub struct UdsIcapdControl {
    /// Socket path.
    pub path: PathBuf,
    /// Default whole-request timeout (a request's own
    /// [`ControlRequest::timeout`] takes precedence).
    pub timeout: Duration,
}

impl UdsIcapdControl {
    async fn call_inner(&self, req: ControlRequest) -> Result<ControlResponse, SysError> {
        let peer = |e: &dyn std::fmt::Display| {
            SysError::Peer(format!("icapd control {}: {e}", self.path.display()))
        };
        let stream = tokio::net::UnixStream::connect(&self.path)
            .await
            .map_err(|e| {
                if connect_means_not_running(&e) {
                    SysError::NotRunning(format!("icapd control {}: {e}", self.path.display()))
                } else {
                    peer(&e)
                }
            })?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| peer(&e))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let body = Full::new(Bytes::from(req.body.unwrap_or_default()));
        let request = hyper::Request::builder()
            .method(req.method.as_str())
            .uri(req.path.as_str())
            .header(hyper::header::HOST, "icapd")
            .header(hyper::header::CONTENT_TYPE, "application/json")
            .body(body)
            .map_err(|e| peer(&e))?;
        let resp = sender.send_request(request).await.map_err(|e| peer(&e))?;
        let status = resp.status().as_u16();
        let limited = http_body_util::Limited::new(resp.into_body(), MAX_RESPONSE);
        let collected = limited.collect().await.map_err(|e| peer(&e))?;
        Ok(ControlResponse {
            status,
            body: collected.to_bytes().to_vec(),
        })
    }
}

#[async_trait]
impl IcapdControl for UdsIcapdControl {
    async fn call(&self, req: ControlRequest) -> Result<ControlResponse, SysError> {
        let limit = req.timeout.unwrap_or(self.timeout);
        tokio::time::timeout(limit, self.call_inner(req))
            .await
            .map_err(|_| SysError::Timeout {
                program: self.path.display().to_string(),
                secs: limit.as_secs(),
            })?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn round_trip_over_unix_socket() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = dir.path().join("ctl.sock");
        let listener = tokio::net::UnixListener::bind(&path).expect("bind");
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
                    )
                    .await;
            }
        });
        let c = UdsIcapdControl {
            path: path.clone(),
            timeout: Duration::from_secs(5),
        };
        let r = c
            .call(ControlRequest {
                method: "GET".into(),
                path: "/v1/quarantine".into(),
                body: None,
                timeout: None,
            })
            .await
            .expect("call");
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"{}");
        let missing = UdsIcapdControl {
            path: dir.path().join("none.sock"),
            timeout: Duration::from_secs(1),
        };
        let r = missing
            .call(ControlRequest {
                method: "GET".into(),
                path: "/".into(),
                body: None,
                timeout: None,
            })
            .await;
        assert!(matches!(r, Err(SysError::NotRunning(_))), "{r:?}");
        // A socket file nobody listens on: connection refused.
        // A child forked by a concurrent test can briefly hold a copy of the
        // listening descriptor until its exec closes it (CLOEXEC); in that
        // window a connect still succeeds and is then reset. Retry until the
        // descriptor is gone: the result must then be "not running".
        let stale = dir.path().join("stale.sock");
        drop(std::os::unix::net::UnixListener::bind(&stale).expect("bind"));
        let stale_ctl = UdsIcapdControl {
            path: stale,
            timeout: Duration::from_secs(1),
        };
        let mut r = Ok(ControlResponse {
            status: 0,
            body: Vec::new(),
        });
        for _ in 0..50 {
            r = stale_ctl
                .call(ControlRequest {
                    method: "GET".into(),
                    path: "/".into(),
                    body: None,
                    timeout: None,
                })
                .await;
            if matches!(r, Err(SysError::NotRunning(_))) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(matches!(r, Err(SysError::NotRunning(_))), "{r:?}");
        // The peer accepts and resets mid-answer: a peer error, not "not running".
        let reset = dir.path().join("reset.sock");
        let rl = tokio::net::UnixListener::bind(&reset).expect("bind");
        tokio::spawn(async move {
            if let Ok((mut s, _)) = rl.accept().await {
                let mut buf = vec![0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 50\r\n\r\n{")
                    .await;
            }
        });
        let r = UdsIcapdControl {
            path: reset,
            timeout: Duration::from_secs(5),
        }
        .call(ControlRequest {
            method: "POST".into(),
            path: "/v1/reload".into(),
            body: None,
            timeout: None,
        })
        .await;
        assert!(matches!(r, Err(SysError::Peer(_))), "{r:?}");
        // A per-request timeout overrides the client default.
        let silent = dir.path().join("silent.sock");
        let quiet = tokio::net::UnixListener::bind(&silent).expect("bind");
        let hold = tokio::spawn(async move {
            let conn = quiet.accept().await;
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(conn);
        });
        let slow = UdsIcapdControl {
            path: silent,
            timeout: Duration::from_secs(60),
        };
        let started = std::time::Instant::now();
        let r = slow
            .call(ControlRequest {
                method: "POST".into(),
                path: "/v1/limits/probe".into(),
                body: None,
                timeout: Some(Duration::from_millis(100)),
            })
            .await;
        assert!(matches!(r, Err(SysError::Timeout { .. })), "{r:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
        hold.abort();
    }
}
