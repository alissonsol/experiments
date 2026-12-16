//! Requirements: GUI-002, APP-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42c39989-2326-4f31-8f63-78e58443f66c
//!
//! HTTP/1.1 client of the controller API over its Unix socket (path or
//! abstract name). Authentication is the socket peer credential, so no
//! cookie or CSRF token is involved; requests carry `Host: localhost` and
//! `X-Vop-Client: vopnsensectl` (operation origin).

use crate::server::{SocketName, connect};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use std::path::Path;
use std::time::Duration;
use vop_contracts::api::{API_PREFIX, API_SOCKET, SETUP_ABSTRACT_SOCKET};

/// Environment variable overriding the endpoint (path or `@name`).
pub const SOCKET_ENV: &str = "VOPNSENSE_API_SOCK";

/// Client failure.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The controller could not be reached.
    #[error("controller unreachable at {endpoint}: {reason}")]
    Unreachable {
        /// Endpoint.
        endpoint: String,
        /// Reason.
        reason: String,
    },
    /// The request timed out.
    #[error("controller at {0} did not answer in time")]
    Timeout(String),
    /// Protocol failure.
    #[error("protocol error: {0}")]
    Protocol(String),
}

/// A response.
#[derive(Debug, Clone, PartialEq)]
pub struct Reply {
    /// HTTP status.
    pub status: u16,
    /// JSON body (`Null` if not JSON).
    pub json: Value,
    /// Raw body.
    pub raw: Bytes,
}

impl Reply {
    /// True for 2xx.
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// The contract error message, or the raw body.
    pub fn message(&self) -> String {
        self.json
            .get("message")
            .and_then(Value::as_str)
            .map_or_else(
                || String::from_utf8_lossy(&self.raw).into_owned(),
                str::to_owned,
            )
    }
}

/// Resolves the endpoint: `VOPNSENSE_API_SOCK`, else the installed socket
/// if present, else the setup-mode abstract socket.
pub fn resolve_endpoint(env_override: Option<&str>, installed_socket: &Path) -> SocketName {
    match env_override.filter(|s| !s.is_empty()) {
        Some(s) => SocketName::parse(s),
        None if installed_socket.exists() => SocketName::Path(installed_socket.to_path_buf()),
        None => SocketName::parse(SETUP_ABSTRACT_SOCKET),
    }
}

/// Default installed socket path.
pub fn installed_socket() -> &'static Path {
    Path::new(API_SOCKET)
}

/// API client.
#[derive(Debug, Clone)]
pub struct Client {
    endpoint: SocketName,
    timeout: Duration,
}

impl Client {
    /// Client of `endpoint` with a per-request timeout.
    pub fn new(endpoint: SocketName, timeout: Duration) -> Self {
        Client { endpoint, timeout }
    }

    /// The endpoint.
    pub fn endpoint(&self) -> &SocketName {
        &self.endpoint
    }

    /// Sends `method path` (relative to `/api/v1`) with an optional JSON body.
    pub async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Reply, ClientError> {
        let endpoint = self.endpoint.to_string();
        tokio::time::timeout(self.timeout, self.send(method, path, body))
            .await
            .map_err(|_| ClientError::Timeout(endpoint))?
    }

    /// The per-request timeout.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// The same endpoint with another per-request timeout (uploads).
    pub fn with_timeout(&self, timeout: Duration) -> Self {
        Client {
            endpoint: self.endpoint.clone(),
            timeout,
        }
    }

    /// Sends `method path` with a raw body of `content_type` (uploads).
    pub async fn request_bytes(
        &self,
        method: &str,
        path: &str,
        body: Bytes,
        content_type: &str,
    ) -> Result<Reply, ClientError> {
        let endpoint = self.endpoint.to_string();
        tokio::time::timeout(
            self.timeout,
            self.send_raw(method, path, Some((body, content_type))),
        )
        .await
        .map_err(|_| ClientError::Timeout(endpoint))?
    }

    /// Sends `method path` with the `len` bytes of `file` streamed as the
    /// body (never loaded whole), within this client's timeout.
    pub async fn request_file(
        &self,
        method: &str,
        path: &str,
        file: tokio::fs::File,
        len: u64,
        content_type: &str,
    ) -> Result<Reply, ClientError> {
        use futures::TryStreamExt;
        let body = StreamBody::new(
            tokio_util::io::ReaderStream::new(file).map_ok(hyper::body::Frame::data),
        );
        let endpoint = self.endpoint.to_string();
        tokio::time::timeout(
            self.timeout,
            self.exchange(method, path, Some((content_type, len)), body),
        )
        .await
        .map_err(|_| ClientError::Timeout(endpoint))?
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Reply, ClientError> {
        let payload = body.map(|b| (Bytes::from(b.to_string()), "application/json"));
        self.send_raw(method, path, payload).await
    }

    async fn send_raw(
        &self,
        method: &str,
        path: &str,
        body: Option<(Bytes, &str)>,
    ) -> Result<Reply, ClientError> {
        match body {
            Some((bytes, content_type)) => {
                let len = bytes.len() as u64;
                self.exchange(method, path, Some((content_type, len)), Full::new(bytes))
                    .await
            }
            None => {
                self.exchange(method, path, None, Full::new(Bytes::new()))
                    .await
            }
        }
    }

    /// One request on a new connection; `content` is the body's type and
    /// length.
    async fn exchange<B>(
        &self,
        method: &str,
        path: &str,
        content: Option<(&str, u64)>,
        body: B,
    ) -> Result<Reply, ClientError>
    where
        B: hyper::body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let stream = connect(&self.endpoint)
            .await
            .map_err(|e| ClientError::Unreachable {
                endpoint: self.endpoint.to_string(),
                reason: unreachable_reason(&e),
            })?;
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake::<_, B>(TokioIo::new(stream))
                .await
                .map_err(|e| ClientError::Protocol(e.to_string()))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut req = hyper::Request::builder()
            .method(method)
            .uri(format!("{API_PREFIX}{path}"))
            .header("host", "localhost")
            .header(crate::api::extract::CLIENT_HEADER, "vopnsensectl");
        if let Some((content_type, len)) = content {
            req = req
                .header("content-type", content_type)
                .header("content-length", len);
        }
        let req = req
            .body(body)
            .map_err(|e| ClientError::Protocol(e.to_string()))?;
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| ClientError::Protocol(e.to_string()))?;
        let status = resp.status().as_u16();
        let raw = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| ClientError::Protocol(e.to_string()))?
            .to_bytes();
        let json = serde_json::from_slice(&raw).unwrap_or(Value::Null);
        Ok(Reply { status, json, raw })
    }
}

/// The reason text of a failed connection. A refused permission gets the
/// two causes seen on installed hosts, since the controller itself may be
/// running fine.
fn unreachable_reason(e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        format!(
            "{e}; this session may not be in the group vopnsense-admin yet (the \
             installer adds you; log in again or run `newgrp vopnsense-admin`), or the \
             socket is not in that group (check `journalctl -u vopnsensed` for the API \
             socket error)"
        )
    } else {
        e.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_permission_names_the_group_and_the_socket() {
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let r = unreachable_reason(&denied);
        assert!(r.contains("newgrp vopnsense-admin"), "{r}");
        assert!(r.contains("journalctl -u vopnsensed"), "{r}");
        let gone = std::io::Error::from(std::io::ErrorKind::NotFound);
        assert_eq!(unreachable_reason(&gone), gone.to_string());
    }

    #[test]
    fn endpoint_resolution() {
        let dir = tempfile::tempdir().expect("tmp");
        let missing = dir.path().join("api.sock");
        assert_eq!(
            resolve_endpoint(Some("@x"), &missing),
            SocketName::Abstract("x".into())
        );
        assert_eq!(
            resolve_endpoint(Some("/p"), &missing),
            SocketName::Path("/p".into())
        );
        assert_eq!(
            resolve_endpoint(None, &missing),
            SocketName::Abstract("vopnsense-controller".into())
        );
        std::fs::write(&missing, b"").expect("touch");
        assert_eq!(
            resolve_endpoint(Some(""), &missing),
            SocketName::Path(missing.clone())
        );
        assert_eq!(installed_socket(), Path::new("/run/vopnsense/api.sock"));
    }

    #[tokio::test]
    async fn unreachable_and_reply_helpers() {
        let dir = tempfile::tempdir().expect("tmp");
        let c = Client::new(
            SocketName::Path(dir.path().join("none.sock")),
            Duration::from_secs(2),
        );
        assert!(matches!(
            c.request("GET", "/state", None).await,
            Err(ClientError::Unreachable { .. })
        ));
        assert!(c.endpoint().to_string().ends_with("none.sock"));
        let r = Reply {
            status: 404,
            json: serde_json::json!({"message": "nope"}),
            raw: Bytes::new(),
        };
        assert!(!r.ok());
        assert_eq!(r.message(), "nope");
        let r = Reply {
            status: 200,
            json: Value::Null,
            raw: Bytes::from_static(b"plain"),
        };
        assert!(r.ok());
        assert_eq!(r.message(), "plain");
    }

    #[tokio::test]
    async fn silent_server_times_out() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = dir.path().join("silent.sock");
        let listener = tokio::net::UnixListener::bind(&path).expect("bind");
        let hold = tokio::spawn(async move {
            let (s, _) = listener.accept().await.expect("accept");
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(s);
        });
        let c = Client::new(SocketName::Path(path), Duration::from_millis(200));
        assert!(matches!(
            c.request("GET", "/state", None).await,
            Err(ClientError::Timeout(_))
        ));
        hold.abort();
    }
}
