//! Requirements: QUAL-001, GUI-001, GUI-002, APP-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42aa8031-735b-41de-807f-cab9700c4b06
//!
//! Clients of the controller's real transports: HTTP/1.1 over its Unix
//! API socket (peer credentials are taken by the server from the socket),
//! a server-sent-events reader over the same socket, and HTTPS on the
//! loopback listener trusting only the controller's admin CA.

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::HeaderMap;
use hyper_util::rt::TokioIo;
use std::path::Path;
use std::time::Duration;

/// A complete response.
#[derive(Debug, Clone)]
pub struct Resp {
    /// Status code.
    pub status: u16,
    /// Headers.
    pub headers: HeaderMap,
    /// Body.
    pub body: Vec<u8>,
}

impl Resp {
    /// The body as JSON (`Null` when it is not JSON).
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or(serde_json::Value::Null)
    }

    /// The body as text.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// Every `Set-Cookie` header.
    pub fn set_cookies(&self) -> Vec<String> {
        self.headers
            .get_all(hyper::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect()
    }
}

/// HTTP client failure.
#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    /// Connection failure.
    #[error("connect: {0}")]
    Io(#[from] std::io::Error),
    /// Protocol failure.
    #[error("http: {0}")]
    Hyper(#[from] hyper::Error),
    /// Request construction failure.
    #[error("request: {0}")]
    Request(#[from] hyper::http::Error),
    /// HTTPS client failure.
    #[error("https: {0}")]
    Reqwest(#[from] reqwest::Error),
    /// TLS configuration failure.
    #[error("tls: {0}")]
    Tls(String),
}

async fn uds_sender(
    socket: &Path,
) -> Result<hyper::client::conn::http1::SendRequest<Full<Bytes>>, HttpError> {
    let stream = tokio::net::UnixStream::connect(socket).await?;
    let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(sender)
}

fn request(
    method: &str,
    uri: &str,
    body: Option<&serde_json::Value>,
    headers: &[(&str, &str)],
) -> Result<hyper::Request<Full<Bytes>>, HttpError> {
    let mut b = hyper::Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "localhost");
    if body.is_some() {
        b = b.header("content-type", "application/json");
    }
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let bytes = body.map(|v| Bytes::from(v.to_string())).unwrap_or_default();
    Ok(b.body(Full::new(bytes))?)
}

/// `method uri` over the Unix socket at `socket`.
pub async fn uds(
    socket: &Path,
    method: &str,
    uri: &str,
    body: Option<serde_json::Value>,
    headers: &[(&str, &str)],
) -> Result<Resp, HttpError> {
    let mut sender = uds_sender(socket).await?;
    let resp = sender
        .send_request(request(method, uri, body.as_ref(), headers)?)
        .await?;
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await?.to_bytes().to_vec();
    Ok(Resp {
        status,
        headers,
        body,
    })
}

/// One server-sent event.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SseEvent {
    /// `event:` name.
    pub event: String,
    /// `id:` value.
    pub id: Option<String>,
    /// `data:` lines joined with `\n`.
    pub data: String,
}

impl SseEvent {
    /// The data as JSON.
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.data).unwrap_or(serde_json::Value::Null)
    }
}

/// An open event stream.
#[derive(Debug)]
pub struct Sse {
    /// Response status.
    pub status: u16,
    body: Incoming,
    buf: String,
    ended: bool,
}

impl Sse {
    /// Opens `uri` (e.g. `/api/v1/events/stream`) over the Unix socket.
    pub async fn open(socket: &Path, uri: &str) -> Result<Self, HttpError> {
        let mut sender = uds_sender(socket).await?;
        let resp = sender
            .send_request(request(
                "GET",
                uri,
                None,
                &[("accept", "text/event-stream")],
            )?)
            .await?;
        Ok(Sse {
            status: resp.status().as_u16(),
            body: resp.into_body(),
            buf: String::new(),
            ended: false,
        })
    }

    fn parse_one(&mut self) -> Option<SseEvent> {
        loop {
            let end = self.buf.find("\n\n")?;
            let block: String = self.buf.drain(..end + 2).collect();
            let mut ev = SseEvent::default();
            let mut data = Vec::new();
            for line in block.lines() {
                if let Some(v) = line.strip_prefix("event:") {
                    ev.event = v.trim_start().to_owned();
                } else if let Some(v) = line.strip_prefix("id:") {
                    ev.id = Some(v.trim_start().to_owned());
                } else if let Some(v) = line.strip_prefix("data:") {
                    data.push(v.strip_prefix(' ').unwrap_or(v).to_owned());
                }
            }
            ev.data = data.join("\n");
            if !ev.event.is_empty() || !ev.data.is_empty() {
                return Some(ev);
            }
            // comment / keep-alive block: keep looking
        }
    }

    /// The next event within `timeout` (`None` on timeout or end).
    pub async fn next(&mut self, timeout: Duration) -> Option<SseEvent> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(ev) = self.parse_one() {
                return Some(ev);
            }
            if self.ended {
                return None;
            }
            match tokio::time::timeout_at(deadline, self.body.frame()).await {
                Ok(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data() {
                        self.buf
                            .push_str(&String::from_utf8_lossy(&data).replace("\r\n", "\n"));
                    }
                }
                Ok(Some(Err(_)) | None) => self.ended = true,
                Err(_) => return None,
            }
        }
    }

    /// The next event named `name` within `timeout`, skipping others.
    pub async fn next_named(&mut self, name: &str, timeout: Duration) -> Option<SseEvent> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let ev = self.next(left).await?;
            if ev.event == name {
                return Some(ev);
            }
        }
    }

    /// True once the server ended the stream.
    pub fn ended(&self) -> bool {
        self.ended
    }
}

/// The workspace's rustls crypto provider (`ring`; its post-quantum
/// deprecation note does not matter for loopback test connections).
pub fn provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)]
    std::sync::Arc::new(rustls::crypto::ring::default_provider())
}

/// An HTTPS client that trusts only `ca_der` (the admin CA).
pub fn https_client(ca_der: &[u8]) -> Result<reqwest::Client, HttpError> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca_der.to_vec()))
        .map_err(|e| HttpError::Tls(e.to_string()))?;
    let cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| HttpError::Tls(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(reqwest::Client::builder()
        .tls_backend_preconfigured(cfg)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}

/// Extracts `name=value` from `Set-Cookie` headers.
pub fn cookie(set_cookies: &[String], name: &str) -> Option<String> {
    set_cookies.iter().find_map(|c| {
        let first = c.split(';').next()?.trim();
        let (k, v) = first.split_once('=')?;
        (k == name).then(|| v.to_owned())
    })
}
