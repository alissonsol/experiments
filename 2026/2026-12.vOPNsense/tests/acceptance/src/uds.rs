//! Requirements: APP-003, QUAL-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e17d95-2b07-4ec9-89e3-976d66642792
//!
//! A small HTTP/1.1 client for the controller API over its Unix socket
//! (`/run/vopnsense/api.sock`, or an abstract `@name` socket in setup
//! mode). One request per connection (`Connection: close`); the response
//! may be length-delimited, chunked or close-delimited. Authorization is
//! the socket peer credential (design 20.1), so no secret is sent.

use async_trait::async_trait;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// Largest accepted response (headers + body).
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// Transport errors.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    /// Connecting or exchanging data failed.
    #[error("controller socket {socket}: {source}")]
    Io {
        /// Socket.
        socket: String,
        /// Cause.
        source: std::io::Error,
    },
    /// The exchange did not finish in time.
    #[error("controller socket {0}: timed out")]
    Timeout(String),
    /// The response was not valid HTTP/1.1.
    #[error("malformed HTTP response: {0}")]
    Malformed(String),
}

/// A parsed HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Status code.
    pub status: u16,
    /// Headers (names lowercased).
    pub headers: Vec<(String, String)>,
    /// Decoded body.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// First header value by (lowercase) name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// True for 2xx.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Something that can carry an API request (the UDS client, or a fake).
#[async_trait]
pub trait ApiTransport: Send + Sync {
    /// Sends `method path` with an optional JSON body. `path` is the full
    /// request target, e.g. `/api/v1/state`.
    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, TransportError>;
}

/// UDS HTTP client.
#[derive(Debug, Clone)]
pub struct UdsClient {
    socket: String,
    timeout: Duration,
}

impl UdsClient {
    /// New client for a socket path or `@abstract` name.
    pub fn new(socket: impl Into<String>, timeout: Duration) -> Self {
        UdsClient {
            socket: socket.into(),
            timeout,
        }
    }

    /// The socket address.
    pub fn socket(&self) -> &str {
        &self.socket
    }

    async fn connect(&self) -> std::io::Result<UnixStream> {
        match self.socket.strip_prefix('@') {
            Some(name) => {
                let name = name.as_bytes().to_vec();
                let std_stream = tokio::task::spawn_blocking(move || {
                    use std::os::linux::net::SocketAddrExt;
                    let addr = std::os::unix::net::SocketAddr::from_abstract_name(&name)?;
                    let s = std::os::unix::net::UnixStream::connect_addr(&addr)?;
                    s.set_nonblocking(true)?;
                    Ok::<_, std::io::Error>(s)
                })
                .await
                .map_err(std::io::Error::other)??;
                UnixStream::from_std(std_stream)
            }
            None => UnixStream::connect(&self.socket).await,
        }
    }

    async fn exchange(&self, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        let io = |source| TransportError::Io {
            socket: self.socket.clone(),
            source,
        };
        let mut stream = self.connect().await.map_err(io)?;
        stream.write_all(request).await.map_err(io)?;
        stream.flush().await.map_err(io)?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        loop {
            let n = stream.read(&mut chunk).await.map_err(io)?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.len() > MAX_RESPONSE_BYTES {
                return Err(TransportError::Malformed("response too large".into()));
            }
            if response_complete(&buf) {
                break;
            }
        }
        Ok(buf)
    }
}

#[async_trait]
impl ApiTransport for UdsClient {
    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, TransportError> {
        let request = build_request(method, path, body);
        let raw = tokio::time::timeout(self.timeout, self.exchange(&request))
            .await
            .map_err(|_| TransportError::Timeout(self.socket.clone()))??;
        parse_response(&raw)
    }
}

/// Serializes a request (`Host: localhost`, `Connection: close`).
pub fn build_request(method: &str, path: &str, body: Option<&[u8]>) -> Vec<u8> {
    let mut out = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: vop-qual\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    match body {
        Some(b) => {
            out.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                b.len()
            ));
            let mut bytes = out.into_bytes();
            bytes.extend_from_slice(b);
            bytes
        }
        None => {
            if method != "GET" && method != "HEAD" {
                out.push_str("Content-Length: 0\r\n");
            }
            out.push_str("\r\n");
            out.into_bytes()
        }
    }
}

fn split_head(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    raw.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| (&raw[..i], &raw[i + 4..]))
}

/// True once a length-delimited or chunked response has fully arrived
/// (close-delimited responses complete at EOF).
fn response_complete(raw: &[u8]) -> bool {
    let Some((head, rest)) = split_head(raw) else {
        return false;
    };
    let Ok((_, headers)) = parse_head(head) else {
        return true;
    };
    if is_chunked(&headers) {
        return decode_chunked(rest).is_ok();
    }
    match content_length(&headers) {
        Some(Ok(n)) => rest.len() >= n,
        _ => false,
    }
}

type Head = (u16, Vec<(String, String)>);

fn parse_head(head: &[u8]) -> Result<Head, TransportError> {
    let text = std::str::from_utf8(head)
        .map_err(|_| TransportError::Malformed("non-UTF-8 header".into()))?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(TransportError::Malformed(format!(
            "bad status line {status_line:?}"
        )));
    }
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|s| (100..600).contains(s))
        .ok_or_else(|| TransportError::Malformed(format!("bad status line {status_line:?}")))?;
    let mut headers = Vec::new();
    for line in lines {
        let (k, v) = line
            .split_once(':')
            .ok_or_else(|| TransportError::Malformed(format!("bad header line {line:?}")))?;
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
    }
    Ok((status, headers))
}

fn is_chunked(headers: &[(String, String)]) -> bool {
    headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"))
}

fn content_length(headers: &[(String, String)]) -> Option<Result<usize, TransportError>> {
    headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .map(|(_, v)| {
            v.parse::<usize>()
                .map_err(|_| TransportError::Malformed(format!("bad content-length {v:?}")))
        })
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>, TransportError> {
    let mut out = Vec::new();
    loop {
        let line_end = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| TransportError::Malformed("truncated chunk size".into()))?;
        let size_text = std::str::from_utf8(&data[..line_end])
            .map_err(|_| TransportError::Malformed("bad chunk size".into()))?;
        let size_hex = size_text.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| TransportError::Malformed(format!("bad chunk size {size_hex:?}")))?;
        data = &data[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if data.len() < size + 2 {
            return Err(TransportError::Malformed("truncated chunk".into()));
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

/// Parses a complete raw response.
pub fn parse_response(raw: &[u8]) -> Result<HttpResponse, TransportError> {
    let (head, rest) =
        split_head(raw).ok_or_else(|| TransportError::Malformed("incomplete header".into()))?;
    let (status, headers) = parse_head(head)?;
    let body = if is_chunked(&headers) {
        decode_chunked(rest)?
    } else {
        match content_length(&headers) {
            Some(n) => {
                let n = n?;
                if rest.len() < n {
                    return Err(TransportError::Malformed(format!(
                        "body truncated: {} of {n} bytes",
                        rest.len()
                    )));
                }
                rest[..n].to_vec()
            }
            None => rest.to_vec(),
        }
    };
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    #[test]
    fn builds_requests() {
        let get = String::from_utf8(build_request("GET", "/api/v1/state", None)).unwrap();
        assert!(get.starts_with("GET /api/v1/state HTTP/1.1\r\nHost: localhost\r\n"));
        assert!(!get.contains("Content-Length"));
        assert!(get.ends_with("\r\n\r\n"));
        let post = String::from_utf8(build_request("POST", "/x", None)).unwrap();
        assert!(post.contains("Content-Length: 0\r\n"));
        let body = String::from_utf8(build_request("POST", "/x", Some(b"{}"))).unwrap();
        assert!(body.contains("Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"));
    }

    #[test]
    fn parses_responses() {
        let r = parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-A: b\r\n\r\n{}extra")
            .unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"{}");
        assert_eq!(r.header("x-a"), Some("b"));
        assert!(r.header("nope").is_none());
        assert!(r.is_success());
        let r = parse_response(b"HTTP/1.1 404 Not Found\r\n\r\nclose-delimited").unwrap();
        assert_eq!(r.body, b"close-delimited");
        assert!(!r.is_success());
        let r = parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;ext=1\r\nabc\r\n2\r\nde\r\n0\r\n\r\n")
            .unwrap();
        assert_eq!(r.body, b"abcde");
        for bad in [
            &b"HTTP/1.1 200 OK\r\n"[..],
            b"SPDY 200\r\n\r\n",
            b"HTTP/1.1 abc\r\n\r\n",
            b"HTTP/1.1 999 x\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nnocolon\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5",
            b"HTTP/1.1 200 OK\r\n\xff: x\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\xff\r\n",
        ] {
            assert!(
                parse_response(bad).is_err(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn completion_detection() {
        assert!(!response_complete(b"HTTP/1.1 200 OK\r\n"));
        assert!(response_complete(b"garbage\r\n\r\n"));
        assert!(!response_complete(
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nab"
        ));
        assert!(response_complete(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nab"
        ));
        assert!(!response_complete(b"HTTP/1.1 200 OK\r\n\r\nab"));
        assert!(!response_complete(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n"
        ));
        assert!(response_complete(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        ));
    }

    async fn one_shot_server(listener: UnixListener, response: &'static [u8], delay: Duration) {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let _ = s.read(&mut buf).await.unwrap();
        tokio::time::sleep(delay).await;
        let _ = s.write_all(response).await;
        let _ = s.shutdown().await;
    }

    #[tokio::test]
    async fn exchanges_over_a_path_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(one_shot_server(
            listener,
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntrue",
            Duration::ZERO,
        ));
        let client = UdsClient::new(path.to_string_lossy(), Duration::from_secs(5));
        assert_eq!(client.socket(), path.to_string_lossy());
        let r = client
            .request("POST", "/api/v1/x", Some(b"{}"))
            .await
            .unwrap();
        assert_eq!(r.body, b"true");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn exchanges_over_an_abstract_socket() {
        use std::os::linux::net::SocketAddrExt;
        let name = format!("vop-qual-test-{}", std::process::id());
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let std_listener = std::os::unix::net::UnixListener::bind_addr(&addr).unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let listener = UnixListener::from_std(std_listener).unwrap();
        let server = tokio::spawn(one_shot_server(
            listener,
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
            Duration::ZERO,
        ));
        let client = UdsClient::new(format!("@{name}"), Duration::from_secs(5));
        let r = client.request("GET", "/api/v1/state", None).await.unwrap();
        assert_eq!(r.body, b"ok");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn errors_and_timeouts() {
        let dir = tempfile::tempdir().unwrap();
        let missing = UdsClient::new(
            dir.path().join("none.sock").to_string_lossy(),
            Duration::from_secs(1),
        );
        let e = missing.request("GET", "/", None).await.unwrap_err();
        assert!(matches!(e, TransportError::Io { .. }), "{e}");
        let missing_abstract =
            UdsClient::new("@vop-qual-no-such-socket-xyz", Duration::from_secs(1));
        assert!(missing_abstract.request("GET", "/", None).await.is_err());

        let path = dir.path().join("slow.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(one_shot_server(
            listener,
            b"HTTP/1.1 200 OK\r\n\r\n",
            Duration::from_millis(500),
        ));
        let slow = UdsClient::new(path.to_string_lossy(), Duration::from_millis(50));
        let e = slow.request("GET", "/", None).await.unwrap_err();
        assert!(matches!(e, TransportError::Timeout(_)), "{e}");
        server.abort();
    }
}
