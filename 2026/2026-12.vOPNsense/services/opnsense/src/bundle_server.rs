//! Requirements: PRE-003, NET-009
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 426ae398-d8a7-4995-81cd-fc9baccf62c2
//!
//! One-shot HTTPS server that hands the guest bundle to `first-boot.sh`
//! over the management network (design 11.2 step 3b).
//!
//! [`start`] binds to the given mgmt host address only, generates (or
//! takes) a self-signed certificate, and serves exactly one file at an
//! unguessable path `/bundle/<token>`. It returns the URL, the certificate
//! SHA-256, the `curl --pinnedpubkey` value and the file SHA-256 that the
//! first-boot script pins. The server stops after one complete successful
//! `GET` or when the timeout expires ([`BundleServer::wait`]).
//!
//! When [`BundleServerConfig::allowed_peer`] is set (the guest's mgmt
//! address is known), connections from any other address are dropped right
//! after `accept`; at most [`MAX_CONNECTIONS`] connections are handled
//! concurrently, further ones are dropped.

use crate::x509::SelfSigned;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

/// Default lifetime of the server.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(1800);
/// Per-connection handshake/request timeout.
pub const CONN_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum request head size.
const MAX_HEAD: usize = 8192;
/// Concurrent connection cap.
pub const MAX_CONNECTIONS: usize = 4;

/// Bundle server errors.
#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    /// Bind or socket failure.
    #[error("socket: {0}")]
    Io(#[from] std::io::Error),
    /// Certificate generation failed.
    #[error("certificate: {0}")]
    Cert(#[from] crate::x509::X509Error),
    /// TLS configuration failed.
    #[error("tls: {0}")]
    Tls(#[from] rustls::Error),
    /// Refusing to bind a wildcard or non-local address.
    #[error("refusing to bind {0}: a specific mgmt address is required")]
    Wildcard(SocketAddr),
    /// The server task failed.
    #[error("server task: {0}")]
    Task(String),
}

/// Server parameters.
#[derive(Debug, Clone)]
pub struct BundleServerConfig {
    /// Address to bind (mgmt host IP; port 0 = ephemeral).
    pub bind: SocketAddr,
    /// File to serve.
    pub file: PathBuf,
    /// Lifetime.
    pub timeout: Duration,
    /// Certificate; generated when `None`.
    pub identity: Option<SelfSigned>,
    /// Only this peer may connect (the guest's mgmt address).
    pub allowed_peer: Option<std::net::IpAddr>,
}

/// How the server ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleOutcome {
    /// The file was delivered completely once.
    Served {
        /// Client address.
        peer: SocketAddr,
        /// Bytes sent.
        bytes: u64,
    },
    /// Nobody fetched the file in time.
    TimedOut,
}

/// A running bundle server.
#[derive(Debug)]
pub struct BundleServer {
    /// URL to fetch.
    pub url: String,
    /// Lowercase hex SHA-256 of the DER certificate.
    pub cert_sha256: String,
    /// `curl --pinnedpubkey` value.
    pub curl_pin: String,
    /// Lowercase hex SHA-256 of the served file.
    pub file_sha256: String,
    /// Bound address.
    pub local_addr: SocketAddr,
    task: JoinHandle<BundleOutcome>,
}

impl BundleServer {
    /// Waits for the server to finish.
    pub async fn wait(self) -> Result<BundleOutcome, BundleError> {
        self.task
            .await
            .map_err(|e| BundleError::Task(e.to_string()))
    }

    /// Stops the server early.
    pub fn abort(&self) {
        self.task.abort();
    }
}

/// Starts the server.
pub async fn start(cfg: BundleServerConfig) -> Result<BundleServer, BundleError> {
    if cfg.bind.ip().is_unspecified() {
        return Err(BundleError::Wildcard(cfg.bind));
    }
    let file_sha256 = hex::encode(crate::verify::sha256_file(&cfg.file).map_err(|e| match e {
        crate::verify::VerifyError::Io(io) => BundleError::Io(io),
        other => BundleError::Task(other.to_string()),
    })?);
    let size = tokio::fs::metadata(&cfg.file).await?.len();
    let identity = match cfg.identity {
        Some(i) => i,
        None => {
            let ip = cfg.bind.ip();
            tokio::task::spawn_blocking(move || {
                SelfSigned::generate(ip, time::OffsetDateTime::now_utc(), 2)
            })
            .await
            .map_err(|e| BundleError::Task(e.to_string()))??
        }
    };
    let server_cfg = rustls::ServerConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(identity.cert_der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                identity.key_der().expose().clone(),
            )),
        )?;
    let listener = TcpListener::bind(cfg.bind).await?;
    let local_addr = listener.local_addr()?;
    let mut token = [0u8; 16];
    rand::fill(&mut token);
    let path = format!("/bundle/{}", hex::encode(token));
    let host = match local_addr {
        SocketAddr::V4(a) => format!("{}:{}", a.ip(), a.port()),
        SocketAddr::V6(a) => format!("[{}]:{}", a.ip(), a.port()),
    };
    let url = format!("https://{host}{path}");
    let state = Arc::new(Shared {
        acceptor: TlsAcceptor::from(Arc::new(server_cfg)),
        path,
        file: cfg.file.clone(),
        size,
        claimed: AtomicBool::new(false),
    });
    let task = tokio::spawn(serve(listener, state, cfg.timeout, cfg.allowed_peer));
    Ok(BundleServer {
        url,
        cert_sha256: hex::encode(identity.cert_sha256()),
        curl_pin: identity.curl_pin(),
        file_sha256,
        local_addr,
        task,
    })
}

struct Shared {
    acceptor: TlsAcceptor,
    path: String,
    file: PathBuf,
    size: u64,
    claimed: AtomicBool,
}

/// A timed-out or cancelled send must release the one-shot claim. The
/// flag stays set only after a complete transfer.
struct TransferClaim<'a> {
    flag: &'a AtomicBool,
    delivered: bool,
}

impl<'a> TransferClaim<'a> {
    fn acquire(flag: &'a AtomicBool) -> Option<Self> {
        if flag.swap(true, Ordering::SeqCst) {
            return None;
        }
        Some(Self {
            flag,
            delivered: false,
        })
    }
}

impl Drop for TransferClaim<'_> {
    fn drop(&mut self) {
        if !self.delivered {
            self.flag.store(false, Ordering::SeqCst);
        }
    }
}

pub(crate) enum Head {
    Complete(Vec<u8>),
    Closed,
    TooLarge,
}

/// Both provisioning servers serve one request per connection. Bound
/// the entire header, even if a stalled guest drip-feeds single bytes.
pub(crate) async fn read_head(
    reader: &mut (impl AsyncReadExt + Unpin),
    budget: Duration,
) -> std::io::Result<Head> {
    let mut head = Vec::with_capacity(1024);
    let mut buf = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + budget;
    loop {
        let limit = buf.len().min(MAX_HEAD - head.len());
        let n = tokio::time::timeout_at(deadline, reader.read(&mut buf[..limit]))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "request"))??;
        if n == 0 {
            return Ok(Head::Closed);
        }
        let start = head.len().saturating_sub(3);
        head.extend_from_slice(&buf[..n]);
        if let Some(i) = head[start..].windows(4).position(|w| w == b"\r\n\r\n") {
            head.truncate(start + i + 4);
            return Ok(Head::Complete(head));
        }
        if head.len() == MAX_HEAD {
            return Ok(Head::TooLarge);
        }
    }
}

async fn serve(
    listener: TcpListener,
    state: Arc<Shared>,
    timeout: Duration,
    allowed_peer: Option<std::net::IpAddr>,
) -> BundleOutcome {
    let deadline = tokio::time::Instant::now() + timeout;
    let (tx, mut rx) = mpsc::channel::<(SocketAddr, u64)>(1);
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut conns = tokio::task::JoinSet::new();
    let outcome = loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break BundleOutcome::TimedOut,
            Some((peer, bytes)) = rx.recv() => break BundleOutcome::Served { peer, bytes },
            acc = listener.accept() => {
                let (sock, peer) = match acc {
                    Ok(connection) => connection,
                    Err(e) => {
                        tracing::warn!(error = %e, "provisioning accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                if allowed_peer.is_some_and(|p| p != peer.ip()) {
                    drop(sock);
                    continue;
                }
                let Ok(permit) = slots.clone().try_acquire_owned() else {
                    drop(sock);
                    continue;
                };
                let st = state.clone();
                let tx = tx.clone();
                conns.spawn(async move {
                    let _permit = permit;
                    match tokio::time::timeout(CONN_TIMEOUT * 20, handle(sock, &st)).await {
                        Ok(Ok(Some(bytes))) => { let _ = tx.send((peer, bytes)).await; }
                        Ok(Ok(None)) => {}
                        Ok(Err(e)) => tracing::debug!(%peer, error = %e, "bundle connection interrupted"),
                        Err(_) => tracing::warn!(%peer, "bundle transfer timed out"),
                    }
                });
            }
            Some(joined) = conns.join_next(), if !conns.is_empty() => {
                if let Err(e) = joined { tracing::warn!(error = %e, "provisioning connection task failed"); }
            }
        }
    };
    conns.abort_all();
    outcome
}

/// Parsed request line.
#[derive(Debug, PartialEq, Eq)]
pub struct RequestLine {
    /// Method.
    pub method: String,
    /// Path.
    pub path: String,
}

/// Parses the request head (up to the blank line).
pub fn parse_request_head(head: &[u8]) -> Option<RequestLine> {
    let text = std::str::from_utf8(head).ok()?;
    let first = text.lines().next()?;
    let mut it = first.split(' ');
    let (method, path, version) = (it.next()?, it.next()?, it.next()?);
    if it.next().is_some() || !version.starts_with("HTTP/1.") {
        return None;
    }
    Some(RequestLine {
        method: method.to_owned(),
        path: path.to_owned(),
    })
}

async fn handle(sock: tokio::net::TcpStream, st: &Shared) -> std::io::Result<Option<u64>> {
    let mut tls = tokio::time::timeout(CONN_TIMEOUT, st.acceptor.accept(sock))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "handshake"))??;
    let head = match read_head(&mut tls, CONN_TIMEOUT).await? {
        Head::Closed => return Ok(None),
        Head::TooLarge => return respond(&mut tls, "431 Request Header Fields Too Large").await,
        Head::Complete(bytes) => bytes,
    };
    let Some(req) = parse_request_head(&head) else {
        return respond(&mut tls, "400 Bad Request").await;
    };
    if req.method != "GET" {
        return respond(&mut tls, "405 Method Not Allowed").await;
    }
    if req.path != st.path {
        return respond(&mut tls, "404 Not Found").await;
    }
    let Some(mut claim) = TransferClaim::acquire(&st.claimed) else {
        return respond(&mut tls, "410 Gone").await;
    };
    let sent = send_file(&mut tls, &st.file, st.size).await?;
    claim.delivered = true;
    Ok(Some(sent))
}

async fn respond<S: AsyncWriteExt + Unpin>(
    s: &mut S,
    status: &str,
) -> std::io::Result<Option<u64>> {
    s.write_all(
        format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    s.shutdown().await?;
    Ok(None)
}

async fn send_file<S: AsyncWriteExt + Unpin>(
    s: &mut S,
    file: &Path,
    size: u64,
) -> std::io::Result<u64> {
    s.write_all(
        format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await?;
    let mut f = tokio::fs::File::open(file).await?;
    let sent = tokio::io::copy(&mut f, s).await?;
    s.flush().await?;
    s.shutdown().await?;
    if sent != size {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "file changed while serving",
        ));
    }
    Ok(sent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;

    #[tokio::test]
    async fn timed_out_connection_frees_the_transfer_claim() {
        let claimed = AtomicBool::new(false);
        let result = tokio::time::timeout(Duration::from_millis(10), async {
            let _claim = TransferClaim::acquire(&claimed).expect("claim");
            assert!(TransferClaim::acquire(&claimed).is_none());
            std::future::pending::<()>().await;
        })
        .await;
        assert!(result.is_err());
        assert!(!claimed.load(Ordering::SeqCst));
        let mut claim = TransferClaim::acquire(&claimed).expect("reopened");
        claim.delivered = true;
        drop(claim);
        assert!(TransferClaim::acquire(&claimed).is_none());
    }

    #[tokio::test]
    async fn a_truncated_bundle_is_not_a_complete_transfer() {
        let dir = tempfile::tempdir().expect("dir");
        let file = dir.path().join("bundle");
        std::fs::write(&file, b"short").expect("file");
        let err = send_file(&mut Vec::new(), &file, 10)
            .await
            .expect_err("truncated");
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        let mut input = b"GET /file HTTP/1.1\r\n".as_slice();
        assert!(matches!(
            read_head(&mut input, CONN_TIMEOUT).await.expect("head"),
            Head::Closed
        ));
    }

    #[tokio::test]
    async fn header_read_observes_deadline_size_boundary_and_split_terminator() {
        for length in [MAX_HEAD, MAX_HEAD + 1] {
            let mut input = vec![b'x'; length - 4];
            input.extend_from_slice(b"\r\n\r\n");
            let result = read_head(&mut input.as_slice(), CONN_TIMEOUT)
                .await
                .expect("head");
            assert_eq!(matches!(result, Head::Complete(_)), length == MAX_HEAD);
        }
        let mut short = vec![b'x'; 1022];
        short.extend_from_slice(b"\r\n\r\nignored");
        let head = read_head(&mut short.as_slice(), CONN_TIMEOUT)
            .await
            .expect("head");
        assert!(matches!(head,Head::Complete(h) if h.len()==1026));
        let (mut reader, _writer) = tokio::io::duplex(32);
        let result = read_head(&mut reader, Duration::from_millis(20)).await;
        assert!(matches!(result,Err(e) if e.kind()==std::io::ErrorKind::TimedOut));
    }

    async fn get(addr: SocketAddr, pin: [u8; 32], req: &str) -> std::io::Result<Vec<u8>> {
        let cfg = crate::tls::pinned_client_config(pin).map_err(std::io::Error::other)?;
        let conn = TlsConnector::from(Arc::new(cfg));
        let tcp = TcpStream::connect(addr).await?;
        let mut tls = conn
            .connect(
                ServerName::try_from("127.0.0.1").map_err(std::io::Error::other)?,
                tcp,
            )
            .await?;
        tls.write_all(req.as_bytes()).await?;
        let mut out = Vec::new();
        tls.read_to_end(&mut out).await?;
        Ok(out)
    }

    fn cfg(file: &Path, timeout: Duration) -> BundleServerConfig {
        BundleServerConfig {
            bind: "127.0.0.1:0".parse().expect("addr"),
            file: file.to_owned(),
            timeout,
            identity: Some(SelfSigned::generate_for_test(
                "127.0.0.1".parse().expect("ip"),
            )),
            allowed_peer: Some("127.0.0.1".parse().expect("ip")),
        }
    }

    #[tokio::test]
    async fn serves_once_then_stops() {
        let dir = tempfile::tempdir().expect("dir");
        let file = dir.path().join("bundle.tar.gz");
        let content: Vec<u8> = (0..100_000u32).map(|i| (i % 253) as u8).collect();
        std::fs::write(&file, &content).expect("write");
        let srv = start(cfg(&file, Duration::from_secs(30)))
            .await
            .expect("start");
        assert_eq!(srv.file_sha256, crate::verify::sha256_hex(&content));
        assert!(srv.curl_pin.starts_with("sha256//"));
        let pin: [u8; 32] = crate::tls::parse_fingerprint(&srv.cert_sha256).expect("pin");
        let path = srv
            .url
            .split_once("127.0.0.1")
            .and_then(|(_, r)| r.split_once('/').map(|(_, p)| format!("/{p}")))
            .expect("path");
        let addr = srv.local_addr;

        // Wrong pin: handshake fails.
        assert!(get(addr, [1; 32], "GET / HTTP/1.1\r\n\r\n").await.is_err());
        // Wrong path, wrong method, malformed request: no delivery.
        let r = get(addr, pin, "GET /bundle/nope HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .expect("404");
        assert!(r.starts_with(b"HTTP/1.1 404"));
        let r = get(addr, pin, &format!("POST {path} HTTP/1.1\r\n\r\n"))
            .await
            .expect("405");
        assert!(r.starts_with(b"HTTP/1.1 405"));
        let r = get(addr, pin, "garbage\r\n\r\n").await.expect("400");
        assert!(r.starts_with(b"HTTP/1.1 400"));

        let r = get(
            addr,
            pin,
            &format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n"),
        )
        .await
        .expect("200");
        let split = r.windows(4).position(|w| w == b"\r\n\r\n").expect("head") + 4;
        assert!(r.starts_with(b"HTTP/1.1 200 OK"));
        assert_eq!(&r[split..], &content[..]);
        match srv.wait().await.expect("wait") {
            BundleOutcome::Served { bytes, .. } => assert_eq!(bytes, content.len() as u64),
            other => panic!("unexpected {other:?}"),
        }
        // The listener is closed afterwards.
        assert!(
            get(addr, pin, &format!("GET {path} HTTP/1.1\r\n\r\n"))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn times_out_and_rejects_wildcard() {
        let dir = tempfile::tempdir().expect("dir");
        let file = dir.path().join("b");
        std::fs::write(&file, b"x").expect("write");
        let srv = start(cfg(&file, Duration::from_millis(100)))
            .await
            .expect("start");
        assert_eq!(srv.wait().await.expect("wait"), BundleOutcome::TimedOut);
        let mut c = cfg(&file, Duration::from_secs(1));
        c.bind = "0.0.0.0:0".parse().expect("addr");
        assert!(matches!(start(c).await, Err(BundleError::Wildcard(_))));
        let c = cfg(&dir.path().join("missing"), Duration::from_secs(1));
        assert!(matches!(start(c).await, Err(BundleError::Io(_))));
        let srv = start(cfg(&file, Duration::from_secs(30)))
            .await
            .expect("start");
        srv.abort();
        assert!(srv.wait().await.is_err());
    }

    #[tokio::test]
    async fn foreign_peer_and_excess_connections_are_dropped() {
        let dir = tempfile::tempdir().expect("dir");
        let file = dir.path().join("b");
        std::fs::write(&file, b"payload").expect("write");
        let mut c = cfg(&file, Duration::from_secs(30));
        c.allowed_peer = Some("10.255.253.2".parse().expect("ip"));
        let srv = start(c).await.expect("start");
        let pin = crate::tls::parse_fingerprint(&srv.cert_sha256).expect("pin");
        assert!(
            get(srv.local_addr, pin, "GET / HTTP/1.1\r\n\r\n")
                .await
                .is_err(),
            "foreign peer gets no TLS session"
        );
        srv.abort();

        let srv = start(cfg(&file, Duration::from_secs(30)))
            .await
            .expect("start");
        let mut held = Vec::new();
        for _ in 0..MAX_CONNECTIONS {
            held.push(TcpStream::connect(srv.local_addr).await.expect("hold"));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            get(srv.local_addr, pin_of(&srv), "GET / HTTP/1.1\r\n\r\n")
                .await
                .is_err(),
            "over the cap"
        );
        drop(held);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let r = get(srv.local_addr, pin_of(&srv), "GET /nope HTTP/1.1\r\n\r\n")
            .await
            .expect("slot free again");
        assert!(r.starts_with(b"HTTP/1.1 404"));
        srv.abort();
    }

    fn pin_of(srv: &BundleServer) -> [u8; 32] {
        crate::tls::parse_fingerprint(&srv.cert_sha256).expect("pin")
    }

    #[tokio::test]
    async fn oversized_head_and_generated_identity() {
        let dir = tempfile::tempdir().expect("dir");
        let file = dir.path().join("b");
        std::fs::write(&file, b"payload").expect("write");
        let mut c = cfg(&file, Duration::from_secs(30));
        c.identity = None;
        let srv = start(c).await.expect("start with generated cert");
        let pin = crate::tls::parse_fingerprint(&srv.cert_sha256).expect("pin");
        let big = format!("GET /{} HTTP/1.1\r\n", "a".repeat(10_000));
        let r = get(srv.local_addr, pin, &big).await.expect("431");
        assert!(r.starts_with(b"HTTP/1.1 431"));
        srv.abort();
    }

    #[test]
    fn request_head_parsing() {
        assert_eq!(
            parse_request_head(b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n"),
            Some(RequestLine {
                method: "GET".into(),
                path: "/a".into()
            })
        );
        assert!(parse_request_head(b"GET /a\r\n\r\n").is_none());
        assert!(parse_request_head(b"GET /a HTTP/2 extra\r\n").is_none());
        assert!(parse_request_head(b"GET /a SPDY\r\n").is_none());
        assert!(parse_request_head(&[0xff, 0xfe]).is_none());
    }
}
