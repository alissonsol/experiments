//! Requirements: PRE-003, NET-009
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4238be28-6cd9-4118-ba7a-b51370a59536
//!
//! Package-cache server for provisioning (design 11.2, "Before replacing
//! the existing router"): serves the offline package repository planned by
//! [`crate::pkgcache`] to the guest's `pkg` over the management network.
//!
//! * Bound to one specific mgmt host address (wildcards are refused);
//! * only `GET`/`HEAD` of regular files below the cache root, under
//!   [`crate::pkgcache::SERVE_PREFIX`]; no directory listing, no `..`, no
//!   symlink escaping the root;
//! * optionally restricted to one peer address (the guest's mgmt IP):
//!   other peers are dropped right after `accept`;
//! * at most [`RepoServerConfig::max_connections`] concurrent connections,
//!   each with a bounded request time;
//! * runs until [`RepoServer::stop`].
//!
//! Plain HTTP is deliberate: `pkg` verifies the official catalogue
//! signature and the per-package SHA-256 values in it, the link is the
//! host-only mgmt segment, and no TLS trust anchor has to be installed in
//! the guest (see the [`crate::pkgcache`] module documentation).

use crate::bundle_server::{Head, parse_request_head, read_head};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, oneshot};
use tokio::task::JoinHandle;

/// Default concurrent connection cap.
pub const DEFAULT_MAX_CONNECTIONS: usize = 4;
/// Time allowed to receive a request head.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Time allowed to send one file.
pub const TRANSFER_TIMEOUT: Duration = Duration::from_secs(1800);

/// Server errors.
#[derive(Debug, thiserror::Error)]
pub enum RepoServerError {
    /// Bind or socket failure.
    #[error("socket: {0}")]
    Io(#[from] std::io::Error),
    /// Refusing to bind a wildcard address.
    #[error("refusing to bind {0}: a specific mgmt address is required")]
    Wildcard(SocketAddr),
    /// The cache root is not a directory.
    #[error("cache root {0} is not a directory")]
    Root(PathBuf),
    /// Invalid configuration.
    #[error("invalid configuration: {0}")]
    Config(String),
}

/// Server parameters.
#[derive(Debug, Clone)]
pub struct RepoServerConfig {
    /// Address to bind (mgmt host IP; port 0 = ephemeral).
    pub bind: SocketAddr,
    /// Cache root ([`crate::pkgcache::PkgCachePlan::cache_dir`]).
    pub root: PathBuf,
    /// Only this peer may connect (the guest's mgmt address).
    pub allowed_peer: Option<IpAddr>,
    /// Concurrent connection cap (1..=64).
    pub max_connections: usize,
}

impl RepoServerConfig {
    /// Configuration with the defaults (peer restriction on, 4 connections).
    pub fn new(bind: SocketAddr, root: PathBuf, guest: IpAddr) -> RepoServerConfig {
        RepoServerConfig {
            bind,
            root,
            allowed_peer: Some(guest),
            max_connections: DEFAULT_MAX_CONNECTIONS,
        }
    }
}

/// Counters of a running server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RepoStats {
    /// Files delivered completely.
    pub files: u64,
    /// Body bytes sent.
    pub bytes: u64,
    /// Requests answered with an error status.
    pub errors: u64,
    /// Connections dropped (foreign peer or connection cap).
    pub rejected: u64,
}

#[derive(Default)]
struct Counters {
    files: AtomicU64,
    bytes: AtomicU64,
    errors: AtomicU64,
    rejected: AtomicU64,
}

impl Counters {
    fn snapshot(&self) -> RepoStats {
        RepoStats {
            files: self.files.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
        }
    }
}

/// A running package-cache server.
#[derive(Debug)]
pub struct RepoServer {
    /// Base URL (`http://<addr>:<port>/pkgcache`).
    pub base_url: String,
    /// Bound address.
    pub local_addr: SocketAddr,
    counters: Arc<Counters>,
    shutdown: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl std::fmt::Debug for Counters {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.snapshot().fmt(f)
    }
}

impl RepoServer {
    /// Current counters.
    pub fn stats(&self) -> RepoStats {
        self.counters.snapshot()
    }

    /// Stops accepting connections and returns the final counters.
    /// Transfers in flight are aborted.
    pub async fn stop(self) -> RepoStats {
        let _ = self.shutdown.send(());
        let _ = self.task.await;
        self.counters.snapshot()
    }
}

/// Starts the server.
pub async fn start(cfg: RepoServerConfig) -> Result<RepoServer, RepoServerError> {
    if cfg.bind.ip().is_unspecified() {
        return Err(RepoServerError::Wildcard(cfg.bind));
    }
    if !(1..=64).contains(&cfg.max_connections) {
        return Err(RepoServerError::Config(
            "max_connections must be 1..=64".into(),
        ));
    }
    let root = tokio::fs::canonicalize(&cfg.root)
        .await
        .map_err(|_| RepoServerError::Root(cfg.root.clone()))?;
    if !tokio::fs::metadata(&root).await?.is_dir() {
        return Err(RepoServerError::Root(cfg.root.clone()));
    }
    let listener = TcpListener::bind(cfg.bind).await?;
    let local_addr = listener.local_addr()?;
    let host = match local_addr {
        SocketAddr::V4(a) => format!("{}:{}", a.ip(), a.port()),
        SocketAddr::V6(a) => format!("[{}]:{}", a.ip(), a.port()),
    };
    let counters = Arc::new(Counters::default());
    let (tx, rx) = oneshot::channel();
    let st = Arc::new(State {
        root,
        allowed_peer: cfg.allowed_peer,
        counters: counters.clone(),
    });
    let task = tokio::spawn(accept_loop(
        listener,
        st,
        Arc::new(Semaphore::new(cfg.max_connections)),
        rx,
    ));
    Ok(RepoServer {
        base_url: format!("http://{host}{}", crate::pkgcache::SERVE_PREFIX),
        local_addr,
        counters,
        shutdown: tx,
        task,
    })
}

struct State {
    root: PathBuf,
    allowed_peer: Option<IpAddr>,
    counters: Arc<Counters>,
}

async fn accept_loop(
    listener: TcpListener,
    st: Arc<State>,
    sem: Arc<Semaphore>,
    mut stop: oneshot::Receiver<()>,
) {
    let mut conns = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = &mut stop => break,
            acc = listener.accept() => {
                let (sock, peer) = match acc {
                    Ok(connection) => connection,
                    Err(e) => {
                        tracing::warn!(error = %e, "provisioning accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                if st.allowed_peer.is_some_and(|p| p != peer.ip()) {
                    st.counters.rejected.fetch_add(1, Ordering::Relaxed);
                    drop(sock);
                    continue;
                }
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    st.counters.rejected.fetch_add(1, Ordering::Relaxed);
                    drop(sock);
                    continue;
                };
                let st = st.clone();
                conns.spawn(async move {
                    let _permit = permit;
                    if let Err(e) = handle(sock, &st).await {
                        st.counters.errors.fetch_add(1, Ordering::Relaxed);
                        tracing::debug!(%peer, error = %e, "repository connection interrupted");
                    }
                });
            }
            Some(joined) = conns.join_next(), if !conns.is_empty() => {
                if let Err(e) = joined { tracing::warn!(error = %e, "provisioning connection task failed"); }
            }
        }
    }
    conns.abort_all();
}

fn percent_decode(seg: &str) -> Option<String> {
    let b = seg.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Maps a request path (`/pkgcache/FreeBSD:15:amd64/26.7/latest/meta.conf`)
/// to a file below `root`. Returns `None` outside the prefix and for empty,
/// `.`, `..` or otherwise unsafe segments. Symlinks are checked by the
/// server after canonicalization.
pub fn resolve_request_path(root: &Path, path: &str) -> Option<PathBuf> {
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let rest = path
        .strip_prefix(crate::pkgcache::SERVE_PREFIX)?
        .strip_prefix('/')?;
    let mut out = root.to_path_buf();
    for seg in rest.split('/') {
        let seg = percent_decode(seg)?;
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains(['/', '\\', '\0']) {
            return None;
        }
        out.push(seg);
    }
    Some(out)
}

async fn handle(mut sock: TcpStream, st: &State) -> std::io::Result<()> {
    let head = match read_head(&mut sock, REQUEST_TIMEOUT).await? {
        Head::Closed => return Ok(()),
        Head::TooLarge => return error(&mut sock, st, "431 Request Header Fields Too Large").await,
        Head::Complete(bytes) => bytes,
    };
    let Some(req) = parse_request_head(&head) else {
        return error(&mut sock, st, "400 Bad Request").await;
    };
    let head_only = match req.method.as_str() {
        "GET" => false,
        "HEAD" => true,
        _ => return error(&mut sock, st, "405 Method Not Allowed").await,
    };
    let Some(candidate) = resolve_request_path(&st.root, &req.path) else {
        return error(&mut sock, st, "404 Not Found").await;
    };
    // Reject symlinks that leave the root and anything but regular files.
    let file = match tokio::fs::canonicalize(&candidate).await {
        Ok(p) if p.starts_with(&st.root) => p,
        _ => return error(&mut sock, st, "404 Not Found").await,
    };
    let mut f = match tokio::fs::File::open(&file).await {
        Ok(f) => f,
        Err(_) => return error(&mut sock, st, "404 Not Found").await,
    };
    let meta = f.metadata().await?;
    if !meta.is_file() {
        return error(&mut sock, st, "404 Not Found").await;
    }
    let size = meta.len();
    sock.write_all(
        format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    if head_only {
        return sock.shutdown().await;
    }
    let sent = tokio::time::timeout(TRANSFER_TIMEOUT, tokio::io::copy(&mut f, &mut sock))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "transfer"))??;
    sock.shutdown().await?;
    st.counters.bytes.fetch_add(sent, Ordering::Relaxed);
    if sent != size {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "file changed while serving",
        ));
    }
    st.counters.files.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

async fn error(sock: &mut TcpStream, st: &State, status: &str) -> std::io::Result<()> {
    st.counters.errors.fetch_add(1, Ordering::Relaxed);
    sock.write_all(
        format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    sock.shutdown().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    async fn raw(addr: SocketAddr, req: &str) -> std::io::Result<Vec<u8>> {
        let mut s = TcpStream::connect(addr).await?;
        s.write_all(req.as_bytes()).await?;
        let mut out = Vec::new();
        s.read_to_end(&mut out).await?;
        Ok(out)
    }

    fn tree() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("dir");
        let repo = dir.path().join("FreeBSD:15:amd64/26.7/latest/All");
        std::fs::create_dir_all(&repo).expect("mkdir");
        std::fs::write(
            repo.parent().expect("p").join("meta.conf"),
            b"version = 2;\n",
        )
        .expect("w");
        std::fs::write(repo.join("os-squid-1.0.pkg"), vec![7u8; 50_000]).expect("w");
        std::fs::write(dir.path().join("outside-secret"), b"no").expect("w");
        dir
    }

    #[test]
    fn request_path_mapping() {
        let root = Path::new("/c");
        assert_eq!(
            resolve_request_path(root, "/pkgcache/FreeBSD:15:amd64/26.7/latest/meta.conf"),
            Some(PathBuf::from("/c/FreeBSD:15:amd64/26.7/latest/meta.conf"))
        );
        assert_eq!(
            resolve_request_path(root, "/pkgcache/FreeBSD%3A15%3Aamd64/x?y=1"),
            Some(PathBuf::from("/c/FreeBSD:15:amd64/x"))
        );
        for bad in [
            "/other/x",
            "/pkgcache",
            "/pkgcache/",
            "/pkgcache/a/../b",
            "/pkgcache/a//b",
            "/pkgcache/%2e%2e/x",
            "/pkgcache/a%2fb",
            "/pkgcache/%zz",
            "/pkgcache/%ff",
            "/pkgcache/./a",
        ] {
            assert_eq!(resolve_request_path(root, bad), None, "{bad}");
        }
    }

    #[tokio::test]
    async fn serves_the_repository_to_the_guest_only() {
        let dir = tree();
        let srv = start(RepoServerConfig::new(
            "127.0.0.1:0".parse().expect("a"),
            dir.path().to_owned(),
            "127.0.0.1".parse().expect("ip"),
        ))
        .await
        .expect("start");
        assert!(
            srv.base_url.starts_with("http://127.0.0.1:") && srv.base_url.ends_with("/pkgcache")
        );
        let client = reqwest::Client::new();
        let url = format!(
            "{}/FreeBSD:15:amd64/26.7/latest/All/os-squid-1.0.pkg",
            srv.base_url
        );
        let body = client
            .get(&url)
            .send()
            .await
            .expect("get")
            .bytes()
            .await
            .expect("body");
        assert_eq!(body.len(), 50_000);
        let meta = client
            .get(format!(
                "{}/FreeBSD:15:amd64/26.7/latest/meta.conf",
                srv.base_url
            ))
            .send()
            .await
            .expect("get");
        assert_eq!(meta.status().as_u16(), 200);
        let head = client.head(&url).send().await.expect("head");
        assert_eq!(
            head.headers()
                .get("content-length")
                .and_then(|v| v.to_str().ok()),
            Some("50000")
        );
        for (req, status) in [
            (
                "GET /pkgcache/FreeBSD:15:amd64/26.7/latest/missing HTTP/1.1\r\n\r\n",
                "404",
            ),
            (
                "GET /pkgcache/FreeBSD:15:amd64/26.7/latest HTTP/1.1\r\n\r\n",
                "404",
            ),
            ("GET /pkgcache/../outside-secret HTTP/1.1\r\n\r\n", "404"),
            ("POST /pkgcache/x HTTP/1.1\r\n\r\n", "405"),
            ("nonsense\r\n\r\n", "400"),
        ] {
            let r = raw(srv.local_addr, req).await.expect("raw");
            assert!(
                r.starts_with(format!("HTTP/1.1 {status}").as_bytes()),
                "{req}: {}",
                String::from_utf8_lossy(&r)
            );
        }
        let big = format!("GET /{} HTTP/1.1\r\n", "a".repeat(10_000));
        assert!(
            raw(srv.local_addr, &big)
                .await
                .expect("431")
                .starts_with(b"HTTP/1.1 431")
        );
        // A client that closes without a request is harmless.
        drop(TcpStream::connect(srv.local_addr).await.expect("connect"));
        let stats = srv.stop().await;
        assert_eq!(stats.files, 2);
        assert_eq!(stats.bytes, 50_000 + 13);
        assert_eq!(stats.errors, 6);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_escape_is_refused() {
        let dir = tree();
        std::os::unix::fs::symlink(
            dir.path().join("outside-secret"),
            dir.path().join("FreeBSD:15:amd64/link"),
        )
        .expect("ln");
        let root = dir.path().join("FreeBSD:15:amd64");
        let srv = start(RepoServerConfig::new(
            "127.0.0.1:0".parse().expect("a"),
            root,
            "127.0.0.1".parse().expect("ip"),
        ))
        .await
        .expect("start");
        let r = raw(srv.local_addr, "GET /pkgcache/link HTTP/1.1\r\n\r\n")
            .await
            .expect("raw");
        assert!(r.starts_with(b"HTTP/1.1 404"));
        srv.stop().await;
    }

    #[tokio::test]
    async fn foreign_peers_and_excess_connections_are_dropped() {
        let dir = tree();
        let mut cfg = RepoServerConfig::new(
            "127.0.0.1:0".parse().expect("a"),
            dir.path().to_owned(),
            "10.255.253.2".parse().expect("ip"),
        );
        let srv = start(cfg.clone()).await.expect("start");
        let r = raw(
            srv.local_addr,
            "GET /pkgcache/FreeBSD:15:amd64/26.7/latest/meta.conf HTTP/1.1\r\n\r\n",
        )
        .await;
        assert!(
            r.map(|b| b.is_empty()).unwrap_or(true),
            "foreign peer must get nothing"
        );
        let stats = srv.stop().await;
        assert_eq!((stats.rejected, stats.files), (1, 0));

        cfg.allowed_peer = None;
        cfg.max_connections = 1;
        let srv = start(cfg.clone()).await.expect("start");
        // Hold the only slot with an idle connection.
        let mut hold = TcpStream::connect(srv.local_addr).await.expect("hold");
        hold.write_all(b"GET /pkg").await.expect("partial");
        tokio::time::sleep(Duration::from_millis(50)).await;
        let r = raw(
            srv.local_addr,
            "GET /pkgcache/FreeBSD:15:amd64/26.7/latest/meta.conf HTTP/1.1\r\n\r\n",
        )
        .await;
        assert!(r.map(|b| b.is_empty()).unwrap_or(true));
        assert_eq!(srv.stats().rejected, 1);
        drop(hold);
        srv.stop().await;
    }

    #[tokio::test]
    async fn configuration_errors() {
        let dir = tree();
        let mut cfg = RepoServerConfig::new(
            "0.0.0.0:0".parse().expect("a"),
            dir.path().to_owned(),
            "127.0.0.1".parse().expect("ip"),
        );
        assert!(matches!(
            start(cfg.clone()).await,
            Err(RepoServerError::Wildcard(_))
        ));
        cfg.bind = "127.0.0.1:0".parse().expect("a");
        cfg.max_connections = 0;
        assert!(matches!(
            start(cfg.clone()).await,
            Err(RepoServerError::Config(_))
        ));
        cfg.max_connections = 4;
        cfg.root = dir.path().join("missing");
        assert!(matches!(
            start(cfg.clone()).await,
            Err(RepoServerError::Root(_))
        ));
        cfg.root = dir.path().join("outside-secret");
        assert!(matches!(start(cfg).await, Err(RepoServerError::Root(_))));
    }
}
