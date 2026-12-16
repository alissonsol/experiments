//! Requirements: GUI-002, APP-004, APP-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 429d3ed1-8f11-4507-8d62-24bfa7f7d3b3
//!
//! Transports (design 7.1, 7.2, 20.1): the Unix socket
//! (`/run/vopnsense/api.sock`, or the abstract `@vopnsense-controller` in
//! setup mode) and loopback HTTPS on `127.0.0.1` / `[::1]` port 47443
//! with the admin certificate. Every connection is served by hyper's
//! HTTP/1 + HTTP/2 auto builder with a [`ConnInfo`] extension (peer
//! credentials or loopback addresses) that the API middleware
//! authenticates. Non-loopback binds are refused. Shutdown stops
//! accepting, then drains open connections gracefully.

use crate::app::AppState;
use crate::auth::ConnInfo;
use axum::Router;
use axum::body::Body;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use hyper_util::server::graceful::GracefulShutdown;
use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

/// Default loopback HTTPS addresses.
pub fn default_https_addrs(port: u16) -> [SocketAddr; 2] {
    [
        SocketAddr::from(([127, 0, 0, 1], port)),
        SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)),
    ]
}

/// How long open connections may take to finish at shutdown.
pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
/// TLS handshake timeout.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Where the Unix socket lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocketName {
    /// Filesystem path.
    Path(PathBuf),
    /// Abstract name (without the leading `@`).
    Abstract(String),
}

impl SocketName {
    /// Parses `@name` (abstract) or a path.
    pub fn parse(s: &str) -> Self {
        match s.strip_prefix('@') {
            Some(name) => SocketName::Abstract(name.to_owned()),
            None => SocketName::Path(PathBuf::from(s)),
        }
    }
}

impl std::fmt::Display for SocketName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SocketName::Path(p) => write!(f, "{}", p.display()),
            SocketName::Abstract(n) => write!(f, "@{n}"),
        }
    }
}

/// Binds a filesystem socket (`0660`, group `gid` if given); a stale
/// socket is replaced, any other existing file is an error.
///
/// When `gid` is given and the socket cannot be handed to that group, the
/// socket is removed and binding fails: a `0660` socket left in the
/// controller's own group answers no operator, so the service must fail
/// visibly instead (the unit grants the group with `SupplementaryGroups=`).
pub fn bind_path(path: &Path, gid: Option<u32>) -> io::Result<UnixListener> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => std::fs::remove_file(path)?,
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a socket", path.display()),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let l = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    if let Some(g) = gid
        && let Err(e) = nix::unistd::chown(path, None, Some(nix::unistd::Gid::from_raw(g)))
    {
        drop(l);
        let _ = std::fs::remove_file(path);
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "cannot give {} to the operators' group (gid {g}): {e}; the controller \
                 process must be a member of that group (vopnsensed.service: \
                 SupplementaryGroups=... vopnsense-admin), otherwise no operator can connect",
                path.display()
            ),
        ));
    }
    Ok(l)
}

/// Binds an abstract socket (exclusive: a second bind fails).
pub fn bind_abstract(name: &str) -> io::Result<UnixListener> {
    use std::os::linux::net::SocketAddrExt;
    let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())?;
    let l = std::os::unix::net::UnixListener::bind_addr(&addr)?;
    l.set_nonblocking(true)?;
    UnixListener::from_std(l)
}

/// Binds the Unix socket.
pub fn bind_socket(name: &SocketName, gid: Option<u32>) -> io::Result<UnixListener> {
    match name {
        SocketName::Path(p) => bind_path(p, gid),
        SocketName::Abstract(n) => bind_abstract(n),
    }
}

/// Binds a loopback TCP address; anything else is refused.
pub async fn bind_loopback(addr: SocketAddr) -> io::Result<TcpListener> {
    if !addr.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to listen on non-loopback address {addr}"),
        ));
    }
    TcpListener::bind(addr).await
}

/// Connects a client to `name` (tests, `vopnsensectl`).
pub async fn connect(name: &SocketName) -> io::Result<UnixStream> {
    match name {
        SocketName::Path(p) => UnixStream::connect(p).await,
        SocketName::Abstract(n) => {
            use std::os::linux::net::SocketAddrExt;
            let addr = std::os::unix::net::SocketAddr::from_abstract_name(n.as_bytes())?;
            let s = std::os::unix::net::UnixStream::connect_addr(&addr)?;
            s.set_nonblocking(true)?;
            UnixStream::from_std(s)
        }
    }
}

fn serve_conn<S>(
    io: S,
    info: ConnInfo,
    app: Router,
    graceful: &GracefulShutdown,
    tasks: &mut JoinSet<()>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let svc = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
        req.extensions_mut().insert(info);
        app.clone().oneshot(req.map(Body::new))
    });
    let builder = Builder::new(TokioExecutor::new());
    let conn = builder.serve_connection_with_upgrades(TokioIo::new(io), svc);
    let fut = graceful.watch(conn.into_owned());
    tasks.spawn(async move {
        if let Err(e) = fut.await {
            tracing::debug!(error = %e, "connection ended with an error");
        }
    });
}

/// Serves the Unix socket until `shutdown`.
pub async fn serve_unix(listener: UnixListener, app: Router, shutdown: CancellationToken) {
    let graceful = GracefulShutdown::new();
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            () = shutdown.cancelled() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    let info = match stream.peer_cred() {
                        Ok(c) => ConnInfo::Uds { uid: c.uid(), gid: c.gid(), pid: c.pid() },
                        Err(e) => {
                            tracing::warn!(error = %e, "peer credentials unavailable; connection dropped");
                            continue;
                        }
                    };
                    serve_conn(stream, info, app.clone(), &graceful, &mut tasks);
                }
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed on the API socket");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
    drain(graceful, tasks).await;
}

/// Serves loopback HTTPS until `shutdown`. The TLS configuration is taken
/// from the context for every handshake, so a reissued admin server
/// certificate is used without restart.
pub async fn serve_https(
    listener: TcpListener,
    ctx: AppState,
    app: Router,
    shutdown: CancellationToken,
) {
    let graceful = GracefulShutdown::new();
    let mut tasks = JoinSet::new();
    let mut cached: Option<(usize, Arc<rustls::ServerConfig>)> = None;
    loop {
        tokio::select! {
            () = shutdown.cancelled() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    let Ok(local) = stream.local_addr() else { continue };
                    let tls = ctx.admin_tls();
                    let key = Arc::as_ptr(&tls) as usize;
                    let config = match &cached {
                        Some((k, c)) if *k == key => c.clone(),
                        _ => match tls.server_config() {
                            Ok(c) => {
                                cached = Some((key, c.clone()));
                                c
                            }
                            Err(e) => {
                                tracing::error!(error = %e, "admin TLS configuration unusable");
                                continue;
                            }
                        },
                    };
                    let acceptor = tokio_rustls::TlsAcceptor::from(config);
                    let app = app.clone();
                    let info = ConnInfo::Tcp { local, peer };
                    let handshake = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await;
                    match handshake {
                        Ok(Ok(tls_stream)) => serve_conn(tls_stream, info, app, &graceful, &mut tasks),
                        Ok(Err(e)) => tracing::debug!(error = %e, %peer, "TLS handshake failed"),
                        Err(_) => tracing::debug!(%peer, "TLS handshake timed out"),
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed on the HTTPS listener");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
    drain(graceful, tasks).await;
}

async fn drain(graceful: GracefulShutdown, mut tasks: JoinSet<()>) {
    if tokio::time::timeout(DRAIN_TIMEOUT, graceful.shutdown())
        .await
        .is_err()
    {
        tracing::warn!("open connections did not finish in time; closing them");
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{AppContext, Mode};
    use http_body_util::{BodyExt, Empty};

    fn client_trusting(ca_der: &[u8]) -> reqwest::Client {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(ca_der.to_vec()))
            .expect("root");
        let cfg = rustls::ClientConfig::builder_with_provider(vop_opnsense::tls::provider())
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        reqwest::Client::builder()
            .tls_backend_preconfigured(cfg)
            .build()
            .expect("client")
    }

    async fn get_over_uds(name: &SocketName, path: &str) -> (u16, String) {
        let stream = connect(name).await.expect("connect");
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake::<_, Empty<bytes::Bytes>>(TokioIo::new(stream))
                .await
                .expect("handshake");
        tokio::spawn(conn);
        let req = hyper::Request::get(path)
            .header("host", "localhost")
            .body(Empty::new())
            .expect("req");
        let resp = sender.send_request(req).await.expect("send");
        let status = resp.status().as_u16();
        let body = resp.into_body().collect().await.expect("body").to_bytes();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    #[tokio::test]
    async fn unix_socket_end_to_end_with_peer_credentials() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(&dir.path().join("state")).expect("fake");
        let sock = dir.path().join("run/api.sock");
        let name = SocketName::Path(sock.clone());
        // A stale socket file is replaced.
        drop(bind_socket(&name, None).expect("first bind"));
        let listener = bind_socket(&name, Some(nix::unistd::getgid().as_raw())).expect("bind");
        let mode = std::fs::metadata(&sock).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o660);
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(serve_unix(
            listener,
            crate::api::router(app.ctx.clone()),
            shutdown.clone(),
        ));
        let (status, body) = get_over_uds(&name, "/api/v1/session").await;
        // The test process's uid is an admin in the fake account database.
        assert_eq!(status, 200, "{body}");
        let me = nix::unistd::getuid().as_raw();
        assert!(body.contains(&format!("\"uid\":{me}")), "{body}");
        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(15), task)
            .await
            .expect("stops")
            .expect("join");
        // A regular file is never replaced.
        let file = dir.path().join("plain");
        std::fs::write(&file, b"x").expect("write");
        assert!(bind_path(&file, None).is_err());
    }

    // Regression (target host, 2026-12-16): the installed controller ran
    // without the operators' group, the chown failed with EPERM and only a
    // warning was logged, so api.sock stayed in group vopnsense and no
    // operator could connect. Binding must fail and leave no socket behind.
    #[tokio::test]
    async fn a_socket_group_the_process_lacks_fails_the_bind() {
        let me = nix::unistd::getgroups().expect("groups");
        let primary = nix::unistd::getgid();
        if nix::unistd::geteuid().is_root() {
            return; // root may chown to any group
        }
        let foreign = (1u32..60_000)
            .map(nix::unistd::Gid::from_raw)
            .find(|g| *g != primary && !me.contains(g))
            .expect("a group this process is not in");
        let dir = tempfile::tempdir().expect("tmp");
        let sock = dir.path().join("api.sock");
        let err = bind_path(&sock, Some(foreign.as_raw())).expect_err("must fail");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("SupplementaryGroups"), "{err}");
        assert!(!sock.exists(), "no unusable socket is left behind");
    }

    #[tokio::test]
    async fn abstract_socket_is_exclusive() {
        let name = format!("vopnsense-test-{}", uuid::Uuid::new_v4());
        let first = bind_abstract(&name).expect("first");
        assert!(bind_abstract(&name).is_err(), "second instance refused");
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake_with(dir.path(), Mode::Setup).expect("fake");
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(serve_unix(
            first,
            crate::api::router(app.ctx.clone()),
            shutdown.clone(),
        ));
        let sn = SocketName::parse(&format!("@{name}"));
        assert_eq!(sn.to_string(), format!("@{name}"));
        let (status, body) = get_over_uds(&sn, "/api/v1/setup/status").await;
        assert_eq!(status, 200, "{body}");
        let (status, _) = get_over_uds(&sn, "/api/v1/vm").await;
        assert_eq!(status, 503);
        shutdown.cancel();
        task.await.expect("join");
    }

    #[tokio::test]
    async fn loopback_https_end_to_end() {
        assert!(
            bind_loopback("0.0.0.0:0".parse().expect("addr"))
                .await
                .is_err()
        );
        assert!(
            bind_loopback("192.0.2.1:0".parse().expect("addr"))
                .await
                .is_err()
        );
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let listener = bind_loopback("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let shutdown = CancellationToken::new();
        let ctx = app.ctx.clone();
        let task = tokio::spawn(serve_https(
            listener,
            ctx.clone(),
            crate::api::router(ctx.clone()),
            shutdown.clone(),
        ));
        // Plain TCP garbage: the handshake fails, the server keeps running.
        {
            use tokio::io::AsyncWriteExt;
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("tcp");
            let _ = s.write_all(b"GET / HTTP/1.1\r\n\r\n").await;
        }
        let client = client_trusting(&ctx.admin_tls().ca.cert_der);
        // The fake's settings use port 47443 for the Host check, so a
        // request to the ephemeral port is refused as a wrong Host (421).
        let r = client
            .get(format!("https://127.0.0.1:{port}/api/v1/state"))
            .send()
            .await
            .expect("https");
        assert_eq!(r.status().as_u16(), 421);
        let r = client
            .get(format!("https://127.0.0.1:{port}/api/v1/state"))
            .header("host", "127.0.0.1:47443")
            .send()
            .await
            .expect("https");
        assert_eq!(r.status().as_u16(), 401);
        // A reissued certificate is picked up for new connections.
        ctx.set_admin_tls(
            ctx.admin_tls()
                .reissue_server(time::OffsetDateTime::now_utc())
                .expect("reissue"),
        );
        let client2 = client_trusting(&ctx.admin_tls().ca.cert_der);
        let r = client2
            .get(format!("https://127.0.0.1:{port}/api/v1/state"))
            .header("host", "127.0.0.1:47443")
            .send()
            .await
            .expect("https after reissue");
        assert_eq!(r.status().as_u16(), 401);
        shutdown.cancel();
        task.await.expect("join");
        assert_eq!(default_https_addrs(47443)[1].to_string(), "[::1]:47443");
    }
}
