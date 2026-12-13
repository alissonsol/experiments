//! Requirements: QUAL-002, TEST-P02, TEST-P03, TEST-P04
//!
//! Listener management for the origin: plain HTTP and HTTPS (rustls, ALPN
//! h2/http1.1) accept loops serving the shared router, with graceful
//! shutdown and optional log export on stop.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::{Extension, Router};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use crate::app::{self, AppConfig, AppState, ConnInfo};
use crate::log::{LogError, RequestLog};
use crate::tls::{self, TlsError, TlsFiles};

/// How long shutdown waits for in-flight connections.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
/// TLS handshake timeout.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// TLS settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsSettings {
    /// Directory holding (or receiving) `ca.pem`, `server.pem` and keys.
    pub cert_dir: PathBuf,
    /// Subject alternative names for a newly generated server certificate.
    pub sans: Vec<String>,
    /// Regenerate even if material exists.
    pub regenerate: bool,
}

/// Origin server configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OriginConfig {
    /// Plain HTTP listen address.
    pub http: Option<SocketAddr>,
    /// HTTPS listen address (requires `tls`).
    pub https: Option<SocketAddr>,
    /// Separate plain-HTTP listener for `/admin/*`. When set, the HTTP and
    /// HTTPS listeners do not serve the administrative routes.
    pub admin: Option<SocketAddr>,
    /// Allow unauthenticated `/admin/*` on a non-loopback listener.
    pub insecure_open_admin: bool,
    /// TLS settings.
    pub tls: Option<TlsSettings>,
    /// Application settings.
    pub app: AppConfig,
    /// Write the request log here as JSON on shutdown.
    pub log_export: Option<PathBuf>,
}

/// Server errors.
#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    /// Binding failed.
    #[error("cannot bind {addr}: {source}")]
    Bind {
        /// Address.
        addr: SocketAddr,
        /// Cause.
        source: std::io::Error,
    },
    /// HTTPS requested without TLS settings.
    #[error("an HTTPS listener needs TLS settings (certificate directory)")]
    MissingTls,
    /// No listener configured.
    #[error("no listener configured")]
    NoListener,
    /// Unauthenticated administrative routes would be reachable off-host.
    #[error(
        "/admin/* would be served without a token on non-loopback address {0}; set an admin token, \
         move the routes to a loopback --admin-listen address, or pass --insecure-open-admin"
    )]
    OpenAdmin(SocketAddr),
    /// TLS setup failed.
    #[error(transparent)]
    Tls(#[from] TlsError),
    /// Log export failed.
    #[error(transparent)]
    Log(#[from] LogError),
}

/// A running origin.
#[derive(Debug)]
pub struct RunningOrigin {
    http_addr: Option<SocketAddr>,
    https_addr: Option<SocketAddr>,
    admin_addr: Option<SocketAddr>,
    tls_files: Option<TlsFiles>,
    state: Arc<AppState>,
    shutdown: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    log_export: Option<PathBuf>,
}

/// Rejects configurations exposing unauthenticated admin routes off-host.
pub fn check_admin_exposure(config: &OriginConfig) -> Result<(), ServerError> {
    if config.app.admin_token.is_some() || config.insecure_open_admin {
        return Ok(());
    }
    let admin_listeners: Vec<SocketAddr> = match config.admin {
        Some(a) => vec![a],
        None => config.http.into_iter().chain(config.https).collect(),
    };
    match admin_listeners.into_iter().find(|a| !a.ip().is_loopback()) {
        Some(a) => Err(ServerError::OpenAdmin(a)),
        None => Ok(()),
    }
}

async fn bind(addr: SocketAddr) -> Result<TcpListener, ServerError> {
    TcpListener::bind(addr)
        .await
        .map_err(|source| ServerError::Bind { addr, source })
}

fn connection_service(router: &Router, info: ConnInfo) -> TowerToHyperService<Router> {
    TowerToHyperService::new(router.clone().layer(Extension(info)))
}

async fn accept_loop(
    listener: TcpListener,
    router: Router,
    acceptor: Option<TlsAcceptor>,
    mut shutdown: watch::Receiver<bool>,
) {
    let graceful = GracefulShutdown::new();
    let builder = auto::Builder::new(TokioExecutor::new());
    let scheme = if acceptor.is_some() { "https" } else { "http" };
    loop {
        let accepted = tokio::select! {
            r = listener.accept() => r,
            _ = shutdown.changed() => break,
        };
        let (stream, remote) = match accepted {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let service = connection_service(
            &router,
            ConnInfo {
                remote: Some(remote),
                scheme,
            },
        );
        let watcher = graceful.watcher();
        let builder = builder.clone();
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            serve_connection(stream, acceptor, builder, service, watcher).await;
        });
    }
    drop(listener);
    let _ = tokio::time::timeout(SHUTDOWN_GRACE, graceful.shutdown()).await;
}

async fn serve_connection(
    stream: TcpStream,
    acceptor: Option<TlsAcceptor>,
    builder: auto::Builder<TokioExecutor>,
    service: TowerToHyperService<Router>,
    watcher: hyper_util::server::graceful::Watcher,
) {
    let result = match acceptor {
        None => {
            let conn = builder.serve_connection(TokioIo::new(stream), service);
            watcher.watch(conn.into_owned()).await
        }
        Some(acceptor) => {
            let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                Ok(Ok(tls)) => tls,
                Ok(Err(e)) => {
                    tracing::debug!(error = %e, "TLS handshake failed");
                    return;
                }
                Err(_) => {
                    tracing::debug!("TLS handshake timed out");
                    return;
                }
            };
            let conn = builder.serve_connection(TokioIo::new(tls), service);
            watcher.watch(conn.into_owned()).await
        }
    };
    if let Err(e) = result {
        tracing::debug!(error = %e, "connection ended with error");
    }
}

impl RunningOrigin {
    /// Binds the configured listeners and starts serving.
    pub async fn start(config: OriginConfig) -> Result<Self, ServerError> {
        if config.http.is_none() && config.https.is_none() {
            return Err(ServerError::NoListener);
        }
        check_admin_exposure(&config)?;
        let tls_files = match (&config.https, &config.tls) {
            (Some(_), None) => return Err(ServerError::MissingTls),
            (Some(_), Some(t)) => Some(if t.regenerate {
                tls::generate(&t.cert_dir, &t.sans)?
            } else {
                tls::ensure(&t.cert_dir, &t.sans)?
            }),
            (None, _) => None,
        };
        let acceptor = match &tls_files {
            Some(files) => Some(TlsAcceptor::from(tls::server_config(files)?)),
            None => None,
        };
        let state = Arc::new(AppState::new(config.app.clone()));
        let routes = if config.admin.is_some() {
            app::Routes::Public
        } else {
            app::Routes::All
        };
        let router = app::router_for(Arc::clone(&state), routes);
        let (shutdown, rx) = watch::channel(false);
        let mut tasks = Vec::new();
        let mut http_addr = None;
        let mut https_addr = None;
        if let Some(addr) = config.http {
            let listener = bind(addr).await?;
            http_addr = listener.local_addr().ok();
            tasks.push(tokio::spawn(accept_loop(
                listener,
                router.clone(),
                None,
                rx.clone(),
            )));
        }
        if let Some(addr) = config.https {
            let listener = bind(addr).await?;
            https_addr = listener.local_addr().ok();
            tasks.push(tokio::spawn(accept_loop(
                listener,
                router,
                acceptor,
                rx.clone(),
            )));
        }
        let mut admin_addr = None;
        if let Some(addr) = config.admin {
            let listener = bind(addr).await?;
            admin_addr = listener.local_addr().ok();
            let admin = app::router_for(Arc::clone(&state), app::Routes::Admin);
            tasks.push(tokio::spawn(accept_loop(listener, admin, None, rx)));
        }
        Ok(Self {
            http_addr,
            https_addr,
            admin_addr,
            tls_files,
            state,
            shutdown,
            tasks,
            log_export: config.log_export,
        })
    }

    /// Bound HTTP address.
    pub fn http_addr(&self) -> Option<SocketAddr> {
        self.http_addr
    }

    /// Bound HTTPS address.
    pub fn https_addr(&self) -> Option<SocketAddr> {
        self.https_addr
    }

    /// Bound administrative listener address.
    pub fn admin_addr(&self) -> Option<SocketAddr> {
        self.admin_addr
    }

    /// TLS material in use.
    pub fn tls_files(&self) -> Option<&TlsFiles> {
        self.tls_files.as_ref()
    }

    /// The request log.
    pub fn log(&self) -> &Arc<RequestLog> {
        self.state.log()
    }

    /// Application state.
    pub fn state(&self) -> &Arc<AppState> {
        &self.state
    }

    /// Stops accepting, drains connections (bounded by [`SHUTDOWN_GRACE`]) and
    /// exports the log if configured.
    pub async fn shutdown(self) -> Result<(), ServerError> {
        let _ = self.shutdown.send(true);
        for task in self.tasks {
            let _ = task.await;
        }
        if let Some(path) = &self.log_export {
            self.state.log().export_json(path)?;
        }
        Ok(())
    }
}
