//! Requirements: SEC-003, AV-005, AV-006, CERT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 422b587d-830b-4e40-b610-b0185caf1b24
//!
//! Process wiring: opens the stores, binds the ICAP listener (loopback),
//! the payload eve socket and the control socket, and spawns the server,
//! the eve reader, the control endpoint and the pending-transaction
//! sweeper. Side-effecting adapters are passed in ([`Adapters`]) so the
//! whole service can run hermetically in tests.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::clamd::AvScanner;
use crate::config::IcapdConfig;
use crate::control::{ControlBackend, bind_control_socket, serve_control};
use crate::engine::{Clock, Engine, EngineDeps};
use crate::eve::{bind_eve_socket, serve_eve};
use crate::icap::{IcapHandler, IcapServer};
use crate::quarantine::QuarantineStore;
use crate::replay::{FlowTable, FrameSink};
use crate::telemetry::{EventLog, EventSink};
use crate::verdicts::{CachePurger, VerdictStore};

/// Startup errors.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    /// I/O (bind, directories).
    #[error("{what}: {source}")]
    Io {
        /// What failed.
        what: &'static str,
        /// Cause.
        source: std::io::Error,
    },
    /// Verdict store.
    #[error(transparent)]
    Verdicts(#[from] crate::verdicts::VerdictError),
    /// Quarantine.
    #[error(transparent)]
    Quarantine(#[from] crate::quarantine::QuarantineError),
}

fn io(what: &'static str) -> impl FnOnce(std::io::Error) -> AppError {
    move |source| AppError::Io { what, source }
}

/// Side-effecting adapters.
pub struct Adapters {
    /// Replay sink (tap or pcap).
    pub sink: Arc<dyn FrameSink>,
    /// Squid purger.
    pub purger: Arc<dyn CachePurger>,
    /// clamd scanner.
    pub scanner: Arc<dyn AvScanner>,
    /// Clock.
    pub clock: Arc<dyn Clock>,
    /// Event sink override (`None` = the rotated event log from the config).
    pub events: Option<Arc<dyn EventSink>>,
}

/// A running service.
pub struct Running {
    /// Bound ICAP address.
    pub icap_addr: SocketAddr,
    /// Engine.
    pub engine: Arc<Engine>,
    /// Flow table (shared with the eve reader).
    pub flows: Arc<FlowTable>,
    shutdown: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl Running {
    /// Stops accepting and aborts background tasks.
    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        for t in self.tasks {
            t.abort();
            let _ = t.await;
        }
    }
}

/// Starts the service.
pub async fn start(cfg: IcapdConfig, adapters: Adapters) -> Result<Running, AppError> {
    for w in cfg.warnings() {
        tracing::warn!(warning = %w, "configuration");
    }
    let paths = cfg.paths.clone();
    let verdicts = Arc::new(VerdictStore::open(&paths.verdicts_db)?);
    let quarantine = Arc::new(QuarantineStore::open(
        &paths.quarantine_dir,
        cfg.limits.quarantine_quota,
    )?);
    let events: Arc<dyn EventSink> = match adapters.events {
        Some(e) => e,
        None => Arc::new(
            EventLog::open(
                &paths.events_log,
                cfg.telemetry.max_bytes,
                cfg.telemetry.keep,
            )
            .map_err(io("event log"))?,
        ),
    };
    let flows = Arc::new(FlowTable::new());
    let limits = cfg.server_limits();
    let listen = cfg.listen;
    let txn_idle = Duration::from_millis(cfg.limits.txn_idle_timeout_ms);
    let engine = Arc::new(Engine::new(EngineDeps {
        config: cfg,
        sink: adapters.sink,
        flows: flows.clone(),
        verdicts,
        quarantine,
        purger: adapters.purger,
        scanner: adapters.scanner,
        events,
        clock: adapters.clock,
    }));

    let listener = TcpListener::bind(listen)
        .await
        .map_err(io("icap listener"))?;
    let icap_addr = listener.local_addr().map_err(io("icap listener"))?;
    if let Some(dir) = paths.eve_socket.parent() {
        std::fs::create_dir_all(dir).map_err(io("eve socket directory"))?;
    }
    let eve = bind_eve_socket(&paths.eve_socket).map_err(io("eve socket"))?;
    let control = bind_control_socket(&paths.control_socket).map_err(io("control socket"))?;

    let (tx, rx) = watch::channel(false);
    let mut tasks = Vec::new();
    let handler: Arc<dyn IcapHandler> = engine.clone();
    let server = IcapServer::new(handler, limits);
    tasks.push(tokio::spawn(async move {
        if let Err(e) = server.serve(listener, rx).await {
            tracing::error!(error = %e, "icap server stopped");
        }
    }));
    let e2 = engine.clone();
    tasks.push(tokio::spawn(serve_eve(
        eve,
        flows.clone(),
        Arc::new(move |a: crate::eve::EveAlert| e2.report_unmatched_alert(&a)),
    )));
    let backend: Arc<dyn ControlBackend> = engine.clone();
    tasks.push(tokio::spawn(serve_control(control, backend)));
    let e3 = engine.clone();
    let period = (txn_idle / 4).clamp(Duration::from_millis(50), Duration::from_secs(5));
    tasks.push(tokio::spawn(async move {
        let mut iv = tokio::time::interval(period);
        loop {
            iv.tick().await;
            let n = e3.sweep(Instant::now()).await;
            if n > 0 {
                tracing::debug!(expired = n, "pending transactions closed");
            }
        }
    }));
    tracing::info!(%icap_addr, mode = ?engine.config().mode, "vop-icapd started");
    Ok(Running {
        icap_addr,
        engine,
        flows,
        shutdown: tx,
        tasks,
    })
}
