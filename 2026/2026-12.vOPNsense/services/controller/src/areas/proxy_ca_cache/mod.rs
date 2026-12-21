//! Requirements: PRX-001, PRX-003, PRX-005, PRX-007, PRX-008, CERT-001, CERT-002, CERT-004, CERT-005, CACHE-005, CACHE-007, CACHE-008, AV-002, AV-005, PXY-001, PXY-002, PXY-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42800c5a-e4ba-46cd-bbb8-110c52029743
//!
//! Proxy, CA & cache area (design 4.2, 15-18): clients, enrollment and
//! trust probes, the classification tables pushed to the guest, the proxy
//! transaction view and exclusions, the inspection CA (package, LAN
//! download page, rotation, compromise), the shared cache (capacity,
//! admission, verified inventory, purge, quarantine) and the AV limits.
//!
//! The area is wired by the lifecycle area once the runtime root and the
//! master key are available:
//!
//! * [`ProxyCaCache::install_ca`] installs the inspection CA backend
//!   ([`CaBackend`]: generation store, key generator, appliance identity,
//!   client scripts); the start-up check (first provisioning or
//!   validation) then runs on the next background tick, or at once when
//!   the integrator calls [`ca::startup_check`];
//! * [`ProxyCaCache::set_probe_key`] installs the probe MAC key (HKDF label
//!   `probe`, shared with `vop-icapd`);
//! * [`ProxyCaCache::set_trust_store`] installs the guest trust-store port
//!   ([`TrustStorePort`]): the guest contract has no `config.xml` `ca`
//!   section yet, so the integrator supplies the push.
//!
//! Guest stream ingestion (config/security area) forwards `vop-icapd`
//! records with [`ProxyCaCache::ingest_icapd`], NDP observations with
//! [`ProxyCaCache::ingest_ndp`], enrollment page downloads with
//! [`ProxyCaCache::record_page_download`] and Squid access-log or
//! `cache.log` lines with [`ProxyCaCache::ingest_squid_line`] (TLS trust
//! failures, PRX-007). Access-log trust failures also reach the area as
//! proxy transactions on the event bus, which [`start`] listens to.

pub mod av;
pub mod ca;
pub mod ca_store;
pub mod cache;
pub mod clients;
mod dhcp;
pub mod link_layer;
pub mod proxy;
pub mod store;

use crate::app::AppState;
use crate::error::{ApiFailure, ApiResult};
use crate::ops::{FnStep, StepCx, StepError};
use axum::Router;
use axum::routing::{delete, get, post};
use parking_lot::{Mutex, RwLock};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use vop_contracts::api::paths;
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_contracts::guest::{NdpObservation, StreamSource};
use vop_contracts::probe::IcapdEvent;
use vop_domain::config::DesiredConfig;
use vop_domain::events::DomainEvent;
use vop_domain::policy::FailurePolicy;
use vop_domain::{Secret, UtcTimestamp};
use vop_proxy::enrollment::TrustFailureObservation;

pub use ca::{CaBackend, SigningCa, TrustStorePort, TrustStoreUpdate, TrustedCa};

/// Interval of the background loop (probe expiry, classification, table
/// pushes, enrollment page deadline).
pub const TICK: Duration = Duration::from_secs(15);
/// Interval of the cache capacity check (design 18.1: every 60 s).
pub const CAPACITY_EVERY_TICKS: u32 = 4;
/// Interval of the full cache reconciliation (design 18.4: every 15 min).
pub const RECONCILE_EVERY_TICKS: u32 = 60;

/// Proxy, CA & cache area state. Every part has its own lock; no lock is
/// held across an `.await`.
#[derive(Default)]
pub struct ProxyCaCache {
    pub(crate) ca: ca::CaState,
    pub(crate) enroll: Mutex<clients::EnrollState>,
    pub(crate) cache: Mutex<cache::CacheState>,
    pub(crate) proxy: Mutex<proxy::ProxyState>,
    pub(crate) av: Mutex<av::AvState>,
    probe_key: RwLock<Option<Arc<Secret<Vec<u8>>>>>,
}

impl std::fmt::Debug for ProxyCaCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyCaCache")
            .field("ca_installed", &self.ca.is_installed())
            .field("probe_key", &self.probe_key.read().is_some())
            .finish_non_exhaustive()
    }
}

impl ProxyCaCache {
    /// Installs the inspection CA backend.
    pub fn install_ca(&self, backend: CaBackend) -> Result<(), ApiError> {
        self.ca.install(backend)
    }

    /// Installs the guest trust-store port.
    pub fn set_trust_store(&self, port: Arc<dyn TrustStorePort>) {
        self.ca.set_trust_store(port);
    }

    /// Installs the probe MAC key (at least 32 bytes).
    pub fn set_probe_key(&self, key: Secret<Vec<u8>>) -> Result<(), ApiError> {
        if key.expose().len() < vop_contracts::probe::PROBE_KEY_MIN_LEN {
            return Err(ApiError::new(
                ApiErrorCode::BadRequest,
                "the probe key is shorter than 32 bytes",
            ));
        }
        *self.probe_key.write() = Some(Arc::new(key));
        Ok(())
    }

    pub(crate) fn probe_key(&self) -> Option<Arc<Secret<Vec<u8>>>> {
        self.probe_key.read().clone()
    }

    /// Ingests one `vop-icapd` stream record: completed probes, proxy
    /// transactions and quarantine items. Security events and verdicts
    /// belong to other consumers and are ignored here.
    pub fn ingest_icapd(&self, event: &IcapdEvent) {
        match event {
            IcapdEvent::ProbeCompleted(p) => self.enroll.lock().record_completed(p.clone()),
            IcapdEvent::Transaction(t) => self.proxy.lock().record(t.clone()),
            IcapdEvent::Quarantine(q) => self.cache.lock().apply_quarantine(q.clone()),
            IcapdEvent::Security(_) | IcapdEvent::Verdict(_) => {}
        }
    }

    /// Ingests NDP observations (stream source `ndp`) for classification
    /// (grounds it, see [`clients::EnrollState::grounded`]).
    pub fn ingest_ndp(&self, entries: &[NdpObservation]) {
        let mut st = self.enroll.lock();
        st.classifier.ingest_ndp(entries);
        st.grounded = true;
    }

    /// Queues a TLS trust failure of a client (PRX-007); processed by the
    /// background loop.
    pub fn ingest_trust_failure(&self, obs: TrustFailureObservation) {
        self.enroll.lock().queue_trust_failure(obs);
    }

    /// Ingests one Squid log line (`SquidAccess` in `logformat vop`, or
    /// `SquidCache`) and queues the TLS trust failure it reports, if any.
    /// Returns true when the line was a trust failure.
    pub fn ingest_squid_line(
        &self,
        source: StreamSource,
        line: &str,
        observed_at: UtcTimestamp,
    ) -> bool {
        let obs = match source {
            StreamSource::SquidAccess => vop_proxy::enrollment::parse_access_trust_failure(line),
            StreamSource::SquidCache => {
                vop_proxy::enrollment::parse_cache_log_trust_failure(line, observed_at)
            }
            _ => None,
        };
        match obs {
            Some(o) => {
                self.ingest_trust_failure(o);
                true
            }
            None => false,
        }
    }

    /// The failure policy under which TLS interception is stopped after a
    /// CA compromise, if it is.
    pub fn interception_stopped(&self) -> Option<FailurePolicy> {
        self.ca.interception_stopped()
    }

    /// The guest trust store waiting for distribution, if any.
    pub fn pending_trust_distribution(&self) -> Option<(Vec<u32>, Option<u32>)> {
        self.ca.pending_distribution()
    }

    /// Counts one download from the LAN enrollment page.
    pub fn record_page_download(&self) {
        self.ca.record_download();
    }

    /// Replaces the filesystem statistics source used for the cache
    /// capacity (default: the host port).
    pub fn set_fs_stats(&self, stats: Arc<dyn vop_host::storage::FsStats>) {
        self.cache.lock().set_fs_stats(stats);
    }

    /// Installs the committed-space budgets counted by the cache capacity
    /// (retained images, backups, fallback evidence; design 18.1).
    pub fn set_storage_budgets(&self, budgets: cache::StorageBudgets) {
        self.cache.lock().set_budgets(budgets);
    }

    /// The in-flight (or last) CA rotation.
    pub fn rotation(&self) -> Option<vop_certs::rotation::Rotation> {
        self.ca.rotation()
    }

    /// Old-anchor removal instructions issued by rotations.
    pub fn removal_instructions(&self) -> Vec<String> {
        self.ca.instructions()
    }

    /// The last verified AV limits.
    pub fn verified_limits(&self) -> Option<vop_contracts::guest::EffectiveLimits> {
        self.av.lock().verified()
    }
}

/// Proxy, CA & cache endpoints.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(paths::CLIENTS, get(clients::list).post(clients::authorize))
        .route(paths::CLIENTS_DHCP, get(dhcp::list).post(dhcp::authorize))
        .route(paths::CLIENT_PROBE_ARM, post(clients::probe_arm))
        .route(paths::CLIENT_VERIFY_CODE, post(clients::verify_code))
        .route(paths::CLIENT_DE_ENROLL, post(clients::de_enroll))
        .route(paths::CLIENT_DISABLE, post(clients::disable))
        .route(paths::CLIENT_ENABLE, post(clients::enable))
        .route(paths::PROXY_TRANSACTIONS, get(proxy::transactions))
        .route(paths::PROXY_METRICS, get(proxy::metrics))
        .route(
            paths::PROXY_EXCLUSIONS,
            get(proxy::get_exclusions).put(proxy::put_exclusions),
        )
        .route(paths::CA, get(ca::status))
        .route(paths::CA_PACKAGE, get(ca::package_route))
        .route(
            paths::CA_DOWNLOAD_PAGE,
            get(ca::get_download_page).put(ca::put_download_page),
        )
        .route(paths::CA_ROTATE, post(ca::rotate))
        .route(paths::CA_ROTATION_COMMIT, post(ca::rotation_commit))
        .route(paths::CA_ROTATION_ABORT, post(ca::rotation_abort))
        .route(paths::CA_COMPROMISED, post(ca::compromised))
        .route(paths::CACHE_INVENTORY, get(cache::inventory))
        .route(paths::CACHE_OBJECT, delete(cache::remove_object))
        .route(paths::CACHE_PURGE, post(cache::purge))
        .route(paths::CACHE_CAPACITY, get(cache::capacity))
        .route(paths::CACHE_QUARANTINE, get(cache::quarantine))
        .route(paths::CACHE_QUARANTINE_REINSPECT, post(cache::reinspect))
        .route(paths::AV_LIMITS, get(av::limits))
        .route(paths::AV_LIMITS_VERIFY, post(av::verify))
}

/// Starts the background work: the CA start-up check, the event listener
/// (access-log trust failures), one classification at once, then a loop
/// every [`TICK`] (CA start-up check once a backend is installed, probe
/// expiry, classification and table pushes, pending trust distribution,
/// enrollment page deadline),
/// the cache capacity check every minute and the cache reconciliation
/// every 15 minutes. Stops when `ctx.shutdown` fires.
pub async fn start(ctx: AppState) {
    if let Err(e) = ca::startup_check(&ctx).await {
        tracing::warn!(error = %e, "inspection CA start-up check failed");
    }
    spawn_event_listener(&ctx);
    let task_ctx = ctx.clone();
    tokio::spawn(async move {
        // The classification runs once at once: the enrolled set reaches
        // recovery (and the tables the guest) without waiting a tick.
        if let Err(e) = clients::periodic(&task_ctx).await {
            tracing::debug!(error = %e, "initial client classification incomplete");
        }
        let mut n: u32 = 0;
        loop {
            tokio::select! {
                () = task_ctx.shutdown.cancelled() => break,
                () = tokio::time::sleep(TICK) => {}
            }
            tick(&task_ctx, n).await;
            n = n.wrapping_add(1);
        }
    });
}

/// Listens to the event bus for proxy transactions that report a client
/// TLS trust failure (`ERR_SECURE_ACCEPT_FAIL`) and records them.
pub fn spawn_event_listener(ctx: &AppState) {
    let mut rx = ctx.bus.subscribe();
    let weak = Arc::downgrade(ctx);
    let shutdown = ctx.shutdown.clone();
    tokio::spawn(async move {
        loop {
            let ev = tokio::select! {
                () = shutdown.cancelled() => break,
                ev = rx.recv() => ev,
            };
            let ev = match ev {
                Ok(ev) => ev,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    tracing::debug!(missed = n, "proxy area event listener lagged");
                    continue;
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            };
            let DomainEvent::ProxyTx(tx) = &ev.event else {
                continue;
            };
            let Some(obs) = clients::trust_failure_of(tx) else {
                continue;
            };
            let Some(ctx) = weak.upgrade() else { break };
            if let Err(e) = clients::record_trust_failure(&ctx, obs) {
                tracing::debug!(error = %e, "trust failure not recorded");
            }
        }
    });
}

/// One background iteration (also called by tests). `n` counts ticks.
pub async fn tick(ctx: &AppState, n: u32) {
    if let Err(e) = clients::periodic(ctx).await {
        tracing::debug!(error = %e, "client classification tick incomplete");
    }
    if let Err(e) = ca::periodic(ctx).await {
        tracing::debug!(error = %e, "enrollment page sync incomplete");
    }
    if n.is_multiple_of(link_layer::VERIFY_EVERY_TICKS) {
        let m = link_layer::verify(ctx).await;
        tracing::debug!(result = %m, "link-layer classification check");
    }
    if n.is_multiple_of(CAPACITY_EVERY_TICKS)
        && let Err(e) = cache::check_capacity(ctx).await
    {
        tracing::debug!(error = %e, "cache capacity check incomplete");
    }
    if n.is_multiple_of(RECONCILE_EVERY_TICKS)
        && let Err(e) = cache::reconcile(ctx).await
    {
        tracing::debug!(error = %e, "cache reconciliation incomplete");
    }
}

// ------------------------------------------------------------- helpers

/// The applied configuration, or `InvalidState` before the first apply.
pub(crate) fn applied_config(ctx: &AppState) -> ApiResult<DesiredConfig> {
    match ctx.config_txn.applied()? {
        Some((_, cfg, _)) => Ok(cfg),
        None => Err(ApiFailure::new(
            ApiErrorCode::InvalidState,
            "no configuration has been applied yet",
        )),
    }
}

/// The applied configuration, or the defaults before the first apply.
pub(crate) fn applied_or_default(ctx: &AppState) -> ApiResult<DesiredConfig> {
    Ok(ctx
        .config_txn
        .applied()?
        .map(|(_, c, _)| c)
        .unwrap_or_default())
}

/// A step from an async closure.
pub(crate) fn step<F, Fut>(name: &str, f: F) -> FnStep
where
    F: Fn(StepCx) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), StepError>> + Send + 'static,
{
    FnStep::new(name, Arc::new(move |cx| Box::pin(f(cx))))
}

/// Maps a typed guest client failure to an API error (no response bodies
/// are passed through).
pub(crate) fn guest_failure(e: &vop_opnsense::guest_client::GuestClientError) -> ApiError {
    use vop_opnsense::guest_client::GuestClientError as G;
    let code = match e {
        G::Transport(_) => ApiErrorCode::ServiceUnavailable,
        G::Invalid(_) => ApiErrorCode::BadRequest,
        _ => ApiErrorCode::Internal,
    };
    let msg = match e {
        G::Http { status, path, .. } => format!("the guest answered HTTP {status} for {path}"),
        other => format!("guest request failed: {other}"),
    };
    ApiError::new(code, msg)
}

/// `Conflict`.
pub(crate) fn conflict(message: impl Into<String>) -> ApiFailure {
    ApiFailure::new(ApiErrorCode::Conflict, message)
}

/// `InvalidState`.
pub(crate) fn invalid_state(message: impl Into<String>) -> ApiFailure {
    ApiFailure::new(ApiErrorCode::InvalidState, message)
}

/// `ServiceUnavailable`.
pub(crate) fn unavailable(message: impl Into<String>) -> ApiFailure {
    ApiFailure::new(ApiErrorCode::ServiceUnavailable, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::AppContext;

    #[tokio::test]
    async fn hooks_and_probe_key() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let area = &app.ctx.areas.proxy_ca_cache;
        assert!(format!("{area:?}").contains("ProxyCaCache"));
        assert!(area.set_probe_key(Secret::new(vec![1; 8])).is_err());
        area.set_probe_key(Secret::new(vec![1; 32])).expect("key");
        assert!(area.probe_key().is_some());
        assert!(applied_config(&app.ctx).is_err());
        assert_eq!(
            applied_or_default(&app.ctx).expect("cfg"),
            DesiredConfig::default()
        );
        area.record_page_download();
        area.ingest_ndp(&[]);
        tick(&app.ctx, 0).await;
        let e = guest_failure(&vop_opnsense::guest_client::GuestClientError::Transport(
            "x".into(),
        ));
        assert_eq!(e.code, ApiErrorCode::ServiceUnavailable);
        let e = guest_failure(&vop_opnsense::guest_client::GuestClientError::Http {
            status: 500,
            path: "/v1/x".into(),
            body: "secret body".into(),
        });
        assert!(!e.message.contains("secret body"));
        assert_eq!(conflict("c").code(), ApiErrorCode::Conflict);
        assert_eq!(invalid_state("c").code(), ApiErrorCode::InvalidState);
        assert_eq!(unavailable("c").code(), ApiErrorCode::ServiceUnavailable);
    }
}
