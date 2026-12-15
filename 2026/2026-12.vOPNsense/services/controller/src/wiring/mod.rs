//! Requirements: CERT-001, CERT-005, PRX-004, PRX-006, SEC-001, CACHE-005, MON-001, FAIL-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4215feff-4c3d-4771-a3ac-6111a218c9fe
//!
//! Cross-area runtime wiring of `vopnsensed` (normal mode), once the
//! runtime root and the master key are available:
//!
//! * the inspection CA backend ([`crate::areas::proxy_ca_cache::ca_store::DbCaStore`]
//!   under `<root>/ca/inspection`, key sealed with the `inspection-ca`
//!   subkey, rotation state in `<root>/state/ca-rotation.json`), the
//!   guest trust-store port ([`trust::GuestTrustStore`]) and the probe MAC
//!   key (HKDF label [`PROBE_KEY_LABEL`]), delivered to `vop-icapd` as
//!   `GuestFileTarget::ProbeKey` whenever the guest link is
//!   (re-)established and every [`REFRESH_EVERY_TICKS`] ticks
//!   (`vop-icapd` reads the key per probe);
//! * the web GUI certificate `refid`, the signing CA `refid` and the
//!   storage budgets counted by the cache capacity;
//! * a background loop: wiring retry after a failure, probe key
//!   delivery, storage budget refresh, the proxy model refresh after
//!   the signing CA changed, the IDS platform facts and protected IPv6
//!   prefixes ([`platform`]), and the monitoring metrics ([`metrics`]).
//!
//! Production dependencies (RSA key source, packaged client scripts, the
//! `/proc` host sampler) come from [`crate::sys::wiring`].

pub mod metrics;
pub mod platform;
pub mod trust;

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use parking_lot::Mutex;
use vop_certs::export::ClientScripts;
use vop_certs::keys::KeyGenerator;
use vop_contracts::guest::{
    GuestFileTarget, GuestFileWrite, GuestFileWriteRequest, NdpObservation,
};
use vop_domain::alarm::AlarmSeverity;
use vop_domain::events::MetricSample;
use vop_domain::operation::ResourceDomain;
use vop_domain::security::Component;
use vop_domain::{Bytes, Secret, UtcTimestamp};
use vop_opnsense::guest_client::GuestClient;
use vop_storage::runtime_root::{RuntimeRoot, Subdir};

use crate::app::{AppContext, AppState};
use crate::areas::proxy_ca_cache::ca::{self, CaBackend};
use crate::areas::proxy_ca_cache::ca_store::DbCaStore;
use crate::areas::proxy_ca_cache::cache::{
    DEFAULT_BACKUPS_BUDGET, DEFAULT_FALLBACK_EVIDENCE_BUDGET, StorageBudgets,
};

/// HKDF label of the probe MAC key.
pub const PROBE_KEY_LABEL: &str = "probe";
/// Rotation state file below `<root>/state`.
pub const ROTATION_FILE: &str = "ca-rotation.json";
/// Alarm: the runtime wiring failed (CA, probe key unavailable).
pub const WIRING_ALARM: &str = "runtime-wiring-failed";
/// Platform facts are recomputed every this many ticks.
pub const PLATFORM_EVERY_TICKS: u32 = 15;
/// A failed runtime wiring is retried every this many ticks.
pub const REWIRE_EVERY_TICKS: u32 = 15;
/// The storage budgets are recomputed and the probe key is re-delivered
/// (the guest's files may have been reset while the link stayed up)
/// every this many ticks.
pub const REFRESH_EVERY_TICKS: u32 = 150;

/// Builds the wiring dependencies (again for every wiring attempt).
pub type DepsFn = Arc<dyn Fn(&AppContext) -> WiringDeps + Send + Sync>;

/// A host metric sampler (the `/proc` sampler in production).
pub type HostSampleFn = Box<dyn FnMut(UtcTimestamp) -> Vec<MetricSample> + Send>;

/// Why the runtime could not be wired.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WiringError {
    /// The runtime root is not known.
    #[error("the runtime root is not known")]
    NoRuntimeRoot,
    /// The master key is unavailable.
    #[error("master key: {0}")]
    MasterKey(String),
    /// The CA backend or probe key could not be installed.
    #[error("{0}")]
    Install(String),
}

/// Dependencies with external effects.
pub struct WiringDeps {
    /// CA key generator.
    pub keygen: KeyGenerator,
    /// Client utility scripts for the enrollment package.
    pub scripts: Option<ClientScripts>,
    /// Host metric sampler.
    pub host_sampler: Option<HostSampleFn>,
}

impl WiringDeps {
    /// Dependencies without external processes: ECDSA CA keys generated
    /// in process, no client scripts, no host sampler (integration tests
    /// and tooling; production uses [`crate::sys::wiring::production_deps`]).
    pub fn in_process() -> Self {
        WiringDeps {
            keygen: KeyGenerator::ecdsa_only(),
            scripts: None,
            host_sampler: None,
        }
    }
}

impl std::fmt::Debug for WiringDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WiringDeps")
            .field("scripts", &self.scripts.is_some())
            .field("host_sampler", &self.host_sampler.is_some())
            .finish_non_exhaustive()
    }
}

/// Wiring state on the application context.
#[derive(Default)]
pub struct Wiring {
    wired: AtomicBool,
    proxy_refresh: AtomicBool,
    probe_link: Mutex<Option<Weak<GuestClient>>>,
    pub(crate) platform: Mutex<platform::PlatformState>,
    pub(crate) metrics: Mutex<metrics::MetricState>,
    pub(crate) host_sampler: Mutex<Option<HostSampleFn>>,
}

impl std::fmt::Debug for Wiring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wiring")
            .field("wired", &self.is_wired())
            .field("proxy_refresh", &self.proxy_refresh_pending())
            .finish_non_exhaustive()
    }
}

impl Wiring {
    /// True once [`wire_runtime`] succeeded.
    pub fn is_wired(&self) -> bool {
        self.wired.load(Ordering::SeqCst)
    }

    /// Marks the proxy model for re-delivery (signing CA changed).
    pub fn request_proxy_refresh(&self) {
        self.proxy_refresh.store(true, Ordering::SeqCst);
    }

    /// True while a proxy model re-delivery is pending.
    pub fn proxy_refresh_pending(&self) -> bool {
        self.proxy_refresh.load(Ordering::SeqCst)
    }

    /// Records NDP observations for the delegated prefix derivation.
    pub fn observe_ndp(&self, entries: &[NdpObservation]) {
        self.platform.lock().observe(entries);
    }
}

/// Allocated bytes below `path` (0 when missing).
pub fn allocated(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if !meta.is_dir() {
        return meta.blocks().saturating_mul(512);
    }
    std::fs::read_dir(path)
        .map(|rd| rd.flatten().map(|e| allocated(&e.path())).sum())
        .unwrap_or(0)
}

/// The storage budgets of design 18.1 for `root`: the retained images as
/// allocated plus room for one more download of the largest; backups and
/// fallback evidence as allocated, at least their default budgets.
pub fn storage_budgets(root: &RuntimeRoot) -> StorageBudgets {
    let images_dir = root.dir(Subdir::Images);
    let largest = std::fs::read_dir(&images_dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| allocated(&e.path()))
                .max()
                .unwrap_or(0)
        })
        .unwrap_or(0);
    let evidence = [Subdir::Fallback, Subdir::Evidence, Subdir::HostCapture]
        .into_iter()
        .map(|d| allocated(&root.dir(d)))
        .sum::<u64>();
    StorageBudgets {
        images: Bytes(allocated(&images_dir).saturating_add(largest)),
        backups: Bytes(allocated(&root.dir(Subdir::Backups))).max(DEFAULT_BACKUPS_BUDGET),
        fallback_evidence: Bytes(evidence).max(DEFAULT_FALLBACK_EVIDENCE_BUDGET),
    }
}

/// Installs the CA backend, trust-store port, probe key, certificate
/// `refid`s and storage budgets.
pub fn wire_runtime(ctx: &AppState, deps: WiringDeps) -> Result<(), WiringError> {
    let root = ctx.runtime_root().ok_or(WiringError::NoRuntimeRoot)?;
    let master = ctx
        .secrets
        .master_key()
        .map_err(|e| WiringError::MasterKey(e.to_string()))?;
    let install = |e: &dyn std::fmt::Display| WiringError::Install(e.to_string());
    let ca_key = master
        .derive(vop_storage::secrets::labels::INSPECTION_CA)
        .map_err(|e| install(&e))?;
    let probe = master.derive(PROBE_KEY_LABEL).map_err(|e| install(&e))?;
    let area = &ctx.areas.proxy_ca_cache;
    area.install_ca(CaBackend {
        store: Box::new(DbCaStore::new(
            ctx.db.clone(),
            &root.dir(Subdir::CaInspection),
            ca_key,
        )),
        keygen: deps.keygen,
        identity: crate::admin_tls::identity_for(root.uuid()),
        scripts: deps.scripts,
        rotation_file: Some(root.dir(Subdir::State).join(ROTATION_FILE)),
    })
    .map_err(|e| install(&e.message))?;
    area.set_trust_store(Arc::new(trust::GuestTrustStore::new(Arc::downgrade(ctx))));
    area.set_probe_key(Secret::new(probe.expose().to_vec()))
        .map_err(|e| install(&e.message))?;
    let cs = &ctx.areas.config_security;
    cs.set_webgui_certref(crate::areas::config_security::render::DEFAULT_WEBGUI_CERTREF);
    // The guest already holds the stored signing generation (restart);
    // the first distribution confirms or corrects it.
    if let Some((_, Some(g))) = ca::trust_from_store(ctx) {
        cs.set_ca_refid(Some(vop_contracts::guest::trust::inspection_ca_refid(g)));
    }
    area.set_storage_budgets(storage_budgets(&root));
    *ctx.wiring.host_sampler.lock() = deps.host_sampler;
    *ctx.wiring.probe_link.lock() = None;
    ctx.wiring.wired.store(true, Ordering::SeqCst);
    ctx.state.clear_alarm(WIRING_ALARM);
    Ok(())
}

/// Delivers the probe key to `vop-icapd` once per guest connection.
/// Returns a report when it was written (or failed).
pub async fn deliver_probe_key(ctx: &AppContext) -> Option<String> {
    let key = ctx.areas.proxy_ca_cache.probe_key()?;
    let client = ctx.ports.guest.client().ok()?;
    let same = ctx
        .wiring
        .probe_link
        .lock()
        .as_ref()
        .and_then(Weak::upgrade)
        .is_some_and(|c| Arc::ptr_eq(&c, &client));
    if same {
        return None;
    }
    let req = GuestFileWriteRequest {
        files: vec![GuestFileWrite::new(
            GuestFileTarget::ProbeKey,
            format!("{}\n", hex::encode(key.expose())),
        )],
        reloads: Vec::new(),
    };
    match client.write_files(&req).await {
        Ok(r) if r.applied => {
            *ctx.wiring.probe_link.lock() = Some(Arc::downgrade(&client));
            Some("probe key delivered to vop-icapd".to_owned())
        }
        Ok(_) => Some("probe key not delivered: the guest did not apply the write".to_owned()),
        Err(e) => Some(format!("probe key not delivered: {e}")),
    }
}

/// Submits the pending proxy model refresh when the guest configuration
/// is idle. Returns true when it was handled (submitted or not needed).
pub async fn refresh_proxy(ctx: &AppContext) -> bool {
    if !ctx.wiring.proxy_refresh_pending() || ctx.ops.busy(ResourceDomain::GuestConfig).is_some() {
        return false;
    }
    ctx.wiring.proxy_refresh.store(false, Ordering::SeqCst);
    match crate::areas::config_security::handlers::submit_proxy_refresh(ctx).await {
        Ok(_) => true,
        Err(e) => {
            tracing::warn!(error = %e.message, "proxy model refresh not submitted; retried");
            ctx.wiring.request_proxy_refresh();
            false
        }
    }
}

/// Recomputes the storage budgets from the space allocated now.
pub async fn refresh_storage_budgets(ctx: &AppState) {
    let Some(root) = ctx.runtime_root() else {
        return;
    };
    match tokio::task::spawn_blocking(move || storage_budgets(&root)).await {
        Ok(b) => ctx.areas.proxy_ca_cache.set_storage_budgets(b),
        Err(e) => tracing::warn!(error = %e, "storage budgets not recomputed"),
    }
}

/// One background tick (`n` counts ticks).
pub async fn tick(ctx: &AppState, n: u32) -> Vec<MetricSample> {
    if n > 0 && n.is_multiple_of(REFRESH_EVERY_TICKS) && ctx.wiring.is_wired() {
        // Re-deliver the probe key even on an unchanged link.
        *ctx.wiring.probe_link.lock() = None;
        refresh_storage_budgets(ctx).await;
    }
    if let Some(m) = deliver_probe_key(ctx).await {
        tracing::info!(report = %m, "probe key");
    }
    refresh_proxy(ctx).await;
    if n.is_multiple_of(PLATFORM_EVERY_TICKS)
        && let Ok(Some((_, cfg, _))) = ctx.config_txn.applied()
    {
        platform::refresh(ctx, &cfg).await;
    }
    metrics::tick(ctx).await
}

/// Wires the runtime once: on success the inspection CA start-up check
/// runs (it provisions nothing before the first configuration is
/// applied); a failure raises [`WIRING_ALARM`]. Returns true when wired.
pub async fn try_wire(ctx: &AppState, deps: WiringDeps) -> bool {
    match wire_runtime(ctx, deps) {
        Ok(()) => {
            if let Err(e) = ca::startup_check(ctx).await {
                tracing::warn!(error = %e.message, "inspection CA start-up check failed");
            }
            true
        }
        Err(e) => {
            tracing::error!(error = %e, "runtime wiring failed; retried");
            ctx.state.raise_alarm(
                WIRING_ALARM,
                AlarmSeverity::Critical,
                Component::Controller,
                &format!("TLS inspection is unavailable: {e}"),
            );
            false
        }
    }
}

/// Wires the runtime and starts the background loop (normal mode). A
/// wiring failure raises an alarm and is retried every
/// [`REWIRE_EVERY_TICKS`] ticks with fresh dependencies; the loop runs
/// the metrics meanwhile.
pub async fn start(ctx: AppState, deps: DepsFn) {
    try_wire(&ctx, deps(&ctx)).await;
    tokio::spawn(metrics::count_events(ctx.clone()));
    tokio::spawn(run(ctx, metrics::FAST_INTERVAL, deps));
}

async fn run(ctx: AppState, every: Duration, deps: DepsFn) {
    let mut t = tokio::time::interval(every);
    t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut n: u32 = 0;
    loop {
        tokio::select! {
            () = ctx.shutdown.cancelled() => return,
            _ = t.tick() => {}
        }
        loop_step(&ctx, n, &deps).await;
        n = n.wrapping_add(1);
    }
}

/// One iteration of the background loop: the wiring retry when due,
/// then [`tick`].
pub async fn loop_step(ctx: &AppState, n: u32, deps: &DepsFn) -> Vec<MetricSample> {
    if n > 0 && n.is_multiple_of(REWIRE_EVERY_TICKS) && !ctx.wiring.is_wired() {
        try_wire(ctx, deps(ctx)).await;
    }
    tick(ctx, n).await
}

#[cfg(test)]
mod tests;
