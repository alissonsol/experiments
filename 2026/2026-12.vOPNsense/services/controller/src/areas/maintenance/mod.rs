//! Requirements: UPD-001, UPD-002, UPD-003, UPD-004, PRE-004, DAT-002, DAT-004, CFG-002, CERT-005, LOG-001, LOG-002, LOG-003, MON-001, IMG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a00d0f-a3ef-4084-95fb-ec9290b08eea
//!
//! Maintenance area (design 4.2, 5.4, 11.3, 19, 22): update discovery on a
//! jittered schedule and on demand, the approval-required apply flow with
//! compatibility check, pre-update backup, VM snapshot and rollback, the
//! advisory gate and version badge, backups (create, list, restore with
//! CA identity change approval, retention), diagnostics bundles behind a
//! blocking secret scanner, and telemetry export jobs plus the hourly
//! telemetry retention task.
//!
//! Area state lives in [`Maintenance`]. The persistent part (last report,
//! inventory, advisories, evidence) is kept in `maintenance.json` next to
//! the controller database and mirrored into the `version_inventory` and
//! `advisory` tables. External effects go through [`MaintenanceBackend`].
//!
//! Endpoints beyond the contract (design 20.2 leaves the download paths
//! open): `GET /diagnostics/{id}` ([`vop_contracts::api::DiagnosticsResult`]),
//! `GET /diagnostics/{id}/download` (the zip),
//! `GET /backups/{id}/download` (the `.vopbak`) and
//! `GET /telemetry/exports/{id}?download=true` (the export file). Query
//! extensions: `POST /backups/{id}/restore?keep_ca=true` and
//! `POST /updates/apply?snapshot_only=true`.

pub mod backend;
pub mod backup_import;
pub mod backups;
pub mod diagnostics;
pub mod images;
pub mod sources;
pub mod sys;
pub mod telemetry;
pub mod testing;
pub mod updates;
pub mod versions;

use crate::app::{AppContext, AppState};
use crate::ops::StepError;
use axum::Router;
use axum::routing::{get, post, put};
use backend::{MaintenanceBackend, UnavailableBackend};
use parking_lot::{Mutex, RwLock};
use rand::SeedableRng;
use rand::rngs::StdRng;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use vop_contracts::api::{DiagnosticsResult, UpdatesReport, paths};
use vop_domain::UtcTimestamp;
use vop_domain::ids::OperationId;
use vop_domain::versions::{Advisory, VersionInventoryEntry};
use vop_maintenance::advisories::ComponentEvidence;
use vop_maintenance::updates::UbuntuOffer;
use vop_maintenance::updates::schedule::CheckSchedule;
use vop_storage::runtime_root::Subdir;
use vop_storage::secrets::KdfParams;

/// File holding the persistent maintenance state (next to the database).
pub const STATE_FILE: &str = "maintenance.json";
/// Non-contract path: diagnostics result.
pub const DIAGNOSTICS_ITEM: &str = "/diagnostics/{id}";
/// Non-contract path: diagnostics bundle download.
pub const DIAGNOSTICS_DOWNLOAD: &str = "/diagnostics/{id}/download";
/// Non-contract path: backup file download.
pub const BACKUP_DOWNLOAD: &str = "/backups/{id}/download";

/// Persistent maintenance state.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Persisted {
    /// Last updates report.
    pub report: Option<UpdatesReport>,
    /// Facts of the Ubuntu offer of the last report.
    #[serde(default)]
    pub offer: UbuntuOffer,
    /// Version inventory.
    #[serde(default)]
    pub inventory: Vec<VersionInventoryEntry>,
    /// Assessed advisories.
    #[serde(default)]
    pub advisories: Vec<Advisory>,
    /// Last successful advisory fetch.
    pub advisories_fetched_at: Option<UtcTimestamp>,
    /// Advisory check evidence per component.
    #[serde(default)]
    pub evidence: Vec<ComponentEvidence>,
    /// Last fully successful update check.
    pub last_success: Option<UtcTimestamp>,
    /// Alarm codes raised for critical advisories.
    #[serde(default)]
    pub alert_codes: Vec<String>,
}

/// Loaded area state.
#[derive(Debug, Clone)]
pub struct AreaState {
    /// Persistent part.
    pub data: Persisted,
    /// Update-check schedule.
    pub schedule: CheckSchedule,
}

/// A finished telemetry export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportJob {
    /// File.
    pub path: PathBuf,
    /// Rows (`None`: derived from the file after a restart).
    pub rows: Option<u64>,
    /// Size in bytes.
    pub bytes: u64,
}

/// A finished diagnostics bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticsJob {
    /// Result shown to the operator.
    pub result: DiagnosticsResult,
    /// File.
    pub path: PathBuf,
    /// Why the known-secret scan was skipped (`None`: it ran).
    pub known_secret_scan: Option<String>,
}

/// Results of finished jobs, by operation.
#[derive(Debug, Default)]
pub struct Jobs {
    /// Telemetry exports.
    pub exports: HashMap<OperationId, ExportJob>,
    /// Diagnostics bundles.
    pub diagnostics: HashMap<OperationId, DiagnosticsJob>,
}

/// Maintenance area state.
#[derive(Default)]
pub struct Maintenance {
    backend: RwLock<Option<Arc<dyn MaintenanceBackend>>>,
    state: Mutex<Option<AreaState>>,
    rng: Mutex<Option<StdRng>>,
    kdf: Mutex<Option<KdfParams>>,
    jobs: Mutex<Jobs>,
    telemetry: Mutex<Option<Arc<vop_telemetry::Store>>>,
    backup_lock: tokio::sync::Mutex<()>,
    started: AtomicBool,
}

impl std::fmt::Debug for Maintenance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Maintenance")
            .field("backend", &self.backend.read().is_some())
            .field("started", &self.started.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl Maintenance {
    /// Installs the backend (production in [`start`], fakes in tests).
    pub fn set_backend(&self, backend: Arc<dyn MaintenanceBackend>) {
        *self.backend.write() = Some(backend);
    }

    /// The installed backend ([`UnavailableBackend`] until one is set).
    pub fn backend(&self) -> Arc<dyn MaintenanceBackend> {
        self.backend
            .read()
            .clone()
            .unwrap_or_else(|| Arc::new(UnavailableBackend))
    }

    /// Seeds the schedule jitter RNG (deterministic schedules in tests).
    pub fn set_rng_seed(&self, seed: u64) {
        *self.rng.lock() = Some(StdRng::seed_from_u64(seed));
    }

    /// Runs `f` with the schedule RNG (seeded from the OS on first use).
    pub fn with_rng<R>(&self, f: impl FnOnce(&mut StdRng) -> R) -> R {
        let mut g = self.rng.lock();
        let rng = g.get_or_insert_with(rand::make_rng::<StdRng>);
        f(rng)
    }

    /// Overrides the Argon2id parameters of passphrase-protected backups
    /// (tests use the floor values).
    pub fn set_kdf_params(&self, params: KdfParams) {
        *self.kdf.lock() = Some(params);
    }

    /// Argon2id parameters of passphrase-protected backups.
    pub fn kdf_params(&self) -> KdfParams {
        self.kdf.lock().unwrap_or_default()
    }

    /// Runs `f` on the area state, loading it on first use.
    pub fn with_state<R>(&self, ctx: &AppContext, f: impl FnOnce(&mut AreaState) -> R) -> R {
        let mut g = self.state.lock();
        let st = g.get_or_insert_with(|| {
            let data = load_persisted(&state_dir(ctx));
            let schedule = CheckSchedule::at_startup(ctx.clock.now(), data.last_success);
            AreaState { data, schedule }
        });
        f(st)
    }

    /// A copy of the persistent state.
    pub fn persisted(&self, ctx: &AppContext) -> Persisted {
        self.with_state(ctx, |s| s.data.clone())
    }

    /// The current update-check schedule.
    pub fn schedule(&self, ctx: &AppContext) -> CheckSchedule {
        self.with_state(ctx, |s| s.schedule.clone())
    }

    /// Writes the persistent state (atomic, mode 0600).
    pub fn save(&self, ctx: &AppContext) -> Result<(), String> {
        let data = self.persisted(ctx);
        let dir = state_dir(ctx);
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        vop_storage::atomic::atomic_write_json(&dir.join(STATE_FILE), &data, 0o600)
            .map_err(|e| e.to_string())
    }

    /// Jobs of this controller run.
    pub fn jobs(&self) -> parking_lot::MutexGuard<'_, Jobs> {
        self.jobs.lock()
    }

    /// The telemetry store shared by the controller (opened on first use
    /// under the runtime root, or the state directory without one).
    pub fn telemetry_store(&self, ctx: &AppContext) -> Result<Arc<vop_telemetry::Store>, String> {
        let mut g = self.telemetry.lock();
        if let Some(s) = g.as_ref() {
            return Ok(s.clone());
        }
        let store =
            Arc::new(vop_telemetry::Store::open(telemetry_dir(ctx)).map_err(|e| e.to_string())?);
        *g = Some(store.clone());
        Ok(store)
    }

    pub(crate) fn backup_lock(&self) -> &tokio::sync::Mutex<()> {
        &self.backup_lock
    }
}

fn load_persisted(dir: &Path) -> Persisted {
    let path = dir.join(STATE_FILE);
    if !path.exists() {
        return Persisted::default();
    }
    match vop_storage::atomic::read_json::<Persisted>(&path) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, path = %path.display(), "maintenance state unreadable; starting empty");
            Persisted::default()
        }
    }
}

/// Directory of the controller database (`<root>/state` when installed).
pub fn state_dir(ctx: &AppContext) -> PathBuf {
    ctx.settings
        .db_path
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

fn root_or_state(ctx: &AppContext, sub: Subdir, fallback: &str) -> PathBuf {
    ctx.runtime_root()
        .map_or_else(|| state_dir(ctx).join(fallback), |r| r.dir(sub))
}

/// `<root>/backups/`.
pub fn backups_dir(ctx: &AppContext) -> PathBuf {
    root_or_state(ctx, Subdir::Backups, "backups")
}

/// `<root>/telemetry/`.
pub fn telemetry_dir(ctx: &AppContext) -> PathBuf {
    root_or_state(ctx, Subdir::Telemetry, "telemetry")
}

/// `<root>/telemetry/exports/`.
pub fn exports_dir(ctx: &AppContext) -> PathBuf {
    root_or_state(ctx, Subdir::TelemetryExports, "telemetry/exports")
}

/// Diagnostics bundles (`<state>/diagnostics/`).
pub fn diagnostics_dir(ctx: &AppContext) -> PathBuf {
    state_dir(ctx).join("diagnostics")
}

/// Restore staging (`<state>/restore/`).
pub fn restore_dir(ctx: &AppContext) -> PathBuf {
    state_dir(ctx).join("restore")
}

/// A step error from any displayable error.
pub(crate) fn step_err(e: impl std::fmt::Display) -> StepError {
    StepError::new(e.to_string())
}

/// Builds an operation step from an async closure.
pub(crate) fn fn_step<F, Fut>(name: &str, f: F) -> crate::ops::FnStep
where
    F: Fn(crate::ops::StepCx) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<(), StepError>> + Send + 'static,
{
    crate::ops::FnStep::new(name, Arc::new(move |cx| Box::pin(f(cx))))
}

/// A step function from an async closure (for undo actions).
pub(crate) fn step_fn<F, Fut>(f: F) -> crate::ops::StepFn
where
    F: Fn(crate::ops::StepCx) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<(), StepError>> + Send + 'static,
{
    Arc::new(move |cx| Box::pin(f(cx)))
}

/// Maintenance endpoints.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(paths::UPDATES, get(updates::get_updates))
        .route(paths::UPDATES_CHECK, post(updates::post_check))
        .route(paths::UPDATES_APPLY, post(updates::post_apply))
        .route(paths::VERSIONS, get(versions::get_versions))
        .route(paths::IMAGES, get(images::get_images))
        .route(paths::ADVISORIES, get(versions::get_advisories))
        .route(paths::BACKUPS, get(backups::list).post(backups::create))
        .route(paths::BACKUP_ITEM, put(backup_import::put_backup))
        .route(paths::BACKUP_RESTORE, post(backups::restore))
        .route(BACKUP_DOWNLOAD, get(backups::download))
        .route(paths::DIAGNOSTICS, post(diagnostics::create))
        .route(DIAGNOSTICS_ITEM, get(diagnostics::get_result))
        .route(DIAGNOSTICS_DOWNLOAD, get(diagnostics::download))
        .route(paths::TELEMETRY_EXPORT, post(telemetry::create))
        .route(paths::TELEMETRY_EXPORT_ITEM, get(telemetry::get_export))
}

/// Starts maintenance background work: the update-check schedule
/// (startup, then every 23-24 h) and the telemetry rollup/retention task
/// (hourly). Installs the production backend unless one is set.
pub async fn start(ctx: AppState) {
    let m = &ctx.areas.maintenance;
    if m.started.swap(true, Ordering::SeqCst) {
        return;
    }
    install_backend(&ctx);
    if ctx.shutdown.is_cancelled() {
        return;
    }
    tokio::spawn(updates::schedule_loop(ctx.clone()));
    telemetry::start_retention(&ctx);
}

/// Installs the production backend unless one is set, and registers the
/// `updates` capability (no background work).
pub fn install_backend(ctx: &AppContext) {
    let m = &ctx.areas.maintenance;
    if m.backend.read().is_none() {
        m.set_backend(Arc::new(sys::SystemBackend::new()));
    }
    updates::register_capability(ctx);
}

#[cfg(test)]
mod tests;
