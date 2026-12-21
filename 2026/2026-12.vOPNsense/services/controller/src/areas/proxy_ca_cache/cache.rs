//! Requirements: CACHE-003, CACHE-005, CACHE-007, CACHE-008, AV-005, PXY-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 423f2204-5f2e-4048-94b0-111a451bbad5
//!
//! The shared cache (design 18): capacity and the admission stop/resume
//! push (`POST /v1/cache/admission`), the verified inventory snapshot
//! reconciled from `GET /v1/cache/inventory`, object removal and the
//! typed-confirmation full purge followed by re-verification
//! (`PostStep::RequireReverification`, then a full reconciliation), and
//! the quarantine list with reinspection restricted to items within the
//! verified AV limits (AV-005).

use super::{applied_or_default, invalid_state, step, unavailable};
use crate::api::accepted;
use crate::api::extract::{Json, Operator, Path, Query};
use crate::app::AppState;
use crate::error::{ApiFailure, ApiResult, not_found};
use crate::ops::{OpSpec, StepError};
use axum::extract::State;
use axum::response::Response;
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;
use vop_cache::admin::PostStep;
use vop_cache::capacity::{AdmissionMonitor, HostStorageFacts};
use vop_contracts::api::{
    CacheInventoryQuery, CacheInventoryResponse, PurgeCacheRequest, QuarantineView, SortDir,
};
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_contracts::guest::{
    CacheAdmission, CacheAdmissionStatus, CachePurgeRequest, CachePurgeResult, CacheRemove,
    GuestHealth, QuarantineList, paths as gpaths,
};
use vop_domain::Bytes;
use vop_domain::UtcTimestamp;
use vop_domain::alarm::AlarmSeverity;
use vop_domain::cache::{CacheObject, CacheSortKey, CapacityReport, QuarantineItem, sort_objects};
use vop_domain::config::DesiredConfig;
use vop_domain::ids::QuarantineId;
use vop_domain::security::Component;
use vop_host::storage::FsStats;
use vop_storage::Subdir;
use vop_virt::domain_xml::DiskPaths;

/// Default inventory page size.
pub const DEFAULT_PAGE: u32 = 100;
/// Largest inventory page.
pub const MAX_PAGE: u32 = 1000;
/// Upper bound of inventory pages read in one reconciliation.
pub const MAX_RECONCILE_PAGES: usize = 10_000;

/// Host space committed to other owners that the cache capacity must
/// leave free (design 18.1 `committed`). The lifecycle and maintenance
/// areas own these budgets and install the real values with
/// [`super::ProxyCaCache::set_storage_budgets`]; until they do, the
/// conservative [`Default`] values are counted, so the cache proposal
/// errs on the small side and never eats into the host reserve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageBudgets {
    /// Retained OPNsense images.
    pub images: Bytes,
    /// Backups budget.
    pub backups: Bytes,
    /// Fallback profiles and evidence budget.
    pub fallback_evidence: Bytes,
}

/// Default retained-images budget: two OPNsense images.
pub const DEFAULT_IMAGES_BUDGET: Bytes = Bytes::from_gib(8);
/// Default backups budget.
pub const DEFAULT_BACKUPS_BUDGET: Bytes = Bytes::from_gib(10);
/// Default fallback profiles and evidence budget.
pub const DEFAULT_FALLBACK_EVIDENCE_BUDGET: Bytes = Bytes::from_gib(4);

impl Default for StorageBudgets {
    fn default() -> Self {
        StorageBudgets {
            images: DEFAULT_IMAGES_BUDGET,
            backups: DEFAULT_BACKUPS_BUDGET,
            fallback_evidence: DEFAULT_FALLBACK_EVIDENCE_BUDGET,
        }
    }
}

/// Cache state of the area.
#[derive(Default)]
pub struct CacheState {
    objects: BTreeMap<String, CacheObject>,
    reconciled_at: Option<UtcTimestamp>,
    reverify: bool,
    quarantine: BTreeMap<QuarantineId, QuarantineItem>,
    q_used: Bytes,
    q_quota: Bytes,
    admission: AdmissionMonitor,
    admission_pushed: bool,
    admission_pending: bool,
    dedicated: Option<Bytes>,
    last_capacity: Option<CapacityReport>,
    fs_stats: Option<Arc<dyn FsStats>>,
    budgets: StorageBudgets,
}

impl CacheState {
    /// Records a quarantine item reported by `vop-icapd`.
    pub fn apply_quarantine(&mut self, item: QuarantineItem) {
        self.quarantine.insert(item.id, item);
    }

    /// Replaces the filesystem statistics source (tests, alternative
    /// runtime roots).
    pub fn set_fs_stats(&mut self, stats: Arc<dyn FsStats>) {
        self.fs_stats = Some(stats);
    }

    /// Replaces the committed-space budgets.
    pub fn set_budgets(&mut self, budgets: StorageBudgets) {
        self.budgets = budgets;
    }

    /// The committed-space budgets in use.
    pub fn budgets(&self) -> StorageBudgets {
        self.budgets
    }

    /// The last capacity report.
    pub fn last_capacity(&self) -> Option<CapacityReport> {
        self.last_capacity.clone()
    }

    /// Verified resident objects and their bytes.
    pub fn resident(&self) -> (u64, Bytes) {
        self.objects
            .values()
            .filter(|o| o.is_verified_resident())
            .fold((0, Bytes::ZERO), |(n, b), o| {
                (n + 1, b.saturating_add(o.size))
            })
    }

    /// True when residency is uncertain (before the first reconciliation
    /// or after a purge until re-verification).
    pub fn uncertain(&self) -> bool {
        self.reverify || self.reconciled_at.is_none()
    }

    fn require_reverification(&mut self) {
        self.reverify = true;
        for o in self.objects.values_mut() {
            o.residency_verified_at = None;
        }
    }
}

// --------------------------------------------------------- inventory

/// `GET /cache/inventory`: the verified snapshot, filtered, sorted and
/// paged. Without a state filter only verified residents are listed
/// (CACHE-003: an unverified object is never shown as resident).
pub async fn inventory(
    State(ctx): State<AppState>,
    Query(q): Query<CacheInventoryQuery>,
) -> ApiResult<axum::Json<CacheInventoryResponse>> {
    Ok(axum::Json(query_inventory(&ctx, &q)?))
}

/// Applies an inventory query to the snapshot.
pub fn query_inventory(
    ctx: &AppState,
    q: &CacheInventoryQuery,
) -> ApiResult<CacheInventoryResponse> {
    let offset: usize = match &q.cursor {
        Some(c) => c
            .parse()
            .map_err(|_| ApiFailure::new(ApiErrorCode::BadRequest, "invalid cursor"))?,
        None => 0,
    };
    let limit = q.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE) as usize;
    let needle =
        q.q.as_deref()
            .map(str::to_lowercase)
            .filter(|s| !s.is_empty());
    let st = ctx.areas.proxy_ca_cache.cache.lock();
    let mut objs: Vec<CacheObject> = st
        .objects
        .values()
        .filter(|o| match q.state {
            Some(s) => o.state == s,
            None => o.is_verified_resident(),
        })
        .filter(|o| {
            needle.as_deref().is_none_or(|n| {
                o.name.to_lowercase().contains(n)
                    || o.origin_host.to_lowercase().contains(n)
                    || o.sanitized_url.to_lowercase().contains(n)
            })
        })
        .cloned()
        .collect();
    sort_objects(
        &mut objs,
        q.sort.unwrap_or(CacheSortKey::Retrieved),
        q.dir == SortDir::Desc,
    );
    let total = objs.len();
    let page: Vec<CacheObject> = objs.into_iter().skip(offset).take(limit).collect();
    let next = offset.saturating_add(limit);
    Ok(CacheInventoryResponse {
        objects: page,
        next_cursor: (next < total).then(|| next.to_string()),
        reconciled_at: st.reconciled_at,
        uncertain: st.uncertain(),
    })
}

/// Full reconciliation: reads every inventory page from the guest and
/// replaces the snapshot. Residency is certain again only when the guest
/// marked the last page complete.
pub async fn reconcile(ctx: &AppState) -> Result<usize, ApiError> {
    let guest = ctx.ports.guest.client()?;
    let mut objects = BTreeMap::new();
    let mut cursor: Option<String> = None;
    let mut complete = false;
    for _ in 0..MAX_RECONCILE_PAGES {
        let page = guest
            .cache_inventory(cursor.as_deref())
            .await
            .map_err(|e| super::guest_failure(&e))?;
        for o in page.objects {
            objects.insert(o.key_hash.clone(), o);
        }
        complete = page.complete;
        match page.next_cursor {
            Some(c) if !complete => cursor = Some(c),
            _ => break,
        }
    }
    let n = objects.len();
    let mut st = ctx.areas.proxy_ca_cache.cache.lock();
    st.objects = objects;
    st.reconciled_at = Some(ctx.clock.now());
    st.reverify = !complete;
    Ok(n)
}

// ------------------------------------------------------ remove / purge

/// `DELETE /cache/objects/{key}` (202): removes one object by its store
/// key hash, then requires its residency to be re-verified.
pub async fn remove_object(
    State(ctx): State<AppState>,
    op: Operator,
    Path(key): Path<String>,
) -> ApiResult<Response> {
    if !ctx
        .areas
        .proxy_ca_cache
        .cache
        .lock()
        .objects
        .contains_key(&key)
    {
        return Err(not_found(format!("cache object {key}")));
    }
    let c2 = ctx.clone();
    let spec = OpSpec::new(
        "cache.remove",
        vop_domain::operation::ResourceDomain::GuestConfig,
    )
    .step(step("Remove the object from the cache", move |cx| {
        let ctx = c2.clone();
        let key = key.clone();
        async move {
            let guest = ctx.ports.guest.client().map_err(ApiError::from)?;
            guest
                .cache_remove(&CacheRemove {
                    keys: vec![key.clone()],
                })
                .await
                .map_err(|e| super::guest_failure(&e))?;
            {
                let mut st = ctx.areas.proxy_ca_cache.cache.lock();
                if let Some(o) = st.objects.get_mut(&key) {
                    o.residency_verified_at = None;
                }
                st.reverify = true;
            }
            run_post(&ctx, &[PostStep::FullReconcile]).await?;
            let still = ctx
                .areas
                .proxy_ca_cache
                .cache
                .lock()
                .objects
                .get(&key)
                .is_some_and(CacheObject::is_verified_resident);
            if still {
                return Err(StepError::new("the object is still resident after removal"));
            }
            cx.report("object removed; residency re-verified");
            Ok(())
        }
    }))
    .by(Some(op.actor), op.origin);
    Ok(accepted(ctx.ops.submit(spec)?))
}

async fn run_post(ctx: &AppState, steps: &[PostStep]) -> Result<(), StepError> {
    for s in steps {
        match s {
            PostStep::RequireReverification => ctx
                .areas
                .proxy_ca_cache
                .cache
                .lock()
                .require_reverification(),
            PostStep::FullReconcile => {
                reconcile(ctx).await?;
            }
        }
    }
    Ok(())
}

/// `POST /cache/purge` (202): typed confirmation `PURGE`; the guest
/// purges the whole store, then every residency claim is withdrawn and a
/// full reconciliation re-verifies the inventory.
pub async fn purge(
    State(ctx): State<AppState>,
    op: Operator,
    Json(req): Json<PurgeCacheRequest>,
) -> ApiResult<Response> {
    if !crate::confirm::matches(Some(&req.confirmation), crate::confirm::PURGE) {
        return Err(ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            format!("type {} to confirm", crate::confirm::PURGE),
        ));
    }
    let c2 = ctx.clone();
    let c3 = ctx.clone();
    let spec = OpSpec::new(
        "cache.purge",
        vop_domain::operation::ResourceDomain::GuestConfig,
    )
    .not_cancellable()
    .step(step("Purge the cache", move |cx| {
        let ctx = c2.clone();
        async move {
            let body = serde_json::to_value(CachePurgeRequest::All { confirm: true })
                .map_err(|e| StepError::new(e.to_string()))?;
            let v = ctx
                .ports
                .guest
                .call_json(
                    reqwest::Method::POST,
                    gpaths::CACHE_PURGE.trim_start_matches('/'),
                    Some(&body),
                )
                .await
                .map_err(ApiError::from)?;
            let result: CachePurgeResult = serde_json::from_value(v)
                .map_err(|e| StepError::new(format!("purge result: {e}")))?;
            if !result.all {
                return Err(StepError::new("the guest did not confirm the full purge"));
            }
            cx.report("cache purged");
            Ok(())
        }
    }))
    .step(step("Re-verify the cache inventory", move |cx| {
        let ctx = c3.clone();
        async move {
            let purged_at = ctx.clock.now();
            run_post(
                &ctx,
                &[PostStep::RequireReverification, PostStep::FullReconcile],
            )
            .await?;
            let st = ctx.areas.proxy_ca_cache.cache.lock();
            let stale = st
                .objects
                .values()
                .filter(|o| o.is_verified_resident() && o.first_retrieved < purged_at)
                .count();
            if stale > 0 {
                return Err(StepError::new(format!(
                    "{stale} object(s) stored before the purge are still resident"
                )));
            }
            cx.report(format!(
                "inventory re-verified: {} verified resident object(s)",
                st.resident().0
            ));
            Ok(())
        }
    }))
    .by(Some(op.actor), op.origin);
    Ok(accepted(ctx.ops.submit(spec)?))
}

// ----------------------------------------------------------- capacity

fn storage_path(ctx: &AppState) -> ApiResult<String> {
    if let Some(r) = ctx.runtime_root() {
        return Ok(r.path().display().to_string());
    }
    applied_or_default(ctx)?
        .storage
        .runtime_root
        .map(|p| p.display().to_string())
        .ok_or_else(|| unavailable("the runtime root is not known yet"))
}

/// Free space already excludes blocks consumed by other commitments.
/// Credit each one only up to its own budget. Keep the temp budget free.
fn paid_commitments(ctx: &AppState, cfg: &DesiredConfig, budgets: StorageBudgets) -> Bytes {
    use crate::wiring::allocated;
    let Some(root) = ctx.runtime_root() else {
        return Bytes::ZERO;
    };
    let paths = DiskPaths::under_runtime_root(root.path());
    let used = |d| Bytes(allocated(&root.dir(d)));
    let evidence = [Subdir::Fallback, Subdir::Evidence, Subdir::HostCapture]
        .into_iter()
        .map(used)
        .fold(Bytes::ZERO, Bytes::saturating_add);
    Bytes(allocated(&paths.system))
        .min(cfg.resources.system_disk)
        .saturating_add(used(Subdir::Images).min(budgets.images))
        .saturating_add(used(Subdir::Telemetry).min(cfg.telemetry.ceiling))
        .saturating_add(used(Subdir::Backups).min(budgets.backups))
        .saturating_add(evidence.min(budgets.fallback_evidence))
}

/// Return logical size and blocks already paid for. This measurement
/// conveys no permission to attach or modify an existing disk.
fn existing_disk(ctx: &AppState) -> Result<Option<(Bytes, Bytes)>, String> {
    let Some(root) = ctx.runtime_root() else {
        return Ok(None);
    };
    let path = DiskPaths::under_runtime_root(root.path()).cache;
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot inspect {}: {e}", path.display())),
        Ok(meta) if !meta.is_file() || meta.nlink() != 1 => Err(format!(
            "{} is not a regular, single-link disk file",
            path.display()
        )),
        Ok(meta) => Ok(Some((
            Bytes(meta.len()),
            Bytes(meta.blocks().saturating_mul(512).min(meta.len())),
        ))),
    }
}

fn host_grant(ctx: &AppState, cfg: &DesiredConfig, allocated: Bytes) -> ApiResult<CapacityReport> {
    let path = storage_path(ctx)?;
    let (stats, budgets) = {
        let st = ctx.areas.proxy_ca_cache.cache.lock();
        (
            st.fs_stats
                .clone()
                .unwrap_or_else(|| ctx.ports.host.fs_stats.clone()),
            st.budgets,
        )
    };
    let fs = stats
        .stat(&path)
        .map_err(|e| unavailable(format!("cannot measure {path}: {e}")))?;
    let facts = HostStorageFacts {
        fs_total: fs.total,
        fs_free: fs.available,
        system_disk: cfg.resources.system_disk,
        images: budgets.images,
        backups_budget: budgets.backups,
        fallback_evidence_budget: budgets.fallback_evidence,
    };
    Ok(vop_cache::capacity::limit_to_host_space(
        vop_cache::capacity::plan(&cfg.cache, &cfg.telemetry, &facts),
        &cfg.cache,
        allocated,
        paid_commitments(ctx, cfg, budgets),
    ))
}

/// Check the proposed allocation immediately before disk creation or growth.
/// An idempotent boot or rollback need not find its existing bytes free again.
pub(crate) fn validate_cache_allocation(ctx: &AppState, cfg: &DesiredConfig) -> Result<(), String> {
    let want = cfg.resources.cache_disk;
    if want == Bytes::ZERO {
        return Ok(());
    }
    let approved = applied_or_default(ctx)
        .map_err(|e| e.0.message)?
        .resources
        .cache_disk;
    let allocated = match existing_disk(ctx)? {
        None => Bytes::ZERO,
        Some(_) if approved == Bytes::ZERO => return Err(
            "An unverified cache/cache.raw already exists. Inspect and preserve it before allocating a new disk.".into(),
        ),
        Some((size, _)) if want <= approved && want <= size => return Ok(()),
        Some((_, allocated)) => allocated,
    };
    let r = host_grant(ctx, cfg, allocated).map_err(|e| e.0.message)?;
    if want > r.cache_disk {
        return Err(format!(
            "requested cache disk {} exceeds the safe maximum {} (free {}, resume threshold {}, commitments {}). Lower the disk size or free space",
            want.human(),
            r.cache_disk.human(),
            r.host_fs_free.human(),
            r.resume_threshold.human(),
            r.committed.human()
        ));
    }
    Ok(())
}

/// Replace the current mount evidence and refresh the render grant on
/// changes, including loss of the guest and the first health after boot.
pub fn observe_guest_disks(ctx: &AppState, health: Option<&GuestHealth>) -> Option<Bytes> {
    let dedicated = health.and_then(|h| vop_cache::capacity::dedicated_filesystem(&h.disks));
    let changed = {
        let mut st = ctx.areas.proxy_ca_cache.cache.lock();
        if health.is_none() {
            st.admission_pushed = false;
        }
        std::mem::replace(&mut st.dedicated, dedicated) != dedicated
    };
    if changed && let Err(e) = capacity_now(ctx) {
        ctx.areas.config_security.set_cache_dir_mb(None);
        tracing::warn!(error = %e.0.message, "cannot refresh cache capacity after guest disk change");
    }
    dedicated
}

/// A stopped monitor stays stopped through the hysteresis band. A failed
/// delivery also prevents declaring cache admission healthy.
pub fn admission_blocked(ctx: &AppState) -> bool {
    let st = ctx.areas.proxy_ca_cache.cache.lock();
    st.admission_pending
        || !st.admission.allowed()
        || st
            .last_capacity
            .as_ref()
            .is_some_and(|r| !r.admission_allowed)
}

/// Computes the capacity report now (design 18.1).
pub fn capacity_now(ctx: &AppState) -> ApiResult<CapacityReport> {
    let applied = ctx.config_txn.applied()?;
    let first = applied.is_none();
    let cfg = applied.map(|(_, cfg, _)| cfg).unwrap_or_default();
    // First activation can mount a newly allocated disk before recording
    // the applied revision. Do not count its blocks against the grant twice.
    let allocated = if cfg.resources.cache_disk > Bytes::ZERO
        || ctx.areas.proxy_ca_cache.cache.lock().dedicated.is_some()
    {
        existing_disk(ctx)
            .map_err(unavailable)?
            .map_or(Bytes::ZERO, |(_, paid)| paid)
    } else {
        Bytes::ZERO
    };
    let granted = host_grant(ctx, &cfg, allocated)?;
    let host_mb = cache_dir_mb(&granted);
    let mut st = ctx.areas.proxy_ca_cache.cache.lock();
    let mut report = vop_cache::capacity::limit_to_guest_disk(
        granted,
        &cfg.cache,
        cfg.resources.cache_disk,
        cfg.resources.system_disk,
        st.dedicated,
    );
    report.admission_allowed = vop_domain::cache::admission_allowed(
        st.admission.allowed(),
        report.host_fs_free,
        report.reserve,
    );
    st.last_capacity = Some(report.clone());
    drop(st);
    // The render also limits the store to the disks of the configuration it
    // renders. The applied disks count as well, since a running guest gets
    // new ones only at its next restart; before the first activation there
    // are none, and the defaults would hide a configured cache disk.
    ctx.areas.config_security.set_cache_dir_mb(if first {
        host_mb
    } else {
        cache_dir_mb(&report)
    });
    Ok(report)
}

/// The Squid `cache_dir` size (MiB) granted by `report`; `None` when the
/// capacity leaves no room for a cache store.
pub fn cache_dir_mb(report: &CapacityReport) -> Option<u64> {
    Some(report.squid_cache_dir.get() / (1024 * 1024)).filter(|mb| *mb > 0)
}

/// Cache utilization in percent: verified resident bytes of the
/// `cache_dir` size; `None` without a capacity report or cache store.
pub fn utilization(ctx: &AppState) -> Option<f64> {
    let st = ctx.areas.proxy_ca_cache.cache.lock();
    let size = st.last_capacity.as_ref()?.squid_cache_dir.get();
    if size == 0 {
        return None;
    }
    let used = st.resident().1.get();
    Some((used as f64 / size as f64 * 100.0).clamp(0.0, 100.0))
}

/// `GET /cache/capacity`.
pub async fn capacity(State(ctx): State<AppState>) -> ApiResult<axum::Json<CapacityReport>> {
    Ok(axum::Json(capacity_now(&ctx)?))
}

/// The 60 s capacity check: observes free space against the reserve and
/// pushes the admission state to the guest on every transition (and once
/// after start).
pub async fn check_capacity(ctx: &AppState) -> Result<(), ApiError> {
    let report = capacity_now(ctx).map_err(|f| f.0)?;
    let now = ctx.clock.now();
    let (push, decision): (Option<CacheAdmission>, _) = {
        let mut st = ctx.areas.proxy_ca_cache.cache.lock();
        let d = st.admission.observe(report.host_fs_free, report.reserve);
        let push = if st.admission_pushed {
            d.transition_push(now)
        } else {
            Some(d.push_body(now))
        };
        if push.is_some() {
            st.admission_pushed = false;
            st.admission_pending = true;
        }
        (push, d)
    };
    if decision.allowed {
        ctx.state.clear_alarm("cache-admission-stopped");
    } else {
        ctx.state.raise_alarm(
            "cache-admission-stopped",
            AlarmSeverity::Warning,
            Component::Proxy,
            &format!(
                "host free space is below the reserve: new cache admissions stopped (free {} more to resume)",
                decision.reclaim_needed
            ),
        );
    }
    if let Some(body) = push {
        let v = serde_json::to_value(body).map_err(crate::error::internal)?;
        let response = ctx
            .ports
            .guest
            .call_json(
                reqwest::Method::POST,
                gpaths::CACHE_ADMISSION.trim_start_matches('/'),
                Some(&v),
            )
            .await?;
        let status: CacheAdmissionStatus =
            serde_json::from_value(response).map_err(crate::error::internal)?;
        if status.state != body.state {
            return Err(unavailable("guest did not confirm the requested cache admission state").0);
        }
        let mut st = ctx.areas.proxy_ca_cache.cache.lock();
        st.admission_pushed = true;
        st.admission_pending = false;
    }
    Ok(())
}

// --------------------------------------------------------- quarantine

async fn refresh_quarantine(ctx: &AppState) {
    let Ok(guest) = ctx.ports.guest.client() else {
        return;
    };
    match guest.quarantine().await {
        Ok(QuarantineList { items, used, quota }) => {
            let mut st = ctx.areas.proxy_ca_cache.cache.lock();
            st.quarantine = items.into_iter().map(|i| (i.id, i)).collect();
            st.q_used = used;
            st.q_quota = quota;
        }
        Err(e) => tracing::debug!(error = %e, "quarantine list not refreshed"),
    }
}

/// `GET /cache/quarantine`.
pub async fn quarantine(State(ctx): State<AppState>) -> ApiResult<axum::Json<QuarantineView>> {
    refresh_quarantine(&ctx).await;
    let st = ctx.areas.proxy_ca_cache.cache.lock();
    let mut items: Vec<QuarantineItem> = st.quarantine.values().cloned().collect();
    items.sort_by_key(|a| std::cmp::Reverse(a.stored_at));
    Ok(axum::Json(QuarantineView {
        items,
        used: st.q_used,
        quota: st.q_quota,
    }))
}

/// `POST /cache/quarantine/{id}/reinspect` (202): only for a quarantined
/// item whose size is within the verified AV limits (AV-005).
pub async fn reinspect(
    State(ctx): State<AppState>,
    op: Operator,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let id: QuarantineId = id
        .parse()
        .map_err(|_| ApiFailure::new(ApiErrorCode::BadRequest, "invalid quarantine id"))?;
    refresh_quarantine(&ctx).await;
    let item = ctx
        .areas
        .proxy_ca_cache
        .cache
        .lock()
        .quarantine
        .get(&id)
        .cloned()
        .ok_or_else(|| not_found(format!("quarantine item {id}")))?;
    let cfg = applied_or_default(&ctx)?;
    let verified = super::av::current_verification(&ctx, &cfg).map_err(ApiFailure)?;
    vop_malware::reinspect::reinspection_allowed(&item, verified.as_ref())
        .map_err(|e| invalid_state(e.to_string()))?;
    let c2 = ctx.clone();
    let spec = OpSpec::new(
        "cache.reinspect",
        vop_domain::operation::ResourceDomain::Independent,
    )
    .step(step("Reinspect the quarantined object", move |cx| {
        let ctx = c2.clone();
        let item = item.clone();
        async move {
            let guest = ctx.ports.guest.client().map_err(ApiError::from)?;
            {
                let mut st = ctx.areas.proxy_ca_cache.cache.lock();
                st.quarantine
                    .insert(item.id, vop_malware::reinspect::begin_reinspection(&item));
            }
            if let Err(e) = guest.quarantine_reinspect(&item.id).await {
                let mut st = ctx.areas.proxy_ca_cache.cache.lock();
                st.quarantine
                    .insert(item.id, vop_malware::reinspect::abort_reinspection(&item));
                return Err(super::guest_failure(&e).into());
            }
            cx.report(format!("reinspection of {} requested", item.sanitized_url));
            Ok(())
        }
    }))
    .by(Some(op.actor), op.origin);
    Ok(accepted(ctx.ops.submit(spec)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn preflight_respects_reserves_and_will_not_adopt_a_detached_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let app = crate::app::AppContext::fake(&dir.path().join("state")).expect("app");
        let ctx = &app.ctx;
        let root = vop_storage::RuntimeRoot::initialize_new_with(
            dir.path().join("runtime"),
            Arc::new(vop_storage::fsprobe::FakeFsProbe::ext4(
                dir.path(),
                u64::MAX / 4,
            )),
            vop_storage::RootPolicy::new(None, None, 0),
        )
        .expect("root");
        let paths = DiskPaths::under_runtime_root(root.path());
        ctx.areas.proxy_ca_cache.set_fs_stats(Arc::new(
            vop_host::storage::FakeFsStats::new().with(
                &root.path().display().to_string(),
                400_u64 << 30,
                230_u64 << 30,
            ),
        ));
        ctx.set_runtime_root(root);
        let mut cfg = crate::testkit::valid_config();
        let grant = capacity_now(ctx).expect("host grant").cache_disk;
        // 230 free - 42 to resume - 84 committed
        assert_eq!(grant, Bytes::from_gib(104));
        cfg.resources.cache_disk = grant.saturating_add(Bytes::from_gib(1));
        assert!(validate_cache_allocation(ctx, &cfg).is_err());
        cfg.resources.cache_disk = grant;
        validate_cache_allocation(ctx, &cfg).expect("fits");
        cfg.cache.ceiling = Some(Bytes::from_gib(90));
        assert!(validate_cache_allocation(ctx, &cfg).is_err());
        cfg.cache.ceiling = None;
        std::fs::write(&paths.cache, b"preserve").expect("unowned file");
        assert!(validate_cache_allocation(ctx, &cfg).is_err());
        assert_eq!(std::fs::read(&paths.cache).expect("preserved"), b"preserve");
        let (size, allocated) = existing_disk(ctx).expect("measure").expect("disk");
        assert_eq!(size, Bytes(8));
        assert!(allocated <= size);
        std::fs::hard_link(&paths.cache, paths.cache.with_extension("other")).expect("link");
        assert!(existing_disk(ctx).is_err());
    }

    #[test]
    fn state_helpers() {
        let mut st = CacheState::default();
        assert!(st.uncertain());
        assert_eq!(st.resident(), (0, Bytes::ZERO));
        assert!(st.last_capacity().is_none());
        st.require_reverification();
        assert!(st.reverify);
    }
}
