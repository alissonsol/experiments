//! Requirements: UPD-001, UPD-002, UPD-003, UPD-004, PRE-002, PRE-004, CFG-002, DAT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 424297e0-6fb8-4329-a944-99da7e4af089
//!
//! Update discovery and the approval-required apply flow (design 22).
//!
//! * Discovery runs at controller start and then every 23-24 h (the
//!   jittered `vop_maintenance` schedule, RNG injectable), and on demand
//!   (`POST /updates/check`). Sources: Ubuntu (apt, release-pinned),
//!   OPNsense firmware, rules/signatures/guest bundle/release, advisories.
//!   A failed source becomes `check_failed` with its last success time and
//!   never stops operation (UPD-001).
//! * `POST /updates/apply` validates the selection against the current
//!   offer (unknown, automatic or incompatible items are refused and the
//!   current combination is kept, UPD-003; disruptive items need the typed
//!   confirmation), records the operator approval and runs the plan:
//!   compatibility re-check, pre-update backup, guest `config.xml` backup
//!   and system-disk snapshot (an unavailable `config.xml` export stops
//!   the update unless the operator passed `?snapshot_only=true`), Ubuntu
//!   packages (release guard re-run,
//!   verified afterwards), guest firmware, guest bundle, release, snapshot
//!   commit. A failure undoes the snapshot (revert) so the previous guest
//!   state returns, unless the commit into the base image had already
//!   started (intervention required, see [`guest_snapshot`]); host
//!   packages cannot be rolled back and are reported (UPD-004).

use super::backend::{AdvisoryCheck, ComponentReport};
use super::{fn_step, step_err, step_fn};
use crate::api::extract::{Json, Operator, Query};
use crate::app::{AppContext, AppState};
use crate::approvals::ApprovalSubject;
use crate::error::{ApiFailure, ApiResult};
use crate::ops::{OpSpec, Origin, StepError};
use axum::extract::State;
use axum::response::Response;
use guest_snapshot::{SlotState, SnapshotSlot};
use std::sync::Arc;
use std::time::Duration;
use vop_contracts::api::{ApplyUpdates, ApplyUpdatesQuery, UpdatesReport, UpdatesView};
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_domain::UtcTimestamp;
use vop_domain::alarm::AlarmSeverity;
use vop_domain::approval::ApprovalKind;
use vop_domain::capability::{CapStatus, Capability, CapabilityId};
use vop_domain::ids::{Actor, OperationId};
use vop_domain::operation::ResourceDomain;
use vop_domain::security::Component;
use vop_domain::validation::{IssueSeverity, ValidationIssue};
use vop_domain::versions::VersionInventoryEntry;
use vop_maintenance::advisories::{ComponentEvidence, live_alerts};
use vop_maintenance::snapshot;
use vop_maintenance::updates::apt::{
    check_simulation_release, parse_apt_list_upgradable, parse_apt_simulation,
};
use vop_maintenance::updates::discovery::{
    SourceOutcome, apt_list_command, apt_simulate_command, assemble_report, discover_ubuntu,
};
use vop_maintenance::updates::{
    ApplyError, ApplyPlan, UpdateKind, classify_ubuntu_package, component_item, firmware_items,
    validate_apply, verify_ubuntu_applied,
};
use vop_maintenance::versions::{CompatPolicy, Observation, inventory_entry};

/// Longest sleep of the schedule loop (re-reads the schedule after it).
pub const SCHEDULE_POLL_MS: i64 = 60_000;
/// Alarm code prefix of critical advisories (PRE-004).
pub const ADVISORY_ALARM_PREFIX: &str = "advisory_critical:";

/// Component and item names of the non-package kinds.
pub fn kind_names(kind: UpdateKind) -> (&'static str, &'static str) {
    match kind {
        UpdateKind::IdsRules => ("ids-rules", "ids:rules"),
        UpdateKind::AvSignatures => ("clamav-signatures", "av:signatures"),
        UpdateKind::GuestBundle => ("guest_bundle", "guest:bundle"),
        UpdateKind::VopnsenseRelease => ("vopnsense", "vopnsense:release"),
        UpdateKind::UbuntuPackage => ("ubuntu", "apt"),
        UpdateKind::OpnsenseFirmware | UpdateKind::OpnsenseMajorUpgrade => {
            ("opnsense", "opnsense-firmware")
        }
    }
}

/// Registers the (non-mandatory) `updates` capability.
pub fn register_capability(ctx: &AppContext) {
    if ctx.state.capability(CapabilityId::Updates).is_none() {
        ctx.state
            .register_capability(Capability::unknown(CapabilityId::Updates, true, false));
    }
}

/// Outcome of one discovery run.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CheckSummary {
    /// Sources that answered.
    pub succeeded: Vec<String>,
    /// Sources that failed, with the reason.
    pub failed: Vec<String>,
}

fn include_phased(ctx: &AppContext) -> bool {
    matches!(ctx.config_txn.applied(), Ok(Some((_, cfg, _))) if cfg.updates.phased)
}

/// Runs every discovery source once, records the report, the inventory,
/// the advisories and the schedule, and updates alarms and capability.
pub async fn run_check(ctx: &AppContext) -> CheckSummary {
    let m = &ctx.areas.maintenance;
    let backend = m.backend();
    let now = ctx.clock.now();
    let (matrix, running) = backend.qualification(ctx);
    let mut summary = CheckSummary::default();
    let mut outcomes = Vec::new();
    let mut observed: Vec<VersionInventoryEntry> = Vec::new();
    let mut offer = None;
    let mut fail = |outcomes: &mut Vec<SourceOutcome>, component: &str, source: &str, e: String| {
        summary.failed.push(format!("{component}: {e}"));
        outcomes.push(SourceOutcome::Failed {
            component: component.to_owned(),
            source: source.to_owned(),
            error: e,
        });
    };

    let runner = backend.runner();
    match backend.ubuntu_release() {
        Ok(rel) => match discover_ubuntu(&*runner, &rel, include_phased(ctx), now).await {
            Ok(d) => {
                offer = Some(d.offer());
                outcomes.push(SourceOutcome::Ok { items: d.items });
            }
            Err(e) => fail(&mut outcomes, "ubuntu", "apt", e.to_string()),
        },
        Err(e) => fail(&mut outcomes, "ubuntu", "apt", e),
    }

    match backend.firmware_status(ctx).await {
        Ok(st) => {
            // Series records cover every patch level of their series
            // (`compat::opnsense_version_matches`); the running record
            // follows the installed version the firmware reports.
            let installed = super::sources::installed_pairs(&m.persisted(ctx).inventory);
            let (matrix, running) =
                super::sources::resolve_for_firmware(&matrix, running.as_ref(), &installed, &st);
            let items = firmware_items(&st, &matrix, running.as_ref(), now);
            if items.is_empty() {
                let obs = Observation {
                    component: "opnsense".to_owned(),
                    installed: st.product_version.clone(),
                    available: None,
                    source: "opnsense-firmware".to_owned(),
                    policy: CompatPolicy::Matrix,
                    matrix_component: None,
                };
                observed.push(inventory_entry(&obs, &matrix, running.as_ref(), now));
            }
            outcomes.push(SourceOutcome::Ok { items });
        }
        Err(e) => fail(&mut outcomes, "opnsense", "opnsense-firmware", e),
    }

    for ComponentReport { kind, result } in backend.components(ctx).await {
        let (component, source) = kind_names(kind);
        match result {
            Ok(v) => {
                let Some(item) = component_item(kind, v.installed, v.available, v.compatible, now)
                else {
                    continue;
                };
                let offered = item
                    .entry
                    .available
                    .as_ref()
                    .is_some_and(|a| Some(a) != item.entry.installed.as_ref());
                if offered {
                    outcomes.push(SourceOutcome::Ok { items: vec![item] });
                } else {
                    observed.push(item.entry);
                }
            }
            Err(e) => fail(&mut outcomes, component, source, e),
        }
    }

    let previous = m.persisted(ctx).inventory;
    let (report, mut inventory) = assemble_report(&outcomes, &previous, now);
    if !observed.iter().any(|e| e.component == "vopnsense") {
        observed.push(VersionInventoryEntry {
            component: "vopnsense".to_owned(),
            installed: Some(env!("CARGO_PKG_VERSION").to_owned()),
            available: None,
            compatible: Some(true),
            qualified: false,
            checked_at: now,
            source: "controller".to_owned(),
            status: vop_domain::versions::CheckStatus::Ok,
        });
    }
    for e in observed {
        if !inventory.iter().any(|i| i.component == e.component) {
            inventory.push(e);
        }
    }
    inventory.sort_by(|a, b| a.component.cmp(&b.component));
    let rules_changed = ids_rules_changed(&previous, &inventory);
    for o in &outcomes {
        if let SourceOutcome::Ok { items } = o {
            summary
                .succeeded
                .extend(items.iter().map(|i| i.entry.component.clone()));
        }
    }

    let components: Vec<(String, String)> = inventory
        .iter()
        .filter_map(|e| e.installed.clone().map(|v| (e.component.clone(), v)))
        .collect();
    let checks = backend.advisories(ctx, &components).await;
    record_advisories(ctx, &checks, now, &mut summary);

    let ok = summary.failed.is_empty();
    m.with_state(ctx, |s| {
        s.data.report = Some(report);
        if let Some(o) = offer {
            s.data.offer = o;
        }
        s.data.inventory = inventory;
    });
    m.with_rng(|rng| {
        m.with_state(ctx, |s| {
            if ok {
                s.schedule.record_success(now, rng);
                s.data.last_success = Some(now);
            } else {
                s.schedule.record_failure(now, rng);
            }
        });
    });
    if let Err(e) = m.save(ctx) {
        tracing::warn!(error = %e, "maintenance state not saved");
    }
    mirror_to_db(ctx);
    update_capability(ctx, &summary, now);
    if rules_changed {
        // An IDS rule update happened (UPD-002, automatic): rebuild the
        // rule inventory and push the policy (new rules alert only).
        match crate::areas::config_security::sync_ids_rules(ctx).await {
            Ok(Some(r)) => {
                tracing::info!(version = %r.version, "IDS rule inventory updated after a rule update")
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(error = %e.message, "IDS rule inventory not refreshed after a rule update")
            }
        }
    }
    summary
}

/// True when the installed IDS ruleset version changed between two
/// inventories (a rule update happened since the last check).
pub fn ids_rules_changed(
    previous: &[VersionInventoryEntry],
    current: &[VersionInventoryEntry],
) -> bool {
    let (component, _) = kind_names(UpdateKind::IdsRules);
    let installed = |inv: &[VersionInventoryEntry]| {
        inv.iter()
            .find(|e| e.component == component)
            .and_then(|e| e.installed.clone())
    };
    match (installed(previous), installed(current)) {
        (old, Some(new)) => old.as_deref() != Some(new.as_str()),
        (_, None) => false,
    }
}

fn record_advisories(
    ctx: &AppContext,
    checks: &[AdvisoryCheck],
    now: UtcTimestamp,
    summary: &mut CheckSummary,
) {
    let m = &ctx.areas.maintenance;
    let (alerts, previous_codes) = m.with_state(ctx, |s| {
        let d = &mut s.data;
        for c in checks {
            match &c.outcome {
                Ok(list) => {
                    d.advisories.retain(|a| a.source != c.source);
                    d.advisories.extend(list.iter().cloned());
                    d.advisories_fetched_at = Some(now);
                    for (component, version) in &c.components {
                        let ev = match d.evidence.iter_mut().find(|e| e.component == *component) {
                            Some(ev) => ev,
                            None => {
                                d.evidence.push(ComponentEvidence {
                                    component: component.clone(),
                                    version: version.clone(),
                                    checked: Vec::new(),
                                });
                                let last = d.evidence.len() - 1;
                                &mut d.evidence[last]
                            }
                        };
                        if ev.version != *version {
                            ev.version.clone_from(version);
                            ev.checked.clear();
                        }
                        ev.checked.retain(|(s, _)| *s != c.source);
                        ev.checked.push((c.source, now));
                    }
                    summary.succeeded.push(format!("advisories:{:?}", c.source));
                }
                Err(e) => summary
                    .failed
                    .push(format!("advisories {:?}: {e}", c.source)),
            }
        }
        d.advisories.sort_by(|a, b| a.id.cmp(&b.id));
        (live_alerts(&d.advisories), d.alert_codes.clone())
    });
    let mut codes = Vec::new();
    for a in &alerts {
        let code = format!("{ADVISORY_ALARM_PREFIX}{}", a.advisory_id);
        ctx.state.raise_alarm(
            &code,
            AlarmSeverity::Critical,
            Component::Maintenance,
            &format!(
                "unresolved critical advisory {} for {} (remediation: {:?}); the qualified badge is removed",
                a.advisory_id, a.component, a.remediation
            ),
        );
        codes.push(code);
    }
    for old in previous_codes.iter().filter(|c| !codes.contains(c)) {
        ctx.state.clear_alarm(old);
    }
    m.with_state(ctx, |s| s.data.alert_codes = codes);
}

/// Mirrors the inventory and advisories into the database tables.
fn mirror_to_db(ctx: &AppContext) {
    let data = ctx.areas.maintenance.persisted(ctx);
    let r = ctx.db.with(|d| -> rusqlite::Result<()> {
        let tx = d.conn_mut().transaction()?;
        tx.execute("DELETE FROM version_inventory", [])?;
        for e in &data.inventory {
            tx.execute(
                "INSERT INTO version_inventory (component, installed, available, compatible, qualified, checked_at, source)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![
                    e.component,
                    e.installed,
                    e.available,
                    e.compatible,
                    e.qualified,
                    e.checked_at.as_millis(),
                    e.source
                ],
            )?;
        }
        tx.execute("DELETE FROM advisory", [])?;
        for a in &data.advisories {
            tx.execute(
                "INSERT OR REPLACE INTO advisory (id, source, component, severity, cvss, applicable, affected_versions, remediation, assessed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                rusqlite::params![
                    a.id,
                    enum_text(&a.source),
                    a.component,
                    enum_text(&a.severity),
                    a.cvss.map(f64::from),
                    enum_text(&a.applicable),
                    a.affected_versions,
                    enum_text(&a.remediation),
                    a.assessed_at.map(UtcTimestamp::as_millis)
                ],
            )?;
        }
        tx.commit()
    });
    if let Err(e) = r {
        tracing::warn!(error = %e, "version inventory not mirrored to the database");
    }
}

/// The JSON string form of an enum value (`"osv"`).
fn enum_text<T: serde::Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => s,
        Ok(v) => v.to_string(),
        Err(_) => String::new(),
    }
}

fn update_capability(ctx: &AppContext, summary: &CheckSummary, now: UtcTimestamp) {
    register_capability(ctx);
    ctx.state.update_capability(CapabilityId::Updates, |c| {
        if summary.failed.is_empty() {
            c.status = CapStatus::Verified;
            c.detail = "all update and advisory sources checked".to_owned();
            c.last_verified = Some(now);
        } else {
            c.status = CapStatus::Degraded;
            c.detail = format!("check failed: {}", summary.failed.join("; "));
        }
    });
}

/// Submits a discovery operation.
pub fn submit_check(
    ctx: &AppState,
    actor: Option<Actor>,
    origin: Origin,
) -> Result<OperationId, ApiError> {
    let c = ctx.clone();
    let step = fn_step("Check for updates and advisories", move |cx| {
        let c = c.clone();
        async move {
            let s = run_check(&c).await;
            if s.succeeded.is_empty() && !s.failed.is_empty() {
                return Err(StepError::new(format!(
                    "no update source could be checked: {}",
                    s.failed.join("; ")
                )));
            }
            cx.report(format!(
                "{} source(s) checked, {} failed",
                s.succeeded.len(),
                s.failed.len()
            ));
            Ok(())
        }
    });
    ctx.ops.submit(
        OpSpec::new("updates.check", ResourceDomain::Updates)
            .step(step)
            .by(actor, origin),
    )
}

/// Background schedule: a check at start, then whenever due.
pub async fn schedule_loop(ctx: AppState) {
    loop {
        if ctx.shutdown.is_cancelled() {
            return;
        }
        let now = ctx.clock.now();
        let wait = ctx
            .areas
            .maintenance
            .with_state(&ctx, |s| s.schedule.wait_ms(now));
        if wait > 0 {
            let ms = u64::try_from(wait.min(SCHEDULE_POLL_MS)).unwrap_or(0);
            tokio::select! {
                () = tokio::time::sleep(Duration::from_millis(ms)) => continue,
                () = ctx.shutdown.cancelled() => return,
            }
        }
        match submit_check(&ctx, None, Origin::System) {
            Ok(id) => {
                tokio::select! {
                    _ = ctx.ops.wait(id) => {},
                    () = ctx.shutdown.cancelled() => return,
                }
            }
            Err(e) => tracing::warn!(error = %e, "scheduled update check not started"),
        }
        // A check that never ran must not be retried in a tight loop.
        let now = ctx.clock.now();
        let m = &ctx.areas.maintenance;
        if m.with_state(&ctx, |s| s.schedule.is_due(now)) {
            m.with_rng(|rng| m.with_state(&ctx, |s| s.schedule.record_failure(now, rng)));
        }
    }
}

/// Item ids of `report` that are virtualization packages.
pub fn virtualization_items(report: &UpdatesReport) -> Vec<String> {
    report
        .items
        .iter()
        .filter_map(|i| {
            let name = i.id.strip_prefix("ubuntu:")?;
            classify_ubuntu_package(name)
                .virtualization
                .then(|| i.id.clone())
        })
        .collect()
}

/// `GET /updates`.
pub async fn get_updates(State(ctx): State<AppState>) -> ApiResult<axum::Json<UpdatesView>> {
    let report = ctx
        .areas
        .maintenance
        .persisted(&ctx)
        .report
        .unwrap_or(UpdatesReport {
            checked_at: None,
            items: Vec::new(),
        });
    let virtualization = virtualization_items(&report);
    Ok(axum::Json(UpdatesView::new(report, virtualization)))
}

/// `POST /updates/check`.
pub async fn post_check(State(ctx): State<AppState>, op: Operator) -> ApiResult<Response> {
    let id = submit_check(&ctx, Some(op.actor), op.origin)?;
    Ok(crate::api::accepted(id))
}

fn apply_error(e: &ApplyError) -> ApiFailure {
    let issue = |path: &str| {
        ApiFailure(ApiError::validation(vec![ValidationIssue {
            path: path.to_owned(),
            severity: IssueSeverity::Error,
            message: e.to_string(),
            req: "UPD-002".to_owned(),
        }]))
    };
    match e {
        ApplyError::Incompatible(_) => ApiFailure::new(ApiErrorCode::Conflict, e.to_string()),
        ApplyError::ConfirmationRequired => issue("confirmation"),
        ApplyError::Empty | ApplyError::UnknownItem(_) | ApplyError::Automatic(_) => issue("items"),
    }
}

/// `POST /updates/apply`: validates the selection, records the operator
/// approval and starts the apply operation.
pub async fn post_apply(
    State(ctx): State<AppState>,
    op: Operator,
    Query(q): Query<ApplyUpdatesQuery>,
    Json(req): Json<ApplyUpdates>,
) -> ApiResult<Response> {
    let data = ctx.areas.maintenance.persisted(&ctx);
    let Some(report) = data.report else {
        return Err(ApiFailure::new(
            ApiErrorCode::InvalidState,
            "no update information yet; run an update check first",
        ));
    };
    let plan = validate_apply(&req, &report.items, &data.offer).map_err(|e| apply_error(&e))?;
    let summary = format!(
        "apply updates: {}{}",
        plan.items.join(", "),
        if plan.disruptive {
            format!(
                " (disruptive, up to {} s interruption)",
                plan.expected_interruption_secs
            )
        } else {
            String::new()
        }
    );
    let subject = ApprovalSubject::Other {
        kind: ApprovalKind::Update,
        value: serde_json::json!({
            "plan": serde_json::to_value(&plan).map_err(crate::error::internal)?,
            "snapshot_only": q.snapshot_only,
        }),
    };
    ctx.approvals
        .authorize_action(&op.actor, ApprovalKind::Update, &subject, &summary)?;
    let id = ctx.ops.submit(
        OpSpec::new("updates.apply", ResourceDomain::Updates)
            .steps(apply_steps(&ctx, &plan, &op.actor, q.snapshot_only))
            .by(Some(op.actor), op.origin)
            .not_cancellable()
            .on_finish({
                let weak = Arc::downgrade(&ctx);
                move |_| {
                    if let Some(c) = weak.upgrade() {
                        let now = c.clock.now();
                        c.areas
                            .maintenance
                            .with_state(&c, |s| s.schedule.request_now(now));
                    }
                }
            }),
    )?;
    Ok(crate::api::accepted(id))
}

/// The steps of an apply plan, in execution order.
pub fn apply_steps(
    ctx: &AppState,
    plan: &ApplyPlan,
    actor: &Actor,
    snapshot_only: bool,
) -> Vec<Box<dyn crate::ops::OpStep>> {
    let mut steps: Vec<Box<dyn crate::ops::OpStep>> = Vec::new();
    let noop = step_fn(|_| async { Ok(()) });
    {
        let (c, p) = (ctx.clone(), plan.clone());
        steps.push(Box::new(
            fn_step("Compatibility check", move |_| {
                let (c, p) = (c.clone(), p.clone());
                async move { recheck_compatibility(&c, &p) }
            })
            .with_undo(noop.clone()),
        ));
    }
    if plan.backup_first {
        let c = ctx.clone();
        steps.push(Box::new(
            fn_step("Automatic pre-update backup", move |cx| {
                let c = c.clone();
                async move {
                    let (path, _) = super::backups::create_now(
                        &c,
                        vop_maintenance::backup::BackupKind::PreUpdate,
                        Some("before applying updates".to_owned()),
                        None,
                        Vec::new(),
                    )
                    .await
                    .map_err(StepError::new)?;
                    cx.report(format!("backup {}", path.display()));
                    Ok(())
                }
            })
            .with_undo(noop.clone()),
        ));
    }
    let slot = guest_snapshot::new_slot();
    if plan.guest_snapshot_first {
        steps.push(Box::new(snapshot_step(ctx, slot.clone(), snapshot_only)));
    }
    if !plan.ubuntu_packages.is_empty() {
        let (c, p, a) = (ctx.clone(), plan.clone(), actor.clone());
        steps.push(Box::new(fn_step("Ubuntu packages", move |cx| {
            let (c, p, a) = (c.clone(), p.clone(), a.clone());
            async move { apply_ubuntu(&c, &p, &a, &cx).await }
        })));
    }
    if plan.opnsense_firmware || plan.opnsense_major.is_some() {
        let (c, major) = (ctx.clone(), plan.opnsense_major.clone());
        steps.push(Box::new(fn_step("Guest firmware update", move |cx| {
            let (c, major) = (c.clone(), major.clone());
            async move {
                let v = c
                    .areas
                    .maintenance
                    .backend()
                    .firmware_update(&c, major)
                    .await
                    .map_err(|e| StepError::new(format!("guest firmware update failed: {e}")))?;
                cx.report(format!("guest firmware now {v}"));
                Ok(())
            }
        })));
    }
    if plan.guest_bundle {
        let c = ctx.clone();
        steps.push(Box::new(fn_step("Guest bundle", move |_| {
            let c = c.clone();
            async move {
                c.areas
                    .maintenance
                    .backend()
                    .install_guest_bundle(&c)
                    .await
                    .map_err(|e| StepError::new(format!("guest bundle installation failed: {e}")))
            }
        })));
    }
    if plan.vopnsense_release {
        let (c, a) = (ctx.clone(), actor.clone());
        steps.push(Box::new(fn_step("vOPNsense release", move |_| {
            let (c, a) = (c.clone(), a.clone());
            async move { install_release(&c, &a).await }
        })));
    }
    if plan.guest_snapshot_first {
        let (c, s) = (ctx.clone(), slot);
        steps.push(Box::new(fn_step("Commit the VM snapshot", move |cx| {
            let (c, s) = (c.clone(), s.clone());
            async move {
                let runner = c.areas.maintenance.backend().runner();
                for note in guest_snapshot::commit(&c, &s, &*runner).await? {
                    cx.report(note);
                }
                Ok(())
            }
        })));
    }
    steps
}

/// UPD-003: every planned item must still be offered and compatible.
fn recheck_compatibility(ctx: &AppContext, plan: &ApplyPlan) -> Result<(), StepError> {
    let data = ctx.areas.maintenance.persisted(ctx);
    let items = data.report.map(|r| r.items).unwrap_or_default();
    for id in &plan.items {
        match items.iter().find(|i| i.id == *id) {
            None => {
                return Err(StepError::new(format!(
                    "{id} is no longer offered; nothing was changed"
                )));
            }
            Some(i) if i.entry.compatible == Some(false) => {
                return Err(StepError::new(format!(
                    "{id} is incompatible; the current combination is kept"
                )));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// Operator text for a failed snapshot creation. The create list saves the
/// domain XML into the VM directory first; when that write is refused, the
/// VM directory is not writable by the controller user (it must be
/// vopnsense:vopnsense 0750, which the installer restores) and nothing was
/// changed yet.
fn snapshot_create_error(
    vm_dir: &std::path::Path,
    rep: &snapshot::ExecReport,
    e: &vop_maintenance::MaintenanceError,
) -> String {
    use vop_maintenance::MaintenanceError as M;
    let denied = |s: &std::io::Error| s.kind() == std::io::ErrorKind::PermissionDenied;
    let refused = match e {
        M::Io { source, .. } | M::Storage(vop_storage::StorageError::Io { source, .. }) => {
            denied(source)
        }
        _ => false,
    };
    if rep.completed.is_empty() && refused {
        format!(
            "{e}: the controller user cannot write {}; run scripts/host/install-service.sh \
             again (it restores vopnsense:vopnsense 0750 on the VM directory); nothing was changed",
            vm_dir.display()
        )
    } else {
        e.to_string()
    }
}

fn snapshot_step(ctx: &AppState, slot: SnapshotSlot, snapshot_only: bool) -> crate::ops::FnStep {
    let (c, s) = (ctx.clone(), slot.clone());
    let (cu, su) = (ctx.clone(), slot);
    fn_step("Guest config.xml backup and VM snapshot", move |cx| {
        let (c, s) = (c.clone(), s.clone());
        async move {
            let backend = c.areas.maintenance.backend();
            let target = backend.snapshot_target(&c).ok_or_else(|| {
                StepError::new("the VM system disk is unknown; no snapshot can be taken")
            })?;
            let failure = match backend.guest_config_xml(&c).await {
                Ok(Some(xml)) => {
                    if let Some(parent) = target.guest_config_backup.parent() {
                        std::fs::create_dir_all(parent).map_err(step_err)?;
                    }
                    vop_storage::atomic::atomic_write_mode(
                        &target.guest_config_backup,
                        &xml,
                        0o600,
                    )
                    .map_err(step_err)?;
                    None
                }
                Ok(None) => Some("no guest config.xml export is available".to_owned()),
                Err(e) => Some(format!("the guest config.xml export failed: {e}")),
            };
            if let Some(why) = failure {
                if !snapshot_only {
                    return Err(StepError::new(format!(
                        "{why}; nothing was changed. Apply again with snapshot_only=true to rely \
                         on the system-disk snapshot alone"
                    )));
                }
                cx.report(format!(
                    "{why}; relying on the system-disk snapshot as approved"
                ));
            }
            let plan =
                snapshot::plan_firmware_snapshot(&target, c.clock.now()).map_err(step_err)?;
            snapshot::execute(&*backend.runner(), &plan.create)
                .await
                .map_err(|f| StepError::new(snapshot_create_error(&target.vm_dir, &f.0, &f.1)))?;
            cx.report(format!("snapshot {} created", plan.name));
            *s.lock() = SlotState::Taken(plan);
            Ok(())
        }
    })
    .with_undo(step_fn(move |cx| {
        let (c, s) = (cu.clone(), su.clone());
        async move {
            let runner = c.areas.maintenance.backend().runner();
            for note in guest_snapshot::revert(&c, &s, &*runner).await? {
                cx.report(note);
            }
            Ok(())
        }
    }))
}

async fn apply_ubuntu(
    ctx: &AppContext,
    plan: &ApplyPlan,
    actor: &Actor,
    cx: &crate::ops::StepCx,
) -> Result<(), StepError> {
    let backend = ctx.areas.maintenance.backend();
    let runner = backend.runner();
    let release = backend.ubuntu_release().map_err(StepError::new)?;
    let out = runner
        .run(&apt_simulate_command(plan.ubuntu_include_phased))
        .await
        .map_err(step_err)?;
    if !out.success() {
        return Err(StepError::new("apt-get -s upgrade failed"));
    }
    let sim = parse_apt_simulation(&out.stdout).map_err(step_err)?;
    check_simulation_release(&release, &sim).map_err(step_err)?;
    for op in plan.host_ops() {
        crate::privileged_client::run_approved(
            ctx.ports.privileged.as_ref(),
            &ctx.approvals,
            actor,
            ApprovalKind::Update,
            op,
            "apply approved Ubuntu package updates",
        )
        .await
        .map_err(|e| StepError::new(e.message))?;
    }
    let out = runner.run(&apt_list_command()).await.map_err(step_err)?;
    let after = parse_apt_list_upgradable(&out.stdout).map_err(step_err)?;
    let offered = ctx
        .areas
        .maintenance
        .persisted(ctx)
        .report
        .map(|r| r.items)
        .unwrap_or_default();
    let check = verify_ubuntu_applied(plan, &offered, &after);
    if !check.complete() {
        return Err(StepError::new(format!(
            "packages not applied: {} (apt cannot roll back; applied: {})",
            check.not_applied.join(", "),
            if check.applied.is_empty() {
                "none".to_owned()
            } else {
                check.applied.join(", ")
            }
        )));
    }
    cx.report(format!("{} package(s) applied", check.applied.len()));
    Ok(())
}

async fn install_release(ctx: &AppContext, actor: &Actor) -> Result<(), StepError> {
    let data = ctx.areas.maintenance.persisted(ctx);
    let release_id = data
        .report
        .and_then(|r| r.items.into_iter().find(|i| i.id == "vopnsense:release"))
        .and_then(|i| i.entry.available)
        .ok_or_else(|| StepError::new("no vOPNsense release is offered"))?;
    crate::privileged_client::run_approved(
        ctx.ports.privileged.as_ref(),
        &ctx.approvals,
        actor,
        ApprovalKind::Update,
        vop_contracts::privileged::PrivOp::InstallRelease { release_id },
        "install the approved vOPNsense release",
    )
    .await
    .map(|_| ())
    .map_err(|e| StepError::new(e.message))
}

mod guest_snapshot;

#[cfg(test)]
mod tests;
