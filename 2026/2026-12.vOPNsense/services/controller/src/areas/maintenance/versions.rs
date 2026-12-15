//! Requirements: UPD-001, UPD-003, PRE-004, REQ-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 426b4751-8df7-46e1-8900-a1f74fb8df76
//!
//! Version inventory, advisories and the qualification badge (design 11.3,
//! 22). The badge is `vop_maintenance::versions::running_qualification`:
//! the matrix status of the running combination, capped at
//! `functionally_verified` whenever the advisory gate does not pass
//! (unresolved critical, unassessed or stale evidence, or a deployed
//! matrix component never checked against an advisory source).

use crate::app::{AppContext, AppState};
use crate::error::ApiResult;
use axum::extract::State;
use vop_contracts::api::{AdvisoryList, VersionsReport};
use vop_domain::UtcTimestamp;
use vop_domain::versions::QualificationRecord;
use vop_maintenance::advisories::{
    ComponentEvidence, DEFAULT_MAX_EVIDENCE_AGE_MS, GateResult, qualification_gate,
};
use vop_maintenance::versions::running_qualification;

/// The advisory gate for the running combination at `now`. Evidence is
/// looked up under `sources::running_evidence` of the saved inventory, the
/// derivation the update check recorded it under: the record's versions,
/// and for OPNsense the installed patch level in package spelling when the
/// record covers it (a `26.7` record running `26.7.11p1` needs evidence
/// for `26.7.11_1`).
pub fn gate(ctx: &AppContext, now: UtcTimestamp) -> (Option<QualificationRecord>, GateResult) {
    let (_, running) = ctx.areas.maintenance.backend().qualification(ctx);
    let data = ctx.areas.maintenance.persisted(ctx);
    let installed = super::sources::installed_pairs(&data.inventory);
    let components: Vec<ComponentEvidence> =
        super::sources::running_evidence(running.as_ref(), &installed)
            .into_iter()
            .map(|(name, version)| {
                let checked = data
                    .evidence
                    .iter()
                    .find(|e| e.component == name && e.version == version)
                    .map(|e| e.checked.clone())
                    .unwrap_or_default();
                ComponentEvidence {
                    component: name,
                    version,
                    checked,
                }
            })
            .collect();
    let g = qualification_gate(
        &components,
        &data.advisories,
        now,
        DEFAULT_MAX_EVIDENCE_AGE_MS,
    );
    (running, g)
}

/// The version report with the effective qualification badge.
pub fn report(ctx: &AppContext) -> VersionsReport {
    let now = ctx.clock.now();
    let (running, g) = gate(ctx, now);
    let qualification = running.map(|mut r| {
        r.status = running_qualification(Some(&r), &g);
        r
    });
    VersionsReport {
        inventory: ctx.areas.maintenance.persisted(ctx).inventory,
        qualification,
    }
}

/// `GET /versions`.
pub async fn get_versions(State(ctx): State<AppState>) -> ApiResult<axum::Json<VersionsReport>> {
    Ok(axum::Json(report(&ctx)))
}

/// `GET /advisories`.
pub async fn get_advisories(State(ctx): State<AppState>) -> ApiResult<axum::Json<AdvisoryList>> {
    let data = ctx.areas.maintenance.persisted(&ctx);
    Ok(axum::Json(AdvisoryList {
        advisories: data.advisories,
        fetched_at: data.advisories_fetched_at,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::AppContext;
    use crate::areas::maintenance::backend::FakeBackend;
    use crate::areas::maintenance::testing::{APT_LIST, APT_SIM, firmware, record};
    use vop_domain::versions::QualificationStatus;
    use vop_maintenance::advisories::BlockingReason;

    /// A `26.7` series record running the guest's `26.7.11p1`: the check
    /// records the OPNsense evidence under the installed patch level in
    /// package spelling, and the gate looks it up under the same version.
    #[tokio::test]
    async fn gate_reads_evidence_under_the_installed_patch_level() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = &app.ctx;
        let backend = FakeBackend::healthy(dir.path());
        let series = record("26.7", QualificationStatus::Qualified);
        {
            let mut s = backend.script.lock();
            s.matrix = vec![series.clone()];
            s.running = Some(series.clone());
            s.firmware.clear();
            s.firmware.push_back(Ok(firmware("26.7.11p1", None)));
            // What `SystemBackend::advisories` records for this inventory.
            s.advisories[0].components =
                super::super::sources::evidence_components(&series, Some("26.7.11p1"));
        }
        ctx.areas.maintenance.set_backend(backend.clone());
        super::super::updates::run_check(ctx).await;
        let data = ctx.areas.maintenance.persisted(ctx);
        assert!(
            data.evidence
                .iter()
                .any(|e| e.component == "opnsense" && e.version == "26.7.11_1")
        );
        let (running, g) = gate(ctx, ctx.clock.now());
        assert_eq!(running.expect("running").opnsense, "26.7");
        assert!(g.passes(), "{g:?}");
        assert_eq!(
            report(ctx).qualification.expect("badge").status,
            QualificationStatus::Qualified
        );

        // Evidence recorded under the series alone does not cover the
        // installed patch level: the badge is capped.
        backend.script.lock().advisories[0].components =
            super::super::sources::evidence_components(&series, None);
        backend.queue_apt(APT_LIST, APT_SIM);
        let dir2 = tempfile::tempdir().expect("tmp");
        let app2 = AppContext::fake(dir2.path()).expect("fake");
        let ctx2 = &app2.ctx;
        ctx2.areas.maintenance.set_backend(backend);
        super::super::updates::run_check(ctx2).await;
        let (_, g) = gate(ctx2, ctx2.clock.now());
        assert!(
            g.blocking
                .iter()
                .any(|b| b.component == "opnsense" && b.reason == BlockingReason::NoEvidence)
        );
        assert_eq!(
            report(ctx2).qualification.expect("badge").status,
            QualificationStatus::FunctionallyVerified
        );
    }

    /// Runs one check with `matrix`, the backend's running record and the
    /// firmware reporting `installed`; returns the `opnsense` inventory row.
    async fn opnsense_row(
        ctx: &AppContext,
        backend: &std::sync::Arc<FakeBackend>,
        matrix: Vec<QualificationRecord>,
        running: Option<QualificationRecord>,
        installed: &str,
    ) -> vop_domain::versions::VersionInventoryEntry {
        {
            let mut s = backend.script.lock();
            s.matrix = matrix;
            s.running = running;
            s.firmware.clear();
            s.firmware.push_back(Ok(firmware(installed, None)));
        }
        backend.queue_apt(APT_LIST, APT_SIM);
        super::super::updates::run_check(ctx).await;
        ctx.areas
            .maintenance
            .persisted(ctx)
            .inventory
            .into_iter()
            .find(|e| e.component == "opnsense")
            .expect("opnsense row")
    }

    /// The first check after a fresh install: no inventory and no guest
    /// versions yet, so the backend has no running record. The firmware's
    /// installed version (the guest spelling `26.7.11p1`) selects the `26.7`
    /// record and the row is qualified on that first check.
    #[tokio::test]
    async fn first_check_qualifies_the_firmware_version() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = &app.ctx;
        let backend = FakeBackend::healthy(dir.path());
        ctx.areas.maintenance.set_backend(backend.clone());
        assert!(ctx.areas.maintenance.persisted(ctx).inventory.is_empty());
        let series = record("26.7", QualificationStatus::Qualified);
        let row = opnsense_row(ctx, &backend, vec![series.clone()], None, "26.7.11p1").await;
        assert_eq!(row.installed.as_deref(), Some("26.7.11p1"));
        assert!(row.qualified, "{row:?}");
        assert_eq!(row.compatible, Some(true));
    }

    /// `[26.7 qualified, 26.7.12_1 incompatible]`: an installed `26.7.12_1`
    /// is never shown qualified, whether the backend has no record or still
    /// holds the series record of the previous check's version; `26.7.11_1`
    /// stays qualified.
    #[tokio::test]
    async fn a_refused_patch_level_is_never_qualified() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = &app.ctx;
        let backend = FakeBackend::healthy(dir.path());
        ctx.areas.maintenance.set_backend(backend.clone());
        let series = record("26.7", QualificationStatus::Qualified);
        let matrix = vec![
            series.clone(),
            record("26.7.12_1", QualificationStatus::Incompatible),
        ];
        let row = opnsense_row(ctx, &backend, matrix.clone(), None, "26.7.12p1").await;
        assert!(!row.qualified, "{row:?}");
        assert_eq!(row.compatible, Some(false));
        let row = opnsense_row(
            ctx,
            &backend,
            matrix.clone(),
            Some(series.clone()),
            "26.7.12_1",
        )
        .await;
        assert!(!row.qualified, "{row:?}");
        let row = opnsense_row(ctx, &backend, matrix, Some(series), "26.7.11_1").await;
        assert!(row.qualified, "{row:?}");
        assert_eq!(row.compatible, Some(true));
    }

    /// The evidence the VuXML check records (`sources::running_evidence`
    /// of the check's inventory, as `SystemBackend::advisories` computes
    /// it) is exactly what the gate looks up: after a first check, the
    /// producer's pairs for the saved inventory are recorded by a second
    /// check and the gate passes; the guest-only form (before the
    /// inventory names the version) is not enough.
    #[tokio::test]
    async fn recorded_evidence_matches_what_the_gate_reads() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = &app.ctx;
        let backend = FakeBackend::healthy(dir.path());
        ctx.areas.maintenance.set_backend(backend.clone());
        let matrix = vec![record("26.7", QualificationStatus::Qualified)];
        let produce = |ctx: &AppContext| {
            let installed = super::super::sources::installed_pairs(
                &ctx.areas.maintenance.persisted(ctx).inventory,
            );
            let running = super::super::sources::current_running_record(&matrix, &installed, None);
            super::super::sources::running_evidence(running.as_ref(), &installed)
        };
        // Before any check the producer has nothing: no evidence at all.
        assert!(produce(ctx).is_empty());
        backend.script.lock().advisories[0].components = Vec::new();
        let _ = opnsense_row(ctx, &backend, matrix.clone(), None, "26.7.11p1").await;
        // The producer for the saved inventory (the backend's running
        // record follows it, as `SystemBackend::qualification` does).
        let pairs = produce(ctx);
        assert!(pairs.contains(&("opnsense".to_owned(), "26.7.11_1".to_owned())));
        let running = {
            let installed = super::super::sources::installed_pairs(
                &ctx.areas.maintenance.persisted(ctx).inventory,
            );
            super::super::sources::current_running_record(&matrix, &installed, None)
        };
        backend.script.lock().advisories[0].components = pairs;
        let row = opnsense_row(ctx, &backend, matrix, running, "26.7.11p1").await;
        assert!(row.qualified);
        let (running, g) = gate(ctx, ctx.clock.now());
        assert_eq!(running.expect("running").opnsense, "26.7");
        assert!(g.passes(), "{g:?}");
    }
}
