//! Requirements: CFG-001, NET-010, DAT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d906de-e859-409e-8067-b856f93dc0d3
//! Tests of configuration transactions: drafts, conflicts, plans,
//! approvals and apply outcomes.

use super::*;
use crate::attention::AttentionService;
use crate::clock::ManualClock;
use crate::ops::{FnStep, StepError};
use crate::state::StateService;
use crate::testkit::{operator, valid_config};
use vop_contracts::api::ImpactKind;
use vop_contracts::privileged::ApprovalKey;

struct Fx {
    _dir: tempfile::TempDir,
    txn: ConfigTxn,
    ops: Arc<OpsEngine>,
    clock: Arc<ManualClock>,
}

fn fx() -> Fx {
    fx_with_resources(VmResources::default())
}

fn fx_with_resources(resources: VmResources) -> Fx {
    let dir = tempfile::tempdir().expect("tmp");
    let db = Db::open(&dir.path().join("c.db"), dir.path()).expect("db");
    let clock = Arc::new(ManualClock::new(UtcTimestamp::from_millis(
        1_765_000_000_000,
    )));
    let bus = Arc::new(EventBus::new(clock.clone()));
    let attention = Arc::new(AttentionService::new(
        db.clone(),
        bus.clone(),
        clock.clone(),
        None,
    ));
    let state = Arc::new(StateService::new(
        bus.clone(),
        attention.clone(),
        clock.clone(),
    ));
    let approvals = Arc::new(Approvals::new(
        db.clone(),
        attention.clone(),
        state,
        clock.clone(),
        ApprovalKey::new(vec![1; 32]).expect("key"),
    ));
    let ops = Arc::new(OpsEngine::new(
        db.clone(),
        bus.clone(),
        attention,
        clock.clone(),
    ));
    let txn = ConfigTxn::new(db, bus, clock.clone(), approvals, ops.clone(), resources);
    Fx {
        _dir: dir,
        txn,
        ops,
        clock,
    }
}

fn create_valid(f: &Fx) -> DraftView {
    f.txn
        .create_draft(
            &operator(),
            CreateDraft {
                base: None,
                config: Some(valid_config()),
                secrets: BTreeMap::new(),
            },
        )
        .expect("draft")
}

async fn apply_draft(f: &Fx, id: RevisionId, confirmation: Option<&str>) -> Operation {
    let plan = f.txn.plan(id).await.expect("plan");
    f.txn
        .approve(
            &operator(),
            id,
            &ApproveDraft {
                plan_hash: plan.plan_hash.clone(),
                confirmation: confirmation.map(str::to_owned),
            },
        )
        .expect("approve");
    let op = f
        .txn
        .apply(
            &operator(),
            Origin::Gui,
            id,
            &ApplyDraft {
                plan_hash: plan.plan_hash,
            },
        )
        .await
        .expect("apply");
    f.ops.wait(op).await.expect("op")
}

#[tokio::test]
async fn defaults_export_and_import() {
    let f = fx();
    let v = f.txn.view().expect("view");
    assert_eq!(v.revision, None);
    assert_eq!(v.config.resources, VmResources::default());
    let toml_text = f.txn.export(ConfigFormat::Toml).expect("toml");
    let json_text = f.txn.export(ConfigFormat::Json).expect("json");
    let imported = f
        .txn
        .import(
            &operator(),
            &ImportConfig {
                content: toml_text,
                format: ConfigFormat::Toml,
            },
        )
        .expect("import toml");
    assert_eq!(imported.status, RevisionStatus::Draft);
    assert_eq!(imported.config, v.config);
    assert!(
        !imported.issues.is_empty(),
        "the default configuration lacks NIC roles"
    );
    assert!(
        f.txn
            .import(
                &operator(),
                &ImportConfig {
                    content: json_text,
                    format: ConfigFormat::Json,
                }
            )
            .is_ok()
    );
    for format in [ConfigFormat::Toml, ConfigFormat::Json] {
        let bad = f.txn.import(
            &operator(),
            &ImportConfig {
                content: "{{ nope".into(),
                format,
            },
        );
        assert_eq!(bad.expect_err("invalid").code, ApiErrorCode::BadRequest);
    }
    assert_eq!(f.txn.revisions().expect("list").revisions.len(), 2);
    assert_eq!(
        f.txn.draft(RevisionId(99)).expect_err("missing").code,
        ApiErrorCode::NotFound
    );
}

#[tokio::test]
async fn fresh_setup_only_needs_nic_choices_for_a_valid_ipv4_plan() {
    use vop_domain::Bytes;
    use vop_domain::config::WanMode;
    let resources = VmResources::recommended(16, Bytes::from_mib(29_184));
    let f = fx_with_resources(resources.clone());
    let preview = f.txn.view().expect("preview").config;
    let first = f
        .txn
        .create_draft(&operator(), CreateDraft::default())
        .expect("draft");
    assert_eq!(preview, first.config);
    assert_eq!(preview.resources, resources);
    assert_eq!(preview.resources.vcpus, 12);
    assert_eq!(preview.resources.memory, Bytes::from_mib(23_040));
    assert!(preview.interfaces.wan.is_none() && preview.interfaces.lan.is_none());
    assert!(matches!(preview.wan.mode4, WanMode::Dhcp4 { .. }));
    assert_eq!(preview.wan.v6, Wan6::None);
    let lan = preview.lan.untagged.as_ref().expect("LAN");
    assert_eq!(lan.v4.expect("subnet").to_string(), "10.10.10.0/24");
    assert_eq!(lan.gw4, Some(Ipv4Addr::new(10, 10, 10, 1)));
    assert!(lan.v6.is_none());
    let dhcp = lan.dhcp4.as_ref().expect("DHCP");
    assert!(dhcp.enabled);
    assert_eq!(dhcp.pool_start, Ipv4Addr::new(10, 10, 10, 100));
    assert_eq!(dhcp.pool_end, Ipv4Addr::new(10, 10, 10, 199));
    f.txn.set_runtime_root(Some(PathBuf::from("/srv/opnsense")));
    let edited = f
        .txn
        .patch_draft(
            &operator(),
            first.id,
            PatchDraft {
                expected: first.id,
                patch: serde_json::json!({"interfaces": valid_config().interfaces}),
                secrets: BTreeMap::new(),
            },
        )
        .expect("assign WAN and LAN");
    let report = f.txn.validate(edited.id).expect("validate");
    assert!(report.valid, "{:?}", report.issues);
    let plan = f.txn.plan(edited.id).await.expect("plan");
    assert!(
        plan.diff
            .iter()
            .any(|change| change.path == "resources.vcpus")
    );
    assert!(
        plan.diff
            .iter()
            .any(|change| change.path == "lan.untagged.v4")
    );
}

#[tokio::test]
async fn fresh_defaults_leave_explicit_imported_and_applied_settings_alone() {
    let f = fx_with_resources(VmResources::recommended(
        16,
        vop_domain::Bytes::from_gib(32),
    ));
    let explicit = create_valid(&f);
    assert_eq!(explicit.config, valid_config());
    let imported = f
        .txn
        .import(
            &operator(),
            &ImportConfig {
                content: "{}".to_owned(),
                format: ConfigFormat::Json,
            },
        )
        .expect("legacy import");
    assert_eq!(imported.config.resources, VmResources::default());
    assert_eq!(imported.config.lan, DesiredConfig::default().lan);
    assert_eq!(imported.config.wan, DesiredConfig::default().wan);
    assert_eq!(
        apply_draft(&f, explicit.id, None).await.state,
        OperationState::Succeeded
    );
    let applied = f.txn.view().expect("applied").config;
    assert_eq!(applied.resources, explicit.config.resources);
    assert_eq!(applied.lan, explicit.config.lan);
    let next = f
        .txn
        .create_draft(&operator(), CreateDraft::default())
        .expect("next");
    assert_eq!(
        next.config,
        DesiredConfig {
            revision: explicit.id,
            ..applied
        }
    );
}

#[tokio::test]
async fn full_cycle_marks_revision_applied() {
    let f = fx();
    let d = create_valid(&f);
    assert_eq!(
        f.txn.draft(d.id).expect("get").config.interfaces,
        valid_config().interfaces
    );
    let report = f.txn.validate(d.id).expect("validate");
    assert!(report.valid, "{:?}", report.issues);
    assert_eq!(
        f.txn.draft(d.id).expect("get").status,
        RevisionStatus::Validated
    );
    // Apply before approval is refused.
    let plan = f.txn.plan(d.id).await.expect("plan");
    assert!(!plan.diff.is_empty());
    assert_eq!(plan.steps.len(), 1);
    let err = f
        .txn
        .apply(
            &operator(),
            Origin::Gui,
            d.id,
            &ApplyDraft {
                plan_hash: plan.plan_hash.clone(),
            },
        )
        .await
        .expect_err("not approved");
    assert_eq!(err.code, ApiErrorCode::ApprovalRequired);
    let wrong = ApproveDraft {
        plan_hash: "0".repeat(64),
        confirmation: None,
    };
    assert_eq!(
        f.txn
            .approve(&operator(), d.id, &wrong)
            .expect_err("hash")
            .code,
        ApiErrorCode::Conflict
    );
    let op = apply_draft(&f, d.id, None).await;
    assert_eq!(op.state, OperationState::Succeeded);
    let v = f.txn.view().expect("view");
    assert_eq!(v.revision, Some(d.id));
    assert!(v.applied_at.is_some());
    let list = f.txn.revisions().expect("list");
    assert_eq!(list.revisions[0].status, RevisionStatus::Applied);
    assert!(list.revisions[0].applied_at.is_some());
    // The approval is single use.
    let again = f
        .txn
        .apply(
            &operator(),
            Origin::Gui,
            d.id,
            &ApplyDraft {
                plan_hash: plan.plan_hash,
            },
        )
        .await
        .expect_err("used");
    assert_eq!(again.code, ApiErrorCode::ApprovalRequired);

    // A second revision supersedes the first.
    let d2 = f
        .txn
        .create_draft(
            &operator(),
            CreateDraft {
                base: Some(d.id),
                config: None,
                secrets: BTreeMap::new(),
            },
        )
        .expect("second");
    assert_eq!(d2.base, Some(d.id));
    let patched = f
        .txn
        .patch_draft(
            &operator(),
            d2.id,
            PatchDraft {
                expected: d2.id,
                patch: serde_json::json!({"telemetry": {"retention_days": 7}}),
                secrets: BTreeMap::new(),
            },
        )
        .expect("patch");
    assert_eq!(patched.config.telemetry.retention_days, 7);
    assert_eq!(
        apply_draft(&f, patched.id, None).await.state,
        OperationState::Succeeded
    );
    let list = f.txn.revisions().expect("list");
    let first = list.revisions.iter().find(|r| r.id == d.id).expect("first");
    assert_eq!(first.status, RevisionStatus::Superseded);
    let old = list
        .revisions
        .iter()
        .find(|r| r.id == d2.id)
        .expect("patched draft");
    assert_eq!(old.status, RevisionStatus::Discarded);
}

#[tokio::test]
async fn concurrent_edits_conflict_with_three_way_diff() {
    let f = fx();
    let base = create_valid(&f);
    apply_draft(&f, base.id, None).await;
    let mk = |days: u32| {
        let mut c = valid_config();
        c.telemetry.retention_days = days;
        f.txn
            .create_draft(
                &operator(),
                CreateDraft {
                    base: Some(base.id),
                    config: Some(c),
                    secrets: BTreeMap::new(),
                },
            )
            .expect("draft")
    };
    let a = mk(10);
    let b = mk(20);
    assert_eq!(
        apply_draft(&f, a.id, None).await.state,
        OperationState::Succeeded
    );
    let err = f.txn.plan(b.id).await.expect_err("conflict");
    assert_eq!(err.code, ApiErrorCode::Conflict);
    let body = err.conflict.expect("three-way diff");
    assert_eq!(body.base_revision, base.id);
    assert_eq!(body.current_revision, a.id);
    let entry = body
        .diff
        .iter()
        .find(|d| d.path == "telemetry.retention_days")
        .expect("entry");
    assert_eq!(entry.base.as_deref(), Some("30"));
    assert_eq!(entry.ours.as_deref(), Some("20"));
    assert_eq!(entry.theirs.as_deref(), Some("10"));
    // A draft created from a stale base is refused at once.
    let stale = f.txn.create_draft(
        &operator(),
        CreateDraft {
            base: Some(base.id),
            config: None,
            secrets: BTreeMap::new(),
        },
    );
    assert_eq!(stale.expect_err("stale").code, ApiErrorCode::Conflict);
}

#[tokio::test]
async fn patch_rules_and_discard() {
    let f = fx();
    let d = create_valid(&f);
    let bad_expected = f.txn.patch_draft(
        &operator(),
        d.id,
        PatchDraft {
            expected: RevisionId(d.id.0 + 7),
            patch: serde_json::json!({}),
            secrets: BTreeMap::new(),
        },
    );
    assert_eq!(
        bad_expected.expect_err("expected").code,
        ApiErrorCode::Conflict
    );
    let bad_patch = f.txn.patch_draft(
        &operator(),
        d.id,
        PatchDraft {
            expected: d.id,
            patch: serde_json::json!({"telemetry": {"retention_days": "many"}}),
            secrets: BTreeMap::new(),
        },
    );
    assert_eq!(bad_patch.expect_err("type").code, ApiErrorCode::BadRequest);
    let p = f
        .txn
        .patch_draft(
            &operator(),
            d.id,
            PatchDraft {
                expected: d.id,
                patch: serde_json::json!({"telemetry": {"retention_days": 9}}),
                secrets: BTreeMap::new(),
            },
        )
        .expect("patch");
    assert_eq!(
        f.txn.draft(d.id).expect("read back").replaced_by,
        Some(p.id)
    );
    let twice = f.txn.patch_draft(
        &operator(),
        d.id,
        PatchDraft {
            expected: d.id,
            patch: serde_json::json!({}),
            secrets: BTreeMap::new(),
        },
    );
    assert_eq!(twice.expect_err("superseded").code, ApiErrorCode::Conflict);
    f.txn.discard(p.id).expect("discard");
    assert_eq!(f.txn.draft(p.id).expect("discarded").replaced_by, None);
    assert_eq!(
        f.txn.validate(p.id).expect_err("discarded").code,
        ApiErrorCode::InvalidState
    );
    assert_eq!(
        f.txn.discard(p.id).expect_err("twice").code,
        ApiErrorCode::InvalidState
    );
}

#[tokio::test]
async fn invalid_drafts_cannot_be_planned_and_secrets_are_checked() {
    let f = fx();
    let d = f
        .txn
        .create_draft(&operator(), CreateDraft::default())
        .expect("draft of defaults");
    let report = f.txn.validate(d.id).expect("validate");
    assert!(!report.valid);
    let err = f.txn.plan(d.id).await.expect_err("invalid");
    assert_eq!(err.code, ApiErrorCode::ValidationFailed);
    assert!(!f.txn.draft(d.id).expect("get").issues.is_empty());
    let mut secrets = BTreeMap::new();
    secrets.insert(SecretRef::new("Bad Ref!"), SecretInput::new("x".to_owned()));
    let bad = f.txn.create_draft(
        &operator(),
        CreateDraft {
            base: None,
            config: Some(valid_config()),
            secrets,
        },
    );
    assert_eq!(
        bad.expect_err("secret").code,
        ApiErrorCode::ValidationFailed
    );
    let approve_unplanned = f.txn.approve(
        &operator(),
        d.id,
        &ApproveDraft {
            plan_hash: String::new(),
            confirmation: None,
        },
    );
    assert_eq!(
        approve_unplanned.expect_err("unplanned").code,
        ApiErrorCode::InvalidState
    );
}

struct TestPipeline {
    impact: ImpactKind,
    fail: bool,
    undoable: bool,
    seen: Mutex<Option<ApplyInput>>,
}

#[async_trait]
impl ApplyPipeline for TestPipeline {
    async fn plan(&self, _input: PlanInput<'_>) -> Result<Vec<PlanStep>, ApiError> {
        Ok(vec![PlanStep {
            name: "vm".into(),
            description: "restart the VM".into(),
            impact: self.impact,
            expected_interruption_ms: Some(30_000),
            privileged: true,
        }])
    }

    async fn steps(&self, input: &ApplyInput) -> Result<Vec<Box<dyn OpStep>>, ApiError> {
        *self.seen.lock() = Some(input.clone());
        let mut prepare = FnStep::new("prepare", Arc::new(|_| Box::pin(async { Ok(()) })));
        if self.undoable {
            prepare = prepare.with_undo(Arc::new(|_| Box::pin(async { Ok(()) })));
        }
        let mut steps: Vec<Box<dyn OpStep>> = vec![Box::new(prepare)];
        if self.fail {
            steps.push(Box::new(FnStep::new(
                "apply",
                Arc::new(|_| Box::pin(async { Err(StepError::new("guest refused")) })),
            )));
        }
        Ok(steps)
    }
}

#[tokio::test]
async fn disruptive_plans_need_typed_confirmation_and_failures_keep_previous() {
    let f = fx();
    let p = Arc::new(TestPipeline {
        impact: ImpactKind::ForwardingInterruption,
        fail: false,
        undoable: true,
        seen: Mutex::new(None),
    });
    f.txn.set_pipeline(p.clone());
    let mut secrets = BTreeMap::new();
    secrets.insert(
        SecretRef::new("wan.pppoe"),
        SecretInput::new("hunter2".to_owned()),
    );
    let d = f
        .txn
        .create_draft(
            &operator(),
            CreateDraft {
                base: None,
                config: Some(valid_config()),
                secrets,
            },
        )
        .expect("draft");
    let plan = f.txn.plan(d.id).await.expect("plan");
    assert!(plan.is_disruptive());
    let no_phrase = f.txn.approve(
        &operator(),
        d.id,
        &ApproveDraft {
            plan_hash: plan.plan_hash.clone(),
            confirmation: Some("yes".into()),
        },
    );
    assert_eq!(
        no_phrase.expect_err("typed").code,
        ApiErrorCode::ValidationFailed
    );
    assert_eq!(
        apply_draft(&f, d.id, Some(confirm::APPLY)).await.state,
        OperationState::Succeeded
    );
    let seen = p.seen.lock().clone().expect("pipeline input");
    assert_eq!(seen.secrets.len(), 1, "secrets reach the pipeline");
    assert!(seen.previous.is_none());

    // A failing apply rolls back and leaves the previous revision applied.
    f.txn.set_pipeline(Arc::new(TestPipeline {
        impact: ImpactKind::Reload,
        fail: true,
        undoable: true,
        seen: Mutex::new(None),
    }));
    let d2 = f
        .txn
        .create_draft(
            &operator(),
            CreateDraft {
                base: Some(d.id),
                config: None,
                secrets: BTreeMap::new(),
            },
        )
        .expect("draft");
    let op = apply_draft(&f, d2.id, None).await;
    assert_eq!(op.state, OperationState::RolledBack);
    assert_eq!(f.txn.view().expect("view").revision, Some(d.id));
    assert_eq!(
        f.txn.draft(d2.id).expect("get").status,
        RevisionStatus::RolledBack
    );
}

#[tokio::test]
async fn failed_activation_after_apply_keeps_one_editable_unapproved_retry() {
    for (undoable, operation, status) in [
        (true, OperationState::RolledBack, RevisionStatus::RolledBack),
        (false, OperationState::Failed, RevisionStatus::Failed),
    ] {
        let f = fx();
        f.txn.set_pipeline(Arc::new(TestPipeline {
            impact: ImpactKind::Reload,
            fail: true,
            undoable,
            seen: Mutex::new(None),
        }));
        let first = create_valid(&f);
        let plan = plan_and_approve(&f, first.id).await.expect("approve");
        let op = start_apply(&f, first.id, &plan).await.expect("apply");
        assert_eq!(f.ops.wait(op).await.expect("op").state, operation);
        assert!(
            f.txn
                .draft(first.id)
                .expect("original")
                .replaced_by
                .is_none()
        );

        f.txn
            .activation_failed(&operator(), first.id, None)
            .expect("retry");
        let old = f.txn.draft(first.id).expect("original");
        assert_eq!(old.status, status);
        assert_eq!(stored_status(&f, first.id), rec::RevisionStatus::Failed);
        let retry = f.txn.draft(old.replaced_by.expect("link")).expect("retry");
        assert_eq!(retry.status, RevisionStatus::Draft);
        assert_eq!(retry.base, None);
        assert_eq!(retry.config, first.config);
        for id in [first.id, retry.id] {
            let err = start_apply(&f, id, &plan).await.expect_err("no approval");
            assert_eq!(err.code, ApiErrorCode::ApprovalRequired);
        }
        assert!(f.txn.validate(retry.id).expect("editable").valid);
        f.txn.discard(retry.id).expect("discard");
        f.txn
            .activation_failed(&operator(), first.id, None)
            .expect("again");
        assert_eq!(f.txn.revisions().expect("list").revisions.len(), 2);
    }
}

#[tokio::test]
async fn activation_retry_leaves_a_newer_approval_and_a_successful_apply_alone() {
    let f = fx();
    let first = create_valid(&f);
    plan_and_approve(&f, first.id).await.expect("first");
    let other = create_valid(&f);
    let plan = plan_and_approve(&f, other.id).await.expect("other");
    f.txn
        .activation_failed(&operator(), first.id, None)
        .expect("fail");
    assert!(f.txn.draft(first.id).expect("first").replaced_by.is_none());
    let op = start_apply(&f, other.id, &plan)
        .await
        .expect("other approval");
    assert_eq!(
        f.ops.wait(op).await.expect("op").state,
        OperationState::Succeeded
    );
    // A later activation step can fail after the configuration was applied.
    f.txn
        .activation_failed(&operator(), other.id, None)
        .expect("late failure");
    f.txn
        .activation_failed(&operator(), first.id, None)
        .expect("stale base");
    assert_eq!(f.txn.view().expect("view").revision, Some(other.id));
    assert_eq!(f.txn.revisions().expect("list").revisions.len(), 2);
}

#[tokio::test]
async fn failed_activation_revokes_approval_without_replacing_a_newer_proposal() {
    let f = fx();
    let first = create_valid(&f);
    let plan = plan_and_approve(&f, first.id).await.expect("approval");
    let other = create_valid(&f);
    f.txn
        .activation_failed(&operator(), first.id, None)
        .expect("fail");
    let old = f.txn.draft(first.id).expect("old");
    assert_eq!(old.status, RevisionStatus::Failed);
    assert_eq!(old.replaced_by, None);
    assert!(start_apply(&f, first.id, &plan).await.is_err());
    assert!(f.txn.validate(other.id).expect("other").valid);
    assert_eq!(f.txn.revisions().expect("list").revisions.len(), 2);

    plan_and_approve(&f, other.id).await.expect("approve other");
    f.txn
        .activation_failed(&operator(), other.id, None)
        .expect("fail");
    let next = f
        .txn
        .draft(other.id)
        .expect("retired")
        .replaced_by
        .expect("retry");
    let retry = f.txn.draft(next).expect("draft");
    assert_eq!(retry.status, RevisionStatus::Draft);
    assert_eq!(retry.config, other.config);
    f.txn
        .activation_failed(&operator(), other.id, None)
        .expect("idempotent");
    assert_eq!(f.txn.revisions().expect("list").revisions.len(), 3);
}

#[tokio::test]
async fn a_delayed_plan_cannot_revive_a_superseded_draft() {
    struct SlowPlan(tokio::sync::Notify);
    #[async_trait]
    impl ApplyPipeline for SlowPlan {
        async fn plan(&self, input: PlanInput<'_>) -> Result<Vec<PlanStep>, ApiError> {
            self.0.notified().await;
            RecordOnlyPipeline.plan(input).await
        }
        async fn steps(&self, _: &ApplyInput) -> Result<Vec<Box<dyn OpStep>>, ApiError> {
            unreachable!()
        }
    }
    let f = fx();
    let d = create_valid(&f);
    let slow = Arc::new(SlowPlan(tokio::sync::Notify::new()));
    f.txn.set_pipeline(slow.clone());
    let mut plan = Box::pin(f.txn.plan(d.id));
    assert!(futures::poll!(&mut plan).is_pending());
    let edited = f
        .txn
        .patch_draft(
            &operator(),
            d.id,
            PatchDraft {
                expected: d.id,
                patch: serde_json::json!({"telemetry":{"retention_days":7}}),
                secrets: BTreeMap::new(),
            },
        )
        .expect("patch");
    slow.0.notify_one();
    assert_eq!(
        plan.await.expect_err("stale").code,
        ApiErrorCode::InvalidState
    );
    let old = f.txn.draft(d.id).expect("read");
    assert_eq!(old.status, RevisionStatus::Discarded);
    assert_eq!(old.replaced_by, Some(edited.id));
}

/// Pipeline whose single step waits until released.
struct GatedPipeline {
    release: Arc<tokio::sync::Notify>,
    started: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl ApplyPipeline for GatedPipeline {
    async fn plan(&self, input: PlanInput<'_>) -> Result<Vec<PlanStep>, ApiError> {
        RecordOnlyPipeline.plan(input).await
    }

    async fn steps(&self, _input: &ApplyInput) -> Result<Vec<Box<dyn OpStep>>, ApiError> {
        let release = self.release.clone();
        let started = self.started.clone();
        Ok(vec![Box::new(FnStep::new(
            "gated",
            Arc::new(move |_| {
                let release = release.clone();
                let started = started.clone();
                Box::pin(async move {
                    started.notify_one();
                    release.notified().await;
                    Ok(())
                })
            }),
        ))])
    }
}

async fn plan_and_approve(f: &Fx, id: RevisionId) -> Result<Plan, ApiError> {
    let plan = f.txn.plan(id).await?;
    f.txn.approve(
        &operator(),
        id,
        &ApproveDraft {
            plan_hash: plan.plan_hash.clone(),
            confirmation: None,
        },
    )?;
    Ok(plan)
}

async fn approve_activation(f: &Fx, id: RevisionId) -> (Plan, ActivationApproval) {
    let plan = f.txn.plan(id).await.expect("plan");
    let approval = f
        .txn
        .approve_activation(
            &operator(),
            id,
            &ApproveDraft {
                plan_hash: plan.plan_hash.clone(),
                confirmation: Some(confirm::APPLY.into()),
            },
        )
        .expect("activate");
    (plan, approval)
}

#[tokio::test]
async fn activation_authorizes_once_before_long_provisioning() {
    let f = fx();
    let draft = create_valid(&f);
    let (plan, approval) = approve_activation(&f, draft.id).await;
    let op = OperationId::new();
    // Even during the queue and the host access prompt, direct apply cannot
    // take the activation's approval.
    let direct = || start_apply(&f, draft.id, &plan);
    assert_eq!(
        direct().await.expect_err("queued").code,
        ApiErrorCode::ApprovalInvalid
    );
    let token = approval.token.clone();
    let grant = f.txn.begin_activation(op, approval).expect("start");
    let subject = ApprovalSubject::ConfigPlan {
        draft: draft.id,
        plan_hash: plan.plan_hash.clone(),
    };
    let replay = f
        .txn
        .approvals
        .verify(&token, &subject)
        .expect_err("consumed");
    assert_eq!(replay.code, ApiErrorCode::ApprovalInvalid);
    assert_eq!(
        direct().await.expect_err("running").code,
        ApiErrorCode::ApprovalInvalid
    );
    f.clock.advance_ms(30 * 60 * 1000);
    let apply = f
        .txn
        .apply_activation(&operator(), op, grant)
        .await
        .expect("apply");
    assert_eq!(
        f.ops.wait(apply).await.expect("op").state,
        OperationState::Succeeded
    );
    assert_eq!(f.txn.applied_id().expect("applied"), Some(draft.id));
    assert_eq!(
        direct().await.expect_err("replay").code,
        ApiErrorCode::ApprovalRequired
    );
}

#[tokio::test]
async fn approval_expiry_still_blocks_start_and_preserves_an_activation_retry() {
    let f = fx();
    let direct = create_valid(&f);
    let plan = plan_and_approve(&f, direct.id).await.expect("approve");
    let draft = create_valid(&f);
    let (_, approval) = approve_activation(&f, draft.id).await;
    f.clock.advance_ms(6 * 60 * 1000);
    let err = start_apply(&f, direct.id, &plan)
        .await
        .expect_err("expired");
    assert_eq!(err.code, ApiErrorCode::ApprovalInvalid);
    let operation = OperationId::new();
    let err = f
        .txn
        .begin_activation(operation, approval)
        .expect_err("expired");
    assert_eq!(err.code, ApiErrorCode::ApprovalInvalid);
    f.txn
        .activation_failed(&operator(), draft.id, Some(operation))
        .expect("retry");
    let old = f.txn.draft(draft.id).expect("old");
    assert_eq!(old.status, RevisionStatus::Failed);
    assert_eq!(stored_status(&f, draft.id), rec::RevisionStatus::Failed);
    let retry = f
        .txn
        .draft(old.replaced_by.expect("replacement"))
        .expect("retry");
    assert_eq!(retry.status, RevisionStatus::Draft);
    assert_eq!(retry.config, draft.config);
    assert_eq!(
        f.txn.retry_operation(retry.id).expect("retry link"),
        Some(operation)
    );
    assert_eq!(f.txn.retry_operation(draft.id).expect("original"), None);
}

#[tokio::test]
async fn activation_rechecks_operation_plan_and_base_after_provisioning() {
    let f = fx();
    let op = OperationId::new();
    let draft = create_valid(&f);
    let (_, approval) = approve_activation(&f, draft.id).await;
    let grant = f.txn.begin_activation(op, approval).expect("start");
    let err = f
        .txn
        .apply_activation(&operator(), OperationId::new(), grant)
        .await
        .expect_err("other activation");
    assert_eq!(err.code, ApiErrorCode::ApprovalInvalid);

    let draft = create_valid(&f);
    let (_, approval) = approve_activation(&f, draft.id).await;
    let grant = f.txn.begin_activation(op, approval).expect("start");
    let mut meta = f.txn.load(draft.id).expect("draft").meta;
    meta.plan.as_mut().expect("plan").plan_hash.push('0');
    f.txn.store_meta(draft.id, &meta).expect("change plan");
    let err = f
        .txn
        .apply_activation(&operator(), op, grant)
        .await
        .expect_err("changed plan");
    assert_eq!(err.code, ApiErrorCode::Conflict);

    let draft = create_valid(&f);
    let (_, approval) = approve_activation(&f, draft.id).await;
    let grant = f.txn.begin_activation(op, approval).expect("start");
    let newer = create_valid(&f);
    assert_eq!(
        apply_draft(&f, newer.id, None).await.state,
        OperationState::Succeeded
    );
    let err = f
        .txn
        .apply_activation(&operator(), op, grant)
        .await
        .expect_err("stale base");
    assert_eq!(err.code, ApiErrorCode::Conflict);
    assert_eq!(f.txn.applied_id().expect("applied"), Some(newer.id));
}

fn stored_status(f: &Fx, id: RevisionId) -> rec::RevisionStatus {
    f.txn
        .db
        .with(|d| d.get_config_revision(db_id(id)))
        .expect("get")
        .expect("row")
        .status
}

async fn start_apply(f: &Fx, id: RevisionId, plan: &Plan) -> Result<OperationId, ApiError> {
    f.txn
        .apply(
            &operator(),
            Origin::Gui,
            id,
            &ApplyDraft {
                plan_hash: plan.plan_hash.clone(),
            },
        )
        .await
}

#[tokio::test]
async fn approved_drafts_with_the_same_base_cannot_overwrite_each_other() {
    let f = fx();
    let base = create_valid(&f);
    apply_draft(&f, base.id, None).await;
    let mk = |days: u32| {
        let mut c = valid_config();
        c.telemetry.retention_days = days;
        f.txn
            .create_draft(
                &operator(),
                CreateDraft {
                    base: Some(base.id),
                    config: Some(c),
                    secrets: BTreeMap::new(),
                },
            )
            .expect("draft")
    };
    let a = mk(10);
    let b = mk(20);
    let c = mk(25);
    let plan_a = plan_and_approve(&f, a.id).await.expect("approve a");
    let plan_b = plan_and_approve(&f, b.id).await.expect("approve b");
    let plan_c = f.txn.plan(c.id).await.expect("plan c");
    let gate = GatedPipeline {
        release: Arc::new(tokio::sync::Notify::new()),
        started: Arc::new(tokio::sync::Notify::new()),
    };
    let (release, started) = (gate.release.clone(), gate.started.clone());
    f.txn.set_pipeline(Arc::new(gate));
    let op_a = start_apply(&f, a.id, &plan_a).await.expect("apply a");
    started.notified().await;
    assert_eq!(f.txn.applying(), Some(a.id));
    // B is refused while A runs, and so is approving C.
    let busy = start_apply(&f, b.id, &plan_b).await.expect_err("busy");
    assert_eq!(busy.code, ApiErrorCode::Conflict);
    assert!(busy.message.contains("being applied"), "{}", busy.message);
    let busy = f.txn.approve(
        &operator(),
        c.id,
        &ApproveDraft {
            plan_hash: plan_c.plan_hash.clone(),
            confirmation: None,
        },
    );
    assert_eq!(busy.expect_err("busy").code, ApiErrorCode::Conflict);
    release.notify_one();
    let done = f.ops.wait(op_a).await.expect("op");
    assert_eq!(done.state, OperationState::Succeeded);
    assert_eq!(f.txn.applying(), None);
    // Afterwards B conflicts with a three-way diff instead of overwriting A.
    let err = start_apply(&f, b.id, &plan_b).await.expect_err("conflict");
    assert_eq!(err.code, ApiErrorCode::Conflict);
    assert_eq!(err.conflict.expect("diff").current_revision, a.id);
    assert_eq!(f.txn.applying(), None, "a refused apply releases the slot");
    assert_eq!(f.txn.view().expect("view").revision, Some(a.id));
    assert_eq!(
        f.txn.draft(base.id).expect("base").status,
        RevisionStatus::Superseded
    );
    assert_eq!(
        f.txn.draft(a.id).expect("a").status,
        RevisionStatus::Applied
    );
}

#[tokio::test]
async fn other_guest_config_operations_block_approval_and_apply() {
    let f = fx();
    let d = create_valid(&f);
    let plan = f.txn.plan(d.id).await.expect("plan");
    let release = Arc::new(tokio::sync::Notify::new());
    let r = release.clone();
    let other = f
        .ops
        .submit(
            OpSpec::new("guest.other", ResourceDomain::GuestConfig).step(FnStep::new(
                "wait",
                Arc::new(move |_| {
                    let r = r.clone();
                    Box::pin(async move {
                        r.notified().await;
                        Ok(())
                    })
                }),
            )),
        )
        .expect("submit");
    let refused = f.txn.approve(
        &operator(),
        d.id,
        &ApproveDraft {
            plan_hash: plan.plan_hash.clone(),
            confirmation: None,
        },
    );
    let e = refused.expect_err("busy");
    assert_eq!(e.code, ApiErrorCode::Conflict);
    assert!(e.message.contains("guest configuration"), "{}", e.message);
    release.notify_one();
    f.ops.wait(other).await.expect("op");
    assert_eq!(
        apply_draft(&f, d.id, None).await.state,
        OperationState::Succeeded
    );
}

#[tokio::test]
async fn the_base_is_rechecked_under_the_domain_lock() {
    let f = fx();
    let first = create_valid(&f);
    apply_draft(&f, first.id, None).await;
    let cx = StepCx::detached(OperationId::new());
    let ok = BaseCheck {
        db: f.txn.db.clone(),
        base: Some(first.id),
    };
    assert_eq!(ok.name(), "check-base");
    assert!(ok.run(&cx).await.is_ok());
    assert!(ok.undoable() && ok.undo(&cx).await.is_ok());
    let stale = BaseCheck {
        db: f.txn.db.clone(),
        base: None,
    };
    let e = stale.run(&cx).await.expect_err("stale");
    assert!(e.0.contains("applied meanwhile"), "{e}");
}

#[test]
fn three_way_diff_merges_both_sides() {
    let base = serde_json::json!({"a": 1, "b": 1, "c": 1});
    let ours = serde_json::json!({"a": 2, "b": 1, "c": 3});
    let theirs = serde_json::json!({"a": 5, "b": 4, "c": 1});
    let d = three_way_diff(&base, &ours, &theirs);
    let get = |p: &str| d.iter().find(|e| e.path == p).cloned().expect("entry");
    assert_eq!(
        (get("a").ours.as_deref(), get("a").theirs.as_deref()),
        (Some("2"), Some("5"))
    );
    assert_eq!(
        (get("b").ours.as_deref(), get("b").theirs.as_deref()),
        (Some("1"), Some("4"))
    );
    assert_eq!(
        (get("c").ours.as_deref(), get("c").theirs.as_deref()),
        (Some("3"), Some("1"))
    );
    assert!(format!("{:?}", fx().txn).contains("ConfigTxn"));
}

#[tokio::test]
async fn abandon_discards_drafts_and_approved_revisions_once() {
    let f = fx();
    let d = create_valid(&f);
    f.txn.abandon(d.id).expect("abandon draft");
    assert_eq!(
        f.txn.draft(d.id).expect("view").status,
        RevisionStatus::Discarded
    );
    let a = create_valid(&f);
    let plan = plan_and_approve(&f, a.id).await.expect("approve");
    assert_eq!(stored_status(&f, a.id), rec::RevisionStatus::Approved);
    f.txn.abandon(a.id).expect("abandon approved");
    let after = f.txn.draft(a.id).expect("view");
    assert_eq!(after.status, RevisionStatus::Discarded);
    // The storage status no longer says approved (it ends in the terminal
    // "never applied" state), so no reader sees it as approved.
    assert_eq!(stored_status(&f, a.id), rec::RevisionStatus::Failed);
    let listed = f
        .txn
        .db
        .with(|d| d.list_config_revisions(10))
        .expect("list");
    assert!(
        listed
            .iter()
            .all(|r| r.status != rec::RevisionStatus::Approved),
        "{listed:?}"
    );
    // The approval went with it.
    let err = start_apply(&f, a.id, &plan).await.expect_err("discarded");
    assert_eq!(err.code, ApiErrorCode::ApprovalRequired);
    assert_eq!(
        f.txn.abandon(a.id).expect_err("twice").code,
        ApiErrorCode::InvalidState
    );
}

#[tokio::test]
async fn an_apply_that_cannot_be_started_marks_the_revision_failed() {
    let f = fx();
    let d = create_valid(&f);
    let plan = plan_and_approve(&f, d.id).await.expect("approve");
    // The operation record cannot be written: submit fails.
    f.txn
        .db
        .with(|d| {
            d.conn().execute_batch(
                "CREATE TRIGGER no_ops BEFORE INSERT ON operation \
                 BEGIN SELECT RAISE(ABORT, 'refused'); END;",
            )
        })
        .expect("trigger");
    start_apply(&f, d.id, &plan)
        .await
        .expect_err("submit fails");
    let v = f.txn.draft(d.id).expect("view");
    assert_eq!(v.status, RevisionStatus::Failed);
    assert_eq!(stored_status(&f, d.id), rec::RevisionStatus::Failed);
    assert_eq!(f.txn.applying(), None, "the apply slot was released");
    // Not stuck in Applying: a new draft is planned and applied normally.
    f.txn
        .db
        .with(|d| d.conn().execute_batch("DROP TRIGGER no_ops"))
        .expect("drop trigger");
    let again = create_valid(&f);
    let plan = plan_and_approve(&f, again.id).await.expect("approve");
    let op = start_apply(&f, again.id, &plan).await.expect("apply");
    assert_eq!(
        f.ops.wait(op).await.expect("op").state,
        OperationState::Succeeded
    );
}

/// DAT-001: the runtime root is set up by setup mode or the installer, not
/// in a configuration page. Before this, a fresh installation's wizard
/// draft had no `storage.runtime_root` and never validated.
#[test]
fn drafts_without_a_runtime_root_get_the_controllers() {
    let f = fx();
    let create = |config: Option<DesiredConfig>| {
        f.txn
            .create_draft(
                &operator(),
                CreateDraft {
                    base: None,
                    config,
                    secrets: BTreeMap::new(),
                },
            )
            .expect("draft")
    };
    // Unknown root (setup mode before "Create runtime root"): left empty.
    let before = create(None);
    assert_eq!(before.config.storage.runtime_root, None);
    f.txn
        .set_runtime_root(Some(PathBuf::from("/srv/vopnsense")));
    // An existing draft without a root gets it with its next edit, here an
    // empty patch. Read-only draft retrieval never creates a new revision.
    let resumed = f
        .txn
        .patch_draft(
            &operator(),
            before.id,
            PatchDraft {
                expected: before.id,
                patch: serde_json::json!({}),
                secrets: BTreeMap::new(),
            },
        )
        .expect("patch");
    assert_eq!(
        resumed.config.storage.runtime_root,
        Some(PathBuf::from("/srv/vopnsense"))
    );
    let mut cfg = valid_config();
    cfg.storage.runtime_root = None;
    let filled = create(Some(cfg));
    assert_eq!(
        filled.config.storage.runtime_root,
        Some(PathBuf::from("/srv/vopnsense"))
    );
    assert!(
        !f.txn
            .validate(filled.id)
            .expect("validate")
            .issues
            .iter()
            .any(|i| i.path == "storage.runtime_root"),
        "the filled root validates"
    );
    // A root the draft carries (an import or restore) is kept.
    let mut other = valid_config();
    other.storage.runtime_root = Some(PathBuf::from("/data/vop"));
    assert_eq!(
        create(Some(other)).config.storage.runtime_root,
        Some(PathBuf::from("/data/vop"))
    );
}
