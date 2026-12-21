//! Requirements: CFG-001, CFG-002, NET-010, DAT-003, DAT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4281003e-db64-4b07-a1a7-e829638c1d25
//!
//! Configuration transactions (design 7.3):
//!
//! 1. Edits produce **draft revisions** keyed by the applied revision they
//!    are based on. A patch creates a new draft and supersedes the patched
//!    one (`expected` must name the live draft), so two GUIs editing the
//!    same draft cannot silently overwrite each other.
//! 2. `validate` runs `DesiredConfig::validate` plus secret-input checks;
//!    `plan` computes the field diff and the impact steps of the
//!    [`ApplyPipeline`] and binds them into a plan hash.
//! 3. `approve` (authenticated operator; disruptive plans need the typed
//!    phrase `APPLY`) mints an approval token bound to the plan hash.
//! 4. `apply` re-checks the token (single use) and runs the pipeline steps
//!    as one operation in the `guest-config` domain; success marks the
//!    revision `applied`, failure marks it failed/rolled back and keeps the
//!    previous revision applied. For setup the enclosing activation consumes
//!    the token when it starts, before potentially lengthy provisioning.
//!
//! Applying (and planning/approving) requires the draft's base to be the
//! currently applied revision; otherwise `409 Conflict` with a three-way
//! diff (base, ours, theirs). Only one apply runs at a time: approving or
//! applying while another revision is being applied (or while any other
//! operation holds the `guest-config` domain) is refused with `409`, and
//! the apply operation's first step re-checks the base once it holds the
//! domain lock, so two drafts with the same base can never overwrite each
//! other (CFG-001). Revisions are stored secret-free as TOML in
//! the `config_revision` table; the finer contract status, the plan and the
//! latest issues are kept as JSON metadata in its `plan_json` column.
//! Secret values supplied with a draft stay in memory (wrapped in
//! `SecretInput`) and are handed to the pipeline at apply time.

use crate::approvals::{ApprovalSubject, Approvals};
use crate::clock::Clock;
use crate::confirm;
use crate::convert::{revision_status_to_api, ts};
use crate::db::Db;
use crate::error::{internal, storage_error};
use crate::events::EventBus;
use crate::ops::{OpSpec, OpStep, OpsEngine, Origin, StepCx, StepError};
use async_trait::async_trait;
use ipnet::Ipv4Net;
use parking_lot::{Mutex, RwLock};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, hash_map::Entry};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use vop_contracts::api::{
    ApplyDraft, ApproveDraft, ConfigDiff, ConfigFormat, ConfigView, CreateDraft, DraftView,
    ImportConfig, PatchDraft, Plan, PlanStep, RevisionList, RevisionStatus, RevisionSummary,
    ValidationReport, diff_json, json_merge_patch, validate_secret_inputs,
};
use vop_contracts::errors::{ApiError, ApiErrorCode, ConflictBody, DiffEntry};
use vop_contracts::privileged::{ApprovalToken, canonical_hash};
use vop_domain::UtcTimestamp;
use vop_domain::approval::ApprovalKind;
use vop_domain::config::{DesiredConfig, VmResources, Wan6};
use vop_domain::events::{ConfigChange, ConfigEvent, DomainEvent};
use vop_domain::ids::{Actor, OperationId, RevisionId};
use vop_domain::operation::{Operation, OperationState, ResourceDomain};
use vop_domain::secret::{SecretInput, SecretRef};
use vop_domain::validation::{IssueSeverity, ValidationIssue, has_errors};
use vop_storage::db::records::{self as rec, NewConfigRevision};

/// Component name of the applied configuration in `applied_state`.
pub const APPLIED_COMPONENT: &str = "config";
/// Revisions listed by `GET /config/revisions`.
pub const REVISION_LIST_LIMIT: u32 = 200;

/// Secret values supplied with a draft.
pub type SecretInputs = BTreeMap<SecretRef, SecretInput<String>>;

/// Input of [`ApplyPipeline::plan`].
#[derive(Debug, Clone, Copy)]
pub struct PlanInput<'a> {
    /// Draft revision.
    pub draft: RevisionId,
    /// Currently applied configuration, if any.
    pub applied: Option<&'a DesiredConfig>,
    /// Proposed configuration.
    pub proposed: &'a DesiredConfig,
    /// Field differences applied → proposed.
    pub diff: &'a [ConfigDiff],
}

/// Input of [`ApplyPipeline::steps`].
#[derive(Debug, Clone)]
pub struct ApplyInput {
    /// Draft revision being applied.
    pub draft: RevisionId,
    /// Previously applied revision and configuration (rollback target).
    pub previous: Option<(RevisionId, DesiredConfig)>,
    /// Target configuration.
    pub target: DesiredConfig,
    /// Secret values supplied with the draft (to store before use).
    pub secrets: SecretInputs,
    /// The approved plan.
    pub plan: Plan,
    /// Operator applying it.
    pub actor: Actor,
}

/// The apply pipeline implemented by the `config_security` area: it turns a
/// diff into planned impact steps and into executable operation steps in
/// dependency order (host topology → VM definition → guest config sections
/// → service reloads → enrollment aliases → fallback profile → verify).
#[async_trait]
pub trait ApplyPipeline: Send + Sync {
    /// Planned steps with their impact (CFG-001: shown before apply).
    async fn plan(&self, input: PlanInput<'_>) -> Result<Vec<PlanStep>, ApiError>;
    /// Executable steps (each with verify and, where possible, undo).
    async fn steps(&self, input: &ApplyInput) -> Result<Vec<Box<dyn OpStep>>, ApiError>;
}

/// Core pipeline used until an area provides the real one: it records the
/// revision only (no external effect).
#[derive(Debug, Default, Clone, Copy)]
pub struct RecordOnlyPipeline;

#[async_trait]
impl ApplyPipeline for RecordOnlyPipeline {
    async fn plan(&self, input: PlanInput<'_>) -> Result<Vec<PlanStep>, ApiError> {
        if input.diff.is_empty() {
            return Ok(Vec::new());
        }
        Ok(vec![PlanStep {
            name: "record".to_owned(),
            description: "record the configuration revision".to_owned(),
            impact: vop_contracts::api::ImpactKind::None,
            expected_interruption_ms: None,
            privileged: false,
        }])
    }

    async fn steps(&self, _input: &ApplyInput) -> Result<Vec<Box<dyn OpStep>>, ApiError> {
        Ok(Vec::new())
    }
}

/// Controller metadata of a revision (stored in `plan_json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Meta {
    status: RevisionStatus,
    base_applied: Option<RevisionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replaced_by: Option<RevisionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retry_operation: Option<OperationId>,
    #[serde(default)]
    plan: Option<Plan>,
    #[serde(default)]
    issues: Vec<ValidationIssue>,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    applied_at: Option<UtcTimestamp>,
}

struct Loaded {
    meta: Meta,
    config: DesiredConfig,
}

/// Kept by the activation alone, never available to a direct config apply.
pub(crate) struct ActivationApproval {
    draft: RevisionId,
    plan_hash: String,
    token: ApprovalToken,
}

/// A running activation can finish the apply it already authorized. This
/// cannot be cloned, serialized, or transferred to a different operation.
#[derive(Debug)]
pub(crate) struct ActivationGrant {
    draft: RevisionId,
    plan_hash: String,
    operation: OperationId,
}

fn is_live(s: RevisionStatus) -> bool {
    matches!(
        s,
        RevisionStatus::Draft | RevisionStatus::Validated | RevisionStatus::Planned
    )
}

fn rev_id(id: i64) -> RevisionId {
    RevisionId(u64::try_from(id).unwrap_or(0))
}

fn db_id(id: RevisionId) -> i64 {
    i64::try_from(id.0).unwrap_or(i64::MAX)
}

fn to_toml(c: &DesiredConfig) -> Result<String, ApiError> {
    toml::to_string(c).map_err(internal)
}

fn parse_toml(text: &str) -> Result<DesiredConfig, ApiError> {
    toml::from_str(text).map_err(|e| {
        ApiError::new(
            ApiErrorCode::BadRequest,
            format!("invalid configuration: {e}"),
        )
    })
}

fn to_json(c: &DesiredConfig) -> Result<serde_json::Value, ApiError> {
    serde_json::to_value(c).map_err(internal)
}

fn invalid_state(msg: impl Into<String>) -> ApiError {
    ApiError::new(ApiErrorCode::InvalidState, msg)
}

/// Builds the three-way diff of a conflict: `base` (what the draft was
/// based on), `ours` (the draft) and `theirs` (what is applied now).
pub fn three_way_diff(
    base: &serde_json::Value,
    ours: &serde_json::Value,
    theirs: &serde_json::Value,
) -> Vec<DiffEntry> {
    let mut out: BTreeMap<String, DiffEntry> = BTreeMap::new();
    for d in diff_json(base, ours) {
        out.insert(
            d.path.clone(),
            DiffEntry {
                path: d.path,
                base: d.before.clone(),
                ours: d.after,
                theirs: d.before,
            },
        );
    }
    for d in diff_json(base, theirs) {
        out.entry(d.path.clone())
            .and_modify(|e| e.theirs = d.after.clone())
            .or_insert(DiffEntry {
                path: d.path,
                base: d.before.clone(),
                ours: d.before,
                theirs: d.after,
            });
    }
    out.into_values().collect()
}

/// Proposal for a new installation behind an IPv4 router. Keep these
/// choices separate from the serde defaults used to read older revisions.
fn initial_configuration(resources: VmResources) -> DesiredConfig {
    let mut cfg = DesiredConfig {
        resources,
        ..DesiredConfig::default()
    };
    cfg.wan.v6 = Wan6::None;
    if let Some(lan) = &mut cfg.lan.untagged {
        lan.v4 = Some(Ipv4Net::new_assert(Ipv4Addr::new(10, 10, 10, 0), 24));
        lan.gw4 = Some(Ipv4Addr::new(10, 10, 10, 1));
        lan.v6 = None;
        if let Some(pool) = &mut lan.dhcp4 {
            pool.pool_start = Ipv4Addr::new(10, 10, 10, 100);
            pool.pool_end = Ipv4Addr::new(10, 10, 10, 199);
        }
    }
    cfg
}

/// Configuration transaction service.
pub struct ConfigTxn {
    db: Db,
    bus: Arc<EventBus>,
    clock: Arc<dyn Clock>,
    approvals: Arc<Approvals>,
    ops: Arc<OpsEngine>,
    initial_config: DesiredConfig,
    pipeline: RwLock<Arc<dyn ApplyPipeline>>,
    secrets: Mutex<HashMap<RevisionId, SecretInputs>>,
    tokens: Mutex<HashMap<RevisionId, ApprovalToken>>,
    applying: ApplySlot,
    /// Serialize checks and writes of editable revisions, including the
    /// publication of an asynchronously computed plan (CFG-001).
    editing: Mutex<()>,
    /// The controller's runtime root (DAT-001): set up by setup mode or the
    /// installer, never chosen in a configuration page. A new draft without
    /// `storage.runtime_root` gets it, so the wizard's drafts validate.
    runtime_root: RwLock<Option<PathBuf>>,
}

/// The revision whose apply operation is queued or running.
type ApplySlot = Arc<Mutex<Option<RevisionId>>>;

/// Holds the apply slot until the operation is submitted; released on
/// drop if the apply fails before that.
struct Reservation {
    slot: ApplySlot,
    armed: bool,
}

impl Reservation {
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.armed {
            *self.slot.lock() = None;
        }
    }
}

/// First step of every apply: once the operation holds the `guest-config`
/// domain lock, the applied revision must still be the draft's base.
struct BaseCheck {
    db: Db,
    base: Option<RevisionId>,
}

#[async_trait]
impl OpStep for BaseCheck {
    fn name(&self) -> String {
        "check-base".to_owned()
    }

    async fn run(&self, _cx: &StepCx) -> Result<(), StepError> {
        let current = self
            .db
            .with(|d| d.get_applied_state(APPLIED_COMPONENT))
            .map_err(|e| StepError::new(format!("cannot read the applied revision: {e}")))?
            .map(|s| rev_id(s.revision_id));
        if current == self.base {
            Ok(())
        } else {
            Err(StepError::new(format!(
                "conflict: revision {} was applied meanwhile; reload and re-plan the draft",
                current.unwrap_or(RevisionId::INITIAL)
            )))
        }
    }

    // A pure check: nothing to revert, so a later failure still rolls back
    // completely.
    fn undoable(&self) -> bool {
        true
    }

    async fn undo(&self, _cx: &StepCx) -> Result<(), StepError> {
        Ok(())
    }
}

impl std::fmt::Debug for ConfigTxn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigTxn").finish_non_exhaustive()
    }
}

impl ConfigTxn {
    /// Creates the service with the record-only pipeline.
    pub fn new(
        db: Db,
        bus: Arc<EventBus>,
        clock: Arc<dyn Clock>,
        approvals: Arc<Approvals>,
        ops: Arc<OpsEngine>,
        resources: VmResources,
    ) -> Self {
        ConfigTxn {
            db,
            bus,
            clock,
            approvals,
            ops,
            initial_config: initial_configuration(resources),
            pipeline: RwLock::new(Arc::new(RecordOnlyPipeline)),
            secrets: Mutex::new(HashMap::new()),
            tokens: Mutex::new(HashMap::new()),
            applying: Arc::new(Mutex::new(None)),
            editing: Mutex::new(()),
            runtime_root: RwLock::new(None),
        }
    }

    /// Records the controller's runtime root, which new drafts without
    /// `storage.runtime_root` receive (DAT-001).
    pub fn set_runtime_root(&self, path: Option<PathBuf>) {
        *self.runtime_root.write() = path;
    }

    /// The revision currently being applied, if any.
    pub fn applying(&self) -> Option<RevisionId> {
        *self.applying.lock()
    }

    fn busy_error(&self, slot: Option<RevisionId>) -> Option<ApiError> {
        if let Some(r) = slot {
            return Some(ApiError::new(
                ApiErrorCode::Conflict,
                format!("revision {r} is being applied; wait for it to finish and re-plan"),
            ));
        }
        self.ops.busy(ResourceDomain::GuestConfig).map(|op| {
            ApiError::new(
                ApiErrorCode::Conflict,
                format!(
                    "operation {op} is changing the guest configuration; try again when it ends"
                ),
            )
        })
    }

    /// Refuses while an apply or another guest-config operation runs.
    pub fn ensure_idle(&self) -> Result<(), ApiError> {
        match self.busy_error(self.applying()) {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Atomically claims the apply slot for `id`.
    fn reserve(&self, id: RevisionId) -> Result<Reservation, ApiError> {
        let mut slot = self.applying.lock();
        if let Some(e) = self.busy_error(*slot) {
            return Err(e);
        }
        *slot = Some(id);
        Ok(Reservation {
            slot: Arc::clone(&self.applying),
            armed: true,
        })
    }

    /// Installs the apply pipeline (done by the `config_security` area).
    pub fn set_pipeline(&self, p: Arc<dyn ApplyPipeline>) {
        *self.pipeline.write() = p;
    }

    fn pipeline(&self) -> Arc<dyn ApplyPipeline> {
        Arc::clone(&self.pipeline.read())
    }

    fn event(&self, revision: RevisionId, change: ConfigChange) {
        self.bus.publish(DomainEvent::Config(ConfigEvent {
            revision,
            change,
            ts: self.clock.now(),
        }));
    }

    fn load(&self, id: RevisionId) -> Result<Loaded, ApiError> {
        let row = self
            .db
            .with(|d| d.get_config_revision(db_id(id)))
            .map_err(|e| storage_error(&e))?
            .ok_or_else(|| {
                ApiError::new(ApiErrorCode::NotFound, format!("revision {id} not found"))
            })?;
        let meta = row
            .plan_json
            .as_deref()
            .and_then(|j| serde_json::from_str::<Meta>(j).ok())
            .unwrap_or_else(|| Meta {
                status: revision_status_to_api(row.status),
                base_applied: row.parent_id.map(rev_id),
                replaced_by: None,
                retry_operation: None,
                plan: None,
                issues: Vec::new(),
                summary: String::new(),
                applied_at: None,
            });
        let config = parse_toml(&row.toml)?;
        Ok(Loaded { meta, config })
    }

    fn store_meta(&self, id: RevisionId, meta: &Meta) -> Result<(), ApiError> {
        let json = serde_json::to_string(meta).map_err(internal)?;
        self.db
            .with(|d| {
                d.conn().execute(
                    "UPDATE config_revision SET plan_json = ?1 WHERE id = ?2",
                    params![json, db_id(id)],
                )
            })
            .map_err(internal)?;
        Ok(())
    }

    fn set_storage_status(
        &self,
        id: RevisionId,
        from: rec::RevisionStatus,
        to: rec::RevisionStatus,
    ) -> Result<(), ApiError> {
        self.db
            .with(|d| d.set_revision_status(db_id(id), from, to))
            .map_err(|e| storage_error(&e))
    }

    /// The applied revision and configuration, if any.
    pub fn applied(
        &self,
    ) -> Result<Option<(RevisionId, DesiredConfig, Option<UtcTimestamp>)>, ApiError> {
        let Some(state) = self
            .db
            .with(|d| d.get_applied_state(APPLIED_COMPONENT))
            .map_err(|e| storage_error(&e))?
        else {
            return Ok(None);
        };
        let id = rev_id(state.revision_id);
        let l = self.load(id)?;
        Ok(Some((
            id,
            l.config,
            Some(crate::clock::from_odt(state.applied_at)),
        )))
    }

    fn applied_id(&self) -> Result<Option<RevisionId>, ApiError> {
        Ok(self
            .db
            .with(|d| d.get_applied_state(APPLIED_COMPONENT))
            .map_err(|e| storage_error(&e))?
            .map(|s| rev_id(s.revision_id)))
    }

    /// `GET /config`: the applied configuration (defaults if none).
    pub fn view(&self) -> Result<ConfigView, ApiError> {
        Ok(match self.applied()? {
            Some((id, config, at)) => ConfigView {
                revision: Some(id),
                config,
                applied_at: at,
            },
            None => ConfigView {
                revision: None,
                config: self.initial_config.clone(),
                applied_at: None,
            },
        })
    }

    /// `GET /config/revisions`.
    pub fn revisions(&self) -> Result<RevisionList, ApiError> {
        let rows = self
            .db
            .with(|d| d.list_config_revisions(REVISION_LIST_LIMIT))
            .map_err(|e| storage_error(&e))?;
        let revisions = rows
            .iter()
            .map(|r| {
                let meta = r
                    .plan_json
                    .as_deref()
                    .and_then(|j| serde_json::from_str::<Meta>(j).ok());
                RevisionSummary {
                    id: rev_id(r.id),
                    status: meta
                        .as_ref()
                        .map_or(revision_status_to_api(r.status), |m| m.status),
                    parent: meta
                        .as_ref()
                        .map_or(r.parent_id.map(rev_id), |m| m.base_applied),
                    author: r.author_name.clone(),
                    created_at: crate::clock::from_odt(r.created_at),
                    applied_at: meta.as_ref().and_then(|m| m.applied_at),
                    summary: meta.map(|m| m.summary).unwrap_or_default(),
                }
            })
            .collect();
        Ok(RevisionList { revisions })
    }

    fn view_of(&self, id: RevisionId, l: &Loaded) -> DraftView {
        DraftView {
            id,
            base: l.meta.base_applied,
            replaced_by: l.meta.replaced_by,
            status: l.meta.status,
            config: l.config.clone(),
            issues: l.meta.issues.clone(),
        }
    }

    /// One draft.
    pub fn draft(&self, id: RevisionId) -> Result<DraftView, ApiError> {
        let l = self.load(id)?;
        Ok(self.view_of(id, &l))
    }

    fn insert(
        &self,
        actor: &Actor,
        mut config: DesiredConfig,
        meta: Meta,
        secrets: SecretInputs,
    ) -> Result<DraftView, ApiError> {
        let issues = validate_secret_inputs(&secrets);
        if has_errors(&issues) {
            return Err(ApiError::validation(issues));
        }
        config.revision = meta.base_applied.unwrap_or_default();
        if config.storage.runtime_root.is_none() {
            config
                .storage
                .runtime_root
                .clone_from(&self.runtime_root.read());
        }
        let toml = to_toml(&config)?;
        let json = serde_json::to_string(&meta).map_err(internal)?;
        let new = NewConfigRevision {
            author_uid: actor.uid,
            author_name: actor.user.clone(),
            toml,
            secret_refs: secrets.keys().map(|k| k.as_str().to_owned()).collect(),
            plan_json: Some(json),
        };
        let now = ts(self.clock.now());
        // The storage layer serializes inserts optimistically on the newest
        // revision id; retry once when another draft was created meanwhile.
        let mut attempt = 0;
        let row = loop {
            let head = self
                .db
                .with(|d| d.head_revision_id())
                .map_err(|e| storage_error(&e))?;
            match self.db.with(|d| d.insert_config_revision(head, &new, now)) {
                Ok(r) => break r,
                Err(vop_storage::StorageError::Conflict(_)) if attempt < 3 => attempt += 1,
                Err(e) => return Err(storage_error(&e)),
            }
        };
        let id = rev_id(row.id);
        if !secrets.is_empty() {
            self.secrets.lock().insert(id, secrets);
        }
        self.event(id, ConfigChange::DraftUpdated);
        Ok(DraftView {
            id,
            base: meta.base_applied,
            replaced_by: None,
            status: meta.status,
            config,
            issues: meta.issues,
        })
    }

    fn conflict(
        &self,
        base: Option<RevisionId>,
        ours: &DesiredConfig,
    ) -> Result<ApiError, ApiError> {
        let base_cfg = match base {
            Some(b) => self.load(b)?.config,
            None => DesiredConfig::default(),
        };
        let (current, theirs) = match self.applied()? {
            Some((id, c, _)) => (id, c),
            None => (RevisionId::INITIAL, DesiredConfig::default()),
        };
        let diff = three_way_diff(&to_json(&base_cfg)?, &to_json(ours)?, &to_json(&theirs)?);
        Ok(ApiError::conflict(ConflictBody {
            base_revision: base.unwrap_or(RevisionId::INITIAL),
            current_revision: current,
            diff,
        }))
    }

    fn check_base(&self, l: &Loaded) -> Result<(), ApiError> {
        if l.meta.base_applied != self.applied_id()? {
            return Err(self.conflict(l.meta.base_applied, &l.config)?);
        }
        Ok(())
    }

    /// `POST /config/drafts`.
    pub fn create_draft(&self, actor: &Actor, req: CreateDraft) -> Result<DraftView, ApiError> {
        let _edit = self.editing.lock();
        self.create_draft_locked(actor, req, None)
    }

    // Keep the check for newer proposals and the retry insert under one edit lock.
    fn create_draft_locked(
        &self,
        actor: &Actor,
        req: CreateDraft,
        retry_operation: Option<OperationId>,
    ) -> Result<DraftView, ApiError> {
        let applied = self.applied()?;
        let applied_id = applied.as_ref().map(|(id, ..)| *id);
        if let Some(b) = req.base
            && Some(b) != applied_id
        {
            let ours = req.config.clone().unwrap_or_default();
            return Err(self.conflict(Some(b), &ours)?);
        }
        let config = req
            .config
            .or_else(|| applied.map(|(_, c, _)| c))
            .unwrap_or_else(|| self.initial_config.clone());
        let meta = Meta {
            status: RevisionStatus::Draft,
            base_applied: applied_id,
            replaced_by: None,
            retry_operation,
            plan: None,
            issues: Vec::new(),
            summary: format!("draft by {}", actor.user),
            applied_at: None,
        };
        self.insert(actor, config, meta, req.secrets)
    }

    /// `PATCH /config/drafts/{id}`: creates a new draft from the merge
    /// patch and supersedes the patched one.
    pub fn patch_draft(
        &self,
        actor: &Actor,
        id: RevisionId,
        req: PatchDraft,
    ) -> Result<DraftView, ApiError> {
        if req.expected != id {
            return Err(ApiError::new(
                ApiErrorCode::Conflict,
                format!("expected draft {} but patching {id}", req.expected),
            ));
        }
        let _edit = self.editing.lock();
        let l = self.load(id)?;
        if !is_live(l.meta.status) {
            return Err(ApiError::new(
                ApiErrorCode::Conflict,
                format!("draft {id} is {:?}; reload the newest draft", l.meta.status),
            ));
        }
        let mut json = to_json(&l.config)?;
        json_merge_patch(&mut json, &req.patch);
        let config: DesiredConfig = serde_json::from_value(json).map_err(|e| {
            ApiError::new(
                ApiErrorCode::BadRequest,
                format!("invalid configuration patch: {e}"),
            )
        })?;
        let mut secrets = self.secrets.lock().get(&id).cloned().unwrap_or_default();
        secrets.extend(req.secrets);
        let meta = Meta {
            status: RevisionStatus::Draft,
            base_applied: l.meta.base_applied,
            replaced_by: None,
            retry_operation: None,
            plan: None,
            issues: Vec::new(),
            summary: format!("draft by {} (from {id})", actor.user),
            applied_at: None,
        };
        let view = self.insert(actor, config, meta, secrets)?;
        let mut old = l.meta;
        old.status = RevisionStatus::Discarded;
        old.replaced_by = Some(view.id);
        old.summary = format!("superseded by {}", view.id);
        self.store_meta(id, &old)?;
        self.secrets.lock().remove(&id);
        Ok(view)
    }

    fn live(&self, id: RevisionId) -> Result<Loaded, ApiError> {
        let l = self.load(id)?;
        if !is_live(l.meta.status) {
            return Err(invalid_state(format!(
                "revision {id} is not an editable draft ({:?})",
                l.meta.status
            )));
        }
        Ok(l)
    }

    fn issues_of(&self, id: RevisionId, config: &DesiredConfig) -> Vec<ValidationIssue> {
        let mut issues = config.validate();
        if let Some(s) = self.secrets.lock().get(&id) {
            issues.extend(validate_secret_inputs(s));
        }
        issues
    }

    /// `POST /config/drafts/{id}/validate`.
    pub fn validate(&self, id: RevisionId) -> Result<ValidationReport, ApiError> {
        let _edit = self.editing.lock();
        let l = self.live(id)?;
        let issues = self.issues_of(id, &l.config);
        let report = ValidationReport::from_issues(issues);
        let mut meta = l.meta;
        meta.issues.clone_from(&report.issues);
        if report.valid && meta.status == RevisionStatus::Draft {
            meta.status = RevisionStatus::Validated;
        }
        self.store_meta(id, &meta)?;
        Ok(report)
    }

    /// `POST /config/drafts/{id}/plan`.
    pub async fn plan(&self, id: RevisionId) -> Result<Plan, ApiError> {
        let l = self.live(id)?;
        self.check_base(&l)?;
        let issues = self.issues_of(id, &l.config);
        if has_errors(&issues) {
            let _edit = self.editing.lock();
            let mut meta = self.live(id)?.meta;
            meta.issues = issues.clone();
            self.store_meta(id, &meta)?;
            return Err(ApiError::validation(issues));
        }
        let applied = self.applied()?;
        let applied_cfg = applied.as_ref().map(|(_, c, _)| c);
        let before = to_json(applied_cfg.unwrap_or(&DesiredConfig::default()))?;
        let mut proposed = to_json(&l.config)?;
        // The revision pointer is bookkeeping, not a configuration change.
        if let (Some(p), Some(b)) = (proposed.as_object_mut(), before.as_object())
            && let Some(r) = b.get("revision")
        {
            p.insert("revision".to_owned(), r.clone());
        }
        let diff = diff_json(&before, &proposed);
        let steps = self
            .pipeline()
            .plan(PlanInput {
                draft: id,
                applied: applied_cfg,
                proposed: &l.config,
                diff: &diff,
            })
            .await?;
        let plan_hash =
            canonical_hash(&(id, l.meta.base_applied, &diff, &steps)).map_err(internal)?;
        let plan = Plan {
            draft: id,
            base: l.meta.base_applied,
            diff,
            steps,
            plan_hash,
            requires_approval: true,
            host_access: None,
        };
        // A patch, approval, discard or another apply can finish while the
        // pipeline computes impact. Never revive the old revision.
        let _edit = self.editing.lock();
        let current = self.live(id)?;
        self.check_base(&current)?;
        let mut meta = current.meta;
        meta.issues = issues;
        meta.plan = Some(plan.clone());
        meta.status = RevisionStatus::Planned;
        meta.summary = format!(
            "{} change(s), impact {:?}",
            plan.diff.len(),
            plan.max_impact()
        );
        self.store_meta(id, &meta)?;
        Ok(plan)
    }

    /// `POST /config/drafts/{id}/approve`: the operator approves the exact
    /// plan; disruptive plans need the typed phrase `APPLY`.
    pub fn approve(
        &self,
        actor: &Actor,
        id: RevisionId,
        req: &ApproveDraft,
    ) -> Result<(), ApiError> {
        let _edit = self.editing.lock();
        let token = self.approve_locked(actor, id, req)?;
        self.tokens.lock().insert(id, token);
        self.event(id, ConfigChange::Approved);
        Ok(())
    }

    pub(crate) fn approve_activation(
        &self,
        actor: &Actor,
        id: RevisionId,
        req: &ApproveDraft,
    ) -> Result<ActivationApproval, ApiError> {
        let _edit = self.editing.lock();
        let token = self.approve_locked(actor, id, req)?;
        self.event(id, ConfigChange::Approved);
        Ok(ActivationApproval {
            draft: id,
            plan_hash: req.plan_hash.clone(),
            token,
        })
    }

    fn approve_locked(
        &self,
        actor: &Actor,
        id: RevisionId,
        req: &ApproveDraft,
    ) -> Result<ApprovalToken, ApiError> {
        let l = self.load(id)?;
        if l.meta.status != RevisionStatus::Planned {
            return Err(invalid_state(format!(
                "revision {id} must be planned before approval"
            )));
        }
        let plan = l
            .meta
            .plan
            .clone()
            .ok_or_else(|| invalid_state("no plan computed"))?;
        if plan.plan_hash != req.plan_hash {
            return Err(ApiError::new(
                ApiErrorCode::Conflict,
                "the plan changed; review the new plan",
            ));
        }
        self.check_base(&l)?;
        self.ensure_idle()?;
        if plan.is_disruptive() && !confirm::matches(req.confirmation.as_deref(), confirm::APPLY) {
            return Err(ApiError::validation(vec![ValidationIssue {
                path: "confirmation".to_owned(),
                severity: IssueSeverity::Error,
                message: format!(
                    "this plan interrupts forwarding; type {} to approve it",
                    confirm::APPLY
                ),
                req: "CFG-001".to_owned(),
            }]));
        }
        let subject = ApprovalSubject::ConfigPlan {
            draft: id,
            plan_hash: plan.plan_hash.clone(),
        };
        let token = self.approvals.authorize_action(
            actor,
            ApprovalKind::ConfigApply,
            &subject,
            &format!("apply revision {id}"),
        )?;
        self.set_storage_status(
            id,
            rec::RevisionStatus::Draft,
            rec::RevisionStatus::Approved,
        )?;
        let mut meta = l.meta;
        meta.status = RevisionStatus::Approved;
        self.store_meta(id, &meta)?;
        Ok(token)
    }

    fn approved_plan(&self, id: RevisionId, plan_hash: &str) -> Result<(Loaded, Plan), ApiError> {
        let l = self.load(id)?;
        if l.meta.status != RevisionStatus::Approved {
            return Err(ApiError::new(
                ApiErrorCode::ApprovalRequired,
                format!("revision {id} has not been approved"),
            ));
        }
        let plan = l
            .meta
            .plan
            .clone()
            .ok_or_else(|| invalid_state("no plan computed"))?;
        if plan.draft != id || plan.base != l.meta.base_applied || plan.plan_hash != plan_hash {
            return Err(ApiError::new(
                ApiErrorCode::Conflict,
                "the approved plan differs from the requested one",
            ));
        }
        self.check_base(&l)?;
        Ok((l, plan))
    }

    /// Consume the token while it is fresh, before any host changes. An
    /// activation that waited too long in the queue must still fail.
    pub(crate) fn begin_activation(
        &self,
        operation: OperationId,
        approval: ActivationApproval,
    ) -> Result<ActivationGrant, ApiError> {
        let (_, plan) = self.approved_plan(approval.draft, &approval.plan_hash)?;
        self.approvals.verify(
            &approval.token,
            &ApprovalSubject::ConfigPlan {
                draft: plan.draft,
                plan_hash: plan.plan_hash,
            },
        )?;
        Ok(ActivationGrant {
            draft: approval.draft,
            plan_hash: approval.plan_hash,
            operation,
        })
    }

    pub(crate) async fn apply_activation(
        &self,
        actor: &Actor,
        operation: OperationId,
        grant: ActivationGrant,
    ) -> Result<OperationId, ApiError> {
        if grant.operation != operation {
            return Err(ApiError::new(
                ApiErrorCode::ApprovalInvalid,
                "the plan belongs to a different activation",
            ));
        }
        let (l, plan) = self.approved_plan(grant.draft, &grant.plan_hash)?;
        let reservation = self.reserve(grant.draft)?;
        self.submit_apply(actor, Origin::System, l, plan, reservation)
            .await
    }

    /// `POST /config/drafts/{id}/apply`: starts the apply operation.
    pub async fn apply(
        &self,
        actor: &Actor,
        origin: Origin,
        id: RevisionId,
        req: &ApplyDraft,
    ) -> Result<OperationId, ApiError> {
        let (l, plan) = self.approved_plan(id, &req.plan_hash)?;
        let (token, reservation) = {
            // An unrelated direct apply must not even briefly claim the
            // activation's apply slot. Keep direct tokens on a busy slot.
            let mut tokens = self.tokens.lock();
            let Entry::Occupied(token) = tokens.entry(id) else {
                return Err(ApiError::new(
                    ApiErrorCode::ApprovalInvalid,
                    "no direct apply approval is available for this revision",
                ));
            };
            let reservation = self.reserve(id)?;
            (token.remove(), reservation)
        };
        let subject = ApprovalSubject::ConfigPlan {
            draft: id,
            plan_hash: plan.plan_hash.clone(),
        };
        self.approvals.verify(&token, &subject)?;
        self.submit_apply(actor, origin, l, plan, reservation).await
    }

    async fn submit_apply(
        &self,
        actor: &Actor,
        origin: Origin,
        l: Loaded,
        plan: Plan,
        reservation: Reservation,
    ) -> Result<OperationId, ApiError> {
        let id = plan.draft;
        let previous = self.applied()?.map(|(rid, c, _)| (rid, c));
        let input = ApplyInput {
            draft: id,
            previous: previous.clone(),
            target: l.config.clone(),
            secrets: self.secrets.lock().get(&id).cloned().unwrap_or_default(),
            plan,
            actor: actor.clone(),
        };
        let mut steps: Vec<Box<dyn OpStep>> = vec![Box::new(BaseCheck {
            db: self.db.clone(),
            base: l.meta.base_applied,
        })];
        steps.extend(self.pipeline().steps(&input).await?);
        let mut meta = l.meta;
        // Recorded when the operation cannot be started: the approval was
        // consumed, so the revision ends Failed (meta and storage) instead
        // of staying Applying forever.
        let mut not_started = meta.clone();
        not_started.status = RevisionStatus::Failed;
        meta.status = RevisionStatus::Applying;
        self.store_meta(id, &meta)?;
        let finish = Finisher {
            db: self.db.clone(),
            bus: Arc::clone(&self.bus),
            clock: Arc::clone(&self.clock),
            id,
            previous: previous.map(|(p, _)| p),
            meta,
            slot: Arc::clone(&self.applying),
        };
        let spec = OpSpec::new("config.apply", ResourceDomain::GuestConfig)
            .by(Some(actor.clone()), origin)
            .steps(steps)
            .on_finish(move |op| finish.run(op));
        let op = match self.ops.submit(spec) {
            Ok(op) => op,
            Err(e) => {
                self.revert_not_started(id, &not_started);
                return Err(e);
            }
        };
        reservation.disarm();
        self.secrets.lock().remove(&id);
        Ok(op)
    }

    /// Marks an approved revision whose apply operation could not be
    /// started as failed (meta and storage status): nothing was changed and
    /// the operator re-plans from a new draft. Best effort: the submit
    /// error is what the caller reports.
    fn revert_not_started(&self, id: RevisionId, meta: &Meta) {
        if let Err(e) = self.set_storage_status(
            id,
            rec::RevisionStatus::Approved,
            rec::RevisionStatus::Failed,
        ) {
            tracing::warn!(revision = %id, error = %e, "resetting the revision status failed");
        }
        if let Err(e) = self.store_meta(id, meta) {
            tracing::warn!(revision = %id, error = %e, "resetting the revision failed");
        }
        self.secrets.lock().remove(&id);
        self.event(id, ConfigChange::Failed);
    }

    /// `POST /config/drafts/{id}/discard`.
    pub fn discard(&self, id: RevisionId) -> Result<(), ApiError> {
        let _edit = self.editing.lock();
        let l = self.live(id)?;
        let mut meta = l.meta;
        meta.status = RevisionStatus::Discarded;
        self.store_meta(id, &meta)?;
        self.secrets.lock().remove(&id);
        self.event(id, ConfigChange::DraftDiscarded);
        Ok(())
    }

    /// The failed activation that produced this retry, including after restart.
    pub(crate) fn retry_operation(&self, id: RevisionId) -> Result<Option<OperationId>, ApiError> {
        Ok(self.load(id)?.meta.retry_operation)
    }

    /// Preserve the operator's settings in a fresh, unapproved draft when
    /// provisioning or the nested apply fails. Keep the apply outcome on
    /// the original revision and leave any newer proposal alone.
    pub(crate) fn activation_failed(
        &self,
        actor: &Actor,
        id: RevisionId,
        operation: Option<OperationId>,
    ) -> Result<(), ApiError> {
        let _edit = self.editing.lock();
        let l = self.load(id)?;
        let mut meta = l.meta;
        if meta.replaced_by.is_some() {
            return Ok(());
        }
        match meta.status {
            // An activation owns its approval from submission, even if it
            // already consumed the token or never reached its first step.
            RevisionStatus::Approved if self.applying() != Some(id) => {
                self.tokens.lock().remove(&id);
                self.set_storage_status(
                    id,
                    rec::RevisionStatus::Approved,
                    rec::RevisionStatus::Failed,
                )?;
                meta.status = RevisionStatus::Failed;
                meta.summary = "activation stopped before applying settings".into();
                self.store_meta(id, &meta)?;
                self.event(id, ConfigChange::Failed);
            }
            // The apply already consumed the approval and recorded its outcome.
            RevisionStatus::Failed | RevisionStatus::RolledBack => {}
            _ => return Ok(()),
        }
        let secrets = self.secrets.lock().remove(&id).unwrap_or_default();
        if meta.base_applied != self.applied_id()?
            || self.revisions()?.revisions.iter().any(|r| {
                r.id > id
                    && (is_live(r.status)
                        || matches!(
                            r.status,
                            RevisionStatus::Approved | RevisionStatus::Applying
                        ))
            })
        {
            return Ok(());
        }
        let replacement = self.create_draft_locked(
            actor,
            CreateDraft {
                base: meta.base_applied,
                config: Some(l.config),
                secrets,
            },
            operation,
        )?;
        meta.replaced_by = Some(replacement.id);
        self.store_meta(id, &meta)
    }

    /// Discards a draft the controller created for a one-shot change
    /// (for example `PUT /ids/mode`) that was not started: like
    /// [`Self::discard`], but an approved draft is discarded too and its
    /// unused approval dropped. Applying or finished revisions are left
    /// alone.
    pub fn abandon(&self, id: RevisionId) -> Result<(), ApiError> {
        let _edit = self.editing.lock();
        let l = self.load(id)?;
        if !is_live(l.meta.status) && l.meta.status != RevisionStatus::Approved {
            return Err(invalid_state(format!(
                "revision {id} cannot be abandoned ({:?})",
                l.meta.status
            )));
        }
        if l.meta.status == RevisionStatus::Approved {
            // Keep the storage status from saying "approved" (readers that
            // fall back to it, backups, exports). The storage state machine
            // only leaves Approved for Applied or Failed; Failed is the
            // terminal "never applied" state.
            self.set_storage_status(
                id,
                rec::RevisionStatus::Approved,
                rec::RevisionStatus::Failed,
            )?;
        }
        let mut meta = l.meta;
        meta.status = RevisionStatus::Discarded;
        self.store_meta(id, &meta)?;
        self.secrets.lock().remove(&id);
        self.tokens.lock().remove(&id);
        self.event(id, ConfigChange::DraftDiscarded);
        Ok(())
    }

    /// `POST /config/import`: validated through the same draft path.
    pub fn import(&self, actor: &Actor, req: &ImportConfig) -> Result<DraftView, ApiError> {
        let config: DesiredConfig = match req.format {
            ConfigFormat::Toml => parse_toml(&req.content)?,
            ConfigFormat::Json => serde_json::from_str(&req.content).map_err(|e| {
                ApiError::new(
                    ApiErrorCode::BadRequest,
                    format!("invalid configuration: {e}"),
                )
            })?,
        };
        let mut view = self.create_draft(
            actor,
            CreateDraft {
                base: None,
                config: Some(config),
                secrets: BTreeMap::new(),
            },
        )?;
        view.issues = view.config.validate();
        Ok(view)
    }

    /// `GET /config/export`: the applied configuration, secret-free
    /// (secrets appear only as references).
    pub fn export(&self, format: ConfigFormat) -> Result<String, ApiError> {
        let view = self.view()?;
        match format {
            ConfigFormat::Toml => to_toml(&view.config),
            ConfigFormat::Json => serde_json::to_string_pretty(&view.config).map_err(internal),
        }
    }
}

/// Marks the revision applied or failed when the apply operation ends.
struct Finisher {
    db: Db,
    bus: Arc<EventBus>,
    clock: Arc<dyn Clock>,
    id: RevisionId,
    previous: Option<RevisionId>,
    meta: Meta,
    slot: ApplySlot,
}

impl Finisher {
    fn run(self, op: &Operation) {
        self.record(op);
        let mut slot = self.slot.lock();
        if *slot == Some(self.id) {
            *slot = None;
        }
    }

    fn record(&self, op: &Operation) {
        let now = self.clock.now();
        let mut meta = self.meta.clone();
        let (to, status, change) = match op.state {
            OperationState::Succeeded => (
                rec::RevisionStatus::Applied,
                RevisionStatus::Applied,
                ConfigChange::Applied,
            ),
            OperationState::RolledBack => (
                rec::RevisionStatus::Failed,
                RevisionStatus::RolledBack,
                ConfigChange::RolledBack,
            ),
            _ => (
                rec::RevisionStatus::Failed,
                RevisionStatus::Failed,
                ConfigChange::Failed,
            ),
        };
        meta.status = status;
        if status == RevisionStatus::Applied {
            meta.applied_at = Some(now);
        }
        let id = db_id(self.id);
        let result = self.db.with(|d| -> Result<(), vop_storage::StorageError> {
            d.set_revision_status(id, rec::RevisionStatus::Approved, to)?;
            if status == RevisionStatus::Applied {
                d.record_applied_state(APPLIED_COMPONENT, id, "applied", None, ts(now))?;
            }
            let json = serde_json::to_string(&meta)
                .map_err(|e| vop_storage::StorageError::InvalidInput(e.to_string()))?;
            d.conn().execute(
                "UPDATE config_revision SET plan_json = ?1 WHERE id = ?2",
                params![json, id],
            )?;
            if let (RevisionStatus::Applied, Some(prev)) = (status, self.previous)
                && let Some(row) = d.get_config_revision(db_id(prev))?
                && let Some(mut m) = row
                    .plan_json
                    .as_deref()
                    .and_then(|j| serde_json::from_str::<Meta>(j).ok())
            {
                m.status = RevisionStatus::Superseded;
                let j = serde_json::to_string(&m)
                    .map_err(|e| vop_storage::StorageError::InvalidInput(e.to_string()))?;
                d.conn().execute(
                    "UPDATE config_revision SET plan_json = ?1 WHERE id = ?2",
                    params![j, row.id],
                )?;
            }
            Ok(())
        });
        if let Err(e) = result {
            tracing::error!(error = %e, revision = %self.id, "revision outcome not recorded");
        }
        self.bus.publish(DomainEvent::Config(ConfigEvent {
            revision: self.id,
            change,
            ts: now,
        }));
    }
}

#[cfg(test)]
mod tests;
