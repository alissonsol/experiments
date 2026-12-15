//! Requirements: APP-002, CFG-001, UPD-002, VM-002, CERT-005, SEC-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d9994e-e79b-47fd-bc71-c900c3905c8d
//!
//! Operator approvals (design 4.3, 7.3). An approval request is bound to
//! the hash of its exact subject — a privileged operation
//! (`sha256(canonical_json(op))`, the hash the privileged helper re-checks),
//! a configuration plan or another subject — and expires (default 5 min).
//! When an authenticated operator approves it, the controller mints an
//! [`ApprovalToken`]: an HMAC-SHA256 with the key shared only with
//! `vopnsense-privileged` (loaded from the systemd credential), bound to the
//! same hash, single use, valid for 5 minutes. A token is minted only
//! once per approval. An authenticated operator action that is itself the
//! approval (for example "Apply" with typed confirmation) is recorded as an
//! approval decided by that operator ([`Approvals::authorize_action`]).
//!
//! Approvals are persisted in the `approval` table; pending ones create an
//! attention item (D11) and update the pending count of the state snapshot.
//! The table has no "expired" decision: an undecided row whose `expires_at`
//! has passed is expired. Pending requests do not survive a controller
//! restart (their continuations live in memory), so
//! [`Approvals::expire_orphaned`] ends them at start by moving their expiry
//! to the restart time.
//!
//! Typed confirmation (design 7.3 step 3): a disruptive approval is
//! confirmed either with its impact text, exactly as
//! `vop_domain::approval::Approval::decide` checks, or with the fixed phrase
//! [`confirm::APPROVE`] that both GUIs send (`CONFIRMATION_PHRASES.approve`
//! in `ui/shared/src/generated/constants.ts`, generated from
//! `vop_contracts::confirm`).
//! The phrase stands for the impact text that the GUI shows next to it.

use crate::attention::AttentionService;
use crate::clock::Clock;
use crate::confirm;
use crate::convert::{actor_text, approval_kind_text, decision_to_storage, ts};
use crate::db::Db;
use crate::error::{internal, storage_error};
use crate::state::StateService;
use futures::future::BoxFuture;
use parking_lot::Mutex;
use serde::Serialize;
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use vop_contracts::api::{ApprovalDecisionRequest, ApprovalDecisionResponse};
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_contracts::privileged::{
    APPROVAL_TTL_MS, ApprovalKey, ApprovalPurpose, ApprovalToken, PolicyGrant, PrivOp, ReplayGuard,
    canonical_hash, op_hash,
};
use vop_domain::approval::{Approval, ApprovalDecision, ApprovalError, ApprovalKind};
use vop_domain::ids::{Actor, ApprovalId, OperationId, RevisionId};
use vop_domain::validation::{IssueSeverity, ValidationIssue};
use vop_storage::db::records::NewAudit;

/// Default lifetime of an approval request (design 4.3: 5 minutes).
pub const DEFAULT_REQUEST_TTL_MS: i64 = APPROVAL_TTL_MS;
/// Name of the systemd credential holding the shared approval key.
pub const APPROVAL_CREDENTIAL: &str = "vopnsense-approval";

/// What an approval authorizes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "subject", rename_all = "snake_case")]
pub enum ApprovalSubject {
    /// One exact privileged operation (re-checked by the helper).
    PrivOp {
        /// Operation.
        op: PrivOp,
    },
    /// A configuration plan (checked by the controller before apply).
    ConfigPlan {
        /// Draft revision.
        draft: RevisionId,
        /// Plan hash.
        plan_hash: String,
    },
    /// Any other subject, identified by kind and canonical JSON.
    Other {
        /// Approval kind.
        kind: ApprovalKind,
        /// Subject.
        value: serde_json::Value,
    },
}

impl ApprovalSubject {
    /// Token purpose for this subject (domain separation).
    pub fn purpose(&self) -> ApprovalPurpose {
        match self {
            ApprovalSubject::PrivOp { .. } => ApprovalPurpose::PrivOp,
            ApprovalSubject::ConfigPlan { .. } => ApprovalPurpose::ConfigPlan,
            ApprovalSubject::Other { .. } => ApprovalPurpose::Other,
        }
    }

    /// Hex SHA-256 of the canonical subject. For privileged operations this
    /// is exactly `op_hash(op)`, the value the helper verifies.
    pub fn hash(&self) -> Result<String, ApiError> {
        match self {
            ApprovalSubject::PrivOp { op } => op_hash(op),
            other => canonical_hash(other),
        }
        .map_err(internal)
    }

    fn issue(
        &self,
        key: &ApprovalKey,
        now: vop_domain::UtcTimestamp,
    ) -> Result<ApprovalToken, ApiError> {
        match self {
            ApprovalSubject::PrivOp { op } => ApprovalToken::issue_op(key, op, now),
            other => ApprovalToken::issue(key, other.purpose(), other, now),
        }
        .map_err(internal)
    }
}

/// Code run when an approval is granted; returns the operation it started.
pub type Continuation = Box<
    dyn FnOnce(ApprovalToken) -> BoxFuture<'static, Result<Option<OperationId>, ApiError>> + Send,
>;

/// A new approval request.
#[derive(Debug, Clone)]
pub struct ApprovalRequest {
    /// Kind.
    pub kind: ApprovalKind,
    /// Exact subject.
    pub subject: ApprovalSubject,
    /// One-line summary shown in the GUI.
    pub summary: String,
    /// Disruptive approvals require the typed phrase [`confirm::APPROVE`].
    pub disruptive: bool,
    /// Impact statement.
    pub impact: Option<String>,
    /// Requesting operator (None for the controller itself).
    pub requested_by: Option<Actor>,
    /// Lifetime override (ms).
    pub ttl_ms: Option<i64>,
}

struct Entry {
    approval: Approval,
    subject: ApprovalSubject,
    continuation: Option<Continuation>,
    token_issued: bool,
}

/// Loads the approval key: at least 64 hex characters, file not accessible
/// by other users (the same rule as the privileged helper).
pub fn load_key(path: &Path) -> Result<ApprovalKey, String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("cannot read approval key {}: {e}", path.display()))?;
    if meta.permissions().mode() & 0o007 != 0 {
        return Err(format!(
            "approval key {} must not be accessible by other users",
            path.display()
        ));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read approval key {}: {e}", path.display()))?;
    let bytes = hex::decode(text.trim())
        .map_err(|_| format!("approval key {} is not hexadecimal", path.display()))?;
    ApprovalKey::new(bytes).map_err(|e| format!("approval key {}: {e}", path.display()))
}

/// A random key for setup mode and tests (no helper shares it).
pub fn ephemeral_key() -> Result<ApprovalKey, ApiError> {
    use rand::Rng;
    let mut bytes = vec![0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    ApprovalKey::new(bytes).map_err(internal)
}

/// Approval service.
pub struct Approvals {
    db: Db,
    attention: Arc<AttentionService>,
    state: Arc<StateService>,
    clock: Arc<dyn Clock>,
    key: ApprovalKey,
    entries: Mutex<HashMap<ApprovalId, Entry>>,
    replay: Mutex<ReplayGuard>,
}

impl std::fmt::Debug for Approvals {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Approvals")
            .field("pending", &self.entries.lock().len())
            .finish_non_exhaustive()
    }
}

fn map_decide_error(e: ApprovalError) -> ApiError {
    match e {
        ApprovalError::AlreadyDecided => {
            ApiError::new(ApiErrorCode::Conflict, "approval already decided")
        }
        ApprovalError::Expired => ApiError::new(ApiErrorCode::InvalidState, "approval expired"),
        ApprovalError::ConfirmationMismatch => ApiError::validation(vec![ValidationIssue {
            path: "confirmation".to_owned(),
            severity: IssueSeverity::Error,
            message: format!(
                "type {} to approve this disruptive change",
                confirm::APPROVE
            ),
            req: "CFG-001".to_owned(),
        }]),
    }
}

impl Approvals {
    /// Creates the service.
    pub fn new(
        db: Db,
        attention: Arc<AttentionService>,
        state: Arc<StateService>,
        clock: Arc<dyn Clock>,
        key: ApprovalKey,
    ) -> Self {
        Approvals {
            db,
            attention,
            state,
            clock,
            key,
            entries: Mutex::new(HashMap::new()),
            replay: Mutex::new(ReplayGuard::new()),
        }
    }

    /// The shared key (used by the privileged client for policy grants).
    pub fn key(&self) -> &ApprovalKey {
        &self.key
    }

    fn refresh_pending(&self) {
        let now = self.clock.now();
        let n = self
            .entries
            .lock()
            .values()
            .filter(|e| e.approval.is_pending(now))
            .count();
        self.state
            .set_pending_approvals(u32::try_from(n).unwrap_or(u32::MAX));
    }

    /// Records a pending approval request (persisted, attention item,
    /// pending count). `continuation` runs when it is approved.
    pub fn request(
        &self,
        req: ApprovalRequest,
        continuation: Option<Continuation>,
    ) -> Result<Approval, ApiError> {
        let now = self.clock.now();
        let hash = req.subject.hash()?;
        let ttl = req.ttl_ms.unwrap_or(DEFAULT_REQUEST_TTL_MS).max(1);
        let row = self
            .db
            .with(|d| {
                d.insert_approval(
                    &approval_kind_text(req.kind),
                    &hash,
                    &actor_text(req.requested_by.as_ref()),
                    time::Duration::milliseconds(ttl),
                    ts(now),
                )
            })
            .map_err(|e| storage_error(&e))?;
        let approval = Approval {
            id: ApprovalId::from_uuid(row.id),
            kind: req.kind,
            subject_hash: hash,
            summary: req.summary,
            disruptive: req.disruptive,
            impact: req.impact,
            requested_at: now,
            requested_by: req.requested_by,
            decided_at: None,
            decided_by: None,
            decision: None,
            expires_at: now.plus_millis(ttl),
        };
        self.entries.lock().insert(
            approval.id,
            Entry {
                approval: approval.clone(),
                subject: req.subject,
                continuation,
                token_issued: false,
            },
        );
        if let Err(e) = self.attention.approval_required(&approval) {
            tracing::warn!(error = %e, "attention item for approval not recorded");
        }
        self.refresh_pending();
        Ok(approval)
    }

    /// Pending (undecided, unexpired) approvals, oldest first.
    pub fn pending(&self) -> Vec<Approval> {
        let now = self.clock.now();
        let mut list: Vec<Approval> = self
            .entries
            .lock()
            .values()
            .filter(|e| e.approval.is_pending(now))
            .map(|e| e.approval.clone())
            .collect();
        list.sort_by_key(|a| a.requested_at);
        self.refresh_pending();
        list
    }

    /// One approval (any state).
    pub fn get(&self, id: ApprovalId) -> Option<Approval> {
        self.entries.lock().get(&id).map(|e| e.approval.clone())
    }

    /// Decides an approval as `actor`. Disruptive approvals require the
    /// typed phrase [`confirm::APPROVE`]. Approval runs the continuation (if
    /// any) with a freshly minted token.
    pub async fn decide(
        &self,
        id: ApprovalId,
        decision: ApprovalDecision,
        actor: &Actor,
        req: &ApprovalDecisionRequest,
    ) -> Result<ApprovalDecisionResponse, ApiError> {
        let now = self.clock.now();
        let (token, continuation) = {
            let mut entries = self.entries.lock();
            let entry = entries.get_mut(&id).ok_or_else(|| {
                ApiError::new(ApiErrorCode::NotFound, format!("approval {id} not found"))
            })?;
            let expected = entry
                .approval
                .impact
                .clone()
                .unwrap_or_else(|| entry.approval.summary.clone());
            let typed = if confirm::matches(req.confirmation.as_deref(), confirm::APPROVE) {
                Some(expected.as_str())
            } else {
                req.confirmation.as_deref()
            };
            let mut updated = entry.approval.clone();
            let result = updated.decide(decision, actor.clone(), now, typed);
            if updated.decision == Some(ApprovalDecision::Expired) {
                entry.approval = updated.clone();
            }
            result.map_err(map_decide_error)?;
            let stored = decision_to_storage(decision)
                .ok_or_else(|| ApiError::new(ApiErrorCode::BadRequest, "invalid decision"))?;
            self.db
                .with(|d| {
                    d.decide_approval(*id.as_uuid(), &actor_text(Some(actor)), stored, ts(now))
                })
                .map_err(|e| storage_error(&e))?;
            entry.approval = updated;
            match (decision, entry.continuation.take()) {
                (ApprovalDecision::Approved, Some(c)) => {
                    entry.token_issued = true;
                    (Some(entry.subject.issue(&self.key, now)?), Some(c))
                }
                _ => (None, None),
            }
        };
        self.audit(
            actor,
            &format!(
                "approval.{}",
                if decision == ApprovalDecision::Approved {
                    "approve"
                } else {
                    "deny"
                }
            ),
            &id.to_string(),
        );
        self.refresh_pending();
        let operation_id = match (token, continuation) {
            (Some(t), Some(c)) => c(t).await?,
            _ => None,
        };
        Ok(ApprovalDecisionResponse {
            decision,
            operation_id,
        })
    }

    /// Mints the single token of an approved approval for `subject` (which
    /// must hash to the approved subject). Fails if the approval is not
    /// approved, its token was already minted, or the subject differs.
    pub fn token_for(
        &self,
        id: ApprovalId,
        subject: &ApprovalSubject,
    ) -> Result<ApprovalToken, ApiError> {
        let now = self.clock.now();
        let mut entries = self.entries.lock();
        let entry = entries.get_mut(&id).ok_or_else(|| {
            ApiError::new(ApiErrorCode::NotFound, format!("approval {id} not found"))
        })?;
        if entry.approval.decision != Some(ApprovalDecision::Approved) {
            return Err(ApiError::new(
                ApiErrorCode::ApprovalRequired,
                "the approval has not been granted",
            ));
        }
        if entry.token_issued {
            return Err(ApiError::new(
                ApiErrorCode::ApprovalInvalid,
                "the approval was already used",
            ));
        }
        if subject.hash()? != entry.approval.subject_hash {
            return Err(ApiError::new(
                ApiErrorCode::ApprovalInvalid,
                "the approval is bound to a different subject",
            ));
        }
        entry.token_issued = true;
        subject.issue(&self.key, now)
    }

    /// Records an authenticated operator action as its own approval
    /// (decided at once by `actor`, audited) and mints the token.
    pub fn authorize_action(
        &self,
        actor: &Actor,
        kind: ApprovalKind,
        subject: &ApprovalSubject,
        summary: &str,
    ) -> Result<ApprovalToken, ApiError> {
        self.authorize_action_with_id(actor, kind, subject, summary)
            .map(|(_, token)| token)
    }

    /// [`Approvals::authorize_action`], also returning the identifier
    /// of the recorded approval (for records that must reference it, such
    /// as a CA rotation).
    pub fn authorize_action_with_id(
        &self,
        actor: &Actor,
        kind: ApprovalKind,
        subject: &ApprovalSubject,
        summary: &str,
    ) -> Result<(ApprovalId, ApprovalToken), ApiError> {
        let now = self.clock.now();
        let hash = subject.hash()?;
        let who = actor_text(Some(actor));
        let row = self
            .db
            .with(|d| {
                let row = d.insert_approval(
                    &approval_kind_text(kind),
                    &hash,
                    &who,
                    time::Duration::milliseconds(APPROVAL_TTL_MS),
                    ts(now),
                )?;
                d.decide_approval(
                    row.id,
                    &who,
                    vop_storage::db::records::ApprovalDecision::Approved,
                    ts(now),
                )
            })
            .map_err(|e| storage_error(&e))?;
        let approval = Approval {
            id: ApprovalId::from_uuid(row.id),
            kind,
            subject_hash: hash,
            summary: summary.to_owned(),
            disruptive: false,
            impact: None,
            requested_at: now,
            requested_by: Some(actor.clone()),
            decided_at: Some(now),
            decided_by: Some(actor.clone()),
            decision: Some(ApprovalDecision::Approved),
            expires_at: now.plus_millis(APPROVAL_TTL_MS),
        };
        let approval_id = approval.id;
        self.entries.lock().insert(
            approval.id,
            Entry {
                approval,
                subject: subject.clone(),
                continuation: None,
                token_issued: true,
            },
        );
        self.audit(actor, "approval.action", &approval_kind_text(kind));
        subject.issue(&self.key, now).map(|t| (approval_id, t))
    }

    /// Verifies a token for `subject` on the controller side (purpose,
    /// MAC, binding, expiry) and records its nonce (single use).
    pub fn verify(&self, token: &ApprovalToken, subject: &ApprovalSubject) -> Result<(), ApiError> {
        let now = self.clock.now();
        let invalid = |e: vop_contracts::privileged::TokenError| {
            ApiError::new(ApiErrorCode::ApprovalInvalid, e.to_string())
        };
        match subject {
            ApprovalSubject::PrivOp { op } => token.verify_op(&self.key, op, now),
            other => token.verify(&self.key, other.purpose(), other, now),
        }
        .map_err(invalid)?;
        self.replay.lock().record(token, now).map_err(invalid)
    }

    /// A fail-open policy grant for configuration `revision` (FAIL-004).
    pub fn policy_grant(&self, revision: u64) -> Result<PolicyGrant, ApiError> {
        PolicyGrant::issue(&self.key, revision, self.clock.now()).map_err(internal)
    }

    /// Ends approval requests left pending by a previous controller run:
    /// their continuations are gone, so they can never be granted. Their
    /// rows are expired as of now. Returns how many were ended.
    pub fn expire_orphaned(&self) -> Result<usize, ApiError> {
        let now = self.clock.now();
        let n = self
            .db
            .with(|d| {
                d.conn().execute(
                    "UPDATE approval SET expires_at = ?1 WHERE decision IS NULL AND expires_at > ?1",
                    rusqlite::params![now.as_millis()],
                )
            })
            .map_err(internal)?;
        if n > 0 {
            tracing::info!(
                count = n,
                "approval requests from the previous controller run expired"
            );
        }
        Ok(n)
    }

    /// Marks lapsed requests expired and drops decided or expired entries
    /// older than `keep_ms`. (In the database an undecided row past its
    /// `expires_at` already is expired.)
    pub fn prune(&self, keep_ms: i64) {
        let now = self.clock.now();
        let mut entries = self.entries.lock();
        for e in entries.values_mut() {
            if e.approval.decision.is_none() && now >= e.approval.expires_at {
                e.approval.decision = Some(ApprovalDecision::Expired);
                tracing::info!(approval = %e.approval.id, kind = ?e.approval.kind, "approval request expired");
            }
        }
        entries.retain(|_, e| {
            e.approval.is_pending(now) || now.millis_since(e.approval.expires_at) < keep_ms
        });
        drop(entries);
        self.refresh_pending();
    }

    fn audit(&self, actor: &Actor, action: &str, target: &str) {
        let entry = NewAudit {
            uid: actor.uid,
            user: actor.user.clone(),
            action: action.to_owned(),
            target: target.to_owned(),
            before_hash: None,
            after_hash: None,
            outcome: "ok".to_owned(),
        };
        let now = ts(self.clock.now());
        if let Err(e) = self.db.with(|d| d.append_audit(&entry, now)) {
            tracing::warn!(error = %e, action, "audit entry not recorded");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use crate::events::EventBus;
    use vop_contracts::privileged::{AdmissionContext, AdmissionState, PrivRequest, ServiceAction};
    use vop_domain::UtcTimestamp;

    struct Fx {
        dir: tempfile::TempDir,
        ap: Approvals,
        clock: Arc<ManualClock>,
        state: Arc<StateService>,
        attention: Arc<AttentionService>,
        db: Db,
    }

    fn fx() -> Fx {
        let dir = tempfile::tempdir().expect("tmp");
        let db = Db::open(&dir.path().join("p.db"), dir.path()).expect("db");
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
        let state = Arc::new(StateService::new(bus, attention.clone(), clock.clone()));
        let key = ApprovalKey::new(vec![7u8; 32]).expect("key");
        let ap = Approvals::new(
            db.clone(),
            attention.clone(),
            state.clone(),
            clock.clone(),
            key,
        );
        Fx {
            dir,
            ap,
            clock,
            state,
            attention,
            db,
        }
    }

    fn op() -> PrivOp {
        PrivOp::ServiceControl {
            unit: "vopnsensed.service".into(),
            action: ServiceAction::Enable,
        }
    }

    fn actor() -> Actor {
        Actor {
            uid: 1000,
            user: "op".into(),
        }
    }

    fn req(disruptive: bool) -> ApprovalRequest {
        ApprovalRequest {
            kind: ApprovalKind::VmControl,
            subject: ApprovalSubject::PrivOp { op: op() },
            summary: "enable autostart".into(),
            disruptive,
            impact: None,
            requested_by: Some(actor()),
            ttl_ms: None,
        }
    }

    fn helper_accepts(
        key: &ApprovalKey,
        token: ApprovalToken,
        op: PrivOp,
        now: UtcTimestamp,
    ) -> Result<(), String> {
        let request = PrivRequest::new(op, Some(token));
        let mut st = AdmissionState::default();
        let mut cx = AdmissionContext {
            key,
            now,
            upgradable: &[],
            state: &mut st,
        };
        request.authorize(&mut cx).map_err(|(_, m)| m)
    }

    #[tokio::test]
    async fn token_binds_to_exact_operation_and_is_accepted_by_helper_rules() {
        let f = fx();
        let a = f.ap.request(req(false), None).expect("request");
        assert_eq!(f.state.snapshot().pending_approvals, 1);
        assert_eq!(f.attention.unacknowledged().expect("att").len(), 1);
        assert_eq!(f.ap.pending().len(), 1);
        assert_eq!(
            f.ap.token_for(a.id, &ApprovalSubject::PrivOp { op: op() })
                .expect_err("not yet")
                .code,
            ApiErrorCode::ApprovalRequired
        );
        let resp =
            f.ap.decide(
                a.id,
                ApprovalDecision::Approved,
                &actor(),
                &ApprovalDecisionRequest::default(),
            )
            .await
            .expect("approve");
        assert_eq!(resp.decision, ApprovalDecision::Approved);
        assert_eq!(f.state.snapshot().pending_approvals, 0);
        // Without a continuation the token is minted on use, exactly once.
        assert!(
            f.ap.token_for(a.id, &ApprovalSubject::PrivOp { op: op() })
                .is_ok()
        );
        assert_eq!(
            f.ap.token_for(a.id, &ApprovalSubject::PrivOp { op: op() })
                .expect_err("used")
                .code,
            ApiErrorCode::ApprovalInvalid
        );

        // A second approval used through token_for.
        let b = f.ap.request(req(false), None).expect("request");
        f.ap.entries
            .lock()
            .get_mut(&b.id)
            .expect("entry")
            .approval
            .decision = Some(ApprovalDecision::Approved);
        let other = PrivOp::ServiceControl {
            unit: "vopnsensed.service".into(),
            action: ServiceAction::Disable,
        };
        assert_eq!(
            f.ap.token_for(b.id, &ApprovalSubject::PrivOp { op: other.clone() })
                .expect_err("bound")
                .code,
            ApiErrorCode::ApprovalInvalid
        );
        let token =
            f.ap.token_for(b.id, &ApprovalSubject::PrivOp { op: op() })
                .expect("token");
        let now = f.clock.now();
        assert!(helper_accepts(f.ap.key(), token.clone(), op(), now).is_ok());
        assert!(
            helper_accepts(f.ap.key(), token.clone(), other, now).is_err(),
            "bound to the exact op"
        );
        assert!(
            helper_accepts(
                f.ap.key(),
                token.clone(),
                op(),
                now.plus_millis(APPROVAL_TTL_MS + 1)
            )
            .is_err(),
            "expires after 5 min"
        );
        let mut tampered = token;
        tampered.expires_at = tampered.expires_at.plus_millis(1000);
        assert!(
            helper_accepts(f.ap.key(), tampered, op(), now).is_err(),
            "tamper detected"
        );
        assert_eq!(
            f.ap.token_for(ApprovalId::new(), &ApprovalSubject::PrivOp { op: op() })
                .expect_err("missing")
                .code,
            ApiErrorCode::NotFound
        );
    }

    #[tokio::test]
    async fn disruptive_requires_typed_phrase_and_denial_and_expiry() {
        let f = fx();
        let a = f.ap.request(req(true), None).expect("request");
        let bad = ApprovalDecisionRequest {
            confirmation: Some("yes".into()),
            comment: None,
        };
        assert_eq!(
            f.ap.decide(a.id, ApprovalDecision::Approved, &actor(), &bad)
                .await
                .expect_err("typed")
                .code,
            ApiErrorCode::ValidationFailed
        );
        let good = ApprovalDecisionRequest {
            confirmation: Some(confirm::APPROVE.into()),
            comment: None,
        };
        assert!(
            f.ap.decide(a.id, ApprovalDecision::Approved, &actor(), &good)
                .await
                .is_ok()
        );
        assert_eq!(
            f.ap.decide(a.id, ApprovalDecision::Denied, &actor(), &good)
                .await
                .expect_err("twice")
                .code,
            ApiErrorCode::Conflict
        );

        let d = f.ap.request(req(false), None).expect("request");
        let r =
            f.ap.decide(
                d.id,
                ApprovalDecision::Denied,
                &actor(),
                &ApprovalDecisionRequest::default(),
            )
            .await
            .expect("deny");
        assert_eq!(r.decision, ApprovalDecision::Denied);
        assert_eq!(
            f.ap.get(d.id).and_then(|x| x.decision),
            Some(ApprovalDecision::Denied)
        );

        let e = f.ap.request(req(false), None).expect("request");
        f.clock.advance_ms(DEFAULT_REQUEST_TTL_MS + 1);
        assert!(f.ap.pending().is_empty());
        assert_eq!(
            f.ap.decide(
                e.id,
                ApprovalDecision::Approved,
                &actor(),
                &ApprovalDecisionRequest::default()
            )
            .await
            .expect_err("expired")
            .code,
            ApiErrorCode::InvalidState
        );
        assert_eq!(
            f.ap.get(e.id).and_then(|x| x.decision),
            Some(ApprovalDecision::Expired)
        );
        assert_eq!(
            f.ap.decide(
                ApprovalId::new(),
                ApprovalDecision::Approved,
                &actor(),
                &good
            )
            .await
            .expect_err("missing")
            .code,
            ApiErrorCode::NotFound
        );
        f.ap.prune(0);
        assert!(f.ap.get(e.id).is_none());
        let audit = f.db.with(|d| d.list_audit(20)).expect("audit");
        assert!(audit.iter().any(|x| x.entry.action == "approval.approve"));
        assert!(audit.iter().any(|x| x.entry.action == "approval.deny"));
    }

    #[tokio::test]
    async fn impact_text_confirms_like_the_domain_rule() {
        let f = fx();
        let mut r = req(true);
        r.impact = Some("interrupts forwarding for 30 s".into());
        let a = f.ap.request(r, None).expect("request");
        let typed = ApprovalDecisionRequest {
            confirmation: Some(" interrupts forwarding for 30 s ".into()),
            comment: None,
        };
        assert!(
            f.ap.decide(a.id, ApprovalDecision::Approved, &actor(), &typed)
                .await
                .is_ok()
        );
    }

    #[test]
    fn pending_requests_do_not_survive_a_restart_and_expiry_is_recorded() {
        let f = fx();
        let a = f.ap.request(req(false), None).expect("request");
        let pending_rows = |f: &Fx| {
            f.db.with(|d| d.list_pending_approvals(ts(f.clock.now())))
                .expect("db")
                .len()
        };
        assert_eq!(pending_rows(&f), 1);
        // A restarted controller (new service on the same database).
        let restarted = Approvals::new(
            f.db.clone(),
            f.attention.clone(),
            f.state.clone(),
            f.clock.clone(),
            ApprovalKey::new(vec![7u8; 32]).expect("key"),
        );
        assert_eq!(restarted.expire_orphaned().expect("expire"), 1);
        assert_eq!(pending_rows(&f), 0);
        assert_eq!(restarted.expire_orphaned().expect("again"), 0);
        assert!(restarted.pending().is_empty());
        // Expiry noticed by pruning is recorded on the entry.
        f.clock.advance_ms(1);
        let b = f.ap.request(req(false), None).expect("request");
        f.clock.advance_ms(DEFAULT_REQUEST_TTL_MS);
        f.ap.prune(APPROVAL_TTL_MS);
        assert_eq!(
            f.ap.get(b.id).and_then(|x| x.decision),
            Some(ApprovalDecision::Expired)
        );
        assert_eq!(f.ap.get(a.id).map(|x| x.id), Some(a.id));
        assert_eq!(pending_rows(&f), 0);
    }

    #[tokio::test]
    async fn continuation_runs_on_approval_with_token() {
        let f = fx();
        let key = f.ap.key().clone();
        let op_id = OperationId::new();
        let now = f.clock.now();
        let cont: Continuation = Box::new(move |t: ApprovalToken| {
            Box::pin(async move {
                t.verify_op(&key, &op(), now).map_err(internal)?;
                Ok(Some(op_id))
            })
        });
        let a = f.ap.request(req(false), Some(cont)).expect("request");
        let r =
            f.ap.decide(
                a.id,
                ApprovalDecision::Approved,
                &actor(),
                &ApprovalDecisionRequest::default(),
            )
            .await
            .expect("approve");
        assert_eq!(r.operation_id, Some(op_id));
    }

    #[test]
    fn operator_action_and_controller_verification() {
        let f = fx();
        let subject = ApprovalSubject::ConfigPlan {
            draft: RevisionId(3),
            plan_hash: "ab".into(),
        };
        let token =
            f.ap.authorize_action(&actor(), ApprovalKind::ConfigApply, &subject, "apply r3")
                .expect("token");
        assert_eq!(token.purpose, ApprovalPurpose::ConfigPlan);
        let wrong = ApprovalSubject::ConfigPlan {
            draft: RevisionId(4),
            plan_hash: "ab".into(),
        };
        assert_eq!(
            f.ap.verify(&token, &wrong).expect_err("bound").code,
            ApiErrorCode::ApprovalInvalid
        );
        assert!(f.ap.verify(&token, &subject).is_ok());
        assert_eq!(
            f.ap.verify(&token, &subject).expect_err("single use").code,
            ApiErrorCode::ApprovalInvalid
        );
        let other = ApprovalSubject::Other {
            kind: ApprovalKind::Restore,
            value: serde_json::json!({"backup": "x"}),
        };
        let t2 =
            f.ap.authorize_action(&actor(), ApprovalKind::Restore, &other, "restore")
                .expect("token");
        assert_eq!(t2.purpose, ApprovalPurpose::Other);
        assert!(f.ap.verify(&t2, &other).is_ok());
        let po = ApprovalSubject::PrivOp { op: op() };
        let t3 =
            f.ap.authorize_action(&actor(), ApprovalKind::VmControl, &po, "enable")
                .expect("token");
        assert!(f.ap.verify(&t3, &po).is_ok());
        assert!(
            f.ap.policy_grant(4)
                .expect("grant")
                .verify(f.ap.key())
                .is_ok()
        );
        assert!(format!("{:?}", f.ap).contains("Approvals"));
        // No pending approvals were created by operator actions.
        assert!(f.ap.pending().is_empty());
    }

    #[test]
    fn key_loading_rules() {
        let f = fx();
        let p = f.dir.path().join("approval.key");
        std::fs::write(&p, "ab".repeat(32)).expect("write");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        assert!(load_key(&p).is_ok());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o604)).expect("chmod");
        assert!(load_key(&p).expect_err("perms").contains("other users"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        std::fs::write(&p, "zz").expect("write");
        assert!(load_key(&p).expect_err("hex").contains("hexadecimal"));
        std::fs::write(&p, "abcd").expect("write");
        assert!(load_key(&p).is_err());
        assert!(load_key(&f.dir.path().join("none")).is_err());
        let a = ephemeral_key().expect("key");
        let b = ephemeral_key().expect("key");
        assert_ne!(format!("{a:?}"), "");
        let t = ApprovalToken::issue_op(&a, &op(), f.clock.now()).expect("t");
        assert!(t.verify_op(&b, &op(), f.clock.now()).is_err());
    }
}
