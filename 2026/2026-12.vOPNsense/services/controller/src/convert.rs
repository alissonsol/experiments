//! Requirements: DAT-002, DAT-004, CFG-001, GUI-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e8822a-4099-4c9f-afec-f05abbd31ebd
//!
//! Conversions between the storage records of `vop-storage` (which has no
//! dependency on the domain crate and defines its own small enums) and the
//! domain/contract types the API exposes:
//!
//! * revision status (contract `RevisionStatus` has more states than the
//!   stored one; the finer state lives in the controller's draft metadata);
//! * operation state (`Queued` is stored as `pending`);
//! * attention kind/severity/outcome, approval decision and kind;
//! * actors, stored as `"<uid>:<user>"` text.

use crate::clock::{from_odt, to_odt};
use std::str::FromStr;
use uuid::Uuid;
use vop_contracts::api::RevisionStatus as ApiRevisionStatus;
use vop_domain::alarm::AlarmSeverity;
use vop_domain::approval::{Approval, ApprovalDecision, ApprovalKind};
use vop_domain::attention::{AttentionItem, AttentionKind};
use vop_domain::ids::{Actor, AlarmId, ApprovalId, AttentionId, OperationId};
use vop_domain::operation::{Operation, OperationOutcome, OperationState, ResourceDomain};
use vop_storage::db::records as rec;

/// Text stored for actions without a human operator.
pub const SYSTEM_ACTOR: &str = "system";

/// Stored text of an optional actor.
pub fn actor_text(actor: Option<&Actor>) -> String {
    actor.map_or_else(
        || SYSTEM_ACTOR.to_owned(),
        |a| format!("{}:{}", a.uid, a.user),
    )
}

/// Parses an actor stored by [`actor_text`]; `None` for the system actor or
/// malformed text.
pub fn parse_actor(text: &str) -> Option<Actor> {
    let (uid, user) = text.split_once(':')?;
    Some(Actor {
        uid: uid.parse().ok()?,
        user: user.to_owned(),
    })
}

/// Stored revision status → contract status.
pub fn revision_status_to_api(s: rec::RevisionStatus) -> ApiRevisionStatus {
    match s {
        rec::RevisionStatus::Draft => ApiRevisionStatus::Draft,
        rec::RevisionStatus::Approved => ApiRevisionStatus::Approved,
        rec::RevisionStatus::Applied => ApiRevisionStatus::Applied,
        rec::RevisionStatus::Failed => ApiRevisionStatus::Failed,
        rec::RevisionStatus::RolledBack => ApiRevisionStatus::RolledBack,
    }
}

/// Contract status → the coarser stored status.
pub fn revision_status_to_storage(s: ApiRevisionStatus) -> rec::RevisionStatus {
    match s {
        ApiRevisionStatus::Draft
        | ApiRevisionStatus::Validated
        | ApiRevisionStatus::Planned
        | ApiRevisionStatus::Discarded => rec::RevisionStatus::Draft,
        ApiRevisionStatus::Approved | ApiRevisionStatus::Applying => rec::RevisionStatus::Approved,
        ApiRevisionStatus::Applied | ApiRevisionStatus::Superseded => rec::RevisionStatus::Applied,
        ApiRevisionStatus::Failed => rec::RevisionStatus::Failed,
        ApiRevisionStatus::RolledBack => rec::RevisionStatus::RolledBack,
    }
}

/// Domain operation state → stored state.
pub fn op_state_to_storage(s: OperationState) -> rec::OperationState {
    match s {
        OperationState::Queued => rec::OperationState::Pending,
        OperationState::Running => rec::OperationState::Running,
        OperationState::Succeeded => rec::OperationState::Succeeded,
        OperationState::Failed => rec::OperationState::Failed,
        OperationState::RolledBack => rec::OperationState::RolledBack,
        OperationState::Cancelled => rec::OperationState::Cancelled,
    }
}

/// Stored operation state → domain state.
pub fn op_state_from_storage(s: rec::OperationState) -> OperationState {
    match s {
        rec::OperationState::Pending => OperationState::Queued,
        rec::OperationState::Running => OperationState::Running,
        rec::OperationState::Succeeded => OperationState::Succeeded,
        rec::OperationState::Failed => OperationState::Failed,
        rec::OperationState::RolledBack => OperationState::RolledBack,
        rec::OperationState::Cancelled => OperationState::Cancelled,
    }
}

/// Alarm/attention severity → stored severity.
pub fn severity_to_storage(s: AlarmSeverity) -> rec::Severity {
    match s {
        AlarmSeverity::Info => rec::Severity::Info,
        AlarmSeverity::Warning => rec::Severity::Warning,
        AlarmSeverity::Critical => rec::Severity::Critical,
    }
}

/// Stored severity → alarm severity.
pub fn severity_from_storage(s: rec::Severity) -> AlarmSeverity {
    match s {
        rec::Severity::Info => AlarmSeverity::Info,
        rec::Severity::Warning => AlarmSeverity::Warning,
        rec::Severity::Critical => AlarmSeverity::Critical,
    }
}

/// Domain approval decision → stored decision (`Expired` is never stored:
/// expiry follows from `expires_at`).
pub fn decision_to_storage(d: ApprovalDecision) -> Option<rec::ApprovalDecision> {
    match d {
        ApprovalDecision::Approved => Some(rec::ApprovalDecision::Approved),
        ApprovalDecision::Denied => Some(rec::ApprovalDecision::Denied),
        ApprovalDecision::Expired => None,
    }
}

/// Stored decision → domain decision.
pub fn decision_from_storage(d: rec::ApprovalDecision) -> ApprovalDecision {
    match d {
        rec::ApprovalDecision::Approved => ApprovalDecision::Approved,
        rec::ApprovalDecision::Denied => ApprovalDecision::Denied,
    }
}

/// Stored text of an approval kind (`snake_case`, as in the API).
pub fn approval_kind_text(k: ApprovalKind) -> String {
    serde_json::to_value(k)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{k:?}"))
}

/// Parses a stored approval kind.
pub fn parse_approval_kind(text: &str) -> Option<ApprovalKind> {
    serde_json::from_value(serde_json::Value::String(text.to_owned())).ok()
}

/// Domain attention kind → stored `(kind, ref_id, outcome)`.
pub fn attention_kind_to_storage(
    k: &AttentionKind,
) -> (rec::AttentionKind, String, Option<rec::OperationState>) {
    match k {
        AttentionKind::OperationCompleted {
            operation_id,
            outcome,
        } => (
            rec::AttentionKind::OperationCompleted,
            operation_id.to_string(),
            Some(op_state_to_storage(outcome_state(*outcome))),
        ),
        AttentionKind::CriticalAlarm { alarm_id } => (
            rec::AttentionKind::CriticalAlarm,
            alarm_id.to_string(),
            None,
        ),
        AttentionKind::ApprovalRequired { approval_id } => (
            rec::AttentionKind::ApprovalRequired,
            approval_id.to_string(),
            None,
        ),
    }
}

fn outcome_state(o: OperationOutcome) -> OperationState {
    match o {
        OperationOutcome::Succeeded => OperationState::Succeeded,
        OperationOutcome::Failed => OperationState::Failed,
        OperationOutcome::RolledBack => OperationState::RolledBack,
        OperationOutcome::Cancelled => OperationState::Cancelled,
    }
}

/// Stored attention row → domain item. `None` when the row references a
/// malformed identifier or lacks the outcome of an operation item.
pub fn attention_from_storage(r: &rec::AttentionItem) -> Option<AttentionItem> {
    let uuid = Uuid::from_str(&r.ref_id).ok()?;
    let kind = match r.kind {
        rec::AttentionKind::OperationCompleted => AttentionKind::OperationCompleted {
            operation_id: OperationId::from_uuid(uuid),
            outcome: OperationOutcome::from_state(op_state_from_storage(r.outcome?))?,
        },
        rec::AttentionKind::CriticalAlarm => AttentionKind::CriticalAlarm {
            alarm_id: AlarmId::from_uuid(uuid),
        },
        rec::AttentionKind::ApprovalRequired => AttentionKind::ApprovalRequired {
            approval_id: ApprovalId::from_uuid(uuid),
        },
    };
    Some(AttentionItem {
        id: AttentionId::from_uuid(r.id),
        kind,
        severity: severity_from_storage(r.severity),
        created_at: from_odt(r.created_at),
        acknowledged_by: r.acknowledged.as_ref().map(|a| Actor {
            uid: a.uid,
            user: a.user.clone(),
        }),
        acknowledged_at: r.acknowledged.as_ref().map(|a| from_odt(a.at)),
    })
}

/// Stored approval row → domain approval. Details that the table does not
/// keep (summary, impact) are reconstructed from the kind.
pub fn approval_from_storage(r: &rec::Approval) -> Approval {
    Approval {
        id: ApprovalId::from_uuid(r.id),
        kind: parse_approval_kind(&r.kind).unwrap_or(ApprovalKind::ConfigApply),
        subject_hash: r.subject_hash.clone(),
        summary: r.kind.replace('_', " "),
        disruptive: false,
        impact: None,
        requested_at: from_odt(r.requested_at),
        requested_by: parse_actor(&r.requested_by),
        decided_at: r.decided_at.map(from_odt),
        decided_by: r.decided_by.as_deref().and_then(parse_actor),
        decision: r.decision.map(decision_from_storage),
        expires_at: from_odt(r.expires_at),
    }
}

/// Stored operation row → domain operation. The full domain snapshot
/// (steps, rollback outcome, domain) is kept in `result_json` when the
/// operation finished; otherwise a step-less view is reconstructed.
pub fn operation_from_storage(r: &rec::Operation) -> Operation {
    if let Some(op) = r
        .result_json
        .as_deref()
        .and_then(|j| serde_json::from_str::<Operation>(j).ok())
    {
        return op;
    }
    Operation {
        id: OperationId::from_uuid(r.id),
        kind: r.kind.clone(),
        domain: ResourceDomain::Independent,
        state: op_state_from_storage(r.state),
        steps: Vec::new(),
        progress_pct: r.progress_pct,
        cancellable: false,
        requested_at: from_odt(r.started_at),
        started_at: Some(from_odt(r.started_at)),
        ended_at: r.ended_at.map(from_odt),
        message: r.message.clone(),
        pending_approval_id: None,
        rollback: None,
        requested_by: parse_actor(&r.requested_by),
    }
}

/// Domain timestamp → storage timestamp.
pub fn ts(t: vop_domain::UtcTimestamp) -> time::OffsetDateTime {
    to_odt(t)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_domain::UtcTimestamp;

    #[test]
    fn actors_round_trip() {
        let a = Actor {
            uid: 1000,
            user: "op:x".into(),
        };
        assert_eq!(parse_actor(&actor_text(Some(&a))), Some(a));
        assert_eq!(actor_text(None), SYSTEM_ACTOR);
        assert_eq!(parse_actor(SYSTEM_ACTOR), None);
        assert_eq!(parse_actor("x:y"), None);
    }

    #[test]
    fn revision_status_mapping() {
        use rec::RevisionStatus as S;
        for s in [S::Draft, S::Approved, S::Applied, S::Failed, S::RolledBack] {
            assert_eq!(revision_status_to_storage(revision_status_to_api(s)), s);
        }
        assert_eq!(
            revision_status_to_storage(ApiRevisionStatus::Discarded),
            S::Draft
        );
        assert_eq!(
            revision_status_to_storage(ApiRevisionStatus::Validated),
            S::Draft
        );
        assert_eq!(
            revision_status_to_storage(ApiRevisionStatus::Planned),
            S::Draft
        );
        assert_eq!(
            revision_status_to_storage(ApiRevisionStatus::Applying),
            S::Approved
        );
        assert_eq!(
            revision_status_to_storage(ApiRevisionStatus::Superseded),
            S::Applied
        );
    }

    #[test]
    fn operation_state_mapping() {
        use OperationState::*;
        for s in [Queued, Running, Succeeded, Failed, RolledBack, Cancelled] {
            assert_eq!(op_state_from_storage(op_state_to_storage(s)), s);
        }
    }

    #[test]
    fn severity_and_decision_mapping() {
        for s in [
            AlarmSeverity::Info,
            AlarmSeverity::Warning,
            AlarmSeverity::Critical,
        ] {
            assert_eq!(severity_from_storage(severity_to_storage(s)), s);
        }
        for d in [ApprovalDecision::Approved, ApprovalDecision::Denied] {
            assert_eq!(decision_to_storage(d).map(decision_from_storage), Some(d));
        }
        assert_eq!(decision_to_storage(ApprovalDecision::Expired), None);
        assert_eq!(approval_kind_text(ApprovalKind::VmShutdown), "vm_shutdown");
        assert_eq!(
            parse_approval_kind("ca_rotation"),
            Some(ApprovalKind::CaRotation)
        );
        assert_eq!(parse_approval_kind("nope"), None);
    }

    #[test]
    fn attention_round_trip() {
        let now = UtcTimestamp::from_millis(1_765_000_000_000);
        let kinds = [
            AttentionKind::OperationCompleted {
                operation_id: OperationId::new(),
                outcome: OperationOutcome::RolledBack,
            },
            AttentionKind::CriticalAlarm {
                alarm_id: AlarmId::new(),
            },
            AttentionKind::ApprovalRequired {
                approval_id: ApprovalId::new(),
            },
        ];
        for k in kinds {
            let (kind, ref_id, outcome) = attention_kind_to_storage(&k);
            let row = rec::AttentionItem {
                id: Uuid::new_v4(),
                kind,
                ref_id,
                outcome,
                severity: rec::Severity::Warning,
                created_at: ts(now),
                acknowledged: Some(rec::Acknowledgement {
                    uid: 7,
                    user: "u".into(),
                    at: ts(now),
                }),
            };
            let item = attention_from_storage(&row).expect("converts");
            assert_eq!(item.kind, k);
            assert_eq!(item.acknowledged_by.map(|a| a.uid), Some(7));
            assert_eq!(item.created_at, now);
        }
        let bad = rec::AttentionItem {
            id: Uuid::new_v4(),
            kind: rec::AttentionKind::CriticalAlarm,
            ref_id: "not-a-uuid".into(),
            outcome: None,
            severity: rec::Severity::Critical,
            created_at: ts(now),
            acknowledged: None,
        };
        assert!(attention_from_storage(&bad).is_none());
    }

    #[test]
    fn approval_and_operation_rows() {
        let now = UtcTimestamp::from_millis(1_765_000_000_000);
        let row = rec::Approval {
            id: Uuid::new_v4(),
            kind: "vm_shutdown".into(),
            subject_hash: "ab".into(),
            requested_at: ts(now),
            requested_by: "1000:op".into(),
            decided_at: Some(ts(now)),
            decided_by: Some("1001:other".into()),
            decision: Some(rec::ApprovalDecision::Denied),
            expires_at: ts(now.plus_millis(1000)),
        };
        let a = approval_from_storage(&row);
        assert_eq!(a.kind, ApprovalKind::VmShutdown);
        assert_eq!(a.decision, Some(ApprovalDecision::Denied));
        assert_eq!(a.requested_by.map(|x| x.uid), Some(1000));
        assert_eq!(a.decided_by.map(|x| x.user), Some("other".into()));

        let mut op_row = rec::Operation {
            id: Uuid::new_v4(),
            kind: "k".into(),
            started_at: ts(now),
            ended_at: None,
            state: rec::OperationState::Running,
            progress_pct: 40,
            message: Some("m".into()),
            result_json: None,
            requested_by: SYSTEM_ACTOR.into(),
        };
        let op = operation_from_storage(&op_row);
        assert_eq!(op.state, OperationState::Running);
        assert_eq!(op.progress_pct, 40);
        assert!(op.requested_by.is_none());
        let mut full = Operation::new("k", ResourceDomain::Vm, &["a"], now);
        full.state = OperationState::Succeeded;
        op_row.result_json = Some(serde_json::to_string(&full).expect("json"));
        assert_eq!(operation_from_storage(&op_row), full);
    }
}
