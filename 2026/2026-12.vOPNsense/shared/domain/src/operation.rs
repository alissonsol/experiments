//! Requirements: GUI-002, MON-001, UPD-004, NET-010, CFG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 424c023e-e6e7-4085-a965-32c367d0be6f
//!
//! Long-running operations (design 7.2): every long or external action is
//! an [`Operation`] with ordered [`Step`]s, progress, cancellation and a
//! recorded rollback outcome. Progress events ([`OperationProgress`]) are
//! published on the event bus.

use crate::ids::{Actor, ApprovalId, OperationId};
use crate::units::UtcTimestamp;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Resource domain used to serialize operations (design 7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum ResourceDomain {
    /// VM lifecycle.
    Vm,
    /// Host and guest networking.
    Network,
    /// Guest configuration.
    GuestConfig,
    /// Updates.
    Updates,
    /// Certificates.
    Ca,
    /// Telemetry export, diagnostics and other independent work.
    Independent,
}

/// Operation state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum OperationState {
    /// Accepted, waiting for its resource domain.
    Queued,
    /// Running.
    Running,
    /// Completed successfully.
    Succeeded,
    /// Failed (see rollback).
    Failed,
    /// Failed and rolled back.
    RolledBack,
    /// Cancelled by the operator.
    Cancelled,
}

impl OperationState {
    /// True for terminal states.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            OperationState::Succeeded
                | OperationState::Failed
                | OperationState::RolledBack
                | OperationState::Cancelled
        )
    }

    /// True for terminal states that are not success.
    pub fn is_failure(self) -> bool {
        self.is_terminal() && self != OperationState::Succeeded
    }
}

/// Step state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum StepState {
    /// Not started.
    Pending,
    /// Running.
    Running,
    /// Completed and verified.
    Done,
    /// Skipped because the observed state already matched (idempotency).
    Skipped,
    /// Failed.
    Failed,
    /// Undone during rollback.
    Undone,
}

/// One step of an operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct Step {
    /// Step name.
    pub name: String,
    /// State.
    pub state: StepState,
    /// Start time.
    pub started_at: Option<UtcTimestamp>,
    /// End time.
    pub ended_at: Option<UtcTimestamp>,
    /// Message.
    pub message: Option<String>,
}

impl Step {
    /// A pending step.
    pub fn pending(name: impl Into<String>) -> Step {
        Step {
            name: name.into(),
            state: StepState::Pending,
            started_at: None,
            ended_at: None,
            message: None,
        }
    }
}

/// Rollback result recorded on failure (NET-010, UPD-004).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum RollbackOutcome {
    /// Every completed step was undone.
    Complete,
    /// Some steps could not be undone.
    Partial {
        /// What remains.
        details: String,
    },
    /// Rollback not possible (reported).
    NotPossible {
        /// Why.
        details: String,
    },
}

/// Terminal outcome summary (used by attention items).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum OperationOutcome {
    /// Succeeded.
    Succeeded,
    /// Failed.
    Failed,
    /// Rolled back.
    RolledBack,
    /// Cancelled.
    Cancelled,
}

impl OperationOutcome {
    /// Outcome for a terminal state.
    pub fn from_state(state: OperationState) -> Option<OperationOutcome> {
        match state {
            OperationState::Succeeded => Some(OperationOutcome::Succeeded),
            OperationState::Failed => Some(OperationOutcome::Failed),
            OperationState::RolledBack => Some(OperationOutcome::RolledBack),
            OperationState::Cancelled => Some(OperationOutcome::Cancelled),
            OperationState::Queued | OperationState::Running => None,
        }
    }
}

/// A long-running operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct Operation {
    /// Identifier.
    pub id: OperationId,
    /// Kind, e.g. `config.apply`, `vm.start`, `updates.apply`.
    pub kind: String,
    /// Resource domain.
    pub domain: ResourceDomain,
    /// State.
    pub state: OperationState,
    /// Steps in order.
    pub steps: Vec<Step>,
    /// Progress 0–100.
    pub progress_pct: u8,
    /// Can be cancelled.
    pub cancellable: bool,
    /// Requested at.
    pub requested_at: UtcTimestamp,
    /// Started at.
    pub started_at: Option<UtcTimestamp>,
    /// Ended at.
    pub ended_at: Option<UtcTimestamp>,
    /// Latest message.
    pub message: Option<String>,
    /// Decision the current step is waiting for. Read impact and expiry from GET /approvals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub pending_approval_id: Option<ApprovalId>,
    /// Rollback outcome on failure.
    pub rollback: Option<RollbackOutcome>,
    /// Who requested it.
    pub requested_by: Option<Actor>,
}

impl Operation {
    /// A new queued operation with the given step names.
    pub fn new(
        kind: impl Into<String>,
        domain: ResourceDomain,
        steps: &[&str],
        at: UtcTimestamp,
    ) -> Self {
        Operation {
            id: OperationId::new(),
            kind: kind.into(),
            domain,
            state: OperationState::Queued,
            steps: steps.iter().map(|s| Step::pending(*s)).collect(),
            progress_pct: 0,
            cancellable: true,
            requested_at: at,
            started_at: None,
            ended_at: None,
            message: None,
            pending_approval_id: None,
            rollback: None,
            requested_by: None,
        }
    }

    /// Progress from steps: finished (done/skipped/undone/failed) steps over
    /// total, 0–100; 100 for a step-less terminal operation.
    pub fn computed_progress(&self) -> u8 {
        if self.steps.is_empty() {
            return if self.state.is_terminal() { 100 } else { 0 };
        }
        let done = self
            .steps
            .iter()
            .filter(|s| !matches!(s.state, StepState::Pending | StepState::Running))
            .count();
        u8::try_from(done * 100 / self.steps.len()).unwrap_or(100)
    }

    /// Duration from request to end, if ended.
    pub fn duration_ms(&self) -> Option<i64> {
        self.ended_at.map(|e| e.millis_since(self.requested_at))
    }

    /// The progress event for the current state.
    pub fn progress(&self, ts: UtcTimestamp) -> OperationProgress {
        OperationProgress {
            operation_id: self.id,
            kind: self.kind.clone(),
            state: self.state,
            progress_pct: self.progress_pct,
            step: self
                .steps
                .iter()
                .find(|s| s.state == StepState::Running)
                .map(|s| s.name.clone()),
            message: self.message.clone(),
            pending_approval_id: self.pending_approval_id,
            ts,
        }
    }
}

/// Progress event published on the bus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct OperationProgress {
    /// Operation.
    pub operation_id: OperationId,
    /// Kind.
    pub kind: String,
    /// State.
    pub state: OperationState,
    /// Progress 0–100.
    pub progress_pct: u8,
    /// Current step.
    pub step: Option<String>,
    /// Message.
    pub message: Option<String>,
    /// Pending decision for this operation, absent when no decision is needed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub pending_approval_id: Option<ApprovalId>,
    /// Event time.
    pub ts: UtcTimestamp,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::json_round_trip;

    #[test]
    fn progress_and_terminal_states() {
        let mut op = Operation::new(
            "config.apply",
            ResourceDomain::Network,
            &["a", "b", "c", "d"],
            UtcTimestamp(0),
        );
        assert_eq!(op.computed_progress(), 0);
        op.steps[0].state = StepState::Done;
        op.steps[1].state = StepState::Skipped;
        op.steps[2].state = StepState::Running;
        assert_eq!(op.computed_progress(), 50);
        op.progress_pct = op.computed_progress();
        op.pending_approval_id = Some(ApprovalId::new());
        let p = op.progress(UtcTimestamp(5));
        assert_eq!(p.pending_approval_id, op.pending_approval_id);
        assert_eq!(p.step.as_deref(), Some("c"));
        assert_eq!(p.progress_pct, 50);
        json_round_trip(&p);
        assert_eq!(op.duration_ms(), None);
        op.ended_at = Some(UtcTimestamp(7_000));
        op.pending_approval_id = None;
        assert_eq!(op.duration_ms(), Some(7_000));
        op.rollback = Some(RollbackOutcome::Partial {
            details: "x".into(),
        });
        json_round_trip(&op);
        let mut empty = Operation::new("diag", ResourceDomain::Independent, &[], UtcTimestamp(0));
        assert_eq!(empty.computed_progress(), 0);
        empty.state = OperationState::Succeeded;
        assert_eq!(empty.computed_progress(), 100);
        for (s, t, f) in [
            (OperationState::Queued, false, false),
            (OperationState::Running, false, false),
            (OperationState::Succeeded, true, false),
            (OperationState::Failed, true, true),
            (OperationState::RolledBack, true, true),
            (OperationState::Cancelled, true, true),
        ] {
            assert_eq!(s.is_terminal(), t);
            assert_eq!(s.is_failure(), f);
            assert_eq!(OperationOutcome::from_state(s).is_some(), t);
        }
        json_round_trip(&RollbackOutcome::Complete);
        json_round_trip(&RollbackOutcome::NotPossible {
            details: "apt".into(),
        });
    }
}
