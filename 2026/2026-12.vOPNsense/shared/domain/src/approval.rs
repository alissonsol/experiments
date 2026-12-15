//! Requirements: APP-002, UPD-002, CFG-001, SEC-002, VM-002, CERT-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42829522-c350-42ea-9927-71c2c5537202
//!
//! Pending and decided operator approvals (design 4.3, 7.3). An approval is
//! bound to the hash of the exact subject (operation or plan) and expires.

use crate::ids::{Actor, ApprovalId};
use crate::units::UtcTimestamp;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// What is being approved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum ApprovalKind {
    /// Apply a configuration plan.
    ConfigApply,
    /// Install prerequisites.
    Prerequisites,
    /// Create the runtime root.
    RuntimeRoot,
    /// Activation plan.
    Activation,
    /// Updates.
    Update,
    /// IDS rule review / drop set.
    IdsRules,
    /// Shut down a foreign VM.
    VmShutdown,
    /// VM forced stop / disruptive VM control.
    VmControl,
    /// CA creation or regeneration.
    CaRegeneration,
    /// CA rotation.
    CaRotation,
    /// Exclusion policy.
    Exclusions,
    /// Failure policy change.
    FailurePolicy,
    /// Backup restore.
    Restore,
    /// Protected export.
    ProtectedExport,
    /// Deactivate and restore the host network.
    DeactivateRestore,
}

/// Decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum ApprovalDecision {
    /// Approved.
    Approved,
    /// Denied.
    Denied,
    /// Expired without a decision.
    Expired,
}

/// An approval request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct Approval {
    /// Identifier.
    pub id: ApprovalId,
    /// Kind.
    pub kind: ApprovalKind,
    /// SHA-256 (hex) of the canonical subject.
    pub subject_hash: String,
    /// Summary shown to the operator.
    pub summary: String,
    /// The change interrupts forwarding or reduces protection.
    pub disruptive: bool,
    /// Impact text; disruptive approvals require typing it back.
    pub impact: Option<String>,
    /// Requested at.
    pub requested_at: UtcTimestamp,
    /// Requester.
    pub requested_by: Option<Actor>,
    /// Decision time.
    pub decided_at: Option<UtcTimestamp>,
    /// Decider.
    pub decided_by: Option<Actor>,
    /// Decision.
    pub decision: Option<ApprovalDecision>,
    /// Expiry of the pending request.
    pub expires_at: UtcTimestamp,
}

/// Errors from approval transitions.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApprovalError {
    /// Already decided.
    #[error("approval already decided")]
    AlreadyDecided,
    /// Expired.
    #[error("approval expired")]
    Expired,
    /// Typed confirmation does not match the impact summary.
    #[error("typed confirmation does not match")]
    ConfirmationMismatch,
}

impl Approval {
    /// True while awaiting a decision at `now`.
    pub fn is_pending(&self, now: UtcTimestamp) -> bool {
        self.decision.is_none() && now < self.expires_at
    }

    /// Records a decision. Disruptive approvals require `typed` to equal
    /// the impact summary (whitespace-trimmed) when approving.
    pub fn decide(
        &mut self,
        decision: ApprovalDecision,
        by: Actor,
        now: UtcTimestamp,
        typed: Option<&str>,
    ) -> Result<(), ApprovalError> {
        if self.decision.is_some() {
            return Err(ApprovalError::AlreadyDecided);
        }
        if now >= self.expires_at {
            self.decision = Some(ApprovalDecision::Expired);
            return Err(ApprovalError::Expired);
        }
        if decision == ApprovalDecision::Approved && self.disruptive {
            let expected = self.impact.as_deref().unwrap_or(&self.summary).trim();
            if typed.map(str::trim) != Some(expected) {
                return Err(ApprovalError::ConfirmationMismatch);
            }
        }
        self.decision = Some(decision);
        self.decided_at = Some(now);
        self.decided_by = Some(by);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::json_round_trip;

    fn approval(disruptive: bool) -> Approval {
        Approval {
            id: ApprovalId::new(),
            kind: ApprovalKind::ConfigApply,
            subject_hash: "ab".into(),
            summary: "apply r2".into(),
            disruptive,
            impact: disruptive.then(|| "interrupt forwarding 30 s".to_owned()),
            requested_at: UtcTimestamp(0),
            requested_by: None,
            decided_at: None,
            decided_by: None,
            decision: None,
            expires_at: UtcTimestamp(1000),
        }
    }

    fn op() -> Actor {
        Actor {
            uid: 1000,
            user: "op".into(),
        }
    }

    #[test]
    fn decisions() {
        let mut a = approval(false);
        assert!(a.is_pending(UtcTimestamp(1)));
        a.decide(ApprovalDecision::Approved, op(), UtcTimestamp(2), None)
            .expect("ok");
        assert!(!a.is_pending(UtcTimestamp(3)));
        assert_eq!(
            a.decide(ApprovalDecision::Denied, op(), UtcTimestamp(3), None),
            Err(ApprovalError::AlreadyDecided)
        );
        json_round_trip(&a);

        let mut d = approval(true);
        assert_eq!(
            d.decide(
                ApprovalDecision::Approved,
                op(),
                UtcTimestamp(2),
                Some("yes")
            ),
            Err(ApprovalError::ConfirmationMismatch)
        );
        assert_eq!(
            d.decide(ApprovalDecision::Approved, op(), UtcTimestamp(2), None),
            Err(ApprovalError::ConfirmationMismatch)
        );
        d.decide(
            ApprovalDecision::Approved,
            op(),
            UtcTimestamp(2),
            Some(" interrupt forwarding 30 s "),
        )
        .expect("ok");

        let mut deny = approval(true);
        deny.decide(ApprovalDecision::Denied, op(), UtcTimestamp(2), None)
            .expect("deny needs no typing");

        let mut e = approval(false);
        assert!(!e.is_pending(UtcTimestamp(1000)));
        assert_eq!(
            e.decide(ApprovalDecision::Approved, op(), UtcTimestamp(1000), None),
            Err(ApprovalError::Expired)
        );
        assert_eq!(e.decision, Some(ApprovalDecision::Expired));
    }
}
