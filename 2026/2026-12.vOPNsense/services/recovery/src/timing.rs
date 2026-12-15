//! Requirements: FAIL-005, FAIL-001, FAIL-004, APP-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42f1a6f6-f09b-4604-b2ce-d386272d525c
//!
//! Timing instrumentation (design 13.4) and deadline evaluation used by the
//! qualification harness for AT-25..AT-28.
//!
//! Every failure episode produces a [`FailureEventRecord`] carrying
//! monotonic and UTC timestamps for detection, activation start/end,
//! verification and exit start/end. [`FailureEventRecord::to_row`] maps it
//! onto the `failure_event` table of `vop-storage`. [`evaluate`] measures
//! the FAIL-005 objectives:
//!
//! * fail-open: fallback verified ≤ 60 s after the VM failure;
//! * restore: normal routing and inspection ≤ 120 s after VM health was
//!   independently verified ([`FailureEventRecord::health_verified`], the
//!   first instant the guest was verified healthy, before any exit
//!   hysteresis), never measured from restoration;
//! * a selected fail-open whose fallback never became available (no
//!   profile, activation failures) is reported as a *missed* fail-open
//!   objective, not as a fail-closed success;
//! * every re-entry after a relapse is measured separately
//!   ([`Reentry`]);
//! * boot: operational ≤ 180 s after the later of "Ubuntu ready" and
//!   "controlled WAN ready" ([`BootTiming`]).
//!
//! FAIL-005 measures from the *injected* failure. The engine only knows the
//! detection time; the harness passes the injection UTC time to
//! [`evaluate`]. Without it the measurement starts at detection and the
//! result says so ([`Reference::Detection`]), which is a lower bound.

use crate::clock::Stamp;
use serde::{Deserialize, Serialize};
use vop_domain::UtcTimestamp;
use vop_domain::capability::CapabilityId;
use vop_domain::policy::{FailureAction, FailureClass, FailurePolicy, ObservedFailure};

/// FAIL-005 fail-open objective.
pub const FAIL_OPEN_DEADLINE_MS: u64 = 60_000;
/// FAIL-005 restore objective.
pub const RESTORE_DEADLINE_MS: u64 = 120_000;
/// FAIL-005 automatic boot objective.
pub const BOOT_DEADLINE_MS: u64 = 180_000;

/// One failure episode with its timestamps (design 13.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureEventRecord {
    /// Identifier (deterministic: detection UTC ms and sequence).
    pub id: String,
    /// Class.
    pub class: FailureClass,
    /// What was observed first.
    pub observed: ObservedFailure,
    /// Action from the FAIL-002 table.
    pub action: FailureAction,
    /// Policy selected when the failure was detected (retained during
    /// recovery, VM-005).
    pub policy: FailurePolicy,
    /// Policy actually in effect (differs from `policy` when a fail-open
    /// fallback could not be activated and the host stayed closed).
    pub effective: FailurePolicy,
    /// Protections unavailable during the episode (disclosed, FAIL-004).
    pub absent_protections: Vec<CapabilityId>,
    /// Detection.
    pub detected: Stamp,
    /// First enforcement / fallback action issued.
    pub activation_start: Option<Stamp>,
    /// Last enforcement / fallback action acknowledged.
    pub activation_end: Option<Stamp>,
    /// Policy behavior verified (fallback verified, forwarding disabled
    /// verified, guest tables confirmed).
    pub verified: Option<Stamp>,
    /// Guest health (or, for an inspection outage, inspection) first
    /// independently verified for the current exit; the restore objective
    /// is measured from here. Reset on relapse.
    #[serde(default)]
    pub health_verified: Option<Stamp>,
    /// Exit actions started (after the exit hysteresis).
    pub exit_start: Option<Stamp>,
    /// Exit finished (normal routing and inspection verified).
    pub exit_end: Option<Stamp>,
    /// Re-entries of the policy after a relapse during exit.
    #[serde(default)]
    pub reentries: Vec<Reentry>,
    /// Free-form outcome notes (e.g. `superseded by VM failure`).
    pub notes: Vec<String>,
}

/// One re-entry of the policy after a relapse (its own verification
/// measurement, so the first entry's numbers are not reused).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reentry {
    /// Relapse detected.
    pub at: Stamp,
    /// Policy verified again.
    pub verified: Option<Stamp>,
}

/// A `failure_event` table row (`shared/storage` migration 0001).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureEventRow {
    /// `id`.
    pub id: String,
    /// `entered_at` (UTC ms).
    pub entered_at: i64,
    /// `exited_at` (UTC ms).
    pub exited_at: Option<i64>,
    /// `policy` (`fail_open` / `fail_closed`).
    pub policy: String,
    /// `class` (snake_case).
    pub class: String,
    /// `absent_protections_json`.
    pub absent_protections_json: String,
}

fn snake<T: Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => s,
        Ok(other) => other.to_string(),
        Err(e) => format!("unserializable: {e}"),
    }
}

impl FailureEventRecord {
    /// A record for a newly detected failure.
    pub fn new(
        id: String,
        class: FailureClass,
        observed: ObservedFailure,
        action: FailureAction,
        policy: FailurePolicy,
        detected: Stamp,
    ) -> Self {
        FailureEventRecord {
            id,
            class,
            observed,
            action,
            policy,
            effective: policy,
            absent_protections: Vec::new(),
            detected,
            activation_start: None,
            activation_end: None,
            verified: None,
            health_verified: None,
            exit_start: None,
            exit_end: None,
            reentries: Vec::new(),
            notes: Vec::new(),
        }
    }

    /// True once the episode ended.
    pub fn is_closed(&self) -> bool {
        self.exit_end.is_some()
    }

    /// Maps to the storage row. `exited_at` uses the exit end.
    pub fn to_row(&self) -> FailureEventRow {
        FailureEventRow {
            id: self.id.clone(),
            entered_at: self.detected.utc.as_millis(),
            exited_at: self.exit_end.map(|s| s.utc.as_millis()),
            policy: snake(&self.effective),
            class: snake(&self.class),
            absent_protections_json: serde_json::to_string(&self.absent_protections)
                .unwrap_or_else(|_| "[]".to_owned()),
        }
    }
}

/// What a measurement starts from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reference {
    /// The externally injected failure (FAIL-005 reference).
    Injection,
    /// Detection by the engine (lower bound when no injection time is
    /// known).
    Detection,
    /// Guest health independently verified (restore objective).
    HealthVerified,
    /// Start of the exit actions (restore objective when no health
    /// verification instant was recorded; lower bound).
    ExitStart,
    /// A relapse during exit (re-entry measurement).
    Relapse,
    /// Later of Ubuntu ready and controlled WAN ready (boot objective).
    Readiness,
}

/// Measured objective.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeadlineKind {
    /// Fail-closed enforcement in place (no numeric objective; reported).
    FailClosedEnforcement,
    /// Fail-open fallback verified (60 s).
    FailOpenActivation,
    /// Normal routing and inspection restored (120 s).
    Restore,
    /// Automatic boot to full protection (180 s).
    Boot,
}

/// One measured objective.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadlineResult {
    /// Objective.
    pub kind: DeadlineKind,
    /// Limit, if FAIL-005 sets a number.
    pub limit_ms: Option<u64>,
    /// Measured duration, if both ends are known.
    pub measured_ms: Option<u64>,
    /// Starting point.
    pub reference: Reference,
    /// `Some(true)` met, `Some(false)` missed, `None` not measurable (yet)
    /// or no numeric objective.
    pub met: Option<bool>,
    /// Why the objective is missed or not measurable, if not obvious.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl DeadlineResult {
    fn new(
        kind: DeadlineKind,
        limit_ms: Option<u64>,
        measured_ms: Option<u64>,
        reference: Reference,
    ) -> Self {
        let met = match (limit_ms, measured_ms) {
            (Some(l), Some(m)) => Some(m <= l),
            _ => None,
        };
        DeadlineResult {
            kind,
            limit_ms,
            measured_ms,
            reference,
            met,
            detail: None,
        }
    }

    fn missed(
        kind: DeadlineKind,
        limit_ms: Option<u64>,
        reference: Reference,
        detail: &str,
    ) -> Self {
        DeadlineResult {
            kind,
            limit_ms,
            measured_ms: None,
            reference,
            met: Some(false),
            detail: Some(detail.to_owned()),
        }
    }
}

/// Deadline evaluation of one episode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadlineReport {
    /// Episode.
    pub failure_id: String,
    /// Class.
    pub class: FailureClass,
    /// Policy in effect.
    pub effective: FailurePolicy,
    /// Results.
    pub results: Vec<DeadlineResult>,
}

impl DeadlineReport {
    /// True if no measured objective was missed.
    pub fn all_met(&self) -> bool {
        self.results.iter().all(|r| r.met != Some(false))
    }

    /// The result for `kind`, if evaluated.
    pub fn get(&self, kind: DeadlineKind) -> Option<&DeadlineResult> {
        self.results.iter().find(|r| r.kind == kind)
    }
}

fn utc_diff(end: UtcTimestamp, start: UtcTimestamp) -> u64 {
    u64::try_from(end.millis_since(start)).unwrap_or(0)
}

/// Evaluates the FAIL-005 objectives for one episode. `injected` is the
/// UTC time of the externally injected failure, if known.
pub fn evaluate(record: &FailureEventRecord, injected: Option<UtcTimestamp>) -> DeadlineReport {
    let measure_from_failure = |end: Option<Stamp>| -> (Option<u64>, Reference) {
        match injected {
            Some(inj) => (end.map(|e| utc_diff(e.utc, inj)), Reference::Injection),
            None => (end.map(|e| e.since(record.detected)), Reference::Detection),
        }
    };
    let mut results = Vec::new();
    // The objective follows the *selected* policy: a selected fail-open
    // whose fallback never became available missed its objective.
    match (record.policy, record.effective) {
        (FailurePolicy::FailOpen, FailurePolicy::FailOpen) => {
            let (m, r) = measure_from_failure(record.verified);
            results.push(DeadlineResult::new(
                DeadlineKind::FailOpenActivation,
                Some(FAIL_OPEN_DEADLINE_MS),
                m,
                r,
            ));
        }
        (FailurePolicy::FailOpen, FailurePolicy::FailClosed) => {
            let (_, r) = measure_from_failure(None);
            results.push(DeadlineResult::missed(
                DeadlineKind::FailOpenActivation,
                Some(FAIL_OPEN_DEADLINE_MS),
                r,
                "fail-open selected but the fallback was unavailable; the host stayed closed",
            ));
            let (m, r) = measure_from_failure(record.verified);
            results.push(DeadlineResult::new(
                DeadlineKind::FailClosedEnforcement,
                None,
                m,
                r,
            ));
        }
        (FailurePolicy::FailClosed, _) => {
            let (m, r) = measure_from_failure(record.verified);
            results.push(DeadlineResult::new(
                DeadlineKind::FailClosedEnforcement,
                None,
                m,
                r,
            ));
        }
    }
    for re in &record.reentries {
        let kind = match record.effective {
            FailurePolicy::FailOpen => DeadlineKind::FailOpenActivation,
            FailurePolicy::FailClosed => DeadlineKind::FailClosedEnforcement,
        };
        let limit = (kind == DeadlineKind::FailOpenActivation).then_some(FAIL_OPEN_DEADLINE_MS);
        results.push(DeadlineResult::new(
            kind,
            limit,
            re.verified.map(|v| v.since(re.at)),
            Reference::Relapse,
        ));
    }
    let restore_from = match (record.health_verified, record.exit_start) {
        (Some(h), _) => Some((h, Reference::HealthVerified)),
        (None, Some(x)) => Some((x, Reference::ExitStart)),
        (None, None) => None,
    };
    if let Some((start, reference)) = restore_from {
        let measured = record.exit_end.map(|e| e.since(start));
        results.push(DeadlineResult::new(
            DeadlineKind::Restore,
            Some(RESTORE_DEADLINE_MS),
            measured,
            reference,
        ));
    }
    DeadlineReport {
        failure_id: record.id.clone(),
        class: record.class,
        effective: record.effective,
        results,
    }
}

/// Boot timing (design 4.4, FAIL-005 180 s objective, AT-28).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootTiming {
    /// Boot flow started (controller start).
    pub started: Option<Stamp>,
    /// "Ubuntu ready" (`vopnsensed` READY=1).
    pub ubuntu_ready: Option<Stamp>,
    /// "Controlled WAN ready" (carrier + reachable upstream gateway).
    pub wan_ready: Option<Stamp>,
    /// Guest health verified (links still down).
    pub guest_healthy: Option<Stamp>,
    /// Full configured protection available (routing verified).
    pub operational: Option<Stamp>,
}

impl BootTiming {
    /// The later readiness event, if both are known.
    pub fn readiness(&self) -> Option<Stamp> {
        match (self.ubuntu_ready, self.wan_ready) {
            (Some(a), Some(b)) => Some(a.max(b)),
            _ => None,
        }
    }

    /// Evaluates the 180 s objective. An `operational` earlier than the
    /// later readiness event measures as 0.
    pub fn evaluate(&self) -> DeadlineResult {
        let measured = match (self.readiness(), self.operational) {
            (Some(r), Some(o)) => Some(o.since(r)),
            _ => None,
        };
        DeadlineResult::new(
            DeadlineKind::Boot,
            Some(BOOT_DEADLINE_MS),
            measured,
            Reference::Readiness,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(ms: u64) -> Stamp {
        Stamp::new(ms, UtcTimestamp(1_000_000 + ms as i64))
    }

    fn rec(policy: FailurePolicy) -> FailureEventRecord {
        FailureEventRecord::new(
            "f-1".into(),
            FailureClass::Vm,
            ObservedFailure::Vm,
            FailureAction::ApplyPolicyAndRestart,
            policy,
            at(10_000),
        )
    }

    #[test]
    fn row_mapping() {
        let mut r = rec(FailurePolicy::FailOpen);
        r.absent_protections = vec![CapabilityId::IdsNetwork, CapabilityId::Proxy];
        let row = r.to_row();
        assert_eq!(row.entered_at, 1_010_000);
        assert_eq!(row.exited_at, None);
        assert_eq!(row.policy, "fail_open");
        assert_eq!(row.class, "vm");
        assert_eq!(row.absent_protections_json, r#"["ids_network","proxy"]"#);
        assert!(!r.is_closed());
        r.exit_end = Some(at(20_000));
        r.effective = FailurePolicy::FailClosed;
        let row = r.to_row();
        assert_eq!(row.exited_at, Some(1_020_000));
        assert_eq!(row.policy, "fail_closed");
        assert!(r.is_closed());
        assert_eq!(snake(&serde_json::json!({"a": 1})), r#"{"a":1}"#);
    }

    #[test]
    fn fail_open_deadlines() {
        let mut r = rec(FailurePolicy::FailOpen);
        let rep = evaluate(&r, None);
        let fo = rep.get(DeadlineKind::FailOpenActivation).cloned();
        assert_eq!(fo.as_ref().map(|x| x.met), Some(None));
        assert!(rep.get(DeadlineKind::Restore).is_none());
        assert!(rep.all_met());
        r.verified = Some(at(40_000));
        let rep = evaluate(&r, None);
        let fo = rep.get(DeadlineKind::FailOpenActivation).cloned();
        assert_eq!(fo.as_ref().and_then(|x| x.measured_ms), Some(30_000));
        assert_eq!(fo.as_ref().map(|x| x.reference), Some(Reference::Detection));
        // Injection 35 s before detection pushes it over 60 s.
        let rep = evaluate(&r, Some(UtcTimestamp(1_010_000 - 35_000)));
        let fo = rep.get(DeadlineKind::FailOpenActivation).cloned();
        assert_eq!(fo.as_ref().and_then(|x| x.measured_ms), Some(65_000));
        assert_eq!(fo.as_ref().and_then(|x| x.met), Some(false));
        assert!(!rep.all_met());
        r.exit_start = Some(at(100_000));
        r.exit_end = Some(at(190_000));
        let rep = evaluate(&r, None);
        let rs = rep.get(DeadlineKind::Restore).cloned();
        assert_eq!(rs.as_ref().and_then(|x| x.measured_ms), Some(90_000));
        assert_eq!(rs.as_ref().and_then(|x| x.met), Some(true));
        r.exit_end = Some(at(221_000));
        assert_eq!(
            evaluate(&r, None)
                .get(DeadlineKind::Restore)
                .and_then(|x| x.met),
            Some(false)
        );
        assert_eq!(
            evaluate(&r, None)
                .get(DeadlineKind::Restore)
                .map(|x| x.reference),
            Some(Reference::ExitStart)
        );
        // Health verified before the exit hysteresis: measured from there.
        r.health_verified = Some(at(60_000));
        r.exit_end = Some(at(190_000));
        let rs = evaluate(&r, None).get(DeadlineKind::Restore).cloned();
        assert_eq!(rs.as_ref().and_then(|x| x.measured_ms), Some(130_000));
        assert_eq!(
            rs.as_ref().map(|x| x.reference),
            Some(Reference::HealthVerified)
        );
        assert_eq!(rs.as_ref().and_then(|x| x.met), Some(false));
    }

    #[test]
    fn unavailable_fail_open_is_a_missed_objective() {
        let mut r = rec(FailurePolicy::FailOpen);
        r.effective = FailurePolicy::FailClosed;
        r.verified = Some(at(12_000));
        let rep = evaluate(&r, None);
        let fo = rep.get(DeadlineKind::FailOpenActivation).cloned();
        assert_eq!(fo.as_ref().and_then(|x| x.met), Some(false));
        assert_eq!(fo.as_ref().and_then(|x| x.measured_ms), None);
        assert!(
            fo.as_ref()
                .and_then(|x| x.detail.clone())
                .is_some_and(|d| d.contains("unavailable"))
        );
        assert_eq!(
            rep.get(DeadlineKind::FailClosedEnforcement)
                .and_then(|x| x.measured_ms),
            Some(2_000)
        );
        assert!(!rep.all_met());
    }

    #[test]
    fn reentries_are_measured_separately() {
        let mut r = rec(FailurePolicy::FailOpen);
        r.verified = Some(at(20_000));
        r.reentries.push(Reentry {
            at: at(100_000),
            verified: Some(at(170_000)),
        });
        r.reentries.push(Reentry {
            at: at(200_000),
            verified: None,
        });
        let rep = evaluate(&r, None);
        let re: Vec<&DeadlineResult> = rep
            .results
            .iter()
            .filter(|x| x.reference == Reference::Relapse)
            .collect();
        assert_eq!(re.len(), 2);
        assert_eq!(re[0].measured_ms, Some(70_000));
        assert_eq!(re[0].met, Some(false));
        assert_eq!(re[1].met, None);
        assert!(!rep.all_met());
        let mut c = rec(FailurePolicy::FailClosed);
        c.reentries.push(Reentry {
            at: at(1),
            verified: Some(at(2)),
        });
        assert!(evaluate(&c, None).all_met());
    }

    #[test]
    fn fail_closed_has_no_numeric_objective() {
        let mut r = rec(FailurePolicy::FailClosed);
        r.verified = Some(at(11_000));
        let rep = evaluate(&r, None);
        let fc = rep.get(DeadlineKind::FailClosedEnforcement).cloned();
        assert_eq!(fc.as_ref().and_then(|x| x.measured_ms), Some(1_000));
        assert_eq!(fc.as_ref().and_then(|x| x.met), None);
        assert_eq!(rep.effective, FailurePolicy::FailClosed);
        assert_eq!(rep.failure_id, "f-1");
        assert_eq!(rep.class, FailureClass::Vm);
    }

    #[test]
    fn boot_deadline() {
        let mut b = BootTiming::default();
        assert_eq!(b.evaluate().met, None);
        b.ubuntu_ready = Some(at(5_000));
        assert_eq!(b.readiness(), None);
        b.wan_ready = Some(at(20_000));
        assert_eq!(b.readiness(), Some(at(20_000)));
        b.operational = Some(at(150_000));
        let r = b.evaluate();
        assert_eq!(r.measured_ms, Some(130_000));
        assert_eq!(r.met, Some(true));
        b.operational = Some(at(201_000));
        assert_eq!(b.evaluate().met, Some(false));
        b.operational = Some(at(1_000));
        assert_eq!(b.evaluate().measured_ms, Some(0));
    }
}
