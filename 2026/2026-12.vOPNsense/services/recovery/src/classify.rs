//! Requirements: FAIL-002, SEC-005, AV-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 420d0c31-be45-4d88-b174-de6b67f75e34
//!
//! FAIL-002 classification on top of the shared mapping table
//! ([`vop_domain::policy::classify`], design 13.1).
//!
//! Explicit rule: a single-object denial, an object scan failure, a malware
//! block or an IPS drop is **never** a failure class and never authorizes a
//! failure policy (FAIL-002, SEC-005, AV-004). [`classify_signal`],
//! [`classify_outcome`] and [`classify_security_event`] exist so that the
//! controller can route those signals through one documented function that
//! always answers `None`.

use serde::{Deserialize, Serialize};
use vop_domain::config::IdsMode;
use vop_domain::policy::{
    Classification, FailureAction, FailureClass, ObservedFailure, classify as domain_classify,
};
use vop_domain::security::{InspectionOutcome, SecurityEvent};

/// An observed failure with its class and action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassifiedFailure {
    /// What was observed.
    pub observed: ObservedFailure,
    /// Class (FAIL-002).
    pub class: FailureClass,
    /// Action (design 13.1 table).
    pub action: FailureAction,
}

/// Severity rank used to pick the primary failure (higher wins).
pub fn severity(class: FailureClass) -> u8 {
    match class {
        FailureClass::Vm => 7,
        FailureClass::FirewallRouting => 6,
        FailureClass::RuntimeStorage => 5,
        FailureClass::ProxyInspection => 4,
        FailureClass::IdsIps => 3,
        FailureClass::Cache => 2,
        FailureClass::LinkLoss => 1,
        FailureClass::GuiControlTelemetry => 0,
    }
}

/// Classifies one observation (delegates to the shared table).
pub fn classify_observed(
    observed: &ObservedFailure,
    ids_mode: IdsMode,
) -> Option<ClassifiedFailure> {
    domain_classify(observed, ids_mode).map(|Classification { class, action }| ClassifiedFailure {
        observed: observed.clone(),
        class,
        action,
    })
}

/// Classifies every observation, most severe first (stable for equal
/// severity), dropping duplicates and non-failures.
pub fn classify_all(observed: &[ObservedFailure], ids_mode: IdsMode) -> Vec<ClassifiedFailure> {
    let mut out: Vec<ClassifiedFailure> = Vec::new();
    for o in observed {
        if out.iter().any(|c| c.observed == *o) {
            continue;
        }
        if let Some(c) = classify_observed(o, ids_mode) {
            out.push(c);
        }
    }
    out.sort_by_key(|c| std::cmp::Reverse(severity(c.class)));
    out
}

/// The most severe classified failure, if any.
pub fn primary(observed: &[ObservedFailure], ids_mode: IdsMode) -> Option<ClassifiedFailure> {
    classify_all(observed, ids_mode).into_iter().next()
}

/// True for actions that invoke the selected failure policy.
pub fn invokes_policy(action: FailureAction) -> bool {
    matches!(
        action,
        FailureAction::ApplyPolicy | FailureAction::ApplyPolicyAndRestart
    )
}

/// Per-object or per-flow security signals. None of them is a failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Signal {
    /// An explicit policy denial of one request or flow.
    ObjectDenied,
    /// One object could not be scanned (unsupported, timeout, limit, error).
    ObjectScanFailure,
    /// Malware blocked.
    MalwareBlocked,
    /// IPS drop.
    IpsDrop,
}

/// Always `None`: per-object signals never enter a failure class.
pub fn classify_signal(signal: &Signal, ids_mode: IdsMode) -> Option<Classification> {
    let observed = match signal {
        Signal::ObjectDenied => return None,
        Signal::ObjectScanFailure => ObservedFailure::SingleObjectScanFailure,
        Signal::MalwareBlocked => ObservedFailure::MalwareBlock,
        Signal::IpsDrop => ObservedFailure::IpsDrop,
    };
    domain_classify(&observed, ids_mode)
}

/// Maps an inspection outcome to its per-object signal, if it is one.
pub fn outcome_signal(outcome: &InspectionOutcome) -> Option<Signal> {
    match outcome {
        InspectionOutcome::MalwareDetected { .. } | InspectionOutcome::Quarantined => {
            Some(Signal::MalwareBlocked)
        }
        InspectionOutcome::IpsBlocked { .. } => Some(Signal::IpsDrop),
        InspectionOutcome::Uninspectable { .. }
        | InspectionOutcome::LimitExceededKnown
        | InspectionOutcome::LimitExceededLate { .. }
        | InspectionOutcome::ScanError { .. } => Some(Signal::ObjectScanFailure),
        _ => None,
    }
}

/// Always `None`: an inspection outcome of one object is never a failure.
pub fn classify_outcome(outcome: &InspectionOutcome, ids_mode: IdsMode) -> Option<Classification> {
    outcome_signal(outcome).and_then(|s| classify_signal(&s, ids_mode))
}

/// Always `None`: a security event (alert, drop, block) is never a failure.
pub fn classify_security_event(
    _event: &SecurityEvent,
    _ids_mode: IdsMode,
) -> Option<Classification> {
    classify_signal(&Signal::IpsDrop, IdsMode::Ips)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_domain::policy::GuestService;

    #[test]
    fn table_and_ordering() {
        let obs = vec![
            ObservedFailure::Gui,
            ObservedFailure::CacheDir,
            ObservedFailure::Vm,
            ObservedFailure::Gui,
            ObservedFailure::IpsDrop,
            ObservedFailure::ServiceDown {
                service: GuestService::Squid,
            },
        ];
        let c = classify_all(&obs, IdsMode::Ids);
        let classes: Vec<FailureClass> = c.iter().map(|x| x.class).collect();
        assert_eq!(
            classes,
            vec![
                FailureClass::Vm,
                FailureClass::ProxyInspection,
                FailureClass::Cache,
                FailureClass::GuiControlTelemetry
            ]
        );
        assert_eq!(
            primary(&obs, IdsMode::Ids).map(|p| p.class),
            Some(FailureClass::Vm)
        );
        assert_eq!(primary(&[], IdsMode::Ids), None);
        assert!(invokes_policy(FailureAction::ApplyPolicy));
        assert!(invokes_policy(FailureAction::ApplyPolicyAndRestart));
        assert!(!invokes_policy(FailureAction::ReportNoFallback));
    }

    #[test]
    fn severity_is_total() {
        let all = [
            FailureClass::GuiControlTelemetry,
            FailureClass::LinkLoss,
            FailureClass::Cache,
            FailureClass::IdsIps,
            FailureClass::ProxyInspection,
            FailureClass::RuntimeStorage,
            FailureClass::FirewallRouting,
            FailureClass::Vm,
        ];
        for w in all.windows(2) {
            assert!(severity(w[0]) < severity(w[1]));
        }
    }

    #[test]
    fn ids_mode_changes_network_suricata_action() {
        let o = ObservedFailure::ServiceDown {
            service: GuestService::NetworkSuricata,
        };
        assert_eq!(
            classify_observed(&o, IdsMode::Ips).map(|c| c.action),
            Some(FailureAction::ApplyPolicy)
        );
        assert_eq!(
            classify_observed(&o, IdsMode::Ids).map(|c| c.action),
            Some(FailureAction::DegradedAlertOnly)
        );
    }

    #[test]
    fn per_object_signals_are_never_failures() {
        for s in [
            Signal::ObjectDenied,
            Signal::ObjectScanFailure,
            Signal::MalwareBlocked,
            Signal::IpsDrop,
        ] {
            assert_eq!(classify_signal(&s, IdsMode::Ips), None);
            assert_eq!(classify_signal(&s, IdsMode::Ids), None);
        }
        let outcomes = vec![
            InspectionOutcome::Clean,
            InspectionOutcome::MalwareDetected {
                name: "Eicar".into(),
            },
            InspectionOutcome::IpsBlocked { sid: 1, rev: 1 },
            InspectionOutcome::Alerted { sid: 1, rev: 1 },
            InspectionOutcome::Uninspectable { reason: "x".into() },
            InspectionOutcome::LimitExceededKnown,
            InspectionOutcome::LimitExceededLate { released: None },
            InspectionOutcome::Quarantined,
            InspectionOutcome::ScanError { detail: "e".into() },
            InspectionOutcome::NotApplicable,
        ];
        for o in &outcomes {
            assert_eq!(classify_outcome(o, IdsMode::Ips), None);
        }
        assert_eq!(
            outcome_signal(&InspectionOutcome::IpsBlocked { sid: 1, rev: 1 }),
            Some(Signal::IpsDrop)
        );
        assert_eq!(
            outcome_signal(&InspectionOutcome::Quarantined),
            Some(Signal::MalwareBlocked)
        );
        assert_eq!(
            outcome_signal(&InspectionOutcome::ScanError {
                detail: String::new()
            }),
            Some(Signal::ObjectScanFailure)
        );
        assert_eq!(outcome_signal(&InspectionOutcome::Clean), None);
        let ser = serde_json::to_string(&Signal::IpsDrop).unwrap_or_default();
        assert_eq!(ser, r#"{"kind":"ips_drop"}"#);
    }
}
