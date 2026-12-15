//! Requirements: APP-006, GUI-002, FAIL-001, FAIL-003, FAIL-004, PRX-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4260c6a7-2c9f-4054-a743-38a1482016a8
//!
//! Application state ([`AppState`]), the state snapshot shown by both GUIs
//! ([`StateSnapshot`]) and the pure derivation [`derive_state`] that
//! implements the precedence of design 7.1:
//!
//! 1. `Error` (unrecoverable);
//! 2. `FailOpen` / `FailClosed` (a failure policy is active);
//! 3. lifecycle phases, in the order `Installing`, `Updating`,
//!    `Provisioning`, `AwaitingAuthorization`, `ConfigurationRequired`,
//!    `CheckingPrerequisites`, `Starting`;
//! 4. `Maintenance`;
//! 5. `Recovering`;
//! 6. `Stopped` (explicit operator stop);
//! 7. `Operational` — every enabled mandatory capability is `Verified`
//!    within its freshness window (and at least one exists);
//! 8. `Degraded` otherwise.
//!
//! `Stopped` is evaluated before the Operational/Degraded fall-through:
//! design 7.1 lists it last, but "Degraded: otherwise" would make it
//! unreachable. Direct-routed (non-enrolled) clients never influence the
//! state (PRX-006).

use crate::alarm::Alarm;
use crate::capability::{CapStatus, Capability};
use crate::policy::FailurePolicy;
use crate::units::UtcTimestamp;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Application state (APP-006).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum AppState {
    /// Controller starting.
    Starting,
    /// Checking prerequisites.
    CheckingPrerequisites,
    /// Waiting for an operator approval.
    AwaitingAuthorization,
    /// Installing.
    Installing,
    /// Updating.
    Updating,
    /// Configuration required.
    ConfigurationRequired,
    /// Provisioning the guest.
    Provisioning,
    /// All enabled mandatory capabilities verified.
    Operational,
    /// Something mandatory is not verified.
    Degraded,
    /// Fail-open policy active.
    FailOpen,
    /// Fail-closed policy active.
    FailClosed,
    /// Recovering without an active failure policy.
    Recovering,
    /// Approved maintenance window.
    Maintenance,
    /// Stopped by the operator.
    Stopped,
    /// Unrecoverable error; operator intervention needed.
    Error,
}

/// A lifecycle phase (precedence group 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum LifecyclePhase {
    /// Installing (highest).
    Installing,
    /// Updating.
    Updating,
    /// Provisioning.
    Provisioning,
    /// Awaiting authorization.
    AwaitingAuthorization,
    /// Configuration required.
    ConfigurationRequired,
    /// Checking prerequisites.
    CheckingPrerequisites,
    /// Starting (lowest).
    Starting,
}

impl LifecyclePhase {
    /// The corresponding state.
    pub fn state(self) -> AppState {
        match self {
            LifecyclePhase::Installing => AppState::Installing,
            LifecyclePhase::Updating => AppState::Updating,
            LifecyclePhase::Provisioning => AppState::Provisioning,
            LifecyclePhase::AwaitingAuthorization => AppState::AwaitingAuthorization,
            LifecyclePhase::ConfigurationRequired => AppState::ConfigurationRequired,
            LifecyclePhase::CheckingPrerequisites => AppState::CheckingPrerequisites,
            LifecyclePhase::Starting => AppState::Starting,
        }
    }
}

/// Kind of overlay activity (APP-006: may coexist with fail-open/closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum ActivityKind {
    /// Recovery in progress.
    Recovery,
    /// Maintenance in progress.
    Maintenance,
}

/// Recovery/maintenance activity overlay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct ActivityIndicator {
    /// Kind.
    pub kind: ActivityKind,
    /// Description.
    pub reason: String,
    /// Start time.
    pub since: UtcTimestamp,
}

/// Availability of forwarding or protection (GUI-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum Availability {
    /// Fully available.
    Available,
    /// Partially available.
    Reduced,
    /// Not available.
    Unavailable,
    /// Unknown.
    Unknown,
}

/// The state snapshot shown in both GUIs' header (GUI-002).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct StateSnapshot {
    /// Current state.
    pub state: AppState,
    /// Reason.
    pub reason: String,
    /// Since when.
    pub since: UtcTimestamp,
    /// Overlay activity.
    pub activity: Option<ActivityIndicator>,
    /// Selected failure policy.
    pub failure_policy: FailurePolicy,
    /// Capabilities.
    pub capabilities: Vec<Capability>,
    /// Active alarms.
    pub alarms: Vec<Alarm>,
    /// Pending approvals.
    pub pending_approvals: u32,
    /// Forwarding availability.
    pub forwarding: Availability,
    /// Protection availability.
    pub protection: Availability,
}

/// An active failure policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct ActiveFailure {
    /// The policy in force.
    pub policy: FailurePolicy,
    /// Reason.
    pub reason: String,
}

/// Inputs to [`derive_state`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct StateInputs {
    /// Evaluation time.
    pub now: UtcTimestamp,
    /// Unrecoverable condition, if any.
    pub unrecoverable: Option<String>,
    /// Active failure policy, if any.
    pub failure: Option<ActiveFailure>,
    /// Active lifecycle phases with reasons.
    pub lifecycle: Vec<(LifecyclePhase, String)>,
    /// Active maintenance window.
    pub maintenance: Option<String>,
    /// Recovery in progress.
    pub recovering: Option<String>,
    /// Explicit operator stop.
    pub operator_stopped: Option<String>,
    /// Capabilities.
    pub capabilities: Vec<Capability>,
    /// Health tick interval in ms; freshness window = tick + 15 s.
    #[ts(type = "number")]
    pub health_tick_ms: i64,
}

/// Grace added to the health tick for capability freshness (design 7.1).
pub const FRESHNESS_GRACE_MS: i64 = 15_000;

/// Output of [`derive_state`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct DerivedState {
    /// State.
    pub state: AppState,
    /// Reason.
    pub reason: String,
    /// Overlay.
    pub activity: Option<ActivityKind>,
}

/// Computes the application state from inputs (design 7.1). Pure.
pub fn derive_state(i: &StateInputs) -> DerivedState {
    let activity = if i.recovering.is_some() {
        Some(ActivityKind::Recovery)
    } else if i.maintenance.is_some() {
        Some(ActivityKind::Maintenance)
    } else {
        None
    };
    let out = |state, reason: &str| DerivedState {
        state,
        reason: reason.to_owned(),
        activity,
    };

    if let Some(r) = &i.unrecoverable {
        return out(AppState::Error, r);
    }
    if let Some(f) = &i.failure {
        let s = match f.policy {
            FailurePolicy::FailOpen => AppState::FailOpen,
            FailurePolicy::FailClosed => AppState::FailClosed,
        };
        return out(s, &f.reason);
    }
    if let Some((phase, reason)) = i.lifecycle.iter().min_by_key(|(p, _)| *p) {
        return out(phase.state(), reason);
    }
    if let Some(r) = &i.maintenance {
        return out(AppState::Maintenance, r);
    }
    if let Some(r) = &i.recovering {
        return out(AppState::Recovering, r);
    }
    if let Some(r) = &i.operator_stopped {
        return out(AppState::Stopped, r);
    }

    let window = i.health_tick_ms.saturating_add(FRESHNESS_GRACE_MS);
    let required: Vec<&Capability> = i.capabilities.iter().filter(|c| c.is_required()).collect();
    if required.is_empty() {
        return out(AppState::Degraded, "no mandatory capability is registered");
    }
    let failing: Vec<&Capability> = required
        .iter()
        .copied()
        .filter(|c| !c.is_fresh_verified(i.now, window))
        .collect();
    if failing.is_empty() {
        return out(
            AppState::Operational,
            "all enabled mandatory capabilities verified",
        );
    }
    let names: Vec<String> = failing
        .iter()
        .map(|c| {
            let why = if c.status == CapStatus::Verified {
                "stale"
            } else {
                match c.status {
                    CapStatus::Degraded => "degraded",
                    CapStatus::Failed => "failed",
                    CapStatus::Disabled => "disabled",
                    _ => "unknown",
                }
            };
            format!("{} {why}", c.id)
        })
        .collect();
    out(
        AppState::Degraded,
        &format!("not verified: {}", names.join(", ")),
    )
}

/// Forwarding availability for a state.
pub fn forwarding_availability(state: AppState) -> Availability {
    match state {
        AppState::Operational
        | AppState::Degraded
        | AppState::Maintenance
        | AppState::Recovering => Availability::Available,
        AppState::FailOpen => Availability::Reduced,
        AppState::FailClosed | AppState::Stopped | AppState::Error => Availability::Unavailable,
        _ => Availability::Unknown,
    }
}

/// Protection availability for a state and its capabilities: `Available`
/// when operational, `Reduced` when degraded or failed open with
/// forwarding, `Unavailable` when nothing is enforced.
pub fn protection_availability(state: AppState) -> Availability {
    match state {
        AppState::Operational => Availability::Available,
        AppState::Degraded | AppState::FailOpen | AppState::Recovering | AppState::Maintenance => {
            Availability::Reduced
        }
        // Fail-closed: nothing forwards, so nothing unprotected passes.
        AppState::FailClosed => Availability::Available,
        AppState::Stopped | AppState::Error => Availability::Unavailable,
        _ => Availability::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::CapabilityId;
    use crate::test_support::{json_round_trip, toml_round_trip};
    use proptest::prelude::*;

    fn verified(id: CapabilityId, at: i64) -> Capability {
        let mut c = Capability::unknown(id, true, true);
        c.mark_verified(UtcTimestamp(at), "ok");
        c
    }

    fn base() -> StateInputs {
        StateInputs {
            now: UtcTimestamp(100_000),
            capabilities: vec![
                verified(CapabilityId::Firewall, 99_000),
                verified(CapabilityId::Vm, 99_000),
            ],
            health_tick_ms: 2_000,
            ..StateInputs::default()
        }
    }

    #[test]
    fn state_inputs_are_toml_representable() {
        let mut i = base();
        i.lifecycle = vec![
            (LifecyclePhase::Updating, "apt".into()),
            (LifecyclePhase::Provisioning, "guest".into()),
        ];
        i.maintenance = Some("window".into());
        toml_round_trip(&i);
        toml_round_trip(&StateInputs::default());
    }

    #[test]
    fn operational_requires_fresh_verified_mandatory() {
        let i = base();
        assert_eq!(derive_state(&i).state, AppState::Operational);
        // Optional or disabled capabilities do not matter.
        let mut j = i.clone();
        j.capabilities
            .push(Capability::unknown(CapabilityId::Cache, true, false));
        j.capabilities
            .push(Capability::unknown(CapabilityId::Updates, false, true));
        assert_eq!(derive_state(&j).state, AppState::Operational);
        // Stale.
        let mut k = i.clone();
        k.capabilities[0].last_verified = Some(UtcTimestamp(100_000 - 17_001));
        let d = derive_state(&k);
        assert_eq!(d.state, AppState::Degraded);
        assert!(d.reason.contains("firewall stale"), "{}", d.reason);
        // Exactly at the window edge is still fresh.
        k.capabilities[0].last_verified = Some(UtcTimestamp(100_000 - 17_000));
        assert_eq!(derive_state(&k).state, AppState::Operational);
        // Failed.
        let mut f = i.clone();
        f.capabilities[1].mark(CapStatus::Failed, "down");
        f.capabilities[0].mark(CapStatus::Degraded, "x");
        let d = derive_state(&f);
        assert_eq!(d.state, AppState::Degraded);
        assert!(d.reason.contains("vm failed") && d.reason.contains("firewall degraded"));
        let mut u = i.clone();
        u.capabilities[0].status = CapStatus::Unknown;
        u.capabilities[1].status = CapStatus::Disabled;
        let d = derive_state(&u);
        assert!(d.reason.contains("unknown") && d.reason.contains("disabled"));
        // No mandatory capability at all: never Operational.
        let e = StateInputs {
            capabilities: vec![],
            ..i
        };
        assert_eq!(derive_state(&e).state, AppState::Degraded);
    }

    #[test]
    fn precedence_order() {
        let mut i = base();
        i.operator_stopped = Some("stop".into());
        assert_eq!(derive_state(&i).state, AppState::Stopped);
        i.recovering = Some("guest service restart".into());
        let d = derive_state(&i);
        assert_eq!(
            (d.state, d.activity),
            (AppState::Recovering, Some(ActivityKind::Recovery))
        );
        i.maintenance = Some("window".into());
        assert_eq!(derive_state(&i).state, AppState::Maintenance);
        i.lifecycle.push((LifecyclePhase::Starting, "boot".into()));
        i.lifecycle
            .push((LifecyclePhase::Updating, "update".into()));
        let d = derive_state(&i);
        assert_eq!((d.state, d.reason.as_str()), (AppState::Updating, "update"));
        i.failure = Some(ActiveFailure {
            policy: FailurePolicy::FailOpen,
            reason: "vm".into(),
        });
        let d = derive_state(&i);
        assert_eq!(d.state, AppState::FailOpen);
        assert_eq!(
            d.activity,
            Some(ActivityKind::Recovery),
            "overlay coexists with fail-open"
        );
        i.failure = Some(ActiveFailure {
            policy: FailurePolicy::FailClosed,
            reason: "vm".into(),
        });
        assert_eq!(derive_state(&i).state, AppState::FailClosed);
        i.unrecoverable = Some("restart limit".into());
        assert_eq!(derive_state(&i).state, AppState::Error);
        let mut m = base();
        m.maintenance = Some("w".into());
        assert_eq!(derive_state(&m).activity, Some(ActivityKind::Maintenance));
    }

    #[test]
    fn lifecycle_rank() {
        let phases = [
            LifecyclePhase::Installing,
            LifecyclePhase::Updating,
            LifecyclePhase::Provisioning,
            LifecyclePhase::AwaitingAuthorization,
            LifecyclePhase::ConfigurationRequired,
            LifecyclePhase::CheckingPrerequisites,
            LifecyclePhase::Starting,
        ];
        for w in phases.windows(2) {
            assert!(w[0] < w[1]);
            let mut i = base();
            i.lifecycle = vec![(w[1], "b".into()), (w[0], "a".into())];
            assert_eq!(derive_state(&i).state, w[0].state());
        }
        for p in phases {
            json_round_trip(&p);
        }
    }

    #[test]
    fn availability_tables() {
        assert_eq!(
            forwarding_availability(AppState::Operational),
            Availability::Available
        );
        assert_eq!(
            forwarding_availability(AppState::FailOpen),
            Availability::Reduced
        );
        assert_eq!(
            forwarding_availability(AppState::FailClosed),
            Availability::Unavailable
        );
        assert_eq!(
            forwarding_availability(AppState::Starting),
            Availability::Unknown
        );
        assert_eq!(
            protection_availability(AppState::Operational),
            Availability::Available
        );
        assert_eq!(
            protection_availability(AppState::FailOpen),
            Availability::Reduced
        );
        assert_eq!(
            protection_availability(AppState::FailClosed),
            Availability::Available
        );
        assert_eq!(
            protection_availability(AppState::Error),
            Availability::Unavailable
        );
        assert_eq!(
            protection_availability(AppState::Installing),
            Availability::Unknown
        );
    }

    #[test]
    fn snapshot_round_trip() {
        let s = StateSnapshot {
            state: AppState::Degraded,
            reason: "x".into(),
            since: UtcTimestamp(1),
            activity: Some(ActivityIndicator {
                kind: ActivityKind::Recovery,
                reason: "r".into(),
                since: UtcTimestamp(2),
            }),
            failure_policy: FailurePolicy::FailClosed,
            capabilities: base().capabilities,
            alarms: vec![],
            pending_approvals: 2,
            forwarding: Availability::Available,
            protection: Availability::Reduced,
        };
        json_round_trip(&s);
        json_round_trip(&base());
        json_round_trip(&derive_state(&base()));
    }

    fn arb_inputs() -> impl Strategy<Value = StateInputs> {
        (
            any::<bool>(),
            proptest::option::of(any::<bool>()),
            proptest::collection::vec(0usize..7, 0..3),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            proptest::collection::vec(
                (
                    0usize..26,
                    any::<bool>(),
                    any::<bool>(),
                    0u8..5,
                    proptest::option::of(0i64..200_000),
                ),
                0..8,
            ),
        )
            .prop_map(|(unrec, fail, phases, maint, rec, stop, caps)| {
                const P: [LifecyclePhase; 7] = [
                    LifecyclePhase::Installing,
                    LifecyclePhase::Updating,
                    LifecyclePhase::Provisioning,
                    LifecyclePhase::AwaitingAuthorization,
                    LifecyclePhase::ConfigurationRequired,
                    LifecyclePhase::CheckingPrerequisites,
                    LifecyclePhase::Starting,
                ];
                const S: [CapStatus; 5] = [
                    CapStatus::Verified,
                    CapStatus::Degraded,
                    CapStatus::Failed,
                    CapStatus::Unknown,
                    CapStatus::Disabled,
                ];
                StateInputs {
                    now: UtcTimestamp(200_000),
                    unrecoverable: unrec.then(|| "e".to_owned()),
                    failure: fail.map(|open| ActiveFailure {
                        policy: if open {
                            FailurePolicy::FailOpen
                        } else {
                            FailurePolicy::FailClosed
                        },
                        reason: "f".into(),
                    }),
                    lifecycle: phases.into_iter().map(|p| (P[p], "l".to_owned())).collect(),
                    maintenance: maint.then(|| "m".to_owned()),
                    recovering: rec.then(|| "r".to_owned()),
                    operator_stopped: stop.then(|| "s".to_owned()),
                    capabilities: caps
                        .into_iter()
                        .map(|(id, en, man, st, lv)| Capability {
                            id: CapabilityId::ALL[id],
                            enabled: en,
                            mandatory: man,
                            status: S[st as usize],
                            detail: String::new(),
                            last_verified: lv.map(UtcTimestamp),
                        })
                        .collect(),
                    health_tick_ms: 2_000,
                }
            })
    }

    proptest! {
        #[test]
        fn prop_precedence(i in arb_inputs()) {
            let d = derive_state(&i);
            if i.unrecoverable.is_some() {
                prop_assert_eq!(d.state, AppState::Error);
            } else if let Some(f) = &i.failure {
                prop_assert_eq!(d.state, if f.policy == FailurePolicy::FailOpen { AppState::FailOpen } else { AppState::FailClosed });
            } else if !i.lifecycle.is_empty() {
                let best = i.lifecycle.iter().map(|(p, _)| *p).min().map(LifecyclePhase::state);
                prop_assert_eq!(Some(d.state), best);
            } else if i.maintenance.is_some() {
                prop_assert_eq!(d.state, AppState::Maintenance);
            } else if i.recovering.is_some() {
                prop_assert_eq!(d.state, AppState::Recovering);
            } else if i.operator_stopped.is_some() {
                prop_assert_eq!(d.state, AppState::Stopped);
            } else {
                prop_assert!(matches!(d.state, AppState::Operational | AppState::Degraded));
            }
            if d.state == AppState::Operational {
                let req: Vec<_> = i.capabilities.iter().filter(|c| c.enabled && c.mandatory).collect();
                prop_assert!(!req.is_empty());
                for c in req {
                    prop_assert_eq!(c.status, CapStatus::Verified);
                    prop_assert!(i.now.millis_since(c.last_verified.expect("verified")) <= 17_000);
                }
            }
            prop_assert_eq!(d.activity.is_some(), i.recovering.is_some() || i.maintenance.is_some());
        }
    }
}
