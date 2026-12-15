//! Requirements: APP-006, GUI-002, MON-001, FAIL-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42aac07d-fbdc-4722-89c9-d1ac1884f155
//!
//! Application state (design 7.1). [`derive`] is the pure function
//! `inputs → (AppState, reason)` with the precedence Error › FailOpen /
//! FailClosed › lifecycle phases › Maintenance › Recovering › Stopped ›
//! Operational (every enabled mandatory capability verified within its
//! freshness window) › Degraded; it delegates to the shared
//! `vop_domain::state::derive_state` so both GUIs and the controller use one
//! rule. [`StateService`] holds the inputs (capability registry, alarms,
//! lifecycle phases, failure policy, recovery/maintenance overlays, pending
//! approvals), recomputes the state on every change and on the health tick,
//! and publishes `state`, `capability` and `alarm` events. A critical alarm
//! also creates an attention item (D11).

use crate::attention::AttentionService;
use crate::clock::Clock;
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::sync::Arc;
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_domain::UtcTimestamp;
use vop_domain::alarm::{Alarm, AlarmSeverity};
use vop_domain::capability::{CapStatus, Capability, CapabilityId};
use vop_domain::events::DomainEvent;
use vop_domain::ids::{Actor, AlarmId};
use vop_domain::policy::FailurePolicy;
use vop_domain::security::Component;
use vop_domain::state::{
    ActiveFailure, ActivityIndicator, DerivedState, LifecyclePhase, StateInputs, StateSnapshot,
    derive_state, forwarding_availability, protection_availability,
};

/// Default capability health tick (ms); freshness window = tick + 15 s.
pub const DEFAULT_HEALTH_TICK_MS: i64 = 10_000;
/// Cleared alarms kept for display.
const CLEARED_ALARMS_KEPT: usize = 200;

/// Pure state derivation (design 7.1).
pub fn derive(inputs: &StateInputs) -> DerivedState {
    derive_state(inputs)
}

/// Snapshot shown by both GUIs, from derived state and context.
pub fn snapshot_of(inputs: &StateInputs, ctx: &SnapshotContext) -> StateSnapshot {
    let d = derive(inputs);
    let activity = d.activity.map(|kind| ActivityIndicator {
        kind,
        reason: match kind {
            vop_domain::state::ActivityKind::Recovery => {
                inputs.recovering.clone().unwrap_or_default()
            }
            vop_domain::state::ActivityKind::Maintenance => {
                inputs.maintenance.clone().unwrap_or_default()
            }
        },
        since: ctx.activity_since,
    });
    StateSnapshot {
        state: d.state,
        reason: d.reason,
        since: ctx.since,
        activity,
        failure_policy: ctx.failure_policy,
        capabilities: inputs.capabilities.clone(),
        alarms: ctx.alarms.clone(),
        pending_approvals: ctx.pending_approvals,
        forwarding: forwarding_availability(d.state),
        protection: protection_availability(d.state),
    }
}

/// Non-derived parts of a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotContext {
    /// When the current state was entered.
    pub since: UtcTimestamp,
    /// When the current activity overlay started.
    pub activity_since: UtcTimestamp,
    /// Selected failure policy.
    pub failure_policy: FailurePolicy,
    /// Active alarms.
    pub alarms: Vec<Alarm>,
    /// Pending approvals.
    pub pending_approvals: u32,
}

#[derive(Debug)]
struct Inner {
    unrecoverable: Option<String>,
    /// Runtime-storage `Error` reason; written only by the runtime-root
    /// health check, kept apart from `unrecoverable` (written by recovery
    /// and startup) so neither writer clears the other's condition.
    storage_error: Option<String>,
    failure: Option<ActiveFailure>,
    lifecycle: BTreeMap<LifecyclePhase, String>,
    maintenance: Option<String>,
    recovering: Option<String>,
    operator_stopped: Option<String>,
    capabilities: BTreeMap<CapabilityId, Capability>,
    /// Capability holds: a held capability keeps this status and detail
    /// whatever its verifiers report, until the hold is released.
    holds: BTreeMap<CapabilityId, (CapStatus, String)>,
    alarms: Vec<Alarm>,
    failure_policy: FailurePolicy,
    health_tick_ms: i64,
    pending_approvals: u32,
    last: Option<StateSnapshot>,
    since: UtcTimestamp,
    activity_since: UtcTimestamp,
}

/// Holder of the state inputs; publishes changes on the event bus.
#[derive(Debug)]
pub struct StateService {
    inner: Mutex<Inner>,
    bus: Arc<crate::events::EventBus>,
    attention: Arc<AttentionService>,
    clock: Arc<dyn Clock>,
}

impl StateService {
    /// A service in state `Starting` (no inputs yet).
    pub fn new(
        bus: Arc<crate::events::EventBus>,
        attention: Arc<AttentionService>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let now = clock.now();
        let svc = StateService {
            inner: Mutex::new(Inner {
                unrecoverable: None,
                storage_error: None,
                failure: None,
                lifecycle: BTreeMap::new(),
                maintenance: None,
                recovering: None,
                operator_stopped: None,
                capabilities: BTreeMap::new(),
                holds: BTreeMap::new(),
                alarms: Vec::new(),
                failure_policy: FailurePolicy::default(),
                health_tick_ms: DEFAULT_HEALTH_TICK_MS,
                pending_approvals: 0,
                last: None,
                since: now,
                activity_since: now,
            }),
            bus,
            attention,
            clock,
        };
        svc.update(|i| {
            i.lifecycle
                .insert(LifecyclePhase::Starting, "controller starting".to_owned());
        });
        svc
    }

    fn inputs_of(i: &Inner, now: UtcTimestamp) -> StateInputs {
        StateInputs {
            now,
            unrecoverable: i.unrecoverable.clone().or_else(|| i.storage_error.clone()),
            failure: i.failure.clone(),
            lifecycle: i.lifecycle.iter().map(|(p, r)| (*p, r.clone())).collect(),
            maintenance: i.maintenance.clone(),
            recovering: i.recovering.clone(),
            operator_stopped: i.operator_stopped.clone(),
            capabilities: i.capabilities.values().cloned().collect(),
            health_tick_ms: i.health_tick_ms,
        }
    }

    /// The current inputs (for diagnostics and tests).
    pub fn inputs(&self) -> StateInputs {
        Self::inputs_of(&self.inner.lock(), self.clock.now())
    }

    /// Applies `f` to the inputs, recomputes the snapshot and publishes a
    /// `state` event when the visible state changed.
    fn update(&self, f: impl FnOnce(&mut Inner)) -> StateSnapshot {
        let now = self.clock.now();
        let (snap, changed) = {
            let mut i = self.inner.lock();
            let before_activity = i
                .last
                .as_ref()
                .and_then(|s| s.activity.as_ref().map(|a| a.kind));
            f(&mut i);
            let inputs = Self::inputs_of(&i, now);
            let d = derive(&inputs);
            if i.last.as_ref().is_none_or(|s| s.state != d.state) {
                i.since = now;
            }
            if d.activity != before_activity {
                i.activity_since = now;
            }
            let ctx = SnapshotContext {
                since: i.since,
                activity_since: i.activity_since,
                failure_policy: i.failure_policy,
                alarms: i.alarms.iter().filter(|a| a.is_active()).cloned().collect(),
                pending_approvals: i.pending_approvals,
            };
            let snap = snapshot_of(&inputs, &ctx);
            let changed = i.last.as_ref() != Some(&snap);
            i.last = Some(snap.clone());
            (snap, changed)
        };
        if changed {
            self.bus.publish(DomainEvent::State(snap.clone()));
        }
        snap
    }

    /// The current snapshot (recomputed, so freshness is current).
    pub fn snapshot(&self) -> StateSnapshot {
        self.update(|_| {})
    }

    /// Health tick: re-evaluates freshness windows.
    pub fn tick(&self) -> StateSnapshot {
        self.update(|_| {})
    }

    /// Enters (`Some(reason)`) or leaves (`None`) a lifecycle phase.
    pub fn set_phase(&self, phase: LifecyclePhase, reason: Option<String>) -> StateSnapshot {
        self.update(|i| match reason {
            Some(r) => {
                i.lifecycle.insert(phase, r);
            }
            None => {
                i.lifecycle.remove(&phase);
            }
        })
    }

    /// Sets or clears the unrecoverable condition (`Error`).
    pub fn set_unrecoverable(&self, reason: Option<String>) -> StateSnapshot {
        self.update(|i| i.unrecoverable = reason)
    }

    /// Sets or clears the runtime-storage `Error` condition (design 7.1).
    /// Independent of [`Self::set_unrecoverable`]: `Error` holds while
    /// either is set.
    pub fn set_storage_error(&self, reason: Option<String>) -> StateSnapshot {
        self.update(|i| i.storage_error = reason)
    }

    /// Returns the runtime-storage `Error` reason, if set.
    pub fn storage_error(&self) -> Option<String> {
        self.inner.lock().storage_error.clone()
    }

    /// Sets or clears an active failure policy (`FailOpen`/`FailClosed`).
    pub fn set_failure(&self, failure: Option<ActiveFailure>) -> StateSnapshot {
        self.update(|i| i.failure = failure)
    }

    /// Sets or clears the maintenance overlay.
    pub fn set_maintenance(&self, reason: Option<String>) -> StateSnapshot {
        self.update(|i| i.maintenance = reason)
    }

    /// Sets or clears the recovery overlay.
    pub fn set_recovering(&self, reason: Option<String>) -> StateSnapshot {
        self.update(|i| i.recovering = reason)
    }

    /// Sets or clears an explicit operator stop.
    pub fn set_operator_stopped(&self, reason: Option<String>) -> StateSnapshot {
        self.update(|i| i.operator_stopped = reason)
    }

    /// Sets the selected failure policy (shown even when not active).
    pub fn set_failure_policy(&self, policy: FailurePolicy) -> StateSnapshot {
        self.update(|i| i.failure_policy = policy)
    }

    /// Sets the capability health tick (ms).
    pub fn set_health_tick_ms(&self, ms: i64) -> StateSnapshot {
        self.update(|i| i.health_tick_ms = ms.max(0))
    }

    /// Sets the number of pending approvals.
    pub fn set_pending_approvals(&self, n: u32) -> StateSnapshot {
        self.update(|i| i.pending_approvals = n)
    }

    /// Registers (or replaces) a capability and publishes it.
    pub fn register_capability(&self, cap: Capability) {
        let mut cap = cap;
        self.update(|i| {
            if let Some((status, detail)) = i.holds.get(&cap.id) {
                cap.mark(*status, detail.clone());
            }
            i.capabilities.insert(cap.id, cap.clone());
        });
        self.bus.publish(DomainEvent::Capability(cap));
    }

    /// Holds capability `id` at `status` with `detail`: later updates and
    /// registrations (for example guest health polls) cannot change its
    /// status until [`StateService::release_capability`]. Used for
    /// conditions only an operator action ends (a compromised inspection
    /// CA stops TLS interception until a new generation is committed).
    pub fn hold_capability(&self, id: CapabilityId, status: CapStatus, detail: &str) {
        let mut out = None;
        self.update(|i| {
            i.holds.insert(id, (status, detail.to_owned()));
            if let Some(c) = i.capabilities.get_mut(&id) {
                c.mark(status, detail);
                out = Some(c.clone());
            }
        });
        if let Some(c) = out {
            self.bus.publish(DomainEvent::Capability(c));
        }
    }

    /// Releases a hold set by [`StateService::hold_capability`]; the
    /// capability keeps its status until its verifier reports again.
    pub fn release_capability(&self, id: CapabilityId) {
        self.update(|i| {
            i.holds.remove(&id);
        });
    }

    /// True while capability `id` is held.
    pub fn capability_held(&self, id: CapabilityId) -> bool {
        self.inner.lock().holds.contains_key(&id)
    }

    /// Modifies a registered capability; publishes it when it changed.
    pub fn update_capability(
        &self,
        id: CapabilityId,
        f: impl FnOnce(&mut Capability),
    ) -> Option<Capability> {
        let mut out = None;
        self.update(|i| {
            if let Some(c) = i.capabilities.get_mut(&id) {
                let before = c.clone();
                f(c);
                if let Some((status, detail)) = i.holds.get(&id) {
                    c.mark(*status, detail.clone());
                }
                if *c != before {
                    out = Some(c.clone());
                }
            }
        });
        if let Some(c) = &out {
            self.bus.publish(DomainEvent::Capability(c.clone()));
        }
        out
    }

    /// One capability.
    pub fn capability(&self, id: CapabilityId) -> Option<Capability> {
        self.inner.lock().capabilities.get(&id).cloned()
    }

    /// Every registered capability.
    pub fn capabilities(&self) -> Vec<Capability> {
        self.inner.lock().capabilities.values().cloned().collect()
    }

    /// Raises an alarm, unless an active alarm with the same `code` exists
    /// (then that one is returned). Publishes it; critical alarms also
    /// create an attention item.
    pub fn raise_alarm(
        &self,
        code: &str,
        severity: AlarmSeverity,
        component: Component,
        message: &str,
    ) -> Alarm {
        let now = self.clock.now();
        let mut created = None;
        let mut existing = None;
        self.update(|i| {
            if let Some(a) = i.alarms.iter().find(|a| a.is_active() && a.code == code) {
                existing = Some(a.clone());
                return;
            }
            let a = Alarm::raise(code, severity, component, message, now);
            i.alarms.push(a.clone());
            created = Some(a);
        });
        if let Some(a) = existing {
            return a;
        }
        let a = created.unwrap_or_else(|| Alarm::raise(code, severity, component, message, now));
        self.bus.publish(DomainEvent::Alarm(a.clone()));
        if let Err(e) = self.attention.critical_alarm(&a) {
            tracing::warn!(error = %e, code, "attention item for critical alarm not recorded");
        }
        a
    }

    /// Clears the active alarm with `code`, if any.
    pub fn clear_alarm(&self, code: &str) -> Option<Alarm> {
        let now = self.clock.now();
        let mut cleared = None;
        self.update(|i| {
            if let Some(a) = i
                .alarms
                .iter_mut()
                .find(|a| a.is_active() && a.code == code)
            {
                // `clear` only fails for an inactive alarm, excluded above.
                let _ = a.clear(now);
                cleared = Some(a.clone());
            }
            let cleared_count = i.alarms.iter().filter(|a| !a.is_active()).count();
            if cleared_count > CLEARED_ALARMS_KEPT {
                let mut drop = cleared_count - CLEARED_ALARMS_KEPT;
                i.alarms.retain(|a| {
                    if drop > 0 && !a.is_active() {
                        drop -= 1;
                        false
                    } else {
                        true
                    }
                });
            }
        });
        if let Some(a) = &cleared {
            self.bus.publish(DomainEvent::Alarm(a.clone()));
        }
        cleared
    }

    /// Acknowledges an alarm (it stays active until cleared).
    pub fn acknowledge_alarm(&self, id: AlarmId, actor: &Actor) -> Result<Alarm, ApiError> {
        let now = self.clock.now();
        let mut result = Err(ApiError::new(
            ApiErrorCode::NotFound,
            format!("alarm {id} not found"),
        ));
        self.update(|i| {
            if let Some(a) = i.alarms.iter_mut().find(|a| a.id == id) {
                result = match a.acknowledge(actor.clone(), now) {
                    Ok(()) => Ok(a.clone()),
                    Err(e) => Err(ApiError::new(ApiErrorCode::InvalidState, e.to_string())),
                };
            }
        });
        if let Ok(a) = &result {
            self.bus.publish(DomainEvent::Alarm(a.clone()));
        }
        result
    }

    /// Active alarms, oldest first.
    pub fn alarms(&self) -> Vec<Alarm> {
        self.inner
            .lock()
            .alarms
            .iter()
            .filter(|a| a.is_active())
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use crate::db::Db;
    use crate::events::EventBus;
    use proptest::prelude::*;
    use vop_domain::capability::CapStatus;
    use vop_domain::state::AppState;

    fn now() -> UtcTimestamp {
        UtcTimestamp::from_millis(1_765_000_000_000)
    }

    fn cap(id: CapabilityId, status: CapStatus, verified_ago: Option<i64>) -> Capability {
        Capability {
            id,
            enabled: true,
            mandatory: true,
            status,
            detail: String::new(),
            last_verified: verified_ago.map(|a| now().minus_millis(a)),
        }
    }

    fn phase_strategy() -> impl Strategy<Value = LifecyclePhase> {
        prop_oneof![
            Just(LifecyclePhase::Installing),
            Just(LifecyclePhase::Updating),
            Just(LifecyclePhase::Provisioning),
            Just(LifecyclePhase::AwaitingAuthorization),
            Just(LifecyclePhase::ConfigurationRequired),
            Just(LifecyclePhase::CheckingPrerequisites),
            Just(LifecyclePhase::Starting),
        ]
    }

    fn inputs_strategy() -> impl Strategy<Value = StateInputs> {
        (
            proptest::option::of("[a-z]{1,8}"),
            proptest::option::of(prop_oneof![
                Just(FailurePolicy::FailOpen),
                Just(FailurePolicy::FailClosed)
            ]),
            proptest::collection::vec(phase_strategy(), 0..3),
            proptest::option::of("[a-z]{1,8}"),
            proptest::option::of("[a-z]{1,8}"),
            proptest::option::of("[a-z]{1,8}"),
            proptest::collection::vec(
                (
                    0usize..27,
                    0u8..5,
                    proptest::option::of(0i64..60_000),
                    any::<bool>(),
                ),
                0..6,
            ),
        )
            .prop_map(
                |(unrec, fail, phases, maint, recov, stopped, caps)| StateInputs {
                    now: now(),
                    unrecoverable: unrec,
                    failure: fail.map(|policy| ActiveFailure {
                        policy,
                        reason: "f".into(),
                    }),
                    lifecycle: phases.into_iter().map(|p| (p, "p".to_owned())).collect(),
                    maintenance: maint,
                    recovering: recov,
                    operator_stopped: stopped,
                    capabilities: {
                        let mut seen = std::collections::BTreeSet::new();
                        caps.into_iter()
                            .filter(|(i, ..)| seen.insert(*i))
                            .map(|(i, s, ago, mandatory)| {
                                let status = [
                                    CapStatus::Verified,
                                    CapStatus::Degraded,
                                    CapStatus::Failed,
                                    CapStatus::Unknown,
                                    CapStatus::Disabled,
                                ][s as usize];
                                Capability {
                                    mandatory,
                                    ..cap(CapabilityId::ALL[i], status, ago)
                                }
                            })
                            .collect()
                    },
                    health_tick_ms: DEFAULT_HEALTH_TICK_MS,
                },
            )
    }

    proptest! {
        /// APP-006 precedence (design 7.1), checked against every
        /// combination of inputs.
        #[test]
        fn precedence_holds(i in inputs_strategy()) {
            let d = derive(&i);
            if i.unrecoverable.is_some() {
                prop_assert_eq!(d.state, AppState::Error);
            } else if let Some(f) = &i.failure {
                prop_assert_eq!(d.state, if f.policy == FailurePolicy::FailOpen { AppState::FailOpen } else { AppState::FailClosed });
            } else if let Some(min) = i.lifecycle.iter().map(|(p, _)| *p).min() {
                prop_assert_eq!(d.state, min.state());
            } else if i.maintenance.is_some() {
                prop_assert_eq!(d.state, AppState::Maintenance);
            } else if i.recovering.is_some() {
                prop_assert_eq!(d.state, AppState::Recovering);
            } else if i.operator_stopped.is_some() {
                prop_assert_eq!(d.state, AppState::Stopped);
            } else {
                let window = i.health_tick_ms + vop_domain::state::FRESHNESS_GRACE_MS;
                let required: Vec<_> = i.capabilities.iter().filter(|c| c.is_required()).collect();
                let all_fresh = !required.is_empty() && required.iter().all(|c| c.is_fresh_verified(i.now, window));
                prop_assert_eq!(d.state, if all_fresh { AppState::Operational } else { AppState::Degraded });
            }
            // Recovery/maintenance overlays are always reported (APP-006).
            prop_assert_eq!(d.activity.is_some(), i.recovering.is_some() || i.maintenance.is_some());
        }

        /// Operational never holds with a stale or unverified mandatory
        /// capability: a running VM or absent alarms is not sufficient.
        #[test]
        fn operational_requires_fresh_verification(ago in 0i64..120_000, status in 0u8..5) {
            let s = [CapStatus::Verified, CapStatus::Degraded, CapStatus::Failed, CapStatus::Unknown, CapStatus::Disabled][status as usize];
            let i = StateInputs {
                now: now(),
                capabilities: vec![cap(CapabilityId::Vm, s, Some(ago)), cap(CapabilityId::Firewall, CapStatus::Verified, Some(0))],
                health_tick_ms: DEFAULT_HEALTH_TICK_MS,
                ..StateInputs::default()
            };
            let operational = derive(&i).state == AppState::Operational;
            prop_assert_eq!(operational, s == CapStatus::Verified && ago <= DEFAULT_HEALTH_TICK_MS + vop_domain::state::FRESHNESS_GRACE_MS);
        }
    }

    struct Fx {
        _dir: tempfile::TempDir,
        svc: StateService,
        bus: Arc<EventBus>,
        clock: Arc<ManualClock>,
        attention: Arc<AttentionService>,
    }

    fn fx() -> Fx {
        let dir = tempfile::tempdir().expect("tmp");
        let db = Db::open(&dir.path().join("s.db"), dir.path()).expect("db");
        let clock = Arc::new(ManualClock::new(now()));
        let bus = Arc::new(EventBus::new(clock.clone()));
        let attention = Arc::new(AttentionService::new(db, bus.clone(), clock.clone(), None));
        let svc = StateService::new(bus.clone(), attention.clone(), clock.clone());
        Fx {
            _dir: dir,
            svc,
            bus,
            clock,
            attention,
        }
    }

    #[test]
    fn service_tracks_phases_capabilities_and_freshness() {
        let f = fx();
        assert_eq!(f.svc.snapshot().state, AppState::Starting);
        let mut rx = f.bus.subscribe();
        f.svc.set_phase(LifecyclePhase::Starting, None);
        assert_eq!(f.svc.snapshot().state, AppState::Degraded);
        assert!(matches!(
            rx.try_recv().expect("state event").event,
            DomainEvent::State(_)
        ));
        f.svc
            .register_capability(Capability::unknown(CapabilityId::Vm, true, true));
        assert!(
            f.svc
                .update_capability(CapabilityId::Vm, |c| c.mark_verified(now(), "ok"))
                .is_some()
        );
        assert!(f.svc.update_capability(CapabilityId::Vm, |_| {}).is_none());
        assert!(f.svc.update_capability(CapabilityId::Gui, |_| {}).is_none());
        let s = f.svc.snapshot();
        assert_eq!(s.state, AppState::Operational);
        assert_eq!(
            f.svc.capability(CapabilityId::Vm).map(|c| c.status),
            Some(CapStatus::Verified)
        );
        assert_eq!(f.svc.capabilities().len(), 1);
        // Stale after tick + 15 s.
        f.clock.advance_ms(DEFAULT_HEALTH_TICK_MS + 16_000);
        assert_eq!(f.svc.tick().state, AppState::Degraded);
        assert!(f.svc.snapshot().since > now());
        f.svc.set_health_tick_ms(120_000);
        assert_eq!(f.svc.snapshot().state, AppState::Operational);
        assert_eq!(f.svc.inputs().health_tick_ms, 120_000);
    }

    #[test]
    fn overlays_failure_and_counts() {
        let f = fx();
        f.svc.set_phase(LifecyclePhase::Starting, None);
        f.svc.set_failure_policy(FailurePolicy::FailOpen);
        f.svc.set_recovering(Some("guest restart".into()));
        let s = f.svc.set_failure(Some(ActiveFailure {
            policy: FailurePolicy::FailOpen,
            reason: "vm down".into(),
        }));
        assert_eq!(s.state, AppState::FailOpen);
        assert_eq!(
            s.activity.as_ref().map(|a| a.reason.as_str()),
            Some("guest restart")
        );
        assert_eq!(s.failure_policy, FailurePolicy::FailOpen);
        f.svc.set_failure(None);
        f.svc.set_recovering(None);
        assert_eq!(
            f.svc.set_maintenance(Some("window".into())).state,
            AppState::Maintenance
        );
        f.svc.set_maintenance(None);
        assert_eq!(
            f.svc.set_operator_stopped(Some("stopped".into())).state,
            AppState::Stopped
        );
        f.svc.set_operator_stopped(None);
        assert_eq!(
            f.svc.set_unrecoverable(Some("root missing".into())).state,
            AppState::Error
        );
        f.svc.set_unrecoverable(None);
        f.svc.set_storage_error(Some("root".into()));
        assert_eq!(f.svc.storage_error().as_deref(), Some("root"));
        assert_eq!(f.svc.set_unrecoverable(None).state, AppState::Error);
        f.svc.set_storage_error(None);
        assert_ne!(f.svc.set_unrecoverable(None).state, AppState::Error);
        assert_eq!(f.svc.set_pending_approvals(3).pending_approvals, 3);
    }

    #[test]
    fn alarms_dedupe_ack_clear_and_attention() {
        let f = fx();
        let a = f.svc.raise_alarm(
            "storage",
            AlarmSeverity::Critical,
            Component::Controller,
            "root missing",
        );
        let again = f.svc.raise_alarm(
            "storage",
            AlarmSeverity::Critical,
            Component::Controller,
            "root missing",
        );
        assert_eq!(a.id, again.id);
        assert_eq!(f.svc.alarms().len(), 1);
        assert_eq!(f.attention.unacknowledged().expect("list").len(), 1);
        let actor = Actor {
            uid: 1,
            user: "u".into(),
        };
        assert!(f.svc.acknowledge_alarm(a.id, &actor).is_ok());
        assert_eq!(
            f.svc
                .acknowledge_alarm(a.id, &actor)
                .expect_err("twice")
                .code,
            ApiErrorCode::InvalidState
        );
        assert_eq!(
            f.svc
                .acknowledge_alarm(AlarmId::new(), &actor)
                .expect_err("missing")
                .code,
            ApiErrorCode::NotFound
        );
        assert!(f.svc.clear_alarm("storage").is_some());
        assert!(f.svc.clear_alarm("storage").is_none());
        assert!(f.svc.alarms().is_empty());
        for n in 0..(CLEARED_ALARMS_KEPT + 3) {
            let code = format!("c{n}");
            f.svc
                .raise_alarm(&code, AlarmSeverity::Info, Component::Host, "x");
            f.svc.clear_alarm(&code);
        }
        assert!(f.svc.inner.lock().alarms.len() <= CLEARED_ALARMS_KEPT);
    }

    #[test]
    fn held_capabilities_ignore_verifiers_until_released() {
        let f = fx();
        let id = CapabilityId::TlsInspection;
        f.svc.hold_capability(id, CapStatus::Failed, "held");
        f.svc
            .register_capability(Capability::unknown(id, true, true));
        assert_eq!(
            f.svc.capability(id).map(|c| c.status),
            Some(CapStatus::Failed)
        );
        f.svc
            .update_capability(id, |c| c.mark_verified(now(), "verifier says ok"));
        let c = f.svc.capability(id).expect("cap");
        assert_eq!(c.status, CapStatus::Failed);
        assert_eq!(c.detail, "held");
        assert!(f.svc.capability_held(id));
        f.svc.hold_capability(id, CapStatus::Degraded, "held again");
        assert_eq!(
            f.svc.capability(id).map(|c| c.status),
            Some(CapStatus::Degraded)
        );
        f.svc.release_capability(id);
        assert!(!f.svc.capability_held(id));
        f.svc
            .update_capability(id, |c| c.mark_verified(now(), "verifier says ok"));
        assert_eq!(
            f.svc.capability(id).map(|c| c.status),
            Some(CapStatus::Verified)
        );
    }
}
