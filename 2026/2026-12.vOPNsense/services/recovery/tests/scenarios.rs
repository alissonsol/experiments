//! Requirements: FAIL-001, FAIL-002, FAIL-003, FAIL-004, FAIL-005, FAIL-006, VM-005, APP-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425eaaa3-7bb3-4a78-a27f-2fb839de0daa
//!
//! Engine scenario tests: every failure class under both policies,
//! flapping/hysteresis, recovery during fallback, deadline accounting,
//! link loss, runtime storage and guest-agent-only failures.

mod common;

use common::*;
use vop_contracts::guest::GuestServiceName;
use vop_domain::capability::CapabilityId;
use vop_domain::config::IdsMode;
use vop_domain::policy::{FailureClass, FailurePolicy, GuestService, ObservedFailure};
use vop_domain::state::{AppState, StateInputs, derive_state};
use vop_recovery::classify::Signal;
use vop_recovery::events::{
    ALIAS_ENROLLED4, ALIAS_ENROLLED6, ALIAS_FAILOPEN, ALIAS_INSPECT_DOWN4, ALIAS_INSPECT_DOWN6,
    NftPurpose, Readiness,
};
use vop_recovery::failclosed::ProtectedNetworks;
use vop_recovery::health::VmRunState;
use vop_recovery::policy::{RecoveryPhase, RestartState};
use vop_recovery::ports::forwarding_status;
use vop_recovery::timing::DeadlineKind;
use vop_recovery::{Action, Event, RecoveryEvent};

fn alias(a: &Action, name: &str) -> Option<usize> {
    match a {
        Action::UpdateAlias(u) if u.name == name => Some(u.entries.len()),
        _ => None,
    }
}

fn app_state(s: &Sim) -> AppState {
    let mut i = StateInputs::default();
    s.eng.status().apply_to(&mut i);
    derive_state(&i).state
}

// ------------------------------------------------------------------ VM, fail-closed

#[test]
fn vm_failure_fail_closed_guard_restart_and_restore() {
    let mut s = Sim::steady(FailurePolicy::FailClosed);
    let t_crash = s.ms();
    let acts = s.crash();
    assert!(acts.iter().any(|a| matches!(
        a,
        Action::NftApply {
            purpose: NftPurpose::BootGuard,
            ..
        }
    )));
    assert!(acts.contains(&Action::VerifyHostForwarding));
    assert!(acts.iter().any(|a| matches!(
        a,
        Action::RestartVm {
            automatic: true,
            ..
        }
    )));
    assert!(
        !acts
            .iter()
            .any(|a| matches!(a, Action::FallbackActivate { .. })),
        "fail-closed never activates the fallback"
    );
    let st = s.eng.status();
    assert_eq!(st.phase, RecoveryPhase::EnforcementLoss);
    assert_eq!(
        st.active_failure.as_ref().map(|f| f.policy),
        Some(FailurePolicy::FailClosed)
    );
    assert_eq!(app_state(&s), AppState::FailClosed);
    assert!(
        st.recovering
            .as_deref()
            .is_some_and(|r| r.contains("restart attempt 1"))
    );
    assert_eq!(st.failure_class, Some(FailureClass::Vm));
    assert!(st.entered_at.is_some());
    assert!(s.events().iter().any(|e| matches!(
        e,
        RecoveryEvent::PolicyEntered {
            effective: FailurePolicy::FailClosed,
            ..
        }
    )));

    // Guest boots in 20 s; restore: links up, guard released, routing verified.
    let done = s.run_until(60, |a| {
        matches!(a, Action::Emit(RecoveryEvent::PolicyExited { .. }))
    });
    assert!(done.is_some());
    let order: Vec<&Action> = s
        .log
        .iter()
        .filter(|(t, _)| *t > t_crash)
        .map(|(_, a)| a)
        .filter(|a| {
            matches!(
                a,
                Action::SetVmLinks { .. } | Action::NftApply { .. } | Action::VerifyRouting
            )
        })
        .collect();
    assert!(matches!(order.last(), Some(Action::VerifyRouting)));
    let up = order
        .iter()
        .position(|a| matches!(a, Action::SetVmLinks { up: true }))
        .expect("links up");
    let rel = order
        .iter()
        .position(|a| {
            matches!(
                a,
                Action::NftApply {
                    purpose: NftPurpose::BridgeNormal,
                    ..
                }
            )
        })
        .expect("release");
    assert!(up < rel);
    assert_eq!(s.eng.status().phase, RecoveryPhase::Normal);
    assert_eq!(
        s.count(|a| matches!(a, Action::RecordRestartOutcome { success: true })),
        1
    );
    let rec = s.eng.history().last().cloned().expect("record");
    let rep = s.eng.deadline_report(&rec.id, None).expect("report");
    let restore = rep.get(DeadlineKind::Restore).expect("restore");
    assert_eq!(restore.met, Some(true));
    assert!(
        rep.get(DeadlineKind::FailClosedEnforcement)
            .is_some_and(|r| r.measured_ms == Some(0))
    );
    assert!(rec.exit_start.is_some() && rec.exit_end.is_some() && rec.verified.is_some());
    assert_eq!(
        app_state(&s),
        AppState::Degraded,
        "no capabilities registered in this test"
    );
}

#[test]
fn fail_closed_reapplies_guard_when_forwarding_is_not_disabled() {
    let mut s = Sim::steady(FailurePolicy::FailClosed);
    // forwarding on and no route guard: the closed state does not verify
    s.forwarding = forwarding_status(true, true, false, false);
    s.crash();
    assert!(
        s.alarm_codes()
            .contains(&"host-forwarding-not-disabled".to_owned())
    );
    s.forwarding = forwarding_status(true, false, false, false);
    s.run_secs(6);
    assert!(
        s.count(|a| matches!(
            a,
            Action::NftApply {
                purpose: NftPurpose::BootGuard,
                ..
            }
        )) >= 2
    );
    // the rewind re-applies the route guard with the boot guard
    assert!(
        s.count(|a| matches!(
            a,
            Action::NftApply {
                purpose: NftPurpose::RouteGuard,
                ..
            }
        )) >= 2
    );
    assert!(
        s.events()
            .iter()
            .any(|e| matches!(e, RecoveryEvent::PolicyEntered { .. }))
    );
}

/// HW-04: libvirt's `default` NAT network writes `ip_forward` 0->1, which
/// sets every interface's IPv4 `forwarding` to 1, br-wan and br-lan
/// included. With the route guard loaded the host still does not route, so
/// the fail-closed episode verifies closed instead of alarming and
/// re-applying the guard forever.
#[test]
fn libvirt_flipped_bridge_forwarding_still_verifies_closed() {
    let mut s = Sim::steady(FailurePolicy::FailClosed);
    s.forwarding = forwarding_status(true, true, false, true);
    assert!(s.forwarding.bridge_forwarding_enabled());
    let acts = s.crash();
    let pos = |p: &dyn Fn(&Action) -> bool| acts.iter().position(p).expect("action");
    let guard = pos(&|a| {
        matches!(
            a,
            Action::NftApply {
                purpose: NftPurpose::BootGuard,
                ..
            }
        )
    });
    let route_guard = pos(&|a| {
        matches!(
            a,
            Action::NftApply {
                purpose: NftPurpose::RouteGuard,
                table,
            } if table.table == "vopnsense_failclosed"
        )
    });
    let verify = pos(&|a| *a == Action::VerifyHostForwarding);
    assert!(guard < route_guard && route_guard < verify);
    assert!(
        !s.alarm_codes()
            .contains(&"host-forwarding-not-disabled".to_owned()),
        "{:?}",
        s.alarm_codes()
    );
    let rec = s.eng.current_record().expect("record");
    assert!(rec.verified.is_some(), "the episode verified closed");
    assert_eq!(rec.effective, FailurePolicy::FailClosed);
    // without the route guard the same sysctls fail the verification
    let mut s = Sim::steady(FailurePolicy::FailClosed);
    s.forwarding = forwarding_status(true, true, false, false);
    s.crash();
    assert!(
        s.alarm_codes()
            .contains(&"host-forwarding-not-disabled".to_owned())
    );
}

/// A failing route guard load is retried like the boot guard; the episode
/// does not verify closed until it is in place.
#[test]
fn route_guard_failure_is_retried_before_verification() {
    let mut s = Sim::steady(FailurePolicy::FailClosed);
    s.fail.insert("route_guard");
    s.crash();
    assert_eq!(s.count(|a| *a == Action::VerifyHostForwarding), 0);
    s.run_secs(12);
    assert!(
        s.count(|a| matches!(
            a,
            Action::NftApply {
                purpose: NftPurpose::RouteGuard,
                ..
            }
        )) >= 2
    );
    assert_eq!(s.count(|a| *a == Action::VerifyHostForwarding), 0);
    s.fail.remove("route_guard");
    s.run_secs(12);
    assert!(s.count(|a| *a == Action::VerifyHostForwarding) >= 1);
    assert!(s.eng.current_record().is_some_and(|r| r.verified.is_some()));
}

// ------------------------------------------------------------------ VM, fail-open

#[test]
fn vm_failure_fail_open_fallback_and_exit_sequence() {
    let mut s = Sim::steady(FailurePolicy::FailOpen);
    let acts = s.crash();
    let pos = |p: &dyn Fn(&Action) -> bool| acts.iter().position(p);
    let act = pos(&|a| matches!(a, Action::FallbackActivate { profile_id } if profile_id == "r1"))
        .expect("activate");
    let ver = pos(&|a| *a == Action::FallbackVerify).expect("verify");
    let rst = pos(&|a| matches!(a, Action::RestartVm { .. })).expect("restart");
    assert!(
        act < ver && act < rst,
        "activation is not delayed by the restart"
    );
    let entered = s.events().into_iter().find_map(|e| match e {
        RecoveryEvent::PolicyEntered {
            effective, absent, ..
        } => Some((effective, absent)),
        _ => None,
    });
    let (eff, absent) = entered.expect("entered");
    assert_eq!(eff, FailurePolicy::FailOpen);
    assert_eq!(
        absent,
        vec![
            CapabilityId::IdsNetwork,
            CapabilityId::IdsPayload,
            CapabilityId::TlsInspection,
            CapabilityId::Antivirus,
            CapabilityId::Proxy,
            CapabilityId::Cache
        ]
    );
    assert!(s.eng.status().fallback_active);
    assert_eq!(app_state(&s), AppState::FailOpen);

    let t_exit = s
        .run_until(60, |a| *a == Action::FallbackDeactivate)
        .expect("deactivate");
    assert!(
        s.events()
            .iter()
            .any(|e| matches!(e, RecoveryEvent::PolicyExited { .. }))
    );
    let seq: Vec<String> = s
        .log
        .iter()
        .filter(|(t, _)| *t >= t_exit)
        .filter_map(|(_, a)| match a {
            Action::FallbackDeactivate => Some("deactivate".to_owned()),
            Action::ImportLeases(_) => Some("leases".to_owned()),
            Action::SetVmLinks { up: true } => Some("links_up".to_owned()),
            Action::VerifyRouting => Some("verify".to_owned()),
            _ => None,
        })
        .collect();
    assert_eq!(seq, vec!["deactivate", "leases", "links_up", "verify"]);
    let rec = s.eng.history().last().cloned().expect("rec");
    let rep = s
        .eng
        .deadline_report(&rec.id, Some(rec.detected.utc.minus_millis(2_000)))
        .expect("rep");
    let fo = rep.get(DeadlineKind::FailOpenActivation).expect("fo");
    assert_eq!(fo.measured_ms, Some(2_000));
    assert_eq!(fo.met, Some(true));
    assert!(rep.all_met());
    assert!(!s.eng.status().fallback_active);
}

#[test]
fn fail_open_without_profile_stays_closed() {
    let mut s = Sim::new(config(FailurePolicy::FailOpen, false));
    s.send(libvirt(VmRunState::Running, true));
    s.run_secs(3);
    let acts = s.crash();
    assert!(
        !acts
            .iter()
            .any(|a| matches!(a, Action::FallbackActivate { .. }))
    );
    assert!(
        s.alarm_codes()
            .contains(&"fallback-profile-missing".to_owned())
    );
    let st = s.eng.status();
    assert_eq!(
        st.active_failure.as_ref().map(|f| f.policy),
        Some(FailurePolicy::FailClosed)
    );
    assert!(
        st.active_failure
            .is_some_and(|f| f.reason.contains("unavailable"))
    );
    assert_eq!(st.selected_policy, FailurePolicy::FailOpen);
}

#[test]
fn fail_open_activation_failures_fall_back_to_closed() {
    let mut s = Sim::steady(FailurePolicy::FailOpen);
    s.fail.insert("fallback_activate");
    s.crash();
    s.run_secs(20);
    assert_eq!(s.count(|a| matches!(a, Action::FallbackActivate { .. })), 3);
    assert!(
        s.alarm_codes()
            .contains(&"fallback-activation-failed".to_owned())
    );
    assert!(
        s.count(|a| matches!(
            a,
            Action::NftApply {
                purpose: NftPurpose::BootGuard,
                ..
            }
        )) >= 1
    );
    // the fail-closed fallback path loads the route guard after the guard
    let guard = s.log.iter().position(|(_, a)| {
        matches!(
            a,
            Action::NftApply {
                purpose: NftPurpose::BootGuard,
                ..
            }
        )
    });
    let route_guard = s.log.iter().position(|(_, a)| {
        matches!(
            a,
            Action::NftApply {
                purpose: NftPurpose::RouteGuard,
                ..
            }
        )
    });
    assert!(guard.is_some() && guard < route_guard, "{route_guard:?}");
    assert_eq!(
        s.eng.current_record().map(|r| r.effective),
        Some(FailurePolicy::FailClosed)
    );
}

#[test]
fn fail_open_verification_alarm_and_retry() {
    let mut s = Sim::steady(FailurePolicy::FailOpen);
    s.fallback_ok = false;
    s.boot_delay_ms = None;
    s.crash();
    s.run_secs(35);
    assert!(s.alarm_codes().contains(&"fallback-unverified".to_owned()));
    assert!(s.count(|a| *a == Action::FallbackVerify) >= 3);
    let st = s.eng.status();
    assert!(
        st.active_failure
            .is_some_and(|f| f.reason.contains("activating"))
    );
    s.fallback_ok = true;
    s.run_secs(6);
    assert!(
        s.events()
            .iter()
            .any(|e| matches!(e, RecoveryEvent::PolicyEntered { .. }))
    );
    let rec = s.eng.current_record().cloned().expect("rec");
    let rep = s.eng.deadline_report(&rec.id, None).expect("rep");
    assert_eq!(
        rep.get(DeadlineKind::FailOpenActivation)
            .and_then(|r| r.met),
        Some(true)
    );
    // Injection 30 s before detection: objective missed.
    let rep = s
        .eng
        .deadline_report(&rec.id, Some(rec.detected.utc.minus_millis(30_000)))
        .expect("rep");
    assert_eq!(
        rep.get(DeadlineKind::FailOpenActivation)
            .and_then(|r| r.met),
        Some(false)
    );
    assert!(s.eng.deadline_report("nope", None).is_none());
}

// ------------------------------------------------------------------ restart limiter

#[test]
fn restart_limit_reached_sets_error_and_keeps_policy() {
    let mut s = Sim::steady(FailurePolicy::FailOpen);
    s.boot_delay_ms = None;
    s.crash_after_restart_ms = Some(8_000);
    s.crash();
    s.run_secs(120);
    assert_eq!(s.limiter_used, 3);
    let st = s.eng.status();
    assert!(
        st.unrecoverable
            .as_deref()
            .is_some_and(|u| u.contains("operator intervention"))
    );
    assert_eq!(st.restart, Some(RestartState::LimitReached));
    assert!(st.fallback_active, "fail-open fallback stays during error");
    assert_eq!(app_state(&s), AppState::Error);
    assert!(
        s.events()
            .iter()
            .any(|e| matches!(e, RecoveryEvent::RestartLimitReached { .. }))
    );
    assert_eq!(
        s.count(|a| matches!(a, Action::RecordRestartOutcome { success: false })),
        3
    );
    // No further automatic restarts.
    let before = s.count(|a| matches!(a, Action::RestartVm { .. }));
    s.run_secs(60);
    assert_eq!(s.count(|a| matches!(a, Action::RestartVm { .. })), before);

    // Operator intervention restarts and, once healthy, recovery completes.
    s.crash_after_restart_ms = None;
    s.boot_delay_ms = Some(5_000);
    let acts = s.send(Event::OperatorRestart);
    assert!(acts.iter().any(|a| matches!(
        a,
        Action::RestartVm {
            automatic: false,
            ..
        }
    )));
    assert!(s.eng.status().unrecoverable.is_none());
    s.run_until(60, |a| {
        matches!(a, Action::Emit(RecoveryEvent::PolicyExited { .. }))
    })
    .expect("exit");
    assert_eq!(s.eng.status().phase, RecoveryPhase::Normal);
}

#[test]
fn restart_timeout_counts_as_failed_attempt() {
    let mut s = Sim::steady(FailurePolicy::FailClosed);
    s.boot_delay_ms = None;
    s.crash();
    s.run_secs(305);
    assert_eq!(
        s.count(|a| matches!(a, Action::RecordRestartOutcome { success: false })),
        1
    );
    assert_eq!(s.limiter_used, 2);
}

#[test]
fn restart_failure_and_limiter_unavailable_retry_without_counting() {
    let mut s = Sim::steady(FailurePolicy::FailClosed);
    s.fail.insert("limiter");
    s.crash();
    s.run_secs(12);
    assert_eq!(s.limiter_used, 0);
    assert!(
        s.alarm_codes()
            .contains(&"restart-attempt-failed".to_owned())
    );
    assert!(s.count(|a| matches!(a, Action::RestartVm { .. })) >= 2);
    s.fail.remove("limiter");
    s.fail.insert("restart");
    s.run_secs(6);
    assert!(s.limiter_used >= 1);
    s.fail.remove("restart");
    s.run_until(60, |a| {
        matches!(a, Action::Emit(RecoveryEvent::PolicyExited { .. }))
    })
    .expect("exit");
}

// ------------------------------------------------------------------ relapse during exit

#[test]
fn recovery_during_fallback_relapse_reactivates() {
    let mut s = Sim::steady(FailurePolicy::FailOpen);
    s.crash();
    // Guest becomes healthy, exit starts, then routing verification fails.
    s.routing_ok = false;
    s.run_until(60, |a| *a == Action::FallbackDeactivate)
        .expect("exit started");
    // VM crashes again during the exit.
    s.run_secs(3);
    s.crash();
    s.run_secs(2);
    assert!(s.alarm_codes().contains(&"recovery-relapse".to_owned()));
    assert!(
        s.count(|a| matches!(a, Action::FallbackActivate { .. })) >= 2,
        "fallback re-activated"
    );
    let rec = s.eng.current_record().cloned().expect("rec");
    assert!(rec.notes.iter().any(|n| n.contains("relapse")));
    // Recovery completes after the hold.
    s.routing_ok = true;
    s.run_until(120, |a| {
        matches!(a, Action::Emit(RecoveryEvent::PolicyExited { .. }))
    })
    .expect("exit");
}

#[test]
fn routing_not_verified_within_deadline_relapses_with_backoff() {
    let mut s = Sim::steady(FailurePolicy::FailClosed);
    s.crash();
    s.routing_ok = false;
    let t = s
        .run_until(60, |a| matches!(a, Action::SetVmLinks { up: true }))
        .expect("links up");
    s.run_secs(130);
    assert!(s.alarm_codes().contains(&"recovery-relapse".to_owned()));
    let downs_after = s
        .log
        .iter()
        .filter(|(ts, a)| *ts > t && matches!(a, Action::SetVmLinks { up: false }))
        .count();
    assert!(downs_after >= 1);
    // the fail-closed relapse re-applies the route guard too
    assert!(s.log.iter().any(|(ts, a)| *ts > t
        && matches!(
            a,
            Action::NftApply {
                purpose: NftPurpose::RouteGuard,
                ..
            }
        )));
    s.routing_ok = true;
    s.run_until(200, |a| {
        matches!(a, Action::Emit(RecoveryEvent::PolicyExited { .. }))
    })
    .expect("exit");
}

// ------------------------------------------------------------------ inspection outages

#[test]
fn inspection_outage_fail_closed_blocks_enrolled_and_recovers_after_hold() {
    let mut s = Sim::steady(FailurePolicy::FailClosed);
    s.down = vec![GuestServiceName::Clamd];
    let t = s
        .run_until(10, |a| alias(a, ALIAS_INSPECT_DOWN4) == Some(2))
        .expect("blocked");
    assert_eq!(
        s.tables.get(ALIAS_INSPECT_DOWN6),
        Some(&1),
        "IPv6 enrolled clients in the IPv6 table"
    );
    assert!(
        s.count(|a| matches!(a, Action::KillStates { sources } if sources.len() == 3)) == 1,
        "the states of the newly blocked sources are killed once (PfKillStates)"
    );
    assert!(
        s.log
            .iter()
            .all(|(_, a)| !matches!(a, Action::UpdateAlias(u) if !u.persist)),
        "every table persisted"
    );
    assert!(
        s.count(|a| alias(a, ALIAS_ENROLLED4).is_some()) == 0,
        "rdr tables untouched"
    );
    assert!(!s.log.iter().any(|(_, a)| matches!(
        a,
        Action::SetVmLinks { .. } | Action::FallbackActivate { .. }
    )));
    let st = s.eng.status();
    assert_eq!(st.phase, RecoveryPhase::InspectionOutage);
    assert_eq!(app_state(&s), AppState::FailClosed);
    assert!(
        st.active_failure
            .is_some_and(|f| f.reason.contains("blocked"))
    );

    s.down.clear();
    let t_up = s.ms();
    let t_restore = s
        .run_until(30, |a| alias(a, ALIAS_INSPECT_DOWN4) == Some(0))
        .expect("restored");
    assert!(
        t_restore - t_up >= 10_000,
        "restored only after 10 s of verified inspection"
    );
    assert!(s.events().iter().any(|e| matches!(
        e,
        RecoveryEvent::PolicyExited {
            class: FailureClass::ProxyInspection,
            ..
        }
    )));
    assert_eq!(s.eng.status().phase, RecoveryPhase::Normal);
    assert!(t > 0);
}

#[test]
fn inspection_outage_fail_open_routes_enrolled_directly_and_restores() {
    let mut s = Sim::steady(FailurePolicy::FailOpen);
    s.down = vec![GuestServiceName::Squid];
    s.run_until(10, |a| alias(a, ALIAS_FAILOPEN) == Some(3))
        .expect("failopen");
    assert!(
        s.log
            .iter()
            .any(|(_, a)| alias(a, ALIAS_ENROLLED4) == Some(0))
    );
    assert!(
        s.log
            .iter()
            .any(|(_, a)| alias(a, ALIAS_ENROLLED6) == Some(0))
    );
    assert!(
        !s.log
            .iter()
            .any(|(_, a)| alias(a, ALIAS_INSPECT_DOWN4).is_some()
                || alias(a, ALIAS_INSPECT_DOWN6).is_some())
    );
    assert!(s.log.iter().any(|(_, a)| matches!(a, Action::UpdateAlias(u) if u.name == ALIAS_ENROLLED4 && u.persist && u.kill_removed_states)));
    assert!(s.eng.status().owns_enrolled_tables);
    let entered = s.events().into_iter().find_map(|e| match e {
        RecoveryEvent::PolicyEntered {
            absent, effective, ..
        } => Some((absent, effective)),
        _ => None,
    });
    assert_eq!(
        entered,
        Some((
            vec![
                CapabilityId::IdsPayload,
                CapabilityId::TlsInspection,
                CapabilityId::Antivirus,
                CapabilityId::Cache
            ],
            FailurePolicy::FailOpen
        ))
    );
    assert_eq!(app_state(&s), AppState::FailOpen);
    s.down.clear();
    s.run_until(30, |a| {
        matches!(a, Action::Emit(RecoveryEvent::PolicyExited { .. }))
    })
    .expect("exit");
    assert_eq!(s.tables.get(ALIAS_ENROLLED4), Some(&2));
    assert_eq!(s.tables.get(ALIAS_FAILOPEN), Some(&0));
    // States of re-enrolled clients are killed so they re-establish through the proxy.
    assert!(s.count(|a| matches!(a, Action::KillStates { sources } if sources.len() == 3)) >= 1);
}

#[test]
fn flapping_service_does_not_end_outage_and_single_blip_is_ignored() {
    let mut s = Sim::steady(FailurePolicy::FailClosed);
    // A single down report (one 2 s period) is not confirmed.
    s.down = vec![GuestServiceName::Icapd];
    s.run_secs(1);
    let ms = s.ms();
    if !ms.is_multiple_of(2_000) {
        s.run_secs(1);
    }
    s.down.clear();
    s.run_secs(6);
    assert_eq!(
        s.eng.status().phase,
        RecoveryPhase::Normal,
        "single blip ignored"
    );
    // Flapping: down 4 s / up 4 s for a minute.
    s.down = vec![GuestServiceName::Icapd];
    s.run_secs(4);
    assert_eq!(s.eng.status().phase, RecoveryPhase::InspectionOutage);
    for _ in 0..8 {
        s.down.clear();
        s.run_secs(4);
        s.down = vec![GuestServiceName::Icapd];
        s.run_secs(4);
        assert_eq!(s.eng.status().phase, RecoveryPhase::InspectionOutage);
    }
    assert_eq!(
        s.count(|a| alias(a, ALIAS_INSPECT_DOWN4) == Some(0)),
        0,
        "never unblocked while flapping"
    );
    s.down.clear();
    s.run_until(20, |a| alias(a, ALIAS_INSPECT_DOWN4) == Some(0))
        .expect("restored once stable");
}

#[test]
fn ips_outage_fail_closed_blocks_all_sources_ids_mode_only_reports() {
    let mut s = Sim::steady(FailurePolicy::FailClosed);
    s.ids_mode(IdsMode::Ids);
    s.down = vec![GuestServiceName::SuricataNetwork];
    s.run_secs(6);
    assert_eq!(s.eng.status().phase, RecoveryPhase::Normal);
    assert!(s.alarm_codes().contains(&"ids-degraded".to_owned()));
    assert!(s.eng.status().reported.contains(&FailureClass::IdsIps));
    assert!(!s.log.iter().any(|(_, a)| is_forwarding_action(a)));
    s.ids_mode(IdsMode::Ips);
    s.run_secs(1);
    let all4: ipnet::IpNet = "0.0.0.0/0".parse().expect("n");
    let all6: ipnet::IpNet = "::/0".parse().expect("n");
    // No protected prefix configured: whole family as last resort.
    assert!(s.log.iter().any(|(_, a)| matches!(a, Action::UpdateAlias(u) if u.name == ALIAS_INSPECT_DOWN4 && u.entries.contains(&all4))));
    assert!(s.log.iter().any(|(_, a)| matches!(a, Action::UpdateAlias(u) if u.name == ALIAS_INSPECT_DOWN6 && u.entries.contains(&all6))));
    assert_eq!(s.eng.status().failure_class, Some(FailureClass::IdsIps));
    assert_eq!(
        s.eng.status().absent_protections,
        vec![CapabilityId::IdsNetwork]
    );
    // A delegated prefix becomes known: the block narrows to it.
    let pd: ipnet::Ipv6Net = "2001:db8:1::/64".parse().expect("n");
    s.send(Event::ProtectedNetworksChanged(ProtectedNetworks {
        v4: vec!["192.168.1.0/24".parse().expect("n")],
        v6: vec![pd],
    }));
    let d4 = s
        .table_entries
        .get(ALIAS_INSPECT_DOWN4)
        .cloned()
        .unwrap_or_default();
    let d6 = s
        .table_entries
        .get(ALIAS_INSPECT_DOWN6)
        .cloned()
        .unwrap_or_default();
    assert!(
        d4.contains(&"192.168.1.0/24".parse().expect("n")) && !d4.contains(&all4),
        "management/WAN states untouched"
    );
    assert!(d6.contains(&ipnet::IpNet::V6(pd)) && !d6.contains(&all6));
    s.down.clear();
    s.run_until(30, |a| alias(a, ALIAS_INSPECT_DOWN4) == Some(0))
        .expect("restored");
}

#[test]
fn ips_outage_uses_configured_protected_networks() {
    let mut cfg = config(FailurePolicy::FailClosed, false);
    cfg.ids_mode = IdsMode::Ips;
    cfg.protected = ProtectedNetworks {
        v4: vec![
            "192.168.1.0/24".parse().expect("n"),
            "10.20.0.0/24".parse().expect("n"),
        ],
        v6: vec!["2001:db8:1::/64".parse().expect("n")],
    };
    let mut s = Sim::new(cfg);
    s.send(libvirt(VmRunState::Running, true));
    s.send(Event::EnrolledChanged(enrolled()));
    s.run_secs(3);
    s.down = vec![GuestServiceName::SuricataNetwork];
    s.run_secs(6);
    assert_eq!(s.eng.status().phase, RecoveryPhase::InspectionOutage);
    let d4 = s
        .table_entries
        .get(ALIAS_INSPECT_DOWN4)
        .cloned()
        .unwrap_or_default();
    assert_eq!(
        d4.len(),
        4,
        "two prefixes plus the two enrolled clients: {d4:?}"
    );
    assert!(!d4.contains(&"0.0.0.0/0".parse().expect("n")));
    assert_eq!(
        s.count(|a| matches!(a, Action::KillStates { .. })),
        1,
        "newly blocked prefixes lose their states"
    );
}

#[test]
fn ips_outage_fail_open_reports_without_table_change() {
    let mut s = Sim::steady(FailurePolicy::FailOpen);
    s.ids_mode(IdsMode::Ips);
    s.down = vec![GuestServiceName::SuricataNetwork];
    s.run_secs(6);
    assert_eq!(s.eng.status().phase, RecoveryPhase::InspectionOutage);
    assert!(
        !s.log
            .iter()
            .any(|(_, a)| matches!(a, Action::UpdateAlias(_)))
    );
    assert!(s.events().iter().any(|e| matches!(e, RecoveryEvent::PolicyEntered { absent, .. } if *absent == vec![CapabilityId::IdsNetwork])));
}

#[test]
fn outage_table_failure_in_fail_closed_cuts_links_and_restores_them() {
    let mut s = Sim::steady(FailurePolicy::FailClosed);
    s.fail.insert("update_alias");
    s.down = vec![GuestServiceName::Squid];
    s.run_secs(5);
    assert!(
        s.log
            .iter()
            .any(|(_, a)| *a == Action::SetVmLinks { up: false })
    );
    assert!(!s.links_up);
    assert!(
        s.alarm_codes()
            .contains(&"guest-table-update-failed".to_owned())
    );
    s.fail.remove("update_alias");
    s.run_secs(6);
    assert!(
        s.events()
            .iter()
            .any(|e| matches!(e, RecoveryEvent::PolicyEntered { .. }))
    );
    s.down.clear();
    s.run_until(30, |a| {
        matches!(a, Action::Emit(RecoveryEvent::PolicyExited { .. }))
    })
    .expect("exit");
    assert!(s.links_up, "links restored at exit");
}

#[test]
fn outage_failures_retry_kill_and_enrolled_changes_follow() {
    let mut s = Sim::steady(FailurePolicy::FailClosed);
    s.down = vec![GuestServiceName::Squid];
    s.run_secs(6);
    assert!(
        s.events()
            .iter()
            .any(|e| matches!(e, RecoveryEvent::PolicyEntered { .. }))
    );
    // Enrolled set changes during the outage: the block follows.
    let mut e = enrolled();
    e.v4.push("192.168.1.52/32".parse().expect("v4"));
    s.send(Event::EnrolledChanged(e));
    assert_eq!(s.tables.get(ALIAS_INSPECT_DOWN4), Some(&3));

    // Fail-open restore: the state kill of re-enrolled clients is retried
    // and the exit waits for it.
    let mut s = Sim::steady(FailurePolicy::FailOpen);
    s.down = vec![GuestServiceName::Squid];
    s.run_secs(6);
    assert_eq!(s.tables.get(ALIAS_ENROLLED4), Some(&0));
    s.fail.insert("kill_states");
    s.down.clear();
    s.run_secs(20);
    assert!(s.alarm_codes().contains(&"state-kill-failed".to_owned()));
    assert!(s.count(|a| matches!(a, Action::KillStates { .. })) >= 2);
    assert_eq!(
        s.eng.status().phase,
        RecoveryPhase::InspectionOutage,
        "exit waits for the state kill"
    );
    s.fail.remove("kill_states");
    s.run_until(10, |a| {
        matches!(a, Action::Emit(RecoveryEvent::PolicyExited { .. }))
    })
    .expect("exit");
}

#[test]
fn outage_superseded_by_vm_failure() {
    let mut s = Sim::steady(FailurePolicy::FailClosed);
    s.down = vec![GuestServiceName::Squid];
    s.run_secs(5);
    assert_eq!(s.eng.status().phase, RecoveryPhase::InspectionOutage);
    s.crash();
    assert_eq!(s.eng.status().phase, RecoveryPhase::EnforcementLoss);
    let st = s.eng.status();
    assert!(
        st.suspended_outage.is_some() && st.owns_enrolled_tables,
        "outage suspended, not closed"
    );
    assert!(s.eng.history().is_empty());
    let id = st.suspended_outage.clone().unwrap_or_default();
    assert!(s.eng.deadline_report(&id, None).is_some());
    // VM restarted; the guest comes back with Squid still down: the outage
    // resumes after the episode and keeps enrolled clients blocked.
    s.check_fail_closed = true;
    s.run_until(150, |a| {
        matches!(
            a,
            Action::Emit(RecoveryEvent::PolicyExited {
                class: FailureClass::Vm,
                ..
            })
        )
    })
    .expect("vm episode ends");
    s.run_secs(3);
    assert_eq!(s.eng.status().phase, RecoveryPhase::InspectionOutage);
    assert_eq!(s.tables.get(ALIAS_INSPECT_DOWN4), Some(&2));
    assert!(
        s.links_up && !s.guard_loaded,
        "direct clients route again; enrolled clients stay blocked"
    );
    assert_eq!(
        s.count(|a| matches!(a, Action::RestartVm { .. })),
        1,
        "one restart: the VM is fine"
    );
    assert!(
        s.log
            .iter()
            .any(|(_, a)| *a == Action::RecordRestartOutcome { success: true })
    );
    assert!(s.violations.is_empty(), "{:?}", s.violations);
    s.down.clear();
    s.run_until(40, |a| {
        matches!(
            a,
            Action::Emit(RecoveryEvent::PolicyExited {
                class: FailureClass::ProxyInspection,
                ..
            })
        )
    })
    .expect("outage exit");
    assert_eq!(s.tables.get(ALIAS_INSPECT_DOWN4), Some(&0));
    assert_eq!(s.eng.status().phase, RecoveryPhase::Normal);
}

#[test]
fn fail_open_outage_interrupted_by_pf_failure_restores_enrolled_tables() {
    let mut s = Sim::steady(FailurePolicy::FailOpen);
    s.down = vec![GuestServiceName::Squid];
    s.run_secs(6);
    assert_eq!(s.tables.get(ALIAS_ENROLLED4), Some(&0));
    assert_eq!(s.tables.get(ALIAS_FAILOPEN), Some(&3));
    // pf disabled: firewall/routing episode supersedes the outage.
    s.pf_enabled = false;
    s.run_secs(5);
    assert_eq!(s.eng.status().phase, RecoveryPhase::EnforcementLoss);
    assert!(s.eng.status().owns_enrolled_tables);
    // pf restored with inspection up.
    s.pf_enabled = true;
    s.down.clear();
    s.run_until(60, |a| {
        matches!(
            a,
            Action::Emit(RecoveryEvent::PolicyExited {
                class: FailureClass::ProxyInspection,
                ..
            })
        )
    })
    .expect("outage exit");
    assert_eq!(s.eng.status().phase, RecoveryPhase::Normal);
    let e = enrolled();
    assert_eq!(
        s.table_entries
            .get(ALIAS_ENROLLED4)
            .cloned()
            .unwrap_or_default(),
        e.v4_nets()
    );
    assert_eq!(
        s.table_entries
            .get(ALIAS_ENROLLED6)
            .cloned()
            .unwrap_or_default(),
        e.v6_nets()
    );
    assert_eq!(s.tables.get(ALIAS_FAILOPEN), Some(&0));
    assert!(!s.eng.status().owns_enrolled_tables);
}

// ------------------------------------------------------------------ firewall / routing

#[test]
fn pf_disabled_is_firewall_routing_failure_fail_closed() {
    let mut s = Sim::steady(FailurePolicy::FailClosed);
    s.pf_enabled = false;
    let acts = s.run_secs(5);
    let cut = acts
        .iter()
        .position(|a| *a == Action::SetVmLinks { up: false })
        .expect("cut");
    let guard = acts
        .iter()
        .position(|a| {
            matches!(
                a,
                Action::NftApply {
                    purpose: NftPurpose::BootGuard,
                    ..
                }
            )
        })
        .expect("guard");
    assert!(cut < guard);
    assert!(
        !acts.iter().any(|a| matches!(a, Action::RestartVm { .. })),
        "no restart for firewall/routing"
    );
    assert_eq!(
        s.eng.status().failure_class,
        Some(FailureClass::FirewallRouting)
    );
    s.pf_enabled = true;
    s.run_until(30, |a| {
        matches!(a, Action::Emit(RecoveryEvent::PolicyExited { .. }))
    })
    .expect("exit");
    assert!(s.links_up);
}

#[test]
fn routing_fault_from_arp_fail_open_activates_fallback() {
    let mut s = Sim::steady(FailurePolicy::FailOpen);
    let t0 = s.ms();
    s.arp_override = Some(false);
    s.routing_ok = false;
    let t = s
        .run_until(8, |a| matches!(a, Action::FallbackActivate { .. }))
        .expect("fallback");
    assert!(t - t0 >= 5_000);
    assert!(
        s.log
            .iter()
            .any(|(_, a)| *a == Action::SetVmLinks { up: false })
    );
    assert_eq!(
        s.eng.status().failure_class,
        Some(FailureClass::FirewallRouting)
    );
    assert!(s.eng.status().fallback_active);
    // Exit waits for a stable guest (hold), then cannot verify routing.
    s.run_secs(9);
    assert!(!s.log.iter().any(|(_, a)| *a == Action::FallbackDeactivate));
    s.arp_override = None;
    s.routing_ok = true;
    s.run_secs(5);
    assert!(
        s.events()
            .iter()
            .any(|e| matches!(e, RecoveryEvent::PolicyExited { .. }))
    );
    // Recurrence shortly after: the exit waits twice as long (hysteresis).
    s.arp_override = Some(false);
    s.routing_ok = false;
    s.run_until(8, |a| matches!(a, Action::FallbackActivate { .. }))
        .expect("again");
    s.arp_override = None;
    s.routing_ok = true;
    let start = s.ms();
    let t_exit = s
        .run_until(40, |a| *a == Action::FallbackDeactivate)
        .expect("exit 2");
    assert!(
        t_exit - start >= 15_000,
        "second exit delayed by doubled hold"
    );
}

// ------------------------------------------------------------------ report-only classes

#[test]
fn guest_agent_only_failure_keeps_forwarding() {
    let mut s = Sim::steady(FailurePolicy::FailClosed);
    let n = s.log.len();
    s.guest_up = false; // VM runs, ARP answers, guestd silent.
    s.arp_override = Some(true);
    s.run_secs(30);
    let new: Vec<&Action> = s.log[n..].iter().map(|(_, a)| a).collect();
    assert!(
        !new.iter().any(|a| is_forwarding_action(a)),
        "no forwarding action: {new:?}"
    );
    assert!(
        s.eng
            .status()
            .reported
            .contains(&FailureClass::GuiControlTelemetry)
    );
    assert_eq!(s.eng.status().phase, RecoveryPhase::Normal);
    assert!(s.alarm_codes().contains(&"control-plane-fault".to_owned()));
    s.guest_up = true;
    s.run_secs(3);
    assert!(s.events().iter().any(|e| matches!(
        e,
        RecoveryEvent::Cleared {
            class: FailureClass::GuiControlTelemetry,
            ..
        }
    )));
}

#[test]
fn link_loss_never_activates_fallback() {
    let mut s = Sim::steady(FailurePolicy::FailOpen);
    let n = s.log.len();
    s.send(Event::Condition {
        failure: ObservedFailure::CarrierLoss {
            iface: "enp1s0".into(),
        },
        active: true,
    });
    s.run_secs(30);
    assert!(!s.log[n..].iter().any(|(_, a)| is_forwarding_action(a)));
    assert!(s.eng.status().reported.contains(&FailureClass::LinkLoss));
    assert!(s.alarm_codes().contains(&"link-loss".to_owned()));
    s.send(Event::Condition {
        failure: ObservedFailure::CarrierLoss {
            iface: "enp1s0".into(),
        },
        active: false,
    });
    assert!(s.eng.status().reported.is_empty());
}

#[test]
fn gui_controller_telemetry_conditions_report_only() {
    let mut s = Sim::steady(FailurePolicy::FailClosed);
    let n = s.log.len();
    for f in [
        ObservedFailure::Gui,
        ObservedFailure::Controller,
        ObservedFailure::Telemetry,
    ] {
        s.send(Event::Condition {
            failure: f,
            active: true,
        });
    }
    s.run_secs(5);
    assert!(!s.log[n..].iter().any(|(_, a)| is_forwarding_action(a)));
    assert_eq!(s.eng.status().reported.len(), 3);
}

#[test]
fn cache_failure_disables_admission_and_retries() {
    let mut s = Sim::steady(FailurePolicy::FailClosed);
    s.fail.insert("cache");
    s.send(Event::Condition {
        failure: ObservedFailure::CacheDir,
        active: true,
    });
    assert!(
        s.alarm_codes()
            .contains(&"cache-admission-change-failed".to_owned())
    );
    assert!(s.eng.status().cache_admission_disabled);
    s.fail.remove("cache");
    s.run_secs(6);
    assert!(!s.cache_enabled);
    assert!(
        !s.log
            .iter()
            .any(|(_, a)| matches!(a, Action::UpdateAlias(_) | Action::SetVmLinks { .. })),
        "proxied traffic continues inspected"
    );
    s.send(Event::Condition {
        failure: ObservedFailure::CacheDir,
        active: false,
    });
    assert!(s.cache_enabled);
    assert!(!s.eng.status().cache_admission_disabled);
}

#[test]
fn per_object_signals_are_never_failures() {
    let mut s = Sim::steady(FailurePolicy::FailOpen);
    let n = s.log.len();
    for sig in [
        Signal::ObjectDenied,
        Signal::ObjectScanFailure,
        Signal::MalwareBlocked,
        Signal::IpsDrop,
    ] {
        let acts = s.send(Event::Signal(sig.clone()));
        assert_eq!(
            acts,
            vec![Action::Emit(RecoveryEvent::NotAFailure { signal: sig })]
        );
    }
    assert!(!s.log[n..].iter().any(|(_, a)| is_forwarding_action(a)));
    assert_eq!(s.eng.status().phase, RecoveryPhase::Normal);
}

// ------------------------------------------------------------------ runtime storage

#[test]
fn runtime_storage_failure_with_healthy_vm_blocks_config_only() {
    let mut s = Sim::steady(FailurePolicy::FailClosed);
    let n = s.log.len();
    let acts = s.send(Event::Condition {
        failure: ObservedFailure::RuntimeStorage,
        active: true,
    });
    assert!(
        acts.iter()
            .any(|a| matches!(a, Action::BlockConfigChanges { blocked: true, .. }))
    );
    assert!(
        s.alarm_codes()
            .contains(&"runtime-storage-failed".to_owned())
    );
    s.run_secs(10);
    assert!(
        !s.log[n..].iter().any(|(_, a)| is_forwarding_action(a)),
        "keeps forwarding"
    );
    assert!(s.eng.status().config_changes_blocked);

    // The guest heartbeat stops (VM disk gone): VM presumed failed, but no
    // restart while the storage is missing.
    s.guest_up = false;
    s.run_secs(5);
    assert_eq!(s.eng.status().phase, RecoveryPhase::EnforcementLoss);
    assert_eq!(s.count(|a| matches!(a, Action::RestartVm { .. })), 0);
    assert!(s.log.iter().any(|(_, a)| matches!(
        a,
        Action::NftApply {
            purpose: NftPurpose::BootGuard,
            ..
        }
    )));
    let acts = s.send(Event::Condition {
        failure: ObservedFailure::RuntimeStorage,
        active: false,
    });
    assert!(
        acts.iter()
            .any(|a| matches!(a, Action::BlockConfigChanges { blocked: false, .. }))
    );
    s.run_secs(2);
    assert_eq!(s.count(|a| matches!(a, Action::RestartVm { .. })), 1);
    s.run_until(60, |a| {
        matches!(a, Action::Emit(RecoveryEvent::PolicyExited { .. }))
    })
    .expect("exit");
}

// ------------------------------------------------------------------ boot

#[test]
fn boot_brings_links_up_after_health_and_meets_180s() {
    let mut s = Sim::new(config(FailurePolicy::FailClosed, true));
    s.send(Event::Readiness(Readiness::UbuntuReady));
    s.send(libvirt(VmRunState::Running, true));
    s.guest_up = false;
    s.booting_until = Some(40_000);
    s.run_secs(5);
    s.send(Event::Readiness(Readiness::WanReady));
    s.send(Event::Readiness(Readiness::WanReady));
    assert_eq!(s.eng.status().phase, RecoveryPhase::Boot);
    assert!(
        !s.log
            .iter()
            .any(|(_, a)| matches!(a, Action::SetVmLinks { up: true }))
    );
    assert!(
        s.eng.status().reported.is_empty(),
        "guest-side noise is not reported while booting"
    );
    s.run_until(60, |a| {
        matches!(a, Action::Emit(RecoveryEvent::BootCompleted { .. }))
    })
    .expect("boot");
    let b = s.eng.boot_timing();
    assert!(b.guest_healthy.is_some() && b.operational.is_some());
    let r = b.evaluate();
    assert_eq!(r.met, Some(true));
    assert!(r.measured_ms.is_some_and(|m| m < 60_000));
    assert_eq!(s.eng.status().phase, RecoveryPhase::Normal);
    assert!(s.links_up && !s.guard_loaded);
}

#[test]
fn boot_timeout_becomes_vm_failure() {
    let mut s = Sim::new(config(FailurePolicy::FailClosed, true));
    s.send(libvirt(VmRunState::Running, true));
    s.guest_up = false;
    s.booting_until = None;
    s.boot_delay_ms = Some(10_000);
    s.run_secs(301);
    assert_eq!(s.eng.status().phase, RecoveryPhase::EnforcementLoss);
    assert!(s.log.iter().any(|(_, a)| matches!(
        a,
        Action::RestartVm {
            automatic: true,
            ..
        }
    )));
    s.run_until(60, |a| {
        matches!(a, Action::Emit(RecoveryEvent::PolicyExited { .. }))
    })
    .expect("recovered");
}

#[test]
fn boot_crash_fail_open_activates_fallback() {
    let mut s = Sim::new(config(FailurePolicy::FailOpen, true));
    s.send(Event::FallbackProfileReady {
        profile_id: "r2".into(),
    });
    s.send(libvirt(VmRunState::Running, true));
    s.run_secs(3);
    let acts = s.crash();
    assert!(
        acts.iter()
            .any(|a| matches!(a, Action::FallbackActivate { profile_id } if profile_id == "r2"))
    );
}

// ------------------------------------------------------------------ policy retention

#[test]
fn policy_change_applies_to_next_episode_only() {
    let mut s = Sim::steady(FailurePolicy::FailOpen);
    s.crash();
    s.send(Event::PolicyChanged(FailurePolicy::FailClosed));
    assert_eq!(s.eng.status().selected_policy, FailurePolicy::FailClosed);
    assert_eq!(
        s.eng.status().active_failure.map(|f| f.policy),
        Some(FailurePolicy::FailOpen)
    );
    s.run_until(60, |a| {
        matches!(a, Action::Emit(RecoveryEvent::PolicyExited { .. }))
    })
    .expect("exit");
    s.run_secs(3);
    let acts = s.crash();
    assert!(
        !acts
            .iter()
            .any(|a| matches!(a, Action::FallbackActivate { .. }))
    );
}

#[test]
fn expected_stop_is_not_a_failure_and_records_are_bounded() {
    let mut s = Sim::steady(FailurePolicy::FailClosed);
    s.vm_running = false;
    s.guest_up = false;
    s.send(libvirt(VmRunState::ShutOff, true));
    s.run_secs(10);
    assert_eq!(s.eng.status().phase, RecoveryPhase::Normal);
    // Many report-only episodes: history stays bounded.
    for _ in 0..70 {
        s.send(Event::Condition {
            failure: ObservedFailure::Gui,
            active: true,
        });
        s.send(Event::Condition {
            failure: ObservedFailure::Gui,
            active: false,
        });
    }
    assert_eq!(s.eng.history().len(), vop_recovery::policy::HISTORY_LEN);
    let id = s.eng.history().last().map(|r| r.id.clone()).expect("id");
    assert!(s.eng.deadline_report(&id, None).is_some());
}

#[test]
fn operator_restart_outside_episode_is_ignored() {
    let mut s = Sim::steady(FailurePolicy::FailClosed);
    assert!(s.send(Event::OperatorRestart).is_empty());
    let _ = GuestService::Squid;
}

// ------------------------------------------------------------------ review fixes

#[test]
fn boot_with_inspection_service_missing_is_an_outage_not_a_vm_failure_fail_closed() {
    let mut s = Sim::new(config(FailurePolicy::FailClosed, true));
    s.check_fail_closed = true;
    s.send(Event::Readiness(Readiness::UbuntuReady));
    s.send(Event::Readiness(Readiness::WanReady));
    s.send(libvirt(VmRunState::Running, true));
    s.send(Event::EnrolledChanged(enrolled()));
    // clamd never starts (e.g. waiting for signatures).
    s.down = vec![GuestServiceName::Clamd];
    s.run_secs(30);
    assert_eq!(s.eng.status().phase, RecoveryPhase::Boot, "grace period");
    assert!(!s.links_up);
    let t = s
        .run_until(60, |a| matches!(a, Action::SetVmLinks { up: true }))
        .expect("links up under the outage policy");
    let first_block = s
        .log
        .iter()
        .find(|(_, a)| alias(a, ALIAS_INSPECT_DOWN4) == Some(2))
        .map(|(ts, _)| *ts)
        .expect("block");
    assert!(
        first_block <= t,
        "enrolled clients blocked before the links go up"
    );
    s.run_secs(3);
    let st = s.eng.status();
    assert_eq!(st.phase, RecoveryPhase::InspectionOutage);
    assert_eq!(st.failure_class, Some(FailureClass::ProxyInspection));
    assert_eq!(app_state(&s), AppState::FailClosed);
    assert!(s.links_up && !s.guard_loaded, "direct clients route");
    assert!(
        !s.log
            .iter()
            .any(|(_, a)| matches!(a, Action::RestartVm { .. })),
        "no VM restart"
    );
    assert!(!s.events().iter().any(|e| matches!(
        e,
        RecoveryEvent::FailureDetected {
            class: FailureClass::Vm,
            ..
        }
    )));
    // clamd finally starts: tables restored, boot completes.
    s.down.clear();
    s.run_until(40, |a| {
        matches!(a, Action::Emit(RecoveryEvent::BootCompleted { .. }))
    })
    .expect("boot completed");
    assert_eq!(s.tables.get(ALIAS_INSPECT_DOWN4), Some(&0));
    assert_eq!(s.eng.status().phase, RecoveryPhase::Normal);
    assert!(s.eng.boot_timing().operational.is_some());
    assert!(s.violations.is_empty(), "{:?}", s.violations);
}

#[test]
fn boot_with_inspection_service_missing_fail_open_routes_enrolled_directly() {
    let mut s = Sim::new(config(FailurePolicy::FailOpen, true));
    s.send(libvirt(VmRunState::Running, true));
    s.send(Event::EnrolledChanged(enrolled()));
    s.down = vec![GuestServiceName::Squid];
    s.run_secs(70);
    assert_eq!(s.eng.status().phase, RecoveryPhase::InspectionOutage);
    assert_eq!(s.tables.get(ALIAS_ENROLLED4), Some(&0));
    assert_eq!(s.tables.get(ALIAS_FAILOPEN), Some(&3));
    assert!(s.links_up);
    assert!(
        !s.log
            .iter()
            .any(|(_, a)| matches!(a, Action::FallbackActivate { .. })),
        "no host fallback"
    );
}

#[test]
fn boot_in_ids_mode_does_not_wait_for_network_ids() {
    let mut s = Sim::new(config(FailurePolicy::FailOpen, true));
    s.send(libvirt(VmRunState::Running, true));
    s.down = vec![GuestServiceName::SuricataNetwork];
    s.run_until(20, |a| {
        matches!(a, Action::Emit(RecoveryEvent::BootCompleted { .. }))
    })
    .expect("boot completes");
    s.run_secs(3);
    assert_eq!(s.eng.status().phase, RecoveryPhase::Normal);
    assert!(
        s.eng.status().reported.contains(&FailureClass::IdsIps),
        "degraded alert only"
    );
}

#[test]
fn boot_without_liveness_is_still_a_vm_failure() {
    let mut cfg = config(FailurePolicy::FailClosed, true);
    cfg.boot_health_timeout_ms = 30_000;
    let mut s = Sim::new(cfg);
    s.send(libvirt(VmRunState::Running, true));
    s.pf_enabled = false;
    s.run_secs(31);
    assert_eq!(s.eng.status().failure_class, Some(FailureClass::Vm));
    assert!(
        s.eng
            .current_record()
            .is_some_and(|r| r.notes.iter().any(|n| n.contains("not live")))
    );
}

#[test]
fn fail_open_vm_restart_with_inspection_missing_continues_as_outage() {
    let mut s = Sim::steady(FailurePolicy::FailOpen);
    s.crash();
    assert!(s.eng.status().fallback_active);
    // The restarted guest comes up without clamd.
    s.down = vec![GuestServiceName::Clamd];
    s.run_until(150, |a| {
        matches!(
            a,
            Action::Emit(RecoveryEvent::PolicyExited {
                class: FailureClass::Vm,
                ..
            })
        )
    })
    .expect("episode ends");
    s.run_secs(3);
    let st = s.eng.status();
    assert_eq!(st.phase, RecoveryPhase::InspectionOutage);
    assert!(
        !st.fallback_active && !s.fallback_active,
        "host fallback deactivated"
    );
    assert!(s.links_up);
    assert_eq!(
        s.tables.get(ALIAS_ENROLLED4),
        Some(&0),
        "fail-open outage tables"
    );
    let seq: Vec<&str> = s
        .log
        .iter()
        .filter_map(|(_, a)| match a {
            Action::FallbackDeactivate => Some("deactivate"),
            Action::ImportLeases(_) => Some("leases"),
            Action::SetVmLinks { up: true } => Some("links_up"),
            _ => None,
        })
        .collect();
    assert_eq!(seq, vec!["deactivate", "leases", "links_up"]);
    assert_eq!(s.count(|a| matches!(a, Action::RestartVm { .. })), 1);
    s.down.clear();
    s.run_until(40, |a| {
        matches!(
            a,
            Action::Emit(RecoveryEvent::PolicyExited {
                class: FailureClass::ProxyInspection,
                ..
            })
        )
    })
    .expect("outage exit");
    assert_eq!(s.tables.get(ALIAS_ENROLLED4), Some(&2));
}

#[test]
fn vm_failure_cuts_links_best_effort() {
    let mut s = Sim::steady(FailurePolicy::FailOpen);
    s.fail.insert("links_down");
    s.vm_running = false;
    s.guest_up = false;
    let acts = s.send(libvirt(VmRunState::Paused, false));
    let cut = acts
        .iter()
        .position(|a| *a == Action::SetVmLinks { up: false })
        .expect("cut first");
    let act = acts
        .iter()
        .position(|a| matches!(a, Action::FallbackActivate { .. }))
        .expect("activation not blocked");
    assert!(
        cut < act,
        "a paused guest cannot reappear with the gateway identity"
    );
    assert!(
        s.eng
            .current_record()
            .is_some_and(|r| r.notes.iter().any(|n| n.contains("link cut not confirmed")))
    );
}

#[test]
fn unavailable_fail_open_is_reported_as_missed_objective() {
    let mut s = Sim::new(config(FailurePolicy::FailOpen, false));
    s.send(libvirt(VmRunState::Running, true));
    s.run_secs(3);
    s.crash();
    s.run_secs(2);
    let rec = s.eng.current_record().cloned().expect("rec");
    let rep = s.eng.deadline_report(&rec.id, None).expect("rep");
    assert_eq!(
        rep.get(DeadlineKind::FailOpenActivation)
            .and_then(|r| r.met),
        Some(false)
    );
    assert!(!rep.all_met());
}

#[test]
fn firewall_restore_is_measured_from_health_verification_and_reentries_are_separate() {
    let mut s = Sim::steady(FailurePolicy::FailClosed);
    s.pf_enabled = false;
    s.run_secs(5);
    let t_fix = s.ms();
    s.pf_enabled = true;
    s.run_until(60, |a| {
        matches!(a, Action::Emit(RecoveryEvent::PolicyExited { .. }))
    })
    .expect("exit");
    let rec = s.eng.history().last().cloned().expect("rec");
    let hv = rec.health_verified.expect("health verified");
    let xs = rec.exit_start.expect("exit start");
    assert!(hv < xs, "health verified before the exit hysteresis ended");
    assert!(hv.mono_ms <= t_fix + 4_000);
    let rep = s.eng.deadline_report(&rec.id, None).expect("rep");
    let r = rep.get(DeadlineKind::Restore).expect("restore");
    assert_eq!(r.measured_ms, rec.exit_end.map(|e| e.since(hv)));

    // Relapse during exit: a re-entry with its own measurement.
    let mut s = Sim::steady(FailurePolicy::FailOpen);
    s.crash();
    s.routing_ok = false;
    s.run_until(60, |a| *a == Action::FallbackDeactivate)
        .expect("exit started");
    s.run_secs(3);
    s.crash();
    s.run_secs(5);
    let rec = s.eng.current_record().cloned().expect("rec");
    assert_eq!(rec.reentries.len(), 1);
    assert!(rec.reentries[0].verified.is_some());
    assert!(rec.health_verified.is_none(), "reset on relapse");
    let rep = s.eng.deadline_report(&rec.id, None).expect("rep");
    assert!(
        rep.results
            .iter()
            .any(|r| r.reference == vop_recovery::timing::Reference::Relapse)
    );
}

#[test]
fn crash_during_bringup_with_fallback_still_active() {
    for closed_now in [false, true] {
        let mut s = Sim::steady(FailurePolicy::FailOpen);
        s.crash();
        s.down = vec![GuestServiceName::Clamd];
        s.fail.insert("fallback_deactivate");
        s.run_until(150, |a| {
            matches!(
                a,
                Action::Emit(RecoveryEvent::PolicyExited {
                    class: FailureClass::Vm,
                    ..
                })
            )
        })
        .expect("episode ends");
        s.run_secs(3);
        let st = s.eng.status();
        assert_eq!(st.phase, RecoveryPhase::InspectionOutage);
        assert!(
            st.fallback_active && st.recovering.is_some(),
            "bring-up waits for the deactivation"
        );
        assert!(!s.links_up);
        if closed_now {
            s.send(Event::PolicyChanged(FailurePolicy::FailClosed));
        }
        s.fail.remove("fallback_deactivate");
        let activations = s.count(|a| matches!(a, Action::FallbackActivate { .. }));
        let deactivations = s.count(|a| *a == Action::FallbackDeactivate);
        s.crash();
        s.run_secs(2);
        let st = s.eng.status();
        assert_eq!(st.phase, RecoveryPhase::EnforcementLoss);
        assert!(st.suspended_outage.is_some());
        assert_eq!(
            s.count(|a| matches!(a, Action::FallbackActivate { .. })),
            activations,
            "no second activation"
        );
        if closed_now {
            assert!(
                s.count(|a| *a == Action::FallbackDeactivate) > deactivations,
                "fail-closed: fallback removed"
            );
            assert!(!s.fallback_active);
        } else {
            assert!(st.fallback_active && s.fallback_active);
        }
    }
}
