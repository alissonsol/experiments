//! Requirements: FAIL-003, FAIL-001, FAIL-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a802eb-238f-4ac7-b23b-e233d70493a5
//!
//! Property test: under the fail-closed policy the engine never emits an
//! action that enables forwarding without enforcement, whatever the probe
//! results, port results and timing:
//!
//! * no `FallbackActivate`, ever;
//! * VM links up / boot-guard release only while guest health is verified;
//! * VM links up / guard release otherwise only for a live guest in an
//!   inspection outage whose block tables are confirmed to hold every
//!   enrolled client (boot with incomplete inspection);
//! * `vop_inspect_down4/6` entries for enrolled clients (or all sources)
//!   are only removed while inspection is verified, and each table only
//!   holds its own address family;
//! * every table update is persisted;
//! * `vop_enrolled4/6` always carry the full enrolled set and
//!   `vop_failopen` stays empty.

mod common;

use common::{Sim, config, health};
use ipnet::IpNet;
use proptest::prelude::*;
use std::collections::HashMap;
use vop_contracts::guest::GuestServiceName;
use vop_domain::UtcTimestamp;
use vop_domain::policy::{FailurePolicy, ObservedFailure};
use vop_recovery::events::{
    ALIAS_ENROLLED4, ALIAS_ENROLLED6, ALIAS_FAILOPEN, ALIAS_INSPECT_DOWN4, ALIAS_INSPECT_DOWN6,
    ActionResult, NftPurpose, RestartOutcome,
};
use vop_recovery::failclosed::all_sources;
use vop_recovery::health::{LibvirtEvent, VmRunState};
use vop_recovery::policy::RecoveryPhase;
use vop_recovery::ports::{FallbackVerifyReport, PortError, forwarding_status};
use vop_recovery::{Action, EnrolledSet, Event, RecoveryEngine, Stamp};

#[derive(Debug, Clone)]
enum Op {
    Advance(u16),
    Heartbeat(bool),
    Arp(bool),
    Health(u8, bool),
    Libvirt(u8, bool),
    Condition(u8, bool),
    Enrolled(u8),
    Result(u8, bool),
    OperatorRestart,
    Profile,
    Tick,
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => (0u16..3_000).prop_map(Op::Advance),
        3 => any::<bool>().prop_map(Op::Heartbeat),
        2 => any::<bool>().prop_map(Op::Arp),
        3 => (any::<u8>(), any::<bool>()).prop_map(|(m, pf)| Op::Health(m, pf)),
        1 => (0u8..5, any::<bool>()).prop_map(|(s, e)| Op::Libvirt(s, e)),
        1 => (0u8..4, any::<bool>()).prop_map(|(c, a)| Op::Condition(c, a)),
        1 => (0u8..4).prop_map(Op::Enrolled),
        4 => (0u8..16, any::<bool>()).prop_map(|(k, ok)| Op::Result(k, ok)),
        1 => Just(Op::OperatorRestart),
        1 => Just(Op::Profile),
        2 => Just(Op::Tick),
    ]
}

fn enrolled(n: u8) -> EnrolledSet {
    EnrolledSet {
        v4: (0..n)
            .map(|i| format!("192.168.1.{}/32", 10 + i).parse().expect("v4"))
            .collect(),
        v6: (0..n / 2)
            .map(|i| format!("2001:db8::{}/128", 10 + i).parse().expect("v6"))
            .collect(),
    }
}

fn down_list(mask: u8) -> Vec<GuestServiceName> {
    let all = [
        GuestServiceName::Squid,
        GuestServiceName::Icapd,
        GuestServiceName::CIcap,
        GuestServiceName::Clamd,
        GuestServiceName::SuricataPayload,
        GuestServiceName::SuricataNetwork,
        GuestServiceName::Pf,
    ];
    // Bias towards healthy reports.
    if mask < 128 {
        return Vec::new();
    }
    all.iter()
        .enumerate()
        .filter(|(i, _)| mask & (1 << i) != 0)
        .map(|(_, n)| *n)
        .collect()
}

fn err(ok: bool) -> Result<(), PortError> {
    if ok {
        Ok(())
    } else {
        Err(PortError::Failed("x".into()))
    }
}

fn result(kind: u8, ok: bool) -> ActionResult {
    match kind {
        0 => ActionResult::FallbackActivated(err(ok)),
        1 => ActionResult::FallbackVerified(err(ok).map(|()| FallbackVerifyReport::default())),
        2 => ActionResult::FallbackDeactivated(err(ok).map(|()| None)),
        3 => ActionResult::NftApplied {
            purpose: if ok {
                NftPurpose::BootGuard
            } else {
                NftPurpose::BridgeNormal
            },
            result: Ok(()),
        },
        4 => ActionResult::HostForwarding(Ok(forwarding_status(ok, false, false, false))),
        15 => ActionResult::NftApplied {
            purpose: NftPurpose::RouteGuard,
            result: err(ok),
        },
        5 => ActionResult::AliasUpdated {
            name: ALIAS_INSPECT_DOWN4.into(),
            result: err(ok),
        },
        13 => ActionResult::AliasUpdated {
            name: ALIAS_INSPECT_DOWN6.into(),
            result: err(ok),
        },
        14 => ActionResult::AliasUpdated {
            name: ALIAS_ENROLLED4.into(),
            result: err(ok),
        },
        6 => ActionResult::StatesKilled(err(ok)),
        7 => ActionResult::LinksSet {
            up: ok,
            result: Ok(()),
        },
        8 => ActionResult::LinksSet {
            up: !ok,
            result: Err(PortError::Timeout),
        },
        9 => ActionResult::Restart(if ok {
            RestartOutcome::Started { attempt: 1 }
        } else {
            RestartOutcome::LimitReached
        }),
        10 => ActionResult::RoutingVerified(Ok(ok)),
        11 => ActionResult::LeasesImported(err(ok)),
        12 => ActionResult::CacheAdmissionSet {
            enabled: ok,
            result: err(ok),
        },
        _ => ActionResult::LinksSet {
            up: true,
            result: err(ok),
        },
    }
}

fn event(op: &Op, cur_enrolled: &mut EnrolledSet) -> Option<Event> {
    Some(match op {
        Op::Advance(_) => return None,
        Op::Heartbeat(ok) => Event::Heartbeat { ok: *ok },
        Op::Arp(ok) => Event::ArpProbe { ok: *ok },
        Op::Health(m, pf) => Event::GuestHealth(Box::new(health(&down_list(*m), *pf || *m < 200))),
        Op::Libvirt(s, e) => Event::Libvirt(LibvirtEvent {
            state: [
                VmRunState::Running,
                VmRunState::Paused,
                VmRunState::ShutOff,
                VmRunState::Crashed,
                VmRunState::Unknown,
            ][*s as usize],
            expected: *e,
            detail: String::new(),
        }),
        Op::Condition(c, a) => Event::Condition {
            failure: [
                ObservedFailure::RuntimeStorage,
                ObservedFailure::CacheDir,
                ObservedFailure::Gui,
                ObservedFailure::CarrierLoss {
                    iface: "wan0".into(),
                },
            ][*c as usize]
                .clone(),
            active: *a,
        },
        Op::Enrolled(n) => {
            *cur_enrolled = enrolled(*n);
            Event::EnrolledChanged(cur_enrolled.clone())
        }
        Op::Result(k, ok) => Event::Result(result(*k, *ok)),
        Op::OperatorRestart => Event::OperatorRestart,
        Op::Profile => Event::FallbackProfileReady {
            profile_id: "p1".into(),
        },
        Op::Tick => Event::Tick,
    })
}

fn as_set(v: &[IpNet]) -> Vec<IpNet> {
    let mut v = v.to_vec();
    v.sort();
    v.dedup();
    v
}

#[derive(Debug, Clone)]
enum WorldOp {
    Run(u8),
    Crash,
    GuestUp(bool),
    Down(u8),
    Pf(bool),
    Arp(Option<bool>),
    Fail(u8, bool),
    Condition(u8, bool),
    Operator,
}

fn world_op() -> impl Strategy<Value = WorldOp> {
    prop_oneof![
        5 => (1u8..40).prop_map(WorldOp::Run),
        1 => Just(WorldOp::Crash),
        1 => any::<bool>().prop_map(WorldOp::GuestUp),
        2 => any::<u8>().prop_map(WorldOp::Down),
        1 => any::<bool>().prop_map(WorldOp::Pf),
        1 => prop::option::of(any::<bool>()).prop_map(WorldOp::Arp),
        2 => (0u8..11, any::<bool>()).prop_map(|(k, f)| WorldOp::Fail(k, f)),
        1 => (0u8..3, any::<bool>()).prop_map(|(c, a)| WorldOp::Condition(c, a)),
        1 => Just(WorldOp::Operator),
    ]
}

const FAIL_KEYS: [&str; 11] = [
    "guard",
    "route_guard",
    "release",
    "host_forwarding",
    "update_alias",
    "kill_states",
    "links_up",
    "links_down",
    "verify_routing",
    "restart",
    "limiter",
];

proptest! {
    #![proptest_config(ProptestConfig { cases: 400, .. ProptestConfig::default() })]

    #[test]
    fn fail_closed_world_simulation_never_bypasses(boot in any::<bool>(), ops in prop::collection::vec(world_op(), 1..40)) {
        let mut s = Sim::new(config(FailurePolicy::FailClosed, boot));
        s.check_fail_closed = true;
        s.send(Event::Libvirt(LibvirtEvent { state: VmRunState::Running, expected: true, detail: String::new() }));
        s.send(Event::EnrolledChanged(enrolled(3)));
        s.send(Event::FallbackProfileReady { profile_id: "p".into() });
        for o in &ops {
            match o {
                WorldOp::Run(n) => { s.run_secs(u64::from(*n)); }
                WorldOp::Crash => { s.crash(); }
                WorldOp::GuestUp(u) => s.guest_up = *u && s.vm_running,
                WorldOp::Down(m) => s.down = down_list(*m),
                WorldOp::Pf(p) => s.pf_enabled = *p,
                WorldOp::Arp(a) => s.arp_override = *a,
                WorldOp::Fail(k, f) => {
                    let key = FAIL_KEYS[*k as usize];
                    if *f { s.fail.insert(key); } else { s.fail.remove(key); }
                }
                WorldOp::Condition(c, a) => {
                    let failure = [ObservedFailure::RuntimeStorage, ObservedFailure::CacheDir, ObservedFailure::Telemetry][*c as usize].clone();
                    s.send(Event::Condition { failure, active: *a });
                }
                WorldOp::Operator => { s.send(Event::OperatorRestart); }
            }
        }
        prop_assert!(s.violations.is_empty(), "{:?}", s.violations);
    }

    #[test]
    fn fail_closed_never_enables_forwarding_without_enforcement(boot in any::<bool>(), ops in prop::collection::vec(op(), 1..300)) {
        let mut now = Stamp::new(0, UtcTimestamp(1_765_000_000_000));
        let mut eng = RecoveryEngine::new(config(FailurePolicy::FailClosed, boot), now);
        let mut cur = EnrolledSet::default();
        // Model of the guest's block tables: an update counts once its
        // successful result was fed back (the engine's own rule).
        let mut pending: HashMap<String, Vec<IpNet>> = HashMap::new();
        let mut applied: HashMap<String, Vec<IpNet>> = HashMap::new();
        let mut inspect_down: HashMap<String, Vec<IpNet>> = HashMap::new();
        for o in &ops {
            if let Op::Advance(ms) = o {
                now = now.plus_ms(u64::from(*ms));
                continue;
            }
            let Some(ev) = event(o, &mut cur) else { continue };
            if let Event::Result(ActionResult::AliasUpdated { name, result }) = &ev
                && let Some(entries) = pending.remove(name)
                && result.is_ok()
            {
                applied.insert(name.clone(), entries);
            }
            let actions = eng.handle(ev, now);
            let a = eng.assess(now);
            let empty = Vec::new();
            let blocked = cur.v4_nets().iter().all(|n| applied.get(ALIAS_INSPECT_DOWN4).unwrap_or(&empty).contains(n))
                && cur.v6_nets().iter().all(|n| applied.get(ALIAS_INSPECT_DOWN6).unwrap_or(&empty).contains(n));
            let outage = eng.status().phase == RecoveryPhase::InspectionOutage;
            for act in &actions {
                match act {
                    Action::FallbackActivate { .. } => prop_assert!(false, "fallback activated under fail-closed"),
                    Action::SetVmLinks { up: true } | Action::NftApply { purpose: NftPurpose::BridgeNormal, .. } => {
                        prop_assert!(
                            a.guest_healthy || (a.guest_live && outage && blocked),
                            "{act:?} without verified guest health or a confirmed block of every enrolled client"
                        );
                    }
                    Action::UpdateAlias(u) if u.name == ALIAS_ENROLLED4 => {
                        prop_assert_eq!(as_set(&u.entries), as_set(&cur.v4_nets()));
                    }
                    Action::UpdateAlias(u) if u.name == ALIAS_ENROLLED6 => {
                        prop_assert_eq!(as_set(&u.entries), as_set(&cur.v6_nets()));
                    }
                    Action::UpdateAlias(u) if u.name == ALIAS_FAILOPEN => prop_assert!(u.entries.is_empty()),
                    Action::UpdateAlias(u) if u.name == ALIAS_INSPECT_DOWN4 || u.name == ALIAS_INSPECT_DOWN6 => {
                        let v6 = u.name == ALIAS_INSPECT_DOWN6;
                        prop_assert!(u.entries.iter().all(|e| matches!(e, IpNet::V6(_)) == v6), "family mismatch in {}", u.name);
                        let mut protected = cur.all();
                        protected.extend(all_sources());
                        let prev = inspect_down.get(&u.name).cloned().unwrap_or_default();
                        let relaxed = prev.iter().any(|e| !u.entries.contains(e) && protected.contains(e));
                        if relaxed {
                            prop_assert!(a.inspection_verified_since.is_some(), "block relaxed while inspection unverified");
                        }
                        inspect_down.insert(u.name.clone(), u.entries.clone());
                    }
                    _ => {}
                }
                if let Action::UpdateAlias(u) = act {
                    prop_assert!(u.persist, "{} not persisted", u.name);
                    pending.insert(u.name.clone(), u.entries.clone());
                }
                prop_assert!(!matches!(act, Action::UpdateAlias(u) if !u.name.starts_with("vop_")));
            }
        }
    }

    #[test]
    fn engine_is_deterministic(ops in prop::collection::vec(op(), 1..150)) {
        let run = || {
            let mut now = Stamp::new(0, UtcTimestamp(1_765_000_000_000));
            let mut eng = RecoveryEngine::new(config(FailurePolicy::FailOpen, false), now);
            let mut cur = EnrolledSet::default();
            let mut all = Vec::new();
            for o in &ops {
                if let Op::Advance(ms) = o {
                    now = now.plus_ms(u64::from(*ms));
                    continue;
                }
                if let Some(ev) = event(o, &mut cur) {
                    all.extend(eng.handle(ev, now));
                }
            }
            (all, eng.status())
        };
        prop_assert_eq!(run(), run());
    }
}
