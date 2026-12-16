//! Requirements: FAIL-002, FAIL-003, FAIL-004, FAIL-005, VM-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4220a710-cec1-40b8-a239-91040ba3a6cd
//!
//! Deterministic world simulator for engine scenario tests: a fake VM,
//! guest and host that answer the engine's actions synchronously, the way
//! the runtime would, and generate probe results every simulated second.
#![allow(dead_code)]

use ipnet::IpNet;
use std::collections::{BTreeMap, HashSet};
use vop_contracts::guest::{GuestHealth, GuestServiceName, Lease4, Leases, ServiceHealth};
use vop_domain::UtcTimestamp;
use vop_domain::config::IdsMode;
use vop_domain::policy::FailurePolicy;
use vop_recovery::events::{
    ALIAS_INSPECT_DOWN4, ALIAS_INSPECT_DOWN6, ActionResult, NftPurpose, RestartOutcome,
};
use vop_recovery::health::{LibvirtEvent, VmRunState};
use vop_recovery::policy::RecoveryPhase;
use vop_recovery::ports::{HostForwardingStatus, PortError, fallback_report, forwarding_status};
use vop_recovery::{
    Action, EnrolledSet, Event, NftTable, RecoveryConfig, RecoveryEngine, RecoveryEvent, Stamp,
};

pub const T0_UTC: i64 = 1_765_000_000_000;

pub fn config(policy: FailurePolicy, boot: bool) -> RecoveryConfig {
    RecoveryConfig {
        policy,
        start_in_boot: boot,
        boot_guard: NftTable {
            table: "vopnsense_bridge".into(),
            ruleset: "table bridge vopnsense_bridge { }".into(),
        },
        bridge_normal: NftTable {
            table: "vopnsense_bridge".into(),
            ruleset: "table bridge vopnsense_bridge { }".into(),
        },
        route_guard: NftTable {
            table: "vopnsense_failclosed".into(),
            ruleset: "table inet vopnsense_failclosed { }".into(),
        },
        ..RecoveryConfig::default()
    }
}

pub fn enrolled() -> EnrolledSet {
    EnrolledSet {
        v4: vec![
            "192.168.1.50/32".parse().expect("v4"),
            "192.168.1.51/32".parse().expect("v4"),
        ],
        v6: vec!["2001:db8:1::50/128".parse().expect("v6")],
    }
}

pub fn health(down: &[GuestServiceName], pf: bool) -> GuestHealth {
    let all = [
        GuestServiceName::Squid,
        GuestServiceName::CIcap,
        GuestServiceName::Clamd,
        GuestServiceName::Freshclam,
        GuestServiceName::SuricataNetwork,
        GuestServiceName::SuricataPayload,
        GuestServiceName::Icapd,
        GuestServiceName::Unbound,
        GuestServiceName::Dhcp,
        GuestServiceName::Pf,
    ];
    GuestHealth {
        collected_at: UtcTimestamp(0),
        services: all
            .iter()
            .map(|n| ServiceHealth {
                name: *n,
                running: !down.contains(n),
                detail: String::new(),
            })
            .collect(),
        pf_enabled: pf,
        pf_states: 10,
        interfaces: vec![],
        disks: vec![],
        bundle_version: "1".into(),
        freebsd_version: "15.0".into(),
        opnsense_version: "26.7".into(),
    }
}

pub fn libvirt(state: VmRunState, expected: bool) -> Event {
    Event::Libvirt(LibvirtEvent {
        state,
        expected,
        detail: String::new(),
    })
}

pub fn sample_leases() -> Leases {
    Leases {
        collected_at: UtcTimestamp(T0_UTC),
        dhcp4: vec![Lease4 {
            network: "LAN".into(),
            mac: "52:54:00:00:00:01".parse().expect("mac"),
            ip: "192.168.1.50".parse().expect("ip"),
            hostname: None,
            client_id: None,
            expires_at: UtcTimestamp(T0_UTC + 3_600_000),
        }],
        ..Leases::default()
    }
}

/// The simulated world.
pub struct Sim {
    pub eng: RecoveryEngine,
    pub now: Stamp,
    /// Every action with its monotonic time.
    pub log: Vec<(u64, Action)>,
    pub vm_running: bool,
    pub guest_up: bool,
    pub down: Vec<GuestServiceName>,
    pub pf_enabled: bool,
    pub links_up: bool,
    pub arp_override: Option<bool>,
    pub fail: HashSet<&'static str>,
    pub limiter_budget: u32,
    pub limiter_used: u32,
    /// Guest boot time after a restart; `None` = never becomes healthy.
    pub boot_delay_ms: Option<u64>,
    pub booting_until: Option<u64>,
    /// A restarted VM crashes again after this many ms.
    pub crash_after_restart_ms: Option<u64>,
    pub crash_at: Option<u64>,
    pub forwarding: HostForwardingStatus,
    pub fallback_ok: bool,
    pub routing_ok: bool,
    pub leases: Option<Leases>,
    pub fallback_active: bool,
    pub guard_loaded: bool,
    pub tables: BTreeMap<String, usize>,
    /// Table contents as applied in the guest.
    pub table_entries: BTreeMap<String, Vec<IpNet>>,
    /// Enrolled set last sent to the engine.
    pub enrolled: EnrolledSet,
    pub cache_enabled: bool,
    /// Check the fail-closed invariant on every emitted action.
    pub check_fail_closed: bool,
    pub violations: Vec<String>,
}

impl Sim {
    pub fn new(cfg: RecoveryConfig) -> Self {
        let now = Stamp::new(0, UtcTimestamp(T0_UTC));
        let boot = cfg.start_in_boot;
        let eng = RecoveryEngine::new(cfg, now);
        Sim {
            eng,
            now,
            log: Vec::new(),
            vm_running: true,
            guest_up: true,
            down: Vec::new(),
            pf_enabled: true,
            links_up: !boot,
            arp_override: None,
            fail: HashSet::new(),
            limiter_budget: 3,
            limiter_used: 0,
            boot_delay_ms: Some(20_000),
            booting_until: None,
            crash_after_restart_ms: None,
            crash_at: None,
            forwarding: forwarding_status(true, false, false, true),
            fallback_ok: true,
            routing_ok: true,
            leases: Some(sample_leases()),
            fallback_active: false,
            guard_loaded: boot,
            tables: Default::default(),
            table_entries: Default::default(),
            enrolled: EnrolledSet::default(),
            cache_enabled: true,
            check_fail_closed: false,
            violations: Vec::new(),
        }
    }

    /// A normal-mode engine with the guest healthy for a few seconds.
    pub fn steady(policy: FailurePolicy) -> Self {
        let mut s = Sim::new(config(policy, false));
        s.send(libvirt(VmRunState::Running, true));
        s.send(Event::EnrolledChanged(enrolled()));
        s.send(Event::FallbackProfileReady {
            profile_id: "r1".into(),
        });
        s.run_secs(3);
        s
    }

    pub fn ms(&self) -> u64 {
        self.now.mono_ms
    }

    fn err(&self, op: &str) -> Result<(), PortError> {
        if self.fail.contains(op) {
            Err(PortError::Failed(format!("{op} injected")))
        } else {
            Ok(())
        }
    }

    fn respond(&mut self, a: &Action, follow: &mut Vec<Event>) -> Option<ActionResult> {
        Some(match a {
            Action::FallbackActivate { .. } => {
                let r = self.err("fallback_activate");
                if r.is_ok() {
                    self.fallback_active = true;
                }
                ActionResult::FallbackActivated(r)
            }
            Action::FallbackVerify => {
                ActionResult::FallbackVerified(self.err("fallback_verify").map(|()| {
                    fallback_report(
                        self.fallback_ok,
                        if self.fallback_ok { "" } else { "no upstream" },
                    )
                }))
            }
            Action::FallbackDeactivate => {
                let r = self.err("fallback_deactivate");
                if r.is_ok() {
                    self.fallback_active = false;
                }
                ActionResult::FallbackDeactivated(r.map(|()| self.leases.clone()))
            }
            Action::NftApply { purpose, .. } => {
                let r = self.err(match purpose {
                    NftPurpose::BootGuard => "guard",
                    NftPurpose::RouteGuard => "route_guard",
                    NftPurpose::BridgeNormal => "release",
                });
                if r.is_ok() {
                    match purpose {
                        NftPurpose::BootGuard => self.guard_loaded = true,
                        NftPurpose::BridgeNormal => self.guard_loaded = false,
                        NftPurpose::RouteGuard => {}
                    }
                }
                ActionResult::NftApplied {
                    purpose: *purpose,
                    result: r,
                }
            }
            Action::VerifyHostForwarding => ActionResult::HostForwarding(
                self.err("host_forwarding")
                    .map(|()| self.forwarding.clone()),
            ),
            Action::UpdateAlias(u) => {
                let r = self.err("update_alias");
                if r.is_ok() {
                    self.tables.insert(u.name.clone(), u.entries.len());
                    self.table_entries.insert(u.name.clone(), u.entries.clone());
                }
                ActionResult::AliasUpdated {
                    name: u.name.clone(),
                    result: r,
                }
            }
            Action::KillStates { .. } => ActionResult::StatesKilled(self.err("kill_states")),
            Action::ImportLeases(_) => ActionResult::LeasesImported(self.err("import_leases")),
            Action::SetCacheAdmission { enabled } => {
                let r = self.err("cache");
                if r.is_ok() {
                    self.cache_enabled = *enabled;
                }
                ActionResult::CacheAdmissionSet {
                    enabled: *enabled,
                    result: r,
                }
            }
            Action::SetVmLinks { up } => {
                let r = self.err(if *up { "links_up" } else { "links_down" });
                if r.is_ok() {
                    self.links_up = *up;
                }
                ActionResult::LinksSet { up: *up, result: r }
            }
            Action::RestartVm { automatic, .. } => {
                let attempt = if *automatic {
                    if self.fail.contains("limiter") {
                        return Some(ActionResult::Restart(RestartOutcome::Failed {
                            detail: "limiter unavailable".into(),
                        }));
                    }
                    if self.limiter_used >= self.limiter_budget {
                        return Some(ActionResult::Restart(RestartOutcome::LimitReached));
                    }
                    self.limiter_used += 1;
                    self.limiter_used
                } else {
                    0
                };
                if self.fail.contains("restart") {
                    return Some(ActionResult::Restart(RestartOutcome::Failed {
                        detail: "virsh failed".into(),
                    }));
                }
                self.vm_running = true;
                self.links_up = false;
                self.guest_up = false;
                self.booting_until = self.boot_delay_ms.map(|d| self.ms() + d);
                self.crash_at = self.crash_after_restart_ms.map(|d| self.ms() + d);
                follow.push(libvirt(VmRunState::Running, true));
                ActionResult::Restart(RestartOutcome::Started { attempt })
            }
            Action::RecordRestartOutcome { .. } => return None,
            Action::VerifyRouting => ActionResult::RoutingVerified(
                self.err("verify_routing")
                    .map(|()| self.routing_ok && self.links_up),
            ),
            Action::BlockConfigChanges { .. } | Action::Emit(_) | Action::RecordFailureEvent(_) => {
                return None;
            }
        })
    }

    /// Feeds one event and every result it causes (like the runtime).
    pub fn send(&mut self, ev: Event) -> Vec<Action> {
        let mut all = Vec::new();
        let mut queue = vec![ev];
        let mut guard = 0;
        while !queue.is_empty() {
            guard += 1;
            assert!(guard < 500, "feedback loop");
            let ev = queue.remove(0);
            if let Event::EnrolledChanged(e) = &ev {
                self.enrolled = e.clone();
            }
            let actions = self.eng.handle(ev, self.now);
            if self.check_fail_closed {
                let a = self.eng.assess(self.now);
                let blocked = self.enrolled_blocked();
                let outage = self.eng.status().phase == RecoveryPhase::InspectionOutage;
                let ok = a.guest_healthy || (a.guest_live && outage && blocked);
                for a in &actions {
                    let bad = match a {
                        Action::FallbackActivate { .. } => true,
                        Action::SetVmLinks { up: true }
                        | Action::NftApply {
                            purpose: NftPurpose::BridgeNormal,
                            ..
                        } => !ok,
                        _ => false,
                    };
                    if bad {
                        self.violations
                            .push(format!("{} ms: {a:?}", self.now.mono_ms));
                    }
                }
            }
            let mut follow = Vec::new();
            for a in actions {
                self.log.push((self.now.mono_ms, a.clone()));
                if let Some(r) = self.respond(&a, &mut follow) {
                    queue.push(Event::Result(r));
                }
                all.push(a);
            }
            queue.extend(follow);
        }
        all
    }

    /// True if every enrolled address is in the guest's block tables.
    pub fn enrolled_blocked(&self) -> bool {
        let empty = Vec::new();
        let d4 = self
            .table_entries
            .get(ALIAS_INSPECT_DOWN4)
            .unwrap_or(&empty);
        let d6 = self
            .table_entries
            .get(ALIAS_INSPECT_DOWN6)
            .unwrap_or(&empty);
        self.enrolled.v4_nets().iter().all(|n| d4.contains(n))
            && self.enrolled.v6_nets().iter().all(|n| d6.contains(n))
    }

    /// One simulated second: probes, then a tick.
    pub fn second(&mut self) -> Vec<Action> {
        self.now = self.now.plus_ms(1_000);
        let ms = self.ms();
        let mut out = Vec::new();
        if self.booting_until.is_some_and(|t| ms >= t) {
            self.booting_until = None;
            self.guest_up = true;
        }
        if self.crash_at.is_some_and(|t| ms >= t) {
            self.crash_at = None;
            self.vm_running = false;
            self.guest_up = false;
            out.extend(self.send(libvirt(VmRunState::Crashed, false)));
        }
        let hb = self.vm_running && self.guest_up;
        out.extend(self.send(Event::Heartbeat { ok: hb }));
        let arp = self
            .arp_override
            .unwrap_or(hb && self.links_up && self.routing_ok);
        out.extend(self.send(Event::ArpProbe { ok: arp }));
        if hb && ms.is_multiple_of(2_000) {
            let h = health(&self.down, self.pf_enabled);
            out.extend(self.send(Event::GuestHealth(Box::new(h))));
        }
        out.extend(self.send(Event::Tick));
        out
    }

    pub fn run_secs(&mut self, n: u64) -> Vec<Action> {
        let mut out = Vec::new();
        for _ in 0..n {
            out.extend(self.second());
        }
        out
    }

    /// Runs until `pred` holds for an emitted action, at most `max` s.
    pub fn run_until(&mut self, max: u64, pred: impl Fn(&Action) -> bool) -> Option<u64> {
        for _ in 0..max {
            let acts = self.second();
            if acts.iter().any(&pred) {
                return Some(self.ms());
            }
        }
        None
    }

    /// Crashes the VM (libvirt event).
    pub fn crash(&mut self) -> Vec<Action> {
        self.vm_running = false;
        self.guest_up = false;
        self.send(libvirt(VmRunState::Crashed, false))
    }

    pub fn events(&self) -> Vec<RecoveryEvent> {
        self.log
            .iter()
            .filter_map(|(_, a)| match a {
                Action::Emit(e) => Some(e.clone()),
                _ => None,
            })
            .collect()
    }

    pub fn count(&self, pred: impl Fn(&Action) -> bool) -> usize {
        self.log.iter().filter(|(_, a)| pred(a)).count()
    }

    pub fn alarm_codes(&self) -> Vec<String> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                RecoveryEvent::Alarm(a) => Some(a.code),
                _ => None,
            })
            .collect()
    }

    pub fn ids_mode(&mut self, m: IdsMode) {
        self.send(Event::IdsModeChanged(m));
    }
}

pub fn is_forwarding_action(a: &Action) -> bool {
    matches!(
        a,
        Action::FallbackActivate { .. }
            | Action::SetVmLinks { .. }
            | Action::NftApply { .. }
            | Action::UpdateAlias(_)
            | Action::KillStates { .. }
            | Action::RestartVm { .. }
            | Action::FallbackDeactivate
    )
}
