//! Requirements: FAIL-002, FAIL-003, FAIL-004, FAIL-005, VM-005, APP-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42216480-caf2-4f13-b4fa-560a8031f423
//!
//! Health probe trackers and their combination into a [`HealthAssessment`]
//! (design 13.1):
//!
//! | Probe | Interval | Detection |
//! |---|---|---|
//! | libvirt lifecycle events | event-driven | unexpected stop/crash/pause ⇒ VM failure |
//! | guestd heartbeat | 1 s | 3 misses ⇒ suspect; with libvirt ≠ running ⇒ VM failure, with VM running ⇒ guest-agent fault |
//! | ARP/ND probe of the guest LAN gateway | 1 s | 3 misses + VM not running ⇒ VM failure; 5 misses + VM running ⇒ routing fault |
//! | service health per capability (guestd) | 2 s | confirmed down ⇒ classified by [`crate::classify`] |
//!
//! The trackers are pure: they record probe results with the [`Stamp`] at
//! which they were observed and answer questions for a given `now`.

use crate::clock::Stamp;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use vop_contracts::guest::{GuestHealth, GuestServiceName};
use vop_domain::config::{DesiredConfig, IdsMode};
use vop_domain::policy::{GuestService, ObservedFailure};

/// Every classified guest service, in a fixed (reporting) order.
pub const GUEST_SERVICES: [GuestService; 8] = [
    GuestService::Squid,
    GuestService::Icapd,
    GuestService::CIcap,
    GuestService::Clamd,
    GuestService::PayloadSuricata,
    GuestService::NetworkSuricata,
    GuestService::Pf,
    GuestService::Routing,
];

/// Services whose outage is a service-wide proxy/inspection outage.
pub const INSPECTION_SERVICES: [GuestService; 5] = [
    GuestService::Squid,
    GuestService::Icapd,
    GuestService::CIcap,
    GuestService::Clamd,
    GuestService::PayloadSuricata,
];

/// Maps a guestd service name to the classified service, if it is one.
/// `unbound`, the DHCP backend and `freshclam` are reported by guestd but
/// are not part of the FAIL-002 table.
pub fn map_service_name(name: GuestServiceName) -> Option<GuestService> {
    match name {
        GuestServiceName::Squid => Some(GuestService::Squid),
        // Cache storage failure must not disable the inspection proxy.
        GuestServiceName::SquidCache => None,
        GuestServiceName::Icapd => Some(GuestService::Icapd),
        GuestServiceName::CIcap => Some(GuestService::CIcap),
        GuestServiceName::Clamd => Some(GuestService::Clamd),
        GuestServiceName::SuricataPayload => Some(GuestService::PayloadSuricata),
        GuestServiceName::SuricataNetwork => Some(GuestService::NetworkSuricata),
        GuestServiceName::Pf => Some(GuestService::Pf),
        GuestServiceName::Unbound | GuestServiceName::Dhcp | GuestServiceName::Freshclam => None,
    }
}

/// Probe intervals and detection thresholds (design 13.1 defaults).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthConfig {
    /// guestd heartbeat interval.
    pub heartbeat_interval_ms: u64,
    /// Consecutive heartbeat misses that make the guest suspect.
    pub heartbeat_suspect_misses: u32,
    /// ARP/ND probe interval.
    pub probe_interval_ms: u64,
    /// ARP/ND misses that, with the VM not running, mean VM failure.
    pub arp_vm_down_misses: u32,
    /// ARP/ND misses that, with the VM running, mean a routing fault.
    pub arp_routing_misses: u32,
    /// Service health report interval.
    pub service_interval_ms: u64,
    /// A service report older than this is stale (neither up nor down).
    pub service_freshness_ms: u64,
    /// Consecutive "down" reports before a service outage is confirmed.
    pub service_down_confirm: u32,
    /// Services that must run (the mandatory, enabled ones). `Routing` is
    /// derived from the ARP/ND probe and is ignored here.
    pub expected_services: Vec<GuestService>,
}

impl Default for HealthConfig {
    fn default() -> Self {
        HealthConfig {
            heartbeat_interval_ms: 1_000,
            heartbeat_suspect_misses: 3,
            probe_interval_ms: 1_000,
            arp_vm_down_misses: 3,
            arp_routing_misses: 5,
            service_interval_ms: 2_000,
            service_freshness_ms: 6_000,
            service_down_confirm: 2,
            expected_services: vec![
                GuestService::Squid,
                GuestService::Icapd,
                GuestService::CIcap,
                GuestService::Clamd,
                GuestService::PayloadSuricata,
                GuestService::NetworkSuricata,
                GuestService::Pf,
            ],
        }
    }
}

impl HealthConfig {
    /// Defaults for a desired configuration. Proxy, ICAP, antivirus,
    /// payload IDS, network IDS and pf are mandatory in every vOPNsense
    /// profile, so the expected set does not depend on the configuration
    /// today; the hook exists so the integrator has one place to derive it.
    pub fn from_desired(_cfg: &DesiredConfig) -> Self {
        HealthConfig::default()
    }

    fn expects(&self, svc: GuestService) -> bool {
        svc != GuestService::Routing && self.expected_services.contains(&svc)
    }
}

/// Counts consecutive misses of a periodic probe (heartbeat, ARP/ND).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MissTracker {
    consecutive_misses: u32,
    last_ok: Option<Stamp>,
    last_result: Option<Stamp>,
}

impl MissTracker {
    /// Records one probe result.
    pub fn record(&mut self, ok: bool, at: Stamp) {
        self.last_result = Some(at);
        if ok {
            self.consecutive_misses = 0;
            self.last_ok = Some(at);
        } else {
            self.consecutive_misses = self.consecutive_misses.saturating_add(1);
        }
    }

    /// Forgets every result (e.g. when the probed path is expected to be
    /// down because the VM links were set down on purpose).
    pub fn reset(&mut self) {
        *self = MissTracker::default();
    }

    /// Effective misses at `now`: the explicit consecutive misses, or, if
    /// probing stalled, the number of intervals elapsed since the last
    /// success minus one probe allowed in flight.
    pub fn misses(&self, now: Stamp, interval_ms: u64) -> u32 {
        let implicit = self.last_ok.map_or(0, |t| {
            let n = now.since(t) / interval_ms.max(1);
            u32::try_from(n.saturating_sub(1)).unwrap_or(u32::MAX)
        });
        self.consecutive_misses.max(implicit)
    }

    /// True if the last result succeeded and is recent (within three
    /// intervals).
    pub fn is_ok(&self, now: Stamp, interval_ms: u64) -> bool {
        self.consecutive_misses == 0
            && self
                .last_ok
                .is_some_and(|t| now.since(t) <= interval_ms.saturating_mul(3))
    }

    /// Time of the last success.
    pub fn last_ok(&self) -> Option<Stamp> {
        self.last_ok
    }

    /// True if no result was recorded yet.
    pub fn is_empty(&self) -> bool {
        self.last_result.is_none()
    }
}

/// libvirt domain run state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmRunState {
    /// Running.
    Running,
    /// Paused (e.g. an I/O error pause).
    Paused,
    /// Shut off.
    ShutOff,
    /// Crashed.
    Crashed,
    /// Not known yet.
    #[default]
    Unknown,
}

/// A libvirt lifecycle event (`virsh event --loop`, design D06).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibvirtEvent {
    /// New state.
    pub state: VmRunState,
    /// True when the transition was initiated by an operation (operator
    /// stop, restart requested by recovery): never a failure by itself.
    pub expected: bool,
    /// Detail from libvirt (reason string).
    pub detail: String,
}

/// Latest libvirt lifecycle state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LibvirtTracker {
    state: VmRunState,
    expected: bool,
    detail: String,
    changed_at: Option<Stamp>,
}

impl LibvirtTracker {
    /// Records an event.
    pub fn record(&mut self, ev: &LibvirtEvent, at: Stamp) {
        self.state = ev.state;
        self.expected = ev.expected;
        self.detail.clone_from(&ev.detail);
        self.changed_at = Some(at);
    }

    /// Current state.
    pub fn state(&self) -> VmRunState {
        self.state
    }

    /// When the state last changed.
    pub fn changed_at(&self) -> Option<Stamp> {
        self.changed_at
    }

    /// A reason if libvirt reports an unexpected termination or pause.
    pub fn unexpected_down(&self) -> Option<String> {
        let what = match self.state {
            VmRunState::Crashed => "crashed",
            VmRunState::ShutOff => "shut off",
            VmRunState::Paused => "paused",
            VmRunState::Running | VmRunState::Unknown => return None,
        };
        if self.expected {
            None
        } else if self.detail.is_empty() {
            Some(format!("libvirt: VM {what} unexpectedly"))
        } else {
            Some(format!("libvirt: VM {what} unexpectedly ({})", self.detail))
        }
    }

    /// True if the VM was stopped on purpose by an operation.
    pub fn expected_down(&self) -> bool {
        self.expected && self.state != VmRunState::Running
    }
}

/// Status of one service at a given time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ServiceStatus {
    /// Running, continuously since `since`.
    Up {
        /// Start of the current continuous up period.
        since: Stamp,
    },
    /// Not running.
    Down {
        /// First down report of the current down period.
        since: Stamp,
        /// Down for at least `service_down_confirm` consecutive reports.
        confirmed: bool,
    },
    /// The last report is older than the freshness window.
    Stale,
    /// Never reported.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ServiceEntry {
    up: bool,
    consecutive_down: u32,
    last_report: Stamp,
    up_since: Option<Stamp>,
    down_since: Option<Stamp>,
}

/// Per-service health with freshness windows (guestd `/v1/health`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServiceTracker {
    entries: HashMap<GuestService, ServiceEntry>,
    pf_enabled: Option<bool>,
}

impl ServiceTracker {
    /// Records one guestd health report for every expected service. An
    /// expected service missing from the report counts as down; pf counts
    /// as up only if `pf_enabled` and its service entry (if any) runs.
    pub fn observe(&mut self, health: &GuestHealth, at: Stamp, cfg: &HealthConfig) {
        self.pf_enabled = Some(health.pf_enabled);
        for svc in GUEST_SERVICES {
            if !cfg.expects(svc) {
                continue;
            }
            let reported = health
                .services
                .iter()
                .filter(|s| map_service_name(s.name) == Some(svc))
                .collect::<Vec<_>>();
            let up = if svc == GuestService::Pf {
                health.pf_enabled && reported.iter().all(|s| s.running)
            } else {
                !reported.is_empty() && reported.iter().all(|s| s.running)
            };
            self.record(svc, up, at);
        }
    }

    /// Records a single service result.
    pub fn record(&mut self, svc: GuestService, up: bool, at: Stamp) {
        let e = self.entries.entry(svc).or_insert(ServiceEntry {
            up,
            consecutive_down: 0,
            last_report: at,
            up_since: None,
            down_since: None,
        });
        if up {
            if !e.up || e.up_since.is_none() {
                e.up_since = Some(at);
            }
            e.consecutive_down = 0;
            e.down_since = None;
        } else {
            if e.up || e.down_since.is_none() {
                e.down_since = Some(at);
            }
            e.up_since = None;
            e.consecutive_down = e.consecutive_down.saturating_add(1);
        }
        e.up = up;
        e.last_report = at;
    }

    /// Status of `svc` at `now`.
    pub fn status(&self, svc: GuestService, now: Stamp, cfg: &HealthConfig) -> ServiceStatus {
        let Some(e) = self.entries.get(&svc) else {
            return ServiceStatus::Unknown;
        };
        if now.since(e.last_report) > cfg.service_freshness_ms {
            return ServiceStatus::Stale;
        }
        match (e.up, e.up_since, e.down_since) {
            (true, Some(since), _) => ServiceStatus::Up { since },
            (false, _, Some(since)) => ServiceStatus::Down {
                since,
                confirmed: e.consecutive_down >= cfg.service_down_confirm.max(1),
            },
            _ => ServiceStatus::Unknown,
        }
    }

    /// Latest pf enabled flag.
    pub fn pf_enabled(&self) -> Option<bool> {
        self.pf_enabled
    }

    /// Forgets every report (after a VM restart the old reports describe a
    /// guest that no longer exists).
    pub fn reset(&mut self) {
        *self = ServiceTracker::default();
    }
}

/// A raw observation fed to the [`HealthMonitor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observation {
    /// guestd heartbeat result.
    Heartbeat {
        /// Answered within the timeout.
        ok: bool,
    },
    /// ARP/ND probe of the guest LAN gateway.
    ArpProbe {
        /// Answered.
        ok: bool,
    },
    /// libvirt lifecycle event.
    Libvirt(LibvirtEvent),
    /// guestd service health report.
    GuestHealth(Box<GuestHealth>),
    /// Externally detected condition (GUI, controller, telemetry,
    /// cache_dir, carrier loss, runtime storage) became active or cleared.
    Condition {
        /// The condition.
        failure: ObservedFailure,
        /// Active or cleared.
        active: bool,
    },
}

/// Combination of every probe at one instant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthAssessment {
    /// Evaluation time.
    pub at: Stamp,
    /// libvirt state.
    pub vm_state: VmRunState,
    /// Reason, if the VM is considered failed.
    pub vm_failure: Option<String>,
    /// The VM is down because an operation stopped it.
    pub vm_expected_down: bool,
    /// Heartbeat missing while the VM runs.
    pub guest_agent_suspect: bool,
    /// Heartbeat currently answering.
    pub heartbeat_ok: bool,
    /// ARP/ND misses with the VM running (links expected up).
    pub routing_fault: bool,
    /// Status of every expected service.
    pub services: Vec<(GuestService, ServiceStatus)>,
    /// Active external conditions.
    pub conditions: Vec<ObservedFailure>,
    /// Guest liveness (enforcement possible): VM running, heartbeat
    /// answering, pf enabled and its service up. Says nothing about the
    /// inspection services; a live guest whose inspection is incomplete is
    /// an inspection outage, never a VM failure.
    pub guest_live: bool,
    /// Guest health independently verified over the management network:
    /// [`Self::guest_live`] and every mandatory service up and fresh
    /// (design 13.3 exit step 1). Network Suricata is mandatory only in
    /// IPS mode: in IDS mode its outage is a degraded alert (FAIL-002) and
    /// does not gate health.
    pub guest_healthy: bool,
    /// Start of the period during which every inspection service has been
    /// continuously up (`None` if one is not up).
    pub inspection_verified_since: Option<Stamp>,
    /// Observed failures, input to classification. Consequences of a VM
    /// failure (missing heartbeat, services down) are suppressed.
    pub observed: Vec<ObservedFailure>,
}

impl HealthAssessment {
    /// Services confirmed down.
    pub fn confirmed_down(&self) -> Vec<GuestService> {
        self.services
            .iter()
            .filter(|(_, s)| {
                matches!(
                    s,
                    ServiceStatus::Down {
                        confirmed: true,
                        ..
                    }
                )
            })
            .map(|(svc, _)| *svc)
            .collect()
    }

    /// True if any of `svcs` is down (confirmed or not) at this instant.
    pub fn any_down(&self, svcs: &[GuestService]) -> bool {
        self.services
            .iter()
            .any(|(svc, s)| svcs.contains(svc) && matches!(s, ServiceStatus::Down { .. }))
    }

    /// True if inspection has been verified for at least `hold_ms`.
    pub fn inspection_verified_for(&self, hold_ms: u64) -> bool {
        self.inspection_verified_since
            .is_some_and(|t| self.at.since(t) >= hold_ms)
    }

    /// True if `failure` is an active external condition.
    pub fn has_condition(&self, failure: &ObservedFailure) -> bool {
        self.conditions.contains(failure)
    }
}

/// Every tracker, combined (design 13.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthMonitor {
    cfg: HealthConfig,
    ids_mode: IdsMode,
    heartbeat: MissTracker,
    arp: MissTracker,
    arp_enabled: bool,
    libvirt: LibvirtTracker,
    services: ServiceTracker,
    conditions: Vec<ObservedFailure>,
}

impl HealthMonitor {
    /// A monitor with no observations.
    pub fn new(cfg: HealthConfig, ids_mode: IdsMode) -> Self {
        HealthMonitor {
            cfg,
            ids_mode,
            heartbeat: MissTracker::default(),
            arp: MissTracker::default(),
            arp_enabled: true,
            libvirt: LibvirtTracker::default(),
            services: ServiceTracker::default(),
            conditions: Vec::new(),
        }
    }

    /// Configuration.
    pub fn config(&self) -> &HealthConfig {
        &self.cfg
    }

    /// Changes the IDS mode (decides whether network Suricata is part of
    /// the inspection set).
    pub fn set_ids_mode(&mut self, mode: IdsMode) {
        self.ids_mode = mode;
    }

    /// Enables or disables ARP/ND evaluation. The probe cannot reach the
    /// guest while its links are down on purpose (boot, fallback, fail-closed
    /// cut), so misses are meaningless then; enabling starts a fresh count.
    pub fn set_arp_enabled(&mut self, enabled: bool) {
        if enabled != self.arp_enabled {
            self.arp.reset();
        }
        self.arp_enabled = enabled;
    }

    /// True if ARP/ND evaluation is enabled.
    pub fn arp_enabled(&self) -> bool {
        self.arp_enabled
    }

    /// Forgets guest-side evidence (heartbeat and service reports), used
    /// when a VM restart is issued.
    pub fn forget_guest(&mut self) {
        self.heartbeat.reset();
        self.services.reset();
    }

    /// libvirt tracker.
    pub fn libvirt(&self) -> &LibvirtTracker {
        &self.libvirt
    }

    /// Records an observation.
    pub fn observe(&mut self, obs: Observation, at: Stamp) {
        match obs {
            Observation::Heartbeat { ok } => self.heartbeat.record(ok, at),
            Observation::ArpProbe { ok } => {
                if self.arp_enabled {
                    self.arp.record(ok, at);
                }
            }
            Observation::Libvirt(ev) => self.libvirt.record(&ev, at),
            Observation::GuestHealth(h) => self.services.observe(&h, at, &self.cfg),
            Observation::Condition { failure, active } => {
                let present = self.conditions.contains(&failure);
                if active && !present {
                    self.conditions.push(failure);
                } else if !active && present {
                    self.conditions.retain(|c| *c != failure);
                }
            }
        }
    }

    fn inspection_set(&self) -> Vec<GuestService> {
        let mut v: Vec<GuestService> = INSPECTION_SERVICES
            .into_iter()
            .filter(|s| self.cfg.expects(*s))
            .collect();
        if self.ids_mode == IdsMode::Ips && self.cfg.expects(GuestService::NetworkSuricata) {
            v.push(GuestService::NetworkSuricata);
        }
        v
    }

    /// Combines every tracker at `now`.
    pub fn assess(&self, now: Stamp) -> HealthAssessment {
        let cfg = &self.cfg;
        let vm_state = self.libvirt.state();
        let running = vm_state == VmRunState::Running;
        let expected_down = self.libvirt.expected_down();
        let hb_misses = self.heartbeat.misses(now, cfg.heartbeat_interval_ms);
        let hb_suspect = hb_misses >= cfg.heartbeat_suspect_misses;
        let hb_ok = self.heartbeat.is_ok(now, cfg.heartbeat_interval_ms);
        let arp_misses = if self.arp_enabled {
            self.arp.misses(now, cfg.probe_interval_ms)
        } else {
            0
        };
        let storage_failed = self.conditions.contains(&ObservedFailure::RuntimeStorage);

        let vm_failure = if expected_down {
            None
        } else if let Some(r) = self.libvirt.unexpected_down() {
            Some(r)
        } else if hb_suspect && !running {
            Some(format!(
                "guest heartbeat missed {hb_misses}× and libvirt state is {vm_state:?}"
            ))
        } else if arp_misses >= cfg.arp_vm_down_misses && !running {
            Some(format!(
                "ARP/ND probe missed {arp_misses}× and libvirt state is {vm_state:?}"
            ))
        } else if storage_failed && hb_suspect {
            Some("runtime storage failed and the guest heartbeat stopped".to_owned())
        } else {
            None
        };

        let services: Vec<(GuestService, ServiceStatus)> = GUEST_SERVICES
            .into_iter()
            .filter(|s| cfg.expects(*s))
            .map(|s| (s, self.services.status(s, now, cfg)))
            .collect();
        let ids_only = self.ids_mode == IdsMode::Ids;
        let all_up = services
            .iter()
            .filter(|(svc, _)| !(ids_only && *svc == GuestService::NetworkSuricata))
            .all(|(_, st)| matches!(st, ServiceStatus::Up { .. }));
        let pf_up = services
            .iter()
            .filter(|(svc, _)| *svc == GuestService::Pf)
            .all(|(_, st)| matches!(st, ServiceStatus::Up { .. }));
        let guest_agent_suspect = vm_failure.is_none() && running && hb_suspect;
        let routing_fault = vm_failure.is_none()
            && running
            && self.arp_enabled
            && arp_misses >= cfg.arp_routing_misses;
        let guest_live = vm_failure.is_none()
            && running
            && hb_ok
            && self.services.pf_enabled() == Some(true)
            && pf_up;
        let guest_healthy = guest_live && all_up;

        let inspection = self.inspection_set();
        // The verified period starts when the *last* inspection service came
        // up; any service not up (or a silent guest agent) means unverified.
        let mut latest_up: Option<Stamp> = None;
        let mut all_inspection_up = hb_ok;
        for svc in &inspection {
            if let ServiceStatus::Up { since } = self.services.status(*svc, now, cfg) {
                latest_up = Some(latest_up.map_or(since, |t| t.max(since)));
            } else {
                all_inspection_up = false;
            }
        }
        let inspection_verified_since = all_inspection_up.then(|| latest_up.unwrap_or(now));

        let mut observed = Vec::new();
        if vm_failure.is_some() {
            observed.push(ObservedFailure::Vm);
        } else if !expected_down {
            if guest_agent_suspect {
                observed.push(ObservedFailure::GuestAgent);
            }
            if routing_fault {
                observed.push(ObservedFailure::ServiceDown {
                    service: GuestService::Routing,
                });
            }
            if !guest_agent_suspect {
                for (svc, st) in &services {
                    if matches!(
                        st,
                        ServiceStatus::Down {
                            confirmed: true,
                            ..
                        }
                    ) {
                        observed.push(ObservedFailure::ServiceDown { service: *svc });
                    }
                }
            }
        }
        for c in &self.conditions {
            if !observed.contains(c) {
                observed.push(c.clone());
            }
        }

        HealthAssessment {
            at: now,
            vm_state,
            vm_failure,
            vm_expected_down: expected_down,
            guest_agent_suspect,
            heartbeat_ok: hb_ok,
            routing_fault,
            services,
            conditions: self.conditions.clone(),
            guest_live,
            guest_healthy,
            inspection_verified_since,
            observed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_contracts::guest::ServiceHealth;
    use vop_domain::UtcTimestamp;

    fn at(ms: u64) -> Stamp {
        Stamp::new(ms, UtcTimestamp(1_700_000_000_000 + ms as i64))
    }

    pub(crate) fn health(down: &[GuestServiceName], pf: bool) -> GuestHealth {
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
            pf_states: 0,
            interfaces: vec![],
            disks: vec![],
            bundle_version: "1".into(),
            freebsd_version: "15.0".into(),
            opnsense_version: "26.7".into(),
        }
    }

    fn running() -> LibvirtEvent {
        LibvirtEvent {
            state: VmRunState::Running,
            expected: true,
            detail: String::new(),
        }
    }

    #[test]
    fn service_name_mapping() {
        assert_eq!(
            map_service_name(GuestServiceName::SuricataPayload),
            Some(GuestService::PayloadSuricata)
        );
        assert_eq!(
            map_service_name(GuestServiceName::SuricataNetwork),
            Some(GuestService::NetworkSuricata)
        );
        assert_eq!(map_service_name(GuestServiceName::Unbound), None);
        assert_eq!(map_service_name(GuestServiceName::Dhcp), None);
        assert_eq!(map_service_name(GuestServiceName::Freshclam), None);
        assert_eq!(map_service_name(GuestServiceName::SquidCache), None);
        for n in [
            GuestServiceName::Squid,
            GuestServiceName::Icapd,
            GuestServiceName::CIcap,
            GuestServiceName::Clamd,
            GuestServiceName::Pf,
        ] {
            assert!(map_service_name(n).is_some());
        }
    }

    #[test]
    fn miss_tracker_explicit_and_implicit() {
        let mut t = MissTracker::default();
        assert!(t.is_empty());
        assert_eq!(t.misses(at(10_000), 1_000), 0);
        t.record(true, at(0));
        assert!(t.is_ok(at(500), 1_000));
        assert!(!t.is_empty());
        t.record(false, at(1_000));
        t.record(false, at(2_000));
        assert_eq!(t.misses(at(2_000), 1_000), 2);
        assert!(!t.is_ok(at(2_000), 1_000));
        t.record(false, at(3_000));
        assert_eq!(t.misses(at(3_000), 1_000), 3);
        t.record(true, at(4_000));
        assert_eq!(t.misses(at(4_000), 1_000), 0);
        assert_eq!(t.last_ok(), Some(at(4_000)));
        // Probing stalled: implicit misses grow.
        assert_eq!(t.misses(at(8_500), 1_000), 3);
        assert!(!t.is_ok(at(8_500), 1_000));
        t.reset();
        assert!(t.is_empty());
    }

    #[test]
    fn libvirt_tracker() {
        let mut l = LibvirtTracker::default();
        assert_eq!(l.state(), VmRunState::Unknown);
        assert_eq!(l.unexpected_down(), None);
        l.record(
            &LibvirtEvent {
                state: VmRunState::Crashed,
                expected: false,
                detail: "panic".into(),
            },
            at(5),
        );
        assert!(
            l.unexpected_down()
                .is_some_and(|r| r.contains("crashed") && r.contains("panic"))
        );
        assert_eq!(l.changed_at(), Some(at(5)));
        l.record(
            &LibvirtEvent {
                state: VmRunState::ShutOff,
                expected: true,
                detail: String::new(),
            },
            at(6),
        );
        assert_eq!(l.unexpected_down(), None);
        assert!(l.expected_down());
        l.record(
            &LibvirtEvent {
                state: VmRunState::Paused,
                expected: false,
                detail: String::new(),
            },
            at(7),
        );
        assert_eq!(
            l.unexpected_down().as_deref(),
            Some("libvirt: VM paused unexpectedly")
        );
        l.record(
            &LibvirtEvent {
                state: VmRunState::ShutOff,
                expected: false,
                detail: String::new(),
            },
            at(8),
        );
        assert!(l.unexpected_down().is_some_and(|r| r.contains("shut off")));
    }

    #[test]
    fn service_tracker_states() {
        let cfg = HealthConfig::default();
        let mut s = ServiceTracker::default();
        assert_eq!(
            s.status(GuestService::Squid, at(0), &cfg),
            ServiceStatus::Unknown
        );
        s.observe(&health(&[], true), at(0), &cfg);
        assert_eq!(
            s.status(GuestService::Squid, at(1), &cfg),
            ServiceStatus::Up { since: at(0) }
        );
        assert_eq!(s.pf_enabled(), Some(true));
        s.observe(&health(&[GuestServiceName::Squid], true), at(2_000), &cfg);
        assert_eq!(
            s.status(GuestService::Squid, at(2_000), &cfg),
            ServiceStatus::Down {
                since: at(2_000),
                confirmed: false
            }
        );
        s.observe(&health(&[GuestServiceName::Squid], true), at(4_000), &cfg);
        assert_eq!(
            s.status(GuestService::Squid, at(4_000), &cfg),
            ServiceStatus::Down {
                since: at(2_000),
                confirmed: true
            }
        );
        s.observe(&health(&[], true), at(6_000), &cfg);
        assert_eq!(
            s.status(GuestService::Squid, at(6_000), &cfg),
            ServiceStatus::Up { since: at(6_000) }
        );
        s.observe(&health(&[], true), at(8_000), &cfg);
        assert_eq!(
            s.status(GuestService::Squid, at(8_000), &cfg),
            ServiceStatus::Up { since: at(6_000) }
        );
        assert_eq!(
            s.status(GuestService::Squid, at(20_000), &cfg),
            ServiceStatus::Stale
        );
        // pf counts as down when disabled even if the service runs.
        s.observe(&health(&[], false), at(9_000), &cfg);
        assert!(matches!(
            s.status(GuestService::Pf, at(9_000), &cfg),
            ServiceStatus::Down { .. }
        ));
        // Routing is never tracked from guestd reports.
        assert_eq!(
            s.status(GuestService::Routing, at(9_000), &cfg),
            ServiceStatus::Unknown
        );
        // A service missing from the report is down.
        let mut h = health(&[], true);
        h.services.retain(|x| x.name != GuestServiceName::Clamd);
        s.observe(&h, at(10_000), &cfg);
        assert!(matches!(
            s.status(GuestService::Clamd, at(10_000), &cfg),
            ServiceStatus::Down { .. }
        ));
        s.reset();
        assert_eq!(s.pf_enabled(), None);
    }

    fn healthy_monitor(now: u64) -> HealthMonitor {
        let mut m = HealthMonitor::new(HealthConfig::default(), IdsMode::Ids);
        m.observe(Observation::Libvirt(running()), at(0));
        m.observe(Observation::Heartbeat { ok: true }, at(now));
        m.observe(Observation::ArpProbe { ok: true }, at(now));
        m.observe(
            Observation::GuestHealth(Box::new(health(&[], true))),
            at(now),
        );
        m
    }

    #[test]
    fn healthy_assessment() {
        let m = healthy_monitor(1_000);
        let a = m.assess(at(1_000));
        assert!(a.guest_healthy);
        assert!(a.heartbeat_ok);
        assert!(a.observed.is_empty());
        assert_eq!(a.inspection_verified_since, Some(at(1_000)));
        assert!(!a.inspection_verified_for(1));
        assert!(a.confirmed_down().is_empty());
        assert_eq!(m.config().heartbeat_suspect_misses, 3);
        assert!(m.libvirt().state() == VmRunState::Running);
    }

    #[test]
    fn heartbeat_loss_with_vm_running_is_guest_agent_fault() {
        let mut m = healthy_monitor(0);
        for i in 1..=3 {
            m.observe(Observation::Heartbeat { ok: false }, at(i * 1_000));
            m.observe(Observation::ArpProbe { ok: true }, at(i * 1_000));
        }
        let a = m.assess(at(3_000));
        assert!(a.guest_agent_suspect);
        assert_eq!(a.vm_failure, None);
        assert_eq!(a.observed, vec![ObservedFailure::GuestAgent]);
        assert!(!a.guest_healthy);
    }

    #[test]
    fn heartbeat_loss_with_vm_not_running_is_vm_failure() {
        let mut m = healthy_monitor(0);
        m.observe(
            Observation::Libvirt(LibvirtEvent {
                state: VmRunState::Unknown,
                expected: false,
                detail: String::new(),
            }),
            at(10),
        );
        for i in 1..=3 {
            m.observe(Observation::Heartbeat { ok: false }, at(i * 1_000));
        }
        let a = m.assess(at(3_000));
        assert!(
            a.vm_failure
                .as_deref()
                .is_some_and(|r| r.contains("heartbeat"))
        );
        assert_eq!(a.observed, vec![ObservedFailure::Vm]);
    }

    #[test]
    fn arp_rules() {
        let mut m = healthy_monitor(0);
        for i in 1..=5 {
            m.observe(Observation::ArpProbe { ok: false }, at(i * 1_000));
            m.observe(Observation::Heartbeat { ok: true }, at(i * 1_000));
        }
        let a = m.assess(at(5_000));
        assert!(a.routing_fault);
        assert!(a.observed.contains(&ObservedFailure::ServiceDown {
            service: GuestService::Routing
        }));
        // Disabling ARP evaluation clears the fault and ignores misses.
        m.set_arp_enabled(false);
        assert!(!m.arp_enabled());
        m.observe(Observation::ArpProbe { ok: false }, at(6_000));
        assert!(!m.assess(at(6_000)).routing_fault);
        m.set_arp_enabled(true);
        // VM not running + 3 ARP misses = VM failure.
        m.observe(
            Observation::Libvirt(LibvirtEvent {
                state: VmRunState::Unknown,
                expected: false,
                detail: String::new(),
            }),
            at(6_000),
        );
        for i in 7..=9 {
            m.observe(Observation::ArpProbe { ok: false }, at(i * 1_000));
            m.observe(Observation::Heartbeat { ok: true }, at(i * 1_000));
        }
        let a = m.assess(at(9_000));
        assert!(a.vm_failure.as_deref().is_some_and(|r| r.contains("ARP")));
    }

    #[test]
    fn expected_stop_is_not_a_failure() {
        let mut m = healthy_monitor(0);
        m.observe(
            Observation::Libvirt(LibvirtEvent {
                state: VmRunState::ShutOff,
                expected: true,
                detail: String::new(),
            }),
            at(10),
        );
        let a = m.assess(at(10_000));
        assert_eq!(a.vm_failure, None);
        assert!(a.vm_expected_down);
        assert!(a.observed.is_empty());
    }

    #[test]
    fn conditions_and_storage() {
        let mut m = healthy_monitor(0);
        m.observe(
            Observation::Condition {
                failure: ObservedFailure::CacheDir,
                active: true,
            },
            at(1),
        );
        m.observe(
            Observation::Condition {
                failure: ObservedFailure::CacheDir,
                active: true,
            },
            at(2),
        );
        let a = m.assess(at(500));
        assert_eq!(a.conditions, vec![ObservedFailure::CacheDir]);
        assert!(a.has_condition(&ObservedFailure::CacheDir));
        m.observe(
            Observation::Condition {
                failure: ObservedFailure::CacheDir,
                active: false,
            },
            at(3),
        );
        assert!(m.assess(at(500)).conditions.is_empty());
        m.observe(
            Observation::Condition {
                failure: ObservedFailure::RuntimeStorage,
                active: true,
            },
            at(4),
        );
        assert_eq!(m.assess(at(500)).vm_failure, None);
        for i in 1..=3 {
            m.observe(Observation::Heartbeat { ok: false }, at(i * 1_000));
        }
        let a = m.assess(at(3_000));
        assert!(a.vm_failure.is_some());
        assert_eq!(
            a.observed,
            vec![ObservedFailure::Vm, ObservedFailure::RuntimeStorage]
        );
    }

    #[test]
    fn inspection_verification_period_and_ips_set() {
        let mut m = healthy_monitor(0);
        m.observe(
            Observation::GuestHealth(Box::new(health(&[GuestServiceName::Clamd], true))),
            at(2_000),
        );
        m.observe(Observation::Heartbeat { ok: true }, at(2_000));
        let a = m.assess(at(2_000));
        assert_eq!(a.inspection_verified_since, None);
        assert!(a.any_down(&[GuestService::Clamd]));
        assert!(!a.any_down(&[GuestService::Squid]));
        m.observe(
            Observation::GuestHealth(Box::new(health(&[], true))),
            at(4_000),
        );
        m.observe(Observation::Heartbeat { ok: true }, at(4_000));
        let a = m.assess(at(4_000));
        assert_eq!(a.inspection_verified_since, Some(at(4_000)));
        // In IDS mode network Suricata is not inspection; in IPS mode it is.
        m.observe(
            Observation::GuestHealth(Box::new(health(&[GuestServiceName::SuricataNetwork], true))),
            at(5_000),
        );
        m.observe(Observation::Heartbeat { ok: true }, at(5_000));
        assert!(m.assess(at(5_000)).inspection_verified_since.is_some());
        m.set_ids_mode(IdsMode::Ips);
        assert!(m.assess(at(5_000)).inspection_verified_since.is_none());
        m.forget_guest();
        assert!(m.assess(at(5_000)).inspection_verified_since.is_none());
    }

    #[test]
    fn liveness_is_separate_from_inspection_and_ids_mode_network_ids_does_not_gate_health() {
        let mut m = healthy_monitor(0);
        m.observe(
            Observation::GuestHealth(Box::new(health(&[GuestServiceName::Clamd], true))),
            at(1_000),
        );
        m.observe(Observation::Heartbeat { ok: true }, at(1_000));
        let a = m.assess(at(1_000));
        assert!(
            a.guest_live,
            "an inspection service down keeps the guest live"
        );
        assert!(!a.guest_healthy);
        // IDS mode: network Suricata down is degraded only.
        m.observe(
            Observation::GuestHealth(Box::new(health(&[GuestServiceName::SuricataNetwork], true))),
            at(2_000),
        );
        m.observe(Observation::Heartbeat { ok: true }, at(2_000));
        assert!(m.assess(at(2_000)).guest_healthy);
        m.set_ids_mode(IdsMode::Ips);
        let a = m.assess(at(2_000));
        assert!(a.guest_live && !a.guest_healthy);
        // pf disabled: not live.
        m.observe(
            Observation::GuestHealth(Box::new(health(&[], false))),
            at(3_000),
        );
        m.observe(Observation::Heartbeat { ok: true }, at(3_000));
        assert!(!m.assess(at(3_000)).guest_live);
    }

    #[test]
    fn guest_agent_fault_suppresses_stale_service_reports() {
        let mut m = healthy_monitor(0);
        m.observe(
            Observation::GuestHealth(Box::new(health(&[GuestServiceName::Squid], true))),
            at(1_000),
        );
        m.observe(
            Observation::GuestHealth(Box::new(health(&[GuestServiceName::Squid], true))),
            at(2_000),
        );
        for i in 1..=3 {
            m.observe(Observation::Heartbeat { ok: false }, at(i * 1_000));
        }
        let a = m.assess(at(3_000));
        assert_eq!(a.observed, vec![ObservedFailure::GuestAgent]);
    }

    #[test]
    fn from_desired_defaults() {
        let c = HealthConfig::from_desired(&DesiredConfig::default());
        assert_eq!(c, HealthConfig::default());
        assert!(c.expects(GuestService::Pf));
        assert!(!c.expects(GuestService::Routing));
    }
}
