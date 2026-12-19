//! Requirements: NET-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4217ee4d-fcd2-4937-bada-3075483d0752
//!
//! Rogue DHCP gate (design 12.3, "Rogue DHCP check"): the system must not
//! automatically enable a DHCP server on a network that already has an
//! unauthorized one. Pure decision logic for the controller:
//!
//! 1. [`probe_targets`] lists every protected network whose DHCPv4 or
//!    DHCPv6 service goes from off (or absent) to on between the applied
//!    and the next configuration. Only these networks need a probe; a
//!    server that is already serving stays as it is.
//! 2. The privileged helper probes each target on the physical LAN NIC
//!    ([`probe_specs`] → `PrivOp::DhcpProbe`: one DHCPDISCOVER and/or
//!    DHCPv6 Solicit per segment, untagged or 802.1Q-tagged, sent with
//!    `AF_PACKET` straight onto the wire, [`PROBE_LISTEN_MS`] listen), and
//!    [`results_from`] maps the per-VLAN outcomes back to networks as
//!    [`DhcpProbeResult`]s. The probe runs on the host rather than in the
//!    guest because during activation the guest's links are down and the
//!    boot guard drops bridge forwarding, so a guest probe would see
//!    nothing and pass.
//! 3. [`evaluate`] decides per target: enabling is **allowed** only when
//!    the probe completed and every offer came from the appliance itself;
//!    a foreign offer **blocks** that network's DHCP (with an alarm, see
//!    [`RogueDhcp::to_alarm`]) until the operator confirms that the server
//!    was removed; a missing or incomplete probe leaves the network
//!    **unverified**, which also keeps DHCP off (fail closed).
//!
//! The controller runs the gate before activation changes the host network
//! and as a step of every configuration apply before the guest
//! configuration is written; a blocked or unverified network fails the
//! operation, so nothing is enabled.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use vop_domain::UtcTimestamp;
use vop_domain::alarm::{Alarm, AlarmSeverity};
use vop_domain::config::{DesiredConfig, NetCfg, RaMode};
use vop_domain::network::MacAddr;
use vop_domain::security::Component;

use crate::model::protected_nets;

pub use vop_contracts::privileged::{DhcpFamily, DhcpOffer, DhcpProbeOutcome, DhcpProbeSpec};

/// Alarm code of a foreign DHCP server.
pub const ROGUE_DHCP_ALARM: &str = "rogue-dhcp-server";

/// Listen window of each probe (design 12.3: 5 s).
pub const PROBE_LISTEN_MS: u32 = 5_000;

/// DHCP services a network configuration enables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DhcpServices {
    /// DHCPv4 server enabled.
    pub v4: bool,
    /// DHCPv6 server enabled (stateful or assisted RA with a range).
    pub v6: bool,
}

/// The DHCP services `net` enables.
pub fn dhcp_services(net: &NetCfg) -> DhcpServices {
    DhcpServices {
        v4: net.dhcp4.as_ref().is_some_and(|d| d.enabled),
        v6: net.v6.as_ref().is_some_and(|v| {
            v.ra == RaMode::Stateful || (v.ra == RaMode::Assisted && v.dhcp6_range.is_some())
        }),
    }
}

/// A network that must be probed before its DHCP is enabled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeTarget {
    /// Network name.
    pub network: String,
    /// VLAN ID (`None` = untagged LAN).
    pub vlan: Option<u16>,
    /// Families that go from off to on.
    pub families: BTreeSet<DhcpFamily>,
}

/// Networks whose DHCPv4 or DHCPv6 goes from off to on between `applied`
/// (`None` before activation: everything counts as off) and `next`.
pub fn probe_targets(applied: Option<&DesiredConfig>, next: &DesiredConfig) -> Vec<ProbeTarget> {
    let before: BTreeMap<&str, DhcpServices> = applied
        .map(|c| {
            protected_nets(c)
                .into_iter()
                .map(|n| (n.name, dhcp_services(n.net)))
                .collect()
        })
        .unwrap_or_default();
    protected_nets(next)
        .into_iter()
        .filter_map(|n| {
            let now = dhcp_services(n.net);
            let was = before.get(n.name).copied().unwrap_or_default();
            let mut families = BTreeSet::new();
            if now.v4 && !was.v4 {
                families.insert(DhcpFamily::V4);
            }
            if now.v6 && !was.v6 {
                families.insert(DhcpFamily::V6);
            }
            (!families.is_empty()).then(|| ProbeTarget {
                network: n.name.to_owned(),
                vlan: n.vlan,
                families,
            })
        })
        .collect()
}

/// The helper probe segments of `targets` (one per target, in order).
pub fn probe_specs(targets: &[ProbeTarget]) -> Vec<DhcpProbeSpec> {
    targets
        .iter()
        .map(|t| DhcpProbeSpec {
            vlan: t.vlan,
            families: t.families.clone(),
        })
        .collect()
}

/// Maps the helper's per-segment `outcomes` to the networks of `targets`
/// (matched by VLAN). A target without an outcome gets none, which
/// [`evaluate`] treats as unverified.
pub fn results_from(
    targets: &[ProbeTarget],
    outcomes: &[DhcpProbeOutcome],
    at: UtcTimestamp,
) -> Vec<DhcpProbeResult> {
    targets
        .iter()
        .filter_map(|t| {
            // The helper promises one outcome per VLAN. A duplicate or
            // contradictory completion is not evidence of a quiet network.
            // Retain all offers, even from an interrupted probe.
            let mut matches = outcomes.iter().filter(|o| o.vlan == t.vlan);
            let first = matches.next()?;
            let mut offers = first.offers.clone();
            let mut completed = first.completed && first.error.is_none();
            for other in matches {
                completed = false;
                offers.extend_from_slice(&other.offers);
            }
            Some(DhcpProbeResult {
                network: t.network.clone(),
                families: first.families.clone(),
                completed,
                offers,
                at,
            })
        })
        .collect()
}

/// Result of one probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpProbeResult {
    /// Network name.
    pub network: String,
    /// Families probed.
    pub families: BTreeSet<DhcpFamily>,
    /// The probe ran for its full listen window.
    pub completed: bool,
    /// Offers received.
    pub offers: Vec<DhcpOffer>,
    /// When the probe ended.
    pub at: UtcTimestamp,
}

/// The appliance's own DHCP identities (offers from these are not foreign).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OwnServers {
    /// Gateway addresses of the guest router.
    pub addresses: BTreeSet<IpAddr>,
    /// MACs of the guest router (and the fallback, which takes them).
    pub macs: BTreeSet<MacAddr>,
}

impl OwnServers {
    fn owns(&self, o: &DhcpOffer) -> bool {
        self.addresses.contains(&o.server) || o.server_mac.is_some_and(|m| self.macs.contains(&m))
    }
}

/// A network with a foreign DHCP server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RogueDhcp {
    /// Network name.
    pub network: String,
    /// Foreign offers.
    pub offers: Vec<DhcpOffer>,
}

impl RogueDhcp {
    /// The alarm raised for this network (critical: clients may take
    /// addresses, gateway and DNS from the other server).
    pub fn to_alarm(&self, at: UtcTimestamp) -> Alarm {
        let servers: BTreeSet<String> = self
            .offers
            .iter()
            .map(|o| match o.server_mac {
                Some(m) => format!("{} ({m})", o.server),
                None => o.server.to_string(),
            })
            .collect();
        let mut a = Alarm::raise(
            ROGUE_DHCP_ALARM,
            AlarmSeverity::Critical,
            Component::Controller,
            format!(
                "another DHCP server answers on {}: {}; vOPNsense did not enable its DHCP server there",
                self.network,
                servers.into_iter().collect::<Vec<_>>().join(", ")
            ),
            at,
        );
        a.remediation = Some(
            "Disable or disconnect the other DHCP server (for example the old router), then confirm its removal so the probe runs again.".into(),
        );
        a
    }
}

/// Decision of the gate.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DhcpGateDecision {
    /// Networks whose DHCP may be enabled.
    pub allowed: Vec<String>,
    /// Networks with a foreign server: DHCP stays off, alarm.
    pub blocked: Vec<RogueDhcp>,
    /// Networks without a completed probe of every family: DHCP stays off.
    pub unverified: Vec<String>,
}

impl DhcpGateDecision {
    /// True when every target may be enabled.
    pub fn all_allowed(&self) -> bool {
        self.blocked.is_empty() && self.unverified.is_empty()
    }

    /// Operator-facing reason why DHCP is not enabled (`None` when every
    /// target is allowed).
    pub fn refusal(&self) -> Option<String> {
        if self.all_allowed() {
            return None;
        }
        let mut parts: Vec<String> = self
            .blocked
            .iter()
            .map(|b| {
                let servers: BTreeSet<String> =
                    b.offers.iter().map(|o| o.server.to_string()).collect();
                format!(
                    "another DHCP server answers on {} ({})",
                    b.network,
                    servers.into_iter().collect::<Vec<_>>().join(", ")
                )
            })
            .collect();
        if !self.unverified.is_empty() {
            parts.push(format!(
                "the rogue DHCP probe did not complete on {}",
                self.unverified.join(", ")
            ));
        }
        // An incomplete probe alone says nothing about another server.
        let advice = if self.blocked.is_empty() {
            "Check the LAN network interface and its cable"
        } else {
            "Disable or disconnect the other DHCP server"
        };
        Some(format!(
            "DHCP is not enabled: {}. {advice} (or turn DHCP off for that network) and run the operation again; it probes again",
            parts.join("; ")
        ))
    }
}

/// Decides per target from the probe results of this run. A network is
/// allowed only by a completed probe of every family it enables without a
/// foreign offer; the operator's confirmation that a foreign server was
/// removed only triggers a new probe, it never allows a network by itself.
pub fn evaluate(
    targets: &[ProbeTarget],
    results: &[DhcpProbeResult],
    own: &OwnServers,
) -> DhcpGateDecision {
    let mut d = DhcpGateDecision::default();
    for t in targets {
        let mine: Vec<&DhcpProbeResult> =
            results.iter().filter(|r| r.network == t.network).collect();
        let foreign: BTreeSet<DhcpOffer> = mine
            .iter()
            .flat_map(|r| r.offers.iter())
            .filter(|o| !own.owns(o))
            .cloned()
            .collect();
        if !foreign.is_empty() {
            d.blocked.push(RogueDhcp {
                network: t.network.clone(),
                offers: foreign.into_iter().collect(),
            });
            continue;
        }
        let covered: BTreeSet<DhcpFamily> = mine
            .iter()
            .filter(|r| r.completed)
            .flat_map(|r| r.families.iter().copied())
            .collect();
        if t.families.is_subset(&covered) {
            d.allowed.push(t.network.clone());
        } else {
            d.unverified.push(t.network.clone());
        }
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::{NOW, dual_stack, guest_lan_mac};

    fn off(cfg: &mut DesiredConfig) {
        if let Some(n) = cfg.lan.untagged.as_mut() {
            if let Some(d) = n.dhcp4.as_mut() {
                d.enabled = false;
            }
            n.v6 = None;
        }
        for v in &mut cfg.vlans {
            if let Some(d) = v.net.dhcp4.as_mut() {
                d.enabled = false;
            }
            v.net.v6 = None;
        }
    }

    fn result(net: &str, completed: bool, offers: Vec<DhcpOffer>) -> DhcpProbeResult {
        DhcpProbeResult {
            network: net.into(),
            families: [DhcpFamily::V4, DhcpFamily::V6].into(),
            completed,
            offers,
            at: NOW,
        }
    }

    #[test]
    fn targets_are_networks_switching_dhcp_on() {
        let next = dual_stack();
        // before activation every DHCP-enabled network is a target
        let all = probe_targets(None, &next);
        assert!(!all.is_empty());
        let names: Vec<&str> = all.iter().map(|t| t.network.as_str()).collect();
        for n in protected_nets(&next) {
            let s = dhcp_services(n.net);
            assert_eq!(names.contains(&n.name), s.v4 || s.v6, "{}", n.name);
        }
        // unchanged configuration: nothing to probe
        assert!(probe_targets(Some(&next), &next).is_empty());
        // DHCP previously off everywhere: everything is probed again
        let mut before = next.clone();
        off(&mut before);
        assert_eq!(probe_targets(Some(&before), &next), all);
        // turning DHCP off never needs a probe
        assert!(probe_targets(Some(&next), &before).is_empty());
    }

    #[test]
    fn v6_service_depends_on_ra_mode() {
        let mut cfg = dual_stack();
        let n = cfg.lan.untagged.as_mut().expect("lan");
        let v6 = n.v6.as_mut().expect("v6");
        v6.ra = RaMode::Slaac;
        assert!(!dhcp_services(n).v6);
        n.v6.as_mut().expect("v6").ra = RaMode::Stateful;
        assert!(dhcp_services(n).v6);
        let v6 = n.v6.as_mut().expect("v6");
        v6.ra = RaMode::Assisted;
        v6.dhcp6_range = None;
        assert!(!dhcp_services(n).v6);
    }

    #[test]
    fn foreign_offers_block_and_alarm() {
        let next = dual_stack();
        let targets = probe_targets(None, &next);
        let lan = targets[0].network.clone();
        let own = OwnServers {
            addresses: ["192.168.1.1".parse().expect("ip")].into(),
            macs: [guest_lan_mac()].into(),
        };
        let mut results: Vec<DhcpProbeResult> = targets
            .iter()
            .map(|t| result(&t.network, true, Vec::new()))
            .collect();
        // our own guest answering (e.g. re-activation) is not foreign
        results[0].offers.push(DhcpOffer {
            family: DhcpFamily::V4,
            server: "10.9.9.9".parse().expect("ip"),
            server_mac: Some(guest_lan_mac()),
        });
        let d = evaluate(&targets, &results, &own);
        assert!(d.all_allowed(), "{d:?}");
        assert_eq!(d.allowed.len(), targets.len());
        // the old router still answers on the LAN
        results[0].offers.push(DhcpOffer {
            family: DhcpFamily::V4,
            server: "192.168.1.254".parse().expect("ip"),
            server_mac: Some("00:11:22:33:44:55".parse().expect("mac")),
        });
        results[0].offers.push(DhcpOffer {
            family: DhcpFamily::V6,
            server: "fe80::1234".parse().expect("ip"),
            server_mac: None,
        });
        let d = evaluate(&targets, &results, &own);
        assert!(!d.all_allowed());
        assert_eq!(d.blocked.len(), 1);
        assert_eq!(d.blocked[0].network, lan);
        assert_eq!(d.blocked[0].offers.len(), 2);
        assert!(!d.allowed.contains(&lan));
        let a = d.blocked[0].to_alarm(NOW);
        assert_eq!(a.code, ROGUE_DHCP_ALARM);
        assert_eq!(a.severity, AlarmSeverity::Critical);
        assert!(a.message.contains("192.168.1.254 (00:11:22:33:44:55)"));
        assert!(a.message.contains("fe80::1234"));
        assert!(a.remediation.is_some());
    }

    #[test]
    fn helper_outcomes_map_to_networks_by_vlan() {
        let next = dual_stack();
        let targets = probe_targets(None, &next);
        let specs = probe_specs(&targets);
        assert_eq!(specs.len(), targets.len());
        for (s, t) in specs.iter().zip(&targets) {
            assert_eq!(s.vlan, t.vlan);
            assert_eq!(s.families, t.families);
        }
        let foreign = DhcpOffer {
            family: DhcpFamily::V4,
            server: "192.168.1.254".parse().expect("ip"),
            server_mac: None,
        };
        // outcomes in another order, one target missing, one unrequested VLAN
        let mut outcomes: Vec<DhcpProbeOutcome> = specs
            .iter()
            .skip(1)
            .rev()
            .map(|s| DhcpProbeOutcome {
                vlan: s.vlan,
                families: s.families.clone(),
                completed: true,
                offers: Vec::new(),
                error: None,
            })
            .collect();
        outcomes.push(DhcpProbeOutcome {
            vlan: Some(4000),
            families: [DhcpFamily::V4].into(),
            completed: true,
            offers: vec![foreign.clone()],
            error: None,
        });
        let results = results_from(&targets, &outcomes, NOW);
        assert_eq!(results.len(), targets.len() - 1);
        assert!(results.iter().all(|r| r.network != targets[0].network));
        let d = evaluate(&targets, &results, &OwnServers::default());
        assert_eq!(d.unverified, vec![targets[0].network.clone()]);
        let msg = d.refusal().expect("refused");
        assert!(msg.contains("did not complete on"), "{msg}");
        // nobody answered: no advice about a server that may not exist
        assert!(msg.contains("Check the LAN network interface"), "{msg}");
        assert!(!msg.contains("other DHCP server"), "{msg}");
        // a foreign server on the first target
        outcomes.push(DhcpProbeOutcome {
            vlan: specs[0].vlan,
            families: specs[0].families.clone(),
            completed: true,
            offers: vec![foreign],
            error: None,
        });
        let results = results_from(&targets, &outcomes, NOW);
        let d = evaluate(&targets, &results, &OwnServers::default());
        assert_eq!(d.blocked.len(), 1);
        let msg = d.refusal().expect("refused");
        assert!(msg.contains("another DHCP server answers on"), "{msg}");
        assert!(msg.contains("192.168.1.254"), "{msg}");
        assert!(msg.contains("disconnect the other DHCP server"), "{msg}");
        assert!(!msg.contains("did not complete"), "{msg}");
        // everything allowed: no refusal
        let ok: Vec<DhcpProbeOutcome> = specs
            .iter()
            .map(|s| DhcpProbeOutcome {
                vlan: s.vlan,
                families: s.families.clone(),
                completed: true,
                offers: Vec::new(),
                error: None,
            })
            .collect();
        let d = evaluate(
            &targets,
            &results_from(&targets, &ok, NOW),
            &OwnServers::default(),
        );
        assert!(d.refusal().is_none());
        assert_eq!(PROBE_LISTEN_MS, 5_000);
    }

    #[test]
    fn contradictory_or_duplicate_replies_never_hide_an_offer_or_allow_dhcp() {
        let targets = &probe_targets(None, &dual_stack())[..1];
        let target = &targets[0];
        let mut outcome = DhcpProbeOutcome {
            vlan: target.vlan,
            families: target.families.clone(),
            completed: true,
            offers: vec![],
            error: Some("connection reset".into()),
        };
        let decide = |outcomes: &[DhcpProbeOutcome]| {
            evaluate(
                targets,
                &results_from(targets, outcomes, NOW),
                &OwnServers::default(),
            )
        };
        assert_eq!(
            decide(&[outcome.clone()]).unverified,
            vec![target.network.clone()]
        );
        outcome.error = None;
        let quiet = outcome.clone();
        assert_eq!(
            decide(&[quiet.clone(), outcome.clone()]).unverified,
            vec![target.network.clone()]
        );
        outcome.offers.push(DhcpOffer {
            family: DhcpFamily::V4,
            server: "192.0.2.10".parse().expect("ip"),
            server_mac: None,
        });
        for replies in [[quiet.clone(), outcome.clone()], [outcome, quiet]] {
            let d = decide(&replies);
            assert_eq!(d.blocked.len(), 1);
            assert!(d.allowed.is_empty());
        }
    }

    #[test]
    fn missing_or_incomplete_probes_fail_closed() {
        let next = dual_stack();
        let targets = probe_targets(None, &next);
        let own = OwnServers::default();
        // no results at all
        let d = evaluate(&targets, &[], &own);
        assert_eq!(d.unverified.len(), targets.len());
        assert!(d.allowed.is_empty());
        // an interrupted probe
        let results = vec![result(&targets[0].network, false, Vec::new())];
        let d = evaluate(&targets[..1], &results, &own);
        assert_eq!(d.unverified, vec![targets[0].network.clone()]);
        // a probe of only one of the needed families
        let mut only_v4 = result(&targets[0].network, true, Vec::new());
        only_v4.families = [DhcpFamily::V4].into();
        let mut t = targets[0].clone();
        t.families = [DhcpFamily::V4, DhcpFamily::V6].into();
        let d = evaluate(std::slice::from_ref(&t), &[only_v4.clone()], &own);
        assert_eq!(d.unverified.len(), 1);
        t.families = [DhcpFamily::V4].into();
        let d = evaluate(&[t], &[only_v4], &own);
        assert!(d.all_allowed());
    }
}
