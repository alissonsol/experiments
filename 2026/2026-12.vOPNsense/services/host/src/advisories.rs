//! Requirements: PRE-001, PRE-002, QUAL-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4285c61e-e162-46d1-8877-128ed6b1e74e
//!
//! Host advisories: non-blocking findings about the host
//! ([`vop_contracts::api::HostAdvisory`], level note or warning). They are
//! shown next to the prerequisites (`GET /host/prerequisites`, the setup
//! wizard, the activation "check prerequisites" step) and by
//! `vopnsensectl host check`, and never block activation: blocking
//! findings stay prerequisite conditions.
//!
//! [`crate::discovery::HostDiscovery::host_check`] gathers the cheap facts
//! ([`AdvisoryFacts`]: NIC list without ethtool, unit states; file and
//! `/proc` reads; `virsh`, `networkctl`, `nmcli` and `busctl` only while
//! the service they talk to runs) and [`evaluate`] turns them into
//! advisories. Each detector is a pure function over the facts that
//! appends to the list:
//!
//! * [`crate::firewall`]: `firewall.*` (ufw, firewalld, nftables);
//! * [`crate::forwarding`]: `forwarding.*` (libvirt NAT networks, IP
//!   forwarding, br_netfilter);
//! * [`crate::netmgmt`]: `network.*` (links managed twice, initrd
//!   networkd, NetworkManager overrides);
//! * [`crate::access`]: `access.*` (the host administration path);
//! * [`crate::platform`]: `power.*`, `memory.*`, `boot.*`, `desktop.*`,
//!   `nic.wifi_up`.
//!
//! The per-NIC ethtool advisories (`nic.vlan_filter_fixed`, `nic.fw_lldp`)
//! and `storage.runtime_root_shared` need the full inventory and come from
//! [`crate::inventory::HostInventory::advisories`] instead.
//!
//! Facts a detector could not read become notes, never advisories.
//! Remedies are operator text only, never privileged operations.

use std::collections::BTreeMap;

use serde::Serialize;
use vop_contracts::api::{HostAdvisory, HostAdvisoryLevel};

use crate::access::{self, HostAccessFacts};
use crate::firewall::{self, HostFirewall};
use crate::forwarding::{self, HostForwarding};
use crate::memory::MemInfo;
use crate::netmgmt::{self, NetworkManagement};
use crate::nics::HostNic;
use crate::os::HostGate;
use crate::platform::{self, PlatformInfo};
use crate::services::UnitState;

/// The facts the advisory detectors look at. Gathered by
/// [`crate::discovery::HostDiscovery::host_check`]; a list is empty and an
/// option `None` when it was not gathered or could not be read (a note
/// says why). The notes of each fact group travel with it and are returned
/// by [`evaluate`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AdvisoryFacts {
    /// Network interfaces (sysfs, addresses, default routes; no ethtool).
    pub nics: Vec<HostNic>,
    /// systemd units of [`crate::services::QUERIED_UNITS`].
    pub units: Vec<UnitState>,
    /// Host firewalls (ufw, firewalld, nftables).
    pub firewall: Option<HostFirewall>,
    /// IP forwarding, br_netfilter and libvirt networks.
    pub forwarding: Option<HostForwarding>,
    /// Which network service manages each link.
    pub network: Option<NetworkManagement>,
    /// Administration sessions, ports and out-of-band evidence.
    pub access: Option<HostAccessFacts>,
    /// Power, memory pressure, boot and listeners.
    pub platform: Option<PlatformInfo>,
    /// `/proc/meminfo` (swap).
    pub memory: Option<MemInfo>,
}

/// Result of the advisory evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct HostChecks {
    /// Findings, warnings first.
    pub advisories: Vec<HostAdvisory>,
    /// Facts that could not be read (the corresponding checks were
    /// skipped).
    pub notes: Vec<String>,
}

impl HostChecks {
    /// Warnings only.
    pub fn warnings(&self) -> impl Iterator<Item = &HostAdvisory> {
        self.advisories
            .iter()
            .filter(|a| a.level == HostAdvisoryLevel::Warning)
    }
}

/// `vopnsensectl host check` without a controller: the OS gate (its fields
/// at the top level, as before) plus the advisories and notes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocalHostCheck {
    /// OS gate (DEV-001).
    #[serde(flatten)]
    pub gate: HostGate,
    /// Non-blocking findings.
    pub advisories: Vec<HostAdvisory>,
    /// Facts that could not be read.
    pub notes: Vec<String>,
}

/// Builds one advisory.
pub fn advisory(
    id: &str,
    level: HostAdvisoryLevel,
    req: &str,
    subject: Option<&str>,
    message: impl Into<String>,
    remedy: Option<String>,
) -> HostAdvisory {
    HostAdvisory {
        id: id.to_owned(),
        level,
        req: req.to_owned(),
        subject: subject.map(str::to_owned),
        message: message.into(),
        remedy,
        ack_required: false,
    }
}

/// One line for logs, operation progress and the CLI:
/// `[subject: ]message[; remedy]`.
pub fn text(a: &HostAdvisory) -> String {
    let mut s = match &a.subject {
        Some(subject) => format!("{subject}: {}", a.message),
        None => a.message.clone(),
    };
    if let Some(r) = &a.remedy {
        s.push_str("; ");
        s.push_str(r);
    }
    s
}

/// Orders advisories for display: warnings first, then by id and subject.
pub fn sort_advisories(list: &mut [HostAdvisory]) {
    let rank = |l: HostAdvisoryLevel| match l {
        HostAdvisoryLevel::Warning => 0,
        HostAdvisoryLevel::Note => 1,
    };
    list.sort_by(|a, b| {
        rank(a.level)
            .cmp(&rank(b.level))
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.subject.cmp(&b.subject))
    });
}

/// Evaluates every detector over `facts`. `roles` maps NIC stable IDs to
/// the role assigned in the applied (or validated) configuration; it is
/// empty before a configuration exists. Returns the advisories (sorted)
/// and the notes of the detectors.
pub fn evaluate(
    facts: &AdvisoryFacts,
    roles: &BTreeMap<String, String>,
) -> (Vec<HostAdvisory>, Vec<String>) {
    let mut advisories: Vec<HostAdvisory> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    if let Some(fw) = &facts.firewall {
        firewall::advisories(fw, &mut advisories);
        notes.extend(fw.notes.iter().cloned());
    }
    if let Some(f) = &facts.forwarding {
        forwarding::advisories(f, &facts.nics, &mut advisories);
        notes.extend(f.notes.iter().cloned());
    }
    if let Some(m) = &facts.network {
        netmgmt::advisories(m, &facts.nics, &mut advisories);
        notes.extend(m.notes.iter().cloned());
    }
    if let Some(a) = &facts.access {
        access::advisories(a, &facts.nics, roles, &mut advisories);
        notes.extend(a.notes.iter().cloned());
    }
    // The platform detector also covers the unit-, memory- and NIC-only
    // findings (oomd, desktop services, swap, Wi-Fi), so it runs without
    // platform facts too.
    let no_platform = PlatformInfo::default();
    platform::advisories(
        facts.platform.as_ref().unwrap_or(&no_platform),
        facts.memory.as_ref(),
        &facts.units,
        &facts.nics,
        &mut advisories,
    );
    sort_advisories(&mut advisories);
    (advisories, notes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::os::{CheckStatus, GateCheck, GateCheckId};

    #[test]
    fn empty_facts_give_nothing() {
        let (a, n) = evaluate(&AdvisoryFacts::default(), &BTreeMap::new());
        assert!(a.is_empty() && n.is_empty());
    }

    #[test]
    fn sorted_warnings_first() {
        use HostAdvisoryLevel::*;
        let mut l = vec![
            advisory("b", Note, "PRE-001", None, "n", None),
            advisory("z", Warning, "PRE-001", Some("enp2s0"), "w2", None),
            advisory("z", Warning, "PRE-001", Some("enp1s0"), "w1", None),
            advisory("a", Note, "PRE-001", None, "n", Some("do x".into())),
        ];
        sort_advisories(&mut l);
        let order: Vec<_> = l.iter().map(|a| a.message.as_str()).collect();
        assert_eq!(order, vec!["w1", "w2", "n", "n"]);
        assert_eq!(l[2].id, "a");
        assert_eq!(text(&l[0]), "enp1s0: w1");
        assert_eq!(text(&l[2]), "n; do x");
        let c = HostChecks {
            advisories: l,
            notes: vec![],
        };
        assert_eq!(c.warnings().count(), 2);
    }

    #[test]
    fn local_check_keeps_gate_fields_at_top_level() {
        let c = LocalHostCheck {
            gate: HostGate {
                passed: true,
                checks: vec![GateCheck {
                    id: GateCheckId::OsVersion,
                    status: CheckStatus::Pass,
                    detail: "Ubuntu 26.04".into(),
                    remedy: String::new(),
                }],
            },
            advisories: vec![advisory(
                "service.networkd",
                HostAdvisoryLevel::Note,
                "PRE-002",
                None,
                "m",
                None,
            )],
            notes: vec!["x".into()],
        };
        let v = serde_json::to_value(&c).expect("json");
        assert_eq!(v["passed"], true);
        assert_eq!(v["checks"][0]["detail"], "Ubuntu 26.04");
        assert_eq!(v["advisories"][0]["level"], "note");
        assert_eq!(v["notes"][0], "x");
        assert!(v.get("gate").is_none());
    }
}
