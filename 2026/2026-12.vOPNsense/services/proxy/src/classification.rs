//! Requirements: PRX-003, PRX-006, PRX-007, PRX-008, NET-004, NET-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42f51264-ce3e-4cd1-875b-94ae517298ff
//!
//! Client classification and identity binding (design 15.3). The
//! [`Classifier`] keeps a rolling window of address observations (DHCPv4
//! leases, DHCPv6 leases mapped to the bound MAC through the DUID, NDP
//! entries) and computes the content of `vop_enrolled4/6` with
//! `vop_domain::enrollment::compute_table_membership`:
//!
//! * two MACs on one address within 10 min ⇒ conflict, removed, alarm;
//! * a bound MAC on another VLAN ⇒ not enrolled there, alarm;
//! * no lease/NDP evidence for 15 min ⇒ removed;
//! * unknown ⇒ never in the table (direct-routed).
//!
//! The output is the desired pf table contents as [`AliasUpdate`]s, the
//! membership with exclusion reasons, and alarms. Pure logic: the caller
//! supplies `now` and the guest snapshots.
//!
//! [`ether`] builds the link-layer classification (pf `ether` tags of the
//! enrolled MACs and the fail-closed rules for their unlearned addresses).

pub mod ether;

use crate::interception::{ENROLLED4, ENROLLED6};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use vop_contracts::guest::{AliasUpdate, Leases, NdpObservation};
use vop_domain::UtcTimestamp;
use vop_domain::alarm::{Alarm, AlarmSeverity};
use vop_domain::config::{DesiredConfig, EnrollmentCfg};
use vop_domain::enrollment::{
    AddressObservation, AddressSource, BoundClient, Client, ClientBinding, ClientStatus,
    DirectReason, MembershipExclusion, TableMembership, compute_table_membership,
};
use vop_domain::ids::ClientId;
use vop_domain::network::MacAddr;
use vop_domain::security::Component;

/// Binding-strength disclosure shown in both GUIs (design 15.3, PRX-003).
pub const STRENGTH_DISCLOSURE: &str = "binding = reserved address + MAC on a specific VLAN; MAC can be spoofed on the same segment; use a managed network VLAN with switch-port admission for stronger control";
/// Additional disclosure for managed-network mode.
pub const MANAGED_NETWORK_DISCLOSURE: &str = "managed network: admission is attested by the operator (switch port or VLAN assignment); members still need a probe-verified enrollment record, and non-enrolled devices on this network stay direct-routed";

/// The disclosure text for a network.
pub fn strength_disclosure(managed_network: bool) -> String {
    if managed_network {
        format!("{STRENGTH_DISCLOSURE}. {MANAGED_NETWORK_DISCLOSURE}.")
    } else {
        format!("{STRENGTH_DISCLOSURE}.")
    }
}

/// Networks in managed-network mode: the explicit enrollment list plus
/// every protected network flagged `managed_network`.
pub fn managed_networks(cfg: &DesiredConfig) -> Vec<String> {
    let mut out: BTreeSet<String> = cfg.enrollment.managed_networks.iter().cloned().collect();
    out.extend(
        cfg.protected_networks()
            .into_iter()
            .filter(|n| n.managed_network)
            .map(|n| n.name.clone()),
    );
    out.into_iter().collect()
}

/// An alarm condition found by classification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClassificationAlarm {
    /// An address was seen with two or more MACs within the window.
    AddressConflict {
        /// Address.
        address: IpAddr,
        /// MACs seen.
        macs: Vec<MacAddr>,
        /// Client bound to one of these MACs, if any.
        client: Option<ClientId>,
    },
    /// A bound MAC appeared on another network than its binding.
    WrongNetwork {
        /// Client.
        client: ClientId,
        /// MAC.
        mac: MacAddr,
        /// Where it was seen.
        seen_on: String,
        /// Where it is bound.
        bound_to: String,
    },
}

impl ClassificationAlarm {
    /// Stable alarm code.
    pub fn code(&self) -> &'static str {
        match self {
            ClassificationAlarm::AddressConflict { .. } => "enrollment-address-conflict",
            ClassificationAlarm::WrongNetwork { .. } => "enrollment-wrong-network",
        }
    }

    /// Converts to a domain alarm.
    pub fn to_alarm(&self, at: UtcTimestamp) -> Alarm {
        let (sev, msg, fix) = match self {
            ClassificationAlarm::AddressConflict { address, macs, .. } => (
                AlarmSeverity::Warning,
                format!(
                    "address {address} was used by {} different MACs within 10 minutes; it was removed from interception",
                    macs.len()
                ),
                "Check for MAC spoofing or a duplicate address; consider a managed network VLAN with switch-port admission.",
            ),
            ClassificationAlarm::WrongNetwork {
                mac,
                seen_on,
                bound_to,
                ..
            } => (
                AlarmSeverity::Info,
                format!(
                    "enrolled MAC {mac} appeared on {seen_on} but is bound to {bound_to}; it is direct-routed there"
                ),
                "Re-authorize the client on the new network if the move is intended.",
            ),
        };
        let mut a = Alarm::raise(self.code(), sev, Component::Enrollment, msg, at);
        a.remediation = Some(fix.to_owned());
        a
    }
}

/// Result of a classification run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Classification {
    /// Membership with exclusion reasons.
    pub membership: TableMembership,
    /// Desired `vop_enrolled4` content.
    pub enrolled4: AliasUpdate,
    /// Desired `vop_enrolled6` content.
    pub enrolled6: AliasUpdate,
    /// Alarm conditions.
    pub alarms: Vec<ClassificationAlarm>,
}

/// Rolling observation store and table computation.
#[derive(Debug, Clone, Default)]
pub struct Classifier {
    observations: Vec<AddressObservation>,
}

impl Classifier {
    /// Empty classifier.
    pub fn new() -> Classifier {
        Classifier::default()
    }

    /// Observations currently retained.
    pub fn observations(&self) -> &[AddressObservation] {
        &self.observations
    }

    /// Adds one observation.
    pub fn observe(&mut self, o: AddressObservation) {
        if !self.observations.contains(&o) {
            self.observations.push(o);
        }
    }

    /// Adds the active DHCPv4 leases and the DHCPv6 leases whose DUID is
    /// bound to a client (mapped to the bound MAC). Observation time is the
    /// snapshot's collection time.
    pub fn ingest_leases(&mut self, leases: &Leases, bindings: &[ClientBinding]) {
        let at = leases.collected_at;
        for l in leases.active4(at) {
            self.observe(AddressObservation {
                address: IpAddr::V4(l.ip),
                mac: l.mac,
                network_id: l.network.clone(),
                source: AddressSource::Dhcp4,
                seen_at: at,
            });
        }
        let by_duid: BTreeMap<String, &ClientBinding> = bindings
            .iter()
            .filter_map(|b| b.duid.as_ref().map(|d| (normalize_duid(d), b)))
            .collect();
        for l in leases.dhcp6.iter().filter(|l| l.expires_at > at) {
            if let Some(b) = by_duid.get(&normalize_duid(&l.duid)) {
                self.observe(AddressObservation {
                    address: IpAddr::V6(l.ip),
                    mac: b.mac,
                    network_id: l.network.clone(),
                    source: AddressSource::Dhcp6,
                    seen_at: at,
                });
            }
        }
    }

    /// Adds NDP entries (SLAAC addresses; the shared
    /// [`NdpObservation`] payload of the guest `ndp` stream). Link-local addresses are ignored:
    /// they are never routed through the proxy.
    pub fn ingest_ndp(&mut self, entries: &[NdpObservation]) {
        for e in entries {
            if (e.address.segments()[0] & 0xffc0) == 0xfe80
                || e.address.is_multicast()
                || e.address.is_unspecified()
            {
                continue;
            }
            self.observe(AddressObservation {
                address: IpAddr::V6(e.address),
                mac: e.mac,
                network_id: e.network.clone(),
                source: AddressSource::Ndp,
                seen_at: e.seen_at,
            });
        }
    }

    /// Drops observations older than both windows.
    pub fn prune(&mut self, now: UtcTimestamp, cfg: &EnrollmentCfg) {
        let keep_ms = i64::from(cfg.conflict_window_secs.max(cfg.stale_after_secs)) * 1000;
        self.observations
            .retain(|o| now.millis_since(o.seen_at) <= keep_ms);
    }

    /// Computes the tables, conflicts and alarms at `now`.
    pub fn classify(
        &mut self,
        clients: &[(Client, ClientBinding)],
        managed_networks: &[String],
        cfg: &EnrollmentCfg,
        now: UtcTimestamp,
    ) -> Classification {
        self.prune(now, cfg);
        let bound: Vec<BoundClient<'_>> = clients
            .iter()
            .map(|(c, b)| BoundClient {
                client: c,
                binding: b,
            })
            .collect();
        let membership =
            compute_table_membership(&bound, &self.observations, managed_networks, now, cfg);

        let mut alarms = Vec::new();
        let window = i64::from(cfg.conflict_window_secs) * 1000;
        for addr in &membership.conflicts {
            let macs: BTreeSet<MacAddr> = self
                .observations
                .iter()
                .filter(|o| {
                    o.address == *addr && (0..=window).contains(&now.millis_since(o.seen_at))
                })
                .map(|o| o.mac)
                .collect();
            let client = clients
                .iter()
                .find(|(_, b)| macs.contains(&b.mac))
                .map(|(c, _)| c.id);
            alarms.push(ClassificationAlarm::AddressConflict {
                address: *addr,
                macs: macs.into_iter().collect(),
                client,
            });
        }
        let mut wrong: BTreeSet<(ClientId, String)> = BTreeSet::new();
        for (addr, why) in &membership.excluded {
            if *why != MembershipExclusion::WrongNetwork {
                continue;
            }
            for o in self.observations.iter().filter(|o| o.address == *addr) {
                for (c, b) in clients.iter().filter(|(c, b)| {
                    b.mac == o.mac && b.network_id != o.network_id && c.is_table_eligible()
                }) {
                    if wrong.insert((c.id, o.network_id.clone())) {
                        alarms.push(ClassificationAlarm::WrongNetwork {
                            client: c.id,
                            mac: b.mac,
                            seen_on: o.network_id.clone(),
                            bound_to: b.network_id.clone(),
                        });
                    }
                }
            }
        }
        let enrolled4 = AliasUpdate {
            name: ENROLLED4.into(),
            entries: membership
                .v4
                .iter()
                .map(|a| IpNet::from(IpAddr::V4(*a)))
                .collect(),
            persist: true,
            kill_removed_states: true,
        };
        let enrolled6 = AliasUpdate {
            name: ENROLLED6.into(),
            entries: membership
                .v6
                .iter()
                .map(|a| IpNet::from(IpAddr::V6(*a)))
                .collect(),
            persist: true,
            kill_removed_states: true,
        };
        Classification {
            membership,
            enrolled4,
            enrolled6,
            alarms,
        }
    }
}

/// Addresses that are in the new `vop_enrolled4/6` content but were not in
/// the previously pushed content (`previous` = the pushed IPv4 and IPv6
/// entries; `None` before the first push of this controller run, when the
/// guest tables already hold the earlier membership and nothing is
/// reported).
///
/// An enrolled client that starts using a new address (an RFC 8981
/// temporary IPv6 address, a new SLAAC address after a prefix change)
/// opens its first connections before the address is learned; they match
/// no interception rule and are routed directly. Killing the pf states of
/// these sources once the address joins the table forces the client to
/// reconnect, and the new connections are intercepted, so the downgrade is
/// limited to the convergence window instead of lasting as long as the
/// state (PRX-003, PRX-007).
pub fn newly_enrolled(
    previous: Option<&(Vec<IpNet>, Vec<IpNet>)>,
    enrolled4: &AliasUpdate,
    enrolled6: &AliasUpdate,
) -> Vec<IpAddr> {
    let Some((prev4, prev6)) = previous else {
        return Vec::new();
    };
    let before: BTreeSet<&IpNet> = prev4.iter().chain(prev6.iter()).collect();
    let added: BTreeSet<IpAddr> = enrolled4
        .entries
        .iter()
        .chain(enrolled6.entries.iter())
        .filter(|n| !before.contains(n))
        .map(IpNet::addr)
        .collect();
    added.into_iter().collect()
}

fn normalize_duid(d: &str) -> String {
    d.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_lowercase()
}

/// Why a client (or unknown address) is direct-routed (PRX-008); `None`
/// when the client is intercepted.
pub fn direct_reason(client: Option<&Client>) -> Option<DirectReason> {
    let Some(c) = client else {
        return Some(DirectReason::Unknown);
    };
    if c.is_table_eligible() {
        return None;
    }
    Some(match c.status {
        ClientStatus::Pending | ClientStatus::AuthorizedUnverified | ClientStatus::Active => {
            DirectReason::Pending
        }
        ClientStatus::Direct | ClientStatus::Disabled => {
            c.reason.clone().unwrap_or(DirectReason::Configured {
                note: if c.status == ClientStatus::Disabled {
                    "disabled".into()
                } else {
                    "direct".into()
                },
            })
        }
    })
}

/// Operator-facing label of a direct-routing reason.
pub fn direct_reason_label(r: &DirectReason) -> String {
    match r {
        DirectReason::Unknown => "unknown".into(),
        DirectReason::Pending => "pending".into(),
        DirectReason::OptedOut => "opted out".into(),
        DirectReason::Incompatible => "incompatible".into(),
        DirectReason::ApprovedFlowExclusion => crate::exclusions::APPROVED_FLOW_EXCLUSION.into(),
        DirectReason::Configured { note } => format!("configured: {note}"),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use vop_contracts::guest::{Lease4, Lease6};
    use vop_domain::enrollment::{ClientKind, ProbeResult};

    pub const MIN: i64 = 60_000;
    pub const M1: &str = "02:00:00:00:00:01";
    pub const M2: &str = "02:00:00:00:00:02";

    pub fn client(status: ClientStatus, probe: Option<ProbeResult>) -> Client {
        Client {
            id: ClientId::new(),
            display_name: "laptop".into(),
            kind: ClientKind::Device,
            status,
            reason: None,
            policy_id: None,
            ca_generation: Some(1),
            ca_fp_sha256: None,
            last_probe_at: None,
            last_probe_result: probe,
            trust_failed: false,
            created_at: UtcTimestamp(0),
            updated_at: UtcTimestamp(0),
        }
    }

    pub fn binding(c: &Client, mac: &str, ip: &str, net: &str) -> ClientBinding {
        ClientBinding {
            client_id: c.id,
            mac: mac.parse().expect("mac"),
            dhcp4_reservation: Some(ip.parse().expect("ip")),
            duid: Some("00:01:00:01:aa:bb".into()),
            ipv6_static: None,
            vlan_id: None,
            network_id: net.into(),
            verified_at: None,
            conflict: false,
        }
    }

    fn lease4(net: &str, mac: &str, ip: &str, exp: i64) -> Lease4 {
        Lease4 {
            network: net.into(),
            mac: mac.parse().expect("m"),
            ip: ip.parse().expect("i"),
            hostname: None,
            client_id: None,
            expires_at: UtcTimestamp(exp),
        }
    }

    #[test]
    fn leases_ndp_and_tables() {
        let now = 30 * MIN;
        let active = client(ClientStatus::Active, Some(ProbeResult::Verified));
        let b = binding(&active, M1, "192.168.1.10", "LAN");
        let pending = client(ClientStatus::Pending, None);
        let mut bp = binding(&pending, M2, "192.168.1.20", "LAN");
        bp.duid = None;
        let clients = vec![(active.clone(), b.clone()), (pending.clone(), bp.clone())];
        let leases = Leases {
            collected_at: UtcTimestamp(now),
            dhcp4: vec![
                lease4("LAN", M1, "192.168.1.10", now + MIN),
                lease4("LAN", M2, "192.168.1.20", now + MIN),
                lease4("LAN", M1, "192.168.1.11", now - MIN), // expired
            ],
            dhcp6: vec![
                Lease6 {
                    network: "LAN".into(),
                    duid: "000100 01AABB".into(),
                    iaid: 1,
                    ip: "fd00::10".parse().expect("a"),
                    expires_at: UtcTimestamp(now + MIN),
                },
                Lease6 {
                    network: "LAN".into(),
                    duid: "ffff".into(),
                    iaid: 1,
                    ip: "fd00::99".parse().expect("a"),
                    expires_at: UtcTimestamp(now + MIN),
                },
            ],
            ..Leases::default()
        };
        let mut cl = Classifier::new();
        cl.ingest_leases(&leases, &[b.clone(), bp.clone()]);
        cl.ingest_ndp(&[
            NdpObservation {
                network: "LAN".into(),
                address: "fd00::abcd".parse().expect("a"),
                mac: M1.parse().expect("m"),
                seen_at: UtcTimestamp(now),
            },
            NdpObservation {
                network: "LAN".into(),
                address: "fe80::1".parse().expect("a"),
                mac: M1.parse().expect("m"),
                seen_at: UtcTimestamp(now),
            },
        ]);
        assert_eq!(cl.observations().len(), 4);
        let r = cl.classify(&clients, &[], &EnrollmentCfg::default(), UtcTimestamp(now));
        assert_eq!(r.enrolled4.name, "vop_enrolled4");
        assert_eq!(
            r.enrolled4.entries,
            vec!["192.168.1.10/32".parse::<IpNet>().expect("n")]
        );
        let six: Vec<String> = r
            .enrolled6
            .entries
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(six, vec!["fd00::10/128", "fd00::abcd/128"]);
        assert!(r.enrolled4.kill_removed_states && r.enrolled4.persist);
        assert!(
            !r.membership.contains(&"192.168.1.20".parse().expect("a")),
            "pending stays direct"
        );
        assert!(r.alarms.is_empty());

        // 16 minutes later without new evidence everything is stale and pruned.
        let r = cl.classify(
            &clients,
            &[],
            &EnrollmentCfg::default(),
            UtcTimestamp(now + 16 * MIN),
        );
        assert!(r.enrolled4.entries.is_empty() && r.enrolled6.entries.is_empty());
        assert!(cl.observations().is_empty());
    }

    #[test]
    fn conflicts_and_wrong_network_raise_alarms() {
        let now = 30 * MIN;
        let active = client(ClientStatus::Active, Some(ProbeResult::Verified));
        let b = binding(&active, M1, "192.168.1.10", "LAN");
        let clients = vec![(active.clone(), b.clone())];
        let mut cl = Classifier::new();
        let o = |a: &str, m: &str, n: &str, t: i64| AddressObservation {
            address: a.parse().expect("a"),
            mac: m.parse().expect("m"),
            network_id: n.into(),
            source: AddressSource::Dhcp4,
            seen_at: UtcTimestamp(t),
        };
        cl.observe(o("192.168.1.10", M1, "LAN", now - MIN));
        cl.observe(o("192.168.1.10", M1, "LAN", now - MIN)); // duplicate ignored
        cl.observe(o("192.168.1.10", M2, "LAN", now - 3 * MIN));
        cl.observe(o("192.168.20.10", M1, "IoT", now - MIN));
        assert_eq!(cl.observations().len(), 3);
        let r = cl.classify(&clients, &[], &EnrollmentCfg::default(), UtcTimestamp(now));
        assert!(r.enrolled4.entries.is_empty());
        assert_eq!(r.alarms.len(), 2);
        let conflict = r
            .alarms
            .iter()
            .find(|a| a.code() == "enrollment-address-conflict")
            .expect("c");
        match conflict {
            ClassificationAlarm::AddressConflict { macs, client, .. } => {
                assert_eq!(macs.len(), 2);
                assert_eq!(*client, Some(active.id));
            }
            ClassificationAlarm::WrongNetwork { .. } => unreachable!(),
        }
        let a = conflict.to_alarm(UtcTimestamp(now));
        assert_eq!(a.severity, AlarmSeverity::Warning);
        assert!(a.remediation.is_some());
        let w = r
            .alarms
            .iter()
            .find(|a| a.code() == "enrollment-wrong-network")
            .expect("w");
        assert!(w.to_alarm(UtcTimestamp(now)).message.contains("IoT"));
    }

    #[test]
    fn managed_network_mode() {
        let now = 30 * MIN;
        let active = client(ClientStatus::Active, Some(ProbeResult::Verified));
        let mut b = binding(&active, M1, "192.168.1.10", "LAN");
        b.dhcp4_reservation = None;
        let clients = vec![(active, b)];
        let mut cl = Classifier::new();
        cl.observe(AddressObservation {
            address: "192.168.1.77".parse().expect("a"),
            mac: M1.parse().expect("m"),
            network_id: "LAN".into(),
            source: AddressSource::Dhcp4,
            seen_at: UtcTimestamp(now),
        });
        let r = cl.classify(&clients, &[], &EnrollmentCfg::default(), UtcTimestamp(now));
        assert!(r.enrolled4.entries.is_empty());
        let r = cl.classify(
            &clients,
            &["LAN".into()],
            &EnrollmentCfg::default(),
            UtcTimestamp(now),
        );
        assert_eq!(r.enrolled4.entries.len(), 1);

        let mut cfg = DesiredConfig::default();
        cfg.enrollment.managed_networks = vec!["X".into()];
        if let Some(l) = cfg.lan.untagged.as_mut() {
            l.managed_network = true;
        }
        assert_eq!(
            managed_networks(&cfg),
            vec!["LAN".to_owned(), "X".to_owned()]
        );
    }

    #[test]
    fn reasons_and_disclosure() {
        assert_eq!(direct_reason(None), Some(DirectReason::Unknown));
        let a = client(ClientStatus::Active, Some(ProbeResult::Verified));
        assert_eq!(direct_reason(Some(&a)), None);
        let mut tf = a.clone();
        tf.trust_failed = true;
        assert_eq!(
            direct_reason(Some(&tf)),
            None,
            "trust failure is never a silent downgrade"
        );
        assert_eq!(
            direct_reason(Some(&client(ClientStatus::Pending, None))),
            Some(DirectReason::Pending)
        );
        assert_eq!(
            direct_reason(Some(&client(ClientStatus::AuthorizedUnverified, None))),
            Some(DirectReason::Pending)
        );
        assert_eq!(
            direct_reason(Some(&client(ClientStatus::Active, None))),
            Some(DirectReason::Pending)
        );
        let mut d = client(ClientStatus::Direct, None);
        d.reason = Some(DirectReason::OptedOut);
        assert_eq!(direct_reason(Some(&d)), Some(DirectReason::OptedOut));
        let dis = client(ClientStatus::Disabled, None);
        assert_eq!(
            direct_reason(Some(&dis)),
            Some(DirectReason::Configured {
                note: "disabled".into()
            })
        );
        assert_eq!(
            direct_reason(Some(&client(ClientStatus::Direct, None))),
            Some(DirectReason::Configured {
                note: "direct".into()
            })
        );
        for (r, l) in [
            (DirectReason::Unknown, "unknown"),
            (DirectReason::Pending, "pending"),
            (DirectReason::OptedOut, "opted out"),
            (DirectReason::Incompatible, "incompatible"),
            (
                DirectReason::ApprovedFlowExclusion,
                "approved flow exclusion",
            ),
            (
                DirectReason::Configured {
                    note: "guest".into(),
                },
                "configured: guest",
            ),
        ] {
            assert_eq!(direct_reason_label(&r), l);
        }
        assert!(strength_disclosure(false).contains("MAC can be spoofed"));
        assert!(strength_disclosure(true).contains("managed network"));
    }

    fn ndp(addr: &str, mac: &str, at: i64) -> NdpObservation {
        NdpObservation {
            network: "LAN".into(),
            address: addr.parse().expect("a"),
            mac: mac.parse().expect("m"),
            seen_at: UtcTimestamp(at),
        }
    }

    fn pushed(c: &Classification) -> (Vec<IpNet>, Vec<IpNet>) {
        (c.enrolled4.entries.clone(), c.enrolled6.entries.clone())
    }

    #[test]
    fn new_temporary_address_is_enrolled_and_its_direct_states_killed() {
        let now = 30 * MIN;
        let active = client(ClientStatus::Active, Some(ProbeResult::Verified));
        let b = binding(&active, M1, "192.168.1.10", "LAN");
        let clients = vec![(active, b)];
        let cfg = EnrollmentCfg::default();
        let mut cl = Classifier::new();
        cl.ingest_ndp(&[ndp("fd00::abcd", M1, now)]);
        let first = cl.classify(&clients, &[], &cfg, UtcTimestamp(now));
        // the first push of a controller run reports nothing
        assert!(newly_enrolled(None, &first.enrolled4, &first.enrolled6).is_empty());
        let prev = pushed(&first);
        // unchanged membership: nothing to kill
        let same = cl.classify(&clients, &[], &cfg, UtcTimestamp(now + MIN));
        assert!(newly_enrolled(Some(&prev), &same.enrolled4, &same.enrolled6).is_empty());
        // the client starts using an RFC 8981 temporary address; another
        // (unenrolled) MAC appears too
        cl.ingest_ndp(&[
            ndp("fd00::7e3a:1:2:3", M1, now + 2 * MIN),
            ndp("fd00::99", M2, now + 2 * MIN),
        ]);
        let next = cl.classify(&clients, &[], &cfg, UtcTimestamp(now + 2 * MIN));
        let temp: IpAddr = "fd00::7e3a:1:2:3".parse().expect("a");
        assert!(next.enrolled6.entries.contains(&IpNet::from(temp)));
        assert_eq!(
            newly_enrolled(Some(&prev), &next.enrolled4, &next.enrolled6),
            vec![temp]
        );
    }

    proptest::proptest! {
        #[test]
        fn newly_enrolled_is_exactly_the_added_members(
            before in proptest::collection::btree_set(0u16..64, 0..16),
            after in proptest::collection::btree_set(0u16..64, 0..16),
            v4 in proptest::collection::btree_set(0u8..32, 0..8),
        ) {
            let six = |i: &u16| IpNet::from(IpAddr::V6(std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0x7e3a, 0, 0, *i + 1)));
            let four = |i: &u8| IpNet::from(IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, *i + 1)));
            let prev = (v4.iter().map(four).collect::<Vec<_>>(), before.iter().map(six).collect::<Vec<_>>());
            let upd = |name: &str, entries: Vec<IpNet>| AliasUpdate {
                name: name.into(),
                entries,
                persist: true,
                kill_removed_states: true,
            };
            let e4 = upd(ENROLLED4, prev.0.clone());
            let e6 = upd(ENROLLED6, after.iter().map(six).collect());
            let got = newly_enrolled(Some(&prev), &e4, &e6);
            let want: Vec<IpAddr> = after.difference(&before).map(|i| six(i).addr()).collect();
            proptest::prop_assert_eq!(&got, &want);
            // every reported address is a member of the new tables
            for a in &got {
                proptest::prop_assert!(e6.entries.contains(&IpNet::from(*a)));
            }
        }
    }
}
