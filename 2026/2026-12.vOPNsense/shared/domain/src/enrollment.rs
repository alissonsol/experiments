//! Requirements: PRX-003, PRX-006, PRX-007, PRX-008, CERT-004, NET-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4260a40b-dc6d-4fe1-a400-43c0e49db765
//!
//! Client enrollment and identity binding (design 15.3–15.5).
//!
//! The pure helpers in this module decide which addresses belong in the pf
//! tables `vop_enrolled4/6`:
//!
//! * an address seen with two different MACs within the conflict window
//!   (10 min) is a conflict and is removed ([`detect_conflicts`]);
//! * a MAC appearing on a different network than bound is not enrolled
//!   there;
//! * an address without NDP/lease evidence for the stale window (15 min) is
//!   removed ([`is_stale`]);
//! * unknown addresses are never in the table, so they are direct-routed.
//!
//! [`compute_table_membership`] combines these rules.

use crate::config::EnrollmentCfg;
use crate::ids::ClientId;
use crate::network::MacAddr;
use crate::units::UtcTimestamp;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use ts_rs::TS;

/// Enrollment status (design 15.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum ClientStatus {
    /// Known, not authorized.
    Pending,
    /// Authorized by the operator; probe not yet verified.
    AuthorizedUnverified,
    /// Probe-verified and intercepted.
    Active,
    /// Disabled: direct-routed, explicit proxy denied.
    Disabled,
    /// De-enrolled: direct-routed with a reason.
    Direct,
}

/// Why a client is direct-routed (PRX-008).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum DirectReason {
    /// Unknown device.
    Unknown,
    /// Enrollment pending.
    Pending,
    /// Operator opted the client out.
    OptedOut,
    /// Client cannot be inspected.
    Incompatible,
    /// Flow matches an approved exclusion.
    ApprovedFlowExclusion,
    /// Other configured reason.
    Configured {
        /// Reason text.
        note: String,
    },
}

/// How a flow was treated (PRX-008, FLT-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum FlowTreatment {
    /// Transparently intercepted and inspected.
    TransparentInterception,
    /// Explicit proxy, inspected.
    ExplicitInterception,
    /// Approved TLS tunnel (no decryption).
    ApprovedTunnel,
    /// Plain routed traffic (network IDS only).
    DirectRoute,
    /// Forwarded under a failure-policy fallback.
    FailureFallback,
}

/// Kind of client record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum ClientKind {
    /// Per-device binding (default).
    Device,
    /// Member of a managed network.
    ManagedNetworkMember,
}

/// Result of the latest trust probe (CERT-004).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum ProbeResult {
    /// Verification code matched.
    Verified,
    /// Wrong verification code.
    CodeMismatch,
    /// Probe expired without verification.
    Expired,
}

/// A client record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct Client {
    /// Identifier.
    pub id: ClientId,
    /// Display name.
    pub display_name: String,
    /// Kind.
    pub kind: ClientKind,
    /// Status.
    pub status: ClientStatus,
    /// Reason when direct or disabled.
    pub reason: Option<DirectReason>,
    /// Policy identifier.
    pub policy_id: Option<String>,
    /// CA generation verified by the last probe.
    pub ca_generation: Option<u32>,
    /// CA fingerprint verified by the last probe.
    pub ca_fp_sha256: Option<String>,
    /// Last probe time.
    pub last_probe_at: Option<UtcTimestamp>,
    /// Last probe result.
    pub last_probe_result: Option<ProbeResult>,
    /// TLS trust failures detected (PRX-007); still intercepted.
    pub trust_failed: bool,
    /// Creation time.
    pub created_at: UtcTimestamp,
    /// Last update time.
    pub updated_at: UtcTimestamp,
}

impl Client {
    /// True if the client's addresses may enter `vop_enrolled4/6`: active
    /// and probe-verified. A `trust_failed` client stays in the table so
    /// its connections fail rather than bypass (PRX-007).
    pub fn is_table_eligible(&self) -> bool {
        self.status == ClientStatus::Active && self.last_probe_result == Some(ProbeResult::Verified)
    }

    /// The treatment of this client's ordinary web flows.
    pub fn treatment(&self) -> FlowTreatment {
        if self.is_table_eligible() {
            FlowTreatment::TransparentInterception
        } else {
            FlowTreatment::DirectRoute
        }
    }
}

/// Identity binding of a client (design 15.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct ClientBinding {
    /// Client.
    pub client_id: ClientId,
    /// Bound MAC.
    pub mac: MacAddr,
    /// Reserved IPv4 (DHCPv4 static mapping).
    pub dhcp4_reservation: Option<Ipv4Addr>,
    /// DHCPv6 DUID.
    pub duid: Option<String>,
    /// Static IPv6 mapped to the DUID.
    pub ipv6_static: Option<Ipv6Addr>,
    /// Bound VLAN (`None` = untagged LAN).
    pub vlan_id: Option<u16>,
    /// Bound network name.
    pub network_id: String,
    /// When the binding was verified.
    pub verified_at: Option<UtcTimestamp>,
    /// A conflict was detected.
    pub conflict: bool,
}

/// Address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum AddressFamily {
    /// IPv4.
    Ipv4,
    /// IPv6.
    Ipv6,
}

impl AddressFamily {
    /// Family of an address.
    pub fn of(addr: &IpAddr) -> AddressFamily {
        match addr {
            IpAddr::V4(_) => AddressFamily::Ipv4,
            IpAddr::V6(_) => AddressFamily::Ipv6,
        }
    }
}

/// Where an address observation came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum AddressSource {
    /// DHCPv4 lease.
    Dhcp4,
    /// DHCPv6 lease.
    Dhcp6,
    /// NDP neighbor entry.
    Ndp,
    /// Static configuration.
    Static,
}

/// An address held by a client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct ClientAddress {
    /// Client.
    pub client_id: ClientId,
    /// Address.
    pub address: IpAddr,
    /// Family.
    pub family: AddressFamily,
    /// Source.
    pub source: AddressSource,
    /// First seen.
    pub first_seen: UtcTimestamp,
    /// Last seen.
    pub last_seen: UtcTimestamp,
}

/// One observation of an (address, MAC) pair on a network, from leases or
/// NDP deltas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct AddressObservation {
    /// Address.
    pub address: IpAddr,
    /// Link-layer address.
    pub mac: MacAddr,
    /// Network name where it was seen.
    pub network_id: String,
    /// Source.
    pub source: AddressSource,
    /// Observation time.
    pub seen_at: UtcTimestamp,
}

/// Why an observed address is not in the enrolled tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum MembershipExclusion {
    /// Address seen with two MACs within the conflict window.
    Conflict,
    /// No evidence within the stale window.
    Stale,
    /// MAC bound on another network.
    WrongNetwork,
    /// IPv4 address differs from the reservation (non-managed network).
    NotReserved,
    /// Client is not active and probe-verified.
    ClientNotEligible,
    /// No client binds this MAC.
    Unknown,
}

/// The computed content of `vop_enrolled4/6`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct TableMembership {
    /// `vop_enrolled4`.
    pub v4: BTreeSet<Ipv4Addr>,
    /// `vop_enrolled6`.
    pub v6: BTreeSet<Ipv6Addr>,
    /// Which client each member address belongs to.
    pub owners: BTreeMap<IpAddr, ClientId>,
    /// Observed addresses left out, with the reason.
    pub excluded: BTreeMap<IpAddr, MembershipExclusion>,
    /// Addresses in conflict (raise an alarm for each).
    pub conflicts: BTreeSet<IpAddr>,
}

impl TableMembership {
    /// True if `addr` is in either table.
    pub fn contains(&self, addr: &IpAddr) -> bool {
        match addr {
            IpAddr::V4(a) => self.v4.contains(a),
            IpAddr::V6(a) => self.v6.contains(a),
        }
    }
}

/// Addresses seen with two or more distinct MACs within `window_ms` before
/// `now` (design 15.3).
pub fn detect_conflicts(
    observations: &[AddressObservation],
    now: UtcTimestamp,
    window_ms: i64,
) -> BTreeSet<IpAddr> {
    let mut macs: BTreeMap<IpAddr, BTreeSet<MacAddr>> = BTreeMap::new();
    for o in observations {
        let age = now.millis_since(o.seen_at);
        if (0..=window_ms).contains(&age) {
            macs.entry(o.address).or_default().insert(o.mac);
        }
    }
    macs.into_iter()
        .filter(|(_, m)| m.len() > 1)
        .map(|(a, _)| a)
        .collect()
}

/// True if the latest evidence is older than `stale_after_ms` at `now`.
pub fn is_stale(last_seen: UtcTimestamp, now: UtcTimestamp, stale_after_ms: i64) -> bool {
    now.millis_since(last_seen) > stale_after_ms
}

/// True when at least `threshold` trust failures occurred within
/// `window_ms` before `now` (PRX-007: 3 failures in 5 min).
pub fn trust_failed(
    failures: &[UtcTimestamp],
    now: UtcTimestamp,
    threshold: u32,
    window_ms: i64,
) -> bool {
    let n = failures
        .iter()
        .filter(|t| (0..=window_ms).contains(&now.millis_since(**t)))
        .count();
    threshold > 0 && n >= threshold as usize
}

/// Removes stale addresses, returning the remaining ones.
pub fn remove_stale(
    addresses: &[ClientAddress],
    now: UtcTimestamp,
    stale_after_ms: i64,
) -> Vec<ClientAddress> {
    addresses
        .iter()
        .filter(|a| !is_stale(a.last_seen, now, stale_after_ms))
        .cloned()
        .collect()
}

/// A client with its binding, as input to [`compute_table_membership`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundClient<'a> {
    /// Client record.
    pub client: &'a Client,
    /// Its binding.
    pub binding: &'a ClientBinding,
}

/// Computes `vop_enrolled4/6` from client bindings and address
/// observations (design 15.3).
///
/// An observed address joins the table for a client when:
/// 1. it is not in conflict (two MACs within the conflict window);
/// 2. its latest observation is within the stale window;
/// 3. its MAC equals the binding MAC of an eligible client
///    ([`Client::is_table_eligible`]);
/// 4. it was seen on the bound network;
/// 5. for IPv4 on a non-managed network: it equals the reserved address;
///    IPv6 addresses (DHCPv6, NDP-learned SLAAC, static) are accepted when
///    the MAC and network match.
///
/// `managed_networks` lists networks in managed-network mode, where any
/// address with an enrolled MAC is accepted without a reservation.
pub fn compute_table_membership(
    clients: &[BoundClient<'_>],
    observations: &[AddressObservation],
    managed_networks: &[String],
    now: UtcTimestamp,
    cfg: &EnrollmentCfg,
) -> TableMembership {
    let window = i64::from(cfg.conflict_window_secs) * 1000;
    let stale = i64::from(cfg.stale_after_secs) * 1000;
    let conflicts = detect_conflicts(observations, now, window);

    // Latest observation per (address, mac, network).
    let mut latest: BTreeMap<(IpAddr, MacAddr, String), &AddressObservation> = BTreeMap::new();
    for o in observations {
        let key = (o.address, o.mac, o.network_id.clone());
        match latest.get(&key) {
            Some(prev) if prev.seen_at >= o.seen_at => {}
            _ => {
                latest.insert(key, o);
            }
        }
    }

    let by_mac: BTreeMap<MacAddr, Vec<&BoundClient<'_>>> =
        clients.iter().fold(BTreeMap::new(), |mut m, c| {
            m.entry(c.binding.mac).or_insert_with(Vec::new).push(c);
            m
        });

    let mut out = TableMembership {
        conflicts: conflicts.clone(),
        ..TableMembership::default()
    };
    let exclude = |out: &mut TableMembership, addr: IpAddr, why: MembershipExclusion| {
        if !out.contains(&addr) {
            let e = out.excluded.entry(addr).or_insert(why);
            if why < *e {
                *e = why;
            }
        }
    };

    for ((addr, mac, net), obs) in &latest {
        if conflicts.contains(addr) {
            exclude(&mut out, *addr, MembershipExclusion::Conflict);
            continue;
        }
        if is_stale(obs.seen_at, now, stale) {
            exclude(&mut out, *addr, MembershipExclusion::Stale);
            continue;
        }
        let Some(candidates) = by_mac.get(mac) else {
            exclude(&mut out, *addr, MembershipExclusion::Unknown);
            continue;
        };
        let on_net: Vec<&&BoundClient<'_>> = candidates
            .iter()
            .filter(|c| &c.binding.network_id == net)
            .collect();
        if on_net.is_empty() {
            exclude(&mut out, *addr, MembershipExclusion::WrongNetwork);
            continue;
        }
        let eligible: Vec<&&&BoundClient<'_>> = on_net
            .iter()
            .filter(|c| c.client.is_table_eligible())
            .collect();
        let Some(owner) = eligible.first() else {
            exclude(&mut out, *addr, MembershipExclusion::ClientNotEligible);
            continue;
        };
        let managed = managed_networks.iter().any(|m| m == net);
        match addr {
            IpAddr::V4(a4) => {
                if !managed && owner.binding.dhcp4_reservation != Some(*a4) {
                    exclude(&mut out, *addr, MembershipExclusion::NotReserved);
                    continue;
                }
                out.v4.insert(*a4);
            }
            IpAddr::V6(a6) => {
                out.v6.insert(*a6);
            }
        }
        out.excluded.remove(addr);
        out.owners.insert(*addr, owner.client.id);
    }
    out
}

/// Normalizes a SHA-256 certificate fingerprint as reported by probes and
/// clients (`AB:CD:...`, `abcd...`, any case) to 64 lowercase hex digits.
/// Returns `None` if it is not exactly 32 bytes of hex.
pub fn normalize_fingerprint(text: &str) -> Option<String> {
    let compact: String = text.trim().chars().filter(|c| *c != ':').collect();
    let bytes = hex::decode(compact).ok()?;
    (bytes.len() == 32).then(|| hex::encode(bytes))
}

/// True if the probe-reported fingerprint matches the expected CA
/// fingerprint (after normalization).
pub fn fingerprint_matches(reported: &str, expected: &str) -> bool {
    matches!(
        (normalize_fingerprint(reported), normalize_fingerprint(expected)),
        (Some(a), Some(b)) if a == b
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::json_round_trip;
    use proptest::prelude::*;

    #[test]
    fn fingerprints_normalize() {
        let lower = "ab".repeat(32);
        let colon = vec!["AB"; 32].join(":");
        assert_eq!(
            normalize_fingerprint(&colon).as_deref(),
            Some(lower.as_str())
        );
        assert_eq!(
            normalize_fingerprint(&format!(" {lower} ")).as_deref(),
            Some(lower.as_str())
        );
        assert!(normalize_fingerprint("abcd").is_none());
        assert!(normalize_fingerprint(&"zz".repeat(32)).is_none());
        assert!(fingerprint_matches(&colon, &lower));
        assert!(!fingerprint_matches(&colon, &"cd".repeat(32)));
        assert!(!fingerprint_matches("x", "x"));
    }

    const MIN: i64 = 60_000;

    fn client(status: ClientStatus, probe: Option<ProbeResult>) -> Client {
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

    fn binding(c: &Client, mac: &str, ip: &str, net: &str) -> ClientBinding {
        ClientBinding {
            client_id: c.id,
            mac: mac.parse().expect("mac"),
            dhcp4_reservation: Some(ip.parse().expect("ip")),
            duid: None,
            ipv6_static: None,
            vlan_id: None,
            network_id: net.into(),
            verified_at: None,
            conflict: false,
        }
    }

    fn obs(addr: &str, mac: &str, net: &str, src: AddressSource, at: i64) -> AddressObservation {
        AddressObservation {
            address: addr.parse().expect("addr"),
            mac: mac.parse().expect("mac"),
            network_id: net.into(),
            source: src,
            seen_at: UtcTimestamp(at),
        }
    }

    const M1: &str = "02:00:00:00:00:01";
    const M2: &str = "02:00:00:00:00:02";

    #[test]
    fn eligibility_and_treatment() {
        let a = client(ClientStatus::Active, Some(ProbeResult::Verified));
        assert!(a.is_table_eligible());
        assert_eq!(a.treatment(), FlowTreatment::TransparentInterception);
        let mut tf = a.clone();
        tf.trust_failed = true;
        assert!(tf.is_table_eligible(), "trust failure keeps interception");
        for c in [
            client(ClientStatus::Active, None),
            client(ClientStatus::Active, Some(ProbeResult::Expired)),
            client(
                ClientStatus::AuthorizedUnverified,
                Some(ProbeResult::Verified),
            ),
            client(ClientStatus::Disabled, Some(ProbeResult::Verified)),
            client(ClientStatus::Direct, Some(ProbeResult::Verified)),
            client(ClientStatus::Pending, None),
        ] {
            assert!(!c.is_table_eligible());
            assert_eq!(c.treatment(), FlowTreatment::DirectRoute);
        }
        json_round_trip(&a);
    }

    #[test]
    fn conflicts_within_window_only() {
        let now = 20 * MIN;
        let o = vec![
            obs("192.168.1.10", M1, "LAN", AddressSource::Dhcp4, now - MIN),
            obs(
                "192.168.1.10",
                M2,
                "LAN",
                AddressSource::Dhcp4,
                now - 2 * MIN,
            ),
            obs("192.168.1.11", M1, "LAN", AddressSource::Dhcp4, now - MIN),
            obs(
                "192.168.1.11",
                M2,
                "LAN",
                AddressSource::Dhcp4,
                now - 11 * MIN,
            ),
            obs("192.168.1.12", M1, "LAN", AddressSource::Dhcp4, now + MIN), // future: ignored
            obs("192.168.1.12", M2, "LAN", AddressSource::Dhcp4, now),
        ];
        let c = detect_conflicts(&o, UtcTimestamp(now), 10 * MIN);
        assert_eq!(
            c.into_iter().collect::<Vec<_>>(),
            vec!["192.168.1.10".parse::<IpAddr>().expect("a")]
        );
    }

    #[test]
    fn stale_and_trust_failure() {
        assert!(!is_stale(UtcTimestamp(0), UtcTimestamp(15 * MIN), 15 * MIN));
        assert!(is_stale(
            UtcTimestamp(0),
            UtcTimestamp(15 * MIN + 1),
            15 * MIN
        ));
        let now = UtcTimestamp(10 * MIN);
        let f = [
            UtcTimestamp(9 * MIN),
            UtcTimestamp(8 * MIN),
            UtcTimestamp(6 * MIN),
        ];
        assert!(trust_failed(&f, now, 3, 5 * MIN));
        assert!(!trust_failed(&f[..2], now, 3, 5 * MIN));
        assert!(!trust_failed(&[UtcTimestamp(0); 5], now, 3, 5 * MIN));
        assert!(!trust_failed(&f, now, 0, 5 * MIN));
        let c = ClientId::new();
        let addrs = vec![
            ClientAddress {
                client_id: c,
                address: "fd00::1".parse().expect("a"),
                family: AddressFamily::Ipv6,
                source: AddressSource::Ndp,
                first_seen: UtcTimestamp(0),
                last_seen: UtcTimestamp(0),
            },
            ClientAddress {
                client_id: c,
                address: "10.0.0.1".parse().expect("a"),
                family: AddressFamily::Ipv4,
                source: AddressSource::Dhcp4,
                first_seen: UtcTimestamp(0),
                last_seen: UtcTimestamp(9 * MIN),
            },
        ];
        let kept = remove_stale(&addrs, UtcTimestamp(20 * MIN), 15 * MIN);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].family, AddressFamily::Ipv4);
        json_round_trip(&addrs[0]);
        assert_eq!(
            AddressFamily::of(&"::1".parse().expect("a")),
            AddressFamily::Ipv6
        );
    }

    #[test]
    fn table_membership_rules() {
        let cfg = EnrollmentCfg::default();
        let now = 30 * MIN;
        let active = client(ClientStatus::Active, Some(ProbeResult::Verified));
        let b_active = binding(&active, M1, "192.168.1.10", "LAN");
        let pending = client(ClientStatus::AuthorizedUnverified, None);
        let b_pending = binding(&pending, M2, "192.168.1.20", "LAN");
        let clients = vec![
            BoundClient {
                client: &active,
                binding: &b_active,
            },
            BoundClient {
                client: &pending,
                binding: &b_pending,
            },
        ];
        let o = vec![
            obs("192.168.1.10", M1, "LAN", AddressSource::Dhcp4, now - MIN), // member
            obs("fd00::10", M1, "LAN", AddressSource::Ndp, now - MIN),       // member (SLAAC)
            obs("192.168.1.99", M1, "LAN", AddressSource::Dhcp4, now - MIN), // not reserved
            obs("192.168.20.5", M1, "IoT", AddressSource::Dhcp4, now - MIN), // wrong network
            obs("192.168.1.20", M2, "LAN", AddressSource::Dhcp4, now - MIN), // not eligible
            obs(
                "192.168.1.30",
                "02:00:00:00:00:09",
                "LAN",
                AddressSource::Dhcp4,
                now - MIN,
            ), // unknown
            obs("fd00::20", M1, "LAN", AddressSource::Ndp, now - 16 * MIN),  // stale
        ];
        let t = compute_table_membership(&clients, &o, &[], UtcTimestamp(now), &cfg);
        assert_eq!(
            t.v4.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
            vec!["192.168.1.10"]
        );
        assert_eq!(
            t.v6.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
            vec!["fd00::10"]
        );
        let ex = |a: &str| t.excluded.get(&a.parse::<IpAddr>().expect("a")).copied();
        assert_eq!(ex("192.168.1.99"), Some(MembershipExclusion::NotReserved));
        assert_eq!(ex("192.168.20.5"), Some(MembershipExclusion::WrongNetwork));
        assert_eq!(
            ex("192.168.1.20"),
            Some(MembershipExclusion::ClientNotEligible)
        );
        assert_eq!(ex("192.168.1.30"), Some(MembershipExclusion::Unknown));
        assert_eq!(ex("fd00::20"), Some(MembershipExclusion::Stale));
        assert_eq!(
            t.owners.get(&"192.168.1.10".parse::<IpAddr>().expect("a")),
            Some(&active.id)
        );
        assert!(t.conflicts.is_empty());
        json_round_trip(&t);

        // Managed network: any address with the enrolled MAC is accepted.
        let t2 =
            compute_table_membership(&clients, &o, &["LAN".to_owned()], UtcTimestamp(now), &cfg);
        assert!(t2.contains(&"192.168.1.99".parse().expect("a")));

        // A conflict removes the address even for an eligible owner.
        let mut o3 = o.clone();
        o3.push(obs(
            "192.168.1.10",
            M2,
            "LAN",
            AddressSource::Dhcp4,
            now - 2 * MIN,
        ));
        let t3 = compute_table_membership(&clients, &o3, &[], UtcTimestamp(now), &cfg);
        assert!(!t3.contains(&"192.168.1.10".parse().expect("a")));
        assert!(
            t3.conflicts
                .contains(&"192.168.1.10".parse::<IpAddr>().expect("a"))
        );
        assert_eq!(
            t3.excluded
                .get(&"192.168.1.10".parse::<IpAddr>().expect("a")),
            Some(&MembershipExclusion::Conflict)
        );
    }

    #[test]
    fn latest_observation_wins() {
        let cfg = EnrollmentCfg::default();
        let now = 60 * MIN;
        let active = client(ClientStatus::Active, Some(ProbeResult::Verified));
        let b = binding(&active, M1, "192.168.1.10", "LAN");
        let clients = vec![BoundClient {
            client: &active,
            binding: &b,
        }];
        let o = vec![
            obs("192.168.1.10", M1, "LAN", AddressSource::Dhcp4, now - MIN),
            obs(
                "192.168.1.10",
                M1,
                "LAN",
                AddressSource::Dhcp4,
                now - 40 * MIN,
            ),
        ];
        let t = compute_table_membership(&clients, &o, &[], UtcTimestamp(now), &cfg);
        assert!(t.contains(&"192.168.1.10".parse().expect("a")));
        let o_rev: Vec<_> = o.into_iter().rev().collect();
        let t2 = compute_table_membership(&clients, &o_rev, &[], UtcTimestamp(now), &cfg);
        assert_eq!(t, t2);
    }

    #[test]
    fn enums_round_trip() {
        for r in [
            DirectReason::Unknown,
            DirectReason::Pending,
            DirectReason::OptedOut,
            DirectReason::Incompatible,
            DirectReason::ApprovedFlowExclusion,
            DirectReason::Configured {
                note: "guest".into(),
            },
        ] {
            json_round_trip(&r);
        }
        json_round_trip(&FlowTreatment::FailureFallback);
        json_round_trip(&ClientKind::ManagedNetworkMember);
    }

    fn arb_obs() -> impl Strategy<Value = AddressObservation> {
        (0u8..4, 0u8..3, 0u8..2, 0i64..(40 * MIN)).prop_map(|(a, m, n, t)| AddressObservation {
            address: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10 + a)),
            mac: MacAddr::new([2, 0, 0, 0, 0, m]),
            network_id: if n == 0 { "LAN".into() } else { "IoT".into() },
            source: AddressSource::Dhcp4,
            seen_at: UtcTimestamp(t),
        })
    }

    proptest! {
        #[test]
        fn prop_members_never_conflicted_unknown_or_stale(o in proptest::collection::vec(arb_obs(), 0..30)) {
            let cfg = EnrollmentCfg::default();
            let now = UtcTimestamp(40 * MIN);
            let c = client(ClientStatus::Active, Some(ProbeResult::Verified));
            let mut b = binding(&c, "02:00:00:00:00:00", "192.168.1.10", "LAN");
            b.dhcp4_reservation = Some(Ipv4Addr::new(192, 168, 1, 10));
            let clients = vec![BoundClient { client: &c, binding: &b }];
            let t = compute_table_membership(&clients, &o, &[], now, &cfg);
            for a in &t.v4 {
                let ip = IpAddr::V4(*a);
                prop_assert!(!t.conflicts.contains(&ip));
                prop_assert_eq!(*a, Ipv4Addr::new(192, 168, 1, 10));
                prop_assert!(o.iter().any(|x| x.address == ip
                    && x.mac == b.mac
                    && x.network_id == "LAN"
                    && !is_stale(x.seen_at, now, 15 * MIN)));
                prop_assert!(!t.excluded.contains_key(&ip));
            }
            // Order independence.
            let mut rev = o.clone();
            rev.reverse();
            prop_assert_eq!(t, compute_table_membership(&clients, &rev, &[], now, &cfg));
        }
    }
}
