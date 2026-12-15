//! Requirements: APP-006, GUI-002, MON-001, FAIL-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 427df719-13bf-404c-be67-beb8d9233905
//!
//! Capability registry types. A capability is an individually verified
//! function of the appliance (routing, firewall, payload IDS, cache, ...).
//! `Operational` requires every enabled mandatory capability to be
//! `Verified` within its freshness window (APP-006, design 7.1).

use crate::units::UtcTimestamp;
use serde::{Deserialize, Serialize};
use std::fmt;
use ts_rs::TS;

/// Tolerated clock skew for a verification timestamp that lies slightly in
/// the future (host/guest clocks). Anything further ahead is treated as
/// bogus evidence and is not fresh.
pub const VERIFY_CLOCK_SKEW_MS: i64 = 2_000;

/// Identifier of a verified capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum CapabilityId {
    /// Runtime storage root is present and writable.
    RuntimeStorage,
    /// KVM/libvirt available.
    Hypervisor,
    /// The OPNsense VM is running.
    Vm,
    /// `vop-guestd` answers over mTLS.
    GuestAgent,
    /// IPv4 routing.
    Routing4,
    /// IPv6 routing.
    Routing6,
    /// IPv4 NAT.
    Nat4,
    /// DHCPv4 service.
    Dhcp4,
    /// DHCPv6 and router advertisements.
    Dhcp6Ra,
    /// DNS resolver.
    Dns,
    /// Stateful firewall.
    Firewall,
    /// VLAN segmentation.
    Vlan,
    /// WAN link and addressing.
    Wan,
    /// LAN link (physical LAN NIC role, bridge port) and gateway
    /// addressing.
    Lan,
    /// Isolated management network.
    Management,
    /// Network (routed) IDS/IPS.
    IdsNetwork,
    /// Decrypted-payload IDS/IPS.
    IdsPayload,
    /// Squid proxy.
    Proxy,
    /// TLS interception.
    TlsInspection,
    /// ICAP chain (`vop-icapd`, c-icap).
    Icap,
    /// ClamAV scanning.
    Antivirus,
    /// HTTP cache.
    Cache,
    /// Telemetry pipeline.
    Telemetry,
    /// Update discovery.
    Updates,
    /// Inspection CA key and certificate identity.
    CaIdentity,
    /// Fail-open fallback profile readiness.
    Fallback,
    /// Administrative GUI.
    Gui,
}

impl CapabilityId {
    /// Every capability, in display order.
    pub const ALL: [CapabilityId; 27] = [
        CapabilityId::RuntimeStorage,
        CapabilityId::Hypervisor,
        CapabilityId::Vm,
        CapabilityId::GuestAgent,
        CapabilityId::Routing4,
        CapabilityId::Routing6,
        CapabilityId::Nat4,
        CapabilityId::Dhcp4,
        CapabilityId::Dhcp6Ra,
        CapabilityId::Dns,
        CapabilityId::Firewall,
        CapabilityId::Vlan,
        CapabilityId::Wan,
        CapabilityId::Lan,
        CapabilityId::Management,
        CapabilityId::IdsNetwork,
        CapabilityId::IdsPayload,
        CapabilityId::Proxy,
        CapabilityId::TlsInspection,
        CapabilityId::Icap,
        CapabilityId::Antivirus,
        CapabilityId::Cache,
        CapabilityId::Telemetry,
        CapabilityId::Updates,
        CapabilityId::CaIdentity,
        CapabilityId::Fallback,
        CapabilityId::Gui,
    ];

    /// Stable kebab-case name, e.g. `runtime-storage` (used in alarms and
    /// logs).
    pub fn as_str(self) -> &'static str {
        use CapabilityId::*;
        match self {
            RuntimeStorage => "runtime-storage",
            Hypervisor => "hypervisor",
            Vm => "vm",
            GuestAgent => "guest-agent",
            Routing4 => "routing4",
            Routing6 => "routing6",
            Nat4 => "nat4",
            Dhcp4 => "dhcp4",
            Dhcp6Ra => "dhcp6-ra",
            Dns => "dns",
            Firewall => "firewall",
            Vlan => "vlan",
            Wan => "wan",
            Lan => "lan",
            Management => "management",
            IdsNetwork => "ids-network",
            IdsPayload => "ids-payload",
            Proxy => "proxy",
            TlsInspection => "tls-inspection",
            Icap => "icap",
            Antivirus => "antivirus",
            Cache => "cache",
            Telemetry => "telemetry",
            Updates => "updates",
            CaIdentity => "ca-identity",
            Fallback => "fallback",
            Gui => "gui",
        }
    }

    /// True for capabilities that make up decrypted inspection (the
    /// protections absent during an inspection fail-open, design 13.2).
    pub fn is_inspection(self) -> bool {
        matches!(
            self,
            CapabilityId::TlsInspection
                | CapabilityId::IdsPayload
                | CapabilityId::Antivirus
                | CapabilityId::Icap
                | CapabilityId::Proxy
        )
    }

    /// True for capabilities required to forward traffic at all.
    pub fn is_forwarding(self) -> bool {
        matches!(
            self,
            CapabilityId::Vm
                | CapabilityId::Routing4
                | CapabilityId::Routing6
                | CapabilityId::Nat4
                | CapabilityId::Firewall
                | CapabilityId::Wan
                | CapabilityId::Lan
        )
    }
}

impl fmt::Display for CapabilityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Verification status of a capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum CapStatus {
    /// Verified functional.
    Verified,
    /// Partially functional.
    Degraded,
    /// Verified not functional.
    Failed,
    /// Not (yet) verified.
    Unknown,
    /// Disabled by configuration.
    Disabled,
}

/// One capability and its latest verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct Capability {
    /// Which capability.
    pub id: CapabilityId,
    /// Enabled by configuration.
    pub enabled: bool,
    /// Required for `Operational`.
    pub mandatory: bool,
    /// Latest status.
    pub status: CapStatus,
    /// Human-readable detail of the latest verification.
    pub detail: String,
    /// Time of the latest successful verification.
    pub last_verified: Option<UtcTimestamp>,
}

impl Capability {
    /// A new, not yet verified capability.
    pub fn unknown(id: CapabilityId, enabled: bool, mandatory: bool) -> Self {
        Capability {
            id,
            enabled,
            mandatory,
            status: if enabled {
                CapStatus::Unknown
            } else {
                CapStatus::Disabled
            },
            detail: String::new(),
            last_verified: None,
        }
    }

    /// True when the capability counts towards `Operational`.
    pub fn is_required(&self) -> bool {
        self.enabled && self.mandatory
    }

    /// True when the status is `Verified` and the last verification is at
    /// most `window_ms` old at `now`. A verification timestamp in the future
    /// (backwards clock step, bogus guest time) only counts within
    /// [`VERIFY_CLOCK_SKEW_MS`]; beyond that the evidence is not fresh, so a
    /// stale capability can never look verified indefinitely.
    pub fn is_fresh_verified(&self, now: UtcTimestamp, window_ms: i64) -> bool {
        self.status == CapStatus::Verified
            && self
                .last_verified
                .is_some_and(|t| (-VERIFY_CLOCK_SKEW_MS..=window_ms).contains(&now.millis_since(t)))
    }

    /// Records a successful verification.
    pub fn mark_verified(&mut self, at: UtcTimestamp, detail: impl Into<String>) {
        self.status = CapStatus::Verified;
        self.last_verified = Some(at);
        self.detail = detail.into();
    }

    /// Records a failed or degraded verification (keeps `last_verified`).
    pub fn mark(&mut self, status: CapStatus, detail: impl Into<String>) {
        self.status = status;
        self.detail = detail.into();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::json_round_trip;
    use std::collections::HashSet;

    #[test]
    fn all_is_complete_and_names_unique() {
        let names: HashSet<&str> = CapabilityId::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(names.len(), CapabilityId::ALL.len());
        assert_eq!(CapabilityId::RuntimeStorage.to_string(), "runtime-storage");
        for c in CapabilityId::ALL {
            json_round_trip(&c);
        }
        assert_eq!(
            serde_json::to_string(&CapabilityId::Dhcp6Ra).expect("ser"),
            "\"dhcp6_ra\""
        );
    }

    #[test]
    fn classification_helpers() {
        assert!(CapabilityId::Antivirus.is_inspection());
        assert!(!CapabilityId::Firewall.is_inspection());
        assert!(CapabilityId::Firewall.is_forwarding());
        assert!(CapabilityId::Lan.is_forwarding());
        assert_eq!(CapabilityId::Lan.as_str(), "lan");
        assert!(!CapabilityId::Cache.is_forwarding());
    }

    #[test]
    fn freshness() {
        let now = UtcTimestamp::from_secs(100);
        let mut c = Capability::unknown(CapabilityId::Firewall, true, true);
        assert_eq!(c.status, CapStatus::Unknown);
        assert!(c.is_required());
        assert!(!c.is_fresh_verified(now, 1000));
        c.mark_verified(UtcTimestamp::from_secs(99), "pf enabled");
        assert!(c.is_fresh_verified(now, 1000));
        assert!(!c.is_fresh_verified(now, 999));
        // Future timestamps: small skew tolerated, larger ones are not fresh.
        c.mark_verified(now.plus_millis(VERIFY_CLOCK_SKEW_MS), "skew");
        assert!(c.is_fresh_verified(now, 1000));
        c.mark_verified(now.plus_millis(VERIFY_CLOCK_SKEW_MS + 1), "future");
        assert!(!c.is_fresh_verified(now, 1000));
        c.mark_verified(UtcTimestamp::from_secs(10_000), "far future");
        assert!(!c.is_fresh_verified(now, i64::MAX));
        c.mark_verified(UtcTimestamp::from_secs(99), "pf enabled");
        c.mark(CapStatus::Failed, "pf disabled");
        assert!(!c.is_fresh_verified(now, 10_000));
        assert_eq!(c.last_verified, Some(UtcTimestamp::from_secs(99)));
        let d = Capability::unknown(CapabilityId::Cache, false, false);
        assert_eq!(d.status, CapStatus::Disabled);
        assert!(!d.is_required());
        json_round_trip(&c);
    }
}
