//! Requirements: PRE-003, NET-004, NET-005, FAIL-002, FAIL-004, LOG-003, PXY-001, PXY-002, AV-002, AV-005, PRX-003, CERT-002, CERT-004, PRE-004
//!
//! Protocol of `vop-guestd` (design 11.4, 11.5, 16.2.1): mTLS on the
//! management interface only. This module defines endpoint paths, request
//! and response bodies and their validation:
//!
//! * `POST /v1/config/apply` — [`ConfigApply`] with vOPNsense-owned
//!   `config.xml` sections ([`XmlSection`]) and `configctl` reloads;
//! * `PUT /v1/aliases/{name}` — [`AliasUpdate`] (pf table replace);
//! * `GET /v1/health` — [`GuestHealth`];
//! * `GET /v1/stream` — NDJSON [`StreamRecord`]s, resumable from a
//!   [`Checkpoint`] of `(source, inode, offset)` positions (LOG-003);
//! * cache inventory, purge/remove, quarantine, limits, pkg audit, leases,
//!   probe arming and the LAN enrollment page.

use base64::Engine;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use ts_rs::TS;
use vop_domain::cache::{CacheObject, QuarantineItem};
use vop_domain::config::{AvLimits, Reservation};
use vop_domain::network::MacAddr;
use vop_domain::units::{Bytes, UtcTimestamp};

/// Guest agent API paths.
pub mod paths {
    /// Health.
    pub const HEALTH: &str = "/v1/health";
    /// Config apply.
    pub const CONFIG_APPLY: &str = "/v1/config/apply";
    /// Alias (pf table) replace.
    pub const ALIAS: &str = "/v1/aliases/{name}";
    /// Telemetry stream.
    pub const STREAM: &str = "/v1/stream";
    /// Cache inventory.
    pub const CACHE_INVENTORY: &str = "/v1/cache/inventory";
    /// Purge (whole cache).
    pub const CACHE_PURGE: &str = "/v1/cache/purge";
    /// Remove selected objects.
    pub const CACHE_REMOVE: &str = "/v1/cache/remove";
    /// Quarantine list.
    pub const QUARANTINE: &str = "/v1/quarantine";
    /// Quarantine reinspection.
    pub const QUARANTINE_REINSPECT: &str = "/v1/quarantine/{id}/reinspect";
    /// Quarantine deletion.
    pub const QUARANTINE_ITEM: &str = "/v1/quarantine/{id}";
    /// Effective AV limits probe.
    pub const LIMITS: &str = "/v1/limits";
    /// `pkg audit`.
    pub const PKG_AUDIT: &str = "/v1/pkg/audit";
    /// Leases.
    pub const LEASES: &str = "/v1/leases";
    /// Lease import (fallback exit).
    pub const LEASES_IMPORT: &str = "/v1/leases/import";
    /// Probe arming.
    pub const PROBE_ARM: &str = "/v1/probe/arm";
    /// LAN enrollment page.
    pub const ENROLL_PAGE: &str = "/v1/enroll-page";
}

/// Guest protocol validation errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GuestContractError {
    /// The xpath is not vOPNsense-owned.
    #[error("xpath {0:?} is not a vOPNsense-owned path")]
    XpathNotOwned(String),
    /// The section body is empty or not a single element.
    #[error("section {0:?} has an invalid XML body")]
    InvalidXml(String),
    /// A configctl token is invalid.
    #[error("invalid configctl token {0:?}")]
    InvalidConfigctl(String),
    /// Alias name invalid.
    #[error("invalid alias name {0:?} (vop_ prefix, ≤ 31 characters)")]
    InvalidAlias(String),
    /// Probe argument invalid.
    #[error("invalid probe arming: {0}")]
    InvalidProbe(String),
    /// Enrollment page file rejected.
    #[error("enrollment page file {name:?} rejected: {reason}")]
    InvalidFile {
        /// File name.
        name: String,
        /// Reason.
        reason: String,
    },
    /// Enrollment page argument invalid.
    #[error("invalid enrollment page: {0}")]
    InvalidEnrollPage(String),
}

/// `config.xml` paths owned by vOPNsense (design 11.4). `interfaces/opt*`
/// is matched as a prefix.
pub const OWNED_XPATHS: [&str; 19] = [
    "interfaces/wan",
    "interfaces/lan",
    "interfaces/opt",
    "vlans",
    "dhcpd",
    "dhcpdv6",
    "dnsmasq",
    "OPNsense/Kea",
    "unbound",
    "filter/rule",
    "nat/outbound",
    "nat/rule",
    "OPNsense/Firewall/Alias",
    "OPNsense/IDS",
    "OPNsense/proxy",
    "OPNsense/cicap",
    "OPNsense/clamav",
    "system/webgui",
    "system/ssh",
];

/// True if `xpath` is vOPNsense-owned.
pub fn is_owned_xpath(xpath: &str) -> bool {
    OWNED_XPATHS.iter().any(|p| {
        if *p == "interfaces/opt" {
            xpath
                .strip_prefix("interfaces/opt")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        } else {
            xpath == *p
        }
    })
}

/// One vOPNsense-owned `config.xml` subtree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmlSection {
    /// Path, e.g. `interfaces/opt2`.
    pub xpath: String,
    /// Replacement XML for that subtree.
    pub xml: String,
}

impl XmlSection {
    /// Checks ownership and that the body looks like a single XML element.
    pub fn validate(&self) -> Result<(), GuestContractError> {
        if !is_owned_xpath(&self.xpath) {
            return Err(GuestContractError::XpathNotOwned(self.xpath.clone()));
        }
        let t = self.xml.trim();
        if !(t.starts_with('<') && t.ends_with('>')) || t.contains("<!DOCTYPE") || t.contains("<!ENTITY") {
            return Err(GuestContractError::InvalidXml(self.xpath.clone()));
        }
        Ok(())
    }
}

/// A `configctl` action (names read from `actions.d` at runtime).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigctlAction {
    /// Service, e.g. `interface`, `filter`, `proxy`.
    pub service: String,
    /// Action, e.g. `reconfigure`, `reload`.
    pub action: String,
    /// Arguments, e.g. `["vtnet1_vlan20"]`.
    pub args: Vec<String>,
}

fn configctl_token_ok(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 64
        && t.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        && !t.starts_with('-')
}

impl ConfigctlAction {
    /// Creates an action.
    pub fn new(service: &str, action: &str, args: &[&str]) -> Self {
        ConfigctlAction {
            service: service.to_owned(),
            action: action.to_owned(),
            args: args.iter().map(|a| (*a).to_owned()).collect(),
        }
    }

    /// Every token is `[A-Za-z0-9_.-]`, not starting with `-` (no shell or
    /// option injection).
    pub fn validate(&self) -> Result<(), GuestContractError> {
        for t in std::iter::once(&self.service)
            .chain(std::iter::once(&self.action))
            .chain(self.args.iter())
        {
            if !configctl_token_ok(t) {
                return Err(GuestContractError::InvalidConfigctl(t.clone()));
            }
        }
        Ok(())
    }

    /// Command line form, e.g. `configctl interface reconfigure vtnet0`.
    pub fn command_line(&self) -> String {
        let mut s = format!("configctl {} {}", self.service, self.action);
        for a in &self.args {
            s.push(' ');
            s.push_str(a);
        }
        s
    }
}

/// `POST /v1/config/apply` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigApply {
    /// Sections to replace.
    pub sections: Vec<XmlSection>,
    /// Reloads to run afterwards, in order.
    pub reloads: Vec<ConfigctlAction>,
}

impl ConfigApply {
    /// Validates all sections and reloads.
    pub fn validate(&self) -> Result<(), GuestContractError> {
        self.sections.iter().try_for_each(XmlSection::validate)?;
        self.reloads.iter().try_for_each(ConfigctlAction::validate)
    }
}

/// Result of one reload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadResult {
    /// Command line.
    pub action: String,
    /// Status verification succeeded.
    pub ok: bool,
    /// Detail.
    pub detail: String,
}

/// `POST /v1/config/apply` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigApplyResult {
    /// All sections written and every reload verified.
    pub applied: bool,
    /// Backup file created before the change.
    pub backup: String,
    /// Per-reload results.
    pub reloads: Vec<ReloadResult>,
    /// The backup was restored after a failure.
    pub rolled_back: bool,
}

/// `PUT /v1/aliases/{name}` body: replaces a pf table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasUpdate {
    /// Alias/table name (`vop_*`).
    pub name: String,
    /// Entries.
    pub entries: Vec<IpNet>,
    /// Also persist in the alias content via configctl.
    pub persist: bool,
    /// Kill states from removed entries (`pfctl -k`).
    pub kill_removed_states: bool,
}

/// Validates a pf alias name: `vop_` prefix, `[a-z0-9_]`, ≤ 31 chars.
pub fn validate_alias_name(name: &str) -> Result<(), GuestContractError> {
    let ok = name.len() <= 31
        && name.len() > 4
        && name.starts_with("vop_")
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(GuestContractError::InvalidAlias(name.to_owned()))
    }
}

impl AliasUpdate {
    /// Validates the name.
    pub fn validate(&self) -> Result<(), GuestContractError> {
        validate_alias_name(&self.name)
    }
}

/// Guest services reported by `/v1/health`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum GuestServiceName {
    /// Squid.
    Squid,
    /// c-icap.
    CIcap,
    /// clamd.
    Clamd,
    /// freshclam.
    Freshclam,
    /// Network Suricata.
    SuricataNetwork,
    /// Payload Suricata.
    SuricataPayload,
    /// `vop-icapd`.
    Icapd,
    /// Unbound.
    Unbound,
    /// DHCP backend.
    Dhcp,
    /// pf.
    Pf,
}

/// Health of one service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ServiceHealth {
    /// Service.
    pub name: GuestServiceName,
    /// Running.
    pub running: bool,
    /// Detail.
    pub detail: String,
}

/// Interface carrier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct IfaceCarrier {
    /// Interface.
    pub name: String,
    /// Carrier up.
    pub carrier: bool,
    /// Link speed in Mbit/s, if known.
    pub speed_mbps: Option<u32>,
}

/// Disk use of a guest filesystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct DiskUse {
    /// Mount point.
    pub mount: String,
    /// Total.
    pub total: Bytes,
    /// Used.
    pub used: Bytes,
}

/// `GET /v1/health` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct GuestHealth {
    /// Collection time (guest clock).
    pub collected_at: UtcTimestamp,
    /// Services.
    pub services: Vec<ServiceHealth>,
    /// pf enabled.
    pub pf_enabled: bool,
    /// pf state count.
    #[ts(type = "number")]
    pub pf_states: u64,
    /// Interfaces.
    pub interfaces: Vec<IfaceCarrier>,
    /// Disks.
    pub disks: Vec<DiskUse>,
    /// Guest bundle version.
    pub bundle_version: String,
    /// FreeBSD version.
    pub freebsd_version: String,
    /// OPNsense version.
    pub opnsense_version: String,
}

impl GuestHealth {
    /// Services that are not running.
    pub fn down_services(&self) -> Vec<GuestServiceName> {
        self.services
            .iter()
            .filter(|s| !s.running)
            .map(|s| s.name)
            .collect()
    }

    /// True if a service is reported and running.
    pub fn is_running(&self, name: GuestServiceName) -> bool {
        self.services.iter().any(|s| s.name == name && s.running)
    }
}

/// Telemetry stream sources (design 11.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum StreamSource {
    /// Network Suricata eve.
    EveNetwork,
    /// Payload Suricata eve.
    EvePayload,
    /// pf filterlog.
    Filterlog,
    /// Squid access log (`logformat vop`).
    SquidAccess,
    /// Squid store.log.
    SquidStore,
    /// Squid cache.log (trust failures).
    SquidCache,
    /// `vop-icapd` events.
    Icapd,
    /// clamd verdicts.
    Clamd,
    /// DHCP lease changes.
    DhcpLeases,
    /// NDP table deltas.
    Ndp,
    /// Enrollment page downloads.
    EnrollPage,
}

/// Kind of stream record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum StreamKind {
    /// A data line.
    Data,
    /// Keep-alive (no payload).
    Heartbeat,
    /// The source file was rotated (new inode follows).
    Rotated,
    /// The source file was truncated.
    Truncated,
}

/// One NDJSON record of `GET /v1/stream`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct StreamRecord {
    /// Source.
    pub source: StreamSource,
    /// Inode of the source file.
    #[ts(type = "number")]
    pub inode: u64,
    /// Byte offset of the line end in the file.
    #[ts(type = "number")]
    pub offset: u64,
    /// Kind.
    pub kind: StreamKind,
    /// Raw line (no trailing newline).
    pub payload: String,
}

impl StreamRecord {
    /// Collector-level dedupe key `(source, inode, offset)`.
    pub fn position_key(&self) -> String {
        let src = serde_json::to_value(self.source)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        format!("{src}:{}:{}", self.inode, self.offset)
    }
}

/// A resume position in one source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct StreamPosition {
    /// Inode.
    #[ts(type = "number")]
    pub inode: u64,
    /// Offset.
    #[ts(type = "number")]
    pub offset: u64,
}

/// Resume checkpoint stored by the controller (design 19).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct Checkpoint {
    /// Last processed position per source.
    pub positions: BTreeMap<StreamSource, StreamPosition>,
}

impl Checkpoint {
    /// True if the record was already processed: same inode and an offset
    /// at or before the checkpoint.
    pub fn is_duplicate(&self, r: &StreamRecord) -> bool {
        self.positions
            .get(&r.source)
            .is_some_and(|p| p.inode == r.inode && r.offset <= p.offset)
    }

    /// Advances the checkpoint with a processed record. Returns `false`
    /// (and changes nothing) for duplicates and heartbeats.
    pub fn advance(&mut self, r: &StreamRecord) -> bool {
        if r.kind == StreamKind::Heartbeat || self.is_duplicate(r) {
            return false;
        }
        self.positions.insert(
            r.source,
            StreamPosition {
                inode: r.inode,
                offset: r.offset,
            },
        );
        true
    }

    /// Query string for `GET /v1/stream?resume=...`:
    /// `source:inode:offset` items joined by `,`.
    pub fn to_query(&self) -> String {
        self.positions
            .iter()
            .filter_map(|(s, p)| {
                serde_json::to_value(s)
                    .ok()
                    .and_then(|v| v.as_str().map(|n| format!("{n}:{}:{}", p.inode, p.offset)))
            })
            .collect::<Vec<_>>()
            .join(",")
    }

    /// Parses [`Checkpoint::to_query`] output. Unknown or malformed items
    /// are skipped.
    pub fn from_query(q: &str) -> Checkpoint {
        let mut c = Checkpoint::default();
        for item in q.split(',').filter(|s| !s.is_empty()) {
            let mut parts = item.split(':');
            let (Some(s), Some(i), Some(o), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
                continue;
            };
            let Ok(source) = serde_json::from_value::<StreamSource>(serde_json::Value::String(s.to_owned())) else {
                continue;
            };
            if let (Ok(inode), Ok(offset)) = (i.parse(), o.parse()) {
                c.positions.insert(source, StreamPosition { inode, offset });
            }
        }
        c
    }
}

/// `GET /v1/cache/inventory?cursor=` page (design 18.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct CacheInventoryPage {
    /// Objects with residency verification.
    pub objects: Vec<CacheObject>,
    /// Cursor for the next page.
    pub next_cursor: Option<String>,
    /// Generation time.
    pub generated_at: UtcTimestamp,
    /// True for the last page of a full reconciliation.
    pub complete: bool,
}

/// `POST /v1/cache/remove` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheRemove {
    /// Store key hashes to purge.
    pub keys: Vec<String>,
}

/// `POST /v1/cache/purge` body (whole cache; typed confirmation is enforced
/// by the controller).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachePurgeAll {
    /// Must be `true`.
    pub confirm: bool,
}

/// `GET /v1/quarantine` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct QuarantineList {
    /// Items.
    pub items: Vec<QuarantineItem>,
    /// Bytes used.
    pub used: Bytes,
    /// Quota.
    pub quota: Bytes,
}

/// A configured vs observed limit mismatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct LimitMismatch {
    /// Limit name (e.g. `stream_max_length`).
    pub field: String,
    /// Configured value.
    pub configured: String,
    /// Observed behavior.
    pub observed: String,
}

/// `GET /v1/limits` response: verified effective limits (design 17.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct EffectiveLimits {
    /// Configured limits.
    pub configured: AvLimits,
    /// Limits observed by probing with fixtures.
    pub observed: AvLimits,
    /// Probe time.
    pub verified_at: UtcTimestamp,
    /// ClamAV engine version.
    pub clamav_version: String,
    /// Signature version.
    pub signature_version: String,
    /// Mismatches (block qualification).
    pub mismatches: Vec<LimitMismatch>,
}

impl EffectiveLimits {
    /// True when the observed behavior matches the configuration.
    pub fn verified(&self) -> bool {
        self.mismatches.is_empty() && self.configured == self.observed
    }

    /// AV-002: the 32 MiB performance fixture must be below the verified
    /// limit for proxy profiles to be allowed.
    pub fn allows_proxy_profiles(&self) -> bool {
        self.verified() && self.observed.effective() > Bytes::from_mib(32)
    }
}

/// One `pkg audit` finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct PkgVulnerability {
    /// Package.
    pub package: String,
    /// Installed version.
    pub version: String,
    /// VuXML ID.
    pub vuxml_id: String,
    /// CVEs.
    pub cves: Vec<String>,
    /// Description.
    pub description: String,
}

/// `POST /v1/pkg/audit` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct PkgAuditReport {
    /// Run time.
    pub ran_at: UtcTimestamp,
    /// Findings.
    pub vulnerable: Vec<PkgVulnerability>,
}

/// A DHCPv4 lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct Lease4 {
    /// Network name.
    pub network: String,
    /// MAC.
    pub mac: MacAddr,
    /// Address.
    pub ip: Ipv4Addr,
    /// Host name.
    pub hostname: Option<String>,
    /// Client identifier (hex).
    pub client_id: Option<String>,
    /// Expiry.
    pub expires_at: UtcTimestamp,
}

/// A DHCPv6 lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct Lease6 {
    /// Network name.
    pub network: String,
    /// DUID (hex).
    pub duid: String,
    /// IAID.
    pub iaid: u32,
    /// Address.
    pub ip: Ipv6Addr,
    /// Expiry.
    pub expires_at: UtcTimestamp,
}

/// A static mapping with its network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct StaticMap {
    /// Network name.
    pub network: String,
    /// Mapping.
    pub reservation: Reservation,
}

/// `GET /v1/leases` response (fallback profile and client binding).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct Leases {
    /// Collection time.
    pub collected_at: UtcTimestamp,
    /// DHCPv4 leases.
    pub dhcp4: Vec<Lease4>,
    /// DHCPv6 leases.
    pub dhcp6: Vec<Lease6>,
    /// Static maps.
    pub static_maps: Vec<StaticMap>,
    /// WAN DHCPv4 client identifier in use (reused by the fallback).
    pub wan_client_id: Option<String>,
    /// WAN DHCPv6 DUID in use (reused by the fallback).
    pub wan_duid: Option<String>,
}

impl Leases {
    /// Leases still valid at `now`.
    pub fn active4(&self, now: UtcTimestamp) -> impl Iterator<Item = &Lease4> {
        self.dhcp4.iter().filter(move |l| l.expires_at > now)
    }
}

/// `POST /v1/probe/arm` body (design 15.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeArm {
    /// Client addresses added to `vop_probe_clients`.
    pub client_addrs: Vec<IpAddr>,
    /// 128-bit nonce, 32 lowercase hex characters.
    pub nonce: String,
    /// Lifetime in seconds (≤ 900).
    pub ttl_secs: u32,
    /// CA generation to sign the probe leaf with (`None` = active).
    pub ca_generation: Option<u32>,
}

/// Maximum probe lifetime: 15 minutes. Shared with configuration
/// validation (`enrollment.probe_ttl_secs`), so every valid configuration
/// arms a valid probe.
pub const PROBE_MAX_TTL_SECS: u32 = vop_domain::config::PROBE_TTL_MAX_SECS;

impl ProbeArm {
    /// Validates the arming request.
    pub fn validate(&self) -> Result<(), GuestContractError> {
        if self.client_addrs.is_empty() {
            return Err(GuestContractError::InvalidProbe("no client address".into()));
        }
        if self
            .client_addrs
            .iter()
            .any(|a| a.is_unspecified() || a.is_loopback() || a.is_multicast())
        {
            return Err(GuestContractError::InvalidProbe("invalid client address".into()));
        }
        if self.nonce.len() != 32 || !self.nonce.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return Err(GuestContractError::InvalidProbe("nonce must be 128-bit lowercase hex".into()));
        }
        if self.ttl_secs == 0 || self.ttl_secs > PROBE_MAX_TTL_SECS {
            return Err(GuestContractError::InvalidProbe("ttl must be 1–900 s".into()));
        }
        Ok(())
    }
}

/// A network on which the enrollment page is served.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollPageNetwork {
    /// Network name.
    pub name: String,
    /// Guest interface.
    pub interface: String,
    /// Gateway address the page binds to.
    pub gateway: IpAddr,
}

/// A file served on the enrollment page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollPageFile {
    /// File name (no directories).
    pub name: String,
    /// Base64 content.
    pub content_b64: String,
    /// Hex SHA-256 of the content.
    pub sha256: String,
}

/// Markers of private key material that must never be served (AT-34).
pub const PRIVATE_KEY_MARKERS: [&str; 3] = ["PRIVATE KEY-----", "BEGIN OPENSSH PRIVATE", "PuTTY-User-Key-File"];

impl EnrollPageFile {
    /// Builds a file entry from raw content.
    pub fn from_bytes(name: &str, content: &[u8]) -> Self {
        EnrollPageFile {
            name: name.to_owned(),
            content_b64: base64::engine::general_purpose::STANDARD.encode(content),
            sha256: hex::encode(Sha256::digest(content)),
        }
    }

    /// Decodes and checks the file: safe name, hash match, no private key.
    pub fn decode_checked(&self) -> Result<Vec<u8>, GuestContractError> {
        let err = |reason: &str| GuestContractError::InvalidFile {
            name: self.name.clone(),
            reason: reason.to_owned(),
        };
        let name_ok = !self.name.is_empty()
            && self.name.len() <= 128
            && !self.name.starts_with('.')
            && self
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
        if !name_ok {
            return Err(err("unsafe file name"));
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&self.content_b64)
            .map_err(|_| err("invalid base64"))?;
        if hex::encode(Sha256::digest(&bytes)) != self.sha256.to_ascii_lowercase() {
            return Err(err("SHA-256 mismatch"));
        }
        let text = String::from_utf8_lossy(&bytes);
        if PRIVATE_KEY_MARKERS.iter().any(|m| text.contains(m)) {
            return Err(err("contains private key material"));
        }
        Ok(bytes)
    }
}

/// `PUT /v1/enroll-page` body (design 16.2.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollPageUpdate {
    /// Serve the page.
    pub enabled: bool,
    /// Networks (only operator-selected protected networks).
    pub networks: Vec<EnrollPageNetwork>,
    /// Port.
    pub port: u16,
    /// Files of the active (and `next`) enrollment package.
    pub files: Vec<EnrollPageFile>,
    /// Automatic switch-off time.
    pub disable_at: Option<UtcTimestamp>,
}

impl EnrollPageUpdate {
    /// Validates the update, including every file.
    pub fn validate(&self) -> Result<(), GuestContractError> {
        if self.enabled && self.networks.is_empty() {
            return Err(GuestContractError::InvalidEnrollPage("enabled without networks".into()));
        }
        if self.port == 0 {
            return Err(GuestContractError::InvalidEnrollPage("port 0".into()));
        }
        for n in &self.networks {
            let iface = n.interface.to_ascii_lowercase();
            if iface == "vtnet0" || iface == "vtnet2" || iface.starts_with("vtnet0_") || iface == "wan" {
                return Err(GuestContractError::InvalidEnrollPage(format!(
                    "{} is a WAN or management interface",
                    n.interface
                )));
            }
        }
        let mut names = std::collections::BTreeSet::new();
        for f in &self.files {
            f.decode_checked()?;
            if !names.insert(&f.name) {
                return Err(GuestContractError::InvalidFile {
                    name: f.name.clone(),
                    reason: "duplicate".into(),
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::json_round_trip;
    use proptest::prelude::*;
    use vop_domain::cache::{CacheEntryState, Freshness};
    use vop_domain::security::InspectionOutcome;

    #[test]
    fn owned_xpaths() {
        for ok in ["interfaces/wan", "interfaces/opt12", "OPNsense/IDS", "system/ssh", "nat/rule"] {
            assert!(is_owned_xpath(ok), "{ok}");
        }
        for bad in ["interfaces/opt", "interfaces/optx", "system/users", "", "OPNsense/IDS/x"] {
            assert!(!is_owned_xpath(bad), "{bad}");
        }
        let s = XmlSection { xpath: "unbound".into(), xml: "<unbound><enable>1</enable></unbound>".into() };
        s.validate().expect("ok");
        assert!(XmlSection { xpath: "system/user".into(), xml: s.xml.clone() }.validate().is_err());
        assert!(XmlSection { xpath: "unbound".into(), xml: "text".into() }.validate().is_err());
        assert!(XmlSection { xpath: "unbound".into(), xml: "<!DOCTYPE x [<!ENTITY a 'b'>]><x/>".into() }.validate().is_err());
    }

    #[test]
    fn config_apply_and_configctl() {
        let a = ConfigctlAction::new("interface", "reconfigure", &["vtnet1_vlan20"]);
        assert_eq!(a.command_line(), "configctl interface reconfigure vtnet1_vlan20");
        a.validate().expect("ok");
        for bad in [ConfigctlAction::new("filter", "reload;rm", &[]), ConfigctlAction::new("x", "y", &["-f"]), ConfigctlAction::new("", "y", &[])] {
            assert!(bad.validate().is_err());
        }
        let apply = ConfigApply {
            sections: vec![XmlSection { xpath: "vlans".into(), xml: "<vlans/>".into() }],
            reloads: vec![a, ConfigctlAction::new("filter", "reload", &[])],
        };
        apply.validate().expect("ok");
        let back: ConfigApply = serde_json::from_str(&serde_json::to_string(&apply).expect("s")).expect("d");
        assert_eq!(back, apply);
        let bad = ConfigApply { sections: vec![XmlSection { xpath: "system/user".into(), xml: "<x/>".into() }], reloads: vec![] };
        assert!(matches!(bad.validate(), Err(GuestContractError::XpathNotOwned(_))));
        let r = ConfigApplyResult {
            applied: false,
            backup: "/conf/backup/config-1.xml".into(),
            reloads: vec![ReloadResult { action: "configctl filter reload".into(), ok: false, detail: "x".into() }],
            rolled_back: true,
        };
        assert_eq!(serde_json::from_str::<ConfigApplyResult>(&serde_json::to_string(&r).expect("s")).expect("d"), r);
    }

    #[test]
    fn aliases() {
        for ok in ["vop_enrolled4", "vop_inspect_down6", "vop_x"] {
            validate_alias_name(ok).expect(ok);
        }
        for bad in ["vop_", "enrolled", "vop_Enrolled", "vop_a-b", "vop_aaaaaaaaaaaaaaaaaaaaaaaaaaaa"] {
            assert!(validate_alias_name(bad).is_err(), "{bad}");
        }
        let u = AliasUpdate { name: "vop_enrolled4".into(), entries: vec!["192.168.1.10/32".parse().expect("n")], persist: true, kill_removed_states: true };
        u.validate().expect("ok");
        assert_eq!(serde_json::from_str::<AliasUpdate>(&serde_json::to_string(&u).expect("s")).expect("d"), u);
    }

    #[test]
    fn health() {
        let h = GuestHealth {
            collected_at: UtcTimestamp(1),
            services: vec![
                ServiceHealth { name: GuestServiceName::Squid, running: true, detail: String::new() },
                ServiceHealth { name: GuestServiceName::Clamd, running: false, detail: "down".into() },
            ],
            pf_enabled: true,
            pf_states: 1234,
            interfaces: vec![IfaceCarrier { name: "vtnet0".into(), carrier: true, speed_mbps: Some(10_000) }],
            disks: vec![DiskUse { mount: "/".into(), total: Bytes::from_gib(40), used: Bytes::from_gib(3) }],
            bundle_version: "0.1.0".into(),
            freebsd_version: "15.0".into(),
            opnsense_version: "26.7".into(),
        };
        assert_eq!(h.down_services(), vec![GuestServiceName::Clamd]);
        assert!(h.is_running(GuestServiceName::Squid));
        assert!(!h.is_running(GuestServiceName::Clamd));
        assert!(!h.is_running(GuestServiceName::Pf));
        json_round_trip(&h);
    }

    fn rec(source: StreamSource, inode: u64, offset: u64, kind: StreamKind) -> StreamRecord {
        StreamRecord { source, inode, offset, kind, payload: "{}".into() }
    }

    #[test]
    fn checkpoint_resume_and_dedupe() {
        let mut c = Checkpoint::default();
        let a = rec(StreamSource::EveNetwork, 10, 100, StreamKind::Data);
        assert!(!c.is_duplicate(&a));
        assert!(c.advance(&a));
        assert!(c.is_duplicate(&a));
        assert!(!c.advance(&a));
        assert!(!c.advance(&rec(StreamSource::EveNetwork, 10, 50, StreamKind::Data)));
        assert!(c.advance(&rec(StreamSource::EveNetwork, 10, 200, StreamKind::Data)));
        // Rotation: a new inode resets the offset.
        assert!(c.advance(&rec(StreamSource::EveNetwork, 11, 5, StreamKind::Data)));
        assert!(!c.advance(&rec(StreamSource::SquidAccess, 1, 1, StreamKind::Heartbeat)));
        assert!(c.advance(&rec(StreamSource::SquidAccess, 3, 7, StreamKind::Rotated)));
        let q = c.to_query();
        assert_eq!(q, "eve_network:11:5,squid_access:3:7");
        assert_eq!(Checkpoint::from_query(&q), c);
        assert_eq!(Checkpoint::from_query("bogus:1:2,eve_payload:x:1,eve_payload:1,ndp:4:5:6,,ndp:1:2").positions.len(), 1);
        json_round_trip(&c);
        assert_eq!(a.position_key(), "eve_network:10:100");
        json_round_trip(&a);
    }

    #[test]
    fn inventory_quarantine_limits_audit_leases() {
        let obj = CacheObject {
            key_hash: "k".into(),
            sanitized_url: "https://e/f.iso".into(),
            origin_host: "e".into(),
            name: "f.iso".into(),
            size: Bytes(5),
            first_retrieved: UtcTimestamp(1),
            last_request: None,
            last_hit: None,
            requests: 1,
            hits: 0,
            tracking_since: UtcTimestamp(1),
            freshness: Freshness::Unknown,
            inspection: InspectionOutcome::Clean,
            verdict_versions: None,
            state: CacheEntryState::Reusable,
            residency_verified_at: Some(UtcTimestamp(2)),
        };
        json_round_trip(&CacheInventoryPage { objects: vec![obj], next_cursor: Some("c2".into()), generated_at: UtcTimestamp(3), complete: false });
        json_round_trip(&QuarantineList { items: vec![], used: Bytes(0), quota: Bytes::from_gib(10) });
        let rm = CacheRemove { keys: vec!["k".into()] };
        assert_eq!(serde_json::from_str::<CacheRemove>(&serde_json::to_string(&rm).expect("s")).expect("d"), rm);
        let pa = CachePurgeAll { confirm: true };
        assert_eq!(serde_json::from_str::<CachePurgeAll>(&serde_json::to_string(&pa).expect("s")).expect("d"), pa);

        let l = AvLimits::proposal(Bytes::from_mib(100));
        let mut e = EffectiveLimits {
            configured: l.clone(),
            observed: l.clone(),
            verified_at: UtcTimestamp(1),
            clamav_version: "1.5".into(),
            signature_version: "27000".into(),
            mismatches: vec![],
        };
        assert!(e.verified() && e.allows_proxy_profiles());
        e.observed = AvLimits::proposal(Bytes::ZERO);
        assert!(!e.verified());
        e.observed = l;
        e.mismatches.push(LimitMismatch { field: "max_file_size".into(), configured: "1".into(), observed: "2".into() });
        assert!(!e.allows_proxy_profiles());
        json_round_trip(&e);

        json_round_trip(&PkgAuditReport {
            ran_at: UtcTimestamp(1),
            vulnerable: vec![PkgVulnerability { package: "squid".into(), version: "6".into(), vuxml_id: "x".into(), cves: vec!["CVE-1".into()], description: "d".into() }],
        });
        let leases = Leases {
            collected_at: UtcTimestamp(10),
            dhcp4: vec![
                Lease4 { network: "LAN".into(), mac: "02:00:00:00:00:01".parse().expect("m"), ip: "192.168.1.100".parse().expect("a"), hostname: None, client_id: None, expires_at: UtcTimestamp(5) },
                Lease4 { network: "LAN".into(), mac: "02:00:00:00:00:02".parse().expect("m"), ip: "192.168.1.101".parse().expect("a"), hostname: Some("pc".into()), client_id: Some("01ab".into()), expires_at: UtcTimestamp(50) },
            ],
            dhcp6: vec![Lease6 { network: "LAN".into(), duid: "0001".into(), iaid: 1, ip: "fd00::5".parse().expect("a"), expires_at: UtcTimestamp(50) }],
            static_maps: vec![StaticMap {
                network: "LAN".into(),
                reservation: Reservation { mac: "02:00:00:00:00:03".parse().expect("m"), ip: "192.168.1.5".parse().expect("a"), hostname: None, duid: None, ipv6: None },
            }],
            wan_client_id: Some("01".into()),
            wan_duid: None,
        };
        assert_eq!(leases.active4(UtcTimestamp(10)).count(), 1);
        json_round_trip(&leases);
    }

    #[test]
    fn probe_arm_validation() {
        let ok = ProbeArm { client_addrs: vec!["192.168.1.10".parse().expect("a")], nonce: "0123456789abcdef0123456789abcdef".into(), ttl_secs: 900, ca_generation: Some(2) };
        ok.validate().expect("ok");
        assert_eq!(serde_json::from_str::<ProbeArm>(&serde_json::to_string(&ok).expect("s")).expect("d"), ok);
        let mut p = ok.clone();
        p.client_addrs.clear();
        assert!(p.validate().is_err());
        let mut p = ok.clone();
        p.client_addrs = vec!["127.0.0.1".parse().expect("a")];
        assert!(p.validate().is_err());
        let mut p = ok.clone();
        p.nonce = "0123456789ABCDEF0123456789abcdef".into();
        assert!(p.validate().is_err());
        let mut p = ok.clone();
        p.ttl_secs = 901;
        assert!(p.validate().is_err());
        // The largest probe lifetime a valid configuration allows arms a
        // valid probe, and the smallest too.
        let mut cfg = vop_domain::config::DesiredConfig::default();
        for ttl in [vop_domain::config::PROBE_TTL_MIN_SECS, vop_domain::config::PROBE_TTL_MAX_SECS] {
            cfg.enrollment.probe_ttl_secs = ttl;
            assert!(!cfg.validate().iter().any(|i| i.path == "enrollment.probe_ttl_secs"), "{ttl}");
            ProbeArm { ttl_secs: cfg.enrollment.probe_ttl_secs, ..ok.clone() }.validate().expect("valid probe");
        }
    }

    #[test]
    fn enroll_page_files_and_update() {
        let crt = EnrollPageFile::from_bytes("vOPNsense-CA-1.crt", b"-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n");
        assert_eq!(crt.decode_checked().expect("ok").len(), 58);
        let key = EnrollPageFile::from_bytes("x.pem", b"-----BEGIN RSA PRIVATE KEY-----\n");
        assert!(matches!(key.decode_checked(), Err(GuestContractError::InvalidFile { .. })));
        let mut bad_hash = crt.clone();
        bad_hash.sha256 = "00".repeat(32);
        assert!(bad_hash.decode_checked().is_err());
        let mut bad_b64 = crt.clone();
        bad_b64.content_b64 = "!!!".into();
        assert!(bad_b64.decode_checked().is_err());
        for name in ["../x", "a/b", ".hidden", "", "a b"] {
            let mut f = crt.clone();
            f.name = name.into();
            assert!(f.decode_checked().is_err(), "{name}");
        }
        let lan = EnrollPageNetwork { name: "LAN".into(), interface: "vtnet1".into(), gateway: "192.168.1.1".parse().expect("a") };
        let upd = EnrollPageUpdate { enabled: true, networks: vec![lan.clone()], port: 8089, files: vec![crt.clone()], disable_at: Some(UtcTimestamp(5)) };
        upd.validate().expect("ok");
        assert_eq!(serde_json::from_str::<EnrollPageUpdate>(&serde_json::to_string(&upd).expect("s")).expect("d"), upd);
        let mut u = upd.clone();
        u.networks.clear();
        assert!(u.validate().is_err());
        let mut u = upd.clone();
        u.port = 0;
        assert!(u.validate().is_err());
        for iface in ["vtnet0", "vtnet2", "vtnet0_vlan5", "WAN"] {
            let mut u = upd.clone();
            u.networks = vec![EnrollPageNetwork { interface: iface.into(), ..lan.clone() }];
            assert!(u.validate().is_err(), "{iface}");
        }
        let mut u = upd.clone();
        u.files.push(crt);
        assert!(u.validate().is_err());
        let mut u = upd;
        u.files.push(key);
        assert!(u.validate().is_err());
        assert!(EnrollPageUpdate { enabled: false, networks: vec![], port: 8089, files: vec![], disable_at: None }.validate().is_ok());
    }

    proptest! {
        #[test]
        fn prop_checkpoint_never_regresses(records in proptest::collection::vec((0u8..3, 1u64..3, 0u64..1000), 0..50)) {
            let mut c = Checkpoint::default();
            for (s, inode, offset) in records {
                let src = [StreamSource::EveNetwork, StreamSource::Filterlog, StreamSource::Ndp][s as usize];
                let r = rec(src, inode, offset, StreamKind::Data);
                let before = c.positions.get(&src).copied();
                let advanced = c.advance(&r);
                let after = c.positions.get(&src).copied();
                if let (Some(b), Some(a)) = (before, after) && b.inode == a.inode {
                    prop_assert!(a.offset >= b.offset);
                }
                prop_assert!(c.is_duplicate(&r));
                prop_assert_eq!(advanced, before != after);
            }
            prop_assert_eq!(Checkpoint::from_query(&c.to_query()), c);
        }
    }
}
