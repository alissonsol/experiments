//! Requirements: PRE-003, NET-004, NET-005, FAIL-002, FAIL-004, LOG-003, PXY-001, PXY-002, AV-002, AV-005, PRX-003, CERT-002, CERT-004, PRE-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4216f2d2-c2d9-44da-9da9-82a3d1272efd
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
//!   probe arming and the LAN enrollment page;
//! * `POST /v1/files` — [`GuestFileWriteRequest`]: atomic writes of
//!   allowlisted guest files ([`GuestFileTarget`], a closed set; the
//!   controller never names a path);
//! * `POST /v1/pf/kill-states` — [`PfKillStates`];
//! * `POST /v1/cache/admission` — [`CacheAdmission`] (cache admission
//!   allow/stop pushed to the Squid ACL helper);
//! * `POST /v1/cache/purge` — [`CachePurgeRequest`] (selected objects by
//!   method and URL, or everything) with a per-target outcome; the legacy
//!   [`CachePurgeAll`] body (`{"confirm":true}`) is still accepted as
//!   [`CachePurgeRequest::All`];
//! * `GET|PUT /v1/trust/inspection-ca` — [`InspectionTrustUpdate`]: the
//!   inspection CA certificates and signing key in the OPNsense trust
//!   store, key removal on compromise ([`trust`]);
//! * `GET /v1/ids/rules` — [`IdsRuleFiles`]; `GET /v1/versions` —
//!   [`GuestContentVersions`]; `GET /v1/config/export` — [`ConfigExport`]
//!   ([`content`]);
//! * [`LEASE_NEVER_EXPIRES`] — expiry of infinite leases;
//! * [`NdpObservation`] — payload of stream source `ndp`;
//! * [`cache_key_hash`] — the single definition of the cache object
//!   identity shared by `vop-cache`, `vop-icapd` and `vop-guestd`.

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

pub mod content;
pub mod trust;

pub use content::{
    AvSignatureVersion, ConfigExport, ConfigExportQuery, GuestContentVersions, IdsRuleFile,
    IdsRuleFiles, IdsRulesetVersion,
};
pub use trust::{
    InspectionCaCert, InspectionCaEntry, InspectionCaKey, InspectionTrustResult,
    InspectionTrustStatus, InspectionTrustUpdate, inspection_ca_refid,
};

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
    /// Purge ([`super::CachePurgeRequest`]: selected objects or the whole
    /// cache; the legacy [`super::CachePurgeAll`] body is accepted too).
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
    /// Allowlisted guest file writes ([`super::GuestFileWriteRequest`]).
    pub const FILES: &str = "/v1/files";
    /// pf state kill by source ([`super::PfKillStates`]).
    pub const PF_KILL_STATES: &str = "/v1/pf/kill-states";
    /// Cache admission push ([`super::CacheAdmission`]).
    pub const CACHE_ADMISSION: &str = "/v1/cache/admission";
    /// Inspection CA trust store: `GET` → [`super::InspectionTrustStatus`],
    /// `PUT` [`super::InspectionTrustUpdate`] → [`super::InspectionTrustResult`].
    pub const INSPECTION_CA: &str = "/v1/trust/inspection-ca";
    /// Network IDS rule files ([`super::IdsRuleFiles`]).
    pub const IDS_RULES: &str = "/v1/ids/rules";
    /// IDS ruleset and ClamAV signature versions ([`super::GuestContentVersions`]).
    pub const VERSIONS: &str = "/v1/versions";
    /// `config.xml` export ([`super::ConfigExport`]; query
    /// [`super::ConfigExportQuery`]).
    pub const CONFIG_EXPORT: &str = "/v1/config/export";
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
    /// Guest file write rejected.
    #[error("guest file {target} rejected: {reason}")]
    InvalidFileWrite {
        /// Target name.
        target: String,
        /// Reason.
        reason: String,
    },
    /// pf state kill request invalid.
    #[error("invalid state kill: {0}")]
    InvalidKillStates(String),
    /// Cache purge request invalid.
    #[error("invalid cache purge: {0}")]
    InvalidPurge(String),
    /// Inspection CA trust update invalid.
    #[error("invalid inspection CA trust update: {0}")]
    InvalidTrust(String),
    /// IDS rule files invalid.
    #[error("invalid IDS rule files: {0}")]
    InvalidRuleFiles(String),
    /// config.xml export request or document invalid.
    #[error("invalid config export: {0}")]
    InvalidExport(String),
}

/// `config.xml` paths owned by vOPNsense (design 11.4). `interfaces/opt*`
/// is matched as a prefix. `gateways`, `staticroutes`, `ppps` and
/// `OPNsense/unboundplus` are rendered by `vop-opnsense` for OPNsense 26.x
/// (WAN gateways, route-to gateway items, PPPoE, the Unbound MVC model)
/// and must be replaceable at runtime (a VLAN change alters Unbound's
/// active interfaces).
pub const OWNED_XPATHS: [&str; 23] = [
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
    "gateways",
    "staticroutes",
    "ppps",
    "OPNsense/unboundplus",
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
        if !(t.starts_with('<') && t.ends_with('>'))
            || t.contains("<!DOCTYPE")
            || t.contains("<!ENTITY")
        {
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
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        && !t.starts_with('-')
}

/// An argument may also name a template directory (`template reload
/// OPNsense/Proxy`): `/` between non-empty components, none of them `.` or
/// `..`.
fn configctl_arg_ok(t: &str) -> bool {
    t.len() <= 64
        && t.split('/')
            .all(|c| configctl_token_ok(c) && c != "." && c != "..")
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
    /// option injection); arguments may be `/`-separated paths of such
    /// tokens without `.`/`..` components (template names).
    pub fn validate(&self) -> Result<(), GuestContractError> {
        for t in [&self.service, &self.action] {
            if !configctl_token_ok(t) {
                return Err(GuestContractError::InvalidConfigctl(t.clone()));
            }
        }
        for t in &self.args {
            if !configctl_arg_ok(t) {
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
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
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
    /// Independent Squid cache storage and admission probe.
    SquidCache,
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
            let (Some(s), Some(i), Some(o), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let Ok(source) =
                serde_json::from_value::<StreamSource>(serde_json::Value::String(s.to_owned()))
            else {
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

/// Legacy whole-cache form of the `POST /v1/cache/purge` body
/// (`{"confirm":true}`). The endpoint's body type is
/// [`CachePurgeRequest`], which deserializes this form as
/// [`CachePurgeRequest::All`] (typed confirmation is enforced by the
/// controller).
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
    /// How each observed limit was established (AV-002). Absent in older
    /// reports: every field is then [`LimitProvenance::Unverified`].
    #[serde(default)]
    pub provenance: AvLimitsProvenance,
    /// Archive and file formats the scanner reports as supported (AV-002),
    /// e.g. `zip`, `gzip`, `rar`, `pdf`.
    #[serde(default)]
    pub supported_formats: Vec<String>,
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

    /// True when every observed limit was established by a probe.
    pub fn fully_probed(&self) -> bool {
        self.provenance.unprobed_fields().is_empty()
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

/// Expiry reported for leases without an end (infinite DHCP leases,
/// static assignments): 9999-12-31T23:59:59Z. `vop-guestd` (lease reader)
/// and `vopnsense-privileged` (fallback lease export) use this value.
pub const LEASE_NEVER_EXPIRES: UtcTimestamp = UtcTimestamp::from_millis(253_402_300_799_000);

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
    /// IAID of the WAN DHCPv6 IA_NA (OPNsense `dhcp6c` default 0; reused
    /// by the fallback).
    #[serde(default)]
    pub wan_iaid_na: u32,
    /// IAID of the WAN DHCPv6 IA_PD (OPNsense `dhcp6c` default 0; reused
    /// by the fallback).
    #[serde(default)]
    pub wan_iaid_pd: u32,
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
            return Err(GuestContractError::InvalidProbe(
                "invalid client address".into(),
            ));
        }
        if self.nonce.len() != 32
            || !self
                .nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(GuestContractError::InvalidProbe(
                "nonce must be 128-bit lowercase hex".into(),
            ));
        }
        if self.ttl_secs == 0 || self.ttl_secs > PROBE_MAX_TTL_SECS {
            return Err(GuestContractError::InvalidProbe(
                "ttl must be 1–900 s".into(),
            ));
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
pub const PRIVATE_KEY_MARKERS: [&str; 3] = [
    "PRIVATE KEY-----",
    "BEGIN OPENSSH PRIVATE",
    "PuTTY-User-Key-File",
];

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

/// Listener confirmation for GET and PUT /v1/enroll-page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestEnrollPageStatus {
    /// Serving requested and deadline not reached.
    pub enabled: bool,
    /// Actual bound gateway socket addresses.
    pub listening: Vec<String>,
    /// Published file names.
    pub files: Vec<String>,
    /// Automatic switch-off deadline if configured.
    pub disable_at: Option<UtcTimestamp>,
    /// Binding or listener failures.
    pub errors: Vec<String>,
    /// Older guests serve only the file listing.
    #[serde(default)]
    pub setup_ready: bool,
}

/// Public settings for the LAN client setup page. The listener supplies
/// the gateway address, independent of the HTTP Host header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollPageSetup {
    /// Current signing CA, independent of package order during rotation.
    pub active_generation: u32,
    /// Appliance-only host used to check browser trust.
    pub probe_host: String,
    /// Offer a PAC file only when explicit proxying is enabled.
    pub explicit_port: Option<u16>,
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
    /// Absent on controllers predating guided enrollment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup: Option<EnrollPageSetup>,
    /// Automatic switch-off time.
    pub disable_at: Option<UtcTimestamp>,
}

impl EnrollPageUpdate {
    /// Validates the update, including every file.
    pub fn validate(&self) -> Result<(), GuestContractError> {
        if self.enabled && self.networks.is_empty() {
            return Err(GuestContractError::InvalidEnrollPage(
                "enabled without networks".into(),
            ));
        }
        if self.port == 0 {
            return Err(GuestContractError::InvalidEnrollPage("port 0".into()));
        }
        if let Some(setup) = &self.setup
            && (!self.enabled
                || setup.active_generation == 0
                || !vop_domain::validation::is_valid_hostname(&setup.probe_host)
                || setup.explicit_port == Some(0)
                || setup.explicit_port == Some(self.port))
        {
            return Err(GuestContractError::InvalidEnrollPage(
                "invalid enrollment settings or proxy port".into(),
            ));
        }
        for n in &self.networks {
            let iface = n.interface.to_ascii_lowercase();
            if iface == "vtnet0"
                || iface == "vtnet2"
                || iface.starts_with("vtnet0_")
                || iface == "wan"
            {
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

// ------------------------------------------------------- limit provenance

/// How one effective AV limit was established (AV-002).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, TS, utoipa::ToSchema,
)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum LimitProvenance {
    /// Confirmed by a fixture probe at `at` (limit scans, limit + 1 is
    /// enforced).
    Probed {
        /// Probe time.
        #[schema(value_type = i64)]
        at: UtcTimestamp,
    },
    /// Read from the effective scanner configuration, not probed.
    Configured,
    /// Neither probed nor read back.
    #[default]
    Unverified,
}

impl LimitProvenance {
    /// True for [`LimitProvenance::Probed`].
    pub fn is_probed(&self) -> bool {
        matches!(self, LimitProvenance::Probed { .. })
    }
}

/// Per-field provenance of [`AvLimits`] (same field names).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, TS, utoipa::ToSchema,
)]
#[serde(default)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct AvLimitsProvenance {
    /// `StreamMaxLength`.
    pub stream_max_length: LimitProvenance,
    /// `MaxScanSize`.
    pub max_scan_size: LimitProvenance,
    /// `MaxFileSize`.
    pub max_file_size: LimitProvenance,
    /// `MaxRecursion`.
    pub max_recursion: LimitProvenance,
    /// `MaxFiles`.
    pub max_files: LimitProvenance,
    /// `MaxEmbeddedPE`.
    pub max_embedded_pe: LimitProvenance,
    /// `MaxScanTime`.
    pub max_scan_time_ms: LimitProvenance,
}

impl AvLimitsProvenance {
    /// Every field with the same provenance.
    pub fn uniform(p: LimitProvenance) -> Self {
        AvLimitsProvenance {
            stream_max_length: p,
            max_scan_size: p,
            max_file_size: p,
            max_recursion: p,
            max_files: p,
            max_embedded_pe: p,
            max_scan_time_ms: p,
        }
    }

    /// `(field name, provenance)` pairs in declaration order.
    pub fn fields(&self) -> [(&'static str, LimitProvenance); 7] {
        [
            ("stream_max_length", self.stream_max_length),
            ("max_scan_size", self.max_scan_size),
            ("max_file_size", self.max_file_size),
            ("max_recursion", self.max_recursion),
            ("max_files", self.max_files),
            ("max_embedded_pe", self.max_embedded_pe),
            ("max_scan_time_ms", self.max_scan_time_ms),
        ]
    }

    /// Names of the fields that were not probed.
    pub fn unprobed_fields(&self) -> Vec<&'static str> {
        self.fields()
            .into_iter()
            .filter(|(_, p)| !p.is_probed())
            .map(|(n, _)| n)
            .collect()
    }
}

// --------------------------------------------------------------- cache key

/// The cache object identity (`CacheObject::key_hash`, `ObjectVerdict`
/// key): lowercase hex SHA-256 of `"<METHOD> <absolute URL>"`, with the
/// method trimmed and uppercased, `HEAD` mapped to `GET` (Squid stores both
/// under the GET key) and the URL trimmed. `vop-cache`, `vop-icapd` and
/// `vop-guestd` must all use this function so verdict enrichment and the
/// purge-on-stale-verdict join match.
pub fn cache_key_hash(method: &str, absolute_url: &str) -> String {
    let m = method.trim().to_ascii_uppercase();
    let m = if m == "HEAD" { "GET" } else { m.as_str() };
    hex::encode(Sha256::digest(
        format!("{m} {}", absolute_url.trim()).as_bytes(),
    ))
}

/// True if `s` has the shape of a [`cache_key_hash`] (64 lowercase hex).
pub fn is_cache_key_hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// ------------------------------------------------------------------- NDP

/// One NDP neighbor entry observed in the guest: the JSON payload of a
/// [`StreamRecord`] with source [`StreamSource::Ndp`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdpObservation {
    /// Network name where the entry was seen.
    pub network: String,
    /// IPv6 address.
    pub address: Ipv6Addr,
    /// Link-layer address.
    pub mac: MacAddr,
    /// Observation time (guest clock).
    pub seen_at: UtcTimestamp,
}

// ------------------------------------------------------------ file writes

/// Serde helper: bytes as standard base64 in JSON.
mod b64 {
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        base64::engine::general_purpose::STANDARD
            .decode(text.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}

/// Content check applied to a [`GuestFileTarget`] besides the generic ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContentKind {
    /// UTF-8 text.
    Text,
    /// A JSON object.
    JsonObject,
    /// Hex key material (≥ 64 hex digits, optional trailing newline).
    HexKey,
    /// A SHA-256 fingerprint (64 hex digits, colons allowed).
    Fingerprint,
    /// A Suricata rule file: key markers are allowed only inside short
    /// `content:`/`pcre:` pattern values of rule lines, where they are
    /// detection patterns (ET Open matches on `PuTTY-User-Key-File` and
    /// PEM key headers), never elsewhere.
    SuricataRules,
}

/// Suricata rule actions (a rule line starts with one, optionally
/// commented out with `#`).
const RULE_ACTIONS: [&str; 7] = [
    "alert",
    "drop",
    "pass",
    "reject",
    "rejectsrc",
    "rejectdst",
    "rejectboth",
];

/// True when `line` is a (possibly commented-out) Suricata rule: an
/// action keyword, a space and a parenthesized option list.
fn is_rule_line(line: &str) -> bool {
    let l = line.trim_start().trim_start_matches('#').trim_start();
    let Some((action, rest)) = l.split_once(' ') else {
        return false;
    };
    RULE_ACTIONS.contains(&action) && rest.contains('(') && rest.trim_end().ends_with(')')
}

/// Longest run of base64 characters a pattern value of a rule line may
/// hold. Detection patterns are short; a key body is not.
const MAX_RULE_BASE64_RUN: usize = 200;

/// Splits a rule line into the text outside pattern values and the
/// pattern values (the quoted values of `content:` and `pcre:` options,
/// `\"` escapes honoured). `None` when a quoted value is unterminated.
fn split_rule_patterns(line: &str) -> Option<(String, Vec<String>)> {
    let mut outside = String::with_capacity(line.len());
    let mut values = Vec::new();
    let mut rest = line;
    loop {
        let next = ["content:", "pcre:"]
            .iter()
            .filter_map(|k| rest.find(k).map(|i| (i, k.len())))
            .min();
        let Some((i, klen)) = next else {
            outside.push_str(rest);
            return Some((outside, values));
        };
        outside.push_str(&rest[..i + klen]);
        let after = &rest[i + klen..];
        let trimmed = after.trim_start();
        let Some(body) = trimmed.strip_prefix('"') else {
            rest = after;
            continue;
        };
        let mut end = None;
        let mut escaped = false;
        for (j, c) in body.char_indices() {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => {
                    end = Some(j);
                    break;
                }
                _ => {}
            }
        }
        let j = end?;
        values.push(body[..j].to_owned());
        rest = &body[j + 1..];
    }
}

fn longest_base64_run(t: &str) -> usize {
    let mut best = 0;
    let mut cur = 0;
    for b in t.bytes() {
        if b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=' {
            cur += 1;
            best = best.max(cur);
        } else {
            cur = 0;
        }
    }
    best
}

/// True when a rule line carries key material: a marker outside the
/// `content:`/`pcre:` pattern values, or a pattern value with a marker
/// that also holds a base64 run longer than [`MAX_RULE_BASE64_RUN`] (a
/// key body rather than a detection pattern).
fn rule_line_has_key(line: &str, marked: impl Fn(&str) -> bool) -> bool {
    let Some((outside, values)) = split_rule_patterns(line) else {
        return marked(line);
    };
    marked(&outside)
        || values
            .iter()
            .any(|v| marked(v) && longest_base64_run(v) > MAX_RULE_BASE64_RUN)
}

/// True when `text` carries a private key marker; for
/// [`ContentKind::SuricataRules`] a marker is accepted only as (part of)
/// a short `content:`/`pcre:` pattern value of a rule line.
fn has_key_marker(text: &str, kind: ContentKind) -> bool {
    let marked = |t: &str| PRIVATE_KEY_MARKERS.iter().any(|m| t.contains(m));
    match kind {
        ContentKind::SuricataRules => text.lines().any(|l| {
            if is_rule_line(l) {
                rule_line_has_key(l, marked)
            } else {
                marked(l)
            }
        }),
        _ => marked(text),
    }
}

/// Allowlisted guest file destinations (closed set). The guest path is
/// fixed by the contract ([`GuestFileTarget::path`]); a request can never
/// name an arbitrary path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestFileTarget {
    /// Squid include of `vop-proxy` (`pre-auth/50-vopnsense.conf`).
    SquidVopInclude,
    /// SNI no-inspection list of `vop-proxy`.
    SquidNoInspectSni,
    /// Squid cache include of `vop-cache` (`vop_cache.conf`).
    SquidCacheInclude,
    /// Signed-URL pattern list of `vop-cache`.
    SquidSignedUrlList,
    /// Network Suricata (OPNsense IDS) `threshold.config` (SEC-004).
    SuricataThreshold,
    /// Payload Suricata `threshold.config`.
    PayloadSuricataThreshold,
    /// Payload Suricata configuration (`suricata-payload.yaml`).
    PayloadSuricataYaml,
    /// Payload Suricata rule file (`vop-payload.rules`).
    PayloadSuricataRules,
    /// Approved payload drop policy read by `vop-icapd`.
    IcapdDropPolicy,
    /// Current verdict versions (`VerdictVersions` JSON) read by
    /// `vop-icapd`.
    VerdictVersions,
    /// Probe MAC key (hex) read by `vop-icapd`; secret.
    ProbeKey,
    /// Active inspection CA SHA-256 fingerprint read by `vop-icapd`.
    CaFingerprint,
    /// Unbound per-network overrides (`unbound.opnsense.d`).
    UnboundOverrides,
    /// `vop-icapd` configuration.
    IcapdConfig,
}

/// Default size limit of a guest file: 4 MiB.
pub const GUEST_FILE_MAX_LEN: usize = 4 * 1024 * 1024;
/// Size limit of the payload rule file: 32 MiB.
pub const GUEST_RULES_FILE_MAX_LEN: usize = 32 * 1024 * 1024;
/// Total size limit of one [`GuestFileWriteRequest`]: 48 MiB.
pub const GUEST_FILES_TOTAL_MAX_LEN: usize = 48 * 1024 * 1024;
/// Maximum number of files in one request.
pub const GUEST_FILES_MAX_COUNT: usize = 32;

impl GuestFileTarget {
    /// Every target.
    pub const ALL: [GuestFileTarget; 14] = [
        GuestFileTarget::SquidVopInclude,
        GuestFileTarget::SquidNoInspectSni,
        GuestFileTarget::SquidCacheInclude,
        GuestFileTarget::SquidSignedUrlList,
        GuestFileTarget::SuricataThreshold,
        GuestFileTarget::PayloadSuricataThreshold,
        GuestFileTarget::PayloadSuricataYaml,
        GuestFileTarget::PayloadSuricataRules,
        GuestFileTarget::IcapdDropPolicy,
        GuestFileTarget::VerdictVersions,
        GuestFileTarget::ProbeKey,
        GuestFileTarget::CaFingerprint,
        GuestFileTarget::UnboundOverrides,
        GuestFileTarget::IcapdConfig,
    ];

    /// Absolute guest path of the target.
    pub fn path(self) -> &'static str {
        match self {
            GuestFileTarget::SquidVopInclude => "/usr/local/etc/squid/pre-auth/50-vopnsense.conf",
            GuestFileTarget::SquidNoInspectSni => "/usr/local/etc/squid/vop_noinspect_sni.txt",
            GuestFileTarget::SquidCacheInclude => "/usr/local/etc/squid/vop_cache.conf",
            GuestFileTarget::SquidSignedUrlList => "/usr/local/etc/squid/vop_signed_url.txt",
            GuestFileTarget::SuricataThreshold => "/usr/local/etc/suricata/threshold.config",
            GuestFileTarget::PayloadSuricataThreshold => {
                "/usr/local/etc/vopnsense/payload-suricata/threshold.config"
            }
            GuestFileTarget::PayloadSuricataYaml => {
                "/usr/local/vopnsense/etc/suricata-payload.yaml"
            }
            GuestFileTarget::PayloadSuricataRules => {
                "/usr/local/etc/vopnsense/payload-suricata/rules/vop-payload.rules"
            }
            GuestFileTarget::IcapdDropPolicy => "/usr/local/vopnsense/etc/payload-drop-policy.json",
            GuestFileTarget::VerdictVersions => "/var/db/vopnsense/verdict-versions.json",
            GuestFileTarget::ProbeKey => "/usr/local/vopnsense/etc/probe.key",
            GuestFileTarget::CaFingerprint => "/usr/local/vopnsense/etc/inspection-ca.sha256",
            GuestFileTarget::UnboundOverrides => {
                "/usr/local/etc/unbound.opnsense.d/vopnsense-overrides.conf"
            }
            GuestFileTarget::IcapdConfig => crate::names::ICAPD_CONFIG_PATH,
        }
    }

    /// The target whose path is `path`, if any.
    pub fn from_path(path: &str) -> Option<GuestFileTarget> {
        GuestFileTarget::ALL.into_iter().find(|t| t.path() == path)
    }

    /// Stable snake_case name.
    pub fn as_str(self) -> &'static str {
        match self {
            GuestFileTarget::SquidVopInclude => "squid_vop_include",
            GuestFileTarget::SquidNoInspectSni => "squid_no_inspect_sni",
            GuestFileTarget::SquidCacheInclude => "squid_cache_include",
            GuestFileTarget::SquidSignedUrlList => "squid_signed_url_list",
            GuestFileTarget::SuricataThreshold => "suricata_threshold",
            GuestFileTarget::PayloadSuricataThreshold => "payload_suricata_threshold",
            GuestFileTarget::PayloadSuricataYaml => "payload_suricata_yaml",
            GuestFileTarget::PayloadSuricataRules => "payload_suricata_rules",
            GuestFileTarget::IcapdDropPolicy => "icapd_drop_policy",
            GuestFileTarget::VerdictVersions => "verdict_versions",
            GuestFileTarget::ProbeKey => "probe_key",
            GuestFileTarget::CaFingerprint => "ca_fingerprint",
            GuestFileTarget::UnboundOverrides => "unbound_overrides",
            GuestFileTarget::IcapdConfig => "icapd_config",
        }
    }

    /// True for secret content: never logged, never world-readable.
    pub fn is_secret(self) -> bool {
        self == GuestFileTarget::ProbeKey
    }

    /// Default file mode (`0640` for secrets, `0644` otherwise).
    pub fn default_mode(self) -> u32 {
        if self.is_secret() { 0o640 } else { 0o644 }
    }

    /// Maximum content length in bytes.
    pub fn max_len(self) -> usize {
        match self {
            GuestFileTarget::PayloadSuricataRules => GUEST_RULES_FILE_MAX_LEN,
            GuestFileTarget::ProbeKey | GuestFileTarget::CaFingerprint => 4096,
            _ => GUEST_FILE_MAX_LEN,
        }
    }

    fn content_kind(self) -> ContentKind {
        match self {
            GuestFileTarget::IcapdDropPolicy | GuestFileTarget::VerdictVersions => {
                ContentKind::JsonObject
            }
            GuestFileTarget::ProbeKey => ContentKind::HexKey,
            GuestFileTarget::CaFingerprint => ContentKind::Fingerprint,
            GuestFileTarget::PayloadSuricataRules => ContentKind::SuricataRules,
            _ => ContentKind::Text,
        }
    }
}

impl std::fmt::Display for GuestFileTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One allowlisted guest file write. `content` travels as base64 in JSON;
/// `sha256` is the lowercase hex digest of the raw content. The `Debug`
/// form never shows the content.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestFileWrite {
    /// Destination.
    pub target: GuestFileTarget,
    /// Raw content.
    #[serde(with = "b64")]
    pub content: Vec<u8>,
    /// File mode (permission bits only).
    pub mode: u32,
    /// Hex SHA-256 of `content`.
    pub sha256: String,
}

impl std::fmt::Debug for GuestFileWrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuestFileWrite")
            .field("target", &self.target)
            .field("len", &self.content.len())
            .field("mode", &format_args!("{:o}", self.mode))
            .field("sha256", &self.sha256)
            .finish()
    }
}

impl GuestFileWrite {
    /// A write of `content` to `target` with the target's default mode.
    pub fn new(target: GuestFileTarget, content: impl Into<Vec<u8>>) -> Self {
        let content = content.into();
        GuestFileWrite {
            target,
            sha256: hex::encode(Sha256::digest(&content)),
            content,
            mode: target.default_mode(),
        }
    }

    /// Guest path of the write.
    pub fn path(&self) -> &'static str {
        self.target.path()
    }

    /// Validates size, digest, mode and content (UTF-8 text without NUL
    /// and without private key markers; JSON, key and fingerprint shapes
    /// for the targets that need them).
    pub fn validate(&self) -> Result<(), GuestContractError> {
        let err = |reason: &str| GuestContractError::InvalidFileWrite {
            target: self.target.as_str().to_owned(),
            reason: reason.to_owned(),
        };
        if self.content.len() > self.target.max_len() {
            return Err(err("content too large"));
        }
        if hex::encode(Sha256::digest(&self.content)) != self.sha256 {
            return Err(err("SHA-256 mismatch"));
        }
        if self.mode & !0o777 != 0 || self.mode & 0o133 != 0 {
            return Err(err(
                "mode must be a non-executable mode without group/other write",
            ));
        }
        if self.mode & 0o400 == 0 {
            return Err(err("mode must be owner-readable"));
        }
        if self.target.is_secret() && self.mode & 0o007 != 0 {
            return Err(err("secret file must not be world-readable"));
        }
        let text = std::str::from_utf8(&self.content).map_err(|_| err("content is not UTF-8"))?;
        if text.contains('\0') {
            return Err(err("content contains NUL"));
        }
        if has_key_marker(text, self.target.content_kind()) {
            return Err(err("contains private key material"));
        }
        match self.target.content_kind() {
            ContentKind::Text | ContentKind::SuricataRules => Ok(()),
            ContentKind::JsonObject => match serde_json::from_str::<serde_json::Value>(text) {
                Ok(serde_json::Value::Object(_)) => Ok(()),
                _ => Err(err("content is not a JSON object")),
            },
            ContentKind::HexKey => {
                let k = text.trim_end_matches(['\n', '\r']);
                if k.len() >= 64 && k.len() % 2 == 0 && k.bytes().all(|b| b.is_ascii_hexdigit()) {
                    Ok(())
                } else {
                    Err(err("key must be at least 64 hex digits"))
                }
            }
            ContentKind::Fingerprint => crate::probe::normalize_fp(text.trim())
                .map(|_| ())
                .map_err(|_| err("not a SHA-256 fingerprint")),
        }
    }
}

/// `POST /v1/files` body: files written atomically in order (with a
/// backup of the previous content), then the reloads run. On a failed
/// reload guestd restores the previous files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestFileWriteRequest {
    /// Files (unique targets).
    pub files: Vec<GuestFileWrite>,
    /// Reloads to run afterwards, in order.
    #[serde(default)]
    pub reloads: Vec<ConfigctlAction>,
}

impl GuestFileWriteRequest {
    /// Validates count, total size, uniqueness, every file and reload.
    pub fn validate(&self) -> Result<(), GuestContractError> {
        let err = |reason: String| GuestContractError::InvalidFileWrite {
            target: "request".into(),
            reason,
        };
        if self.files.is_empty() {
            return Err(err("no files".into()));
        }
        if self.files.len() > GUEST_FILES_MAX_COUNT {
            return Err(err(format!("more than {GUEST_FILES_MAX_COUNT} files")));
        }
        if self.files.iter().map(|f| f.content.len()).sum::<usize>() > GUEST_FILES_TOTAL_MAX_LEN {
            return Err(err("total content too large".into()));
        }
        let mut seen = std::collections::BTreeSet::new();
        for f in &self.files {
            f.validate()?;
            if !seen.insert(f.target) {
                return Err(err(format!("duplicate target {}", f.target)));
            }
        }
        self.reloads.iter().try_for_each(ConfigctlAction::validate)
    }
}

/// Result for one written file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestFileWritten {
    /// Target.
    pub target: GuestFileTarget,
    /// Hex SHA-256 now on disk.
    pub sha256: String,
    /// False if the file already had this content (nothing written).
    pub changed: bool,
}

/// `POST /v1/files` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestFileWriteResult {
    /// All files written and every reload verified.
    pub applied: bool,
    /// Per-file results.
    pub files: Vec<GuestFileWritten>,
    /// Per-reload results.
    pub reloads: Vec<ReloadResult>,
    /// The previous files were restored after a failure.
    pub rolled_back: bool,
}

// ------------------------------------------------------------ state kill

/// Maximum number of entries in one [`PfKillStates`].
pub const KILL_STATES_MAX: usize = 4096;

/// `POST /v1/pf/kill-states` body: kill pf states whose source is in one
/// of `addrs` (`pfctl -k <net>` per entry), e.g. for sources newly added
/// to a fail-closed table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PfKillStates {
    /// Source networks or addresses.
    pub addrs: Vec<IpNet>,
}

/// Shortest IPv4 prefix accepted in [`PfKillStates`] (a protected network
/// may be as large as `10.0.0.0/8`).
pub const KILL_STATES_MIN_PREFIX_V4: u8 = 8;
/// Shortest IPv6 prefix accepted in [`PfKillStates`] (a delegated or ULA
/// protected prefix is at most a `/32`).
pub const KILL_STATES_MIN_PREFIX_V6: u8 = 32;

/// Refuses kill entries that would hit more than client sources: `/0`
/// and other too-short prefixes, unspecified, loopback and multicast
/// networks (`pfctl -k 0.0.0.0/0` would kill every state on the
/// firewall, including the controller's guestd session).
fn validate_kill_entry(net: &IpNet) -> Result<(), GuestContractError> {
    let addr = net.network();
    let min = match net {
        IpNet::V4(_) => KILL_STATES_MIN_PREFIX_V4,
        IpNet::V6(_) => KILL_STATES_MIN_PREFIX_V6,
    };
    let reason = if net.prefix_len() < min {
        Some("prefix too short")
    } else if addr.is_unspecified() {
        Some("unspecified address")
    } else if addr.is_loopback() {
        Some("loopback address")
    } else if addr.is_multicast() {
        Some("multicast address")
    } else {
        None
    };
    match reason {
        Some(r) => Err(GuestContractError::InvalidKillStates(format!("{net}: {r}"))),
        None => Ok(()),
    }
}

impl PfKillStates {
    /// At least one and at most [`KILL_STATES_MAX`] entries, no duplicates,
    /// every entry a unicast client address or network no shorter than
    /// [`KILL_STATES_MIN_PREFIX_V4`] / [`KILL_STATES_MIN_PREFIX_V6`] (no
    /// `/0`, unspecified, loopback or multicast).
    pub fn validate(&self) -> Result<(), GuestContractError> {
        if self.addrs.is_empty() {
            return Err(GuestContractError::InvalidKillStates("no address".into()));
        }
        if self.addrs.len() > KILL_STATES_MAX {
            return Err(GuestContractError::InvalidKillStates(format!(
                "more than {KILL_STATES_MAX} entries"
            )));
        }
        let unique: std::collections::BTreeSet<_> = self.addrs.iter().collect();
        if unique.len() != self.addrs.len() {
            return Err(GuestContractError::InvalidKillStates(
                "duplicate entries".into(),
            ));
        }
        self.addrs.iter().try_for_each(validate_kill_entry)
    }
}

/// `POST /v1/pf/kill-states` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PfKillStatesResult {
    /// States killed (sum of the `pfctl` reports).
    pub killed: u64,
}

// -------------------------------------------------------- cache admission

/// Cache admission state answered by the Squid ACL helper `vop_admission`
/// (CACHE-005 capacity stop).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheAdmissionState {
    /// New objects may be stored.
    Allow,
    /// No new objects are stored (hits continue).
    Stop,
}

/// `POST /v1/cache/admission` body (pushed on every transition and on
/// controller start).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheAdmission {
    /// New state.
    pub state: CacheAdmissionState,
    /// Transition time (controller clock).
    pub since: UtcTimestamp,
}

/// `POST /v1/cache/admission` response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheAdmissionStatus {
    /// State now answered by the helper.
    pub state: CacheAdmissionState,
    /// Transition time recorded by the guest.
    pub since: UtcTimestamp,
    /// False if the state was already in effect.
    pub changed: bool,
}

// ------------------------------------------------------------ cache purge

/// Maximum number of targets in one purge.
pub const PURGE_TARGETS_MAX: usize = 1024;
/// Maximum URL length of a purge target.
pub const PURGE_URL_MAX_LEN: usize = 8192;

/// One object to purge, identified by method and absolute URL.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PurgeTarget {
    /// Request method (`GET`; `HEAD` maps to the same object).
    pub method: String,
    /// Absolute `http`/`https` URL.
    pub url: String,
}

impl PurgeTarget {
    /// The object's [`cache_key_hash`].
    pub fn key_hash(&self) -> String {
        cache_key_hash(&self.method, &self.url)
    }

    /// Method is 1–16 uppercase letters; the URL is absolute `http(s)`,
    /// at most [`PURGE_URL_MAX_LEN`] bytes, without whitespace or control
    /// characters (it is passed as one argv element).
    pub fn validate(&self) -> Result<(), GuestContractError> {
        let m_ok = !self.method.is_empty()
            && self.method.len() <= 16
            && self.method.bytes().all(|b| b.is_ascii_uppercase());
        if !m_ok {
            return Err(GuestContractError::InvalidPurge(format!(
                "invalid method {:?}",
                self.method
            )));
        }
        let rest = self
            .url
            .strip_prefix("http://")
            .or_else(|| self.url.strip_prefix("https://"));
        let u_ok = rest.is_some_and(|r| !r.is_empty() && !r.starts_with('/'))
            && self.url.len() <= PURGE_URL_MAX_LEN
            && !self
                .url
                .chars()
                .any(|c| c.is_whitespace() || c.is_control());
        if !u_ok {
            return Err(GuestContractError::InvalidPurge("invalid URL".into()));
        }
        Ok(())
    }
}

/// `POST /v1/cache/purge` body. Serialized with a `kind` tag
/// (`{"kind":"targets","targets":[..]}`, `{"kind":"all","confirm":true}`);
/// deserialization also accepts the legacy [`CachePurgeAll`] form
/// `{"confirm":<bool>}` (no other fields) as [`CachePurgeRequest::All`],
/// so existing whole-cache callers keep working.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", from = "CachePurgeWire")]
pub enum CachePurgeRequest {
    /// Purge the listed objects (`squidclient -m PURGE <url>`).
    Targets {
        /// Objects.
        targets: Vec<PurgeTarget>,
    },
    /// Purge the whole cache (typed confirmation is enforced by the
    /// controller; `confirm` must be `true`).
    All {
        /// Must be `true`.
        confirm: bool,
    },
}

/// Tagged wire form of [`CachePurgeRequest`] (deserialization only).
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum CachePurgeTagged {
    Targets { targets: Vec<PurgeTarget> },
    All { confirm: bool },
}

/// Legacy [`CachePurgeAll`] body; unknown fields are refused so a body
/// with an unknown `kind` is not mistaken for a full purge.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CachePurgeLegacy {
    confirm: bool,
}

/// Accepted wire forms of [`CachePurgeRequest`].
#[derive(Deserialize)]
#[serde(untagged)]
enum CachePurgeWire {
    Tagged(CachePurgeTagged),
    Legacy(CachePurgeLegacy),
}

impl From<CachePurgeWire> for CachePurgeRequest {
    fn from(w: CachePurgeWire) -> Self {
        match w {
            CachePurgeWire::Tagged(CachePurgeTagged::Targets { targets }) => {
                CachePurgeRequest::Targets { targets }
            }
            CachePurgeWire::Tagged(CachePurgeTagged::All { confirm })
            | CachePurgeWire::Legacy(CachePurgeLegacy { confirm }) => {
                CachePurgeRequest::All { confirm }
            }
        }
    }
}

impl From<CachePurgeAll> for CachePurgeRequest {
    fn from(p: CachePurgeAll) -> Self {
        CachePurgeRequest::All { confirm: p.confirm }
    }
}

impl CachePurgeRequest {
    /// Validates the request.
    pub fn validate(&self) -> Result<(), GuestContractError> {
        match self {
            CachePurgeRequest::All { confirm: true } => Ok(()),
            CachePurgeRequest::All { confirm: false } => {
                Err(GuestContractError::InvalidPurge("not confirmed".into()))
            }
            CachePurgeRequest::Targets { targets } => {
                if targets.is_empty() {
                    return Err(GuestContractError::InvalidPurge("no targets".into()));
                }
                if targets.len() > PURGE_TARGETS_MAX {
                    return Err(GuestContractError::InvalidPurge(format!(
                        "more than {PURGE_TARGETS_MAX} targets"
                    )));
                }
                targets.iter().try_for_each(PurgeTarget::validate)
            }
        }
    }
}

/// Outcome of purging one target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PurgeOutcome {
    /// Squid answered 200: the object was removed.
    Purged,
    /// Squid answered 404: the object was not (or no longer) cached.
    NotFound,
    /// Anything else.
    Failed {
        /// Detail (status line or error).
        detail: String,
    },
}

/// Result for one purge target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeTargetResult {
    /// Target.
    pub target: PurgeTarget,
    /// Its [`cache_key_hash`].
    pub key_hash: String,
    /// Outcome.
    pub outcome: PurgeOutcome,
}

/// `POST /v1/cache/purge` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachePurgeResult {
    /// The whole cache was purged.
    pub all: bool,
    /// Per-target results (empty for a full purge).
    pub targets: Vec<PurgeTargetResult>,
}

impl CachePurgeResult {
    /// Targets whose purge failed (neither purged nor absent).
    pub fn failures(&self) -> impl Iterator<Item = &PurgeTargetResult> {
        self.targets
            .iter()
            .filter(|t| matches!(t.outcome, PurgeOutcome::Failed { .. }))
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
        for ok in [
            "interfaces/wan",
            "interfaces/opt12",
            "OPNsense/IDS",
            "system/ssh",
            "nat/rule",
        ] {
            assert!(is_owned_xpath(ok), "{ok}");
        }
        for bad in [
            "interfaces/opt",
            "interfaces/optx",
            "system/users",
            "",
            "OPNsense/IDS/x",
        ] {
            assert!(!is_owned_xpath(bad), "{bad}");
        }
        let s = XmlSection {
            xpath: "unbound".into(),
            xml: "<unbound><enable>1</enable></unbound>".into(),
        };
        s.validate().expect("ok");
        assert!(
            XmlSection {
                xpath: "system/user".into(),
                xml: s.xml.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            XmlSection {
                xpath: "unbound".into(),
                xml: "text".into()
            }
            .validate()
            .is_err()
        );
        assert!(
            XmlSection {
                xpath: "unbound".into(),
                xml: "<!DOCTYPE x [<!ENTITY a 'b'>]><x/>".into()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn config_apply_and_configctl() {
        let a = ConfigctlAction::new("interface", "reconfigure", &["vtnet1_vlan20"]);
        assert_eq!(
            a.command_line(),
            "configctl interface reconfigure vtnet1_vlan20"
        );
        a.validate().expect("ok");
        // Template names (live 26.7: plugin models need `template reload`).
        ConfigctlAction::new("template", "reload", &["OPNsense/Proxy"])
            .validate()
            .expect("template");
        for bad in [
            ConfigctlAction::new("filter", "reload;rm", &[]),
            ConfigctlAction::new("x", "y", &["-f"]),
            ConfigctlAction::new("", "y", &[]),
            ConfigctlAction::new("a/b", "y", &[]),
            ConfigctlAction::new("x", "y/z", &[]),
            ConfigctlAction::new("template", "reload", &["/etc"]),
            ConfigctlAction::new("template", "reload", &["OPNsense/../x"]),
            ConfigctlAction::new("template", "reload", &["OPNsense//x"]),
            ConfigctlAction::new("template", "reload", &["OPNsense/-x"]),
            ConfigctlAction::new("template", "reload", &["OPNsense/."]),
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
        let apply = ConfigApply {
            sections: vec![XmlSection {
                xpath: "vlans".into(),
                xml: "<vlans/>".into(),
            }],
            reloads: vec![a, ConfigctlAction::new("filter", "reload", &[])],
        };
        apply.validate().expect("ok");
        let back: ConfigApply =
            serde_json::from_str(&serde_json::to_string(&apply).expect("s")).expect("d");
        assert_eq!(back, apply);
        let bad = ConfigApply {
            sections: vec![XmlSection {
                xpath: "system/user".into(),
                xml: "<x/>".into(),
            }],
            reloads: vec![],
        };
        assert!(matches!(
            bad.validate(),
            Err(GuestContractError::XpathNotOwned(_))
        ));
        let r = ConfigApplyResult {
            applied: false,
            backup: "/conf/backup/config-1.xml".into(),
            reloads: vec![ReloadResult {
                action: "configctl filter reload".into(),
                ok: false,
                detail: "x".into(),
            }],
            rolled_back: true,
        };
        assert_eq!(
            serde_json::from_str::<ConfigApplyResult>(&serde_json::to_string(&r).expect("s"))
                .expect("d"),
            r
        );
    }

    #[test]
    fn aliases() {
        for ok in ["vop_enrolled4", "vop_inspect_down6", "vop_x"] {
            validate_alias_name(ok).expect(ok);
        }
        for bad in [
            "vop_",
            "enrolled",
            "vop_Enrolled",
            "vop_a-b",
            "vop_aaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            assert!(validate_alias_name(bad).is_err(), "{bad}");
        }
        let u = AliasUpdate {
            name: "vop_enrolled4".into(),
            entries: vec!["192.168.1.10/32".parse().expect("n")],
            persist: true,
            kill_removed_states: true,
        };
        u.validate().expect("ok");
        assert_eq!(
            serde_json::from_str::<AliasUpdate>(&serde_json::to_string(&u).expect("s")).expect("d"),
            u
        );
    }

    #[test]
    fn health() {
        let h = GuestHealth {
            collected_at: UtcTimestamp(1),
            services: vec![
                ServiceHealth {
                    name: GuestServiceName::Squid,
                    running: true,
                    detail: String::new(),
                },
                ServiceHealth {
                    name: GuestServiceName::Clamd,
                    running: false,
                    detail: "down".into(),
                },
            ],
            pf_enabled: true,
            pf_states: 1234,
            interfaces: vec![IfaceCarrier {
                name: "vtnet0".into(),
                carrier: true,
                speed_mbps: Some(10_000),
            }],
            disks: vec![DiskUse {
                mount: "/".into(),
                total: Bytes::from_gib(40),
                used: Bytes::from_gib(3),
            }],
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
        StreamRecord {
            source,
            inode,
            offset,
            kind,
            payload: "{}".into(),
        }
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
        assert_eq!(
            Checkpoint::from_query("bogus:1:2,eve_payload:x:1,eve_payload:1,ndp:4:5:6,,ndp:1:2")
                .positions
                .len(),
            1
        );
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
        json_round_trip(&CacheInventoryPage {
            objects: vec![obj],
            next_cursor: Some("c2".into()),
            generated_at: UtcTimestamp(3),
            complete: false,
        });
        json_round_trip(&QuarantineList {
            items: vec![],
            used: Bytes(0),
            quota: Bytes::from_gib(10),
        });
        let rm = CacheRemove {
            keys: vec!["k".into()],
        };
        assert_eq!(
            serde_json::from_str::<CacheRemove>(&serde_json::to_string(&rm).expect("s"))
                .expect("d"),
            rm
        );
        let pa = CachePurgeAll { confirm: true };
        assert_eq!(
            serde_json::from_str::<CachePurgeAll>(&serde_json::to_string(&pa).expect("s"))
                .expect("d"),
            pa
        );

        let l = AvLimits::proposal(Bytes::from_mib(100));
        let mut e = EffectiveLimits {
            configured: l.clone(),
            observed: l.clone(),
            verified_at: UtcTimestamp(1),
            clamav_version: "1.5".into(),
            signature_version: "27000".into(),
            mismatches: vec![],
            provenance: AvLimitsProvenance::default(),
            supported_formats: vec![],
        };
        assert!(e.verified() && e.allows_proxy_profiles());
        e.observed = AvLimits::proposal(Bytes::ZERO);
        assert!(!e.verified());
        e.observed = l;
        e.mismatches.push(LimitMismatch {
            field: "max_file_size".into(),
            configured: "1".into(),
            observed: "2".into(),
        });
        assert!(!e.allows_proxy_profiles());
        json_round_trip(&e);

        json_round_trip(&PkgAuditReport {
            ran_at: UtcTimestamp(1),
            vulnerable: vec![PkgVulnerability {
                package: "squid".into(),
                version: "6".into(),
                vuxml_id: "x".into(),
                cves: vec!["CVE-1".into()],
                description: "d".into(),
            }],
        });
        let leases = Leases {
            collected_at: UtcTimestamp(10),
            dhcp4: vec![
                Lease4 {
                    network: "LAN".into(),
                    mac: "02:00:00:00:00:01".parse().expect("m"),
                    ip: "192.168.1.100".parse().expect("a"),
                    hostname: None,
                    client_id: None,
                    expires_at: UtcTimestamp(5),
                },
                Lease4 {
                    network: "LAN".into(),
                    mac: "02:00:00:00:00:02".parse().expect("m"),
                    ip: "192.168.1.101".parse().expect("a"),
                    hostname: Some("pc".into()),
                    client_id: Some("01ab".into()),
                    expires_at: UtcTimestamp(50),
                },
            ],
            dhcp6: vec![Lease6 {
                network: "LAN".into(),
                duid: "0001".into(),
                iaid: 1,
                ip: "fd00::5".parse().expect("a"),
                expires_at: UtcTimestamp(50),
            }],
            static_maps: vec![StaticMap {
                network: "LAN".into(),
                reservation: Reservation {
                    mac: "02:00:00:00:00:03".parse().expect("m"),
                    ip: "192.168.1.5".parse().expect("a"),
                    hostname: None,
                    duid: None,
                    ipv6: None,
                },
            }],
            wan_client_id: Some("01".into()),
            wan_duid: None,
            wan_iaid_na: 0,
            wan_iaid_pd: 0,
        };
        assert_eq!(leases.active4(UtcTimestamp(10)).count(), 1);
        json_round_trip(&leases);
    }

    #[test]
    fn probe_arm_validation() {
        let ok = ProbeArm {
            client_addrs: vec!["192.168.1.10".parse().expect("a")],
            nonce: "0123456789abcdef0123456789abcdef".into(),
            ttl_secs: 900,
            ca_generation: Some(2),
        };
        ok.validate().expect("ok");
        assert_eq!(
            serde_json::from_str::<ProbeArm>(&serde_json::to_string(&ok).expect("s")).expect("d"),
            ok
        );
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
        for ttl in [
            vop_domain::config::PROBE_TTL_MIN_SECS,
            vop_domain::config::PROBE_TTL_MAX_SECS,
        ] {
            cfg.enrollment.probe_ttl_secs = ttl;
            assert!(
                !cfg.validate()
                    .iter()
                    .any(|i| i.path == "enrollment.probe_ttl_secs"),
                "{ttl}"
            );
            ProbeArm {
                ttl_secs: cfg.enrollment.probe_ttl_secs,
                ..ok.clone()
            }
            .validate()
            .expect("valid probe");
        }
    }

    #[test]
    fn enroll_page_files_and_update() {
        let crt = EnrollPageFile::from_bytes(
            "vOPNsense-CA-1.crt",
            b"-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n",
        );
        assert_eq!(crt.decode_checked().expect("ok").len(), 58);
        let key = EnrollPageFile::from_bytes("x.pem", b"-----BEGIN RSA PRIVATE KEY-----\n");
        assert!(matches!(
            key.decode_checked(),
            Err(GuestContractError::InvalidFile { .. })
        ));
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
        let lan = EnrollPageNetwork {
            name: "LAN".into(),
            interface: "vtnet1".into(),
            gateway: "192.168.1.1".parse().expect("a"),
        };
        let upd = EnrollPageUpdate {
            enabled: true,
            networks: vec![lan.clone()],
            port: 8089,
            files: vec![crt.clone()],
            setup: None,
            disable_at: Some(UtcTimestamp(5)),
        };
        upd.validate().expect("ok");
        let mut guided = upd.clone();
        guided.setup = Some(EnrollPageSetup {
            active_generation: 1,
            probe_host: "enroll-probe.vopnsense.internal".into(),
            explicit_port: Some(3128),
        });
        guided.validate().expect("guided setup");
        for host in ["", "evil.test/path", "x \"onload", "x:8080"] {
            let mut bad = guided.clone();
            bad.setup.as_mut().expect("settings").probe_host = host.to_owned();
            assert!(bad.validate().is_err());
        }
        for port in [0, upd.port] {
            guided.setup.as_mut().expect("settings").explicit_port = Some(port);
            assert!(guided.validate().is_err());
        }
        assert_eq!(
            serde_json::from_str::<EnrollPageUpdate>(&serde_json::to_string(&upd).expect("s"))
                .expect("d"),
            upd
        );
        let mut u = upd.clone();
        u.networks.clear();
        assert!(u.validate().is_err());
        let mut u = upd.clone();
        u.port = 0;
        assert!(u.validate().is_err());
        for iface in ["vtnet0", "vtnet2", "vtnet0_vlan5", "WAN"] {
            let mut u = upd.clone();
            u.networks = vec![EnrollPageNetwork {
                interface: iface.into(),
                ..lan.clone()
            }];
            assert!(u.validate().is_err(), "{iface}");
        }
        let mut u = upd.clone();
        u.files.push(crt);
        assert!(u.validate().is_err());
        let mut u = upd;
        u.files.push(key);
        assert!(u.validate().is_err());
        assert!(
            EnrollPageUpdate {
                enabled: false,
                setup: None,
                networks: vec![],
                port: 8089,
                files: vec![],
                disable_at: None
            }
            .validate()
            .is_ok()
        );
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

#[cfg(test)]
mod extension_tests {
    use super::*;
    use crate::test_support::json_round_trip;

    #[test]
    fn owned_xpaths_cover_release_sections() {
        for p in ["gateways", "staticroutes", "ppps", "OPNsense/unboundplus"] {
            assert!(is_owned_xpath(p), "{p}");
            XmlSection {
                xpath: p.into(),
                xml: "<x/>".into(),
            }
            .validate()
            .expect(p);
        }
        assert!(!is_owned_xpath("OPNsense/unboundplus/general"));
    }

    #[test]
    fn cache_key_hash_known_answer() {
        // sha256("GET http://example.com/a?b"), computed independently and
        // pinned in vop-icapd and vop-guestd as well.
        let kat = "d8c6a88164582bea352e30e0ee1ceeaaffa97c018779ead5eb67f51c2bcd5369";
        assert_eq!(cache_key_hash("GET", "http://example.com/a?b"), kat);
        assert_eq!(cache_key_hash("head", "http://example.com/a?b"), kat);
        assert_eq!(cache_key_hash(" get ", " http://example.com/a?b\n"), kat);
        assert_ne!(cache_key_hash("POST", "http://example.com/a?b"), kat);
        assert_eq!(crate::cache_key_hash("GET", "http://example.com/a?b"), kat);
        assert!(is_cache_key_hash(kat));
        assert!(!is_cache_key_hash(&kat.to_uppercase()));
        assert!(!is_cache_key_hash("abc"));
        let t = PurgeTarget {
            method: "GET".into(),
            url: "http://example.com/a?b".into(),
        };
        assert_eq!(t.key_hash(), kat);
    }

    #[test]
    fn ndp_observation_round_trip() {
        let o = NdpObservation {
            network: "LAN".into(),
            address: "2001:db8::5".parse().expect("a"),
            mac: "02:00:00:00:00:05".parse().expect("m"),
            seen_at: UtcTimestamp(7),
        };
        json_round_trip(&o);
        let rec = StreamRecord {
            source: StreamSource::Ndp,
            inode: 1,
            offset: 2,
            kind: StreamKind::Data,
            payload: serde_json::to_string(&o).expect("s"),
        };
        assert_eq!(
            serde_json::from_str::<NdpObservation>(&rec.payload).expect("d"),
            o
        );
    }

    #[test]
    fn file_targets_are_closed_and_absolute() {
        let mut paths = std::collections::BTreeSet::new();
        let mut names = std::collections::BTreeSet::new();
        for t in GuestFileTarget::ALL {
            let p = t.path();
            assert!(
                p.starts_with('/') && !p.contains("..") && !p.contains("//"),
                "{p}"
            );
            assert!(paths.insert(p), "duplicate path {p}");
            assert!(names.insert(t.as_str()));
            assert_eq!(GuestFileTarget::from_path(p), Some(t));
            assert_eq!(
                serde_json::to_value(t).expect("v"),
                serde_json::json!(t.as_str())
            );
            assert_eq!(t.to_string(), t.as_str());
            assert!(t.max_len() >= 4096);
        }
        assert_eq!(GuestFileTarget::from_path("/etc/passwd"), None);
        assert_eq!(
            GuestFileTarget::SquidCacheInclude.path(),
            "/usr/local/etc/squid/vop_cache.conf"
        );
        assert_eq!(
            GuestFileTarget::SuricataThreshold.path(),
            "/usr/local/etc/suricata/threshold.config"
        );
        assert_eq!(
            GuestFileTarget::IcapdDropPolicy.path(),
            "/usr/local/vopnsense/etc/payload-drop-policy.json"
        );
        assert_eq!(
            GuestFileTarget::UnboundOverrides.path(),
            "/usr/local/etc/unbound.opnsense.d/vopnsense-overrides.conf"
        );
        assert_eq!(GuestFileTarget::ProbeKey.default_mode(), 0o640);
        assert_eq!(GuestFileTarget::SquidCacheInclude.default_mode(), 0o644);
    }

    #[test]
    fn file_write_validation() {
        let ok = GuestFileWrite::new(GuestFileTarget::SquidCacheInclude, "cache_mem 256 MB\n");
        ok.validate().expect("ok");
        assert_eq!(ok.path(), "/usr/local/etc/squid/vop_cache.conf");
        json_round_trip(&ok);
        let wire = serde_json::to_value(&ok).expect("v");
        assert_eq!(wire["content"], "Y2FjaGVfbWVtIDI1NiBNQgo=");
        assert_eq!(wire["target"], "squid_cache_include");
        assert!(serde_json::from_value::<GuestFileWrite>(serde_json::json!({"target": "squid_cache_include", "content": "!!", "mode": 420, "sha256": ""})).is_err());
        assert!(serde_json::from_value::<GuestFileWrite>(serde_json::json!({"target": "etc_passwd", "content": "", "mode": 420, "sha256": ""})).is_err());

        let reject = |f: &GuestFileWrite| {
            assert!(
                matches!(
                    f.validate(),
                    Err(GuestContractError::InvalidFileWrite { .. })
                ),
                "{f:?}"
            )
        };
        let mut f = ok.clone();
        f.sha256 = "00".repeat(32);
        reject(&f);
        for mode in [0o755, 0o666, 0o4644, 0o664, 0o044, 0o200] {
            let mut f = ok.clone();
            f.mode = mode;
            reject(&f);
        }
        let mut f = ok.clone();
        f.mode = 0o600;
        f.validate().expect("0600 ok");
        reject(&GuestFileWrite::new(
            GuestFileTarget::SquidCacheInclude,
            vec![0xff, 0xfe],
        ));
        reject(&GuestFileWrite::new(
            GuestFileTarget::SquidCacheInclude,
            "a\0b",
        ));
        reject(&GuestFileWrite::new(
            GuestFileTarget::IcapdConfig,
            "-----BEGIN PRIVATE KEY-----\n",
        ));
        // A key block in a rule file is still refused; a rule that matches
        // on a key marker (ET Open, live OPNsense 26.7 run) is accepted.
        reject(&GuestFileWrite::new(
            GuestFileTarget::PayloadSuricataRules,
            "alert tcp any any -> any any (sid:1;)\n-----BEGIN PRIVATE KEY-----\nMIIE\n",
        ));
        reject(&GuestFileWrite::new(
            GuestFileTarget::PayloadSuricataRules,
            "# PuTTY-User-Key-File-3: ssh-ed25519\n",
        ));
        GuestFileWrite::new(
            GuestFileTarget::PayloadSuricataRules,
            "alert http any any -> any any (msg:\"key\"; content:\"PuTTY-User-Key-File\"; sid:2;)\n\
             # drop http any any -> any any (content:\"-----BEGIN RSA PRIVATE KEY-----\"; sid:3;)\n",
        )
        .validate()
        .expect("key markers inside rules are patterns");
        reject(&GuestFileWrite::new(
            GuestFileTarget::IcapdConfig,
            "alert http any any -> any any (content:\"PuTTY-User-Key-File\"; sid:2;)\n",
        ));
        // A marker outside a pattern value, or a complete single-line key
        // wrapped in a rule, is refused.
        reject(&GuestFileWrite::new(
            GuestFileTarget::PayloadSuricataRules,
            "alert http any any -> any any (msg:\"-----BEGIN PRIVATE KEY-----\"; sid:4;)\n",
        ));
        let key_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC".repeat(10);
        reject(&GuestFileWrite::new(
            GuestFileTarget::PayloadSuricataRules,
            format!(
                "alert x (content:\"-----BEGIN PRIVATE KEY-----{key_body}-----END PRIVATE KEY-----\"; sid:5;)\n"
            ),
        ));
        reject(&GuestFileWrite::new(
            GuestFileTarget::PayloadSuricataRules,
            "alert http any any -> any any (content:\"PuTTY-User-Key-File; sid:6;)\n",
        ));
        GuestFileWrite::new(
            GuestFileTarget::PayloadSuricataRules,
            "alert http any any -> any any (content:\"a\\\"b\"; pcre:\"/BEGIN OPENSSH PRIVATE/i\"; content: \"x\"; sid:7;)\n",
        )
        .validate()
        .expect("escaped quotes and pcre values");
        reject(&GuestFileWrite::new(
            GuestFileTarget::SquidCacheInclude,
            vec![b'a'; GUEST_FILE_MAX_LEN + 1],
        ));
        GuestFileWrite::new(
            GuestFileTarget::PayloadSuricataRules,
            vec![b'a'; GUEST_FILE_MAX_LEN + 1],
        )
        .validate()
        .expect("rules may be larger");

        // JSON targets.
        GuestFileWrite::new(
            GuestFileTarget::IcapdDropPolicy,
            r#"{"version":"1","drop":[]}"#,
        )
        .validate()
        .expect("json");
        reject(&GuestFileWrite::new(
            GuestFileTarget::IcapdDropPolicy,
            "[1]",
        ));
        reject(&GuestFileWrite::new(
            GuestFileTarget::VerdictVersions,
            "nope",
        ));
        // Probe key: hex, secret, never world-readable, never printed.
        let key = GuestFileWrite::new(GuestFileTarget::ProbeKey, format!("{}\n", "ab".repeat(32)));
        key.validate().expect("key");
        assert!(
            !format!("{key:?}").contains("abab"),
            "content is not printed"
        );
        let mut world = key.clone();
        world.mode = 0o644;
        reject(&world);
        reject(&GuestFileWrite::new(
            GuestFileTarget::ProbeKey,
            "ab".repeat(16),
        ));
        reject(&GuestFileWrite::new(
            GuestFileTarget::ProbeKey,
            format!("{}x", "ab".repeat(32)),
        ));
        // CA fingerprint.
        GuestFileWrite::new(
            GuestFileTarget::CaFingerprint,
            format!("{}\n", "AB:".repeat(31) + "AB"),
        )
        .validate()
        .expect("fp");
        reject(&GuestFileWrite::new(GuestFileTarget::CaFingerprint, "abc"));
    }

    #[test]
    fn file_write_request_validation() {
        let a = GuestFileWrite::new(GuestFileTarget::SquidCacheInclude, "a\n");
        let b = GuestFileWrite::new(GuestFileTarget::SquidSignedUrlList, "b\n");
        let req = GuestFileWriteRequest {
            files: vec![a.clone(), b],
            reloads: vec![ConfigctlAction::new("proxy", "reconfigure", &[])],
        };
        req.validate().expect("ok");
        json_round_trip(&req);
        let no_reloads: GuestFileWriteRequest = serde_json::from_value(
            serde_json::json!({"files": [serde_json::to_value(&a).expect("v")]}),
        )
        .expect("d");
        assert!(no_reloads.reloads.is_empty());
        let bad = |r: GuestFileWriteRequest| assert!(r.validate().is_err());
        bad(GuestFileWriteRequest {
            files: vec![],
            reloads: vec![],
        });
        bad(GuestFileWriteRequest {
            files: vec![a.clone(), a.clone()],
            reloads: vec![],
        });
        bad(GuestFileWriteRequest {
            files: vec![a.clone(); GUEST_FILES_MAX_COUNT + 1],
            reloads: vec![],
        });
        bad(GuestFileWriteRequest {
            files: vec![a.clone()],
            reloads: vec![ConfigctlAction::new("proxy", "x;y", &[])],
        });
        let big = |t| GuestFileWrite::new(t, vec![b'a'; GUEST_RULES_FILE_MAX_LEN]);
        bad(GuestFileWriteRequest {
            files: vec![
                big(GuestFileTarget::PayloadSuricataRules),
                GuestFileWrite::new(
                    GuestFileTarget::SquidCacheInclude,
                    vec![b'a'; GUEST_FILE_MAX_LEN],
                ),
                GuestFileWrite::new(
                    GuestFileTarget::SquidVopInclude,
                    vec![b'a'; GUEST_FILE_MAX_LEN],
                ),
                GuestFileWrite::new(GuestFileTarget::IcapdConfig, vec![b'a'; GUEST_FILE_MAX_LEN]),
                GuestFileWrite::new(
                    GuestFileTarget::UnboundOverrides,
                    vec![b'a'; GUEST_FILE_MAX_LEN],
                ),
                GuestFileWrite::new(GuestFileTarget::SquidNoInspectSni, vec![b'a'; 1]),
            ],
            reloads: vec![],
        });
        json_round_trip(&GuestFileWriteResult {
            applied: true,
            files: vec![GuestFileWritten {
                target: GuestFileTarget::SquidCacheInclude,
                sha256: a.sha256.clone(),
                changed: false,
            }],
            reloads: vec![ReloadResult {
                action: "configctl proxy reconfigure".into(),
                ok: true,
                detail: String::new(),
            }],
            rolled_back: false,
        });
    }

    #[test]
    fn kill_states_validation() {
        let k = PfKillStates {
            addrs: [
                "192.168.1.10/32",
                "10.0.0.0/8",
                "2001:db8::1/128",
                "2001:db8::/32",
                "fd00:1:2::/48",
            ]
            .iter()
            .map(|s| s.parse().expect("n"))
            .collect(),
        };
        k.validate().expect("ok");
        json_round_trip(&k);
        assert!(PfKillStates { addrs: vec![] }.validate().is_err());
        assert!(
            PfKillStates {
                addrs: vec![k.addrs[0]; 2]
            }
            .validate()
            .is_err()
        );
        for bad in [
            "0.0.0.0/0",
            "::/0",
            "10.0.0.0/7",
            "2001:db8::/31",
            "0.0.0.0/32",
            "::/128",
            "127.0.0.1/32",
            "::1/128",
            "224.0.0.1/32",
            "ff02::1/128",
        ] {
            let k = PfKillStates {
                addrs: vec![bad.parse().expect("n")],
            };
            assert!(
                matches!(k.validate(), Err(GuestContractError::InvalidKillStates(_))),
                "{bad}"
            );
        }
        let many: Vec<IpNet> = (0..=KILL_STATES_MAX as u32)
            .map(|i| IpNet::from(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i))))
            .collect();
        assert!(matches!(
            PfKillStates { addrs: many }.validate(),
            Err(GuestContractError::InvalidKillStates(_))
        ));
        json_round_trip(&PfKillStatesResult { killed: 3 });
    }

    #[test]
    fn cache_admission_round_trip() {
        let a = CacheAdmission {
            state: CacheAdmissionState::Stop,
            since: UtcTimestamp(9),
        };
        json_round_trip(&a);
        assert_eq!(
            serde_json::to_value(a).expect("v"),
            serde_json::json!({"state": "stop", "since": 9})
        );
        json_round_trip(&CacheAdmissionStatus {
            state: CacheAdmissionState::Allow,
            since: UtcTimestamp(1),
            changed: true,
        });
    }

    #[test]
    fn cache_purge_validation() {
        let t = PurgeTarget {
            method: "GET".into(),
            url: "https://cdn.example/f.iso".into(),
        };
        let req = CachePurgeRequest::Targets {
            targets: vec![t.clone()],
        };
        req.validate().expect("ok");
        json_round_trip(&req);
        assert_eq!(serde_json::to_value(&req).expect("v")["kind"], "targets");
        let all: CachePurgeRequest = CachePurgeAll { confirm: true }.into();
        all.validate().expect("confirmed");
        json_round_trip(&all);
        assert_eq!(
            serde_json::to_value(&all).expect("v"),
            serde_json::json!({"kind": "all", "confirm": true})
        );
        // The legacy CachePurgeAll body is the same request.
        let legacy = serde_json::to_string(&CachePurgeAll { confirm: true }).expect("s");
        assert_eq!(
            serde_json::from_str::<CachePurgeRequest>(&legacy).expect("legacy"),
            CachePurgeRequest::All { confirm: true }
        );
        assert_eq!(
            serde_json::from_str::<CachePurgeRequest>(r#"{"confirm":false}"#).expect("legacy"),
            CachePurgeRequest::All { confirm: false }
        );
        for bad in [
            r#"{"kind":"bogus","confirm":true}"#,
            r#"{"confirm":true,"extra":1}"#,
            r#"{"kind":"targets"}"#,
            r#"{}"#,
            "[]",
        ] {
            assert!(
                serde_json::from_str::<CachePurgeRequest>(bad).is_err(),
                "{bad}"
            );
        }
        assert!(
            CachePurgeRequest::All { confirm: false }
                .validate()
                .is_err()
        );
        assert!(
            CachePurgeRequest::Targets { targets: vec![] }
                .validate()
                .is_err()
        );
        assert!(
            CachePurgeRequest::Targets {
                targets: vec![t.clone(); PURGE_TARGETS_MAX + 1]
            }
            .validate()
            .is_err()
        );
        for (m, u) in [
            ("get", "https://x/"),
            ("", "https://x/"),
            ("GET", "ftp://x/"),
            ("GET", "https://"),
            ("GET", "https:///x"),
            ("GET", "https://x/a b"),
            ("GET", "https://x/\n"),
        ] {
            let p = PurgeTarget {
                method: m.into(),
                url: u.into(),
            };
            assert!(
                matches!(p.validate(), Err(GuestContractError::InvalidPurge(_))),
                "{m} {u}"
            );
        }
        assert!(
            PurgeTarget {
                method: "GET".into(),
                url: format!("http://x/{}", "a".repeat(PURGE_URL_MAX_LEN))
            }
            .validate()
            .is_err()
        );
        let res = CachePurgeResult {
            all: false,
            targets: vec![
                PurgeTargetResult {
                    key_hash: t.key_hash(),
                    target: t.clone(),
                    outcome: PurgeOutcome::Purged,
                },
                PurgeTargetResult {
                    key_hash: t.key_hash(),
                    target: t.clone(),
                    outcome: PurgeOutcome::NotFound,
                },
                PurgeTargetResult {
                    key_hash: t.key_hash(),
                    target: t,
                    outcome: PurgeOutcome::Failed {
                        detail: "403".into(),
                    },
                },
            ],
        };
        assert_eq!(res.failures().count(), 1);
        json_round_trip(&res);
    }

    #[test]
    fn limit_provenance() {
        let l = AvLimits::proposal(Bytes::from_mib(100));
        let mut e = EffectiveLimits {
            configured: l.clone(),
            observed: l,
            verified_at: UtcTimestamp(1),
            clamav_version: "1.5".into(),
            signature_version: "27000".into(),
            mismatches: vec![],
            provenance: AvLimitsProvenance::default(),
            supported_formats: vec!["zip".into(), "gzip".into()],
        };
        assert!(!e.fully_probed());
        assert_eq!(e.provenance.unprobed_fields().len(), 7);
        e.provenance = AvLimitsProvenance::uniform(LimitProvenance::Probed {
            at: UtcTimestamp(1),
        });
        assert!(e.fully_probed());
        e.provenance.max_scan_time_ms = LimitProvenance::Configured;
        assert_eq!(e.provenance.unprobed_fields(), vec!["max_scan_time_ms"]);
        json_round_trip(&e);
        assert_eq!(
            serde_json::to_value(LimitProvenance::Probed {
                at: UtcTimestamp(5)
            })
            .expect("v"),
            serde_json::json!({"kind": "probed", "at": 5})
        );
        // Reports from older guests carry neither field.
        let mut v = serde_json::to_value(&e).expect("v");
        let obj = v.as_object_mut().expect("obj");
        obj.remove("provenance");
        obj.remove("supported_formats");
        let old: EffectiveLimits = serde_json::from_value(v).expect("d");
        assert_eq!(old.provenance, AvLimitsProvenance::default());
        assert!(old.supported_formats.is_empty());
        let partial: AvLimitsProvenance =
            serde_json::from_str(r#"{"max_files":{"kind":"configured"}}"#).expect("d");
        assert_eq!(partial.max_files, LimitProvenance::Configured);
        assert_eq!(partial.stream_max_length, LimitProvenance::Unverified);
    }

    #[test]
    fn leases_iaid_defaults() {
        let l: Leases = serde_json::from_str(r#"{"collected_at":0,"dhcp4":[],"dhcp6":[],"static_maps":[],"wan_client_id":null,"wan_duid":"0001"}"#).expect("d");
        assert_eq!((l.wan_iaid_na, l.wan_iaid_pd), (0, 0));
        let l = Leases {
            wan_iaid_pd: 1,
            ..l
        };
        json_round_trip(&l);
    }
}
