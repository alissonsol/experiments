//! Requirements: APP-002, PRE-002, NET-010, FAIL-004, VM-002, UPD-002, DAT-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4242d9e9-c450-45ae-8824-2de07c981ef3
//!
//! Contract of `vopnsense-privileged` (design 4.3, 8).
//!
//! * [`PrivOp`] is the closed set of privileged operations. Each operation
//!   validates its own arguments ([`PrivOp::validate`]): package names match
//!   `^[a-z0-9][a-z0-9+.-]+$`, nftables tables are named `vopnsense_*`,
//!   sysctls come from a fixed allowlist, paths are absolute and normalized,
//!   units and interfaces are restricted.
//!   nftables rulesets follow an allowlist grammar ([`validate_ruleset`]).
//! * [`PrivOp::approval_requirement`] encodes the approval column of the
//!   design table.
//! * [`ApprovalToken`] is an HMAC-SHA256 over a purpose tag (domain
//!   separation), a single-use nonce, the SHA-256 of the canonical JSON of
//!   the exact operation ([`op_hash`]) and an expiry at most 5 minutes
//!   ahead. The controller issues it after an authenticated operator
//!   approval; the helper re-verifies it and remembers the nonce
//!   ([`ReplayGuard`]).
//! * [`PolicyGrant`] proves the operator selected fail-open; the fallback
//!   operations require it (FAIL-004).
//! * [`PrivRequest::authorize`] is the helper's complete admission check,
//!   including the package allowlist.
//! * [`encode_frame`]/[`FrameDecoder`] implement the length-prefixed JSON
//!   framing (4-byte big-endian length, then JSON).
//! * [`sysctl_proc_path`] maps an allowlisted sysctl key to its
//!   `/proc/sys` file. Keys of VLAN devices contain the device's own dot
//!   (`net.ipv6.conf.br-lan.20.forwarding`): every *separator* dot becomes
//!   `/` while the dot inside the interface name is kept, giving
//!   `/proc/sys/net/ipv6/conf/br-lan.20/forwarding`. In sysctl(8) notation
//!   the same key is `net.ipv6.conf.br-lan/20.forwarding`
//!   ([`sysctl_cli_key`]): there the roles of `.` and `/` are swapped
//!   inside the interface name.

use crate::guest::Leases;
use crate::names;
use hmac::{Hmac, KeyInit, Mac};
use once_cell::sync::Lazy;
use regex::Regex;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::Ipv4Addr;
use std::path::{Component, Path, PathBuf};
use ts_rs::TS;
use vop_domain::network::{MacAddr, NicIdentity};
use vop_domain::secret::Secret;
use vop_domain::units::UtcTimestamp;

/// Approval token lifetime: 5 minutes (design 4.3).
pub const APPROVAL_TTL_MS: i64 = 5 * 60 * 1000;
/// Tolerated clock skew when checking that a token is not too long-lived.
pub const APPROVAL_SKEW_MS: i64 = 5_000;
/// Maximum frame payload: 16 MiB.
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;
/// Maximum nftables ruleset size: 1 MiB.
pub const MAX_RULESET_LEN: usize = 1024 * 1024;
/// The boot guard, `bridge vopnsense_boot_guard` (design 4.2): drops
/// bridged frames to and from the physical WAN/LAN NICs until the guest
/// enforces. Persisted as `/etc/nftables.d/<name>.nft`, which
/// `vopnsense-boot-guard.service` and `vopnsense-install` name literally
/// (a test in `vopnsense-privileged` holds them equal).
pub const NFT_BOOT_GUARD_TABLE: &str = "vopnsense_boot_guard";
/// The route guard, `inet vopnsense_failclosed` (design 12.1, FAIL-003):
/// drops every packet the host would route to or from the vOPNsense
/// interfaces. Persisted like the boot guard.
pub const NFT_ROUTE_GUARD_TABLE: &str = "vopnsense_failclosed";
/// nftables tables that may be applied without approval (fail-closed
/// guards, design 4.2 and 8).
pub const NFT_APPROVAL_EXEMPT_TABLES: [&str; 2] = [NFT_BOOT_GUARD_TABLE, NFT_ROUTE_GUARD_TABLE];
/// Host configuration directories `CaptureHostNetwork` copies and
/// `RestoreHostNetwork` writes back (NET-010). The helper's capture sources
/// and the controller's capture summary (`vop_network::capture`) both use
/// this list, so the recorded summary names exactly what was saved.
pub const HOST_NETWORK_CAPTURE_DIRS: [&str; 4] = [
    "/etc/netplan",
    "/etc/NetworkManager/system-connections",
    "/etc/NetworkManager/conf.d",
    "/etc/systemd/network",
];
/// Command outputs `CaptureHostNetwork` writes into the capture directory,
/// in this order: `ip -j addr show`, `ip -j link show`, `ip -j route show
/// table all`, `ip -j -6 route show table all` and `nft list ruleset`
/// (nft's text format, not JSON). The helper and the controller's capture
/// summary (`vop_network::capture`) both use this list.
pub const HOST_NETWORK_CAPTURE_OUTPUTS: [&str; 5] = [
    "ip-addr.json",
    "ip-link.json",
    "ip-route4.json",
    "ip-route6.json",
    "nft-ruleset.nft",
];
/// The capture's manifest: the copied files per source directory, the
/// command outputs and the captured sysctl values (forwarding and bridge
/// netfilter), which `RestoreHostNetwork` writes back. The capture
/// directory is root-only (0700); only the helper reads it.
pub const HOST_NETWORK_CAPTURE_MANIFEST: &str = "manifest.json";
/// File name prefix of the systemd-networkd files `ApplyHostTopology`
/// writes for the physical WAN and LAN NICs
/// (`00-vopnsense-port-<nic>.network`, bridge ports). networkd uses the
/// first `.network` file in lexical order that matches a link, so a host
/// file whose name sorts before it keeps the NIC out of its bridge; the
/// controller's draft validation warns about such a file
/// (`vop_network::validate`).
pub const NETWORKD_PORT_PREFIX: &str = "00-vopnsense-port-";
/// Host packages that may be installed as prerequisites (design 3.1, 9).
pub const PREREQUISITE_PACKAGES: [&str; 17] = [
    "qemu-system-x86",
    "qemu-utils",
    "libvirt-daemon-system",
    "libvirt-clients",
    "ovmf",
    "nftables",
    "dnsmasq-base",
    "ppp",
    "systemd",
    "iproute2",
    "ethtool",
    "bridge-utils",
    "zstd",
    "ca-certificates",
    "libwebkit2gtk-4.1-0",
    "polkitd",
    "pkexec",
];

static PACKAGE_RE: Lazy<Option<Regex>> = Lazy::new(|| Regex::new(r"^[a-z0-9][a-z0-9+.-]+$").ok());
static TABLE_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"^vopnsense_[a-z0-9_]{1,48}$").ok());
static IFNAME_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$").ok());
static UNIT_RE: Lazy<Option<Regex>> = Lazy::new(|| {
    Regex::new(r"^(vopnsensed|vopnsense-[a-z0-9][a-z0-9-]*|libvirtd|virtqemud|systemd-networkd)(\.service|\.socket)?$").ok()
});
static IDENT_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$").ok());
/// Ports of the vOPNsense bridges that `SetLinkState` may toggle: the
/// bridges, the VM taps and the management link.
static VOP_PORT_RE: Lazy<Option<Regex>> = Lazy::new(|| {
    Regex::new(r"^(br-(wan|lan)|vnet-(wan|lan)|vnet[0-9]{1,5}|vopmgmt[0-9]|vop-[a-z0-9-]{1,11})$")
        .ok()
});
/// Foreign VM name or UUID (libvirt, VirtualBox, LXD, Multipass): no
/// leading `-` (option injection) and no whitespace.
static VM_ID_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"^[A-Za-z0-9_][A-Za-z0-9._:@+-]{0,127}$").ok());
/// Local user name owning a per-user hypervisor.
static USER_RE: Lazy<Option<Regex>> = Lazy::new(|| Regex::new(r"^[a-z_][a-z0-9_-]{0,31}$").ok());
/// LXD/Incus project name.
static PROJECT_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$").ok());
/// PCI path `dddd:bb:dd.f` of a NIC identity.
static PCI_PATH_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$").ok());

fn re_match(re: &Lazy<Option<Regex>>, s: &str) -> bool {
    re.as_ref().is_some_and(|r| r.is_match(s))
}

/// Errors from argument validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PrivArgError {
    /// Package name does not match the allowed pattern.
    #[error("invalid package name {0:?}")]
    InvalidPackageName(String),
    /// Package not in the allowlist or upgradable list.
    #[error("package {0:?} is not allowed")]
    PackageNotAllowed(String),
    /// An empty list where at least one item is required.
    #[error("{0} must not be empty")]
    Empty(&'static str),
    /// nftables table name invalid.
    #[error("invalid nftables table name {0:?} (must be vopnsense_*)")]
    InvalidTableName(String),
    /// nftables ruleset rejected.
    #[error("ruleset rejected: {0}")]
    RulesetRejected(String),
    /// sysctl key not in the allowlist.
    #[error("sysctl {0:?} is not allowed")]
    SysctlNotAllowed(String),
    /// sysctl value not allowed.
    #[error("sysctl value {0:?} is not allowed (0 or 1)")]
    InvalidSysctlValue(String),
    /// Path rejected.
    #[error("path rejected: {0}")]
    InvalidPath(String),
    /// Unit not allowed.
    #[error("unit {0:?} is not allowed")]
    UnitNotAllowed(String),
    /// Interface name invalid.
    #[error("invalid interface name {0:?}")]
    InvalidInterface(String),
    /// Identifier invalid.
    #[error("invalid {field}: {value:?}")]
    InvalidIdentifier {
        /// Field name.
        field: &'static str,
        /// Value.
        value: String,
    },
    /// `UninstallService` must keep data.
    #[error("uninstall must keep data")]
    KeepDataRequired,
    /// Value too large.
    #[error("{0} is too large")]
    TooLarge(&'static str),
}

/// apt upgrade mode (UPD-002). Release upgrades do not exist here
/// (PRE-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum AptMode {
    /// `apt-get upgrade`.
    Safe,
    /// `apt-get dist-upgrade` within the pinned release.
    Full,
}

/// systemd unit action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum ServiceAction {
    /// Enable at boot.
    Enable,
    /// Disable at boot.
    Disable,
    /// Restart.
    Restart,
}

/// Foreign hypervisor kind (VM-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum ForeignVmKind {
    /// libvirt (`virsh shutdown`).
    Libvirt,
    /// VirtualBox (`VBoxManage controlvm acpipowerbutton`).
    Virtualbox,
    /// VMware (`vmrun stop soft`).
    Vmware,
    /// LXD VM (`lxc stop`, never `--force`).
    Lxd,
    /// Multipass.
    Multipass,
    /// Incus VM (`incus stop`, never `--force`).
    Incus,
}

impl ForeignVmKind {
    /// True for hypervisors with projects (`--project`).
    pub fn has_projects(self) -> bool {
        matches!(self, ForeignVmKind::Lxd | ForeignVmKind::Incus)
    }
}

/// Ubuntu's optional runtime client on the untagged LAN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostLanClient {
    /// Static address of the Ubuntu client.
    pub address: Ipv4Addr,
    /// Appliance address on the untagged LAN.
    pub gateway: Ipv4Addr,
    /// IPv4 subnet prefix length shared by Ubuntu and the appliance.
    pub prefix_len: u8,
}

impl HostLanClient {
    /// Validate the addressing before creating or configuring any interfaces.
    pub fn validate(&self) -> Result<(), PrivArgError> {
        let invalid = || PrivArgError::InvalidIdentifier {
            field: "host_client",
            value: format!("{}/{} via {}", self.address, self.prefix_len, self.gateway),
        };
        let net = ipnet::Ipv4Net::new(self.gateway, self.prefix_len).map_err(|_| invalid())?;
        vop_domain::validation::validate_host_lan_ipv4(net, self.address, self.gateway)
            .map_err(|_| invalid())
    }
}

/// Host bridge topology to apply (design 12.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostTopologySpec {
    /// Physical WAN NIC name.
    pub wan_nic: String,
    /// Physical LAN NIC name.
    pub lan_nic: String,
    /// VLAN IDs tagged on `br-lan`.
    pub vlan_ids: Vec<u16>,
    /// PVID 1 untagged enabled on `br-lan`.
    pub lan_untagged: bool,
    /// Optional Ubuntu LAN client. Omission preserves the original operation encoding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_client: Option<HostLanClient>,
    /// WAN MAC for the VM NIC (also reused by the fallback).
    pub wan_mac: Option<MacAddr>,
    /// Stable identity (PCI path + permanent MAC) of the WAN NIC; the
    /// helper matches the NIC by it instead of by name when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wan_identity: Option<NicIdentity>,
    /// Stable identity of the LAN NIC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_identity: Option<NicIdentity>,
}

fn validate_nic_identity(field: &'static str, id: &NicIdentity) -> Result<(), PrivArgError> {
    if !re_match(&PCI_PATH_RE, &id.pci_path) || !id.perm_mac.is_valid_unicast() {
        return Err(PrivArgError::InvalidIdentifier {
            field,
            value: id.stable_id(),
        });
    }
    if !id.name.is_empty() {
        validate_ifname(&id.name)?;
    }
    Ok(())
}

/// A privileged operation (closed set, design 8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", content = "args", rename_all = "snake_case")]
pub enum PrivOp {
    /// Create the runtime root (`vopnsense:vopnsense`, 0750).
    CreateRuntimeRoot {
        /// Absolute path.
        path: PathBuf,
    },
    /// Install host packages.
    InstallPackages {
        /// Package names.
        names: Vec<String>,
    },
    /// apt upgrade.
    AptUpgrade {
        /// Mode.
        mode: AptMode,
        /// `APT::Get::Always-Include-Phased-Updates`.
        phased: bool,
    },
    /// Capture the host network configuration (NET-010).
    CaptureHostNetwork,
    /// Verify the manifest and files before disrupting the VM (NET-010).
    ValidateHostCapture {
        /// Capture identifier.
        capture_id: String,
    },
    /// Apply the host bridge topology.
    ApplyHostTopology {
        /// Topology.
        spec: HostTopologySpec,
    },
    /// Restore a captured host network configuration.
    RestoreHostNetwork {
        /// Capture identifier.
        capture_id: String,
    },
    /// Apply one nftables table atomically.
    NftApply {
        /// Table name (`vopnsense_*`).
        table: String,
        /// Ruleset text.
        ruleset: String,
    },
    /// Activate the fail-open fallback (FAIL-004).
    FallbackActivate {
        /// Pre-rendered profile identifier.
        profile_id: String,
    },
    /// Deactivate the fallback.
    FallbackDeactivate,
    /// Set a vOPNsense bridge port up or down.
    SetLinkState {
        /// Interface.
        iface: String,
        /// Up or down.
        up: bool,
    },
    /// Control a systemd unit.
    ServiceControl {
        /// Unit.
        unit: String,
        /// Action.
        action: ServiceAction,
    },
    /// Install a verified release.
    InstallRelease {
        /// Release identifier.
        release_id: String,
    },
    /// Uninstall the service (always keeps data).
    UninstallService {
        /// Must be `true`.
        keep_data: bool,
    },
    /// Set an allowlisted sysctl.
    SetSysctl {
        /// Key.
        key: String,
        /// Value.
        value: String,
    },
    /// Gracefully shut down one foreign VM (never deletes, VM-002).
    ShutdownForeignVm {
        /// Hypervisor kind.
        kind: ForeignVmKind,
        /// VM identifier (name or UUID).
        id: String,
        /// libvirt URI (`qemu:///system` or `qemu:///session`).
        uri: Option<String>,
        /// Owning user for per-user hypervisors.
        owner: Option<String>,
        /// LXD/Incus project (`None` = the default project).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project: Option<String>,
    },
    /// Read the privileged journal.
    ReadJournal {
        /// Entries since.
        since: Option<UtcTimestamp>,
    },
    /// Read-only: host forwarding state ([`HostForwardingStatus`]: boot
    /// guard, bridge and fallback tables loaded, forwarding sysctls). Also
    /// the boot-guard status query.
    HostForwardingStatus,
    /// Read-only: run the fallback verification checks (design 13.3,
    /// [`FallbackVerifyReport`]).
    FallbackVerify,
    /// Read-only dry run of a stored fail-open fallback profile (FAIL-001:
    /// a configured fail-open path is validated before it counts as
    /// operational): the profile is loaded and validated, its nftables
    /// scripts pass `nft -c`, its dnsmasq configuration passes
    /// `dnsmasq --test`, and pppd is present for a PPPoE WAN. Nothing is
    /// applied.
    FallbackValidate {
        /// Pre-rendered profile identifier.
        profile_id: String,
    },
    /// Read-only rogue DHCP probe (NET-004, design 12.3): on the physical
    /// LAN NIC, untagged and per VLAN, send one DHCPDISCOVER and/or one
    /// DHCPv6 Solicit and collect the offers for `listen_ms`. Sent with
    /// `AF_PACKET` straight onto the wire, so it works before the host
    /// topology exists and under the boot guard, and the appliance's own
    /// guest never sees (or answers) it. Nothing is configured.
    DhcpProbe {
        /// Physical LAN NIC.
        nic: String,
        /// One probe per segment.
        probes: Vec<DhcpProbeSpec>,
        /// Listen window per probe, [`DHCP_PROBE_LISTEN_MIN_MS`] to
        /// [`DHCP_PROBE_LISTEN_MAX_MS`].
        listen_ms: u32,
    },
}

/// DHCP family of a rogue DHCP probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DhcpFamily {
    /// DHCPv4.
    V4,
    /// DHCPv6.
    V6,
}

/// One segment of a [`PrivOp::DhcpProbe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpProbeSpec {
    /// VLAN ID (`None` = untagged).
    pub vlan: Option<u16>,
    /// Families to probe (not empty).
    pub families: std::collections::BTreeSet<DhcpFamily>,
}

/// One DHCP offer (DHCPv4 OFFER, DHCPv6 ADVERTISE or REPLY) seen by a
/// probe.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DhcpOffer {
    /// Family.
    pub family: DhcpFamily,
    /// Server identifier (option 54, else the IPv4 source) or the DHCPv6
    /// server's source address.
    pub server: std::net::IpAddr,
    /// Link-layer source of the offer, if known.
    pub server_mac: Option<MacAddr>,
}

/// Result of one segment of a [`PrivOp::DhcpProbe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpProbeOutcome {
    /// VLAN ID (`None` = untagged).
    pub vlan: Option<u16>,
    /// Families probed.
    pub families: std::collections::BTreeSet<DhcpFamily>,
    /// Every probe frame was sent and the full listen window elapsed.
    pub completed: bool,
    /// Offers received (deduplicated).
    pub offers: Vec<DhcpOffer>,
    /// Why the probe is incomplete (secret-free), if it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Shortest listen window of a [`PrivOp::DhcpProbe`].
pub const DHCP_PROBE_LISTEN_MIN_MS: u32 = 1_000;
/// Longest listen window of a [`PrivOp::DhcpProbe`].
pub const DHCP_PROBE_LISTEN_MAX_MS: u32 = 10_000;
/// Most segments in one [`PrivOp::DhcpProbe`].
pub const DHCP_PROBE_MAX_SEGMENTS: usize = 64;

fn validate_dhcp_probe(
    nic: &str,
    probes: &[DhcpProbeSpec],
    listen_ms: u32,
) -> Result<(), PrivArgError> {
    validate_ifname(nic)?;
    if probes.is_empty() {
        return Err(PrivArgError::Empty("probes"));
    }
    if probes.len() > DHCP_PROBE_MAX_SEGMENTS {
        return Err(PrivArgError::TooLarge("probes"));
    }
    if !(DHCP_PROBE_LISTEN_MIN_MS..=DHCP_PROBE_LISTEN_MAX_MS).contains(&listen_ms) {
        return Err(PrivArgError::InvalidIdentifier {
            field: "listen_ms",
            value: listen_ms.to_string(),
        });
    }
    let mut seen = std::collections::BTreeSet::new();
    for p in probes {
        if p.families.is_empty() {
            return Err(PrivArgError::Empty("families"));
        }
        if let Some(v) = p.vlan
            && !(1..=4094).contains(&v)
        {
            return Err(PrivArgError::InvalidIdentifier {
                field: "vlan",
                value: v.to_string(),
            });
        }
        if !seen.insert(p.vlan) {
            return Err(PrivArgError::InvalidIdentifier {
                field: "vlan",
                value: p
                    .vlan
                    .map_or_else(|| "untagged".to_owned(), |v| v.to_string()),
            });
        }
    }
    Ok(())
}

/// Approval column of the design table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum ApprovalRequirement {
    /// A valid token bound to this exact operation is required.
    Required,
    /// No approval.
    NotRequired,
    /// Pre-approved by the operator's policy selection (fail-open).
    PreApprovedByPolicy,
}

/// Validates a Debian package name.
pub fn validate_package_name(name: &str) -> Result<(), PrivArgError> {
    if name.len() <= 128 && re_match(&PACKAGE_RE, name) {
        Ok(())
    } else {
        Err(PrivArgError::InvalidPackageName(name.to_owned()))
    }
}

/// True if `name` may be installed: a prerequisite or currently upgradable
/// (`apt list --upgradable`).
pub fn package_allowed(name: &str, upgradable: &[String]) -> Result<(), PrivArgError> {
    validate_package_name(name)?;
    if PREREQUISITE_PACKAGES.contains(&name) || upgradable.iter().any(|u| u == name) {
        Ok(())
    } else {
        Err(PrivArgError::PackageNotAllowed(name.to_owned()))
    }
}

/// Validates an nftables table name.
pub fn validate_table_name(name: &str) -> Result<(), PrivArgError> {
    if re_match(&TABLE_RE, name) {
        Ok(())
    } else {
        Err(PrivArgError::InvalidTableName(name.to_owned()))
    }
}

const NFT_FAMILIES: [&str; 6] = ["inet", "ip", "ip6", "bridge", "netdev", "arp"];
/// Maximum brace nesting inside a table block.
const NFT_MAX_DEPTH: usize = 16;

/// Lexical token of an nftables script (only what the allowlist grammar
/// needs).
#[derive(Debug, Clone, PartialEq, Eq)]
enum NftTok {
    /// Bare word (keywords, names, numbers, operators).
    Word(String),
    /// Quoted string (never a keyword).
    Quoted,
    /// `{`.
    Open,
    /// `}`.
    Close,
    /// Statement separator: newline or `;`.
    Sep,
}

fn rejected(msg: impl Into<String>) -> PrivArgError {
    PrivArgError::RulesetRejected(msg.into())
}

/// Splits an nftables script into tokens: `#` comments are dropped,
/// backslash-newline continues a line, quoted strings are opaque.
fn nft_lex(text: &str) -> Result<Vec<NftTok>, PrivArgError> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut chars = text.chars().peekable();
    let flush = |word: &mut String, out: &mut Vec<NftTok>| {
        if !word.is_empty() {
            out.push(NftTok::Word(std::mem::take(word)));
        }
    };
    while let Some(c) = chars.next() {
        match c {
            '#' => {
                flush(&mut word, &mut out);
                while chars.peek().is_some_and(|n| *n != '\n') {
                    chars.next();
                }
            }
            '"' => {
                flush(&mut word, &mut out);
                let mut closed = false;
                while let Some(n) = chars.next() {
                    match n {
                        '\\' => {
                            chars.next();
                        }
                        '"' => {
                            closed = true;
                            break;
                        }
                        '\n' => break,
                        _ => {}
                    }
                }
                if !closed {
                    return Err(rejected("unterminated string"));
                }
                out.push(NftTok::Quoted);
            }
            '\\' if chars.peek() == Some(&'\n') => {
                chars.next();
                flush(&mut word, &mut out);
            }
            '{' | '}' | ';' | '\n' => {
                flush(&mut word, &mut out);
                out.push(match c {
                    '{' => NftTok::Open,
                    '}' => NftTok::Close,
                    _ => NftTok::Sep,
                });
            }
            c if c.is_whitespace() => flush(&mut word, &mut out),
            c if c.is_control() => return Err(rejected("control characters are not allowed")),
            c => word.push(c),
        }
    }
    flush(&mut word, &mut out);
    Ok(out)
}

/// One top-level statement: leading words and an optional `{ ... }` block.
struct NftStatement {
    words: Vec<String>,
    has_block: bool,
}

fn nft_statements(tokens: &[NftTok]) -> Result<Vec<NftStatement>, PrivArgError> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let mut words = Vec::new();
        let mut has_block = false;
        while let Some(t) = tokens.get(i) {
            match t {
                NftTok::Sep => {
                    i += 1;
                    break;
                }
                NftTok::Word(w) if !has_block => words.push(w.clone()),
                NftTok::Quoted if !has_block => words.push("\"".to_owned()),
                NftTok::Open if !has_block => {
                    has_block = true;
                    i = nft_skip_block(tokens, i)?;
                    continue;
                }
                NftTok::Close => return Err(rejected("unbalanced `}`")),
                _ => return Err(rejected("unexpected tokens after a table block")),
            }
            i += 1;
        }
        if !words.is_empty() || has_block {
            out.push(NftStatement { words, has_block });
        }
    }
    Ok(out)
}

/// Skips the block opening at `tokens[start]`; returns the index after its
/// matching `}`. Rejects `include` anywhere inside.
fn nft_skip_block(tokens: &[NftTok], start: usize) -> Result<usize, PrivArgError> {
    let mut depth = 0usize;
    for (j, t) in tokens.iter().enumerate().skip(start) {
        match t {
            NftTok::Open => {
                depth += 1;
                if depth > NFT_MAX_DEPTH {
                    return Err(rejected("blocks nested too deeply"));
                }
            }
            NftTok::Close => {
                depth -= 1;
                if depth == 0 {
                    return Ok(j + 1);
                }
            }
            NftTok::Word(w) if w == "include" || w == "define" => {
                return Err(rejected(format!("{w} is not allowed")));
            }
            _ => {}
        }
    }
    Err(rejected("unbalanced `{`"))
}

/// Checks `[family] name` and that `name` is the operation's table.
fn nft_table_ref(rest: &[String], table: &str) -> Result<(), PrivArgError> {
    let name = match rest {
        [family, name] if NFT_FAMILIES.contains(&family.as_str()) => name,
        [name] => name,
        _ => return Err(rejected("expected `[family] <table>`")),
    };
    if name == table {
        Ok(())
    } else {
        Err(rejected(format!(
            "references table {name:?} instead of {table:?}"
        )))
    }
}

/// Validates a ruleset for table `table` against an **allowlist grammar**.
/// The script may contain only these top-level statements:
///
/// * `table [family] <table> [{ ... }]` — declarations scoped to the
///   operation's own table (everything inside a table block is bound to
///   that table by nft's grammar);
/// * `flush table [family] <table>`, `delete table [family] <table>`,
///   `destroy table [family] <table>`.
///
/// Every other top-level command (`add`, `insert`, `rename`, `reset`,
/// `list`, `define`, `include`, `flush ruleset`, objects such as `ct
/// helper`, `synproxy`, `secmark` addressed by family/table, ...) is
/// rejected, so no statement can touch a foreign table. `include` and
/// `define` are also rejected inside blocks. The helper additionally runs
/// `nft -c` before applying.
pub fn validate_ruleset(table: &str, ruleset: &str) -> Result<(), PrivArgError> {
    validate_table_name(table)?;
    if ruleset.trim().is_empty() {
        return Err(PrivArgError::Empty("ruleset"));
    }
    if ruleset.len() > MAX_RULESET_LEN {
        return Err(PrivArgError::TooLarge("ruleset"));
    }
    let statements = nft_statements(&nft_lex(ruleset)?)?;
    if statements.is_empty() {
        return Err(PrivArgError::Empty("ruleset"));
    }
    for st in &statements {
        match st.words.split_first() {
            Some((first, rest)) if first == "table" => nft_table_ref(rest, table)?,
            Some((first, rest)) if matches!(first.as_str(), "flush" | "delete" | "destroy") => {
                if st.has_block {
                    return Err(rejected(format!("`{first}` takes no block")));
                }
                match rest.split_first() {
                    Some((obj, r)) if obj == "table" => nft_table_ref(r, table)?,
                    _ => return Err(rejected(format!("only `{first} table <table>` is allowed"))),
                }
            }
            Some((first, _)) => {
                return Err(rejected(format!(
                    "top-level command {first:?} is not allowed"
                )));
            }
            None => return Err(rejected("block without a table declaration")),
        }
    }
    Ok(())
}

/// Global sysctl keys of the allowlist.
pub const SYSCTL_GLOBAL_KEYS: [&str; 5] = [
    "net.ipv4.ip_forward",
    "net.ipv6.conf.all.forwarding",
    "net.bridge.bridge-nf-call-iptables",
    "net.bridge.bridge-nf-call-ip6tables",
    "net.bridge.bridge-nf-call-arptables",
];

/// True for the interfaces whose forwarding sysctls the helper may set:
/// `br-wan`, `br-lan`, their VLAN devices `br-<wan|lan>.<vid>` (VID
/// 1–4094, no leading zero) and the fallback PPPoE link `vop-ppp0`.
pub fn is_vop_forwarding_iface(name: &str) -> bool {
    if name == names::FALLBACK_PPP_IFACE {
        return true;
    }
    let (base, vid) = match name.split_once('.') {
        Some((b, v)) => (b, Some(v)),
        None => (name, None),
    };
    if base != names::BRIDGE_WAN && base != names::BRIDGE_LAN {
        return false;
    }
    match vid {
        None => true,
        Some(v) => {
            !v.starts_with('0')
                && v.len() <= 4
                && v.bytes().all(|b| b.is_ascii_digit())
                && v.parse::<u16>().is_ok_and(|n| (1..=4094).contains(&n))
        }
    }
}

/// An allowlisted sysctl key, parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SysctlKey<'a> {
    /// One of [`SYSCTL_GLOBAL_KEYS`].
    Global(&'a str),
    /// `net.<family>.conf.<iface>.<leaf>`.
    Iface {
        /// `ipv4` or `ipv6`.
        family: &'static str,
        /// Interface name (may contain a VLAN dot).
        iface: &'a str,
        /// `forwarding` or `force_forwarding`.
        leaf: &'a str,
    },
}

fn parse_sysctl_key(key: &str) -> Option<SysctlKey<'_>> {
    if SYSCTL_GLOBAL_KEYS.contains(&key) {
        return Some(SysctlKey::Global(key));
    }
    for (family, leaves) in [
        ("ipv6", &["forwarding", "force_forwarding"][..]),
        ("ipv4", &["forwarding"][..]),
    ] {
        let Some(rest) = key
            .strip_prefix("net.")
            .and_then(|r| r.strip_prefix(family))
            .and_then(|r| r.strip_prefix(".conf."))
        else {
            continue;
        };
        let (iface, leaf) = rest.rsplit_once('.')?;
        return (leaves.contains(&leaf) && is_vop_forwarding_iface(iface)).then_some(
            SysctlKey::Iface {
                family,
                iface,
                leaf,
            },
        );
    }
    None
}

/// Validates a sysctl key against the allowlist (design 8):
/// [`SYSCTL_GLOBAL_KEYS`], `net.ipv6.conf.<if>.forwarding`,
/// `net.ipv6.conf.<if>.force_forwarding` (kernel ≥ 6.17) and
/// `net.ipv4.conf.<if>.forwarding` for the interfaces of
/// [`is_vop_forwarding_iface`].
pub fn validate_sysctl_key(key: &str) -> Result<(), PrivArgError> {
    parse_sysctl_key(key)
        .map(|_| ())
        .ok_or_else(|| PrivArgError::SysctlNotAllowed(key.to_owned()))
}

/// Validates a sysctl key/value against the allowlist (design 8); values
/// are `0` or `1`.
pub fn validate_sysctl(key: &str, value: &str) -> Result<(), PrivArgError> {
    validate_sysctl_key(key)?;
    if value != "0" && value != "1" {
        return Err(PrivArgError::InvalidSysctlValue(value.to_owned()));
    }
    Ok(())
}

/// The `/proc/sys` file of an allowlisted sysctl key. Separator dots
/// become `/`; the dot of a VLAN device name is kept
/// (`net.ipv6.conf.br-lan.20.forwarding` →
/// `/proc/sys/net/ipv6/conf/br-lan.20/forwarding`). Keys outside the
/// allowlist are rejected, so the result never leaves the allowlisted
/// files (no traversal).
pub fn sysctl_proc_path(key: &str) -> Result<PathBuf, PrivArgError> {
    let mut p = PathBuf::from("/proc/sys");
    match parse_sysctl_key(key).ok_or_else(|| PrivArgError::SysctlNotAllowed(key.to_owned()))? {
        SysctlKey::Global(k) => p.extend(k.split('.')),
        SysctlKey::Iface {
            family,
            iface,
            leaf,
        } => p.extend(["net", family, "conf", iface, leaf]),
    }
    if p.components()
        .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(PrivArgError::InvalidPath(key.to_owned()));
    }
    Ok(p)
}

/// The sysctl(8) spelling of an allowlisted key: inside the interface
/// name `.` becomes `/` (`net.ipv6.conf.br-lan/20.forwarding`).
pub fn sysctl_cli_key(key: &str) -> Result<String, PrivArgError> {
    match parse_sysctl_key(key).ok_or_else(|| PrivArgError::SysctlNotAllowed(key.to_owned()))? {
        SysctlKey::Global(k) => Ok(k.to_owned()),
        SysctlKey::Iface {
            family,
            iface,
            leaf,
        } => Ok(format!(
            "net.{family}.conf.{}.{leaf}",
            iface.replace('.', "/")
        )),
    }
}

const SYSTEM_TOP_DIRS: [&str; 15] = [
    "bin", "boot", "dev", "etc", "lib", "lib32", "lib64", "libx32", "proc", "run", "sbin", "sys",
    "usr", "tmp", "snap",
];

/// Validates a runtime-root path: absolute, normalized (no `.`/`..`), no
/// control characters, at least two levels deep and not under a system
/// directory.
pub fn validate_runtime_root_path(path: &Path) -> Result<(), PrivArgError> {
    let bad = |m: &str| Err(PrivArgError::InvalidPath(m.to_owned()));
    let Some(text) = path.to_str() else {
        return bad("not valid UTF-8");
    };
    if text.len() > 4096 {
        return bad("too long");
    }
    if text.chars().any(char::is_control) {
        return bad("contains control characters");
    }
    if !path.is_absolute() {
        return bad("not absolute");
    }
    if text.contains("//") || (text.len() > 1 && text.ends_with('/')) {
        return bad("not normalized");
    }
    if text.split('/').any(|seg| seg == "." || seg == "..") {
        return bad("contains . or .. components");
    }
    let mut normals = Vec::new();
    for c in path.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(n) => normals.push(n.to_string_lossy().into_owned()),
            _ => return bad("contains . or .. components"),
        }
    }
    if normals.len() < 2 {
        return bad("must be at least two levels below /");
    }
    if SYSTEM_TOP_DIRS.contains(&normals[0].as_str()) {
        return bad("system directories are not allowed");
    }
    Ok(())
}

/// Validates a unit name (`vopnsensed`, `vopnsense-*`, `libvirtd`,
/// `systemd-networkd`).
pub fn validate_unit(unit: &str) -> Result<(), PrivArgError> {
    if re_match(&UNIT_RE, unit) {
        Ok(())
    } else {
        Err(PrivArgError::UnitNotAllowed(unit.to_owned()))
    }
}

/// Validates a Linux interface name (≤ 15 characters, not `lo`).
pub fn validate_ifname(name: &str) -> Result<(), PrivArgError> {
    if re_match(&IFNAME_RE, name) && name != "lo" {
        Ok(())
    } else {
        Err(PrivArgError::InvalidInterface(name.to_owned()))
    }
}

/// Validates an interface for `SetLinkState`: only vOPNsense bridge ports
/// (`br-wan`, `br-lan`, VM taps `vnet*`, `vopmgmt*`, `vop-*`). The helper
/// must additionally check at run time that the interface is enslaved to
/// a vOPNsense bridge.
pub fn validate_bridge_port(name: &str) -> Result<(), PrivArgError> {
    if re_match(&VOP_PORT_RE, name) {
        Ok(())
    } else {
        Err(PrivArgError::InvalidInterface(name.to_owned()))
    }
}

/// Validates a foreign VM identifier for `kind`.
///
/// * VMware: an absolute, normalized path to a `.vmx` file (spaces are
///   allowed; it is a single argv element).
/// * Others: a name or UUID matching `^[A-Za-z0-9_][A-Za-z0-9._:@+-]{0,127}$`
///   (no leading `-`, no whitespace).
///
/// Executors pass the identifier as one argv element, after `--` where the
/// tool supports it, and never through a shell.
pub fn validate_foreign_vm_id(kind: ForeignVmKind, id: &str) -> Result<(), PrivArgError> {
    let ok = match kind {
        ForeignVmKind::Vmware => {
            id.len() <= 1024
                && id.starts_with('/')
                && id.ends_with(".vmx")
                && !id.chars().any(char::is_control)
                && !id.contains("//")
                && !id.split('/').any(|seg| seg == "." || seg == "..")
        }
        _ => re_match(&VM_ID_RE, id),
    };
    if ok {
        Ok(())
    } else {
        Err(PrivArgError::InvalidIdentifier {
            field: "id",
            value: id.to_owned(),
        })
    }
}

/// Validates an opaque identifier (no path separators or `..`).
pub fn validate_ident(field: &'static str, value: &str) -> Result<(), PrivArgError> {
    if re_match(&IDENT_RE, value) && !value.contains("..") {
        Ok(())
    } else {
        Err(PrivArgError::InvalidIdentifier {
            field,
            value: value.to_owned(),
        })
    }
}

impl PrivOp {
    /// Stable operation name (snake_case), used in the journal.
    pub fn name(&self) -> &'static str {
        match self {
            PrivOp::CreateRuntimeRoot { .. } => "create_runtime_root",
            PrivOp::InstallPackages { .. } => "install_packages",
            PrivOp::AptUpgrade { .. } => "apt_upgrade",
            PrivOp::CaptureHostNetwork => "capture_host_network",
            PrivOp::ValidateHostCapture { .. } => "validate_host_capture",
            PrivOp::ApplyHostTopology { .. } => "apply_host_topology",
            PrivOp::RestoreHostNetwork { .. } => "restore_host_network",
            PrivOp::NftApply { .. } => "nft_apply",
            PrivOp::FallbackActivate { .. } => "fallback_activate",
            PrivOp::FallbackDeactivate => "fallback_deactivate",
            PrivOp::SetLinkState { .. } => "set_link_state",
            PrivOp::ServiceControl { .. } => "service_control",
            PrivOp::InstallRelease { .. } => "install_release",
            PrivOp::UninstallService { .. } => "uninstall_service",
            PrivOp::SetSysctl { .. } => "set_sysctl",
            PrivOp::ShutdownForeignVm { .. } => "shutdown_foreign_vm",
            PrivOp::ReadJournal { .. } => "read_journal",
            PrivOp::HostForwardingStatus => "host_forwarding_status",
            PrivOp::FallbackVerify => "fallback_verify",
            PrivOp::FallbackValidate { .. } => "fallback_validate",
            PrivOp::DhcpProbe { .. } => "dhcp_probe",
        }
    }

    /// Approval requirement (design 8 table).
    pub fn approval_requirement(&self) -> ApprovalRequirement {
        use ApprovalRequirement::*;
        match self {
            PrivOp::CaptureHostNetwork
            | PrivOp::ValidateHostCapture { .. }
            | PrivOp::SetLinkState { .. }
            | PrivOp::ReadJournal { .. }
            | PrivOp::HostForwardingStatus
            | PrivOp::FallbackVerify
            | PrivOp::FallbackValidate { .. }
            | PrivOp::DhcpProbe { .. } => NotRequired,
            PrivOp::NftApply { table, .. }
                if NFT_APPROVAL_EXEMPT_TABLES.contains(&table.as_str()) =>
            {
                NotRequired
            }
            PrivOp::FallbackActivate { .. } | PrivOp::FallbackDeactivate => PreApprovedByPolicy,
            _ => Required,
        }
    }

    /// True if a token bound to this exact operation is mandatory.
    pub fn approval_required(&self) -> bool {
        self.approval_requirement() == ApprovalRequirement::Required
    }

    /// Validates the operation's arguments **syntactically** (no host
    /// state). The helper's admission check is [`PrivOp::validate_admission`]
    /// (called by [`PrivRequest::authorize`]), which adds the package
    /// allowlist.
    pub fn validate(&self) -> Result<(), PrivArgError> {
        match self {
            PrivOp::CreateRuntimeRoot { path } => validate_runtime_root_path(path),
            PrivOp::InstallPackages { names } => {
                if names.is_empty() {
                    return Err(PrivArgError::Empty("names"));
                }
                if names.len() > 512 {
                    return Err(PrivArgError::TooLarge("names"));
                }
                names.iter().try_for_each(|n| validate_package_name(n))
            }
            PrivOp::AptUpgrade { .. }
            | PrivOp::CaptureHostNetwork
            | PrivOp::FallbackDeactivate
            | PrivOp::ReadJournal { .. }
            | PrivOp::HostForwardingStatus
            | PrivOp::FallbackVerify => Ok(()),
            PrivOp::ApplyHostTopology { spec } => {
                validate_ifname(&spec.wan_nic)?;
                validate_ifname(&spec.lan_nic)?;
                if spec.wan_nic == spec.lan_nic {
                    return Err(PrivArgError::InvalidInterface(spec.lan_nic.clone()));
                }
                if let Some(client) = spec.host_client {
                    if !spec.lan_untagged {
                        return Err(PrivArgError::InvalidIdentifier {
                            field: "lan_untagged",
                            value: "the Ubuntu LAN client requires an untagged LAN".into(),
                        });
                    }
                    for nic in [&spec.wan_nic, &spec.lan_nic] {
                        if matches!(nic.as_str(), names::HOST_CLIENT | names::HOST_CLIENT_PEER) {
                            return Err(PrivArgError::InvalidInterface(nic.clone()));
                        }
                    }
                    client.validate()?;
                }
                if let Some(v) = spec.vlan_ids.iter().find(|v| !(1..=4094).contains(*v)) {
                    return Err(PrivArgError::InvalidIdentifier {
                        field: "vlan_ids",
                        value: v.to_string(),
                    });
                }
                if spec.wan_mac.is_some_and(|m| !m.is_valid_unicast()) {
                    return Err(PrivArgError::InvalidIdentifier {
                        field: "wan_mac",
                        value: spec.wan_mac.map(|m| m.to_string()).unwrap_or_default(),
                    });
                }
                if let Some(id) = &spec.wan_identity {
                    validate_nic_identity("wan_identity", id)?;
                }
                if let Some(id) = &spec.lan_identity {
                    validate_nic_identity("lan_identity", id)?;
                }
                if let (Some(w), Some(l)) = (&spec.wan_identity, &spec.lan_identity)
                    && w.same_device(l)
                {
                    return Err(PrivArgError::InvalidIdentifier {
                        field: "lan_identity",
                        value: l.stable_id(),
                    });
                }
                Ok(())
            }
            PrivOp::ValidateHostCapture { capture_id }
            | PrivOp::RestoreHostNetwork { capture_id } => validate_ident("capture_id", capture_id),
            PrivOp::NftApply { table, ruleset } => validate_ruleset(table, ruleset),
            PrivOp::FallbackActivate { profile_id } | PrivOp::FallbackValidate { profile_id } => {
                validate_ident("profile_id", profile_id)
            }
            PrivOp::SetLinkState { iface, .. } => validate_bridge_port(iface),
            PrivOp::ServiceControl { unit, .. } => validate_unit(unit),
            PrivOp::InstallRelease { release_id } => validate_ident("release_id", release_id),
            PrivOp::UninstallService { keep_data } => {
                if *keep_data {
                    Ok(())
                } else {
                    Err(PrivArgError::KeepDataRequired)
                }
            }
            PrivOp::SetSysctl { key, value } => validate_sysctl(key, value),
            PrivOp::DhcpProbe {
                nic,
                probes,
                listen_ms,
            } => validate_dhcp_probe(nic, probes, *listen_ms),
            PrivOp::ShutdownForeignVm {
                kind,
                id,
                uri,
                owner,
                project,
            } => {
                validate_foreign_vm_id(*kind, id)?;
                if let Some(p) = project
                    && (!kind.has_projects() || !re_match(&PROJECT_RE, p) || p.contains(".."))
                {
                    return Err(PrivArgError::InvalidIdentifier {
                        field: "project",
                        value: p.clone(),
                    });
                }
                match (kind, uri.as_deref()) {
                    (ForeignVmKind::Libvirt, Some("qemu:///system" | "qemu:///session")) => {}
                    (ForeignVmKind::Libvirt, other) => {
                        return Err(PrivArgError::InvalidIdentifier {
                            field: "uri",
                            value: other.unwrap_or_default().to_owned(),
                        });
                    }
                    (_, None) => {}
                    (_, Some(u)) => {
                        return Err(PrivArgError::InvalidIdentifier {
                            field: "uri",
                            value: u.to_owned(),
                        });
                    }
                }
                if let Some(o) = owner
                    && !re_match(&USER_RE, o)
                {
                    return Err(PrivArgError::InvalidIdentifier {
                        field: "owner",
                        value: o.clone(),
                    });
                }
                Ok(())
            }
        }
    }
}

impl PrivOp {
    /// Full admission validation: [`PrivOp::validate`] plus, for
    /// `InstallPackages`, every name must be a prerequisite
    /// ([`PREREQUISITE_PACKAGES`]) or currently upgradable (`upgradable` =
    /// the helper's own `apt list --upgradable`).
    pub fn validate_admission(&self, upgradable: &[String]) -> Result<(), PrivArgError> {
        self.validate()?;
        if let PrivOp::InstallPackages { names } = self {
            names
                .iter()
                .try_for_each(|n| package_allowed(n, upgradable))?;
        }
        Ok(())
    }
}

/// Canonical JSON: object keys sorted (bytewise), no insignificant
/// whitespace, serde_json number and string formatting.
pub fn canonical_json<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    let v = serde_json::to_value(value)?;
    let mut out = String::new();
    write_canonical(&v, &mut out)?;
    Ok(out)
}

fn write_canonical(v: &serde_json::Value, out: &mut String) -> Result<(), serde_json::Error> {
    use serde_json::Value;
    match v {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k)?);
                out.push(':');
                if let Some(val) = map.get(k) {
                    write_canonical(val, out)?;
                }
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        other => out.push_str(&serde_json::to_string(other)?),
    }
    Ok(())
}

/// Lowercase hex SHA-256 of the canonical JSON of `value`.
pub fn canonical_hash<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    let json = canonical_json(value)?;
    Ok(hex::encode(Sha256::digest(json.as_bytes())))
}

/// `sha256(canonical_json(op))` (design 8).
pub fn op_hash(op: &PrivOp) -> Result<String, serde_json::Error> {
    canonical_hash(op)
}

/// Errors from token handling.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    /// HMAC key shorter than 32 bytes.
    #[error("approval key must be at least 32 bytes")]
    KeyTooShort,
    /// Token expired.
    #[error("approval token expired")]
    Expired,
    /// Token expiry is further ahead than the maximum lifetime.
    #[error("approval token lifetime exceeds 5 minutes")]
    TooLongLived,
    /// Token bound to a different operation.
    #[error("approval token is bound to a different operation")]
    HashMismatch,
    /// Token issued for a different purpose (domain separation).
    #[error("approval token was issued for a different purpose")]
    WrongPurpose,
    /// MAC verification failed.
    #[error("approval token signature invalid")]
    BadMac,
    /// Malformed token fields.
    #[error("approval token malformed")]
    Malformed,
    /// Subject serialization failed.
    #[error("cannot serialize the approved subject: {0}")]
    Serialize(String),
    /// A required token is missing.
    #[error("approval token required")]
    Missing,
    /// The token's nonce was already used (single use).
    #[error("approval token already used")]
    Replayed,
    /// The replay cache is full of unexpired nonces (fail closed).
    #[error("too many outstanding approval tokens")]
    ReplayCacheFull,
    /// A fail-open policy grant is required and missing.
    #[error("fail-open policy grant required")]
    PolicyGrantMissing,
    /// The policy grant is older than a grant already seen.
    #[error("fail-open policy grant superseded")]
    PolicyGrantSuperseded,
}

/// HMAC key shared by the controller and the privileged helper.
#[derive(Clone)]
pub struct ApprovalKey(Secret<Vec<u8>>);

impl std::fmt::Debug for ApprovalKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ApprovalKey(***)")
    }
}

impl ApprovalKey {
    /// Wraps key material (≥ 32 bytes).
    pub fn new(bytes: Vec<u8>) -> Result<Self, TokenError> {
        if bytes.len() < 32 {
            return Err(TokenError::KeyTooShort);
        }
        Ok(ApprovalKey(Secret::new(bytes)))
    }

    fn mac(&self) -> Result<Hmac<Sha256>, TokenError> {
        <Hmac<Sha256> as KeyInit>::new_from_slice(self.0.expose())
            .map_err(|_| TokenError::KeyTooShort)
    }

    fn tag(&self, message: &str) -> Result<String, TokenError> {
        let mut m = self.mac()?;
        m.update(message.as_bytes());
        Ok(hex::encode(m.finalize().into_bytes()))
    }

    fn check(&self, message: &str, mac_hex: &str) -> Result<(), TokenError> {
        let tag = hex::decode(mac_hex).map_err(|_| TokenError::Malformed)?;
        let mut m = self.mac()?;
        m.update(message.as_bytes());
        m.verify_slice(&tag).map_err(|_| TokenError::BadMac)
    }
}

/// What an approval token authorizes. Part of the MAC message, so a token
/// for one kind of subject can never be presented for another (domain
/// separation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum ApprovalPurpose {
    /// One exact [`PrivOp`] (verified by the privileged helper).
    PrivOp,
    /// A configuration plan (verified by the controller).
    ConfigPlan,
    /// A protected (secret-bearing) export or backup.
    ProtectedExport,
    /// Any other operator approval subject.
    Other,
}

impl ApprovalPurpose {
    fn tag(self) -> &'static str {
        match self {
            ApprovalPurpose::PrivOp => "priv_op",
            ApprovalPurpose::ConfigPlan => "config_plan",
            ApprovalPurpose::ProtectedExport => "protected_export",
            ApprovalPurpose::Other => "other",
        }
    }
}

/// An approval token bound to one subject hash (design 4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ApprovalToken {
    /// What the token authorizes.
    pub purpose: ApprovalPurpose,
    /// Hex SHA-256 of the canonical subject.
    pub op_hash: String,
    /// 128-bit random nonce (32 lowercase hex); single use.
    pub nonce: String,
    /// Expiry.
    pub expires_at: UtcTimestamp,
    /// Hex HMAC-SHA256.
    pub mac: String,
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A fresh 128-bit nonce as 32 lowercase hex characters.
pub fn new_nonce() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

impl ApprovalToken {
    fn mac_message(&self) -> String {
        format!(
            "vopnsense-approval-v2\n{}\n{}\n{}\n{}",
            self.purpose.tag(),
            self.nonce,
            self.op_hash,
            self.expires_at.as_millis()
        )
    }

    /// Signs a token for a subject hash with an explicit nonce and expiry.
    pub fn sign_hash(
        key: &ApprovalKey,
        purpose: ApprovalPurpose,
        op_hash: &str,
        nonce: &str,
        expires_at: UtcTimestamp,
    ) -> Result<Self, TokenError> {
        let mut t = ApprovalToken {
            purpose,
            op_hash: op_hash.to_owned(),
            nonce: nonce.to_owned(),
            expires_at,
            mac: String::new(),
        };
        t.mac = key.tag(&t.mac_message())?;
        Ok(t)
    }

    /// Issues a token for `subject` (any serializable approved object of
    /// the given purpose) valid for 5 minutes, with a fresh nonce.
    pub fn issue<T: Serialize>(
        key: &ApprovalKey,
        purpose: ApprovalPurpose,
        subject: &T,
        now: UtcTimestamp,
    ) -> Result<Self, TokenError> {
        let h = canonical_hash(subject).map_err(|e| TokenError::Serialize(e.to_string()))?;
        Self::sign_hash(
            key,
            purpose,
            &h,
            &new_nonce(),
            now.plus_millis(APPROVAL_TTL_MS),
        )
    }

    /// Issues a token for one privileged operation.
    pub fn issue_op(key: &ApprovalKey, op: &PrivOp, now: UtcTimestamp) -> Result<Self, TokenError> {
        Self::issue(key, ApprovalPurpose::PrivOp, op, now)
    }

    /// Verifies the token for `subject` at `now`: format, MAC, purpose,
    /// binding, expiry and maximum lifetime. Single use is enforced
    /// separately with a [`ReplayGuard`].
    pub fn verify<T: Serialize>(
        &self,
        key: &ApprovalKey,
        purpose: ApprovalPurpose,
        subject: &T,
        now: UtcTimestamp,
    ) -> Result<(), TokenError> {
        if !is_lower_hex(&self.op_hash, 64) || !is_lower_hex(&self.nonce, 32) {
            return Err(TokenError::Malformed);
        }
        key.check(&self.mac_message(), &self.mac)?;
        if self.purpose != purpose {
            return Err(TokenError::WrongPurpose);
        }
        let h = canonical_hash(subject).map_err(|e| TokenError::Serialize(e.to_string()))?;
        if h != self.op_hash {
            return Err(TokenError::HashMismatch);
        }
        if now >= self.expires_at {
            return Err(TokenError::Expired);
        }
        if self.expires_at.millis_since(now) > APPROVAL_TTL_MS + APPROVAL_SKEW_MS {
            return Err(TokenError::TooLongLived);
        }
        Ok(())
    }

    /// Verifies the token for one privileged operation.
    pub fn verify_op(
        &self,
        key: &ApprovalKey,
        op: &PrivOp,
        now: UtcTimestamp,
    ) -> Result<(), TokenError> {
        self.verify(key, ApprovalPurpose::PrivOp, op, now)
    }
}

/// Standing grant proving that the operator selected the fail-open policy
/// (FAIL-004) in configuration revision `revision`.
///
/// The controller mints it when a revision with `FailurePolicy::FailOpen`
/// is applied and attaches it to `FallbackActivate`/`FallbackDeactivate`.
/// It carries no 5-minute expiry (the fallback runs when the VM fails, long
/// after the approval), but the helper rejects grants older than the newest
/// one it has accepted ([`AdmissionState`]), so re-selecting the policy
/// supersedes older grants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyGrant {
    /// Configuration revision that selected fail-open.
    pub revision: u64,
    /// Issue time.
    pub issued_at: UtcTimestamp,
    /// Hex HMAC-SHA256.
    pub mac: String,
}

impl PolicyGrant {
    fn mac_message(revision: u64, issued_at: UtcTimestamp) -> String {
        format!(
            "vopnsense-policy-v1\nfail_open\n{revision}\n{}",
            issued_at.as_millis()
        )
    }

    /// Issues a fail-open grant for `revision`.
    pub fn issue(key: &ApprovalKey, revision: u64, now: UtcTimestamp) -> Result<Self, TokenError> {
        Ok(PolicyGrant {
            revision,
            issued_at: now,
            mac: key.tag(&Self::mac_message(revision, now))?,
        })
    }

    /// Verifies the MAC.
    pub fn verify(&self, key: &ApprovalKey) -> Result<(), TokenError> {
        key.check(&Self::mac_message(self.revision, self.issued_at), &self.mac)
    }
}

/// Maximum number of unexpired nonces remembered by a [`ReplayGuard`].
pub const MAX_REPLAY_ENTRIES: usize = 65_536;

/// Remembers the nonces of accepted tokens until they expire, so each
/// token is single use.
#[derive(Debug, Clone, Default)]
pub struct ReplayGuard {
    seen: std::collections::HashMap<String, UtcTimestamp>,
}

impl ReplayGuard {
    /// An empty guard.
    pub fn new() -> Self {
        ReplayGuard::default()
    }

    /// Number of remembered nonces.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// True when no nonce is remembered.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Fails if `token` was already used; does not record it.
    pub fn check(&self, token: &ApprovalToken) -> Result<(), TokenError> {
        if self.seen.contains_key(&token.nonce) {
            Err(TokenError::Replayed)
        } else {
            Ok(())
        }
    }

    /// Records `token` as used (after pruning expired entries). Fails if it
    /// was already used or the cache is full.
    pub fn record(&mut self, token: &ApprovalToken, now: UtcTimestamp) -> Result<(), TokenError> {
        self.seen.retain(|_, exp| *exp > now);
        self.check(token)?;
        if self.seen.len() >= MAX_REPLAY_ENTRIES {
            return Err(TokenError::ReplayCacheFull);
        }
        self.seen.insert(token.nonce.clone(), token.expires_at);
        Ok(())
    }
}

/// Helper-side admission state that persists across requests.
#[derive(Debug, Clone, Default)]
pub struct AdmissionState {
    /// Used token nonces.
    pub replay: ReplayGuard,
    /// Newest accepted fail-open grant revision; older grants are rejected.
    pub policy_floor: u64,
}

/// Inputs of the helper's admission check.
#[derive(Debug)]
pub struct AdmissionContext<'a> {
    /// Shared HMAC key.
    pub key: &'a ApprovalKey,
    /// Current time.
    pub now: UtcTimestamp,
    /// Package names from the helper's own `apt list --upgradable`.
    pub upgradable: &'a [String],
    /// Persistent admission state.
    pub state: &'a mut AdmissionState,
}

/// A request to the helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivRequest {
    /// Correlation identifier.
    pub request_id: String,
    /// Operation.
    pub op: PrivOp,
    /// Approval token, when required.
    pub approval: Option<ApprovalToken>,
    /// Fail-open policy grant, for policy pre-approved operations.
    #[serde(default)]
    pub policy_grant: Option<PolicyGrant>,
}

/// Why the helper refused or failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum PrivErrorCode {
    /// Peer is not the controller user, or approval denied (APP-002).
    AuthorizationDenied,
    /// Approval token missing or invalid.
    ApprovalInvalid,
    /// Argument validation failed.
    InvalidArgument,
    /// The operation ran and failed; nothing or only reported parts
    /// changed.
    ExecutionFailed,
    /// Protocol error.
    Protocol,
    /// Internal error.
    Internal,
}

impl PrivRequest {
    /// Creates a request with a fresh identifier.
    pub fn new(op: PrivOp, approval: Option<ApprovalToken>) -> Self {
        PrivRequest {
            request_id: uuid::Uuid::new_v4().to_string(),
            op,
            approval,
            policy_grant: None,
        }
    }

    /// Attaches a fail-open policy grant.
    pub fn with_policy_grant(mut self, grant: PolicyGrant) -> Self {
        self.policy_grant = Some(grant);
        self
    }

    /// The helper-side admission check:
    ///
    /// 1. arguments valid, including the package allowlist
    ///    ([`PrivOp::validate_admission`]);
    /// 2. `Required` ops: a valid, unused `PrivOp` token bound to this exact
    ///    operation; `PreApprovedByPolicy` ops: a valid fail-open
    ///    [`PolicyGrant`] not older than the newest accepted one;
    ///    `NotRequired` ops: a token, if given, is verified too;
    /// 3. on success the token nonce is recorded (single use) and the policy
    ///    floor is raised.
    pub fn authorize(&self, ctx: &mut AdmissionContext<'_>) -> Result<(), (PrivErrorCode, String)> {
        let deny = |e: TokenError| (PrivErrorCode::ApprovalInvalid, e.to_string());
        self.op
            .validate_admission(ctx.upgradable)
            .map_err(|e| (PrivErrorCode::InvalidArgument, e.to_string()))?;
        let mut raise_floor = None;
        if self.op.approval_requirement() == ApprovalRequirement::PreApprovedByPolicy {
            let grant = self
                .policy_grant
                .as_ref()
                .ok_or_else(|| deny(TokenError::PolicyGrantMissing))?;
            grant.verify(ctx.key).map_err(deny)?;
            if grant.revision < ctx.state.policy_floor {
                return Err(deny(TokenError::PolicyGrantSuperseded));
            }
            raise_floor = Some(grant.revision);
        }
        match (&self.approval, self.op.approval_requirement()) {
            (None, ApprovalRequirement::Required) => return Err(deny(TokenError::Missing)),
            (None, _) => {}
            (Some(t), _) => {
                t.verify_op(ctx.key, &self.op, ctx.now).map_err(deny)?;
                ctx.state.replay.record(t, ctx.now).map_err(deny)?;
            }
        }
        if let Some(r) = raise_floor {
            ctx.state.policy_floor = ctx.state.policy_floor.max(r);
        }
        Ok(())
    }
}

/// Journal outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum JournalOutcome {
    /// Applied.
    Applied,
    /// Denied before execution.
    Denied,
    /// Rejected by validation.
    Invalid,
    /// Executed and failed.
    Failed,
}

/// One privileged journal entry (shown in the GUI audit).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct JournalEntry {
    /// Time.
    pub ts: UtcTimestamp,
    /// Request identifier.
    pub request_id: String,
    /// Peer UID.
    pub peer_uid: u32,
    /// Operation name.
    pub op: String,
    /// Operation hash.
    pub op_hash: String,
    /// A token was presented.
    pub approval_present: bool,
    /// Outcome.
    pub outcome: JournalOutcome,
    /// Detail (secret-free).
    pub detail: String,
}

/// Successful result payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PrivOutput {
    /// Done.
    Done {
        /// Message.
        message: String,
    },
    /// Host network captured.
    Captured {
        /// Capture identifier.
        capture_id: String,
        /// Capture directory.
        path: PathBuf,
    },
    /// Journal entries.
    Journal {
        /// Entries.
        entries: Vec<JournalEntry>,
    },
    /// Answer to [`PrivOp::HostForwardingStatus`].
    ForwardingStatus {
        /// Status.
        status: HostForwardingStatus,
    },
    /// Answer to [`PrivOp::FallbackVerify`].
    FallbackChecks {
        /// Report.
        report: FallbackVerifyReport,
    },
    /// Answer to [`PrivOp::FallbackDeactivate`]: the fallback is down and
    /// the final dnsmasq leases are handed to the controller (it imports
    /// them into the guest with `POST /v1/leases/import`).
    FallbackDeactivated {
        /// Message.
        message: String,
        /// Exported leases (`None` if none could be read).
        leases: Option<Leases>,
    },
    /// Answer to [`PrivOp::DhcpProbe`]: one outcome per requested segment,
    /// in request order.
    DhcpProbe {
        /// Outcomes.
        results: Vec<DhcpProbeOutcome>,
    },
}

/// One sysctl value read by the helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysctlReading {
    /// Key (allowlisted form).
    pub key: String,
    /// Value, `None` if the key does not exist (e.g. the bridge is absent).
    pub value: Option<String>,
}

/// Host forwarding state (answer to [`PrivOp::HostForwardingStatus`]).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HostForwardingStatus {
    /// The boot-guard table (`vopnsense_boot_guard`) is loaded.
    pub boot_guard_loaded: bool,
    /// The normal bridge table (`bridge vopnsense_bridge`) is loaded.
    #[serde(default)]
    pub bridge_table_loaded: bool,
    /// The fallback table (`inet vopnsense_fallback`) is loaded.
    pub fallback_loaded: bool,
    /// The route guard (`inet vopnsense_failclosed`) is loaded: it drops
    /// every routed packet that enters or leaves `br-wan`, `br-lan`, their
    /// VLAN devices, `vop-ppp0` or `vopmgmt0`, whatever the forwarding
    /// sysctls say (design 12.1, FAIL-003). Absent in answers of helpers
    /// that predate it (`false`).
    #[serde(default)]
    pub route_guard_loaded: bool,
    /// Forwarding sysctls of the vOPNsense interfaces and the globals.
    #[serde(default)]
    pub forwarding: Vec<SysctlReading>,
}

impl HostForwardingStatus {
    /// True if any reading proves that the host may forward between the
    /// protected networks and the WAN. Conservative (any value other than
    /// `0` counts as enabled):
    ///
    /// * `net.ipv6.conf.all.forwarding` — Linux `ip6_forward()` routes
    ///   whenever it is set; the per-device IPv6 `forwarding` value does
    ///   not gate routing;
    /// * `force_forwarding` (kernel ≥ 6.17) on any vOPNsense interface;
    /// * the per-interface `forwarding` of a vOPNsense bridge or its VLAN
    ///   device (IPv4 and IPv6);
    /// * `net.ipv4.ip_forward` when no per-bridge IPv4 reading is present
    ///   (the per-ingress-device value cannot be checked).
    pub fn bridge_forwarding_enabled(&self) -> bool {
        let readings = || {
            self.forwarding
                .iter()
                .filter_map(|r| Some((parse_sysctl_key(&r.key)?, r.value.as_deref()?)))
        };
        let on = |v: &str| v.trim() != "0";
        let per_bridge_v4 = readings().any(|(k, _)| {
            matches!(k, SysctlKey::Iface { family: "ipv4", iface, leaf: "forwarding" } if iface.starts_with("br-"))
        });
        readings().any(|(k, v)| {
            on(v)
                && match k {
                    SysctlKey::Global("net.ipv6.conf.all.forwarding") => true,
                    SysctlKey::Global("net.ipv4.ip_forward") => !per_bridge_v4,
                    SysctlKey::Global(_) => false,
                    SysctlKey::Iface {
                        leaf: "force_forwarding",
                        ..
                    } => true,
                    SysctlKey::Iface { iface, .. } => iface.starts_with("br-"),
                }
        })
    }

    /// True if the forwarding state cannot be established: no forwarding
    /// reading at all, or a forwarding-relevant key was unreadable
    /// (`value: None`).
    pub fn forwarding_unknown(&self) -> bool {
        let relevant = |key: &str| match parse_sysctl_key(key) {
            Some(SysctlKey::Global(g)) => {
                g == "net.ipv4.ip_forward" || g == "net.ipv6.conf.all.forwarding"
            }
            Some(SysctlKey::Iface { .. }) => true,
            None => false,
        };
        !self.forwarding.iter().any(|r| relevant(&r.key))
            || self
                .forwarding
                .iter()
                .any(|r| r.value.is_none() && relevant(&r.key))
    }

    /// True only when it is established that nothing on the host forwards
    /// between the protected networks and the WAN (fail-closed VM failure,
    /// design 13.3): the boot guard is loaded, the fallback is not, and
    /// either the route guard is loaded (it drops routed traffic on the
    /// vOPNsense interfaces whatever the sysctls say, so a libvirt or other
    /// `net.ipv4.ip_forward` 0→1 write that turned per-bridge forwarding on
    /// does not matter) or every forwarding reading is known and none
    /// enables forwarding. An unknown state without the route guard is never
    /// reported as disabled.
    pub fn forwarding_disabled(&self) -> bool {
        self.boot_guard_loaded
            && !self.fallback_loaded
            && (self.route_guard_loaded
                || (!self.forwarding_unknown() && !self.bridge_forwarding_enabled()))
    }
}

/// One fallback verification check (design 13.3, `≤ t0+30 s`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackCheckKind {
    /// The WAN has an address.
    WanAddress,
    /// The upstream gateway answers.
    UpstreamGateway,
    /// The LAN/VLAN gateway addresses are present on the host bridges.
    LanAddresses,
    /// dnsmasq is running.
    DnsmasqRunning,
    /// The fallback nft table is loaded and the route guard
    /// (`inet vopnsense_failclosed`), which would drop what the fallback
    /// routes, is not.
    FallbackTable,
    /// Forwarding is enabled on the bridges.
    Forwarding,
}

/// Result of one check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackCheckResult {
    /// Check.
    pub check: FallbackCheckKind,
    /// Passed.
    pub passed: bool,
    /// Detail for the operator (secret-free).
    pub detail: String,
}

/// Answer to [`PrivOp::FallbackVerify`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FallbackVerifyReport {
    /// Check time.
    pub checked_at: UtcTimestamp,
    /// Results.
    pub checks: Vec<FallbackCheckResult>,
}

/// Checks every fallback verification must contain and pass (design
/// 13.3, `≤ t0+30 s`: WAN address, upstream gateway, LAN addresses,
/// dnsmasq). [`FallbackCheckKind::FallbackTable`] and
/// [`FallbackCheckKind::Forwarding`] are optional; when reported they
/// must pass as well.
pub const REQUIRED_FALLBACK_CHECKS: [FallbackCheckKind; 4] = [
    FallbackCheckKind::WanAddress,
    FallbackCheckKind::UpstreamGateway,
    FallbackCheckKind::LanAddresses,
    FallbackCheckKind::DnsmasqRunning,
];

impl FallbackVerifyReport {
    /// True if every check of [`REQUIRED_FALLBACK_CHECKS`] is present,
    /// every reported check passed and no check is reported twice. A
    /// partial or ambiguous report never passes.
    pub fn passed(&self) -> bool {
        let unique: std::collections::HashSet<_> = self.checks.iter().map(|c| c.check).collect();
        unique.len() == self.checks.len()
            && REQUIRED_FALLBACK_CHECKS.iter().all(|k| unique.contains(k))
            && self.checks.iter().all(|c| c.passed)
    }

    /// Required checks that are missing from the report.
    pub fn missing(&self) -> Vec<FallbackCheckKind> {
        REQUIRED_FALLBACK_CHECKS
            .into_iter()
            .filter(|k| self.get(*k).is_none())
            .collect()
    }

    /// Result of `check`, if it ran.
    pub fn get(&self, check: FallbackCheckKind) -> Option<&FallbackCheckResult> {
        self.checks.iter().find(|c| c.check == check)
    }
}

/// Result of a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PrivOutcome {
    /// Success.
    Ok {
        /// Output.
        output: PrivOutput,
    },
    /// Failure.
    Err {
        /// Code.
        code: PrivErrorCode,
        /// Message.
        message: String,
    },
}

/// A response from the helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivResponse {
    /// Correlation identifier.
    pub request_id: String,
    /// Outcome.
    pub outcome: PrivOutcome,
}

/// Framing errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// Declared or actual payload exceeds [`MAX_FRAME_LEN`].
    #[error("frame of {0} bytes exceeds the maximum")]
    TooLarge(usize),
    /// JSON (de)serialization failed.
    #[error("invalid frame payload: {0}")]
    Json(String),
    /// Zero-length frame.
    #[error("empty frame")]
    Empty,
}

/// Encodes `msg` as `u32` big-endian length + JSON.
pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, FrameError> {
    let body = serde_json::to_vec(msg).map_err(|e| FrameError::Json(e.to_string()))?;
    if body.len() > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge(body.len()));
    }
    let len = u32::try_from(body.len()).map_err(|_| FrameError::TooLarge(body.len()))?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decodes one frame from the start of `buf`. Returns `Ok(None)` if more
/// bytes are needed, otherwise the message and the bytes consumed.
pub fn decode_frame<T: DeserializeOwned>(buf: &[u8]) -> Result<Option<(T, usize)>, FrameError> {
    let Some(header) = buf.get(..4) else {
        return Ok(None);
    };
    let mut len_bytes = [0u8; 4];
    len_bytes.copy_from_slice(header);
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len == 0 {
        return Err(FrameError::Empty);
    }
    if len > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge(len));
    }
    let Some(body) = buf.get(4..4 + len) else {
        return Ok(None);
    };
    let msg = serde_json::from_slice(body).map_err(|e| FrameError::Json(e.to_string()))?;
    Ok(Some((msg, 4 + len)))
}

/// Incremental frame decoder for stream sockets.
#[derive(Debug, Default)]
pub struct FrameDecoder {
    buf: Vec<u8>,
}

impl FrameDecoder {
    /// A new, empty decoder.
    pub fn new() -> Self {
        FrameDecoder::default()
    }

    /// Appends received bytes.
    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Number of buffered bytes.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// Decodes the next complete message, if any. On error the buffer is
    /// cleared (the stream must be closed).
    pub fn next_message<T: DeserializeOwned>(&mut self) -> Result<Option<T>, FrameError> {
        match decode_frame(&self.buf) {
            Ok(Some((msg, used))) => {
                self.buf.drain(..used);
                Ok(Some(msg))
            }
            Ok(None) => Ok(None),
            Err(e) => {
                self.buf.clear();
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn key() -> ApprovalKey {
        ApprovalKey::new(vec![7u8; 32]).expect("key")
    }

    fn all_ops() -> Vec<PrivOp> {
        vec![
            PrivOp::CreateRuntimeRoot { path: "/srv/vopnsense".into() },
            PrivOp::InstallPackages { names: vec!["qemu-utils".into(), "libvirt-clients".into()] },
            PrivOp::AptUpgrade { mode: AptMode::Safe, phased: false },
            PrivOp::CaptureHostNetwork,
            PrivOp::ValidateHostCapture { capture_id: "20261213T101500Z".into() },
            PrivOp::ApplyHostTopology {
                spec: HostTopologySpec {
                    wan_nic: "enp1s0".into(),
                    lan_nic: "enp2s0".into(),
                    vlan_ids: vec![20, 30],
                    lan_untagged: true,
                    host_client: None,
                    wan_mac: Some("02:00:00:00:00:01".parse().expect("mac")),
                    wan_identity: Some(nic("0000:01:00.0", "02:00:00:00:00:11", "enp1s0")),
                    lan_identity: Some(nic("0000:02:00.0", "02:00:00:00:00:12", "enp2s0")),
                },
            },
            PrivOp::RestoreHostNetwork { capture_id: "20261213T101500Z".into() },
            PrivOp::NftApply { table: "vopnsense_bridge".into(), ruleset: "table bridge vopnsense_bridge {\n chain forward { type filter hook forward priority 0; policy drop; }\n}\n".into() },
            PrivOp::FallbackActivate { profile_id: "r12".into() },
            PrivOp::FallbackDeactivate,
            PrivOp::SetLinkState { iface: "vnet3".into(), up: true },
            PrivOp::ServiceControl { unit: "vopnsensed.service".into(), action: ServiceAction::Restart },
            PrivOp::InstallRelease { release_id: "20261213T101500Z-abc1234".into() },
            PrivOp::UninstallService { keep_data: true },
            PrivOp::SetSysctl { key: "net.ipv4.ip_forward".into(), value: "1".into() },
            PrivOp::ShutdownForeignVm { kind: ForeignVmKind::Libvirt, id: "win11".into(), uri: Some("qemu:///session".into()), owner: Some("alice".into()), project: None },
            PrivOp::ReadJournal { since: Some(UtcTimestamp(5)) },
            PrivOp::HostForwardingStatus,
            PrivOp::FallbackVerify,
            PrivOp::FallbackValidate { profile_id: "r12".into() },
            PrivOp::DhcpProbe { nic: "enp2s0".into(), probes: vec![DhcpProbeSpec { vlan: None, families: [DhcpFamily::V4, DhcpFamily::V6].into() }, DhcpProbeSpec { vlan: Some(20), families: [DhcpFamily::V4].into() }], listen_ms: 5_000 },
        ]
    }

    fn nic(pci: &str, mac: &str, name: &str) -> NicIdentity {
        NicIdentity {
            pci_path: pci.into(),
            perm_mac: mac.parse().expect("mac"),
            name: name.into(),
            kind: vop_domain::network::NicKind::Ethernet,
        }
    }

    #[test]
    fn every_op_validates_and_round_trips() {
        let mut names = std::collections::HashSet::new();
        for op in all_ops() {
            op.validate()
                .unwrap_or_else(|e| panic!("{} rejected: {e}", op.name()));
            let json = serde_json::to_string(&op).expect("ser");
            let back: PrivOp = serde_json::from_str(&json).expect("de");
            assert_eq!(back, op);
            let v = serde_json::to_value(&op).expect("v");
            assert_eq!(v["op"], op.name());
            assert!(names.insert(op.name()));
        }
        assert_eq!(names.len(), 21);
    }

    #[test]
    fn approval_table() {
        use ApprovalRequirement::*;
        let req: Vec<(&str, ApprovalRequirement)> = all_ops()
            .iter()
            .map(|o| (o.name(), o.approval_requirement()))
            .collect();
        let expect = [
            ("create_runtime_root", Required),
            ("install_packages", Required),
            ("apt_upgrade", Required),
            ("capture_host_network", NotRequired),
            ("validate_host_capture", NotRequired),
            ("apply_host_topology", Required),
            ("restore_host_network", Required),
            ("nft_apply", Required),
            ("fallback_activate", PreApprovedByPolicy),
            ("fallback_deactivate", PreApprovedByPolicy),
            ("set_link_state", NotRequired),
            ("service_control", Required),
            ("install_release", Required),
            ("uninstall_service", Required),
            ("set_sysctl", Required),
            ("shutdown_foreign_vm", Required),
            ("read_journal", NotRequired),
            ("host_forwarding_status", NotRequired),
            ("fallback_verify", NotRequired),
            ("fallback_validate", NotRequired),
            ("dhcp_probe", NotRequired),
        ];
        assert_eq!(req, expect.to_vec());
        for t in NFT_APPROVAL_EXEMPT_TABLES {
            let op = PrivOp::NftApply {
                table: t.into(),
                ruleset: format!("table inet {t} {{}}"),
            };
            assert!(!op.approval_required());
            op.validate().expect("valid");
        }
        assert!(all_ops()[0].approval_required());
    }

    #[test]
    fn dhcp_probe_arguments() {
        let spec = |vlan: Option<u16>, fams: &[DhcpFamily]| DhcpProbeSpec {
            vlan,
            families: fams.iter().copied().collect(),
        };
        let op = |nic: &str, probes: Vec<DhcpProbeSpec>, listen_ms: u32| PrivOp::DhcpProbe {
            nic: nic.into(),
            probes,
            listen_ms,
        };
        let v4 = [DhcpFamily::V4];
        op("enp2s0", vec![spec(None, &v4)], 5_000)
            .validate()
            .expect("ok");
        assert!(op("lo", vec![spec(None, &v4)], 5_000).validate().is_err());
        assert!(op("a b", vec![spec(None, &v4)], 5_000).validate().is_err());
        assert_eq!(
            op("enp2s0", vec![], 5_000).validate(),
            Err(PrivArgError::Empty("probes"))
        );
        assert_eq!(
            op("enp2s0", vec![spec(None, &[])], 5_000).validate(),
            Err(PrivArgError::Empty("families"))
        );
        for bad in [0, 4095] {
            assert!(
                op("enp2s0", vec![spec(Some(bad), &v4)], 5_000)
                    .validate()
                    .is_err()
            );
        }
        assert!(
            op(
                "enp2s0",
                vec![spec(Some(5), &v4), spec(Some(5), &v4)],
                5_000
            )
            .validate()
            .is_err()
        );
        assert!(
            op("enp2s0", vec![spec(None, &v4), spec(None, &v4)], 5_000)
                .validate()
                .is_err()
        );
        for bad in [999, 10_001] {
            assert!(op("enp2s0", vec![spec(None, &v4)], bad).validate().is_err());
        }
        let many: Vec<DhcpProbeSpec> = (1..=65).map(|v| spec(Some(v), &v4)).collect();
        assert_eq!(
            op("enp2s0", many, 5_000).validate(),
            Err(PrivArgError::TooLarge("probes"))
        );
        let out = PrivOutput::DhcpProbe {
            results: vec![DhcpProbeOutcome {
                vlan: Some(20),
                families: v4.into_iter().collect(),
                completed: false,
                offers: vec![DhcpOffer {
                    family: DhcpFamily::V4,
                    server: "192.168.1.254".parse().expect("ip"),
                    server_mac: Some("00:11:22:33:44:55".parse().expect("mac")),
                }],
                error: Some("sendto failed".into()),
            }],
        };
        let back: PrivOutput =
            serde_json::from_str(&serde_json::to_string(&out).expect("ser")).expect("de");
        assert_eq!(back, out);
    }

    #[test]
    fn package_rules() {
        for ok in ["qemu-system-x86", "libwebkit2gtk-4.1-0", "g++", "a0"] {
            validate_package_name(ok).expect(ok);
        }
        for bad in ["", "a", "-x", "Qemu", "qemu utils", "x;rm", "../x", "q_e"] {
            assert!(validate_package_name(bad).is_err(), "{bad}");
        }
        assert!(validate_package_name(&"a".repeat(129)).is_err());
        package_allowed("ovmf", &[]).expect("prereq");
        package_allowed("openssl", &["openssl".to_owned()]).expect("upgradable");
        assert_eq!(
            package_allowed("nmap", &[]),
            Err(PrivArgError::PackageNotAllowed("nmap".into()))
        );
        assert!(
            PrivOp::InstallPackages { names: vec![] }
                .validate()
                .is_err()
        );
        assert!(
            PrivOp::InstallPackages {
                names: vec!["x y".into()]
            }
            .validate()
            .is_err()
        );
        assert!(
            PrivOp::InstallPackages {
                names: vec!["ab".into(); 513]
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn nft_rules() {
        assert!(validate_table_name("vopnsense_fallback").is_ok());
        for bad in [
            "filter",
            "vopnsense_",
            "vopnsense-x",
            "VOPNSENSE_X",
            "vopnsense_x;",
        ] {
            assert!(validate_table_name(bad).is_err(), "{bad}");
        }
        let t = "vopnsense_fallback";
        assert!(validate_ruleset(t, "table inet vopnsense_fallback { }").is_ok());
        assert!(
            validate_ruleset(
                t,
                "delete table inet vopnsense_fallback\ntable inet vopnsense_fallback{}"
            )
            .is_ok()
        );
        assert!(validate_ruleset(t, "table vopnsense_fallback {}").is_ok());
        assert!(
            validate_ruleset(
                t,
                "flush table inet vopnsense_fallback\ntable inet vopnsense_fallback {}\n"
            )
            .is_ok()
        );
        assert!(validate_ruleset(t, "destroy table vopnsense_fallback").is_ok());
        assert!(validate_ruleset(t, "# comment { with } braces \"x\"\ntable inet vopnsense_fallback { chain c { comment \"}{ include\"; } }").is_ok());
        assert!(validate_ruleset(t, "table inet \\\n vopnsense_fallback {}").is_ok());
        assert!(
            validate_ruleset(
                t,
                "table inet vopnsense_fallback { chain c { ct mark set 1; add @s { ip saddr } } }"
            )
            .is_ok()
        );
        assert!(matches!(
            validate_ruleset(
                t,
                "table inet vopnsense_fallback {}\nadd rule inet filter input drop"
            ),
            Err(PrivArgError::RulesetRejected(_))
        ));
        assert!(matches!(
            validate_ruleset(
                t,
                "table inet vopnsense_fallback {}\nflush chain ip nat postrouting"
            ),
            Err(PrivArgError::RulesetRejected(_))
        ));
        assert!(matches!(
            validate_ruleset(t, "table inet vopnsense_fallback {}\nlist ruleset"),
            Err(PrivArgError::RulesetRejected(_))
        ));
        assert_eq!(
            validate_ruleset(t, "  "),
            Err(PrivArgError::Empty("ruleset"))
        );
        assert!(matches!(
            validate_ruleset(t, "flush ruleset; table inet vopnsense_fallback {}"),
            Err(PrivArgError::RulesetRejected(_))
        ));
        assert!(matches!(
            validate_ruleset(t, "include \"/etc/x\"\ntable inet vopnsense_fallback {}"),
            Err(PrivArgError::RulesetRejected(_))
        ));
        assert!(matches!(
            validate_ruleset(t, "table inet filter { }"),
            Err(PrivArgError::RulesetRejected(_))
        ));
        assert!(matches!(
            validate_ruleset(t, "add rule inet x y drop"),
            Err(PrivArgError::RulesetRejected(_))
        ));
        assert!(matches!(
            validate_ruleset(t, "table"),
            Err(PrivArgError::RulesetRejected(_))
        ));
        // Allowlist grammar: only table blocks and table flush/delete/destroy.
        let foreign = [
            "rename chain ip filter input pwned",
            "add ct helper ip filter h { type \"ftp\" protocol tcp; }",
            "delete ct helper ip filter h",
            "add ct timeout ip filter t { protocol tcp; policy = { established: 1 } }",
            "add ct expectation ip filter e { protocol tcp; dport 21; timeout 1s; size 1; }",
            "add synproxy ip filter s { mss 1460 wscale 7 }",
            "add secmark ip filter sm \"system_u:object_r:ssh_server_packet_t:s0\"",
            "add tunnel ip filter tun { id 1 }",
            "reset rules ip filter input",
            "reset counters table ip filter",
            "add rule inet vopnsense_fallback fwd accept",
            "add table inet vopnsense_fallback",
            "list ruleset",
            "flush chain inet vopnsense_fallback c",
            "delete table ip filter",
            "flush table inet vopnsense_fallback { }",
            "define x = 1",
            "monitor",
        ];
        for stmt in foreign {
            let script = format!("table inet vopnsense_fallback {{}}\n{stmt}");
            assert!(
                matches!(
                    validate_ruleset(t, &script),
                    Err(PrivArgError::RulesetRejected(_))
                ),
                "{stmt}"
            );
            let same_line = format!("table inet vopnsense_fallback {{}}; {stmt}");
            assert!(validate_ruleset(t, &same_line).is_err(), "{stmt}");
        }
        for bad in [
            "table inet vopnsense_fallback {} rename chain ip filter input x",
            "table inet vopnsense_fallback { } { }",
            "table inet vopnsense_fallback { chain c { include \"/etc/x\" } }",
            "table inet vopnsense_fallback { define x = 1 }",
            "table inet vopnsense_fallback { chain c {",
            "table inet vopnsense_fallback { } }",
            "{ }",
            "table inet vopnsense_fallback { comment \"open",
            "table inet vopnsense_fallback \u{7} {}",
            "table inet extra vopnsense_fallback {}",
            "table foo vopnsense_fallback {}",
        ] {
            assert!(
                matches!(
                    validate_ruleset(t, bad),
                    Err(PrivArgError::RulesetRejected(_))
                ),
                "{bad:?}"
            );
        }
        let deep = format!(
            "table inet vopnsense_fallback {}{}",
            "{".repeat(NFT_MAX_DEPTH + 1),
            "}".repeat(NFT_MAX_DEPTH + 1)
        );
        assert!(validate_ruleset(t, &deep).is_err());
        assert_eq!(
            validate_ruleset(t, "# only a comment\n;;"),
            Err(PrivArgError::Empty("ruleset"))
        );
        let huge = format!("table inet {t} {{}} #{}", "x".repeat(MAX_RULESET_LEN));
        assert_eq!(
            validate_ruleset(t, &huge),
            Err(PrivArgError::TooLarge("ruleset"))
        );
        assert!(validate_ruleset("bad", "table inet bad {}").is_err());
    }

    #[test]
    fn sysctl_rules() {
        for ok in [
            "net.ipv4.ip_forward",
            "net.ipv6.conf.br-lan.forwarding",
            "net.ipv6.conf.br-wan.forwarding",
            "net.ipv6.conf.br-lan.20.forwarding",
            "net.bridge.bridge-nf-call-iptables",
            "net.bridge.bridge-nf-call-ip6tables",
            "net.bridge.bridge-nf-call-arptables",
        ] {
            validate_sysctl(ok, "0").expect(ok);
        }
        for bad in [
            "net.ipv6.conf.eth0.forwarding",
            "kernel.panic",
            "net.ipv4.conf.all.rp_filter",
            "net.ipv4.conf.all.forwarding",
            "net.ipv6.conf.br-lan.0.forwarding",
            "net.ipv6.conf.br-lan.020.forwarding",
            "net.ipv6.conf.br-lan.4095.forwarding",
            "net.ipv6.conf.br-lan.x.forwarding",
            "net.ipv6.conf.br-lan..forwarding",
            "net.ipv6.conf.br-lan.20.accept_ra",
            "net.ipv4.conf.br-lan.force_forwarding",
            "net.ipv6.conf.br-lan",
            "net.ipv6.conf.vop-ppp1.forwarding",
            "net.ipv6.conf.../forwarding",
            "net.ipv4.conf.br-lan.20.forwarding.x",
            "net.ipv6.confbr-lan.forwarding",
            "",
        ] {
            assert_eq!(
                validate_sysctl(bad, "1"),
                Err(PrivArgError::SysctlNotAllowed(bad.into())),
                "{bad}"
            );
            assert!(sysctl_proc_path(bad).is_err(), "{bad}");
            assert!(sysctl_cli_key(bad).is_err(), "{bad}");
        }
        assert_eq!(
            validate_sysctl("net.ipv4.ip_forward", "2"),
            Err(PrivArgError::InvalidSysctlValue("2".into()))
        );
    }

    #[test]
    fn sysctl_forwarding_keys_and_proc_paths() {
        let cases = [
            (
                "net.ipv4.ip_forward",
                "/proc/sys/net/ipv4/ip_forward",
                "net.ipv4.ip_forward",
            ),
            (
                "net.ipv6.conf.all.forwarding",
                "/proc/sys/net/ipv6/conf/all/forwarding",
                "net.ipv6.conf.all.forwarding",
            ),
            (
                "net.ipv6.conf.br-wan.forwarding",
                "/proc/sys/net/ipv6/conf/br-wan/forwarding",
                "net.ipv6.conf.br-wan.forwarding",
            ),
            (
                "net.ipv6.conf.br-lan.force_forwarding",
                "/proc/sys/net/ipv6/conf/br-lan/force_forwarding",
                "net.ipv6.conf.br-lan.force_forwarding",
            ),
            (
                "net.ipv6.conf.br-lan.20.forwarding",
                "/proc/sys/net/ipv6/conf/br-lan.20/forwarding",
                "net.ipv6.conf.br-lan/20.forwarding",
            ),
            (
                "net.ipv6.conf.br-lan.4094.force_forwarding",
                "/proc/sys/net/ipv6/conf/br-lan.4094/force_forwarding",
                "net.ipv6.conf.br-lan/4094.force_forwarding",
            ),
            (
                "net.ipv4.conf.br-lan.30.forwarding",
                "/proc/sys/net/ipv4/conf/br-lan.30/forwarding",
                "net.ipv4.conf.br-lan/30.forwarding",
            ),
            (
                "net.ipv4.conf.vop-ppp0.forwarding",
                "/proc/sys/net/ipv4/conf/vop-ppp0/forwarding",
                "net.ipv4.conf.vop-ppp0.forwarding",
            ),
            (
                "net.ipv6.conf.vop-ppp0.forwarding",
                "/proc/sys/net/ipv6/conf/vop-ppp0/forwarding",
                "net.ipv6.conf.vop-ppp0.forwarding",
            ),
            (
                "net.bridge.bridge-nf-call-iptables",
                "/proc/sys/net/bridge/bridge-nf-call-iptables",
                "net.bridge.bridge-nf-call-iptables",
            ),
        ];
        for (key, path, cli) in cases {
            validate_sysctl(key, "1").expect(key);
            PrivOp::SetSysctl {
                key: key.into(),
                value: "0".into(),
            }
            .validate()
            .expect(key);
            assert_eq!(
                sysctl_proc_path(key).expect(key),
                PathBuf::from(path),
                "{key}"
            );
            assert_eq!(sysctl_cli_key(key).expect(key), cli, "{key}");
        }
        assert!(is_vop_forwarding_iface("br-wan.7"));
        assert!(!is_vop_forwarding_iface("br-lan."));
        assert!(!is_vop_forwarding_iface("br-lan.12345"));
    }

    #[test]
    fn forwarding_status_and_fallback_report() {
        let r = |key: &str, value: Option<&str>| SysctlReading {
            key: key.into(),
            value: value.map(str::to_owned),
        };
        let base = |forwarding: Vec<SysctlReading>| HostForwardingStatus {
            boot_guard_loaded: true,
            bridge_table_loaded: false,
            fallback_loaded: false,
            route_guard_loaded: false,
            forwarding,
        };
        let off = vec![
            r("net.ipv4.ip_forward", Some("1")),
            r("net.ipv4.conf.br-lan.forwarding", Some("0")),
            r("net.ipv4.conf.br-wan.forwarding", Some("0")),
            r("net.ipv6.conf.all.forwarding", Some("0")),
            r("net.ipv6.conf.br-lan.20.forwarding", Some("0")),
            r("net.ipv6.conf.vop-ppp0.forwarding", Some("1")),
            r("net.bridge.bridge-nf-call-iptables", None),
            r("not.allowlisted", None),
        ];
        let st = base(off.clone());
        assert!(
            !st.forwarding_unknown(),
            "irrelevant unreadable keys do not matter"
        );
        assert!(
            !st.bridge_forwarding_enabled(),
            "ip_forward is gated by the per-bridge IPv4 values; ppp IPv6 per-device does not route"
        );
        assert!(st.forwarding_disabled());
        assert!(
            !HostForwardingStatus {
                boot_guard_loaded: false,
                ..st.clone()
            }
            .forwarding_disabled()
        );
        assert!(
            !HostForwardingStatus {
                fallback_loaded: true,
                ..st.clone()
            }
            .forwarding_disabled()
        );
        // Each of these alone enables forwarding.
        for (key, why) in [
            (
                "net.ipv6.conf.all.forwarding",
                "ip6_forward routes on all.forwarding",
            ),
            (
                "net.ipv6.conf.vop-ppp0.force_forwarding",
                "force_forwarding on a vop interface",
            ),
            (
                "net.ipv6.conf.br-lan.20.force_forwarding",
                "force_forwarding on a VLAN device",
            ),
            ("net.ipv4.conf.br-lan.forwarding", "per-bridge IPv4"),
            ("net.ipv6.conf.br-wan.forwarding", "per-bridge IPv6"),
        ] {
            let mut f = off.clone();
            f.retain(|x| x.key != key);
            f.push(r(key, Some("1")));
            let s = base(f);
            assert!(
                s.bridge_forwarding_enabled() && !s.forwarding_disabled(),
                "{why}"
            );
        }
        // ip_forward=1 without any per-bridge IPv4 reading counts as enabled.
        let s = base(vec![
            r("net.ipv4.ip_forward", Some("1")),
            r("net.ipv6.conf.all.forwarding", Some("0")),
        ]);
        assert!(s.bridge_forwarding_enabled() && !s.forwarding_disabled());
        let s = base(vec![
            r("net.ipv4.ip_forward", Some("0")),
            r("net.ipv6.conf.all.forwarding", Some("0")),
        ]);
        assert!(s.forwarding_disabled());
        // Unreadable forwarding keys make the state unknown, never disabled.
        for key in [
            "net.ipv6.conf.all.forwarding",
            "net.ipv4.ip_forward",
            "net.ipv6.conf.br-wan.forwarding",
        ] {
            let mut f = off.clone();
            f.retain(|x| x.key != key);
            f.push(r(key, None));
            let s = base(f);
            assert!(
                s.forwarding_unknown() && !s.forwarding_disabled(),
                "{key} unreadable"
            );
        }
        assert!(base(vec![]).forwarding_unknown() && !base(vec![]).forwarding_disabled());
        assert!(
            !base(vec![r("net.bridge.bridge-nf-call-iptables", Some("0"))]).forwarding_disabled(),
            "no forwarding reading"
        );
        let old: HostForwardingStatus =
            serde_json::from_str(r#"{"boot_guard_loaded":true,"fallback_loaded":true}"#)
                .expect("d");
        assert!(old.forwarding.is_empty() && !old.forwarding_disabled());
        assert!(!old.route_guard_loaded, "serde default");
        assert!(!HostForwardingStatus::default().forwarding_disabled());
        // The route guard makes per-bridge forwarding (libvirt's ip_forward
        // 0->1 write flips it on every interface) and unreadable keys
        // harmless; it never excuses a missing boot guard or a loaded
        // fallback table.
        let mut flipped = off.clone();
        flipped.retain(|x| !x.key.contains("br-"));
        flipped.extend([
            r("net.ipv4.conf.br-lan.forwarding", Some("1")),
            r("net.ipv4.conf.br-wan.forwarding", Some("1")),
            r("net.ipv6.conf.all.forwarding", None),
        ]);
        let guarded = HostForwardingStatus {
            route_guard_loaded: true,
            ..base(flipped.clone())
        };
        assert!(guarded.bridge_forwarding_enabled() || guarded.forwarding_unknown());
        assert!(guarded.forwarding_disabled());
        assert!(
            !base(flipped).forwarding_disabled(),
            "without the route guard"
        );
        assert!(
            !HostForwardingStatus {
                boot_guard_loaded: false,
                ..guarded.clone()
            }
            .forwarding_disabled()
        );
        assert!(
            !HostForwardingStatus {
                fallback_loaded: true,
                ..guarded.clone()
            }
            .forwarding_disabled()
        );
        assert!(
            HostForwardingStatus {
                route_guard_loaded: true,
                ..base(vec![])
            }
            .forwarding_disabled(),
            "no reading needed with the route guard"
        );
        let json = serde_json::to_value(&guarded).expect("json");
        assert_eq!(json["route_guard_loaded"], true);

        let ok = |check| FallbackCheckResult {
            check,
            passed: true,
            detail: String::new(),
        };
        let mut rep = FallbackVerifyReport::default();
        assert!(!rep.passed(), "no checks is not a pass");
        assert_eq!(rep.missing(), REQUIRED_FALLBACK_CHECKS.to_vec());
        rep.checks = vec![
            FallbackCheckResult {
                check: FallbackCheckKind::WanAddress,
                passed: true,
                detail: "203.0.113.5/24".into(),
            },
            FallbackCheckResult {
                check: FallbackCheckKind::DnsmasqRunning,
                passed: false,
                detail: "inactive".into(),
            },
        ];
        assert!(!rep.passed());
        assert!(
            rep.get(FallbackCheckKind::WanAddress)
                .is_some_and(|c| c.passed)
        );
        assert!(rep.get(FallbackCheckKind::Forwarding).is_none());
        rep.checks[1].passed = true;
        assert!(
            !rep.passed(),
            "partial report (upstream gateway, LAN addresses missing)"
        );
        assert_eq!(
            rep.missing(),
            vec![
                FallbackCheckKind::UpstreamGateway,
                FallbackCheckKind::LanAddresses
            ]
        );
        rep.checks.push(ok(FallbackCheckKind::UpstreamGateway));
        rep.checks.push(ok(FallbackCheckKind::LanAddresses));
        assert!(rep.passed() && rep.missing().is_empty());
        rep.checks.push(FallbackCheckResult {
            check: FallbackCheckKind::FallbackTable,
            passed: false,
            detail: "absent".into(),
        });
        assert!(!rep.passed(), "an optional check that ran must pass");
        rep.checks.pop();
        rep.checks.push(ok(FallbackCheckKind::Forwarding));
        assert!(rep.passed());
        rep.checks.push(ok(FallbackCheckKind::WanAddress));
        assert!(!rep.passed(), "duplicate kinds are rejected");
        rep.checks.pop();
        assert_eq!(
            serde_json::to_value(FallbackCheckKind::UpstreamGateway).expect("v"),
            "upstream_gateway"
        );
        let st = base(off);

        let leases = Leases {
            collected_at: UtcTimestamp(3),
            wan_duid: Some("0001".into()),
            ..Leases::default()
        };
        for output in [
            PrivOutput::ForwardingStatus { status: st },
            PrivOutput::FallbackChecks { report: rep },
            PrivOutput::FallbackDeactivated {
                message: "ok".into(),
                leases: Some(leases),
            },
            PrivOutput::FallbackDeactivated {
                message: "no leases".into(),
                leases: None,
            },
        ] {
            let resp = PrivResponse {
                request_id: "r".into(),
                outcome: PrivOutcome::Ok { output },
            };
            let back: PrivResponse =
                serde_json::from_str(&serde_json::to_string(&resp).expect("s")).expect("d");
            assert_eq!(back, resp);
        }
    }

    #[test]
    fn additive_fields_keep_op_hashes() {
        // Optional fields added later are omitted when unset, so tokens
        // issued by an older controller still bind to the same hash.
        let vm = PrivOp::ShutdownForeignVm {
            kind: ForeignVmKind::Lxd,
            id: "c1".into(),
            uri: None,
            owner: None,
            project: None,
        };
        assert_eq!(
            canonical_json(&vm).expect("c"),
            r#"{"args":{"id":"c1","kind":"lxd","owner":null,"uri":null},"op":"shutdown_foreign_vm"}"#
        );
        let old: PrivOp = serde_json::from_str(r#"{"op":"shutdown_foreign_vm","args":{"id":"c1","kind":"lxd","owner":null,"uri":null}}"#).expect("d");
        assert_eq!(old, vm);
        let spec = HostTopologySpec {
            wan_nic: "a".into(),
            lan_nic: "b".into(),
            vlan_ids: vec![],
            lan_untagged: true,
            host_client: None,
            wan_mac: None,
            wan_identity: None,
            lan_identity: None,
        };
        let json = canonical_json(&spec).expect("c");
        assert!(!json.contains("identity"), "{json}");
        assert!(!json.contains("host_client"), "{json}");
        let back: HostTopologySpec = serde_json::from_str(&json).expect("d");
        assert_eq!(back, spec);
    }

    #[test]
    fn path_rules() {
        for ok in [
            "/srv/vopnsense",
            "/home/op/vopnsense-data",
            "/var/lib/vopnsense-runtime",
            "/mnt/data/vop",
        ] {
            validate_runtime_root_path(Path::new(ok)).expect(ok);
        }
        for bad in [
            "relative/x",
            "/srv",
            "/",
            "/etc/vop",
            "/usr/x",
            "/srv/../etc",
            "/srv/./x",
            "/srv//x",
            "/srv/x/",
            "/srv/x\n",
            "/proc/1",
            "/tmp/x",
        ] {
            assert!(
                validate_runtime_root_path(Path::new(bad)).is_err(),
                "{bad:?}"
            );
        }
        let long = format!("/srv/{}", "a".repeat(5000));
        assert!(validate_runtime_root_path(Path::new(&long)).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let p = Path::new(std::ffi::OsStr::from_bytes(b"/srv/\xff"));
            assert!(validate_runtime_root_path(p).is_err());
        }
    }

    #[test]
    fn unit_ifname_ident_rules() {
        for ok in [
            "vopnsensed",
            "vopnsense-privileged.socket",
            "libvirtd.service",
            "systemd-networkd",
            "virtqemud.socket",
            "virtqemud.service",
            "virtqemud",
        ] {
            validate_unit(ok).expect(ok);
        }
        for bad in [
            "sshd",
            "vopnsense-",
            "libvirtd.timer",
            "systemd-resolved",
            "vopnsensed; rm",
            "virtqemud.timer",
            "virtqemud-ro.socket",
        ] {
            assert!(validate_unit(bad).is_err(), "{bad}");
        }
        validate_ifname("br-lan.20").expect("vlan dev");
        for ok in [
            "br-wan",
            "br-lan",
            "vnet0",
            "vnet-wan",
            "vopmgmt0",
            "vop-probe",
        ] {
            validate_bridge_port(ok).expect(ok);
        }
        for bad in [
            "enp1s0",
            "eth0",
            "wlan0",
            "br-lan.20",
            "vnet",
            "docker0",
            "lo",
            "br-x",
        ] {
            assert!(validate_bridge_port(bad).is_err(), "{bad}");
            assert!(
                PrivOp::SetLinkState {
                    iface: bad.into(),
                    up: false
                }
                .validate()
                .is_err(),
                "{bad}"
            );
        }
        for bad in ["", "lo", "a/b", "abcdefghijklmnop", "-x"] {
            assert!(validate_ifname(bad).is_err(), "{bad}");
        }
        validate_ident("x", "20261213T101500Z-abc1234").expect("id");
        for bad in ["", "../x", "a/b", "a..b", ".x"] {
            assert!(validate_ident("x", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn ubuntu_lan_client_requires_same_subnet_distinct_unicast_addresses() {
        let client = HostLanClient {
            address: Ipv4Addr::new(10, 10, 10, 2),
            gateway: Ipv4Addr::new(10, 10, 10, 1),
            prefix_len: 24,
        };
        client.validate().expect("valid LAN client");
        for prefix_len in [0, 31, 32, 33, 255] {
            assert!(
                HostLanClient {
                    prefix_len,
                    ..client
                }
                .validate()
                .is_err()
            );
        }
        for ip in ["10.10.10.0", "10.10.10.255", "10.10.10.1", "10.10.11.2"] {
            let address = ip.parse().expect("address");
            assert!(HostLanClient { address, ..client }.validate().is_err());
        }
        for first in [0, 127, 169, 224, 240] {
            let invalid = HostLanClient {
                address: Ipv4Addr::new(first, 254, 1, 2),
                gateway: Ipv4Addr::new(first, 254, 1, 1),
                ..client
            };
            assert!(invalid.validate().is_err(), "{invalid:?}");
        }
        let mut spec = HostTopologySpec {
            wan_nic: "eth0".into(),
            lan_nic: "eth1".into(),
            vlan_ids: vec![],
            lan_untagged: true,
            host_client: Some(client),
            wan_mac: None,
            wan_identity: None,
            lan_identity: None,
        };
        let validate = |spec| PrivOp::ApplyHostTopology { spec }.validate();
        validate(spec.clone()).expect("untagged LAN");
        spec.lan_untagged = false;
        assert!(validate(spec.clone()).is_err());
        spec.lan_untagged = true;
        for name in [names::HOST_CLIENT, names::HOST_CLIENT_PEER] {
            spec.wan_nic = name.into();
            assert!(validate(spec.clone()).is_err());
        }
    }

    #[test]
    fn op_specific_rejections() {
        let base = HostTopologySpec {
            wan_nic: "a".into(),
            lan_nic: "a".into(),
            vlan_ids: vec![],
            lan_untagged: false,
            host_client: None,
            wan_mac: None,
            wan_identity: None,
            lan_identity: None,
        };
        let ok = HostTopologySpec {
            lan_nic: "b".into(),
            ..base.clone()
        };
        PrivOp::ApplyHostTopology { spec: ok.clone() }
            .validate()
            .expect("ok");
        let wan = nic("0000:01:00.0", "02:00:00:00:00:11", "a");
        PrivOp::ApplyHostTopology {
            spec: HostTopologySpec {
                wan_identity: Some(wan.clone()),
                ..ok.clone()
            },
        }
        .validate()
        .expect("identity");
        for bad in [
            nic("0000:01:00", "02:00:00:00:00:11", "a"),
            nic("0000:01:00.0", "01:00:5e:00:00:01", "a"),
            nic("0000:01:00.0", "02:00:00:00:00:11", "a/b"),
        ] {
            assert!(
                PrivOp::ApplyHostTopology {
                    spec: HostTopologySpec {
                        wan_identity: Some(bad.clone()),
                        ..ok.clone()
                    }
                }
                .validate()
                .is_err(),
                "{bad:?}"
            );
            assert!(
                PrivOp::ApplyHostTopology {
                    spec: HostTopologySpec {
                        lan_identity: Some(bad),
                        ..ok.clone()
                    }
                }
                .validate()
                .is_err()
            );
        }
        // The same physical device cannot be both roles.
        let same = HostTopologySpec {
            wan_identity: Some(wan.clone()),
            lan_identity: Some(nic("0000:01:00.0", "02:00:00:00:00:12", "b")),
            ..ok.clone()
        };
        assert!(PrivOp::ApplyHostTopology { spec: same }.validate().is_err());
        assert!(
            PrivOp::ApplyHostTopology { spec: base.clone() }
                .validate()
                .is_err()
        );
        let s = HostTopologySpec {
            lan_nic: "b".into(),
            vlan_ids: vec![0],
            ..base.clone()
        };
        assert!(PrivOp::ApplyHostTopology { spec: s }.validate().is_err());
        let s = HostTopologySpec {
            lan_nic: "b".into(),
            wan_mac: Some(MacAddr::default()),
            ..base.clone()
        };
        assert!(PrivOp::ApplyHostTopology { spec: s }.validate().is_err());
        let s = HostTopologySpec {
            wan_nic: "lo".into(),
            lan_nic: "b".into(),
            ..base
        };
        assert!(PrivOp::ApplyHostTopology { spec: s }.validate().is_err());
        assert_eq!(
            PrivOp::UninstallService { keep_data: false }.validate(),
            Err(PrivArgError::KeepDataRequired)
        );
        let vm =
            |kind, id: &str, uri: Option<&str>, owner: Option<&str>| PrivOp::ShutdownForeignVm {
                kind,
                id: id.into(),
                uri: uri.map(str::to_owned),
                owner: owner.map(str::to_owned),
                project: None,
            };
        let in_project = |kind, project: &str| PrivOp::ShutdownForeignVm {
            kind,
            id: "vm1".into(),
            uri: None,
            owner: None,
            project: Some(project.into()),
        };
        in_project(ForeignVmKind::Incus, "default")
            .validate()
            .expect("incus project");
        in_project(ForeignVmKind::Lxd, "lab-2")
            .validate()
            .expect("lxd project");
        for bad in ["", "-x", "a b", "a/b", "a..b", &"p".repeat(64)] {
            assert!(
                in_project(ForeignVmKind::Incus, bad).validate().is_err(),
                "{bad:?}"
            );
        }
        assert!(
            in_project(ForeignVmKind::Multipass, "default")
                .validate()
                .is_err(),
            "multipass has no projects"
        );
        vm(ForeignVmKind::Incus, "win11", None, None)
            .validate()
            .expect("incus");
        assert!(
            vm(ForeignVmKind::Incus, "--force", None, None)
                .validate()
                .is_err()
        );
        assert!(
            vm(ForeignVmKind::Libvirt, "x", None, None)
                .validate()
                .is_err()
        );
        assert!(
            vm(
                ForeignVmKind::Libvirt,
                "x",
                Some("qemu+ssh://h/system"),
                None
            )
            .validate()
            .is_err()
        );
        assert!(
            vm(ForeignVmKind::Virtualbox, "x", Some("qemu:///system"), None)
                .validate()
                .is_err()
        );
        assert!(
            vm(ForeignVmKind::Virtualbox, "", None, None)
                .validate()
                .is_err()
        );
        assert!(
            vm(ForeignVmKind::Lxd, "x", None, Some("../root"))
                .validate()
                .is_err()
        );
        vm(ForeignVmKind::Multipass, "primary", None, None)
            .validate()
            .expect("ok");
        vm(ForeignVmKind::Vmware, "/home/a/vm.vmx", None, Some("a"))
            .validate()
            .expect("ok");
        vm(
            ForeignVmKind::Vmware,
            "/home/a/Windows 11/Windows 11.vmx",
            None,
            Some("a"),
        )
        .validate()
        .expect("spaces in vmx path");
        vm(
            ForeignVmKind::Libvirt,
            "6f1c2a6e-1b7e-4d1a-9a55-6b1a2f3c4d5e",
            Some("qemu:///system"),
            None,
        )
        .validate()
        .expect("uuid");
        // Option and argument injection (VM-002: never --force, never delete).
        for kind in [
            ForeignVmKind::Libvirt,
            ForeignVmKind::Virtualbox,
            ForeignVmKind::Lxd,
            ForeignVmKind::Multipass,
        ] {
            let uri = (kind == ForeignVmKind::Libvirt).then_some("qemu:///system");
            for bad in [
                "--force",
                "-f",
                "vm --force",
                "a b",
                "x\ty",
                "",
                &"a".repeat(129),
            ] {
                assert!(
                    vm(kind, bad, uri, None).validate().is_err(),
                    "{kind:?} {bad:?}"
                );
            }
        }
        for bad in [
            "vm.vmx",
            "-x.vmx",
            "/a/../b.vmx",
            "/a/./b.vmx",
            "/a//b.vmx",
            "/a/b.vmdk",
            "/a/b\n.vmx",
        ] {
            assert!(
                validate_foreign_vm_id(ForeignVmKind::Vmware, bad).is_err(),
                "{bad:?}"
            );
        }
        for bad in ["Root", "-u", "a b", "../x"] {
            assert!(
                vm(ForeignVmKind::Lxd, "x", None, Some(bad))
                    .validate()
                    .is_err(),
                "{bad:?}"
            );
        }
        assert!(
            PrivOp::SetSysctl {
                key: "kernel.x".into(),
                value: "1".into()
            }
            .validate()
            .is_err()
        );
        assert!(
            PrivOp::ServiceControl {
                unit: "ssh".into(),
                action: ServiceAction::Disable
            }
            .validate()
            .is_err()
        );
        assert!(
            PrivOp::SetLinkState {
                iface: "lo".into(),
                up: false
            }
            .validate()
            .is_err()
        );
        assert!(
            PrivOp::RestoreHostNetwork {
                capture_id: "../x".into()
            }
            .validate()
            .is_err()
        );
        assert!(
            PrivOp::FallbackActivate {
                profile_id: "a/b".into()
            }
            .validate()
            .is_err()
        );
        assert!(
            PrivOp::InstallRelease {
                release_id: "".into()
            }
            .validate()
            .is_err()
        );
        assert!(
            PrivOp::CreateRuntimeRoot {
                path: "/etc/x".into()
            }
            .validate()
            .is_err()
        );
        assert!(
            PrivOp::NftApply {
                table: "filter".into(),
                ruleset: "table inet filter {}".into()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn canonical_json_sorts_keys() {
        let v = serde_json::json!({"b": 1, "a": {"d": [3, {"z": 1, "y": "é\""}], "c": null}});
        assert_eq!(
            canonical_json(&v).expect("c"),
            r#"{"a":{"c":null,"d":[3,{"y":"é\"","z":1}]},"b":1}"#
        );
        let h = op_hash(&PrivOp::CaptureHostNetwork).expect("h");
        assert_eq!(h.len(), 64);
        assert_eq!(h, op_hash(&PrivOp::CaptureHostNetwork).expect("h"));
        assert_ne!(h, op_hash(&PrivOp::FallbackDeactivate).expect("h"));
    }

    #[test]
    fn token_sign_verify_expiry_and_tamper() {
        let k = key();
        let op = PrivOp::SetSysctl {
            key: "net.ipv4.ip_forward".into(),
            value: "1".into(),
        };
        let now = UtcTimestamp(1_000_000);
        let t = ApprovalToken::issue_op(&k, &op, now).expect("issue");
        assert_eq!(t.expires_at, now.plus_millis(APPROVAL_TTL_MS));
        assert_eq!(t.purpose, ApprovalPurpose::PrivOp);
        assert!(is_lower_hex(&t.nonce, 32));
        assert_ne!(
            t.nonce,
            ApprovalToken::issue_op(&k, &op, now).expect("issue").nonce,
            "fresh nonce"
        );
        t.verify_op(&k, &op, now).expect("valid");
        t.verify_op(&k, &op, now.plus_millis(APPROVAL_TTL_MS - 1))
            .expect("valid until expiry");
        assert_eq!(
            t.verify_op(&k, &op, now.plus_millis(APPROVAL_TTL_MS)),
            Err(TokenError::Expired)
        );
        // Domain separation: same subject, different purpose.
        assert_eq!(
            t.verify(&k, ApprovalPurpose::ConfigPlan, &op, now),
            Err(TokenError::WrongPurpose)
        );
        let plan = ApprovalToken::issue(&k, ApprovalPurpose::ConfigPlan, &op, now).expect("plan");
        assert_eq!(plan.verify_op(&k, &op, now), Err(TokenError::WrongPurpose));
        let mut x = plan.clone();
        x.purpose = ApprovalPurpose::PrivOp;
        assert_eq!(
            x.verify_op(&k, &op, now),
            Err(TokenError::BadMac),
            "purpose is under the MAC"
        );
        for p in [ApprovalPurpose::ProtectedExport, ApprovalPurpose::Other] {
            ApprovalToken::issue(&k, p, &op, now)
                .expect("issue")
                .verify(&k, p, &op, now)
                .expect("valid");
        }
        // Different operation.
        let other = PrivOp::SetSysctl {
            key: "net.ipv4.ip_forward".into(),
            value: "0".into(),
        };
        assert_eq!(t.verify_op(&k, &other, now), Err(TokenError::HashMismatch));
        // Different key.
        let k2 = ApprovalKey::new(vec![8u8; 32]).expect("key");
        assert_eq!(t.verify_op(&k2, &op, now), Err(TokenError::BadMac));
        // Tampered fields.
        let mut x = t.clone();
        x.expires_at = x.expires_at.plus_millis(1);
        assert_eq!(x.verify_op(&k, &op, now), Err(TokenError::BadMac));
        let mut x = t.clone();
        x.op_hash = op_hash(&other).expect("h");
        assert_eq!(x.verify_op(&k, &other, now), Err(TokenError::BadMac));
        let mut x = t.clone();
        x.nonce = "0".repeat(32);
        assert_eq!(
            x.verify_op(&k, &op, now),
            Err(TokenError::BadMac),
            "nonce is under the MAC"
        );
        let mut x = t.clone();
        x.mac = "zz".into();
        assert_eq!(x.verify_op(&k, &op, now), Err(TokenError::Malformed));
        let mut x = t.clone();
        x.op_hash = "abc".into();
        assert_eq!(x.verify_op(&k, &op, now), Err(TokenError::Malformed));
        let mut x = t.clone();
        x.nonce = "XYZ".into();
        assert_eq!(x.verify_op(&k, &op, now), Err(TokenError::Malformed));
        // Too long-lived even if correctly signed.
        let long = ApprovalToken::sign_hash(
            &k,
            ApprovalPurpose::PrivOp,
            &op_hash(&op).expect("h"),
            &new_nonce(),
            now.plus_millis(APPROVAL_TTL_MS * 3),
        )
        .expect("sign");
        assert_eq!(long.verify_op(&k, &op, now), Err(TokenError::TooLongLived));
        // Key length.
        assert_eq!(
            ApprovalKey::new(vec![1; 31]).err(),
            Some(TokenError::KeyTooShort)
        );
        assert_eq!(format!("{k:?}"), "ApprovalKey(***)");
        let json = serde_json::to_string(&t).expect("ser");
        assert_eq!(serde_json::from_str::<ApprovalToken>(&json).expect("de"), t);
    }

    fn admit(
        req: &PrivRequest,
        k: &ApprovalKey,
        now: UtcTimestamp,
        up: &[String],
        st: &mut AdmissionState,
    ) -> Result<(), PrivErrorCode> {
        let mut ctx = AdmissionContext {
            key: k,
            now,
            upgradable: up,
            state: st,
        };
        req.authorize(&mut ctx).map_err(|e| e.0)
    }

    #[test]
    fn request_authorization() {
        let k = key();
        let now = UtcTimestamp(10_000);
        let mut st = AdmissionState::default();
        let op = PrivOp::CreateRuntimeRoot {
            path: "/srv/vop".into(),
        };
        let r = PrivRequest::new(op.clone(), None);
        assert_eq!(
            admit(&r, &k, now, &[], &mut st),
            Err(PrivErrorCode::ApprovalInvalid)
        );
        let t = ApprovalToken::issue_op(&k, &op, now).expect("t");
        let r = PrivRequest::new(op, Some(t.clone()));
        admit(&r, &k, now, &[], &mut st).expect("ok");
        // Single use: the same token is refused the second time.
        assert_eq!(
            admit(&r, &k, now, &[], &mut st),
            Err(PrivErrorCode::ApprovalInvalid)
        );
        assert_eq!(st.replay.len(), 1);
        let r = PrivRequest::new(
            PrivOp::CreateRuntimeRoot {
                path: "/srv/other".into(),
            },
            Some(t),
        );
        assert_eq!(
            admit(&r, &k, now, &[], &mut st),
            Err(PrivErrorCode::ApprovalInvalid)
        );
        let r = PrivRequest::new(PrivOp::CreateRuntimeRoot { path: "rel".into() }, None);
        assert_eq!(
            admit(&r, &k, now, &[], &mut st),
            Err(PrivErrorCode::InvalidArgument)
        );
        admit(
            &PrivRequest::new(PrivOp::CaptureHostNetwork, None),
            &k,
            now,
            &[],
            &mut st,
        )
        .expect("no approval");
        let bad = ApprovalToken {
            purpose: ApprovalPurpose::PrivOp,
            op_hash: "0".repeat(64),
            nonce: "0".repeat(32),
            expires_at: now,
            mac: "00".into(),
        };
        assert_eq!(
            admit(
                &PrivRequest::new(PrivOp::CaptureHostNetwork, Some(bad)),
                &k,
                now,
                &[],
                &mut st
            ),
            Err(PrivErrorCode::ApprovalInvalid)
        );
    }

    #[test]
    fn authorize_enforces_package_allowlist() {
        let k = key();
        let now = UtcTimestamp(10_000);
        let mut st = AdmissionState::default();
        let install = |names: &[&str]| PrivOp::InstallPackages {
            names: names.iter().map(|n| (*n).to_owned()).collect(),
        };
        // Syntactically valid and approved, but not allowlisted.
        let op = install(&["openssh-server"]);
        op.validate().expect("syntax ok");
        let t = ApprovalToken::issue_op(&k, &op, now).expect("t");
        let r = PrivRequest::new(op, Some(t));
        assert_eq!(
            admit(&r, &k, now, &[], &mut st),
            Err(PrivErrorCode::InvalidArgument)
        );
        assert!(
            st.replay.is_empty(),
            "a refused request does not consume the token"
        );
        // Allowed once apt reports it upgradable.
        admit(&r, &k, now, &["openssh-server".to_owned()], &mut st).expect("upgradable");
        // Prerequisites are always allowed; one bad name refuses the batch.
        let op = install(&["ovmf", "qemu-utils"]);
        let t = ApprovalToken::issue_op(&k, &op, now).expect("t");
        admit(&PrivRequest::new(op, Some(t)), &k, now, &[], &mut st).expect("prereqs");
        let op = install(&["ovmf", "nmap"]);
        let t = ApprovalToken::issue_op(&k, &op, now).expect("t");
        assert_eq!(
            admit(
                &PrivRequest::new(op.clone(), Some(t)),
                &k,
                now,
                &[],
                &mut st
            ),
            Err(PrivErrorCode::InvalidArgument)
        );
        assert_eq!(
            op.validate_admission(&[]),
            Err(PrivArgError::PackageNotAllowed("nmap".into()))
        );
    }

    #[test]
    fn fallback_requires_policy_grant() {
        let k = key();
        let now = UtcTimestamp(10_000);
        let mut st = AdmissionState::default();
        let act = PrivOp::FallbackActivate {
            profile_id: "r12".into(),
        };
        // No grant: any controller-uid process could otherwise open the fallback.
        assert_eq!(
            admit(&PrivRequest::new(act.clone(), None), &k, now, &[], &mut st),
            Err(PrivErrorCode::ApprovalInvalid)
        );
        assert_eq!(
            admit(
                &PrivRequest::new(PrivOp::FallbackDeactivate, None),
                &k,
                now,
                &[],
                &mut st
            ),
            Err(PrivErrorCode::ApprovalInvalid)
        );
        let g12 = PolicyGrant::issue(&k, 12, now).expect("grant");
        admit(
            &PrivRequest::new(act.clone(), None).with_policy_grant(g12.clone()),
            &k,
            now,
            &[],
            &mut st,
        )
        .expect("granted");
        assert_eq!(st.policy_floor, 12);
        // Long after issue (no 5-minute expiry) the grant still works.
        admit(
            &PrivRequest::new(PrivOp::FallbackDeactivate, None).with_policy_grant(g12.clone()),
            &k,
            UtcTimestamp(1_000_000_000),
            &[],
            &mut st,
        )
        .expect("standing");
        // Forged and superseded grants are refused.
        let forged = PolicyGrant {
            revision: 99,
            ..g12.clone()
        };
        assert_eq!(
            admit(
                &PrivRequest::new(act.clone(), None).with_policy_grant(forged),
                &k,
                now,
                &[],
                &mut st
            ),
            Err(PrivErrorCode::ApprovalInvalid)
        );
        let other_key = ApprovalKey::new(vec![9u8; 32]).expect("key");
        let foreign = PolicyGrant::issue(&other_key, 20, now).expect("grant");
        assert_eq!(
            admit(
                &PrivRequest::new(act.clone(), None).with_policy_grant(foreign),
                &k,
                now,
                &[],
                &mut st
            ),
            Err(PrivErrorCode::ApprovalInvalid)
        );
        let g15 = PolicyGrant::issue(&k, 15, now).expect("grant");
        admit(
            &PrivRequest::new(act.clone(), None).with_policy_grant(g15),
            &k,
            now,
            &[],
            &mut st,
        )
        .expect("newer");
        assert_eq!(
            admit(
                &PrivRequest::new(act, None).with_policy_grant(g12),
                &k,
                now,
                &[],
                &mut st
            ),
            Err(PrivErrorCode::ApprovalInvalid)
        );
        let bad_mac = PolicyGrant {
            revision: 15,
            issued_at: now,
            mac: "zz".into(),
        };
        assert_eq!(bad_mac.verify(&k), Err(TokenError::Malformed));
    }

    #[test]
    fn replay_guard_prunes_and_bounds() {
        let k = key();
        let op = PrivOp::CaptureHostNetwork;
        let mut g = ReplayGuard::new();
        let t = ApprovalToken::issue_op(&k, &op, UtcTimestamp(0)).expect("t");
        g.record(&t, UtcTimestamp(0)).expect("first");
        assert_eq!(g.record(&t, UtcTimestamp(1)), Err(TokenError::Replayed));
        assert_eq!(g.check(&t), Err(TokenError::Replayed));
        // After expiry the entry is pruned (the token itself is expired too).
        let later = UtcTimestamp(APPROVAL_TTL_MS + 1);
        let t2 = ApprovalToken::issue_op(&k, &op, later).expect("t2");
        g.record(&t2, later).expect("second");
        assert_eq!(g.len(), 1);
        let mut full = ReplayGuard::new();
        for i in 0..MAX_REPLAY_ENTRIES {
            full.seen
                .insert(format!("{i:032x}"), UtcTimestamp(i64::MAX));
        }
        assert_eq!(full.record(&t2, later), Err(TokenError::ReplayCacheFull));
    }

    #[test]
    fn framing_round_trip_and_errors() {
        let req = PrivRequest::new(PrivOp::ReadJournal { since: None }, None);
        let frame = encode_frame(&req).expect("enc");
        let (back, used): (PrivRequest, usize) =
            decode_frame(&frame).expect("dec").expect("complete");
        assert_eq!(back, req);
        assert_eq!(used, frame.len());
        assert_eq!(
            decode_frame::<PrivRequest>(&frame[..3]).expect("partial"),
            None
        );
        assert_eq!(
            decode_frame::<PrivRequest>(&frame[..frame.len() - 1]).expect("partial"),
            None
        );
        assert_eq!(
            decode_frame::<PrivRequest>(&[0, 0, 0, 0]).err(),
            Some(FrameError::Empty)
        );
        assert!(matches!(
            decode_frame::<PrivRequest>(&[0xff, 0xff, 0xff, 0xff]),
            Err(FrameError::TooLarge(_))
        ));
        assert!(matches!(
            decode_frame::<PrivRequest>(&[0, 0, 0, 1, b'x']),
            Err(FrameError::Json(_))
        ));
        let huge = "x".repeat(MAX_FRAME_LEN + 1);
        assert!(matches!(encode_frame(&huge), Err(FrameError::TooLarge(_))));

        let resp = PrivResponse {
            request_id: req.request_id.clone(),
            outcome: PrivOutcome::Ok {
                output: PrivOutput::Journal {
                    entries: vec![JournalEntry {
                        ts: UtcTimestamp(1),
                        request_id: "r".into(),
                        peer_uid: 999,
                        op: "nft_apply".into(),
                        op_hash: "h".into(),
                        approval_present: true,
                        outcome: JournalOutcome::Applied,
                        detail: String::new(),
                    }],
                },
            },
        };
        let err = PrivResponse {
            request_id: "x".into(),
            outcome: PrivOutcome::Err {
                code: PrivErrorCode::AuthorizationDenied,
                message: "peer uid 0".into(),
            },
        };
        let cap = PrivResponse {
            request_id: "y".into(),
            outcome: PrivOutcome::Ok {
                output: PrivOutput::Captured {
                    capture_id: "c".into(),
                    path: "/srv/v/host-capture/c".into(),
                },
            },
        };
        let done = PrivResponse {
            request_id: "z".into(),
            outcome: PrivOutcome::Ok {
                output: PrivOutput::Done {
                    message: "ok".into(),
                },
            },
        };
        let mut dec = FrameDecoder::new();
        let mut stream = Vec::new();
        for r in [&resp, &err, &cap, &done] {
            stream.extend(encode_frame(r).expect("enc"));
        }
        // Feed in small chunks.
        let mut got = Vec::new();
        for chunk in stream.chunks(7) {
            dec.push(chunk);
            while let Some(m) = dec.next_message::<PrivResponse>().expect("dec") {
                got.push(m);
            }
        }
        assert_eq!(got, vec![resp, err, cap, done]);
        assert_eq!(dec.buffered(), 0);
        dec.push(&[0, 0, 0, 0]);
        assert!(dec.next_message::<PrivResponse>().is_err());
        assert_eq!(dec.buffered(), 0);
    }

    proptest! {
        #[test]
        fn prop_frame_round_trip(id in "[a-z0-9-]{0,40}", names in proptest::collection::vec("[a-z0-9][a-z0-9+.-]{1,20}", 1..5), split in 0usize..200) {
            let req = PrivRequest { request_id: id, op: PrivOp::InstallPackages { names }, approval: None, policy_grant: None };
            prop_assert!(req.op.validate().is_ok());
            let f = encode_frame(&req).expect("enc");
            let cut = split.min(f.len());
            let mut d = FrameDecoder::new();
            d.push(&f[..cut]);
            let first = d.next_message::<PrivRequest>().expect("dec");
            if cut < f.len() { prop_assert!(first.is_none()); d.push(&f[cut..]); }
            let msg = match first { Some(m) => m, None => d.next_message::<PrivRequest>().expect("dec").expect("complete") };
            prop_assert_eq!(msg, req);
        }

        #[test]
        fn prop_token_binds_exact_op(a in "[a-z0-9]{1,12}", b in "[a-z0-9]{1,12}", dt in 0i64..APPROVAL_TTL_MS) {
            let k = key();
            let now = UtcTimestamp(5_000_000);
            let oa = PrivOp::RestoreHostNetwork { capture_id: a.clone() };
            let ob = PrivOp::RestoreHostNetwork { capture_id: b.clone() };
            let t = ApprovalToken::issue_op(&k, &oa, now).expect("issue");
            prop_assert!(t.verify_op(&k, &oa, now.plus_millis(dt)).is_ok());
            prop_assert_eq!(t.verify_op(&k, &ob, now).is_ok(), a == b);
        }

        #[test]
        fn prop_canonical_json_is_order_independent(pairs in proptest::collection::btree_map("[a-z]{1,6}", any::<i32>(), 0..8)) {
            let mut fwd = serde_json::Map::new();
            for (k, v) in &pairs { fwd.insert(k.clone(), serde_json::json!(v)); }
            let mut rev = serde_json::Map::new();
            for (k, v) in pairs.iter().rev() { rev.insert(k.clone(), serde_json::json!(v)); }
            prop_assert_eq!(
                canonical_json(&serde_json::Value::Object(fwd)).expect("a"),
                canonical_json(&serde_json::Value::Object(rev)).expect("b")
            );
        }
    }
}
