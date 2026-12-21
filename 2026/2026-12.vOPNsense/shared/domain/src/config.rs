//! Requirements: CFG-001, DAT-001, APP-005, VM-004, NET-002, NET-003, NET-004, NET-005, NET-006, NET-007, NET-008, NET-009, SEC-001, SEC-002, PRX-002, PRX-005, PRX-007, CERT-001, CERT-002, CERT-005, AV-002, CACHE-002, CACHE-005, CACHE-008, LOG-001, UPD-002, FAIL-001, FAIL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425ed6ac-0e60-40aa-89c1-d251ea95a101
//!
//! The desired configuration ([`DesiredConfig`]) and every sub-structure.
//!
//! Defaults implement the specification and design defaults (fail-closed,
//! 32 GiB maximum cache object, 30-day/20 GiB telemetry retention, RSA 3072
//! CA valid 1825 days with a 30-day expiry warning, enrollment page on port
//! 8089 auto-disabled after 24 h, ...). Secrets never appear here: PPPoE and
//! other credentials are [`SecretRef`]s into the encrypted store (DAT-003),
//! so a serialized configuration is always secret-free.
//!
//! All types round-trip through JSON and TOML (no `None` inside arrays, no
//! integers above `i64::MAX`, tagged enums use a `kind` field).

use crate::ids::RevisionId;
use crate::network::{MacAddr, NicIdentity, PortRange, Proto};
use crate::policy::FailurePolicy;
use crate::secret::SecretRef;
use crate::units::{Bytes, UtcTimestamp};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use ts_rs::TS;

/// Default maximum cache object size: 32 GiB inclusive (CACHE-002).
pub const DEFAULT_CACHE_MAX_OBJECT: Bytes = Bytes(34_359_738_368);
/// Minimum host filesystem reserve: 20 GiB (CACHE-005).
pub const MIN_HOST_RESERVE: Bytes = Bytes(21_474_836_480);
/// Default telemetry storage ceiling: 20 GiB (LOG-001).
pub const DEFAULT_TELEMETRY_CEILING: Bytes = Bytes(21_474_836_480);
/// Default telemetry retention in days (LOG-001).
pub const DEFAULT_RETENTION_DAYS: u32 = 30;
/// Default CA validity in days (5 years, design 16.1).
pub const DEFAULT_CA_VALIDITY_DAYS: u32 = 1825;
/// Default CA expiry warning in days (CERT-005).
pub const DEFAULT_CA_EXPIRY_WARNING_DAYS: u32 = 30;
/// Guest loopback port of Squid's cache manager and PURGE listener
/// (`http_port 127.0.0.1:3127`, no interception; CACHE-008). It is a port of
/// its own because os-squid on OPNsense 26.7 binds its transparent
/// listener on `127.0.0.1:<explicit port>` (live finding, FG-04), so the
/// manager can share no proxy port. Proxy ports must differ from it.
pub const SQUID_MANAGER_PORT: u16 = 3127;
/// Default LAN enrollment page port (D19).
pub const DEFAULT_ENROLL_PAGE_PORT: u16 = 8089;
/// Default enrollment page auto-disable delay in hours (D19).
pub const DEFAULT_ENROLL_PAGE_AUTO_DISABLE_HOURS: u32 = 24;
/// Default enrollment probe host name (design 15.5).
pub const DEFAULT_PROBE_HOST: &str = "enroll-probe.vopnsense.internal";
/// Default loopback GUI port (design 4.1).
pub const DEFAULT_GUI_PORT: u16 = 47443;

/// The complete operator-approved desired configuration.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct DesiredConfig {
    /// Revision this configuration was derived from or stored as.
    pub revision: RevisionId,
    /// Runtime storage.
    pub storage: StorageCfg,
    /// Automatic startup (APP-005).
    pub startup: StartupCfg,
    /// Approved VM resources (VM-004).
    pub resources: VmResources,
    /// WAN/LAN NIC roles (NET-002).
    pub interfaces: InterfaceRoles,
    /// WAN (NET-003).
    pub wan: WanCfg,
    /// Untagged LAN (NET-004).
    pub lan: LanCfg,
    /// VLANs (NET-008).
    pub vlans: Vec<VlanCfg>,
    /// Management network (NET-009).
    pub mgmt: MgmtCfg,
    /// DNS resolver (NET-006).
    pub dns: DnsCfg,
    /// Firewall and NAT (NET-007).
    pub firewall: FirewallCfg,
    /// Network IDS/IPS (SEC-001/002).
    pub ids: IdsCfg,
    /// Proxy (PRX-002).
    pub proxy: ProxyCfg,
    /// Client enrollment (PRX-003/007).
    pub enrollment: EnrollmentCfg,
    /// Approved no-inspection policy (PRX-005).
    pub exclusions: ExclusionPolicy,
    /// Antivirus (AV-002).
    pub av: AvCfg,
    /// Cache (CACHE-002/005/008).
    pub cache: CacheCfg,
    /// Telemetry retention (LOG-001).
    pub telemetry: TelemetryCfg,
    /// Updates (UPD-002).
    pub updates: UpdateCfg,
    /// Failure behavior (FAIL-001).
    pub failure: FailureCfg,
    /// Inspection CA (CERT-001, D15).
    pub ca: CaCfg,
    /// LAN enrollment download page (D19).
    pub enroll_page: EnrollPageCfg,
    /// Loopback GUI.
    pub gui: GuiCfg,
    /// Qualification profile: enables qualification-only checks (e.g. at
    /// least two VLANs).
    pub qualification_profile: bool,
}

impl DesiredConfig {
    /// Every protected network (untagged LAN first, then VLANs in order).
    pub fn protected_networks(&self) -> Vec<&NetCfg> {
        self.lan
            .untagged
            .iter()
            .chain(self.vlans.iter().map(|v| &v.net))
            .collect()
    }

    /// Looks up a protected network by name.
    pub fn network(&self, name: &str) -> Option<&NetCfg> {
        self.protected_networks()
            .into_iter()
            .find(|n| n.name == name)
    }

    /// Every secret reference in the configuration with its field path.
    pub fn secret_refs(&self) -> Vec<(&'static str, &SecretRef)> {
        let mut out = Vec::new();
        if let WanMode::Pppoe { secret, .. } = &self.wan.mode4 {
            out.push(("wan.mode4.secret", secret));
        }
        out
    }

    /// A copy with every secret reference replaced by a placeholder, for
    /// exports (design 7.3 step 5).
    pub fn without_secret_refs(&self) -> DesiredConfig {
        let mut c = self.clone();
        if let WanMode::Pppoe { secret, .. } = &mut c.wan.mode4 {
            *secret = SecretRef::new("<redacted>");
        }
        c
    }
}

/// Runtime storage settings (DAT-001).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct StorageCfg {
    /// Operator-selected runtime root (absolute path).
    #[ts(type = "string | null")]
    pub runtime_root: Option<PathBuf>,
}

/// Automatic startup (APP-005).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct StartupCfg {
    /// Start the controller (and the VM) at boot. Default on.
    pub autostart: bool,
}

impl Default for StartupCfg {
    fn default() -> Self {
        StartupCfg { autostart: true }
    }
}

/// Approved VM resources (VM-004, design 10.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct VmResources {
    /// vCPU count.
    pub vcpus: u32,
    /// Guest memory.
    pub memory: Bytes,
    /// System disk size.
    pub system_disk: Bytes,
    /// Cache disk size (from the capacity calculation, design 18.1).
    pub cache_disk: Bytes,
    /// Optional host CPU pinning (one host CPU per vCPU).
    pub cpu_pinning: Vec<u32>,
    /// Use host hugepages if configured.
    pub hugepages: bool,
}

/// Design floor for proxy profiles: 4 vCPU.
pub const VM_MIN_VCPUS: u32 = 4;
/// Design floor for proxy profiles: 8 GiB.
pub const VM_MIN_MEMORY: Bytes = Bytes(8 * Bytes::GIB);

impl Default for VmResources {
    fn default() -> Self {
        VmResources {
            vcpus: VM_MIN_VCPUS,
            memory: VM_MIN_MEMORY,
            system_disk: Bytes::from_gib(40),
            cache_disk: Bytes::ZERO,
            cpu_pinning: Vec::new(),
            hugepages: false,
        }
    }
}

impl VmResources {
    /// The recommendation of design 10.2 from host inventory:
    /// vCPU = `max(4, min(cores - 2, 12))`, RAM = `clamp(total - 6 GiB, 8
    /// GiB, 32 GiB)`, system disk 40 GiB. The cache disk is computed
    /// separately (design 18.1).
    pub fn recommended(host_cores: u32, host_memory: Bytes) -> VmResources {
        let vcpus = host_cores.saturating_sub(2).clamp(VM_MIN_VCPUS, 12);
        let mem = host_memory
            .saturating_sub(Bytes::from_gib(6))
            .clamp(VM_MIN_MEMORY, Bytes::from_gib(32));
        VmResources {
            vcpus,
            memory: mem,
            ..VmResources::default()
        }
    }

    /// Virtio queue count per NIC: `min(vcpus, 8)` (design 10.1).
    pub fn nic_queues(&self) -> u32 {
        self.vcpus.clamp(1, 8)
    }
}

/// WAN/LAN NIC role assignment by stable identity (NET-002).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct InterfaceRoles {
    /// WAN NIC.
    pub wan: Option<NicIdentity>,
    /// LAN NIC (VLAN trunk).
    pub lan: Option<NicIdentity>,
}

/// IPv4 WAN mode (NET-003).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum WanMode {
    /// DHCPv4 client.
    Dhcp4 {
        /// Optional DHCP client identifier (reused by the fallback).
        client_id: Option<String>,
    },
    /// Static IPv4.
    Static4 {
        /// Interface address with prefix length, e.g. `203.0.113.10/24`.
        #[ts(type = "string")]
        addr: Ipv4Net,
        /// Upstream gateway.
        gw: Ipv4Addr,
    },
    /// PPPoE.
    Pppoe {
        /// PPPoE user name.
        user: String,
        /// Password in the secret store.
        secret: SecretRef,
        /// Optional service name.
        service: Option<String>,
    },
}

impl Default for WanMode {
    fn default() -> Self {
        WanMode::Dhcp4 { client_id: None }
    }
}

/// IPv6 WAN mode (NET-003/005).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum Wan6 {
    /// No IPv6 on WAN.
    None,
    /// DHCPv6 with prefix delegation.
    Dhcp6Pd {
        /// Requested delegated prefix length (48–64).
        prefix_len: u8,
        /// Also request a non-temporary address.
        request_na: bool,
    },
    /// Static IPv6.
    Static6 {
        /// WAN interface address with prefix length.
        #[ts(type = "string")]
        addr: Ipv6Net,
        /// Upstream gateway.
        gw: Ipv6Addr,
        /// Routed prefix for protected networks, if any.
        #[ts(type = "string | null")]
        prefix: Option<Ipv6Net>,
    },
}

impl Default for Wan6 {
    fn default() -> Self {
        Wan6::Dhcp6Pd {
            prefix_len: 56,
            request_na: true,
        }
    }
}

/// A custom DHCP client option for ISP requirements (design 12.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct DhcpOption {
    /// Option code (1–254).
    pub code: u8,
    /// Option value as entered (validated against the OPNsense model).
    pub value: String,
}

/// WAN configuration (NET-003).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct WanCfg {
    /// IPv4 mode.
    pub mode4: WanMode,
    /// IPv6 mode.
    pub v6: Wan6,
    /// WAN VLAN tag.
    pub vlan: Option<u16>,
    /// WAN MAC override (guest `spoofmac` and libvirt NIC MAC).
    pub mac: Option<MacAddr>,
    /// MTU override.
    pub mtu: Option<u16>,
    /// ISP-specific DHCP options.
    pub custom_dhcp_options: Vec<DhcpOption>,
}

/// LAN configuration (NET-004).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct LanCfg {
    // `#[serde(default)]` on the field: a missing key is `None`, not the
    // container default. TOML (the revision store) has no null and omits
    // `None`, and a JSON merge patch removes a key set to null, so with the
    // container default an operator's "off" came back as the default value.
    /// Untagged LAN network (`None` = trunk carries only VLANs).
    #[serde(default)]
    pub untagged: Option<NetCfg>,
    /// Preserve-existing mode: values were entered from the existing LAN.
    pub preserve_existing: bool,
    /// Optional static address for Ubuntu as a client of the untagged LAN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub host_ipv4: Option<Ipv4Addr>,
}

impl Default for LanCfg {
    fn default() -> Self {
        LanCfg {
            untagged: Some(NetCfg::default()),
            preserve_existing: false,
            host_ipv4: None,
        }
    }
}

/// DHCPv4 server settings for one network (NET-005).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct Dhcp4Cfg {
    /// Serve DHCPv4.
    pub enabled: bool,
    /// First pool address.
    pub pool_start: Ipv4Addr,
    /// Last pool address (inclusive).
    pub pool_end: Ipv4Addr,
    /// Lease duration in seconds.
    pub lease_secs: u32,
    /// Domain name handed out.
    pub domain: Option<String>,
}

/// A static DHCP mapping (NET-004).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct Reservation {
    /// Client MAC.
    pub mac: MacAddr,
    /// Reserved IPv4 address.
    pub ip: Ipv4Addr,
    /// Host name.
    pub hostname: Option<String>,
    /// DHCPv6 DUID for a static IPv6 mapping.
    pub duid: Option<String>,
    /// Static IPv6 mapped to the DUID.
    pub ipv6: Option<Ipv6Addr>,
}

/// A static route (NET-004).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct StaticRoute {
    /// Destination network.
    #[ts(type = "string")]
    pub dest: IpNet,
    /// Next hop (must be inside the network's subnet).
    pub via: IpAddr,
    /// Description.
    pub descr: String,
}

/// Router advertisement mode (NET-005).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum RaMode {
    /// SLAAC only (default).
    #[default]
    Slaac,
    /// Managed: addresses from DHCPv6 only.
    Stateful,
    /// Assisted: SLAAC plus DHCPv6.
    Assisted,
}

/// IPv6 prefix source for a protected network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum V6Addressing {
    /// Track the delegated WAN prefix with a subnet ID.
    Track {
        /// Subnet ID within the delegated prefix.
        pd_subnet_id: u16,
    },
    /// Static prefix.
    Static {
        /// Network prefix (normally /64).
        #[ts(type = "string")]
        prefix: Ipv6Net,
        /// The appliance's address in the prefix (gateway identity).
        gateway: Ipv6Addr,
    },
}

/// A DHCPv6 address range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct Dhcp6Range {
    /// First address.
    pub start: Ipv6Addr,
    /// Last address (inclusive).
    pub end: Ipv6Addr,
}

/// IPv6 settings for a protected network (NET-005).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct V6NetCfg {
    /// Prefix source.
    pub addressing: V6Addressing,
    /// RA mode.
    pub ra: RaMode,
    /// DHCPv6 range (required for `Stateful`, optional for `Assisted`).
    pub dhcp6_range: Option<Dhcp6Range>,
}

/// One protected network (untagged LAN or VLAN).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct NetCfg {
    /// Unique name (e.g. `LAN`, `IoT`).
    pub name: String,
    // `#[serde(default)]` on the field: a missing key is `None`, not the
    // container default. TOML (the revision store) has no null and omits
    // `None`, and a JSON merge patch removes a key set to null, so with the
    // container default an operator's "off" came back as the default value.
    /// IPv4 subnet.
    #[ts(type = "string | null")]
    #[serde(default)]
    pub v4: Option<Ipv4Net>,
    /// Appliance gateway address in the subnet.
    #[serde(default)]
    pub gw4: Option<Ipv4Addr>,
    /// DHCPv4 server.
    #[serde(default)]
    pub dhcp4: Option<Dhcp4Cfg>,
    /// IPv6 (`None` = IPv4 only).
    #[serde(default)]
    pub v6: Option<V6NetCfg>,
    /// DNS servers handed to clients (empty = the appliance).
    pub dns_servers: Vec<IpAddr>,
    /// Static DHCP mappings.
    pub reservations: Vec<Reservation>,
    /// Static routes.
    pub static_routes: Vec<StaticRoute>,
    /// Managed-network mode: admission is controlled (design 15.3).
    pub managed_network: bool,
}

impl Default for NetCfg {
    fn default() -> Self {
        NetCfg {
            name: "LAN".to_owned(),
            v4: Some(Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 0), 24).unwrap_or_default()),
            gw4: Some(Ipv4Addr::new(192, 168, 1, 1)),
            dhcp4: Some(Dhcp4Cfg {
                enabled: true,
                pool_start: Ipv4Addr::new(192, 168, 1, 100),
                pool_end: Ipv4Addr::new(192, 168, 1, 199),
                lease_secs: 86_400,
                domain: None,
            }),
            v6: Some(V6NetCfg {
                addressing: V6Addressing::Track { pd_subnet_id: 0 },
                ra: RaMode::Slaac,
                dhcp6_range: None,
            }),
            dns_servers: Vec::new(),
            reservations: Vec::new(),
            static_routes: Vec::new(),
            managed_network: false,
        }
    }
}

/// A VLAN network (NET-008).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct VlanCfg {
    /// 802.1Q ID, 1–4094.
    pub id: u16,
    /// Network settings.
    pub net: NetCfg,
}

/// Isolated management network (NET-009, design 12.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct MgmtCfg {
    /// IPv4 subnet (normally a /30).
    #[ts(type = "string")]
    pub v4: Ipv4Net,
    /// Host address on `vopmgmt0`.
    pub host4: Ipv4Addr,
    /// Guest address on `vtnet2`.
    pub guest4: Ipv4Addr,
    /// Optional ULA /64.
    #[ts(type = "string | null")]
    pub v6: Option<Ipv6Net>,
    /// OPNsense web GUI/API port on mgmt.
    pub opnsense_api_port: u16,
    /// `vop-guestd` port on mgmt.
    pub guestd_port: u16,
}

/// Management subnet candidates, in proposal order (design 12.1).
pub const MGMT_CANDIDATES: [&str; 3] = ["10.255.253.0/30", "172.31.253.0/30", "192.168.253.0/30"];

impl Default for MgmtCfg {
    fn default() -> Self {
        MgmtCfg {
            v4: Ipv4Net::new(Ipv4Addr::new(10, 255, 253, 0), 30).unwrap_or_default(),
            host4: Ipv4Addr::new(10, 255, 253, 1),
            guest4: Ipv4Addr::new(10, 255, 253, 2),
            v6: None,
            opnsense_api_port: 443,
            guestd_port: 8443,
        }
    }
}

impl MgmtCfg {
    /// Builds the mgmt configuration for a candidate /30: host `.1`, guest
    /// `.2`.
    pub fn from_subnet(v4: Ipv4Net) -> MgmtCfg {
        let base = u32::from(v4.network());
        MgmtCfg {
            v4: v4.trunc(),
            host4: Ipv4Addr::from(base.saturating_add(1)),
            guest4: Ipv4Addr::from(base.saturating_add(2)),
            ..MgmtCfg::default()
        }
    }

    /// The first candidate that overlaps none of `in_use` (design 12.1).
    pub fn propose(in_use: &[IpNet]) -> Option<MgmtCfg> {
        MGMT_CANDIDATES
            .iter()
            .filter_map(|c| c.parse::<Ipv4Net>().ok())
            .find(|cand| {
                let c = IpNet::V4(*cand);
                !in_use.iter().any(|u| crate::network::nets_overlap(&c, u))
            })
            .map(MgmtCfg::from_subnet)
    }
}

/// DNS resolver upstream mode (NET-006).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum DnsMode {
    /// Full recursion (default).
    #[default]
    Recursive,
    /// Forward to configured upstreams.
    Forward,
}

/// DNS resolver configuration (NET-006).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct DnsCfg {
    /// Upstream mode.
    pub mode: DnsMode,
    /// Forwarding upstreams.
    pub upstreams: Vec<IpAddr>,
    /// Use DNS over TLS to the upstreams.
    pub dot: bool,
    /// TLS server name for DoT verification.
    pub dot_server_name: Option<String>,
    /// Local domain for DHCP registrations.
    pub local_domain: String,
}

impl Default for DnsCfg {
    fn default() -> Self {
        DnsCfg {
            mode: DnsMode::Recursive,
            upstreams: Vec::new(),
            dot: false,
            dot_server_name: None,
            local_domain: "home.arpa".to_owned(),
        }
    }
}

/// An inbound port forward (NET-007).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct PortForward {
    /// Stable identifier (used in rule descriptions).
    pub id: String,
    /// Protocol (`Tcp`, `Udp` or `TcpUdp`).
    pub proto: Proto,
    /// WAN port(s).
    pub wan_port: PortRange,
    /// Internal target (must be inside a protected network).
    pub dst: IpAddr,
    /// Internal target port (start of the mapped range).
    pub dst_port: u16,
    /// Optional source restriction.
    #[ts(type = "string | null")]
    pub src_restrict: Option<IpNet>,
    /// Description.
    pub descr: String,
}

/// An approved inter-VLAN pass exception (NET-007, design 12.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct InterVlanException {
    /// Stable identifier (`vop:exc:<id>`).
    pub id: String,
    /// Source network name.
    pub src_net: String,
    /// Destination network name.
    pub dst_net: String,
    /// Protocol.
    pub proto: Proto,
    /// Destination ports (empty = all; must be empty for `Any`).
    pub ports: Vec<PortRange>,
    /// Description.
    pub descr: String,
}

/// Firewall configuration (NET-007).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct FirewallCfg {
    /// Inbound port forwards.
    pub port_forwards: Vec<PortForward>,
    /// Inter-VLAN exceptions.
    pub inter_vlan_exceptions: Vec<InterVlanException>,
}

/// Network IDS mode (SEC-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum IdsMode {
    /// Detection only (default).
    #[default]
    Ids,
    /// Inline prevention for the approved drop set.
    Ips,
}

/// IDS rule source (design 14.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum RuleSource {
    /// Emerging Threats Open.
    EtOpen,
    /// abuse.ch SSL Blacklist.
    AbuseChSslbl,
    /// abuse.ch URLhaus.
    AbuseChUrlhaus,
    /// abuse.ch ThreatFox.
    AbuseChThreatfox,
}

/// IDS configuration (SEC-001/002).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct IdsCfg {
    /// Mode.
    pub mode: IdsMode,
    /// Enabled rule sources.
    pub sources: Vec<RuleSource>,
}

impl Default for IdsCfg {
    fn default() -> Self {
        IdsCfg {
            mode: IdsMode::Ids,
            sources: vec![
                RuleSource::EtOpen,
                RuleSource::AbuseChSslbl,
                RuleSource::AbuseChUrlhaus,
                RuleSource::AbuseChThreatfox,
            ],
        }
    }
}

/// Proxy configuration (PRX-002, design 15.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct ProxyCfg {
    /// Explicit proxy enabled (enrolled clients only).
    pub explicit_enabled: bool,
    /// Explicit proxy port.
    pub explicit_port: u16,
    /// Transparent HTTP port.
    pub transparent_http_port: u16,
    /// Transparent HTTPS port.
    pub transparent_https_port: u16,
    /// Squid memory cache.
    pub memory_cache: Bytes,
    /// icapd tail-hold window (design 14.3 step 4).
    pub hold_window: Bytes,
    /// Block QUIC for enrolled clients (PRX-005).
    pub block_quic: bool,
    /// QUIC exception destinations (CIDRs).
    #[ts(type = "Array<string>")]
    pub quic_exceptions: Vec<IpNet>,
}

impl Default for ProxyCfg {
    fn default() -> Self {
        ProxyCfg {
            explicit_enabled: true,
            explicit_port: 3128,
            transparent_http_port: 3129,
            transparent_https_port: 3130,
            memory_cache: Bytes::from_mib(256),
            hold_window: Bytes::from_kib(256),
            block_quic: true,
            quic_exceptions: Vec::new(),
        }
    }
}

/// Minimum probe arming lifetime in seconds.
pub const PROBE_TTL_MIN_SECS: u32 = 60;
/// Maximum probe arming lifetime in seconds (15 min, design 15.5). The
/// guest contract (`vop-contracts::guest::ProbeArm`) enforces the same
/// bound, so every valid configuration produces a valid probe arm.
pub const PROBE_TTL_MAX_SECS: u32 = 900;

/// Client enrollment configuration (PRX-003/007, design 15.3–15.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct EnrollmentCfg {
    /// Probe host name.
    pub probe_host: String,
    /// Networks in managed-network mode (by name).
    pub managed_networks: Vec<String>,
    /// Probe arming lifetime in seconds (15 min).
    pub probe_ttl_secs: u32,
    /// Address conflict window in seconds (10 min).
    pub conflict_window_secs: u32,
    /// Stale address threshold in seconds (15 min).
    pub stale_after_secs: u32,
    /// TLS trust failures that mark a client `trust_failed` (3).
    pub trust_fail_threshold: u32,
    /// Trust failure window in seconds (5 min).
    pub trust_fail_window_secs: u32,
}

impl Default for EnrollmentCfg {
    fn default() -> Self {
        EnrollmentCfg {
            probe_host: DEFAULT_PROBE_HOST.to_owned(),
            managed_networks: Vec::new(),
            probe_ttl_secs: PROBE_TTL_MAX_SECS,
            conflict_window_secs: 600,
            stale_after_secs: 900,
            trust_fail_threshold: 3,
            trust_fail_window_secs: 300,
        }
    }
}

/// Category of a sensitive-destination exclusion (PRX-005, design 15.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum ExclusionCategory {
    /// Banking and finance.
    BankingFinance,
    /// Healthcare.
    Healthcare,
    /// Government identity.
    GovernmentId,
    /// Password managers.
    PasswordManagers,
    /// OS update channels with certificate pinning.
    OsUpdates,
    /// Pinned or mTLS applications.
    PinnedApps,
    /// Operator-defined.
    Custom,
}

/// What an exclusion matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum ExclusionTarget {
    /// Domain and subdomains (resolved to IPs, approximate for CDNs).
    Domain {
        /// Domain name.
        name: String,
    },
    /// Address range.
    Cidr {
        /// Network.
        #[ts(type = "string")]
        net: IpNet,
    },
}

/// One no-inspection entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct ExclusionEntry {
    /// Category.
    pub category: ExclusionCategory,
    /// Target.
    pub target: ExclusionTarget,
    /// Reason shown in reports.
    pub reason: String,
}

/// The operator-approved no-inspection policy (PRX-005).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct ExclusionPolicy {
    /// Version of the shipped default list this policy was derived from.
    pub version: String,
    /// Entries.
    pub entries: Vec<ExclusionEntry>,
    /// Approval time (broad interception requires an approved policy).
    pub approved_at: Option<UtcTimestamp>,
    /// Approver.
    pub approved_by: Option<String>,
}

impl ExclusionPolicy {
    /// True once the operator approved the policy.
    pub fn is_approved(&self) -> bool {
        self.approved_at.is_some()
    }
}

/// ClamAV limits (AV-002, design 17.1–17.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct AvLimits {
    /// `StreamMaxLength` (≤ 4 GiB).
    pub stream_max_length: Bytes,
    /// `MaxScanSize`.
    pub max_scan_size: Bytes,
    /// `MaxFileSize`.
    pub max_file_size: Bytes,
    /// `MaxRecursion`.
    pub max_recursion: u32,
    /// `MaxFiles`.
    pub max_files: u32,
    /// `MaxEmbeddedPE`.
    pub max_embedded_pe: Bytes,
    /// `MaxScanTime` in ms.
    pub max_scan_time_ms: u32,
}

/// clamd hard maximum for `StreamMaxLength`: 4 GiB.
pub const CLAMD_STREAM_MAX: Bytes = Bytes(4 * Bytes::GIB);

impl AvLimits {
    /// The effective scan limit (the smallest size limit).
    pub fn effective(&self) -> Bytes {
        self.stream_max_length
            .min(self.max_scan_size)
            .min(self.max_file_size)
    }

    /// Default proposal for a given budget (design 17.2):
    /// `max(64 MiB, budget)` capped by the clamd maximum.
    pub fn proposal(budget: Bytes) -> AvLimits {
        let size = budget.max(Bytes::from_mib(64)).min(CLAMD_STREAM_MAX);
        AvLimits {
            stream_max_length: size,
            max_scan_size: size,
            max_file_size: size,
            max_recursion: 16,
            max_files: 10_000,
            max_embedded_pe: Bytes::from_mib(40),
            max_scan_time_ms: 120_000,
        }
    }

    /// Resource budget of design 17.2: `(guest RAM − reserved) /
    /// (max(8, icap_children) × 2)`.
    pub fn budget(guest_ram: Bytes, reserved: Bytes, icap_children: u32) -> Bytes {
        let conc = u64::from(icap_children.max(8)) * 2;
        Bytes(guest_ram.saturating_sub(reserved).get() / conc)
    }
}

/// Antivirus configuration (AV-002).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct AvCfg {
    /// Operator-approved effective limits (`None` until approved).
    pub approved_limits: Option<AvLimits>,
    /// `AlertExceedsMax yes` (limit violations are detections).
    pub alert_exceeds_max: bool,
}

impl Default for AvCfg {
    fn default() -> Self {
        AvCfg {
            approved_limits: None,
            alert_exceeds_max: true,
        }
    }
}

/// Cache configuration (CACHE-002/005/008).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct CacheCfg {
    /// Caching enabled (disabling never stops proxy/inspection).
    pub enabled: bool,
    /// Require a healthy cache for Operational status while caching is enabled.
    pub mandatory: bool,
    /// Maximum complete object size, inclusive.
    pub max_object: Bytes,
    /// Operator increase of the host reserve.
    pub reserve_override: Option<Bytes>,
    /// Operator cache ceiling.
    pub ceiling: Option<Bytes>,
    /// Quarantine quota, percent of the cache disk.
    pub quarantine_quota_pct: u8,
}

impl Default for CacheCfg {
    fn default() -> Self {
        CacheCfg {
            enabled: true,
            mandatory: true,
            max_object: DEFAULT_CACHE_MAX_OBJECT,
            reserve_override: None,
            ceiling: None,
            quarantine_quota_pct: 10,
        }
    }
}

/// Telemetry retention (LOG-001).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct TelemetryCfg {
    /// Retention in days.
    pub retention_days: u32,
    /// Aggregate storage ceiling.
    pub ceiling: Bytes,
}

impl Default for TelemetryCfg {
    fn default() -> Self {
        TelemetryCfg {
            retention_days: DEFAULT_RETENTION_DAYS,
            ceiling: DEFAULT_TELEMETRY_CEILING,
        }
    }
}

/// Update policy (UPD-001/002).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct UpdateCfg {
    /// Include Ubuntu phased updates
    /// (`APT::Get::Always-Include-Phased-Updates`).
    pub phased: bool,
    /// Discovery interval in hours (24).
    pub check_interval_hours: u32,
}

impl Default for UpdateCfg {
    fn default() -> Self {
        UpdateCfg {
            phased: false,
            check_interval_hours: 24,
        }
    }
}

/// A disclosure the operator must acknowledge before selecting fail-open
/// (FAIL-004, Q89-A).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum FailOpenDisclosure {
    /// Inspection protections are absent while failed open.
    AbsentProtections,
    /// Explicit-proxy clients may lose access (Q89-A).
    ExplicitProxyUnavailable,
}

impl FailOpenDisclosure {
    /// Every disclosure required for fail-open.
    pub const ALL: [FailOpenDisclosure; 2] = [
        FailOpenDisclosure::AbsentProtections,
        FailOpenDisclosure::ExplicitProxyUnavailable,
    ];
}

/// Failure behavior (FAIL-001).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct FailureCfg {
    /// Selected policy (default fail-closed).
    pub policy: FailurePolicy,
    /// Acknowledged disclosures.
    pub disclosures_acknowledged: Vec<FailOpenDisclosure>,
    /// When acknowledged.
    pub acknowledged_at: Option<UtcTimestamp>,
    /// Who acknowledged.
    pub acknowledged_by: Option<String>,
}

impl FailureCfg {
    /// True if every disclosure required for fail-open was acknowledged.
    pub fn fail_open_disclosed(&self) -> bool {
        FailOpenDisclosure::ALL
            .iter()
            .all(|d| self.disclosures_acknowledged.contains(d))
    }
}

/// Inspection CA key algorithm (design 16.1, D15).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum CaAlgorithm {
    /// RSA 2048.
    Rsa2048,
    /// RSA 3072 (default, D15).
    #[default]
    Rsa3072,
    /// RSA 4096.
    Rsa4096,
    /// ECDSA P-256.
    EcdsaP256,
    /// ECDSA P-384.
    EcdsaP384,
}

/// Inspection CA configuration (CERT-001/005).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct CaCfg {
    /// Key algorithm.
    pub algorithm: CaAlgorithm,
    /// Validity in days (31–3650).
    pub validity_days: u32,
    /// Expiry warning in days.
    pub expiry_warning_days: u32,
    /// Overlap before retiring the previous generation after rotation.
    pub rotation_overlap_days: u32,
}

impl Default for CaCfg {
    fn default() -> Self {
        CaCfg {
            algorithm: CaAlgorithm::Rsa3072,
            validity_days: DEFAULT_CA_VALIDITY_DAYS,
            expiry_warning_days: DEFAULT_CA_EXPIRY_WARNING_DAYS,
            rotation_overlap_days: 30,
        }
    }
}

/// LAN enrollment download page (D19, design 16.2.1). Off by default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct EnrollPageCfg {
    /// Protected networks (by name) where the page is served.
    pub enabled_networks: Vec<String>,
    /// TCP port.
    pub port: u16,
    // `#[serde(default)]` on the field: a missing key is `None`, not the
    // container default. TOML (the revision store) has no null and omits
    // `None`, and a JSON merge patch removes a key set to null, so with the
    // container default an operator's "off" came back as the default value.
    /// Automatic switch-off after this many hours (`None` = never).
    #[serde(default)]
    pub auto_disable_after_hours: Option<u32>,
}

impl Default for EnrollPageCfg {
    fn default() -> Self {
        EnrollPageCfg {
            enabled_networks: Vec::new(),
            port: DEFAULT_ENROLL_PAGE_PORT,
            auto_disable_after_hours: Some(DEFAULT_ENROLL_PAGE_AUTO_DISABLE_HOURS),
        }
    }
}

impl EnrollPageCfg {
    /// True if the page is served anywhere.
    pub fn is_enabled(&self) -> bool {
        !self.enabled_networks.is_empty()
    }
}

/// Loopback GUI settings (design 4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct GuiCfg {
    /// HTTPS port on 127.0.0.1 and ::1.
    pub https_port: u16,
}

impl Default for GuiCfg {
    fn default() -> Self {
        GuiCfg {
            https_port: DEFAULT_GUI_PORT,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::network::NicKind;
    use crate::test_support::{json_round_trip, toml_round_trip};
    use proptest::prelude::*;

    /// A complete, valid configuration used by validation tests.
    pub fn valid_config() -> DesiredConfig {
        let mut c = DesiredConfig::default();
        c.storage.runtime_root = Some(PathBuf::from("/srv/vopnsense"));
        c.interfaces.wan = Some(NicIdentity {
            pci_path: "0000:01:00.0".into(),
            perm_mac: "00:11:22:33:44:01".parse().expect("mac"),
            name: "enp1s0".into(),
            kind: NicKind::Ethernet,
        });
        c.interfaces.lan = Some(NicIdentity {
            pci_path: "0000:02:00.0".into(),
            perm_mac: "00:11:22:33:44:02".parse().expect("mac"),
            name: "enp2s0".into(),
            kind: NicKind::Ethernet,
        });
        let mut iot = NetCfg {
            name: "IoT".into(),
            v4: Some("192.168.20.0/24".parse().expect("n")),
            gw4: Some("192.168.20.1".parse().expect("a")),
            ..NetCfg::default()
        };
        if let Some(d) = iot.dhcp4.as_mut() {
            d.pool_start = "192.168.20.100".parse().expect("a");
            d.pool_end = "192.168.20.199".parse().expect("a");
        }
        iot.v6 = Some(V6NetCfg {
            addressing: V6Addressing::Track { pd_subnet_id: 20 },
            ra: RaMode::Slaac,
            dhcp6_range: None,
        });
        c.vlans.push(VlanCfg { id: 20, net: iot });
        c
    }

    #[test]
    fn defaults_match_spec_values() {
        let c = DesiredConfig::default();
        assert_eq!(c.cache.max_object.get(), 34_359_738_368);
        assert!(c.cache.enabled);
        assert!(c.cache.mandatory);
        assert_eq!(c.cache.quarantine_quota_pct, 10);
        assert_eq!(c.cache.reserve_override, None);
        assert_eq!(c.telemetry.retention_days, 30);
        assert_eq!(c.telemetry.ceiling.get(), 21_474_836_480);
        assert_eq!(c.ca.algorithm, CaAlgorithm::Rsa3072);
        assert_eq!(c.ca.validity_days, 1825);
        assert_eq!(c.ca.expiry_warning_days, 30);
        assert_eq!(c.enroll_page.port, 8089);
        assert_eq!(c.enroll_page.auto_disable_after_hours, Some(24));
        assert!(!c.enroll_page.is_enabled());
        assert_eq!(c.failure.policy, FailurePolicy::FailClosed);
        assert!(!c.failure.fail_open_disclosed());
        assert_eq!(c.ids.mode, IdsMode::Ids);
        assert_eq!(c.ids.sources.len(), 4);
        assert_eq!(c.proxy.explicit_port, 3128);
        assert_eq!(c.proxy.transparent_http_port, 3129);
        assert_eq!(c.proxy.transparent_https_port, 3130);
        assert!(c.proxy.explicit_enabled && c.proxy.block_quic);
        assert_eq!(c.proxy.hold_window, Bytes(262_144));
        assert_eq!(c.enrollment.probe_host, "enroll-probe.vopnsense.internal");
        assert_eq!(c.enrollment.conflict_window_secs, 600);
        assert_eq!(c.enrollment.stale_after_secs, 900);
        assert_eq!(c.dns.mode, DnsMode::Recursive);
        assert!(!c.updates.phased);
        assert_eq!(c.updates.check_interval_hours, 24);
        assert!(c.startup.autostart);
        assert_eq!(c.gui.https_port, 47443);
        assert_eq!(c.mgmt.v4.to_string(), "10.255.253.0/30");
        assert_eq!(c.mgmt.guestd_port, 8443);
        assert_eq!(c.resources.system_disk, Bytes::from_gib(40));
        assert_eq!(c.av.approved_limits, None);
        assert!(c.av.alert_exceeds_max);
        assert_eq!(
            c.lan.untagged.as_ref().map(|n| n.name.as_str()),
            Some("LAN")
        );
        assert_eq!(c.wan.mode4, WanMode::Dhcp4 { client_id: None });
        assert_eq!(
            c.wan.v6,
            Wan6::Dhcp6Pd {
                prefix_len: 56,
                request_na: true
            }
        );
        assert_eq!(c.revision, RevisionId(0));
    }

    #[test]
    fn json_round_trip_default_and_full() {
        json_round_trip(&DesiredConfig::default());
        let mut c = valid_config();
        c.wan.mode4 = WanMode::Pppoe {
            user: "u".into(),
            secret: SecretRef::new("pppoe"),
            service: Some("isp".into()),
        };
        c.wan.v6 = Wan6::Static6 {
            addr: "2001:db8::2/64".parse().expect("n"),
            gw: "2001:db8::1".parse().expect("a"),
            prefix: Some("2001:db8:1::/48".parse().expect("n")),
        };
        c.wan.custom_dhcp_options.push(DhcpOption {
            code: 60,
            value: "vendor".into(),
        });
        c.firewall.port_forwards.push(PortForward {
            id: "pf1".into(),
            proto: Proto::Tcp,
            wan_port: PortRange::single(8080),
            dst: "192.168.1.10".parse().expect("a"),
            dst_port: 80,
            src_restrict: Some("198.51.100.0/24".parse().expect("n")),
            descr: "web".into(),
        });
        c.exclusions.entries.push(ExclusionEntry {
            category: ExclusionCategory::BankingFinance,
            target: ExclusionTarget::Domain {
                name: "bank.example".into(),
            },
            reason: "bank".into(),
        });
        c.exclusions.entries.push(ExclusionEntry {
            category: ExclusionCategory::Custom,
            target: ExclusionTarget::Cidr {
                net: "203.0.113.0/24".parse().expect("n"),
            },
            reason: "x".into(),
        });
        c.av.approved_limits = Some(AvLimits::proposal(Bytes::from_mib(100)));
        json_round_trip(&c);
        toml_round_trip(&c);
        toml_round_trip(&DesiredConfig::default());
        toml_round_trip(&valid_config());
        // Partial documents fill in defaults.
        let partial: DesiredConfig =
            serde_json::from_str(r#"{"cache":{"enabled":false}}"#).expect("de");
        assert!(!partial.cache.enabled);
        assert_eq!(partial.cache.max_object, DEFAULT_CACHE_MAX_OBJECT);
        assert_eq!(partial.telemetry, TelemetryCfg::default());
    }

    #[test]
    fn older_cache_settings_default_to_required_and_keep_an_explicit_opt_out() {
        let mut cache: CacheCfg = toml::from_str("enabled = true").expect("legacy revision");
        assert!(cache.enabled && cache.mandatory);
        let disabled: CacheCfg =
            serde_json::from_str(r#"{"enabled":false}"#).expect("legacy import");
        assert!(!disabled.enabled);
        assert!(disabled.mandatory);
        cache.mandatory = false;
        json_round_trip(&cache);
        toml_round_trip(&cache);
    }

    #[test]
    fn ubuntu_lan_address_is_opt_in_and_preserved_by_the_revision_store() {
        let mut lan = LanCfg::default();
        let existing = serde_json::to_value(&lan).expect("LAN");
        assert!(existing.get("host_ipv4").is_none());
        assert_eq!(
            serde_json::from_value::<LanCfg>(existing).expect("legacy LAN"),
            lan
        );
        lan.host_ipv4 = Some(Ipv4Addr::new(192, 168, 1, 2));
        json_round_trip(&lan);
        toml_round_trip(&lan);
    }

    /// An operator's "off" for an optional setting survives the revision
    /// store (TOML, which omits `None`) and a merge patch that sets it to
    /// null. Before, the container default brought the value back: an
    /// IPv4-only VLAN was stored as tracking IPv6.
    #[test]
    fn optional_settings_turned_off_stay_off() {
        let mut c = valid_config();
        let mut net = c.lan.untagged.clone().expect("lan");
        net.v6 = None;
        net.dhcp4 = None;
        net.v4 = None;
        net.gw4 = None;
        c.vlans.push(VlanCfg {
            id: 99,
            net: NetCfg {
                name: "V4ONLY".into(),
                v6: None,
                ..NetCfg::default()
            },
        });
        c.lan.untagged = Some(net);
        c.enroll_page.auto_disable_after_hours = None;
        let back: DesiredConfig = toml::from_str(&toml::to_string(&c).expect("ser")).expect("de");
        assert_eq!(back, c);
        c.lan.untagged = None;
        let back: DesiredConfig = toml::from_str(&toml::to_string(&c).expect("ser")).expect("de");
        assert_eq!(back.lan.untagged, None);
        // A section given without these keys means "off"; a missing section
        // is still the default.
        let partial: DesiredConfig =
            serde_json::from_str(r#"{"lan":{"untagged":{"name":"LAN"}}}"#).expect("de");
        let net = partial.lan.untagged.expect("untagged");
        assert_eq!(
            (net.v4, net.gw4, net.dhcp4, net.v6),
            (None, None, None, None)
        );
        assert_eq!(DesiredConfig::default().lan, LanCfg::default());
        let empty: DesiredConfig = serde_json::from_str("{}").expect("de");
        assert_eq!(empty.lan, LanCfg::default());
    }

    fn arb_wan_mode() -> impl Strategy<Value = WanMode> {
        prop_oneof![
            proptest::option::of("[a-z0-9]{1,12}")
                .prop_map(|client_id| WanMode::Dhcp4 { client_id }),
            (any::<u32>(), 1u8..=30, any::<u32>()).prop_map(|(a, l, g)| WanMode::Static4 {
                addr: Ipv4Net::new(Ipv4Addr::from(a), l).unwrap_or_default(),
                gw: Ipv4Addr::from(g),
            }),
            (
                "[a-z]{1,8}",
                "[a-z0-9-]{1,16}",
                proptest::option::of("[a-z]{1,8}")
            )
                .prop_map(|(user, r, service)| {
                    WanMode::Pppoe {
                        user,
                        secret: SecretRef::new(r),
                        service,
                    }
                }),
        ]
    }

    proptest! {
        /// Configurations stay TOML-representable whatever the optional
        /// fields, tagged-enum variants and (in-range) byte counts.
        #[test]
        fn prop_config_toml_round_trip(
            mode4 in arb_wan_mode(),
            max_object in 0u64..=i64::MAX as u64,
            reserve in proptest::option::of(0u64..=i64::MAX as u64),
            ceiling in proptest::option::of(0u64..=i64::MAX as u64),
            mtu in proptest::option::of(576u16..=9000),
            quota in 0u8..=100,
        ) {
            let mut c = valid_config();
            c.wan.mode4 = mode4;
            c.wan.mtu = mtu;
            c.cache.max_object = Bytes(max_object);
            c.cache.reserve_override = reserve.map(Bytes);
            c.cache.ceiling = ceiling.map(Bytes);
            c.cache.quarantine_quota_pct = quota;
            toml_round_trip(&c);
        }
    }

    #[test]
    fn helpers() {
        let c = valid_config();
        assert_eq!(c.protected_networks().len(), 2);
        assert_eq!(
            c.network("IoT").map(|n| n.v4),
            Some(Some("192.168.20.0/24".parse().expect("n")))
        );
        assert!(c.network("nope").is_none());
        let mut p = c.clone();
        p.wan.mode4 = WanMode::Pppoe {
            user: "u".into(),
            secret: SecretRef::new("real"),
            service: None,
        };
        match p.without_secret_refs().wan.mode4 {
            WanMode::Pppoe { secret, .. } => assert_eq!(secret.as_str(), "<redacted>"),
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(c.without_secret_refs(), c);
    }

    #[test]
    fn vm_resource_recommendation() {
        let r = VmResources::recommended(32, Bytes::from_gib(64));
        assert_eq!(r.vcpus, 12);
        assert_eq!(r.memory, Bytes::from_gib(32));
        let r = VmResources::recommended(4, Bytes::from_gib(8));
        assert_eq!(r.vcpus, 4);
        assert_eq!(r.memory, Bytes::from_gib(8));
        let r = VmResources::recommended(10, Bytes::from_gib(20));
        assert_eq!(r.vcpus, 8);
        assert_eq!(r.memory, Bytes::from_gib(14));
        assert_eq!(r.nic_queues(), 8);
        assert_eq!(
            VmResources {
                vcpus: 0,
                ..r.clone()
            }
            .nic_queues(),
            1
        );
        assert_eq!(VmResources { vcpus: 4, ..r }.nic_queues(), 4);
    }

    #[test]
    fn mgmt_proposal() {
        let none = MgmtCfg::propose(&[]).expect("proposal");
        assert_eq!(none, MgmtCfg::default());
        let used: Vec<IpNet> = vec!["10.0.0.0/8".parse().expect("n")];
        let p = MgmtCfg::propose(&used).expect("proposal");
        assert_eq!(p.v4.to_string(), "172.31.253.0/30");
        assert_eq!(p.host4, Ipv4Addr::new(172, 31, 253, 1));
        assert_eq!(p.guest4, Ipv4Addr::new(172, 31, 253, 2));
        let all: Vec<IpNet> = vec![
            "10.0.0.0/8".parse().expect("n"),
            "172.16.0.0/12".parse().expect("n"),
            "192.168.0.0/16".parse().expect("n"),
        ];
        assert_eq!(MgmtCfg::propose(&all), None);
    }

    #[test]
    fn av_limit_math() {
        let p = AvLimits::proposal(Bytes::from_mib(10));
        assert_eq!(p.effective(), Bytes::from_mib(64));
        let p = AvLimits::proposal(Bytes::from_gib(10));
        assert_eq!(p.effective(), CLAMD_STREAM_MAX);
        let mut q = p.clone();
        q.max_file_size = Bytes(5);
        assert_eq!(q.effective(), Bytes(5));
        assert_eq!(
            AvLimits::budget(Bytes::from_gib(16), Bytes::from_gib(8), 4),
            Bytes::from_mib(512)
        );
        assert_eq!(
            AvLimits::budget(Bytes::from_gib(16), Bytes::from_gib(8), 32),
            Bytes::from_mib(128)
        );
        assert_eq!(
            AvLimits::budget(Bytes::from_gib(1), Bytes::from_gib(8), 4),
            Bytes::ZERO
        );
    }

    #[test]
    fn disclosures_and_exclusions() {
        let mut f = FailureCfg::default();
        f.disclosures_acknowledged
            .push(FailOpenDisclosure::AbsentProtections);
        assert!(!f.fail_open_disclosed());
        f.disclosures_acknowledged
            .push(FailOpenDisclosure::ExplicitProxyUnavailable);
        assert!(f.fail_open_disclosed());
        let mut e = ExclusionPolicy::default();
        assert!(!e.is_approved());
        e.approved_at = Some(UtcTimestamp(1));
        assert!(e.is_approved());
    }
}
