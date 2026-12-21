//! Requirements: CFG-001, DAT-001, VM-004, NET-001, NET-002, NET-003, NET-004, NET-005, NET-006, NET-007, NET-008, NET-009, PRX-005, AV-002, CACHE-002, CACHE-005, LOG-001, UPD-001, FAIL-004, CERT-001, CERT-002, CERT-005, GUI-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4245376a-1c5c-4805-93fd-75efc7df0d01
//!
//! Validation of a [`DesiredConfig`] (design 6, CFG-001: "present
//! validation failures before applying changes").
//!
//! [`DesiredConfig::validate`] returns every issue found as a
//! [`ValidationIssue`] with a JSON-path-like `path` (used by the GUI to place
//! messages next to form fields), a severity, a message and the requirement
//! it enforces. The checks cover, among others: interfaces distinct and
//! present, no Wi-Fi, subnet overlaps across LAN/VLANs/mgmt/WAN static,
//! gateway placement, DHCP pools and reservations, VLAN IDs, a route to WAN,
//! WAN mode completeness (PPPoE credentials, static gateway), DHCPv6/RA
//! consistency, port-forward targets inside a protected network, cache
//! object size and reserve floor, telemetry retention, CA validity and the
//! qualification-profile VLAN count. Each check is a pure function.

use crate::cache::compute_reserve;
use crate::config::{
    CLAMD_STREAM_MAX, DesiredConfig, DnsMode, NetCfg, PROBE_TTL_MAX_SECS, PROBE_TTL_MIN_SECS,
    RaMode, V6Addressing, VM_MIN_MEMORY, VM_MIN_VCPUS, Wan6, WanMode,
};
use crate::network::{
    NicIdentity, NicKind, Proto, nets_overlap, v4_in_range, v4_usable_host, v6_in_range,
    v6_usable_host,
};
use crate::policy::FailurePolicy;
use crate::secret::SecretRef;
use crate::units::Bytes;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Component, Path, PathBuf};
use ts_rs::TS;

/// Issue severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum IssueSeverity {
    /// Advisory; does not block apply.
    Warning,
    /// Blocks apply.
    Error,
}

/// One validation finding.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct ValidationIssue {
    /// Field path, e.g. `vlans[1].net.dhcp4.pool_start`.
    pub path: String,
    /// Severity.
    pub severity: IssueSeverity,
    /// Message for the operator.
    pub message: String,
    /// Requirement ID(s) enforced.
    pub req: String,
}

/// Host facts that refine validation when known.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct ValidationContext {
    /// Total size of the runtime-root filesystem (reserve floor).
    pub host_fs_total: Option<Bytes>,
    /// Physical NICs currently present (interface presence, NET-002).
    pub available_nics: Option<Vec<NicIdentity>>,
    /// Host CPU cores (VM-004).
    pub host_cores: Option<u32>,
    /// Host memory (VM-004).
    pub host_memory: Option<Bytes>,
    /// Paths the runtime root must not be under (project tree, `$HOME/git`).
    #[ts(type = "Array<string>")]
    pub forbidden_roots: Vec<PathBuf>,
    /// Secret references present in the encrypted store, including values
    /// supplied with the draft (`None` = unknown, not checked).
    #[serde(default)]
    pub stored_secrets: Option<Vec<SecretRef>>,
}

/// True if any issue is an error.
pub fn has_errors(issues: &[ValidationIssue]) -> bool {
    issues.iter().any(|i| i.severity == IssueSeverity::Error)
}

impl DesiredConfig {
    /// Validates without host facts.
    pub fn validate(&self) -> Vec<ValidationIssue> {
        self.validate_with(&ValidationContext::default())
    }

    /// Validates with host facts.
    pub fn validate_with(&self, ctx: &ValidationContext) -> Vec<ValidationIssue> {
        let mut v = Issues::default();
        check_storage(self, ctx, &mut v);
        check_interfaces(self, ctx, &mut v);
        check_resources(self, ctx, &mut v);
        check_wan(self, &mut v);
        check_secret_refs(self, ctx, &mut v);
        check_networks(self, &mut v);
        check_host_client(self, &mut v);
        check_vlans(self, &mut v);
        check_overlaps(self, &mut v);
        check_mgmt(self, &mut v);
        check_dns(self, &mut v);
        check_firewall(self, &mut v);
        check_ids(self, &mut v);
        check_proxy(self, &mut v);
        check_enrollment(self, &mut v);
        check_exclusions(self, &mut v);
        check_av(self, &mut v);
        check_cache(self, ctx, &mut v);
        check_telemetry(self, &mut v);
        check_updates(self, &mut v);
        check_failure(self, &mut v);
        check_ca(self, &mut v);
        check_enroll_page(self, &mut v);
        check_ui_prefs(self, &mut v);
        v.0
    }
}

#[derive(Default)]
struct Issues(Vec<ValidationIssue>);

impl Issues {
    fn push(
        &mut self,
        sev: IssueSeverity,
        path: impl Into<String>,
        req: &str,
        msg: impl Into<String>,
    ) {
        self.0.push(ValidationIssue {
            path: path.into(),
            severity: sev,
            message: msg.into(),
            req: req.to_owned(),
        });
    }
    fn err(&mut self, path: impl Into<String>, req: &str, msg: impl Into<String>) {
        self.push(IssueSeverity::Error, path, req, msg);
    }
    fn warn(&mut self, path: impl Into<String>, req: &str, msg: impl Into<String>) {
        self.push(IssueSeverity::Warning, path, req, msg);
    }
}

/// True for a syntactically valid DNS host name (labels of 1–63
/// `[A-Za-z0-9-]`, not starting/ending with `-`, total ≤ 253).
pub fn is_valid_hostname(name: &str) -> bool {
    let n = name.strip_suffix('.').unwrap_or(name);
    !n.is_empty()
        && n.len() <= 253
        && n.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// True for a valid network name (1–32 of `[A-Za-z0-9_-]`).
pub fn is_valid_network_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn net_path(cfg: &DesiredConfig, idx: usize) -> String {
    if cfg.lan.untagged.is_some() {
        if idx == 0 {
            "lan.untagged".to_owned()
        } else {
            format!("vlans[{}].net", idx - 1)
        }
    } else {
        format!("vlans[{idx}].net")
    }
}

fn check_storage(cfg: &DesiredConfig, ctx: &ValidationContext, v: &mut Issues) {
    const P: &str = "storage.runtime_root";
    let Some(root) = &cfg.storage.runtime_root else {
        v.err(P, "DAT-001", "a runtime storage root must be selected");
        return;
    };
    if !root.is_absolute() {
        v.err(P, "DAT-001", "the runtime root must be an absolute path");
        return;
    }
    let dotted = root
        .to_str()
        .is_some_and(|t| t.split('/').any(|seg| seg == "." || seg == ".."));
    if dotted
        || root
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        v.err(
            P,
            "DAT-001",
            "the runtime root must not contain `.` or `..` components",
        );
    }
    if root == Path::new("/") {
        v.err(
            P,
            "DAT-001",
            "the runtime root cannot be the filesystem root",
        );
    }
    for f in &ctx.forbidden_roots {
        if root.starts_with(f) {
            v.err(
                P,
                "DAT-001",
                format!("the runtime root must not be under {}", f.display()),
            );
        }
    }
}

fn check_interfaces(cfg: &DesiredConfig, ctx: &ValidationContext, v: &mut Issues) {
    let roles = [
        ("interfaces.wan", &cfg.interfaces.wan),
        ("interfaces.lan", &cfg.interfaces.lan),
    ];
    for (path, nic) in roles {
        let Some(nic) = nic else {
            v.err(
                path,
                "NET-002",
                "an interface must be assigned to this role",
            );
            continue;
        };
        match nic.kind {
            NicKind::Wireless => v.err(path, "NET-001", "Wi-Fi interfaces cannot be used"),
            NicKind::Virtual | NicKind::Other => v.err(
                path,
                "NET-001",
                "only physical wired interfaces can be used",
            ),
            NicKind::Ethernet => {}
        }
        if cfg.lan.host_ipv4.is_some() && matches!(nic.name.as_str(), "vop-host" | "vop-host-lan") {
            v.err(
                path,
                "NET-002",
                "this name is reserved for the Ubuntu LAN client",
            );
        }
        if !nic.pci_path_well_formed() {
            v.err(
                path,
                "NET-002",
                "the PCI path is not a valid stable identity",
            );
        }
        if !nic.perm_mac.is_valid_unicast() {
            v.err(
                path,
                "NET-002",
                "the permanent MAC address is not a valid unicast address",
            );
        }
        if let Some(avail) = &ctx.available_nics
            && !avail
                .iter()
                .any(|a| a.pci_path == nic.pci_path && a.perm_mac == nic.perm_mac)
        {
            v.err(
                path,
                "NET-002",
                format!("interface {} is not present on this host", nic.stable_id()),
            );
        }
    }
    if let (Some(w), Some(l)) = (&cfg.interfaces.wan, &cfg.interfaces.lan)
        && w.same_device(l)
    {
        v.err(
            "interfaces.lan",
            "NET-002",
            "WAN and LAN must be different physical interfaces",
        );
    }
}

fn check_resources(cfg: &DesiredConfig, ctx: &ValidationContext, v: &mut Issues) {
    let r = &cfg.resources;
    if r.vcpus == 0 {
        v.err("resources.vcpus", "VM-004", "at least one vCPU is required");
    } else if r.vcpus < VM_MIN_VCPUS {
        v.warn(
            "resources.vcpus",
            "VM-004",
            "below the 4 vCPU design floor for proxy profiles",
        );
    }
    if r.memory < Bytes::from_gib(2) {
        v.err(
            "resources.memory",
            "VM-004",
            "the guest needs at least 2 GiB of memory",
        );
    } else if r.memory < VM_MIN_MEMORY {
        v.warn(
            "resources.memory",
            "VM-004",
            "below the 8 GiB design floor for proxy profiles",
        );
    }
    if r.system_disk < Bytes::from_gib(8) {
        v.err(
            "resources.system_disk",
            "VM-004",
            "the system disk must be at least 8 GiB",
        );
    }
    if !r.cpu_pinning.is_empty() {
        let unique: BTreeSet<u32> = r.cpu_pinning.iter().copied().collect();
        if r.cpu_pinning.len() != r.vcpus as usize || unique.len() != r.cpu_pinning.len() {
            v.err(
                "resources.cpu_pinning",
                "VM-004",
                "pinning needs one distinct host CPU per vCPU",
            );
        }
        if let Some(cores) = ctx.host_cores
            && unique.iter().any(|c| *c >= cores)
        {
            v.err(
                "resources.cpu_pinning",
                "VM-004",
                "pinning refers to a host CPU that does not exist",
            );
        }
    }
    if let Some(cores) = ctx.host_cores
        && r.vcpus > cores.saturating_sub(2)
    {
        v.err(
            "resources.vcpus",
            "VM-004",
            "at least 2 host cores must stay reserved for the host",
        );
    }
    if let Some(mem) = ctx.host_memory
        && r.memory > mem.saturating_sub(Bytes::from_gib(4))
    {
        v.err(
            "resources.memory",
            "VM-004",
            "at least 4 GiB of host memory must stay reserved",
        );
    }
}

fn check_secret_refs(cfg: &DesiredConfig, ctx: &ValidationContext, v: &mut Issues) {
    for (path, r) in cfg.secret_refs() {
        if r.is_empty() {
            continue; // completeness is reported by the owning section
        }
        if !r.is_well_formed() {
            v.err(
                path,
                "DAT-003",
                "secret references are 1–64 of a-z, 0-9, `.`, `_` or `-`",
            );
        } else if ctx
            .stored_secrets
            .as_ref()
            .is_some_and(|known| !known.contains(r))
        {
            v.err(
                path,
                "DAT-003",
                format!(
                    "secret {:?} has not been stored; supply its value with the draft",
                    r.as_str()
                ),
            );
        }
    }
}

fn check_wan(cfg: &DesiredConfig, v: &mut Issues) {
    let w = &cfg.wan;
    match &w.mode4 {
        WanMode::Dhcp4 { client_id } => {
            if client_id.as_deref().is_some_and(|c| c.trim().is_empty()) {
                v.err(
                    "wan.mode4.client_id",
                    "NET-003",
                    "the DHCP client identifier is empty",
                );
            }
        }
        WanMode::Static4 { addr, gw } => {
            let net = addr.trunc();
            if !v4_usable_host(&net, addr.addr()) {
                v.err(
                    "wan.mode4.addr",
                    "NET-003",
                    "the WAN address is not a usable host address",
                );
            }
            if !v4_usable_host(&net, *gw) || *gw == addr.addr() {
                v.err(
                    "wan.mode4.gw",
                    "NET-003",
                    "the WAN gateway must be another usable address inside the WAN subnet",
                );
            }
        }
        WanMode::Pppoe {
            user,
            secret,
            service,
        } => {
            if user.trim().is_empty() {
                v.err("wan.mode4.user", "NET-003", "PPPoE requires a user name");
            }
            if secret.is_empty() {
                v.err(
                    "wan.mode4.secret",
                    "NET-003",
                    "PPPoE requires a stored password",
                );
            }
            if service.as_deref().is_some_and(|s| s.trim().is_empty()) {
                v.err(
                    "wan.mode4.service",
                    "NET-003",
                    "the PPPoE service name is empty",
                );
            }
        }
    }
    match &w.v6 {
        Wan6::None => {}
        Wan6::Dhcp6Pd { prefix_len, .. } => {
            if !(48..=64).contains(prefix_len) {
                v.err(
                    "wan.v6.prefix_len",
                    "NET-005",
                    "the delegated prefix length must be 48–64",
                );
            }
        }
        Wan6::Static6 { addr, gw, prefix } => {
            if !v6_usable_host(&addr.trunc(), addr.addr()) {
                v.err(
                    "wan.v6.addr",
                    "NET-005",
                    "the WAN IPv6 address is not a usable host address",
                );
            }
            let link_local = (gw.segments()[0] & 0xffc0) == 0xfe80;
            if !(link_local || (addr.trunc().contains(gw) && *gw != addr.addr())) {
                v.err(
                    "wan.v6.gw",
                    "NET-005",
                    "the IPv6 gateway must be link-local or inside the WAN prefix",
                );
            }
            if let Some(p) = prefix
                && p.prefix_len() > 64
            {
                v.err(
                    "wan.v6.prefix",
                    "NET-005",
                    "the routed prefix must be /64 or shorter",
                );
            }
        }
    }
    if let Some(id) = w.vlan
        && !(1..=4094).contains(&id)
    {
        v.err("wan.vlan", "NET-003", "the WAN VLAN ID must be 1–4094");
    }
    if let Some(mac) = w.mac
        && !mac.is_valid_unicast()
    {
        v.err(
            "wan.mac",
            "NET-003",
            "the WAN MAC must be a unicast address",
        );
    }
    if let Some(mtu) = w.mtu {
        let min = if w.v6 == Wan6::None { 576 } else { 1280 };
        if mtu < min || mtu > 9216 {
            v.err("wan.mtu", "NET-003", format!("the MTU must be {min}–9216"));
        } else if matches!(w.mode4, WanMode::Pppoe { .. }) && mtu > 1492 {
            v.warn(
                "wan.mtu",
                "NET-003",
                "PPPoE normally limits the MTU to 1492",
            );
        }
    }
    for (i, o) in w.custom_dhcp_options.iter().enumerate() {
        let p = format!("wan.custom_dhcp_options[{i}]");
        if o.code == 0 || o.code == 255 {
            v.err(&p, "NET-003", "DHCP option codes must be 1–254");
        }
        if o.value.trim().is_empty() {
            v.err(&p, "NET-003", "the DHCP option value is empty");
        }
        if !matches!(w.mode4, WanMode::Dhcp4 { .. }) {
            v.warn(
                &p,
                "NET-003",
                "custom DHCP options only apply to the DHCPv4 WAN mode",
            );
        }
    }
    // At least one route to WAN: a protected network that is routed out.
    if !cfg
        .protected_networks()
        .iter()
        .any(|n| n.v4.is_some() || n.v6.is_some())
    {
        v.err(
            "lan",
            "NET-003",
            "at least one protected network must route to the WAN",
        );
    }
}

fn delegated_len(cfg: &DesiredConfig) -> Option<u8> {
    match &cfg.wan.v6 {
        Wan6::Dhcp6Pd { prefix_len, .. } => Some(*prefix_len),
        Wan6::Static6 {
            prefix: Some(p), ..
        } => Some(p.prefix_len()),
        _ => None,
    }
}

fn check_networks(cfg: &DesiredConfig, v: &mut Issues) {
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    let mut pd_ids: BTreeMap<u16, String> = BTreeMap::new();
    for (idx, n) in cfg.protected_networks().into_iter().enumerate() {
        let p = net_path(cfg, idx);
        if !is_valid_network_name(&n.name) {
            v.err(
                format!("{p}.name"),
                "NET-004",
                "names are 1–32 letters, digits, `_` or `-`",
            );
        }
        if let Some(prev) = names.insert(n.name.to_ascii_lowercase(), p.clone()) {
            v.err(
                format!("{p}.name"),
                "NET-004",
                format!("name already used by {prev}"),
            );
        }
        check_net_v4(cfg, n, &p, v);
        check_net_v6(cfg, n, &p, v);
        if let Some(V6Addressing::Track { pd_subnet_id }) = n.v6.as_ref().map(|x| &x.addressing) {
            // Two tracking networks with the same subnet ID would get the
            // same /64 out of the delegation: an overlap (section 6).
            if let Some(prev) = pd_ids.insert(*pd_subnet_id, p.clone()) {
                v.err(
                    format!("{p}.v6.addressing.pd_subnet_id"),
                    "NET-005",
                    format!("PD subnet ID {pd_subnet_id} is already used by {prev}"),
                );
            }
        }
        if n.v4.is_none() && n.v6.is_none() {
            v.err(
                &p,
                "NET-004",
                "a protected network needs IPv4 or IPv6 addressing",
            );
        }
    }
    if cfg.qualification_profile && cfg.vlans.len() < 2 {
        v.err(
            "vlans",
            "NET-008",
            "the qualification profile requires at least two VLANs",
        );
    }
}

/// Address checks shared by draft validation and the privileged helper.
pub fn validate_host_lan_ipv4(
    subnet: Ipv4Net,
    address: Ipv4Addr,
    gateway: Ipv4Addr,
) -> Result<(), &'static str> {
    if !(1..=30).contains(&subnet.prefix_len()) {
        return Err("the Ubuntu LAN client requires a prefix length from 1 to 30");
    }
    let usable = |ip: Ipv4Addr| {
        v4_usable_host(&subnet, ip)
            && matches!(ip.octets()[0], 1..=223)
            && !ip.is_loopback()
            && !ip.is_link_local()
    };
    if !usable(address) || !usable(gateway) {
        return Err("Ubuntu and its gateway need usable unicast addresses on the untagged LAN");
    }
    if address == gateway {
        return Err("Ubuntu and the LAN gateway must have different addresses");
    }
    Ok(())
}

fn check_host_client(cfg: &DesiredConfig, v: &mut Issues) {
    let Some(address) = cfg.lan.host_ipv4 else {
        return;
    };
    let path = "lan.host_ipv4";
    let Some(lan) = cfg.lan.untagged.as_ref() else {
        v.err(
            path,
            "NET-004",
            "the Ubuntu LAN client requires an untagged LAN",
        );
        return;
    };
    let (Some(subnet), Some(gateway)) = (lan.v4, lan.gw4) else {
        v.err(
            path,
            "NET-004",
            "the untagged LAN needs an IPv4 subnet and gateway for Ubuntu",
        );
        return;
    };
    // check_overlaps also excludes static WAN, management and VLAN subnets.
    if let Err(reason) = validate_host_lan_ipv4(subnet, address, gateway) {
        v.err(path, "NET-004", reason);
    }
    if let Some(pool) = &lan.dhcp4
        && v4_in_range(address, pool.pool_start, pool.pool_end)
    {
        v.err(
            path,
            "NET-004",
            "choose an Ubuntu address outside the DHCP pool",
        );
    }
    if lan.reservations.iter().any(|r| r.ip == address) {
        v.err(
            path,
            "NET-004",
            "a DHCP reservation already uses this address",
        );
    }
    if cfg
        .firewall
        .port_forwards
        .iter()
        .any(|pf| pf.dst.to_canonical() == IpAddr::V4(address))
    {
        v.err(
            path,
            "NET-007",
            "a WAN port forward cannot target the Ubuntu LAN client",
        );
    }
}

fn check_net_v4(_cfg: &DesiredConfig, n: &NetCfg, p: &str, v: &mut Issues) {
    let Some(net) = n.v4.map(|x| x.trunc()) else {
        if n.dhcp4.is_some_and_enabled() {
            v.err(
                format!("{p}.dhcp4"),
                "NET-005",
                "DHCPv4 requires an IPv4 subnet",
            );
        }
        if !n.reservations.is_empty() {
            v.err(
                format!("{p}.reservations"),
                "NET-004",
                "reservations require an IPv4 subnet",
            );
        }
        return;
    };
    if net.prefix_len() > 30 {
        v.err(
            format!("{p}.v4"),
            "NET-004",
            "a protected subnet must be /30 or larger",
        );
    }
    if n.v4.is_some_and(|x| x.addr() != x.network()) {
        v.warn(
            format!("{p}.v4"),
            "NET-004",
            "host bits are set; the subnet is normalized",
        );
    }
    let gw = n.gw4;
    match gw {
        None => v.err(
            format!("{p}.gw4"),
            "NET-004",
            "the gateway address is required",
        ),
        Some(g) if !v4_usable_host(&net, g) => v.err(
            format!("{p}.gw4"),
            "NET-004",
            "the gateway must be inside the subnet and not its network or broadcast address",
        ),
        _ => {}
    }
    if let Some(d) = &n.dhcp4 {
        let dp = format!("{p}.dhcp4");
        if !v4_usable_host(&net, d.pool_start) {
            v.err(
                format!("{dp}.pool_start"),
                "NET-004",
                "the pool start is outside the subnet",
            );
        }
        if !v4_usable_host(&net, d.pool_end) {
            v.err(
                format!("{dp}.pool_end"),
                "NET-004",
                "the pool end is outside the subnet",
            );
        }
        if u32::from(d.pool_start) > u32::from(d.pool_end) {
            v.err(
                format!("{dp}.pool_end"),
                "NET-004",
                "the pool end is before its start",
            );
        }
        if let Some(g) = gw
            && v4_in_range(g, d.pool_start, d.pool_end)
        {
            v.err(
                format!("{dp}.pool_start"),
                "NET-004",
                "the pool must not include the gateway",
            );
        }
        if d.lease_secs < 60 {
            v.err(
                format!("{dp}.lease_secs"),
                "NET-005",
                "leases must last at least 60 s",
            );
        }
        if d.domain.as_deref().is_some_and(|x| !is_valid_hostname(x)) {
            v.err(format!("{dp}.domain"), "NET-005", "invalid domain name");
        }
    }
    // Dnsmasq excludes reservations from dynamic allocation, so a client
    // can keep its current address. Other backends check their own ranges.
    let mut macs = BTreeSet::new();
    let mut ips = BTreeSet::new();
    for (i, r) in n.reservations.iter().enumerate() {
        let rp = format!("{p}.reservations[{i}]");
        if !r.mac.is_valid_unicast() {
            v.err(
                format!("{rp}.mac"),
                "NET-004",
                "the MAC must be a unicast address",
            );
        }
        if !macs.insert(r.mac) {
            v.err(format!("{rp}.mac"), "NET-004", "duplicate reservation MAC");
        }
        if !ips.insert(r.ip) {
            v.err(
                format!("{rp}.ip"),
                "NET-004",
                "duplicate reservation address",
            );
        }
        if !v4_usable_host(&net, r.ip) || Some(r.ip) == gw {
            v.err(
                format!("{rp}.ip"),
                "NET-004",
                "the reserved address must be a usable host in the subnet and not the gateway",
            );
        }
        if r.hostname.as_deref().is_some_and(|h| !is_valid_hostname(h)) {
            v.err(format!("{rp}.hostname"), "NET-004", "invalid host name");
        }
        if r.ipv6.is_some() && r.duid.as_deref().is_none_or(|d| d.trim().is_empty()) {
            v.err(
                format!("{rp}.duid"),
                "NET-005",
                "a static IPv6 mapping requires a DUID",
            );
        }
        if let (Some(a6), Some(V6Addressing::Static { prefix, .. })) =
            (r.ipv6, n.v6.as_ref().map(|x| &x.addressing))
            && !v6_usable_host(prefix, a6)
        {
            v.err(
                format!("{rp}.ipv6"),
                "NET-005",
                "the IPv6 mapping is outside the network prefix",
            );
        }
    }
    for (i, r) in n.static_routes.iter().enumerate() {
        let rp = format!("{p}.static_routes[{i}]");
        let via_ok = match r.via {
            IpAddr::V4(a) => v4_usable_host(&net, a) && Some(a) != gw,
            IpAddr::V6(a) => match n.v6.as_ref().map(|x| &x.addressing) {
                Some(V6Addressing::Static { prefix, gateway }) => {
                    v6_usable_host(prefix, a) && a != *gateway
                }
                // Tracked prefixes are dynamic: accept link-local next hops only.
                _ => (a.segments()[0] & 0xffc0) == 0xfe80,
            },
        };
        if !via_ok {
            v.err(
                format!("{rp}.via"),
                "NET-004",
                "the next hop must be another host inside this network",
            );
        }
        if nets_overlap(&r.dest, &IpNet::V4(net)) {
            v.err(
                format!("{rp}.dest"),
                "NET-004",
                "the route destination overlaps the network itself",
            );
        }
    }
}

trait DhcpEnabled {
    fn is_some_and_enabled(&self) -> bool;
}

impl DhcpEnabled for Option<crate::config::Dhcp4Cfg> {
    fn is_some_and_enabled(&self) -> bool {
        self.as_ref().is_some_and(|d| d.enabled)
    }
}

fn check_net_v6(cfg: &DesiredConfig, n: &NetCfg, p: &str, v: &mut Issues) {
    let Some(v6) = &n.v6 else { return };
    let vp = format!("{p}.v6");
    let mut slaac_prefix_ok = true;
    match &v6.addressing {
        V6Addressing::Track { pd_subnet_id } => match delegated_len(cfg) {
            None => v.err(
                format!("{vp}.addressing"),
                "NET-005",
                "tracking requires DHCPv6-PD or a routed static prefix on the WAN",
            ),
            Some(len) if len <= 64 => {
                let bits = 64 - u32::from(len);
                let max = if bits >= 16 {
                    u32::from(u16::MAX)
                } else {
                    (1u32 << bits) - 1
                };
                if u32::from(*pd_subnet_id) > max {
                    v.err(
                        format!("{vp}.addressing.pd_subnet_id"),
                        "NET-005",
                        format!("the subnet ID must be ≤ {max} for a /{len} delegation"),
                    );
                }
            }
            Some(_) => {}
        },
        V6Addressing::Static { prefix, gateway } => {
            if prefix.prefix_len() != 64 {
                slaac_prefix_ok = false;
            }
            if !v6_usable_host(&prefix.trunc(), *gateway) {
                v.err(
                    format!("{vp}.addressing.gateway"),
                    "NET-005",
                    "the IPv6 gateway must be a usable address inside the prefix",
                );
            }
        }
    }
    // DHCPv6 / RA consistency.
    if !slaac_prefix_ok && matches!(v6.ra, RaMode::Slaac | RaMode::Assisted) {
        v.err(format!("{vp}.ra"), "NET-005", "SLAAC requires a /64 prefix");
    }
    match (&v6.ra, &v6.dhcp6_range) {
        (RaMode::Stateful, None) => v.err(
            format!("{vp}.dhcp6_range"),
            "NET-005",
            "stateful (managed) RA requires a DHCPv6 range",
        ),
        (RaMode::Slaac, Some(_)) => v.warn(
            format!("{vp}.dhcp6_range"),
            "NET-005",
            "the DHCPv6 range is unused in SLAAC mode",
        ),
        _ => {}
    }
    if let Some(r) = &v6.dhcp6_range {
        if u128::from(r.start) > u128::from(r.end) {
            v.err(
                format!("{vp}.dhcp6_range"),
                "NET-005",
                "the range end is before its start",
            );
        }
        let inside = match &v6.addressing {
            V6Addressing::Static { prefix, gateway } => {
                v6_usable_host(prefix, r.start)
                    && v6_usable_host(prefix, r.end)
                    && !v6_in_range(*gateway, r.start, r.end)
            }
            // Tracked: the range is the interface-ID part; start/end must
            // share the same upper 64 bits.
            V6Addressing::Track { .. } => (u128::from(r.start) >> 64) == (u128::from(r.end) >> 64),
        };
        if !inside {
            v.err(
                format!("{vp}.dhcp6_range"),
                "NET-005",
                "the DHCPv6 range must be inside the prefix and exclude the gateway",
            );
        }
    }
}

fn check_vlans(cfg: &DesiredConfig, v: &mut Issues) {
    let mut seen = BTreeSet::new();
    for (i, vl) in cfg.vlans.iter().enumerate() {
        let p = format!("vlans[{i}].id");
        if !(1..=4094).contains(&vl.id) {
            v.err(&p, "NET-008", "VLAN IDs must be 1–4094");
        }
        if !seen.insert(vl.id) {
            v.err(&p, "NET-008", format!("VLAN ID {} is used twice", vl.id));
        }
        if vl.id == 1 && cfg.lan.untagged.is_some() {
            v.err(
                &p,
                "NET-008",
                "VLAN 1 is the untagged LAN (PVID 1) and cannot be tagged too",
            );
        }
    }
}

fn collect_nets(cfg: &DesiredConfig) -> Vec<(String, IpNet)> {
    let mut out = Vec::new();
    for (idx, n) in cfg.protected_networks().into_iter().enumerate() {
        let p = net_path(cfg, idx);
        if let Some(n4) = n.v4 {
            out.push((format!("{p}.v4"), IpNet::V4(n4.trunc())));
        }
        if let Some(V6Addressing::Static { prefix, .. }) = n.v6.as_ref().map(|x| &x.addressing) {
            out.push((
                format!("{p}.v6.addressing.prefix"),
                IpNet::V6(prefix.trunc()),
            ));
        }
    }
    out.push(("mgmt.v4".to_owned(), IpNet::V4(cfg.mgmt.v4.trunc())));
    if let Some(m6) = cfg.mgmt.v6 {
        out.push(("mgmt.v6".to_owned(), IpNet::V6(m6.trunc())));
    }
    if let WanMode::Static4 { addr, .. } = &cfg.wan.mode4 {
        out.push(("wan.mode4.addr".to_owned(), IpNet::V4(addr.trunc())));
    }
    if let Wan6::Static6 { addr, .. } = &cfg.wan.v6 {
        out.push(("wan.v6.addr".to_owned(), IpNet::V6(addr.trunc())));
    }
    out
}

fn check_overlaps(cfg: &DesiredConfig, v: &mut Issues) {
    let nets = collect_nets(cfg);
    for (i, (pa, a)) in nets.iter().enumerate() {
        for (pb, b) in nets.iter().skip(i + 1) {
            if nets_overlap(a, b) {
                let req = if pa.starts_with("mgmt") || pb.starts_with("mgmt") {
                    "NET-009"
                } else {
                    "NET-004"
                };
                v.err(pb, req, format!("{b} overlaps {a} ({pa})"));
            }
        }
    }
}

fn check_mgmt(cfg: &DesiredConfig, v: &mut Issues) {
    let m = &cfg.mgmt;
    let net = m.v4.trunc();
    if net.prefix_len() > 30 {
        v.err(
            "mgmt.v4",
            "NET-009",
            "the management subnet must be /30 or larger",
        );
    }
    if !v4_usable_host(&net, m.host4) {
        v.err(
            "mgmt.host4",
            "NET-009",
            "the host address must be a usable address in the subnet",
        );
    }
    if !v4_usable_host(&net, m.guest4) {
        v.err(
            "mgmt.guest4",
            "NET-009",
            "the guest address must be a usable address in the subnet",
        );
    }
    if m.host4 == m.guest4 {
        v.err(
            "mgmt.guest4",
            "NET-009",
            "host and guest addresses must differ",
        );
    }
    if let Some(v6) = m.v6 {
        let ula: Ipv6Net = Ipv6Net::new(std::net::Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7)
            .unwrap_or_default();
        if !ula.contains(&v6.network()) || v6.prefix_len() != 64 {
            v.err(
                "mgmt.v6",
                "NET-009",
                "the management IPv6 prefix must be a ULA /64",
            );
        }
    }
    if m.opnsense_api_port == 0 || m.guestd_port == 0 || m.opnsense_api_port == m.guestd_port {
        v.err(
            "mgmt.guestd_port",
            "NET-009",
            "management ports must be non-zero and distinct",
        );
    }
}

fn check_dns(cfg: &DesiredConfig, v: &mut Issues) {
    let d = &cfg.dns;
    if d.mode == DnsMode::Forward && d.upstreams.is_empty() {
        v.err(
            "dns.upstreams",
            "NET-006",
            "forwarding mode requires at least one upstream server",
        );
    }
    if d.dot && d.mode != DnsMode::Forward {
        v.warn(
            "dns.dot",
            "NET-006",
            "DNS over TLS only applies in forwarding mode",
        );
    }
    if d.dot
        && d.dot_server_name
            .as_deref()
            .is_none_or(|s| !is_valid_hostname(s))
    {
        v.err(
            "dns.dot_server_name",
            "NET-006",
            "DNS over TLS requires a valid server name",
        );
    }
    if !is_valid_hostname(&d.local_domain) {
        v.err("dns.local_domain", "NET-006", "invalid local domain");
    }
    let mut seen = BTreeSet::new();
    for (i, u) in d.upstreams.iter().enumerate() {
        if !seen.insert(*u) {
            v.warn(
                format!("dns.upstreams[{i}]"),
                "NET-006",
                "duplicate upstream server",
            );
        }
        if u.is_unspecified() || u.is_multicast() {
            v.err(
                format!("dns.upstreams[{i}]"),
                "NET-006",
                "invalid upstream address",
            );
        }
    }
}

/// True if `addr` is a usable host of some protected network (v4 subnet
/// or static v6 prefix) and is not that network's gateway address.
fn inside_protected_host(cfg: &DesiredConfig, addr: IpAddr) -> bool {
    cfg.protected_networks().iter().any(|n| match addr {
        IpAddr::V4(a) => {
            n.v4.is_some_and(|net| v4_usable_host(&net.trunc(), a) && n.gw4 != Some(a))
        }
        IpAddr::V6(a) => match n.v6.as_ref().map(|x| &x.addressing) {
            Some(V6Addressing::Static { prefix, gateway }) => {
                v6_usable_host(&prefix.trunc(), a) && *gateway != a
            }
            _ => false,
        },
    })
}

fn check_firewall(cfg: &DesiredConfig, v: &mut Issues) {
    let f = &cfg.firewall;
    let mut ids = BTreeSet::new();
    for (i, pf) in f.port_forwards.iter().enumerate() {
        let p = format!("firewall.port_forwards[{i}]");
        if pf.id.trim().is_empty() || !ids.insert(pf.id.clone()) {
            v.err(
                format!("{p}.id"),
                "NET-007",
                "port forward IDs must be non-empty and unique",
            );
        }
        if pf.proto == Proto::Any {
            v.err(
                format!("{p}.proto"),
                "NET-007",
                "a port forward needs TCP and/or UDP",
            );
        }
        if !pf.wan_port.is_valid() {
            v.err(format!("{p}.wan_port"), "NET-007", "invalid WAN port range");
        }
        let last = u32::from(pf.dst_port) + pf.wan_port.len().saturating_sub(1);
        if pf.dst_port == 0 || last > 65_535 {
            v.err(
                format!("{p}.dst_port"),
                "NET-007",
                "the target port range is invalid",
            );
        }
        if !inside_protected_host(cfg, pf.dst) {
            v.err(
                format!("{p}.dst"),
                "NET-007",
                "the target must be a host inside a protected network (not a gateway)",
            );
        }
        if let Some(src) = &pf.src_restrict
            && matches!(
                (src, pf.dst),
                (IpNet::V4(_), IpAddr::V6(_)) | (IpNet::V6(_), IpAddr::V4(_))
            )
        {
            v.err(
                format!("{p}.src_restrict"),
                "NET-007",
                "source restriction and target families differ",
            );
        }
        for (j, other) in f.port_forwards.iter().enumerate().take(i) {
            if other.proto.overlaps(pf.proto)
                && other.wan_port.overlaps(&pf.wan_port)
                && other.dst.is_ipv4() == pf.dst.is_ipv4()
            {
                v.err(
                    format!("{p}.wan_port"),
                    "NET-007",
                    format!("WAN port overlaps firewall.port_forwards[{j}]"),
                );
            }
        }
    }
    let mut eids = BTreeSet::new();
    for (i, e) in f.inter_vlan_exceptions.iter().enumerate() {
        let p = format!("firewall.inter_vlan_exceptions[{i}]");
        if e.id.trim().is_empty() || !eids.insert(e.id.clone()) {
            v.err(
                format!("{p}.id"),
                "NET-007",
                "exception IDs must be non-empty and unique",
            );
        }
        if cfg.network(&e.src_net).is_none() {
            v.err(
                format!("{p}.src_net"),
                "NET-007",
                format!("unknown network {:?}", e.src_net),
            );
        }
        if cfg.network(&e.dst_net).is_none() {
            v.err(
                format!("{p}.dst_net"),
                "NET-007",
                format!("unknown network {:?}", e.dst_net),
            );
        }
        if e.src_net == e.dst_net {
            v.err(
                format!("{p}.dst_net"),
                "NET-007",
                "source and destination must differ",
            );
        }
        if e.proto == Proto::Any && !e.ports.is_empty() {
            v.err(format!("{p}.ports"), "NET-007", "ports require TCP or UDP");
        }
        if e.ports.iter().any(|r| !r.is_valid()) {
            v.err(format!("{p}.ports"), "NET-007", "invalid port range");
        }
    }
}

fn check_ids(cfg: &DesiredConfig, v: &mut Issues) {
    // The IDS has no off state. The abuse.ch lists alone can be missing or
    // empty, and the guest refuses to run Suricata without rules, so such a
    // configuration fails while it is applied. Only new configurations are
    // validated: one applied earlier still loads.
    if !cfg.ids.sources.contains(&crate::config::RuleSource::EtOpen) {
        v.err(
            "ids.sources",
            "SEC-001",
            "ET Open must be enabled: the network IDS does not run without its base rule set",
        );
    }
    let unique: BTreeSet<String> = cfg.ids.sources.iter().map(|s| format!("{s:?}")).collect();
    if unique.len() != cfg.ids.sources.len() {
        v.warn("ids.sources", "SEC-001", "duplicate rule source");
    }
}

fn check_proxy(cfg: &DesiredConfig, v: &mut Issues) {
    let p = &cfg.proxy;
    let ports = [
        p.explicit_port,
        p.transparent_http_port,
        p.transparent_https_port,
    ];
    if ports.contains(&0) {
        v.err("proxy", "PRX-002", "proxy ports must be non-zero");
    }
    let unique: BTreeSet<u16> = ports.iter().copied().collect();
    if unique.len() != ports.len() {
        v.err("proxy", "PRX-002", "proxy ports must be distinct");
    }
    if ports.contains(&crate::config::SQUID_MANAGER_PORT) {
        v.err(
            "proxy",
            "PRX-002",
            format!(
                "port {} is reserved for the Squid cache manager",
                crate::config::SQUID_MANAGER_PORT
            ),
        );
    }
    if p.memory_cache < Bytes::from_mib(8) {
        v.err(
            "proxy.memory_cache",
            "PRX-002",
            "the memory cache must be at least 8 MiB",
        );
    }
    if p.hold_window < Bytes::from_kib(16) {
        v.err(
            "proxy.hold_window",
            "SEC-003",
            "the tail-hold window must be at least 16 KiB",
        );
    }
}

fn check_enrollment(cfg: &DesiredConfig, v: &mut Issues) {
    let e = &cfg.enrollment;
    if !is_valid_hostname(&e.probe_host) {
        v.err(
            "enrollment.probe_host",
            "CERT-004",
            "invalid probe host name",
        );
    }
    for (i, m) in e.managed_networks.iter().enumerate() {
        match cfg.network(m) {
            None => v.err(
                format!("enrollment.managed_networks[{i}]"),
                "PRX-003",
                format!("unknown network {m:?}"),
            ),
            Some(n) if !n.managed_network => v.err(
                format!("enrollment.managed_networks[{i}]"),
                "PRX-003",
                format!("network {m:?} is not flagged as a managed network"),
            ),
            _ => {}
        }
    }
    if !(PROBE_TTL_MIN_SECS..=PROBE_TTL_MAX_SECS).contains(&e.probe_ttl_secs) {
        v.err(
            "enrollment.probe_ttl_secs",
            "CERT-004",
            format!("the probe lifetime must be {PROBE_TTL_MIN_SECS}–{PROBE_TTL_MAX_SECS} s"),
        );
    }
    if e.conflict_window_secs == 0 || e.stale_after_secs == 0 || e.trust_fail_window_secs == 0 {
        v.err("enrollment", "PRX-003", "binding windows must be non-zero");
    }
    if e.trust_fail_threshold == 0 {
        v.err(
            "enrollment.trust_fail_threshold",
            "PRX-007",
            "the threshold must be at least 1",
        );
    }
}

fn check_exclusions(cfg: &DesiredConfig, v: &mut Issues) {
    let mut seen = BTreeSet::new();
    for (i, e) in cfg.exclusions.entries.iter().enumerate() {
        let p = format!("exclusions.entries[{i}].target");
        if let crate::config::ExclusionTarget::Domain { name } = &e.target
            && !is_valid_hostname(name.trim_start_matches("*."))
        {
            v.err(&p, "PRX-005", "invalid domain name");
        }
        if !seen.insert(format!("{:?}", e.target)) {
            v.warn(&p, "PRX-005", "duplicate exclusion");
        }
    }
}

fn check_av(cfg: &DesiredConfig, v: &mut Issues) {
    if !cfg.av.alert_exceeds_max {
        v.err(
            "av.alert_exceeds_max",
            "AV-002",
            "must stay on: otherwise content beyond the scan limits would pass as clean",
        );
    }
    let Some(l) = &cfg.av.approved_limits else {
        return;
    };
    if l.stream_max_length > CLAMD_STREAM_MAX {
        v.err(
            "av.approved_limits.stream_max_length",
            "AV-002",
            "clamd supports at most 4 GiB",
        );
    }
    if l.effective() == Bytes::ZERO {
        v.err(
            "av.approved_limits",
            "AV-002",
            "scan limits must be non-zero",
        );
    } else if l.effective() < Bytes::from_mib(32) {
        v.warn(
            "av.approved_limits",
            "AV-002",
            "the effective limit is below the 32 MiB performance fixture; proxy profiles are blocked",
        );
    }
    if l.max_recursion == 0 || l.max_files == 0 || l.max_scan_time_ms == 0 {
        v.err(
            "av.approved_limits",
            "AV-002",
            "recursion, file count and scan time limits must be non-zero",
        );
    }
}

fn check_cache(cfg: &DesiredConfig, ctx: &ValidationContext, v: &mut Issues) {
    let c = &cfg.cache;
    if c.max_object < Bytes(1) {
        v.err(
            "cache.max_object",
            "CACHE-002",
            "the maximum object size must be at least 1 byte",
        );
    }
    if let Some(r) = c.reserve_override {
        let floor = match ctx.host_fs_total {
            Some(total) => compute_reserve(total, None).0,
            None => crate::config::MIN_HOST_RESERVE,
        };
        if r < floor {
            v.err(
                "cache.reserve_override",
                "CACHE-005",
                format!(
                    "the reserve must be at least the computed floor of {}",
                    floor.exact()
                ),
            );
        }
    }
    if let Some(ceil) = c.ceiling {
        if ceil == Bytes::ZERO {
            v.err(
                "cache.ceiling",
                "CACHE-005",
                "the cache ceiling must be non-zero",
            );
        } else if ceil < Bytes(c.max_object.get().saturating_mul(2)) {
            v.warn(
                "cache.ceiling",
                "CACHE-005",
                "the ceiling is below twice the maximum object size",
            );
        }
    }
    if !(1..=50).contains(&c.quarantine_quota_pct) {
        v.err(
            "cache.quarantine_quota_pct",
            "AV-005",
            "the quarantine quota must be 1–50 %",
        );
    }
}

fn check_telemetry(cfg: &DesiredConfig, v: &mut Issues) {
    if cfg.telemetry.retention_days < 1 {
        v.err(
            "telemetry.retention_days",
            "LOG-001",
            "retention must be at least 1 day",
        );
    }
    if cfg.telemetry.ceiling < Bytes::from_gib(1) {
        v.err(
            "telemetry.ceiling",
            "LOG-001",
            "the telemetry ceiling must be at least 1 GiB",
        );
    }
}

fn check_updates(cfg: &DesiredConfig, v: &mut Issues) {
    if !(1..=24).contains(&cfg.updates.check_interval_hours) {
        v.err(
            "updates.check_interval_hours",
            "UPD-001",
            "updates must be checked every 1–24 h",
        );
    }
}

fn check_failure(cfg: &DesiredConfig, v: &mut Issues) {
    if cfg.failure.policy == FailurePolicy::FailOpen && !cfg.failure.fail_open_disclosed() {
        v.err(
            "failure.disclosures_acknowledged",
            "FAIL-004",
            "fail-open requires acknowledging the absent protections and the explicit-proxy limitation",
        );
    }
}

fn check_ca(cfg: &DesiredConfig, v: &mut Issues) {
    let c = &cfg.ca;
    if c.validity_days <= 30 || c.validity_days > 3650 {
        v.err(
            "ca.validity_days",
            "CERT-001",
            "CA validity must be 31–3650 days",
        );
    }
    if c.expiry_warning_days == 0 || c.expiry_warning_days >= c.validity_days {
        v.err(
            "ca.expiry_warning_days",
            "CERT-005",
            "the expiry warning must be shorter than the validity",
        );
    }
    if c.rotation_overlap_days > c.validity_days {
        v.err(
            "ca.rotation_overlap_days",
            "CERT-005",
            "the rotation overlap exceeds the validity",
        );
    }
}

fn check_enroll_page(cfg: &DesiredConfig, v: &mut Issues) {
    let e = &cfg.enroll_page;
    let mut seen = BTreeSet::new();
    for (i, n) in e.enabled_networks.iter().enumerate() {
        let p = format!("enroll_page.enabled_networks[{i}]");
        if cfg.network(n).is_none() {
            v.err(&p, "CERT-002", format!("unknown protected network {n:?}"));
        }
        if !seen.insert(n) {
            v.warn(&p, "CERT-002", "network listed twice");
        }
    }
    let reserved = [
        53,
        67,
        80,
        443,
        cfg.proxy.explicit_port,
        cfg.proxy.transparent_http_port,
        cfg.proxy.transparent_https_port,
        crate::config::SQUID_MANAGER_PORT,
        cfg.mgmt.guestd_port,
        cfg.mgmt.opnsense_api_port,
    ];
    if e.port == 0 || reserved.contains(&e.port) {
        v.err(
            "enroll_page.port",
            "CERT-002",
            "the page port must be free (not DNS, DHCP, proxy or admin)",
        );
    }
    if let Some(h) = e.auto_disable_after_hours
        && !(1..=720).contains(&h)
    {
        v.err(
            "enroll_page.auto_disable_after_hours",
            "CERT-002",
            "auto-disable must be 1–720 h",
        );
    }
}

fn check_ui_prefs(cfg: &DesiredConfig, v: &mut Issues) {
    if cfg.gui.https_port < 1024 {
        v.err(
            "gui.https_port",
            "APP-003",
            "the loopback GUI port must be 1024 or above",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::valid_config;
    use crate::config::*;
    use crate::network::{MacAddr, PortRange};
    use crate::test_support::json_round_trip;
    use proptest::prelude::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn errors_at(c: &DesiredConfig, path: &str) -> Vec<ValidationIssue> {
        c.validate()
            .into_iter()
            .filter(|i| i.path == path && i.severity == IssueSeverity::Error)
            .collect()
    }

    fn has_error(c: &DesiredConfig, path: &str, req: &str) -> bool {
        errors_at(c, path).iter().any(|i| i.req == req)
    }

    fn has_warning(c: &DesiredConfig, path: &str) -> bool {
        c.validate()
            .iter()
            .any(|i| i.path == path && i.severity == IssueSeverity::Warning)
    }

    #[test]
    fn valid_config_has_no_errors() {
        let issues = valid_config().validate();
        assert!(!has_errors(&issues), "{issues:#?}");
        json_round_trip(&issues);
    }

    #[test]
    fn default_config_requires_setup() {
        let issues = DesiredConfig::default().validate();
        assert!(has_errors(&issues));
        assert!(
            issues
                .iter()
                .any(|i| i.path == "storage.runtime_root" && i.req == "DAT-001")
        );
        assert!(
            issues
                .iter()
                .any(|i| i.path == "interfaces.wan" && i.req == "NET-002")
        );
        assert!(
            issues
                .iter()
                .any(|i| i.path == "interfaces.lan" && i.req == "NET-002")
        );
    }

    #[test]
    fn dat_001_runtime_root_rules() {
        let mut c = valid_config();
        c.storage.runtime_root = Some("relative/x".into());
        assert!(has_error(&c, "storage.runtime_root", "DAT-001"));
        c.storage.runtime_root = Some("/srv/../etc".into());
        assert!(has_error(&c, "storage.runtime_root", "DAT-001"));
        c.storage.runtime_root = Some("/srv/./x".into());
        assert!(has_error(&c, "storage.runtime_root", "DAT-001"));
        c.storage.runtime_root = Some("/".into());
        assert!(has_error(&c, "storage.runtime_root", "DAT-001"));
        c.storage.runtime_root = Some("/home/op/git/vOPNsense/.data".into());
        let ctx = ValidationContext {
            forbidden_roots: vec!["/home/op/git".into()],
            ..Default::default()
        };
        assert!(
            c.validate_with(&ctx)
                .iter()
                .any(|i| i.path == "storage.runtime_root")
        );
    }

    #[test]
    fn net_002_interfaces_distinct_and_present() {
        let mut c = valid_config();
        c.interfaces.lan = c.interfaces.wan.clone();
        assert!(has_error(&c, "interfaces.lan", "NET-002"));
        let mut c = valid_config();
        let ctx = ValidationContext {
            available_nics: Some(vec![c.interfaces.wan.clone().expect("wan")]),
            ..Default::default()
        };
        let issues = c.validate_with(&ctx);
        assert!(
            issues
                .iter()
                .any(|i| i.path == "interfaces.lan" && i.message.contains("not present"))
        );
        assert!(!issues.iter().any(|i| i.path == "interfaces.wan"));
        if let Some(w) = c.interfaces.wan.as_mut() {
            w.pci_path = "bogus".into();
            w.perm_mac = MacAddr::default();
        }
        assert_eq!(errors_at(&c, "interfaces.wan").len(), 2);
    }

    #[test]
    fn net_001_no_wifi_or_virtual() {
        let mut c = valid_config();
        if let Some(w) = c.interfaces.wan.as_mut() {
            w.kind = crate::network::NicKind::Wireless;
        }
        assert!(has_error(&c, "interfaces.wan", "NET-001"));
        if let Some(w) = c.interfaces.wan.as_mut() {
            w.kind = crate::network::NicKind::Virtual;
        }
        assert!(has_error(&c, "interfaces.wan", "NET-001"));
    }

    #[test]
    fn vm_004_resources() {
        let mut c = valid_config();
        c.resources.vcpus = 0;
        c.resources.memory = Bytes::from_gib(1);
        c.resources.system_disk = Bytes::from_gib(1);
        assert!(has_error(&c, "resources.vcpus", "VM-004"));
        assert!(has_error(&c, "resources.memory", "VM-004"));
        assert!(has_error(&c, "resources.system_disk", "VM-004"));
        let mut c = valid_config();
        c.resources.vcpus = 2;
        c.resources.memory = Bytes::from_gib(4);
        assert!(has_warning(&c, "resources.vcpus"));
        assert!(has_warning(&c, "resources.memory"));
        c.resources.cpu_pinning = vec![1, 1];
        assert!(has_error(&c, "resources.cpu_pinning", "VM-004"));
        let mut c = valid_config();
        c.resources.cpu_pinning = vec![0, 1, 2, 9];
        let ctx = ValidationContext {
            host_cores: Some(5),
            host_memory: Some(Bytes::from_gib(10)),
            ..Default::default()
        };
        let issues = c.validate_with(&ctx);
        assert!(issues.iter().any(|i| i.path == "resources.vcpus"));
        assert!(issues.iter().any(|i| i.path == "resources.memory"));
        assert!(issues.iter().any(|i| i.path == "resources.cpu_pinning"));
    }

    #[test]
    fn net_003_wan_modes() {
        let mut c = valid_config();
        c.wan.mode4 = WanMode::Pppoe {
            user: " ".into(),
            secret: SecretRef::new(""),
            service: Some("".into()),
        };
        assert!(has_error(&c, "wan.mode4.user", "NET-003"));
        assert!(has_error(&c, "wan.mode4.secret", "NET-003"));
        assert!(has_error(&c, "wan.mode4.service", "NET-003"));
        c.wan.mode4 = WanMode::Static4 {
            addr: "203.0.113.10/24".parse().expect("n"),
            gw: "203.0.113.10".parse().expect("a"),
        };
        assert!(has_error(&c, "wan.mode4.gw", "NET-003"));
        c.wan.mode4 = WanMode::Static4 {
            addr: "203.0.113.10/24".parse().expect("n"),
            gw: "198.51.100.1".parse().expect("a"),
        };
        assert!(has_error(&c, "wan.mode4.gw", "NET-003"));
        c.wan.mode4 = WanMode::Static4 {
            addr: "203.0.113.0/24".parse().expect("n"),
            gw: "203.0.113.1".parse().expect("a"),
        };
        assert!(has_error(&c, "wan.mode4.addr", "NET-003"));
        c.wan.mode4 = WanMode::Static4 {
            addr: "203.0.113.10/24".parse().expect("n"),
            gw: "203.0.113.1".parse().expect("a"),
        };
        assert!(errors_at(&c, "wan.mode4.gw").is_empty());
        c.wan.mode4 = WanMode::Dhcp4 {
            client_id: Some(String::new()),
        };
        assert!(has_error(&c, "wan.mode4.client_id", "NET-003"));
        let mut c = valid_config();
        c.wan.vlan = Some(0);
        c.wan.mac = Some(MacAddr::new([1, 0, 0, 0, 0, 1]));
        c.wan.mtu = Some(1000);
        c.wan.custom_dhcp_options.push(DhcpOption {
            code: 0,
            value: " ".into(),
        });
        assert!(has_error(&c, "wan.vlan", "NET-003"));
        assert!(has_error(&c, "wan.mac", "NET-003"));
        assert!(has_error(&c, "wan.mtu", "NET-003"));
        assert_eq!(errors_at(&c, "wan.custom_dhcp_options[0]").len(), 2);
        c.wan.v6 = Wan6::None;
        c.wan.mtu = Some(1000);
        assert!(errors_at(&c, "wan.mtu").is_empty());
        c.wan.mode4 = WanMode::Pppoe {
            user: "u".into(),
            secret: SecretRef::new("s"),
            service: None,
        };
        c.wan.mtu = Some(1500);
        assert!(has_warning(&c, "wan.mtu"));
        assert!(has_warning(&c, "wan.custom_dhcp_options[0]"));
    }

    #[test]
    fn dat_003_secret_refs_must_exist_and_be_well_formed() {
        let mut c = valid_config();
        c.wan.mode4 = WanMode::Pppoe {
            user: "u".into(),
            secret: SecretRef::new("pppoe-wan"),
            service: None,
        };
        assert_eq!(
            c.secret_refs(),
            vec![("wan.mode4.secret", &SecretRef::new("pppoe-wan"))]
        );
        assert!(
            errors_at(&c, "wan.mode4.secret").is_empty(),
            "unknown store is not checked"
        );
        let mut ctx = ValidationContext {
            stored_secrets: Some(vec![]),
            ..ValidationContext::default()
        };
        let has = |c: &DesiredConfig, ctx: &ValidationContext| {
            c.validate_with(ctx)
                .iter()
                .any(|i| i.path == "wan.mode4.secret" && i.req == "DAT-003")
        };
        assert!(has(&c, &ctx), "missing secret is an error");
        ctx.stored_secrets = Some(vec![SecretRef::new("pppoe-wan")]);
        assert!(!has(&c, &ctx));
        c.wan.mode4 = WanMode::Pppoe {
            user: "u".into(),
            secret: SecretRef::new("Bad Ref"),
            service: None,
        };
        assert!(has(&c, &ctx));
        assert!(DesiredConfig::default().secret_refs().is_empty());
    }

    #[test]
    fn net_005_wan6() {
        let mut c = valid_config();
        c.wan.v6 = Wan6::Dhcp6Pd {
            prefix_len: 40,
            request_na: false,
        };
        assert!(has_error(&c, "wan.v6.prefix_len", "NET-005"));
        c.wan.v6 = Wan6::Static6 {
            addr: "2001:db8::/64".parse().expect("n"),
            gw: "2001:db9::1".parse().expect("a"),
            prefix: Some("2001:db8:1::/80".parse().expect("n")),
        };
        assert!(has_error(&c, "wan.v6.addr", "NET-005"));
        assert!(has_error(&c, "wan.v6.gw", "NET-005"));
        assert!(has_error(&c, "wan.v6.prefix", "NET-005"));
        c.wan.v6 = Wan6::Static6 {
            addr: "2001:db8::2/64".parse().expect("n"),
            gw: "fe80::1".parse().expect("a"),
            prefix: Some("2001:db8:1::/48".parse().expect("n")),
        };
        assert!(!has_errors(&c.validate()), "{:#?}", c.validate());
    }

    #[test]
    fn net_003_route_to_wan_required() {
        let mut c = valid_config();
        c.lan.untagged = None;
        c.vlans.clear();
        assert!(has_error(&c, "lan", "NET-003"));
    }

    #[test]
    fn net_004_gateway_and_subnet() {
        let mut c = valid_config();
        if let Some(n) = c.lan.untagged.as_mut() {
            n.gw4 = Some("192.168.1.0".parse().expect("a"));
        }
        assert!(has_error(&c, "lan.untagged.gw4", "NET-004"));
        if let Some(n) = c.lan.untagged.as_mut() {
            n.gw4 = Some("192.168.1.255".parse().expect("a"));
        }
        assert!(has_error(&c, "lan.untagged.gw4", "NET-004"));
        if let Some(n) = c.lan.untagged.as_mut() {
            n.gw4 = None;
            n.v4 = Some("192.168.1.0/31".parse().expect("n"));
        }
        assert!(has_error(&c, "lan.untagged.gw4", "NET-004"));
        assert!(has_error(&c, "lan.untagged.v4", "NET-004"));
        let mut c = valid_config();
        if let Some(n) = c.lan.untagged.as_mut() {
            n.v4 = Some("192.168.1.5/24".parse().expect("n"));
        }
        assert!(has_warning(&c, "lan.untagged.v4"));
        let mut c = valid_config();
        if let Some(n) = c.lan.untagged.as_mut() {
            n.v4 = None;
            n.v6 = None;
        }
        assert!(has_error(&c, "lan.untagged", "NET-004"));
        assert!(has_error(&c, "lan.untagged.dhcp4", "NET-005"));
    }

    #[test]
    fn ubuntu_lan_client_requires_a_free_untagged_address() {
        let mut c = valid_config();
        let host = Ipv4Addr::new(192, 168, 1, 2);
        c.lan.host_ipv4 = Some(host);
        assert!(!has_errors(&c.validate()));
        for ip in [
            "192.168.1.0",
            "192.168.1.1",
            "192.168.1.100",
            "192.168.1.199",
            "192.168.1.255",
            "192.168.20.2",
            "10.255.253.1",
        ] {
            c.lan.host_ipv4 = Some(ip.parse().expect("IP"));
            assert!(has_error(&c, "lan.host_ipv4", "NET-004"), "{ip}");
        }
        c.lan.host_ipv4 = Some(host);
        c.lan
            .untagged
            .as_mut()
            .expect("LAN")
            .reservations
            .push(Reservation {
                mac: "00:aa:bb:cc:dd:01".parse().expect("MAC"),
                ip: host,
                hostname: None,
                duid: None,
                ipv6: None,
            });
        assert!(has_error(&c, "lan.host_ipv4", "NET-004"));
        c.lan.untagged.as_mut().expect("LAN").reservations.clear();
        c.lan.untagged.as_mut().expect("LAN").gw4 = None;
        assert!(has_error(&c, "lan.host_ipv4", "NET-004"));
        c.lan.untagged = None;
        assert!(has_error(&c, "lan.host_ipv4", "NET-004"));
    }

    #[test]
    fn ubuntu_lan_client_rejects_conflicting_roles_and_forwarding() {
        let mut c = valid_config();
        c.firewall
            .port_forwards
            .push(pf("web", 8080, "192.168.1.2"));
        assert!(!has_errors(&c.validate()));
        c.lan.host_ipv4 = Some(Ipv4Addr::new(192, 168, 1, 2));
        assert!(has_error(&c, "lan.host_ipv4", "NET-007"));
        c.firewall.port_forwards.clear();
        c.wan.mode4 = WanMode::Static4 {
            addr: "192.168.1.2/24".parse().expect("address"),
            gw: "192.168.1.1".parse().expect("gateway"),
        };
        assert!(has_error(&c, "wan.mode4.addr", "NET-004"));
        for name in ["vop-host", "vop-host-lan"] {
            c.interfaces.lan.as_mut().expect("LAN NIC").name = name.into();
            assert!(has_error(&c, "interfaces.lan", "NET-002"));
        }
    }

    #[test]
    fn net_004_network_names() {
        let mut c = valid_config();
        c.vlans[0].net.name = "lan".into();
        assert!(has_error(&c, "vlans[0].net.name", "NET-004"));
        c.vlans[0].net.name = "bad name!".into();
        assert!(has_error(&c, "vlans[0].net.name", "NET-004"));
    }

    #[test]
    fn net_004_dhcp_pool() {
        let mut c = valid_config();
        if let Some(d) = c.lan.untagged.as_mut().and_then(|n| n.dhcp4.as_mut()) {
            d.pool_start = "192.168.1.1".parse().expect("a");
            d.pool_end = "192.168.2.5".parse().expect("a");
            d.lease_secs = 10;
            d.domain = Some("-bad".into());
        }
        assert!(has_error(&c, "lan.untagged.dhcp4.pool_start", "NET-004"));
        assert!(has_error(&c, "lan.untagged.dhcp4.pool_end", "NET-004"));
        assert!(has_error(&c, "lan.untagged.dhcp4.lease_secs", "NET-005"));
        assert!(has_error(&c, "lan.untagged.dhcp4.domain", "NET-005"));
        if let Some(d) = c.lan.untagged.as_mut().and_then(|n| n.dhcp4.as_mut()) {
            d.pool_start = "192.168.1.50".parse().expect("a");
            d.pool_end = "192.168.1.40".parse().expect("a");
        }
        assert!(has_error(&c, "lan.untagged.dhcp4.pool_end", "NET-004"));
    }

    #[test]
    fn net_004_dnsmasq_reserves_current_lease_inside_pool() {
        let mut c = valid_config();
        c.lan.host_ipv4 = Some(Ipv4Addr::new(192, 168, 1, 2));
        let lan = c.lan.untagged.as_mut().expect("LAN");
        for suffix in [100, 150, 199] {
            lan.reservations.push(Reservation {
                mac: MacAddr([0x02, 0, 0, 0, 0, suffix]),
                ip: Ipv4Addr::new(192, 168, 1, suffix),
                hostname: None,
                duid: None,
                ipv6: None,
            });
        }
        assert!(!has_errors(&c.validate()));
        c.lan.untagged.as_mut().expect("LAN").reservations[2].ip = Ipv4Addr::new(192, 168, 1, 150);
        assert!(has_error(&c, "lan.untagged.reservations[2].ip", "NET-004"));
    }

    #[test]
    fn net_004_reservations() {
        let mut c = valid_config();
        let mac: MacAddr = "00:aa:bb:cc:dd:01".parse().expect("mac");
        let r = Reservation {
            mac,
            ip: "192.168.1.10".parse().expect("a"),
            hostname: Some("nas".into()),
            duid: None,
            ipv6: None,
        };
        if let Some(n) = c.lan.untagged.as_mut() {
            n.reservations.push(r.clone());
            n.reservations.push(Reservation {
                ip: "192.168.1.11".parse().expect("a"),
                ..r.clone()
            });
            n.reservations.push(Reservation {
                mac: "00:aa:bb:cc:dd:02".parse().expect("m"),
                ..r.clone()
            });
            n.reservations.push(Reservation {
                mac: "00:aa:bb:cc:dd:03".parse().expect("m"),
                ip: "192.168.1.255".parse().expect("a"),
                hostname: Some("bad_host!".into()),
                duid: None,
                ipv6: Some(Ipv6Addr::LOCALHOST),
            });
            n.reservations.push(Reservation {
                mac: "01:aa:bb:cc:dd:04".parse().expect("m"),
                ip: "192.168.1.1".parse().expect("a"),
                hostname: None,
                duid: None,
                ipv6: None,
            });
        }
        assert!(errors_at(&c, "lan.untagged.reservations[0].ip").is_empty());
        assert!(has_error(&c, "lan.untagged.reservations[1].mac", "NET-004"));
        assert!(has_error(&c, "lan.untagged.reservations[2].ip", "NET-004"));
        assert!(has_error(&c, "lan.untagged.reservations[3].ip", "NET-004"));
        assert!(has_error(
            &c,
            "lan.untagged.reservations[3].hostname",
            "NET-004"
        ));
        assert!(has_error(
            &c,
            "lan.untagged.reservations[3].duid",
            "NET-005"
        ));
        assert!(has_error(&c, "lan.untagged.reservations[4].ip", "NET-004"));
        assert!(has_error(&c, "lan.untagged.reservations[4].mac", "NET-004"));
        let mut c = valid_config();
        if let Some(n) = c.lan.untagged.as_mut() {
            n.v4 = None;
            n.dhcp4 = None;
            n.reservations.push(r);
        }
        assert!(has_error(&c, "lan.untagged.reservations", "NET-004"));
    }

    #[test]
    fn net_004_static_routes() {
        let mut c = valid_config();
        if let Some(n) = c.lan.untagged.as_mut() {
            n.static_routes.push(StaticRoute {
                dest: "10.50.0.0/16".parse().expect("n"),
                via: "192.168.1.2".parse().expect("a"),
                descr: "ok".into(),
            });
            n.static_routes.push(StaticRoute {
                dest: "192.168.1.128/25".parse().expect("n"),
                via: "192.168.1.1".parse().expect("a"),
                descr: "bad".into(),
            });
            n.static_routes.push(StaticRoute {
                dest: "2001:db8:5::/48".parse().expect("n"),
                via: "2001:db8::5".parse().expect("a"),
                descr: "bad6".into(),
            });
            n.static_routes.push(StaticRoute {
                dest: "2001:db8:6::/48".parse().expect("n"),
                via: "fe80::5".parse().expect("a"),
                descr: "ok6".into(),
            });
        }
        assert!(errors_at(&c, "lan.untagged.static_routes[0].via").is_empty());
        assert!(has_error(
            &c,
            "lan.untagged.static_routes[1].via",
            "NET-004"
        ));
        assert!(has_error(
            &c,
            "lan.untagged.static_routes[1].dest",
            "NET-004"
        ));
        assert!(has_error(
            &c,
            "lan.untagged.static_routes[2].via",
            "NET-004"
        ));
        assert!(errors_at(&c, "lan.untagged.static_routes[3].via").is_empty());
    }

    fn static_v6(
        c: &mut DesiredConfig,
        prefix: &str,
        gw: &str,
        ra: RaMode,
        range: Option<(&str, &str)>,
    ) {
        if let Some(n) = c.lan.untagged.as_mut() {
            n.v6 = Some(V6NetCfg {
                addressing: V6Addressing::Static {
                    prefix: prefix.parse().expect("n"),
                    gateway: gw.parse().expect("a"),
                },
                ra,
                dhcp6_range: range.map(|(s, e)| Dhcp6Range {
                    start: s.parse().expect("a"),
                    end: e.parse().expect("a"),
                }),
            });
        }
    }

    #[test]
    fn net_005_dhcp6_ra_consistency() {
        let mut c = valid_config();
        static_v6(
            &mut c,
            "2001:db8:1::/64",
            "2001:db8:1::1",
            RaMode::Stateful,
            None,
        );
        assert!(has_error(&c, "lan.untagged.v6.dhcp6_range", "NET-005"));
        static_v6(
            &mut c,
            "2001:db8:1::/64",
            "2001:db8:1::1",
            RaMode::Stateful,
            Some(("2001:db8:1::100", "2001:db8:1::200")),
        );
        assert!(errors_at(&c, "lan.untagged.v6.dhcp6_range").is_empty());
        static_v6(
            &mut c,
            "2001:db8:1::/64",
            "2001:db8:1::1",
            RaMode::Assisted,
            Some(("2001:db8:1::200", "2001:db8:1::100")),
        );
        assert!(has_error(&c, "lan.untagged.v6.dhcp6_range", "NET-005"));
        static_v6(
            &mut c,
            "2001:db8:1::/64",
            "2001:db8:1::1",
            RaMode::Assisted,
            Some(("2001:db8:1::1", "2001:db8:1::100")),
        );
        assert!(has_error(&c, "lan.untagged.v6.dhcp6_range", "NET-005"));
        static_v6(
            &mut c,
            "2001:db8:1::/64",
            "2001:db8:1::1",
            RaMode::Slaac,
            Some(("2001:db8:1::10", "2001:db8:1::100")),
        );
        assert!(has_warning(&c, "lan.untagged.v6.dhcp6_range"));
        static_v6(
            &mut c,
            "2001:db8:1::/56",
            "2001:db8:1::1",
            RaMode::Slaac,
            None,
        );
        assert!(has_error(&c, "lan.untagged.v6.ra", "NET-005"));
        static_v6(
            &mut c,
            "2001:db8:1::/64",
            "2001:db8:2::1",
            RaMode::Slaac,
            None,
        );
        assert!(has_error(
            &c,
            "lan.untagged.v6.addressing.gateway",
            "NET-005"
        ));
        let mut t = valid_config();
        if let Some(v6) = t.lan.untagged.as_mut().and_then(|n| n.v6.as_mut()) {
            v6.ra = RaMode::Stateful;
            v6.dhcp6_range = Some(Dhcp6Range {
                start: "::100".parse().expect("a"),
                end: "::200".parse().expect("a"),
            });
        }
        assert!(errors_at(&t, "lan.untagged.v6.dhcp6_range").is_empty());
        if let Some(v6) = t.lan.untagged.as_mut().and_then(|n| n.v6.as_mut()) {
            v6.dhcp6_range = Some(Dhcp6Range {
                start: "::100".parse().expect("a"),
                end: "1::200".parse().expect("a"),
            });
        }
        assert!(has_error(&t, "lan.untagged.v6.dhcp6_range", "NET-005"));
    }

    #[test]
    fn net_005_duplicate_pd_subnet_ids_overlap() {
        let mut c = valid_config();
        c.wan.v6 = Wan6::Dhcp6Pd {
            prefix_len: 56,
            request_na: true,
        };
        let lan_id = match c
            .lan
            .untagged
            .as_ref()
            .and_then(|n| n.v6.as_ref())
            .map(|x| &x.addressing)
        {
            Some(V6Addressing::Track { pd_subnet_id }) => *pd_subnet_id,
            other => panic!("fixture LAN must track: {other:?}"),
        };
        assert!(errors_at(&c, "vlans[0].net.v6.addressing.pd_subnet_id").is_empty());
        if let Some(v6) = c.vlans[0].net.v6.as_mut() {
            v6.addressing = V6Addressing::Track {
                pd_subnet_id: lan_id,
            };
        }
        assert!(has_error(
            &c,
            "vlans[0].net.v6.addressing.pd_subnet_id",
            "NET-005"
        ));
    }

    #[test]
    fn cert_004_probe_ttl_matches_guest_limit() {
        let mut c = valid_config();
        c.enrollment.probe_ttl_secs = PROBE_TTL_MAX_SECS;
        assert!(errors_at(&c, "enrollment.probe_ttl_secs").is_empty());
        c.enrollment.probe_ttl_secs = PROBE_TTL_MAX_SECS + 1;
        assert!(has_error(&c, "enrollment.probe_ttl_secs", "CERT-004"));
        c.enrollment.probe_ttl_secs = PROBE_TTL_MIN_SECS - 1;
        assert!(has_error(&c, "enrollment.probe_ttl_secs", "CERT-004"));
    }

    #[test]
    fn net_005_track_requires_pd() {
        let mut c = valid_config();
        c.wan.v6 = Wan6::None;
        assert!(has_error(&c, "lan.untagged.v6.addressing", "NET-005"));
        c.wan.v6 = Wan6::Dhcp6Pd {
            prefix_len: 60,
            request_na: true,
        };
        assert!(has_error(
            &c,
            "vlans[0].net.v6.addressing.pd_subnet_id",
            "NET-005"
        ));
        c.wan.v6 = Wan6::Dhcp6Pd {
            prefix_len: 48,
            request_na: true,
        };
        assert!(errors_at(&c, "vlans[0].net.v6.addressing.pd_subnet_id").is_empty());
        c.wan.v6 = Wan6::Dhcp6Pd {
            prefix_len: 70,
            request_na: true,
        };
        assert!(errors_at(&c, "vlans[0].net.v6.addressing.pd_subnet_id").is_empty());
    }

    #[test]
    fn net_008_vlan_ids() {
        let mut c = valid_config();
        c.vlans.push(c.vlans[0].clone());
        c.vlans[1].net.name = "IoT2".into();
        c.vlans[1].net.v4 = Some("192.168.30.0/24".parse().expect("n"));
        c.vlans[1].net.gw4 = Some("192.168.30.1".parse().expect("a"));
        c.vlans[1].net.dhcp4 = None;
        c.vlans[1].net.v6 = None;
        assert!(has_error(&c, "vlans[1].id", "NET-008"));
        c.vlans[1].id = 4095;
        assert!(has_error(&c, "vlans[1].id", "NET-008"));
        c.vlans[1].id = 1;
        assert!(has_error(&c, "vlans[1].id", "NET-008"));
        c.vlans[1].id = 30;
        assert!(errors_at(&c, "vlans[1].id").is_empty());
    }

    #[test]
    fn net_008_qualification_profile_needs_two_vlans() {
        let mut c = valid_config();
        c.qualification_profile = true;
        assert!(has_error(&c, "vlans", "NET-008"));
        c.qualification_profile = false;
        assert!(errors_at(&c, "vlans").is_empty());
    }

    #[test]
    fn net_004_009_overlaps() {
        let mut c = valid_config();
        c.vlans[0].net.v4 = Some("192.168.0.0/16".parse().expect("n"));
        c.vlans[0].net.gw4 = Some("192.168.200.1".parse().expect("a"));
        c.vlans[0].net.dhcp4 = None;
        assert!(has_error(&c, "vlans[0].net.v4", "NET-004"));
        let mut c = valid_config();
        c.mgmt = MgmtCfg::from_subnet("192.168.1.0/30".parse().expect("n"));
        assert!(has_error(&c, "mgmt.v4", "NET-009"));
        let mut c = valid_config();
        c.wan.mode4 = WanMode::Static4 {
            addr: "192.168.20.10/24".parse().expect("n"),
            gw: "192.168.20.1".parse().expect("a"),
        };
        assert!(has_error(&c, "wan.mode4.addr", "NET-004"));
        let mut c = valid_config();
        static_v6(&mut c, "fd00:1::/64", "fd00:1::1", RaMode::Slaac, None);
        c.mgmt.v6 = Some("fd00:1::/64".parse().expect("n"));
        assert!(has_error(&c, "mgmt.v6", "NET-009"));
        let mut c = valid_config();
        static_v6(&mut c, "2001:db8::/64", "2001:db8::1", RaMode::Slaac, None);
        c.wan.v6 = Wan6::Static6 {
            addr: "2001:db8::2/64".parse().expect("n"),
            gw: "fe80::1".parse().expect("a"),
            prefix: None,
        };
        assert!(has_error(&c, "wan.v6.addr", "NET-004"));
    }

    #[test]
    fn net_009_mgmt() {
        let mut c = valid_config();
        c.mgmt.v4 = "10.255.253.0/31".parse().expect("n");
        c.mgmt.host4 = Ipv4Addr::new(10, 255, 253, 3);
        c.mgmt.guest4 = Ipv4Addr::new(10, 255, 253, 3);
        c.mgmt.guestd_port = 443;
        c.mgmt.v6 = Some("2001:db8::/64".parse().expect("n"));
        assert!(has_error(&c, "mgmt.v4", "NET-009"));
        assert!(has_error(&c, "mgmt.host4", "NET-009"));
        assert!(has_error(&c, "mgmt.guest4", "NET-009"));
        assert!(has_error(&c, "mgmt.guestd_port", "NET-009"));
        assert!(has_error(&c, "mgmt.v6", "NET-009"));
        let mut ok = valid_config();
        ok.mgmt.v6 = Some("fd12:3456::/64".parse().expect("n"));
        assert!(errors_at(&ok, "mgmt.v6").is_empty());
    }

    #[test]
    fn net_006_dns() {
        let mut c = valid_config();
        c.dns.mode = DnsMode::Forward;
        c.dns.dot = true;
        c.dns.local_domain = "bad domain".into();
        assert!(has_error(&c, "dns.upstreams", "NET-006"));
        assert!(has_error(&c, "dns.dot_server_name", "NET-006"));
        assert!(has_error(&c, "dns.local_domain", "NET-006"));
        c.dns.upstreams = vec![
            "9.9.9.9".parse().expect("a"),
            "9.9.9.9".parse().expect("a"),
            "0.0.0.0".parse().expect("a"),
        ];
        c.dns.dot_server_name = Some("dns.quad9.net".into());
        assert!(has_warning(&c, "dns.upstreams[1]"));
        assert!(has_error(&c, "dns.upstreams[2]", "NET-006"));
        c.dns.mode = DnsMode::Recursive;
        assert!(has_warning(&c, "dns.dot"));
    }

    fn pf(id: &str, port: u16, dst: &str) -> PortForward {
        PortForward {
            id: id.into(),
            proto: Proto::Tcp,
            wan_port: PortRange::single(port),
            dst: dst.parse().expect("a"),
            dst_port: 80,
            src_restrict: None,
            descr: String::new(),
        }
    }

    #[test]
    fn net_007_port_forwards() {
        let mut c = valid_config();
        c.firewall
            .port_forwards
            .push(pf("web", 8080, "192.168.1.10"));
        assert!(!has_errors(&c.validate()));
        c.firewall.port_forwards.push(pf("web", 8080, "10.9.9.9"));
        assert!(has_error(&c, "firewall.port_forwards[1].id", "NET-007"));
        assert!(has_error(&c, "firewall.port_forwards[1].dst", "NET-007"));
        assert!(has_error(
            &c,
            "firewall.port_forwards[1].wan_port",
            "NET-007"
        ));
        let mut c = valid_config();
        let mut bad = pf("gw", 22, "192.168.1.1");
        bad.proto = Proto::Any;
        bad.wan_port = PortRange { start: 10, end: 5 };
        bad.dst_port = 0;
        bad.src_restrict = Some("2001:db8::/32".parse().expect("n"));
        c.firewall.port_forwards.push(bad);
        for f in ["dst", "proto", "wan_port", "dst_port", "src_restrict"] {
            assert!(
                has_error(&c, &format!("firewall.port_forwards[0].{f}"), "NET-007"),
                "{f}"
            );
        }
        let mut c = valid_config();
        let mut range = pf("r", 1000, "192.168.20.5");
        range.wan_port = PortRange {
            start: 1000,
            end: 1100,
        };
        range.dst_port = 65_500;
        c.firewall.port_forwards.push(range);
        assert!(has_error(
            &c,
            "firewall.port_forwards[0].dst_port",
            "NET-007"
        ));
        let mut c = valid_config();
        static_v6(
            &mut c,
            "2001:db8:1::/64",
            "2001:db8:1::1",
            RaMode::Slaac,
            None,
        );
        c.firewall
            .port_forwards
            .push(pf("v6", 443, "2001:db8:1::10"));
        c.firewall
            .port_forwards
            .push(pf("v6gw", 444, "2001:db8:1::1"));
        assert!(errors_at(&c, "firewall.port_forwards[0].dst").is_empty());
        assert!(has_error(&c, "firewall.port_forwards[1].dst", "NET-007"));
    }

    #[test]
    fn net_007_inter_vlan_exceptions() {
        let mut c = valid_config();
        c.firewall.inter_vlan_exceptions.push(InterVlanException {
            id: "x".into(),
            src_net: "LAN".into(),
            dst_net: "IoT".into(),
            proto: Proto::Tcp,
            ports: vec![PortRange::single(1883)],
            descr: String::new(),
        });
        assert!(!has_errors(&c.validate()));
        c.firewall.inter_vlan_exceptions.push(InterVlanException {
            id: "x".into(),
            src_net: "Nope".into(),
            dst_net: "Nope".into(),
            proto: Proto::Any,
            ports: vec![PortRange { start: 0, end: 0 }],
            descr: String::new(),
        });
        for f in ["id", "src_net", "dst_net", "ports"] {
            assert!(
                has_error(
                    &c,
                    &format!("firewall.inter_vlan_exceptions[1].{f}"),
                    "NET-007"
                ),
                "{f}"
            );
        }
    }

    #[test]
    fn sec_prx_ids_proxy_enrollment() {
        let mut c = valid_config();
        assert!(!has_error(&c, "ids.sources", "SEC-001"));
        c.ids.sources = vec![];
        assert!(has_error(&c, "ids.sources", "SEC-001"));
        c.ids.sources = vec![RuleSource::AbuseChSslbl, RuleSource::AbuseChUrlhaus];
        assert!(has_error(&c, "ids.sources", "SEC-001"));
        // Parsing (a stored configuration) does not validate.
        let stored = serde_json::to_string(&c).expect("json");
        assert_eq!(
            serde_json::from_str::<DesiredConfig>(&stored).expect("loads"),
            c
        );
        c.ids.sources = vec![RuleSource::EtOpen];
        assert!(!has_error(&c, "ids.sources", "SEC-001"));
        c.ids.sources = vec![RuleSource::EtOpen, RuleSource::EtOpen];
        assert!(has_warning(&c, "ids.sources"));
        c.proxy.transparent_http_port = c.proxy.explicit_port;
        c.proxy.memory_cache = Bytes(1);
        c.proxy.hold_window = Bytes(1);
        assert!(has_error(&c, "proxy", "PRX-002"));
        assert!(has_error(&c, "proxy.memory_cache", "PRX-002"));
        assert!(has_error(&c, "proxy.hold_window", "SEC-003"));
        c.proxy.explicit_port = 0;
        assert!(c.validate().iter().any(|i| i.message.contains("non-zero")));
        let mut m = valid_config();
        assert!(!has_error(&m, "proxy", "PRX-002"));
        m.proxy.explicit_port = crate::config::SQUID_MANAGER_PORT;
        assert!(
            m.validate()
                .iter()
                .any(|i| i.message.contains("reserved for the Squid cache manager"))
        );
        m.proxy.explicit_port = 3128;
        m.enroll_page.port = crate::config::SQUID_MANAGER_PORT;
        assert!(has_error(&m, "enroll_page.port", "CERT-002"));
        let mut c = valid_config();
        c.enrollment.probe_host = "bad host".into();
        c.enrollment.managed_networks = vec!["Nope".into(), "IoT".into()];
        c.enrollment.probe_ttl_secs = 1;
        c.enrollment.stale_after_secs = 0;
        c.enrollment.trust_fail_threshold = 0;
        assert!(has_error(&c, "enrollment.probe_host", "CERT-004"));
        assert!(has_error(&c, "enrollment.managed_networks[0]", "PRX-003"));
        assert!(has_error(&c, "enrollment.managed_networks[1]", "PRX-003"));
        assert!(has_error(&c, "enrollment.probe_ttl_secs", "CERT-004"));
        assert!(has_error(&c, "enrollment", "PRX-003"));
        assert!(has_error(&c, "enrollment.trust_fail_threshold", "PRX-007"));
        c.vlans[0].net.managed_network = true;
        assert!(errors_at(&c, "enrollment.managed_networks[1]").is_empty());
    }

    #[test]
    fn prx_005_exclusions() {
        let mut c = valid_config();
        let e = ExclusionEntry {
            category: ExclusionCategory::BankingFinance,
            target: ExclusionTarget::Domain {
                name: "*.bank.example".into(),
            },
            reason: String::new(),
        };
        c.exclusions.entries = vec![
            e.clone(),
            e.clone(),
            ExclusionEntry {
                target: ExclusionTarget::Domain {
                    name: "bad domain".into(),
                },
                ..e
            },
        ];
        assert!(errors_at(&c, "exclusions.entries[0].target").is_empty());
        assert!(has_warning(&c, "exclusions.entries[1].target"));
        assert!(has_error(&c, "exclusions.entries[2].target", "PRX-005"));
    }

    #[test]
    fn av_002_limits() {
        let mut c = valid_config();
        let mut l = AvLimits::proposal(Bytes::from_gib(1));
        assert!(!has_error(&c, "av.alert_exceeds_max", "AV-002"));
        c.av.alert_exceeds_max = false;
        assert!(has_error(&c, "av.alert_exceeds_max", "AV-002"));
        c.av.alert_exceeds_max = true;
        c.av.approved_limits = Some(l.clone());
        assert!(!has_errors(&c.validate()));
        l.stream_max_length = Bytes::from_gib(5);
        l.max_scan_size = Bytes::from_mib(16);
        c.av.approved_limits = Some(l.clone());
        assert!(has_error(
            &c,
            "av.approved_limits.stream_max_length",
            "AV-002"
        ));
        assert!(has_warning(&c, "av.approved_limits"));
        l.max_file_size = Bytes::ZERO;
        l.max_recursion = 0;
        c.av.approved_limits = Some(l);
        assert_eq!(errors_at(&c, "av.approved_limits").len(), 2);
    }

    #[test]
    fn cache_002_005_limits() {
        let mut c = valid_config();
        c.cache.max_object = Bytes(0);
        assert!(has_error(&c, "cache.max_object", "CACHE-002"));
        c.cache.max_object = Bytes(1);
        assert!(
            errors_at(&c, "cache.max_object").is_empty(),
            "1-byte objects are allowed"
        );
        c.cache.reserve_override = Some(Bytes::from_gib(19));
        assert!(has_error(&c, "cache.reserve_override", "CACHE-005"));
        c.cache.reserve_override = Some(Bytes::from_gib(50));
        assert!(errors_at(&c, "cache.reserve_override").is_empty());
        let ctx = ValidationContext {
            host_fs_total: Some(Bytes::from_gib(1000)),
            ..Default::default()
        };
        assert!(
            c.validate_with(&ctx)
                .iter()
                .any(|i| i.path == "cache.reserve_override" && i.req == "CACHE-005")
        );
        c.cache.ceiling = Some(Bytes::ZERO);
        c.cache.quarantine_quota_pct = 0;
        assert!(has_error(&c, "cache.ceiling", "CACHE-005"));
        assert!(has_error(&c, "cache.quarantine_quota_pct", "AV-005"));
        c.cache.max_object = DEFAULT_CACHE_MAX_OBJECT;
        c.cache.ceiling = Some(Bytes::from_gib(40));
        assert!(has_warning(&c, "cache.ceiling"));
    }

    #[test]
    fn log_001_telemetry_and_upd_001() {
        let mut c = valid_config();
        c.telemetry.retention_days = 0;
        c.telemetry.ceiling = Bytes::from_mib(1023);
        c.updates.check_interval_hours = 48;
        assert!(has_error(&c, "telemetry.retention_days", "LOG-001"));
        assert!(has_error(&c, "telemetry.ceiling", "LOG-001"));
        assert!(has_error(&c, "updates.check_interval_hours", "UPD-001"));
        c.telemetry.retention_days = 1;
        c.telemetry.ceiling = Bytes::from_gib(1);
        assert!(errors_at(&c, "telemetry.retention_days").is_empty());
        assert!(errors_at(&c, "telemetry.ceiling").is_empty());
    }

    #[test]
    fn fail_004_disclosures() {
        let mut c = valid_config();
        c.failure.policy = FailurePolicy::FailOpen;
        assert!(has_error(
            &c,
            "failure.disclosures_acknowledged",
            "FAIL-004"
        ));
        c.failure.disclosures_acknowledged = FailOpenDisclosure::ALL.to_vec();
        assert!(errors_at(&c, "failure.disclosures_acknowledged").is_empty());
    }

    #[test]
    fn cert_001_005_ca() {
        let mut c = valid_config();
        for (days, ok) in [(30, false), (31, true), (3650, true), (3651, false)] {
            c.ca.validity_days = days;
            c.ca.expiry_warning_days = 30;
            c.ca.rotation_overlap_days = 30;
            assert_eq!(errors_at(&c, "ca.validity_days").is_empty(), ok, "{days}");
        }
        c.ca.validity_days = 100;
        c.ca.expiry_warning_days = 100;
        c.ca.rotation_overlap_days = 101;
        assert!(has_error(&c, "ca.expiry_warning_days", "CERT-005"));
        assert!(has_error(&c, "ca.rotation_overlap_days", "CERT-005"));
    }

    #[test]
    fn cert_002_enroll_page() {
        let mut c = valid_config();
        c.enroll_page.enabled_networks = vec!["IoT".into(), "IoT".into(), "WAN".into()];
        c.enroll_page.port = 3128;
        c.enroll_page.auto_disable_after_hours = Some(0);
        assert!(has_warning(&c, "enroll_page.enabled_networks[1]"));
        assert!(has_error(&c, "enroll_page.enabled_networks[2]", "CERT-002"));
        assert!(has_error(&c, "enroll_page.port", "CERT-002"));
        assert!(has_error(
            &c,
            "enroll_page.auto_disable_after_hours",
            "CERT-002"
        ));
        c.enroll_page.port = 8089;
        c.enroll_page.auto_disable_after_hours = None;
        assert!(errors_at(&c, "enroll_page.port").is_empty());
    }

    #[test]
    fn gui_prefs() {
        let mut c = valid_config();
        c.gui.https_port = 443;
        assert!(has_error(&c, "gui.https_port", "APP-003"));
    }

    #[test]
    fn hostname_and_name_helpers() {
        assert!(is_valid_hostname("enroll-probe.vopnsense.internal"));
        assert!(is_valid_hostname("a.b."));
        assert!(!is_valid_hostname(""));
        assert!(!is_valid_hostname("-a.b"));
        assert!(!is_valid_hostname("a..b"));
        assert!(!is_valid_hostname(&"a".repeat(64)));
        assert!(is_valid_network_name("IoT_2-x"));
        assert!(!is_valid_network_name(""));
        assert!(!is_valid_network_name(&"a".repeat(33)));
    }

    #[test]
    fn vlan_only_paths() {
        let mut c = valid_config();
        c.lan.untagged = None;
        c.vlans[0].net.gw4 = Some("192.168.20.0".parse().expect("a"));
        assert!(has_error(&c, "vlans[0].net.gw4", "NET-004"));
    }

    proptest! {
        #[test]
        fn prop_validation_is_total_and_deterministic(
            vid in any::<u16>(),
            prefix in 0u8..=32,
            gw in any::<u32>(),
            start in any::<u32>(),
            end in any::<u32>(),
            max_obj in any::<u64>(),
            days in any::<u32>(),
        ) {
            let mut c = valid_config();
            c.vlans[0].id = vid;
            c.vlans[0].net.v4 = ipnet::Ipv4Net::new(Ipv4Addr::from(gw), prefix).ok();
            c.vlans[0].net.gw4 = Some(Ipv4Addr::from(gw));
            if let Some(d) = c.vlans[0].net.dhcp4.as_mut() {
                d.pool_start = Ipv4Addr::from(start);
                d.pool_end = Ipv4Addr::from(end);
            }
            c.cache.max_object = Bytes(max_obj);
            c.ca.validity_days = days;
            let a = c.validate();
            let b = c.validate();
            prop_assert_eq!(&a, &b);
            prop_assert_eq!(a.iter().any(|i| i.path == "vlans[0].id" && i.severity == IssueSeverity::Error), !(1..=4094).contains(&vid) || (vid == 1));
            prop_assert_eq!(a.iter().any(|i| i.path == "cache.max_object"), max_obj == 0);
            prop_assert_eq!(a.iter().any(|i| i.path == "ca.validity_days"), !(31..=3650).contains(&days));
            for i in &a {
                prop_assert!(!i.req.is_empty());
                prop_assert!(!i.message.is_empty());
            }
        }
    }
}
