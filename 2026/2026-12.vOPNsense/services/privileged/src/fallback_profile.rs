//! Requirements: FAIL-004, FAIL-005, NET-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42839c72-e571-4600-972b-e1ec512a485e
//!
//! The pre-rendered fail-open profile consumed by `FallbackActivate`
//! (design 13.3, D09). The controller renders it into
//! `<runtime-root>/fallback/<profile_id>/`:
//!
//! ```text
//! profile.json        FallbackProfile (this module)
//! nftables.nft        table inet vopnsense_fallback { ... }
//! bridge.nft          optional: table bridge vopnsense_bridge, fail-open
//!                     variant (host may send/receive on the bridges)
//! bridge-restore.nft  optional (required with bridge.nft): table bridge
//!                     vopnsense_bridge, normal variant, loaded at deactivation
//! failclosed.nft      optional: table inet vopnsense_failclosed (the route
//!                     guard), loaded at deactivation before the fallback
//!                     table is removed; without it the persisted
//!                     /etc/nftables.d/vopnsense_failclosed.nft is used
//! dnsmasq.conf        DHCP/RA/DNS for the protected networks (allowlisted options)
//! dnsmasq.leases      optional lease seed from the guest snapshot
//! networkd/90-vopnsense-fallback-*.{netdev,network}
//!                     VLAN devices br-lan.<vid> / br-wan.<vid> and the
//!                     PPPoE link vop-ppp0 only
//! networkd/90-vopnsense-br-{wan,lan}.network.d/50-vopnsense-fallback.conf
//!                     drop-ins for the topology bridge files (WAN addressing,
//!                     DHCP client identity / DUID, `VLAN=` lists)
//! pppoe.secret        PPPoE password (PPPoE WAN only)
//! ```
//!
//! systemd-networkd applies only the first `.network` file (by name) that
//! matches a link, and `90-vopnsense-br-*.network` of the topology always
//! sorts before `90-vopnsense-fallback-*`. Fallback settings for the
//! bridges are therefore drop-ins of the topology files (merged by
//! networkd, later keys override `DHCP=no`), and separate fallback
//! `.network` files may only match the VLAN devices, which no topology file
//! matches ([`validate_networkd_file`]).
//!
//! The directory is writable by the controller user, so the helper treats
//! every file as untrusted input: no symlinks, bounded sizes, and full
//! validation ([`load_profile`]) before anything is applied.

use crate::allowlist::{
    check_dnsmasq_conf, check_fallback_iface, check_fallback_networkd_rel, check_sysctl,
    is_fallback_vlan,
};
use crate::error::OpError;
use crate::fsutil::{EntryKind, list_dir, read_no_follow, read_text_no_follow};
use crate::render::{BRIDGES, FALLBACK_DROPIN_NAME, is_vopnsense_dropin_dir, parse_ini};
use ipnet::IpNet;
use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use vop_contracts::privileged::{validate_bridge_port, validate_ident, validate_ruleset};
use vop_domain::network::MacAddr;
use vop_domain::secret::Secret;

/// Profile schema understood by this helper.
pub const PROFILE_SCHEMA: u32 = 1;
/// nftables table of the fallback.
pub const FALLBACK_TABLE: &str = "vopnsense_fallback";
/// Bridge confinement table replaced during fail-open.
pub const BRIDGE_TABLE: &str = "vopnsense_bridge";
/// Route guard (`inet`): deleted while the fallback routes, loaded again
/// before its table is removed (design 12.1, FAIL-003).
pub const ROUTE_GUARD_TABLE: &str = vop_contracts::privileged::NFT_ROUTE_GUARD_TABLE;
/// Interface name of the fallback pppd session (`ifname`). The
/// `inet vopnsense_fallback` ruleset rendered by `vop-network` refers to it
/// (`vop_contracts::names::FALLBACK_PPP_IFACE`).
pub const PPP_IFNAME: &str = vop_contracts::names::FALLBACK_PPP_IFACE;
/// Maximum length of a network name in [`NetworkIface`].
const MAX_NETWORK_NAME: usize = 64;
/// Maximum size of one profile file.
const MAX_FILE: u64 = 1024 * 1024;
/// Maximum number of networkd files.
const MAX_NETWORKD_FILES: usize = 64;

static PPPOE_USER_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"^[A-Za-z0-9@._+-]{1,128}$").ok());
static PPPOE_SERVICE_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"^[A-Za-z0-9@._+-]{1,64}$").ok());

/// Bridge MAC to set ("gateway identity").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeMac {
    /// `br-wan` or `br-lan`.
    pub iface: String,
    /// MAC (the guest's vtnet MAC).
    pub mac: MacAddr,
}

/// Address to add to a bridge or VLAN device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IfaceAddr {
    /// Interface (`br-lan`, `br-lan.<vid>`, `br-wan`).
    pub iface: String,
    /// Address with prefix length.
    pub cidr: IpNet,
}

/// Gratuitous ARP / unsolicited NA to send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Announce {
    /// Interface.
    pub iface: String,
    /// Gateway address.
    pub ip: IpAddr,
    /// Gateway MAC.
    pub mac: MacAddr,
}

/// Protected network name of a fallback interface (labels the leases
/// returned by `FallbackDeactivate`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkIface {
    /// `br-lan`, `br-lan.<vid>` (any fallback interface).
    pub iface: String,
    /// Network name (1–64 characters, no control characters).
    pub name: String,
}

/// WAN bring-up mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum FallbackWan {
    /// DHCP through the networkd files.
    Dhcp,
    /// Static addressing through the networkd files.
    Static,
    /// PPPoE through pppd on `nic`; the password is in `pppoe.secret`.
    Pppoe {
        /// PPPoE user name.
        user: String,
        /// MTU/MRU (default 1492).
        #[serde(default)]
        mtu: Option<u16>,
        /// Link carrying the session: `br-wan` (default) or a WAN VLAN
        /// device `br-wan.<vid>`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nic: Option<String>,
        /// PPPoE service name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        service: Option<String>,
    },
}

/// One sysctl setting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysctlSetting {
    /// Key (allowlisted).
    pub key: String,
    /// Value (`0`/`1`).
    pub value: String,
}

/// `profile.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackProfile {
    /// Must be [`PROFILE_SCHEMA`].
    pub schema: u32,
    /// VM taps to detach from the bridges if still present.
    #[serde(default)]
    pub vm_taps: Vec<String>,
    /// Bridge MACs.
    #[serde(default)]
    pub bridge_macs: Vec<BridgeMac>,
    /// Gateway addresses.
    #[serde(default)]
    pub addresses: Vec<IfaceAddr>,
    /// Announcements.
    #[serde(default)]
    pub announce: Vec<Announce>,
    /// WAN mode.
    pub wan: FallbackWan,
    /// Sysctls applied at activation and reverted at deactivation.
    #[serde(default)]
    pub sysctls: Vec<SysctlSetting>,
    /// Network names of the protected interfaces (optional; leases of an
    /// interface without a name are labelled with the interface).
    #[serde(default)]
    pub networks: Vec<NetworkIface>,
}

/// A validated profile with its files.
#[derive(Debug, Clone)]
pub struct LoadedProfile {
    /// Profile identifier.
    pub id: String,
    /// Profile directory.
    pub dir: PathBuf,
    /// Parsed `profile.json`.
    pub profile: FallbackProfile,
    /// `nftables.nft`.
    pub nft: String,
    /// `bridge.nft` and `bridge-restore.nft` (both or neither).
    pub bridge: Option<(String, String)>,
    /// `failclosed.nft`: the route guard loaded at deactivation.
    pub route_guard: Option<String>,
    /// Normalized `dnsmasq.conf`.
    pub dnsmasq: String,
    /// Lease seed.
    pub leases: Option<String>,
    /// networkd files (path relative to the networkd directory, content).
    pub networkd: Vec<(String, String)>,
    /// VLAN devices declared by the `.netdev` files.
    pub vlan_devices: Vec<String>,
    /// PPPoE password.
    pub pppoe_password: Option<Secret<String>>,
}

fn invalid(msg: impl Into<String>) -> OpError {
    OpError::Invalid(msg.into())
}

fn real_dir(path: &Path) -> Result<(), OpError> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => Ok(()),
        Ok(_) => Err(invalid(format!(
            "{} is not a real directory",
            path.display()
        ))),
        Err(e) => Err(OpError::io(path, e)),
    }
}

fn read_file(dir: &Path, name: &str) -> Result<String, OpError> {
    let p = dir.join(name);
    read_text_no_follow(&p, MAX_FILE).map_err(|e| OpError::io(&p, e))
}

fn read_optional(dir: &Path, name: &str) -> Result<Option<String>, OpError> {
    let p = dir.join(name);
    match read_text_no_follow(&p, MAX_FILE) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(OpError::io(&p, e)),
    }
}

fn check_text(name: &str, text: &str) -> Result<(), OpError> {
    if text
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(invalid(format!(
            "{name}: control characters are not allowed"
        )));
    }
    Ok(())
}

/// Validates a PPPoE password: 1–256 characters, no control characters,
/// no `"` or `\` (it is written into a quoted pppd option).
pub fn check_pppoe_password(pw: &str) -> Result<(), OpError> {
    if pw.is_empty()
        || pw.chars().count() > 256
        || pw.chars().any(|c| c.is_control() || c == '"' || c == '\\')
    {
        return Err(invalid("pppoe.secret is not a valid password"));
    }
    Ok(())
}

/// Validates one interface/network-name pair.
fn check_network_iface(iface: &str, name: &str) -> Result<(), OpError> {
    check_fallback_iface(iface)?;
    if name.trim().is_empty()
        || name.chars().count() > MAX_NETWORK_NAME
        || name.chars().any(char::is_control)
    {
        return Err(invalid(format!("invalid network name for {iface}")));
    }
    Ok(())
}

/// Validates the name of a VM tap.
fn check_vm_tap(t: &str) -> Result<(), OpError> {
    validate_bridge_port(t).map_err(|e| invalid(e.to_string()))?;
    if t.starts_with("br-") || t.starts_with("vopmgmt") {
        return Err(invalid(format!("{t} is not a VM tap")));
    }
    Ok(())
}

/// Validates the parsed profile.
pub fn validate_profile(p: &FallbackProfile) -> Result<(), OpError> {
    if p.schema != PROFILE_SCHEMA {
        return Err(invalid(format!("unsupported profile schema {}", p.schema)));
    }
    for t in &p.vm_taps {
        check_vm_tap(t)?;
    }
    for b in &p.bridge_macs {
        if b.iface != "br-wan" && b.iface != "br-lan" {
            return Err(invalid(format!(
                "bridge MAC for {:?} is not allowed",
                b.iface
            )));
        }
        if !b.mac.is_valid_unicast() {
            return Err(invalid(format!("{} is not a unicast MAC", b.mac)));
        }
    }
    for a in &p.addresses {
        check_fallback_iface(&a.iface)?;
    }
    for a in &p.announce {
        check_fallback_iface(&a.iface)?;
        if !a.mac.is_valid_unicast() {
            return Err(invalid(format!("{} is not a unicast MAC", a.mac)));
        }
        if !p
            .addresses
            .iter()
            .any(|x| x.iface == a.iface && x.cidr.addr() == a.ip)
        {
            return Err(invalid(format!(
                "announced {} is not a fallback address on {}",
                a.ip, a.iface
            )));
        }
    }
    for s in &p.sysctls {
        check_sysctl(&s.key, &s.value)?;
    }
    for (i, n) in p.networks.iter().enumerate() {
        check_network_iface(&n.iface, &n.name)?;
        if p.networks[..i].iter().any(|x| x.iface == n.iface) {
            return Err(invalid(format!("network of {} named twice", n.iface)));
        }
    }
    if let FallbackWan::Pppoe {
        user,
        mtu,
        nic,
        service,
    } = &p.wan
    {
        if !PPPOE_USER_RE.as_ref().is_some_and(|r| r.is_match(user)) {
            return Err(invalid("invalid PPPoE user name"));
        }
        if nic
            .as_deref()
            .is_some_and(|n| n != "br-wan" && !(is_fallback_vlan(n) && n.starts_with("br-wan.")))
        {
            return Err(invalid(
                "the PPPoE link must be br-wan or a WAN VLAN device br-wan.<vid>",
            ));
        }
        if service
            .as_deref()
            .is_some_and(|s| !PPPOE_SERVICE_RE.as_ref().is_some_and(|r| r.is_match(s)))
        {
            return Err(invalid("invalid PPPoE service name"));
        }
        if mtu.is_some_and(|m| !(576..=1500).contains(&m)) {
            return Err(invalid("PPPoE MTU must be between 576 and 1500"));
        }
    }
    Ok(())
}

/// Loads and validates `<runtime_root>/fallback/<id>/`. `id` must already
/// be validated by the contract (`validate_ident`).
pub fn load_profile(runtime_root: &Path, id: &str) -> Result<LoadedProfile, OpError> {
    real_dir(runtime_root)?;
    let base = runtime_root.join("fallback");
    real_dir(&base)?;
    let dir = base.join(id);
    real_dir(&dir)?;
    let profile: FallbackProfile = serde_json::from_str(&read_file(&dir, "profile.json")?)
        .map_err(|e| invalid(format!("profile.json: {e}")))?;
    validate_profile(&profile)?;
    let nft = read_file(&dir, "nftables.nft")?;
    validate_ruleset(FALLBACK_TABLE, &nft).map_err(|e| invalid(format!("nftables.nft: {e}")))?;
    let bridge = match (
        read_optional(&dir, "bridge.nft")?,
        read_optional(&dir, "bridge-restore.nft")?,
    ) {
        (None, None) => None,
        (Some(on), Some(restore)) => {
            validate_ruleset(BRIDGE_TABLE, &on).map_err(|e| invalid(format!("bridge.nft: {e}")))?;
            validate_ruleset(BRIDGE_TABLE, &restore)
                .map_err(|e| invalid(format!("bridge-restore.nft: {e}")))?;
            Some((on, restore))
        }
        _ => {
            return Err(invalid(
                "bridge.nft and bridge-restore.nft must be provided together",
            ));
        }
    };
    let route_guard = read_optional(&dir, "failclosed.nft")?;
    if let Some(g) = &route_guard {
        check_route_guard(g).map_err(|e| invalid(format!("failclosed.nft: {e}")))?;
    }
    let dnsmasq = check_dnsmasq_conf(&read_file(&dir, "dnsmasq.conf")?)?;
    let leases = read_optional(&dir, "dnsmasq.leases")?;
    if let Some(l) = &leases {
        check_text("dnsmasq.leases", l)?;
    }
    let mut networkd = Vec::new();
    let mut vlan_devices = Vec::new();
    let nd = dir.join("networkd");
    if std::fs::symlink_metadata(&nd).is_ok() {
        real_dir(&nd)?;
        for (name, path, kind) in list_dir(&nd).map_err(|e| OpError::io(&nd, e))? {
            let files = match kind {
                EntryKind::File => vec![(name.clone(), path)],
                EntryKind::Dir if is_vopnsense_dropin_dir(&name) => {
                    let mut v = Vec::new();
                    for (inner, ipath, ikind) in
                        list_dir(&path).map_err(|e| OpError::io(&path, e))?
                    {
                        if ikind != EntryKind::File || inner != FALLBACK_DROPIN_NAME {
                            return Err(invalid(format!("networkd/{name}/{inner} is not allowed")));
                        }
                        v.push((format!("{name}/{inner}"), ipath));
                    }
                    v
                }
                _ => return Err(invalid(format!("networkd/{name} is not a regular file"))),
            };
            for (rel, path) in files {
                check_fallback_networkd_rel(&rel)?;
                let content =
                    read_text_no_follow(&path, 64 * 1024).map_err(|e| OpError::io(&path, e))?;
                check_text(&rel, &content)?;
                if let Some(vlan) = validate_networkd_file(&rel, &content)? {
                    vlan_devices.push(vlan);
                }
                networkd.push((rel, content));
            }
        }
        if networkd.len() > MAX_NETWORKD_FILES {
            return Err(invalid("too many networkd files"));
        }
    }
    let pppoe_password = match &profile.wan {
        FallbackWan::Pppoe { .. } => {
            let p = dir.join("pppoe.secret");
            let bytes = read_no_follow(&p, 4096).map_err(|e| OpError::io(&p, e))?;
            let text =
                String::from_utf8(bytes).map_err(|_| invalid("pppoe.secret is not UTF-8"))?;
            let pw = text.trim_end_matches(['\n', '\r']).to_owned();
            check_pppoe_password(&pw)?;
            Some(Secret::new(pw))
        }
        _ => None,
    };
    Ok(LoadedProfile {
        id: id.to_owned(),
        dir,
        profile,
        nft,
        bridge,
        route_guard,
        dnsmasq,
        leases,
        networkd,
        vlan_devices,
        pppoe_password,
    })
}

/// A route-guard ruleset passes the contract grammar for
/// `vopnsense_failclosed` and leaves the table declared (a script that only
/// deletes it would leave the host unguarded after deactivation).
pub fn check_route_guard(text: &str) -> Result<(), String> {
    validate_ruleset(ROUTE_GUARD_TABLE, text).map_err(|e| e.to_string())?;
    if !crate::ops::declares_table(text, ROUTE_GUARD_TABLE) {
        return Err(format!("does not declare table {ROUTE_GUARD_TABLE}"));
    }
    Ok(())
}

/// Sections a bridge drop-in may contain (no `[Match]`: a drop-in must
/// not change which link the topology file applies to). `[BridgeVLAN]`
/// gives the bridge device itself membership in the fallback VLANs so the
/// host can terminate `br-lan.<vid>`.
const DROPIN_SECTIONS: [&str; 10] = [
    "BridgeVLAN",
    "Network",
    "Address",
    "Route",
    "DHCPv4",
    "DHCPv6",
    "IPv6AcceptRA",
    "DHCPPrefixDelegation",
    "IPv6SendRA",
    "Link",
];

/// Validates the content of one fallback networkd file (path `rel` relative
/// to the networkd directory) and returns the VLAN device a `.netdev`
/// declares:
///
/// * bridge drop-ins: only [`DROPIN_SECTIONS`]; `VLAN=` values are fallback
///   VLAN devices;
/// * `.netdev`: `[NetDev] Name=<br-lan.vid|br-wan.vid>`, `Kind=vlan`;
/// * `.network`: `[Match]` with `Name=` only, every name a fallback VLAN
///   device or the fallback PPPoE link [`PPP_IFNAME`] (so the file never
///   competes with a topology file for a link).
pub fn validate_networkd_file(rel: &str, content: &str) -> Result<Option<String>, OpError> {
    let entries = parse_ini(content);
    let bad = |m: String| invalid(format!("networkd/{rel}: {m}"));
    for (sec, k, v) in &entries {
        if k == "VLAN" && sec == "Network" && !is_fallback_vlan(v) {
            return Err(bad(format!("VLAN={v} is not a fallback VLAN device")));
        }
    }
    if rel.contains('/') {
        if let Some((sec, _, _)) = entries
            .iter()
            .find(|(s, _, _)| !DROPIN_SECTIONS.contains(&s.as_str()))
        {
            return Err(bad(format!(
                "section [{sec}] is not allowed in a bridge drop-in"
            )));
        }
        return Ok(None);
    }
    if rel.ends_with(".netdev") {
        let names: Vec<&String> = entries
            .iter()
            .filter(|(s, k, _)| s == "NetDev" && k == "Name")
            .map(|(_, _, v)| v)
            .collect();
        let kind_vlan = entries
            .iter()
            .any(|(s, k, v)| s == "NetDev" && k == "Kind" && v == "vlan");
        if let Some((sec, _, _)) = entries
            .iter()
            .find(|(s, _, _)| s != "NetDev" && s != "VLAN")
        {
            return Err(bad(format!(
                "section [{sec}] is not allowed in a VLAN netdev"
            )));
        }
        return match names.as_slice() {
            [name] if kind_vlan && is_fallback_vlan(name) => Ok(Some((*name).clone())),
            _ => Err(bad(
                "a fallback netdev must declare exactly one VLAN device br-<wan|lan>.<vid>".into(),
            )),
        };
    }
    let mut names = Vec::new();
    for (sec, k, v) in &entries {
        if sec == "Match" {
            if k != "Name" {
                return Err(bad(format!("[Match] {k}= is not allowed")));
            }
            names.extend(v.split_whitespace().map(str::to_owned));
        } else if sec == "NetDev" {
            return Err(bad("[NetDev] in a .network file".into()));
        }
    }
    if names.is_empty() || !names.iter().all(|n| is_fallback_vlan(n) || n == PPP_IFNAME) {
        return Err(bad(format!(
            "a fallback .network file may only match VLAN devices br-<wan|lan>.<vid> or {PPP_IFNAME}"
        )));
    }
    Ok(None)
}

/// Options of the fallback PPPoE session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PppoeOptions<'a> {
    /// User name (validated).
    pub user: &'a str,
    /// MTU/MRU (default 1492).
    pub mtu: Option<u16>,
    /// Link carrying the session (default `br-wan`).
    pub nic: Option<&'a str>,
    /// Service name (validated).
    pub service: Option<&'a str>,
}

/// Renders the root-only pppd options file. `replacedefaultroute` makes the
/// WAN default route win over an existing one (pppd restores it when the
/// link goes down); `usepeerdns` writes `/etc/ppp/resolv.conf`, which the
/// fallback dnsmasq uses as its upstream list.
pub fn pppd_options(o: PppoeOptions<'_>, password: &Secret<String>) -> Secret<String> {
    let mtu = o.mtu.unwrap_or(1492);
    let service = o
        .service
        .map(|s| format!("rp_pppoe_service \"{s}\"\n"))
        .unwrap_or_default();
    Secret::new(format!(
        "# Managed by vOPNsense fallback. Root only; removed on deactivation.\n\
         plugin pppoe.so\n\
         nic-{nic}\n\
         {service}\
         ifname {PPP_IFNAME}\n\
         user \"{user}\"\n\
         password \"{}\"\n\
         hide-password\n\
         noauth\n\
         noipdefault\n\
         defaultroute\n\
         replacedefaultroute\n\
         usepeerdns\n\
         +ipv6\n\
         persist\n\
         maxfail 0\n\
         holdoff 5\n\
         lcp-echo-interval 10\n\
         lcp-echo-failure 3\n\
         mtu {mtu}\n\
         mru {mtu}\n",
        password.expose(),
        nic = o.nic.unwrap_or("br-wan"),
        user = o.user,
    ))
}

/// Helper-side record of an active fallback (for exact reversal).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveFallback {
    /// Profile identifier.
    pub profile_id: String,
    /// Previous bridge MACs.
    pub prev_macs: Vec<(String, MacAddr)>,
    /// Previous sysctl values.
    pub prev_sysctls: Vec<(String, String)>,
    /// Addresses added.
    pub addresses: Vec<(String, IpNet)>,
    /// networkd files written (names).
    pub networkd_files: Vec<String>,
    /// pppd started.
    pub pppoe: bool,
    /// VLAN devices created from the profile's `.netdev` files.
    #[serde(default)]
    pub vlan_devices: Vec<String>,
    /// Every activation step succeeded.
    #[serde(default)]
    pub complete: bool,
    /// Normal bridge table to load at deactivation (the profile replaced
    /// it with its fail-open variant).
    #[serde(default)]
    pub bridge_restore: Option<String>,
    /// Route guard to load at deactivation before the fallback table is
    /// removed (the profile's `failclosed.nft`).
    #[serde(default)]
    pub route_guard: Option<String>,
    /// Sysctls the activation sets (checked by `FallbackVerify`).
    #[serde(default)]
    pub sysctls: Vec<(String, String)>,
    /// Network names of the protected interfaces (`(iface, name)`).
    #[serde(default)]
    pub networks: Vec<(String, String)>,
    /// VM taps detached from their bridge (`(tap, bridge)`): a VM that kept
    /// running keeps its taps, so deactivation attaches them again.
    #[serde(default)]
    pub prev_taps: Vec<(String, String)>,
}

impl ActiveFallback {
    /// Re-validates a record read from disk before any value reaches a
    /// command or a path.
    pub fn validate(&self) -> Result<(), OpError> {
        validate_ident("profile_id", &self.profile_id).map_err(|e| invalid(e.to_string()))?;
        for (iface, _) in &self.prev_macs {
            if !BRIDGES.contains(&iface.as_str()) {
                return Err(invalid(format!(
                    "fallback record: MAC of {iface:?} is not allowed"
                )));
            }
        }
        for (k, v) in &self.prev_sysctls {
            check_sysctl(k, v)?;
        }
        for (iface, _) in &self.addresses {
            check_fallback_iface(iface)?;
        }
        for f in &self.networkd_files {
            check_fallback_networkd_rel(f)?;
        }
        for d in &self.vlan_devices {
            if !is_fallback_vlan(d) {
                return Err(invalid(format!(
                    "fallback record: {d:?} is not a fallback VLAN device"
                )));
            }
        }
        if let Some(r) = &self.bridge_restore {
            validate_ruleset(BRIDGE_TABLE, r)
                .map_err(|e| invalid(format!("fallback record: bridge table: {e}")))?;
        }
        if let Some(g) = &self.route_guard {
            check_route_guard(g)
                .map_err(|e| invalid(format!("fallback record: route guard: {e}")))?;
        }
        for (k, v) in &self.sysctls {
            check_sysctl(k, v)?;
        }
        for (iface, name) in &self.networks {
            check_network_iface(iface, name)?;
        }
        for (tap, bridge) in &self.prev_taps {
            check_vm_tap(tap)?;
            if !BRIDGES.contains(&bridge.as_str()) {
                return Err(invalid(format!(
                    "fallback record: bridge {bridge:?} of {tap} is not allowed"
                )));
            }
        }
        Ok(())
    }

    /// The layer-3 WAN interface of the fallback: [`PPP_IFNAME`] for
    /// PPPoE, otherwise the WAN VLAN device `br-wan.<vid>` when the profile
    /// created one, else `br-wan`.
    pub fn wan_l3(&self) -> String {
        if self.pppoe {
            return PPP_IFNAME.to_owned();
        }
        self.vlan_devices
            .iter()
            .find(|d| d.starts_with("br-wan."))
            .cloned()
            .unwrap_or_else(|| "br-wan".to_owned())
    }

    /// Network name of `iface` (the interface itself when unnamed).
    pub fn network_of(&self, iface: &str) -> String {
        self.networks
            .iter()
            .find(|(i, _)| i == iface)
            .map_or_else(|| iface.to_owned(), |(_, n)| n.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> FallbackProfile {
        FallbackProfile {
            schema: 1,
            vm_taps: vec!["vnet-wan".into()],
            bridge_macs: vec![BridgeMac {
                iface: "br-lan".into(),
                mac: "02:00:00:00:00:02".parse().expect("mac"),
            }],
            addresses: vec![IfaceAddr {
                iface: "br-lan".into(),
                cidr: "192.168.1.1/24".parse().expect("net"),
            }],
            announce: vec![Announce {
                iface: "br-lan".into(),
                ip: "192.168.1.1".parse().expect("ip"),
                mac: "02:00:00:00:00:02".parse().expect("mac"),
            }],
            wan: FallbackWan::Dhcp,
            sysctls: vec![SysctlSetting {
                key: "net.ipv4.ip_forward".into(),
                value: "1".into(),
            }],
            networks: vec![NetworkIface {
                iface: "br-lan".into(),
                name: "LAN".into(),
            }],
        }
    }

    #[test]
    fn validation() {
        assert!(validate_profile(&base()).is_ok());
        let mut p = base();
        p.schema = 2;
        assert!(validate_profile(&p).is_err());
        let mut p = base();
        p.vm_taps = vec!["br-wan".into()];
        assert!(validate_profile(&p).is_err());
        let mut p = base();
        p.vm_taps = vec!["eth0".into()];
        assert!(validate_profile(&p).is_err());
        let mut p = base();
        p.bridge_macs[0].iface = "eth0".into();
        assert!(validate_profile(&p).is_err());
        let mut p = base();
        p.bridge_macs[0].mac = "01:00:5e:00:00:01".parse().expect("mac");
        assert!(validate_profile(&p).is_err());
        let mut p = base();
        p.addresses[0].iface = "lo".into();
        assert!(validate_profile(&p).is_err());
        let mut p = base();
        p.announce[0].ip = "192.168.1.2".parse().expect("ip");
        assert!(validate_profile(&p).is_err());
        let mut p = base();
        p.announce[0].mac = MacAddr::default();
        assert!(validate_profile(&p).is_err());
        let mut p = base();
        p.sysctls[0].key = "kernel.core_pattern".into();
        assert!(validate_profile(&p).is_err());
        let long = "n".repeat(65);
        for (iface, name) in [
            ("eth0", "LAN"),
            ("br-lan", ""),
            ("br-lan", "a\nb"),
            ("br-lan", long.as_str()),
        ] {
            let mut p = base();
            p.networks = vec![NetworkIface {
                iface: iface.into(),
                name: name.into(),
            }];
            assert!(validate_profile(&p).is_err(), "{iface} {name:?}");
        }
        let mut p = base();
        p.networks.push(p.networks[0].clone());
        assert!(validate_profile(&p).is_err(), "duplicate interface");
        let old: FallbackProfile =
            serde_json::from_str(r#"{"schema":1,"wan":{"mode":"dhcp"}}"#).expect("older profile");
        assert!(old.networks.is_empty() && validate_profile(&old).is_ok());
        let mut p = base();
        let pppoe =
            |user: &str, mtu, nic: Option<&str>, service: Option<&str>| FallbackWan::Pppoe {
                user: user.into(),
                mtu,
                nic: nic.map(str::to_owned),
                service: service.map(str::to_owned),
            };
        p.wan = pppoe("a b", None, None, None);
        assert!(validate_profile(&p).is_err());
        p.wan = pppoe("ab@isp", Some(9000), None, None);
        assert!(validate_profile(&p).is_err());
        p.wan = pppoe("ab@isp", Some(1492), None, None);
        assert!(validate_profile(&p).is_ok());
        p.wan = pppoe("ab@isp", None, Some("br-wan.7"), Some("isp-1"));
        assert!(validate_profile(&p).is_ok());
        p.wan = pppoe("ab@isp", None, Some("br-wan"), None);
        assert!(validate_profile(&p).is_ok());
        p.wan = pppoe("ab@isp", None, Some("br-lan.7"), None);
        assert!(validate_profile(&p).is_err());
        p.wan = pppoe("ab@isp", None, Some("eth0"), None);
        assert!(validate_profile(&p).is_err());
        p.wan = pppoe("ab@isp", None, None, Some("a\"b"));
        assert!(validate_profile(&p).is_err());
        assert!(check_pppoe_password("ok-pw").is_ok());
        assert!(check_pppoe_password("").is_err());
        assert!(check_pppoe_password("a\"b").is_err());
        assert!(check_pppoe_password("a\nb").is_err());
    }

    #[test]
    fn networkd_content() {
        let drop = "90-vopnsense-br-wan.network.d/50-vopnsense-fallback.conf";
        assert_eq!(
            validate_networkd_file(
                drop,
                "[Network]\nDHCP=ipv4\n[DHCPv4]\nClientIdentifier=duid\n"
            )
            .ok(),
            Some(None)
        );
        assert!(validate_networkd_file(drop, "[Match]\nName=eth0\n").is_err());
        assert!(validate_networkd_file(drop, "[Network]\nVLAN=eth0.5\n").is_err());
        let lan = "90-vopnsense-br-lan.network.d/50-vopnsense-fallback.conf";
        assert!(validate_networkd_file(lan, "[Network]\nVLAN=br-lan.20\n").is_ok());
        let nd = "90-vopnsense-fallback-br-lan.20.netdev";
        assert_eq!(
            validate_networkd_file(nd, "[NetDev]\nName=br-lan.20\nKind=vlan\n[VLAN]\nId=20\n").ok(),
            Some(Some("br-lan.20".to_owned()))
        );
        assert!(validate_networkd_file(nd, "[NetDev]\nName=br-lan.20\nKind=bridge\n").is_err());
        assert!(validate_networkd_file(nd, "[NetDev]\nName=br-lan\nKind=vlan\n").is_err());
        assert!(
            validate_networkd_file(
                nd,
                "[NetDev]\nName=br-lan.20\nKind=vlan\n[Bridge]\nSTP=no\n"
            )
            .is_err()
        );
        let nw = "90-vopnsense-fallback-br-lan.20.network";
        assert!(
            validate_networkd_file(
                nw,
                "[Match]\nName=br-lan.20\n[Network]\nAddress=10.0.20.1/24\n"
            )
            .is_ok()
        );
        assert!(validate_networkd_file(nw, "[Match]\nName=br-wan\n").is_err());
        assert!(validate_networkd_file(nw, "[Match]\nName=br-lan.20 br-lan\n").is_err());
        assert!(validate_networkd_file(nw, "[Match]\nMACAddress=02:00:00:00:00:01\n").is_err());
        assert!(validate_networkd_file(nw, "[Network]\nDHCP=yes\n").is_err());
        assert!(
            validate_networkd_file(nw, "[Match]\nName=br-lan.20\n[NetDev]\nKind=vlan\n").is_err()
        );
        let ppp = "90-vopnsense-fallback-vop-ppp0.network";
        assert!(
            validate_networkd_file(ppp, "[Match]\nName=vop-ppp0\n[Network]\nDHCP=ipv6\n").is_ok()
        );
        assert!(validate_networkd_file(ppp, "[Match]\nName=ppp0\n").is_err());
        assert!(validate_networkd_file(lan, "[BridgeVLAN]\nVLAN=20\n").is_ok());
    }

    #[test]
    fn active_record_validation() {
        let ok = ActiveFallback {
            profile_id: "r1".into(),
            prev_macs: vec![("br-wan".into(), "02:00:00:00:00:01".parse().expect("mac"))],
            prev_sysctls: vec![("net.ipv4.ip_forward".into(), "0".into())],
            addresses: vec![("br-lan.20".into(), "10.0.20.1/24".parse().expect("net"))],
            networkd_files: vec!["90-vopnsense-fallback-br-lan.20.netdev".into()],
            pppoe: false,
            vlan_devices: vec!["br-lan.20".into()],
            complete: true,
            bridge_restore: Some("table bridge vopnsense_bridge {\n}\n".into()),
            route_guard: Some(
                "table inet vopnsense_failclosed {\n chain forward { type filter hook forward priority -200; policy accept; }\n}\n"
                    .into(),
            ),
            sysctls: vec![(
                "net.ipv6.conf.br-lan.20.force_forwarding".into(),
                "1".into(),
            )],
            networks: vec![("br-lan.20".into(), "IoT".into())],
            prev_taps: vec![("vop-lan".into(), "br-lan".into())],
        };
        assert!(ok.validate().is_ok());
        for (tap, bridge) in [
            ("vop-lan", "virbr0"),
            ("br-wan", "br-lan"),
            ("vopmgmt0", "br-lan"),
            ("../x", "br-lan"),
        ] {
            let mut b = ok.clone();
            b.prev_taps = vec![(tap.into(), bridge.into())];
            assert!(b.validate().is_err(), "{tap} on {bridge}");
        }
        // a record of an earlier release has no taps
        let mut old = serde_json::to_value(&ok).expect("json");
        old.as_object_mut().expect("object").remove("prev_taps");
        let old: ActiveFallback = serde_json::from_value(old).expect("older record");
        assert!(old.prev_taps.is_empty() && old.validate().is_ok());
        assert_eq!(ok.wan_l3(), "br-wan");
        assert_eq!(ok.network_of("br-lan.20"), "IoT");
        assert_eq!(ok.network_of("br-lan"), "br-lan");
        let wan_vlan = ActiveFallback {
            vlan_devices: vec!["br-wan.7".into()],
            ..ok.clone()
        };
        assert_eq!(wan_vlan.wan_l3(), "br-wan.7");
        assert_eq!(
            ActiveFallback {
                pppoe: true,
                ..wan_vlan
            }
            .wan_l3(),
            "vop-ppp0"
        );
        let mut b = ok.clone();
        b.sysctls[0].0 = "kernel.panic".into();
        assert!(b.validate().is_err());
        let mut b = ok.clone();
        b.networks[0].0 = "eth0".into();
        assert!(b.validate().is_err());
        let mut b = ok.clone();
        b.profile_id = "../../etc".into();
        assert!(b.validate().is_err());
        let mut b = ok.clone();
        b.prev_macs[0].0 = "eth0".into();
        assert!(b.validate().is_err());
        let mut b = ok.clone();
        b.prev_sysctls[0].0 = "kernel.modprobe".into();
        assert!(b.validate().is_err());
        let mut b = ok.clone();
        b.addresses[0].0 = "lo".into();
        assert!(b.validate().is_err());
        let mut b = ok.clone();
        b.networkd_files[0] = "../x".into();
        assert!(b.validate().is_err());
        let mut b = ok.clone();
        b.vlan_devices[0] = "br-lan".into();
        assert!(b.validate().is_err());
        let mut b = ok.clone();
        b.route_guard = Some("delete table inet vopnsense_failclosed\n".into());
        assert!(
            b.validate()
                .is_err_and(|e| e.to_string().contains("does not declare"))
        );
        let mut b = ok.clone();
        b.route_guard = Some("table inet vopnsense_fallback {\n}\n".into());
        assert!(b.validate().is_err());
        let mut b = ok.clone();
        b.route_guard = None;
        assert!(b.validate().is_ok(), "records of older profiles");
        let old: ActiveFallback =
            serde_json::from_str(r#"{"profile_id":"r1","prev_macs":[],"prev_sysctls":[],"addresses":[],"networkd_files":[],"pppoe":false}"#)
                .expect("old record");
        assert_eq!(old.route_guard, None);
        let mut b = ok;
        b.bridge_restore = Some("table inet filter {\n}\n".into());
        assert!(b.validate().is_err());
    }

    #[test]
    fn pppd_options_golden() {
        let base = PppoeOptions {
            user: "user@isp",
            mtu: None,
            nic: None,
            service: None,
        };
        let o = pppd_options(base, &Secret::new("PW-EXAMPLE".into()));
        assert_eq!(o.expose(), include_str!("testdata/pppoe.options.golden"));
        assert!(o.expose().contains("mtu 1492\n"));
        assert!(o.expose().contains("hide-password\n"));
        assert!(o.expose().contains("ifname vop-ppp0\n"));
        assert!(!o.expose().contains("rp_pppoe_service"));
        assert_eq!(format!("{o:?}"), "***");
        let o = pppd_options(
            PppoeOptions {
                user: "u",
                mtu: Some(1480),
                nic: Some("br-wan.7"),
                service: Some("isp"),
            },
            &Secret::new("p".into()),
        );
        assert!(o.expose().contains("mru 1480\n"));
        assert!(
            o.expose()
                .contains("nic-br-wan.7\nrp_pppoe_service \"isp\"\nifname vop-ppp0\n")
        );
    }
}
