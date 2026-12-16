//! Requirements: PRE-001, NET-001, FAIL-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4207d09d-7256-4ca1-a9db-c7bc28418563
//!
//! Host IP forwarding and bridge netfilter facts and advisories (HW-04,
//! design 12.1).
//!
//! * libvirt networks that forward (NAT, route, open): starting one sets
//!   `net.ipv4.ip_forward=1`, which the kernel propagates to every
//!   interface's `forwarding`, and to `conf/default`, which the bridges
//!   activation creates (`br-wan`, `br-lan`) inherit. The networks come
//!   from `virsh -r net-list --all` and `net-dumpxml` (read-only socket)
//!   while `libvirtd.service` runs, otherwise from the directory listings
//!   `/etc/libvirt/qemu/networks/autostart/` and `/run/libvirt/network/`
//!   (the XML files there are root only, so the forward mode is unknown).
//! * `net.ipv4.ip_forward`, `net.ipv4.conf.default.forwarding` and
//!   `net.ipv6.conf.all.forwarding` (`/proc/sys`, readable).
//! * `br_netfilter`: when `/proc/sys/net/bridge` exists the module is
//!   loaded; `bridge-nf-call-{iptables,ip6tables,arptables}=1` makes
//!   bridged frames traverse the host's iptables/nftables hooks, so host
//!   firewall rules apply to the guest's LAN and WAN traffic. Design 12.1
//!   assumes it is not loaded.
//!
//! With forwarding on, fail-closed (FAIL-003) rests on the route guard
//! `inet vopnsense_failclosed` that activation loads and the boot-guard
//! unit reloads at boot (unprivileged discovery cannot see nft tables).
//!
//! vOPNsense's own fail-open fallback (design 13.3) turns IPv4 forwarding
//! on (and IPv6 forwarding with a PPPoE IPv6 WAN) to route the LAN through
//! the host. Its state record is root only, so [`fallback_interfaces`]
//! recognizes it from the NIC list: `vop-ppp0`, or a global address on
//! `br-wan`, `br-lan` or one of their VLAN devices (the topology gives the
//! bridges no host address; only the fallback adds them). While it is
//! active the forwarding findings are notes and say not to turn forwarding
//! off.

use std::collections::BTreeMap;
use std::io;

use serde::{Deserialize, Serialize};
use vop_contracts::api::{HostAdvisory, HostAdvisoryLevel};
use vop_contracts::names::{BRIDGE_LAN, BRIDGE_WAN, FALLBACK_PPP_IFACE};
use vop_contracts::privileged::{HostForwardingStatus, NFT_ROUTE_GUARD_TABLE};

use crate::advisories::advisory;
use crate::nics::HostNic;
use crate::services::{UnitState, unit};
use crate::source::{CommandRunner, CommandSpec, FileSource, tools};

/// `net.ipv4.ip_forward`.
pub const IPV4_FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";
/// What new interfaces inherit.
pub const IPV4_DEFAULT_FORWARDING: &str = "/proc/sys/net/ipv4/conf/default/forwarding";
/// IPv6 forwarding on all interfaces.
pub const IPV6_ALL_FORWARDING: &str = "/proc/sys/net/ipv6/conf/all/forwarding";
/// Present only while `br_netfilter` is loaded.
pub const BRIDGE_NF_DIR: &str = "/proc/sys/net/bridge";
/// The `bridge-nf-call-*` keys.
pub const BRIDGE_NF_KEYS: [&str; 3] = [
    "bridge-nf-call-iptables",
    "bridge-nf-call-ip6tables",
    "bridge-nf-call-arptables",
];
/// Autostart links of persistent libvirt networks (directory listing only).
pub const LIBVIRT_AUTOSTART_DIR: &str = "/etc/libvirt/qemu/networks/autostart";
/// Status files of active libvirt networks (directory listing only).
pub const LIBVIRT_RUN_DIR: &str = "/run/libvirt/network";
/// vOPNsense's own management network (isolated, never forwards).
pub const OWN_NETWORK: &str = "vopnsense-mgmt";
/// Id of the missing-route-guard warning ([`route_guard_advisories`]).
pub const ROUTE_GUARD_ID: &str = "forwarding.route_guard";

/// How the libvirt networks were found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LibvirtNetSource {
    /// `virsh -r net-list` and `net-dumpxml`.
    Virsh,
    /// Directory listings (forward mode unknown).
    Files,
    /// Not looked at (libvirt not installed or nothing found).
    #[default]
    None,
}

/// One libvirt network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibvirtNetwork {
    /// Network name.
    pub name: String,
    /// Running.
    pub active: bool,
    /// Started when libvirt starts.
    pub autostart: bool,
    /// Bridge device (`virbr0`), when the XML was readable.
    pub bridge: Option<String>,
    /// `<forward mode=...>`: `nat`, `route`, `open`, `bridge`, ...; `none`
    /// for an isolated network; `None` when unknown.
    pub forward_mode: Option<String>,
    /// Has an IPv6 `<ip>` (libvirt then turns IPv6 forwarding on as well).
    pub ipv6: Option<bool>,
}

impl LibvirtNetwork {
    /// Starting this network turns host IP forwarding on (or may: the mode
    /// is unknown).
    pub fn forwards(&self) -> bool {
        match self.forward_mode.as_deref() {
            None => true,
            Some(m) => matches!(m, "nat" | "route" | "open"),
        }
    }
}

/// Forwarding facts.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HostForwarding {
    /// `net.ipv4.ip_forward`.
    pub ipv4_forward: Option<bool>,
    /// `net.ipv4.conf.default.forwarding` (inherited by new interfaces).
    pub ipv4_default_forwarding: Option<bool>,
    /// `net.ipv6.conf.all.forwarding`.
    pub ipv6_all_forwarding: Option<bool>,
    /// `bridge-nf-call-*` values; `None` when `br_netfilter` is not loaded.
    pub bridge_nf_call: Option<BTreeMap<String, bool>>,
    /// libvirt networks.
    pub libvirt_networks: Vec<LibvirtNetwork>,
    /// Where they came from.
    pub libvirt_source: LibvirtNetSource,
    /// Facts that could not be read.
    pub notes: Vec<String>,
}

/// One row of `virsh net-list --all`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetListRow {
    /// Name.
    pub name: String,
    /// `active`.
    pub active: bool,
    /// `yes`.
    pub autostart: bool,
}

/// Parses `virsh net-list --all` (`Name State Autostart Persistent`
/// table). Rows that do not have at least three columns are skipped.
pub fn parse_virsh_net_list(text: &str) -> Vec<NetListRow> {
    text.lines()
        .map(str::split_whitespace)
        .map(Iterator::collect::<Vec<_>>)
        .filter(|c| c.len() >= 3 && c[0] != "Name" && !c[0].starts_with('-'))
        .map(|c| NetListRow {
            name: c[0].to_owned(),
            active: c[1] == "active",
            autostart: c[2] == "yes",
        })
        .collect()
}

/// Value of `attr='...'` or `attr="..."` inside one XML tag text.
fn xml_attr(tag: &str, attr: &str) -> Option<String> {
    for q in ['\'', '"'] {
        let key = format!("{attr}={q}");
        if let Some(i) = tag.find(&key) {
            let rest = &tag[i + key.len()..];
            return rest.find(q).map(|j| rest[..j].to_owned());
        }
    }
    None
}

/// The text of every `<name ...>` start tag in `xml`.
fn xml_tags<'a>(xml: &'a str, name: &str) -> Vec<&'a str> {
    let open = format!("<{name}");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find(&open) {
        let after = &rest[i + open.len()..];
        // `<forwarder` is not `<forward`.
        if after.starts_with(|c: char| c.is_whitespace() || c == '>' || c == '/') {
            let end = after.find('>').unwrap_or(after.len());
            out.push(&after[..end]);
        }
        rest = after;
    }
    out
}

/// Forward mode, bridge and IPv6 of a network from its XML
/// (`net-dumpxml`): no `<forward>` means `none` (isolated), `<forward>`
/// without `mode` means `nat`.
pub fn parse_network_xml(xml: &str) -> (String, Option<String>, bool) {
    let mode = match xml_tags(xml, "forward").first() {
        None => "none".to_owned(),
        Some(t) => xml_attr(t, "mode").unwrap_or_else(|| "nat".to_owned()),
    };
    let bridge = xml_tags(xml, "bridge")
        .first()
        .and_then(|t| xml_attr(t, "name"));
    let ipv6 = xml_tags(xml, "ip")
        .iter()
        .any(|t| xml_attr(t, "family").as_deref() == Some("ipv6"));
    (mode, bridge, ipv6)
}

/// A libvirt network name safe to pass as one argv element.
pub fn valid_network_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'+' | b'-'))
}

/// Reads a `/proc/sys` boolean: `NotFound` gives `None` silently, other
/// errors a note.
fn sysctl_bool(files: &dyn FileSource, path: &str, notes: &mut Vec<String>) -> Option<bool> {
    match files.read_to_string(path) {
        Ok(t) => match t.trim() {
            "0" => Some(false),
            "" => None,
            _ => Some(true),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            notes.push(format!("{path} could not be read: {e}"));
            None
        }
    }
}

fn networks_from_files(files: &dyn FileSource) -> Vec<LibvirtNetwork> {
    let names = |dir: &str, ext: &str| -> Vec<String> {
        files
            .read_dir(dir)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|n| n.strip_suffix(ext).map(str::to_owned))
            .collect()
    };
    let autostart = names(LIBVIRT_AUTOSTART_DIR, ".xml");
    let active = names(LIBVIRT_RUN_DIR, ".xml");
    let mut all: Vec<String> = autostart.iter().chain(active.iter()).cloned().collect();
    all.sort();
    all.dedup();
    all.into_iter()
        .map(|name| LibvirtNetwork {
            active: active.contains(&name),
            autostart: autostart.contains(&name),
            bridge: None,
            forward_mode: None,
            ipv6: None,
            name,
        })
        .collect()
}

/// `virsh -r -c qemu:///system <args>`.
fn virsh(args: &[&str]) -> CommandSpec {
    let mut a = vec!["-r", "-c", "qemu:///system"];
    a.extend_from_slice(args);
    CommandSpec::new(tools::VIRSH, &a)
}

async fn networks_from_virsh(
    commands: &dyn CommandRunner,
    notes: &mut Vec<String>,
) -> Option<Vec<LibvirtNetwork>> {
    let spec = virsh(&["net-list", "--all"]);
    let out = match commands.run(&spec).await {
        Ok(o) if o.success() => o.stdout,
        Ok(o) => {
            notes.push(format!(
                "{} failed: {}; libvirt networks read from {LIBVIRT_RUN_DIR} and {LIBVIRT_AUTOSTART_DIR}",
                spec.display(),
                o.error_summary()
            ));
            return None;
        }
        Err(e) => {
            notes.push(format!(
                "{}: {e}; libvirt networks read from {LIBVIRT_RUN_DIR} and {LIBVIRT_AUTOSTART_DIR}",
                spec.display()
            ));
            return None;
        }
    };
    let mut nets = Vec::new();
    for row in parse_virsh_net_list(&out) {
        let mut n = LibvirtNetwork {
            name: row.name.clone(),
            active: row.active,
            autostart: row.autostart,
            bridge: None,
            forward_mode: None,
            ipv6: None,
        };
        if (row.active || row.autostart) && row.name != OWN_NETWORK {
            if valid_network_name(&row.name) {
                let spec = virsh(&["net-dumpxml", row.name.as_str()]);
                match commands.run(&spec).await {
                    Ok(o) if o.success() => {
                        let (mode, bridge, ipv6) = parse_network_xml(&o.stdout);
                        n.forward_mode = Some(mode);
                        n.bridge = bridge;
                        n.ipv6 = Some(ipv6);
                    }
                    Ok(o) => notes.push(format!(
                        "libvirt network {}: forward mode unknown ({})",
                        row.name,
                        o.error_summary()
                    )),
                    Err(e) => notes.push(format!(
                        "libvirt network {}: forward mode unknown ({e})",
                        row.name
                    )),
                }
            } else {
                notes.push(format!(
                    "libvirt network {:?}: name not queried (unexpected characters); forward mode unknown",
                    row.name
                ));
            }
        }
        nets.push(n);
    }
    Some(nets)
}

/// Collects the forwarding facts. `virsh` runs only while
/// `libvirtd.service` is active, so the query cannot socket-activate a
/// stopped libvirt; otherwise the directory listings are used.
pub async fn collect(
    files: &dyn FileSource,
    commands: &dyn CommandRunner,
    units: &[UnitState],
) -> HostForwarding {
    let mut notes = Vec::new();
    let ipv4_forward = sysctl_bool(files, IPV4_FORWARD, &mut notes);
    let ipv4_default_forwarding = sysctl_bool(files, IPV4_DEFAULT_FORWARDING, &mut notes);
    let ipv6_all_forwarding = sysctl_bool(files, IPV6_ALL_FORWARDING, &mut notes);
    let bridge_nf_call = files.exists(BRIDGE_NF_DIR).then(|| {
        BRIDGE_NF_KEYS
            .iter()
            .filter_map(|k| {
                sysctl_bool(files, &format!("{BRIDGE_NF_DIR}/{k}"), &mut notes)
                    .map(|v| ((*k).to_owned(), v))
            })
            .collect::<BTreeMap<_, _>>()
    });
    let libvirtd_running = unit(units, "libvirtd.service").is_some_and(UnitState::active);
    let from_virsh = if libvirtd_running {
        networks_from_virsh(commands, &mut notes).await
    } else {
        None
    };
    let (libvirt_networks, libvirt_source) = match from_virsh {
        Some(n) => (n, LibvirtNetSource::Virsh),
        None => {
            let n = networks_from_files(files);
            let src = if n.is_empty() {
                LibvirtNetSource::None
            } else {
                LibvirtNetSource::Files
            };
            (n, src)
        }
    };
    HostForwarding {
        ipv4_forward,
        ipv4_default_forwarding,
        ipv6_all_forwarding,
        bridge_nf_call,
        libvirt_networks,
        libvirt_source,
        notes,
    }
}

/// Interfaces showing that vOPNsense's fail-open fallback is active: the
/// fallback's PPPoE link `vop-ppp0`, or `br-wan`, `br-lan` or one of their
/// VLAN devices (`br-lan.20`) with a global address. The host topology
/// gives the bridges no host address (`LinkLocalAddressing=no`, no DHCP);
/// only the fallback adds the LAN gateway and WAN addresses. Empty when
/// the fallback is not active (or vOPNsense is not activated).
pub fn fallback_interfaces(nics: &[HostNic]) -> Vec<String> {
    let bridge_device = |name: &str| {
        [BRIDGE_WAN, BRIDGE_LAN].iter().any(|b| {
            name == *b
                || name
                    .strip_prefix(b)
                    .is_some_and(|rest| rest.starts_with('.'))
        })
    };
    nics.iter()
        .filter(|n| {
            n.name == FALLBACK_PPP_IFACE
                || (bridge_device(&n.name) && n.addresses.iter().any(|a| a.scope == "global"))
        })
        .map(|n| n.name.clone())
        .collect()
}

/// True when the host topology is applied: `br-wan` or `br-lan` exists
/// (vOPNsense is activated). The route guard then keeps the host from
/// routing on the vOPNsense interfaces whatever the forwarding sysctls
/// say; whether it is loaded only the privileged helper can tell
/// ([`route_guard_advisories`]).
pub fn topology_applied(nics: &[HostNic]) -> bool {
    nics.iter()
        .any(|n| n.name == BRIDGE_WAN || n.name == BRIDGE_LAN)
}

/// What the route guard does, for the post-activation notes.
const ROUTE_GUARD_NOTE: &str = "vOPNsense's route guard (nftables table inet vopnsense_failclosed) keeps the host from routing to or from them while it is loaded; host discovery cannot see nftables tables, so the prerequisites view warns (forwarding.route_guard) when the privileged helper reports it missing";

/// Appends the forwarding advisories. `nics` is the host's interface list,
/// used to tell whether the fail-open fallback (which needs forwarding on)
/// is active ([`fallback_interfaces`]) and whether vOPNsense is activated
/// ([`topology_applied`]). Before activation, forwarding that the bridges
/// would inherit is a warning with a remedy for before activation. Once
/// the bridges exist it is a note: the route guard makes it harmless, and
/// a "before activation" remedy no longer applies.
pub fn advisories(f: &HostForwarding, nics: &[HostNic], out: &mut Vec<HostAdvisory>) {
    use HostAdvisoryLevel::{Note, Warning};
    let fallback = fallback_interfaces(nics);
    let fallback_text = fallback.join(", ");
    let activated = topology_applied(nics);
    for n in f
        .libvirt_networks
        .iter()
        .filter(|n| (n.active || n.autostart) && n.name != OWN_NETWORK && n.forwards())
    {
        let state = match (n.active, n.autostart) {
            (true, true) => "is active and starts automatically",
            (true, false) => "is active",
            _ => "starts automatically",
        };
        let what = match (&n.bridge, &n.forward_mode) {
            (Some(b), Some(m)) => format!(" ({b}, forward mode {m})"),
            (None, Some(m)) => format!(" (forward mode {m})"),
            _ => " (forward mode unknown: its definition is readable only by root)".to_owned(),
        };
        let v6 = if n.ipv6 == Some(true) {
            " and, for its IPv6 range, IPv6 forwarding"
        } else {
            ""
        };
        let remedy = if !fallback.is_empty() {
            format!(
                "Not now: vOPNsense's fail-open fallback is active (fallback interfaces: {fallback_text}) and routes the LAN through the host with forwarding on; do not destroy the network or turn forwarding off while it is active"
            )
        } else if activated {
            format!(
                "nothing to do while the route guard is loaded; if no other VM uses the network it can still be disabled (sudo virsh net-autostart --disable {0}; sudo virsh net-destroy {0}). Deactivate-and-restore puts back the ip_forward value captured at activation",
                n.name
            )
        } else {
            format!(
                "if no other VM uses it, before activation: sudo virsh net-autostart --disable {0}; sudo virsh net-destroy {0}; then, if nothing else on the host routes (Docker and LXD bridges do), sudo sysctl -w net.ipv4.ip_forward=0 (net-destroy does not turn forwarding off). Do it before activation: deactivate-and-restore puts back the value captured at activation",
                n.name
            )
        };
        out.push(advisory(
            &format!("forwarding.libvirt_network.{}", n.name),
            if activated { Note } else { Warning },
            "NET-001, FAIL-003",
            Some(&n.name),
            format!(
                "libvirt network '{}'{what} {state}: when libvirt starts it, it sets net.ipv4.ip_forward=1{v6}, which turns forwarding on for every interface, br-wan and br-lan included{}",
                n.name,
                if activated {
                    format!("; {ROUTE_GUARD_NOTE}")
                } else {
                    String::new()
                }
            ),
            Some(remedy),
        ));
    }
    let v4_on = f.ipv4_forward == Some(true) || f.ipv4_default_forwarding == Some(true);
    let v6_on = f.ipv6_all_forwarding == Some(true);
    if !fallback.is_empty() {
        // The fallback turned forwarding on (IPv4 always, IPv6 for a
        // PPPoE WAN with IPv6) and restores the captured values when it is
        // deactivated: report it, never ask to turn it off.
        for (on, id, family) in [
            (v4_on, "forwarding.ipv4_on", "IPv4"),
            (v6_on, "forwarding.ipv6_on", "IPv6"),
        ] {
            if on {
                out.push(advisory(
                    id,
                    Note,
                    "FAIL-004, FAIL-003",
                    None,
                    format!(
                        "{family} forwarding is on while vOPNsense's fail-open fallback is active (fallback interfaces: {fallback_text}): the fallback turned it on to route the LAN through the host and puts back the value captured before it when it is deactivated; do not turn forwarding off while the fallback is active"
                    ),
                    None,
                ));
            }
        }
    } else if v4_on && activated {
        out.push(advisory(
            "forwarding.ipv4_on",
            Note,
            "NET-001, FAIL-003",
            None,
            format!(
                "IPv4 forwarding is on (net.ipv4.ip_forward={}, net.ipv4.conf.default.forwarding={}), so br-wan and br-lan forward IPv4 as well; {ROUTE_GUARD_NOTE}",
                bit(f.ipv4_forward),
                bit(f.ipv4_default_forwarding)
            ),
            None,
        ));
    } else if v4_on {
        out.push(advisory(
            "forwarding.ipv4_on",
            Warning,
            "NET-001, FAIL-003",
            None,
            format!(
                "IPv4 forwarding is on (net.ipv4.ip_forward={}, net.ipv4.conf.default.forwarding={}): the bridges activation creates (br-wan, br-lan) inherit forwarding=1. vOPNsense's route guard (nftables table inet vopnsense_failclosed, loaded at activation, at boot, and when vopnsensed or the privileged helper starts) keeps the host from routing to or from them, so fail-closed holds, but only while that table stays loaded: a stop or restart of an active nftables.service (its ExecStop runs nft flush ruleset, whatever /etc/nftables.conf contains) removes it until vopnsensed restarts or the next boot",
                bit(f.ipv4_forward),
                bit(f.ipv4_default_forwarding)
            ),
            Some(
                "find what turns it on (a libvirt NAT network, Docker, LXD, a file in /etc/sysctl.d) and turn it off before activation; then sudo sysctl -w net.ipv4.ip_forward=0".into(),
            ),
        ));
    }
    if v6_on && fallback.is_empty() {
        out.push(if activated {
            advisory(
                "forwarding.ipv6_on",
                Note,
                "NET-001, FAIL-003",
                None,
                format!(
                    "IPv6 forwarding is on for every interface (net.ipv6.conf.all.forwarding=1), br-wan and br-lan included; {ROUTE_GUARD_NOTE}"
                ),
                None,
            )
        } else {
            advisory(
                "forwarding.ipv6_on",
                Warning,
                "NET-001, FAIL-003",
                None,
                "IPv6 forwarding is on for every interface (net.ipv6.conf.all.forwarding=1): the bridges activation creates (br-wan, br-lan) forward IPv6 on the host as well",
                Some(
                    "find what turns it on (a libvirt network with an IPv6 range, a file in /etc/sysctl.d) and turn it off before activation: sudo sysctl -w net.ipv6.conf.all.forwarding=0".into(),
                ),
            )
        });
    }
    if let Some(calls) = &f.bridge_nf_call {
        let on: Vec<&str> = calls
            .iter()
            .filter(|(_, v)| **v)
            .map(|(k, _)| k.as_str())
            .collect();
        if on.is_empty() {
            out.push(advisory(
                "forwarding.br_netfilter",
                Note,
                "NET-001",
                Some("br_netfilter"),
                "the br_netfilter module is loaded with bridge-nf-call-* off: bridged frames do not pass the host's iptables/nftables hooks",
                None,
            ));
        } else {
            out.push(advisory(
                "forwarding.br_netfilter",
                Warning,
                "NET-001, NET-007",
                Some("br_netfilter"),
                format!(
                    "the br_netfilter module is loaded with {}=1: bridged LAN and WAN frames pass the host's iptables/nftables forward hooks, so host firewall rules (for example ufw's FORWARD policy DROP, Docker's rules) apply to the guest's traffic (design 12.1 assumes br_netfilter is not loaded)",
                    on.join("=1, ")
                ),
                Some(
                    "if nothing needs it (Docker does), unload it before activation: sudo modprobe -r br_netfilter; otherwise set net.bridge.bridge-nf-call-iptables=0, net.bridge.bridge-nf-call-ip6tables=0 and net.bridge.bridge-nf-call-arptables=0 in a file in /etc/sysctl.d".into(),
                ),
            ));
        }
    }
}

/// The route guard as the privileged helper reports it
/// (`HostForwardingStatus`; unprivileged discovery cannot see nftables
/// tables). The controller adds this while vOPNsense is activated: a
/// warning when `inet vopnsense_failclosed` is not loaded and the fail-open
/// fallback, which removes it on purpose while it routes, is not loaded
/// either.
pub fn route_guard_advisories(s: &HostForwardingStatus, out: &mut Vec<HostAdvisory>) {
    if s.route_guard_loaded || s.fallback_loaded {
        return;
    }
    out.push(advisory(
        ROUTE_GUARD_ID,
        HostAdvisoryLevel::Warning,
        "FAIL-003",
        Some(&format!("inet {NFT_ROUTE_GUARD_TABLE}")),
        format!(
            "the route guard (nftables table inet {NFT_ROUTE_GUARD_TABLE}) is not loaded: with IPv4 or IPv6 forwarding on (a libvirt NAT network turns it on), nothing keeps the host from routing to or from br-wan, br-lan, their VLAN devices, vop-ppp0 and vopmgmt0, and recovery's fail-closed check depends on the forwarding sysctls again. Typical causes: a stop or restart of nftables.service (`nft flush ruleset`), or an installation activated before the route guard existed"
        ),
        Some(
            "sudo systemctl restart vopnsensed.service: the controller loads the route guard when it starts (not while the fail-open fallback is active). Do not restart vopnsense-privileged.service for this while the VM runs: its start loads the boot guard as well, which drops all bridged LAN and WAN traffic until the VM is started again".into(),
        ),
    ));
}

fn bit(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "1",
        Some(false) => "0",
        None => "unknown",
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::services::parse_systemctl_show;
    use crate::source::{CommandOutput, FakeCommands, FakeFiles};

    const NET_LIST: &str = include_str!("../tests/fixtures/virsh-net-list.ms-a2");
    const NET_DEFAULT: &str = include_str!("../tests/fixtures/virsh-net-dumpxml.default");
    const SHOW: &str = include_str!("../tests/fixtures/systemctl-show.txt");

    pub(crate) fn ms_a2_files(f: FakeFiles) -> FakeFiles {
        f.file(IPV4_FORWARD, "1\n")
            .file(IPV4_DEFAULT_FORWARDING, "1\n")
            .file(IPV6_ALL_FORWARDING, "0\n")
            .link(
                "/etc/libvirt/qemu/networks/autostart/default.xml",
                "/etc/libvirt/qemu/networks/default.xml",
            )
            .file("/run/libvirt/network/default.xml", "")
            .file("/run/libvirt/network/default.pid", "1234\n")
            .file("/run/libvirt/network/driver.pid", "1000\n")
    }

    pub(crate) fn ms_a2_commands(c: FakeCommands) -> FakeCommands {
        c.ok(
            "/usr/bin/virsh -r -c qemu:///system net-list --all",
            NET_LIST,
        )
        .ok(
            "/usr/bin/virsh -r -c qemu:///system net-dumpxml default",
            NET_DEFAULT,
        )
    }

    fn units() -> Vec<UnitState> {
        parse_systemctl_show(SHOW)
    }

    fn eval(f: &HostForwarding) -> Vec<HostAdvisory> {
        let mut out = Vec::new();
        advisories(f, &[], &mut out);
        out
    }

    #[test]
    fn parsers() {
        let rows = parse_virsh_net_list(NET_LIST);
        assert_eq!(
            rows,
            vec![NetListRow {
                name: "default".into(),
                active: true,
                autostart: true
            }]
        );
        assert!(parse_virsh_net_list(" Name State Autostart Persistent\n----\n\n").is_empty());
        let rows = parse_virsh_net_list(" vopnsense-mgmt   inactive   no   yes\n");
        assert!(!rows[0].active && !rows[0].autostart);

        assert_eq!(
            parse_network_xml(NET_DEFAULT),
            ("nat".into(), Some("virbr0".into()), false)
        );
        let own = "<network><name>vopnsense-mgmt</name><bridge name='vopmgmt0'/><dns enable='no'/><ip address='10.255.253.1' netmask='255.255.255.252'/></network>";
        assert_eq!(
            parse_network_xml(own),
            ("none".into(), Some("vopmgmt0".into()), false)
        );
        let routed = "<network><forward mode=\"route\" dev=\"eth0\"/><bridge name=\"virbr1\"/><ip family=\"ipv6\" address=\"fd00::1\" prefix=\"64\"/></network>";
        assert_eq!(
            parse_network_xml(routed),
            ("route".into(), Some("virbr1".into()), true)
        );
        assert_eq!(
            parse_network_xml("<network><forward/></network>").0,
            "nat",
            "a bare <forward/> is NAT"
        );
        assert_eq!(
            parse_network_xml("<network><dns><forwarder addr='1.1.1.1'/></dns></network>").0,
            "none"
        );
        assert!(valid_network_name("default") && valid_network_name("lab_1.v6+x-y"));
        assert!(!valid_network_name("-x") && !valid_network_name("a b") && !valid_network_name(""));
        assert!(!valid_network_name(&"a".repeat(65)));
    }

    #[tokio::test]
    async fn ms_a2_default_network_and_ip_forward() {
        let cmds = ms_a2_commands(FakeCommands::new());
        let f = collect(&ms_a2_files(FakeFiles::new()), &cmds, &units()).await;
        assert_eq!(f.libvirt_source, LibvirtNetSource::Virsh);
        assert_eq!(
            f.libvirt_networks,
            vec![LibvirtNetwork {
                name: "default".into(),
                active: true,
                autostart: true,
                bridge: Some("virbr0".into()),
                forward_mode: Some("nat".into()),
                ipv6: Some(false),
            }]
        );
        assert_eq!(
            (
                f.ipv4_forward,
                f.ipv4_default_forwarding,
                f.ipv6_all_forwarding
            ),
            (Some(true), Some(true), Some(false))
        );
        assert!(f.bridge_nf_call.is_none(), "br_netfilter not loaded");
        assert!(f.notes.is_empty(), "{:?}", f.notes);
        let a = eval(&f);
        let ids: Vec<_> = a.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["forwarding.libvirt_network.default", "forwarding.ipv4_on"]
        );
        assert!(
            a.iter()
                .all(|x| x.level == HostAdvisoryLevel::Warning && !x.ack_required)
        );
        assert!(a[0].message.contains("virbr0, forward mode nat"));
        assert!(a[0].message.contains("is active and starts automatically"));
        assert!(
            a[0].remedy
                .as_deref()
                .is_some_and(|r| r.contains("virsh net-autostart --disable default"))
        );
        assert_eq!(a[0].subject.as_deref(), Some("default"));
        // read-only socket only
        assert!(
            cmds.calls()
                .iter()
                .all(|c| c.starts_with("/usr/bin/virsh -r "))
        );
    }

    #[tokio::test]
    async fn files_fallback_without_libvirtd() {
        let mut u = units();
        let l = u
            .iter_mut()
            .find(|x| x.id == "libvirtd.service")
            .expect("unit");
        l.active_state = "inactive".into();
        let cmds = ms_a2_commands(FakeCommands::new());
        let f = collect(&ms_a2_files(FakeFiles::new()), &cmds, &u).await;
        assert!(
            cmds.calls().is_empty(),
            "no virsh while libvirtd is stopped"
        );
        assert_eq!(f.libvirt_source, LibvirtNetSource::Files);
        assert_eq!(f.libvirt_networks.len(), 1);
        assert_eq!(f.libvirt_networks[0].forward_mode, None);
        assert!(f.libvirt_networks[0].forwards(), "unknown mode counts");
        let a = eval(&f);
        assert!(a[0].message.contains("forward mode unknown"));
        // virsh failure: files as well, with a note
        let cmds = FakeCommands::new().respond(
            "/usr/bin/virsh -r -c qemu:///system net-list --all",
            Ok(CommandOutput::failed(1, "error: failed to connect")),
        );
        let f = collect(&ms_a2_files(FakeFiles::new()), &cmds, &units()).await;
        assert_eq!(f.libvirt_source, LibvirtNetSource::Files);
        assert_eq!(f.notes.len(), 1);
        assert!(f.notes[0].contains("failed to connect"));
    }

    #[tokio::test]
    async fn own_and_isolated_networks_and_bad_names() {
        let list = " Name             State      Autostart   Persistent\n---\n vopnsense-mgmt   active     yes         yes\n iso              active     no          yes\n we!rd            active     no          yes\n off              inactive   no          yes\n";
        let cmds = FakeCommands::new()
            .ok("/usr/bin/virsh -r -c qemu:///system net-list --all", list)
            .ok(
                "/usr/bin/virsh -r -c qemu:///system net-dumpxml iso",
                "<network><name>iso</name><bridge name='virbr9'/></network>",
            );
        let files = FakeFiles::new()
            .file(IPV4_FORWARD, "0\n")
            .file(IPV4_DEFAULT_FORWARDING, "0\n");
        let f = collect(&files, &cmds, &units()).await;
        assert_eq!(f.libvirt_networks.len(), 4);
        assert_eq!(f.notes.len(), 1, "{:?}", f.notes);
        assert!(f.notes[0].contains("not queried"));
        assert!(!cmds.calls().iter().any(|c| c.contains("vopnsense-mgmt")));
        let a = eval(&f);
        // the weird name has an unknown mode: warned, nothing else.
        let ids: Vec<_> = a.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(ids, vec!["forwarding.libvirt_network.we!rd"]);
    }

    #[tokio::test]
    async fn br_netfilter_and_ipv6() {
        let files = FakeFiles::new()
            .file(IPV4_FORWARD, "0\n")
            .file(IPV6_ALL_FORWARDING, "1\n")
            .file("/proc/sys/net/bridge/bridge-nf-call-iptables", "1\n")
            .file("/proc/sys/net/bridge/bridge-nf-call-ip6tables", "1\n")
            .file("/proc/sys/net/bridge/bridge-nf-call-arptables", "0\n")
            .error(IPV4_DEFAULT_FORWARDING, io::ErrorKind::PermissionDenied);
        let f = collect(&files, &FakeCommands::new(), &[]).await;
        assert_eq!(f.libvirt_source, LibvirtNetSource::None);
        assert_eq!(f.notes.len(), 1);
        let a = eval(&f);
        let ids: Vec<_> = a.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(ids, vec!["forwarding.ipv6_on", "forwarding.br_netfilter"]);
        assert_eq!(a[1].level, HostAdvisoryLevel::Warning);
        assert!(
            a[1].message
                .contains("bridge-nf-call-ip6tables=1, bridge-nf-call-iptables=1")
        );
        // loaded with every call off: a note
        let files = FakeFiles::new()
            .file("/proc/sys/net/bridge/bridge-nf-call-iptables", "0\n")
            .file("/proc/sys/net/bridge/bridge-nf-call-ip6tables", "0\n");
        let f = collect(&files, &FakeCommands::new(), &[]).await;
        let a = eval(&f);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].level, HostAdvisoryLevel::Note);
        // nothing readable: nothing reported
        let f = collect(&FakeFiles::new(), &FakeCommands::new(), &[]).await;
        assert_eq!(f, HostForwarding::default());
        assert!(eval(&f).is_empty());
    }

    /// The appliance NICs plus `br-wan` and `br-lan` as activation leaves
    /// them (no host address).
    fn activated_nics() -> Vec<HostNic> {
        use crate::nics::read_sysfs_nics;
        use crate::nics::tests::{appliance_files, appliance_probe};
        let mut n = read_sysfs_nics(&appliance_files(), &appliance_probe()).expect("nics");
        let virbr0 = n
            .iter()
            .find(|x| x.name == "virbr0")
            .expect("virbr0")
            .clone();
        for name in [BRIDGE_WAN, BRIDGE_LAN] {
            let mut b = virbr0.clone();
            b.name = name.into();
            b.addresses.clear();
            b.lower.clear();
            n.push(b);
        }
        n
    }

    fn global(addr: &str) -> crate::nics::IfAddress {
        crate::nics::IfAddress {
            address: addr.parse().expect("ip"),
            prefix_len: 24,
            scope: "global".into(),
            dynamic: false,
        }
    }

    #[tokio::test]
    async fn fail_open_fallback_needs_forwarding() {
        let cmds = ms_a2_commands(FakeCommands::new());
        let mut files = ms_a2_files(FakeFiles::new());
        files = files.file(IPV6_ALL_FORWARDING, "1\n");
        let f = collect(&files, &cmds, &units()).await;
        // Before activation (no bridges): warnings with remedies for
        // before activation.
        let mut out = Vec::new();
        let before: Vec<HostNic> = activated_nics()
            .into_iter()
            .filter(|n| n.name != BRIDGE_WAN && n.name != BRIDGE_LAN)
            .collect();
        assert!(!topology_applied(&before));
        advisories(&f, &before, &mut out);
        let ids: Vec<_> = out.iter().map(|x| (x.id.as_str(), x.level)).collect();
        assert_eq!(
            ids,
            vec![
                (
                    "forwarding.libvirt_network.default",
                    HostAdvisoryLevel::Warning
                ),
                ("forwarding.ipv4_on", HostAdvisoryLevel::Warning),
                ("forwarding.ipv6_on", HostAdvisoryLevel::Warning),
            ]
        );
        assert!(out.iter().all(|a| {
            a.remedy
                .as_deref()
                .is_some_and(|r| r.contains("before activation"))
        }));
        // Activated, normal operation (bridges without host addresses):
        // the route guard makes forwarding harmless and a remedy "before
        // activation" no longer applies, so these are notes that point at
        // the controller's route guard warning instead of staying
        // warnings forever.
        let mut nics = activated_nics();
        assert!(topology_applied(&nics));
        assert!(fallback_interfaces(&nics).is_empty());
        let mut out = Vec::new();
        advisories(&f, &nics, &mut out);
        let ids: Vec<_> = out.iter().map(|x| (x.id.as_str(), x.level)).collect();
        assert_eq!(
            ids,
            vec![
                (
                    "forwarding.libvirt_network.default",
                    HostAdvisoryLevel::Note
                ),
                ("forwarding.ipv4_on", HostAdvisoryLevel::Note),
                ("forwarding.ipv6_on", HostAdvisoryLevel::Note),
            ]
        );
        for a in &out {
            assert!(a.message.contains("forwarding.route_guard"), "{a:?}");
            assert!(
                !a.remedy
                    .as_deref()
                    .unwrap_or_default()
                    .contains("before activation"),
                "{a:?}"
            );
        }
        assert!(
            out[0]
                .remedy
                .as_deref()
                .is_some_and(|r| r.contains("nothing to do while the route guard is loaded"))
        );
        assert!(out[1].remedy.is_none() && out[2].remedy.is_none());
        // Fail-open: the fallback put the LAN gateway address on br-lan.
        // Forwarding is expected; nothing tells the operator to turn it off.
        nics.iter_mut()
            .find(|x| x.name == BRIDGE_LAN)
            .expect("br-lan")
            .addresses = vec![global("192.168.1.1")];
        assert_eq!(fallback_interfaces(&nics), vec![BRIDGE_LAN]);
        let mut out = Vec::new();
        advisories(&f, &nics, &mut out);
        let ids: Vec<_> = out.iter().map(|x| (x.id.as_str(), x.level)).collect();
        assert_eq!(
            ids,
            vec![
                (
                    "forwarding.libvirt_network.default",
                    HostAdvisoryLevel::Note
                ),
                ("forwarding.ipv4_on", HostAdvisoryLevel::Note),
                ("forwarding.ipv6_on", HostAdvisoryLevel::Note),
            ]
        );
        for a in &out[1..] {
            assert!(
                a.message
                    .contains("fail-open fallback is active (fallback interfaces: br-lan)")
            );
            assert!(a.message.contains("do not turn forwarding off"));
            assert!(a.remedy.is_none(), "{a:?}");
            assert!(!a.message.contains("sysctl -w"));
        }
        assert!(
            out[0]
                .remedy
                .as_deref()
                .is_some_and(|r| r.contains("Not now: vOPNsense's fail-open fallback is active"))
        );
        // Which interfaces count: the bridges and their VLAN devices with a
        // global address, and the fallback's PPPoE link.
        let mut n = activated_nics();
        let mut vlan = n
            .iter()
            .find(|x| x.name == BRIDGE_LAN)
            .expect("br-lan")
            .clone();
        vlan.name = "br-lan.20".into();
        vlan.addresses = vec![global("192.168.20.1")];
        let mut other = vlan.clone();
        other.name = "br-lanx".into();
        let mut link_local = vlan.clone();
        link_local.name = BRIDGE_WAN.into();
        link_local.addresses[0].scope = "link".into();
        let mut ppp = vlan.clone();
        ppp.name = FALLBACK_PPP_IFACE.into();
        ppp.addresses.clear();
        n.retain(|x| x.name != BRIDGE_WAN);
        n.extend([vlan, other, link_local, ppp]);
        assert_eq!(
            fallback_interfaces(&n),
            vec!["br-lan.20", FALLBACK_PPP_IFACE]
        );
    }

    #[test]
    fn route_guard_from_the_helper_status() {
        let status = |route_guard: bool, fallback: bool| HostForwardingStatus {
            route_guard_loaded: route_guard,
            fallback_loaded: fallback,
            ..HostForwardingStatus::default()
        };
        let eval = |s: &HostForwardingStatus| {
            let mut out = Vec::new();
            route_guard_advisories(s, &mut out);
            out
        };
        assert!(eval(&status(true, false)).is_empty());
        // fail-open removes the guard on purpose while it routes
        assert!(eval(&status(false, true)).is_empty());
        let a = eval(&status(false, false));
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].id, ROUTE_GUARD_ID);
        assert_eq!(a[0].level, HostAdvisoryLevel::Warning);
        assert_eq!(a[0].subject.as_deref(), Some("inet vopnsense_failclosed"));
        assert!(a[0].message.contains("is not loaded"));
        let r = a[0].remedy.as_deref().expect("remedy");
        // never the helper restart: it would load the boot guard as well
        assert!(r.contains("restart vopnsensed.service"), "{r}");
        assert!(
            r.contains("Do not restart vopnsense-privileged.service"),
            "{r}"
        );
    }
}
