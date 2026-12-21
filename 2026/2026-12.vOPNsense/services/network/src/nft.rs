//! Requirements: NET-001, NET-007, NET-008, FAIL-003, FAIL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4201041e-2243-4983-b205-20d06d711f4c
//!
//! nftables rulesets owned by vOPNsense. Every ruleset is a complete,
//! atomic replacement of one `vopnsense_*` table (`table X {}` + `delete
//! table X` + the new definition, so loading is idempotent whether or not
//! the table exists) and passes the privileged allowlist grammar
//! ([`vop_contracts::privileged::validate_ruleset`]) before it is
//! returned.
//!
//! * `bridge vopnsense_bridge` (design 12.1): on `br-wan`/`br-lan` only
//!   {physical NIC <-> VM tap} is forwarded; everything else on those
//!   bridges, including host-originated or host-bound frames, is dropped.
//!   Other bridges on the host are not affected.
//! * `bridge vopnsense_boot_guard` (design 4.2): drops every bridged frame
//!   to or from the physical NICs until enforcement exists (FAIL-003).
//! * `inet vopnsense_fallback` (design 13.3, FAIL-004): the fail-open
//!   router policy.
//! * `inet vopnsense_failclosed`, the route guard (design 12.1, FAIL-003,
//!   approval-exempt): a forward hook that drops every routed packet
//!   entering or leaving `br-wan`, `br-lan`, their VLAN devices,
//!   `vop-ppp0` or `vopmgmt0`. It is loaded at activation and stays loaded
//!   in normal operation and fail-closed; only the fail-open fallback
//!   removes it while it routes. With `br_netfilter` off (enforced by the
//!   helper's `ApplyHostTopology`), bridged frames never reach the inet
//!   forward hook, so the guard stops only host routing, whatever the
//!   forwarding sysctls say: a libvirt NAT network that turns
//!   `net.ipv4.ip_forward` on also turns on forwarding on every interface,
//!   the vOPNsense bridges included.

use crate::error::{NetworkError, Result};
use crate::files::GENERATED_HEADER;
use crate::model::{
    BR_LAN, BR_WAN, HostNics, MGMT_BRIDGE, PPP_IFNAME, ProtectedNet, TAP_LAN, TAP_WAN, nat_sources,
    protected_nets, wan_has_v6, wan_ifaces,
};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::net::IpAddr;
use vop_contracts::privileged::{PrivOp, validate_bridge_port, validate_ruleset};
use vop_domain::config::{DesiredConfig, PortForward, Wan6, WanMode};
use vop_domain::network::{PortRange, Proto};

/// Bridge confinement table.
pub const TABLE_BRIDGE: &str = "vopnsense_bridge";
/// Boot guard table (approval-exempt, design 8).
pub const TABLE_BOOT_GUARD: &str = vop_contracts::privileged::NFT_BOOT_GUARD_TABLE;
/// Fail-open fallback table.
pub const TABLE_FALLBACK: &str = "vopnsense_fallback";
/// Route guard table (`inet`, approval-exempt, design 8 and 12.1).
pub const TABLE_ROUTE_GUARD: &str = vop_contracts::privileged::NFT_ROUTE_GUARD_TABLE;
/// Maximum ports a port forward with a shifted range expands to.
pub const MAX_EXPANDED_PORTS: u32 = 256;

/// nftables address family of a vOPNsense table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NftFamily {
    /// `inet` (IPv4 + IPv6).
    Inet,
    /// `bridge`.
    Bridge,
}

impl NftFamily {
    /// Keyword.
    pub fn as_str(self) -> &'static str {
        match self {
            NftFamily::Inet => "inet",
            NftFamily::Bridge => "bridge",
        }
    }
}

/// A validated ruleset for one table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftTable {
    /// Family.
    pub family: NftFamily,
    /// Table name (`vopnsense_*`).
    pub name: String,
    /// Complete ruleset text for `nft -f`.
    pub ruleset: String,
}

impl NftTable {
    /// Builds the atomic replacement ruleset around `body` (the `table`
    /// block, or empty for a removal) and validates it.
    fn build(family: NftFamily, name: &str, purpose: &str, body: &str) -> Result<Self> {
        let f = family.as_str();
        let mut ruleset = format!(
            "{GENERATED_HEADER}\n# {purpose}\ntable {f} {name} {{\n}}\ndelete table {f} {name}\n"
        );
        ruleset.push_str(body);
        validate_ruleset(name, &ruleset).map_err(|e| NetworkError::RulesetRejected {
            table: name.to_owned(),
            reason: e.to_string(),
        })?;
        Ok(NftTable {
            family,
            name: name.to_owned(),
            ruleset,
        })
    }

    /// A ruleset that removes the table (idempotent: succeeds whether or
    /// not it exists).
    pub fn removal(family: NftFamily, name: &str) -> Result<Self> {
        NftTable::build(family, name, "remove the table", "")
    }

    /// Re-validates the ruleset with the privileged grammar.
    pub fn validate(&self) -> Result<()> {
        validate_ruleset(&self.name, &self.ruleset).map_err(|e| NetworkError::RulesetRejected {
            table: self.name.clone(),
            reason: e.to_string(),
        })
    }

    /// The privileged operation that loads this ruleset.
    pub fn priv_op(&self) -> PrivOp {
        PrivOp::NftApply {
            table: self.name.clone(),
            ruleset: self.ruleset.clone(),
        }
    }
}

/// Small indented text builder.
struct Text {
    out: String,
    depth: usize,
}

impl Text {
    fn new() -> Self {
        Text {
            out: String::new(),
            depth: 0,
        }
    }
    fn line(&mut self, l: impl AsRef<str>) {
        for _ in 0..self.depth {
            self.out.push('\t');
        }
        self.out.push_str(l.as_ref());
        self.out.push('\n');
    }
    fn open(&mut self, l: impl AsRef<str>) {
        self.line(format!("{} {{", l.as_ref()));
        self.depth += 1;
    }
    fn close(&mut self) {
        self.depth = self.depth.saturating_sub(1);
        self.line("}");
    }
}

fn q(name: &str) -> String {
    format!("\"{name}\"")
}

/// `"a"` or `{ "a", "b" }`.
fn set_of<S: AsRef<str>>(names: &[S]) -> String {
    match names {
        [one] => q(one.as_ref()),
        many => format!(
            "{{ {} }}",
            many.iter()
                .map(|n| q(n.as_ref()))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// `80`, `80-90` or `{ 80, 443 }`.
fn ports_of(ports: &[PortRange]) -> String {
    let items: Vec<String> = ports.iter().map(ToString::to_string).collect();
    match items.as_slice() {
        [one] => one.clone(),
        many => format!("{{ {} }}", many.join(", ")),
    }
}

/// Transport match prefix up to (and including) `dport`.
fn dport_match(proto: Proto) -> Option<&'static str> {
    match proto {
        Proto::Tcp => Some("tcp dport"),
        Proto::Udp => Some("udp dport"),
        Proto::TcpUdp => Some("meta l4proto { tcp, udp } th dport"),
        Proto::Any => None,
    }
}

/// Protocol-only match (no ports).
fn l4_only(proto: Proto) -> &'static str {
    match proto {
        Proto::Tcp => "meta l4proto tcp",
        Proto::Udp => "meta l4proto udp",
        Proto::TcpUdp | Proto::Any => "meta l4proto { tcp, udp }",
    }
}

/// Only identifiers that are safe inside an nft comment are used.
fn safe_id(id: &str) -> Option<&str> {
    let ok = !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'));
    ok.then_some(id)
}

fn comment(prefix: &str, id: &str) -> String {
    safe_id(id)
        .map(|i| format!(" comment \"vop:{prefix}:{i}\""))
        .unwrap_or_default()
}

/// Normal-operation bridge confinement (design 12.1). `probe_port` is the
/// optional host-side veth of the `vopnsense-probe` namespace (design
/// 13.1); it may exchange only ARP and IPv6 neighbor discovery with the VM
/// LAN tap.
pub fn bridge_table(nics: &HostNics, probe_port: Option<&str>) -> Result<NftTable> {
    bridge_table_with_client(nics, probe_port, false)
}

/// The fallback must restore the same isolation as normal operation. The
/// client may exchange untagged IPv4 and ARP only with the guest LAN tap.
pub(crate) fn bridge_table_with_client(
    nics: &HostNics,
    probe_port: Option<&str>,
    client: bool,
) -> Result<NftTable> {
    let bridges = [BR_WAN, BR_LAN];
    let mut t = Text::new();
    t.open(format!("table bridge {TABLE_BRIDGE}"));
    t.open("chain forward");
    t.line("type filter hook forward priority filter; policy accept;");
    t.line(format!("meta ibrname != {} accept", set_of(&bridges)));
    for (phys, tap) in [(&nics.wan, TAP_WAN), (&nics.lan, TAP_LAN)] {
        t.line(format!("iifname {} oifname {} accept", q(phys), q(tap)));
        t.line(format!("iifname {} oifname {} accept", q(tap), q(phys)));
    }
    if client {
        let peer = vop_contracts::names::HOST_CLIENT_PEER;
        for (a, b) in [(peer, TAP_LAN), (TAP_LAN, peer)] {
            t.line(format!(
                "iifname {} oifname {} ether type {{ ip, arp }} accept",
                q(a),
                q(b)
            ));
        }
    }
    if let Some(p) = probe_port {
        validate_bridge_port(p).map_err(|_| NetworkError::InvalidInterface(p.to_owned()))?;
        for (a, b) in [(p, TAP_LAN), (TAP_LAN, p)] {
            t.line(format!(
                "iifname {} oifname {} ether type arp accept",
                q(a),
                q(b)
            ));
            t.line(format!(
                "iifname {} oifname {} icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} accept",
                q(a),
                q(b)
            ));
        }
    }
    t.line("counter drop");
    t.close();
    t.open("chain input");
    t.line("type filter hook input priority filter; policy accept;");
    t.line(format!("meta ibrname {} counter drop", set_of(&bridges)));
    t.close();
    t.open("chain output");
    t.line("type filter hook output priority filter; policy accept;");
    t.line(format!("meta obrname {} counter drop", set_of(&bridges)));
    t.close();
    t.close();
    NftTable::build(
        NftFamily::Bridge,
        TABLE_BRIDGE,
        if client {
            "Bridge confinement with an isolated IPv4 host client on the LAN tap."
        } else {
            "Bridge confinement: br-wan/br-lan forward only physical NIC <-> VM tap (design 12.1)."
        },
        &t.out,
    )
}

/// Bridge table variant loaded during fail-open: nothing is bridged on
/// `br-wan`/`br-lan` (the VM taps are gone and the host routes), while
/// frames to and from the host are allowed so the host can act as the
/// gateway (design 13.3).
pub fn bridge_table_fallback() -> Result<NftTable> {
    let bridges = [BR_WAN, BR_LAN];
    let mut t = Text::new();
    t.open(format!("table bridge {TABLE_BRIDGE}"));
    t.open("chain forward");
    t.line("type filter hook forward priority filter; policy accept;");
    t.line(format!("meta ibrname != {} accept", set_of(&bridges)));
    t.line("counter drop");
    t.close();
    t.close();
    NftTable::build(
        NftFamily::Bridge,
        TABLE_BRIDGE,
        "Fail-open: no bridging on br-wan/br-lan; the host routes (design 13.3).",
        &t.out,
    )
}

/// Boot guard (design 4.2): drops bridged frames to and from the physical
/// NICs at a priority ahead of the confinement table.
pub fn boot_guard_on(nics: &HostNics) -> Result<NftTable> {
    let phys = [nics.wan.as_str(), nics.lan.as_str()];
    let mut t = Text::new();
    t.open(format!("table bridge {TABLE_BOOT_GUARD}"));
    t.open("chain forward");
    t.line("type filter hook forward priority -200; policy accept;");
    t.line(format!("iifname {} counter drop", set_of(&phys)));
    t.line(format!("oifname {} counter drop", set_of(&phys)));
    t.close();
    t.close();
    NftTable::build(
        NftFamily::Bridge,
        TABLE_BOOT_GUARD,
        "Boot guard: nothing is bridged to or from the physical NICs before enforcement exists (FAIL-003).",
        &t.out,
    )
}

/// Removes the boot guard ("boot-guard off").
pub fn boot_guard_off() -> Result<NftTable> {
    NftTable::removal(NftFamily::Bridge, TABLE_BOOT_GUARD)
}

/// Interfaces the route guard closes: the vOPNsense bridges, their VLAN
/// devices (`br-wan.*`, `br-lan.*`, nft prefix wildcards), the fallback
/// PPPoE link and the management bridge. The same set the helper reports
/// forwarding sysctls for (`HostForwardingStatus`), plus `vopmgmt0`,
/// which the host never routes (NET-009).
fn route_guard_ifaces() -> Vec<String> {
    vec![
        BR_WAN.to_owned(),
        BR_LAN.to_owned(),
        format!("{BR_WAN}.*"),
        format!("{BR_LAN}.*"),
        PPP_IFNAME.to_owned(),
        MGMT_BRIDGE.to_owned(),
    ]
}

/// Route guard (design 12.1, FAIL-003): an `inet` forward hook ahead of
/// every other filter that drops routed packets entering or leaving a
/// vOPNsense interface ([`route_guard_ifaces`]). It replaces the
/// forwarding sysctls as the proof that the host does not route between
/// the protected networks and the WAN; the fail-open fallback deletes it
/// while it routes and loads it again before it removes its own table.
pub fn route_guard() -> Result<NftTable> {
    let ifaces = route_guard_ifaces();
    let mut t = Text::new();
    t.open(format!("table inet {TABLE_ROUTE_GUARD}"));
    t.open("chain forward");
    t.line("type filter hook forward priority -200; policy accept;");
    t.line(format!("iifname {} counter drop", set_of(&ifaces)));
    t.line(format!("oifname {} counter drop", set_of(&ifaces)));
    t.close();
    t.close();
    NftTable::build(
        NftFamily::Inet,
        TABLE_ROUTE_GUARD,
        "Route guard: the host never routes to or from br-wan, br-lan, their VLAN devices, vop-ppp0 or vopmgmt0 outside fail-open (FAIL-003).",
        &t.out,
    )
}

/// Removes the route guard (deactivate-and-restore; the fail-open
/// fallback deletes it in the helper).
pub fn route_guard_off() -> Result<NftTable> {
    NftTable::removal(NftFamily::Inet, TABLE_ROUTE_GUARD)
}

fn net_for(nets: &[ProtectedNet<'_>], addr: IpAddr) -> Option<String> {
    nets.iter()
        .find(|n| n.contains(addr))
        .map(|n| n.host_if.clone())
}

/// Port-forward DNAT lines (prerouting) and filter lines (forward).
fn port_forward_lines(
    pf: &PortForward,
    wan: &str,
    nets: &[ProtectedNet<'_>],
) -> Result<(Vec<String>, Vec<String>)> {
    let m = dport_match(pf.proto).ok_or_else(|| {
        NetworkError::Unsupported(format!("port forward {} needs TCP and/or UDP", pf.id))
    })?;
    let w = pf.wan_port;
    if !w.is_valid() || pf.dst_port == 0 {
        return Err(NetworkError::Unsupported(format!(
            "port forward {} has an invalid port range",
            pf.id
        )));
    }
    let last = u32::from(pf.dst_port) + w.len() - 1;
    let dst_end = u16::try_from(last).map_err(|_| {
        NetworkError::Unsupported(format!("port forward {} target range exceeds 65535", pf.id))
    })?;
    let dst_range = PortRange {
        start: pf.dst_port,
        end: dst_end,
    };
    let oif = net_for(nets, pf.dst)
        .map(|i| format!(" oifname {}", q(&i)))
        .unwrap_or_default();
    let c = comment("pf", &pf.id);
    let mut nat = Vec::new();
    let mut fwd = Vec::new();
    match pf.dst {
        IpAddr::V4(dst) => {
            let src = match pf.src_restrict {
                Some(ipnet::IpNet::V4(n)) => format!(" ip saddr {}", n.trunc()),
                Some(ipnet::IpNet::V6(_)) => {
                    return Err(NetworkError::Unsupported(format!(
                        "port forward {}: source family differs",
                        pf.id
                    )));
                }
                None => String::new(),
            };
            if w.len() == 1 {
                nat.push(format!(
                    "iifname {}{src} {m} {w} dnat ip to {dst}:{}{c}",
                    q(wan),
                    pf.dst_port
                ));
            } else if w.start == pf.dst_port {
                nat.push(format!(
                    "iifname {}{src} {m} {w} dnat ip to {dst}{c}",
                    q(wan)
                ));
            } else if w.len() <= MAX_EXPANDED_PORTS {
                for (i, port) in (w.start..=w.end).enumerate() {
                    let target = u32::from(pf.dst_port) + i as u32;
                    nat.push(format!(
                        "iifname {}{src} {m} {port} dnat ip to {dst}:{target}{c}",
                        q(wan)
                    ));
                }
            } else {
                return Err(NetworkError::Unsupported(format!(
                    "port forward {} shifts more than {MAX_EXPANDED_PORTS} ports",
                    pf.id
                )));
            }
            fwd.push(format!(
                "iifname {}{oif}{src} ip daddr {dst} {m} {dst_range} ct status dnat accept{c}",
                q(wan)
            ));
        }
        IpAddr::V6(dst) => {
            // No NAT66 (NET-005): an IPv6 forward is a pinhole to the
            // target's own address and ports.
            if pf.dst_port != w.start {
                return Err(NetworkError::Unsupported(format!(
                    "port forward {}: IPv6 targets cannot translate ports (no NAT66)",
                    pf.id
                )));
            }
            let src = match pf.src_restrict {
                Some(ipnet::IpNet::V6(n)) => format!(" ip6 saddr {}", n.trunc()),
                Some(ipnet::IpNet::V4(_)) => {
                    return Err(NetworkError::Unsupported(format!(
                        "port forward {}: source family differs",
                        pf.id
                    )));
                }
                None => String::new(),
            };
            fwd.push(format!(
                "iifname {}{oif}{src} ip6 daddr {dst} {m} {w} accept{c}",
                q(wan)
            ));
        }
    }
    Ok((nat, fwd))
}

/// The fail-open router policy `inet vopnsense_fallback` (design 13.3):
///
/// * forward: policy drop; nothing to or from the management bridge
///   (NET-009); established/related; approved inter-VLAN
///   exceptions; inter-VLAN deny; DNAT'ed port forwards; protected
///   networks -> WAN. Traffic that touches no vOPNsense interface is left
///   to the host's other tables.
/// * input on vOPNsense interfaces: DHCP, DNS, ICMP and ICMPv6 (ND) from
///   protected networks only; on WAN only what WAN addressing needs (DHCP
///   client replies, ND/RA); everything else, including any admin port,
///   is dropped.
/// * IPv4 masquerade of RFC 1918 protected subnets to WAN; TCP MSS
///   clamping for PPPoE.
pub fn fallback_table(cfg: &DesiredConfig) -> Result<NftTable> {
    let nets = protected_nets(cfg);
    if nets.is_empty() {
        return Err(NetworkError::Unsupported(
            "no protected network to route".into(),
        ));
    }
    let wan = wan_ifaces(cfg);
    let lans: Vec<String> = nets.iter().map(|n| n.host_if.clone()).collect();
    let mut ours: Vec<String> = lans.clone();
    for i in [BR_WAN, wan.link.as_str(), wan.l3.as_str()] {
        if !ours.iter().any(|o| o == i) {
            ours.push(i.to_owned());
        }
    }
    let lan_set = set_of(&lans);
    let w = q(&wan.l3);
    let dhcp4_ifs: Vec<String> = nets
        .iter()
        .filter(|n| n.net.dhcp4.as_ref().is_some_and(|d| d.enabled))
        .map(|n| n.host_if.clone())
        .collect();
    let v6_ifs: Vec<String> = nets
        .iter()
        .filter(|n| n.net.v6.is_some())
        .map(|n| n.host_if.clone())
        .collect();

    let mut t = Text::new();
    t.open(format!("table inet {TABLE_FALLBACK}"));

    // ---------------------------------------------------------------- input
    t.open("chain input");
    t.line("type filter hook input priority filter; policy accept;");
    t.line(format!("iifname != {} accept", set_of(&ours)));
    t.line("ct state established,related accept");
    t.line("ct state invalid drop");
    if !dhcp4_ifs.is_empty() {
        t.line(format!(
            "iifname {} udp dport 67 accept",
            set_of(&dhcp4_ifs)
        ));
    }
    if !v6_ifs.is_empty() {
        t.line(format!("iifname {} udp dport 547 accept", set_of(&v6_ifs)));
    }
    t.line(format!(
        "iifname {lan_set} meta l4proto {{ tcp, udp }} th dport 53 accept"
    ));
    t.line(format!(
        "iifname {lan_set} icmp type {{ echo-request, destination-unreachable, time-exceeded, parameter-problem }} accept"
    ));
    if !v6_ifs.is_empty() {
        t.line(format!(
            "iifname {} icmpv6 type {{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, echo-request, destination-unreachable, packet-too-big, time-exceeded, parameter-problem, mld-listener-query, mld-listener-report, mld2-listener-report }} accept",
            set_of(&v6_ifs)
        ));
    }
    if matches!(cfg.wan.mode4, WanMode::Dhcp4 { .. }) {
        t.line(format!("iifname {w} udp sport 67 udp dport 68 accept"));
    }
    if matches!(cfg.wan.v6, Wan6::Dhcp6Pd { .. }) {
        t.line(format!("iifname {w} udp sport 547 udp dport 546 accept"));
    }
    if wan_has_v6(cfg) {
        t.line(format!(
            "iifname {w} icmpv6 type {{ nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, destination-unreachable, packet-too-big, time-exceeded, parameter-problem }} accept"
        ));
    }
    t.line("counter drop");
    t.close();

    // -------------------------------------------------------------- forward
    let mut nat_lines = Vec::new();
    let mut pf_lines = Vec::new();
    for pf in &cfg.firewall.port_forwards {
        let (n, f) = port_forward_lines(pf, &wan.l3, &nets)?;
        nat_lines.extend(n);
        pf_lines.extend(f);
    }
    t.open("chain forward");
    t.line("type filter hook forward priority filter; policy drop;");
    // The host never routes the management network (NET-009, design
    // 12.1), even with host-wide ip_forward=1 during fail-open.
    t.line(format!("iifname {} counter drop", q(MGMT_BRIDGE)));
    t.line(format!("oifname {} counter drop", q(MGMT_BRIDGE)));
    t.line(format!(
        "iifname != {0} oifname != {0} accept",
        set_of(&ours)
    ));
    t.line("ct state established,related accept");
    t.line("ct state invalid drop");
    for e in &cfg.firewall.inter_vlan_exceptions {
        let (Some(src), Some(dst)) = (
            nets.iter().find(|n| n.name == e.src_net),
            nets.iter().find(|n| n.name == e.dst_net),
        ) else {
            return Err(NetworkError::Unsupported(format!(
                "exception {} refers to an unknown network",
                e.id
            )));
        };
        let ports = match (dport_match(e.proto), e.ports.is_empty()) {
            (None, _) => String::new(),
            (Some(_), true) => format!(" {}", l4_only(e.proto)),
            (Some(m), false) => format!(" {m} {}", ports_of(&e.ports)),
        };
        t.line(format!(
            "iifname {} oifname {}{ports} accept{}",
            q(&src.host_if),
            q(&dst.host_if),
            comment("exc", &e.id)
        ));
    }
    if lans.len() > 1 {
        t.line(format!("iifname {lan_set} oifname {lan_set} counter drop"));
    }
    for l in &pf_lines {
        t.line(l);
    }
    t.line(format!("iifname {lan_set} oifname {w} accept"));
    t.line("counter drop");
    t.close();

    if wan.pppoe {
        t.open("chain mss_clamp");
        t.line("type filter hook forward priority mangle; policy accept;");
        t.line(format!(
            "oifname {w} tcp flags syn / syn,rst tcp option maxseg size set rt mtu"
        ));
        t.line(format!(
            "iifname {w} tcp flags syn / syn,rst tcp option maxseg size set rt mtu"
        ));
        t.close();
    }

    if !nat_lines.is_empty() {
        t.open("chain prerouting");
        t.line("type nat hook prerouting priority dstnat; policy accept;");
        for l in &nat_lines {
            t.line(l);
        }
        t.close();
    }

    let nat_src = nat_sources(cfg);
    if !nat_src.is_empty() {
        let srcs: Vec<String> = nat_src.iter().map(|(_, n)| n.to_string()).collect();
        let set = if srcs.len() == 1 {
            srcs[0].clone()
        } else {
            format!("{{ {} }}", srcs.join(", "))
        };
        t.open("chain postrouting");
        t.line("type nat hook postrouting priority srcnat; policy accept;");
        t.line(format!("oifname {w} ip saddr {set} masquerade"));
        t.close();
    }
    t.close();

    let mut purpose = String::from("Fail-open fallback router policy (design 13.3, FAIL-004).");
    let _ = write!(purpose, " WAN {}; protected {}.", wan.l3, lans.join(", "));
    NftTable::build(NftFamily::Inet, TABLE_FALLBACK, &purpose, &t.out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::{dual_stack, static_wan};
    use vop_domain::config::InterVlanException;

    fn pf(
        proto: Proto,
        wan: (u16, u16),
        dst: &str,
        dst_port: u16,
        src: Option<&str>,
    ) -> PortForward {
        PortForward {
            id: "t".into(),
            proto,
            wan_port: PortRange {
                start: wan.0,
                end: wan.1,
            },
            dst: dst.parse().expect("a"),
            dst_port,
            src_restrict: src.map(|s| s.parse().expect("n")),
            descr: String::new(),
        }
    }

    #[test]
    fn host_client_restore_is_limited_to_the_vm_lan_tap() {
        let nics = HostNics::new("enp1s0", "enp2s0").expect("nics");
        let rules = bridge_table_with_client(&nics, None, true)
            .expect("rules")
            .ruleset;
        let client: Vec<_> = rules.lines().filter(|l| l.contains("vop-host")).collect();
        assert_eq!(client.len(), 2);
        for l in client {
            assert!(l.contains("vop-lan") && l.contains("ether type { ip, arp } accept"));
        }
        assert!(
            !bridge_table(&nics, None)
                .expect("normal")
                .ruleset
                .contains("vop-host")
        );
    }

    #[test]
    fn table_helpers() {
        let nics = HostNics::new("enp1s0", "enp2s0").expect("nics");
        let t = bridge_table(&nics, None).expect("bridge");
        t.validate().expect("valid");
        assert!(!t.ruleset.contains("vop-probe"));
        assert!(matches!(t.priv_op(), PrivOp::NftApply { ref table, .. } if table == TABLE_BRIDGE));
        assert!(bridge_table(&nics, Some("eth0")).is_err());
        let mut bad = t.clone();
        bad.ruleset.push_str("flush ruleset\n");
        assert!(bad.validate().is_err());
        assert!(NftTable::removal(NftFamily::Inet, "not_vop").is_err());
        assert_eq!(NftFamily::Inet.as_str(), "inet");
        assert_eq!(set_of(&["a"]), "\"a\"");
        assert_eq!(ports_of(&[PortRange::single(1)]), "1");
        assert_eq!(safe_id("bad id"), None);
        assert_eq!(comment("x", "bad id"), "");
        assert_eq!(l4_only(Proto::Udp), "meta l4proto udp");
        assert_eq!(l4_only(Proto::TcpUdp), "meta l4proto { tcp, udp }");
    }

    #[test]
    fn route_guard_closes_every_vopnsense_interface() {
        let g = route_guard().expect("route guard");
        g.validate().expect("privileged grammar");
        assert_eq!(g.family, NftFamily::Inet);
        assert_eq!(g.name, TABLE_ROUTE_GUARD);
        assert!(vop_contracts::privileged::NFT_APPROVAL_EXEMPT_TABLES.contains(&g.name.as_str()));
        assert!(
            g.ruleset
                .contains("type filter hook forward priority -200; policy accept;")
        );
        for dir in ["iifname", "oifname"] {
            let line = g
                .ruleset
                .lines()
                .find(|l| l.trim_start().starts_with(dir))
                .expect(dir);
            for i in [
                "br-wan", "br-lan", "br-wan.*", "br-lan.*", "vop-ppp0", "vopmgmt0",
            ] {
                assert!(line.contains(&format!("\"{i}\"")), "{dir}: {i}");
            }
            assert!(line.ends_with("counter drop"), "{line}");
        }
        // only drops: no accept rule, no other hook
        assert!(!g.ruleset.contains(" accept\n"));
        assert_eq!(g.ruleset.matches("hook").count(), 1);
        let off = route_guard_off().expect("off");
        assert!(
            off.ruleset
                .ends_with("delete table inet vopnsense_failclosed\n")
        );
        assert!(
            matches!(g.priv_op(), PrivOp::NftApply { ref table, .. } if table == "vopnsense_failclosed")
        );
    }

    #[test]
    fn port_forward_variants() {
        let cfg = dual_stack();
        let nets = protected_nets(&cfg);
        let (nat, fwd) = port_forward_lines(
            &pf(Proto::Udp, (5000, 5002), "192.168.1.20", 6000, None),
            "br-wan",
            &nets,
        )
        .expect("shifted");
        assert_eq!(nat.len(), 3);
        assert!(nat[2].contains("udp dport 5002 dnat ip to 192.168.1.20:6002"));
        assert!(fwd[0].contains("udp dport 6000-6002 ct status dnat accept"));
        assert!(
            port_forward_lines(
                &pf(Proto::Tcp, (1000, 2000), "192.168.1.20", 3000, None),
                "br-wan",
                &nets
            )
            .is_err()
        );
        assert!(
            port_forward_lines(
                &pf(Proto::Any, (80, 80), "192.168.1.20", 80, None),
                "br-wan",
                &nets
            )
            .is_err()
        );
        assert!(
            port_forward_lines(
                &pf(Proto::Tcp, (0, 0), "192.168.1.20", 80, None),
                "br-wan",
                &nets
            )
            .is_err()
        );
        assert!(
            port_forward_lines(
                &pf(Proto::Tcp, (80, 81), "192.168.1.20", 65535, None),
                "br-wan",
                &nets
            )
            .is_err()
        );
        assert!(
            port_forward_lines(
                &pf(
                    Proto::Tcp,
                    (80, 80),
                    "192.168.1.20",
                    80,
                    Some("2001:db8::/64")
                ),
                "br-wan",
                &nets
            )
            .is_err()
        );
        // Unknown target network: no oifname restriction.
        let (_, fwd) = port_forward_lines(
            &pf(Proto::Tcp, (80, 80), "10.9.9.9", 80, None),
            "br-wan",
            &nets,
        )
        .expect("x");
        assert!(!fwd[0].contains("oifname"));
        // IPv6 pinholes (no NAT66).
        let s = static_wan();
        let nets = protected_nets(&s);
        let (nat, fwd) = port_forward_lines(
            &pf(
                Proto::Tcp,
                (443, 443),
                "2001:db8:100:10::5",
                443,
                Some("2001:db8:ff::/48"),
            ),
            "br-wan",
            &nets,
        )
        .expect("v6");
        assert!(nat.is_empty());
        assert!(fwd[0].contains("oifname \"br-lan.10\" ip6 saddr 2001:db8:ff::/48 ip6 daddr 2001:db8:100:10::5 tcp dport 443 accept"));
        assert!(
            port_forward_lines(
                &pf(Proto::Tcp, (443, 443), "2001:db8:100:10::5", 8443, None),
                "br-wan",
                &nets
            )
            .is_err()
        );
        assert!(
            port_forward_lines(
                &pf(
                    Proto::Tcp,
                    (443, 443),
                    "2001:db8:100:10::5",
                    443,
                    Some("10.0.0.0/8")
                ),
                "br-wan",
                &nets
            )
            .is_err()
        );
        let (_, fwd) = port_forward_lines(
            &pf(Proto::Tcp, (443, 443), "2001:db8:100:10::5", 443, None),
            "br-wan",
            &nets,
        )
        .expect("v6");
        assert!(!fwd[0].contains("saddr"));
    }

    #[test]
    fn fallback_table_variants() {
        let mut c = dual_stack();
        c.firewall.inter_vlan_exceptions.push(InterVlanException {
            id: "any".into(),
            src_net: "Guest".into(),
            dst_net: "LAN".into(),
            proto: Proto::Any,
            ports: vec![],
            descr: String::new(),
        });
        c.firewall.inter_vlan_exceptions.push(InterVlanException {
            id: "udp".into(),
            src_net: "IoT".into(),
            dst_net: "LAN".into(),
            proto: Proto::Udp,
            ports: vec![],
            descr: String::new(),
        });
        c.firewall
            .port_forwards
            .push(pf(Proto::Udp, (5000, 5001), "192.168.1.20", 6000, None));
        let t = fallback_table(&c).expect("table");
        // Management is never routed, and the drops precede every accept.
        let fwd = &t.ruleset[t.ruleset.find("chain forward").expect("fwd")..];
        let mgmt_in = fwd
            .find("iifname \"vopmgmt0\" counter drop")
            .expect("mgmt in");
        let mgmt_out = fwd
            .find("oifname \"vopmgmt0\" counter drop")
            .expect("mgmt out");
        let first_accept = fwd.find("accept").expect("accept");
        assert!(mgmt_in < first_accept && mgmt_out < first_accept);
        // Static-route destinations behind LAN are masqueraded (NET-004).
        assert!(t.ruleset.contains("10.20.0.0/16"));
        assert!(
            t.ruleset.contains(
                "iifname \"br-lan.30\" oifname \"br-lan\" accept comment \"vop:exc:any\""
            )
        );
        assert!(
            t.ruleset
                .contains("iifname \"br-lan.20\" oifname \"br-lan\" meta l4proto udp accept")
        );
        let pos = |s: &str| t.ruleset.find(s).expect(s);
        assert!(pos("vop:exc:any") < pos("counter drop\n\t\tiifname \"br-wan\""));
        let mut bad = dual_stack();
        bad.firewall.inter_vlan_exceptions[0].dst_net = "Nope".into();
        assert!(fallback_table(&bad).is_err());
        let mut bad = dual_stack();
        bad.firewall
            .port_forwards
            .push(pf(Proto::Any, (1, 1), "192.168.1.20", 1, None));
        assert!(fallback_table(&bad).is_err());
        let mut none = dual_stack();
        none.lan.untagged = None;
        none.vlans.clear();
        assert!(fallback_table(&none).is_err());
        // Single network, no NAT sources, no v6, no DHCP.
        let mut one = static_wan();
        one.lan.untagged = None;
        one.wan.v6 = vop_domain::config::Wan6::None;
        one.vlans[0].net.v6 = None;
        let t = fallback_table(&one).expect("one");
        assert!(!t.ruleset.contains("masquerade"));
        assert!(!t.ruleset.contains("udp dport 67"));
        assert!(!t.ruleset.contains("icmpv6"));
        assert!(!t.ruleset.contains("oifname \"br-lan.10\" counter drop"));
    }
}
