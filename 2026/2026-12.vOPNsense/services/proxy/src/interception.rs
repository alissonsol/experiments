//! Requirements: PRX-002, PRX-003, PRX-005, PRX-006, PRX-007, CERT-004, FAIL-003, SEC-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 426cf0d3-8364-426b-86fb-d0d4104625b3
//!
//! Transparent interception rules (design 15.2, 13.2, 15.5) in the neutral
//! `vop_contracts::pfrules` model. Per protected network N:
//!
//! ```text
//! rdr on N inet  proto tcp from <vop_enrolled4> to !<vop_noinspect_dst4> port 80  -> 127.0.0.1 port 3129
//! rdr on N inet  proto tcp from <vop_enrolled4> to !<vop_noinspect_dst4> port 443 -> 127.0.0.1 port 3130
//! rdr on N inet6 proto tcp from <vop_enrolled6> to !<vop_noinspect_dst6> port 80  -> <gw6 of N> port 3129
//! rdr on N inet6 proto tcp from <vop_enrolled6> to !<vop_noinspect_dst6> port 443 -> <gw6 of N> port 3130
//! rdr on N inet/inet6 proto tcp from <vop_probe_clients> to (N) port 443 -> 127.0.0.1 / <gw6 of N> port 3130
//! block quick on N proto udp from <vop_enrolled4|6> to !<vop_quic_except> port {443, 80}
//! block quick on N from <vop_inspect_down4|6>
//! pass in quick on N inet  proto tcp from <vop_enrolled4> to 127.0.0.1 port {3129, 3130}
//! pass in quick on N inet6 proto tcp from <vop_enrolled6> to <gw6 of N> port {3129, 3130}
//! pass in quick on N inet/inet6 proto tcp from <vop_probe_clients> to the rdr target port 3130
//! ```
//!
//! IPv6 targets the network's own gateway address, not `::1`: FreeBSD
//! drops a packet that arrives on a non-loopback interface with a loopback
//! destination after pf translated it (`in6_setscope`, "packets that
//! violated scope rules"), so `rdr ... -> ::1` never reached Squid (live
//! OPNsense 26.7, stage 6). The Squid include listens on each IPv6 gateway
//! address on the same ports (`vop_proxy::squid_conf`).
//!
//! The rdr rules carry no associated pass (`rdr pass` would skip the
//! fail-closed blocks); the explicit pass rules for the translated
//! destination are in [`RuleGroup::Infrastructure`], i.e. after the
//! `FailurePolicy` group, so redirected traffic of enrolled clients is not
//! dropped by restrictive interface rules or inter-VLAN isolation.
//!
//! Every interception rule takes its source from a vOPNsense client table,
//! so unknown, pending, direct and disabled clients never match
//! ([`check_invariants`], PRX-006). The IPv6 rdr has two forms selected by
//! [`Ipv6InterceptForm`] (**[FG-04]**).

use crate::error::ProxyError;
use crate::exclusions::{ExclusionArtifacts, NOINSPECT_DST4, NOINSPECT_DST6};
use crate::topology::FirewallTopology;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use vop_contracts::names;
use vop_contracts::pfrules::{
    AliasKind, AliasSpec, FilterRule, IpFamily, LOOPBACK_IFACE, PortSpec, RdrRule, RouteToRule,
    RuleAction, RuleEndpoint, RuleGroup, RuleProto, RuleSet,
};
use vop_domain::config::ProxyCfg;

/// Active, probe-verified IPv4 client addresses.
pub const ENROLLED4: &str = names::VOP_ENROLLED4;
/// Active, probe-verified IPv6 client addresses.
pub const ENROLLED6: &str = names::VOP_ENROLLED6;
/// Addresses of clients with an armed enrollment probe.
pub const PROBE_CLIENTS: &str = names::VOP_PROBE_CLIENTS;
/// Fail-closed table (IPv4), filled by `vop-guestd` (design 13.2).
pub const INSPECT_DOWN4: &str = names::VOP_INSPECT_DOWN4;
/// Fail-closed table (IPv6).
pub const INSPECT_DOWN6: &str = names::VOP_INSPECT_DOWN6;
/// QUIC exception destinations.
pub const QUIC_EXCEPT: &str = names::VOP_QUIC_EXCEPT;
/// Loopback interface used by the IPv6 route-to form.
pub const LOOPBACK_IF: &str = LOOPBACK_IFACE;

/// The tables whose members may be intercepted. Any interception rule
/// sourced from something else violates PRX-006.
pub const INTERCEPT_SOURCE_TABLES: [&str; 3] = [ENROLLED4, ENROLLED6, PROBE_CLIENTS];

/// IPv6 transparent interception form (design 15.2, **[FG-04]**).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ipv6InterceptForm {
    /// `rdr on N inet6 ... -> <gateway address of N> port 3129/3130`, with
    /// Squid listening on that address (the include). Networks whose IPv6
    /// gateway is not known yet (a delegated prefix before it is learned)
    /// keep the `::1` target, which FreeBSD drops: their enrolled clients'
    /// IPv6 web traffic fails closed instead of going direct.
    #[default]
    RdrGateway,
    /// `rdr on N inet6 ... -> ::1 port 3129/3130`. Does not work on FreeBSD
    /// (scope check after pf translation, live 26.7); kept for comparison.
    RdrLoopback,
    /// `pass in on N route-to (lo0 ::1) ...` plus `rdr on lo0 inet6 ... -> ::1`.
    RouteToLoopback,
}

/// pf/Squid features of the qualified release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InterceptionCapabilities {
    /// IPv6 interception form.
    pub ipv6: Ipv6InterceptForm,
}

/// Interception parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterceptionParams {
    /// Squid transparent HTTP port.
    pub http_port: u16,
    /// Squid transparent HTTPS port.
    pub https_port: u16,
    /// Block QUIC (UDP 443/80) for enrolled clients (PRX-005).
    pub block_quic: bool,
    /// QUIC exception destinations.
    pub quic_exceptions: Vec<IpNet>,
    /// Explicit proxy port to block on the protected interfaces: set while
    /// the explicit proxy is switched off (OPNsense's Squid model always
    /// listens on it).
    pub block_explicit_port: Option<u16>,
    /// Capabilities.
    pub caps: InterceptionCapabilities,
}

impl InterceptionParams {
    /// Parameters from the proxy configuration.
    pub fn from_config(cfg: &ProxyCfg, caps: InterceptionCapabilities) -> InterceptionParams {
        InterceptionParams {
            http_port: cfg.transparent_http_port,
            https_port: cfg.transparent_https_port,
            block_quic: cfg.block_quic,
            quic_exceptions: cfg.quic_exceptions.clone(),
            block_explicit_port: (!cfg.explicit_enabled).then_some(cfg.explicit_port),
            caps,
        }
    }
}

fn alias(name: &str) -> RuleEndpoint {
    RuleEndpoint::Alias {
        name: name.to_owned(),
    }
}

fn not_alias(name: &str) -> RuleEndpoint {
    RuleEndpoint::Not {
        inner: Box::new(alias(name)),
    }
}

fn external(name: &str, what: &str) -> AliasSpec {
    AliasSpec {
        name: name.into(),
        kind: AliasKind::External,
        content: vec![],
        descr: format!("vop:{what}"),
        refresh_secs: None,
    }
}

/// The client tables (external aliases managed by `vop-guestd`) and the
/// QUIC exception alias.
pub fn table_aliases(quic_exceptions: &[IpNet]) -> Vec<AliasSpec> {
    let mut q: Vec<String> = quic_exceptions
        .iter()
        .map(|n| n.trunc().to_string())
        .collect();
    q.sort();
    q.dedup();
    vec![
        external(ENROLLED4, "enrolled clients IPv4"),
        external(ENROLLED6, "enrolled clients IPv6"),
        external(PROBE_CLIENTS, "armed enrollment probe clients"),
        external(INSPECT_DOWN4, "inspection down fail-closed IPv4"),
        external(INSPECT_DOWN6, "inspection down fail-closed IPv6"),
        AliasSpec {
            name: QUIC_EXCEPT.into(),
            kind: AliasKind::Network,
            content: q,
            descr: "vop:QUIC exceptions".into(),
            refresh_secs: None,
        },
    ]
}

#[allow(clippy::too_many_arguments)]
fn rdr(
    descr: String,
    interface: &str,
    family: IpFamily,
    source: RuleEndpoint,
    destination: RuleEndpoint,
    port: u16,
    target: IpAddr,
    target_port: u16,
) -> RdrRule {
    RdrRule {
        descr,
        interface: interface.to_owned(),
        family,
        proto: RuleProto::Tcp,
        source,
        destination,
        destination_port: PortSpec::Port { port },
        target,
        target_port,
        associated_pass: false,
    }
}

fn pass_to_squid(
    descr: String,
    iface: &str,
    family: IpFamily,
    src: RuleEndpoint,
    target: IpAddr,
    port: u16,
) -> FilterRule {
    FilterRule {
        group: RuleGroup::Infrastructure,
        descr,
        interfaces: vec![iface.to_owned()],
        action: RuleAction::Pass,
        quick: true,
        family,
        proto: RuleProto::Tcp,
        source: src,
        source_port: PortSpec::Any,
        destination: RuleEndpoint::Addr { addr: target },
        destination_port: PortSpec::Port { port },
        log: false,
    }
}

#[allow(clippy::too_many_arguments)]
fn block(
    group: RuleGroup,
    descr: String,
    iface: &str,
    family: IpFamily,
    proto: RuleProto,
    src: RuleEndpoint,
    dst: RuleEndpoint,
    port: PortSpec,
) -> FilterRule {
    FilterRule {
        group,
        descr,
        interfaces: vec![iface.to_owned()],
        action: RuleAction::Block,
        quick: true,
        family,
        proto,
        source: src,
        source_port: PortSpec::Any,
        destination: dst,
        destination_port: port,
        log: true,
    }
}

/// Builds the interception rule set. The exclusion artifacts can only be
/// built from an approved policy, so broad interception is impossible
/// before the operator approves the exclusions (PRX-005).
///
/// With [`Ipv6InterceptForm::RouteToLoopback`] the IPv6 policy-routing
/// rules are in [`RuleSet::route_to`] (shared
/// [`vop_contracts::pfrules::RouteToRule`], rendered by `vop-opnsense`
/// after the filter groups up to
/// [`vop_contracts::pfrules::ROUTE_TO_AFTER`]).
pub fn interception_rules(
    topo: &FirewallTopology,
    params: &InterceptionParams,
    exclusions: &ExclusionArtifacts,
) -> Result<RuleSet, ProxyError> {
    topo.validate()?;
    if params.http_port == 0 || params.https_port == 0 || params.http_port == params.https_port {
        return Err(ProxyError::InvalidValue {
            field: "ports",
            reason: "invalid transparent ports".into(),
        });
    }
    let mut out = RuleSet {
        aliases: table_aliases(&params.quic_exceptions),
        ..RuleSet::default()
    };
    out.aliases.extend(exclusions.aliases());
    let lo4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let lo6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let ports = [(80u16, params.http_port), (443u16, params.https_port)];

    for n in &topo.protected {
        let k = n.key.as_str();
        let net = &n.network;
        // Probe: narrow rdr, only to the gateway address on 443 (CERT-004).
        out.rdr.push(rdr(
            format!("vop:prx:probe:{net}:inet"),
            k,
            IpFamily::Inet,
            alias(PROBE_CLIENTS),
            RuleEndpoint::InterfaceAddr {
                interface: k.to_owned(),
            },
            443,
            lo4,
            params.https_port,
        ));
        for (dport, tport) in ports {
            out.rdr.push(rdr(
                format!("vop:prx:rdr:{net}:inet:{dport}"),
                k,
                IpFamily::Inet,
                alias(ENROLLED4),
                not_alias(NOINSPECT_DST4),
                dport,
                lo4,
                tport,
            ));
        }
        let target6 = match params.caps.ipv6 {
            Ipv6InterceptForm::RdrGateway => n.gw6.map_or(lo6, IpAddr::V6),
            _ => lo6,
        };
        match params.caps.ipv6 {
            Ipv6InterceptForm::RdrGateway | Ipv6InterceptForm::RdrLoopback => {
                out.rdr.push(rdr(
                    format!("vop:prx:probe:{net}:inet6"),
                    k,
                    IpFamily::Inet6,
                    alias(PROBE_CLIENTS),
                    RuleEndpoint::InterfaceAddr {
                        interface: k.to_owned(),
                    },
                    443,
                    target6,
                    params.https_port,
                ));
                for (dport, tport) in ports {
                    out.rdr.push(rdr(
                        format!("vop:prx:rdr:{net}:inet6:{dport}"),
                        k,
                        IpFamily::Inet6,
                        alias(ENROLLED6),
                        not_alias(NOINSPECT_DST6),
                        dport,
                        target6,
                        tport,
                    ));
                }
            }
            Ipv6InterceptForm::RouteToLoopback => {
                out.route_to.push(RouteToRule::loopback6(
                    &format!("vop:prx:probe:{net}:inet6:route-to"),
                    k,
                    PROBE_CLIENTS,
                    RuleEndpoint::InterfaceAddr {
                        interface: k.to_owned(),
                    },
                    443,
                ));
                for (dport, _) in ports {
                    out.route_to.push(RouteToRule::loopback6(
                        &format!("vop:prx:rdr:{net}:inet6:{dport}:route-to"),
                        k,
                        ENROLLED6,
                        not_alias(NOINSPECT_DST6),
                        dport,
                    ));
                }
            }
        }
        // Fail-closed table (design 13.2): pre-installed, empty until used.
        for (fam, table) in [
            (IpFamily::Inet, INSPECT_DOWN4),
            (IpFamily::Inet6, INSPECT_DOWN6),
        ] {
            out.filter.push(block(
                RuleGroup::FailurePolicy,
                format!("vop:prx:inspect-down:{net}:{}", fam_tag(fam)),
                k,
                fam,
                RuleProto::Any,
                alias(table),
                RuleEndpoint::Any,
                PortSpec::Any,
            ));
        }
        // Pass the redirected (translated) traffic to the Squid listeners.
        // With the route-to form the IPv6 route-to rules are the pass rules.
        let mut fams = vec![(IpFamily::Inet, ENROLLED4, lo4)];
        if params.caps.ipv6 != Ipv6InterceptForm::RouteToLoopback {
            fams.push((IpFamily::Inet6, ENROLLED6, target6));
        }
        for (fam, table, target) in fams {
            let tag = fam_tag(fam);
            for (_, tport) in ports {
                out.filter.push(pass_to_squid(
                    format!("vop:prx:pass:{net}:{tag}:{tport}"),
                    k,
                    fam,
                    alias(table),
                    target,
                    tport,
                ));
            }
            out.filter.push(pass_to_squid(
                format!("vop:prx:pass:probe:{net}:{tag}"),
                k,
                fam,
                alias(PROBE_CLIENTS),
                target,
                params.https_port,
            ));
        }
        if params.block_quic {
            for (fam, table) in [(IpFamily::Inet, ENROLLED4), (IpFamily::Inet6, ENROLLED6)] {
                for port in [443u16, 80] {
                    out.filter.push(block(
                        RuleGroup::Quic,
                        format!("vop:prx:quic:{net}:{}:{port}", fam_tag(fam)),
                        k,
                        fam,
                        RuleProto::Udp,
                        alias(table),
                        not_alias(QUIC_EXCEPT),
                        PortSpec::Port { port },
                    ));
                }
            }
        }
    }
    // Explicit proxy off: its port on every firewall address is closed to
    // the protected networks. Intercepted traffic is translated to the
    // transparent ports and is not affected.
    if let Some(port) = params.block_explicit_port {
        for n in &topo.protected {
            out.filter.push(block(
                RuleGroup::AdminProtection,
                format!("vop:prx:explicit-off:{}", n.network),
                &n.key,
                IpFamily::Inet46,
                RuleProto::Tcp,
                RuleEndpoint::Any,
                RuleEndpoint::SelfAddr,
                PortSpec::Port { port },
            ));
        }
    }
    if params.caps.ipv6 == Ipv6InterceptForm::RouteToLoopback {
        // Traffic routed to lo0 is redirected to the Squid IPv6 listeners.
        out.rdr.push(rdr(
            "vop:prx:probe:lo0:inet6".into(),
            LOOPBACK_IF,
            IpFamily::Inet6,
            alias(PROBE_CLIENTS),
            RuleEndpoint::Any,
            443,
            lo6,
            params.https_port,
        ));
        for (dport, tport) in ports {
            out.rdr.push(rdr(
                format!("vop:prx:rdr:lo0:inet6:{dport}"),
                LOOPBACK_IF,
                IpFamily::Inet6,
                alias(ENROLLED6),
                not_alias(NOINSPECT_DST6),
                dport,
                lo6,
                tport,
            ));
        }
    }
    out.validate()?;
    check_invariants(&out)?;
    Ok(out)
}

fn fam_tag(f: IpFamily) -> &'static str {
    match f {
        IpFamily::Inet => "inet",
        IpFamily::Inet6 => "inet6",
        IpFamily::Inet46 => "inet46",
    }
}

fn source_is_client_table(e: &RuleEndpoint) -> bool {
    matches!(e, RuleEndpoint::Alias { name } if INTERCEPT_SOURCE_TABLES.contains(&name.as_str()))
}

/// Guards PRX-006 / PRX-005 / CERT-004 on a produced rule set:
/// * every rdr and route-to rule is sourced from a client table;
/// * probe-table rules only target the gateway (or lo0) on port 443;
/// * every QUIC block is sourced from an enrolled table;
/// * every pass rule is sourced from a client table and only admits the
///   Squid listener (address and port) that an rdr of the same table
///   targets.
pub fn check_invariants(r: &RuleSet) -> Result<(), ProxyError> {
    let bad = |what: &str, descr: &str| {
        Err(ProxyError::Rule(vop_contracts::pfrules::RuleError::Descr(
            format!("{what}: {descr}"),
        )))
    };
    for x in &r.rdr {
        if !source_is_client_table(&x.source) {
            return bad("rdr not sourced from a client table", &x.descr);
        }
        if x.source == alias(PROBE_CLIENTS)
            && (x.destination_port != (PortSpec::Port { port: 443 })
                || !(matches!(x.destination, RuleEndpoint::InterfaceAddr { .. })
                    || x.interface == LOOPBACK_IF))
        {
            return bad("probe rdr wider than the probe address", &x.descr);
        }
    }
    for x in &r.route_to {
        if !source_is_client_table(&x.source) {
            return bad("route-to not sourced from a client table", &x.descr);
        }
    }
    for f in r.filter.iter().filter(|f| f.group == RuleGroup::Quic) {
        if !matches!(&f.source, RuleEndpoint::Alias { name } if name == ENROLLED4 || name == ENROLLED6)
        {
            return bad("QUIC block not limited to enrolled clients", &f.descr);
        }
    }
    // Pass rules: only client tables, only to a Squid listener (address and
    // port) that some rdr of the same source table targets.
    for f in r.filter.iter().filter(|f| f.action == RuleAction::Pass) {
        if !source_is_client_table(&f.source) {
            return bad("pass not sourced from a client table", &f.descr);
        }
        let (RuleEndpoint::Addr { addr }, PortSpec::Port { port }) =
            (&f.destination, &f.destination_port)
        else {
            return bad("pass wider than a Squid listener", &f.descr);
        };
        let targeted = r
            .rdr
            .iter()
            .any(|x| x.source == f.source && x.target == *addr && x.target_port == *port);
        if !targeted {
            return bad("pass wider than a Squid listener", &f.descr);
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::exclusions::{ExclusionCatalogue, approve};
    use crate::topology::tests::topo;
    use vop_domain::UtcTimestamp;

    pub fn artifacts() -> ExclusionArtifacts {
        let p = ExclusionCatalogue::default_catalogue()
            .expect("c")
            .proposal();
        ExclusionArtifacts::from_policy(&approve(&p, "admin", UtcTimestamp(1)).expect("a"))
            .expect("art")
    }

    pub fn params(form: Ipv6InterceptForm) -> InterceptionParams {
        let cfg = ProxyCfg {
            quic_exceptions: vec![
                "192.0.2.0/24".parse().expect("n"),
                "192.0.2.0/24".parse().expect("n"),
            ],
            ..ProxyCfg::default()
        };
        InterceptionParams::from_config(&cfg, InterceptionCapabilities { ipv6: form })
    }

    #[test]
    fn rdr_form_rules() {
        let r = interception_rules(
            &topo(),
            &params(Ipv6InterceptForm::RdrLoopback),
            &artifacts(),
        )
        .expect("rules");
        assert!(r.route_to.is_empty());
        // 2 networks × (probe4 + 2 rdr4 + probe6 + 2 rdr6)
        assert_eq!(r.rdr.len(), 12);
        assert!(r.rdr.iter().all(|x| !x.associated_pass));
        // 2 networks × 2 families × (3129 + 3130 + probe 3130)
        let pass: Vec<&FilterRule> = r
            .filter
            .iter()
            .filter(|f| f.action == RuleAction::Pass)
            .collect();
        assert_eq!(pass.len(), 12);
        assert!(pass.iter().all(|f| f.group == RuleGroup::Infrastructure
            && f.quick
            && f.proto == RuleProto::Tcp
            && source_is_client_table(&f.source)
            && matches!(f.destination, RuleEndpoint::Addr { addr } if addr.is_loopback())));
        assert!(pass.iter().any(|f| f.source == alias(PROBE_CLIENTS)
            && f.destination_port == PortSpec::Port { port: 3130 }));
        assert!(!pass.iter().any(|f| f.source == alias(PROBE_CLIENTS)
            && f.destination_port == PortSpec::Port { port: 3129 }));
        let quic = r
            .filter
            .iter()
            .filter(|f| f.group == RuleGroup::Quic)
            .count();
        assert_eq!(quic, 8);
        let down = r
            .filter
            .iter()
            .filter(|f| f.group == RuleGroup::FailurePolicy)
            .count();
        assert_eq!(down, 4);
        let q = r.aliases.iter().find(|a| a.name == QUIC_EXCEPT).expect("q");
        assert_eq!(q.content, vec!["192.0.2.0/24".to_owned()]);
        assert!(
            r.aliases
                .iter()
                .filter(|a| a.kind == AliasKind::External)
                .count()
                == 5
        );
    }

    #[test]
    fn rdr_gateway_form_targets_each_networks_ipv6_gateway() {
        assert_eq!(Ipv6InterceptForm::default(), Ipv6InterceptForm::RdrGateway);
        let r = interception_rules(
            &topo(),
            &params(Ipv6InterceptForm::RdrGateway),
            &artifacts(),
        )
        .expect("rules");
        assert!(r.route_to.is_empty());
        assert_eq!(r.rdr.len(), 12);
        let gw: IpAddr = "fd00:20::1".parse().expect("a");
        let lo6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let v6 = |iface: &str| {
            r.rdr
                .iter()
                .filter(|x| x.family == IpFamily::Inet6 && x.interface == iface)
                .map(|x| x.target)
                .collect::<Vec<_>>()
        };
        // opt1 has a static IPv6 gateway; lan has none yet (fails closed on ::1).
        assert_eq!(v6("opt1"), vec![gw; 3]);
        assert_eq!(v6("lan"), vec![lo6; 3]);
        assert!(
            r.rdr
                .iter()
                .filter(|x| x.family == IpFamily::Inet)
                .all(|x| x.target == IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        let pass6: Vec<&FilterRule> = r
            .filter
            .iter()
            .filter(|f| {
                f.action == RuleAction::Pass
                    && f.family == IpFamily::Inet6
                    && f.interfaces == ["opt1"]
            })
            .collect();
        assert_eq!(pass6.len(), 3);
        assert!(
            pass6
                .iter()
                .all(|f| f.destination == RuleEndpoint::Addr { addr: gw })
        );
        // A pass to an address no rdr of the table targets is too wide.
        let mut bad = r.clone();
        let i = bad
            .filter
            .iter()
            .position(|f| f.action == RuleAction::Pass && f.family == IpFamily::Inet6)
            .expect("pass6");
        bad.filter[i].destination = RuleEndpoint::Addr {
            addr: "fd00:20::2".parse().expect("a"),
        };
        assert!(check_invariants(&bad).is_err());
    }

    #[test]
    fn route_to_form_rules() {
        let r = interception_rules(
            &topo(),
            &params(Ipv6InterceptForm::RouteToLoopback),
            &artifacts(),
        )
        .expect("rules");
        assert_eq!(r.route_to.len(), 6);
        // Only IPv4 pass rules; IPv6 passes are the route-to rules.
        assert!(
            r.filter
                .iter()
                .filter(|f| f.action == RuleAction::Pass)
                .all(|f| f.family == IpFamily::Inet)
        );
        assert!(
            r.route_to
                .iter()
                .all(|x| x.gateway == IpAddr::V6(Ipv6Addr::LOCALHOST)
                    && x.gateway_interface == "lo0")
        );
        assert!(r.rdr.iter().any(|x| x.interface == "lo0"));
        assert!(
            !r.rdr
                .iter()
                .any(|x| x.interface != "lo0" && x.family == IpFamily::Inet6)
        );
    }

    #[test]
    fn explicit_proxy_off_blocks_its_port_only() {
        for form in [
            Ipv6InterceptForm::RdrGateway,
            Ipv6InterceptForm::RouteToLoopback,
        ] {
            let on = interception_rules(&topo(), &params(form), &artifacts()).expect("on");
            assert!(!on.filter.iter().any(|f| f.descr.contains("explicit-off")));
            let cfg = ProxyCfg {
                explicit_enabled: false,
                explicit_port: 8118,
                ..ProxyCfg::default()
            };
            let mut p = params(form);
            p.block_explicit_port =
                InterceptionParams::from_config(&cfg, p.caps).block_explicit_port;
            let mut off = interception_rules(&topo(), &p, &artifacts()).expect("off");
            let blocks: Vec<FilterRule> = off
                .filter
                .iter()
                .filter(|f| f.descr.starts_with("vop:prx:explicit-off:"))
                .cloned()
                .collect();
            assert_eq!(blocks.len(), topo().protected.len());
            for (b, n) in blocks.iter().zip(&topo().protected) {
                assert_eq!(b.interfaces, std::slice::from_ref(&n.key));
                assert_eq!(b.action, RuleAction::Block);
                assert!(b.quick && b.group < RuleGroup::DefaultPass);
                assert_eq!(b.destination, RuleEndpoint::SelfAddr);
                assert_eq!(b.destination_port, PortSpec::Port { port: 8118 });
            }
            // Nothing else changes.
            off.filter.retain(|f| !blocks.contains(f));
            assert_eq!(off, on);
        }
    }

    #[test]
    fn descriptions_are_unique_per_list() {
        for form in [
            Ipv6InterceptForm::RdrGateway,
            Ipv6InterceptForm::RouteToLoopback,
        ] {
            let mut p = params(form);
            p.block_explicit_port = Some(3128);
            let r = interception_rules(&topo(), &p, &artifacts()).expect("rules");
            let ordered = r.ordered_filter();
            let filter: std::collections::BTreeSet<&str> =
                ordered.iter().map(|f| f.descr()).collect();
            assert_eq!(filter.len(), ordered.len());
            let rdr: std::collections::BTreeSet<&str> =
                r.rdr.iter().map(|x| x.descr.as_str()).collect();
            assert_eq!(rdr.len(), r.rdr.len());
        }
    }

    #[test]
    fn no_quic_block_when_disabled_and_port_checks() {
        let mut p = params(Ipv6InterceptForm::RdrLoopback);
        p.block_quic = false;
        let r = interception_rules(&topo(), &p, &artifacts()).expect("rules");
        assert!(!r.filter.iter().any(|f| f.group == RuleGroup::Quic));
        p.https_port = p.http_port;
        assert!(interception_rules(&topo(), &p, &artifacts()).is_err());
        let mut t = topo();
        t.protected[0].key = "wan".into();
        assert!(
            interception_rules(&t, &params(Ipv6InterceptForm::RdrLoopback), &artifacts()).is_err()
        );
    }

    #[test]
    fn invariants_reject_wide_rules() {
        let good = interception_rules(
            &topo(),
            &params(Ipv6InterceptForm::RdrLoopback),
            &artifacts(),
        )
        .expect("r");
        let mut r = good.clone();
        r.rdr[0].source = RuleEndpoint::InterfaceNet {
            interface: "lan".into(),
        };
        assert!(check_invariants(&r).is_err());
        let mut r = good.clone();
        r.rdr[0].destination = RuleEndpoint::Any;
        assert!(check_invariants(&r).is_err());
        let mut r = good.clone();
        let q = r
            .filter
            .iter_mut()
            .find(|f| f.group == RuleGroup::Quic)
            .expect("q");
        q.source = RuleEndpoint::Any;
        assert!(check_invariants(&r).is_err());
        let mut r = interception_rules(
            &topo(),
            &params(Ipv6InterceptForm::RouteToLoopback),
            &artifacts(),
        )
        .expect("r");
        r.route_to[0].source = RuleEndpoint::Any;
        assert!(check_invariants(&r).is_err());
        let pass_idx = good
            .filter
            .iter()
            .position(|f| f.action == RuleAction::Pass)
            .expect("pass");
        let mut r = good.clone();
        r.filter[pass_idx].source = RuleEndpoint::Any;
        assert!(check_invariants(&r).is_err());
        let mut r = good.clone();
        r.filter[pass_idx].destination = RuleEndpoint::Any;
        assert!(check_invariants(&r).is_err());
        let mut r = good.clone();
        r.filter[pass_idx].destination = RuleEndpoint::Addr {
            addr: "192.0.2.1".parse().expect("a"),
        };
        assert!(check_invariants(&r).is_err());
        let mut r = good.clone();
        r.filter[pass_idx].destination_port = PortSpec::Port { port: 22 };
        assert!(check_invariants(&r).is_err());
        // Probe clients may only pass to the HTTPS listener.
        let mut r = good.clone();
        let probe = r
            .filter
            .iter_mut()
            .find(|f| f.action == RuleAction::Pass && f.source == alias(PROBE_CLIENTS))
            .expect("probe pass");
        probe.destination_port = PortSpec::Port { port: 3129 };
        assert!(check_invariants(&r).is_err());
    }
}
