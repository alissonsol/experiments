//! Requirements: CERT-002, APP-003, PRX-002, NET-007, NET-009
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42efacf0-d13b-4a57-9dd3-e979669d4a77
//!
//! LAN enrollment download page exposure (design 16.2.1, D19):
//!
//! * pf group `EnrollPage`: pass TCP/`<port>` only on the selected protected
//!   networks, only from that network to its own gateway address; explicit
//!   blocks to `(self)` on WAN, management, the non-selected networks and
//!   (after the pass) on the selected networks for other appliance
//!   addresses. The page is never published through port forwards.
//! * Unbound override for `enroll.vopnsense.internal` on the selected
//!   networks only ([`crate::dns::enroll_page_overrides`]).
//! * Auto-disable deadline computation and the guest
//!   [`EnrollPageUpdate`] body.

use crate::dns::{ENROLL_PAGE_HOST, HostOverride, enroll_page_overrides};
use crate::error::ProxyError;
use crate::topology::FirewallTopology;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::IpAddr;
use vop_contracts::guest::{EnrollPageFile, EnrollPageNetwork, EnrollPageUpdate};
use vop_contracts::pfrules::{
    FilterRule, IpFamily, PortSpec, RuleAction, RuleEndpoint, RuleGroup, RuleProto, RuleSet,
};
use vop_domain::UtcTimestamp;
use vop_domain::config::EnrollPageCfg;

/// Maximum auto-disable delay (hours), as in the API (1–168).
pub const MAX_AUTO_DISABLE_HOURS: u32 = 168;
/// Ports the page must never use (DNS, DHCP, proxy, admin, guestd).
pub const RESERVED_PORTS: [u16; 11] = [22, 53, 67, 80, 443, 547, 3127, 3128, 3129, 3130, 8443];

/// Validates the page configuration against the topology.
pub fn validate(topo: &FirewallTopology, cfg: &EnrollPageCfg) -> Result<(), ProxyError> {
    topo.validate()?;
    if cfg.port == 0 || RESERVED_PORTS.contains(&cfg.port) {
        return Err(ProxyError::InvalidValue {
            field: "enroll_page.port",
            reason: "reserved or zero port".into(),
        });
    }
    if let Some(h) = cfg.auto_disable_after_hours
        && (h == 0 || h > MAX_AUTO_DISABLE_HOURS)
    {
        return Err(ProxyError::InvalidValue {
            field: "enroll_page.auto_disable_after_hours",
            reason: "must be 1–168".into(),
        });
    }
    let mut seen = BTreeSet::new();
    for n in &cfg.enabled_networks {
        topo.network(n)?;
        if !seen.insert(n) {
            return Err(ProxyError::InvalidValue {
                field: "enroll_page.enabled_networks",
                reason: format!("duplicate {n}"),
            });
        }
    }
    Ok(())
}

fn rule(
    action: RuleAction,
    descr: String,
    iface: &str,
    source: RuleEndpoint,
    destination: RuleEndpoint,
    port: u16,
) -> FilterRule {
    FilterRule {
        group: RuleGroup::EnrollPage,
        descr,
        interfaces: vec![iface.to_owned()],
        action,
        quick: true,
        family: IpFamily::Inet46,
        proto: RuleProto::Tcp,
        source,
        source_port: PortSpec::Any,
        destination,
        destination_port: PortSpec::Port { port },
        log: action != RuleAction::Pass,
    }
}

/// The `vop:enroll-page` rules. With no selected network every interface
/// gets only the explicit block.
pub fn enroll_page_rules(
    topo: &FirewallTopology,
    cfg: &EnrollPageCfg,
) -> Result<RuleSet, ProxyError> {
    validate(topo, cfg)?;
    let port = cfg.port;
    let mut filter = Vec::new();
    for n in &topo.protected {
        let k = n.key.as_str();
        if cfg.enabled_networks.contains(&n.network) {
            filter.push(rule(
                RuleAction::Pass,
                format!("vop:enroll-page:pass:{}", n.network),
                k,
                RuleEndpoint::InterfaceNet {
                    interface: k.to_owned(),
                },
                RuleEndpoint::InterfaceAddr {
                    interface: k.to_owned(),
                },
                port,
            ));
        }
        filter.push(rule(
            RuleAction::Block,
            format!("vop:enroll-page:block:{}", n.network),
            k,
            RuleEndpoint::Any,
            RuleEndpoint::SelfAddr,
            port,
        ));
    }
    for (k, what) in [(&topo.wan, "wan"), (&topo.mgmt, "mgmt")] {
        filter.push(rule(
            RuleAction::Block,
            format!("vop:enroll-page:block:{what}"),
            k,
            RuleEndpoint::Any,
            RuleEndpoint::SelfAddr,
            port,
        ));
    }
    let set = RuleSet {
        filter,
        ..RuleSet::default()
    };
    set.validate()?;
    check_invariants(topo, &set)?;
    Ok(set)
}

/// Guards design 16.2.1: no pass on WAN or management, every pass is from
/// the network to its own gateway, and WAN and management carry a block.
pub fn check_invariants(topo: &FirewallTopology, set: &RuleSet) -> Result<(), ProxyError> {
    let fail = |m: &str| {
        Err(ProxyError::Topology(format!(
            "enroll page rule invariant violated: {m}"
        )))
    };
    for r in set.filter.iter().filter(|r| r.action == RuleAction::Pass) {
        if r.interfaces
            .iter()
            .any(|i| *i == topo.wan || *i == topo.mgmt)
            || r.interfaces.len() != 1
        {
            return fail("pass on WAN or management");
        }
        let k = &r.interfaces[0];
        if r.destination
            != (RuleEndpoint::InterfaceAddr {
                interface: k.clone(),
            })
            || r.source
                != (RuleEndpoint::InterfaceNet {
                    interface: k.clone(),
                })
        {
            return fail("pass wider than the network gateway");
        }
    }
    for k in [&topo.wan, &topo.mgmt] {
        if !set
            .filter
            .iter()
            .any(|r| r.action == RuleAction::Block && r.interfaces.contains(k))
        {
            return fail("missing WAN/management block");
        }
    }
    Ok(())
}

/// Automatic switch-off time for a page enabled at `enabled_at`.
pub fn disable_deadline(cfg: &EnrollPageCfg, enabled_at: UtcTimestamp) -> Option<UtcTimestamp> {
    cfg.auto_disable_after_hours
        .map(|h| enabled_at.plus_secs(i64::from(h) * 3600))
}

/// True when the page must be switched off at `now`.
pub fn is_expired(disable_at: Option<UtcTimestamp>, now: UtcTimestamp) -> bool {
    disable_at.is_some_and(|d| now >= d)
}

/// The configuration in effect at `now`: no networks once the deadline
/// has passed (rules then block everywhere).
pub fn effective_config(
    cfg: &EnrollPageCfg,
    enabled_at: UtcTimestamp,
    now: UtcTimestamp,
) -> EnrollPageCfg {
    if is_expired(disable_deadline(cfg, enabled_at), now) {
        EnrollPageCfg {
            enabled_networks: Vec::new(),
            ..cfg.clone()
        }
    } else {
        cfg.clone()
    }
}

/// Guest-side network descriptions (gateway address the listener binds).
pub fn guest_networks(
    topo: &FirewallTopology,
    cfg: &EnrollPageCfg,
) -> Result<Vec<EnrollPageNetwork>, ProxyError> {
    validate(topo, cfg)?;
    let mut out = Vec::new();
    for name in &cfg.enabled_networks {
        let n = topo.network(name)?;
        let gws: Vec<IpAddr> = n
            .gw4
            .map(IpAddr::V4)
            .into_iter()
            .chain(n.gw6.map(IpAddr::V6))
            .collect();
        if gws.is_empty() {
            return Err(ProxyError::Topology(format!(
                "network {name} has no gateway address"
            )));
        }
        out.extend(gws.into_iter().map(|g| EnrollPageNetwork {
            name: n.network.clone(),
            interface: n.device.clone(),
            gateway: g,
        }));
    }
    Ok(out)
}

/// URLs shown in the GUI for each selected network.
pub fn page_urls(topo: &FirewallTopology, cfg: &EnrollPageCfg) -> Result<Vec<String>, ProxyError> {
    let mut urls = vec![];
    if cfg.is_enabled() {
        urls.push(format!("http://{ENROLL_PAGE_HOST}:{}/enroll/", cfg.port));
    }
    for n in guest_networks(topo, cfg)? {
        let host = match n.gateway {
            IpAddr::V4(a) => a.to_string(),
            IpAddr::V6(a) => format!("[{a}]"),
        };
        urls.push(format!("http://{host}:{}/enroll/", cfg.port));
    }
    Ok(urls)
}

/// Everything the controller applies for the page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollPagePlan {
    /// pf rules (group `EnrollPage`).
    pub rules: RuleSet,
    /// DNS overrides for `enroll.vopnsense.internal`.
    pub dns: Vec<HostOverride>,
    /// Guest update body.
    pub update: EnrollPageUpdate,
    /// URLs for the GUI.
    pub urls: Vec<String>,
}

/// Builds the plan for the configuration in effect at `now`. `files` are
/// the active (and `next`) enrollment package files; each is checked for
/// private-key material by the guest contract validation.
pub fn plan(
    topo: &FirewallTopology,
    cfg: &EnrollPageCfg,
    files: Vec<EnrollPageFile>,
    enabled_at: UtcTimestamp,
    now: UtcTimestamp,
) -> Result<EnrollPagePlan, ProxyError> {
    let eff = effective_config(cfg, enabled_at, now);
    let rules = enroll_page_rules(topo, &eff)?;
    let dns = enroll_page_overrides(topo, &eff.enabled_networks)?;
    let update = EnrollPageUpdate {
        enabled: eff.is_enabled(),
        setup: None,
        networks: guest_networks(topo, &eff)?,
        port: eff.port,
        files: if eff.is_enabled() { files } else { Vec::new() },
        disable_at: if eff.is_enabled() {
            disable_deadline(&eff, enabled_at)
        } else {
            None
        },
    };
    update.validate()?;
    Ok(EnrollPagePlan {
        rules,
        dns,
        urls: page_urls(topo, &eff)?,
        update,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::tests::topo;

    fn cfg(nets: &[&str]) -> EnrollPageCfg {
        EnrollPageCfg {
            enabled_networks: nets.iter().map(|s| (*s).to_owned()).collect(),
            ..EnrollPageCfg::default()
        }
    }

    #[test]
    fn rules_pass_only_selected() {
        let t = topo();
        let s = enroll_page_rules(&t, &cfg(&["IoT"])).expect("r");
        let passes: Vec<_> = s
            .filter
            .iter()
            .filter(|r| r.action == RuleAction::Pass)
            .collect();
        assert_eq!(passes.len(), 1);
        assert_eq!(passes[0].interfaces, vec!["opt1".to_owned()]);
        assert!(s.filter.iter().all(|r| r.group == RuleGroup::EnrollPage));
        for k in ["wan", "opt9", "lan", "opt1"] {
            assert!(
                s.filter
                    .iter()
                    .any(|r| r.action == RuleAction::Block && r.interfaces == vec![k.to_owned()]),
                "{k}"
            );
        }
        let off = enroll_page_rules(&t, &EnrollPageCfg::default()).expect("off");
        assert!(off.filter.iter().all(|r| r.action == RuleAction::Block));
    }

    #[test]
    fn validation() {
        let t = topo();
        assert!(matches!(
            enroll_page_rules(&t, &cfg(&["WAN"])),
            Err(ProxyError::UnknownNetwork(_))
        ));
        assert!(enroll_page_rules(&t, &cfg(&["LAN", "LAN"])).is_err());
        assert!(
            enroll_page_rules(
                &t,
                &EnrollPageCfg {
                    port: 3128,
                    ..cfg(&["LAN"])
                }
            )
            .is_err()
        );
        assert!(
            enroll_page_rules(
                &t,
                &EnrollPageCfg {
                    port: 0,
                    ..cfg(&["LAN"])
                }
            )
            .is_err()
        );
        assert!(
            enroll_page_rules(
                &t,
                &EnrollPageCfg {
                    auto_disable_after_hours: Some(0),
                    ..cfg(&["LAN"])
                }
            )
            .is_err()
        );
        assert!(
            enroll_page_rules(
                &t,
                &EnrollPageCfg {
                    auto_disable_after_hours: Some(169),
                    ..cfg(&["LAN"])
                }
            )
            .is_err()
        );
    }

    #[test]
    fn invariants_detect_wan_pass() {
        let t = topo();
        let mut s = enroll_page_rules(&t, &cfg(&["LAN"])).expect("r");
        let mut bad = s.clone();
        bad.filter[0].interfaces = vec!["wan".into()];
        assert!(check_invariants(&t, &bad).is_err());
        let mut wide = s.clone();
        wide.filter[0].destination = RuleEndpoint::Any;
        assert!(check_invariants(&t, &wide).is_err());
        s.filter
            .retain(|r| !r.interfaces.contains(&"wan".to_owned()));
        assert!(check_invariants(&t, &s).is_err());
    }

    #[test]
    fn deadline_and_plan() {
        let t = topo();
        let c = cfg(&["LAN", "IoT"]);
        let start = UtcTimestamp::from_secs(1_000);
        let d = disable_deadline(&c, start).expect("d");
        assert_eq!(d, UtcTimestamp::from_secs(1_000 + 24 * 3600));
        assert!(!is_expired(Some(d), UtcTimestamp::from_secs(1_001)));
        assert!(is_expired(Some(d), d));
        assert!(!is_expired(None, d));
        assert_eq!(
            disable_deadline(
                &EnrollPageCfg {
                    auto_disable_after_hours: None,
                    ..c.clone()
                },
                start
            ),
            None
        );

        let file = EnrollPageFile::from_bytes(
            "vOPNsense-CA-1.crt",
            b"-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n",
        );
        let p = plan(
            &t,
            &c,
            vec![file.clone()],
            start,
            UtcTimestamp::from_secs(2_000),
        )
        .expect("plan");
        assert!(p.update.enabled);
        assert_eq!(p.update.disable_at, Some(d));
        assert_eq!(p.update.networks.len(), 3, "LAN v4 + IoT v4 + IoT v6");
        assert!(
            p.update
                .networks
                .iter()
                .all(|n| n.interface.starts_with("vtnet1"))
        );
        assert_eq!(p.dns.len(), 2);
        assert!(
            p.urls
                .contains(&"http://192.168.1.1:8089/enroll/".to_owned())
        );
        assert!(
            p.urls
                .contains(&"http://[fd00:20::1]:8089/enroll/".to_owned())
        );
        assert!(p.urls[0].contains(ENROLL_PAGE_HOST));

        let expired = plan(&t, &c, vec![file.clone()], start, d).expect("expired");
        assert!(!expired.update.enabled);
        assert!(expired.update.files.is_empty());
        assert!(expired.dns.is_empty() && expired.urls.is_empty());
        assert!(
            expired
                .rules
                .filter
                .iter()
                .all(|r| r.action == RuleAction::Block)
        );

        let key = EnrollPageFile::from_bytes("bad.crt", b"-----BEGIN PRIVATE KEY-----\n");
        assert!(matches!(
            plan(&t, &c, vec![key], start, start),
            Err(ProxyError::Guest(_))
        ));

        let mut no_gw = t.clone();
        no_gw.protected[0].gw4 = None;
        assert!(guest_networks(&no_gw, &cfg(&["LAN"])).is_err());
    }
}
