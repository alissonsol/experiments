//! Requirements: NET-001, FAIL-003, FAIL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42514e00-bbae-4055-8502-b7fe34f34270
//!
//! sysctl settings applied by the privileged helper (`SetSysctl`, design
//! 8): bridge netfilter off for the normal topology (host `inet` rules,
//! the route guard included, never see bridged traffic; the helper's
//! `ApplyHostTopology` writes these keys itself whenever `br_netfilter` is
//! loaded, [`topology_sysctls`] lists them), and for the fail-open
//! fallback IPv4 forwarding plus IPv6 forwarding on the vOPNsense
//! interfaces only (design 13.3), reverted at deactivation to the values
//! captured before activation (the helper records them in the
//! `CaptureSysctls` activation step).
//!
//! IPv6: the per-interface `forwarding` key only switches router behaviour
//! (RA handling, `IsRouter`); the kernel routes IPv6 received on an
//! interface when `net.ipv6.conf.all.forwarding=1` or, from kernel 6.17
//! (Ubuntu 26.04 ships 7.0), the per-interface `force_forwarding=1`. The
//! fallback sets `force_forwarding` on the WAN link and every protected
//! interface with IPv6, so host interfaces outside vOPNsense keep their
//! behaviour. The PPPoE link `vop-ppp0` appears only after pppd has
//! connected (after the sysctl step), so a PPPoE WAN with IPv6 also sets
//! `net.ipv6.conf.all.forwarding=1` (restored at deactivation). Every
//! setting is checked against the privileged allowlist
//! ([`vop_contracts::privileged::validate_sysctl`]).
//!
//! IPv4: `net.ipv4.ip_forward` 0→1 turns `forwarding` on for every
//! existing interface and for `conf/default`, but a 1→1 write changes
//! nothing. The fallback therefore also sets `net.ipv4.conf.<if>.forwarding`
//! on `br-wan`, the WAN link and every protected interface, so it does not
//! depend on what the bridges inherited (another tool may have turned it
//! off on them); deactivation puts back the values recorded before. Since
//! the route guard (`inet vopnsense_failclosed`) closes host routing on
//! the vOPNsense interfaces outside fail-open, no setting here is needed
//! for FAIL-003, and none is turned off by the topology.
//!
//! Keys use the allowlist spelling: a VLAN device `br-lan.20` is written
//! `net.ipv6.conf.br-lan.20.force_forwarding`; the helper maps it to
//! `/proc/sys/net/ipv6/conf/br-lan.20/force_forwarding`
//! (`vop_contracts::privileged::sysctl_proc_path`).

use crate::error::{NetworkError, Result};
use crate::model::{BR_LAN, BR_WAN, protected_nets, wan_has_v6, wan_ifaces};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use vop_contracts::privileged::{PrivOp, validate_sysctl};
use vop_domain::config::DesiredConfig;

/// One sysctl key/value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysctlSetting {
    /// Key.
    pub key: String,
    /// Value (`0` or `1`).
    pub value: String,
}

impl SysctlSetting {
    /// Validated setting.
    pub fn new(key: impl Into<String>, value: impl Into<String>) -> Result<Self> {
        let (key, value) = (key.into(), value.into());
        validate_sysctl(&key, &value).map_err(|e| NetworkError::Sysctl {
            key: key.clone(),
            reason: e.to_string(),
        })?;
        Ok(SysctlSetting { key, value })
    }

    /// The privileged operation.
    pub fn priv_op(&self) -> PrivOp {
        PrivOp::SetSysctl {
            key: self.key.clone(),
            value: self.value.clone(),
        }
    }
}

/// IPv4 forwarding key.
pub const IPV4_FORWARD: &str = "net.ipv4.ip_forward";
/// Bridge netfilter keys (kept at 0, design 12.1).
pub const BRIDGE_NF_KEYS: [&str; 3] = [
    "net.bridge.bridge-nf-call-iptables",
    "net.bridge.bridge-nf-call-ip6tables",
    "net.bridge.bridge-nf-call-arptables",
];

/// Settings of the normal topology: bridge netfilter off. The helper's
/// `ApplyHostTopology` writes them when `/proc/sys/net/bridge` exists
/// (the module is loaded); deactivate-and-restore puts back the captured
/// values.
pub fn topology_sysctls() -> Result<Vec<SysctlSetting>> {
    BRIDGE_NF_KEYS
        .iter()
        .map(|k| SysctlSetting::new(*k, "0"))
        .collect()
}

/// Global IPv6 forwarding key (PPPoE WAN with IPv6 only).
pub const IPV6_ALL_FORWARDING: &str = "net.ipv6.conf.all.forwarding";

fn fwd4(ifname: &str) -> String {
    format!("net.ipv4.conf.{ifname}.forwarding")
}

fn fwd6(ifname: &str) -> String {
    format!("net.ipv6.conf.{ifname}.forwarding")
}

fn force_fwd6(ifname: &str) -> String {
    format!("net.ipv6.conf.{ifname}.force_forwarding")
}

/// Interfaces whose IPv6 forwarding the fallback enables: the WAN link
/// (and `br-wan` under a WAN VLAN) when the WAN has IPv6, `br-lan` and
/// every protected interface that has IPv6.
fn v6_ifaces(cfg: &DesiredConfig) -> Vec<String> {
    let mut out = Vec::new();
    if wan_has_v6(cfg) {
        let w = wan_ifaces(cfg);
        if w.link != BR_WAN {
            out.push(BR_WAN.to_owned());
        }
        out.push(w.link);
    }
    let nets = protected_nets(cfg);
    if nets.iter().any(|n| n.net.v6.is_some())
        && !nets
            .iter()
            .any(|n| n.host_if == BR_LAN && n.net.v6.is_some())
    {
        out.push(BR_LAN.to_owned());
    }
    out.extend(
        nets.iter()
            .filter(|n| n.net.v6.is_some())
            .map(|n| n.host_if.clone()),
    );
    out
}

/// Interfaces whose IPv4 `forwarding` the fallback sets: `br-wan`, the WAN
/// link (`br-wan.<vid>` under a WAN VLAN) and every protected interface.
/// `vop-ppp0` exists only after pppd connected (after the sysctl step); it
/// inherits `conf/default`, which the `ip_forward` 0→1 write turned on.
fn v4_ifaces(cfg: &DesiredConfig) -> Vec<String> {
    let mut out = vec![BR_WAN.to_owned()];
    let link = wan_ifaces(cfg).link;
    if link != BR_WAN {
        out.push(link);
    }
    for n in protected_nets(cfg) {
        if !out.contains(&n.host_if) {
            out.push(n.host_if.clone());
        }
    }
    out
}

/// Settings applied at fallback activation, in order: IPv4 forwarding,
/// then per IPv4 interface `forwarding` ([`v4_ifaces`]), then per IPv6
/// interface `forwarding` and `force_forwarding`, then `all.forwarding`
/// for a PPPoE WAN with IPv6.
pub fn fallback_activation(cfg: &DesiredConfig) -> Result<Vec<SysctlSetting>> {
    let mut v = vec![SysctlSetting::new(IPV4_FORWARD, "1")?];
    for i in v4_ifaces(cfg) {
        v.push(SysctlSetting::new(fwd4(&i), "1")?);
    }
    for i in v6_ifaces(cfg) {
        v.push(SysctlSetting::new(fwd6(&i), "1")?);
        v.push(SysctlSetting::new(force_fwd6(&i), "1")?);
    }
    if wan_has_v6(cfg) && wan_ifaces(cfg).pppoe {
        v.push(SysctlSetting::new(IPV6_ALL_FORWARDING, "1")?);
    }
    Ok(v)
}

/// Settings applied at deactivation: the activation keys in reverse order,
/// each restored to its captured value (`captured`, keyed by sysctl key;
/// `0` when unknown).
pub fn fallback_deactivation(
    cfg: &DesiredConfig,
    captured: &BTreeMap<String, String>,
) -> Result<Vec<SysctlSetting>> {
    fallback_activation(cfg)?
        .into_iter()
        .rev()
        .map(|s| {
            let value = captured
                .get(&s.key)
                .map(String::as_str)
                .filter(|v| *v == "0" || *v == "1")
                .unwrap_or("0");
            SysctlSetting::new(s.key, value)
        })
        .collect()
}

/// True if the fallback forwards IPv6 (WAN or any protected network has
/// IPv6).
pub fn fallback_needs_ipv6_forwarding(cfg: &DesiredConfig) -> bool {
    wan_has_v6(cfg) || protected_nets(cfg).iter().any(|n| n.net.v6.is_some())
}

/// Forwarding aspects the allowlisted sysctls cannot express. Empty since
/// the allowlist covers `force_forwarding` and `all.forwarding`; kept so
/// the disclosure list stays the single place for such limits.
pub fn fallback_sysctl_limitations(_cfg: &DesiredConfig) -> Vec<String> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::{dual_stack, pppoe, static_wan};

    fn keys(v: &[SysctlSetting]) -> Vec<&str> {
        v.iter().map(|s| s.key.as_str()).collect()
    }

    #[test]
    fn lists() {
        let t = topology_sysctls().expect("topology");
        assert!(t.iter().all(|s| s.value == "0"));
        assert_eq!(t.len(), 3);
        let a = fallback_activation(&dual_stack()).expect("activation");
        assert_eq!(
            keys(&a),
            vec![
                "net.ipv4.ip_forward",
                "net.ipv4.conf.br-wan.forwarding",
                "net.ipv4.conf.br-lan.forwarding",
                "net.ipv4.conf.br-lan.20.forwarding",
                "net.ipv4.conf.br-lan.30.forwarding",
                "net.ipv6.conf.br-wan.forwarding",
                "net.ipv6.conf.br-wan.force_forwarding",
                "net.ipv6.conf.br-lan.forwarding",
                "net.ipv6.conf.br-lan.force_forwarding",
                "net.ipv6.conf.br-lan.20.forwarding",
                "net.ipv6.conf.br-lan.20.force_forwarding",
                "net.ipv6.conf.br-lan.30.forwarding",
                "net.ipv6.conf.br-lan.30.force_forwarding",
            ]
        );
        for s in &a {
            vop_contracts::privileged::sysctl_proc_path(&s.key).expect(&s.key);
        }
        let mut cap = BTreeMap::new();
        cap.insert("net.ipv4.ip_forward".to_owned(), "1".to_owned());
        cap.insert(
            "net.ipv6.conf.br-wan.forwarding".to_owned(),
            "bogus".to_owned(),
        );
        let d = fallback_deactivation(&dual_stack(), &cap).expect("deactivation");
        assert_eq!(
            d.last().map(|s| (s.key.as_str(), s.value.as_str())),
            Some(("net.ipv4.ip_forward", "1"))
        );
        assert!(
            d.iter()
                .filter(|s| s.key != IPV4_FORWARD)
                .all(|s| s.value == "0")
        );
        assert!(matches!(d[0].priv_op(), PrivOp::SetSysctl { .. }));
        let p = fallback_activation(&pppoe()).expect("pppoe");
        assert!(keys(&p).contains(&"net.ipv6.conf.br-wan.7.force_forwarding"));
        assert_eq!(
            keys(&p).last(),
            Some(&IPV6_ALL_FORWARDING),
            "PPPoE IPv6 routes through all.forwarding"
        );
        assert!(fallback_sysctl_limitations(&pppoe()).is_empty());
        assert!(
            !keys(&a).contains(&IPV6_ALL_FORWARDING),
            "only PPPoE needs the global key"
        );
        // IPv4-only: no IPv6 key at all.
        let mut v4 = dual_stack();
        v4.wan.v6 = vop_domain::config::Wan6::None;
        v4.lan.untagged.iter_mut().for_each(|n| n.v6 = None);
        v4.vlans.iter_mut().for_each(|x| x.net.v6 = None);
        assert!(!fallback_needs_ipv6_forwarding(&v4));
        assert_eq!(
            keys(&fallback_activation(&v4).expect("v4")),
            vec![
                IPV4_FORWARD,
                "net.ipv4.conf.br-wan.forwarding",
                "net.ipv4.conf.br-lan.forwarding",
                "net.ipv4.conf.br-lan.20.forwarding",
                "net.ipv4.conf.br-lan.30.forwarding",
            ]
        );
        assert!(
            keys(&fallback_activation(&v4).expect("v4"))
                .iter()
                .all(|k| !k.starts_with("net.ipv6")),
            "IPv4-only: no IPv6 key at all"
        );
        // A protected network with IPv6 alone also needs forwarding.
        let mut lan6 = v4.clone();
        lan6.vlans[0].net.v6 = dual_stack().vlans[0].net.v6.clone();
        assert!(fallback_needs_ipv6_forwarding(&lan6));
        let mut c = dual_stack();
        c.lan.untagged = None;
        assert!(
            keys(&fallback_activation(&c).expect("a"))
                .contains(&"net.ipv6.conf.br-lan.force_forwarding")
        );
        // The WAN VLAN link carries IPv4 forwarding as well as br-wan.
        let pk = keys(&p);
        let at = |k: &str| pk.iter().position(|x| *x == k).expect(k);
        assert!(at("net.ipv4.conf.br-wan.forwarding") < at("net.ipv4.conf.br-wan.7.forwarding"));
        assert!(!pk.contains(&"net.ipv4.conf.vop-ppp0.forwarding"));
        assert!(at(IPV4_FORWARD) < at("net.ipv4.conf.br-wan.forwarding"));
        let s = fallback_activation(&static_wan()).expect("static");
        assert_eq!(
            s.iter()
                .filter(|x| x.key.starts_with("net.ipv4.conf."))
                .count(),
            keys(&s).len() - 7,
            "IPv4 per-interface keys come on top of the 7 others"
        );
        assert!(SysctlSetting::new("kernel.panic", "1").is_err());
        assert!(SysctlSetting::new(IPV4_FORWARD, "2").is_err());
    }
}
