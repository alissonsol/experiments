//! Requirements: NET-001, NET-002, NET-005, NET-006, NET-007, NET-009, NET-010, FAIL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42be14df-2a47-461d-9160-1d00e731f582
//!
//! Network validation beyond [`vop_domain::config::DesiredConfig::validate`],
//! using the discovered host inventory ([`NicInfo`]):
//!
//! * role resolution by persisted stable identity (PCI path **and**
//!   permanent MAC, NET-002). A missing identity yields `Missing` with
//!   capability `Wan`/`Lan` failed and **no substitution**, even if another
//!   NIC now has the old name;
//! * Wi-Fi rejection based on what the host reports now (NET-002);
//! * interface role conflicts: a role NIC that is a vOPNsense-reserved
//!   name, is assigned another role, or carries host addresses / the
//!   default route (expected interruption, NET-010);
//! * management overlap with addresses discovered on the host (NET-009);
//! * IPv6 port forwards that would need NAT66 (NET-005/007);
//! * fail-open fallback disclosures (DNS over TLS, static WAN DNS).

use crate::model::HostNics;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use vop_contracts::api::NicInfo;
use vop_domain::capability::CapabilityId;
use vop_domain::config::{DesiredConfig, DnsMode, Wan6, WanMode};
use vop_domain::network::{NicIdentity, NicKind, nets_overlap};
use vop_domain::policy::FailurePolicy;
use vop_domain::validation::{IssueSeverity, ValidationIssue};

/// Resolution of one interface role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RoleState {
    /// No interface assigned to the role.
    Unassigned,
    /// The persisted identity is present under `name`.
    Present {
        /// Current kernel name.
        name: String,
    },
    /// The persisted identity is not present. No other NIC is substituted.
    Missing {
        /// Persisted stable identity (`pci:<path>+<mac>`).
        identity: String,
        /// Why it does not match (absent, or hardware partially changed).
        reason: String,
    },
}

/// Resolution of both roles (design 12.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleResolution {
    /// WAN.
    pub wan: RoleState,
    /// LAN.
    pub lan: RoleState,
}

impl RoleResolution {
    /// Current names when both roles are present.
    pub fn host_nics(&self) -> Option<HostNics> {
        match (&self.wan, &self.lan) {
            (RoleState::Present { name: w }, RoleState::Present { name: l }) => {
                HostNics::new(w.clone(), l.clone()).ok()
            }
            _ => None,
        }
    }

    /// Capabilities that must be marked `Failed` (critical alarm, no
    /// substitution, design 12.5). The domain has no `Lan` capability: a
    /// missing LAN NIC fails routing on the protected side
    /// (`Routing4`, `Routing6`).
    pub fn failed_capabilities(&self) -> Vec<CapabilityId> {
        let mut v = Vec::new();
        if matches!(self.wan, RoleState::Missing { .. }) {
            v.push(CapabilityId::Wan);
        }
        if matches!(self.lan, RoleState::Missing { .. }) {
            v.push(CapabilityId::Routing4);
            v.push(CapabilityId::Routing6);
        }
        v
    }
}

fn resolve_one(id: Option<&NicIdentity>, inventory: &[NicInfo]) -> RoleState {
    let Some(id) = id else {
        return RoleState::Unassigned;
    };
    if let Some(n) = inventory
        .iter()
        .find(|n| n.identity.pci_path == id.pci_path && n.identity.perm_mac == id.perm_mac)
    {
        return RoleState::Present {
            name: n.identity.name.clone(),
        };
    }
    let reason = if inventory.iter().any(|n| n.identity.pci_path == id.pci_path) {
        "a different NIC (other permanent MAC) is now in this PCI slot"
    } else if inventory.iter().any(|n| n.identity.perm_mac == id.perm_mac) {
        "the NIC was moved to another PCI slot"
    } else {
        "the NIC is not present"
    };
    RoleState::Missing {
        identity: id.stable_id(),
        reason: reason.to_owned(),
    }
}

/// Resolves the WAN and LAN roles against the discovered inventory by
/// exact stable identity (NET-002).
pub fn resolve_roles(cfg: &DesiredConfig, inventory: &[NicInfo]) -> RoleResolution {
    RoleResolution {
        wan: resolve_one(cfg.interfaces.wan.as_ref(), inventory),
        lan: resolve_one(cfg.interfaces.lan.as_ref(), inventory),
    }
}

fn issue(sev: IssueSeverity, path: &str, req: &str, msg: impl Into<String>) -> ValidationIssue {
    ValidationIssue {
        path: path.to_owned(),
        severity: sev,
        message: msg.into(),
        req: req.to_owned(),
    }
}

const RESERVED: [&str; 6] = ["br-", "vnet", "vif", "macvtap", "vop", "ppp"];

/// Validation with host facts beyond the domain checks. Returns issues
/// in the same format as [`DesiredConfig::validate`].
pub fn validate_network(cfg: &DesiredConfig, inventory: &[NicInfo]) -> Vec<ValidationIssue> {
    use IssueSeverity::{Error, Warning};
    let mut v = Vec::new();
    let roles = resolve_roles(cfg, inventory);
    for (path, role, state, other) in [
        (
            "interfaces.wan",
            "WAN",
            &roles.wan,
            cfg.interfaces.wan.as_ref(),
        ),
        (
            "interfaces.lan",
            "LAN",
            &roles.lan,
            cfg.interfaces.lan.as_ref(),
        ),
    ] {
        match state {
            RoleState::Unassigned => {}
            RoleState::Missing { identity, reason } => v.push(issue(
                Error,
                path,
                "NET-002",
                format!("{role} interface {identity} is missing ({reason}); no other interface is substituted"),
            )),
            RoleState::Present { name } => {
                let Some(info) = inventory.iter().find(|n| &n.identity.name == name) else { continue };
                if info.identity.kind == NicKind::Wireless || name.starts_with("wl") {
                    v.push(issue(Error, path, "NET-002", format!("{name} is a Wi-Fi interface; Wi-Fi cannot carry WAN or LAN")));
                } else if info.identity.kind != NicKind::Ethernet {
                    v.push(issue(Error, path, "NET-002", format!("{name} is not a physical Ethernet interface")));
                }
                if RESERVED.iter().any(|p| name.starts_with(p)) {
                    v.push(issue(Error, path, "NET-002", format!("{name} uses a name reserved for vOPNsense links")));
                }
                if let Some(r) = info.role.as_deref()
                    && !r.eq_ignore_ascii_case(role)
                {
                    v.push(issue(Error, path, "NET-002", format!("{name} is already assigned the {r} role")));
                }
                if info.default_route || !info.addresses.is_empty() {
                    v.push(issue(
                        Warning,
                        path,
                        "NET-010",
                        format!(
                            "{name} currently carries host connectivity ({}{}); it is removed when {role} is activated",
                            info.addresses.join(", "),
                            if info.default_route { ", default route" } else { "" }
                        ),
                    ));
                }
                if other.is_some_and(|o| o.name != *name) {
                    v.push(issue(
                        Warning,
                        path,
                        "NET-002",
                        format!("the persisted {role} NIC is now named {name}; its identity is unchanged"),
                    ));
                }
            }
        }
    }
    // Management overlap with discovered host addresses (NET-009).
    for n in inventory {
        for a in &n.addresses {
            let Ok(net) = a
                .parse::<IpNet>()
                .or_else(|_| a.parse::<IpAddr>().map(IpNet::from))
            else {
                continue;
            };
            let mgmt = IpNet::V4(cfg.mgmt.v4.trunc());
            if nets_overlap(&net.trunc(), &mgmt) && n.identity.name != crate::model::MGMT_BRIDGE {
                v.push(issue(
                    Error,
                    "mgmt.v4",
                    "NET-009",
                    format!(
                        "the management subnet {mgmt} overlaps {a} on {}",
                        n.identity.name
                    ),
                ));
            }
        }
    }
    // IPv6 port forwards cannot translate ports (no NAT66, NET-005).
    for (i, pf) in cfg.firewall.port_forwards.iter().enumerate() {
        if pf.dst.is_ipv6() && pf.dst_port != pf.wan_port.start {
            v.push(issue(
                Error,
                &format!("firewall.port_forwards[{i}].dst_port"),
                "NET-005",
                "an IPv6 port forward is a pinhole and cannot change the port (NAT66 is off)",
            ));
        }
    }
    // Fail-open fallback disclosures (FAIL-004).
    if cfg.failure.policy == FailurePolicy::FailOpen {
        if cfg.dns.mode == DnsMode::Forward && cfg.dns.dot {
            v.push(issue(
                Warning,
                "dns.dot",
                "FAIL-004",
                "the fail-open fallback forwards DNS without TLS",
            ));
        }
        if cfg.dns.mode == DnsMode::Recursive
            && matches!(cfg.wan.mode4, WanMode::Static4 { .. })
            && !matches!(cfg.wan.v6, Wan6::Dhcp6Pd { .. })
        {
            v.push(issue(
                Warning,
                "dns.mode",
                "FAIL-004",
                "a static WAN learns no ISP resolver; configure forwarding upstreams for DNS in fail-open",
            ));
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::{dual_stack, static_wan};

    fn info(name: &str, pci: &str, mac: &str, kind: NicKind) -> NicInfo {
        NicInfo {
            identity: NicIdentity {
                pci_path: pci.into(),
                perm_mac: mac.parse().expect("m"),
                name: name.into(),
                kind,
            },
            driver: "igc".into(),
            carrier: Some(true),
            speed_mbps: Some(1000),
            addresses: vec![],
            default_route: false,
            iommu_group: None,
            sriov: false,
            role: None,
        }
    }

    fn inventory() -> Vec<NicInfo> {
        vec![
            info(
                "enp1s0",
                "0000:01:00.0",
                "00:11:22:33:44:01",
                NicKind::Ethernet,
            ),
            info(
                "enp2s0",
                "0000:02:00.0",
                "00:11:22:33:44:02",
                NicKind::Ethernet,
            ),
        ]
    }

    #[test]
    fn roles_present_and_missing() {
        let cfg = dual_stack();
        let r = resolve_roles(&cfg, &inventory());
        assert_eq!(
            r.host_nics(),
            Some(HostNics::new("enp1s0", "enp2s0").expect("n"))
        );
        assert!(r.failed_capabilities().is_empty());
        assert!(validate_network(&cfg, &inventory()).is_empty());
        // Swapped card in the LAN slot, WAN moved slot: no substitution.
        let mut inv = inventory();
        inv[1].identity.perm_mac = "00:11:22:33:44:99".parse().expect("m");
        inv[0].identity.pci_path = "0000:05:00.0".into();
        let r = resolve_roles(&cfg, &inv);
        assert_eq!(r.host_nics(), None);
        assert_eq!(
            r.failed_capabilities(),
            vec![
                CapabilityId::Wan,
                CapabilityId::Routing4,
                CapabilityId::Routing6
            ]
        );
        match &r.lan {
            RoleState::Missing { reason, .. } => assert!(reason.contains("different NIC")),
            other => panic!("{other:?}"),
        }
        match &r.wan {
            RoleState::Missing { reason, .. } => assert!(reason.contains("moved")),
            other => panic!("{other:?}"),
        }
        let r = resolve_roles(&cfg, &[]);
        assert!(
            matches!(&r.wan, RoleState::Missing { reason, .. } if reason.contains("not present"))
        );
        let issues = validate_network(&cfg, &[]);
        assert_eq!(issues.iter().filter(|i| i.req == "NET-002").count(), 2);
        let mut c = cfg.clone();
        c.interfaces.wan = None;
        assert_eq!(resolve_roles(&c, &inventory()).wan, RoleState::Unassigned);
        assert!(validate_network(&c, &inventory()).is_empty());
    }

    #[test]
    fn inventory_conflicts() {
        let cfg = dual_stack();
        let mut inv = inventory();
        inv[0].identity.kind = NicKind::Wireless;
        inv[0].addresses = vec!["192.0.2.10/24".into()];
        inv[0].default_route = true;
        inv[1].identity.name = "vnet-x".into();
        inv[1].identity.kind = NicKind::Virtual;
        inv[1].role = Some("wan".into());
        inv.push(info(
            "enp9s0",
            "0000:09:00.0",
            "00:11:22:33:44:09",
            NicKind::Ethernet,
        ));
        inv[2].addresses = vec!["10.255.253.2".into(), "garbage".into()];
        let issues = validate_network(&cfg, &inv);
        let msgs: Vec<String> = issues
            .iter()
            .map(|i| format!("{} {}", i.path, i.message))
            .collect();
        assert!(msgs.iter().any(|m| m.contains("Wi-Fi")), "{msgs:#?}");
        assert!(msgs.iter().any(|m| m.contains("default route")));
        assert!(msgs.iter().any(|m| m.contains("not a physical Ethernet")));
        assert!(msgs.iter().any(|m| m.contains("reserved")));
        assert!(
            msgs.iter()
                .any(|m| m.contains("already assigned the wan role"))
        );
        assert!(msgs.iter().any(|m| m.contains("now named vnet-x")));
        assert!(msgs.iter().any(|m| m.starts_with("mgmt.v4")), "{msgs:#?}");
    }

    #[test]
    fn port_forward_and_fallback_checks() {
        let mut cfg = static_wan();
        cfg.firewall
            .port_forwards
            .push(vop_domain::config::PortForward {
                id: "v6".into(),
                proto: vop_domain::network::Proto::Tcp,
                wan_port: vop_domain::network::PortRange::single(80),
                dst: "2001:db8:100:10::5".parse().expect("a"),
                dst_port: 8080,
                src_restrict: None,
                descr: "x".into(),
            });
        cfg.dns.dot = true;
        let issues = validate_network(&cfg, &inventory());
        assert!(issues.iter().any(|i| i.req == "NET-005"));
        assert!(issues.iter().any(|i| i.path == "dns.dot"));
        cfg.dns.mode = DnsMode::Recursive;
        cfg.wan.v6 = Wan6::None;
        let issues = validate_network(&cfg, &inventory());
        assert!(issues.iter().any(|i| i.path == "dns.mode"));
    }
}
