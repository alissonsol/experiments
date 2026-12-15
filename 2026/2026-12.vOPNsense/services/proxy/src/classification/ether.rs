//! Requirements: PRX-003, PRX-005, PRX-006, PRX-007
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42510c67-40c8-49bf-8bf1-9389a07b3f5b
//!
//! Link-layer classification policy (design 15.3; the model is
//! `vop_contracts::pfrules::ether`). For every enrolled client (active and
//! probe-verified, including `trust_failed`, which stays intercepted) the
//! bound MAC is tagged on the guest device of its bound network; each such
//! device then rejects TCP 80/443 (and, when QUIC is blocked, UDP 80/443)
//! from tagged sources whose address is not in `vop_enrolled4/6`, unless
//! the destination is an approved no-interception destination (or a QUIC
//! exception). The learned addresses keep matching the interception rules
//! of design 15.2 unchanged.
//!
//! Nothing is tagged while interception is not active (exclusion policy
//! not approved, interception stopped under fail-open): an enrolled client
//! is then routed directly like every other one. Clients that are pending,
//! direct, disabled or unknown are never tagged (PRX-006), and devices
//! without an enrolled MAC get no rule at all.

use crate::ProxyError;
use crate::exclusions::{NOINSPECT_DST4, NOINSPECT_DST6};
use crate::interception::{ENROLLED4, ENROLLED6, QUIC_EXCEPT};
use crate::topology::FirewallTopology;
use std::collections::{BTreeMap, BTreeSet};
use vop_contracts::pfrules::ether::{
    ENROLLED_MAC_TAG, EtherRule, LinkLayerPolicy, NEUTRAL_TAG, TaggedRule,
};
use vop_contracts::pfrules::{IpFamily, RuleAction, RuleEndpoint, RuleProto};
use vop_domain::enrollment::{Client, ClientBinding};
use vop_domain::network::MacAddr;

/// Destination ports the transparent interception redirects (design 15.2).
pub const INTERCEPTED_PORTS: [u16; 2] = [80, 443];

/// Inputs of the link-layer policy besides the clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkLayerInputs {
    /// Transparent interception is active: the exclusion policy is
    /// approved (PRX-005) and interception is not stopped under fail-open.
    pub interception_active: bool,
    /// QUIC (UDP 80/443) is blocked for enrolled clients (PRX-005).
    pub block_quic: bool,
}

/// Enrolled MACs of one protected network: (network id, guest device, MACs).
pub type NetworkMacs = (String, String, BTreeSet<MacAddr>);

/// The enrolled MACs per guest device: table-eligible clients whose bound
/// network is a protected network of `topo`, in topology order. Bindings
/// to an unknown network are returned separately (they cannot be tagged).
pub fn enrolled_macs(
    clients: &[(Client, ClientBinding)],
    topo: &FirewallTopology,
) -> (Vec<NetworkMacs>, BTreeSet<String>) {
    let mut by_net: BTreeMap<&str, BTreeSet<MacAddr>> = BTreeMap::new();
    let mut unknown = BTreeSet::new();
    for (c, b) in clients.iter().filter(|(c, _)| c.is_table_eligible()) {
        if topo.protected.iter().any(|p| p.network == b.network_id) {
            by_net
                .entry(b.network_id.as_str())
                .or_default()
                .insert(b.mac);
        } else {
            unknown.insert(format!("{} ({})", c.display_name, b.network_id));
        }
    }
    let devices = topo
        .protected
        .iter()
        .filter_map(|p| {
            by_net
                .remove(p.network.as_str())
                .map(|m| (p.network.clone(), p.device.clone(), m))
        })
        .collect();
    (devices, unknown)
}

fn not_alias(name: &str) -> RuleEndpoint {
    RuleEndpoint::Not {
        inner: Box::new(RuleEndpoint::Alias {
            name: name.to_owned(),
        }),
    }
}

fn reject(
    network: &str,
    device: &str,
    family: IpFamily,
    proto: RuleProto,
    port: u16,
) -> TaggedRule {
    let (fam, enrolled, exempt) = match (family, proto) {
        (IpFamily::Inet6, RuleProto::Udp) => ("inet6", ENROLLED6, QUIC_EXCEPT),
        (IpFamily::Inet6, _) => ("inet6", ENROLLED6, NOINSPECT_DST6),
        (_, RuleProto::Udp) => ("inet", ENROLLED4, QUIC_EXCEPT),
        _ => ("inet", ENROLLED4, NOINSPECT_DST4),
    };
    let p = if proto == RuleProto::Udp {
        "udp"
    } else {
        "tcp"
    };
    TaggedRule {
        descr: format!("vop:l2:{network}:unlearned:{fam}:{p}:{port}"),
        device: device.to_owned(),
        action: RuleAction::Reject,
        family,
        proto,
        source: not_alias(enrolled),
        destination: not_alias(exempt),
        port,
        tagged: ENROLLED_MAC_TAG.to_owned(),
    }
}

/// Builds the link-layer policy (validated). Empty when interception is
/// not active or no client is enrolled.
pub fn link_layer_policy(
    clients: &[(Client, ClientBinding)],
    topo: &FirewallTopology,
    inputs: LinkLayerInputs,
) -> Result<LinkLayerPolicy, ProxyError> {
    let mut out = LinkLayerPolicy::default();
    if !inputs.interception_active {
        return Ok(out);
    }
    let (devices, _) = enrolled_macs(clients, topo);
    for (network, device, macs) in devices {
        for mac in macs {
            out.ether.push(EtherRule {
                descr: format!("vop:l2:{network}:enrolled:{mac}"),
                device: device.clone(),
                mac: Some(mac),
                tag: ENROLLED_MAC_TAG.to_owned(),
            });
        }
        // A tag set on the parent device must not reach this device's
        // rules (hardware VLAN tagging, see the contract module).
        out.ether.push(EtherRule {
            descr: format!("vop:l2:{network}:other"),
            device: device.clone(),
            mac: None,
            tag: NEUTRAL_TAG.to_owned(),
        });
        for family in [IpFamily::Inet, IpFamily::Inet6] {
            for port in INTERCEPTED_PORTS {
                out.tagged
                    .push(reject(&network, &device, family, RuleProto::Tcp, port));
            }
            if inputs.block_quic {
                for port in INTERCEPTED_PORTS {
                    out.tagged
                        .push(reject(&network, &device, family, RuleProto::Udp, port));
                }
            }
        }
    }
    out.validate()?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classification::tests::{M1, M2, binding, client};
    use crate::topology::tests::topo;
    use vop_domain::enrollment::{ClientStatus, ProbeResult};

    const ON: LinkLayerInputs = LinkLayerInputs {
        interception_active: true,
        block_quic: true,
    };

    fn active() -> Client {
        client(ClientStatus::Active, Some(ProbeResult::Verified))
    }

    #[test]
    fn tags_enrolled_macs_on_their_bound_device() {
        let a = active();
        let b = active();
        let mut tf = active();
        tf.trust_failed = true;
        let pending = client(ClientStatus::AuthorizedUnverified, None);
        let direct = client(ClientStatus::Direct, Some(ProbeResult::Verified));
        let clients = vec![
            (a.clone(), binding(&a, M1, "192.168.1.10", "LAN")),
            (b.clone(), binding(&b, M2, "192.168.20.10", "IoT")),
            (tf.clone(), binding(&tf, M2, "192.168.1.11", "LAN")),
            (
                pending.clone(),
                binding(&pending, "02:00:00:00:00:03", "192.168.1.12", "LAN"),
            ),
            (
                direct.clone(),
                binding(&direct, "02:00:00:00:00:04", "192.168.1.13", "LAN"),
            ),
        ];
        let p = link_layer_policy(&clients, &topo(), ON).expect("policy");
        let macs: Vec<(String, String)> = p
            .enrolled_macs()
            .into_iter()
            .map(|(d, m)| (d, m.to_string()))
            .collect();
        assert_eq!(
            macs,
            vec![
                ("vtnet1".to_owned(), M1.to_owned()),
                ("vtnet1".to_owned(), M2.to_owned()),
                ("vtnet1_vlan20".to_owned(), M2.to_owned()),
            ]
        );
        // per device: MAC rules, then the catch-all
        let order: Vec<(&str, Option<String>)> = p
            .ether
            .iter()
            .map(|r| (r.device.as_str(), r.mac.map(|m| m.to_string())))
            .collect();
        assert_eq!(
            order,
            vec![
                ("vtnet1", Some(M1.to_owned())),
                ("vtnet1", Some(M2.to_owned())),
                ("vtnet1", None),
                ("vtnet1_vlan20", Some(M2.to_owned())),
                ("vtnet1_vlan20", None),
            ]
        );
        // 2 families x (2 TCP + 2 UDP) per device
        assert_eq!(p.tagged.len(), 16);
        let conf = p.anchor_conf().expect("conf");
        assert!(conf.contains("block return in quick on vtnet1 inet proto tcp from ! <vop_enrolled4> to ! <vop_noinspect_dst4> port 443 tagged vop_enrolled_mac"));
        assert!(conf.contains("block return in quick on vtnet1_vlan20 inet6 proto udp from ! <vop_enrolled6> to ! <vop_quic_except> port 80 tagged vop_enrolled_mac"));
        assert!(conf.contains("ether pass in quick on vtnet1_vlan20 tag vop_l2_other"));
        // every rule rejects, none passes (PRX-006: nothing is redirected
        // or allowed by this model)
        assert!(
            p.tagged
                .iter()
                .all(|r| r.action == RuleAction::Reject && r.tagged == ENROLLED_MAC_TAG)
        );
    }

    #[test]
    fn quic_rules_follow_the_configuration() {
        let a = active();
        let clients = vec![(a.clone(), binding(&a, M1, "192.168.1.10", "LAN"))];
        let p = link_layer_policy(
            &clients,
            &topo(),
            LinkLayerInputs {
                block_quic: false,
                ..ON
            },
        )
        .expect("policy");
        assert_eq!(p.tagged.len(), 4);
        assert!(p.tagged.iter().all(|r| r.proto == RuleProto::Tcp));
    }

    #[test]
    fn nothing_without_interception_or_enrolled_clients() {
        let a = active();
        let clients = vec![(a.clone(), binding(&a, M1, "192.168.1.10", "LAN"))];
        let off = LinkLayerInputs {
            interception_active: false,
            block_quic: true,
        };
        assert!(
            link_layer_policy(&clients, &topo(), off)
                .expect("p")
                .is_empty()
        );
        assert!(link_layer_policy(&[], &topo(), ON).expect("p").is_empty());
        let pending = client(ClientStatus::AuthorizedUnverified, None);
        let only_pending = vec![(
            pending.clone(),
            binding(&pending, M1, "192.168.1.10", "LAN"),
        )];
        assert!(
            link_layer_policy(&only_pending, &topo(), ON)
                .expect("p")
                .is_empty()
        );
    }

    #[test]
    fn unknown_networks_are_reported_not_tagged() {
        let a = active();
        let clients = vec![(a.clone(), binding(&a, M1, "10.9.9.9", "Gone"))];
        let (devices, unknown) = enrolled_macs(&clients, &topo());
        assert!(devices.is_empty());
        assert_eq!(unknown.len(), 1);
        assert!(unknown.iter().next().is_some_and(|u| u.contains("Gone")));
        assert!(
            link_layer_policy(&clients, &topo(), ON)
                .expect("p")
                .is_empty()
        );
    }
}
