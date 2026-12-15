//! Requirements: SEC-001, SEC-002, FAIL-002, NET-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a69f48-43bd-4ddf-b16e-39970d5bf203
//!
//! IDS platform facts and the protected IPv6 prefixes (design 14.1, 13):
//!
//! * **Hyperscan**: the managed domain runs with `host-passthrough`
//!   (`vop_virt::domain_xml`), so the guest CPU advertises the host's
//!   flags; Hyperscan needs SSSE3. The guest health report carries no CPU
//!   facts, so the host's `/proc/cpuinfo` is the source.
//! * **Delegated prefix**: the guest contract reports no DHCPv6-PD lease.
//!   The prefix is derived from the NDP observations of tracked networks
//!   (`StreamSource::Ndp`): an address seen on a network tracking subnet
//!   ID `s` lies in the `/64` `P | s << 64` of the delegated prefix `P`.
//!   The prefix length is the shortest one that holds every configured
//!   subnet ID; the newest global observation wins, so a renumbered
//!   prefix replaces the old one.
//!
//! Both facts go to [`crate::areas::config_security::ConfigSecurity::set_ids_platform`]
//! (Suricata `HOME_NET`, pattern matcher), and the tracked `/64`s go to
//! recovery as `Event::ProtectedNetworksChanged` (fail-closed tables).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};

use vop_contracts::guest::NdpObservation;
use vop_domain::UtcTimestamp;
use vop_domain::config::{DesiredConfig, V6Addressing};
use vop_filtering::net::Cidr;
use vop_recovery::failclosed::ProtectedNetworks;

use crate::app::AppContext;

/// CPU flag Hyperscan requires.
pub const HYPERSCAN_FLAG: &str = "ssse3";
/// Host CPU description.
pub const CPUINFO: &str = "/proc/cpuinfo";

/// Platform facts last delivered (to avoid re-sending unchanged ones).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlatformState {
    /// Newest global `/64` seen per network (upper 64 bits) and when.
    observed: BTreeMap<String, (u128, UtcTimestamp)>,
    /// Facts sent to config & security.
    sent_facts: Option<(Option<bool>, Option<Cidr>)>,
    /// Protected networks sent to recovery.
    sent_protected: Option<ProtectedNetworks>,
}

impl PlatformState {
    /// Records NDP observations (global unicast addresses only).
    pub fn observe(&mut self, entries: &[NdpObservation]) {
        for e in entries {
            if !is_global(&e.address) {
                continue;
            }
            let net = u128::from(e.address) & !((1u128 << 64) - 1);
            let newer = self
                .observed
                .get(&e.network)
                .is_none_or(|(_, at)| e.seen_at >= *at);
            if newer {
                self.observed.insert(e.network.clone(), (net, e.seen_at));
            }
        }
    }
}

fn is_global(a: &Ipv6Addr) -> bool {
    let first = a.segments()[0];
    !(a.is_unspecified() || a.is_loopback() || a.is_multicast() || (first & 0xffc0) == 0xfe80)
}

/// Hyperscan support from a `/proc/cpuinfo` text; `None` when it cannot
/// be parsed.
pub fn hyperscan_from_cpuinfo(text: &str) -> Option<bool> {
    vop_host::cpu::parse_cpuinfo(text)
        .ok()
        .map(|c| c.has_flag(HYPERSCAN_FLAG))
}

/// Tracked networks of `cfg` with their subnet IDs.
fn tracked(cfg: &DesiredConfig) -> BTreeMap<String, u16> {
    cfg.protected_networks()
        .into_iter()
        .filter_map(|n| match n.v6.as_ref().map(|v| &v.addressing) {
            Some(V6Addressing::Track { pd_subnet_id }) => Some((n.name.clone(), *pd_subnet_id)),
            _ => None,
        })
        .collect()
}

/// The delegated prefix implied by the newest observation on a tracked
/// network; `None` when nothing was seen or the observation contradicts
/// the subnet ID.
pub fn delegated_prefix(cfg: &DesiredConfig, st: &PlatformState) -> Option<Cidr> {
    let ids = tracked(cfg);
    let max_id = ids.values().copied().max()?;
    let bits = 16 - max_id.leading_zeros();
    let (id, net) = st
        .observed
        .iter()
        .filter_map(|(name, (net, at))| ids.get(name).map(|id| (*at, *id, *net)))
        .max_by_key(|(at, _, _)| *at)
        .map(|(_, id, net)| (id, net))?;
    let mask: u128 = ((1u128 << bits) - 1) << 64;
    if (net & mask) >> 64 != u128::from(id) {
        return None;
    }
    let len = u8::try_from(64 - bits).ok()?;
    Cidr::new(IpAddr::V6(Ipv6Addr::from(net & !mask)), len).ok()
}

/// The protected networks of `cfg` with the tracked `/64`s of `delegated`.
pub fn protected_networks(cfg: &DesiredConfig, delegated: Option<Cidr>) -> ProtectedNetworks {
    let mut p = ProtectedNetworks::from_desired(cfg);
    if let Some(d) = delegated {
        for id in tracked(cfg).values() {
            let net = d
                .track_subnet(*id)
                .and_then(|c| c.to_string().parse::<ipnet::Ipv6Net>().ok());
            if let Some(n) = net
                && !p.v6.contains(&n)
            {
                p.v6.push(n);
            }
        }
    }
    p
}

/// Recomputes the facts and delivers the changed ones. Returns true when
/// anything was delivered.
pub async fn refresh(ctx: &AppContext, cfg: &DesiredConfig) -> bool {
    let hyperscan = ctx
        .ports
        .host
        .files
        .read_to_string(CPUINFO)
        .ok()
        .as_deref()
        .and_then(hyperscan_from_cpuinfo);
    let (facts, protected, send_facts, send_protected) = {
        let st = ctx.wiring.platform.lock();
        let delegated = delegated_prefix(cfg, &st);
        let facts = (hyperscan, delegated);
        let protected = protected_networks(cfg, delegated);
        let sf = st.sent_facts.as_ref() != Some(&facts);
        let sp = st.sent_protected.as_ref() != Some(&protected);
        (facts, protected, sf, sp)
    };
    let mut delivered = false;
    if send_facts {
        ctx.areas.config_security.set_ids_platform(facts.0, facts.1);
        ctx.wiring.platform.lock().sent_facts = Some(facts);
        delivered = true;
    }
    // Recovery may not run yet: the networks are sent again next time.
    if send_protected
        && ctx
            .areas
            .lifecycle
            .send(vop_recovery::events::Event::ProtectedNetworksChanged(
                protected.clone(),
            ))
            .await
    {
        ctx.wiring.platform.lock().sent_protected = Some(protected);
        delivered = true;
    }
    delivered
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_domain::config::V6NetCfg;

    fn obs(network: &str, addr: &str, at: i64) -> NdpObservation {
        NdpObservation {
            network: network.into(),
            address: addr.parse().expect("addr"),
            mac: "02:00:00:00:00:01".parse().expect("mac"),
            seen_at: UtcTimestamp::from_millis(at),
        }
    }

    fn track(id: u16) -> Option<V6NetCfg> {
        Some(V6NetCfg {
            addressing: V6Addressing::Track { pd_subnet_id: id },
            ra: vop_domain::config::RaMode::Slaac,
            dhcp6_range: None,
        })
    }

    fn cfg(ids: &[u16]) -> DesiredConfig {
        let mut c = DesiredConfig::default();
        let mut first = c.lan.untagged.clone().expect("lan");
        first.v6 = track(ids[0]);
        c.lan.untagged = Some(first.clone());
        for (i, id) in ids.iter().enumerate().skip(1) {
            let mut n = first.clone();
            n.name = format!("vlan{i}");
            n.v6 = track(*id);
            c.vlans.push(vop_domain::config::VlanCfg {
                id: 10 + u16::try_from(i).expect("i"),
                net: n,
            });
        }
        c
    }

    #[test]
    fn hyperscan_follows_ssse3() {
        let yes = "processor\t: 0\nvendor_id\t: GenuineIntel\nflags\t\t: fpu sse2 ssse3 sse4_1\n\n";
        let no = "processor\t: 0\nvendor_id\t: x\nflags\t\t: fpu sse2\n\n";
        assert_eq!(hyperscan_from_cpuinfo(yes), Some(true));
        assert_eq!(hyperscan_from_cpuinfo(no), Some(false));
        assert_eq!(hyperscan_from_cpuinfo(""), None);
    }

    #[test]
    fn delegated_prefix_from_tracked_observations() {
        let c = cfg(&[1, 0x20]);
        let lan = c.lan.untagged.as_ref().expect("lan").name.clone();
        let mut st = PlatformState::default();
        assert_eq!(delegated_prefix(&c, &st), None);
        // Link-local and unrelated networks are ignored.
        st.observe(&[obs(&lan, "fe80::1", 1), obs("other", "2001:db8:9::1", 2)]);
        assert_eq!(delegated_prefix(&c, &st), None);
        st.observe(&[obs(&lan, "2001:db8:aa00:1::5", 3)]);
        let d = delegated_prefix(&c, &st).expect("prefix");
        assert_eq!(d.to_string(), "2001:db8:aa00::/58");
        assert_eq!(
            d.track_subnet(0x20).expect("sub").to_string(),
            "2001:db8:aa00:20::/64"
        );
        // An older observation does not replace a newer one; a newer one
        // (renumbering) does.
        st.observe(&[obs(&lan, "2001:db8:bb00:1::5", 2)]);
        assert_eq!(delegated_prefix(&c, &st), Some(d));
        st.observe(&[obs("vlan1", "2001:db8:cc00:20::7", 9)]);
        assert_eq!(
            delegated_prefix(&c, &st).expect("p").to_string(),
            "2001:db8:cc00::/58"
        );
        // An address that contradicts the subnet ID gives nothing.
        st.observe(&[obs("vlan1", "2001:db8:cc00:21::7", 10)]);
        assert_eq!(delegated_prefix(&c, &st), None);
        // No tracked network: nothing to derive.
        let mut none = DesiredConfig::default();
        if let Some(l) = none.lan.untagged.as_mut() {
            l.v6 = None;
        }
        assert_eq!(delegated_prefix(&none, &st), None);
    }

    #[test]
    fn protected_networks_add_tracked_subnets() {
        let c = cfg(&[1]);
        let base = protected_networks(&c, None);
        let d: Cidr = "2001:db8:aa00::/64".parse().expect("d");
        let with = protected_networks(&c, Some("2001:db8:aa00::/63".parse().expect("d")));
        assert_eq!(with.v6.len(), base.v6.len() + 1);
        assert!(
            with.v6
                .iter()
                .any(|n| n.to_string() == "2001:db8:aa00:1::/64")
        );
        // A prefix that cannot hold the subnet ID adds nothing.
        assert_eq!(protected_networks(&c, Some(d)).v6.len(), base.v6.len());
    }
}
