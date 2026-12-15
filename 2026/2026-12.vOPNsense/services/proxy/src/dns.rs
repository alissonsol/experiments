//! Requirements: CERT-004, CERT-002, PRX-003, NET-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 422987fa-f3c4-4004-bef1-20a308f396ae
//!
//! Appliance-local DNS overrides (design 15.5, 16.2.1):
//!
//! * `enroll-probe.vopnsense.internal` on **every** protected network,
//!   answered with that network's gateway address (A and AAAA);
//! * `enroll.vopnsense.internal` only on the networks selected for the LAN
//!   enrollment page.
//!
//! Because each answer depends on the client's network, the overrides are
//! rendered as Unbound views bound to the network subnets
//! (`access-control-view`), see [`render_unbound_views`]. The whole
//! `vopnsense.internal` zone is a global static zone, so networks without
//! a view (or names without an override) get NXDOMAIN and nothing under
//! the zone leaks to upstream resolvers.

use crate::error::ProxyError;
use crate::topology::FirewallTopology;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use vop_contracts::guest::{GuestFileTarget, GuestFileWrite};
use vop_domain::validation::is_valid_hostname;

/// Host name of the LAN enrollment page.
pub const ENROLL_PAGE_HOST: &str = "enroll.vopnsense.internal";
/// Appliance-internal zone; answered locally only (static, NXDOMAIN for
/// anything not overridden in a view).
pub const INTERNAL_ZONE: &str = "vopnsense.internal";
/// TTL of the override records (seconds).
pub const OVERRIDE_TTL: u32 = 60;
/// Guest path of the rendered Unbound include
/// ([`GuestFileTarget::UnboundOverrides`]).
pub const UNBOUND_INCLUDE_PATH: &str = "/usr/local/etc/unbound.opnsense.d/vopnsense-overrides.conf";

/// One per-network host override.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostOverride {
    /// Fully qualified name.
    pub fqdn: String,
    /// Network name.
    pub network: String,
    /// OPNsense interface key of the network.
    pub interface: String,
    /// A record (gateway IPv4).
    pub a: Option<Ipv4Addr>,
    /// AAAA record (gateway IPv6, when known).
    pub aaaa: Option<Ipv6Addr>,
    /// Client subnets that see this answer.
    pub client_subnets: Vec<IpNet>,
}

fn override_for(
    topo: &FirewallTopology,
    network: &str,
    fqdn: &str,
) -> Result<HostOverride, ProxyError> {
    if !is_valid_hostname(fqdn) {
        return Err(ProxyError::InvalidValue {
            field: "fqdn",
            reason: "not a host name".into(),
        });
    }
    let n = topo.network(network)?;
    let mut subnets = Vec::new();
    subnets.extend(n.v4.map(|v| IpNet::V4(v.trunc())));
    subnets.extend(n.v6.map(|v| IpNet::V6(v.trunc())));
    Ok(HostOverride {
        fqdn: fqdn.to_ascii_lowercase(),
        network: n.network.clone(),
        interface: n.key.clone(),
        a: n.gw4,
        aaaa: n.gw6,
        client_subnets: subnets,
    })
}

/// Probe host overrides on every protected network.
pub fn probe_overrides(
    topo: &FirewallTopology,
    probe_host: &str,
) -> Result<Vec<HostOverride>, ProxyError> {
    topo.validate()?;
    topo.protected
        .iter()
        .map(|n| override_for(topo, &n.network, probe_host))
        .collect()
}

/// Enrollment page overrides on the selected networks only.
pub fn enroll_page_overrides(
    topo: &FirewallTopology,
    networks: &[String],
) -> Result<Vec<HostOverride>, ProxyError> {
    topo.validate()?;
    networks
        .iter()
        .map(|n| override_for(topo, n, ENROLL_PAGE_HOST))
        .collect()
}

/// Renders the overrides as Unbound views, one view per network. Records
/// without an address are omitted; networks without a subnet are skipped
/// (no client can be mapped to them).
///
/// The file is included by OPNsense inside its `server:` clause. It
/// declares the global static [`INTERNAL_ZONE`] (views use
/// `view-first: yes`, so their own zones win for selected networks) and
/// ends by re-opening `server:` so options that follow the include in
/// `unbound.conf` are not parsed as options of the last view.
pub fn render_unbound_views(overrides: &[HostOverride]) -> Result<String, ProxyError> {
    let mut by_if: BTreeMap<&str, Vec<&HostOverride>> = BTreeMap::new();
    for o in overrides {
        if !is_valid_hostname(&o.fqdn) || !crate::topology::iface_token_ok(&o.interface) {
            return Err(ProxyError::InvalidValue {
                field: "override",
                reason: "invalid name or interface".into(),
            });
        }
        by_if.entry(o.interface.as_str()).or_default().push(o);
    }
    let mut out = String::from(
        "# vOPNsense per-network host overrides (CERT-004, design 15.5, 16.2.1). Generated; do not edit.\nserver:\n",
    );
    out.push_str(&format!("  local-zone: \"{INTERNAL_ZONE}.\" static\n"));
    let mut views = String::new();
    for (iface, list) in by_if {
        let view = format!("vop_{}", iface.to_ascii_lowercase());
        let mut subnets: Vec<IpNet> = list
            .iter()
            .flat_map(|o| o.client_subnets.iter().copied())
            .collect();
        subnets.sort();
        subnets.dedup();
        if subnets.is_empty() {
            continue;
        }
        for s in &subnets {
            out.push_str(&format!("  access-control-view: {s} {view}\n"));
        }
        views.push_str(&format!("view:\n  name: \"{view}\"\n  view-first: yes\n"));
        for o in list {
            if o.a.is_none() && o.aaaa.is_none() {
                continue;
            }
            views.push_str(&format!("  local-zone: \"{}.\" static\n", o.fqdn));
            if let Some(a) = o.a {
                views.push_str(&format!(
                    "  local-data: \"{}. {OVERRIDE_TTL} IN A {a}\"\n",
                    o.fqdn
                ));
            }
            if let Some(a) = o.aaaa {
                views.push_str(&format!(
                    "  local-data: \"{}. {OVERRIDE_TTL} IN AAAA {a}\"\n",
                    o.fqdn
                ));
            }
        }
    }
    out.push_str(&views);
    // Re-open the server clause for whatever follows the include.
    out.push_str("server:\n");
    Ok(out)
}

/// The rendered views as a ready, validated guest file write for
/// [`GuestFileTarget::UnboundOverrides`] ([`UNBOUND_INCLUDE_PATH`]).
pub fn unbound_overrides_file(overrides: &[HostOverride]) -> Result<GuestFileWrite, ProxyError> {
    crate::guest_file(
        GuestFileTarget::UnboundOverrides,
        render_unbound_views(overrides)?,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::tests::topo;

    #[test]
    fn overrides_file_targets_the_unbound_include() {
        let t = topo();
        let o = probe_overrides(&t, "enroll-probe.vopnsense.internal").expect("p");
        let f = unbound_overrides_file(&o).expect("file");
        assert_eq!(f.target, GuestFileTarget::UnboundOverrides);
        assert_eq!(f.path(), UNBOUND_INCLUDE_PATH);
        assert_eq!(f.content, render_unbound_views(&o).expect("r").into_bytes());
        f.validate().expect("valid");
        let mut bad = o.clone();
        bad[0].fqdn = "bad host".into();
        assert!(unbound_overrides_file(&bad).is_err());
    }

    #[test]
    fn probe_and_page_overrides() {
        let t = topo();
        let p = probe_overrides(&t, "enroll-probe.vopnsense.internal").expect("p");
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].a, Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(p[0].aaaa, None);
        assert_eq!(p[1].aaaa, Some("fd00:20::1".parse().expect("a")));
        assert_eq!(p[1].client_subnets.len(), 2);
        let e = enroll_page_overrides(&t, &["IoT".into()]).expect("e");
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].fqdn, ENROLL_PAGE_HOST);
        assert!(enroll_page_overrides(&t, &["WAN".into()]).is_err());
        assert!(probe_overrides(&t, "bad host").is_err());
    }

    #[test]
    fn unbound_rendering() {
        let t = topo();
        let mut all = probe_overrides(&t, "enroll-probe.vopnsense.internal").expect("p");
        all.extend(enroll_page_overrides(&t, &["IoT".into()]).expect("e"));
        let s = render_unbound_views(&all).expect("r");
        assert!(s.contains("access-control-view: 192.168.1.0/24 vop_lan"));
        assert!(s.contains("access-control-view: fd00:20::/64 vop_opt1"));
        assert!(
            s.contains("local-data: \"enroll-probe.vopnsense.internal. 60 IN A 192.168.20.1\"")
        );
        assert!(s.contains("local-data: \"enroll.vopnsense.internal. 60 IN AAAA fd00:20::1\""));
        // Global static zone before the first view; file ends in server:.
        let zone = s
            .find("  local-zone: \"vopnsense.internal.\" static\n")
            .expect("zone guard");
        assert!(zone < s.find("view:").expect("view"));
        assert!(s.ends_with("\nserver:\n"));
        let last_view = s.rfind("view:").expect("v");
        assert!(s.rfind("server:").expect("s") > last_view);
        // enroll host only in the IoT view.
        let lan_view = s
            .split("name: \"vop_lan\"")
            .nth(1)
            .and_then(|r| r.split("view:").next())
            .expect("lan view");
        assert!(!lan_view.contains("enroll.vopnsense.internal"));
        let mut bad = all.clone();
        bad[0].interface = "a b".into();
        assert!(render_unbound_views(&bad).is_err());
        let mut none = all[..1].to_vec();
        none[0].a = None;
        none[0].client_subnets.clear();
        let r = render_unbound_views(&none).expect("r");
        assert!(!r.contains("view:"));
        // Zone guard is present even without views.
        assert!(r.contains("local-zone: \"vopnsense.internal.\" static"));
        let mut noaddr = all[..1].to_vec();
        noaddr[0].a = None;
        assert!(
            !render_unbound_views(&noaddr)
                .expect("r")
                .contains("local-zone: \"enroll-probe")
        );
    }
}
