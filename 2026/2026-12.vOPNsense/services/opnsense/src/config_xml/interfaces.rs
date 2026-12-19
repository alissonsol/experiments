//! Requirements: NET-003, NET-005, NET-008, NET-009
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42fd43d9-95ba-43ee-8a5f-6075a14b75a9
//!
//! `interfaces/{wan,lan,opt*}` and `vlans` (design 12.2, 12.3), plus the
//! release sections the interfaces reference: `gateways` (static WAN and
//! static-route next hops), `ppps` (PPPoE) and `staticroutes`.
//!
//! WAN modes: DHCPv4 (optional client identifier and ISP DHCP options),
//! static IPv4, PPPoE; DHCPv6 with prefix delegation (`dhcp6-ia-pd-len` is
//! `64 - prefix length`) or static IPv6; optional WAN VLAN; MAC override
//! (`spoofmac`). Protected networks track the delegated prefix (`track6`)
//! or use a static prefix. ISP options without an OPNsense equivalent are
//! reported as [`RenderError::Unsupported`], never dropped silently; the
//! DHCP options of a static or PPPoE WAN are unused (validation warns).
//!
//! Removed VLANs: interface keys present in the previously applied
//! [`super::InterfaceMap`] (`RenderContext::previous_map`) but absent now
//! are listed in [`InterfaceSections::removed`]; [`super::render_sections`]
//! turns them into tombstone sections (an empty `<optN/>` element), which
//! `vop-guestd` applies as a deletion of `interfaces/optN`.

use super::xml::El;
use super::{RenderContext, RenderError, invalid, stable_uuid};
use base64::Engine;
use ipnet::IpNet;
use std::net::IpAddr;
use vop_domain::config::{NetCfg, V6Addressing, Wan6, WanMode};

/// Rendered interface-related sections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceSections {
    /// `(key, element)` in order wan, lan, mgmt, VLANs.
    pub interfaces: Vec<(String, El)>,
    /// `<vlans>`.
    pub vlans: El,
    /// `(xpath, element)` for `gateways`, `ppps` and `staticroutes`, in
    /// that order; always present (an empty element when unused).
    pub routing: Vec<(String, El)>,
    /// Interface keys of the previous map that no longer exist (removed
    /// VLANs), in key order.
    pub removed: Vec<String>,
}

/// Name of the static IPv4 WAN gateway.
pub const WAN_GW4: &str = "WAN_GW";
/// Name of the static IPv6 WAN gateway.
pub const WAN_GW6: &str = "WAN_GWv6";

fn safe_value(field: &str, v: &str) -> Result<(), RenderError> {
    if v.is_empty() || v.len() > 128 || v.chars().any(|c| c.is_control() || c == '"' || c == '\\') {
        return Err(invalid(
            field,
            "must be 1-128 printable characters without quotes or backslashes",
        ));
    }
    Ok(())
}

/// Maps an ISP DHCP option to its `dhclient` name.
pub fn dhcp_option_name(code: u8) -> Option<&'static str> {
    match code {
        12 => Some("host-name"),
        60 => Some("vendor-class-identifier"),
        61 => Some("dhcp-client-identifier"),
        77 => Some("user-class"),
        _ => None,
    }
}

fn wan(
    ctx: &RenderContext<'_>,
    extra_gw: &mut Vec<El>,
    ppps: &mut Option<El>,
) -> Result<El, RenderError> {
    let w = &ctx.cfg.wan;
    let mut el = El::new("wan").text("enable", "1");
    let device = &ctx.map.wan.device;
    let pppoe = matches!(w.mode4, WanMode::Pppoe { .. });
    el = el.text("if", if pppoe { "pppoe0" } else { device.as_str() });
    el = el.text("descr", "WAN");
    if let Some(mac) = w.mac {
        if !mac.is_valid_unicast() {
            return Err(invalid("wan.mac", "must be a unicast MAC"));
        }
        el = el.text("spoofmac", mac.to_string());
    }
    if let Some(mtu) = w.mtu {
        if !(576..=9216).contains(&mtu) {
            return Err(invalid("wan.mtu", "must be 576-9216"));
        }
        el = el.text("mtu", mtu.to_string());
    }
    el = el.text("blockpriv", "1").text("blockbogons", "1");
    let mut send: Vec<String> = Vec::new();
    match &w.mode4 {
        WanMode::Dhcp4 { client_id } => {
            el = el.text("ipaddr", "dhcp");
            if let Some(id) = client_id {
                safe_value("wan.mode4.client_id", id)?;
                send.push(format!("dhcp-client-identifier \"{id}\""));
            }
        }
        WanMode::Static4 { addr, gw } => {
            if !addr.contains(gw) {
                return Err(invalid("wan.mode4.gw", "gateway outside the WAN subnet"));
            }
            el = el
                .text("ipaddr", addr.addr().to_string())
                .text("subnet", addr.prefix_len().to_string())
                .text("gateway", WAN_GW4);
            extra_gw.push(gateway(WAN_GW4, "wan", &IpAddr::V4(*gw), "inet", true));
        }
        WanMode::Pppoe { user, service, .. } => {
            safe_value("wan.mode4.user", user)?;
            let password = ctx
                .pppoe_password
                .ok_or_else(|| RenderError::MissingSecret("wan.mode4.secret".into()))?;
            el = el.text("ipaddr", "pppoe");
            let mut ppp = El::new("ppp")
                .text("ptpid", "0")
                .text("type", "pppoe")
                .text("if", "pppoe0")
                .text("ports", device.as_str())
                .text("username", user.as_str())
                .text(
                    "password",
                    base64::engine::general_purpose::STANDARD.encode(password.expose().as_bytes()),
                );
            if let Some(s) = service {
                safe_value("wan.mode4.service", s)?;
                ppp = ppp.text("provider", s.as_str());
            }
            *ppps = Some(El::new("ppps").child(ppp.text("descr", "vop:wan-pppoe")));
        }
    }
    // Options of another WAN mode stay in the configuration unused
    // (validation warns about them).
    let dhcp_options: &[_] = match w.mode4 {
        WanMode::Dhcp4 { .. } => &w.custom_dhcp_options,
        _ => &[],
    };
    for o in dhcp_options {
        let name = dhcp_option_name(o.code).ok_or_else(|| {
            RenderError::Unsupported(format!(
                "WAN DHCP option {} has no OPNsense client setting",
                o.code
            ))
        })?;
        safe_value("wan.custom_dhcp_options", &o.value)?;
        send.push(format!("{name} \"{}\"", o.value));
    }
    if !send.is_empty() {
        el = el
            .text("adv_dhcp_config_advanced", "1")
            .text("adv_dhcp_send_options", send.join(", "));
    }
    match &w.v6 {
        Wan6::None => {}
        Wan6::Dhcp6Pd {
            prefix_len,
            request_na,
        } => {
            if !(48..=64).contains(prefix_len) {
                return Err(invalid("wan.v6.prefix_len", "must be 48-64"));
            }
            el = el
                .text("ipaddrv6", "dhcp6")
                .text("dhcp6-ia-pd-len", (64 - prefix_len).to_string())
                .text("dhcp6-ia-pd-send-hint", "1")
                .flag("dhcp6prefixonly", !request_na);
        }
        Wan6::Static6 { addr, gw, .. } => {
            el = el
                .text("ipaddrv6", addr.addr().to_string())
                .text("subnetv6", addr.prefix_len().to_string())
                .text("gatewayv6", WAN_GW6);
            extra_gw.push(gateway(WAN_GW6, "wan", &IpAddr::V6(*gw), "inet6", true));
        }
    }
    Ok(el)
}

fn gateway(name: &str, iface: &str, addr: &IpAddr, proto: &str, default: bool) -> El {
    El::new("gateway_item")
        .attr("uuid", stable_uuid("gateway", name))
        .text("interface", iface)
        .text("gateway", addr.to_string())
        .text("name", name)
        .text("weight", "1")
        .text("ipprotocol", proto)
        .text("descr", format!("vop:gw:{name}"))
        .flag("defaultgw", default)
}

fn protected(key: &str, device: &str, net: &NetCfg, wan_key: &str) -> Result<El, RenderError> {
    let mut el = El::new(key)
        .text("enable", "1")
        .text("if", device)
        .text("descr", net.name.as_str());
    match (net.v4, net.gw4) {
        (Some(v4), Some(gw)) if v4.contains(&gw) => {
            el = el
                .text("ipaddr", gw.to_string())
                .text("subnet", v4.prefix_len().to_string());
        }
        (Some(_), _) => {
            return Err(invalid(
                &format!("{}.gw4", net.name),
                "gateway missing or outside the subnet",
            ));
        }
        (None, _) => {}
    }
    if let Some(v6) = &net.v6 {
        match &v6.addressing {
            V6Addressing::Track { pd_subnet_id } => {
                el = el
                    .text("ipaddrv6", "track6")
                    .text("track6-interface", wan_key)
                    .text("track6-prefix-id", pd_subnet_id.to_string());
            }
            V6Addressing::Static { prefix, gateway } => {
                if !prefix.contains(gateway) {
                    return Err(invalid(
                        &format!("{}.v6.gateway", net.name),
                        "outside the prefix",
                    ));
                }
                el = el
                    .text("ipaddrv6", gateway.to_string())
                    .text("subnetv6", prefix.prefix_len().to_string());
            }
        }
    }
    Ok(el)
}

/// Renders interfaces, VLANs and dependent sections.
pub fn render(ctx: &RenderContext<'_>) -> Result<InterfaceSections, RenderError> {
    let mut gateways = Vec::new();
    let mut ppps = None;
    let mut interfaces = vec![("wan".to_owned(), wan(ctx, &mut gateways, &mut ppps)?)];
    let lan = match &ctx.cfg.lan.untagged {
        Some(net) => protected("lan", &ctx.map.lan.device, net, "wan")?,
        None => El::new("lan")
            .text("if", ctx.map.lan.device.as_str())
            .text("descr", "LAN trunk"),
    };
    interfaces.push(("lan".into(), lan));
    let m = &ctx.cfg.mgmt;
    if !m.v4.contains(&m.guest4) {
        return Err(invalid("mgmt.guest4", "outside the management subnet"));
    }
    let mut mgmt = El::new(&ctx.map.mgmt.key)
        .text("enable", "1")
        .text("if", ctx.map.mgmt.device.as_str())
        .text("descr", "MGMT")
        .text("ipaddr", m.guest4.to_string())
        .text("subnet", m.v4.prefix_len().to_string());
    if let Some(v6) = m.v6 {
        let guest6 = std::net::Ipv6Addr::from(u128::from(v6.network()) | 2);
        mgmt = mgmt
            .text("ipaddrv6", guest6.to_string())
            .text("subnetv6", v6.prefix_len().to_string());
    }
    interfaces.push((ctx.map.mgmt.key.clone(), mgmt));
    let mut vlans = El::new("vlans");
    if let Some(wv) = &ctx.map.wan_vlan {
        vlans = vlans.child(vlan_el(&wv.parent, wv.tag, "vop:wan", &wv.iface.device));
    }
    for v in &ctx.map.vlans {
        let name = v.network.clone().unwrap_or_default();
        let net = ctx
            .cfg
            .vlans
            .iter()
            .find(|c| c.id == v.tag)
            .map(|c| &c.net)
            .ok_or_else(|| {
                invalid(
                    "vlans",
                    format!("interface map has VLAN {} that is not configured", v.tag),
                )
            })?;
        vlans = vlans.child(vlan_el(
            &v.parent,
            v.tag,
            &format!("vop:{name}"),
            &v.iface.device,
        ));
        interfaces.push((
            v.iface.key.clone(),
            protected(&v.iface.key, &v.iface.device, net, "wan")?,
        ));
    }
    let mut routes = Vec::new();
    for net in ctx.cfg.protected_networks() {
        let Some(key) = ctx.map.key_for_network(ctx.cfg, &net.name) else {
            continue;
        };
        // The route number keeps the descriptions unique (guestd merges the
        // list by description); a destination listed twice gets its own UUID.
        let mut dests: Vec<IpNet> = Vec::new();
        for (i, r) in net.static_routes.iter().enumerate() {
            let seen = dests.iter().filter(|d| **d == r.dest).count();
            dests.push(r.dest);
            let mut uuid_key = format!("{key}:{}", r.dest);
            if seen > 0 {
                uuid_key.push_str(&format!("#{}", seen + 1));
            }
            let gw_name = format!("VOP_{}_GW{}", key.to_ascii_uppercase(), i + 1);
            let proto = if r.via.is_ipv4() { "inet" } else { "inet6" };
            gateways.push(gateway(&gw_name, &key, &r.via, proto, false));
            routes.push(
                El::new("route")
                    .attr("uuid", stable_uuid("route", &uuid_key))
                    .text("network", r.dest.to_string())
                    .text("gateway", gw_name)
                    .text(
                        "descr",
                        format!("vop:route:{}:{}:{}", net.name, i + 1, r.descr),
                    )
                    .text("disabled", "0"),
            );
        }
    }
    // Next hops of the policy-routing rules (`route-to (lo0 ::1)`), one
    // item per distinct (interface, address); never monitored.
    let mut hops: Vec<(&str, IpAddr)> = Vec::new();
    for r in &ctx.rules.route_to {
        if !hops.contains(&(r.gateway_interface.as_str(), r.gateway)) {
            hops.push((r.gateway_interface.as_str(), r.gateway));
        }
    }
    for (iface, addr) in hops {
        let name = super::firewall::route_to_gateway_name(iface, &addr);
        let proto = if addr.is_ipv4() { "inet" } else { "inet6" };
        gateways.push(gateway(&name, iface, &addr, proto, false).text("monitor_disable", "1"));
    }
    // Always rendered, empty when unused: a runtime apply then also clears
    // a guest section that is no longer needed (PPPoE switched off, last
    // static route or route-to hop removed).
    let routing = vec![
        (
            "gateways".to_owned(),
            El::new("gateways").children(gateways),
        ),
        ("ppps".to_owned(), ppps.unwrap_or_else(|| El::new("ppps"))),
        (
            "staticroutes".to_owned(),
            El::new("staticroutes")
                .attr("version", "1.0.0")
                .children(routes),
        ),
    ];
    let removed = removed_keys(ctx);
    Ok(InterfaceSections {
        interfaces,
        vlans,
        routing,
        removed,
    })
}

/// Keys of `ctx.previous_map` VLAN interfaces that the current map no
/// longer has. `wan`, `lan` and the management key are never removed.
pub fn removed_keys(ctx: &RenderContext<'_>) -> Vec<String> {
    let Some(prev) = ctx.previous_map else {
        return Vec::new();
    };
    let mut out: Vec<String> = prev
        .vlans
        .iter()
        .map(|v| v.iface.key.clone())
        .filter(|k| k != &ctx.map.mgmt.key && !ctx.map.vlans.iter().any(|v| &v.iface.key == k))
        .collect();
    out.sort_by_key(|k| {
        k.strip_prefix("opt")
            .and_then(|n| n.parse::<u32>().ok())
            .unwrap_or(u32::MAX)
    });
    out.dedup();
    out
}

fn vlan_el(parent: &str, tag: u16, descr: &str, vlanif: &str) -> El {
    El::new("vlan")
        .attr("uuid", stable_uuid("vlan", vlanif))
        .text("if", parent)
        .text("tag", tag.to_string())
        .text("pcp", "0")
        .child(El::new("proto"))
        .text("descr", descr)
        .text("vlanif", vlanif)
}

#[cfg(test)]
mod tests {
    use super::super::InterfaceMap;
    use super::super::testutil::*;
    use super::super::xml::parse;
    use super::*;
    use vop_domain::SecretRef;
    use vop_domain::config::{DhcpOption, Wan6};

    fn render_all(f: &Fixture) -> Result<InterfaceSections, RenderError> {
        render(&f.ctx())
    }

    fn joined(s: &InterfaceSections) -> String {
        let mut out = String::new();
        for (_, e) in &s.interfaces {
            out.push_str(&e.render());
        }
        out.push_str(&s.vlans.render());
        for (_, e) in &s.routing {
            out.push_str(&e.render());
        }
        out
    }

    #[test]
    fn golden_realistic_interfaces() {
        let f = Fixture::new();
        let s = render_all(&f).expect("render");
        golden("interfaces.xml", &joined(&s));
        let wan = parse(&s.interfaces[0].1.render(), false).expect("wan");
        assert_eq!(wan.text_at("if"), Some("vtnet0_vlan7"));
        assert_eq!(wan.text_at("ipaddr"), Some("dhcp"));
        assert_eq!(wan.text_at("ipaddrv6"), Some("dhcp6"));
        assert_eq!(wan.text_at("dhcp6-ia-pd-len"), Some("8"));
        assert_eq!(wan.text_at("spoofmac"), Some("02:11:22:33:44:55"));
        assert_eq!(
            wan.text_at("adv_dhcp_send_options"),
            Some("dhcp-client-identifier \"vop-wan-1\", vendor-class-identifier \"isp-vendor\"")
        );
        let vlans = parse(&s.vlans.render(), false).expect("vlans");
        let devs: Vec<_> = vlans
            .all("vlan")
            .map(|v| v.text_at("vlanif").unwrap_or_default().to_owned())
            .collect();
        assert_eq!(devs, vec!["vtnet0_vlan7", "vtnet1_vlan20", "vtnet1_vlan30"]);
        let opt2 = parse(&s.interfaces[3].1.render(), false).expect("opt2");
        assert_eq!(opt2.text_at("track6-prefix-id"), Some("20"));
        let opt3 = parse(&s.interfaces[4].1.render(), false).expect("opt3");
        assert_eq!(opt3.text_at("ipaddrv6"), Some("2001:db8:30::1"));
        let mgmt = parse(&s.interfaces[2].1.render(), false).expect("mgmt");
        assert_eq!(mgmt.text_at("ipaddrv6"), Some("fd00:abcd::2"));
        assert_eq!(
            s.routing
                .iter()
                .map(|(p, _)| p.as_str())
                .collect::<Vec<_>>(),
            vec!["gateways", "ppps", "staticroutes"]
        );
        assert_eq!(
            s.routing[1].1.render().trim(),
            "<ppps/>",
            "no PPPoE: empty section clears the guest copy"
        );
    }

    /// Every item of the routing sections carries a `vop:` descr, so the
    /// guest can merge them item by item (only `vop:` items replaced or
    /// removed, operator items kept; design 11.4 step 3).
    #[test]
    fn routing_items_are_vop_tagged() {
        let mut f = Fixture::new();
        f.cfg.wan.mode4 = WanMode::Pppoe {
            user: "u".into(),
            secret: SecretRef::new("wan-pppoe"),
            service: None,
        };
        f.cfg.wan.custom_dhcp_options.clear();
        let s = render_all(&f).expect("render");
        let mut items = 0;
        for (path, el) in &s.routing {
            for item in &el.children {
                let descr = item.text_at("descr").unwrap_or_default();
                assert!(descr.starts_with("vop:"), "{path}/{}: {descr}", item.name);
                items += 1;
            }
        }
        let names: std::collections::BTreeSet<_> = s
            .routing
            .iter()
            .flat_map(|(_, e)| e.children.iter().map(|c| c.name.as_str()))
            .collect();
        assert_eq!(
            names.into_iter().collect::<Vec<_>>(),
            vec!["gateway_item", "ppp", "route"]
        );
        assert!(items >= 3);
    }

    #[test]
    fn golden_pppoe_and_static_wan() {
        let mut f = Fixture::new();
        f.cfg.wan.mode4 = WanMode::Pppoe {
            user: "user@isp".into(),
            secret: SecretRef::new("wan-pppoe"),
            service: Some("isp".into()),
        };
        f.cfg.wan.v6 = Wan6::Static6 {
            addr: "2001:db8::2/64".parse().expect("n"),
            gw: "2001:db8::1".parse().expect("a"),
            prefix: None,
        };
        f.cfg.wan.custom_dhcp_options.clear();
        f.cfg
            .lan
            .untagged
            .as_mut()
            .expect("lan")
            .static_routes
            .clear();
        let s = render_all(&f).expect("render");
        golden("wan_pppoe.xml", &joined(&s));
        let ppps = s.routing.iter().find(|(p, _)| p == "ppps").expect("ppps");
        let p = parse(&ppps.1.render(), false).expect("ppps");
        assert_eq!(p.text_at("ppp/ports"), Some("vtnet0_vlan7"));
        assert_eq!(p.text_at("ppp/password"), Some("cHBwb2UtcGFzcw=="));
        // Missing secret is an error.
        let ctx = RenderContext {
            pppoe_password: None,
            ..f.ctx()
        };
        assert_eq!(
            render(&ctx),
            Err(RenderError::MissingSecret("wan.mode4.secret".into()))
        );

        let mut f = Fixture::new();
        f.cfg.wan.vlan = None;
        f.map = InterfaceMap::assign(&f.cfg, None).expect("map");
        f.cfg.wan.mode4 = WanMode::Static4 {
            addr: "203.0.113.10/24".parse().expect("n"),
            gw: "203.0.113.1".parse().expect("a"),
        };
        f.cfg.wan.custom_dhcp_options.clear();
        f.cfg.wan.v6 = Wan6::None;
        f.cfg.wan.mac = None;
        f.cfg.wan.mtu = None;
        f.cfg.lan.untagged = None;
        let s = render_all(&f).expect("render");
        golden("wan_static.xml", &joined(&s));
        let wan = parse(&s.interfaces[0].1.render(), false).expect("wan");
        assert_eq!(wan.text_at("gateway"), Some(WAN_GW4));
        assert!(wan.path("ipaddrv6").is_none());
        let lan = parse(&s.interfaces[1].1.render(), false).expect("lan");
        assert!(lan.path("enable").is_none());
    }

    #[test]
    fn removed_vlans_are_reported() {
        let f = Fixture::new();
        assert!(render_all(&f).expect("render").removed.is_empty());
        let previous = f.map.clone();
        let mut f2 = Fixture::new();
        f2.cfg.vlans.remove(0);
        f2.map = InterfaceMap::assign(&f2.cfg, Some(&previous)).expect("map");
        let ctx = RenderContext {
            previous_map: Some(&previous),
            ..f2.ctx()
        };
        let s = render(&ctx).expect("render");
        assert_eq!(s.removed, vec!["opt2"]);
        assert!(s.interfaces.iter().all(|(k, _)| k != "opt2"));
        let vlans = parse(&s.vlans.render(), false).expect("vlans");
        assert!(
            vlans
                .all("vlan")
                .all(|v| v.text_at("vlanif") != Some("vtnet1_vlan20"))
        );
        // Same map: nothing removed.
        let ctx = RenderContext {
            previous_map: Some(&f2.map),
            ..f2.ctx()
        };
        assert!(removed_keys(&ctx).is_empty());
    }

    /// guestd merges `staticroutes` by description and OPNsense by UUID.
    #[test]
    fn static_routes_have_unique_descriptions_and_uuids() {
        let mut f = Fixture::new();
        let lan = f.cfg.lan.untagged.as_mut().expect("lan");
        let first = lan.static_routes[0].clone();
        let mut second = first.clone();
        second.dest = "10.60.0.0/16".parse().expect("n");
        // The same description, then the same destination again.
        lan.static_routes.extend([second, first]);
        let s = render_all(&f).expect("render");
        let (_, el) = s
            .routing
            .iter()
            .find(|(p, _)| p == "staticroutes")
            .expect("routes");
        let routes = parse(&el.render(), false).expect("xml");
        let descrs: Vec<_> = routes
            .all("route")
            .filter_map(|r| r.text_at("descr").map(str::to_owned))
            .collect();
        assert_eq!(
            descrs,
            [
                "vop:route:LAN:1:lab",
                "vop:route:LAN:2:lab",
                "vop:route:LAN:3:lab"
            ]
        );
        let uuids: std::collections::BTreeSet<_> = routes
            .all("route")
            .filter_map(|r| r.attr_value("uuid"))
            .collect();
        assert_eq!(uuids.len(), 3);
        assert!(uuids.contains(stable_uuid("route", "lan:10.50.0.0/16").as_str()));
    }

    #[test]
    fn validation_errors() {
        let mk = |edit: &dyn Fn(&mut Fixture)| {
            let mut f = Fixture::new();
            edit(&mut f);
            render_all(&f)
        };
        assert!(matches!(
            mk(&|f| f.cfg.wan.custom_dhcp_options.push(DhcpOption {
                code: 43,
                value: "x".into()
            })),
            Err(RenderError::Unsupported(_))
        ));
        assert!(mk(&|f| f.cfg.wan.custom_dhcp_options[0].value = "a\"b".into()).is_err());
        assert!(
            mk(&|f| f.cfg.wan.mode4 = WanMode::Dhcp4 {
                client_id: Some(String::new())
            })
            .is_err()
        );
        assert!(
            mk(&|f| f.cfg.wan.mode4 = WanMode::Static4 {
                addr: "203.0.113.10/24".parse().expect("n"),
                gw: "198.51.100.1".parse().expect("a")
            })
            .is_err()
        );
        // DHCP options kept from a DHCP WAN do not fail a static or PPPoE
        // WAN (validation only warns); they are not rendered.
        for mode4 in [
            WanMode::Static4 {
                addr: "203.0.113.10/24".parse().expect("n"),
                gw: "203.0.113.1".parse().expect("a"),
            },
            WanMode::Pppoe {
                user: "u".into(),
                secret: SecretRef::new("x"),
                service: None,
            },
        ] {
            let s = mk(&|f| f.cfg.wan.mode4 = mode4.clone()).expect("unused options");
            assert!(!joined(&s).contains("adv_dhcp"));
        }
        assert!(
            mk(&|f| f.cfg.wan.v6 = Wan6::Dhcp6Pd {
                prefix_len: 40,
                request_na: false
            })
            .is_err()
        );
        assert!(mk(&|f| f.cfg.wan.mtu = Some(100)).is_err());
        assert!(mk(&|f| f.cfg.wan.mac = Some("01:00:5e:00:00:01".parse().expect("m"))).is_err());
        assert!(mk(&|f| f.cfg.mgmt.guest4 = "10.0.0.9".parse().expect("a")).is_err());
        assert!(mk(&|f| f.cfg.vlans[0].net.gw4 = Some("10.9.9.9".parse().expect("a"))).is_err());
        assert!(
            mk(&|f| {
                if let Some(v6) = f.cfg.vlans[1].net.v6.as_mut() {
                    v6.addressing = V6Addressing::Static {
                        prefix: "2001:db8:30::/64".parse().expect("n"),
                        gateway: "2001:db8:31::1".parse().expect("a"),
                    };
                }
            })
            .is_err()
        );
        assert!(
            mk(&|f| {
                f.cfg.vlans.remove(0);
            })
            .is_err()
        );
        assert!(
            mk(&|f| f.cfg.wan.mode4 = WanMode::Pppoe {
                user: String::new(),
                secret: SecretRef::new("x"),
                service: None
            })
            .is_err()
        );
        assert!(
            mk(&|f| {
                f.cfg.wan.custom_dhcp_options.clear();
                f.cfg.wan.mode4 = WanMode::Pppoe {
                    user: "u".into(),
                    secret: SecretRef::new("x"),
                    service: Some("a\nb".into()),
                };
            })
            .is_err()
        );
        assert_eq!(dhcp_option_name(12), Some("host-name"));
        assert_eq!(dhcp_option_name(77), Some("user-class"));
        assert_eq!(dhcp_option_name(61), Some("dhcp-client-identifier"));
    }
}
