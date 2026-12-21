//! Requirements: FAIL-003, FAIL-004, FAIL-005, NET-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42917bea-874f-4ce9-a46f-420a3a8b3f70
//!
//! Read-only host forwarding queries (design 13.2–13.4):
//!
//! * `HostForwardingStatus`: whether the boot guard (`bridge
//!   vopnsense_boot_guard`), the bridge confinement table (`bridge
//!   vopnsense_bridge`), the fallback table (`inet vopnsense_fallback`)
//!   and the route guard (`inet vopnsense_failclosed`) are loaded (`nft
//!   list table`), plus the forwarding sysctls of the
//!   host (`net.ipv4.ip_forward`, `net.ipv6.conf.all.forwarding`) and of
//!   the vOPNsense interfaces (`br-wan`, `br-lan`, the active fallback's
//!   VLAN devices and `vop-ppp0`). A global key that cannot be read is
//!   reported with no value (unknown); a per-interface key that does not
//!   exist is left out, because a missing interface (or a kernel without
//!   `force_forwarding`) cannot forward through it.
//! * `FallbackVerify`: the FAIL-004 verification of an active fallback —
//!   WAN address and default route on the WAN layer-3 interface, every
//!   gateway address present, the dnsmasq unit active, the fallback table
//!   loaded with the route guard absent (`fallback_table`: the guard
//!   would drop what the fallback routes) and the applied sysctls in
//!   effect. Without an active fallback every required check fails.
//!
//! Neither changes anything; both run without a lock.

use super::OpContext;
use super::fallback::load_state;
use super::nft::{BOOT_GUARD_TABLE, ROUTE_GUARD_TABLE};
use crate::commands::{self, FALLBACK_DNSMASQ_UNIT};
use crate::error::OpError;
use crate::fallback_profile::{ActiveFallback, BRIDGE_TABLE, FALLBACK_TABLE, PPP_IFNAME};
use crate::render::BRIDGES;
use ipnet::IpNet;
use vop_contracts::privileged::{
    FallbackCheckKind, FallbackCheckResult, FallbackVerifyReport, HostForwardingStatus, PrivOutput,
    REQUIRED_FALLBACK_CHECKS, SysctlReading,
};

/// Global forwarding keys always reported.
const GLOBAL_KEYS: [&str; 2] = ["net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"];

/// `sysctl -e` exits successfully with no value for a missing kernel
/// key. A failed or malformed read must remain unknown.
pub(super) async fn read_sysctl(ctx: &OpContext, key: &str) -> Result<Option<String>, OpError> {
    let out = ctx
        .network_read(commands::sysctl_read(key), |o| {
            o.success() && matches!(o.stdout_text().trim(), "" | "0" | "1")
        })
        .await?;
    let v = out.stdout_text().trim().to_owned();
    Ok((!v.is_empty()).then_some(v))
}

/// A transport, permission or parsing error is not proof of absence.
pub(super) async fn table_loaded(
    ctx: &OpContext,
    family: &str,
    table: &str,
) -> Result<bool, OpError> {
    let out = ctx
        .network_read(commands::nft_list_table(family, table), |o| {
            if !o.success() {
                return o.status == 1 && o.stderr_text().contains("No such file or directory");
            }
            let text = o.stdout_text();
            text.split_whitespace().take(3).eq(["table", family, table])
                && text.trim_end().ends_with('}')
                && super::nft::declares_table(&text, table)
        })
        .await?;
    Ok(out.success())
}

/// The vOPNsense interfaces whose forwarding is reported.
fn forwarding_ifaces(st: Option<&ActiveFallback>) -> Vec<String> {
    let mut v: Vec<String> = BRIDGES.iter().map(|b| (*b).to_owned()).collect();
    if let Some(st) = st {
        v.extend(st.vlan_devices.iter().cloned());
        if st.pppoe {
            v.push(PPP_IFNAME.to_owned());
        }
    }
    v
}

pub(super) async fn forwarding_status(ctx: &OpContext) -> Result<PrivOutput, OpError> {
    let st = load_state(ctx)?;
    let mut forwarding = Vec::new();
    for key in GLOBAL_KEYS {
        forwarding.push(SysctlReading {
            key: key.to_owned(),
            value: read_sysctl(ctx, key).await.unwrap_or_default(),
        });
    }
    for iface in forwarding_ifaces(st.as_ref()) {
        for key in [
            format!("net.ipv4.conf.{iface}.forwarding"),
            format!("net.ipv6.conf.{iface}.forwarding"),
            format!("net.ipv6.conf.{iface}.force_forwarding"),
        ] {
            match read_sysctl(ctx, &key).await {
                Ok(None) => {}
                Ok(value) => forwarding.push(SysctlReading { key, value }),
                Err(_) => forwarding.push(SysctlReading { key, value: None }),
            }
        }
    }
    let status = HostForwardingStatus {
        boot_guard_loaded: table_loaded(ctx, "bridge", BOOT_GUARD_TABLE).await?,
        bridge_table_loaded: table_loaded(ctx, "bridge", BRIDGE_TABLE).await?,
        fallback_loaded: table_loaded(ctx, "inet", FALLBACK_TABLE).await?,
        route_guard_loaded: table_loaded(ctx, "inet", ROUTE_GUARD_TABLE).await?,
        forwarding,
    };
    Ok(PrivOutput::ForwardingStatus { status })
}

/// `(address, prefix length, scope)` of one interface address.
type AddrInfo = (String, u8, String);

/// `(address, prefix length, scope)` of every address in `ip -j addr`
/// output.
pub(super) fn addresses(json: &str) -> Vec<AddrInfo> {
    let v: serde_json::Value = serde_json::from_str(json).unwrap_or_default();
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|link| link.get("addr_info")?.as_array())
        .flatten()
        .filter_map(|a| {
            let local = a.get("local")?.as_str()?.parse::<std::net::IpAddr>().ok()?;
            let prefix = u8::try_from(a.get("prefixlen")?.as_u64()?).ok()?;
            if IpNet::new(local, prefix).is_err()
                || local.is_unspecified()
                || local.is_loopback()
                || local.is_multicast()
                || a["tentative"] == true
                || a["dadfailed"] == true
            {
                return None;
            }
            let scope = a
                .get("scope")
                .and_then(|s| s.as_str())
                .unwrap_or_default()
                .to_owned();
            Some((local.to_string(), prefix, scope))
        })
        .collect()
}

/// Only count usable main-table defaults in route checks and backups.
pub(super) fn is_default_route(r: &serde_json::Value) -> bool {
    matches!(r["dst"].as_str(), Some("default" | "0.0.0.0/0" | "::/0"))
        && (r["table"].is_null() || r["table"] == "main" || r["table"] == 254)
        && (r["type"].is_null() || r["type"] == "unicast")
        && (r["dev"].as_str().is_some_and(|dev| !dev.is_empty())
            || r["nexthops"]
                .as_array()
                .is_some_and(|hops| !hops.is_empty()))
        && (r["gateway"].is_null()
            || r["gateway"]
                .as_str()
                .is_some_and(|g| g.parse::<std::net::IpAddr>().is_ok()))
        && !r["flags"]
            .as_array()
            .is_some_and(|f| f.iter().any(|v| v == "linkdown" || v == "dead"))
}

/// `(gateway, dev)` of every usable default in `ip -j route` output.
fn routes(json: &str) -> Vec<(Option<String>, String)> {
    let v: serde_json::Value = serde_json::from_str(json).unwrap_or_default();
    v.as_array()
        .into_iter()
        .flatten()
        .filter(|r| is_default_route(r))
        .filter_map(|r| {
            let dev = r.get("dev")?.as_str()?.to_owned();
            let gw = r.get("gateway").and_then(|g| g.as_str()).map(str::to_owned);
            Some((gw, dev))
        })
        .collect()
}

pub(super) async fn iface_addresses(
    ctx: &OpContext,
    iface: &str,
) -> Result<Vec<AddrInfo>, OpError> {
    let out = ctx
        .network_read(commands::ip_addr_show(iface), |o| {
            o.success()
                && super::system::device_link(&o.stdout_text(), iface)
                    .is_some_and(|dev| dev["addr_info"].is_array())
        })
        .await?;
    Ok(addresses(&out.stdout_text()))
}

fn result(check: FallbackCheckKind, passed: bool, detail: String) -> FallbackCheckResult {
    FallbackCheckResult {
        check,
        passed,
        detail,
    }
}

async fn check_wan_address(ctx: &OpContext, wan: &str) -> FallbackCheckResult {
    let addresses = match iface_addresses(ctx, wan).await {
        Ok(a) => a,
        Err(e) => {
            return result(
                FallbackCheckKind::WanAddress,
                false,
                format!("cannot check {wan}: {e}"),
            );
        }
    };
    let global: Vec<String> = addresses
        .into_iter()
        .filter(|(_, _, scope)| scope == "global")
        .map(|(a, p, _)| format!("{a}/{p}"))
        .collect();
    if global.is_empty() {
        result(
            FallbackCheckKind::WanAddress,
            false,
            format!("no global address on {wan}"),
        )
    } else {
        result(
            FallbackCheckKind::WanAddress,
            true,
            format!("{wan}: {}", global.join(", ")),
        )
    }
}

async fn check_gateway(ctx: &OpContext, wan: &str) -> FallbackCheckResult {
    let mut found = Vec::new();
    for v6 in [false, true] {
        if let Ok(o) = ctx
            .network_read(commands::ip_route_default(v6), |o| {
                o.success() && serde_json::from_slice::<Vec<serde_json::Value>>(&o.stdout).is_ok()
            })
            .await
        {
            found.extend(
                routes(&o.stdout_text())
                    .into_iter()
                    .filter(|(_, dev)| dev == wan)
                    .map(|(gw, dev)| match gw {
                        Some(g) => format!("default via {g} dev {dev}"),
                        None => format!("default dev {dev}"),
                    }),
            );
        }
    }
    if found.is_empty() {
        result(
            FallbackCheckKind::UpstreamGateway,
            false,
            format!("no default route on {wan}"),
        )
    } else {
        result(FallbackCheckKind::UpstreamGateway, true, found.join("; "))
    }
}

async fn check_lan_addresses(ctx: &OpContext, wanted: &[(String, IpNet)]) -> FallbackCheckResult {
    if wanted.is_empty() {
        return result(
            FallbackCheckKind::LanAddresses,
            false,
            "the profile has no gateway address".into(),
        );
    }
    let mut missing = Vec::new();
    let mut cache: Vec<(String, Vec<AddrInfo>)> = Vec::new();
    for (iface, cidr) in wanted {
        if !cache.iter().any(|(i, _)| i == iface) {
            let addrs = match iface_addresses(ctx, iface).await {
                Ok(a) => a,
                Err(e) => {
                    return result(
                        FallbackCheckKind::LanAddresses,
                        false,
                        format!("cannot check {iface}: {e}"),
                    );
                }
            };
            cache.push((iface.clone(), addrs));
        }
        let present = cache
            .iter()
            .filter(|(i, _)| i == iface)
            .flat_map(|(_, a)| a)
            .any(|(a, p, _)| a.parse().ok() == Some(cidr.addr()) && *p == cidr.prefix_len());
        if !present {
            missing.push(format!("{cidr} on {iface}"));
        }
    }
    if missing.is_empty() {
        result(
            FallbackCheckKind::LanAddresses,
            true,
            format!("{} gateway addresses present", wanted.len()),
        )
    } else {
        result(
            FallbackCheckKind::LanAddresses,
            false,
            format!("missing: {}", missing.join(", ")),
        )
    }
}

async fn check_dnsmasq(ctx: &OpContext) -> FallbackCheckResult {
    let unit = format!("{FALLBACK_DNSMASQ_UNIT}.service");
    let out = ctx
        .network_read(commands::systemctl_is_active(&unit), |o| {
            matches!(o.status, 0 | 3 | 4)
                && matches!(
                    o.stdout_text().trim(),
                    "active" | "inactive" | "failed" | "unknown"
                )
                && o.success() == (o.stdout_text().trim() == "active")
        })
        .await;
    let state = out.map_or_else(|_| "unknown".into(), |o| o.stdout_text().trim().to_owned());
    result(
        FallbackCheckKind::DnsmasqRunning,
        state == "active",
        format!("{unit}: {state}"),
    )
}

async fn check_sysctls(ctx: &OpContext, wanted: &[(String, String)]) -> FallbackCheckResult {
    let mut wrong = Vec::new();
    for (key, value) in wanted {
        let cur = read_sysctl(ctx, key).await.unwrap_or_default();
        if cur.as_deref() != Some(value.as_str()) {
            wrong.push(format!(
                "{key}={} (expected {value})",
                cur.as_deref().unwrap_or("unreadable")
            ));
        }
    }
    if wrong.is_empty() {
        result(
            FallbackCheckKind::Forwarding,
            true,
            format!("{} sysctls in effect", wanted.len()),
        )
    } else {
        result(FallbackCheckKind::Forwarding, false, wrong.join(", "))
    }
}

pub(super) async fn fallback_verify(ctx: &OpContext) -> Result<PrivOutput, OpError> {
    let checked_at = (ctx.clock)();
    let Some(st) = load_state(ctx)? else {
        let checks = REQUIRED_FALLBACK_CHECKS
            .into_iter()
            .map(|k| result(k, false, "fallback is not active".into()))
            .collect();
        return Ok(PrivOutput::FallbackChecks {
            report: FallbackVerifyReport { checked_at, checks },
        });
    };
    let wan = st.wan_l3();
    let mut checks = vec![
        check_wan_address(ctx, &wan).await,
        check_gateway(ctx, &wan).await,
        check_lan_addresses(ctx, &st.addresses).await,
        check_dnsmasq(ctx).await,
    ];
    // the fallback policy is in effect only while the route guard, which
    // drops everything routed on the interfaces the fallback uses, is
    // absent (a restart of the boot-guard unit or a manual `nft -f` could
    // load it again behind the fallback's back)
    let loaded = table_loaded(ctx, "inet", FALLBACK_TABLE).await;
    let guarded = table_loaded(ctx, "inet", ROUTE_GUARD_TABLE).await;
    let passed = matches!(loaded, Ok(true)) && matches!(guarded, Ok(false));
    let mut detail = match loaded {
        Ok(true) => format!("inet {FALLBACK_TABLE} loaded"),
        Ok(false) => format!("inet {FALLBACK_TABLE} not loaded"),
        Err(e) => format!("cannot verify inet {FALLBACK_TABLE}: {e}"),
    };
    if matches!(guarded, Ok(true)) {
        detail.push_str(&format!(
            "; the route guard inet {ROUTE_GUARD_TABLE} is loaded and drops the routed traffic"
        ));
    } else if let Err(e) = guarded {
        detail.push_str(&format!(
            "; cannot verify route guard inet {ROUTE_GUARD_TABLE}: {e}"
        ));
    }
    if !st.complete {
        detail.push_str(" (activation incomplete)");
    }
    checks.push(result(
        FallbackCheckKind::FallbackTable,
        passed && st.complete,
        detail,
    ));
    if !st.sysctls.is_empty() {
        checks.push(check_sysctls(ctx, &st.sysctls).await);
    }
    Ok(PrivOutput::FallbackChecks {
        report: FallbackVerifyReport { checked_at, checks },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ip_json() {
        let a = addresses(
            r#"[{"ifname":"br-wan","addr_info":[{"family":"inet","local":"203.0.113.5","prefixlen":24,"scope":"global"},{"family":"inet6","local":"fe80::1","prefixlen":64,"scope":"link"},{"local":"x"}]}]"#,
        );
        assert_eq!(
            a,
            vec![
                ("203.0.113.5".into(), 24, "global".into()),
                ("fe80::1".into(), 64, "link".into())
            ]
        );
        assert!(addresses("not json").is_empty());
        let r = routes(
            r#"[{"dst":"default","gateway":"203.0.113.1","dev":"br-wan"},{"dst":"default","dev":"vop-ppp0"},{"dst":"x"}]"#,
        );
        assert_eq!(
            r,
            vec![
                (Some("203.0.113.1".into()), "br-wan".into()),
                (None, "vop-ppp0".into())
            ]
        );
        assert!(routes("").is_empty());
        let st = ActiveFallback {
            vlan_devices: vec!["br-lan.20".into()],
            pppoe: true,
            ..ActiveFallback::default()
        };
        assert_eq!(
            forwarding_ifaces(Some(&st)),
            vec!["br-wan", "br-lan", "br-lan.20", "vop-ppp0"]
        );
        assert_eq!(forwarding_ifaces(None), vec!["br-wan", "br-lan"]);
    }
}
