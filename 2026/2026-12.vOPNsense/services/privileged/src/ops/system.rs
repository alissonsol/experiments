//! Requirements: APP-002, UPD-002, FAIL-004, NET-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42eda077-478c-4e46-a8e5-faab757ebd4d
//!
//! Small host operations (design 8): `SetLinkState` (only vOPNsense bridges
//! and ports enslaved to them, verified at run time with `ip -j link`),
//! `ServiceControl` (allowlisted units; enable, disable, restart) and
//! `SetSysctl` (allowlisted keys, values 0/1).

use super::{OpContext, Warnings, done, networkd};
use crate::allowlist::{check_service_unit, check_sysctl};
use crate::commands;
use crate::error::OpError;
use vop_contracts::privileged::{PrivOutput, ServiceAction};

fn is_vop_bridge(name: &str) -> bool {
    name == "br-wan"
        || name == "br-lan"
        || name
            .strip_prefix("vopmgmt")
            .is_some_and(|n| n.len() == 1 && n.bytes().all(|b| b.is_ascii_digit()))
}

/// A per-device query must describe exactly the requested interface.
pub(super) fn device_link(json: &str, iface: &str) -> Option<serde_json::Value> {
    let [link]: [serde_json::Value; 1] = serde_json::from_str(json).ok()?;
    (link["ifname"] == iface).then_some(link)
}

/// Extracts the `master` of the interface from `ip -j link show dev` output.
pub(super) fn link_master(json: &str, iface: &str) -> Option<String> {
    device_link(json, iface)?
        .get("master")?
        .as_str()
        .map(str::to_owned)
}

pub(super) async fn set_link_state(
    ctx: &OpContext,
    iface: &str,
    up: bool,
) -> Result<PrivOutput, OpError> {
    if !is_vop_bridge(iface) {
        let out = ctx
            .network_read(commands::ip_link_show(iface), |o| {
                o.success() && device_link(&o.stdout_text(), iface).is_some()
            })
            .await?;
        match link_master(&out.stdout_text(), iface) {
            Some(m) if is_vop_bridge(&m) => {}
            _ => {
                return Err(OpError::Refused(format!(
                    "{iface} is not a port of a vOPNsense bridge"
                )));
            }
        }
    }
    ctx.run(commands::ip_link_state(iface, up), &[]).await?;
    Ok(done(format!(
        "{iface} set {}",
        if up { "up" } else { "down" }
    )))
}

pub(super) async fn service_control(
    ctx: &OpContext,
    unit: &str,
    action: ServiceAction,
) -> Result<PrivOutput, OpError> {
    check_service_unit(unit)?;
    let mut w = Warnings::default();
    if unit == networkd::SERVICE && action == ServiceAction::Enable {
        networkd::enable(ctx, &mut w).await?;
    } else {
        ctx.run(commands::systemctl_action(action, unit), &[])
            .await?;
    }
    Ok(done(format!("{unit}: {action:?} done{}", w.suffix())))
}

pub(super) async fn set_sysctl(
    ctx: &OpContext,
    key: &str,
    value: &str,
) -> Result<PrivOutput, OpError> {
    check_sysctl(key, value)?;
    ctx.run(commands::sysctl_write(key, value), &[]).await?;
    Ok(done(format!("{key} = {value}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridges_and_master() {
        assert!(is_vop_bridge("br-wan"));
        assert!(is_vop_bridge("vopmgmt0"));
        assert!(!is_vop_bridge("vopmgmt10"));
        assert!(!is_vop_bridge("vnet-lan"));
        assert_eq!(
            link_master(r#"[{"ifname":"vnet3","master":"br-lan"}]"#, "vnet3").as_deref(),
            Some("br-lan")
        );
        assert_eq!(link_master(r#"[{"ifname":"vnet3"}]"#, "vnet3"), None);
        assert_eq!(link_master("garbage", "vnet3"), None);
    }
}
