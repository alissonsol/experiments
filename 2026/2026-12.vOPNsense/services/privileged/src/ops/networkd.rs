//! Requirements: NET-001, NET-010, PRE-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42fc4419-4498-40d1-9dca-82dbe9d414fd
//!
//! systemd-networkd as the renderer of the vOPNsense bridges. A host
//! configured by NetworkManager alone has the service disabled and stopped:
//! nothing would read the topology files, and bridges made by a service
//! that is only started would be gone after a reboot. `ApplyHostTopology`
//! therefore enables and starts it and records the state it found, which
//! `RestoreHostNetwork` puts back (NET-010).
//!
//! Enabling the service also enables the units its `[Install]` section
//! names. `systemd-networkd-wait-online.service` is turned off again unless
//! the host had it on: the appliance's links are all
//! `RequiredForOnline=no`, so it would only delay `network-online.target`
//! until its timeout. Starting the service also starts its sockets, which
//! would start it again after a stop, so the restore stops those first.
//!
//! Only the fixed unit names below ever reach a command.

use super::{OpContext, Warnings};
use crate::commands;
use crate::error::OpError;
use crate::exec::CommandOutput;
use serde::{Deserialize, Serialize};
use vop_contracts::privileged::ServiceAction;

/// The service.
pub(super) const SERVICE: &str = "systemd-networkd.service";
const WAIT_ONLINE: &str = "systemd-networkd-wait-online.service";
/// Units enabled along with the service (not every systemd version has all).
const COMPANIONS: [&str; 5] = [
    "systemd-networkd.socket",
    "systemd-networkd-varlink.socket",
    "systemd-networkd-resolve-hook.socket",
    "systemd-network-generator.service",
    WAIT_ONLINE,
];
const SOCKETS: [&str; 3] = [
    "systemd-networkd.socket",
    "systemd-networkd-varlink.socket",
    "systemd-networkd-resolve-hook.socket",
];

/// What was on before the appliance turned the service on.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Before {
    /// Units enabled at boot.
    enabled: Vec<String>,
    /// Units running.
    active: Vec<String>,
}

impl Before {
    fn had(list: &[String], unit: &str) -> bool {
        list.iter().any(|u| u == unit)
    }

    /// True when the service was running.
    pub(super) fn was_active(&self) -> bool {
        Self::had(&self.active, SERVICE)
    }
}

/// `systemctl is-active` gave a definite answer.
fn active_answer(out: &CommandOutput) -> bool {
    matches!(
        (out.status, out.stdout_text().trim()),
        (0, "active" | "reloading" | "") | (3 | 4, "inactive" | "failed" | "unknown" | "")
    )
}

async fn is_active(ctx: &OpContext, unit: &str) -> Result<bool, OpError> {
    ctx.network_read(commands::systemctl_is_active(unit), active_answer)
        .await
        .map(|o| o.success())
}

/// Enabled persistently; a state that only lives in `/run` is not.
async fn is_enabled(ctx: &OpContext, unit: &str) -> Result<bool, OpError> {
    let out = ctx
        .network_read(commands::systemctl_is_enabled(unit), |o| {
            o.success() || !o.stdout_text().trim().is_empty()
        })
        .await?;
    Ok(out.success() && !out.stdout_text().trim().ends_with("-runtime"))
}

/// Skip an inactive networkd on Ubuntu Desktop, but never mistake a
/// failure to query systemd for evidence that the service is stopped.
pub(super) async fn inactive(ctx: &OpContext) -> bool {
    matches!(is_active(ctx, SERVICE).await, Ok(false))
}

/// Read-only: `None` when the service is enabled and running, otherwise
/// the state to put back later.
pub(super) async fn needs_start(ctx: &OpContext) -> Result<Option<Before>, OpError> {
    let active = is_active(ctx, SERVICE).await?;
    let enabled = is_enabled(ctx, SERVICE).await?;
    if active && enabled {
        return Ok(None);
    }
    let mut before = Before::default();
    if active {
        before.active.push(SERVICE.into());
    }
    if enabled {
        before.enabled.push(SERVICE.into());
    }
    // A unit this systemd does not have is neither enabled nor active.
    for unit in COMPANIONS {
        if is_enabled(ctx, unit).await.unwrap_or(false) {
            before.enabled.push(unit.into());
        }
    }
    for unit in SOCKETS {
        if is_active(ctx, unit).await.unwrap_or(false) {
            before.active.push(unit.into());
        }
    }
    Ok(Some(before))
}

/// Enables the service; the wait-online unit stays on only if it was.
async fn enable_with(
    ctx: &OpContext,
    keep_wait_online: bool,
    w: &mut Warnings,
) -> Result<(), OpError> {
    ctx.run(
        commands::systemctl_action(ServiceAction::Enable, SERVICE),
        &[],
    )
    .await?;
    if !keep_wait_online {
        ctx.run_tolerant(
            commands::systemctl_action(ServiceAction::Disable, WAIT_ONLINE),
            &[],
            w,
        )
        .await;
    }
    Ok(())
}

/// Enables the service for `ServiceControl` (the prerequisites' remedy).
pub(super) async fn enable(ctx: &OpContext, w: &mut Warnings) -> Result<(), OpError> {
    let keep = is_enabled(ctx, WAIT_ONLINE).await.unwrap_or(false);
    enable_with(ctx, keep, w).await
}

/// Enables and starts the service. `before` is the recorded original state.
pub(super) async fn enable_and_start(
    ctx: &OpContext,
    before: &Before,
    w: &mut Warnings,
) -> Result<(), OpError> {
    enable_with(ctx, Before::had(&before.enabled, WAIT_ONLINE), w).await?;
    ctx.run(commands::systemctl_start(SERVICE), &[]).await?;
    Ok(())
}

/// Puts the recorded state back, after the bridges are gone.
pub(super) async fn restore(ctx: &OpContext, before: &Before, w: &mut Warnings) {
    if !Before::had(&before.enabled, SERVICE) {
        // This also disables the units enabled along with the service.
        ctx.run_tolerant(
            commands::systemctl_action(ServiceAction::Disable, SERVICE),
            &[],
            w,
        )
        .await;
        for unit in COMPANIONS {
            if Before::had(&before.enabled, unit) {
                ctx.run_tolerant(
                    commands::systemctl_action(ServiceAction::Enable, unit),
                    &[],
                    w,
                )
                .await;
            }
        }
    }
    if !before.was_active() {
        for unit in SOCKETS {
            if !Before::had(&before.active, unit) && is_active(ctx, unit).await.unwrap_or(false) {
                ctx.run_tolerant(commands::systemctl_stop(unit), &[], w)
                    .await;
            }
        }
        ctx.run_tolerant(commands::systemctl_stop(SERVICE), &[], w)
            .await;
    }
}
