//! Requirements: NET-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42ea0cbe-c6f5-4393-9043-f7a8198e0cc5
//!
//! `DhcpProbe`: the read-only rogue DHCP probe (design 12.3). The
//! arguments were validated at admission; the prober reports failures as
//! incomplete outcomes, which the controller treats as unverified (DHCP
//! stays off), so this handler never fails.
//!
//! Activation probes before it changes the host network, and a NIC that no
//! network manager configures is then still administratively down, where
//! every send fails. Such a NIC is set up for the probe and down again
//! afterwards, whatever the probe reports. Only a physical NIC that is down
//! is touched. Requests of the network class run one at a time and are not
//! cancelled when the controller disconnects, so nothing in the helper uses
//! the NIC in between.
//!
//! A NIC without carrier after the wait is probed all the same: nothing can
//! answer there, so the network counts as quiet. The contract has no field
//! for that remark, so it goes to the log.

use super::{OpContext, system::device_link};
use crate::commands;
use crate::dhcp_probe::failed_outcomes;
use std::path::Path;
use std::time::Duration;
use vop_contracts::privileged::{DhcpProbeSpec, PrivOutput};

/// Longest wait for the carrier of a NIC that was just set up (copper
/// autonegotiation takes a few seconds): twice the port check's attempts,
/// and this long at most when the queries themselves are slow.
const CARRIER_WAIT: Duration = Duration::from_secs(10);

/// `(administratively up, carrier)` from `ip -j link show`; `None` when the
/// output carries no flags.
fn link_flags(json: &str, nic: &str) -> Option<(bool, bool)> {
    let link = device_link(json, nic)?;
    let flags = link.get("flags")?.as_array()?;
    let has = |f: &str| flags.iter().any(|v| v == f);
    Some((has("UP"), has("LOWER_UP")))
}

async fn read_flags(ctx: &OpContext, nic: &str) -> Option<(bool, bool)> {
    let out = ctx
        .probe(commands::ip_link_show(nic).with_timeout(Duration::from_secs(2)))
        .await?;
    out.success()
        .then(|| link_flags(&out.stdout_text(), nic))
        .flatten()
}

/// Waits until `nic` has carrier; `false` when it has none in time.
async fn wait_for_carrier(ctx: &OpContext, nic: &str) -> bool {
    tokio::time::timeout(CARRIER_WAIT, async {
        for _ in 0..ctx.cfg.link_verify_attempts.max(1) * 2 {
            if matches!(read_flags(ctx, nic).await, Some((_, true))) {
                return true;
            }
            tokio::time::sleep(ctx.cfg.link_verify_interval).await;
        }
        false
    })
    .await
    .unwrap_or(false)
}

/// Runs the probe on `nic`.
pub(super) async fn probe(
    ctx: &OpContext,
    nic: &str,
    probes: &[DhcpProbeSpec],
    listen_ms: u32,
) -> PrivOutput {
    let listen = Duration::from_millis(u64::from(listen_ms));
    let physical = ctx
        .cfg
        .paths
        .host_path(Path::new("/sys/class/net"))
        .join(nic)
        .join("device")
        .exists();
    // Unknown flags are no reason to change the link: the probe itself then
    // tells whether it could send.
    let down = matches!(read_flags(ctx, nic).await, Some((false, _)));
    if !(physical && down) {
        let results = ctx.prober.probe(nic, probes, listen).await;
        return PrivOutput::DhcpProbe { results };
    }
    let results = match ctx.run(commands::ip_link_state(nic, true), &[]).await {
        Ok(_) => {
            if !wait_for_carrier(ctx, nic).await {
                tracing::warn!(
                    nic,
                    "no carrier: the rogue DHCP probe can reach nobody and counts the network as quiet"
                );
            }
            ctx.prober.probe(nic, probes, listen).await
        }
        Err(e) => failed_outcomes(
            probes,
            &format!("{nic} is down and could not be set up: {e}"),
        ),
    };
    // Also after a failed "up", which may still have taken effect.
    if let Err(e) = ctx.run(commands::ip_link_state(nic, false), &[]).await {
        tracing::warn!(nic, error = %e, "NIC not set down again after the rogue DHCP probe");
    }
    PrivOutput::DhcpProbe { results }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags() {
        let up = r#"[{"ifname":"enp2s0","flags":["BROADCAST","UP","LOWER_UP"]}]"#;
        assert_eq!(link_flags(up, "enp2s0"), Some((true, true)));
        let no_carrier = r#"[{"ifname":"enp2s0","flags":["NO-CARRIER","BROADCAST","UP"]}]"#;
        assert_eq!(link_flags(no_carrier, "enp2s0"), Some((true, false)));
        let down = r#"[{"ifname":"enp2s0","flags":["BROADCAST","MULTICAST"]}]"#;
        assert_eq!(link_flags(down, "enp2s0"), Some((false, false)));
        assert_eq!(link_flags(up, "enp3s0"), None);
        assert_eq!(link_flags(r#"[{"ifname":"enp2s0"}]"#, "enp2s0"), None);
        assert_eq!(link_flags("", "enp2s0"), None);
    }
}
