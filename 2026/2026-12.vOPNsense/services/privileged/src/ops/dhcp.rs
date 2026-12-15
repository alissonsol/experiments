//! Requirements: NET-004
//!
//! `DhcpProbe`: the read-only rogue DHCP probe (design 12.3). The
//! arguments were validated at admission; the prober reports failures as
//! incomplete outcomes, which the controller treats as unverified (DHCP
//! stays off), so this handler never fails.

use super::OpContext;
use std::time::Duration;
use vop_contracts::privileged::{DhcpProbeSpec, PrivOutput};

/// Runs the probe on `nic`.
pub(super) async fn probe(
    ctx: &OpContext,
    nic: &str,
    probes: &[DhcpProbeSpec],
    listen_ms: u32,
) -> PrivOutput {
    let results = ctx
        .prober
        .probe(nic, probes, Duration::from_millis(u64::from(listen_ms)))
        .await;
    PrivOutput::DhcpProbe { results }
}
