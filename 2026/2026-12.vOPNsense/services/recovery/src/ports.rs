//! Requirements: FAIL-003, FAIL-004, FAIL-005, FAIL-006, VM-005, APP-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4279ee3b-e24f-4135-8245-33cf979ef87d
//!
//! Ports: the side-effect boundary of the recovery engine. The controller
//! implements them with its typed privileged client (`FallbackActivate`,
//! `FallbackDeactivate`, `NftApply`), the guestd mTLS client
//! (`/v1/aliases/{name}`, `/v1/leases/import`), the virtualization module
//! (restart with links down, `domif-setlink`, probe netns) and the VM-005
//! restart limiter of `vop-virtualization`. In-memory fakes for tests are in
//! [`crate::sys::fake`].
//!
//! Every port call is awaited by [`crate::runtime`] with a timeout; its
//! result is fed back into the engine as an [`crate::events::ActionResult`].

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use vop_contracts::guest::{AliasUpdate, Leases, PfKillStates};
use vop_domain::UtcTimestamp;

use crate::events::RecoveryEvent;
use crate::timing::FailureEventRecord;

/// Failure of a port call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum PortError {
    /// The operation ran and failed.
    #[error("operation failed: {0}")]
    Failed(String),
    /// The peer (privileged helper, guestd, libvirt) is unreachable.
    #[error("unavailable: {0}")]
    Unavailable(String),
    /// The call did not finish in time.
    #[error("timed out")]
    Timeout,
}

/// Fallback verification report (`PrivOp::FallbackVerify`, contract type;
/// design 13.3 `≤ t0+30 s` checks).
pub use vop_contracts::privileged::FallbackVerifyReport;
/// Host forwarding state as reported by the privileged helper
/// (`PrivOp::HostForwardingStatus`, contract type).
pub use vop_contracts::privileged::HostForwardingStatus;
use vop_contracts::privileged::{FallbackCheckKind, SysctlReading};

/// A forwarding status in the helper's shape: boot guard, fallback and
/// route guard table state plus `net.ipv4.ip_forward`,
/// `net.ipv6.conf.all.forwarding` and the per-bridge IPv4/IPv6
/// `forwarding` keys all set to `bridge_forwarding` (for fakes and tests).
pub fn forwarding_status(
    boot_guard_loaded: bool,
    bridge_forwarding: bool,
    fallback_loaded: bool,
    route_guard_loaded: bool,
) -> HostForwardingStatus {
    let v = if bridge_forwarding { "1" } else { "0" };
    let forwarding = [
        "net.ipv4.ip_forward",
        "net.ipv6.conf.all.forwarding",
        "net.ipv4.conf.br-wan.forwarding",
        "net.ipv4.conf.br-lan.forwarding",
        "net.ipv6.conf.br-wan.forwarding",
        "net.ipv6.conf.br-lan.forwarding",
    ]
    .into_iter()
    .map(|k| SysctlReading {
        key: k.to_owned(),
        value: Some(v.to_owned()),
    })
    .collect();
    HostForwardingStatus {
        boot_guard_loaded,
        bridge_table_loaded: true,
        fallback_loaded,
        route_guard_loaded,
        forwarding,
    }
}

/// A report with every required check (and the forwarding check) set to
/// `passed` (for fakes and tests).
pub fn fallback_report(passed: bool, detail: &str) -> FallbackVerifyReport {
    let mut checks: Vec<_> = vop_contracts::privileged::REQUIRED_FALLBACK_CHECKS.to_vec();
    checks.push(FallbackCheckKind::Forwarding);
    FallbackVerifyReport {
        checked_at: UtcTimestamp::default(),
        checks: checks
            .into_iter()
            .map(|check| vop_contracts::privileged::FallbackCheckResult {
                check,
                passed,
                detail: detail.to_owned(),
            })
            .collect(),
    }
}

/// Operator summary of the failed and missing checks of a report.
pub fn report_failures(r: &FallbackVerifyReport) -> String {
    let name = |k: FallbackCheckKind| {
        serde_json::to_value(k)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default()
    };
    let mut parts: Vec<String> = r
        .checks
        .iter()
        .filter(|c| !c.passed)
        .map(|c| {
            if c.detail.is_empty() {
                name(c.check)
            } else {
                format!("{}: {}", name(c.check), c.detail)
            }
        })
        .collect();
    parts.extend(
        r.missing()
            .into_iter()
            .map(|k| format!("{}: not run", name(k))),
    );
    if parts.is_empty() && !r.passed() {
        parts.push("duplicate checks".into());
    }
    parts.join("; ")
}

/// Result of asking the restart limiter for an attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum RestartPermit {
    /// The attempt is allowed and was recorded.
    Allowed {
        /// 1-based attempt number within the rolling window.
        attempt: u32,
    },
    /// The limit (3 per rolling 10 minutes) is reached.
    LimitReached,
}

/// Privileged helper operations used by recovery.
#[async_trait]
pub trait PrivilegedPort: Send + Sync {
    /// `FallbackActivate { profile_id }` (pre-approved by the operator's
    /// fail-open selection).
    async fn fallback_activate(&self, profile_id: &str) -> Result<(), PortError>;
    /// `FallbackVerify`: runs the fallback verification checks.
    async fn fallback_verify(&self) -> Result<FallbackVerifyReport, PortError>;
    /// `FallbackDeactivate`; returns the dnsmasq leases to copy to the
    /// guest, if any.
    async fn fallback_deactivate(&self) -> Result<Option<Leases>, PortError>;
    /// `NftApply { table, ruleset }` (atomic).
    async fn nft_apply(&self, table: &str, ruleset: &str) -> Result<(), PortError>;
    /// `HostForwardingStatus`: reads the host forwarding state.
    async fn host_forwarding_status(&self) -> Result<HostForwardingStatus, PortError>;
}

/// guestd operations used by recovery.
#[async_trait]
pub trait GuestPort: Send + Sync {
    /// `PUT /v1/aliases/{name}`.
    async fn update_alias(&self, update: &AliasUpdate) -> Result<(), PortError>;
    /// `POST /v1/pf/kill-states`: kills pf states whose source is one of
    /// the request's entries (`pfctl -k`); returns the number killed. The
    /// request has passed [`PfKillStates::validate`].
    async fn kill_states(&self, request: &PfKillStates) -> Result<u64, PortError>;
    /// `POST /v1/leases/import`.
    async fn import_leases(&self, leases: &Leases) -> Result<(), PortError>;
    /// Enables or disables cache admission (`cache deny all` through a
    /// Squid reconfigure).
    async fn set_cache_admission(&self, enabled: bool) -> Result<(), PortError>;
}

/// VM lifecycle and link operations used by recovery.
#[async_trait]
pub trait VmPort: Send + Sync {
    /// Restarts (or starts) the VM with its bridge links administratively
    /// DOWN.
    async fn restart_links_down(&self) -> Result<(), PortError>;
    /// Sets the VM's WAN/LAN links up or down (`domif-setlink`).
    async fn set_links(&self, up: bool) -> Result<(), PortError>;
    /// Verifies routing through the `vopnsense-probe` netns. `Ok(false)`
    /// means the probe ran and routing does not work.
    async fn verify_routing(&self) -> Result<bool, PortError>;
}

/// The VM-005 restart limiter (implemented by `vop-virtualization`'s
/// `restart_limiter.rs` over the `restart_attempt` table). Recovery never
/// counts attempts itself.
#[async_trait]
pub trait RestartLimiter: Send + Sync {
    /// Asks for, and records, an automatic restart attempt at `now`.
    async fn try_begin(&self, now: UtcTimestamp, reason: &str) -> Result<RestartPermit, PortError>;
    /// Records whether the last attempt succeeded (guest healthy within
    /// 300 s).
    async fn record_outcome(&self, now: UtcTimestamp, success: bool) -> Result<(), PortError>;
}

/// Destination of recovery events and failure records (event bus, alarms,
/// `failure_event` table).
#[async_trait]
pub trait EventSink: Send + Sync {
    /// Publishes an event.
    async fn emit(&self, event: &RecoveryEvent) -> Result<(), PortError>;
    /// Persists (inserts or updates) a failure record.
    async fn record_failure_event(&self, record: &FailureEventRecord) -> Result<(), PortError>;
    /// Blocks or unblocks configuration changes (runtime storage failure
    /// with the VM still healthy, design 5.1).
    async fn set_config_changes_blocked(
        &self,
        blocked: bool,
        reason: &str,
    ) -> Result<(), PortError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarding_disabled_requires_guard_and_no_forwarding() {
        let s = forwarding_status(true, false, false, false);
        assert!(s.forwarding_disabled() && !s.forwarding_unknown());
        assert!(!forwarding_status(true, true, false, false).forwarding_disabled());
        assert!(!forwarding_status(true, false, true, false).forwarding_disabled());
        assert!(!forwarding_status(false, false, false, false).forwarding_disabled());
        // HW-04: libvirt's ip_forward 0->1 write turns the per-bridge keys
        // on; the route guard keeps the host from routing anyway
        assert!(forwarding_status(true, true, false, true).forwarding_disabled());
        assert!(!forwarding_status(true, true, true, true).forwarding_disabled());
        assert!(!forwarding_status(false, true, false, true).forwarding_disabled());
        assert!(
            !HostForwardingStatus::default().forwarding_disabled(),
            "unknown forwarding is not disabled"
        );
    }

    #[test]
    fn fallback_report_summary() {
        let ok = fallback_report(true, "");
        assert!(ok.passed());
        assert_eq!(report_failures(&ok), "");
        let bad = fallback_report(false, "no upstream");
        assert!(!bad.passed());
        assert!(report_failures(&bad).contains("upstream_gateway: no upstream"));
        let mut partial = fallback_report(true, "");
        partial
            .checks
            .retain(|c| c.check != FallbackCheckKind::DnsmasqRunning);
        assert_eq!(report_failures(&partial), "dnsmasq_running: not run");
        let mut dup = fallback_report(true, "");
        dup.checks.push(dup.checks[0].clone());
        assert_eq!(report_failures(&dup), "duplicate checks");
        let mut silent = fallback_report(true, "");
        silent.checks[0].passed = false;
        assert_eq!(report_failures(&silent), "wan_address");
        assert_eq!(PortError::Timeout.to_string(), "timed out");
        assert_eq!(
            PortError::Failed("x".into()).to_string(),
            "operation failed: x"
        );
        assert_eq!(
            PortError::Unavailable("y".into()).to_string(),
            "unavailable: y"
        );
    }
}
