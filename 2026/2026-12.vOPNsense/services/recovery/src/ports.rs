//! Requirements: FAIL-003, FAIL-004, FAIL-005, FAIL-006, VM-005, APP-002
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
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use vop_contracts::guest::{AliasUpdate, Leases};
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

/// Host forwarding state as reported by the privileged helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HostForwardingStatus {
    /// The boot-guard bridge table (drop between physical NICs and the
    /// bridges) is loaded.
    pub boot_guard_loaded: bool,
    /// IPv4/IPv6 forwarding is enabled on a vOPNsense bridge.
    pub bridge_forwarding_enabled: bool,
    /// The `inet vopnsense_fallback` table is loaded.
    pub fallback_loaded: bool,
}

impl HostForwardingStatus {
    /// True when nothing on the host forwards between protected networks
    /// and the WAN (fail-closed VM failure, design 13.3).
    pub fn forwarding_disabled(&self) -> bool {
        self.boot_guard_loaded && !self.bridge_forwarding_enabled && !self.fallback_loaded
    }
}

/// Fallback verification (design 13.3, `≤ t0+30 s` checks).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FallbackCheck {
    /// WAN has an address.
    pub wan_address: bool,
    /// Upstream gateway answers.
    pub upstream_gateway: bool,
    /// LAN/VLAN gateway addresses present on the host bridges.
    pub lan_addresses: bool,
    /// dnsmasq running.
    pub dnsmasq_running: bool,
    /// Detail for the operator.
    pub detail: String,
}

impl FallbackCheck {
    /// True if every check passed.
    pub fn passed(&self) -> bool {
        self.wan_address && self.upstream_gateway && self.lan_addresses && self.dnsmasq_running
    }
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
    /// Runs the fallback verification checks.
    async fn fallback_verify(&self) -> Result<FallbackCheck, PortError>;
    /// `FallbackDeactivate`; returns the dnsmasq leases to copy to the
    /// guest, if any.
    async fn fallback_deactivate(&self) -> Result<Option<Leases>, PortError>;
    /// `NftApply { table, ruleset }` (atomic).
    async fn nft_apply(&self, table: &str, ruleset: &str) -> Result<(), PortError>;
    /// Reads the host forwarding state.
    async fn host_forwarding_status(&self) -> Result<HostForwardingStatus, PortError>;
}

/// guestd operations used by recovery.
#[async_trait]
pub trait GuestPort: Send + Sync {
    /// `PUT /v1/aliases/{name}`.
    async fn update_alias(&self, update: &AliasUpdate) -> Result<(), PortError>;
    /// Kills pf states whose source is one of `sources` (`pfctl -k`).
    async fn kill_states(&self, sources: &[IpNet]) -> Result<(), PortError>;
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
    async fn set_config_changes_blocked(&self, blocked: bool, reason: &str) -> Result<(), PortError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarding_disabled_requires_guard_and_no_forwarding() {
        let mut s = HostForwardingStatus { boot_guard_loaded: true, ..Default::default() };
        assert!(s.forwarding_disabled());
        s.bridge_forwarding_enabled = true;
        assert!(!s.forwarding_disabled());
        s.bridge_forwarding_enabled = false;
        s.fallback_loaded = true;
        assert!(!s.forwarding_disabled());
        assert!(!HostForwardingStatus::default().forwarding_disabled());
    }

    #[test]
    fn fallback_check() {
        let mut c = FallbackCheck { wan_address: true, upstream_gateway: true, lan_addresses: true, dnsmasq_running: true, detail: String::new() };
        assert!(c.passed());
        c.dnsmasq_running = false;
        assert!(!c.passed());
        assert_eq!(PortError::Timeout.to_string(), "timed out");
        assert_eq!(PortError::Failed("x".into()).to_string(), "operation failed: x");
        assert_eq!(PortError::Unavailable("y".into()).to_string(), "unavailable: y");
    }
}
