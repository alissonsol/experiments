//! Requirements: FAIL-003, FAIL-004, VM-005
//!
//! In-memory port implementations. Every call is recorded in a shared
//! journal (in call order across ports) so tests can assert sequences; each
//! fake can be told to fail selected operations.

use crate::events::RecoveryEvent;
use crate::ports::{
    EventSink, FallbackCheck, GuestPort, HostForwardingStatus, PortError, PrivilegedPort,
    RestartLimiter, RestartPermit, VmPort,
};
use crate::timing::FailureEventRecord;
use async_trait::async_trait;
use ipnet::IpNet;
use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard};
use vop_contracts::guest::{AliasUpdate, Leases};
use vop_domain::UtcTimestamp;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Shared state of every fake.
#[derive(Debug, Default)]
pub struct FakeState {
    /// Call journal (`port.op args`).
    pub calls: Vec<String>,
    /// Operations that fail (`port.op`).
    pub failing: HashSet<String>,
    /// Host forwarding state returned by the privileged fake.
    pub forwarding: HostForwardingStatus,
    /// Fallback check returned by the privileged fake.
    pub fallback_check: FallbackCheck,
    /// Leases returned by `fallback_deactivate`.
    pub fallback_leases: Option<Leases>,
    /// Routing verification answer.
    pub routing_ok: bool,
    /// Alias updates received.
    pub aliases: Vec<AliasUpdate>,
    /// Events emitted.
    pub events: Vec<RecoveryEvent>,
    /// Failure records persisted.
    pub records: Vec<FailureEventRecord>,
    /// Config-change blocking calls.
    pub config_blocked: Option<bool>,
    /// Automatic restarts allowed by the limiter before it refuses.
    pub restart_budget: u32,
    /// Attempts granted so far.
    pub restart_attempts: u32,
    /// Outcomes recorded with the limiter.
    pub restart_outcomes: Vec<bool>,
}

/// Every fake port over one shared state.
#[derive(Debug, Clone)]
pub struct FakePorts {
    /// Shared state.
    pub state: Arc<Mutex<FakeState>>,
}

impl Default for FakePorts {
    fn default() -> Self {
        FakePorts::new()
    }
}

impl FakePorts {
    /// Fakes that succeed by default: forwarding disabled when asked,
    /// fallback checks pass, routing verifies, 3 restarts allowed.
    pub fn new() -> Self {
        let st = FakeState {
            forwarding: HostForwardingStatus { boot_guard_loaded: true, bridge_forwarding_enabled: false, fallback_loaded: false },
            fallback_check: FallbackCheck {
                wan_address: true,
                upstream_gateway: true,
                lan_addresses: true,
                dnsmasq_running: true,
                detail: String::new(),
            },
            routing_ok: true,
            restart_budget: 3,
            ..FakeState::default()
        };
        FakePorts { state: Arc::new(Mutex::new(st)) }
    }

    /// Makes `op` (e.g. `priv.fallback_activate`) fail.
    pub fn fail(&self, op: &str) {
        lock(&self.state).failing.insert(op.to_owned());
    }

    /// Makes `op` succeed again.
    pub fn heal(&self, op: &str) {
        lock(&self.state).failing.remove(op);
    }

    /// Snapshot of the call journal.
    pub fn calls(&self) -> Vec<String> {
        lock(&self.state).calls.clone()
    }

    /// Snapshot of emitted events.
    pub fn events(&self) -> Vec<RecoveryEvent> {
        lock(&self.state).events.clone()
    }

    /// Snapshot of persisted records.
    pub fn records(&self) -> Vec<FailureEventRecord> {
        lock(&self.state).records.clone()
    }

    /// Runs `f` on the state.
    pub fn with<R>(&self, f: impl FnOnce(&mut FakeState) -> R) -> R {
        f(&mut lock(&self.state))
    }

    fn call(&self, op: &str, args: String) -> Result<(), PortError> {
        let mut st = lock(&self.state);
        st.calls.push(if args.is_empty() { op.to_owned() } else { format!("{op} {args}") });
        if st.failing.contains(op) {
            Err(PortError::Failed(format!("{op} injected failure")))
        } else {
            Ok(())
        }
    }
}

#[async_trait]
impl PrivilegedPort for FakePorts {
    async fn fallback_activate(&self, profile_id: &str) -> Result<(), PortError> {
        self.call("priv.fallback_activate", profile_id.to_owned())
    }
    async fn fallback_verify(&self) -> Result<FallbackCheck, PortError> {
        self.call("priv.fallback_verify", String::new())?;
        Ok(lock(&self.state).fallback_check.clone())
    }
    async fn fallback_deactivate(&self) -> Result<Option<Leases>, PortError> {
        self.call("priv.fallback_deactivate", String::new())?;
        Ok(lock(&self.state).fallback_leases.clone())
    }
    async fn nft_apply(&self, table: &str, _ruleset: &str) -> Result<(), PortError> {
        self.call("priv.nft_apply", table.to_owned())
    }
    async fn host_forwarding_status(&self) -> Result<HostForwardingStatus, PortError> {
        self.call("priv.host_forwarding_status", String::new())?;
        Ok(lock(&self.state).forwarding)
    }
}

#[async_trait]
impl GuestPort for FakePorts {
    async fn update_alias(&self, update: &AliasUpdate) -> Result<(), PortError> {
        self.call("guest.update_alias", format!("{} {}", update.name, update.entries.len()))?;
        lock(&self.state).aliases.push(update.clone());
        Ok(())
    }
    async fn kill_states(&self, sources: &[IpNet]) -> Result<(), PortError> {
        self.call("guest.kill_states", sources.len().to_string())
    }
    async fn import_leases(&self, leases: &Leases) -> Result<(), PortError> {
        self.call("guest.import_leases", leases.dhcp4.len().to_string())
    }
    async fn set_cache_admission(&self, enabled: bool) -> Result<(), PortError> {
        self.call("guest.set_cache_admission", enabled.to_string())
    }
}

#[async_trait]
impl VmPort for FakePorts {
    async fn restart_links_down(&self) -> Result<(), PortError> {
        self.call("vm.restart_links_down", String::new())
    }
    async fn set_links(&self, up: bool) -> Result<(), PortError> {
        self.call("vm.set_links", up.to_string())
    }
    async fn verify_routing(&self) -> Result<bool, PortError> {
        self.call("vm.verify_routing", String::new())?;
        Ok(lock(&self.state).routing_ok)
    }
}

#[async_trait]
impl RestartLimiter for FakePorts {
    async fn try_begin(&self, _now: UtcTimestamp, _reason: &str) -> Result<RestartPermit, PortError> {
        self.call("limiter.try_begin", String::new())?;
        let mut st = lock(&self.state);
        if st.restart_attempts >= st.restart_budget {
            Ok(RestartPermit::LimitReached)
        } else {
            st.restart_attempts += 1;
            Ok(RestartPermit::Allowed { attempt: st.restart_attempts })
        }
    }
    async fn record_outcome(&self, _now: UtcTimestamp, success: bool) -> Result<(), PortError> {
        self.call("limiter.record_outcome", success.to_string())?;
        lock(&self.state).restart_outcomes.push(success);
        Ok(())
    }
}

#[async_trait]
impl EventSink for FakePorts {
    async fn emit(&self, event: &RecoveryEvent) -> Result<(), PortError> {
        self.call("sink.emit", String::new())?;
        lock(&self.state).events.push(event.clone());
        Ok(())
    }
    async fn record_failure_event(&self, record: &FailureEventRecord) -> Result<(), PortError> {
        self.call("sink.record", record.id.clone())?;
        lock(&self.state).records.push(record.clone());
        Ok(())
    }
    async fn set_config_changes_blocked(&self, blocked: bool, _reason: &str) -> Result<(), PortError> {
        self.call("sink.block_config", blocked.to_string())?;
        lock(&self.state).config_blocked = Some(blocked);
        Ok(())
    }
}
