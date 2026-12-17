//! Requirements: CFG-001, NET-002, NET-010, FAIL-004, DAT-003, PRE-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 424cbc4d-d4d1-499b-9bfa-8bb8e8ccfafa
//!
//! Side-effect ports of the configuration & security area (design 7.3
//! step 4): everything the apply pipeline reads from or changes outside
//! the controller goes through [`ApplyPorts`]. [`super::sys::LivePorts`] is the
//! production implementation (`sys/`) over the application context (the
//! privileged helper, the `vop-guestd` link, the runtime root); tests use
//! [`super::testing::RecordingPorts`].
//!
//! Facts owned by the lifecycle area (current NIC names, guest NIC MACs,
//! VM domain redefinition) reach the pipeline through [`LifecycleHooks`],
//! which that area installs with
//! [`super::ConfigSecurity::set_lifecycle_hooks`]. Without hooks the NIC
//! names come from the persisted identities of the configuration, the
//! fallback profile is not refreshed (no guest MACs) and a VM resource
//! change fails the apply with an explicit message.

use crate::config_txn::SecretInputs;
use crate::guest::GuestError;
use crate::ops::StepCx;
use async_trait::async_trait;
use vop_contracts::guest::{
    AliasUpdate, ConfigApply, ConfigApplyResult, GuestFileWriteRequest, GuestFileWriteResult,
    GuestHealth, Leases,
};
use vop_contracts::privileged::HostTopologySpec;
use vop_domain::config::{DesiredConfig, VmResources};
use vop_domain::ids::Actor;
use vop_domain::network::MacAddr;
use vop_domain::secret::{Secret, SecretRef};
use vop_network::{FallbackProfile, HostNics};

/// File name of the secret store below `secrets/`.
pub const SECRET_STORE_FILE: &str = "secrets.enc";

/// Failure of a port call. Messages are secret-free and shown to
/// operators as step errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PortError {
    /// A required component or fact is not available.
    #[error("{what} is not available: {reason}")]
    Unavailable {
        /// What is missing.
        what: &'static str,
        /// Why.
        reason: String,
    },
    /// The call ran and failed.
    #[error("{0}")]
    Failed(String),
}

impl PortError {
    /// An [`PortError::Unavailable`] error.
    pub fn unavailable(what: &'static str, reason: impl Into<String>) -> Self {
        PortError::Unavailable {
            what,
            reason: reason.into(),
        }
    }
}

impl From<GuestError> for PortError {
    fn from(e: GuestError) -> Self {
        match e {
            GuestError::NotConnected => PortError::unavailable("the guest agent", "not connected"),
            other => PortError::Failed(other.to_string()),
        }
    }
}

/// Facts and actions owned by the lifecycle area.
#[async_trait]
pub trait LifecycleHooks: Send + Sync {
    /// Current kernel names of the WAN and LAN NICs, resolved against the
    /// discovered inventory by stable identity (NET-002).
    fn host_nics(&self, cfg: &DesiredConfig) -> Option<HostNics>;
    /// MACs of the guest `vtnet0` (WAN) and `vtnet1` (LAN) NICs.
    fn guest_macs(&self) -> Option<(MacAddr, MacAddr)>;
    /// Redefines the VM domain with new resources (VM-004).
    async fn define_vm(&self, actor: &Actor, resources: &VmResources) -> Result<(), String>;
}

/// One Suricata rule file of the guest after a rule update (design 14.2:
/// "after each rule update, guestd returns the rule metadata").
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RuleFileText {
    /// File name (`emerging-scan.rules`, ...).
    pub name: String,
    /// File content.
    pub text: String,
}

/// Why the rule files are not available (no guest link or no ports).
pub const NO_RULE_FILE_CONTRACT: &str =
    "the guest rule files (GET /v1/ids/rules) cannot be read through these ports";

/// The rule files of a `GET /v1/ids/rules` answer (validated: names,
/// sizes and digests).
pub fn rule_files_of(
    files: vop_contracts::guest::IdsRuleFiles,
) -> Result<Vec<RuleFileText>, PortError> {
    files
        .validate()
        .map_err(|e| PortError::Failed(format!("guest IDS rule files refused: {e}")))?;
    Ok(files
        .files
        .into_iter()
        .map(|f| RuleFileText {
            name: f.name,
            text: f.text,
        })
        .collect())
}

/// Side effects and external facts of the apply pipeline.
#[async_trait]
pub trait ApplyPorts: Send + Sync {
    /// The guest's current Suricata rule files (rule inventory source).
    /// The default reports them as unavailable: the guest contract has no
    /// read endpoint for them yet.
    async fn ids_rule_files(&self) -> Result<Vec<RuleFileText>, PortError> {
        Err(PortError::unavailable(
            "the guest IDS rule files",
            NO_RULE_FILE_CONTRACT,
        ))
    }
    /// OPNsense version of the guest (selects the release capabilities).
    async fn guest_version(&self) -> Option<String>;
    /// Guest health (verification).
    async fn guest_health(&self) -> Result<GuestHealth, PortError>;
    /// Current DHCP leases and static maps (fallback profile).
    async fn leases(&self) -> Result<Leases, PortError>;
    /// Current kernel names of the role NICs.
    fn host_nics(&self, cfg: &DesiredConfig) -> Result<HostNics, PortError>;
    /// Guest WAN and LAN NIC MACs.
    fn guest_macs(&self) -> Option<(MacAddr, MacAddr)>;
    /// A stored secret value.
    async fn secret(&self, r: &SecretRef) -> Option<Secret<String>>;
    /// Stores secret values supplied with a draft (DAT-003).
    async fn store_secrets(&self, secrets: &SecretInputs) -> Result<(), PortError>;
    /// Persist a host backup before a standalone topology change.
    async fn capture_host_network(&self) -> Result<(), PortError>;
    /// Applies the host bridge topology (privileged). Returns the helper's
    /// result message (bridge netfilter keys turned off, HW-05 warnings).
    async fn apply_host_topology(
        &self,
        actor: &Actor,
        spec: &HostTopologySpec,
    ) -> Result<String, PortError>;
    /// Redefines the VM with new resources.
    async fn define_vm(&self, actor: &Actor, resources: &VmResources) -> Result<(), PortError>;
    /// `POST /v1/config/apply`.
    async fn guest_apply(&self, body: &ConfigApply) -> Result<ConfigApplyResult, PortError>;
    /// `POST /v1/files`.
    async fn guest_files(
        &self,
        body: &GuestFileWriteRequest,
    ) -> Result<GuestFileWriteResult, PortError>;
    /// `PUT /v1/aliases/{name}`.
    async fn put_alias(&self, update: &AliasUpdate) -> Result<(), PortError>;
    /// Stores the fail-open fallback profile under the runtime root.
    async fn save_fallback(&self, profile: &FallbackProfile) -> Result<(), PortError>;
    /// The host administration path before a change of the interface
    /// roles moves other NICs into the bridges (HW-01): records the
    /// `access.*` warnings for the roles of `next` and asks `actor` for an
    /// acknowledgement (typed `APPROVE`) of those that need one; a denial
    /// fails. Returns the text to record on the step (`None`: no warning).
    /// The default finds nothing: without host discovery there are no
    /// facts to check.
    async fn acknowledge_host_access(
        &self,
        _cx: &StepCx,
        _actor: Option<&Actor>,
        _next: &DesiredConfig,
    ) -> Result<Option<String>, PortError> {
        Ok(None)
    }
    /// The rogue DHCP gate (NET-004): probes the networks whose DHCP goes
    /// from off (`applied`) to on (`next`) and fails, raising the
    /// `rogue-dhcp-server` alarm for a foreign server, unless every one is
    /// verified free of other DHCP servers. The default fails closed.
    async fn rogue_dhcp_check(
        &self,
        _applied: Option<&DesiredConfig>,
        _next: &DesiredConfig,
    ) -> Result<String, PortError> {
        Err(PortError::unavailable(
            "the rogue DHCP probe",
            "not installed; DHCP is not enabled",
        ))
    }
}

/// Ports used before the production ports are installed: every effect is
/// unavailable, facts are unknown.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoPorts;

fn none<T>() -> Result<T, PortError> {
    Err(PortError::unavailable(
        "the controller ports",
        "not installed",
    ))
}

#[async_trait]
impl ApplyPorts for NoPorts {
    async fn guest_version(&self) -> Option<String> {
        None
    }
    async fn guest_health(&self) -> Result<GuestHealth, PortError> {
        none()
    }
    async fn leases(&self) -> Result<Leases, PortError> {
        none()
    }
    fn host_nics(&self, _cfg: &DesiredConfig) -> Result<HostNics, PortError> {
        none()
    }
    fn guest_macs(&self) -> Option<(MacAddr, MacAddr)> {
        None
    }
    async fn secret(&self, _r: &SecretRef) -> Option<Secret<String>> {
        None
    }
    async fn store_secrets(&self, _secrets: &SecretInputs) -> Result<(), PortError> {
        none()
    }
    async fn capture_host_network(&self) -> Result<(), PortError> {
        none()
    }
    async fn apply_host_topology(
        &self,
        _actor: &Actor,
        _spec: &HostTopologySpec,
    ) -> Result<String, PortError> {
        none()
    }
    async fn define_vm(&self, _actor: &Actor, _resources: &VmResources) -> Result<(), PortError> {
        none()
    }
    async fn guest_apply(&self, _body: &ConfigApply) -> Result<ConfigApplyResult, PortError> {
        none()
    }
    async fn guest_files(
        &self,
        _body: &GuestFileWriteRequest,
    ) -> Result<GuestFileWriteResult, PortError> {
        none()
    }
    async fn put_alias(&self, _update: &AliasUpdate) -> Result<(), PortError> {
        none()
    }
    async fn save_fallback(&self, _profile: &FallbackProfile) -> Result<(), PortError> {
        none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_contracts::guest::{IdsRuleFile, IdsRuleFiles};
    use vop_domain::UtcTimestamp;

    #[test]
    fn rule_files_are_validated() {
        let files = IdsRuleFiles::new(
            UtcTimestamp::from_millis(0),
            None,
            None,
            vec![IdsRuleFile::new(
                "emerging-scan.rules",
                "alert ip any any -> any any (sid:1;)\n",
            )],
        );
        let out = rule_files_of(files.clone()).expect("valid");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name, "emerging-scan.rules");
        let mut bad = files;
        bad.files[0].text.push('x');
        assert!(rule_files_of(bad).is_err());
    }
}
