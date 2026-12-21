//! Requirements: APP-002, PRE-002, UPD-002, NET-010, FAIL-004, VM-002, NET-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4272e2d4-2e65-408c-9f23-ee3dac9ed85d
//!
//! Dispatch of admitted privileged operations (design 8): one handler per
//! [`PrivOp`] variant. Handlers run external programs only through the
//! [`Executor`] with fixed argv ([`crate::commands`]), write files only
//! under the [`WriteRoots`](crate::allowlist::WriteRoots) of the
//! configuration, and return a [`PrivOutput`] or an [`OpError`].
//!
//! The admission check (token, policy grant, argument validation) has
//! already happened in [`crate::server`]; handlers re-validate the inputs
//! they read from disk.

mod apt;
mod dhcp;
mod fallback;
mod foreign_vm;
pub(crate) mod host_client;
mod host_client_link;
mod hostnet;
mod networkd;
mod nft;
mod release;
mod runtime_root;
mod status;
mod system;

use crate::allowlist::check_argv;
use crate::config::HelperConfig;
use crate::dhcp_probe::DhcpProber;
use crate::error::OpError;
use crate::exec::{CommandOutput, CommandSpec, ExecError, Executor};
use crate::fsutil::atomic_write;
use crate::journal::{Journal, Redactor};
use crate::neighbor::NeighborAnnouncer;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use vop_contracts::privileged::{PrivOp, PrivOutput};
use vop_domain::units::UtcTimestamp;

pub use apt::parse_upgradable;
pub use hostnet::{CaptureManifest, CapturedFile};
pub use nft::{GuardAtStart, apply_boot_guard, declares_table};

/// Looks up local accounts (for per-user hypervisors).
pub trait Accounts: Send + Sync {
    /// UID of `user`, if it exists.
    fn uid_of(&self, user: &str) -> Option<u32>;
}

/// Fixed account table (tests).
#[derive(Debug, Clone, Default)]
pub struct StaticAccounts(pub HashMap<String, u32>);

impl Accounts for StaticAccounts {
    fn uid_of(&self, user: &str) -> Option<u32> {
        self.0.get(user).copied()
    }
}

/// Source of the current time.
pub type Clock = Arc<dyn Fn() -> UtcTimestamp + Send + Sync>;

/// Everything a handler needs.
#[derive(Clone)]
pub struct OpContext {
    /// Configuration.
    pub cfg: Arc<HelperConfig>,
    /// Command executor.
    pub exec: Arc<dyn Executor>,
    /// Gratuitous ARP / NA sender.
    pub announcer: Arc<dyn NeighborAnnouncer>,
    /// Rogue DHCP prober (NET-004).
    pub prober: Arc<dyn DhcpProber>,
    /// Account lookup.
    pub accounts: Arc<dyn Accounts>,
    /// Journal (for `ReadJournal`).
    pub journal: Arc<Journal>,
    /// Clock.
    pub clock: Clock,
}

impl std::fmt::Debug for OpContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpContext")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

/// Collects non-fatal problems of an operation (reported in the result
/// message and the journal).
#[derive(Debug, Default)]
pub(crate) struct Warnings(pub Vec<String>);

impl Warnings {
    pub(crate) fn push(&mut self, w: impl Into<String>) {
        self.0.push(w.into());
    }

    pub(crate) fn suffix(&self) -> String {
        if self.0.is_empty() {
            String::new()
        } else {
            format!(" (warnings: {})", self.0.join("; "))
        }
    }
}

impl OpContext {
    /// Runs `spec` after the argv guard; a non-zero exit is an error.
    pub(crate) async fn run(
        &self,
        spec: CommandSpec,
        allow: &[&str],
    ) -> Result<CommandOutput, OpError> {
        check_argv(spec.program, &spec.args, allow)?;
        let out = self.exec.run(&spec).await?;
        if out.success() {
            Ok(out)
        } else {
            Err(OpError::command(&spec, &out))
        }
    }

    /// Runs `spec` after the argv guard and returns its output whatever the
    /// exit status (for read-only probes whose status is the answer);
    /// `None` when the program could not be run.
    pub(crate) async fn probe(&self, spec: CommandSpec) -> Option<CommandOutput> {
        check_argv(spec.program, &spec.args, &[]).ok()?;
        self.exec.run(&spec).await.ok()
    }

    /// Short local reads only. A busy daemon or netlink error can produce
    /// a transient failure or a partial answer. A known negative answer
    /// (such as an absent nftables table) is conclusive. Never use this
    /// for writes, service control, or commands which activate a profile.
    async fn network_read(
        &self,
        spec: CommandSpec,
        conclusive: impl Fn(&CommandOutput) -> bool,
    ) -> Result<CommandOutput, OpError> {
        check_argv(spec.program, &spec.args, &[])?;
        let spec = spec.with_timeout(Duration::from_secs(2));
        let mut attempts = 3;
        loop {
            let result = tokio::time::timeout(spec.timeout, self.exec.run(&spec))
                .await
                .unwrap_or_else(|_| Err(ExecError::Timeout(spec.program.into())));
            let error = match result {
                Ok(out) if conclusive(&out) => return Ok(out),
                Ok(out) if !out.success() => OpError::command(&spec, &out),
                Ok(_) => OpError::Failed(format!("invalid response from {}", spec.display())),
                Err(e @ ExecError::NotFound(_)) => return Err(e.into()),
                Err(e) => e.into(),
            };
            attempts -= 1;
            if attempts == 0 {
                return Err(error);
            }
            tokio::time::sleep(
                self.cfg
                    .link_verify_interval
                    .min(Duration::from_millis(250)),
            )
            .await;
        }
    }

    /// Runs `spec`; failures become warnings.
    pub(crate) async fn run_tolerant(
        &self,
        spec: CommandSpec,
        allow: &[&str],
        warnings: &mut Warnings,
    ) -> Option<CommandOutput> {
        match self.run(spec, allow).await {
            Ok(o) => Some(o),
            Err(e) => {
                warnings.push(e.to_string());
                None
            }
        }
    }

    /// Like [`OpContext::run_tolerant`] but silently ignores a missing
    /// program (for example NetworkManager not installed).
    pub(crate) async fn run_optional(
        &self,
        spec: CommandSpec,
        allow: &[&str],
        warnings: &mut Warnings,
    ) -> Option<CommandOutput> {
        match self.run(spec, allow).await {
            Ok(o) => Some(o),
            Err(OpError::Exec(ExecError::NotFound(_))) => None,
            Err(e) => {
                warnings.push(e.to_string());
                None
            }
        }
    }

    /// Writes a file atomically after the write-root check.
    pub(crate) fn write_file(&self, path: &Path, bytes: &[u8], mode: u32) -> Result<(), OpError> {
        self.cfg.paths.write_roots().check(path)?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| OpError::io(dir, e))?;
        }
        atomic_write(path, bytes, mode).map_err(|e| OpError::io(path, e))
    }

    /// Removes a file after the write-root check (absent is fine).
    pub(crate) fn remove_file(&self, path: &Path) -> Result<bool, OpError> {
        self.cfg.paths.write_roots().check(path)?;
        crate::fsutil::remove_file_if_exists(path).map_err(|e| OpError::io(path, e))
    }

    /// The runtime root, or an error before installation.
    pub(crate) fn runtime_root(&self) -> Result<std::path::PathBuf, OpError> {
        self.cfg.paths.runtime_root().ok_or_else(|| {
            OpError::Failed("runtime root is not configured (install.toml missing)".into())
        })
    }

    /// Package names from `apt list --upgradable`.
    pub async fn upgradable(&self) -> Result<Vec<String>, OpError> {
        apt::upgradable(self).await
    }

    /// Executes an admitted operation. Secret values encountered (for
    /// example the PPPoE password) are registered in `redactor`.
    pub async fn dispatch(
        &self,
        request_id: &str,
        op: &PrivOp,
        redactor: &mut Redactor,
    ) -> Result<PrivOutput, OpError> {
        match op {
            PrivOp::CreateRuntimeRoot { path } => runtime_root::create(self, path).await,
            PrivOp::InstallPackages { names } => apt::install(self, request_id, names).await,
            PrivOp::AptUpgrade { mode, phased } => {
                apt::upgrade(self, request_id, *mode, *phased).await
            }
            PrivOp::CaptureHostNetwork => hostnet::capture(self).await,
            PrivOp::ValidateHostCapture { capture_id } => {
                hostnet::validate_capture(self, capture_id)
            }
            PrivOp::ApplyHostTopology { spec } => hostnet::apply_topology(self, spec).await,
            PrivOp::RestoreHostNetwork { capture_id } => hostnet::restore(self, capture_id).await,
            PrivOp::NftApply { table, ruleset } => nft::apply(self, table, ruleset).await,
            PrivOp::FallbackActivate { profile_id } => {
                fallback::activate(self, profile_id, redactor).await
            }
            PrivOp::FallbackDeactivate => fallback::deactivate(self).await,
            PrivOp::SetLinkState { iface, up } => system::set_link_state(self, iface, *up).await,
            PrivOp::ServiceControl { unit, action } => {
                system::service_control(self, unit, *action).await
            }
            PrivOp::InstallRelease { release_id } => release::install(self, release_id).await,
            PrivOp::UninstallService { keep_data } => release::uninstall(self, *keep_data).await,
            PrivOp::SetSysctl { key, value } => system::set_sysctl(self, key, value).await,
            PrivOp::ShutdownForeignVm {
                kind,
                id,
                uri,
                owner,
                project,
            } => {
                foreign_vm::shutdown(
                    self,
                    *kind,
                    id,
                    uri.as_deref(),
                    owner.as_deref(),
                    project.as_deref(),
                )
                .await
            }
            PrivOp::HostForwardingStatus => {
                tokio::time::timeout(Duration::from_secs(10), status::forwarding_status(self))
                    .await
                    .map_err(|_| OpError::Failed("Timed out checking host forwarding".into()))?
            }
            PrivOp::FallbackVerify => {
                tokio::time::timeout(Duration::from_secs(10), status::fallback_verify(self))
                    .await
                    .map_err(|_| OpError::Failed("Timed out checking fallback networking".into()))?
            }
            PrivOp::FallbackValidate { profile_id } => fallback::validate(self, profile_id).await,
            PrivOp::DhcpProbe {
                nic,
                probes,
                listen_ms,
            } => Ok(dhcp::probe(self, nic, probes, *listen_ms).await),
            PrivOp::ReadJournal { since } => {
                let entries = self
                    .journal
                    .read_since(*since, crate::journal::MAX_READ_ENTRIES)
                    .map_err(|e| OpError::Failed(e.to_string()))?;
                Ok(PrivOutput::Journal { entries })
            }
        }
    }
}

/// `Done` output.
pub(crate) fn done(message: impl Into<String>) -> PrivOutput {
    PrivOutput::Done {
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accounts_and_warnings() {
        let a = StaticAccounts(HashMap::from([("alice".to_owned(), 1001)]));
        assert_eq!(a.uid_of("alice"), Some(1001));
        assert_eq!(a.uid_of("bob"), None);
        let mut w = Warnings::default();
        assert_eq!(w.suffix(), "");
        w.push("a");
        w.push("b");
        assert_eq!(w.suffix(), " (warnings: a; b)");
        assert!(matches!(done("x"), PrivOutput::Done { message } if message == "x"));
    }
}
