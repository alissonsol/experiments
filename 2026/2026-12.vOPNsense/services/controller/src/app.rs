//! Requirements: APP-001, APP-003, APP-005, DAT-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 422029f5-a466-4f8f-bd15-b43ca255b75d
//!
//! The application context shared by every handler and background task
//! (design 4.1-4.4): storage, event bus, state, operations, approvals,
//! attention, configuration transactions, access control, the admin TLS
//! identity, the side-effect ports and the four functional areas.
//!
//! [`AppContext::build`] wires the core from [`Settings`] and [`Ports`];
//! `main` builds production ports, [`AppContext::fake`] builds a fully
//! in-memory application (fake hypervisor, helper, host and accounts) in a
//! directory, for unit and integration tests.

use crate::admin_tls::{self, AdminTlsError};
use crate::approvals::Approvals;
use crate::areas::Areas;
use crate::attention::AttentionService;
use crate::auth::{Accounts, AuthConfig, AuthService, FakeAccounts};
use crate::clock::{Clock, ManualClock};
use crate::config_txn::ConfigTxn;
use crate::db::Db;
use crate::events::EventBus;
use crate::guest::{GuestLink, OpnApiLink};
use crate::ops::OpsEngine;
use crate::privileged_client::{FakePrivileged, PrivilegedPort};
use crate::state::StateService;
use parking_lot::RwLock;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use vop_certs::admin_tls::AdminTls;
use vop_contracts::api::RevisionStatus;
use vop_contracts::api::{ADMIN_GROUP, SetupStatus, SetupStep};
use vop_contracts::errors::ApiError;
use vop_contracts::privileged::ApprovalKey;
use vop_domain::capability::{Capability, CapabilityId};
use vop_domain::config::VmResources;
use vop_domain::ids::{OperationId, RevisionId};
use vop_domain::{Bytes, UtcTimestamp};
use vop_host::{HostDeps, HostDiscovery};
use vop_storage::bootstrap::InstallToml;
use vop_storage::runtime_root::RuntimeRoot;
use vop_virt::Hypervisor;
use vop_virt::fake::FakeHypervisor;

/// Shared application handle.
pub type AppState = Arc<AppContext>;

/// Database file name in setup mode and in fakes.
pub const DB_FILE: &str = "vopnsense.db";
/// Attention preferences file name (next to the database).
pub const PREFS_FILE: &str = "attention-prefs.json";

/// Operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Installed: runtime root from `install.toml`.
    Normal,
    /// First run without runtime root (design 5.1): ephemeral state,
    /// setup endpoints only.
    Setup,
}

/// Startup failure.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    /// Storage failure.
    #[error(transparent)]
    Storage(#[from] vop_storage::StorageError),
    /// Admin TLS failure.
    #[error(transparent)]
    AdminTls(#[from] AdminTlsError),
    /// Core service failure.
    #[error("{0}")]
    Core(String),
}

impl From<ApiError> for AppError {
    fn from(e: ApiError) -> Self {
        AppError::Core(e.to_string())
    }
}

/// Paths and access-control settings.
#[derive(Debug, Clone)]
pub struct Settings {
    /// Mode.
    pub mode: Mode,
    /// Database file.
    pub db_path: PathBuf,
    /// Directory for database backups (migrations).
    pub backup_dir: PathBuf,
    /// Attention preferences file.
    pub prefs_path: PathBuf,
    /// Built web UI (`index.html` + assets), if served.
    pub ui_dir: Option<PathBuf>,
    /// Admin group.
    pub admin_group: String,
    /// Loopback HTTPS port.
    pub https_port: u16,
    /// The controller's own uid (setup-mode access).
    pub own_uid: u32,
    /// Install pointer (normal mode).
    pub install: Option<InstallToml>,
}

impl Settings {
    /// Settings with every state file inside `dir`.
    pub fn in_dir(mode: Mode, dir: &Path) -> Self {
        Settings {
            mode,
            db_path: dir.join(DB_FILE),
            backup_dir: dir.join("db-backups"),
            prefs_path: dir.join(PREFS_FILE),
            ui_dir: None,
            admin_group: ADMIN_GROUP.to_owned(),
            https_port: crate::auth::DEFAULT_HTTPS_PORT,
            own_uid: nix::unistd::getuid().as_raw(),
            install: None,
        }
    }
}

/// Side-effect ports.
#[derive(Clone)]
pub struct Ports {
    /// Hypervisor (libvirt).
    pub hypervisor: Arc<dyn Hypervisor>,
    /// Privileged helper.
    pub privileged: Arc<dyn PrivilegedPort>,
    /// `vop-guestd` connection.
    pub guest: Arc<GuestLink>,
    /// OPNsense REST API connection.
    pub opn_api: Arc<OpnApiLink>,
    /// Host discovery inputs.
    pub host: HostDeps,
    /// Account database.
    pub accounts: Arc<dyn Accounts>,
}

impl std::fmt::Debug for Ports {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ports")
            .field("privileged", &self.privileged)
            .finish_non_exhaustive()
    }
}

/// Setup progress maintained by the lifecycle area.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SetupProgress {
    /// Prerequisites satisfied.
    pub prerequisites_ok: bool,
    /// The host passed the OS gate (DEV-001). Setup mode only needs this:
    /// packages are installed by the installed service through the
    /// privileged helper (design 4.3).
    pub gate_ok: bool,
    /// Setup mode: a runtime root the operator cannot create; the polkit
    /// installer creates it at the handover.
    pub pending_runtime_root: Option<std::path::PathBuf>,
    /// Running or finished activation.
    pub activation: Option<OperationId>,
    /// Activation finished successfully.
    pub activated: bool,
}

/// The application.
pub struct AppContext {
    /// Mode.
    pub mode: Mode,
    /// Settings.
    pub settings: Settings,
    /// Clock.
    pub clock: Arc<dyn Clock>,
    /// Database.
    pub db: Db,
    /// Event bus.
    pub bus: Arc<EventBus>,
    /// Attention service.
    pub attention: Arc<AttentionService>,
    /// State and capabilities.
    pub state: Arc<StateService>,
    /// Operation engine.
    pub ops: Arc<OpsEngine>,
    /// Approvals.
    pub approvals: Arc<Approvals>,
    /// Configuration transactions.
    pub config_txn: Arc<ConfigTxn>,
    /// Access control.
    pub auth: Arc<AuthService>,
    /// Ports.
    pub ports: Ports,
    /// Functional areas.
    pub areas: Areas,
    /// Shutdown signal.
    pub shutdown: CancellationToken,
    /// Setup progress.
    pub setup: RwLock<SetupProgress>,
    /// The shared secret store service (master key and `secrets.enc`).
    pub secrets: Arc<crate::secrets::SecretService>,
    /// Cross-area runtime wiring state.
    pub wiring: crate::wiring::Wiring,
    admin_tls: RwLock<Arc<AdminTls>>,
    runtime_root: RwLock<Option<RuntimeRoot>>,
}

impl std::fmt::Debug for AppContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppContext")
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

/// A fake application and handles to its fakes.
#[derive(Debug, Clone)]
pub struct FakeApp {
    /// The application.
    pub ctx: AppState,
    /// Manual clock (starts at the current time).
    pub clock: Arc<ManualClock>,
    /// Fake hypervisor.
    pub hypervisor: Arc<FakeHypervisor>,
    /// Fake privileged helper (enforces admission with the approval key).
    pub privileged: Arc<FakePrivileged>,
    /// Fake accounts: uid 1000 `operator` and the current uid are admins,
    /// uid 1001 `guest` is not.
    pub accounts: Arc<FakeAccounts>,
}

/// Size a new appliance from physical cores and total memory (VM-004).
/// Read only cpuinfo and meminfo, once at startup. A missing measurement
/// falls back to the corresponding design floor in `recommended`.
fn setup_resources(deps: &HostDeps) -> VmResources {
    let host = HostDiscovery::new(deps.clone());
    let cores = host.cpu().map_or(0, |cpu| cpu.cores);
    let memory = host.memory().map_or(Bytes::ZERO, |mem| mem.total);
    let mut resources = VmResources::recommended(cores, memory);
    // Round down, keeping at least the formula's host headroom.
    let step = Bytes::from_mib(512).get();
    resources.memory = Bytes::new(resources.memory.get() / step * step);
    resources
}

impl AppContext {
    /// Wires the core.
    pub fn build(
        settings: Settings,
        ports: Ports,
        clock: Arc<dyn Clock>,
        key: ApprovalKey,
        admin_tls: AdminTls,
        runtime_root: Option<RuntimeRoot>,
    ) -> Result<AppState, AppError> {
        if let Some(parent) = settings.db_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| AppError::Core(format!("{}: {e}", parent.display())))?;
        }
        let db = Db::open(&settings.db_path, &settings.backup_dir)?;
        let bus = Arc::new(EventBus::new(clock.clone()));
        let attention = Arc::new(AttentionService::new(
            db.clone(),
            bus.clone(),
            clock.clone(),
            Some(settings.prefs_path.clone()),
        ));
        let state = Arc::new(StateService::new(
            bus.clone(),
            attention.clone(),
            clock.clone(),
        ));
        let ops = Arc::new(OpsEngine::new(
            db.clone(),
            bus.clone(),
            attention.clone(),
            clock.clone(),
        ));
        let interrupted = ops.recover_interrupted()?;
        if interrupted > 0 {
            tracing::warn!(
                interrupted,
                "operations interrupted by the previous controller exit were marked failed"
            );
        }
        let approvals = Arc::new(Approvals::new(
            db.clone(),
            attention.clone(),
            state.clone(),
            clock.clone(),
            key,
        ));
        approvals.expire_orphaned()?;
        let config_txn = Arc::new(ConfigTxn::new(
            db.clone(),
            bus.clone(),
            clock.clone(),
            approvals.clone(),
            ops.clone(),
            setup_resources(&ports.host),
        ));
        config_txn.set_runtime_root(runtime_root.as_ref().map(|r| r.path().to_path_buf()));
        let auth = Arc::new(AuthService::new(
            AuthConfig {
                admin_group: settings.admin_group.clone(),
                setup_mode: settings.mode == Mode::Setup,
                own_uid: settings.own_uid,
                https_port: settings.https_port,
            },
            ports.accounts.clone(),
            clock.clone(),
            admin_tls.server_fingerprint().grouped(),
        ));
        state.register_capability(Capability::unknown(
            CapabilityId::RuntimeStorage,
            true,
            true,
        ));
        state.register_capability(Capability::unknown(CapabilityId::Gui, true, true));
        Ok(Arc::new(AppContext {
            mode: settings.mode,
            settings,
            clock,
            db,
            bus,
            attention,
            state,
            ops,
            approvals,
            config_txn,
            auth,
            ports,
            areas: Areas::default(),
            shutdown: CancellationToken::new(),
            setup: RwLock::new(SetupProgress::default()),
            secrets: Arc::new(crate::secrets::SecretService::default()),
            wiring: crate::wiring::Wiring::default(),
            admin_tls: RwLock::new(Arc::new(admin_tls)),
            runtime_root: RwLock::new(runtime_root),
        }))
    }

    /// A complete in-memory application with its state in `dir`.
    pub fn fake(dir: &Path) -> Result<FakeApp, AppError> {
        Self::fake_with(dir, Mode::Normal)
    }

    /// Like [`AppContext::fake`] in the given mode.
    pub fn fake_with(dir: &Path, mode: Mode) -> Result<FakeApp, AppError> {
        Self::fake_with_settings(Settings::in_dir(mode, dir))
    }

    /// Like [`AppContext::fake`] with the given settings (for example an
    /// installed controller's `install.toml`).
    pub fn fake_with_settings(settings: Settings) -> Result<FakeApp, AppError> {
        let now_ms = time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000;
        let clock = Arc::new(ManualClock::new(UtcTimestamp::from_millis(
            i64::try_from(now_ms).unwrap_or(0),
        )));
        let key = ApprovalKey::new(vec![0x5a; 32]).map_err(|e| AppError::Core(e.to_string()))?;
        let hypervisor = Arc::new(FakeHypervisor::new());
        let privileged = Arc::new(FakePrivileged::with_key(key.clone(), clock.clone()));
        let accounts = Arc::new(FakeAccounts::new());
        let admin = crate::testkit::operator();
        accounts.add_user(admin.uid, &admin.user, &[ADMIN_GROUP]);
        accounts.add_user(1001, "guest", &["users"]);
        let me = nix::unistd::getuid().as_raw();
        if me != admin.uid && me != 1001 {
            accounts.add_user(me, "tester", &[ADMIN_GROUP]);
        }
        let ports = Ports {
            hypervisor: hypervisor.clone(),
            privileged: privileged.clone(),
            guest: Arc::new(GuestLink::new()),
            opn_api: Arc::new(OpnApiLink::new()),
            host: HostDeps {
                files: Arc::new(vop_host::source::FakeFiles::new()),
                commands: Arc::new(vop_host::source::FakeCommands::new()),
                fs_stats: Arc::new(vop_host::storage::FakeFsStats::new()),
                nic_probe: Arc::new(vop_host::nics::FakeNicProbe::new()),
            },
            accounts: accounts.clone(),
        };
        let tls = admin_tls::ephemeral(time::OffsetDateTime::now_utc())?;
        let ctx = Self::build(settings, ports, clock.clone(), key, tls, None)?;
        ctx.secrets
            .set_master_key(vop_storage::secrets::MasterKey::from_bytes([0x6d; 32]));
        Ok(FakeApp {
            ctx,
            clock,
            hypervisor,
            privileged,
            accounts,
        })
    }

    /// True in setup mode.
    pub fn is_setup(&self) -> bool {
        self.mode == Mode::Setup
    }

    /// The admin TLS identity.
    pub fn admin_tls(&self) -> Arc<AdminTls> {
        self.admin_tls.read().clone()
    }

    /// Replaces the admin TLS identity (server certificate reissue).
    pub fn set_admin_tls(&self, tls: AdminTls) {
        self.auth
            .set_admin_cert_fp(tls.server_fingerprint().grouped());
        *self.admin_tls.write() = Arc::new(tls);
    }

    /// The runtime root, once known.
    pub fn runtime_root(&self) -> Option<RuntimeRoot> {
        self.runtime_root.read().clone()
    }

    /// Records the runtime root (created during setup).
    pub fn set_runtime_root(&self, root: RuntimeRoot) {
        self.config_txn
            .set_runtime_root(Some(root.path().to_path_buf()));
        *self.runtime_root.write() = Some(root);
    }

    /// Only a live draft on the current base can be resumed by the wizard.
    /// Approval freezes a revision for its exact plan.
    pub fn open_draft(&self) -> Result<Option<RevisionId>, ApiError> {
        let base = self.config_txn.applied()?.map(|(id, ..)| id);
        Ok(self
            .config_txn
            .revisions()?
            .revisions
            .into_iter()
            .filter(|r| {
                r.parent == base
                    && matches!(
                        r.status,
                        RevisionStatus::Draft | RevisionStatus::Validated | RevisionStatus::Planned
                    )
            })
            .map(|r| r.id)
            .max())
    }

    /// `GET /setup/status`.
    pub fn setup_status(&self) -> Result<SetupStatus, ApiError> {
        let mut progress = self.setup.read().clone();
        let root = self.runtime_root();
        let draft = self.open_draft()?;
        // A controller restart loses the live operation pointer. The
        // recovery draft identifies its own failed run in durable metadata.
        if !progress.activated
            && progress.activation.is_none()
            && let Some(id) = draft
        {
            progress.activation = self.config_txn.retry_operation(id)?;
        }
        let applied = self.config_txn.applied()?.is_some();
        let root_path = root
            .as_ref()
            .map(|r| r.path().to_path_buf())
            .or_else(|| progress.pending_runtime_root.clone());
        // Setup mode installs the service before the packages (design 4.3):
        // only the OS gate holds it at the prerequisites step.
        let prerequisites_ok = if self.is_setup() {
            progress.gate_ok
        } else {
            progress.prerequisites_ok
        };
        let step = if root_path.is_none() {
            SetupStep::RuntimeRoot
        } else if !prerequisites_ok && !applied {
            SetupStep::Prerequisites
        } else if progress.activated {
            // Only the activated flag completes setup: an applied revision
            // stays after deactivate-and-restore (NET-010).
            SetupStep::Complete
        } else if progress.activation.is_some() || applied {
            SetupStep::Activate
        } else {
            SetupStep::Configure
        };
        Ok(SetupStatus {
            step,
            runtime_root: root_path.map(|r| r.display().to_string()),
            prerequisites_ok: progress.prerequisites_ok,
            draft,
            activation: progress.activation,
            setup_mode: self.is_setup(),
            os_supported: progress.gate_ok,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_contracts::api::CreateDraft;

    #[test]
    fn setup_sizing_uses_physical_cores_and_rounds_memory_down() {
        use vop_host::source::FakeFiles;
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let mut host = app.ctx.ports.host.clone();
        assert_eq!(setup_resources(&host), VmResources::default());
        let files = FakeFiles::new().file("/proc/meminfo", "MemTotal: 29919776 kB\n");
        host.files = Arc::new(files.clone());
        let ram = Bytes::from_mib(23_040);
        assert_eq!(setup_resources(&host).memory, ram);
        assert_eq!(setup_resources(&host).vcpus, 4);
        for (cores, expected) in [(8, 6), (16, 12)] {
            let cpuinfo = (0..cores * 2)
                .map(|i| format!("processor: {i}\nphysical id: 0\ncore id: {}\n\n", i / 2))
                .collect::<String>();
            host.files = Arc::new(files.clone().file("/proc/cpuinfo", cpuinfo));
            let resources = setup_resources(&host);
            assert_eq!(resources.vcpus, expected);
            assert_eq!(resources.memory, ram);
            assert_eq!(resources.system_disk, Bytes::from_gib(40));
            assert!(!resources.hugepages && resources.cpu_pinning.is_empty());
        }
    }

    #[tokio::test]
    async fn fake_app_wires_the_core() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = &app.ctx;
        assert!(!ctx.is_setup());
        assert!(format!("{ctx:?}").contains("Normal"));
        assert!(format!("{:?}", ctx.ports).contains("Ports"));
        assert!(ctx.state.capability(CapabilityId::RuntimeStorage).is_some());
        let s = ctx.setup_status().expect("status");
        assert_eq!(s.step, SetupStep::RuntimeRoot);
        assert!(!s.setup_mode);
        let fp = ctx.admin_tls().server_fingerprint().grouped();
        assert_eq!(ctx.auth.admin_cert_fp(), fp);
        let t2 = admin_tls::ephemeral(time::OffsetDateTime::now_utc()).expect("tls");
        let fp2 = t2.server_fingerprint().grouped();
        ctx.set_admin_tls(t2);
        assert_eq!(ctx.auth.admin_cert_fp(), fp2);
        assert!(ctx.runtime_root().is_none());
        assert_eq!(
            ctx.auth.authorize_peer(1000).expect("operator").user,
            "operator"
        );
        assert!(ctx.auth.authorize_peer(1001).is_err());
    }

    #[tokio::test]
    async fn setup_status_steps() {
        let dir = tempfile::tempdir().expect("tmp");
        let root_dir = dir.path().join("root");
        let app = AppContext::fake_with(&dir.path().join("state"), Mode::Setup).expect("fake");
        let ctx = &app.ctx;
        assert!(ctx.is_setup());
        let probe = Arc::new(vop_storage::fsprobe::FakeFsProbe::ext4(
            dir.path(),
            u64::MAX / 4,
        ));
        let policy = vop_storage::runtime_root::RootPolicy::new(None, None, 0);
        let root = RuntimeRoot::initialize_new_with(&root_dir, probe, policy).expect("root");
        ctx.set_runtime_root(root);
        assert_eq!(
            ctx.setup_status().expect("s").step,
            SetupStep::Prerequisites
        );
        ctx.setup.write().prerequisites_ok = true;
        assert_eq!(
            ctx.setup_status().expect("s").step,
            SetupStep::Prerequisites,
            "setup mode follows the OS gate (packages come after the handover)"
        );
        let s = ctx.setup_status().expect("s");
        assert!(s.setup_mode && !s.os_supported);
        ctx.setup.write().gate_ok = true;
        let s = ctx.setup_status().expect("s");
        assert_eq!(s.step, SetupStep::Configure);
        assert!(s.os_supported);
        let d = ctx
            .config_txn
            .create_draft(
                &crate::testkit::operator(),
                CreateDraft {
                    base: None,
                    config: Some(crate::testkit::valid_config()),
                    secrets: Default::default(),
                },
            )
            .expect("draft");
        let s = ctx.setup_status().expect("s");
        assert_eq!(s.draft, Some(d.id));
        assert!(s.runtime_root.is_some());
        ctx.setup.write().activation = Some(OperationId::new());
        assert_eq!(ctx.setup_status().expect("s").step, SetupStep::Activate);
        ctx.setup.write().activated = true;
        assert_eq!(ctx.setup_status().expect("s").step, SetupStep::Complete);
    }

    #[tokio::test]
    async fn an_applied_revision_without_activation_is_not_complete() {
        use vop_contracts::api::{ApplyDraft, ApproveDraft};
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(&dir.path().join("state")).expect("fake");
        let ctx = &app.ctx;
        let probe = Arc::new(vop_storage::fsprobe::FakeFsProbe::ext4(
            dir.path(),
            u64::MAX / 4,
        ));
        let policy = vop_storage::runtime_root::RootPolicy::new(None, None, 0);
        ctx.set_runtime_root(
            RuntimeRoot::initialize_new_with(dir.path().join("root"), probe, policy).expect("root"),
        );
        let op = crate::testkit::operator();
        let d = ctx
            .config_txn
            .create_draft(
                &op,
                CreateDraft {
                    base: None,
                    config: Some(crate::testkit::valid_config()),
                    secrets: Default::default(),
                },
            )
            .expect("draft");
        let plan = ctx.config_txn.plan(d.id).await.expect("plan");
        ctx.config_txn
            .approve(
                &op,
                d.id,
                &ApproveDraft {
                    plan_hash: plan.plan_hash.clone(),
                    confirmation: Some(crate::confirm::APPLY.into()),
                },
            )
            .expect("approve");
        let id = ctx
            .config_txn
            .apply(
                &op,
                crate::ops::Origin::Gui,
                d.id,
                &ApplyDraft {
                    plan_hash: plan.plan_hash,
                },
            )
            .await
            .expect("apply");
        ctx.ops.wait(id).await.expect("op");
        assert!(ctx.config_txn.applied().expect("applied").is_some());
        // Deactivated (or never activated) with a revision applied.
        assert_eq!(ctx.setup_status().expect("s").step, SetupStep::Activate);
        ctx.setup.write().activated = true;
        assert_eq!(ctx.setup_status().expect("s").step, SetupStep::Complete);
    }

    #[test]
    fn errors_convert() {
        let e = AppError::from(ApiError::new(
            vop_contracts::errors::ApiErrorCode::Internal,
            "x",
        ));
        assert!(e.to_string().contains('x'));
    }
}
