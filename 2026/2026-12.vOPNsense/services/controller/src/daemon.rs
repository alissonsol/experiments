//! Requirements: APP-001, APP-004, APP-005, DAT-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4212637f-4b3a-47d3-b166-474f697e6a74
//!
//! The `vopnsensed` process (design 4.4, 5.1): command line, mode
//! selection (normal from `install.toml`, or setup without runtime root),
//! single-instance lock, production ports, transports, background ticks,
//! area start, systemd readiness and graceful shutdown. `main` only parses
//! arguments, installs logging and signal handling and maps the result to
//! an exit code.

use crate::admin_tls;
use crate::app::{AppContext, AppError, AppState, Mode, Ports, Settings};
use crate::approvals::{APPROVAL_CREDENTIAL, ephemeral_key, load_key};
use crate::auth::{Accounts, DEFAULT_HTTPS_PORT};
use crate::clock::{Clock, SystemClock};
use crate::guest::{GuestLink, OpnApiLink};
use crate::instance::{InstanceError, InstanceGuard, InstanceLock, RUN_DIR};
use crate::privileged_client::PRIVILEGED_SOCKET;
use crate::server::{SocketName, bind_loopback, bind_socket, serve_https, serve_unix};
use clap::Parser;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use vop_contracts::api::{ADMIN_GROUP, API_SOCKET, SETUP_ABSTRACT_SOCKET};
use vop_domain::alarm::AlarmSeverity;
use vop_domain::capability::{CapStatus, CapabilityId};
use vop_domain::security::Component;
use vop_storage::bootstrap::InstallToml;
use vop_storage::runtime_root::{RuntimeRoot, Subdir};

/// Alarm raised when the helper approval key is missing.
pub const KEY_ALARM: &str = "approval_key_missing";

/// `vopnsensed` command line.
#[derive(Debug, Clone, Parser, PartialEq, Eq)]
#[command(name = "vopnsensed", version, about = "vOPNsense controller")]
pub struct Args {
    /// Install pointer naming the runtime root (normal mode).
    #[arg(long, value_name = "INSTALL_TOML")]
    pub runtime_root_from: Option<PathBuf>,
    /// First-run setup mode: no runtime root, ephemeral state, setup API only.
    #[arg(long, alias = "setup")]
    pub setup_mode: bool,
    /// API socket: a path, or `@name` for an abstract socket.
    #[arg(long)]
    pub api_socket: Option<String>,
    /// Loopback HTTPS listen addresses (default 127.0.0.1:47443 and [::1]:47443).
    #[arg(long)]
    pub listen: Vec<SocketAddr>,
    /// Disable the loopback HTTPS listener.
    #[arg(long)]
    pub no_https: bool,
    /// Log level filter (e.g. `info`, `debug`).
    #[arg(long, default_value = "info")]
    pub log_level: String,
    /// Built web UI directory (default: `<release>/share/ui/web`).
    #[arg(long)]
    pub ui_dir: Option<PathBuf>,
    /// Privileged helper socket.
    #[arg(long, default_value = PRIVILEGED_SOCKET)]
    pub privileged_socket: PathBuf,
    /// Approval key file (default: systemd credential `vopnsense-approval`).
    #[arg(long)]
    pub approval_key: Option<PathBuf>,
    /// Administrators' group.
    #[arg(long, default_value = ADMIN_GROUP)]
    pub admin_group: String,
    /// Setup-mode state directory (default `$XDG_RUNTIME_DIR/vopnsense-setup`).
    #[arg(long, hide = true)]
    pub state_dir: Option<PathBuf>,
    /// Abstract instance socket held by every controller (APP-004; tests
    /// use private names).
    #[arg(long, hide = true, default_value = SETUP_ABSTRACT_SOCKET)]
    pub instance_socket: String,
    /// Directory of the system-wide instance lock (normal mode).
    #[arg(long, hide = true, default_value = RUN_DIR)]
    pub lock_dir: PathBuf,
    /// Normal mode: how long to wait for a setup-mode controller that is
    /// handing over (it still holds the instance socket and the HTTPS port
    /// while the installer it ran starts this service).
    #[arg(long, hide = true, default_value_t = DEFAULT_HANDOVER_WAIT_SECS)]
    pub handover_wait_secs: u64,
    /// Setup mode: install pointer whose appearance (the system service
    /// was installed, e.g. by scripts/host/install-service.sh in a
    /// terminal) stops this controller so the service can take over
    /// (default `/etc/vopnsense/install.toml`).
    #[arg(long, hide = true)]
    pub install_pointer: Option<PathBuf>,
}

/// Poll interval of the setup-mode install-pointer watch.
const POINTER_POLL: std::time::Duration = std::time::Duration::from_secs(1);
/// Delay between noticing the installation and stopping.
const POINTER_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

fn pointer_stamp(p: &Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

/// Setup mode (design 4.3): stops this controller once the install
/// pointer appears or changes, i.e. the system service was installed,
/// which then waits for the instance socket and the HTTPS port.
async fn watch_install_pointer(
    ctx: AppState,
    pointer: PathBuf,
    initial: Option<std::time::SystemTime>,
) {
    loop {
        tokio::select! {
            () = ctx.shutdown.cancelled() => return,
            () = tokio::time::sleep(POINTER_POLL) => {}
        }
        let now = pointer_stamp(&pointer);
        if now.is_some() && now != initial {
            tracing::info!(
                pointer = %pointer.display(),
                "the system service was installed; the setup-mode controller hands over and stops"
            );
            tokio::select! {
                () = ctx.shutdown.cancelled() => return,
                () = tokio::time::sleep(POINTER_GRACE) => {}
            }
            ctx.shutdown.cancel();
            return;
        }
    }
}

/// Default of [`Args::handover_wait_secs`].
pub const DEFAULT_HANDOVER_WAIT_SECS: u64 = 30;
/// Poll interval while waiting for a handover.
const HANDOVER_POLL: std::time::Duration = std::time::Duration::from_millis(250);

/// Retries `attempt` while it reports "in use" (`busy`) until `wait` has
/// passed (setup-to-service handover, design 4.3).
fn retry_while_busy<T, E>(
    wait: std::time::Duration,
    mut attempt: impl FnMut() -> Result<T, E>,
    busy: impl Fn(&E) -> bool,
) -> Result<T, E> {
    let deadline = std::time::Instant::now() + wait;
    let mut logged = false;
    loop {
        match attempt() {
            Err(e) if busy(&e) && std::time::Instant::now() < deadline => {
                if !logged {
                    tracing::info!(
                        wait_secs = wait.as_secs(),
                        "another controller still holds the instance; waiting for its handover"
                    );
                    logged = true;
                }
                std::thread::sleep(HANDOVER_POLL);
            }
            r => return r,
        }
    }
}

impl Args {
    /// The handover wait of this mode (setup mode never waits).
    pub fn handover_wait(&self) -> std::time::Duration {
        if self.setup_mode {
            std::time::Duration::ZERO
        } else {
            std::time::Duration::from_secs(self.handover_wait_secs)
        }
    }
}

/// Startup failure with its exit code.
#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    /// Bad configuration or install pointer (exit 78).
    #[error("configuration: {0}")]
    Config(String),
    /// Another instance is running (exit 75).
    #[error(transparent)]
    Instance(#[from] InstanceError),
    /// A required resource is unavailable (exit 69).
    #[error("unavailable: {0}")]
    Unavailable(String),
    /// Internal failure (exit 70).
    #[error(transparent)]
    App(#[from] AppError),
}

impl DaemonError {
    /// sysexits-style exit code.
    pub fn exit_code(&self) -> i32 {
        match self {
            DaemonError::Config(_) => 78,
            DaemonError::Instance(InstanceError::AlreadyRunning { .. }) => 75,
            DaemonError::Instance(_) | DaemonError::Unavailable(_) => 69,
            DaemonError::App(_) => 70,
        }
    }
}

/// Selected mode with its inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    /// Normal mode from this install pointer.
    Normal(PathBuf),
    /// Setup mode with this state directory.
    Setup(PathBuf),
}

/// Default setup-mode state directory.
pub fn default_setup_dir(xdg_runtime_dir: Option<&str>, uid: u32) -> PathBuf {
    match xdg_runtime_dir.filter(|d| !d.is_empty()) {
        Some(d) => Path::new(d).join("vopnsense-setup"),
        None => std::env::temp_dir().join(format!("vopnsense-setup-{uid}")),
    }
}

/// Makes sure `dir` is a private directory of `uid`: created with mode
/// 0700 when missing; an existing path must be a real directory (not a
/// symlink) owned by `uid` without group or other access. Setup mode keeps
/// its database and audit log there.
pub fn secure_private_dir(dir: &Path, uid: u32) -> Result<(), DaemonError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let refuse = |why: String| {
        DaemonError::Config(format!("setup state directory {}: {why}", dir.display()))
    };
    match std::fs::symlink_metadata(dir) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| refuse(e.to_string()))?;
        }
        Err(e) => return Err(refuse(e.to_string())),
    }
    let meta = std::fs::symlink_metadata(dir).map_err(|e| refuse(e.to_string()))?;
    if !meta.file_type().is_dir() {
        return Err(refuse("not a directory (symlinks are refused)".to_owned()));
    }
    if meta.uid() != uid {
        return Err(refuse(format!("owned by uid {}, not {uid}", meta.uid())));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(refuse(format!(
            "mode {:o} gives other users access; expected 0700",
            meta.mode() & 0o777
        )));
    }
    Ok(())
}

/// Chooses the mode from the arguments.
pub fn plan(args: &Args, xdg_runtime_dir: Option<&str>, uid: u32) -> Result<Plan, DaemonError> {
    if args.setup_mode {
        if args.runtime_root_from.is_some() {
            return Err(DaemonError::Config(
                "--setup-mode and --runtime-root-from are exclusive".to_owned(),
            ));
        }
        let dir = args
            .state_dir
            .clone()
            .unwrap_or_else(|| default_setup_dir(xdg_runtime_dir, uid));
        return Ok(Plan::Setup(dir));
    }
    match &args.runtime_root_from {
        Some(p) => Ok(Plan::Normal(p.clone())),
        None => Err(DaemonError::Config(
            "either --runtime-root-from <install.toml> or --setup-mode is required".to_owned(),
        )),
    }
}

/// Where the approval key comes from.
pub fn approval_key_path(args: &Args, credentials_dir: Option<&str>) -> Option<PathBuf> {
    args.approval_key
        .clone()
        .or_else(|| credentials_dir.map(|d| Path::new(d).join(APPROVAL_CREDENTIAL)))
}

/// Default UI directory next to the running binary.
pub fn default_ui_dir(exe: Option<&Path>) -> Option<PathBuf> {
    let dir = exe?.parent()?.parent()?.join("share/ui/web");
    dir.join("index.html").is_file().then_some(dir)
}

/// Production ports.
pub fn production_ports(args: &Args, accounts: Arc<dyn Accounts>) -> Ports {
    Ports {
        hypervisor: Arc::new(vop_virt::sys::VirshHypervisor::new(Arc::new(
            vop_virt::sys::TokioCommandRunner,
        ))),
        privileged: Arc::new(crate::sys::seqpacket::SeqpacketPrivileged::new(
            args.privileged_socket.clone(),
        )),
        guest: Arc::new(GuestLink::new()),
        opn_api: Arc::new(OpnApiLink::new()),
        host: vop_host::sys::real_deps(),
        accounts,
    }
}

/// A prepared (not yet serving) controller.
#[derive(Debug)]
pub struct Prepared {
    /// The application.
    pub ctx: AppState,
    /// Socket name.
    pub socket: SocketName,
    /// HTTPS addresses.
    pub https: Vec<SocketAddr>,
    /// The abstract instance socket (also serves the API).
    guard: InstanceGuard,
    /// How long binding the HTTPS port may wait for a handover.
    handover_wait: std::time::Duration,
    /// Setup mode: the watched install pointer and its stamp at start.
    install_pointer: Option<(PathBuf, Option<std::time::SystemTime>)>,
    _lock: InstanceLock,
    _run_lock: Option<InstanceLock>,
}

/// Builds the application for `args` (no listener bound yet).
pub fn prepare(args: &Args, accounts: Arc<dyn Accounts>) -> Result<Prepared, DaemonError> {
    let uid = nix::unistd::getuid().as_raw();
    let xdg = std::env::var("XDG_RUNTIME_DIR").ok();
    let creds = std::env::var("CREDENTIALS_DIRECTORY").ok();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let now = time::OffsetDateTime::now_utc();
    let https = if args.no_https {
        Vec::new()
    } else if args.listen.is_empty() {
        crate::server::default_https_addrs(DEFAULT_HTTPS_PORT).to_vec()
    } else {
        args.listen.clone()
    };
    let https_port = https.first().map_or(DEFAULT_HTTPS_PORT, SocketAddr::port);
    let exe = std::env::current_exe().ok();
    let ui_dir = args
        .ui_dir
        .clone()
        .or_else(|| default_ui_dir(exe.as_deref()));
    let key_path = approval_key_path(args, creds.as_deref());
    let mode = plan(args, xdg.as_deref(), uid)?;
    // The instance guard comes before any state is touched (APP-004).
    let SocketName::Abstract(guard_name) = SocketName::parse(&args.instance_socket) else {
        return Err(DaemonError::Config(format!(
            "--instance-socket {} must be an abstract name (@name)",
            args.instance_socket
        )));
    };
    // A setup-mode controller that just installed this service releases the
    // instance socket when the installer returns (design 4.3 handover).
    let guard = retry_while_busy(
        args.handover_wait(),
        || InstanceGuard::acquire(&guard_name),
        |e| matches!(e, InstanceError::AlreadyRunning { .. }),
    )?;
    match mode {
        Plan::Setup(dir) => {
            secure_private_dir(&dir, uid)?;
            let lock = InstanceLock::acquire(&dir)?;
            for f in [
                crate::app::DB_FILE,
                "vopnsense.db-wal",
                "vopnsense.db-shm",
                crate::app::PREFS_FILE,
            ] {
                let _ = std::fs::remove_file(dir.join(f));
            }
            let mut settings = Settings::in_dir(Mode::Setup, &dir);
            settings.ui_dir = ui_dir;
            settings.admin_group = args.admin_group.clone();
            settings.https_port = https_port;
            settings.own_uid = uid;
            let tls = admin_tls::ephemeral(now).map_err(AppError::from)?;
            let key = ephemeral_key().map_err(AppError::from)?;
            let ports = production_ports(args, accounts);
            let ctx = AppContext::build(settings, ports, clock, key, tls, None)?;
            let socket = args.api_socket.as_deref().map_or_else(
                || SocketName::Abstract(guard_name.clone()),
                SocketName::parse,
            );
            Ok(Prepared {
                ctx,
                socket,
                https,
                guard,
                handover_wait: args.handover_wait(),
                install_pointer: Some({
                    let p = args
                        .install_pointer
                        .clone()
                        .unwrap_or_else(|| InstallToml::default_path().to_path_buf());
                    let stamp = pointer_stamp(&p);
                    (p, stamp)
                }),
                _lock: lock,
                _run_lock: None,
            })
        }
        Plan::Normal(install_path) => {
            let run_lock = InstanceLock::acquire(&args.lock_dir)?;
            let install =
                InstallToml::read(&install_path).map_err(|e| DaemonError::Config(e.to_string()))?;
            let root = RuntimeRoot::open(&install.runtime_root, install.runtime_root_uuid)
                .map_err(|e| DaemonError::Unavailable(e.to_string()))?;
            let state_dir = root.dir(Subdir::State);
            let lock = InstanceLock::acquire(&state_dir)?;
            let tls = admin_tls::load_or_create(&root.dir(Subdir::CaAdmin), root.uuid(), now)
                .map_err(AppError::from)?;
            let (key, key_error) = match key_path.as_deref().map(load_key) {
                Some(Ok(k)) => (k, None),
                Some(Err(e)) => (ephemeral_key().map_err(AppError::from)?, Some(e)),
                None => (
                    ephemeral_key().map_err(AppError::from)?,
                    Some("no approval key configured".to_owned()),
                ),
            };
            let settings = Settings {
                mode: Mode::Normal,
                db_path: root.db_path(),
                backup_dir: root.dir(Subdir::Backups).join("db"),
                prefs_path: state_dir.join(crate::app::PREFS_FILE),
                ui_dir: ui_dir.or_else(|| {
                    let d = install.release_path.join("share/ui/web");
                    d.join("index.html").is_file().then_some(d)
                }),
                admin_group: args.admin_group.clone(),
                https_port,
                own_uid: uid,
                install: Some(install),
            };
            let ports = production_ports(args, accounts);
            let ctx = AppContext::build(settings, ports, clock, key, tls, Some(root))?;
            if let Some(e) = key_error {
                tracing::error!(error = %e, "approval key unavailable; privileged operations will be refused");
                ctx.state.raise_alarm(
                    KEY_ALARM,
                    AlarmSeverity::Critical,
                    Component::Controller,
                    "the privileged helper approval key is unavailable; privileged operations will be refused",
                );
            }
            let socket = SocketName::parse(args.api_socket.as_deref().unwrap_or(API_SOCKET));
            Ok(Prepared {
                ctx,
                socket,
                https,
                guard,
                handover_wait: args.handover_wait(),
                install_pointer: None,
                _lock: lock,
                _run_lock: Some(run_lock),
            })
        }
    }
}

/// Check that a local GUI can still reach this controller's listener.
/// The socket path can disappear or be replaced while the listener stays open.
async fn check_api_socket(ctx: &AppState, socket: &SocketName) {
    let probe = crate::server::connect(socket);
    let live = match tokio::time::timeout(std::time::Duration::from_secs(1), probe).await {
        Ok(Ok(stream)) => stream
            .peer_cred()
            .is_ok_and(|peer| peer.pid() == Some(nix::unistd::getpid().as_raw())),
        _ => false,
    };
    ctx.state.update_capability(CapabilityId::Gui, |c| {
        if live {
            c.mark_verified(ctx.clock.now(), format!("API on {socket}"));
        } else {
            c.mark(
                CapStatus::Failed,
                format!("controller API unreachable on {socket}"),
            );
        }
    });
}

async fn monitor_api_socket(ctx: AppState, socket: SocketName) {
    loop {
        tokio::select! {
            () = ctx.shutdown.cancelled() => return,
            () = tokio::time::sleep(crate::ticks::HEALTH_TICK) => check_api_socket(&ctx, &socket).await,
        }
    }
}

/// Serves until `shutdown` is cancelled. `ready` is called once every
/// listener is bound.
pub async fn serve(
    prepared: Prepared,
    shutdown: CancellationToken,
    ready: impl FnOnce(),
) -> Result<(), DaemonError> {
    let ctx = prepared.ctx.clone();
    let router = crate::api::router(ctx.clone());
    // The installed service hands its API socket to the operators' group.
    // Setup mode runs as the operator in their own session and only that
    // user connects, so its socket keeps the operator's own group (the
    // operator need not be in vopnsense-admin yet).
    let gid = if ctx.is_setup() {
        None
    } else {
        ctx.ports.accounts.group_gid(&ctx.settings.admin_group)
    };
    let guard_is_api =
        matches!(&prepared.socket, SocketName::Abstract(n) if n == prepared.guard.name());
    let guard = tokio::net::UnixListener::from_std(prepared.guard.into_listener())
        .map_err(|e| DaemonError::Unavailable(format!("instance socket: {e}")))?;
    // The API socket; the instance socket serves the same API (setup mode:
    // it is the API socket), so clients that find it get answers.
    let (unix, extra) = if guard_is_api {
        (guard, None)
    } else {
        let unix = bind_socket(&prepared.socket, gid).map_err(|e| {
            DaemonError::Unavailable(format!("API socket {}: {e}", prepared.socket))
        })?;
        (unix, Some(guard))
    };
    let mut tcp = Vec::new();
    let bind_deadline = tokio::time::Instant::now() + prepared.handover_wait;
    for addr in &prepared.https {
        let bound = loop {
            match bind_loopback(*addr).await {
                Err(e)
                    if e.kind() == std::io::ErrorKind::AddrInUse
                        && tokio::time::Instant::now() < bind_deadline =>
                {
                    tokio::time::sleep(HANDOVER_POLL).await;
                }
                r => break r,
            }
        };
        match bound {
            Ok(l) => tcp.push(l),
            // `[::1]` is optional: hosts without IPv6 still serve 127.0.0.1.
            Err(e) if addr.is_ipv6() && !tcp.is_empty() => {
                tracing::warn!(error = %e, %addr, "IPv6 loopback listener unavailable");
            }
            Err(e) => return Err(DaemonError::Unavailable(format!("HTTPS {addr}: {e}"))),
        }
    }
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(serve_unix(unix, router.clone(), ctx.shutdown.clone()));
    if let Some(g) = extra {
        tasks.spawn(serve_unix(g, router.clone(), ctx.shutdown.clone()));
    }
    for l in tcp {
        tasks.spawn(serve_https(
            l,
            ctx.clone(),
            router.clone(),
            ctx.shutdown.clone(),
        ));
    }
    tasks.spawn(crate::ticks::run(
        ctx.clone(),
        crate::sys::notify::watchdog_interval(),
    ));
    if let Some((pointer, initial)) = prepared.install_pointer.clone() {
        tasks.spawn(watch_install_pointer(ctx.clone(), pointer, initial));
    }
    check_api_socket(&ctx, &prepared.socket).await;
    tasks.spawn(monitor_api_socket(ctx.clone(), prepared.socket.clone()));
    crate::ticks::check_runtime_root(&ctx);
    if !ctx.is_setup() {
        crate::areas::start_all(ctx.clone()).await;
    }
    tracing::info!(socket = %prepared.socket, https = ?prepared.https, mode = ?ctx.mode, "vopnsensed ready");
    ready();
    // An external signal, or the controller itself (a setup-mode controller
    // stops after handing over to the installed service).
    tokio::select! {
        () = shutdown.cancelled() => {}
        () = ctx.shutdown.cancelled() => {}
    }
    tracing::info!("vopnsensed stopping");
    ctx.shutdown.cancel();
    while tasks.join_next().await.is_some() {}
    if let SocketName::Path(p) = &prepared.socket {
        let _ = std::fs::remove_file(p);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::FakeAccounts;

    fn args(v: &[&str]) -> Args {
        Args::try_parse_from(std::iter::once("vopnsensed").chain(v.iter().copied())).expect("args")
    }

    #[test]
    fn argument_parsing_and_mode_selection() {
        let a = args(&["--setup"]);
        assert!(a.setup_mode);
        assert_eq!(
            plan(&a, Some("/run/user/1000"), 1000).expect("plan"),
            Plan::Setup("/run/user/1000/vopnsense-setup".into())
        );
        assert!(
            matches!(plan(&a, None, 7).expect("plan"), Plan::Setup(p) if p.ends_with("vopnsense-setup-7"))
        );
        let n = args(&[
            "--runtime-root-from",
            "/etc/vopnsense/install.toml",
            "--log-level",
            "debug",
        ]);
        assert_eq!(
            plan(&n, None, 0).expect("plan"),
            Plan::Normal("/etc/vopnsense/install.toml".into())
        );
        assert_eq!(n.log_level, "debug");
        assert_eq!(plan(&args(&[]), None, 0).expect_err("none").exit_code(), 78);
        let both = args(&["--setup-mode", "--runtime-root-from", "/x"]);
        assert!(plan(&both, None, 0).is_err());
        let l = args(&[
            "--listen",
            "127.0.0.1:1",
            "--listen",
            "[::1]:2",
            "--api-socket",
            "@x",
        ]);
        assert_eq!(l.listen.len(), 2);
        assert!(Args::try_parse_from(["vopnsensed", "--listen", "nope"]).is_err());
        assert_eq!(
            approval_key_path(&args(&[]), Some("/run/credentials/vopnsensed.service")),
            Some(PathBuf::from(
                "/run/credentials/vopnsensed.service/vopnsense-approval"
            ))
        );
        assert_eq!(
            approval_key_path(&args(&["--approval-key", "/k"]), Some("/c")),
            Some(PathBuf::from("/k"))
        );
        assert_eq!(approval_key_path(&args(&[]), None), None);
        assert_eq!(default_ui_dir(None), None);
        assert_eq!(
            default_ui_dir(Some(Path::new("/nonexistent/bin/vopnsensed"))),
            None
        );
    }

    #[test]
    fn exit_codes() {
        assert_eq!(DaemonError::Unavailable("x".into()).exit_code(), 69);
        assert_eq!(DaemonError::App(AppError::Core("x".into())).exit_code(), 70);
        let e = DaemonError::Instance(InstanceError::AlreadyRunning {
            pid: None,
            path: "/x".into(),
        });
        assert_eq!(e.exit_code(), 75);
    }

    fn admin_accounts() -> Arc<FakeAccounts> {
        let a = Arc::new(FakeAccounts::new());
        a.add_user(nix::unistd::getuid().as_raw(), "tester", &[ADMIN_GROUP]);
        a
    }

    fn guard_name() -> String {
        format!("@vop-test-{}", uuid::Uuid::new_v4().simple())
    }

    fn refused(r: Result<Prepared, DaemonError>) -> i32 {
        match r {
            Err(e) => e.exit_code(),
            Ok(_) => panic!("second instance accepted"),
        }
    }

    #[test]
    fn setup_state_directories_must_be_private() {
        let dir = tempfile::tempdir().expect("tmp");
        let uid = nix::unistd::getuid().as_raw();
        let fresh = dir.path().join("a/b");
        secure_private_dir(&fresh, uid).expect("created");
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&fresh).expect("meta").permissions(),
        );
        assert_eq!(mode & 0o777, 0o700);
        secure_private_dir(&fresh, uid).expect("existing private dir");
        let code = |r: Result<(), DaemonError>| r.expect_err("refused").exit_code();
        assert_eq!(code(secure_private_dir(&fresh, uid + 1)), 78);
        let open = dir.path().join("open");
        std::fs::create_dir(&open).expect("mkdir");
        std::fs::set_permissions(&open, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("chmod");
        assert_eq!(code(secure_private_dir(&open, uid)), 78);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&fresh, &link).expect("symlink");
        assert_eq!(code(secure_private_dir(&link, uid)), 78);
        let file = dir.path().join("file");
        std::fs::write(&file, b"x").expect("write");
        assert_eq!(code(secure_private_dir(&file, uid)), 78);
        assert_eq!(code(secure_private_dir(&file.join("sub"), uid)), 78);
    }

    #[tokio::test]
    async fn gui_health_checks_the_current_listener_and_expires_without_it() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(&dir.path().join("app")).expect("fake");
        let path = dir.path().join("api.sock");
        let socket = SocketName::Path(path.clone());
        let listener = bind_socket(&socket, None).expect("bind");
        let gui = || app.ctx.state.capability(CapabilityId::Gui).expect("gui");
        check_api_socket(&app.ctx, &socket).await;
        let first = gui().last_verified.expect("verified");
        app.clock.advance_ms(26_000);
        check_api_socket(&app.ctx, &socket).await;
        let refreshed = gui().last_verified.expect("refreshed");
        assert!(refreshed > first);
        std::fs::remove_file(path).expect("unlink");
        check_api_socket(&app.ctx, &socket).await;
        assert_eq!(gui().status, CapStatus::Failed);
        assert_eq!(gui().last_verified, Some(refreshed));
        drop(listener);
    }

    #[tokio::test]
    async fn setup_mode_serves_and_refuses_a_second_instance() {
        let dir = tempfile::tempdir().expect("tmp");
        let sock = dir.path().join("api.sock");
        let guard = guard_name();
        let a = args(&[
            "--setup-mode",
            "--state-dir",
            dir.path().join("setup").to_str().expect("utf8"),
            "--api-socket",
            sock.to_str().expect("utf8"),
            "--listen",
            "127.0.0.1:0",
            "--approval-key",
            "/nonexistent",
            "--instance-socket",
            guard.as_str(),
        ]);
        let prepared = prepare(&a, admin_accounts()).expect("prepare");
        assert!(prepared.ctx.is_setup());
        assert_eq!(refused(prepare(&a, admin_accounts())), 75);
        // Another state directory and API socket: still the same instance
        // socket, still refused, and nothing of the first is touched.
        let other = args(&[
            "--setup-mode",
            "--state-dir",
            dir.path().join("setup2").to_str().expect("utf8"),
            "--api-socket",
            dir.path().join("other.sock").to_str().expect("utf8"),
            "--no-https",
            "--instance-socket",
            guard.as_str(),
        ]);
        assert_eq!(refused(prepare(&other, admin_accounts())), 75);
        assert!(!dir.path().join("setup2").exists());
        assert_eq!(
            refused(prepare(
                &args(&["--setup-mode", "--instance-socket", "/not/abstract"]),
                admin_accounts()
            )),
            78
        );
        let shutdown = CancellationToken::new();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(serve(prepared, shutdown.clone(), move || {
            let _ = tx.send(());
        }));
        rx.await.expect("ready");
        let stream = tokio::net::UnixStream::connect(&sock)
            .await
            .expect("connect");
        let (mut sender, conn) = hyper::client::conn::http1::handshake::<
            _,
            http_body_util::Empty<bytes::Bytes>,
        >(hyper_util::rt::TokioIo::new(stream))
        .await
        .expect("handshake");
        tokio::spawn(conn);
        let resp = sender
            .send_request(
                hyper::Request::get("/api/v1/setup/status")
                    .header("host", "localhost")
                    .body(http_body_util::Empty::new())
                    .expect("req"),
            )
            .await
            .expect("send");
        assert_eq!(resp.status().as_u16(), 200);
        // The instance socket answers with the same API.
        assert_eq!(
            get_status(&SocketName::parse(&guard), "/api/v1/setup/status").await,
            200
        );
        shutdown.cancel();
        task.await.expect("join").expect("serve");
        assert!(!sock.exists(), "socket removed at shutdown");
    }

    async fn get_status(name: &SocketName, path: &str) -> u16 {
        let stream = crate::server::connect(name).await.expect("connect");
        let (mut sender, conn) = hyper::client::conn::http1::handshake::<
            _,
            http_body_util::Empty<bytes::Bytes>,
        >(hyper_util::rt::TokioIo::new(stream))
        .await
        .expect("handshake");
        tokio::spawn(conn);
        sender
            .send_request(
                hyper::Request::get(path)
                    .header("host", "localhost")
                    .body(http_body_util::Empty::new())
                    .expect("req"),
            )
            .await
            .expect("send")
            .status()
            .as_u16()
    }

    #[tokio::test]
    async fn setup_mode_serves_its_api_on_the_instance_socket() {
        let dir = tempfile::tempdir().expect("tmp");
        let guard = guard_name();
        let a = args(&[
            "--setup-mode",
            "--state-dir",
            dir.path().join("setup").to_str().expect("utf8"),
            "--no-https",
            "--instance-socket",
            guard.as_str(),
        ]);
        let prepared = prepare(&a, admin_accounts()).expect("prepare");
        assert_eq!(prepared.socket, SocketName::parse(&guard));
        let shutdown = CancellationToken::new();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(serve(prepared, shutdown.clone(), move || {
            let _ = tx.send(());
        }));
        rx.await.expect("ready");
        assert_eq!(
            get_status(&SocketName::parse(&guard), "/api/v1/setup/status").await,
            200
        );
        shutdown.cancel();
        task.await.expect("join").expect("serve");
        // Released at shutdown: a new controller may start.
        let again = prepare(&a, admin_accounts()).expect("restart");
        drop(again);
    }

    #[tokio::test]
    async fn normal_mode_from_install_toml() {
        let dir = tempfile::tempdir().expect("tmp");
        let root_path = dir.path().join("root");
        let root = RuntimeRoot::initialize_new(&root_path);
        let Ok(root) = root.inspect_err(|e| eprintln!("SKIP normal mode: {e}")) else {
            // The real filesystem probe refuses this temp filesystem
            // (e.g. tmpfs); nothing more to test here.
            return;
        };
        let install = InstallToml::new(
            root_path.clone(),
            root.uuid(),
            dir.path().join("release"),
            time::OffsetDateTime::now_utc(),
        );
        let install_path = dir.path().join("install.toml");
        install.write(&install_path).expect("write");
        let key_path = dir.path().join("approval.key");
        std::fs::write(&key_path, "ab".repeat(32)).expect("key");
        std::fs::set_permissions(
            &key_path,
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )
        .expect("chmod");
        let sock = dir.path().join("api.sock");
        let guard = guard_name();
        let lock_dir = dir.path().join("run");
        let base = [
            "--runtime-root-from",
            install_path.to_str().expect("utf8"),
            "--api-socket",
            sock.to_str().expect("utf8"),
            "--no-https",
            "--instance-socket",
            guard.as_str(),
            "--lock-dir",
            lock_dir.to_str().expect("utf8"),
        ];
        let mut with_key = base.to_vec();
        with_key.extend(["--approval-key", key_path.to_str().expect("utf8")]);
        let prepared = prepare(&args(&with_key), admin_accounts()).expect("prepare");
        assert!(!prepared.ctx.is_setup());
        assert!(prepared.https.is_empty());
        assert!(lock_dir.join(crate::instance::LOCK_FILE).is_file());
        // A setup-mode controller is refused while the service runs.
        let setup = args(&[
            "--setup-mode",
            "--state-dir",
            dir.path().join("setup").to_str().expect("utf8"),
            "--no-https",
            "--instance-socket",
            guard.as_str(),
        ]);
        assert_eq!(refused(prepare(&setup, admin_accounts())), 75);
        // So is a second service with another instance socket (system lock).
        let mut second = base.to_vec();
        let other_guard = guard_name();
        second[6] = other_guard.as_str();
        assert_eq!(refused(prepare(&args(&second), admin_accounts())), 75);
        assert!(
            !prepared
                .ctx
                .state
                .alarms()
                .iter()
                .any(|a| a.code == KEY_ALARM)
        );
        let shutdown = CancellationToken::new();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let ctx = prepared.ctx.clone();
        let task = tokio::spawn(serve(prepared, shutdown.clone(), move || {
            let _ = tx.send(());
        }));
        rx.await.expect("ready");
        assert_eq!(
            ctx.state
                .capability(CapabilityId::RuntimeStorage)
                .expect("cap")
                .status,
            CapStatus::Verified
        );
        shutdown.cancel();
        task.await.expect("join").expect("serve");
        drop(ctx);
        // Missing key: starts with a critical alarm.
        let prepared = prepare(&args(&base), admin_accounts()).expect("prepare");
        assert!(
            prepared
                .ctx
                .state
                .alarms()
                .iter()
                .any(|a| a.code == KEY_ALARM)
        );
        drop(prepared);
        // Broken install pointer.
        let bad = args(&[
            "--runtime-root-from",
            dir.path().join("missing.toml").to_str().expect("utf8"),
            "--instance-socket",
            guard.as_str(),
            "--lock-dir",
            lock_dir.to_str().expect("utf8"),
        ]);
        assert_eq!(
            prepare(&bad, admin_accounts())
                .expect_err("missing")
                .exit_code(),
            78
        );
    }

    #[test]
    fn busy_attempts_are_retried_until_the_deadline() {
        let mut n = 0;
        let r: Result<u32, &str> = retry_while_busy(
            std::time::Duration::from_secs(5),
            || {
                n += 1;
                if n < 3 { Err("busy") } else { Ok(n) }
            },
            |e| *e == "busy",
        );
        assert_eq!(r, Ok(3));
        let r: Result<u32, &str> = retry_while_busy(
            std::time::Duration::from_secs(5),
            || Err("fatal"),
            |e| *e == "busy",
        );
        assert_eq!(r, Err("fatal"), "other errors are not retried");
        let r: Result<u32, &str> =
            retry_while_busy(std::time::Duration::ZERO, || Err("busy"), |e| *e == "busy");
        assert_eq!(r, Err("busy"), "no wait: the first answer");
        assert_eq!(
            args(&["--setup-mode"]).handover_wait(),
            std::time::Duration::ZERO
        );
        assert_eq!(
            args(&["--runtime-root-from", "/x"]).handover_wait(),
            std::time::Duration::from_secs(DEFAULT_HANDOVER_WAIT_SECS)
        );
    }

    /// Design 4.3 handover: the setup-mode controller still holds the
    /// instance socket and the HTTPS port while the installer it ran
    /// starts the service; the service waits for both instead of failing,
    /// and the setup controller stops serving by itself once it cancels
    /// its own shutdown token.
    #[tokio::test]
    async fn the_installed_service_waits_for_the_setup_controller_handover() {
        // /var/tmp is disk-backed on Ubuntu (the runtime root refuses tmpfs).
        let dir = tempfile::tempdir_in("/var/tmp")
            .or_else(|_| tempfile::tempdir())
            .expect("tmp");
        let root_path = dir.path().join("root");
        let Ok(root) = RuntimeRoot::initialize_new(&root_path)
            .inspect_err(|e| eprintln!("SKIP handover: {e}"))
        else {
            return;
        };
        let install = InstallToml::new(
            root_path.clone(),
            root.uuid(),
            dir.path().join("release"),
            time::OffsetDateTime::now_utc(),
        );
        let install_path = dir.path().join("install.toml");
        install.write(&install_path).expect("write");
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("free port")
            .port();
        let listen = format!("127.0.0.1:{port}");
        let guard = guard_name();
        let pointer = dir.path().join("pointer.toml");
        let setup = args(&[
            "--setup-mode",
            "--state-dir",
            dir.path().join("setup").to_str().expect("utf8"),
            "--listen",
            listen.as_str(),
            "--instance-socket",
            guard.as_str(),
            "--install-pointer",
            pointer.to_str().expect("utf8"),
        ]);
        let prepared = prepare(&setup, admin_accounts()).expect("setup");
        let setup_ctx = prepared.ctx.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let setup_task = tokio::spawn(serve(prepared, CancellationToken::new(), move || {
            let _ = tx.send(());
        }));
        rx.await.expect("setup ready");
        let normal = args(&[
            "--runtime-root-from",
            install_path.to_str().expect("utf8"),
            "--api-socket",
            dir.path().join("api.sock").to_str().expect("utf8"),
            "--listen",
            listen.as_str(),
            "--instance-socket",
            guard.as_str(),
            "--lock-dir",
            dir.path().join("run").to_str().expect("utf8"),
            "--approval-key",
            "/nonexistent",
            "--handover-wait-secs",
            "20",
        ]);
        let waiting = std::thread::spawn(move || prepare(&normal, admin_accounts()));
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        assert!(!waiting.is_finished(), "the service waits for the handover");
        // The installer wrote the install pointer: the setup controller
        // hands over and stops serving on its own.
        std::fs::write(&pointer, b"x").expect("pointer");
        tokio::time::timeout(std::time::Duration::from_secs(15), setup_task)
            .await
            .expect("setup controller stopped by itself")
            .expect("join")
            .expect("setup stopped");
        assert!(setup_ctx.shutdown.is_cancelled());
        drop(setup_ctx);
        let prepared = tokio::task::spawn_blocking(move || waiting.join())
            .await
            .expect("join")
            .expect("thread")
            .expect("service prepared after the handover");
        assert!(!prepared.ctx.is_setup());
        let shutdown = CancellationToken::new();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(serve(prepared, shutdown.clone(), move || {
            let _ = tx.send(());
        }));
        tokio::time::timeout(std::time::Duration::from_secs(20), rx)
            .await
            .expect("service bound the released HTTPS port")
            .expect("ready");
        shutdown.cancel();
        task.await.expect("join").expect("serve");
    }
}
