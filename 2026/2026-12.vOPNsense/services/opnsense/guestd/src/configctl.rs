//! Requirements: PRE-003, REQ-005, UPD-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4210c0e0-5362-40ec-8e34-0947f2f9d930
//!
//! `configctl` allowlist and execution (design 11.4, FG-08). The allowed
//! actions are read at runtime from configd's
//! `/usr/local/opnsense/service/conf/actions.d/actions_<service>.conf`
//! files: each `[section]` is an action whose dots separate command words
//! (`[list.states]` = `configctl filter list states`), and `parameters`
//! gives how many `%s` arguments it takes. Any action absent from that list
//! is refused before anything runs and reported as a compatibility conflict
//! (REQ-005). Commands run with a fixed argv; every token is validated by
//! the contract ([`ConfigctlAction::validate`]).

use crate::error::GuestdError;
use crate::sys::{Cmd, CmdOutput, CommandRunner};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use vop_contracts::guest::{ConfigctlAction, ReloadResult};

/// Timeout of a single `configctl` call (reconfigure actions can be slow).
pub const CONFIGCTL_TIMEOUT: Duration = Duration::from_secs(300);

/// ClamAV signature directory of the os-clamav plugin.
pub const CLAMAV_DB_DIR: &str = "/var/db/clamav";

/// Signature databases without which the stock `clamav_clamd` rc script
/// refuses to start clamd ("You must run freshclam first").
const CLAMAV_MAIN_DBS: [&str; 2] = ["main.cvd", "main.cld"];
/// rc service of clamd (FreeBSD `security/clamav`).
pub const CLAMD_RC_SERVICE: &str = "clamav_clamd";
/// The refusal of the `clamav_clamd` rc precheck without a signature
/// database ("Missing /var/db/clamav/*.cvd or *.cld files.  You must run
/// freshclam first"), matched case-insensitively.
const CLAMD_RC_REFUSAL: &str = "must run freshclam";
/// Timeout of the rc refusal probe.
const CLAMD_RC_TIMEOUT: Duration = Duration::from_secs(60);
/// Delay after the first guestd-initiated clamd start
/// ([`Configctl::reconcile_clamd_limits`]) before the next one; doubles
/// after every further start up to [`CLAMD_START_BACKOFF_MAX`].
pub const CLAMD_START_BACKOFF_BASE: Duration = Duration::from_secs(120);
/// Longest delay between guestd-initiated clamd starts.
pub const CLAMD_START_BACKOFF_MAX: Duration = Duration::from_secs(30 * 60);
/// A clamd seen running with the overlay this long after guestd's last
/// start counts as stable: the start backoff is reset.
pub const CLAMD_START_STABLE: Duration = Duration::from_secs(10 * 60);

/// Delay before the next guestd-initiated clamd start after `starts`
/// (>= 1) ones since clamd last ran stably.
pub fn clamd_start_backoff_delay(starts: u32) -> Duration {
    let factor = 1u32 << starts.saturating_sub(1).min(16);
    CLAMD_START_BACKOFF_BASE
        .saturating_mul(factor)
        .min(CLAMD_START_BACKOFF_MAX)
}

/// guestd-initiated clamd starts since clamd last ran stably (every
/// start counts, also one that passed verification: a clamd that dies
/// after its check, e.g. OOM-killed once the database loaded, backs off
/// too).
#[derive(Debug, Default)]
struct StartBackoff {
    starts: u32,
    /// No start before this instant.
    next: Option<Instant>,
    /// When guestd last started clamd.
    last_start: Option<Instant>,
}

/// One action defined in `actions.d`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionDef {
    /// Service (from the file name).
    pub service: String,
    /// Command words (section name split at dots).
    pub words: Vec<String>,
    /// Number of `%s` parameters.
    pub params: usize,
    /// `type:` (script, script_output, inline, ...).
    pub kind: String,
}

/// The set of actions available on this OPNsense release.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Allowlist {
    actions: BTreeMap<(String, Vec<String>), ActionDef>,
}

impl Allowlist {
    /// Parses one `actions_<service>.conf` file.
    pub fn parse_file(&mut self, service: &str, text: &str) {
        let mut current: Option<ActionDef> = None;
        let flush = |cur: Option<ActionDef>,
                     map: &mut BTreeMap<(String, Vec<String>), ActionDef>| {
            if let Some(d) = cur {
                map.insert((d.service.clone(), d.words.clone()), d);
            }
        };
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
                flush(current.take(), &mut self.actions);
                let words: Vec<String> = name.split('.').map(|w| w.trim().to_owned()).collect();
                if words.iter().all(|w| !w.is_empty()) {
                    current = Some(ActionDef {
                        service: service.to_owned(),
                        words,
                        params: 0,
                        kind: String::new(),
                    });
                }
                continue;
            }
            let Some(def) = current.as_mut() else {
                continue;
            };
            let Some(idx) = line.find([':', '=']) else {
                continue;
            };
            let (k, v) = (line[..idx].trim(), line[idx + 1..].trim());
            match k {
                "parameters" => def.params = v.matches("%s").count(),
                "type" => def.kind = v.to_owned(),
                _ => {}
            }
        }
        flush(current, &mut self.actions);
    }

    /// Loads every `actions_*.conf` in `dir`.
    pub fn load_dir(dir: &Path) -> Result<Allowlist, GuestdError> {
        let mut a = Allowlist::default();
        let rd = std::fs::read_dir(dir).map_err(|e| GuestdError::io(dir, e))?;
        let mut files: Vec<PathBuf> = rd.filter_map(Result::ok).map(|e| e.path()).collect();
        files.sort();
        for p in files {
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(service) = name
                .strip_prefix("actions_")
                .and_then(|n| n.strip_suffix(".conf"))
            else {
                continue;
            };
            let text = std::fs::read_to_string(&p).map_err(|e| GuestdError::io(&p, e))?;
            a.parse_file(service, &text);
        }
        Ok(a)
    }

    /// Number of actions.
    pub fn len(&self) -> usize {
        self.actions.len()
    }

    /// No actions known.
    pub fn is_empty(&self) -> bool {
        self.actions.is_empty()
    }

    /// True if `service words...` exists.
    pub fn has(&self, service: &str, words: &[&str]) -> bool {
        self.actions.contains_key(&(
            service.to_owned(),
            words.iter().map(|w| (*w).to_owned()).collect(),
        ))
    }

    /// Resolves an action: the longest defined command whose words prefix
    /// `[action, args...]`; the remaining arguments must not exceed the
    /// declared parameters.
    pub fn resolve(&self, a: &ConfigctlAction) -> Result<&ActionDef, GuestdError> {
        a.validate()?;
        let tokens: Vec<String> = std::iter::once(a.action.clone())
            .chain(a.args.iter().cloned())
            .collect();
        let found = (1..=tokens.len()).rev().find_map(|n| {
            self.actions
                .get(&(a.service.clone(), tokens[..n].to_vec()))
                .filter(|d| tokens.len() - n <= d.params)
        });
        found.ok_or_else(|| GuestdError::ActionRefused(a.command_line()))
    }
}

/// How long a service may take to report running after its action.
pub const STATUS_GRACE: Duration = Duration::from_secs(15);
/// Interval of the status re-checks within [`STATUS_GRACE`].
const STATUS_RETRY: Duration = Duration::from_secs(1);

/// Timeout of `squid -z -N` (creates the missing `cache_dir` subdirectories).
pub const SQUID_SWAP_INIT_TIMEOUT: Duration = Duration::from_secs(600);

/// A `status` answer that reports the service down.
fn status_down(stdout: &str) -> bool {
    let text = stdout.to_ascii_lowercase();
    text.contains("not running") || text.contains("is stopped") || text.contains("stopped")
}

/// Markers of a failed configd action in `configctl` output.
const FAILURE_MARKERS: [&str; 4] = [
    "Action not found",
    "Execute error",
    "Action not allowed",
    "error in configd",
];

/// Squid binary and the include that names the vOPNsense `cache_dir`s.
#[derive(Debug, Clone)]
struct SquidSwapInit {
    squid: String,
    cache_include: PathBuf,
}

/// `cache_dir` directories named by a Squid include that do not exist.
fn missing_cache_dirs(include: &Path) -> Vec<PathBuf> {
    let Ok(text) = std::fs::read_to_string(include) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            (w.next() == Some("cache_dir"))
                .then(|| w.nth(1))
                .flatten()
                .map(PathBuf::from)
        })
        .filter(|d| !d.is_dir())
        .collect()
}

/// Executes allowlisted `configctl` actions.
pub struct Configctl {
    runner: Arc<dyn CommandRunner>,
    bin: String,
    dir: PathBuf,
    clamav_db: PathBuf,
    /// `service(8)`, used to confirm the clamd rc refusal.
    service_bin: Option<String>,
    /// A ClamAV start was deferred until freshclam delivers the database.
    clamav_pending: std::sync::Mutex<Option<ConfigctlAction>>,
    /// The last clamav action requested through guestd was a `stop`: the
    /// reconcile task does not start clamd again.
    clamav_stopped: AtomicBool,
    /// Backoff of the reconcile task's clamd starts.
    clamd_start: std::sync::Mutex<StartBackoff>,
    /// Serializes clamav actions: held by [`Configctl::run_and_verify`]
    /// for every `clamav` action (guest-files apply, controller requests,
    /// reconcile tasks); the reconcile task's start of a stopped clamd
    /// only tries it and skips its tick while another action runs.
    clamav_action: tokio::sync::Mutex<()>,
    squid: Option<SquidSwapInit>,
    squid_check: Option<Arc<crate::squid_check::SquidEffectiveCheck>>,
    clamd_limits: Option<Arc<crate::clamd_limits::ClamdLimitOverlay>>,
    cicap_overlay: Option<Arc<crate::cicap_overlay::CicapOverlay>>,
    ids_rules: Option<Arc<crate::ids_rules::IdsRules>>,
    status_grace: Duration,
    allowlist: RwLock<Allowlist>,
}

impl std::fmt::Debug for Configctl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Configctl")
            .field("bin", &self.bin)
            .field("dir", &self.dir)
            .finish()
    }
}

impl Configctl {
    /// Creates the executor with an already loaded allowlist.
    pub fn new(
        runner: Arc<dyn CommandRunner>,
        bin: &str,
        dir: &Path,
        allowlist: Allowlist,
    ) -> Configctl {
        Configctl {
            runner,
            bin: bin.to_owned(),
            dir: dir.to_path_buf(),
            clamav_db: PathBuf::from(CLAMAV_DB_DIR),
            service_bin: None,
            clamav_pending: std::sync::Mutex::new(None),
            clamav_stopped: AtomicBool::new(false),
            clamd_start: std::sync::Mutex::new(StartBackoff::default()),
            clamav_action: tokio::sync::Mutex::new(()),
            squid: None,
            squid_check: None,
            clamd_limits: None,
            cicap_overlay: None,
            ids_rules: None,
            // Unit tests check down statuses without waiting.
            status_grace: if cfg!(test) {
                Duration::ZERO
            } else {
                STATUS_GRACE
            },
            allowlist: RwLock::new(allowlist),
        }
    }

    /// A `restart` of a service that is not running becomes its `start`:
    /// Squid 7's rc script stops through `squid -k shutdown`, which fails
    /// without a running Squid ("failed to open /var/run/squid/squid.pid"),
    /// and then never starts it (live OPNsense 26.7, first activation).
    async fn start_instead_of_restart(&self, a: &ConfigctlAction) -> Option<ConfigctlAction> {
        if a.action != "restart"
            || !a.args.is_empty()
            || !self.has(&a.service, &["status"])
            || !self.has(&a.service, &["start"])
        {
            return None;
        }
        let status = ConfigctlAction::new(&a.service, "status", &[]);
        match self.run(&status).await {
            Ok(out) if status_down(&out.stdout) => {
                tracing::info!(service = %a.service, "not running: starting instead of restarting");
                Some(ConfigctlAction::new(&a.service, "start", &[]))
            }
            _ => None,
        }
    }

    /// Initializes missing Squid swap directories with `<squid> -z -N`
    /// after a `proxy start` and starts Squid once more (see
    /// [`Configctl::init_squid_swap_dirs`]). `cache_include` is the
    /// include naming the vOPNsense `cache_dir`s.
    pub fn with_squid_swap_init(mut self, squid: &str, cache_include: &Path) -> Configctl {
        self.squid = Some(SquidSwapInit {
            squid: squid.to_owned(),
            cache_include: cache_include.to_path_buf(),
        });
        self
    }

    /// After a `proxy start`, creates the `cache_dir`s of the vOPNsense
    /// cache include that do not exist yet; true if `squid -z` ran and
    /// succeeded (the start is then repeated once). The os-squid rc setup
    /// (`squid_setup`, run before every start) calls `squid -z` *before*
    /// it generates the bump CA `/var/squid/ssl/ca.pem`, so on the very
    /// first start `squid -z` dies ("No valid signing certificate") and
    /// Squid then dies on the missing generation directory
    /// (`/var/squid/cache/g0`: "Failed to verify one of the swap
    /// directories"), while its master process still answers the status
    /// check for a moment (live OPNsense 26.7). After that start the CA
    /// exists and `squid -z` works; it only creates what is missing.
    /// While that master is still exiting `squid -z` refuses ("Squid is
    /// already running"), so it is retried within the status grace period.
    async fn init_squid_swap_dirs(&self, a: &ConfigctlAction) -> bool {
        let Some(init) = self.squid.as_ref() else {
            return false;
        };
        if a.service != "proxy" || a.action != "start" {
            return false;
        }
        let missing = missing_cache_dirs(&init.cache_include);
        if missing.is_empty() {
            return false;
        }
        tracing::info!(dirs = ?missing, "squid cache_dir missing: running squid -z");
        let cmd = match Cmd::new(&init.squid, &["-z", "-N"]) {
            Ok(c) => c.with_timeout(SQUID_SWAP_INIT_TIMEOUT),
            Err(e) => {
                tracing::warn!(error = %e, "squid -z not run");
                return false;
            }
        };
        let mut waited = Duration::ZERO;
        loop {
            match self.runner.run(&cmd).await {
                Ok(o) if o.success() => return true,
                Ok(o) => {
                    let fatal = o
                        .stderr
                        .lines()
                        .chain(o.stdout.lines())
                        .rfind(|l| l.contains("FATAL"))
                        .unwrap_or("")
                        .to_owned();
                    if fatal.contains("already running") && waited < self.status_grace {
                        tokio::time::sleep(STATUS_RETRY).await;
                        waited += STATUS_RETRY;
                        continue;
                    }
                    tracing::warn!(detail = %fatal, status = ?o.status, "squid -z failed");
                    return false;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "squid -z failed");
                    return false;
                }
            }
        }
    }

    /// Uses another status grace period (tests).
    pub fn with_status_grace(mut self, grace: Duration) -> Configctl {
        self.status_grace = grace;
        self
    }

    /// Uses another ClamAV signature directory (tests).
    pub fn with_clamav_db(mut self, dir: &Path) -> Configctl {
        self.clamav_db = dir.to_path_buf();
        self
    }

    /// Confirms the clamd rc refusal with `service(8)` (see
    /// [`Configctl::with_clamd_rc_probe`]).
    pub fn with_clamd_rc_probe(mut self, service_bin: &str) -> Configctl {
        self.service_bin = Some(service_bin.to_owned());
        self
    }

    /// Verifies the effective Squid configuration after every successful
    /// proxy start, restart or reload ([`crate::squid_check`]).
    pub fn with_squid_check(
        mut self,
        check: Arc<crate::squid_check::SquidEffectiveCheck>,
    ) -> Configctl {
        self.squid_check = Some(check);
        self
    }

    /// Enforces the approved clamd limits ([`crate::clamd_limits`]): the
    /// overlay is composed and verified before every `clamav start|restart`
    /// (a failure fails the action, so clamd is never started on the
    /// stock limits by guestd), and the started clamd must run with it.
    pub fn with_clamd_limits(
        mut self,
        overlay: Arc<crate::clamd_limits::ClamdLimitOverlay>,
    ) -> Configctl {
        self.clamd_limits = Some(overlay);
        self
    }

    /// Installs the offline network IDS rules ([`crate::ids_rules`]) after
    /// every successful `ids start|restart|reload|update`.
    pub fn with_ids_rules(mut self, rules: Arc<crate::ids_rules::IdsRules>) -> Configctl {
        self.ids_rules = Some(rules);
        self
    }

    /// Installs the offline network IDS rules, or downloads the enabled
    /// ones into an empty set, when needed, and updates the set daily
    /// (guestd background task, with a retry delay after failures); `None`
    /// without rule handling or while the retry delay runs.
    pub async fn reconcile_ids_rules(
        &self,
    ) -> Option<Result<crate::ids_rules::SeedReport, String>> {
        let rules = self.ids_rules.clone()?;
        let r = rules
            .reconcile(
                self,
                std::time::Instant::now(),
                std::time::SystemTime::now(),
            )
            .await?;
        if let Err(e) = &r {
            tracing::warn!(error = %e, "offline IDS rules not installed");
        }
        Some(r)
    }

    /// Delivers the vOPNsense c-icap configuration
    /// ([`crate::cicap_overlay`]): the overlay is composed before every
    /// `cicap start|restart` (a failure fails the action), and the started
    /// c-icap must run with it and pass the AV self-check.
    pub fn with_cicap_overlay(
        mut self,
        overlay: Arc<crate::cicap_overlay::CicapOverlay>,
    ) -> Configctl {
        self.cicap_overlay = Some(overlay);
        self
    }

    fn starts_cicap(a: &ConfigctlAction) -> bool {
        a.service == "cicap"
            && a.args.is_empty()
            && matches!(a.action.as_str(), "start" | "restart")
    }

    /// After a successful c-icap (re)start with an installed overlay: a
    /// c-icap without it, or one failing the self-check, fails the action.
    ///
    /// A failed self-check is usually a c-icap that started while clamd
    /// was still loading its databases (no Unix socket yet), which leaves
    /// c-icap without an AV engine for its lifetime (live 26.7 with the
    /// real CVDs). guestd then waits for clamd (at most
    /// [`crate::cicap_overlay::CLAMD_READY_WAIT`]), restarts c-icap once and
    /// checks it again. When clamd does not come up in that time the action
    /// itself succeeded: the fault stays recorded, health reports c-icap
    /// down (fail closed), and the reconcile task restarts c-icap once clamd
    /// runs.
    async fn check_cicap_overlay(&self, a: &ConfigctlAction, r: ReloadResult) -> ReloadResult {
        use crate::cicap_overlay::StartFault;
        let Some(overlay) = self.cicap_overlay.as_ref() else {
            return r;
        };
        if !r.ok || !Self::starts_cicap(a) || !overlay.installed() {
            return r;
        }
        let fail = |detail: String, r: ReloadResult| ReloadResult {
            ok: false,
            detail,
            ..r
        };
        let detail = match overlay.check_started().await {
            Ok(note) => {
                return ReloadResult {
                    detail: format!("{}; {note}", r.detail),
                    ..r
                };
            }
            Err(StartFault::Overlay(detail)) => return fail(detail, r),
            Err(StartFault::SelfCheck(detail)) => detail,
        };
        let Some(clamd) = overlay.wait_clamd_ready().await else {
            tracing::warn!(%detail, "c-icap AV self-check deferred until clamd runs");
            return ReloadResult {
                detail: format!(
                    "{}; c-icap AV self-check deferred: clamd is not running with its socket yet ({detail}); \
                     c-icap is reported down until it passes",
                    r.detail
                ),
                ..r
            };
        };
        tracing::info!(%clamd, "clamd is ready: restarting c-icap for its AV engine");
        let restart = ConfigctlAction::new("cicap", "restart", &[]);
        let again = self.run_and_check(restart.command_line(), &restart).await;
        if !again.ok {
            return fail(
                format!(
                    "{detail}; restart after clamd became ready: {}",
                    again.detail
                ),
                r,
            );
        }
        match overlay.check_started().await {
            Ok(note) => ReloadResult {
                detail: format!(
                    "{}; restarted once clamd ({clamd}) was ready; {note}",
                    r.detail
                ),
                ..r
            },
            Err(f) => fail(f.detail().to_owned(), r),
        }
    }

    /// Re-applies the c-icap overlay (guestd background task): recomposes
    /// after template reloads, restarts a c-icap that runs without the
    /// current overlay through `configctl cicap restart`, and repeats a
    /// failed self-check. `None` when nothing had to be done.
    pub async fn reconcile_cicap_overlay(&self) -> Option<ReloadResult> {
        use crate::cicap_overlay::ReconcileStep;
        let overlay = self.cicap_overlay.as_ref()?;
        match overlay.reconcile_step().await {
            ReconcileStep::Done => None,
            ReconcileStep::Failed(detail) => Some(ReloadResult {
                action: "c-icap configuration overlay".into(),
                ok: false,
                detail,
            }),
            ReconcileStep::Restart => {
                let restart = ConfigctlAction::new("cicap", "restart", &[]);
                if !self.has("cicap", &["restart"]) {
                    let detail = "c-icap configuration not in effect: configd has no `cicap restart` to apply it".to_owned();
                    overlay.set_runtime_fault(Some(detail.clone()));
                    return Some(ReloadResult {
                        action: restart.command_line(),
                        ok: false,
                        detail,
                    });
                }
                let r = self.run_and_verify(&restart).await;
                if r.ok {
                    tracing::info!("c-icap restarted with the vOPNsense configuration");
                } else {
                    tracing::warn!(detail = %r.detail, "restarting c-icap with the vOPNsense configuration failed");
                }
                Some(r)
            }
        }
    }

    fn starts_clamd(a: &ConfigctlAction) -> bool {
        a.service == "clamav"
            && a.args.is_empty()
            && matches!(a.action.as_str(), "start" | "restart")
    }

    /// After a successful clamd (re)start: a clamd that runs without the
    /// composed configuration fails the action (and is a health fault). A
    /// clamd whose arguments stay unreadable keeps the runtime fault
    /// (health reports clamd down) until the reconcile task verifies it; a
    /// failed start leaves the runtime fault as it was.
    async fn check_clamd_limits(&self, a: &ConfigctlAction, r: ReloadResult) -> ReloadResult {
        use crate::clamd_limits::RunningClamd;
        let Some(overlay) = self.clamd_limits.as_ref() else {
            return r;
        };
        if !r.ok || !Self::starts_clamd(a) || !overlay.installed() {
            return r;
        }
        let running = overlay.running_clamd_settled().await;
        overlay.observe(&running);
        match running {
            RunningClamd::WithoutOverlay(_) => ReloadResult {
                ok: false,
                detail: overlay.fault().unwrap_or_default(),
                ..r
            },
            RunningClamd::WithOverlay(line) => ReloadResult {
                detail: format!("{}; approved clamd limits in force ({line})", r.detail),
                ..r
            },
            RunningClamd::Unverified => ReloadResult {
                detail: format!(
                    "{}; clamd limits not yet verified (no pid file): clamd is reported down until they are",
                    r.detail
                ),
                ..r
            },
            RunningClamd::NotRunning => r,
        }
    }

    /// Re-applies the clamd limit overlay (guestd background task): after
    /// a configd template reload (GUI save, firmware or plugin update) the
    /// composed file is rebuilt from the new `clamd.conf`, and a running
    /// clamd that does not use the current overlay is restarted through
    /// `configctl clamav restart`. The runtime fault is set before that
    /// restart and cleared only once the restarted clamd is seen with the
    /// overlay. A stopped clamd is started again through `configctl clamav
    /// start` while the operator keeps ClamAV enabled (`service
    /// clamav_clamd enabled`), with a backoff between guestd's starts
    /// ([`CLAMD_START_BACKOFF_BASE`] doubling up to
    /// [`CLAMD_START_BACKOFF_MAX`], reset once clamd ran with the overlay
    /// for [`CLAMD_START_STABLE`]). `None` when nothing had to be done.
    pub async fn reconcile_clamd_limits(&self) -> Option<ReloadResult> {
        self.reconcile_clamd_limits_at(Instant::now()).await
    }

    /// [`Configctl::reconcile_clamd_limits`] at `now` (start backoff).
    pub async fn reconcile_clamd_limits_at(&self, now: Instant) -> Option<ReloadResult> {
        use crate::clamd_limits::{OverlayState, RunningClamd};
        let overlay = self.clamd_limits.as_ref()?;
        let state = match overlay.ensure().await {
            Ok(s) => s,
            Err(detail) => {
                return Some(ReloadResult {
                    action: "clamd limit overlay".into(),
                    ok: false,
                    detail,
                });
            }
        };
        if matches!(state, OverlayState::NotConfigured | OverlayState::NoBase) {
            overlay.set_runtime_fault(None);
            return None;
        }
        let running = overlay.running_clamd().await;
        overlay.observe(&running);
        if matches!(running, RunningClamd::WithOverlay(_)) {
            self.note_clamd_running(now);
        }
        match &running {
            RunningClamd::NotRunning => return self.start_stopped_clamd(now).await,
            RunningClamd::WithOverlay(_) if state == OverlayState::Current => return None,
            RunningClamd::Unverified => {
                return Some(ReloadResult {
                    action: "clamd limit check".into(),
                    ok: false,
                    detail: overlay.fault().unwrap_or_default(),
                });
            }
            RunningClamd::WithOverlay(_) => overlay.set_runtime_fault(Some(format!(
                "clamd limits not enforced: clamd runs with an outdated {}",
                overlay.paths().overlay_conf().display()
            ))),
            RunningClamd::WithoutOverlay(_) => {}
        }
        let restart = ConfigctlAction::new("clamav", "restart", &[]);
        if !self.has("clamav", &["restart"]) {
            let detail = "clamd limits not enforced: configd has no `clamav restart` to apply them"
                .to_owned();
            overlay.set_runtime_fault(Some(detail.clone()));
            return Some(ReloadResult {
                action: restart.command_line(),
                ok: false,
                detail,
            });
        }
        let r = self.run_and_verify(&restart).await;
        if r.ok {
            tracing::info!("clamd restarted with the approved limits");
        } else {
            tracing::warn!(detail = %r.detail, "restarting clamd with the approved limits failed");
        }
        Some(r)
    }

    fn clamd_start_state(&self) -> std::sync::MutexGuard<'_, StartBackoff> {
        self.clamd_start
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn reset_clamd_start_backoff(&self) {
        *self.clamd_start_state() = StartBackoff::default();
    }

    /// clamd was seen running with the overlay at `now`: the start backoff
    /// is reset once [`CLAMD_START_STABLE`] passed since guestd's last
    /// start (a clamd that dies soon after a verified start keeps backing
    /// off).
    fn note_clamd_running(&self, now: Instant) {
        let mut b = self.clamd_start_state();
        let stable = b.last_start.is_none_or(|t| {
            now.checked_duration_since(t)
                .is_some_and(|d| d >= CLAMD_START_STABLE)
        });
        if stable {
            *b = StartBackoff::default();
        }
    }

    /// True if the operator keeps clamd enabled: `service clamav_clamd
    /// enabled` (rc.subr reads os-clamav's `/etc/rc.conf.d/clamav_clamd`
    /// enable switch) exits 0. Without the rc probe, or when it cannot run,
    /// clamd counts as disabled (guestd then never starts it).
    async fn clamd_enabled(&self) -> bool {
        let Some(bin) = self.service_bin.as_ref() else {
            return false;
        };
        let Ok(cmd) = Cmd::new(bin, &[CLAMD_RC_SERVICE, "enabled"]) else {
            return false;
        };
        matches!(
            self.runner.run(&cmd.with_timeout(CLAMD_RC_TIMEOUT)).await,
            Ok(out) if out.success()
        )
    }

    /// True while the reconcile task must leave a stopped clamd alone: a
    /// start waits for the signature database, or the last clamav action
    /// requested through guestd was a `stop`.
    fn clamd_start_blocked(&self) -> bool {
        self.clamav_start_pending() || self.clamav_stopped.load(Ordering::SeqCst)
    }

    /// Starts a clamd that is not running (reconcile task): one that rc,
    /// the GUI or configd started and that exited (for example on a
    /// `LogFile` it could not open) would otherwise stay down until the
    /// next `configctl clamav start`. Only with an installed overlay, a
    /// configd `clamav start` action, ClamAV enabled by the operator
    /// ([`Configctl::clamd_enabled`]), no start waiting for the signature
    /// database ([`Configctl::reconcile_clamav`] owns that one) and no
    /// `clamav stop` requested through guestd since the last requested
    /// start (that memory does not survive a guestd restart). The tick is
    /// skipped while another clamav action runs (an apply's `clamav
    /// restart` stops clamd for a moment); holding that lock, the checks
    /// are repeated and clamd observed once more before the start. The
    /// start runs through the verified start path (overlay composed first,
    /// the started clamd checked). Every start counts towards the backoff
    /// ([`CLAMD_START_BACKOFF_BASE`] doubling up to
    /// [`CLAMD_START_BACKOFF_MAX`]; a deferred tick reports clamd down
    /// again): a clamd that passes the start check and dies later (OOM on
    /// the database load or the first scan) is not restarted every tick.
    /// The backoff is reset once clamd ran with the overlay for
    /// [`CLAMD_START_STABLE`] after the last start, and while ClamAV is
    /// disabled. Health keeps reporting clamd down meanwhile (fail closed).
    async fn start_stopped_clamd(&self, now: Instant) -> Option<ReloadResult> {
        use crate::clamd_limits::RunningClamd;
        let overlay = self.clamd_limits.as_ref()?;
        if !overlay.installed() || !self.has("clamav", &["start"]) || self.clamd_start_blocked() {
            return None;
        }
        if !self.clamd_enabled().await {
            self.reset_clamd_start_backoff();
            return None;
        }
        let Ok(_serial) = self.clamav_action.try_lock() else {
            tracing::debug!("another clamav action runs: clamd start skipped this tick");
            return None;
        };
        if self.clamd_start_blocked() {
            return None;
        }
        let start = ConfigctlAction::new("clamav", "start", &[]);
        let wait = self
            .clamd_start_state()
            .next
            .and_then(|next| next.checked_duration_since(now))
            .filter(|w| !w.is_zero());
        if let Some(wait) = wait {
            return Some(ReloadResult {
                action: start.command_line(),
                ok: false,
                detail: format!(
                    "clamd not running; next start in {} s (backoff)",
                    wait.as_secs().max(1)
                ),
            });
        }
        // A clamav action that ended between the first observation and the
        // lock may have started clamd already.
        let running = overlay.running_clamd().await;
        if running != RunningClamd::NotRunning {
            overlay.observe(&running);
            return None;
        }
        let (starts, delay) = {
            let mut b = self.clamd_start_state();
            b.starts = b.starts.saturating_add(1);
            let delay = clamd_start_backoff_delay(b.starts);
            b.next = now.checked_add(delay);
            b.last_start = Some(now);
            (b.starts, delay)
        };
        tracing::warn!(starts, "clamd is enabled but not running: starting it");
        let r = self.run_and_verify_serialized(&start).await;
        if r.ok {
            tracing::info!(detail = %r.detail, "clamd started again");
        } else {
            tracing::warn!(
                detail = %r.detail,
                starts,
                next_in_s = delay.as_secs(),
                "starting clamd failed"
            );
        }
        Some(r)
    }

    fn awaiting_signatures(
        &self,
        action: String,
        a: &ConfigctlAction,
        refusal: &str,
    ) -> ReloadResult {
        *self
            .clamav_pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(ConfigctlAction::new(&a.service, "start", &[]));
        ReloadResult {
            action,
            ok: true,
            detail: format!(
                "clamd not started: no ClamAV signature database in {} yet \
                 (rc: {refusal}); guestd starts clamd once freshclam installs it",
                self.clamav_db.display()
            ),
        }
    }

    fn clamav_db_missing(&self) -> bool {
        !CLAMAV_MAIN_DBS
            .iter()
            .any(|f| self.clamav_db.join(f).is_file())
    }

    /// A ClamAV (re)start that failed only because no signature database
    /// was downloaded yet: on a fresh guest freshclam needs minutes to
    /// fetch `main.cvd`, and offline it cannot fetch it at all. The
    /// tolerance needs positive evidence of exactly that refusal: no
    /// `main.cvd`/`main.cld` **and** the `clamav_clamd` rc script answering
    /// "You must run freshclam first" (configd's `script` actions return
    /// no script output, so guestd asks the rc script itself; without a
    /// database its precheck refuses before anything starts). Any other
    /// failure fails the action. The configuration itself is applied;
    /// clamd stays down (c-icap fails closed, guestd health reports Clamd
    /// not running) and [`Configctl::reconcile_clamav`] starts it once the
    /// database appears (live OPNsense 26.7 finding). Returns the refusal
    /// line.
    async fn clamav_refusal(&self, a: &ConfigctlAction) -> Option<String> {
        if a.service != "clamav"
            || !matches!(a.action.as_str(), "start" | "restart")
            || !self.clamav_db_missing()
        {
            return None;
        }
        let bin = self.service_bin.as_ref()?;
        let cmd = Cmd::new(bin, &[CLAMD_RC_SERVICE, "start"])
            .ok()?
            .with_timeout(CLAMD_RC_TIMEOUT);
        let out = self.runner.run(&cmd).await.ok()?;
        format!("{}\n{}", out.stdout, out.stderr)
            .lines()
            .find(|l| l.to_ascii_lowercase().contains(CLAMD_RC_REFUSAL))
            .map(|l| l.trim().to_owned())
    }

    /// Starts clamd once freshclam delivered the signature database after
    /// a start was deferred ([`Configctl::clamav_refusal`]). Runs from a
    /// guestd background task; `None` when nothing is pending or the
    /// database is still missing.
    pub async fn reconcile_clamav(&self) -> Option<ReloadResult> {
        let pending = self
            .clamav_pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()?;
        if self.clamav_db_missing() {
            return None;
        }
        let r = self.run_and_verify(&pending).await;
        if r.ok {
            tracing::info!(action = %r.action, "ClamAV signature database present: clamd started");
            *self
                .clamav_pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        } else {
            tracing::warn!(action = %r.action, detail = %r.detail, "starting clamd after freshclam failed");
        }
        Some(r)
    }

    /// True while a ClamAV start waits for the signature database.
    pub fn clamav_start_pending(&self) -> bool {
        self.clamav_pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    /// Re-reads `actions.d` (after firmware updates).
    pub fn reload_allowlist(&self) -> Result<usize, GuestdError> {
        let a = Allowlist::load_dir(&self.dir)?;
        let n = a.len();
        *self
            .allowlist
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = a;
        Ok(n)
    }

    fn with_allowlist<T>(&self, f: impl FnOnce(&Allowlist) -> T) -> T {
        f(&self
            .allowlist
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    /// Checks that the action is allowed (without running it). An action
    /// missing from the cached allowlist re-reads `actions.d` once before
    /// it is refused: plugins installed after start-up (os-clamav,
    /// os-c-icap by the controller's provisioning) add actions that the
    /// periodic re-read would only see minutes later (live OPNsense 26.7:
    /// `clamav restart` refused right after the plugin install).
    pub fn check(&self, a: &ConfigctlAction) -> Result<(), GuestdError> {
        match self.with_allowlist(|l| l.resolve(a).map(|_| ())) {
            Err(GuestdError::ActionRefused(_)) if self.reload_allowlist().is_ok() => {
                self.with_allowlist(|l| l.resolve(a).map(|_| ()))
            }
            other => other,
        }
    }

    /// True if `service words...` is defined.
    pub fn has(&self, service: &str, words: &[&str]) -> bool {
        self.with_allowlist(|l| l.has(service, words))
    }

    /// Runs an allowlisted action and returns its output. A non-zero exit
    /// or a configd failure marker is an error.
    pub async fn run(&self, a: &ConfigctlAction) -> Result<CmdOutput, GuestdError> {
        self.check(a)?;
        let mut argv: Vec<&str> = vec![a.service.as_str(), a.action.as_str()];
        argv.extend(a.args.iter().map(String::as_str));
        let cmd = Cmd::new(&self.bin, &argv)?.with_timeout(CONFIGCTL_TIMEOUT);
        let out = self.runner.run(&cmd).await?;
        let text = format!("{}\n{}", out.stdout, out.stderr);
        // configd answers a bare `ERR` when a template fails to render
        // (live OPNsense 26.7: `template reload OPNsense/Proxy`).
        let err_line = out.stdout.lines().any(|l| l.trim() == "ERR");
        if !out.success() || err_line || FAILURE_MARKERS.iter().any(|m| text.contains(m)) {
            return Err(GuestdError::Command {
                program: a.command_line(),
                detail: out.detail(),
            });
        }
        Ok(out)
    }

    /// Runs the action, then verifies the service with its `status` action
    /// when configd defines one (design 11.4 step 6). A requested
    /// `clamav stop` keeps the reconcile task from starting clamd again
    /// until the next requested `clamav start|restart`.
    /// Every `clamav` action holds the clamav action lock while it runs.
    pub async fn run_and_verify(&self, a: &ConfigctlAction) -> ReloadResult {
        let _serial = if a.service == "clamav" {
            Some(self.clamav_action.lock().await)
        } else {
            None
        };
        self.run_and_verify_serialized(a).await
    }

    /// [`Configctl::run_and_verify`] once the caller holds the clamav
    /// action lock (or for another service).
    async fn run_and_verify_serialized(&self, a: &ConfigctlAction) -> ReloadResult {
        let action = a.command_line();
        if a.service == "clamav" && a.args.is_empty() {
            match a.action.as_str() {
                "start" | "restart" => self.clamav_stopped.store(false, Ordering::SeqCst),
                "stop" => self.clamav_stopped.store(true, Ordering::SeqCst),
                _ => {}
            }
        }
        if Self::starts_clamd(a)
            && let Some(overlay) = self.clamd_limits.as_ref()
            && let Err(detail) = overlay.ensure().await
        {
            return ReloadResult {
                action,
                ok: false,
                detail,
            };
        }
        if Self::starts_cicap(a)
            && let Some(overlay) = self.cicap_overlay.as_ref()
            && let Err(detail) = overlay.ensure().await
        {
            return ReloadResult {
                action,
                ok: false,
                detail,
            };
        }
        let started = self.start_instead_of_restart(a).await;
        let a = started.as_ref().unwrap_or(a);
        let mut r = self.run_and_check(action.clone(), a).await;
        if self.init_squid_swap_dirs(a).await {
            r = self.run_and_check(action, a).await;
        }
        if r.ok && a.service == "clamav" && a.action != "stop" && !self.clamav_db_missing() {
            *self
                .clamav_pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        }
        let r = self.check_clamd_limits(a, r).await;
        let r = self.check_cicap_overlay(a, r).await;
        let r = match self.ids_rules.clone() {
            Some(rules) => rules.after_action(self, a, r).await,
            None => r,
        };
        self.check_squid(a, r).await
    }

    /// The effective Squid configuration check after a successful proxy
    /// action: a fault fails the action.
    async fn check_squid(&self, a: &ConfigctlAction, r: ReloadResult) -> ReloadResult {
        let Some(check) = self.squid_check.as_ref() else {
            return r;
        };
        if !r.ok || !crate::squid_check::applies_to(a) {
            return r;
        }
        match check.run().await {
            Ok(None) => r,
            Ok(Some(summary)) => ReloadResult {
                detail: format!("{}; {summary}", r.detail),
                ..r
            },
            Err(detail) => ReloadResult {
                ok: false,
                detail,
                ..r
            },
        }
    }

    /// One run of `a` plus its status verification; `action` is the
    /// requested command line reported in the result.
    async fn run_and_check(&self, action: String, a: &ConfigctlAction) -> ReloadResult {
        if let Err(e) = self.run(a).await {
            if let Some(refusal) = self.clamav_refusal(a).await {
                return self.awaiting_signatures(action, a, &refusal);
            }
            return ReloadResult {
                action,
                ok: false,
                detail: e.to_string(),
            };
        }
        let is_status = a.action == "status";
        if is_status || !self.has(&a.service, &["status"]) {
            return ReloadResult {
                action,
                ok: true,
                detail: "completed".into(),
            };
        }
        let status = ConfigctlAction::new(&a.service, "status", &[]);
        // A service that daemonizes writes its pidfile a moment after the
        // action returned (live OPNsense 26.7: Squid with 32 certificate
        // helpers reported "not running" right after `proxy restart`), so a
        // down status is re-checked until the grace period ends.
        let mut waited = Duration::ZERO;
        let checked = loop {
            let r = self.run(&status).await;
            let down = matches!(&r, Ok(out) if status_down(&out.stdout));
            if !down || waited >= self.status_grace {
                break r;
            }
            tokio::time::sleep(STATUS_RETRY).await;
            waited += STATUS_RETRY;
        };
        match checked {
            Ok(out) => {
                let down = status_down(&out.stdout);
                // The os-clamav restart action ends with `clamd restart`
                // after `;`, so configd may report success and only the
                // status shows clamd down.
                if down && let Some(refusal) = self.clamav_refusal(a).await {
                    return self.awaiting_signatures(action, a, &refusal);
                }
                ReloadResult {
                    action,
                    ok: !down,
                    detail: if down {
                        format!("status: {}", out.stdout.trim())
                    } else {
                        "verified".into()
                    },
                }
            }
            Err(e) => ReloadResult {
                action,
                ok: false,
                detail: format!("status check failed: {e}"),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::fake::FakeRunner;

    const FILTER: &str = "[reload]\ncommand:/usr/local/etc/rc.filter_configure\nparameters:\ntype:script\nmessage:Reloading filter\n\n[list.states]\ncommand:/usr/local/opnsense/scripts/filter/list_states.py\nparameters:%s %s\ntype:script_output\n\n[refresh_aliases]\ncommand:/usr/local/opnsense/scripts/filter/update_tables.py\nparameters:\ntype:script\n";
    const PROXY: &str = "# squid\n[reconfigure]\ncommand:/usr/local/etc/rc.d/squid reload\ntype:script\n[status]\ncommand:/usr/local/etc/rc.d/squid status\ntype=script_output\n[]\n[x..y]\ncommand:x\n";

    fn allowlist() -> Allowlist {
        let mut a = Allowlist::default();
        a.parse_file("filter", FILTER);
        a.parse_file("proxy", PROXY);
        a.parse_file("interface", "[reconfigure]\nparameters:%s\ntype:script\n");
        a
    }

    /// The OPNsense 26.7 section the controller's VLAN reload needs.
    #[test]
    fn interface_vlan_configure_resolves() {
        let mut a = Allowlist::default();
        a.parse_file(
            "interface",
            "[vlan.configure]\ncommand:/usr/local/opnsense/scripts/interfaces/reconfigure_vlans.php\nparameters:\ntype:script\nmessage:Reconfiguring VLANs\n",
        );
        let vlan = ConfigctlAction::new("interface", "vlan", &["configure"]);
        assert_eq!(a.resolve(&vlan).expect("vlan").words, ["vlan", "configure"]);
        assert!(allowlist().resolve(&vlan).is_err());
    }

    #[test]
    fn parses_actions_and_resolves() {
        let a = allowlist();
        assert_eq!(a.len(), 6);
        assert!(!a.is_empty());
        assert!(a.has("filter", &["list", "states"]));
        assert!(a.has("proxy", &["status"]));
        let d = a
            .resolve(&ConfigctlAction::new(
                "filter",
                "list",
                &["states", "10", "x"],
            ))
            .expect("resolve");
        assert_eq!(d.words, vec!["list", "states"]);
        assert_eq!(d.params, 2);
        assert_eq!(d.kind, "script_output");
        a.resolve(&ConfigctlAction::new(
            "interface",
            "reconfigure",
            &["vtnet1"],
        ))
        .expect("one param");
        for bad in [
            ConfigctlAction::new("interface", "reconfigure", &["a", "b"]),
            ConfigctlAction::new("filter", "reload", &["x"]),
            ConfigctlAction::new("ids", "restart", &[]),
            ConfigctlAction::new("filter", "list", &[]),
        ] {
            assert!(
                matches!(a.resolve(&bad), Err(GuestdError::ActionRefused(_))),
                "{bad:?}"
            );
        }
        assert!(matches!(
            a.resolve(&ConfigctlAction::new("filter", "reload;id", &[])),
            Err(GuestdError::Contract(_))
        ));
    }

    #[test]
    fn loads_directory() {
        let dir = tempfile::tempdir().expect("tmp");
        std::fs::write(dir.path().join("actions_filter.conf"), FILTER).expect("w");
        std::fs::write(dir.path().join("actions_proxy.conf"), PROXY).expect("w");
        std::fs::write(dir.path().join("README"), "x").expect("w");
        std::fs::write(dir.path().join("other.conf"), "[a]").expect("w");
        let a = Allowlist::load_dir(dir.path()).expect("load");
        assert_eq!(a.len(), 5);
        assert!(Allowlist::load_dir(&dir.path().join("missing")).is_err());
        let runner = Arc::new(FakeRunner::new());
        let c = Configctl::new(
            runner,
            "/usr/local/sbin/configctl",
            dir.path(),
            Allowlist::default(),
        );
        assert!(!c.has("filter", &["reload"]));
        // A cache miss re-reads the directory before refusing.
        c.check(&ConfigctlAction::new("filter", "reload", &[]))
            .expect("re-read on miss");
        assert!(c.has("filter", &["reload"]));
        assert!(matches!(
            c.check(&ConfigctlAction::new("clamav", "restart", &[])),
            Err(GuestdError::ActionRefused(_))
        ));
        assert_eq!(c.reload_allowlist().expect("reload"), 5);
        assert!(c.has("filter", &["reload"]));
        assert!(format!("{c:?}").contains("configctl"));
    }

    const SERVICE: &str = "/usr/sbin/service";
    const RC_REFUSAL: &str =
        "Missing /var/db/clamav/*.cvd or *.cld files.  You must run freshclam first\n";

    #[tokio::test]
    async fn a_clamav_start_without_signatures_does_not_fail_the_apply() {
        let runner = Arc::new(FakeRunner::new());
        let bin = "/usr/local/sbin/configctl";
        runner.on(
            &[bin, "clamav", "restart"],
            CmdOutput::ok("Execute error\n"),
        );
        runner.on(&[bin, "clamav", "stop"], CmdOutput::ok("Execute error\n"));
        runner.on(
            &[SERVICE, "clamav_clamd", "start"],
            CmdOutput {
                status: Some(1),
                stdout: RC_REFUSAL.into(),
                stderr: String::new(),
            },
        );
        let db = tempfile::tempdir().expect("tmp");
        let mut al = Allowlist::default();
        al.parse_file("clamav", "[restart]\ntype:script\n[stop]\ntype:script\n");
        let c = Configctl::new(runner.clone(), bin, Path::new("/nonexistent"), al)
            .with_clamav_db(db.path())
            .with_clamd_rc_probe(SERVICE);
        // Fresh guest: no main.cvd yet, the rc script refuses clamd.
        let restart = ConfigctlAction::new("clamav", "restart", &[]);
        assert!(!c.clamav_start_pending());
        let r = c.run_and_verify(&restart).await;
        assert!(
            r.ok && r.detail.contains("no ClamAV signature database")
                && r.detail.contains("You must run freshclam first"),
            "{r:?}"
        );
        assert!(c.clamav_start_pending());
        assert!(
            runner
                .call_lines()
                .contains(&"/usr/sbin/service clamav_clamd start".to_owned())
        );
        // configd reports the action OK, only `status` shows clamd down.
        let runner2 = Arc::new(FakeRunner::new());
        runner2.on(&[bin, "clamav", "restart"], CmdOutput::ok("OK\n"));
        runner2.on(
            &[bin, "clamav", "status"],
            CmdOutput::ok("clamav_clamd is not running.\n"),
        );
        runner2.on(
            &[SERVICE, "clamav_clamd", "start"],
            CmdOutput::ok(RC_REFUSAL),
        );
        let mut al2 = Allowlist::default();
        al2.parse_file("clamav", "[restart]\n[status]\n");
        let c2 = Configctl::new(runner2, bin, Path::new("/nonexistent"), al2)
            .with_clamav_db(db.path())
            .with_clamd_rc_probe(SERVICE);
        let r = c2.run_and_verify(&restart).await;
        assert!(
            r.ok && r.detail.contains("no ClamAV signature database"),
            "{r:?}"
        );
        std::fs::write(db.path().join("main.cld"), "x").expect("w");
        let r = c2.run_and_verify(&restart).await;
        assert!(!r.ok && r.detail.contains("not running"), "{r:?}");
        std::fs::remove_file(db.path().join("main.cld")).expect("rm");
        // Other actions keep failing.
        let r = c
            .run_and_verify(&ConfigctlAction::new("clamav", "stop", &[]))
            .await;
        assert!(!r.ok, "{r:?}");
        // With signatures a failed start is a real failure.
        std::fs::write(db.path().join("main.cvd"), "x").expect("w");
        let r = c.run_and_verify(&restart).await;
        assert!(!r.ok && !r.detail.contains("signature"), "{r:?}");
    }

    /// Without the rc refusal (e.g. an invalid rendered clamd.conf, or no
    /// rc probe configured) a failed start fails, database or not.
    #[tokio::test]
    async fn a_clamav_failure_without_the_rc_refusal_fails() {
        let bin = "/usr/local/sbin/configctl";
        let db = tempfile::tempdir().expect("tmp");
        let restart = ConfigctlAction::new("clamav", "restart", &[]);
        for (rc, probe) in [
            (
                CmdOutput::failed(1, "ERROR: Parse error at /usr/local/etc/clamd.conf:3"),
                true,
            ),
            (CmdOutput::ok(RC_REFUSAL), false),
        ] {
            let runner = Arc::new(FakeRunner::new());
            runner.on(
                &[bin, "clamav", "restart"],
                CmdOutput::ok("Execute error\n"),
            );
            runner.on(&[SERVICE, "clamav_clamd", "start"], rc);
            let mut al = Allowlist::default();
            al.parse_file("clamav", "[restart]\n");
            let mut c = Configctl::new(runner.clone(), bin, Path::new("/nonexistent"), al)
                .with_clamav_db(db.path());
            if probe {
                c = c.with_clamd_rc_probe(SERVICE);
            }
            let r = c.run_and_verify(&restart).await;
            assert!(!r.ok, "{r:?}");
            assert!(!c.clamav_start_pending());
        }
        // The rc probe itself missing (no rule: exit 127).
        let runner = Arc::new(FakeRunner::new());
        runner.on(
            &[bin, "clamav", "restart"],
            CmdOutput::ok("Execute error\n"),
        );
        let mut al = Allowlist::default();
        al.parse_file("clamav", "[restart]\n");
        let c = Configctl::new(runner, bin, Path::new("/nonexistent"), al)
            .with_clamav_db(db.path())
            .with_clamd_rc_probe(SERVICE);
        assert!(!c.run_and_verify(&restart).await.ok);
    }

    /// The deferred start runs once freshclam installed the database.
    #[tokio::test]
    async fn clamd_is_started_once_the_database_appears() {
        use crate::sys::fake::FakeReply;
        let bin = "/usr/local/sbin/configctl";
        let db = tempfile::tempdir().expect("tmp");
        let runner = Arc::new(FakeRunner::new());
        runner.on(
            &[bin, "clamav", "restart"],
            CmdOutput::ok("Execute error\n"),
        );
        runner.on_seq(
            &[bin, "clamav", "start"],
            vec![
                FakeReply::Output(CmdOutput::ok("Execute error\n")),
                FakeReply::Output(CmdOutput::ok("OK\n")),
            ],
        );
        runner.on(
            &[bin, "clamav", "status"],
            CmdOutput::ok("clamd is running as pid 42.\n"),
        );
        runner.on(
            &[SERVICE, "clamav_clamd", "start"],
            CmdOutput::ok(RC_REFUSAL),
        );
        let mut al = Allowlist::default();
        al.parse_file("clamav", "[restart]\n[start]\n[status]\n");
        let c = Configctl::new(runner.clone(), bin, Path::new("/nonexistent"), al)
            .with_clamav_db(db.path())
            .with_clamd_rc_probe(SERVICE);
        // Nothing pending: nothing runs.
        assert_eq!(c.reconcile_clamav().await, None);
        let r = c
            .run_and_verify(&ConfigctlAction::new("clamav", "restart", &[]))
            .await;
        assert!(r.ok && c.clamav_start_pending(), "{r:?}");
        // Still no database: still pending, nothing started.
        runner.clear_calls();
        assert_eq!(c.reconcile_clamav().await, None);
        assert!(runner.calls().is_empty());
        // freshclam delivered main.cvd; the first start fails, the next
        // tick succeeds and clears the pending start.
        std::fs::write(db.path().join("main.cvd"), "x").expect("w");
        let r = c.reconcile_clamav().await.expect("ran");
        assert!(!r.ok, "{r:?}");
        assert!(c.clamav_start_pending());
        let r = c.reconcile_clamav().await.expect("ran");
        assert!(r.ok && r.action == "configctl clamav start", "{r:?}");
        assert!(!c.clamav_start_pending());
        assert_eq!(c.reconcile_clamav().await, None);
    }

    /// After a successful proxy action the effective Squid configuration
    /// is checked; a fault fails the action.
    #[tokio::test]
    async fn proxy_actions_check_the_effective_squid_configuration() {
        let bin = "/usr/local/sbin/configctl";
        let squid = "/usr/local/sbin/squid";
        let dir = tempfile::tempdir().expect("tmp");
        let include = dir.path().join("50-vopnsense.conf");
        let text = vop_proxy::squid_conf::render_include(
            &vop_proxy::squid_conf::SquidIncludeParams {
                cache_include: None,
                ..Default::default()
            },
            &Default::default(),
        )
        .expect("render");
        std::fs::write(&include, &text).expect("w");
        let runner = Arc::new(FakeRunner::new());
        runner.on(&[bin, "proxy", "restart"], CmdOutput::ok("OK\n"));
        runner.on(
            &[bin, "proxy", "status"],
            CmdOutput::ok("squid is running as pid 7.\n"),
        );
        runner.on(&[bin, "filter", "reload"], CmdOutput::ok("OK\n"));
        // os-squid 26.7 bound the old manager port as its intercept listener.
        let parse = format!("http_port 127.0.0.1:3127 intercept\n{text}");
        runner.on(&[squid, "-k", "parse"], CmdOutput::ok(&parse));
        let check = Arc::new(crate::squid_check::SquidEffectiveCheck::new(
            runner.clone(),
            squid,
            Path::new("/usr/local/etc/squid/squid.conf"),
            &include,
            &dir.path().join("vop_cache.conf"),
        ));
        let c = Configctl::new(
            runner.clone(),
            bin,
            Path::new("/nonexistent"),
            allowlist_with_status(),
        )
        .with_squid_check(check.clone());
        let r = c
            .run_and_verify(&ConfigctlAction::new("proxy", "restart", &[]))
            .await;
        assert!(!r.ok, "{r:?}");
        assert!(r.detail.contains("cache manager port conflict"), "{r:?}");
        assert_eq!(check.fault(), Some(r.detail.clone()));
        // Non-proxy actions are not checked.
        runner.clear_calls();
        let r = c
            .run_and_verify(&ConfigctlAction::new("filter", "reload", &[]))
            .await;
        assert!(r.ok, "{r:?}");
        assert!(!runner.call_lines().iter().any(|l| l.contains("parse")));
        // A clean configuration reports the verification.
        let runner2 = Arc::new(FakeRunner::new());
        runner2.on(&[bin, "proxy", "restart"], CmdOutput::ok("OK\n"));
        runner2.on(
            &[bin, "proxy", "status"],
            CmdOutput::ok("squid is running as pid 7.\n"),
        );
        runner2.on(&[squid, "-k", "parse"], CmdOutput::ok(&text));
        let check2 = Arc::new(crate::squid_check::SquidEffectiveCheck::new(
            runner2.clone(),
            squid,
            Path::new("/usr/local/etc/squid/squid.conf"),
            &include,
            &dir.path().join("vop_cache.conf"),
        ));
        let c2 = Configctl::new(
            runner2,
            bin,
            Path::new("/nonexistent"),
            allowlist_with_status(),
        )
        .with_squid_check(check2.clone());
        let r = c2
            .run_and_verify(&ConfigctlAction::new("proxy", "restart", &[]))
            .await;
        assert!(
            r.ok && r.detail.contains("effective squid configuration verified"),
            "{r:?}"
        );
        assert_eq!(check2.fault(), None);
        // Without the include (before the first guest-files delivery) the
        // check is skipped.
        std::fs::remove_file(&include).expect("rm");
        let r = c2
            .run_and_verify(&ConfigctlAction::new("proxy", "restart", &[]))
            .await;
        assert!(r.ok && r.detail == "verified", "{r:?}");
    }

    fn allowlist_with_status() -> Allowlist {
        let mut a = Allowlist::default();
        a.parse_file("proxy", "[restart]\n[status]\n");
        a.parse_file("filter", "[reload]\n");
        a
    }

    #[tokio::test]
    async fn a_restart_of_a_stopped_service_starts_it() {
        use crate::sys::fake::FakeReply;
        let runner = Arc::new(FakeRunner::new());
        let bin = "/usr/local/sbin/configctl";
        runner.on(
            &[bin, "proxy", "start"],
            CmdOutput::ok("Starting squid.\n__ok__\n"),
        );
        runner.on_seq(
            &[bin, "proxy", "status"],
            vec![
                FakeReply::Output(CmdOutput::ok("squid is not running.\n")),
                FakeReply::Output(CmdOutput::ok("squid is running as pid 7.\n")),
            ],
        );
        let mut al = Allowlist::default();
        al.parse_file("proxy", "[start]\n[restart]\n[status]\n");
        al.parse_file("filter", "[restart]\n");
        let c = Configctl::new(runner.clone(), bin, Path::new("/nonexistent"), al);
        let r = c
            .run_and_verify(&ConfigctlAction::new("proxy", "restart", &[]))
            .await;
        assert!(r.ok && r.action == "configctl proxy restart", "{r:?}");
        assert_eq!(
            runner.call_lines(),
            [
                format!("{bin} proxy status"),
                format!("{bin} proxy start"),
                format!("{bin} proxy status")
            ]
        );
        // Running: a real restart.
        runner.clear_calls();
        runner.on(&[bin, "proxy", "restart"], CmdOutput::ok("__ok__\n"));
        let r = c
            .run_and_verify(&ConfigctlAction::new("proxy", "restart", &[]))
            .await;
        assert!(r.ok, "{r:?}");
        assert_eq!(runner.call_lines()[1], format!("{bin} proxy restart"));
        // Without status/start actions nothing is probed.
        runner.clear_calls();
        runner.on(&[bin, "filter", "restart"], CmdOutput::ok("OK\n"));
        let r = c
            .run_and_verify(&ConfigctlAction::new("filter", "restart", &[]))
            .await;
        assert!(r.ok);
        assert_eq!(runner.call_lines(), [format!("{bin} filter restart")]);
    }

    #[tokio::test]
    async fn a_proxy_start_creates_missing_cache_dirs_and_starts_again() {
        use crate::sys::fake::FakeReply;
        let tmp = tempfile::tempdir().expect("tmp");
        let g0 = tmp.path().join("cache/g0");
        let include = tmp.path().join("vop_cache.conf");
        std::fs::write(
            &include,
            format!(
                "# cache_dir aufs /commented 1 16 256\ncache_dir aufs {} 256 64 256\ncache_dir\n",
                g0.display()
            ),
        )
        .expect("w");
        assert_eq!(missing_cache_dirs(&include), std::slice::from_ref(&g0));
        assert!(missing_cache_dirs(&tmp.path().join("absent")).is_empty());
        let runner = Arc::new(FakeRunner::new());
        let bin = "/usr/local/sbin/configctl";
        let squid = "/usr/local/sbin/squid";
        let down = || FakeReply::Output(CmdOutput::ok("squid is not running.\n"));
        let up = || FakeReply::Output(CmdOutput::ok("squid is running as pid 7.\n"));
        runner.on(&[bin, "proxy", "start"], CmdOutput::ok("__ok__\n"));
        runner.on(&[bin, "proxy", "restart"], CmdOutput::ok("__ok__\n"));
        runner.on(&[bin, "proxy", "reload"], CmdOutput::ok("OK\n"));
        // stopped; the master answers "running" right after the first start
        runner.on_seq(&[bin, "proxy", "status"], vec![down(), up()]);
        // the dying master still holds the pidfile for a moment
        runner.on_seq(
            &[squid, "-z", "-N"],
            vec![
                FakeReply::Output(CmdOutput::failed(
                    1,
                    "FATAL: Squid is already running: Found fresh instance PID file",
                )),
                FakeReply::Output(CmdOutput::ok("")),
            ],
        );
        let mut al = Allowlist::default();
        al.parse_file("proxy", "[start]\n[restart]\n[reload]\n[status]\n");
        al.parse_file("ids", "[start]\n[status]\n");
        let c = Configctl::new(runner.clone(), bin, Path::new("/nonexistent"), al.clone())
            .with_squid_swap_init(squid, &include)
            .with_status_grace(Duration::from_secs(1));
        let r = c
            .run_and_verify(&ConfigctlAction::new("proxy", "restart", &[]))
            .await;
        assert!(r.ok && r.action == "configctl proxy restart", "{r:?}");
        assert_eq!(
            runner.call_lines(),
            [
                format!("{bin} proxy status"),
                format!("{bin} proxy start"),
                format!("{bin} proxy status"),
                format!("{squid} -z -N"),
                format!("{squid} -z -N"),
                format!("{bin} proxy start"),
                format!("{bin} proxy status")
            ]
        );
        // a restart of a running Squid and a reload run no squid -z
        runner.clear_calls();
        assert!(
            c.run_and_verify(&ConfigctlAction::new("proxy", "restart", &[]))
                .await
                .ok
        );
        assert!(
            c.run_and_verify(&ConfigctlAction::new("proxy", "reload", &[]))
                .await
                .ok
        );
        assert!(!runner.call_lines().iter().any(|l| l.contains(" -z")));
        // a failing squid -z (or a runner error) keeps the first result
        for z in [
            FakeReply::Output(CmdOutput::failed(
                1,
                "FATAL: No valid signing certificate configured",
            )),
            FakeReply::NotFound,
        ] {
            runner.clear_calls();
            runner.on_seq(&[squid, "-z", "-N"], vec![z]);
            let r = c
                .run_and_verify(&ConfigctlAction::new("proxy", "start", &[]))
                .await;
            assert!(r.ok, "{r:?}");
            assert_eq!(runner.call_lines().len(), 3, "{:?}", runner.call_lines());
        }
        // a Squid that stays up past the grace period: two tries, no restart
        runner.clear_calls();
        runner.on(
            &[squid, "-z", "-N"],
            CmdOutput::failed(1, "FATAL: Squid is already running"),
        );
        assert!(
            c.run_and_verify(&ConfigctlAction::new("proxy", "start", &[]))
                .await
                .ok
        );
        assert_eq!(
            runner.call_lines()[2..],
            [format!("{squid} -z -N"), format!("{squid} -z -N")]
        );
        // existing cache_dirs, other services and a configctl without the
        // option never run it
        std::fs::create_dir_all(&g0).expect("mkdir");
        runner.clear_calls();
        assert!(
            c.run_and_verify(&ConfigctlAction::new("proxy", "start", &[]))
                .await
                .ok
        );
        std::fs::remove_dir(&g0).expect("rmdir");
        runner.on(&[bin, "ids", "start"], CmdOutput::ok("OK\n"));
        runner.on(
            &[bin, "ids", "status"],
            CmdOutput::ok("suricata is running.\n"),
        );
        assert!(
            c.run_and_verify(&ConfigctlAction::new("ids", "start", &[]))
                .await
                .ok
        );
        let plain = Configctl::new(runner.clone(), bin, Path::new("/nonexistent"), al);
        assert!(
            plain
                .run_and_verify(&ConfigctlAction::new("proxy", "start", &[]))
                .await
                .ok
        );
        assert!(!runner.call_lines().iter().any(|l| l.contains(" -z")));
    }

    #[tokio::test]
    async fn a_slow_start_is_rechecked_within_the_grace_period() {
        use crate::sys::fake::FakeReply;
        let runner = Arc::new(FakeRunner::new());
        let bin = "/usr/local/sbin/configctl";
        runner.on(&[bin, "proxy", "reconfigure"], CmdOutput::ok("OK\n"));
        runner.on_seq(
            &[bin, "proxy", "status"],
            vec![
                FakeReply::Output(CmdOutput::ok("squid is not running.\n")),
                FakeReply::Output(CmdOutput::ok("squid is running as pid 7.\n")),
            ],
        );
        let c = Configctl::new(runner.clone(), bin, Path::new("/nonexistent"), allowlist())
            .with_status_grace(Duration::from_secs(2));
        let r = c
            .run_and_verify(&ConfigctlAction::new("proxy", "reconfigure", &[]))
            .await;
        assert!(r.ok && r.detail == "verified", "{r:?}");
        // Still down when the grace period ends: failed.
        runner.on(
            &[bin, "proxy", "status"],
            CmdOutput::ok("squid is not running.\n"),
        );
        let c = c.with_status_grace(Duration::from_secs(1));
        let r = c
            .run_and_verify(&ConfigctlAction::new("proxy", "reconfigure", &[]))
            .await;
        assert!(!r.ok && r.detail.contains("not running"), "{r:?}");
    }

    #[tokio::test]
    async fn runs_with_fixed_argv_and_verifies_status() {
        let runner = Arc::new(FakeRunner::new());
        let bin = "/usr/local/sbin/configctl";
        runner.on(&[bin, "proxy", "reconfigure"], CmdOutput::ok("OK\n"));
        runner.on(
            &[bin, "proxy", "status"],
            CmdOutput::ok("squid is running as pid 42.\n"),
        );
        runner.on(&[bin, "filter", "reload"], CmdOutput::ok("OK\n"));
        runner.on(
            &[bin, "interface", "reconfigure"],
            CmdOutput::ok("Execute error\n"),
        );
        let c = Configctl::new(runner.clone(), bin, Path::new("/nonexistent"), allowlist());
        let r = c
            .run_and_verify(&ConfigctlAction::new("proxy", "reconfigure", &[]))
            .await;
        assert!(r.ok, "{r:?}");
        assert_eq!(r.detail, "verified");
        let r = c
            .run_and_verify(&ConfigctlAction::new("filter", "reload", &[]))
            .await;
        assert!(r.ok);
        assert_eq!(r.detail, "completed");
        let r = c
            .run_and_verify(&ConfigctlAction::new(
                "interface",
                "reconfigure",
                &["vtnet1"],
            ))
            .await;
        assert!(!r.ok);
        let r = c
            .run_and_verify(&ConfigctlAction::new("ids", "restart", &[]))
            .await;
        assert!(!r.ok && r.detail.contains("compatibility"), "{r:?}");
        // configd's bare ERR (a template that failed to render) fails.
        runner.on(&[bin, "filter", "refresh_aliases"], CmdOutput::ok("ERR\n"));
        let r = c
            .run_and_verify(&ConfigctlAction::new("filter", "refresh_aliases", &[]))
            .await;
        assert!(!r.ok, "{r:?}");
        let r = c
            .run_and_verify(&ConfigctlAction::new("proxy", "status", &[]))
            .await;
        assert!(r.ok);
        assert_eq!(
            runner.call_lines()[..2],
            [
                format!("{bin} proxy reconfigure"),
                format!("{bin} proxy status")
            ]
        );
        // Status reporting a stopped service fails verification.
        runner.on(
            &[bin, "proxy", "status"],
            CmdOutput::ok("squid is not running.\n"),
        );
        let r = c
            .run_and_verify(&ConfigctlAction::new("proxy", "reconfigure", &[]))
            .await;
        assert!(!r.ok && r.detail.starts_with("status:"), "{r:?}");
        runner.on(&[bin, "proxy", "status"], CmdOutput::failed(1, "boom"));
        let r = c
            .run_and_verify(&ConfigctlAction::new("proxy", "reconfigure", &[]))
            .await;
        assert!(!r.ok && r.detail.contains("status check failed"), "{r:?}");
    }

    /// The approved clamd limits are composed and verified before every
    /// clamd (re)start, and the started clamd must run with them.
    #[tokio::test]
    async fn clamd_starts_only_with_the_limit_overlay() {
        use crate::clamd_limits::{ClamdLimitOverlay, OverlayPaths};
        const CLAMCONF: &str = "/usr/local/bin/clamconf";
        const PGREP: &str = "/bin/pgrep";
        let dir = tempfile::tempdir().expect("tmp");
        let runner = Arc::new(FakeRunner::new());
        let bin = "/usr/local/sbin/configctl";
        let paths = OverlayPaths::under(dir.path(), &dir.path().join("icapd.toml"));
        let overlay = Arc::new(
            ClamdLimitOverlay::new(runner.clone(), CLAMCONF, PGREP, paths.clone())
                .with_settle_delay(std::time::Duration::ZERO),
        );
        let db = tempfile::tempdir().expect("db");
        std::fs::write(db.path().join("main.cvd"), "x").expect("w");
        let mut al = Allowlist::default();
        al.parse_file("clamav", "[restart]\n[start]\n[status]\n");
        let c = Configctl::new(runner.clone(), bin, Path::new("/nonexistent"), al)
            .with_clamav_db(db.path())
            .with_clamd_limits(overlay.clone());
        runner.on(&[bin, "clamav"], CmdOutput::ok("OK\n"));
        runner.on(
            &[bin, "clamav", "status"],
            CmdOutput::ok("clamav_clamd is running as pid 812.\n"),
        );
        let restart = ConfigctlAction::new("clamav", "restart", &[]);

        // Nothing delivered yet: clamd restarts as before.
        let r = c.run_and_verify(&restart).await;
        assert!(r.ok, "{r:?}");
        assert_eq!(c.reconcile_clamd_limits().await, None);

        // Limits and os-clamav's clamd.conf present; clamconf refuses.
        std::fs::write(
            &paths.limits_source,
            "[clamav]\nstream_max_length = 100\nmax_scan_size = 100\nmax_file_size = 100\nmax_recursion = 4\nmax_files = 9\nmax_embedded_pe = 50\nmax_scan_time_ms = 1000\n",
        )
        .expect("w");
        std::fs::create_dir_all(paths.base.parent().expect("d")).expect("mk");
        std::fs::write(&paths.base, "User clamav\n").expect("w");
        runner.on(&[CLAMCONF], CmdOutput::failed(1, "ERROR: Parse error"));
        runner.clear_calls();
        let r = c.run_and_verify(&restart).await;
        assert!(
            !r.ok && r.detail.contains("clamd limits not enforced"),
            "{r:?}"
        );
        assert!(
            !runner.call_lines().iter().any(|l| l.starts_with(bin)),
            "clamd is not restarted without the overlay"
        );
        let r = c.reconcile_clamd_limits().await.expect("fault");
        assert!(!r.ok, "{r:?}");

        // clamconf confirms; the running clamd still lacks the overlay.
        let shown = "Config file: clamd.conf\nStreamMaxLength = \"100\"\nMaxScanSize = \"100\"\nMaxFileSize = \"100\"\nMaxRecursion = \"4\"\nMaxFiles = \"9\"\nMaxEmbeddedPE = \"50\"\nMaxScanTime = \"1000\"\nAlertExceedsMax = \"yes\"\n";
        runner.on(&[CLAMCONF], CmdOutput::ok(shown));
        runner.on(&[PGREP], CmdOutput::ok("812 /usr/local/sbin/clamd\n"));
        let r = c.run_and_verify(&restart).await;
        assert!(!r.ok && r.detail.contains("runs without"), "{r:?}");
        assert!(overlay.fault().is_some());
        // With the overlay in its arguments: verified.
        let with = format!(
            "812 /usr/local/sbin/clamd -c {}\n",
            paths.overlay_conf().display()
        );
        runner.on(&[PGREP], CmdOutput::ok(&with));
        let r = c.run_and_verify(&restart).await;
        assert!(
            r.ok && r.detail.contains("approved clamd limits in force"),
            "{r:?}"
        );
        assert!(overlay.fault().is_none());
        assert_eq!(c.reconcile_clamd_limits().await, None);

        // A template reload rewrote clamd.conf: recomposed and restarted.
        std::fs::write(&paths.base, "User clamav\nScanPE yes\n").expect("w");
        runner.clear_calls();
        let r = c.reconcile_clamd_limits().await.expect("restarted");
        assert!(r.ok && r.action == "configctl clamav restart", "{r:?}");
        assert!(
            std::fs::read_to_string(paths.overlay_conf())
                .expect("r")
                .contains("ScanPE yes")
        );
        // clamd stopped: nothing to restart.
        runner.on(&[PGREP], CmdOutput::failed(1, ""));
        std::fs::write(&paths.base, "User clamav\n").expect("w");
        assert_eq!(c.reconcile_clamd_limits().await, None);

        // A clamd on its default limits whose restart fails: the runtime
        // fault stays (health reports clamd down), also on the next tick
        // when the composed files are already current.
        runner.on(&[PGREP], CmdOutput::ok("812 /usr/local/sbin/clamd\n"));
        runner.on(
            &[bin, "clamav", "restart"],
            CmdOutput::failed(1, "clamd failed to start"),
        );
        for _ in 0..2 {
            let r = c.reconcile_clamd_limits().await.expect("attempted");
            assert!(!r.ok, "{r:?}");
            let f = overlay.fault().expect("fault kept");
            assert!(f.contains("runs without"), "{f}");
        }
        // Its pid file is missing: unverifiable, reported down, and the
        // action that started it succeeds with that note.
        runner.on(&[bin, "clamav", "restart"], CmdOutput::ok("OK\n"));
        runner.on(
            &[PGREP, "-l"],
            CmdOutput::failed(3, "pgrep: Cannot open pidfile"),
        );
        runner.on(&[PGREP, "-x"], CmdOutput::ok("812\n"));
        let r = c.reconcile_clamd_limits().await.expect("unverified");
        assert!(!r.ok && r.detail.contains("not verified"), "{r:?}");
        let r = c.run_and_verify(&restart).await;
        assert!(r.ok && r.detail.contains("not yet verified"), "{r:?}");
        assert!(overlay.fault().expect("f").contains("not verified"));
        // Seen with the overlay: cleared.
        runner.on(&[PGREP, "-l"], CmdOutput::ok(&with));
        assert_eq!(c.reconcile_clamd_limits().await, None);
        assert!(overlay.fault().is_none());

        // A clamd running without it, but configd has no restart action.
        runner.on(&[PGREP], CmdOutput::ok("812 /usr/local/sbin/clamd\n"));
        let mut al = Allowlist::default();
        al.parse_file("clamav", "[status]\n");
        let c2 = Configctl::new(runner.clone(), bin, Path::new("/nonexistent"), al)
            .with_clamd_limits(overlay.clone());
        let r = c2.reconcile_clamd_limits().await.expect("fault");
        assert!(!r.ok && r.detail.contains("no `clamav restart`"), "{r:?}");
        assert!(overlay.fault().is_some());
        // Without an overlay nothing is reconciled.
        let c3 = Configctl::new(runner, bin, Path::new("/nonexistent"), Allowlist::default());
        assert_eq!(c3.reconcile_clamd_limits().await, None);
    }

    /// A clamd with an installed overlay, ClamAV enabled (rc probe) and
    /// stopped: `pgrep -l` and `pgrep -x` find nothing.
    struct StoppedClamd {
        _dir: tempfile::TempDir,
        _db: tempfile::TempDir,
        runner: Arc<FakeRunner>,
        overlay: Arc<crate::clamd_limits::ClamdLimitOverlay>,
        c: Configctl,
        with: String,
    }

    const CTL: &str = "/usr/local/sbin/configctl";
    const PGREP_BIN: &str = "/bin/pgrep";

    async fn stopped_clamd() -> StoppedClamd {
        use crate::clamd_limits::{ClamdLimitOverlay, OverlayPaths, OverlayState};
        const CLAMCONF: &str = "/usr/local/bin/clamconf";
        let dir = tempfile::tempdir().expect("tmp");
        let runner = Arc::new(FakeRunner::new());
        let paths = OverlayPaths::under(dir.path(), &dir.path().join("icapd.toml"));
        let overlay = Arc::new(
            ClamdLimitOverlay::new(runner.clone(), CLAMCONF, PGREP_BIN, paths.clone())
                .with_settle_delay(Duration::ZERO),
        );
        std::fs::write(
            &paths.limits_source,
            "[clamav]\nstream_max_length = 100\nmax_scan_size = 100\nmax_file_size = 100\nmax_recursion = 4\nmax_files = 9\nmax_embedded_pe = 50\nmax_scan_time_ms = 1000\n",
        )
        .expect("w");
        std::fs::create_dir_all(paths.base.parent().expect("d")).expect("mk");
        std::fs::write(&paths.base, "User clamav\n").expect("w");
        runner.on(
            &[CLAMCONF],
            CmdOutput::ok("Config file: clamd.conf\nStreamMaxLength = \"100\"\nMaxScanSize = \"100\"\nMaxFileSize = \"100\"\nMaxRecursion = \"4\"\nMaxFiles = \"9\"\nMaxEmbeddedPE = \"50\"\nMaxScanTime = \"1000\"\nAlertExceedsMax = \"yes\"\n"),
        );
        assert_eq!(overlay.ensure().await, Ok(OverlayState::Updated));
        let db = tempfile::tempdir().expect("db");
        std::fs::write(db.path().join("main.cvd"), "x").expect("w");
        let mut al = Allowlist::default();
        al.parse_file("clamav", "[restart]\n[start]\n[stop]\n[status]\n");
        let c = Configctl::new(runner.clone(), CTL, Path::new("/nonexistent"), al)
            .with_clamav_db(db.path())
            .with_clamd_rc_probe(SERVICE)
            .with_clamd_limits(overlay.clone());
        runner.on(&[SERVICE, CLAMD_RC_SERVICE, "enabled"], CmdOutput::ok(""));
        runner.on(&[PGREP_BIN], CmdOutput::failed(1, ""));
        runner.on(
            &[CTL, "clamav", "status"],
            CmdOutput::ok("clamav_clamd is not running.\n"),
        );
        let with = format!(
            "812 /usr/local/sbin/clamd -c {}\n",
            paths.overlay_conf().display()
        );
        StoppedClamd {
            _dir: dir,
            _db: db,
            runner,
            overlay,
            c,
            with,
        }
    }

    impl StoppedClamd {
        /// The next `clamav start` succeeds: clamd then runs with the overlay.
        fn start_succeeds(&self) {
            self.runner
                .on(&[CTL, "clamav", "start"], CmdOutput::ok("OK\n"));
            self.runner.on(
                &[CTL, "clamav", "status"],
                CmdOutput::ok("clamav_clamd is running as pid 812.\n"),
            );
            self.runner
                .on(&[PGREP_BIN, "-l"], CmdOutput::ok(&self.with));
        }

        /// clamd is not running at the tick nor at the re-check under the
        /// lock; its start succeeds and it then runs with the overlay.
        fn not_running_then_started(&self) {
            use crate::sys::fake::FakeReply;
            self.start_succeeds();
            self.runner.on_seq(
                &[PGREP_BIN, "-l"],
                vec![
                    FakeReply::Output(CmdOutput::failed(1, "")),
                    FakeReply::Output(CmdOutput::failed(1, "")),
                    FakeReply::Output(CmdOutput::ok(&self.with)),
                ],
            );
        }

        /// clamd exited again.
        fn stopped(&self) {
            self.runner.on(&[PGREP_BIN], CmdOutput::failed(1, ""));
            self.runner.on(
                &[CTL, "clamav", "status"],
                CmdOutput::ok("clamav_clamd is not running.\n"),
            );
        }

        fn starts(&self) -> usize {
            self.runner
                .call_lines()
                .iter()
                .filter(|l| l.starts_with(&format!("{CTL} clamav start")))
                .count()
        }
    }

    /// A clamd that exited while ClamAV is enabled is started once through
    /// the verified start path; a running clamd is left alone.
    #[tokio::test]
    async fn a_stopped_enabled_clamd_is_started_once() {
        let e = stopped_clamd().await;
        e.not_running_then_started();
        let now = Instant::now();
        let r = e.c.reconcile_clamd_limits_at(now).await.expect("started");
        assert!(
            r.ok && r.action == "configctl clamav start"
                && r.detail.contains("approved clamd limits in force"),
            "{r:?}"
        );
        assert_eq!(e.starts(), 1);
        assert!(e.overlay.fault().is_none());
        // Running with the overlay: nothing more to do.
        assert_eq!(e.c.reconcile_clamd_limits_at(now).await, None);
        assert_eq!(e.starts(), 1);
    }

    /// Never started while the operator disabled ClamAV, without the rc
    /// probe, without the start action, after a `clamav stop` through
    /// guestd, or while a start waits for the signature database.
    #[tokio::test]
    async fn a_stopped_clamd_is_not_started_when_disabled_or_stopped() {
        use crate::sys::fake::FakeReply;
        let e = stopped_clamd().await;
        e.start_succeeds();
        e.stopped();
        let now = Instant::now();
        // Disabled by the operator (rc says NO), or the probe cannot run.
        e.runner.on(
            &[SERVICE, CLAMD_RC_SERVICE, "enabled"],
            CmdOutput::failed(1, ""),
        );
        assert_eq!(e.c.reconcile_clamd_limits_at(now).await, None);
        e.runner.on_seq(
            &[SERVICE, CLAMD_RC_SERVICE, "enabled"],
            vec![FakeReply::NotFound],
        );
        assert_eq!(e.c.reconcile_clamd_limits_at(now).await, None);
        assert_eq!(e.starts(), 0);
        assert!(
            e.runner
                .call_lines()
                .iter()
                .any(|l| l == &format!("{SERVICE} {CLAMD_RC_SERVICE} enabled"))
        );
        // No rc probe wired: disabled as far as guestd knows.
        let mut al = Allowlist::default();
        al.parse_file("clamav", "[start]\n[status]\n");
        let no_probe = Configctl::new(e.runner.clone(), CTL, Path::new("/nonexistent"), al)
            .with_clamd_limits(e.overlay.clone());
        assert_eq!(no_probe.reconcile_clamd_limits_at(now).await, None);
        // Enabled, but configd has no `clamav start`.
        e.runner
            .on(&[SERVICE, CLAMD_RC_SERVICE, "enabled"], CmdOutput::ok(""));
        let mut al = Allowlist::default();
        al.parse_file("clamav", "[status]\n");
        let no_start = Configctl::new(e.runner.clone(), CTL, Path::new("/nonexistent"), al)
            .with_clamd_rc_probe(SERVICE)
            .with_clamd_limits(e.overlay.clone());
        assert_eq!(no_start.reconcile_clamd_limits_at(now).await, None);
        assert_eq!(e.starts(), 0);

        // Stopped through guestd: left down until the next start request.
        e.runner.on(&[CTL, "clamav", "stop"], CmdOutput::ok("OK\n"));
        let r =
            e.c.run_and_verify(&ConfigctlAction::new("clamav", "stop", &[]))
                .await;
        // (configd's status shows clamd down, which a stop verifies as a
        // failure; the request still counts.)
        assert_eq!(r.action, "configctl clamav stop");
        assert_eq!(e.c.reconcile_clamd_limits_at(now).await, None);
        assert_eq!(e.starts(), 0);
        // A requested start that fails clears that: the task retries.
        e.runner.on(
            &[CTL, "clamav", "start"],
            CmdOutput::failed(1, "clamd failed"),
        );
        let r =
            e.c.run_and_verify(&ConfigctlAction::new("clamav", "start", &[]))
                .await;
        assert!(!r.ok, "{r:?}");
        let r = e.c.reconcile_clamd_limits_at(now).await.expect("retried");
        assert!(!r.ok && r.action == "configctl clamav start", "{r:?}");
        assert_eq!(e.starts(), 2);

        // A start waiting for the signature database belongs to
        // reconcile_clamav.
        let db = tempfile::tempdir().expect("db");
        let mut al = Allowlist::default();
        al.parse_file("clamav", "[start]\n[status]\n");
        let pending = Configctl::new(e.runner.clone(), CTL, Path::new("/nonexistent"), al)
            .with_clamav_db(db.path())
            .with_clamd_rc_probe(SERVICE)
            .with_clamd_limits(e.overlay.clone());
        e.runner.on(
            &[SERVICE, CLAMD_RC_SERVICE, "start"],
            CmdOutput::failed(1, RC_REFUSAL),
        );
        let r = pending
            .reconcile_clamd_limits_at(now)
            .await
            .expect("deferred");
        assert!(
            r.ok && r.detail.contains("no ClamAV signature database"),
            "{r:?}"
        );
        assert!(pending.clamav_start_pending());
        e.runner.clear_calls();
        assert_eq!(pending.reconcile_clamd_limits_at(now).await, None);
        assert_eq!(e.starts(), 0);

        // A composition that fails (overlay removed, clamconf refuses)
        // reports the fault and never starts clamd on its defaults.
        std::fs::remove_file(&e.overlay.paths().rc_conf).expect("rm");
        std::fs::remove_file(e.overlay.paths().overlay_conf()).expect("rm");
        let mut al = Allowlist::default();
        al.parse_file("clamav", "[start]\n[status]\n");
        let fresh = Configctl::new(e.runner.clone(), CTL, Path::new("/nonexistent"), al)
            .with_clamd_rc_probe(SERVICE)
            .with_clamd_limits(e.overlay.clone());
        e.runner
            .on(&["/usr/local/bin/clamconf"], CmdOutput::failed(1, "ERROR"));
        let r = fresh.reconcile_clamd_limits_at(now).await.expect("fault");
        assert!(!r.ok && r.action == "clamd limit overlay", "{r:?}");
        assert_eq!(e.starts(), 0);
    }

    /// Failed starts back off from 2 min doubling up to 30 min; a deferred
    /// tick reports the failure without starting.
    #[tokio::test]
    async fn failed_clamd_starts_back_off() {
        assert_eq!(clamd_start_backoff_delay(1), Duration::from_secs(120));
        assert_eq!(clamd_start_backoff_delay(2), Duration::from_secs(240));
        assert_eq!(clamd_start_backoff_delay(4), Duration::from_secs(960));
        assert_eq!(clamd_start_backoff_delay(5), CLAMD_START_BACKOFF_MAX);
        assert_eq!(clamd_start_backoff_delay(u32::MAX), CLAMD_START_BACKOFF_MAX);
        let e = stopped_clamd().await;
        e.runner.on(
            &[CTL, "clamav", "start"],
            CmdOutput::failed(1, "clamd failed to start"),
        );
        let t0 = Instant::now();
        let r = e.c.reconcile_clamd_limits_at(t0).await.expect("attempted");
        assert!(!r.ok && r.action == "configctl clamav start", "{r:?}");
        assert_eq!(e.starts(), 1);
        // Within the 2 min: deferred, still a failure, no start.
        let r =
            e.c.reconcile_clamd_limits_at(t0 + Duration::from_secs(60))
                .await
                .expect("deferred");
        assert!(
            !r.ok && r.detail.contains("next start in 60 s (backoff)"),
            "{r:?}"
        );
        assert_eq!(e.starts(), 1);
        // After 2 min: attempted again, then 4 min.
        let t1 = t0 + Duration::from_secs(120);
        assert!(!e.c.reconcile_clamd_limits_at(t1).await.expect("again").ok);
        assert_eq!(e.starts(), 2);
        let r =
            e.c.reconcile_clamd_limits_at(t1 + Duration::from_secs(239))
                .await
                .expect("deferred");
        assert!(r.detail.contains("backoff"), "{r:?}");
        assert_eq!(e.starts(), 2);
        assert!(
            !e.c.reconcile_clamd_limits_at(t1 + Duration::from_secs(240))
                .await
                .expect("third")
                .ok
        );
        assert_eq!(e.starts(), 3);
    }

    /// Every start counts: a clamd that passes its start check and dies
    /// before the next tick is not started again at once. The backoff is
    /// reset only once clamd ran with the overlay for the stable window,
    /// or while ClamAV is disabled.
    #[tokio::test]
    async fn clamd_start_backoff_resets_only_after_a_stable_run() {
        let e = stopped_clamd().await;
        e.not_running_then_started();
        let t0 = Instant::now();
        let r = e.c.reconcile_clamd_limits_at(t0).await.expect("1");
        assert!(r.ok, "{r:?}");
        assert_eq!(e.starts(), 1);
        // clamd dies after its verified start (OOM on the database load):
        // the next tick defers the start.
        e.stopped();
        let r =
            e.c.reconcile_clamd_limits_at(t0 + Duration::from_secs(60))
                .await
                .expect("deferred");
        assert!(
            !r.ok && r.detail.contains("next start in 60 s (backoff)"),
            "{r:?}"
        );
        assert_eq!(e.starts(), 1);
        // After 2 min: started again (verified), then 4 min of backoff.
        let t1 = t0 + Duration::from_secs(120);
        e.not_running_then_started();
        assert!(e.c.reconcile_clamd_limits_at(t1).await.expect("2").ok);
        assert_eq!(e.starts(), 2);
        // Seen with the overlay before the stable window: no reset.
        e.runner.on(&[PGREP_BIN, "-l"], CmdOutput::ok(&e.with));
        assert_eq!(
            e.c.reconcile_clamd_limits_at(t1 + Duration::from_secs(60))
                .await,
            None
        );
        e.stopped();
        let r =
            e.c.reconcile_clamd_limits_at(t1 + Duration::from_secs(120))
                .await
                .expect("deferred");
        assert!(r.detail.contains("next start in 120 s (backoff)"), "{r:?}");
        assert_eq!(e.starts(), 2);
        let t2 = t1 + Duration::from_secs(240);
        e.not_running_then_started();
        assert!(e.c.reconcile_clamd_limits_at(t2).await.expect("3").ok);
        assert_eq!(e.starts(), 3);
        // Running with the overlay for the stable window resets it: the
        // next exit is answered at once.
        let t3 = t2 + CLAMD_START_STABLE;
        e.runner.on(&[PGREP_BIN, "-l"], CmdOutput::ok(&e.with));
        assert_eq!(e.c.reconcile_clamd_limits_at(t3).await, None);
        e.not_running_then_started();
        assert!(e.c.reconcile_clamd_limits_at(t3).await.expect("4").ok);
        assert_eq!(e.starts(), 4);
        // A failed start backs off as well; disabling ClamAV resets it.
        e.stopped();
        assert!(
            e.c.reconcile_clamd_limits_at(t3)
                .await
                .expect("deferred")
                .detail
                .contains("backoff")
        );
        e.runner.on(
            &[SERVICE, CLAMD_RC_SERVICE, "enabled"],
            CmdOutput::failed(1, ""),
        );
        assert_eq!(e.c.reconcile_clamd_limits_at(t3).await, None);
        e.runner
            .on(&[SERVICE, CLAMD_RC_SERVICE, "enabled"], CmdOutput::ok(""));
        e.runner.on(
            &[CTL, "clamav", "start"],
            CmdOutput::failed(1, "clamd failed to start"),
        );
        assert!(!e.c.reconcile_clamd_limits_at(t3).await.expect("5").ok);
        assert_eq!(e.starts(), 5);
    }

    /// The reconcile start never races another clamav action: while one
    /// runs the tick is skipped, and a clamd that action started is seen
    /// at the re-check under the lock and left alone.
    #[tokio::test]
    async fn clamd_start_waits_for_other_clamav_actions() {
        use crate::sys::fake::FakeReply;
        let e = stopped_clamd().await;
        let now = Instant::now();
        {
            let _busy = e.c.clamav_action.try_lock().expect("free");
            assert_eq!(e.c.reconcile_clamd_limits_at(now).await, None);
        }
        assert_eq!(e.starts(), 0);
        // Not running at the tick; running once the lock is held.
        e.runner.on_seq(
            &[PGREP_BIN, "-l"],
            vec![
                FakeReply::Output(CmdOutput::failed(1, "")),
                FakeReply::Output(CmdOutput::ok(&e.with)),
            ],
        );
        assert_eq!(e.c.reconcile_clamd_limits_at(now).await, None);
        assert_eq!(e.starts(), 0);
        assert!(e.overlay.fault().is_none());
        // A stop requested meanwhile (it held the lock): not started.
        e.stopped();
        e.runner.on(&[CTL, "clamav", "stop"], CmdOutput::ok("OK\n"));
        let _ =
            e.c.run_and_verify(&ConfigctlAction::new("clamav", "stop", &[]))
                .await;
        assert_eq!(e.c.reconcile_clamd_limits_at(now).await, None);
        assert_eq!(e.starts(), 0);
        // Other services never wait for the clamav lock.
        let _busy = e.c.clamav_action.try_lock().expect("free");
        let r =
            e.c.run_and_verify(&ConfigctlAction::new("proxy", "status", &[]))
                .await;
        assert!(!r.ok, "{r:?}");
    }
}
