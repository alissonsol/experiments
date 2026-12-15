//! Requirements: PRX-001, PRX-005, SEC-002, SEC-003, SEC-004, CACHE-002, CACHE-008, CERT-004, AV-006, UPD-004, REQ-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4262394a-961b-49e4-b26a-fa7a382d7dcd
//!
//! Allowlisted guest file writes (`POST /v1/files`,
//! `vop_contracts::guest::GuestFileWriteRequest`). The controller never
//! names a path: every file is a [`GuestFileTarget`] whose guest path is
//! fixed by the contract (resolved below `[paths] files_root`, `/` in
//! production).
//!
//! Workflow:
//!
//! 1. validate the request (size, SHA-256, mode, content shape) plus the
//!    payload Suricata configuration checks of
//!    [`crate::payload_suricata::validate_config`], and resolve every reload
//!    (built-in per target and the requested `configctl` actions) against
//!    configd's allowlist **before** anything changes;
//! 2. keep the previous content and mode of every target, then write each
//!    file atomically with exactly the requested mode (exclusive `0600`
//!    temporary file, fsync, the probe key's temporary file is given to
//!    group `vopicap`, then the mode, then rename), and read it back to
//!    verify the SHA-256. A file whose content and mode are
//!    already in place is not rewritten (`changed: false`);
//! 3. run the built-in reload of every changed target once, in order
//!    ([`ReloadStep`]), then the requested `configctl` actions;
//! 4. on any failure restore the previous files (or remove files that did
//!    not exist), run the reloads again and report `rolled_back` (UPD-004).
//!
//! Built-in reloads per target:
//!
//! | Targets | Reload |
//! |---|---|
//! | Squid includes and lists | `squid -k parse` (must report no `FATAL`/`ERROR`), then `squid -k reconfigure` (a stopped Squid reads them at its next start) |
//! | network Suricata `threshold.config` | `configctl ids reload` (else `ids restart`) |
//! | payload Suricata files | `service vop_payload_suricata configtest`, `restart`, `status` |
//! | drop policy, verdict versions, probe key, CA fingerprint | `POST /v1/reload` on the `vop-icapd` control socket (icapd re-reads and validates them; the same as its SIGHUP). Only a refused connect (socket missing or nobody listening) counts as "reads them at its next start"; any failure after the connect rolls back |
//! | `icapd.toml` | `service vop_icapd configtest`, `restart`, `status` |
//! | Unbound overrides | `configctl unbound restart` |
//!
//! `vop_icapd` and `vop_payload_suricata` are bundle services that guestd
//! owns: a disabled one is enabled (`/etc/rc.conf.d/<name>`,
//! `<name>_enable="YES"`) before its restart. First boot enables both,
//! but guests provisioned before the payload instance was enabled there
//! never started it (live OPNsense 26.7: `suricata_payload` "not running
//! (no pidfile)", because the restart was skipped as "not enabled").
//! [`GuestFiles::reconcile_bundle_services`] (a guestd background task)
//! also starts a configured but stopped instance, so an unchanged file
//! set still converges. It never waits for the apply lock (a tick during
//! a `/v1/files` apply is skipped), and a service whose enable or start
//! failed is retried with an exponential backoff (one tick, then 2, 4, ...
//! up to [`BACKOFF_MAX_TICKS`] ticks, i.e. 60 s doubling to 30 min); the
//! backoff resets on success and when a new file set for the service is
//! delivered. A deferred tick still returns the last failure. The start
//! itself runs under the apply lock, so it never overlaps a delivery's
//! `configtest`/`restart` of the same rc script; the backoff bounds how
//! often a failing start can delay a delivery.
//!
//! The probe key must be group-readable (`0640`): `vop-icapd` runs as
//! `vopicap` and reads it through the group; a mode without `0o040` is
//! rejected before anything changes. Content is never logged; the probe
//! key is secret.

use crate::config::GuestdConfig;
use crate::configctl::Configctl;
use crate::error::GuestdError;
use crate::sys::{Cmd, CmdOutput, CommandRunner, ControlRequest, HostOps, IcapdControl, SysError};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use vop_contracts::guest::{
    ConfigctlAction, GuestContractError, GuestFileTarget, GuestFileWriteRequest,
    GuestFileWriteResult, GuestFileWritten, ReloadResult,
};

/// rc.d name of the payload Suricata instance.
pub const RC_PAYLOAD_SURICATA: &str = crate::payload_suricata::RC_NAME;
/// rc.d name of `vop-icapd`.
pub const RC_ICAPD: &str = "vop_icapd";
/// `vop-icapd` control path that re-reads its state files.
pub const ICAPD_RELOAD_PATH: &str = "/v1/reload";
/// Group that must be able to read the probe key (`vop-icapd`).
pub const PROBE_KEY_GROUP: &str = crate::probe_arm::ICAPD_GROUP;
/// Timeout of `squid -k parse|reconfigure`.
pub const SQUID_TIMEOUT: Duration = Duration::from_secs(120);
/// Timeout of `service <name> <verb>` (payload Suricata loads the whole
/// rule set on `configtest` and `restart`).
pub const RC_TIMEOUT: Duration = Duration::from_secs(300);
/// rc.conf.d directory (below `[paths] files_root`) of the bundle services.
pub const RC_CONF_D: &str = "/etc/rc.conf.d";
/// Bundle services guestd enables and keeps running once their
/// configuration file exists.
pub const BUNDLE_SERVICES: [(&str, GuestFileTarget); 2] = [
    (RC_ICAPD, GuestFileTarget::IcapdConfig),
    (RC_PAYLOAD_SURICATA, GuestFileTarget::PayloadSuricataYaml),
];
/// Longest retry interval of a failing bundle service, in reconcile ticks
/// (60 s each: 30 min).
pub const BACKOFF_MAX_TICKS: u32 = 30;
/// Timeout of the icapd reload call.
pub const ICAPD_RELOAD_TIMEOUT: Duration = Duration::from_secs(30);

/// Reload run after a target changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReloadStep {
    /// `squid -k parse`, then `squid -k reconfigure`.
    Squid,
    /// A verified configd action.
    Configctl(ConfigctlAction),
    /// `service <name> configtest|restart|status` when the service is
    /// enabled.
    RcRestart(&'static str),
    /// `vop-icapd` re-reads its state files (control socket).
    IcapdReload,
}

impl ReloadStep {
    /// Display form used in [`ReloadResult::action`].
    pub fn label(&self) -> String {
        match self {
            ReloadStep::Squid => "squid -k reconfigure".into(),
            ReloadStep::Configctl(a) => a.command_line(),
            ReloadStep::RcRestart(name) => format!("service {name} restart"),
            ReloadStep::IcapdReload => format!("vop-icapd {ICAPD_RELOAD_PATH}"),
        }
    }
}

/// The built-in reload of `target`. Actions that depend on configd are
/// resolved against its allowlist (a missing action is a compatibility
/// conflict, REQ-005).
pub fn reload_for(
    target: GuestFileTarget,
    configctl: &Configctl,
) -> Result<ReloadStep, GuestdError> {
    use GuestFileTarget as T;
    let step = match target {
        T::SquidVopInclude
        | T::SquidNoInspectSni
        | T::SquidCacheInclude
        | T::SquidSignedUrlList => ReloadStep::Squid,
        T::SuricataThreshold => {
            let verb = if configctl.has("ids", &["reload"]) {
                "reload"
            } else {
                "restart"
            };
            ReloadStep::Configctl(ConfigctlAction::new("ids", verb, &[]))
        }
        T::PayloadSuricataThreshold | T::PayloadSuricataYaml | T::PayloadSuricataRules => {
            ReloadStep::RcRestart(RC_PAYLOAD_SURICATA)
        }
        T::IcapdDropPolicy | T::VerdictVersions | T::ProbeKey | T::CaFingerprint => {
            ReloadStep::IcapdReload
        }
        T::IcapdConfig => ReloadStep::RcRestart(RC_ICAPD),
        T::UnboundOverrides => {
            ReloadStep::Configctl(ConfigctlAction::new("unbound", "restart", &[]))
        }
    };
    if let ReloadStep::Configctl(a) = &step {
        configctl.check(a)?;
    }
    Ok(step)
}

/// Group a target's file is given to (besides root ownership).
pub fn group_for(target: GuestFileTarget) -> Option<&'static str> {
    (target == GuestFileTarget::ProbeKey).then_some(PROBE_KEY_GROUP)
}

/// `FATAL` / `ERROR` lines of `squid -k parse` output.
pub fn squid_parse_errors(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| l.contains("FATAL") || l.contains("ERROR:") || l.starts_with("ERROR"))
        .map(str::to_owned)
        .collect()
}

/// True when every `squid -k parse` error only says that os-squid's SSL-bump
/// CA is not generated yet: `unable to load certificate file '<path>'` for a
/// `[trust] squid_ca_files` path that does not exist, and the resulting
/// `No valid signing certificate configured for HTTPS_port` fatal. os-squid
/// writes that file (`/var/squid/ssl/ca.pem`, `scripts/proxy/setup.sh`) only
/// when the proxy starts, but the include's IPv6 gateway `https_port`
/// listeners name it (`vop_proxy::squid_conf::BUMP_CERT_PATH`), so the very
/// first `guest-files` delivery runs before it exists (live OPNsense 26.7,
/// stage 6). Squid reports this only after it has processed every
/// configuration line, so any other parse error is still reported.
pub fn only_bump_ca_missing(errors: &[String], bump_cas: &[PathBuf]) -> bool {
    const LOAD: &str = "unable to load certificate file '";
    let mut missing = 0usize;
    for e in errors {
        if let Some(rest) = e.split_once(LOAD).map(|(_, r)| r) {
            let Some((path, _)) = rest.split_once('\'') else {
                return false;
            };
            let path = Path::new(path);
            if !bump_cas.iter().any(|c| c == path) || path.exists() {
                return false;
            }
            missing += 1;
        } else if !e.contains("No valid signing certificate configured for HTTPS_port") {
            return false;
        }
    }
    missing > 0
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Previous state of a target.
#[derive(Clone)]
struct Previous {
    content: Vec<u8>,
    mode: u32,
}

/// Reads a regular file without following a symlink in the last component.
/// A symlink or other non-regular file is reported as absent (it is never
/// read, so a link planted in a shared directory cannot leak a file into
/// a rollback copy).
fn read_regular(path: &Path) -> Result<Option<Previous>, GuestdError> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(GuestdError::io(path, e)),
    };
    if !meta.is_file() {
        tracing::warn!(path = %path.display(), "not a regular file; it is replaced");
        return Ok(None);
    }
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| GuestdError::io(path, e))?;
    let mut content = Vec::new();
    f.read_to_end(&mut content)
        .map_err(|e| GuestdError::io(path, e))?;
    Ok(Some(Previous {
        content,
        mode: meta.permissions().mode() & 0o777,
    }))
}

/// One file changed by the current request.
struct Written {
    target: GuestFileTarget,
    path: PathBuf,
    previous: Option<Previous>,
}

/// Retry state of a bundle service whose enable or start failed.
#[derive(Debug, Clone)]
struct StartBackoff {
    /// Consecutive failed attempts.
    failures: u32,
    /// Reconcile ticks still to skip.
    skip: u32,
    /// The last failure.
    last: ReloadResult,
}

/// Ticks to skip after `failures` consecutive failures: the retry
/// interval doubles from one tick up to [`BACKOFF_MAX_TICKS`].
fn backoff_ticks(failures: u32) -> u32 {
    1u32.checked_shl(failures.saturating_sub(1))
        .unwrap_or(u32::MAX)
        .min(BACKOFF_MAX_TICKS)
        - 1
}

/// Allowlisted guest file writer.
pub struct GuestFiles {
    cfg: Arc<GuestdConfig>,
    runner: Arc<dyn CommandRunner>,
    configctl: Arc<Configctl>,
    host: Arc<dyn HostOps>,
    icapd: Arc<dyn IcapdControl>,
    serial: tokio::sync::Mutex<()>,
    backoff: Mutex<HashMap<&'static str, StartBackoff>>,
}

impl std::fmt::Debug for GuestFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuestFiles")
            .field("files_root", &self.cfg.paths.files_root)
            .finish_non_exhaustive()
    }
}

impl GuestFiles {
    /// Creates the writer.
    pub fn new(
        cfg: Arc<GuestdConfig>,
        runner: Arc<dyn CommandRunner>,
        configctl: Arc<Configctl>,
        host: Arc<dyn HostOps>,
        icapd: Arc<dyn IcapdControl>,
    ) -> GuestFiles {
        GuestFiles {
            cfg,
            runner,
            configctl,
            host,
            icapd,
            serial: tokio::sync::Mutex::new(()),
            backoff: Mutex::new(HashMap::new()),
        }
    }

    /// Where `target` lives.
    pub fn path_of(&self, target: GuestFileTarget) -> PathBuf {
        self.cfg.paths.guest_file(target)
    }

    /// Validation beyond the contract: the payload Suricata configuration
    /// must have the properties design 14.3 requires.
    fn check_content(req: &GuestFileWriteRequest) -> Result<(), GuestdError> {
        for f in &req.files {
            if group_for(f.target).is_some() && f.mode & 0o040 == 0 {
                return Err(GuestdError::Contract(
                    GuestContractError::InvalidFileWrite {
                        target: f.target.as_str().to_owned(),
                        reason: format!(
                            "mode {:o} lacks group read; vop-icapd reads this file as group {PROBE_KEY_GROUP} (use 640)",
                            f.mode
                        ),
                    },
                ));
            }
            if f.target == GuestFileTarget::PayloadSuricataYaml {
                let issues =
                    crate::payload_suricata::validate_config(&String::from_utf8_lossy(&f.content));
                if !issues.is_empty() {
                    return Err(GuestdError::Contract(
                        GuestContractError::InvalidFileWrite {
                            target: f.target.as_str().to_owned(),
                            reason: issues.join("; "),
                        },
                    ));
                }
            }
        }
        Ok(())
    }

    /// `POST /v1/files`.
    pub async fn write(
        &self,
        req: &GuestFileWriteRequest,
    ) -> Result<GuestFileWriteResult, GuestdError> {
        req.validate()?;
        Self::check_content(req)?;
        let mut steps_by_target = Vec::with_capacity(req.files.len());
        for f in &req.files {
            steps_by_target.push((f.target, reload_for(f.target, &self.configctl)?));
        }
        for a in &req.reloads {
            self.configctl.check(a)?;
        }
        let _guard = self.serial.lock().await;

        let mut written: Vec<Written> = Vec::new();
        let mut results = Vec::with_capacity(req.files.len());
        for f in &req.files {
            let path = self.path_of(f.target);
            match self.write_one(f, &path) {
                Ok((changed, previous)) => {
                    if changed {
                        written.push(Written {
                            target: f.target,
                            path,
                            previous,
                        });
                    }
                    results.push(GuestFileWritten {
                        target: f.target,
                        sha256: f.sha256.clone(),
                        changed,
                    });
                }
                Err(e) => {
                    tracing::error!(target = %f.target, error = %e, "guest file write failed; restoring");
                    self.restore(&written);
                    return Err(e);
                }
            }
        }
        for w in &written {
            tracing::info!(target = %w.target, "guest file written");
            if let Some((name, _)) = BUNDLE_SERVICES.iter().find(|(_, t)| *t == w.target) {
                self.backoff_reset(name);
            }
        }

        let mut steps: Vec<ReloadStep> = Vec::new();
        for (target, step) in steps_by_target {
            if written.iter().any(|w| w.target == target) && !steps.contains(&step) {
                steps.push(step);
            }
        }
        let mut reloads = Vec::new();
        let mut failed = false;
        for step in &steps {
            let r = self.run_step(step).await;
            failed = !r.ok;
            reloads.push(r);
            if failed {
                break;
            }
        }
        if !failed {
            for a in &req.reloads {
                let r = self.configctl.run_and_verify(a).await;
                failed = !r.ok;
                reloads.push(r);
                if failed {
                    break;
                }
            }
        }
        if !failed {
            return Ok(GuestFileWriteResult {
                applied: true,
                files: results,
                reloads,
                rolled_back: false,
            });
        }
        tracing::error!("guest file reload failed; restoring the previous files");
        self.restore(&written);
        for step in &steps {
            let r = self.run_step(step).await;
            if !r.ok {
                tracing::error!(action = %r.action, detail = %r.detail, "reload after restore failed");
            }
        }
        for a in &req.reloads {
            let r = self.configctl.run_and_verify(a).await;
            if !r.ok {
                tracing::error!(action = %r.action, detail = %r.detail, "reload after restore failed");
            }
        }
        Ok(GuestFileWriteResult {
            applied: false,
            files: results,
            reloads,
            rolled_back: true,
        })
    }

    /// Writes one file; returns whether it changed and its previous state.
    fn write_one(
        &self,
        f: &vop_contracts::guest::GuestFileWrite,
        path: &Path,
    ) -> Result<(bool, Option<Previous>), GuestdError> {
        let previous = read_regular(path)?;
        let group = group_for(f.target);
        if let Some(p) = &previous
            && p.mode == f.mode
            && sha256_hex(&p.content) == f.sha256
        {
            // Unchanged; still make sure the reader can open it.
            if let Some(g) = group {
                self.host.chown(path, None, Some(g))?;
            }
            return Ok((false, previous));
        }
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| GuestdError::io(dir, e))?;
        }
        let undo = |e: GuestdError| {
            self.restore_one(f.target, path, previous.as_ref());
            e
        };
        // Every failure here happens before the rename: `path` is untouched.
        self.write_with_group(f.target, path, &f.content, f.mode)
            .map_err(|e| match (group, e) {
                (Some(g), GuestdError::Sys(e)) => {
                    GuestdError::Unavailable(format!("{} not readable by group {g}: {e}", f.target))
                }
                (_, e) => e,
            })?;
        let back = read_regular(path).map_err(undo)?;
        if back.as_ref().map(|b| sha256_hex(&b.content)) != Some(f.sha256.clone()) {
            return Err(undo(GuestdError::Conflict(format!(
                "{}: content changed while it was written",
                f.target
            ))));
        }
        Ok((true, previous))
    }

    /// Atomic write; a target with a group gets it on the `0600` temporary
    /// file before the mode and the rename (no window in which the
    /// directory's inherited group could read a secret).
    fn write_with_group(
        &self,
        target: GuestFileTarget,
        path: &Path,
        data: &[u8],
        mode: u32,
    ) -> Result<(), GuestdError> {
        match group_for(target) {
            Some(g) => crate::apply::atomic_write_exact_with(path, data, mode, &|tmp| {
                self.host
                    .chown(tmp, None, Some(g))
                    .map_err(GuestdError::from)
            }),
            None => crate::apply::atomic_write_exact(path, data, mode),
        }
    }

    fn restore_one(&self, target: GuestFileTarget, path: &Path, previous: Option<&Previous>) {
        let r = match previous {
            Some(p) => self.write_with_group(target, path, &p.content, p.mode),
            None => match std::fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(GuestdError::io(path, e)),
            },
        };
        if let Err(e) = r {
            tracing::error!(target = %target, error = %e, "restoring a guest file failed");
        }
    }

    fn restore(&self, written: &[Written]) {
        for w in written.iter().rev() {
            self.restore_one(w.target, &w.path, w.previous.as_ref());
        }
    }

    async fn run(
        &self,
        program: &str,
        args: &[&str],
        timeout: Duration,
    ) -> Result<CmdOutput, SysError> {
        self.runner
            .run(&Cmd::new(program, args)?.with_timeout(timeout))
            .await
    }

    /// Runs one reload step.
    pub async fn run_step(&self, step: &ReloadStep) -> ReloadResult {
        let action = step.label();
        let (ok, detail) = match step {
            ReloadStep::Squid => self.squid_reconfigure().await,
            ReloadStep::Configctl(a) => return self.configctl.run_and_verify(a).await,
            ReloadStep::RcRestart(name) => self.rc_restart(name).await,
            ReloadStep::IcapdReload => self.icapd_reload().await,
        };
        if !ok {
            tracing::warn!(%action, %detail, "reload failed");
        }
        ReloadResult { action, ok, detail }
    }

    async fn squid_reconfigure(&self) -> (bool, String) {
        let squid = self.cfg.bins.squid.as_str();
        let parse = match self.run(squid, &["-k", "parse"], SQUID_TIMEOUT).await {
            Ok(o) => o,
            Err(e) => return (false, format!("squid -k parse: {e}")),
        };
        let errors = squid_parse_errors(&format!("{}\n{}", parse.stdout, parse.stderr));
        if !errors.is_empty() && only_bump_ca_missing(&errors, &self.cfg.trust.squid_ca_files) {
            // Squid cannot run its SSL-bump listeners without that CA either;
            // the next `proxy start|restart` generates it, starts Squid with
            // these files and runs the effective-configuration check.
            tracing::info!("squid include parsed; os-squid's bump CA is not generated yet");
            return (
                true,
                "parsed; os-squid's SSL-bump CA is not generated yet, squid reads the files at its next start".into(),
            );
        }
        if !parse.success() || !errors.is_empty() {
            let first = errors.first().cloned().unwrap_or_else(|| parse.detail());
            return (false, format!("squid -k parse: {first}"));
        }
        match self.run(squid, &["-k", "reconfigure"], SQUID_TIMEOUT).await {
            Ok(o) if o.success() => (true, "parsed and reconfigured".into()),
            Ok(o) if squid_not_running(&format!("{}\n{}", o.stdout, o.stderr)) => (
                true,
                "parsed; squid is not running and reads the files at its next start".into(),
            ),
            Ok(o) => (false, format!("squid -k reconfigure: {}", o.detail())),
            Err(e) => (false, format!("squid -k reconfigure: {e}")),
        }
    }

    /// Enables a bundle service that is not enabled (`<files_root>/etc/
    /// rc.conf.d/<name>`). `Ok(true)` if it was enabled by this call.
    async fn ensure_enabled(&self, name: &str) -> Result<bool, String> {
        let service = self.cfg.bins.service.as_str();
        match self.run(service, &[name, "enabled"], RC_TIMEOUT).await {
            Ok(o) if o.success() => return Ok(false),
            Ok(_) => {}
            Err(e) => return Err(format!("service {name} enabled: {e}")),
        }
        if !BUNDLE_SERVICES.iter().any(|(n, _)| *n == name) {
            return Err(format!("{name} is not enabled"));
        }
        let dir = self
            .cfg
            .paths
            .files_root
            .join(RC_CONF_D.trim_start_matches('/'));
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let line =
            format!("# Enabled by vop-guestd (vOPNsense bundle service).\n{name}_enable=\"YES\"\n");
        crate::apply::atomic_write_exact(&dir.join(name), line.as_bytes(), 0o644)
            .map_err(|e| e.to_string())?;
        match self.run(service, &[name, "enabled"], RC_TIMEOUT).await {
            Ok(o) if o.success() => {
                tracing::info!(service = name, "bundle service enabled");
                Ok(true)
            }
            Ok(o) => Err(format!(
                "{name} is still not enabled after writing rc.conf.d: {}",
                o.detail()
            )),
            Err(e) => Err(format!("service {name} enabled: {e}")),
        }
    }

    /// Enables (if needed) and starts every bundle service whose
    /// configuration file exists but which is not running (guestd
    /// background task; the first run is at start-up). Services without a
    /// configuration are left alone: the controller has not delivered it
    /// yet. Returns one result per service acted upon.
    pub async fn reconcile_bundle_services(&self) -> Vec<ReloadResult> {
        let Ok(_guard) = self.serial.try_lock() else {
            tracing::debug!("guest file apply in progress; bundle services wait for the next tick");
            return Vec::new();
        };
        let service = self.cfg.bins.service.clone();
        let mut out = Vec::new();
        for (name, target) in BUNDLE_SERVICES {
            if !self.path_of(target).is_file() {
                continue;
            }
            if let Some(deferred) = self.backoff_deferred(name) {
                out.push(deferred);
                continue;
            }
            let enabled = match self.ensure_enabled(name).await {
                Ok(e) => e,
                Err(detail) => {
                    let r = ReloadResult {
                        action: format!("service {name} enable"),
                        ok: false,
                        detail,
                    };
                    self.backoff_failed(name, &r);
                    out.push(r);
                    continue;
                }
            };
            let running = matches!(
                self.run(&service, &[name, "status"], RC_TIMEOUT).await,
                Ok(o) if o.success()
            );
            if running {
                self.backoff_reset(name);
                if enabled {
                    out.push(ReloadResult {
                        action: format!("service {name} enable"),
                        ok: true,
                        detail: "enabled; already running".into(),
                    });
                }
                continue;
            }
            let (ok, detail) = match self.run(&service, &[name, "start"], RC_TIMEOUT).await {
                Ok(o) if o.success() => (true, "configured but stopped: started".to_owned()),
                Ok(o) => (false, format!("service {name} start: {}", o.detail())),
                Err(e) => (false, format!("service {name} start: {e}")),
            };
            let r = ReloadResult {
                action: format!("service {name} start"),
                ok,
                detail,
            };
            if ok {
                tracing::info!(service = name, "bundle service started");
                self.backoff_reset(name);
            } else {
                self.backoff_failed(name, &r);
            }
            out.push(r);
        }
        out
    }

    fn backoff_map(&self) -> std::sync::MutexGuard<'_, HashMap<&'static str, StartBackoff>> {
        self.backoff
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The last failure of `name` when this tick is skipped by its backoff.
    fn backoff_deferred(&self, name: &str) -> Option<ReloadResult> {
        let mut map = self.backoff_map();
        let b = map.get_mut(name).filter(|b| b.skip > 0)?;
        b.skip -= 1;
        Some(ReloadResult {
            detail: format!(
                "{}; next attempt in {} reconcile tick(s) (backoff after {} failure(s))",
                b.last.detail,
                b.skip + 1,
                b.failures
            ),
            ..b.last.clone()
        })
    }

    fn backoff_failed(&self, name: &'static str, r: &ReloadResult) {
        let mut map = self.backoff_map();
        let failures = map.get(name).map_or(0, |b| b.failures).saturating_add(1);
        let skip = backoff_ticks(failures);
        tracing::warn!(
            service = name,
            detail = %r.detail,
            failures,
            retry_in_ticks = skip + 1,
            "bundle service not started; retrying with backoff"
        );
        map.insert(
            name,
            StartBackoff {
                failures,
                skip,
                last: r.clone(),
            },
        );
    }

    fn backoff_reset(&self, name: &str) {
        self.backoff_map().remove(name);
    }

    async fn rc_restart(&self, name: &str) -> (bool, String) {
        let service = self.cfg.bins.service.as_str();
        if let Err(detail) = self.ensure_enabled(name).await {
            return (false, detail);
        }
        for verb in ["configtest", "restart", "status"] {
            match self.run(service, &[name, verb], RC_TIMEOUT).await {
                Ok(o) if o.success() => {}
                Ok(o) => return (false, format!("service {name} {verb}: {}", o.detail())),
                Err(e) => return (false, format!("service {name} {verb}: {e}")),
            }
        }
        (true, "configtest passed, restarted and running".into())
    }

    async fn icapd_reload(&self) -> (bool, String) {
        let req = ControlRequest {
            method: "POST".into(),
            path: ICAPD_RELOAD_PATH.into(),
            body: None,
            timeout: Some(ICAPD_RELOAD_TIMEOUT),
        };
        let resp = match self.icapd.call(req).await {
            Ok(r) => r,
            Err(SysError::NotRunning(e)) => {
                return (
                    true,
                    format!("vop-icapd is not running ({e}); it reads the files at its next start"),
                );
            }
            Err(e) => return (false, format!("vop-icapd reload: {e}")),
        };
        if resp.status != 200 {
            let body: String = String::from_utf8_lossy(&resp.body)
                .chars()
                .take(200)
                .collect();
            return (
                false,
                format!("vop-icapd reload returned {}: {body}", resp.status),
            );
        }
        match serde_json::from_slice::<IcapdReloadReport>(&resp.body) {
            Ok(r) if r.ok => (true, "vop-icapd reloaded".into()),
            Ok(r) => (
                false,
                format!("vop-icapd rejected the files: {}", r.errors.join("; ")),
            ),
            Err(e) => (false, format!("vop-icapd reload: malformed answer: {e}")),
        }
    }
}

/// The part of `vop-icapd`'s `POST /v1/reload` answer guestd checks.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct IcapdReloadReport {
    /// Every present state file is valid.
    pub ok: bool,
    /// Problems found.
    #[serde(default)]
    pub errors: Vec<String>,
}

/// True if `squid -k reconfigure` failed only because no Squid runs:
/// "No running copy" (older Squid) or, live 26.7 with Squid 7.7, "FATAL:
/// failed to open /var/run/squid/squid.pid: (2) No such file or
/// directory".
pub fn squid_not_running(output: &str) -> bool {
    output.contains("No running copy")
        || output.lines().any(|l| {
            l.contains("failed to open") && l.contains("squid.pid") && l.contains("No such file")
        })
}

#[cfg(test)]
mod tests;
