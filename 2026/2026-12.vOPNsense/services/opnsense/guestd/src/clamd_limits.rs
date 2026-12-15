//! Requirements: AV-001, AV-002, AV-004, SEC-005, REQ-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425bfbec-ac14-4728-9b65-bce59424b03d
//!
//! Enforcement of the approved clamd limits on OPNsense 26.7 (design 17.1,
//! 17.2). The os-clamav 1.8.1 model and its `clamd.conf` template have no
//! `StreamMaxLength`, `MaxEmbeddedPE`, `MaxScanTime` or `AlertExceedsMax`,
//! so configd alone leaves clamd at its defaults for them (live OPNsense
//! 26.7 finding; without `AlertExceedsMax` a limit hit is a silent clean).
//! clamd.conf has no include directive, and every configd template reload
//! (GUI save, firmware or plugin update) rewrites `/usr/local/etc/clamd.conf`,
//! so editing that file would be undone without notice.
//!
//! guestd therefore owns a **composed configuration** next to it:
//!
//! 1. the approved limits come from the `[clamav]` table of the
//!    controller-rendered `icapd.toml` (the same values vop-icapd uses;
//!    `AlertExceedsMax` is always `yes`);
//! 2. [`compose`] takes os-clamav's rendered `clamd.conf`, drops its lines
//!    for the eight limit directives and the four file-log directives and
//!    appends them with the approved values and guestd's log settings
//!    ([`ClamdLog`]);
//! 3. the result is written to a staging directory and checked with
//!    `clamconf -c <staging dir>` (fixed argv): clamconf must parse it and
//!    show every limit with the approved value and the log settings
//!    ([`check_clamconf`]); only then is it renamed to
//!    `/usr/local/vopnsense/etc/clamav/clamd.conf`;
//! 4. `/usr/local/etc/rc.conf.d/clamav_clamd` sets
//!    `clamav_clamd_flags="-c <composed file>"`. rc.subr reads
//!    `/usr/local/etc/rc.conf.d/<name>` after `/etc/rc.conf.d/<name>`
//!    (where os-clamav writes its enable switch), and no package owns that
//!    file, so every start of clamd through its rc script (configd,
//!    boot, firmware updates) uses the composed file. A clamd started
//!    after a template reload but before guestd recomposed runs with the
//!    previous composed file, never with clamd's defaults.
//!
//! **clamd's log file.** os-clamav's template logs through syslog only
//! (`LogSyslog yes`, OPNsense's `/var/log/clamav/clamav_<date>.log`), so
//! the file guestd streams to the controller (`[logs] clamd`,
//! [`StreamSource::Clamd`](vop_contracts::guest::StreamSource)) never
//! existed on 26.7 (live runs 9-11). The composed file therefore also sets
//! `LogFile` = that path, `LogTime yes`, `LogFileMaxSize`
//! [`LOG_FILE_MAX_SIZE`] and `LogRotate yes`; `LogSyslog` stays as rendered
//! so OPNsense's log view keeps working. clamd (ClamAV 1.5) renames a log
//! that grew past `LogFileMaxSize` to `<LogFile>-<timestamp>` and reopens
//! the path (the stream's tailer follows the new inode); it never deletes
//! the renamed files, so guestd keeps the newest [`LOG_ROTATED_KEEP`] of
//! them ([`ClamdLimitOverlay::ensure`]). clamd exits when it cannot open
//! its `LogFile` ("Can't initialize the internal logger"), so guestd makes
//! the log usable for `User clamav` before every composition
//! ([`ClamdLimitOverlay::with_host`]): a missing log directory is created
//! (mode 0755); a log directory owned by guestd's own user (root in
//! production: created now, or a root-owned directory the package left)
//! gets the log file (created with mode 0640 when missing) and then itself
//! chowned to `clamav:clamav` through [`HostOps::chown`], so clamd can
//! create, append to and rotate (rename in the directory) its log. A
//! directory owned by another user (expected: the FreeBSD
//! `security/clamav` package's `clamav`; to be confirmed live,
//! `clamd-log-file` lists it with `ls -ld`) is left alone: guestd never
//! chowns a path inside a directory another user can write (a symlink
//! planted there would redirect the chown). The log directives are then
//! always composed; a log directory that cannot be made or handed over is
//! a composition fault (the previous composed file stays), never a silent
//! syslog-only composition that a later recomposition would turn into a
//! clamd restart. Without a [`HostOps`] (not wired) the directives are
//! composed only while the log directory exists.
//!
//! A clamd that rc, the GUI or configd started and that exited (for
//! example because it could not open its `LogFile`) is started again by
//! the reconcile task through `configctl clamav start` while the operator
//! keeps ClamAV enabled, with an exponential backoff between starts: every
//! start guestd issues counts, and the backoff resets only after clamd has
//! stayed up for `CLAMD_START_STABLE`
//! ([`crate::configctl::Configctl::reconcile_clamd_limits`]); health
//! reports clamd down (fail closed) until it runs with the overlay.
//!
//! The overlay is applied before every `configctl clamav start|restart`
//! ([`crate::configctl::Configctl::with_clamd_limits`]); after the start
//! the running clamd's argument list (`pgrep -l -f -F <pidfile> clamd`)
//! must name the composed file as its **last** configuration-file
//! argument (clamd uses the last `-c`/`--config-file`). A guestd
//! background task ([`crate::configctl::Configctl::reconcile_clamd_limits`])
//! recomposes after template reloads and restarts a clamd that runs
//! without it. [`ClamdLimitOverlay::ensure`] is serialized (the reconcile
//! task and a controller-triggered clamd start share one staging file).
//!
//! Faults are kept for `/v1/health`, which then reports clamd as not
//! running, so AV inspection fails closed (FAIL-002). There are two
//! independent sources:
//!
//! * the **composition fault** (limits unreadable, clamconf refusal,
//!   foreign rc.conf.d file), owned by [`ClamdLimitOverlay::ensure`];
//! * the **runtime fault** (a clamd that runs without the current overlay,
//!   or one whose arguments cannot be read), set from an observation of the
//!   running clamd ([`ClamdLimitOverlay::observe`]). Only an observed clamd
//!   with the overlay, or no clamd at all, clears it; a successful
//!   composition never does, so a failed restart of a clamd on its
//!   default limits keeps clamd reported down.

use crate::sys::{Cmd, CommandRunner, HostOps};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// os-clamav's rendered clamd configuration.
pub const BASE_CONF: &str = "/usr/local/etc/clamd.conf";
/// Directory of the composed configuration (clamconf reads `clamd.conf`
/// from a directory).
pub const OVERLAY_DIR: &str = "/usr/local/vopnsense/etc/clamav";
/// Staging directory checked by clamconf before the rename.
pub const STAGING_DIR: &str = "/usr/local/vopnsense/etc/clamav.check";
/// rc.conf.d file read by the `clamav_clamd` rc script after
/// `/etc/rc.conf.d/clamav_clamd`.
pub const RC_CONF: &str = "/usr/local/etc/rc.conf.d/clamav_clamd";
/// clamd pid file (FreeBSD `security/clamav`, os-clamav template).
pub const CLAMD_PIDFILE: &str = "/var/run/clamav/clamd.pid";
/// First line of every file guestd writes here.
pub const MARKER: &str = "# Written by vop-guestd (vOPNsense AV-002 clamd limits); do not edit.";
/// Timeout of `clamconf` and `pgrep`.
pub const CHECK_TIMEOUT: Duration = Duration::from_secs(60);
/// Observations of a just-started clamd before its arguments count as
/// unverifiable (the rc script may return before the pid file exists).
pub const SETTLE_ATTEMPTS: u32 = 10;
/// Pause between those observations.
pub const SETTLE_DELAY: Duration = Duration::from_secs(1);
/// Longest fault detail kept.
const MAX_DETAIL: usize = 1024;
/// clamd's `LogFileMaxSize` (bytes): the log is rotated by clamd itself
/// (`LogRotate yes`) when it grows past this size. Without it clamd's
/// default (1 MiB) applies.
pub const LOG_FILE_MAX_SIZE: u64 = 16 * 1024 * 1024;
/// Rotated clamd logs (`<LogFile>-<timestamp>`) guestd keeps; older ones
/// are removed, so the clamd log uses at most
/// `(LOG_ROTATED_KEEP + 1) * LOG_FILE_MAX_SIZE` bytes (plus one line).
pub const LOG_ROTATED_KEEP: usize = 4;
/// Owner and group clamd runs as (`User clamav` in os-clamav's template):
/// the clamd log directory and file guestd hands over are chowned to it.
pub const CLAMD_USER: &str = "clamav";
/// Mode of a clamd log directory guestd creates.
pub const LOG_DIR_MODE: u32 = 0o755;
/// Mode of a clamd log file guestd creates.
pub const LOG_FILE_MODE: u32 = 0o640;
/// The file-log directives [`compose`] owns (dropped from the base).
const LOG_DIRECTIVES: [&str; 4] = ["LogFile", "LogTime", "LogFileMaxSize", "LogRotate"];

/// The approved clamd limits (`icapd.toml` `[clamav]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClamdLimits {
    /// `StreamMaxLength` in bytes.
    pub stream_max_length: u64,
    /// `MaxScanSize` in bytes.
    pub max_scan_size: u64,
    /// `MaxFileSize` in bytes.
    pub max_file_size: u64,
    /// `MaxRecursion`.
    pub max_recursion: u64,
    /// `MaxFiles`.
    pub max_files: u64,
    /// `MaxEmbeddedPE` in bytes.
    pub max_embedded_pe: u64,
    /// `MaxScanTime` in milliseconds.
    pub max_scan_time_ms: u64,
}

/// `icapd.toml` `[clamav]` keys, in [`ClamdLimits`] field order.
const KEYS: [&str; 7] = [
    "stream_max_length",
    "max_scan_size",
    "max_file_size",
    "max_recursion",
    "max_files",
    "max_embedded_pe",
    "max_scan_time_ms",
];

impl ClamdLimits {
    /// The clamd directives and values guestd enforces (including
    /// `AlertExceedsMax yes`).
    pub fn directives(&self) -> Vec<(&'static str, String)> {
        vec![
            ("StreamMaxLength", self.stream_max_length.to_string()),
            ("MaxScanSize", self.max_scan_size.to_string()),
            ("MaxFileSize", self.max_file_size.to_string()),
            ("MaxRecursion", self.max_recursion.to_string()),
            ("MaxFiles", self.max_files.to_string()),
            ("MaxEmbeddedPE", self.max_embedded_pe.to_string()),
            ("MaxScanTime", self.max_scan_time_ms.to_string()),
            ("AlertExceedsMax", "yes".to_owned()),
        ]
    }
}

/// clamd's file log as guestd composes it: the path guestd streams
/// (`[logs] clamd`) and clamd's own rotation size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClamdLog {
    /// `LogFile` (absolute, as clamd sees it).
    pub file: PathBuf,
    /// `LogFileMaxSize` in bytes.
    pub max_size: u64,
}

impl ClamdLog {
    /// The log at `file` rotating at [`LOG_FILE_MAX_SIZE`].
    pub fn new(file: &Path) -> ClamdLog {
        ClamdLog {
            file: file.to_path_buf(),
            max_size: LOG_FILE_MAX_SIZE,
        }
    }

    /// The clamd directives and values (in [`LOG_DIRECTIVES`] order).
    pub fn directives(&self) -> Vec<(&'static str, String)> {
        vec![
            ("LogFile", self.file.display().to_string()),
            ("LogTime", "yes".to_owned()),
            ("LogFileMaxSize", self.max_size.to_string()),
            ("LogRotate", "yes".to_owned()),
        ]
    }
}

/// Reads the `[clamav]` table of `icapd.toml`. `Ok(None)` when the file
/// has no such table (nothing approved yet); an incomplete or malformed
/// table is an error. Only that table is read: the rest of the file is
/// vop-icapd's.
pub fn limits_from_icapd_toml(text: &str) -> Result<Option<ClamdLimits>, String> {
    let mut in_table = false;
    let mut seen = false;
    let mut values: [Option<u64>; 7] = [None; 7];
    for (no, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            in_table = line == "[clamav]";
            seen |= in_table;
            continue;
        }
        if !in_table {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| format!("icapd.toml line {}: expected key = value", no + 1))?;
        let key = key.trim();
        let idx = KEYS
            .iter()
            .position(|k| *k == key)
            .ok_or_else(|| format!("icapd.toml [clamav]: unknown key {key}"))?;
        let v: u64 = value
            .trim()
            .parse()
            .map_err(|_| format!("icapd.toml [clamav] {key}: not a non-negative integer"))?;
        values[idx] = Some(v);
    }
    if !seen {
        return Ok(None);
    }
    let get =
        |i: usize| values[i].ok_or_else(|| format!("icapd.toml [clamav]: {} missing", KEYS[i]));
    let limits = ClamdLimits {
        stream_max_length: get(0)?,
        max_scan_size: get(1)?,
        max_file_size: get(2)?,
        max_recursion: get(3)?,
        max_files: get(4)?,
        max_embedded_pe: get(5)?,
        max_scan_time_ms: get(6)?,
    };
    for (name, v) in [
        ("stream_max_length", limits.stream_max_length),
        ("max_scan_size", limits.max_scan_size),
        ("max_file_size", limits.max_file_size),
        ("max_recursion", limits.max_recursion),
        ("max_files", limits.max_files),
    ] {
        if v == 0 {
            // 0 disables the limit in clamd: never an approved value.
            return Err(format!(
                "icapd.toml [clamav] {name}: 0 would disable the limit"
            ));
        }
    }
    // clamd keeps SIZE options in 32 bits.
    if limits.stream_max_length >= 1 << 32
        || limits.max_scan_size >= 1 << 32
        || limits.max_file_size >= 1 << 32
        || limits.max_embedded_pe >= 1 << 32
    {
        return Err("icapd.toml [clamav]: a size limit is 4 GiB or more".into());
    }
    Ok(Some(limits))
}

/// The composed `clamd.conf`: os-clamav's file without its lines for the
/// enforced directives and the file-log directives, followed by them with
/// the approved values and, when `log` is given, guestd's log settings.
/// `LogSyslog` and every other line of the base are kept.
pub fn compose(base: &str, limits: &ClamdLimits, log: Option<&ClamdLog>) -> String {
    let directives = limits.directives();
    let first_word = |line: &str| line.split_whitespace().next().map(str::to_owned);
    let tcp = base
        .lines()
        .any(|l| first_word(l.trim_start()).is_some_and(|w| w.eq_ignore_ascii_case("TCPSocket")));
    let overridden = |line: &str| {
        first_word(line).is_some_and(|word| {
            word.eq_ignore_ascii_case("TCPAddr")
                || directives
                    .iter()
                    .map(|(name, _)| *name)
                    .chain(LOG_DIRECTIVES)
                    .any(|name| word.eq_ignore_ascii_case(name))
        })
    };
    let mut out = format!(
        "{MARKER}\n# os-clamav's {BASE_CONF} plus the approved limits and the clamd log (design 17.1-17.2).\n"
    );
    for line in base.lines() {
        if !overridden(line.trim_start()) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("\n# vOPNsense AV-002 limits (icapd.toml [clamav], approved by the operator).\n");
    for (name, value) in directives {
        out.push_str(&format!("{name} {value}\n"));
    }
    if let Some(log) = log {
        out.push_str(
            "\n# vOPNsense clamd log (guestd [logs] clamd, streamed to the controller; rotated by clamd).\n",
        );
        for (name, value) in log.directives() {
            out.push_str(&format!("{name} {value}\n"));
        }
    }
    if tcp {
        // The vOPNsense clamav model sets `enabletcp` = 1: c-icap's
        // clamd_mod reaches clamd on TCP 3310 (on the Unix socket it passes
        // file descriptors, which clamd on FreeBSD 15 does not receive;
        // live 26.7, `cicap_overlay`). Whatever address the base names, the
        // listener is loopback only.
        out.push_str(&format!(
            "\n# clamd TCP listener: loopback only.\n{TCP_ADDR_LINE}\n"
        ));
    }
    out
}

/// The `TCPAddr` line [`compose`] appends whenever the base enables clamd's
/// TCP listener.
pub const TCP_ADDR_LINE: &str = "TCPAddr 127.0.0.1";

/// Problems of a `clamconf -c <dir>` run against the limits and, when
/// composed, the log settings; empty means the composed file parses and
/// carries every approved value and `LogFile` names the streamed path.
/// Only the `clamd.conf` section of the output is read (clamconf prints
/// options as `Name = "value"`, unset ones as `Name disabled`).
pub fn check_clamconf(
    output: &str,
    success: bool,
    limits: &ClamdLimits,
    log: Option<&ClamdLog>,
) -> Vec<String> {
    let mut issues = Vec::new();
    // The exit status alone is not decisive (the staging directory holds
    // no freshclam.conf); a clamd.conf clamconf cannot parse shows no
    // values, which the checks below report. It is named as context.
    let failed = (!success).then(|| {
        let last = output
            .lines()
            .rfind(|l| l.contains("ERROR"))
            .unwrap_or("no ERROR line")
            .trim()
            .to_owned();
        format!("clamconf failed: {last}")
    });
    for l in output.lines() {
        let lower = l.to_ascii_lowercase();
        if lower.contains("parse error") || lower.contains("unknown option") {
            issues.push(format!("clamconf: {}", l.trim()));
        }
    }
    let lines: Vec<&str> = output.lines().collect();
    let start = lines
        .iter()
        .position(|l| l.contains("Config file: clamd.conf"))
        .map_or(0, |i| i + 1);
    let end = lines[start..]
        .iter()
        .position(|l| l.contains("Config file:"))
        .map_or(lines.len(), |i| start + i);
    let section = &lines[start..end];
    let shown = |name: &str| {
        section.iter().find_map(|l| {
            if let Some((k, v)) = l.split_once('=') {
                return (k.trim() == name).then(|| v.trim().trim_matches('"').to_owned());
            }
            let mut words = l.split_whitespace();
            (words.next() == Some(name)
                && words.next() == Some("disabled")
                && words.next().is_none())
            .then(|| "disabled".to_owned())
        })
    };
    let log_directives = log.map(ClamdLog::directives).unwrap_or_default();
    let expected = limits
        .directives()
        .into_iter()
        .map(|d| (d, "approved"))
        .chain(log_directives.into_iter().map(|d| (d, "expected")));
    for ((name, expected), word) in expected {
        match shown(name) {
            None => issues.push(format!("clamconf does not show {name}")),
            Some(v) if v != "disabled" && value_matches(&v, &expected) => {}
            Some(v) => issues.push(format!("{name} is {v}, {word} {expected}")),
        }
    }
    if let Some(f) = failed
        && !issues.is_empty()
    {
        issues.insert(0, f);
    }
    issues
}

fn value_matches(shown: &str, expected: &str) -> bool {
    if expected == "yes" {
        return matches!(shown.to_ascii_lowercase().as_str(), "yes" | "true" | "1");
    }
    match (shown.parse::<u64>(), expected.parse::<u64>()) {
        (Ok(a), Ok(b)) => a == b,
        _ => shown == expected,
    }
}

/// The `clamav_clamd` rc.conf.d file that points clamd at `overlay`.
pub fn rc_conf_text(overlay: &Path) -> String {
    format!(
        "{MARKER}\n# clamd reads os-clamav's clamd.conf plus the approved limits.\nclamav_clamd_flags=\"-c {}\"\n",
        overlay.display()
    )
}

/// The configuration file a clamd argument list selects: the last
/// `-c X`, `-cX`, `--config-file X` or `--config-file=X` (clamd's option
/// parser keeps the last one). `None` when there is none (clamd then reads
/// its compiled-in default).
pub fn config_file_arg(pgrep_line: &str) -> Option<&str> {
    let mut words = pgrep_line.split_whitespace();
    let mut last = None;
    while let Some(w) = words.next() {
        if w == "-c" || w == "--config-file" {
            last = words.next().or(last);
        } else if let Some(v) = w.strip_prefix("--config-file=") {
            last = Some(v);
        } else if let Some(v) = w.strip_prefix("-c")
            && !v.is_empty()
            && !w.starts_with("--")
        {
            last = Some(v);
        }
    }
    last
}

/// True if every `pgrep -l -f` line of the running clamd selects
/// `overlay` as its (last) configuration file, and there is at least one.
pub fn runs_with_overlay(pgrep_output: &str, overlay: &Path) -> bool {
    let want = overlay.display().to_string();
    let mut lines = pgrep_output.lines().filter(|l| !l.trim().is_empty());
    let mut seen = false;
    let all = lines.all(|l| {
        seen = true;
        config_file_arg(l) == Some(want.as_str())
    });
    seen && all
}

/// What is known about the running clamd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunningClamd {
    /// No clamd process runs.
    NotRunning,
    /// clamd runs with the composed configuration (its `pgrep` line).
    WithOverlay(String),
    /// clamd runs without it (its `pgrep` line).
    WithoutOverlay(String),
    /// A clamd process runs, but its pid file names none (or `pgrep`
    /// failed): its arguments cannot be checked.
    Unverified,
}

fn path_is_safe(p: &Path) -> bool {
    let s = p.display().to_string();
    s.starts_with('/')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
}

/// Result of [`ClamdLimitOverlay::ensure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayState {
    /// No `[clamav]` limits delivered yet: nothing is enforced here.
    NotConfigured,
    /// os-clamav is not installed (no rendered `clamd.conf`).
    NoBase,
    /// The composed file and the rc.conf.d file are current.
    Current,
    /// They were (re)written and verified now.
    Updated,
}

/// Paths of the overlay (absolute; below `[paths] files_root`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayPaths {
    /// os-clamav's `clamd.conf`.
    pub base: PathBuf,
    /// Composed configuration directory.
    pub overlay_dir: PathBuf,
    /// Staging directory.
    pub staging_dir: PathBuf,
    /// `clamav_clamd` rc.conf.d file.
    pub rc_conf: PathBuf,
    /// `icapd.toml`.
    pub limits_source: PathBuf,
    /// Root the clamd log path is resolved below for guestd's own file
    /// operations (`/` in production).
    pub files_root: PathBuf,
    /// clamd's `LogFile` as clamd sees it: the file guestd streams
    /// (`[logs] clamd`, default [`crate::config::DEFAULT_CLAMD_LOG`]).
    pub log_file: PathBuf,
}

impl OverlayPaths {
    /// The production paths below `files_root` (`/` in production), with
    /// the default clamd log [`crate::config::DEFAULT_CLAMD_LOG`].
    pub fn under(files_root: &Path, limits_source: &Path) -> OverlayPaths {
        let at = |p: &str| files_root.join(p.trim_start_matches('/'));
        OverlayPaths {
            base: at(BASE_CONF),
            overlay_dir: at(OVERLAY_DIR),
            staging_dir: at(STAGING_DIR),
            rc_conf: at(RC_CONF),
            limits_source: limits_source.to_path_buf(),
            files_root: files_root.to_path_buf(),
            log_file: PathBuf::from(crate::config::DEFAULT_CLAMD_LOG),
        }
    }

    /// The production paths for `cfg`: below `[paths] files_root`, limits
    /// from the delivered `icapd.toml`, and clamd's `LogFile` = the
    /// configured `[logs] clamd` (the file [`crate::stream::sources`]
    /// streams as `StreamSource::Clamd`).
    pub fn for_config(cfg: &crate::config::GuestdConfig) -> OverlayPaths {
        OverlayPaths::under(
            &cfg.paths.files_root,
            &cfg.paths
                .guest_file(vop_contracts::guest::GuestFileTarget::IcapdConfig),
        )
        .with_log_file(&cfg.logs.clamd)
    }

    /// The same paths with clamd's `LogFile` at `log_file` (the configured
    /// `[logs] clamd`).
    pub fn with_log_file(mut self, log_file: &Path) -> OverlayPaths {
        self.log_file = log_file.to_path_buf();
        self
    }

    /// The composed `clamd.conf`.
    pub fn overlay_conf(&self) -> PathBuf {
        self.overlay_dir.join("clamd.conf")
    }

    /// The clamd log as guestd reaches it (below `files_root`).
    pub fn log_file_on_disk(&self) -> PathBuf {
        let rel = self.log_file.display().to_string();
        self.files_root.join(rel.trim_start_matches('/'))
    }
}

/// True for the name clamd gives a rotated `log_name`:
/// `<log_name>-<timestamp>` with a timestamp of digits, `-`, `_` and `:`.
pub fn is_rotated_log(log_name: &str, candidate: &str) -> bool {
    candidate
        .strip_prefix(log_name)
        .and_then(|rest| rest.strip_prefix('-'))
        .is_some_and(|ts| {
            !ts.is_empty()
                && ts.bytes().any(|b| b.is_ascii_digit())
                && ts
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b'_' | b':'))
        })
}

/// The rotated logs to remove: all but the `keep` newest of `names`
/// (clamd's timestamps sort chronologically by name).
pub fn rotated_logs_to_prune(log_name: &str, names: &[String], keep: usize) -> Vec<String> {
    let mut rotated: Vec<&String> = names
        .iter()
        .filter(|n| is_rotated_log(log_name, n))
        .collect();
    rotated.sort();
    let excess = rotated.len().saturating_sub(keep);
    rotated.into_iter().take(excess).cloned().collect()
}

/// guestd's effective user id (root in production): a directory owned by
/// it is guestd's to hand over to `clamav`.
fn own_uid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

/// Makes clamd's log usable for `User clamav` (module documentation):
/// creates a missing `dir` (mode [`LOG_DIR_MODE`]); when `dir` is owned by
/// `own_uid` (guestd), creates a missing `file` (mode [`LOG_FILE_MODE`]),
/// chowns a regular `file` and then `dir` to [`CLAMD_USER`]. A `dir` owned
/// by anyone else is left alone. Errors are composition faults.
pub fn prepare_log(
    host: &dyn HostOps,
    dir: &Path,
    file: &Path,
    own_uid: u32,
) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let at = |p: &Path, e: &dyn std::fmt::Display| format!("clamd log {}: {e}", p.display());
    if !dir.exists() {
        std::fs::create_dir_all(dir).map_err(|e| at(dir, &e))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(LOG_DIR_MODE))
            .map_err(|e| at(dir, &e))?;
        tracing::info!(dir = %dir.display(), "clamd log directory created");
    }
    let meta = std::fs::metadata(dir).map_err(|e| at(dir, &e))?;
    if !meta.is_dir() {
        return Err(at(dir, &"not a directory"));
    }
    if meta.uid() != own_uid {
        return Ok(());
    }
    // Only guestd's user can add entries here: no planted symlink.
    match std::fs::symlink_metadata(file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(LOG_FILE_MODE)
                .open(file)
                .map_err(|e| at(file, &e))?;
            host.chown(file, Some(CLAMD_USER), Some(CLAMD_USER))
                .map_err(|e| at(file, &e))?;
        }
        Err(e) => return Err(at(file, &e)),
        Ok(m) if m.file_type().is_file() => {
            host.chown(file, Some(CLAMD_USER), Some(CLAMD_USER))
                .map_err(|e| at(file, &e))?;
        }
        Ok(_) => return Err(at(file, &"not a regular file")),
    }
    host.chown(dir, Some(CLAMD_USER), Some(CLAMD_USER))
        .map_err(|e| at(dir, &e))
}

/// Applies and verifies the clamd limit overlay; keeps the last faults.
pub struct ClamdLimitOverlay {
    runner: Arc<dyn CommandRunner>,
    /// Hands the clamd log over to `clamav` (`None`: not wired, the log is
    /// composed only while its directory exists).
    host: Option<Arc<dyn HostOps>>,
    clamconf: String,
    pgrep: String,
    paths: OverlayPaths,
    /// Owned by [`ClamdLimitOverlay::ensure`].
    composition_fault: Mutex<Option<String>>,
    /// Set from observations of the running clamd.
    runtime_fault: Mutex<Option<String>>,
    /// Serializes [`ClamdLimitOverlay::ensure`] (one staging file).
    apply: tokio::sync::Mutex<()>,
    settle_delay: Duration,
}

impl std::fmt::Debug for ClamdLimitOverlay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClamdLimitOverlay")
            .field("paths", &self.paths)
            .finish_non_exhaustive()
    }
}

impl ClamdLimitOverlay {
    /// `clamconf` and `pgrep` binaries and the paths.
    pub fn new(
        runner: Arc<dyn CommandRunner>,
        clamconf: &str,
        pgrep: &str,
        paths: OverlayPaths,
    ) -> ClamdLimitOverlay {
        ClamdLimitOverlay {
            runner,
            host: None,
            clamconf: clamconf.to_owned(),
            pgrep: pgrep.to_owned(),
            paths,
            composition_fault: Mutex::new(None),
            runtime_fault: Mutex::new(None),
            apply: tokio::sync::Mutex::new(()),
            settle_delay: SETTLE_DELAY,
        }
    }

    /// Prepares clamd's log through `host` before every composition
    /// (creates the directory, hands it and the file over to `clamav`) and
    /// then always composes the log directives (module documentation).
    pub fn with_host(mut self, host: Arc<dyn HostOps>) -> ClamdLimitOverlay {
        self.host = Some(host);
        self
    }

    /// Pause between the observations of a just-started clamd
    /// ([`SETTLE_DELAY`] by default).
    pub fn with_settle_delay(mut self, delay: Duration) -> ClamdLimitOverlay {
        self.settle_delay = delay;
        self
    }

    /// The paths.
    pub fn paths(&self) -> &OverlayPaths {
        &self.paths
    }

    /// The recorded faults, joined (`None` = enforced, or nothing to
    /// enforce).
    pub fn fault(&self) -> Option<String> {
        let get = |m: &Mutex<Option<String>>| {
            m.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        };
        match (get(&self.composition_fault), get(&self.runtime_fault)) {
            (None, None) => None,
            (Some(a), None) | (None, Some(a)) => Some(a),
            (Some(a), Some(b)) => Some(format!("{a}; {b}")),
        }
    }

    /// Records (or clears) the composition fault.
    pub fn set_fault(&self, fault: Option<String>) {
        Self::store(&self.composition_fault, fault);
    }

    /// Records (or clears) the runtime fault (see [`Self::observe`]).
    pub fn set_runtime_fault(&self, fault: Option<String>) {
        Self::store(&self.runtime_fault, fault);
    }

    /// Updates the runtime fault from an observation of the running
    /// clamd: only a clamd with the overlay, or none, clears it.
    pub fn observe(&self, running: &RunningClamd) {
        let overlay = self.paths.overlay_conf();
        match running {
            RunningClamd::NotRunning | RunningClamd::WithOverlay(_) => {
                self.set_runtime_fault(None);
            }
            RunningClamd::WithoutOverlay(line) => self.set_runtime_fault(Some(format!(
                "clamd limits not enforced: clamd runs without {} ({})",
                overlay.display(),
                line.trim()
            ))),
            RunningClamd::Unverified => self.set_runtime_fault(Some(format!(
                "clamd limits not verified: a clamd runs but {CLAMD_PIDFILE} names no clamd process"
            ))),
        }
    }

    fn store(slot: &Mutex<Option<String>>, fault: Option<String>) {
        let fault = fault.map(|mut d| {
            if d.len() > MAX_DETAIL {
                let mut cut = MAX_DETAIL;
                while !d.is_char_boundary(cut) {
                    cut -= 1;
                }
                d.truncate(cut);
                d.push('…');
            }
            tracing::error!(detail = %d, "clamd limits not enforced");
            d
        });
        *slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = fault;
    }

    fn fail(&self, detail: String) -> Result<OverlayState, String> {
        let detail = format!("clamd limits not enforced: {detail}");
        self.set_fault(Some(detail.clone()));
        Err(detail)
    }

    /// Composes, verifies and installs the overlay when it is missing or
    /// out of date, then removes rotated clamd logs beyond
    /// [`LOG_ROTATED_KEEP`]. Errors are also kept as the composition fault;
    /// the runtime fault is left alone. Concurrent calls run one at a time.
    pub async fn ensure(&self) -> Result<OverlayState, String> {
        let _apply = self.apply.lock().await;
        let r = self.ensure_locked().await;
        self.prune_rotated_logs();
        r
    }

    /// The log settings to compose. With a [`HostOps`] the log is first
    /// made usable for clamd ([`Self::prepare_log`]) and always composed;
    /// without one it is composed only while the log directory exists
    /// (clamd would refuse to start without its `LogFile`).
    fn clamd_log(&self) -> Result<Option<ClamdLog>, String> {
        let p = &self.paths;
        if !path_is_safe(&p.log_file) {
            return Err(format!("unsafe clamd log path {}", p.log_file.display()));
        }
        let on_disk = p.log_file_on_disk();
        let Some(dir) = on_disk.parent() else {
            return Err(format!(
                "clamd log {} has no directory",
                p.log_file.display()
            ));
        };
        match self.host.as_deref() {
            Some(host) => {
                prepare_log(host, dir, &on_disk, own_uid())?;
                Ok(Some(ClamdLog::new(&p.log_file)))
            }
            None => Ok(dir.is_dir().then(|| ClamdLog::new(&p.log_file))),
        }
    }

    /// Removes rotated clamd logs beyond [`LOG_ROTATED_KEEP`]; returns how
    /// many were removed. Failures are logged, never faults.
    pub fn prune_rotated_logs(&self) -> usize {
        if !path_is_safe(&self.paths.log_file) {
            return 0;
        }
        let on_disk = self.paths.log_file_on_disk();
        let (Some(dir), Some(name)) = (
            on_disk.parent(),
            on_disk.file_name().and_then(|n| n.to_str()),
        ) else {
            return 0;
        };
        let Ok(entries) = std::fs::read_dir(dir) else {
            return 0;
        };
        let names: Vec<String> = entries
            .filter_map(Result::ok)
            .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        let mut removed = 0;
        for old in rotated_logs_to_prune(name, &names, LOG_ROTATED_KEEP) {
            match std::fs::remove_file(dir.join(&old)) {
                Ok(()) => removed += 1,
                Err(e) => tracing::warn!(file = %old, error = %e, "rotated clamd log not removed"),
            }
        }
        removed
    }

    async fn ensure_locked(&self) -> Result<OverlayState, String> {
        let p = &self.paths;
        let limits = match std::fs::read_to_string(&p.limits_source) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.set_fault(None);
                return Ok(OverlayState::NotConfigured);
            }
            Err(e) => return self.fail(format!("{}: {e}", p.limits_source.display())),
            Ok(text) => match limits_from_icapd_toml(&text) {
                Ok(Some(l)) => l,
                Ok(None) => {
                    self.set_fault(None);
                    return Ok(OverlayState::NotConfigured);
                }
                Err(e) => return self.fail(e),
            },
        };
        let base = match std::fs::read_to_string(&p.base) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.set_fault(None);
                return Ok(OverlayState::NoBase);
            }
            Err(e) => return self.fail(format!("{}: {e}", p.base.display())),
            Ok(b) => b,
        };
        let overlay = p.overlay_conf();
        if !path_is_safe(&overlay) || !path_is_safe(&p.staging_dir) {
            return self.fail(format!("unsafe overlay path {}", overlay.display()));
        }
        let log = match self.clamd_log() {
            Ok(l) => l,
            Err(e) => return self.fail(e),
        };
        let composed = compose(&base, &limits, log.as_ref());
        let rc = rc_conf_text(&overlay);
        let current_rc = std::fs::read_to_string(&p.rc_conf).ok();
        if let Some(text) = current_rc.as_deref()
            && !text.starts_with(MARKER)
        {
            return self.fail(format!(
                "{} exists and was not written by vop-guestd",
                p.rc_conf.display()
            ));
        }
        let current = std::fs::read_to_string(&overlay).ok();
        if current.as_deref() == Some(composed.as_str()) && current_rc.as_deref() == Some(&rc) {
            self.set_fault(None);
            return Ok(OverlayState::Current);
        }
        if let Err(detail) = self.verify_staged(&composed, &limits, log.as_ref()).await {
            return self.fail(detail);
        }
        let write = |path: &Path, text: &str| -> Result<(), String> {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            }
            crate::apply::atomic_write_exact(path, text.as_bytes(), 0o644)
                .map_err(|e| e.to_string())
        };
        if let Err(e) = write(&overlay, &composed).and_then(|()| write(&p.rc_conf, &rc)) {
            return self.fail(e);
        }
        tracing::info!(overlay = %overlay.display(), "clamd limit overlay installed");
        if log.is_none() {
            tracing::warn!(
                log = %p.log_file.display(),
                "clamd log directory missing and no host adapter wired: clamd logs through syslog only until it exists"
            );
        }
        self.set_fault(None);
        Ok(OverlayState::Updated)
    }

    /// Writes `composed` to the staging directory and checks it with
    /// clamconf; the staging file is removed afterwards.
    async fn verify_staged(
        &self,
        composed: &str,
        limits: &ClamdLimits,
        log: Option<&ClamdLog>,
    ) -> Result<(), String> {
        let dir = &self.paths.staging_dir;
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let staged = dir.join("clamd.conf");
        crate::apply::atomic_write_exact(&staged, composed.as_bytes(), 0o644)
            .map_err(|e| e.to_string())?;
        let dir_arg = dir.display().to_string();
        let out = match Cmd::new(&self.clamconf, &["-c", dir_arg.as_str()]) {
            Ok(cmd) => self.runner.run(&cmd.with_timeout(CHECK_TIMEOUT)).await,
            Err(e) => Err(e),
        };
        let _ = std::fs::remove_file(&staged);
        let out = out.map_err(|e| format!("clamconf not run: {e}"))?;
        let text = format!("{}\n{}", out.stdout, out.stderr);
        let issues = check_clamconf(&text, out.success(), limits, log);
        if issues.is_empty() {
            Ok(())
        } else {
            Err(issues.join("; "))
        }
    }

    async fn pgrep(&self, args: &[&str]) -> Option<Result<String, ()>> {
        let cmd = Cmd::new(&self.pgrep, args).ok()?;
        Some(
            match self.runner.run(&cmd.with_timeout(CHECK_TIMEOUT)).await {
                Ok(o) if o.success() && !o.stdout.trim().is_empty() => Ok(o.stdout),
                Ok(_) => Err(()),
                Err(_) => return None,
            },
        )
    }

    /// Observes the running clamd: its pid file's process
    /// (`pgrep -l -f -F <pidfile> clamd`) and, when that names none, any
    /// clamd process (`pgrep -x clamd`). A failed `pgrep` run counts as
    /// [`RunningClamd::Unverified`] (fail closed).
    pub async fn running_clamd(&self) -> RunningClamd {
        match self
            .pgrep(&["-l", "-f", "-F", CLAMD_PIDFILE, "clamd"])
            .await
        {
            Some(Ok(line)) if runs_with_overlay(&line, &self.paths.overlay_conf()) => {
                return RunningClamd::WithOverlay(line.trim().to_owned());
            }
            Some(Ok(line)) => return RunningClamd::WithoutOverlay(line.trim().to_owned()),
            Some(Err(())) | None => {}
        }
        match self.pgrep(&["-x", "clamd"]).await {
            Some(Err(())) => RunningClamd::NotRunning,
            Some(Ok(_)) | None => RunningClamd::Unverified,
        }
    }

    /// [`Self::running_clamd`] for a just-started clamd: an unverifiable
    /// one is observed again (up to [`SETTLE_ATTEMPTS`] times).
    pub async fn running_clamd_settled(&self) -> RunningClamd {
        let mut seen = self.running_clamd().await;
        for _ in 1..SETTLE_ATTEMPTS {
            if seen != RunningClamd::Unverified {
                break;
            }
            tokio::time::sleep(self.settle_delay).await;
            seen = self.running_clamd().await;
        }
        seen
    }

    /// True once an overlay is installed (the rc.conf.d file exists).
    pub fn installed(&self) -> bool {
        self.paths.rc_conf.is_file()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::CmdOutput;
    use crate::sys::fake::{FakeHost, FakeReply, FakeRunner};

    const CLAMCONF: &str = "/usr/local/bin/clamconf";
    const PGREP: &str = "/bin/pgrep";
    const TOML: &str = "mode = \"ips\"\n\n[limits]\neffective_av_limit = 67108864\n\n[clamav]\nstream_max_length = 67108864\nmax_scan_size = 67108864 # bytes\nmax_file_size = 67108864\nmax_recursion = 16\nmax_files = 10000\nmax_embedded_pe = 41943040\nmax_scan_time_ms = 120000\n\n[squid]\nexplicit_port = 3128\n";
    /// os-clamav 1.8.1 style rendered clamd.conf (abridged).
    const BASE: &str = "#\n# Automatic generated configuration for ClamAV.\n#\nLocalSocket /var/run/clamav/clamd.sock\nFixStaleSocket yes\nUser clamav\nMaxScanSize 100M\nMaxFileSize 25M\nmaxrecursion 17\nMaxFiles 10000\nScanPE yes\n";

    fn limits() -> ClamdLimits {
        limits_from_icapd_toml(TOML).expect("ok").expect("some")
    }

    fn clamconf_output(l: &ClamdLimits) -> String {
        clamconf_output_with(l, None)
    }

    /// clamconf's view of a composed file (`LogFile disabled` without a
    /// log, as clamconf prints unset options).
    fn clamconf_output_with(l: &ClamdLimits, log: Option<&ClamdLog>) -> String {
        let mut s = String::from(
            "Checking configuration files in /x\n\nConfig file: clamd.conf\n------------------------\nLocalSocket = \"/var/run/clamav/clamd.sock\"\nLogSyslog = \"yes\"\n",
        );
        for (n, v) in l.directives() {
            s.push_str(&format!("{n} = \"{v}\"\n"));
        }
        match log {
            Some(log) => {
                for (n, v) in log.directives() {
                    s.push_str(&format!("{n} = \"{v}\"\n"));
                }
            }
            None => s.push_str("LogFile disabled\nLogTime = \"no\"\nLogFileMaxSize = \"1048576\"\nLogRotate = \"no\"\n"),
        }
        s.push_str("\nConfig file: freshclam.conf\n---\nMaxFiles = \"1\"\nLogFile = \"/var/log/clamav/freshclam.log\"\n");
        s
    }

    fn default_log() -> ClamdLog {
        ClamdLog::new(Path::new(crate::config::DEFAULT_CLAMD_LOG))
    }

    /// Creates the clamd log directory below the environment's root.
    fn make_log_dir(p: &OverlayPaths) {
        std::fs::create_dir_all(p.log_file_on_disk().parent().expect("dir")).expect("mk log dir");
    }

    #[test]
    fn reads_only_the_clamav_table() {
        let l = limits();
        assert_eq!(l.stream_max_length, 67_108_864);
        assert_eq!(l.max_embedded_pe, 41_943_040);
        assert_eq!(l.max_scan_time_ms, 120_000);
        assert_eq!(limits_from_icapd_toml("mode = \"ids\"\n"), Ok(None));
        for (bad, what) in [
            ("[clamav]\nstream_max_length = 1\n", "missing"),
            ("[clamav]\nbogus = 1\n", "unknown key"),
            ("[clamav]\nmax_files = -1\n", "non-negative"),
            ("[clamav]\nmax_files\n", "key = value"),
        ] {
            let e = limits_from_icapd_toml(bad).expect_err(bad);
            assert!(e.contains(what), "{e}");
        }
        let zero = TOML.replace("max_files = 10000", "max_files = 0");
        assert!(
            limits_from_icapd_toml(&zero)
                .expect_err("0")
                .contains("disable")
        );
        let big = TOML.replace("max_scan_size = 67108864", "max_scan_size = 4294967296");
        assert!(
            limits_from_icapd_toml(&big)
                .expect_err("4G")
                .contains("4 GiB")
        );
    }

    #[test]
    fn compose_replaces_every_limit_directive() {
        let c = compose(BASE, &limits(), None);
        assert!(c.starts_with(MARKER));
        assert!(c.contains("LocalSocket /var/run/clamav/clamd.sock\n"));
        assert!(c.contains("ScanPE yes\n"));
        assert!(!c.contains("100M") && !c.contains("25M") && !c.contains("maxrecursion 17"));
        for (n, v) in limits().directives() {
            assert_eq!(
                c.lines()
                    .filter(|l| l.split_whitespace().next() == Some(n))
                    .count(),
                1,
                "{n}"
            );
            assert!(c.contains(&format!("\n{n} {v}\n")), "{n}");
        }
        assert!(c.contains("\nAlertExceedsMax yes\n"));
        // Idempotent over its own output.
        assert_eq!(
            compose(&c, &limits(), None)
                .matches("StreamMaxLength")
                .count(),
            1
        );
        // No TCP listener in the base: no TCPAddr either.
        assert!(!c.contains("TCPAddr"));
    }

    /// The clamav model enables clamd's TCP listener for c-icap's
    /// clamd_mod (live 26.7); the composed file pins it to loopback,
    /// whatever address the base names.
    #[test]
    fn compose_pins_the_tcp_listener_to_loopback() {
        let base = format!("{BASE}TCPSocket 3310\ntcpaddr 0.0.0.0\n");
        let c = compose(&base, &limits(), None);
        assert!(c.contains("TCPSocket 3310\n"));
        let addrs: Vec<&str> = c
            .lines()
            .filter(|l| {
                l.split_whitespace()
                    .next()
                    .is_some_and(|w| w.eq_ignore_ascii_case("TCPAddr"))
            })
            .collect();
        assert_eq!(addrs, [TCP_ADDR_LINE]);
        assert_eq!(
            compose(&c, &limits(), None).matches(TCP_ADDR_LINE).count(),
            1
        );
    }

    #[test]
    fn clamconf_check() {
        let l = limits();
        assert!(check_clamconf(&clamconf_output(&l), true, &l, None).is_empty());
        let wrong = clamconf_output(&l).replace("MaxScanTime = \"120000\"", "MaxScanTime = \"5\"");
        let i = check_clamconf(&wrong, true, &l, None);
        assert_eq!(i, ["MaxScanTime is 5, approved 120000"]);
        let missing = clamconf_output(&l).replace("AlertExceedsMax = \"yes\"\n", "");
        assert_eq!(
            check_clamconf(&missing, true, &l, None),
            ["clamconf does not show AlertExceedsMax"]
        );
        // The freshclam.conf section does not count.
        let moved = clamconf_output(&l).replace("MaxFiles = \"10000\"\n", "");
        assert_eq!(check_clamconf(&moved, true, &l, None).len(), 1);
        // A non-zero exit with every value shown (e.g. no freshclam.conf
        // next to it) is accepted.
        assert!(check_clamconf(&clamconf_output(&l), false, &l, None).is_empty());
        let failed = check_clamconf(
            "ERROR: Parse error at line 3: Unknown option Foo\n",
            false,
            &l,
            None,
        );
        assert!(
            failed[0].starts_with("clamconf failed: ERROR"),
            "{failed:?}"
        );
        assert!(failed.iter().any(|f| f.contains("Parse error")));
        // Without a section header the whole output is read; "true" is yes.
        let bare = clamconf_output(&l)
            .replace("Config file: clamd.conf", "")
            .replace("\"yes\"", "\"true\"");
        let cut = bare.split("Config file:").next().expect("part").to_owned();
        assert!(check_clamconf(&cut, true, &l, None).is_empty());
        assert!(!value_matches("x", "1"));
        assert!(value_matches("abc", "abc"));
    }

    /// os-clamav 1.8.1's rendered clamd.conf on 26.7 (live run 10), plus
    /// file-log lines a future template might carry.
    const BASE_26_7: &str = "LogTime yes\nLogSyslog yes\nPidFile /var/run/clamav/clamd.pid\nDatabaseDirectory /var/db/clamav\nLocalSocket /var/run/clamav/clamd.sock\nFixStaleSocket yes\nTCPSocket 3310\nTCPAddr 127.0.0.1\nUser clamav\nLogFile /tmp/elsewhere.log\nlogrotate no\nLogFileMaxSize 1M\nScanPE yes\nMaxScanSize 214748364\nMaxFileSize 214748364\nMaxRecursion 16\nMaxFiles 10000\n";

    /// Golden: the composed file owns the limits and the file log; syslog
    /// logging stays as rendered.
    #[test]
    fn compose_golden_with_the_log_directives() {
        let c = compose(BASE_26_7, &limits(), Some(&default_log()));
        let golden = format!(
            "{MARKER}
# os-clamav's /usr/local/etc/clamd.conf plus the approved limits and the clamd log (design 17.1-17.2).
LogSyslog yes
PidFile /var/run/clamav/clamd.pid
DatabaseDirectory /var/db/clamav
LocalSocket /var/run/clamav/clamd.sock
FixStaleSocket yes
TCPSocket 3310
User clamav
ScanPE yes

# vOPNsense AV-002 limits (icapd.toml [clamav], approved by the operator).
StreamMaxLength 67108864
MaxScanSize 67108864
MaxFileSize 67108864
MaxRecursion 16
MaxFiles 10000
MaxEmbeddedPE 41943040
MaxScanTime 120000
AlertExceedsMax yes

# vOPNsense clamd log (guestd [logs] clamd, streamed to the controller; rotated by clamd).
LogFile /var/log/clamav/clamd.log
LogTime yes
LogFileMaxSize 16777216
LogRotate yes

# clamd TCP listener: loopback only.
TCPAddr 127.0.0.1
"
        );
        assert_eq!(c, golden);
        // Recomposing its own output keeps one line per owned directive.
        let again = compose(&c, &limits(), Some(&default_log()));
        for d in LOG_DIRECTIVES.iter().chain(["TCPAddr"].iter()) {
            let n = again
                .lines()
                .filter(|l| l.split_whitespace().next() == Some(*d))
                .count();
            assert_eq!(n, 1, "{d}");
        }
        // Without a log: the base's file-log lines are still dropped, so
        // clamd logs through syslog only.
        let bare = compose(BASE_26_7, &limits(), None);
        for d in LOG_DIRECTIVES {
            assert!(
                !bare.lines().any(|l| l
                    .split_whitespace()
                    .next()
                    .is_some_and(|w| w.eq_ignore_ascii_case(d))),
                "{d}"
            );
        }
        assert!(bare.contains("\nLogSyslog yes\n"));
        // A configured [logs] clamd path is what clamd writes.
        let other = ClamdLog::new(Path::new("/var/log/clamav/vop-clamd.log"));
        assert!(
            compose(BASE, &limits(), Some(&other))
                .contains("\nLogFile /var/log/clamav/vop-clamd.log\n")
        );
    }

    /// clamconf must show LogFile with the streamed path (and clamd's own
    /// rotation) whenever the log is composed.
    #[test]
    fn clamconf_check_covers_the_log() {
        let l = limits();
        let log = default_log();
        let ok = clamconf_output_with(&l, Some(&log));
        assert!(check_clamconf(&ok, true, &l, Some(&log)).is_empty());
        // freshclam.conf's LogFile after the section does not count.
        assert!(ok.contains("freshclam.log"));
        // A composed file whose LogFile differs is refused.
        let differs = ok.replace(
            "LogFile = \"/var/log/clamav/clamd.log\"",
            "LogFile = \"/var/log/clamd.log\"",
        );
        assert_eq!(
            check_clamconf(&differs, true, &l, Some(&log)),
            ["LogFile is /var/log/clamd.log, expected /var/log/clamav/clamd.log"]
        );
        // Unset (clamconf prints `LogFile disabled`) or not shown.
        let unset = clamconf_output_with(&l, None);
        let issues = check_clamconf(&unset, true, &l, Some(&log));
        assert!(
            issues.contains(&"LogFile is disabled, expected /var/log/clamav/clamd.log".to_owned()),
            "{issues:?}"
        );
        assert!(issues.contains(&"LogRotate is no, expected yes".to_owned()));
        assert!(issues.contains(&"LogFileMaxSize is 1048576, expected 16777216".to_owned()));
        let gone = ok.replace("LogRotate = \"yes\"\n", "");
        assert_eq!(
            check_clamconf(&gone, true, &l, Some(&log)),
            ["clamconf does not show LogRotate"]
        );
        // Without a composed log nothing about it is required.
        assert!(check_clamconf(&unset, true, &l, None).is_empty());
    }

    #[test]
    fn rotated_log_names() {
        let n = "clamd.log";
        assert!(is_rotated_log(n, "clamd.log-20261215_191238"));
        assert!(is_rotated_log(n, "clamd.log-2026-12-15_19:12:38"));
        for other in [
            "clamd.log",
            "clamd.log-",
            "clamd.log-old",
            "clamd.log.0",
            "clamd.log--",
            "freshclam.log-20261215_191238",
            "clamav_20261215.log",
        ] {
            assert!(!is_rotated_log(n, other), "{other}");
        }
        let names: Vec<String> = [
            "clamd.log",
            "clamd.log-20261215_100000",
            "clamd.log-20261214_100000",
            "clamd.log-20261216_100000",
            "clamav_20261215.log",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        assert_eq!(
            rotated_logs_to_prune(n, &names, 1),
            ["clamd.log-20261214_100000", "clamd.log-20261215_100000"]
        );
        assert!(rotated_logs_to_prune(n, &names, 3).is_empty());
    }

    #[test]
    fn running_clamd_arguments() {
        let o = Path::new("/usr/local/vopnsense/etc/clamav/clamd.conf");
        assert!(runs_with_overlay(
            "812 /usr/local/sbin/clamd -c /usr/local/vopnsense/etc/clamav/clamd.conf\n",
            o
        ));
        assert!(runs_with_overlay(
            "812 /usr/local/sbin/clamd --config-file=/usr/local/vopnsense/etc/clamav/clamd.conf\n",
            o
        ));
        assert!(!runs_with_overlay("812 /usr/local/sbin/clamd\n", o));
        assert!(!runs_with_overlay("", o));
        // clamd uses the last configuration file argument: a stock file
        // after the overlay wins (rc_flags followed by command_args).
        for stock_last in [
            "812 /usr/local/sbin/clamd -c /usr/local/vopnsense/etc/clamav/clamd.conf -c /usr/local/etc/clamd.conf\n",
            "812 /usr/local/sbin/clamd -c /usr/local/vopnsense/etc/clamav/clamd.conf --config-file=/usr/local/etc/clamd.conf\n",
            "812 /usr/local/sbin/clamd -c /usr/local/vopnsense/etc/clamav/clamd.conf --config-file /usr/local/etc/clamd.conf\n",
            "812 /usr/local/sbin/clamd -c /usr/local/vopnsense/etc/clamav/clamd.conf -c/usr/local/etc/clamd.conf\n",
        ] {
            assert!(!runs_with_overlay(stock_last, o), "{stock_last}");
        }
        assert!(runs_with_overlay(
            "812 /usr/local/sbin/clamd -c /usr/local/etc/clamd.conf -c/usr/local/vopnsense/etc/clamav/clamd.conf\n",
            o
        ));
        // Every listed process must use it.
        assert!(!runs_with_overlay(
            "812 /usr/local/sbin/clamd -c /usr/local/vopnsense/etc/clamav/clamd.conf\n813 /usr/local/sbin/clamd\n",
            o
        ));
        assert_eq!(config_file_arg("1 clamd -c"), None);
        assert_eq!(config_file_arg("1 clamd -c /a -c"), Some("/a"));
        assert_eq!(config_file_arg("1 clamd --foreground"), None);
        assert!(
            rc_conf_text(o)
                .contains("clamav_clamd_flags=\"-c /usr/local/vopnsense/etc/clamav/clamd.conf\"")
        );
        assert!(path_is_safe(o));
        assert!(!path_is_safe(Path::new("/a/../b")));
        assert!(!path_is_safe(Path::new("/a b")));
    }

    struct Env {
        dir: tempfile::TempDir,
        runner: Arc<FakeRunner>,
        o: ClamdLimitOverlay,
    }

    fn env() -> Env {
        let dir = tempfile::tempdir().expect("tmp");
        let runner = Arc::new(FakeRunner::new());
        let paths = OverlayPaths::under(dir.path(), &dir.path().join("icapd.toml"));
        let o = ClamdLimitOverlay::new(runner.clone(), CLAMCONF, PGREP, paths);
        Env { dir, runner, o }
    }

    #[tokio::test]
    async fn ensure_installs_verifies_and_keeps_faults() {
        let e = env();
        let p = e.o.paths().clone();
        // Nothing delivered, then no os-clamav.
        assert_eq!(e.o.ensure().await, Ok(OverlayState::NotConfigured));
        std::fs::write(&p.limits_source, "mode = \"ids\"\n").expect("w");
        assert_eq!(e.o.ensure().await, Ok(OverlayState::NotConfigured));
        std::fs::write(&p.limits_source, TOML).expect("w");
        assert_eq!(e.o.ensure().await, Ok(OverlayState::NoBase));
        assert!(!e.o.installed());
        std::fs::create_dir_all(p.base.parent().expect("d")).expect("mk");
        std::fs::write(&p.base, BASE).expect("w");

        // clamconf refuses: nothing installed, fault kept.
        e.runner.on(
            &[CLAMCONF],
            CmdOutput::failed(1, "ERROR: Parse error at line 9"),
        );
        let err = e.o.ensure().await.expect_err("refused");
        assert!(err.contains("Parse error"), "{err}");
        assert!(e.o.fault().is_some());
        assert!(!p.overlay_conf().exists() && !e.o.installed());
        assert!(!p.staging_dir.join("clamd.conf").exists());

        // clamconf confirms: installed, then current.
        e.runner
            .on(&[CLAMCONF], CmdOutput::ok(&clamconf_output(&limits())));
        assert_eq!(e.o.ensure().await, Ok(OverlayState::Updated));
        assert!(e.o.fault().is_none() && e.o.installed());
        let staged_dir = p.staging_dir.display().to_string();
        assert!(
            e.runner
                .call_lines()
                .iter()
                .any(|l| *l == format!("{CLAMCONF} -c {staged_dir}"))
        );
        assert_eq!(
            std::fs::read_to_string(p.overlay_conf()).expect("r"),
            compose(BASE, &limits(), None)
        );
        e.runner.clear_calls();
        assert_eq!(e.o.ensure().await, Ok(OverlayState::Current));
        assert!(e.runner.calls().is_empty());

        // A template reload changed the base: recomposed.
        std::fs::write(&p.base, format!("{BASE}ScanELF yes\n")).expect("w");
        assert_eq!(e.o.ensure().await, Ok(OverlayState::Updated));
        // New limits: clamconf must show them.
        std::fs::write(&p.limits_source, TOML.replace("16", "12")).expect("w");
        let err = e.o.ensure().await.expect_err("stale clamconf view");
        assert!(err.contains("MaxRecursion is 16, approved 12"), "{err}");
        // Broken limits and a foreign rc.conf.d file are faults.
        std::fs::write(&p.limits_source, "[clamav]\nmax_files = x\n").expect("w");
        assert!(e.o.ensure().await.is_err());
        std::fs::write(&p.limits_source, TOML).expect("w");
        std::fs::write(&p.rc_conf, "clamav_clamd_flags=\"-x\"\n").expect("w");
        let err = e.o.ensure().await.expect_err("foreign");
        assert!(err.contains("not written by vop-guestd"), "{err}");
        std::fs::remove_file(&p.rc_conf).expect("rm");
        e.runner.on_seq(&[CLAMCONF], vec![FakeReply::Timeout]);
        assert!(e.o.ensure().await.expect_err("timeout").contains("not run"));
        e.o.set_fault(Some("x".repeat(2000)));
        assert!(e.o.fault().expect("f").len() < 1100);
        assert!(format!("{:?}", e.o).contains("overlay_dir"));
        let _ = &e.dir;
    }

    #[tokio::test]
    async fn unreadable_inputs_are_faults() {
        let e = env();
        let p = e.o.paths().clone();
        std::fs::create_dir_all(&p.limits_source).expect("dir instead of file");
        assert!(e.o.ensure().await.is_err());
        std::fs::remove_dir(&p.limits_source).expect("rm");
        std::fs::write(&p.limits_source, TOML).expect("w");
        std::fs::create_dir_all(&p.base).expect("dir instead of file");
        assert!(e.o.ensure().await.is_err());
        let bad = ClamdLimitOverlay::new(
            e.runner.clone(),
            CLAMCONF,
            PGREP,
            OverlayPaths {
                base: e.dir.path().join("base.conf"),
                overlay_dir: e.dir.path().join("a b"),
                ..p.clone()
            },
        );
        std::fs::write(e.dir.path().join("base.conf"), BASE).expect("w");
        assert!(bad.ensure().await.expect_err("unsafe").contains("unsafe"));
    }

    #[tokio::test]
    async fn running_clamd_check() {
        let e = env();
        let overlay = e.o.paths().overlay_conf().display().to_string();
        let by_pidfile = [PGREP, "-l", "-f", "-F", CLAMD_PIDFILE, "clamd"];
        // pgrep missing entirely (exit 127 from the fake): no clamd.
        assert_eq!(e.o.running_clamd().await, RunningClamd::NotRunning);
        e.runner
            .on(&by_pidfile, CmdOutput::ok("812 /usr/local/sbin/clamd\n"));
        assert_eq!(
            e.o.running_clamd().await,
            RunningClamd::WithoutOverlay("812 /usr/local/sbin/clamd".into())
        );
        let with = format!("812 /usr/local/sbin/clamd -c {overlay}");
        e.runner
            .on(&by_pidfile, CmdOutput::ok(&format!("{with}\n")));
        assert_eq!(e.o.running_clamd().await, RunningClamd::WithOverlay(with));
        // No pid file: a clamd process without one cannot be verified.
        e.runner.on(
            &by_pidfile,
            CmdOutput::failed(3, "pgrep: Cannot open pidfile"),
        );
        e.runner.on(&[PGREP, "-x", "clamd"], CmdOutput::ok("812\n"));
        assert_eq!(e.o.running_clamd().await, RunningClamd::Unverified);
        e.runner
            .on_seq(&[PGREP, "-x", "clamd"], vec![FakeReply::Timeout]);
        assert_eq!(e.o.running_clamd().await, RunningClamd::Unverified);
        e.runner
            .on(&[PGREP, "-x", "clamd"], CmdOutput::failed(1, ""));
        assert_eq!(e.o.running_clamd().await, RunningClamd::NotRunning);
        // A just-started clamd whose pid file appears on the third look.
        e.runner.on_seq(
            &[PGREP, "-x", "clamd"],
            vec![FakeReply::Output(CmdOutput::ok("812\n"))],
        );
        e.runner.on_seq(
            &by_pidfile,
            vec![
                FakeReply::Output(CmdOutput::failed(3, "")),
                FakeReply::Output(CmdOutput::failed(3, "")),
                FakeReply::Output(CmdOutput::ok("812 /usr/local/sbin/clamd\n")),
            ],
        );
        let o = ClamdLimitOverlay::new(e.runner.clone(), CLAMCONF, PGREP, e.o.paths().clone())
            .with_settle_delay(Duration::ZERO);
        assert!(matches!(
            o.running_clamd_settled().await,
            RunningClamd::WithoutOverlay(_)
        ));
        // Never verifiable: given up after SETTLE_ATTEMPTS looks.
        e.runner.on(&by_pidfile, CmdOutput::failed(3, ""));
        e.runner.clear_calls();
        assert_eq!(o.running_clamd_settled().await, RunningClamd::Unverified);
        assert_eq!(
            e.runner
                .call_lines()
                .iter()
                .filter(|l| l.contains("-F"))
                .count(),
            SETTLE_ATTEMPTS as usize
        );
    }

    /// The runtime fault is independent of the composition: only a clamd
    /// seen with the overlay, or none, clears it.
    #[tokio::test]
    async fn runtime_fault_survives_composition() {
        let e = env();
        let p = e.o.paths().clone();
        std::fs::write(&p.limits_source, TOML).expect("w");
        std::fs::create_dir_all(p.base.parent().expect("d")).expect("mk");
        std::fs::write(&p.base, BASE).expect("w");
        e.runner
            .on(&[CLAMCONF], CmdOutput::ok(&clamconf_output(&limits())));
        e.o.observe(&RunningClamd::WithoutOverlay("812 clamd".into()));
        let f = e.o.fault().expect("runtime fault");
        assert!(
            f.contains("runs without") && f.contains("(812 clamd)"),
            "{f}"
        );
        assert_eq!(e.o.ensure().await, Ok(OverlayState::Updated));
        assert_eq!(e.o.ensure().await, Ok(OverlayState::Current));
        assert!(e.o.fault().is_some(), "composition does not clear it");
        // Both sources at once are both reported.
        e.o.set_fault(Some("composition".into()));
        let both = e.o.fault().expect("both");
        assert!(both.starts_with("composition; ") && both.contains("runs without"));
        e.o.set_fault(None);
        e.o.observe(&RunningClamd::Unverified);
        assert!(e.o.fault().expect("f").contains("not verified"));
        e.o.observe(&RunningClamd::WithOverlay("812 clamd -c x".into()));
        assert_eq!(e.o.fault(), None);
        e.o.observe(&RunningClamd::WithoutOverlay("812 clamd".into()));
        e.o.observe(&RunningClamd::NotRunning);
        assert_eq!(e.o.fault(), None);
    }

    /// The log directives are composed once the log directory exists
    /// (clamd refuses to start without its LogFile); clamconf must then
    /// show them.
    #[tokio::test]
    async fn ensure_composes_the_log_once_its_directory_exists() {
        let e = env();
        let p = e.o.paths().clone();
        std::fs::write(&p.limits_source, TOML).expect("w");
        std::fs::create_dir_all(p.base.parent().expect("d")).expect("mk");
        std::fs::write(&p.base, BASE_26_7).expect("w");
        e.runner
            .on(&[CLAMCONF], CmdOutput::ok(&clamconf_output(&limits())));
        assert_eq!(e.o.ensure().await, Ok(OverlayState::Updated));
        let first = std::fs::read_to_string(p.overlay_conf()).expect("r");
        assert!(!first.contains("LogFile"), "{first}");
        assert_eq!(e.o.ensure().await, Ok(OverlayState::Current));

        // The directory appears: recomposed, and clamconf must show LogFile.
        make_log_dir(&p);
        let err = e.o.ensure().await.expect_err("clamconf without LogFile");
        assert!(err.contains("LogFile is disabled"), "{err}");
        e.runner.on(
            &[CLAMCONF],
            CmdOutput::ok(&clamconf_output_with(&limits(), Some(&default_log()))),
        );
        assert_eq!(e.o.ensure().await, Ok(OverlayState::Updated));
        assert_eq!(
            std::fs::read_to_string(p.overlay_conf()).expect("r"),
            compose(BASE_26_7, &limits(), Some(&default_log()))
        );
        assert_eq!(e.o.ensure().await, Ok(OverlayState::Current));
        assert!(e.o.fault().is_none());

        // A configured [logs] clamd elsewhere: clamconf showing the default
        // path is refused.
        let moved = ClamdLimitOverlay::new(
            e.runner.clone(),
            CLAMCONF,
            PGREP,
            p.clone()
                .with_log_file(Path::new("/var/log/clamav/vop-clamd.log")),
        );
        let err = moved.ensure().await.expect_err("LogFile differs");
        assert!(
            err.contains(
                "LogFile is /var/log/clamav/clamd.log, expected /var/log/clamav/vop-clamd.log"
            ),
            "{err}"
        );
        // An unsafe log path is a composition fault.
        let unsafe_log = ClamdLimitOverlay::new(
            e.runner.clone(),
            CLAMCONF,
            PGREP,
            p.clone().with_log_file(Path::new("/var/log/a b.log")),
        );
        let err = unsafe_log.ensure().await.expect_err("unsafe");
        assert!(err.contains("unsafe clamd log path"), "{err}");
        assert_eq!(unsafe_log.prune_rotated_logs(), 0);
    }

    /// clamd never deletes its rotated logs: guestd keeps the newest
    /// LOG_ROTATED_KEEP on every ensure().
    #[tokio::test]
    async fn ensure_prunes_rotated_clamd_logs() {
        let e = env();
        let p = e.o.paths().clone();
        // No log directory: nothing to do.
        assert_eq!(e.o.prune_rotated_logs(), 0);
        make_log_dir(&p);
        let log = p.log_file_on_disk();
        let dir = log.parent().expect("dir").to_path_buf();
        std::fs::write(&log, "current\n").expect("w");
        std::fs::write(dir.join("clamav_20261215.log"), "syslog\n").expect("w");
        std::fs::create_dir(dir.join("clamd.log-20200101_000000")).expect("a directory");
        for day in 10..17 {
            std::fs::write(dir.join(format!("clamd.log-202612{day}_120000")), "old\n").expect("w");
        }
        // Nothing delivered: not composed, but still pruned.
        assert_eq!(e.o.ensure().await, Ok(OverlayState::NotConfigured));
        let mut left: Vec<String> = std::fs::read_dir(&dir)
            .expect("ls")
            .map(|d| d.expect("entry").file_name().into_string().expect("utf8"))
            .collect();
        left.sort();
        assert_eq!(
            left,
            [
                "clamav_20261215.log",
                "clamd.log",
                "clamd.log-20200101_000000",
                "clamd.log-20261213_120000",
                "clamd.log-20261214_120000",
                "clamd.log-20261215_120000",
                "clamd.log-20261216_120000",
            ]
        );
        assert_eq!(e.o.prune_rotated_logs(), 0);
    }

    fn env_with_host() -> (Env, Arc<FakeHost>) {
        let dir = tempfile::tempdir().expect("tmp");
        let runner = Arc::new(FakeRunner::new());
        let host = Arc::new(FakeHost::default());
        let paths = OverlayPaths::under(dir.path(), &dir.path().join("icapd.toml"));
        let o =
            ClamdLimitOverlay::new(runner.clone(), CLAMCONF, PGREP, paths).with_host(host.clone());
        (Env { dir, runner, o }, host)
    }

    fn clamav(p: &Path) -> (PathBuf, Option<String>, Option<String>) {
        (
            p.to_path_buf(),
            Some(CLAMD_USER.to_owned()),
            Some(CLAMD_USER.to_owned()),
        )
    }

    fn mode(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).expect("meta").permissions().mode() & 0o777
    }

    /// With the host adapter guestd creates a missing log directory and
    /// file, hands both to clamav and always composes the log directives
    /// (no syslog-only composition that a later recomposition would turn
    /// into a clamd restart).
    #[tokio::test]
    async fn ensure_with_host_creates_and_hands_over_the_log() {
        let (e, host) = env_with_host();
        let p = e.o.paths().clone();
        std::fs::write(&p.limits_source, TOML).expect("w");
        std::fs::create_dir_all(p.base.parent().expect("d")).expect("mk");
        std::fs::write(&p.base, BASE_26_7).expect("w");
        e.runner.on(
            &[CLAMCONF],
            CmdOutput::ok(&clamconf_output_with(&limits(), Some(&default_log()))),
        );
        let log = p.log_file_on_disk();
        let dir = log.parent().expect("dir").to_path_buf();
        assert!(!dir.exists());
        assert_eq!(e.o.ensure().await, Ok(OverlayState::Updated));
        assert_eq!(
            std::fs::read_to_string(p.overlay_conf()).expect("r"),
            compose(BASE_26_7, &limits(), Some(&default_log()))
        );
        assert_eq!(mode(&dir), LOG_DIR_MODE);
        assert!(log.is_file());
        assert_eq!(mode(&log) & !LOG_FILE_MODE, 0, "at most 0640");
        assert_eq!(host.chowns(), [clamav(&log), clamav(&dir)]);
        // An existing log keeps its content; the composition is current.
        std::fs::write(&log, "FOUND\n").expect("w");
        assert_eq!(e.o.ensure().await, Ok(OverlayState::Current));
        assert_eq!(std::fs::read_to_string(&log).expect("r"), "FOUND\n");
        assert_eq!(host.chowns().len(), 4);
        assert!(e.o.fault().is_none());
        let _ = &e.dir;
    }

    /// A log that cannot be made usable is a composition fault and the
    /// previous composed file stays.
    #[tokio::test]
    async fn ensure_with_host_faults_when_the_log_cannot_be_prepared() {
        let (e, host) = env_with_host();
        let p = e.o.paths().clone();
        std::fs::write(&p.limits_source, TOML).expect("w");
        std::fs::create_dir_all(p.base.parent().expect("d")).expect("mk");
        std::fs::write(&p.base, BASE_26_7).expect("w");
        e.runner.on(
            &[CLAMCONF],
            CmdOutput::ok(&clamconf_output_with(&limits(), Some(&default_log()))),
        );
        assert_eq!(e.o.ensure().await, Ok(OverlayState::Updated));
        let installed = std::fs::read_to_string(p.overlay_conf()).expect("r");
        std::fs::write(&p.base, format!("{BASE_26_7}ScanELF yes\n")).expect("w");

        // Unknown clamav principal: the chown fails.
        host.forget_principal(CLAMD_USER);
        let err = e.o.ensure().await.expect_err("chown");
        assert!(
            err.contains("clamd log") && err.contains(CLAMD_USER),
            "{err}"
        );
        assert!(e.o.fault().is_some());
        assert_eq!(
            std::fs::read_to_string(p.overlay_conf()).expect("r"),
            installed
        );

        let log = p.log_file_on_disk();
        let dir = log.parent().expect("dir").to_path_buf();
        // The log path is a directory.
        let (e2, _) = env_with_host();
        let p2 = e2.o.paths().clone();
        std::fs::create_dir_all(p2.log_file_on_disk()).expect("dir as log");
        let dir2 = p2.log_file_on_disk().parent().expect("d").to_path_buf();
        let fake = FakeHost::default();
        let err =
            prepare_log(&fake, &dir2, &p2.log_file_on_disk(), own_uid()).expect_err("not a file");
        assert!(err.contains("not a regular file"), "{err}");
        // The log directory is a file.
        std::fs::remove_dir_all(&dir).expect("rm");
        std::fs::write(&dir, "x").expect("file as dir");
        let err = prepare_log(&fake, &dir, &log, own_uid()).expect_err("not a dir");
        assert!(err.contains("not a directory"), "{err}");
        // The directory cannot be created (a file is in the way).
        let below = dir.join("sub");
        let err =
            prepare_log(&fake, &below, &below.join("clamd.log"), own_uid()).expect_err("mkdir");
        assert!(err.contains("clamd log"), "{err}");
        assert!(fake.chowns().is_empty());
        let _ = (&e.dir, &e2.dir);
    }

    /// A log directory another user owns (the package's clamav) is left
    /// alone: guestd chowns nothing inside a directory it does not own.
    #[test]
    fn prepare_log_leaves_a_foreign_directory_alone() {
        let tmp = tempfile::tempdir().expect("tmp");
        let dir = tmp.path().join("clamav");
        std::fs::create_dir(&dir).expect("mk");
        let file = dir.join("clamd.log");
        let host = FakeHost::default();
        prepare_log(&host, &dir, &file, own_uid().wrapping_add(1)).expect("ok");
        assert!(host.chowns().is_empty());
        assert!(!file.exists(), "clamd creates it there");
        // guestd's own directory: an existing file is handed over as is.
        std::fs::write(&file, "x\n").expect("w");
        prepare_log(&host, &dir, &file, own_uid()).expect("ok");
        assert_eq!(host.chowns(), [clamav(&file), clamav(&dir)]);
        assert_eq!(std::fs::read_to_string(&file).expect("r"), "x\n");
    }

    /// The wired paths follow the configuration: LogFile is the streamed
    /// `[logs] clamd`.
    #[test]
    fn overlay_paths_for_config() {
        let mut cfg = crate::config::GuestdConfig::default();
        cfg.paths.files_root = "/stage".into();
        cfg.logs.clamd = "/var/log/clamav/vop-clamd.log".into();
        let p = OverlayPaths::for_config(&cfg);
        assert_eq!(p.log_file, PathBuf::from("/var/log/clamav/vop-clamd.log"));
        assert_eq!(
            p.log_file_on_disk(),
            PathBuf::from("/stage/var/log/clamav/vop-clamd.log")
        );
        assert_eq!(p.base, PathBuf::from("/stage/usr/local/etc/clamd.conf"));
        assert_eq!(
            p.limits_source,
            cfg.paths
                .guest_file(vop_contracts::guest::GuestFileTarget::IcapdConfig)
        );
    }

    /// Concurrent ensure() calls (reconcile task and a controller-started
    /// clamd) are serialized and both succeed.
    #[tokio::test]
    async fn concurrent_ensure_is_serialized() {
        let e = env();
        let p = e.o.paths().clone();
        std::fs::write(&p.limits_source, TOML).expect("w");
        std::fs::create_dir_all(p.base.parent().expect("d")).expect("mk");
        std::fs::write(&p.base, BASE).expect("w");
        e.runner
            .on(&[CLAMCONF], CmdOutput::ok(&clamconf_output(&limits())));
        let held = e.o.apply.lock().await;
        let pending = e.o.ensure();
        tokio::pin!(pending);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut pending)
                .await
                .is_err(),
            "ensure waits for the running apply"
        );
        drop(held);
        let (a, b) = tokio::join!(pending, e.o.ensure());
        assert_eq!(a, Ok(OverlayState::Updated));
        assert_eq!(b, Ok(OverlayState::Current));
    }
}
