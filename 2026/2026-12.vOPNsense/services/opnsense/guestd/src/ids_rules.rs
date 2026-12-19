//! Requirements: SEC-001, SEC-002, FAIL-001, FAIL-002, UPD-001, UPD-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42795fe5-7147-4ce8-8982-e971a791fba1
//!
//! Network Suricata rule set: offline rule files installed through
//! OPNsense's own rule mechanism, and the fail-closed rule set check.
//!
//! OPNsense 26.7 keeps two rule directories:
//!
//! * `/usr/local/etc/suricata/rules/` (`source_dir`): the rule *source*,
//!   where `rule-updater.py` (`configctl ids update`) downloads the
//!   enabled rule files of the IDS model and where the user rule template
//!   writes `OPNsense.rules`. The updater deletes metadata-listed files
//!   that are *not* enabled; it never touches an enabled file whose
//!   download fails (offline);
//! * `/usr/local/etc/suricata/opnsense.rules/` (`rules_dir`): the
//!   *installed* set Suricata loads. `installRules.py` (`configctl ids
//!   reload`, also the second half of `ids update`) rewrites it from the
//!   source directory with the rule policy applied and **deletes every
//!   other `*.rules`/`*.txt` file** in it.
//!
//! Live OPNsense 26.7 (qualification runs 8/9): rule files copied straight
//! into `opnsense.rules/` were deleted by the next `configctl ids reload`
//! (the threshold delivery), leaving only `OPNsense.rules`, so the network
//! instance ran without ET rules while `/v1/versions` reported one file.
//!
//! [`IdsRules::ensure`] therefore installs offline content the OPNsense
//! way, and only while the IDS model is enabled
//! (`OPNsense/IDS/general/enabled` = 1 in `config.xml`): every `*.rules`
//! file of the offline directory (`offline_dir`, filled by the operator's
//! offline content delivery) whose name is an **enabled** rule file of the
//! IDS model (`OPNsense/IDS/files/file`) is copied into the source
//! directory (atomic write, mode `0644`, the offline file's modification
//! time). A source file that is an online download is left alone: it
//! carries OPNsense's download marker (`#@opnsense_download_hash:`, written
//! for sources with a version URL) or is newer than the offline copy. When
//! a file was written or an enabled offline file is missing from the
//! installed set, `configctl ids reload` installs them and signals
//! Suricata, and the installed set is checked again.
//!
//! Nothing else in the product downloads rules (the IDS model is rendered
//! without an update schedule and the controller applies it with `ids
//! restart`), so guestd does, in two places.
//!
//! When the model enables rule files and the installed set
//! still has no active rule, `ensure` runs `configctl ids update` once:
//! `rule-updater.py` downloads the enabled files (keeping an enabled file
//! whose download fails, so offline content survives) and `installRules.py`
//! installs them. A set that is still empty afterwards is an error (no
//! offline content and no download).
//!
//! The background task additionally keeps a non-empty set current
//! (the refresh part of [`IdsRules::reconcile`]): it runs `configctl ids
//! update` when the last update is [`UPDATE_INTERVAL`] old, or when an
//! enabled rule file is not installed and no update has tried to get it.
//! The time of the last update and the files it could not get are kept in
//! the state directory, so a guestd restart does not repeat it and a file
//! the feed does not have is asked for once per interval. The update never
//! runs in the apply path, and its failure is a warning: the installed set
//! stays (the updater keeps a file whose download fails) and the next
//! attempt follows the retry delays up to [`UPDATE_RETRY_MAX`].
//! `rule-updater.py` reports success even when every download failed, so an
//! update counts only when it wrote a rule file.
//!
//! Downloaded rules are not reviewed yet. The controller reads the new set,
//! queues new and changed rules for review and pushes the policy; until
//! then an unknown rule must only alert. The IDS model has an `alert`
//! override for every *known* unapproved rule that ships a blocking action,
//! but none for a new one. With the inline mode (IPS) guestd therefore
//! rewrites the blocking action of downloaded source rules without an
//! approved `drop` override to `alert` ([`demote_unapproved`]) and installs
//! them again. An override approved later still turns the rule into `drop`.
//!
//! `ensure` runs after every successful `ids start|restart|reload|update`
//! that guestd executes (immediately) and from a background task once a
//! minute ([`IdsRules::reconcile`]), which backs off exponentially (2 min
//! up to [`BACKOFF_MAX`]) after a failed attempt so a broken
//! `installRules.py` or a failing download is not retried every minute.
//!
//! [`IdsRules::state`] counts the active rules of the installed set
//! (cached until a file changes) and reads Suricata's last rule load
//! (`N rules successfully loaded` / `no rules were loaded`) from its log
//! ([`resolve_load_log`], [`parse_load_log`]); while a reload that guestd
//! requested has not logged its outcome ([`RELOAD_GRACE`]) the older load
//! line does not count.
//! A running network instance whose installed set has no active rule
//! besides `OPNsense.rules`, or that loaded no rule, is a fault: health
//! reports it as not running and `/v1/versions` lists the reason while the
//! network IDS is enabled or running (fail closed, FAIL-001).
//!
//! The offline `version.txt` describes the offline files only:
//! [`offline_version_applies`] tells whether the installed set is exactly
//! the offline content (each installed file's source copy equals its
//! offline copy), otherwise the ruleset is identified by its digest.

use crate::config::IdsConfig;
use crate::configctl::Configctl;
use crate::error::GuestdError;
use crate::xml_dom;
use std::collections::BTreeSet;
use std::io::{BufRead, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use vop_contracts::guest::ConfigctlAction;
use vop_contracts::guest::content::validate_rule_file_name;

/// User rule file OPNsense renders into every rule set (not a ruleset).
pub const OPNSENSE_USER_RULES: &str = "OPNsense.rules";
/// First-line marker of a file `rule-updater.py` downloaded.
pub const DOWNLOAD_HASH_MARKER: &[u8] = b"#@opnsense_download_hash:";
/// Largest offline rule file accepted.
pub const OFFLINE_FILE_MAX_LEN: u64 = 128 * 1024 * 1024;
/// Most offline rule files considered.
pub const OFFLINE_FILES_MAX: usize = 1024;
/// Bytes read from the end of the Suricata log.
pub const LOAD_LOG_TAIL: u64 = 256 * 1024;
/// First background retry delay after a failed [`IdsRules::ensure`]
/// (doubled per further failure).
pub const BACKOFF_BASE: Duration = Duration::from_secs(120);
/// Longest background retry delay.
pub const BACKOFF_MAX: Duration = Duration::from_secs(30 * 60);
/// Age of the last rule update at which the background task runs the next.
pub const UPDATE_INTERVAL: Duration = Duration::from_secs(24 * 3600);
/// Longest delay before a rule update is tried again (every update makes
/// Suricata reload its rules, so a guest without Internet must not repeat
/// it every [`BACKOFF_MAX`]).
pub const UPDATE_RETRY_MAX: Duration = Duration::from_secs(6 * 3600);
/// File name of the persisted [`UpdateRecord`] in the state directory.
pub const UPDATE_RECORD_FILE: &str = "ids-update.json";
/// Suricata rule actions that block traffic in inline mode.
const BLOCKING_ACTIONS: [&str; 5] = ["drop", "reject", "rejectsrc", "rejectdst", "rejectboth"];
/// How long a rule reload that guestd requested (`configctl ids
/// reload|update`) may take before the Suricata log must show its outcome.
/// Until then the last load line, which predates the request, does not
/// count: OPNsense signals the running instance and Suricata reloads
/// asynchronously (live 26.7: the apply's verification ran one second
/// before Suricata logged "rule reload starting", after the first start
/// had logged "no rules were loaded").
pub const RELOAD_GRACE: Duration = Duration::from_secs(180);
/// Log text that ends a rule load or reload.
const LOAD_OUTCOMES: [&str; 4] = [
    "rule reload complete",
    "rules successfully loaded",
    "no rules were loaded",
    "rule reload failed",
];
/// Suricata rule actions (`suricata.yaml` action-order plus `config`).
const RULE_ACTIONS: [&str; 8] = [
    "alert",
    "drop",
    "pass",
    "reject",
    "rejectsrc",
    "rejectdst",
    "rejectboth",
    "config",
];

/// The IDS model of `config.xml` as the rule handling needs it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IdsModel {
    /// `OPNsense/IDS/general/enabled` is 1 (network IDS on).
    pub enabled: bool,
    /// Enabled rule files (`OPNsense/IDS/files/file` with
    /// `<enabled>1</enabled>` and a valid name).
    pub files: BTreeSet<String>,
    /// `OPNsense/IDS/general/mode` is not a capture-only mode: rule actions
    /// can block traffic (IPS).
    pub inline: bool,
    /// SIDs with an enabled `drop` override (`OPNsense/IDS/rules/rule`):
    /// the rules the operator approved for blocking.
    pub approved_drops: BTreeSet<u32>,
}

/// The IDS model of `config_xml`.
pub fn ids_model(config_xml: &str) -> Result<IdsModel, GuestdError> {
    let root = xml_dom::parse_document(config_xml)?;
    let enabled = root
        .find_path(&["OPNsense", "IDS", "general"])
        .and_then(|g| g.child_text("enabled"))
        .is_some_and(|v| v.trim() == "1");
    let files = root
        .find_path(&["OPNsense", "IDS", "files"])
        .map(|files| {
            files
                .children_named("file")
                .filter(|f| f.child_text("enabled").as_deref().map(str::trim) == Some("1"))
                .filter_map(|f| f.child_text("filename").map(|n| n.trim().to_owned()))
                .filter(|n| validate_rule_file_name(n).is_ok())
                .collect()
        })
        .unwrap_or_default();
    let inline = root
        .find_path(&["OPNsense", "IDS", "general"])
        .and_then(|g| g.child_text("mode"))
        .is_some_and(|m| !matches!(m.trim(), "" | "pcap"));
    let approved_drops = root
        .find_path(&["OPNsense", "IDS", "rules"])
        .map(|rules| {
            let is = |r: &xml_dom::Element, k: &str, v: &str| {
                r.child_text(k).as_deref().map(str::trim) == Some(v)
            };
            rules
                .children_named("rule")
                .filter(|r| is(r, "enabled", "1") && is(r, "action", "drop"))
                .filter_map(|r| r.child_text("sid")?.trim().parse().ok())
                .collect()
        })
        .unwrap_or_default();
    Ok(IdsModel {
        enabled,
        files,
        inline,
        approved_drops,
    })
}

/// The rule files the IDS model of `config_xml` enables
/// (`OPNsense/IDS/files/file` with `<enabled>1</enabled>`).
pub fn enabled_rule_files(config_xml: &str) -> Result<BTreeSet<String>, GuestdError> {
    Ok(ids_model(config_xml)?.files)
}

/// The IDS model of the `config.xml` at `path` (blocking); a missing file
/// is a disabled model.
pub fn read_ids_model(path: &Path) -> Result<IdsModel, GuestdError> {
    match std::fs::read_to_string(path) {
        Ok(x) => ids_model(&x),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(IdsModel::default()),
        Err(e) => Err(GuestdError::io(path, e)),
    }
}

/// True for an active (not commented out) Suricata rule line.
pub fn is_active_rule(line: &str) -> bool {
    line.split_whitespace()
        .next()
        .is_some_and(|w| RULE_ACTIONS.contains(&w))
}

/// The `sid` option of a rule line.
fn rule_sid(line: &str) -> Option<u32> {
    line.match_indices("sid:").find_map(|(i, _)| {
        // The option name itself, not the end of another word.
        let before = line[..i].trim_end();
        if !(before.ends_with(';') || before.ends_with('(')) {
            return None;
        }
        line[i + 4..].split(';').next()?.trim().parse().ok()
    })
}

/// `text` with the blocking action of every active rule that has no
/// approved drop replaced by `alert`, and the number of rules changed
/// (`None`: nothing to change). A rule whose `sid` cannot be read counts as
/// not approved. Everything else keeps its bytes.
pub fn demote_unapproved(text: &[u8], approved: &BTreeSet<u32>) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::with_capacity(text.len());
    let mut changed = 0;
    for line in text.split_inclusive(|b| *b == b'\n') {
        let start = line
            .iter()
            .position(|b| !b.is_ascii_whitespace())
            .unwrap_or(line.len());
        let body = &line[start..];
        let end = body
            .iter()
            .position(u8::is_ascii_whitespace)
            .unwrap_or(body.len());
        let blocking = BLOCKING_ACTIONS
            .iter()
            .any(|a| a.as_bytes() == &body[..end]);
        if blocking
            && !rule_sid(&String::from_utf8_lossy(body)).is_some_and(|s| approved.contains(&s))
        {
            out.extend_from_slice(&line[..start]);
            out.extend_from_slice(b"alert");
            out.extend_from_slice(&body[end..]);
            changed += 1;
        } else {
            out.extend_from_slice(line);
        }
    }
    (changed > 0).then_some((out, changed))
}

/// Number of active rules `r` yields (lines; invalid UTF-8 is replaced).
pub fn count_active_rules(r: impl Read) -> std::io::Result<u64> {
    let mut reader = std::io::BufReader::new(r);
    let mut buf = Vec::new();
    let mut n = 0u64;
    loop {
        buf.clear();
        if reader.read_until(b'\n', &mut buf)? == 0 {
            return Ok(n);
        }
        if is_active_rule(&String::from_utf8_lossy(&buf)) {
            n += 1;
        }
    }
}

/// Rules Suricata reported loaded by its last rule load in `log`
/// (`... N rules successfully loaded, ...`, or 0 for `... but no rules
/// were loaded`); `None` when the log has no load line.
///
/// OPNsense logs Suricata at notice level, where a successful load or
/// reload reports no count (`N rules successfully loaded` is an Info
/// line) but a load without rules still logs its Warning (`N rule files
/// specified, but no rules were loaded!`), and `configctl ids reload`
/// reloads the running instance (live 26.7: the first start, before the
/// rules were installed, logged "no rules were loaded"; the reloads that
/// installed 38 ET files logged only "rule reload starting" / "rule
/// reload complete"). So the log is read backwards by load:
///
/// * a completed reload (`rule reload complete`) decides by the lines
///   back to its `rule reload starting`: a load line in that span counts
///   (`Some(0)` for a reload that loaded nothing), none means the count is
///   unknown (`None`; the installed-set check still applies);
/// * a failed reload (`rule reload failed`) keeps the previous rule set:
///   its span is skipped and the load before it counts;
/// * lines of an RFC 5424 syslog record whose process id differs from the
///   newest record's are another (earlier) Suricata process and do not
///   count, so a restart that logged no count is unknown rather than the
///   old process's outcome.
pub fn parse_load_log(log: &str) -> Option<u64> {
    let current = log.lines().rev().find_map(syslog_pid);
    let mut lines = log
        .lines()
        .rev()
        .filter(|l| syslog_pid(l).is_none_or(|p| Some(p) == current));
    while let Some(l) = lines.next() {
        if l.contains("rule reload complete") {
            for m in lines.by_ref() {
                if m.contains("rule reload starting") {
                    return None;
                }
                if let Some(n) = load_count(m) {
                    return Some(n);
                }
            }
            return None;
        }
        if l.contains("rule reload failed") {
            if lines.by_ref().any(|m| m.contains("rule reload starting")) {
                continue;
            }
            return None;
        }
        if let Some(n) = load_count(l) {
            return Some(n);
        }
    }
    None
}

/// The rule count of a Suricata load line.
fn load_count(l: &str) -> Option<u64> {
    if l.contains("no rules were loaded") {
        return Some(0);
    }
    l.split_once(" rules successfully loaded")
        .and_then(|(before, _)| before.split_whitespace().last()?.parse().ok())
}

/// The PROCID of an RFC 5424 syslog line (`<PRI>1 TIMESTAMP HOST APP
/// PROCID ...`, OPNsense's log format); `None` for other lines.
fn syslog_pid(l: &str) -> Option<&str> {
    let mut f = l.split_whitespace();
    let (pri, version) = f.next()?.strip_prefix('<')?.split_once('>')?;
    if pri.is_empty() || !pri.bytes().all(|b| b.is_ascii_digit()) || version != "1" {
        return None;
    }
    let pid = f.nth(3)?;
    (pid != "-").then_some(pid)
}

/// True when the Suricata log shows the outcome of the load or reload
/// requested in `p`: a [`LOAD_OUTCOMES`] line written after the request (or
/// any such line once the log was rotated to another file).
fn reload_outcome_logged(p: &PendingReload, load_log: &Path) -> bool {
    let Some(path) = resolve_load_log(load_log) else {
        return false;
    };
    let start = match &p.log {
        Some((before, len)) if *before == path => *len,
        _ => 0,
    };
    let Ok(mut f) = std::fs::File::open(&path) else {
        return false;
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len <= start {
        return false;
    }
    let start = start.max(len.saturating_sub(LOAD_LOG_TAIL));
    let mut buf = Vec::new();
    if f.seek(std::io::SeekFrom::Start(start)).is_err()
        || f.take(LOAD_LOG_TAIL).read_to_end(&mut buf).is_err()
    {
        return false;
    }
    let text = String::from_utf8_lossy(&buf);
    LOAD_OUTCOMES.iter().any(|o| text.contains(o))
}

/// The Suricata log file to read for `load_log`: the path itself, or,
/// when it does not exist and is OPNsense's `latest.log` link, the newest
/// `<directory name>_<YYYYMMDD>.log` beside it. OPNsense creates the
/// `latest.log` link only when it rotates the logs, so on live 26.7 it was
/// missing for the whole first day while Suricata logged to
/// `/var/log/suricata/suricata_<date>.log`.
pub fn resolve_load_log(path: &Path) -> Option<PathBuf> {
    if path.exists() {
        return Some(path.to_path_buf());
    }
    if path.file_name()? != "latest.log" {
        return None;
    }
    let dir = path.parent()?;
    let prefix = format!("{}_", dir.file_name()?.to_str()?);
    std::fs::read_dir(dir)
        .ok()?
        .filter_map(Result::ok)
        .filter_map(|e| {
            let n = e.file_name().into_string().ok()?;
            (n.starts_with(&prefix) && n.ends_with(".log")).then(|| e.path())
        })
        .max()
}

/// The network rule set as Suricata sees it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RuleSetState {
    /// Installed rule files besides `OPNsense.rules`.
    pub files: u32,
    /// Active rules in them.
    pub active_rules: u64,
    /// Rules of Suricata's last load, when its log has one.
    pub loaded: Option<u64>,
}

impl RuleSetState {
    /// The fail-closed fault of a network instance running this set.
    pub fn fault(&self) -> Option<String> {
        if self.active_rules == 0 {
            return Some(format!(
                "network IDS rule set is empty: no active rule besides {OPNSENSE_USER_RULES} \
                 ({} other rule files installed)",
                self.files
            ));
        }
        if self.loaded == Some(0) {
            return Some("network Suricata loaded no rules (last rule load)".into());
        }
        None
    }

    /// One-line summary.
    pub fn summary(&self) -> String {
        let loaded = self
            .loaded
            .map(|l| format!(", {l} loaded"))
            .unwrap_or_default();
        format!(
            "{} rules in {} files{loaded}",
            self.active_rules, self.files
        )
    }
}

/// What [`IdsRules::ensure`] did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SeedReport {
    /// Enabled offline rule files.
    pub offline: Vec<String>,
    /// Files written into the source directory.
    pub written: Vec<String>,
    /// `configctl ids reload` ran.
    pub reloaded: bool,
    /// `configctl ids update` ran (the installed set had no active rule).
    pub updated: bool,
    /// The background update of a non-empty set (`None`: not due).
    pub refresh: Option<RefreshOutcome>,
}

/// Result of a background `configctl ids update` ([`IdsRules::reconcile`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshOutcome {
    /// The update wrote rule files.
    Updated {
        /// Source files written.
        files: usize,
        /// Unapproved blocking rules turned into alerts (inline mode).
        demoted: usize,
    },
    /// The update wrote nothing (the feeds are unchanged or unreachable)
    /// and no enabled file is newly missing.
    Unchanged,
    /// The update failed; the installed set is still in use.
    Failed(String),
}

/// The last rule update, persisted as [`UPDATE_RECORD_FILE`].
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct UpdateRecord {
    /// When an update last wrote rule files (Unix seconds).
    pub at: u64,
    /// Enabled rule files it did not get: not a reason for another update
    /// before the next one is due.
    pub missing: BTreeSet<String>,
}

impl SeedReport {
    /// True when nothing had to be done.
    pub fn is_noop(&self) -> bool {
        self.written.is_empty() && !self.reloaded && !self.updated && self.refresh.is_none()
    }
}

/// What [`IdsRules::prepare`] found and did (blocking part of `ensure`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Prepared {
    model: IdsModel,
    offline: Vec<String>,
    written: Vec<String>,
}

/// Background retry state of [`IdsRules::reconcile`].
#[derive(Debug, Default)]
struct Backoff {
    failures: u32,
    next: Option<Instant>,
}

fn delay_up_to(failures: u32, max: Duration) -> Duration {
    let factor = 1u32 << failures.saturating_sub(1).min(16);
    BACKOFF_BASE.saturating_mul(factor).min(max)
}

/// Retry delay after `failures` consecutive failures (>= 1).
pub fn backoff_delay(failures: u32) -> Duration {
    delay_up_to(failures, BACKOFF_MAX)
}

/// Retry delay of the background update after `failures` consecutive
/// failures (>= 1): [`backoff_delay`], growing on to [`UPDATE_RETRY_MAX`].
pub fn update_retry_delay(failures: u32) -> Duration {
    delay_up_to(failures, UPDATE_RETRY_MAX)
}

fn unix_secs(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Stat identity of a file.
type Stamp = (String, u64, Option<SystemTime>);
/// Stat identity of the Suricata log.
type LogStamp = (PathBuf, u64, Option<SystemTime>);
/// Installed files and their (file, active rule) counts.
type RuleCounts = (Vec<Stamp>, u32, u64);

#[derive(Debug, Default)]
struct Cache {
    rules: Option<RuleCounts>,
    log: Option<(LogStamp, Option<u64>)>,
}

/// Offline rule installation and the rule set check.
#[derive(Debug)]
pub struct IdsRules {
    cfg: IdsConfig,
    config_xml: PathBuf,
    cache: Mutex<Cache>,
    backoff: Mutex<Backoff>,
    /// Retry state of the background update.
    refresh: Mutex<Backoff>,
    /// Where [`UpdateRecord`] is kept (`None`: in memory only).
    record_path: Option<PathBuf>,
    record: Mutex<Option<UpdateRecord>>,
    pending: Mutex<Option<PendingReload>>,
    reload_grace: Duration,
}

/// A rule reload guestd requested whose outcome the log does not show yet.
#[derive(Debug, Clone)]
struct PendingReload {
    at: Instant,
    /// The Suricata log and its length when the reload was requested.
    log: Option<(PathBuf, u64)>,
}

fn regular_rule_files(dir: &Path) -> std::io::Result<Vec<(String, PathBuf, std::fs::Metadata)>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if validate_rule_file_name(&name).is_err() {
            continue;
        }
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.is_file() {
            out.push((name, path, meta));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn starts_with_marker(path: &Path) -> std::io::Result<bool> {
    let mut f = std::fs::File::open(path)?;
    let mut head = [0u8; DOWNLOAD_HASH_MARKER.len()];
    let mut got = 0;
    while got < head.len() {
        let n = f.read(&mut head[got..])?;
        if n == 0 {
            break;
        }
        got += n;
    }
    Ok(got == head.len() && head == DOWNLOAD_HASH_MARKER)
}

fn same_content(a: &Path, b: &Path) -> std::io::Result<bool> {
    Ok(std::fs::read(a)? == std::fs::read(b)?)
}

/// True when the regular file `copy` equals `original` (`original_meta`):
/// the stamp [`install_file`] leaves (same length and modification time)
/// or, for the same length, the same bytes.
fn matches_copy(original: &Path, original_meta: &std::fs::Metadata, copy: &Path) -> bool {
    let Ok(c) = std::fs::symlink_metadata(copy) else {
        return false;
    };
    if !c.is_file() || c.len() != original_meta.len() {
        return false;
    }
    c.modified().ok() == original_meta.modified().ok()
        || same_content(original, copy).unwrap_or(false)
}

/// True when the installed rule set of `cfg` is exactly the offline
/// content, so the offline `version.txt` describes it (blocking): every
/// installed file besides `OPNsense.rules` has an offline copy and its
/// source file equals that copy (an online download replaced none of
/// them). A version file outside `offline_dir` is not offline content and
/// always applies.
pub fn offline_version_applies(cfg: &IdsConfig) -> bool {
    if !cfg.version_file.starts_with(&cfg.offline_dir) {
        return true;
    }
    let Ok(installed) = regular_rule_files(&cfg.rules_dir) else {
        return false;
    };
    let mut any = false;
    for (name, _, _) in installed
        .iter()
        .filter(|(n, _, _)| n != OPNSENSE_USER_RULES)
    {
        let offline = cfg.offline_dir.join(name);
        let Ok(meta) = std::fs::symlink_metadata(&offline) else {
            return false;
        };
        if !meta.is_file() || !matches_copy(&offline, &meta, &cfg.source_dir.join(name)) {
            return false;
        }
        any = true;
    }
    any
}

/// Atomic copy of `src` to `dest` (mode 0644, `src`'s modification time).
fn install_file(src: &Path, dest: &Path, modified: Option<SystemTime>) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let dir = dest.parent().unwrap_or(Path::new("/"));
    let name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = dir.join(format!(".{name}.vop-tmp"));
    let result = (|| {
        let bytes = std::fs::read(src)?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        if let Some(m) = modified {
            f.set_modified(m)?;
        }
        drop(f);
        std::fs::rename(&tmp, dest)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

impl IdsRules {
    /// Rule handling for `cfg`, with the IDS model read from `config_xml`.
    pub fn new(cfg: &IdsConfig, config_xml: &Path) -> IdsRules {
        IdsRules {
            cfg: cfg.clone(),
            config_xml: config_xml.to_path_buf(),
            cache: Mutex::new(Cache::default()),
            backoff: Mutex::new(Backoff::default()),
            refresh: Mutex::new(Backoff::default()),
            record_path: None,
            record: Mutex::new(None),
            pending: Mutex::new(None),
            reload_grace: RELOAD_GRACE,
        }
    }

    /// Keeps the [`UpdateRecord`] in `state_dir` over restarts.
    pub fn with_state_dir(mut self, state_dir: &Path) -> IdsRules {
        self.record_path = Some(state_dir.join(UPDATE_RECORD_FILE));
        self
    }

    fn record_state(&self) -> std::sync::MutexGuard<'_, Option<UpdateRecord>> {
        self.record
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The last update (blocking). An unreadable record counts as none.
    fn update_record(&self) -> Option<UpdateRecord> {
        let mut state = self.record_state();
        if state.is_none()
            && let Some(p) = &self.record_path
        {
            *state = std::fs::read(p)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok());
        }
        state.clone()
    }

    /// Records an update that wrote rule files at `wall` (blocking). It
    /// stays in memory when it cannot be written.
    fn record_update(&self, wall: SystemTime, model: &IdsModel) {
        let files: Vec<String> = model.files.iter().cloned().collect();
        let record = UpdateRecord {
            at: unix_secs(wall),
            missing: self.missing_installed(&files).into_iter().collect(),
        };
        if let Some(p) = &self.record_path {
            let written = serde_json::to_vec(&record)
                .map_err(|e| e.to_string())
                .and_then(|b| crate::apply::atomic_write(p, &b, 0o600).map_err(|e| e.to_string()));
            if let Err(e) = written {
                tracing::warn!(path = %p.display(), error = %e, "IDS rule update time not saved");
            }
        }
        *self.record_state() = Some(record);
    }

    /// Why the rules of `model` should be updated at `wall`, if they should
    /// (blocking).
    fn update_due(&self, model: &IdsModel, wall: SystemTime) -> Option<String> {
        if !model.enabled || model.files.is_empty() {
            return None;
        }
        let Some(last) = self.update_record() else {
            return Some("no rule update recorded".into());
        };
        // A time in the future comes from a wrong clock: not trusted.
        let fresh = unix_secs(wall)
            .checked_sub(last.at)
            .is_some_and(|age| age < UPDATE_INTERVAL.as_secs());
        if !fresh {
            return Some("the last rule update is a day old".into());
        }
        let files: Vec<String> = model.files.iter().cloned().collect();
        let new: Vec<String> = self
            .missing_installed(&files)
            .into_iter()
            .filter(|f| !last.missing.contains(f))
            .collect();
        (!new.is_empty()).then(|| format!("rule files not installed: {}", new.join(", ")))
    }

    /// Stat identity of the enabled source files (blocking).
    fn source_stamps(&self, model: &IdsModel) -> BTreeSet<Stamp> {
        model
            .files
            .iter()
            .filter_map(|n| {
                let m = std::fs::symlink_metadata(self.cfg.source_dir.join(n)).ok()?;
                m.is_file().then(|| (n.clone(), m.len(), m.modified().ok()))
            })
            .collect()
    }

    /// Applies [`demote_unapproved`] to the downloaded enabled source files
    /// (blocking) and returns the number of rules changed. Files equal to
    /// their offline copy are not downloads and stay as they are. A changed
    /// file keeps its modification time, so it still counts as the download
    /// it is.
    fn demote_downloads(&self, model: &IdsModel) -> Result<usize, GuestdError> {
        let mut demoted = 0;
        for name in &model.files {
            let path = self.cfg.source_dir.join(name);
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            let offline = self.cfg.offline_dir.join(name);
            let is_offline = std::fs::symlink_metadata(&offline)
                .is_ok_and(|m| m.is_file() && matches_copy(&offline, &m, &path));
            if !meta.is_file() || is_offline {
                continue;
            }
            let io = |e| GuestdError::io(&path, e);
            let text = std::fs::read(&path).map_err(io)?;
            let Some((text, n)) = demote_unapproved(&text, &model.approved_drops) else {
                continue;
            };
            crate::apply::atomic_write(&path, &text, 0o644)?;
            if let Ok(m) = meta.modified() {
                std::fs::File::options()
                    .write(true)
                    .open(&path)
                    .and_then(|f| f.set_modified(m))
                    .map_err(io)?;
            }
            demoted += n;
        }
        Ok(demoted)
    }

    /// Records that guestd is about to make the running network Suricata
    /// reload its rules ([`RELOAD_GRACE`]).
    fn reload_requested(&self) {
        let log = resolve_load_log(&self.cfg.load_log)
            .and_then(|p| std::fs::metadata(&p).ok().map(|m| (p, m.len())));
        *self.pending_state() = Some(PendingReload {
            at: Instant::now(),
            log,
        });
    }

    /// Forgets the reload recorded by [`Self::reload_requested`] when its
    /// `configctl` request failed (an error or a not-ok status): no reload
    /// follows, so the last load line counts again. Returns `err`.
    fn reload_not_started(&self, err: String) -> String {
        *self.pending_state() = None;
        err
    }

    fn pending_state(&self) -> std::sync::MutexGuard<'_, Option<PendingReload>> {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// True while a requested reload has no outcome in the log yet and
    /// [`RELOAD_GRACE`] has not run out (blocking: reads the log).
    fn reload_pending(&self) -> bool {
        let mut pending = self.pending_state();
        let Some(p) = pending.as_ref() else {
            return false;
        };
        if p.at.elapsed() >= self.reload_grace || reload_outcome_logged(p, &self.cfg.load_log) {
            *pending = None;
            return false;
        }
        true
    }

    /// True for the `ids` actions after which the offline rules are
    /// ensured (`start`, `restart`, `reload`, `update`).
    pub fn applies_to(a: &ConfigctlAction) -> bool {
        a.service == "ids"
            && a.args.is_empty()
            && matches!(a.action.as_str(), "start" | "restart" | "reload" | "update")
    }

    /// Enabled offline rule files of `model` (blocking):
    /// `(name, path, metadata)`; none while the IDS is disabled.
    fn enabled_offline(
        &self,
        model: &IdsModel,
    ) -> Result<Vec<(String, PathBuf, std::fs::Metadata)>, GuestdError> {
        if !model.enabled || model.files.is_empty() {
            return Ok(Vec::new());
        }
        let offline = match regular_rule_files(&self.cfg.offline_dir) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(GuestdError::io(&self.cfg.offline_dir, e)),
        };
        Ok(offline
            .into_iter()
            .filter(|(n, _, m)| model.files.contains(n) && m.len() <= OFFLINE_FILE_MAX_LEN)
            .take(OFFLINE_FILES_MAX)
            .collect())
    }

    /// Reads the IDS model and copies its enabled offline rule files into
    /// the source directory (blocking).
    fn prepare(&self) -> Result<Prepared, GuestdError> {
        let model = read_ids_model(&self.config_xml)?;
        let offline = self.enabled_offline(&model)?;
        let names: Vec<String> = offline.iter().map(|(n, _, _)| n.clone()).collect();
        let written = self.copy_offline(&offline)?;
        Ok(Prepared {
            model,
            offline: names,
            written,
        })
    }

    /// Copies the enabled offline rule files into the source directory
    /// (blocking). Returns the enabled offline names and those written.
    pub fn seed(&self) -> Result<(Vec<String>, Vec<String>), GuestdError> {
        let p = self.prepare()?;
        Ok((p.offline, p.written))
    }

    fn copy_offline(
        &self,
        offline: &[(String, PathBuf, std::fs::Metadata)],
    ) -> Result<Vec<String>, GuestdError> {
        if offline.is_empty() {
            return Ok(Vec::new());
        }
        let src_dir = &self.cfg.source_dir;
        if !src_dir.is_dir() {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(src_dir)
                .map_err(|e| GuestdError::io(src_dir, e))?;
        }
        let mut written = Vec::new();
        for (name, path, meta) in offline {
            let dest = src_dir.join(name);
            let modified = meta.modified().ok();
            match std::fs::symlink_metadata(&dest) {
                Ok(d) if d.is_file() => {
                    // An online download: OPNsense's marker, or newer
                    // than the offline copy (an installed copy keeps the
                    // offline modification time).
                    let newer =
                        matches!((d.modified().ok(), modified), (Some(a), Some(b)) if a > b);
                    if newer || starts_with_marker(&dest).map_err(|e| GuestdError::io(&dest, e))? {
                        continue;
                    }
                    let quick_same = d.len() == meta.len() && d.modified().ok() == modified;
                    if quick_same
                        || same_content(path, &dest).map_err(|e| GuestdError::io(&dest, e))?
                    {
                        continue;
                    }
                }
                Ok(_) => {
                    return Err(GuestdError::Conflict(format!(
                        "{} is not a regular file",
                        dest.display()
                    )));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(GuestdError::io(&dest, e)),
            }
            install_file(path, &dest, modified).map_err(|e| GuestdError::io(&dest, e))?;
            written.push(name.clone());
        }
        Ok(written)
    }

    /// The names of `names` that are not installed (blocking).
    pub fn missing_installed(&self, names: &[String]) -> Vec<String> {
        names
            .iter()
            .filter(|n| {
                !std::fs::symlink_metadata(self.cfg.rules_dir.join(n)).is_ok_and(|m| m.is_file())
            })
            .cloned()
            .collect()
    }

    /// Installs the enabled offline rule files through OPNsense and
    /// downloads the enabled rule files when the installed set has no
    /// active rule (see the module documentation).
    pub async fn ensure(self: &Arc<Self>, configctl: &Configctl) -> Result<SeedReport, String> {
        let p = self
            .blocking(|ids| ids.prepare())
            .await?
            .map_err(|e| format!("offline IDS rules: {e}"))?;
        let mut report = SeedReport {
            offline: p.offline,
            written: p.written,
            ..SeedReport::default()
        };
        if !p.model.enabled {
            return Ok(report);
        }
        if !report.offline.is_empty() {
            self.install_offline(configctl, &mut report).await?;
        }
        if !p.model.files.is_empty() && self.installed_rules().await? == 0 {
            self.download(configctl, &mut report).await?;
        }
        Ok(report)
    }

    /// `configctl ids reload` when an offline file was written or is not
    /// installed.
    async fn install_offline(
        self: &Arc<Self>,
        configctl: &Configctl,
        report: &mut SeedReport,
    ) -> Result<(), String> {
        let names = report.offline.clone();
        let missing = self
            .blocking(move |ids| ids.missing_installed(&names))
            .await?;
        if report.written.is_empty() && missing.is_empty() {
            return Ok(());
        }
        let reload = ConfigctlAction::new("ids", "reload", &[]);
        self.reload_requested();
        configctl.run(&reload).await.map_err(|e| {
            self.reload_not_started(format!("installing the offline IDS rules: {e}"))
        })?;
        report.reloaded = true;
        let names = report.offline.clone();
        let missing = self
            .blocking(move |ids| ids.missing_installed(&names))
            .await?;
        if !missing.is_empty() {
            return Err(format!(
                "offline IDS rule files not installed after configctl ids reload: {}",
                missing.join(", ")
            ));
        }
        tracing::info!(
            written = report.written.len(),
            offline = report.offline.len(),
            "offline IDS rules installed through configctl ids reload"
        );
        Ok(())
    }

    /// `configctl ids update` for an installed set without active rules;
    /// fails when the set is still empty afterwards.
    async fn download(
        self: &Arc<Self>,
        configctl: &Configctl,
        report: &mut SeedReport,
    ) -> Result<(), String> {
        let update = ConfigctlAction::new("ids", "update", &[]);
        self.reload_requested();
        configctl.run(&update).await.map_err(|e| {
            self.reload_not_started(format!(
                "downloading the IDS rules (configctl ids update): {e}"
            ))
        })?;
        report.updated = true;
        let active = self.installed_rules().await?;
        if active == 0 {
            return Err(format!(
                "network IDS rule set is still empty after configctl ids update: the enabled \
                 rule files could not be downloaded and {} has no enabled offline rule file",
                self.cfg.offline_dir.display()
            ));
        }
        self.demote_and_reinstall(configctl).await?;
        self.blocking(|ids| {
            if let Ok(model) = read_ids_model(&ids.config_xml) {
                ids.record_update(SystemTime::now(), &model);
            }
        })
        .await?;
        tracing::info!(active, "IDS rules installed through configctl ids update");
        Ok(())
    }

    /// Inline mode: keeps unreviewed downloaded rules from blocking
    /// (module documentation) and installs the changed files. Returns the
    /// number of rules changed.
    async fn demote_and_reinstall(
        self: &Arc<Self>,
        configctl: &Configctl,
    ) -> Result<usize, String> {
        let demoted = self
            .blocking(|ids| {
                let model = read_ids_model(&ids.config_xml)?;
                if model.inline {
                    ids.demote_downloads(&model)
                } else {
                    Ok(0)
                }
            })
            .await?
            .map_err(|e| format!("setting unreviewed blocking rules to alert: {e}"))?;
        if demoted > 0 {
            self.reload_requested();
            configctl
                .run(&ConfigctlAction::new("ids", "reload", &[]))
                .await
                .map_err(|e| {
                    self.reload_not_started(format!(
                        "installing the unreviewed rules as alerts: {e}"
                    ))
                })?;
            tracing::info!(
                demoted,
                "downloaded rules with a blocking action alert until they are reviewed"
            );
        }
        Ok(demoted)
    }

    /// The background update of a non-empty rule set (module
    /// documentation): `None` while it is not due or a retry delay runs.
    async fn refresh(
        self: &Arc<Self>,
        configctl: &Configctl,
        now: Instant,
        wall: SystemTime,
    ) -> Option<RefreshOutcome> {
        if self.refresh_state().next.is_some_and(|next| now < next) {
            return None;
        }
        let due = self
            .blocking(move |ids| {
                let model = read_ids_model(&ids.config_xml).ok()?;
                let reason = ids.update_due(&model, wall)?;
                let stamps = ids.source_stamps(&model);
                Some((model, reason, stamps))
            })
            .await;
        let (model, reason, before) = match due {
            Ok(d) => d?,
            Err(e) => return Some(RefreshOutcome::Failed(e)),
        };
        tracing::info!(reason, "updating the IDS rules (configctl ids update)");
        let outcome = self
            .update(configctl, model, before, wall)
            .await
            .unwrap_or_else(RefreshOutcome::Failed);
        let mut r = self.refresh_state();
        match &outcome {
            RefreshOutcome::Updated { .. } => *r = Backoff::default(),
            RefreshOutcome::Unchanged => {
                *r = Backoff {
                    failures: 0,
                    next: Some(now + UPDATE_RETRY_MAX),
                }
            }
            RefreshOutcome::Failed(e) => {
                tracing::warn!(error = %e, "IDS rule update failed; the installed rules stay in use");
                r.failures = r.failures.saturating_add(1);
                r.next = Some(now + update_retry_delay(r.failures));
            }
        }
        Some(outcome)
    }

    async fn update(
        self: &Arc<Self>,
        configctl: &Configctl,
        model: IdsModel,
        before: BTreeSet<Stamp>,
        wall: SystemTime,
    ) -> Result<RefreshOutcome, String> {
        self.reload_requested();
        configctl
            .run(&ConfigctlAction::new("ids", "update", &[]))
            .await
            .map_err(|e| self.reload_not_started(format!("configctl ids update: {e}")))?;
        let demoted = self.demote_and_reinstall(configctl).await?;
        if self.installed_rules().await? == 0 {
            // Never leave Suricata without rules: the offline content, or
            // another download, at once instead of at the next tick.
            self.ensure(configctl).await?;
        }
        self.blocking(move |ids| {
            let files = ids.source_stamps(&model).difference(&before).count();
            if files > 0 {
                ids.record_update(wall, &model);
                return Ok(RefreshOutcome::Updated { files, demoted });
            }
            // Nothing written. Files an earlier update did not get either are
            // not in the feed; any other missing file is a failed download.
            let known = ids.update_record().unwrap_or_default().missing;
            let names: Vec<String> = model.files.iter().cloned().collect();
            let mut missing = ids.missing_installed(&names);
            missing.retain(|f| !known.contains(f));
            if missing.is_empty() {
                Ok(RefreshOutcome::Unchanged)
            } else {
                Err(format!(
                    "configctl ids update downloaded no rule file; {} enabled rule file(s) are \
                     not installed",
                    missing.len()
                ))
            }
        })
        .await?
    }

    /// Active rules of the installed set.
    async fn installed_rules(self: &Arc<Self>) -> Result<u64, String> {
        self.blocking(|ids| ids.state())
            .await?
            .map(|s| s.active_rules)
            .map_err(|e| format!("network IDS rule set: {e}"))
    }

    /// [`Self::ensure`] from the background task at `now` (`wall`: the same
    /// instant on the wall clock): skipped (`None`) while a retry delay
    /// after failures runs ([`backoff_delay`]). A rule set that is in place
    /// is then kept current ([`SeedReport::refresh`]); a failed update is
    /// reported there and does not fail the result.
    pub async fn reconcile(
        self: &Arc<Self>,
        configctl: &Configctl,
        now: Instant,
        wall: SystemTime,
    ) -> Option<Result<SeedReport, String>> {
        {
            let b = self.backoff_state();
            if b.next.is_some_and(|next| now < next) {
                return None;
            }
        }
        let mut r = self.ensure(configctl).await;
        if let Ok(report) = &mut r
            && !report.updated
        {
            report.refresh = self.refresh(configctl, now, wall).await;
        }
        let mut b = self.backoff_state();
        match &r {
            Ok(_) => *b = Backoff::default(),
            Err(_) => {
                b.failures = b.failures.saturating_add(1);
                b.next = Some(now + backoff_delay(b.failures));
            }
        }
        Some(r)
    }

    fn refresh_state(&self) -> std::sync::MutexGuard<'_, Backoff> {
        self.refresh
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn backoff_state(&self) -> std::sync::MutexGuard<'_, Backoff> {
        self.backoff
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Runs `f` on `self` on the blocking pool.
    async fn blocking<T: Send + 'static>(
        self: &Arc<Self>,
        f: impl FnOnce(&IdsRules) -> T + Send + 'static,
    ) -> Result<T, String> {
        let me = Arc::clone(self);
        tokio::task::spawn_blocking(move || f(&me))
            .await
            .map_err(|e| format!("offline IDS rules: {e}"))
    }

    /// Ensures the offline rules after a successful [`Self::applies_to`]
    /// action of `r` (its result is extended, or failed when the rules
    /// cannot be installed).
    pub async fn after_action(
        self: &Arc<Self>,
        configctl: &Configctl,
        a: &ConfigctlAction,
        r: vop_contracts::guest::ReloadResult,
    ) -> vop_contracts::guest::ReloadResult {
        if !r.ok || !Self::applies_to(a) {
            return r;
        }
        let result = self.ensure(configctl).await;
        if result.is_ok() {
            *self.backoff_state() = Backoff::default();
        }
        match result {
            Ok(rep) if rep.is_noop() => r,
            Ok(rep) => {
                let mut detail = r.detail.clone();
                if rep.reloaded || !rep.written.is_empty() {
                    detail.push_str(&format!(
                        "; offline IDS rules installed ({} written, {} enabled offline files)",
                        rep.written.len(),
                        rep.offline.len()
                    ));
                }
                if rep.updated {
                    detail.push_str("; IDS rules downloaded (configctl ids update)");
                }
                vop_contracts::guest::ReloadResult { detail, ..r }
            }
            Err(detail) => vop_contracts::guest::ReloadResult {
                ok: false,
                detail,
                ..r
            },
        }
    }

    /// The installed rule set (blocking; counts are cached until a file
    /// changes). A missing installed directory is an empty set.
    pub fn state(&self) -> Result<RuleSetState, GuestdError> {
        let files = match regular_rule_files(&self.cfg.rules_dir) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(GuestdError::io(&self.cfg.rules_dir, e)),
        };
        let files: Vec<_> = files
            .into_iter()
            .filter(|(n, _, _)| n != OPNSENSE_USER_RULES)
            .collect();
        let stamps: Vec<Stamp> = files
            .iter()
            .map(|(n, _, m)| (n.clone(), m.len(), m.modified().ok()))
            .collect();
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (count, active) = match &cache.rules {
            Some((s, c, a)) if *s == stamps => (*c, *a),
            _ => {
                let mut active = 0u64;
                for (_, path, _) in &files {
                    let f = std::fs::File::open(path).map_err(|e| GuestdError::io(path, e))?;
                    active += count_active_rules(f).map_err(|e| GuestdError::io(path, e))?;
                }
                let count = u32::try_from(files.len()).unwrap_or(u32::MAX);
                cache.rules = Some((stamps, count, active));
                (count, active)
            }
        };
        let loaded = if self.reload_pending() {
            None
        } else {
            self.load_log(&mut cache)
        };
        Ok(RuleSetState {
            files: count,
            active_rules: active,
            loaded,
        })
    }

    fn load_log(&self, cache: &mut Cache) -> Option<u64> {
        let path = resolve_load_log(&self.cfg.load_log)?;
        let meta = std::fs::metadata(&path).ok()?;
        let stamp = (path.clone(), meta.len(), meta.modified().ok());
        if let Some((s, v)) = &cache.log
            && *s == stamp
        {
            return *v;
        }
        let v = (|| {
            let mut f = std::fs::File::open(&path).ok()?;
            let start = meta.len().saturating_sub(LOAD_LOG_TAIL);
            f.seek(std::io::SeekFrom::Start(start)).ok()?;
            let mut buf = Vec::new();
            f.take(LOAD_LOG_TAIL).read_to_end(&mut buf).ok()?;
            parse_load_log(&String::from_utf8_lossy(&buf))
        })();
        cache.log = Some((stamp, v));
        v
    }

    /// The fail-closed fault of the installed set, if any (blocking).
    pub fn fault(&self) -> Option<String> {
        match self.state() {
            Ok(s) => s.fault(),
            Err(e) => Some(format!("network IDS rule set unreadable: {e}")),
        }
    }
}

/// The fail-closed fault of the installed rule set of `cfg` (blocking,
/// uncached; [`IdsRules::fault`]).
pub fn installed_fault(cfg: &IdsConfig) -> Option<String> {
    IdsRules::new(cfg, Path::new("")).fault()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::configctl::Allowlist;
    use crate::sys::CmdOutput;
    use crate::sys::fake::FakeRunner;
    use crate::sys::{Cmd, CommandRunner, SysError};
    use std::sync::atomic::{AtomicBool, Ordering};

    const XML: &str = "<?xml version=\"1.0\"?>\n<opnsense>\n  <OPNsense>\n    <IDS version=\"1.1.0\">\n      <general><enabled>1</enabled></general>\n      <files>\n        <file uuid=\"a\"><filename>emerging-scan.rules</filename><enabled>1</enabled></file>\n        <file uuid=\"b\"><filename>emerging-dns.rules</filename><enabled>1</enabled></file>\n        <file uuid=\"c\"><filename>emerging-tor.rules</filename><enabled>0</enabled></file>\n        <file uuid=\"d\"><filename>../evil.rules</filename><enabled>1</enabled></file>\n      </files>\n    </IDS>\n  </OPNsense>\n</opnsense>\n";
    const SCAN: &str = "# ET scan\nalert tcp any any -> any any (msg:\"a\"; sid:1;)\n#alert tcp any any -> any any (msg:\"b\"; sid:2;)\ndrop tcp any any -> any any (msg:\"c\"; sid:3;)\n";

    struct Env {
        _dir: tempfile::TempDir,
        cfg: IdsConfig,
        xml: PathBuf,
    }

    fn env() -> Env {
        let dir = tempfile::tempdir().expect("tmp");
        let root = dir.path().to_path_buf();
        let cfg = IdsConfig {
            rules_dir: root.join("opnsense.rules"),
            version_file: root.join("offline/version.txt"),
            source_dir: root.join("rules"),
            offline_dir: root.join("offline"),
            load_log: root.join("suricata.log"),
        };
        let xml = root.join("config.xml");
        std::fs::write(&xml, XML).expect("xml");
        Env {
            _dir: dir,
            cfg,
            xml,
        }
    }

    fn actions(dir: &Path) -> Allowlist {
        let mut a = Allowlist::default();
        a.parse_file(
            "ids",
            "[reload]\ncommand:/x\nparameters:\ntype:script\n\n[restart]\ncommand:/y\nparameters:\ntype:script\n\n[update]\ncommand:/z\nparameters:\ntype:script\n",
        );
        let _ = dir;
        a
    }

    /// A fake `configctl ids reload`: what `installRules.py` does.
    fn install_rules(cfg: &IdsConfig) {
        std::fs::create_dir_all(&cfg.rules_dir).expect("mk");
        for e in std::fs::read_dir(&cfg.rules_dir).expect("rd") {
            let p = e.expect("e").path();
            if p.extension().is_some_and(|x| x == "rules" || x == "txt") {
                std::fs::remove_file(p).expect("rm");
            }
        }
        for e in std::fs::read_dir(&cfg.source_dir).expect("rd") {
            let p = e.expect("e").path();
            if p.extension().is_some_and(|x| x == "rules") {
                std::fs::copy(&p, cfg.rules_dir.join(p.file_name().expect("n"))).expect("cp");
            }
        }
    }

    #[test]
    fn parsers() {
        let en = enabled_rule_files(XML).expect("xml");
        assert_eq!(
            en.into_iter().collect::<Vec<_>>(),
            ["emerging-dns.rules", "emerging-scan.rules"]
        );
        assert!(enabled_rule_files("<opnsense/>").expect("none").is_empty());
        assert!(enabled_rule_files("<opnsense").is_err());
        assert_eq!(count_active_rules(SCAN.as_bytes()).expect("count"), 2);
        assert_eq!(
            count_active_rules(&b"  alert x\n\xff\nconfig y"[..]).expect("count"),
            2
        );
        assert!(!is_active_rule("") && !is_active_rule("# alert"));
        let log = "<165>1 2026-12-15T10:00:00 opn suricata 100 - - [100] <Notice> -- 1 rule files processed. 0 rules successfully loaded, 0 rules failed\n\
                   x [100] <Warning> -- 1 rule files specified, but no rules were loaded!\n";
        assert_eq!(parse_load_log(log), Some(0));
        let log2 = format!(
            "{log}y [101] <Notice> -- 54 rule files processed. 45123 rules successfully loaded, 0 rules failed, 0 rules skipped\nz other\n"
        );
        assert_eq!(parse_load_log(&log2), Some(45123));
        assert_eq!(parse_load_log("nothing\n"), None);
        assert_eq!(parse_load_log("bad rules successfully loaded\n"), None);
        // Live 26.7: the first start loaded nothing, the reloads that
        // installed the rules log no count.
        let live = "<172>1 2026-12-15T19:02:46+00:00 vopnsense.home.arpa suricata 62459 - [meta sequenceId=\"3\"] [100403] <Warning> -- 1 rule files specified, but no rules were loaded!\n\
                    <173>1 2026-12-15T19:02:52+00:00 vopnsense.home.arpa suricata 62459 - [meta sequenceId=\"5\"] [100403] <Notice> -- rule reload starting\n\
                    <173>1 2026-12-15T19:03:03+00:00 vopnsense.home.arpa suricata 62459 - [meta sequenceId=\"6\"] [100403] <Notice> -- rule reload complete\n";
        assert_eq!(parse_load_log(live), None);
        // A reload still in progress: the last completed load counts.
        let starting = "x [1] <Warning> -- 1 rule files specified, but no rules were loaded!\ny [1] <Notice> -- rule reload starting\n";
        assert_eq!(parse_load_log(starting), Some(0));
        // A restart after the reload logs a count again.
        assert_eq!(
            parse_load_log(&format!(
                "{live}z [2] <Info> -- 38 rule files processed. 44276 rules successfully loaded, 0 rules failed\n"
            )),
            Some(44276)
        );
        // Live 26.7 syslog lines of a reload that loaded no rule (every
        // installed file failed to parse): the Warning inside the reload's
        // span is its outcome, a fault.
        let zero = format!(
            "{live}<173>1 2026-12-15T19:10:01+00:00 vopnsense.home.arpa suricata 62459 - [meta sequenceId=\"7\"] [100403] <Notice> -- rule reload starting\n\
             <172>1 2026-12-15T19:10:09+00:00 vopnsense.home.arpa suricata 62459 - [meta sequenceId=\"8\"] [100403] <Warning> -- 38 rule files specified, but no rules were loaded!\n\
             <173>1 2026-12-15T19:10:09+00:00 vopnsense.home.arpa suricata 62459 - [meta sequenceId=\"9\"] [100403] <Notice> -- rule reload complete\n"
        );
        assert_eq!(parse_load_log(&zero), Some(0));
        let zero_state = RuleSetState {
            files: 38,
            active_rules: 44276,
            loaded: parse_load_log(&zero),
        };
        assert!(
            zero_state
                .fault()
                .is_some_and(|f| f.contains("loaded no rules")),
            "{zero_state:?}"
        );
        // An Info-level count inside the reload's span counts too.
        let counted = "a rule reload starting\nb 38 rule files processed. 44276 rules successfully loaded, 0 rules failed\nc rule reload complete\n";
        assert_eq!(parse_load_log(counted), Some(44276));
        // A reload whose start fell out of the read tail: unknown.
        assert_eq!(parse_load_log("x rule reload complete\n"), None);
        // A failed reload keeps the previous rule set and its outcome.
        let failed = "a 5 rules successfully loaded\nb rule reload starting\nc but no rules were loaded!\nd rule reload failed\n";
        assert_eq!(parse_load_log(failed), Some(5));
        assert_eq!(parse_load_log("d rule reload failed\n"), None);
        // A restart (another process id) that logged no count at notice
        // level: the earlier process's outcome does not count.
        let restarted = format!(
            "{}<173>1 2026-12-15T19:20:00+00:00 vopnsense.home.arpa suricata 70001 - [meta sequenceId=\"1\"] [100500] <Notice> -- This is Suricata version 8.0.2 RELEASE running in SYSTEM mode\n",
            live.lines().next().unwrap_or_default().to_owned() + "\n"
        );
        assert_eq!(parse_load_log(&restarted), None);
        assert_eq!(syslog_pid("<1>1 t h suricata - -"), None);
        assert_eq!(syslog_pid("<x>1 t h suricata 5 -"), None);
        assert_eq!(syslog_pid("<1>2 t h suricata 5 -"), None);
        assert_eq!(syslog_pid("<>1 t h suricata 5 -"), None);
        assert_eq!(syslog_pid("<1>1 t h"), None);
        assert_eq!(syslog_pid("<14>1 t h suricata 5 -"), Some("5"));
        let s = RuleSetState {
            files: 2,
            active_rules: 5,
            loaded: Some(5),
        };
        assert_eq!(s.fault(), None);
        assert_eq!(s.summary(), "5 rules in 2 files, 5 loaded");
        assert!(
            RuleSetState::default()
                .fault()
                .expect("empty")
                .contains("empty")
        );
        assert!(
            RuleSetState {
                loaded: Some(0),
                ..s.clone()
            }
            .fault()
            .expect("no load")
            .contains("loaded no rules")
        );
        assert_eq!(
            RuleSetState { loaded: None, ..s }.summary(),
            "5 rules in 2 files"
        );
        assert!(IdsRules::applies_to(&ConfigctlAction::new(
            "ids",
            "update",
            &[]
        )));
        assert!(!IdsRules::applies_to(&ConfigctlAction::new(
            "ids",
            "status",
            &[]
        )));
        assert!(!IdsRules::applies_to(&ConfigctlAction::new(
            "proxy",
            "reload",
            &[]
        )));
    }

    /// A fake OPNsense: `ids reload` runs `installRules.py`, `ids update`
    /// runs `rule-updater.py` (downloads the enabled files when online,
    /// keeps them otherwise) and then `installRules.py`.
    struct FakeOpnsense {
        cfg: IdsConfig,
        online: AtomicBool,
        fail: AtomicBool,
        calls: Mutex<Vec<String>>,
        /// Content of the downloaded `emerging-dns.rules`.
        feed: Mutex<String>,
    }

    fn wall() -> SystemTime {
        SystemTime::now()
    }

    impl FakeOpnsense {
        fn new(cfg: &IdsConfig) -> Arc<FakeOpnsense> {
            Arc::new(FakeOpnsense {
                cfg: cfg.clone(),
                online: AtomicBool::new(false),
                fail: AtomicBool::new(false),
                calls: Mutex::new(Vec::new()),
                feed: Mutex::new("alert udp any any -> any 53 (sid:7;)\n".into()),
            })
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().expect("calls").clone()
        }
    }

    #[async_trait::async_trait]
    impl CommandRunner for FakeOpnsense {
        async fn run(&self, cmd: &Cmd) -> Result<CmdOutput, SysError> {
            let line = cmd.args.join(" ");
            self.calls.lock().expect("calls").push(line.clone());
            if self.fail.load(Ordering::SeqCst) {
                return Ok(CmdOutput::failed(1, "Action not allowed"));
            }
            if line == "ids update" && self.online.load(Ordering::SeqCst) {
                std::fs::create_dir_all(&self.cfg.source_dir).expect("mk");
                // A download without a version URL carries no marker.
                std::fs::write(
                    self.cfg.source_dir.join("emerging-dns.rules"),
                    self.feed.lock().expect("feed").as_bytes(),
                )
                .expect("w");
            }
            if line == "ids update" || line == "ids reload" {
                std::fs::create_dir_all(&self.cfg.source_dir).expect("mk");
                install_rules(&self.cfg);
            }
            Ok(CmdOutput::ok("OK\n"))
        }
    }

    fn configctl(runner: Arc<dyn CommandRunner>, cfg: &IdsConfig) -> Configctl {
        Configctl::new(
            runner,
            "/usr/local/sbin/configctl",
            cfg.source_dir.as_path(),
            actions(&cfg.source_dir),
        )
    }

    fn set_mtime(path: &Path, t: SystemTime) {
        std::fs::File::options()
            .write(true)
            .open(path)
            .expect("open")
            .set_modified(t)
            .expect("mtime");
    }

    #[test]
    fn model_and_backoff() {
        let m = ids_model(XML).expect("model");
        assert!(m.enabled);
        assert_eq!(m.files.len(), 2);
        let off = XML.replace(
            "<enabled>1</enabled></general>",
            "<enabled>0</enabled></general>",
        );
        assert!(!ids_model(&off).expect("model").enabled);
        assert_eq!(ids_model("<opnsense/>").expect("none"), IdsModel::default());
        let dir = tempfile::tempdir().expect("tmp");
        assert_eq!(
            read_ids_model(&dir.path().join("none")).expect("missing"),
            IdsModel::default()
        );
        assert!(read_ids_model(dir.path()).is_err());
        assert_eq!(backoff_delay(1), BACKOFF_BASE);
        assert_eq!(backoff_delay(2), BACKOFF_BASE * 2);
        assert_eq!(backoff_delay(5), BACKOFF_MAX);
        assert_eq!(backoff_delay(u32::MAX), BACKOFF_MAX);
    }

    #[test]
    fn seeds_enabled_offline_files_into_the_source_dir() {
        let e = env();
        let ids = IdsRules::new(&e.cfg, &e.xml);
        // No offline directory: nothing.
        assert_eq!(ids.seed().expect("seed"), (vec![], vec![]));
        std::fs::create_dir_all(&e.cfg.offline_dir).expect("mk");
        for n in [
            "emerging-scan.rules",
            "emerging-dns.rules",
            "emerging-tor.rules",
        ] {
            std::fs::write(e.cfg.offline_dir.join(n), SCAN).expect("w");
        }
        std::fs::write(e.cfg.offline_dir.join("version.txt"), "10915\n").expect("w");
        let (names, written) = ids.seed().expect("seed");
        assert_eq!(names, ["emerging-dns.rules", "emerging-scan.rules"]);
        assert_eq!(written, names);
        assert!(!e.cfg.source_dir.join("emerging-tor.rules").exists());
        let meta = std::fs::metadata(e.cfg.source_dir.join("emerging-scan.rules")).expect("m");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(meta.permissions().mode() & 0o777, 0o644);
        // Unchanged: nothing written.
        assert!(ids.seed().expect("seed").1.is_empty());
        // A source file newer than the offline copy is an online update
        // (even without the download marker): kept.
        let dns = e.cfg.source_dir.join("emerging-dns.rules");
        std::fs::write(&dns, "x").expect("w");
        assert!(ids.seed().expect("seed").1.is_empty());
        // An older, different source file: replaced.
        set_mtime(&dns, SystemTime::UNIX_EPOCH + Duration::from_secs(1));
        assert_eq!(ids.seed().expect("seed").1, ["emerging-dns.rules"]);
        // Older but the same content: kept.
        set_mtime(&dns, SystemTime::UNIX_EPOCH + Duration::from_secs(1));
        assert!(ids.seed().expect("seed").1.is_empty());
        // An online download with OPNsense's marker is left alone even
        // when older.
        let scan = e.cfg.source_dir.join("emerging-scan.rules");
        std::fs::write(&scan, "#@opnsense_download_hash:abc\nalert x\n").expect("w");
        set_mtime(&scan, SystemTime::UNIX_EPOCH + Duration::from_secs(1));
        assert!(ids.seed().expect("seed").1.is_empty());
        // A directory in the way is a conflict.
        std::fs::remove_file(&dns).expect("rm");
        std::fs::create_dir(&dns).expect("mk");
        assert!(matches!(ids.seed(), Err(GuestdError::Conflict(_))));
        // The IDS switched off: nothing is seeded.
        std::fs::write(
            &e.xml,
            XML.replace(
                "<enabled>1</enabled></general>",
                "<enabled>0</enabled></general>",
            ),
        )
        .expect("w");
        assert_eq!(ids.seed().expect("seed"), (vec![], vec![]));
        // No config.xml: no IDS model, nothing enabled.
        std::fs::remove_file(&e.xml).expect("rm");
        assert_eq!(ids.seed().expect("seed"), (vec![], vec![]));
        std::fs::write(&e.xml, "<opnsense").expect("w");
        assert!(ids.seed().is_err());
    }

    #[tokio::test]
    async fn ensure_installs_through_configctl_and_survives_reinstall() {
        let e = env();
        let ids = Arc::new(IdsRules::new(&e.cfg, &e.xml));
        let runner = Arc::new(FakeRunner::new());
        let cc = configctl(runner.clone(), &e.cfg);
        std::fs::create_dir_all(&e.cfg.offline_dir).expect("mk");
        std::fs::write(e.cfg.offline_dir.join("emerging-scan.rules"), SCAN).expect("w");
        // The reload does not install them: error.
        runner.on(&["/usr/local/sbin/configctl"], CmdOutput::ok("OK\n"));
        let err = ids.ensure(&cc).await.expect_err("not installed");
        assert!(err.contains("not installed"), "{err}");
        // Simulate installRules.py: the reinstall keeps the seeded file.
        install_rules(&e.cfg);
        let rep = ids.ensure(&cc).await.expect("ensure");
        assert!(rep.is_noop(), "{rep:?}");
        // A direct copy into the installed dir is wiped by a reinstall,
        // the seeded source survives it.
        std::fs::write(e.cfg.rules_dir.join("hand.rules"), SCAN).expect("w");
        install_rules(&e.cfg);
        assert!(!e.cfg.rules_dir.join("hand.rules").exists());
        assert!(e.cfg.rules_dir.join("emerging-scan.rules").exists());
        // configctl failure.
        std::fs::remove_file(e.cfg.rules_dir.join("emerging-scan.rules")).expect("rm");
        runner.on(
            &["/usr/local/sbin/configctl"],
            CmdOutput::failed(1, "Action not allowed"),
        );
        let err = ids.ensure(&cc).await.expect_err("configctl");
        assert!(err.contains("installing the offline IDS rules"), "{err}");
        // after_action: only for a successful ids action.
        let ok = vop_contracts::guest::ReloadResult {
            action: "ids restart".into(),
            ok: true,
            detail: "OK".into(),
        };
        let restart = ConfigctlAction::new("ids", "restart", &[]);
        let r = ids.after_action(&cc, &restart, ok.clone()).await;
        assert!(!r.ok && r.detail.contains("installing"), "{r:?}");
        let status = ConfigctlAction::new("ids", "status", &[]);
        assert_eq!(ids.after_action(&cc, &status, ok.clone()).await, ok);
        let failed = vop_contracts::guest::ReloadResult {
            ok: false,
            ..ok.clone()
        };
        assert_eq!(
            ids.after_action(&cc, &restart, failed.clone()).await,
            failed
        );
        runner.on(&["/usr/local/sbin/configctl"], CmdOutput::ok("OK\n"));
        install_rules(&e.cfg);
        assert_eq!(ids.after_action(&cc, &restart, ok.clone()).await, ok);
        // A newer offline file: written and reloaded.
        std::fs::write(
            e.cfg.offline_dir.join("emerging-scan.rules"),
            format!("{SCAN}alert ip any any -> any any (sid:9;)\n"),
        )
        .expect("w");
        let r = ids.after_action(&cc, &restart, ok.clone()).await;
        assert!(r.ok && r.detail.contains("1 written"), "{r:?}");
        assert!(
            runner
                .call_lines()
                .iter()
                .any(|l| l == "/usr/local/sbin/configctl ids reload")
        );
        assert!(
            !runner
                .call_lines()
                .iter()
                .any(|l| l.ends_with("ids update")),
            "a set with rules is not downloaded"
        );
    }

    /// An activation with the IDS enabled and no offline content: the
    /// `ids restart` runs `ids update`, which downloads the enabled files,
    /// so the network instance gets a non-empty rule set.
    #[tokio::test]
    async fn an_enabled_ids_without_rules_downloads_them() {
        let e = env();
        let ids = Arc::new(IdsRules::new(&e.cfg, &e.xml));
        let opn = FakeOpnsense::new(&e.cfg);
        opn.online.store(true, Ordering::SeqCst);
        let cc = configctl(opn.clone(), &e.cfg);
        let ok = vop_contracts::guest::ReloadResult {
            action: "ids restart".into(),
            ok: true,
            detail: "OK".into(),
        };
        let restart = ConfigctlAction::new("ids", "restart", &[]);
        assert!(ids.fault().is_some(), "empty before the activation");
        let r = ids.after_action(&cc, &restart, ok.clone()).await;
        assert!(r.ok && r.detail.contains("downloaded"), "{r:?}");
        assert_eq!(opn.calls(), ["ids update"]);
        let s = ids.state().expect("state");
        assert_eq!((s.files, s.active_rules), (1, 1));
        assert_eq!(ids.fault(), None);
        // Rules present: no further download.
        assert_eq!(ids.after_action(&cc, &restart, ok.clone()).await, ok);
        assert_eq!(opn.calls().len(), 1);

        // Offline, with offline content: the update keeps the seeded
        // files and the reload installs them; no download needed.
        let e = env();
        let ids = Arc::new(IdsRules::new(&e.cfg, &e.xml));
        let opn = FakeOpnsense::new(&e.cfg);
        let cc = configctl(opn.clone(), &e.cfg);
        std::fs::create_dir_all(&e.cfg.offline_dir).expect("mk");
        std::fs::write(e.cfg.offline_dir.join("emerging-scan.rules"), SCAN).expect("w");
        let rep = ids.ensure(&cc).await.expect("ensure");
        assert!(rep.reloaded && !rep.updated, "{rep:?}");
        assert_eq!(ids.state().expect("state").active_rules, 2);
        // An online update of the file replaces the installed set: the
        // offline version no longer describes it.
        std::fs::write(e.cfg.offline_dir.join("version.txt"), "10915\n").expect("w");
        assert!(offline_version_applies(&e.cfg));
        opn.online.store(true, Ordering::SeqCst);
        let _ = cc.run(&ConfigctlAction::new("ids", "update", &[])).await;
        assert!(!offline_version_applies(&e.cfg));

        // Offline without content: the update cannot fill the set, an
        // error that fails the action.
        let e = env();
        let ids = Arc::new(IdsRules::new(&e.cfg, &e.xml));
        let opn = FakeOpnsense::new(&e.cfg);
        let cc = configctl(opn.clone(), &e.cfg);
        let r = ids.after_action(&cc, &restart, ok.clone()).await;
        assert!(!r.ok && r.detail.contains("still empty"), "{r:?}");
        // configctl ids update itself fails.
        opn.fail.store(true, Ordering::SeqCst);
        let err = ids.ensure(&cc).await.expect_err("update fails");
        assert!(err.contains("configctl ids update"), "{err}");

        // The IDS switched off: nothing is done.
        std::fs::write(
            &e.xml,
            XML.replace(
                "<enabled>1</enabled></general>",
                "<enabled>0</enabled></general>",
            ),
        )
        .expect("w");
        let calls = opn.calls().len();
        assert!(ids.ensure(&cc).await.expect("off").is_noop());
        assert_eq!(opn.calls().len(), calls);
    }

    /// The background path backs off after failures; a success resets it.
    #[tokio::test]
    async fn background_reconcile_backs_off() {
        let e = env();
        let ids = Arc::new(IdsRules::new(&e.cfg, &e.xml));
        let opn = FakeOpnsense::new(&e.cfg);
        let cc = configctl(opn.clone(), &e.cfg);
        let t0 = Instant::now();
        assert!(matches!(ids.reconcile(&cc, t0, wall()).await, Some(Err(_))));
        assert_eq!(opn.calls().len(), 1);
        // Within the delay: skipped.
        assert!(
            ids.reconcile(&cc, t0 + Duration::from_secs(60), wall())
                .await
                .is_none()
        );
        assert_eq!(opn.calls().len(), 1);
        // After it: retried, fails again, the delay doubles.
        let t1 = t0 + BACKOFF_BASE;
        assert!(matches!(ids.reconcile(&cc, t1, wall()).await, Some(Err(_))));
        assert!(
            ids.reconcile(&cc, t1 + BACKOFF_BASE, wall())
                .await
                .is_none()
        );
        assert_eq!(opn.calls().len(), 2);
        // Online again: the next attempt succeeds and resets the delay.
        opn.online.store(true, Ordering::SeqCst);
        let t2 = t1 + BACKOFF_BASE * 2;
        assert!(matches!(ids.reconcile(&cc, t2, wall()).await, Some(Ok(_))));
        assert!(matches!(ids.reconcile(&cc, t2, wall()).await, Some(Ok(r)) if r.is_noop()));
        assert_eq!(opn.calls().len(), 3);
    }

    /// An installed, non-empty set is updated once a day, when a file is
    /// newly missing, and not again after a guestd restart.
    #[tokio::test]
    async fn background_reconcile_keeps_the_rules_current() {
        let e = env();
        let state = e.xml.parent().expect("dir").to_path_buf();
        let new = || Arc::new(IdsRules::new(&e.cfg, &e.xml).with_state_dir(&state));
        let ids = new();
        let opn = FakeOpnsense::new(&e.cfg);
        opn.online.store(true, Ordering::SeqCst);
        let cc = configctl(opn.clone(), &e.cfg);
        std::fs::create_dir_all(&e.cfg.offline_dir).expect("mk");
        std::fs::write(e.cfg.offline_dir.join("emerging-scan.rules"), SCAN).expect("w");
        let (t, w) = (Instant::now(), wall());
        let rep = ids.reconcile(&cc, t, w).await.expect("run").expect("ok");
        assert!(rep.reloaded && !rep.updated, "{rep:?}");
        let updated = Some(RefreshOutcome::Updated {
            files: 1,
            demoted: 0,
        });
        assert_eq!(rep.refresh, updated);
        assert_eq!(opn.calls(), ["ids reload", "ids update"]);
        assert_eq!(ids.state().expect("state").files, 2);
        // Current: nothing more, also after a restart.
        for i in [&ids, &new()] {
            let rep = i.reconcile(&cc, t, w).await.expect("run").expect("ok");
            assert!(rep.is_noop(), "{rep:?}");
        }
        // A day later it is due again; so is a record from the future.
        let day = w + UPDATE_INTERVAL;
        let rep = ids.reconcile(&cc, t, day).await.expect("run").expect("ok");
        assert_eq!(rep.refresh, updated);
        let rep = new().reconcile(&cc, t, w).await.expect("run").expect("ok");
        assert_eq!(rep.refresh, updated);
        // A newly enabled file the feed does not have: one update, then
        // not before the next interval.
        let calls = opn.calls().len();
        std::fs::write(
            &e.xml,
            XML.replace(
                "<filename>emerging-tor.rules</filename><enabled>0",
                "<filename>emerging-tor.rules</filename><enabled>1",
            ),
        )
        .expect("w");
        let rep = ids.reconcile(&cc, t, day).await.expect("run").expect("ok");
        assert_eq!(rep.refresh, updated);
        let rep = ids.reconcile(&cc, t, day).await.expect("run").expect("ok");
        assert!(rep.is_noop(), "{rep:?}");
        assert_eq!(opn.calls().len(), calls + 1);
        // The next interval with nothing new: not a failure, retried later.
        opn.online.store(false, Ordering::SeqCst);
        let next = day + UPDATE_INTERVAL;
        let rep = ids.reconcile(&cc, t, next).await.expect("run").expect("ok");
        assert_eq!(rep.refresh, Some(RefreshOutcome::Unchanged));
        let rep = ids.reconcile(&cc, t, next).await.expect("run").expect("ok");
        assert_eq!(rep.refresh, None);
        let rep = ids
            .reconcile(&cc, t + UPDATE_RETRY_MAX, next)
            .await
            .expect("run")
            .expect("ok");
        assert_eq!(rep.refresh, Some(RefreshOutcome::Unchanged));
        // An unwritable record is kept in memory.
        let lost = Arc::new(IdsRules::new(&e.cfg, &e.xml).with_state_dir(&state.join("none")));
        opn.online.store(true, Ordering::SeqCst);
        let rep = lost.reconcile(&cc, t, w).await.expect("run").expect("ok");
        assert_eq!(rep.refresh, updated);
        assert!(lost.update_record().is_some());
        // The IDS switched off: no update.
        std::fs::write(
            &e.xml,
            XML.replace(
                "<enabled>1</enabled></general>",
                "<enabled>0</enabled></general>",
            ),
        )
        .expect("w");
        let rep = ids
            .reconcile(&cc, t, next + UPDATE_INTERVAL)
            .await
            .expect("run")
            .expect("ok");
        assert!(rep.is_noop(), "{rep:?}");
    }

    /// A failed update is reported, retried with growing delays and leaves
    /// the installed rules alone; the apply path never runs it.
    #[tokio::test]
    async fn a_failed_background_update_keeps_the_rules() {
        let e = env();
        let ids = Arc::new(IdsRules::new(&e.cfg, &e.xml));
        let opn = FakeOpnsense::new(&e.cfg);
        let cc = configctl(opn.clone(), &e.cfg);
        std::fs::create_dir_all(&e.cfg.offline_dir).expect("mk");
        std::fs::write(e.cfg.offline_dir.join("emerging-scan.rules"), SCAN).expect("w");
        let ok = vop_contracts::guest::ReloadResult {
            action: "ids restart".into(),
            ok: true,
            detail: "OK".into(),
        };
        let restart = ConfigctlAction::new("ids", "restart", &[]);
        assert!(ids.after_action(&cc, &restart, ok).await.ok);
        assert_eq!(opn.calls(), ["ids reload"]);
        let failed = |r: Option<Result<SeedReport, String>>| match r {
            Some(Ok(SeedReport {
                refresh: Some(RefreshOutcome::Failed(e)),
                ..
            })) => e,
            other => panic!("{other:?}"),
        };
        // Offline: the update "succeeds" without a download.
        let t0 = Instant::now();
        let err = failed(ids.reconcile(&cc, t0, wall()).await);
        assert!(err.contains("downloaded no rule file"), "{err}");
        assert_eq!(ids.state().expect("state").active_rules, 2);
        assert_eq!(ids.fault(), None);
        let rep = ids.reconcile(&cc, t0, wall()).await.expect("run");
        assert!(rep.expect("ok").is_noop(), "waits");
        // configctl fails: the delay doubles.
        opn.fail.store(true, Ordering::SeqCst);
        let t1 = t0 + BACKOFF_BASE;
        let err = failed(ids.reconcile(&cc, t1, wall()).await);
        assert!(err.contains("configctl ids update"), "{err}");
        assert!(ids.pending_state().is_none());
        let calls = opn.calls().len();
        let rep = ids.reconcile(&cc, t1 + BACKOFF_BASE, wall()).await;
        assert!(rep.expect("run").expect("ok").is_noop());
        assert_eq!(opn.calls().len(), calls);
        // Online: the next attempt succeeds.
        opn.fail.store(false, Ordering::SeqCst);
        opn.online.store(true, Ordering::SeqCst);
        let rep = ids.reconcile(&cc, t1 + BACKOFF_BASE * 2, wall()).await;
        assert!(matches!(
            rep.expect("run").expect("ok").refresh,
            Some(RefreshOutcome::Updated { files: 1, .. })
        ));
        assert_eq!(update_retry_delay(1), BACKOFF_BASE);
        assert_eq!(update_retry_delay(u32::MAX), UPDATE_RETRY_MAX);
    }

    /// Unreviewed downloaded rules only alert, also inline.
    #[tokio::test]
    async fn downloaded_blocking_rules_alert_until_approved() {
        const FEED: &str = "#@opnsense_download_hash:abc\n\
             drop udp any any -> any 53 (msg:\"approved\"; sid:7;)\n\
             reject udp any any -> any 53 (msg:\"x sid:7\"; sid: 8;)\n\
             #drop udp any any -> any 53 (sid:9;)\n";
        for inline in [true, false] {
            let e = env();
            let mode = if inline { "netmap" } else { "pcap" };
            std::fs::write(
                &e.xml,
                XML.replace(
                    "<general><enabled>1</enabled>",
                    &format!(
                        "<rules>\
                         <rule uuid=\"r\"><sid>7</sid><enabled>1</enabled><action>drop</action></rule>\
                         <rule uuid=\"s\"><sid>8</sid><enabled>1</enabled><action>alert</action></rule>\
                         <rule uuid=\"t\"><sid>9</sid><enabled>0</enabled><action>drop</action></rule>\
                         </rules><general><enabled>1</enabled><mode>{mode}</mode>"
                    ),
                ),
            )
            .expect("w");
            let model = read_ids_model(&e.xml).expect("model");
            assert_eq!(model.inline, inline);
            assert_eq!(model.approved_drops, [7].into());
            let ids = Arc::new(IdsRules::new(&e.cfg, &e.xml));
            let opn = FakeOpnsense::new(&e.cfg);
            opn.online.store(true, Ordering::SeqCst);
            *opn.feed.lock().expect("feed") = FEED.into();
            let cc = configctl(opn.clone(), &e.cfg);
            // Offline content is the operator's and stays as it is.
            std::fs::create_dir_all(&e.cfg.offline_dir).expect("mk");
            std::fs::write(e.cfg.offline_dir.join("emerging-scan.rules"), SCAN).expect("w");
            let rep = ids.reconcile(&cc, Instant::now(), wall()).await;
            let demoted = usize::from(inline);
            assert_eq!(
                rep.expect("run").expect("ok").refresh,
                Some(RefreshOutcome::Updated { files: 1, demoted })
            );
            let read = |n: &str| std::fs::read_to_string(e.cfg.rules_dir.join(n)).expect("read");
            let expected = if inline {
                FEED.replace("reject udp", "alert udp")
            } else {
                FEED.to_owned()
            };
            assert_eq!(read("emerging-dns.rules"), expected);
            assert_eq!(read("emerging-scan.rules"), SCAN);
            assert_eq!(opn.calls().len(), 2 + demoted);
            // Stable: the changed file still counts as the download.
            let rep = ids.reconcile(&cc, Instant::now(), wall()).await;
            assert!(rep.expect("run").expect("ok").is_noop());
        }
        assert_eq!(demote_unapproved(b"alert x\n", &BTreeSet::new()), None);
        assert_eq!(
            demote_unapproved(b"  drop ip a\nrejectboth", &BTreeSet::new()),
            Some((b"  alert ip a\nalert".to_vec(), 2))
        );
    }

    #[test]
    fn offline_version_describes_only_the_offline_content() {
        let e = env();
        // Nothing installed: no version.
        assert!(!offline_version_applies(&e.cfg));
        // A version file outside the offline directory always applies.
        let other = IdsConfig {
            version_file: e.cfg.rules_dir.join("version.txt"),
            ..e.cfg.clone()
        };
        assert!(offline_version_applies(&other));
        let ids = IdsRules::new(&e.cfg, &e.xml);
        std::fs::create_dir_all(&e.cfg.offline_dir).expect("mk");
        std::fs::write(e.cfg.offline_dir.join("emerging-scan.rules"), SCAN).expect("w");
        ids.seed().expect("seed");
        install_rules(&e.cfg);
        std::fs::write(e.cfg.rules_dir.join(OPNSENSE_USER_RULES), "").expect("w");
        assert!(offline_version_applies(&e.cfg));
        // Same content, other time: still the offline content.
        let src = e.cfg.source_dir.join("emerging-scan.rules");
        set_mtime(&src, SystemTime::UNIX_EPOCH + Duration::from_secs(1));
        assert!(offline_version_applies(&e.cfg));
        // Same length, other content.
        std::fs::write(&src, SCAN.replace("sid:1", "sid:5")).expect("w");
        assert!(!offline_version_applies(&e.cfg));
        // An installed file without an offline copy (online only).
        ids.seed().expect("seed");
        set_mtime(&src, SystemTime::UNIX_EPOCH + Duration::from_secs(1));
        ids.seed().expect("seed");
        assert!(offline_version_applies(&e.cfg));
        std::fs::write(e.cfg.rules_dir.join("emerging-dns.rules"), SCAN).expect("w");
        assert!(!offline_version_applies(&e.cfg));
        // Unreadable installed directory.
        let bad = IdsConfig {
            rules_dir: e.xml.clone(),
            ..e.cfg.clone()
        };
        assert!(!offline_version_applies(&bad));
        // Source copy missing.
        std::fs::remove_file(e.cfg.rules_dir.join("emerging-dns.rules")).expect("rm");
        std::fs::remove_file(&src).expect("rm");
        assert!(!offline_version_applies(&e.cfg));
    }

    #[tokio::test]
    async fn a_requested_reload_hides_the_stale_load_line_until_its_outcome_is_logged() {
        let e = env();
        std::fs::create_dir_all(&e.cfg.rules_dir).expect("mk");
        std::fs::write(e.cfg.rules_dir.join("emerging-scan.rules"), SCAN).expect("w");
        let append = |t: &str| {
            use std::io::Write as _;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&e.cfg.load_log)
                .expect("open");
            f.write_all(t.as_bytes()).expect("append");
        };
        // The first start ran before the rules were installed.
        append("a [1] <Warning> -- 1 rule files specified, but no rules were loaded!\n");
        let ids = IdsRules::new(&e.cfg, &e.xml);
        assert_eq!(ids.state().expect("state").loaded, Some(0));
        ids.reload_requested();
        let s = ids.state().expect("state");
        assert_eq!(
            s.loaded, None,
            "pending reload: the old line does not count"
        );
        assert_eq!(s.fault(), None);
        append("b [1] <Notice> -- rule reload starting\n");
        assert_eq!(ids.state().expect("state").loaded, None);
        assert!(ids.pending_state().is_some());
        append("c [1] <Notice> -- rule reload complete\n");
        assert_eq!(ids.state().expect("state").loaded, None);
        assert!(ids.pending_state().is_none(), "outcome logged");
        // A failed reload keeps the old rule set: the earlier count is back.
        ids.reload_requested();
        append("d [1] <Error> -- rule reload failed\n");
        assert!(!ids.reload_pending());
        // A reload request that configctl refused (or that failed) starts
        // no reload: the last load line counts again at once.
        std::fs::write(
            &e.cfg.load_log,
            "e [1] <Warning> -- 1 rule files specified, but no rules were loaded!\n",
        )
        .expect("w");
        std::fs::create_dir_all(&e.cfg.offline_dir).expect("mk");
        std::fs::write(e.cfg.offline_dir.join("emerging-scan.rules"), SCAN).expect("w");
        let ids = Arc::new(IdsRules::new(&e.cfg, &e.xml));
        let opn = FakeOpnsense::new(&e.cfg);
        opn.fail.store(true, Ordering::SeqCst);
        let cc = configctl(opn.clone(), &e.cfg);
        let err = ids.ensure(&cc).await.expect_err("reload fails");
        assert!(err.contains("installing the offline IDS rules"), "{err}");
        assert_eq!(opn.calls(), ["ids reload"]);
        assert!(ids.pending_state().is_none(), "failed request forgotten");
        assert_eq!(ids.state().expect("state").loaded, Some(0));
        assert!(ids.fault().expect("fault").contains("loaded no rules"));
        // The same for a failed `ids update`.
        ids.reload_requested();
        let mut report = SeedReport::default();
        let err = ids
            .download(&cc, &mut report)
            .await
            .expect_err("update fails");
        assert!(err.contains("configctl ids update"), "{err}");
        assert!(ids.pending_state().is_none());
        // A reload without an outcome within the grace counts as not loaded.
        let mut late = IdsRules::new(&e.cfg, &e.xml);
        late.reload_grace = Duration::ZERO;
        std::fs::write(
            &e.cfg.load_log,
            "x [1] <Warning> -- but no rules were loaded!\n",
        )
        .expect("w");
        late.reload_requested();
        assert_eq!(late.state().expect("state").loaded, Some(0));
        assert!(late.fault().expect("fault").contains("loaded no rules"));
    }

    #[test]
    fn a_reload_outcome_in_a_rotated_log_ends_the_wait() {
        let dir = tempfile::tempdir().expect("tmp");
        let logs = dir.path().join("suricata");
        std::fs::create_dir_all(&logs).expect("mk");
        let latest = logs.join("latest.log");
        let day1 = logs.join("suricata_20261215.log");
        std::fs::write(&day1, "a no rules were loaded\n").expect("w");
        let p = PendingReload {
            at: Instant::now(),
            log: Some((day1.clone(), 23)),
        };
        assert!(!reload_outcome_logged(&p, &latest), "nothing new");
        std::fs::write(
            logs.join("suricata_20261216.log"),
            "b rule reload complete\n",
        )
        .expect("w");
        assert!(
            reload_outcome_logged(&p, &latest),
            "new file read from its start"
        );
        let none = PendingReload {
            at: Instant::now(),
            log: None,
        };
        assert!(reload_outcome_logged(&none, &latest));
        assert!(!reload_outcome_logged(
            &none,
            &dir.path().join("missing/latest.log")
        ));
    }

    #[test]
    fn the_load_log_falls_back_to_the_dated_file_while_latest_log_is_missing() {
        let dir = tempfile::tempdir().expect("tmp");
        let logs = dir.path().join("suricata");
        std::fs::create_dir_all(&logs).expect("mk");
        let latest = logs.join("latest.log");
        assert_eq!(resolve_load_log(&latest), None);
        std::fs::write(logs.join("eve.json"), "{}\n").expect("w");
        std::fs::write(logs.join("suricata_20261214.log"), "old\n").expect("w");
        std::fs::write(logs.join("suricata_20261215.log"), "new\n").expect("w");
        assert_eq!(
            resolve_load_log(&latest),
            Some(logs.join("suricata_20261215.log"))
        );
        std::fs::write(&latest, "link\n").expect("w");
        assert_eq!(resolve_load_log(&latest), Some(latest.clone()));
        // Only OPNsense's latest.log name falls back.
        assert_eq!(resolve_load_log(&logs.join("other.log")), None);
        assert_eq!(
            resolve_load_log(Path::new("/nonexistent-vop/latest.log")),
            None
        );

        let e = env();
        let mut cfg = e.cfg.clone();
        let dir2 = tempfile::tempdir().expect("tmp");
        cfg.load_log = dir2.path().join("suricata/latest.log");
        std::fs::create_dir_all(dir2.path().join("suricata")).expect("mk");
        std::fs::write(
            dir2.path().join("suricata/suricata_20261215.log"),
            "a 1 rule files specified, but no rules were loaded!\n",
        )
        .expect("w");
        let ids = IdsRules::new(&cfg, &e.xml);
        assert_eq!(ids.state().expect("state").loaded, Some(0));
    }

    #[test]
    fn state_counts_installed_rules_and_reports_stubs() {
        let e = env();
        let ids = IdsRules::new(&e.cfg, &e.xml);
        // No installed directory: empty, a fault.
        let s = ids.state().expect("state");
        assert_eq!(s, RuleSetState::default());
        assert!(ids.fault().is_some());
        // Only OPNsense.rules: the live stub.
        std::fs::create_dir_all(&e.cfg.rules_dir).expect("mk");
        std::fs::write(e.cfg.rules_dir.join(OPNSENSE_USER_RULES), SCAN).expect("w");
        assert_eq!(ids.state().expect("state").active_rules, 0);
        assert!(ids.fault().expect("stub").contains("0 other rule files"));
        std::fs::write(e.cfg.rules_dir.join("emerging-scan.rules"), SCAN).expect("w");
        std::fs::write(e.cfg.rules_dir.join("emerging-dns.rules"), SCAN).expect("w");
        let s = ids.state().expect("state");
        assert_eq!((s.files, s.active_rules, s.loaded), (2, 4, None));
        assert_eq!(ids.fault(), None);
        // Cached until a file changes.
        assert_eq!(ids.state().expect("state"), s);
        std::fs::write(e.cfg.rules_dir.join("emerging-dns.rules"), "# off\n").expect("w");
        assert_eq!(ids.state().expect("state").active_rules, 2);
        // Suricata's last load.
        std::fs::write(
            &e.cfg.load_log,
            "a 1 rule files specified, but no rules were loaded!\n",
        )
        .expect("w");
        assert_eq!(ids.state().expect("state").loaded, Some(0));
        assert!(ids.fault().expect("no load").contains("loaded no rules"));
        std::fs::write(
            &e.cfg.load_log,
            "b 2 rule files processed. 2 rules successfully loaded, 0 rules failed\n",
        )
        .expect("w");
        assert_eq!(ids.state().expect("state").loaded, Some(2));
        assert_eq!(ids.fault(), None);
        // Unreadable installed path.
        let mut cfg = e.cfg.clone();
        cfg.rules_dir = e.xml.clone();
        let bad = IdsRules::new(&cfg, &e.xml);
        assert!(bad.state().is_err());
        assert!(bad.fault().expect("fault").contains("unreadable"));
    }
}
