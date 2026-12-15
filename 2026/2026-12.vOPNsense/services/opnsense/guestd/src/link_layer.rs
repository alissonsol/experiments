//! Requirements: PRX-003, PRX-006, PRX-007
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d7a62a-c2ca-4b36-b838-515459127db6
//!
//! Link-layer classification of enrolled clients on the guest (design
//! 15.3, model `vop_contracts::pfrules::ether`): `PUT`/`GET`
//! [`LINK_LAYER_PATH`].
//!
//! * The policy is rendered into one anchor file and loaded with
//!   `pfctl -a vop_ether -f <file>` (pf replaces the anchor's `ether` and
//!   filter rules in one transaction), persisted under
//!   `<state_dir>/link-layer.json` and restored at start.
//! * OPNsense 26.7 generates the main ruleset (`/tmp/rules.debug`) without
//!   any `ether` rule or `ether anchor` hook, and every filter reload
//!   replaces the main `ether` ruleset. While the policy has `ether` rules,
//!   guestd keeps the two hooks ([`ETHER_HOOK`] before normalization,
//!   [`FILTER_HOOK`] before the first filter rule) in the main ruleset:
//!   it takes the `flock` OPNsense's `filter_configure_sync` holds on
//!   `/tmp/rules.debug` while it writes and loads the ruleset, inserts the
//!   two lines into that exact text ([`insert_hooks`]) and loads the result
//!   with `pfctl -f`. The anchor contents survive OPNsense's reloads.
//! * [`LinkLayer::tick`] (every [`TICK`]) re-checks after every change of
//!   `/tmp/rules.debug` and every [`FULL_CHECK_TICKS`] ticks: a missing
//!   hook is restored, an anchor that does not hold the applied rules is
//!   reloaded. Until a hook is restored after an OPNsense reload, frames
//!   are not tagged and the L3 rules do not match: enrolled clients behave
//!   as without link-layer classification (their learned addresses stay
//!   intercepted); the window is about one tick.
//! * Every check reads `pfctl -s ether`, `pfctl -s rules` and the anchor's
//!   `-s ether`/`-s rules` while holding OPNsense's lock on
//!   `/tmp/rules.debug` (a check during a reload waits for its commit, so
//!   it never takes the previous ruleset's hooks for the new one; a check
//!   that could not take the lock is repeated on the next tick); the
//!   status says whether the classification is effective and carries the
//!   digest of the applied policy (`policy_sha256`). An apply whose result is not effective fails (503), so the
//!   controller retries and alarms; a fault is also reported on the pf
//!   entry of `GET /v1/health` ([`LinkLayer::fault`]).
//!
//! Live-validated on OPNsense 26.7 (FreeBSD 15.1-RELEASE-p1, design 0.3):
//! `filter_configure_sync` holds `flock` on `/tmp/rules.debug` from before
//! it rewrites the file until after `pfctl -f` (a `configctl filter
//! reload` waits for a lock held elsewhere); a reload drops both hooks but
//! keeps the anchor's `ether` and filter rules; the merged ruleset loads
//! and keeps table contents. The fixtures under `testdata/link_layer/` are
//! the files and `pfctl` outputs of that run.

use crate::apply::atomic_write_exact;
use crate::error::GuestdError;
use crate::sys::lock::FileLock;
use crate::sys::{Cmd, CmdOutput, CommandRunner};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
pub use vop_contracts::pfrules::ether::{
    ETHER_HOOK, FILTER_HOOK, LINK_LAYER_ANCHOR, LINK_LAYER_PATH, LinkLayerPolicy, LinkLayerStatus,
};

/// Interval of [`LinkLayer::tick`] (a `stat` of `/tmp/rules.debug`
/// unless it changed).
pub const TICK: Duration = Duration::from_secs(1);
/// A full check runs at least every this many ticks.
pub const FULL_CHECK_TICKS: u32 = 30;
/// Timeout of each `pfctl` call (a full ruleset load included).
pub const PFCTL_TIMEOUT: Duration = Duration::from_secs(60);
/// Longest wait for OPNsense's lock on the generated ruleset.
pub const LOCK_TIMEOUT: Duration = Duration::from_secs(60);
/// OPNsense's generated main ruleset, relative to the files root.
pub const RULES_DEBUG: &str = "tmp/rules.debug";

/// First words of the statements an `ether` rule must precede
/// (normalization, queueing, translation and filtering; `ether` itself so
/// an existing `ether` block keeps its position).
const ETHER_BEFORE: [&str; 16] = [
    "ether",
    "scrub",
    "match",
    "altq",
    "queue",
    "nat",
    "no",
    "rdr",
    "binat",
    "nat-anchor",
    "rdr-anchor",
    "binat-anchor",
    "antispoof",
    "pass",
    "block",
    "anchor",
];
/// First words of filter statements.
const FILTER_FIRST: [&str; 5] = ["antispoof", "pass", "block", "anchor", "match"];

/// Inserts [`ETHER_HOOK`] before the first normalization, translation or
/// filter statement and [`FILTER_HOOK`] before the first filter statement
/// (after the translation rules, as pf requires) of a generated ruleset.
/// Comments, blank lines, options, macros, tables and continuation lines
/// are kept as they are. A hook already present is not added again.
pub fn insert_hooks(rules: &str) -> Result<String, GuestdError> {
    let present = |hook: &str| rules.lines().any(|l| l.trim() == hook);
    let mut need_ether = !present(ETHER_HOOK);
    let mut need_filter = !present(FILTER_HOOK);
    let mut out = String::with_capacity(rules.len() + 64);
    let mut continued = false;
    let mut translation_seen = false;
    for line in rules.split_inclusive('\n') {
        let starts_statement = !continued;
        continued = line.trim_end().ends_with('\\');
        let first = line.split_whitespace().next().unwrap_or("");
        if starts_statement && !first.starts_with('#') {
            if need_ether && ETHER_BEFORE.contains(&first) {
                out.push_str(ETHER_HOOK);
                out.push('\n');
                need_ether = false;
            }
            // `match` is filtering only after the translation rules or as
            // the first rule of a ruleset without them.
            let is_filter = FILTER_FIRST.contains(&first)
                && (first != "match" || translation_seen || !rules_have_translation(rules));
            if need_filter && is_filter {
                out.push_str(FILTER_HOOK);
                out.push('\n');
                need_filter = false;
            }
            if matches!(
                first,
                "nat" | "no" | "rdr" | "binat" | "nat-anchor" | "rdr-anchor" | "binat-anchor"
            ) {
                translation_seen = true;
            }
        }
        out.push_str(line);
    }
    if need_ether || need_filter {
        return Err(GuestdError::parse(
            "rules.debug",
            "no normalization, translation or filter statement to anchor the link-layer hooks",
        ));
    }
    Ok(out)
}

fn rules_have_translation(rules: &str) -> bool {
    rules.lines().any(|l| {
        matches!(
            l.split_whitespace().next(),
            Some("nat" | "no" | "rdr" | "binat" | "nat-anchor" | "rdr-anchor" | "binat-anchor")
        )
    })
}

/// True if `pfctl -s ether` output of the main ruleset holds [`ETHER_HOOK`].
pub fn ether_hook_loaded(main_ether: &str) -> bool {
    main_ether.lines().any(|l| l.trim().starts_with(ETHER_HOOK))
}

/// True if `pfctl -s rules` output of the main ruleset holds [`FILTER_HOOK`].
pub fn filter_hook_loaded(main_rules: &str) -> bool {
    main_rules
        .lines()
        .any(|l| l.trim().starts_with(FILTER_HOOK))
}

/// Compares the anchor's `pfctl -a vop_ether -s ether` / `-s rules` output
/// with the policy: the same number of rules, every enrolled MAC present
/// on its device, every L3 rule matching its tag. Returns why not.
pub fn anchor_mismatch(
    policy: &LinkLayerPolicy,
    anchor_ether: &str,
    anchor_rules: &str,
) -> Option<String> {
    let ether: Vec<&str> = anchor_ether
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("ether "))
        .collect();
    let rules: Vec<&str> = anchor_rules
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("block ") || l.starts_with("pass ") || l.starts_with("match "))
        .collect();
    if ether.len() != policy.ether.len() || rules.len() != policy.tagged.len() {
        return Some(format!(
            "anchor {LINK_LAYER_ANCHOR} holds {} ether and {} filter rules, expected {} and {}",
            ether.len(),
            rules.len(),
            policy.ether.len(),
            policy.tagged.len()
        ));
    }
    for (device, mac) in policy.enrolled_macs() {
        let on = format!(" on {device} ");
        let from = format!(" from {mac} ");
        if !ether.iter().any(|l| l.contains(&on) && l.contains(&from)) {
            return Some(format!("{mac} on {device} is not tagged"));
        }
    }
    for r in &policy.tagged {
        let on = format!(" on {} ", r.device);
        let tagged = format!("tagged {}", r.tagged);
        if !rules.iter().any(|l| l.contains(&on) && l.contains(&tagged)) {
            return Some(format!("{} is not loaded", r.descr));
        }
    }
    None
}

/// Identity of `/tmp/rules.debug` (inode, size, modification time).
type Stamp = (u64, u64, i64, i64);

/// The current [`Stamp`] of `path`, `None` when it does not exist.
fn stamp(path: &Path) -> Option<Stamp> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path)
        .ok()
        .map(|m| (m.ino(), m.size(), m.mtime(), m.mtime_nsec()))
}

#[derive(Debug, Default)]
struct Inner {
    policy: LinkLayerPolicy,
    seen: Option<Stamp>,
    ticks: u32,
}

/// Paths of the link-layer manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkLayerPaths {
    /// OPNsense's generated main ruleset (`/tmp/rules.debug`).
    pub rules_debug: PathBuf,
    /// Persisted policy.
    pub state: PathBuf,
    /// Directory of the anchor file and the merged ruleset (0700).
    pub work_dir: PathBuf,
}

impl LinkLayerPaths {
    /// The production layout under the guestd state directory and the
    /// files root (`/` on the guest).
    pub fn under(state_dir: &Path, files_root: &Path) -> LinkLayerPaths {
        LinkLayerPaths {
            rules_debug: files_root.join(RULES_DEBUG),
            state: state_dir.join("link-layer.json"),
            work_dir: state_dir.join("pf"),
        }
    }

    fn anchor_file(&self) -> PathBuf {
        self.work_dir.join("vop_ether.conf")
    }

    fn merged_file(&self) -> PathBuf {
        self.work_dir.join("rules.merged")
    }
}

/// The link-layer classification manager.
pub struct LinkLayer {
    runner: Arc<dyn CommandRunner>,
    pfctl: String,
    paths: LinkLayerPaths,
    lock_timeout: Duration,
    inner: tokio::sync::Mutex<Inner>,
    /// The last reported state, readable without waiting for a check.
    published: std::sync::Mutex<LinkLayerStatus>,
}

impl std::fmt::Debug for LinkLayer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkLayer")
            .field("paths", &self.paths)
            .finish_non_exhaustive()
    }
}

/// Results of one check.
struct Check {
    anchor: Option<String>,
    hooks: bool,
}

impl LinkLayer {
    /// Creates the manager.
    pub fn new(runner: Arc<dyn CommandRunner>, pfctl: &str, paths: LinkLayerPaths) -> LinkLayer {
        LinkLayer {
            runner,
            pfctl: pfctl.to_owned(),
            paths,
            lock_timeout: LOCK_TIMEOUT,
            inner: tokio::sync::Mutex::new(Inner::default()),
            published: std::sync::Mutex::new(LinkLayerStatus::default()),
        }
    }

    /// Overrides the lock wait (tests).
    pub fn with_lock_timeout(mut self, t: Duration) -> LinkLayer {
        self.lock_timeout = t;
        self
    }

    async fn pfctl(&self, args: &[&str]) -> Result<CmdOutput, GuestdError> {
        let cmd = Cmd::new(&self.pfctl, args)?.with_timeout(PFCTL_TIMEOUT);
        Ok(self.runner.run(&cmd).await?)
    }

    async fn pfctl_ok(&self, args: &[&str]) -> Result<String, GuestdError> {
        let out = self.pfctl(args).await?;
        if out.success() {
            Ok(out.stdout)
        } else {
            Err(GuestdError::Command {
                program: format!("pfctl {}", args.join(" ")),
                detail: out.detail(),
            })
        }
    }

    fn prepare_dir(&self) -> Result<(), GuestdError> {
        use std::os::unix::fs::PermissionsExt;
        let d = &self.paths.work_dir;
        std::fs::create_dir_all(d).map_err(|e| GuestdError::io(d, e))?;
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| GuestdError::io(d, e))
    }

    /// Writes the anchor file and loads it into [`LINK_LAYER_ANCHOR`].
    async fn load_anchor(&self, policy: &LinkLayerPolicy) -> Result<(), GuestdError> {
        let conf = policy
            .anchor_conf()
            .map_err(|e| GuestdError::BadRequest(format!("invalid link-layer policy: {e}")))?;
        self.prepare_dir()?;
        let file = self.paths.anchor_file();
        atomic_write_exact(&file, conf.as_bytes(), 0o600)?;
        let path = file.display().to_string();
        self.pfctl_ok(&["-a", LINK_LAYER_ANCHOR, "-f", &path])
            .await
            .map(|_| ())
    }

    async fn check(&self, policy: &LinkLayerPolicy) -> Result<Check, GuestdError> {
        let a_ether = self
            .pfctl_ok(&["-a", LINK_LAYER_ANCHOR, "-s", "ether"])
            .await?;
        let a_rules = self
            .pfctl_ok(&["-a", LINK_LAYER_ANCHOR, "-s", "rules"])
            .await?;
        let m_ether = self.pfctl_ok(&["-s", "ether"]).await?;
        let m_rules = self.pfctl_ok(&["-s", "rules"]).await?;
        Ok(Check {
            anchor: anchor_mismatch(policy, &a_ether, &a_rules),
            hooks: ether_hook_loaded(&m_ether) && filter_hook_loaded(&m_rules),
        })
    }

    /// Re-inserts the hooks into OPNsense's current ruleset and loads it.
    /// The caller holds OPNsense's lock on `/tmp/rules.debug` (`lock`)
    /// throughout, from the check that found the hooks missing.
    async fn restore_hooks(&self, lock: &mut FileLock) -> Result<(), GuestdError> {
        let text = String::from_utf8(lock.read_all()?)
            .map_err(|e| GuestdError::parse("rules.debug", e))?;
        let merged = insert_hooks(&text)?;
        self.prepare_dir()?;
        let file = self.paths.merged_file();
        atomic_write_exact(&file, merged.as_bytes(), 0o600)?;
        let path = file.display().to_string();
        self.pfctl_ok(&["-f", &path]).await.map(|_| ())
    }

    /// Checks the loaded state against `policy`, repairs it (anchor reload,
    /// hook restore) and reports, with the [`Stamp`] of `/tmp/rules.debug`
    /// the result stands for.
    ///
    /// With `ether` rules, everything runs under OPNsense's lock on
    /// `/tmp/rules.debug`: `filter_configure_sync` holds it from before it
    /// rewrites the file until its `pfctl -f` has committed, so a check
    /// never sees the previous ruleset (hooks still loaded) after the file
    /// already changed, and the stamp read under the lock is the ruleset
    /// pf holds. When the lock cannot be taken in time the check runs
    /// anyway, but the returned stamp is `None`: the next tick checks
    /// again instead of trusting a result taken mid-reload.
    async fn reconcile(&self, policy: &LinkLayerPolicy) -> (LinkLayerStatus, Option<Stamp>) {
        let mut st = LinkLayerStatus {
            ether_rules: policy.ether.len(),
            tagged_rules: policy.tagged.len(),
            policy_sha256: Some(policy.digest()),
            ..LinkLayerStatus::default()
        };
        let mut lock = if policy.ether.is_empty() {
            None
        } else {
            Some(
                crate::sys::lock::lock_exclusive_async(&self.paths.rules_debug, self.lock_timeout)
                    .await,
            )
        };
        let seen = match &lock {
            Some(Err(e)) => {
                tracing::debug!(error = %e, "link-layer check without OPNsense's ruleset lock");
                None
            }
            _ => stamp(&self.paths.rules_debug),
        };
        let mut problems: Vec<String> = Vec::new();
        let mut anchor_ok = true;
        let mut check = match self.check(policy).await {
            Ok(c) => c,
            Err(e) => {
                st.detail = Some(format!("pf state not readable: {e}"));
                return (st, seen);
            }
        };
        if let Some(why) = check.anchor.take() {
            tracing::warn!(reason = %why, "link-layer anchor out of date; reloading it");
            match self.load_anchor(policy).await {
                Ok(()) => match self.check(policy).await {
                    Ok(c) => check = c,
                    Err(e) => {
                        anchor_ok = false;
                        problems.push(format!("pf state not readable: {e}"));
                    }
                },
                Err(e) => {
                    anchor_ok = false;
                    problems.push(format!("anchor reload failed: {e}"));
                }
            }
        }
        if !check.hooks && !policy.ether.is_empty() {
            let restored = match lock.as_mut() {
                Some(Ok(l)) => self.restore_hooks(l).await.map_err(|e| e.to_string()),
                Some(Err(e)) => Err(e.to_string()),
                None => Err("OPNsense's ruleset lock not taken".to_owned()),
            };
            match restored {
                Ok(()) => {
                    st.hooks_restored = true;
                    match self.check(policy).await {
                        Ok(c) => check = c,
                        Err(e) => problems.push(format!("pf state not readable: {e}")),
                    }
                    tracing::info!(
                        loaded = check.hooks,
                        "link-layer hooks restored in the main ruleset"
                    );
                }
                Err(e) => problems.push(format!("hooks not restored: {e}")),
            }
        }
        if let Some(why) = &check.anchor {
            anchor_ok = false;
            problems.push(why.clone());
        }
        st.anchor_loaded = anchor_ok;
        st.hooks_loaded = check.hooks;
        if !policy.ether.is_empty() && !check.hooks {
            problems.push("the main ruleset lacks the link-layer hooks".into());
        }
        drop(lock);
        st.effective = problems.is_empty();
        st.detail = (!problems.is_empty()).then(|| problems.join("; "));
        (st, seen)
    }

    /// `PUT`: loads `policy` into the anchor, persists it and makes sure
    /// the hooks are loaded. Fails (503) when the result is not effective.
    pub async fn apply(&self, policy: &LinkLayerPolicy) -> Result<LinkLayerStatus, GuestdError> {
        policy
            .validate()
            .map_err(|e| GuestdError::BadRequest(format!("invalid link-layer policy: {e}")))?;
        let mut inner = self.inner.lock().await;
        self.load_anchor(policy).await?;
        let json =
            serde_json::to_vec(policy).map_err(|e| GuestdError::parse("link-layer policy", e))?;
        if let Some(dir) = self.paths.state.parent() {
            std::fs::create_dir_all(dir).map_err(|e| GuestdError::io(dir, e))?;
        }
        atomic_write_exact(&self.paths.state, &json, 0o600)?;
        inner.policy = policy.clone();
        let (st, seen) = self.reconcile(policy).await;
        inner.seen = seen;
        self.publish(&st);
        tracing::info!(
            ether = st.ether_rules,
            tagged = st.tagged_rules,
            effective = st.effective,
            "link-layer policy applied"
        );
        if st.effective {
            Ok(st)
        } else {
            Err(GuestdError::Unavailable(format!(
                "link-layer classification not effective: {}",
                st.detail.clone().unwrap_or_default()
            )))
        }
    }

    /// `GET`: the current state (checked now, repaired if needed).
    pub async fn status(&self) -> LinkLayerStatus {
        let mut inner = self.inner.lock().await;
        let policy = inner.policy.clone();
        let (st, seen) = self.reconcile(&policy).await;
        inner.seen = seen;
        self.publish(&st);
        st
    }

    fn publish(&self, st: &LinkLayerStatus) {
        *self
            .published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = st.clone();
    }

    /// The last reported state without running pfctl.
    pub async fn last(&self) -> LinkLayerStatus {
        self.published_status()
    }

    /// Sets the reported state (tests of the health wiring).
    #[cfg(test)]
    pub(crate) fn set_published(&self, st: &LinkLayerStatus) {
        self.publish(st);
    }

    fn published_status(&self) -> LinkLayerStatus {
        self.published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The health fault (`GET /v1/health`, reported on the pf entry): the
    /// applied policy has rules but the last check found it not effective
    /// (anchor not loaded, hooks missing). `None` when there is nothing
    /// applied or it is effective.
    pub fn fault(&self) -> Option<String> {
        let st = self.published_status();
        let has_rules = st.ether_rules > 0 || st.tagged_rules > 0;
        (has_rules && !st.effective).then(|| {
            format!(
                "link-layer classification of enrolled clients not effective: {}",
                st.detail.as_deref().unwrap_or("unknown reason")
            )
        })
    }

    /// Start-up: re-applies the persisted policy (an empty anchor after a
    /// reboot). Failures are logged.
    pub async fn restore(&self) {
        let bytes = match std::fs::read(&self.paths.state) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => {
                tracing::error!(error = %e, "cannot read the persisted link-layer policy");
                return;
            }
        };
        match serde_json::from_slice::<LinkLayerPolicy>(&bytes) {
            Ok(p) => match self.apply(&p).await {
                Ok(st) => tracing::info!(ether = st.ether_rules, "link-layer policy restored"),
                Err(e) => tracing::error!(error = %e, "restoring the link-layer policy failed"),
            },
            Err(e) => tracing::error!(error = %e, "persisted link-layer policy unreadable"),
        }
    }

    /// Periodic check: with `ether` rules applied, runs [`Self::reconcile`]
    /// when `/tmp/rules.debug` changed or every [`FULL_CHECK_TICKS`] ticks.
    pub async fn tick(&self) {
        let mut inner = self.inner.lock().await;
        if inner.policy.ether.is_empty() {
            return;
        }
        inner.ticks = inner.ticks.wrapping_add(1);
        let now = stamp(&self.paths.rules_debug);
        if now == inner.seen && !inner.ticks.is_multiple_of(FULL_CHECK_TICKS) {
            return;
        }
        let policy = inner.policy.clone();
        let (st, seen) = self.reconcile(&policy).await;
        if !st.effective {
            tracing::warn!(detail = ?st.detail, "link-layer classification not effective");
        }
        inner.seen = seen;
        self.publish(&st);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::fake::{FakeReply, FakeRunner};
    use vop_contracts::pfrules::ether::{ENROLLED_MAC_TAG, EtherRule, NEUTRAL_TAG, TaggedRule};
    use vop_contracts::pfrules::{IpFamily, RuleAction, RuleEndpoint, RuleProto};

    const PF: &str = "/sbin/pfctl";

    /// Excerpt of a generated OPNsense 26.7 ruleset.
    const RULES_DEBUG_26_7: &str = "set limit table-entries 1000000\nset optimization normal\n\n# Aliases\ntable <__lan_network> persist\nsshlockout = \"<sshlockout>\"\ntable <sshlockout> persist\n \n\nset skip on lo0\nset skip on pfsync0\n\nscrub in all \n\n# NAT Redirects\nno nat proto carp all\nno rdr proto carp all\nrdr on vtnet1 inet proto tcp from <vop_enrolled4> to ! <vop_noinspect_dst4> port 443 -> 127.0.0.1 port 3130\n\nantispoof log for vtnet1 \\\n  label \"x\"\nblock in log inet all label \"default\"\npass in quick on vtnet1 all\n";

    fn policy() -> LinkLayerPolicy {
        LinkLayerPolicy {
            ether: vec![
                EtherRule {
                    descr: "vop:l2:LAN:enrolled".into(),
                    device: "vtnet1".into(),
                    mac: Some("02:00:00:00:00:01".parse().expect("mac")),
                    tag: ENROLLED_MAC_TAG.into(),
                },
                EtherRule {
                    descr: "vop:l2:LAN:other".into(),
                    device: "vtnet1".into(),
                    mac: None,
                    tag: NEUTRAL_TAG.into(),
                },
            ],
            tagged: vec![TaggedRule {
                descr: "vop:l2:LAN:unlearned:inet:tcp:443".into(),
                device: "vtnet1".into(),
                action: RuleAction::Reject,
                family: IpFamily::Inet,
                proto: RuleProto::Tcp,
                source: RuleEndpoint::Not {
                    inner: Box::new(RuleEndpoint::Alias {
                        name: "vop_enrolled4".into(),
                    }),
                },
                destination: RuleEndpoint::Any,
                port: 443,
                tagged: ENROLLED_MAC_TAG.into(),
            }],
        }
    }

    /// pfctl output of the loaded anchor for [`policy`].
    const ANCHOR_ETHER: &str = "ether pass in quick on vtnet1 from 02:00:00:00:00:01 l3 all tag vop_enrolled_mac\nether pass in quick on vtnet1 l3 all tag vop_l2_other\n";
    const ANCHOR_RULES: &str = "block return in quick on vtnet1 inet proto tcp from ! <vop_enrolled4:1> to any port = https tagged vop_enrolled_mac\n";
    const MAIN_ETHER: &str = "ether anchor \"vop_ether\" l3 all\n";
    const MAIN_RULES: &str =
        "scrub in all fragment reassemble\nanchor \"vop_ether\" all\nblock drop in log all\n";

    struct Env {
        dir: tempfile::TempDir,
        runner: Arc<FakeRunner>,
        ll: LinkLayer,
    }

    fn env() -> Env {
        let dir = tempfile::tempdir().expect("tmp");
        let runner = Arc::new(FakeRunner::new());
        let paths = LinkLayerPaths::under(&dir.path().join("state"), dir.path());
        std::fs::create_dir_all(dir.path().join("tmp")).expect("tmp dir");
        std::fs::write(&paths.rules_debug, RULES_DEBUG_26_7).expect("rules");
        let ll =
            LinkLayer::new(runner.clone(), PF, paths).with_lock_timeout(Duration::from_millis(200));
        Env { dir, runner, ll }
    }

    fn loaded(runner: &FakeRunner) {
        runner.on(&[PF, "-a", "vop_ether", "-f"], CmdOutput::ok(""));
        runner.on(
            &[PF, "-a", "vop_ether", "-s", "ether"],
            CmdOutput::ok(ANCHOR_ETHER),
        );
        runner.on(
            &[PF, "-a", "vop_ether", "-s", "rules"],
            CmdOutput::ok(ANCHOR_RULES),
        );
        runner.on(&[PF, "-s", "ether"], CmdOutput::ok(MAIN_ETHER));
        runner.on(&[PF, "-s", "rules"], CmdOutput::ok(MAIN_RULES));
    }

    fn count(runner: &FakeRunner, line: &str) -> usize {
        runner
            .call_lines()
            .iter()
            .filter(|l| l.starts_with(line))
            .count()
    }

    #[test]
    fn hooks_go_before_normalization_and_the_first_filter_rule() {
        let merged = insert_hooks(RULES_DEBUG_26_7).expect("merge");
        let lines: Vec<&str> = merged.lines().collect();
        let pos = |p: &str| lines.iter().position(|l| l.starts_with(p)).expect(p);
        assert_eq!(pos(ETHER_HOOK) + 1, pos("scrub in all"));
        assert!(pos("set skip on pfsync0") < pos(ETHER_HOOK));
        assert_eq!(pos(FILTER_HOOK) + 1, pos("antispoof log for vtnet1"));
        assert!(pos("rdr on vtnet1") < pos(FILTER_HOOK));
        // exactly two lines added, the rest unchanged and in order
        assert_eq!(lines.len(), RULES_DEBUG_26_7.lines().count() + 2);
        let without: Vec<&str> = lines
            .iter()
            .copied()
            .filter(|l| *l != ETHER_HOOK && *l != FILTER_HOOK)
            .collect();
        assert_eq!(without, RULES_DEBUG_26_7.lines().collect::<Vec<_>>());
        // idempotent
        assert_eq!(insert_hooks(&merged).expect("again"), merged);
    }

    /// The files and `pfctl` outputs of the live OPNsense 26.7 run
    /// (`testdata/link_layer/README.md`).
    #[test]
    fn live_26_7_fixtures() {
        const RULES: &str = include_str!("testdata/link_layer/rules.debug-26.7");
        const MERGED: &str = include_str!("testdata/link_layer/rules.merged-26.7");
        const POLICY: &str = include_str!("testdata/link_layer/policy.json");
        const ANCHOR: &str = include_str!("testdata/link_layer/vop_ether.conf");
        const A_ETHER: &str = include_str!("testdata/link_layer/pfctl-anchor-ether.txt");
        const A_RULES: &str = include_str!("testdata/link_layer/pfctl-anchor-rules.txt");
        const M_ETHER: &str = include_str!("testdata/link_layer/pfctl-main-ether.txt");
        const M_RULES: &str = include_str!("testdata/link_layer/pfctl-main-rules-head.txt");
        // the merged ruleset pf accepted, byte for byte
        let merged = insert_hooks(RULES).expect("merge");
        assert_eq!(merged, MERGED);
        let lines: Vec<&str> = merged.lines().collect();
        let pos = |p: &str| lines.iter().position(|l| l.starts_with(p)).expect(p);
        // after the options and tables, before normalization
        assert_eq!(pos(ETHER_HOOK) + 1, pos("scrub in all"));
        assert!(pos("set skip on pfsync0") < pos(ETHER_HOOK));
        // after the translation rules, before the first filter rule
        assert!(pos("nat on vtnet0 inet from 192.168.1.0/24") < pos(FILTER_HOOK));
        assert_eq!(pos(FILTER_HOOK) + 1, pos("antispoof log for vtnet1"));
        // the anchor file pf loaded
        let policy: LinkLayerPolicy = serde_json::from_str(POLICY).expect("policy");
        assert_eq!(policy.anchor_conf().expect("conf"), ANCHOR);
        // pf's view of it and of the hooks
        assert_eq!(anchor_mismatch(&policy, A_ETHER, A_RULES), None);
        assert!(ether_hook_loaded(M_ETHER) && filter_hook_loaded(M_RULES));
        // after `configctl filter reload` the main ether ruleset is empty
        assert!(!ether_hook_loaded(""));
        assert!(!filter_hook_loaded(RULES));
    }

    #[test]
    fn hook_placement_edge_cases() {
        // continuation lines never get a hook in the middle
        let r = "set skip on lo0\nno nat \\\n  pass all\npass in all\n";
        let m = insert_hooks(r).expect("merge");
        assert_eq!(
            m,
            "set skip on lo0\nether anchor \"vop_ether\"\nno nat \\\n  pass all\nanchor \"vop_ether\"\npass in all\n"
        );
        // without translation rules a leading `match` is filtering
        let m = insert_hooks("match in all scrub (no-df)\npass all\n").expect("merge");
        assert_eq!(
            m,
            "ether anchor \"vop_ether\"\nanchor \"vop_ether\"\nmatch in all scrub (no-df)\npass all\n"
        );
        // a `match` scrub before translation is not the filter position
        let m = insert_hooks(
            "match in all scrub (no-df)\nnat on vtnet0 from any to any -> (vtnet0)\npass all\n",
        )
        .expect("merge");
        assert!(m.contains("-> (vtnet0)\nanchor \"vop_ether\"\npass all"));
        // an existing ether block keeps the hook in front of it
        let m = insert_hooks("ether pass all\npass all\n").expect("merge");
        assert!(m.starts_with("ether anchor \"vop_ether\"\nether pass all\n"));
        // nothing to anchor to
        assert!(insert_hooks("set skip on lo0\n# pass all\n").is_err());
        assert!(insert_hooks("").is_err());
    }

    #[test]
    fn output_parsing() {
        assert!(ether_hook_loaded(MAIN_ETHER));
        assert!(!ether_hook_loaded("ether anchor \"other\" l3 all\n"));
        assert!(filter_hook_loaded(MAIN_RULES));
        assert!(!filter_hook_loaded("anchor \"vop_ether_x\" all\n"));
        let p = policy();
        assert_eq!(anchor_mismatch(&p, ANCHOR_ETHER, ANCHOR_RULES), None);
        assert!(anchor_mismatch(&p, "", ANCHOR_RULES).is_some_and(|m| m.contains("holds 0 ether")));
        let wrong_mac = ANCHOR_ETHER.replace("02:00:00:00:00:01", "02:00:00:00:00:09");
        assert!(
            anchor_mismatch(&p, &wrong_mac, ANCHOR_RULES).is_some_and(|m| m.contains("not tagged"))
        );
        let wrong_tag = ANCHOR_RULES.replace("tagged vop_enrolled_mac", "tagged vop_x");
        assert!(
            anchor_mismatch(&p, ANCHOR_ETHER, &wrong_tag).is_some_and(|m| m.contains("not loaded"))
        );
        assert_eq!(
            anchor_mismatch(&LinkLayerPolicy::default(), "", "No ALTQ support\n"),
            None
        );
    }

    #[tokio::test]
    async fn apply_loads_persists_and_reports_effective() {
        let e = env();
        loaded(&e.runner);
        let st = e.ll.apply(&policy()).await.expect("apply");
        assert!(st.effective && st.anchor_loaded && st.hooks_loaded && !st.hooks_restored);
        assert_eq!((st.ether_rules, st.tagged_rules), (2, 1));
        let anchor = std::fs::read_to_string(e.dir.path().join("state/pf/vop_ether.conf"))
            .expect("anchor file");
        assert!(
            anchor.contains(
                "ether pass in quick on vtnet1 from 02:00:00:00:00:01 tag vop_enrolled_mac"
            )
        );
        let persisted: LinkLayerPolicy = serde_json::from_slice(
            &std::fs::read(e.dir.path().join("state/link-layer.json")).expect("state"),
        )
        .expect("json");
        assert_eq!(persisted, policy());
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &str| {
            std::fs::metadata(e.dir.path().join(p))
                .expect("meta")
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(mode("state/link-layer.json"), 0o600);
        assert_eq!(mode("state/pf"), 0o700);
        assert_eq!(count(&e.runner, &format!("{PF} -a vop_ether -f ")), 1);
        // hooks present: the main ruleset is not reloaded
        assert_eq!(count(&e.runner, &format!("{PF} -f ")), 0);
        assert_eq!(e.ll.last().await, st);
        // GET checks again
        assert!(e.ll.status().await.effective);
    }

    #[tokio::test]
    async fn missing_hooks_are_restored_under_the_ruleset_lock() {
        let e = env();
        loaded(&e.runner);
        e.runner.on_seq(
            &[PF, "-s", "ether"],
            vec![
                FakeReply::Output(CmdOutput::ok("")),
                FakeReply::Output(CmdOutput::ok(MAIN_ETHER)),
            ],
        );
        e.runner.on(&[PF, "-f"], CmdOutput::ok(""));
        let st = e.ll.apply(&policy()).await.expect("apply");
        assert!(st.effective && st.hooks_restored);
        let merged =
            std::fs::read_to_string(e.dir.path().join("state/pf/rules.merged")).expect("merged");
        assert_eq!(merged, insert_hooks(RULES_DEBUG_26_7).expect("m"));
        let load = format!(
            "{PF} -f {}",
            e.dir.path().join("state/pf/rules.merged").display()
        );
        assert_eq!(count(&e.runner, &load), 1);
    }

    #[tokio::test]
    async fn restore_waits_for_the_opnsense_lock() {
        let e = env();
        loaded(&e.runner);
        e.runner.on(&[PF, "-s", "ether"], CmdOutput::ok(""));
        let held = crate::sys::lock::lock_exclusive(
            &e.dir.path().join(RULES_DEBUG),
            Duration::from_millis(10),
        )
        .expect("lock");
        let err = e.ll.apply(&policy()).await.expect_err("not effective");
        assert!(
            matches!(err, GuestdError::Unavailable(ref m) if m.contains("hooks not restored")),
            "{err}"
        );
        assert_eq!(
            count(&e.runner, &format!("{PF} -f ")),
            0,
            "no load without the lock"
        );
        drop(held);
        let st = e.ll.last().await;
        assert!(!st.effective && st.anchor_loaded && !st.hooks_loaded);
        // reported as a health fault until a check finds it effective
        let fault = e.ll.fault().expect("fault");
        assert!(
            fault.contains("not effective: hooks not restored"),
            "{fault}"
        );
        e.runner.on(&[PF, "-s", "ether"], CmdOutput::ok(MAIN_ETHER));
        assert!(e.ll.status().await.effective);
        assert_eq!(e.ll.fault(), None);
    }

    #[tokio::test]
    async fn failures_are_reported() {
        // anchor load refused by pf
        let e = env();
        e.runner.on(
            &[PF, "-a", "vop_ether", "-f"],
            CmdOutput::failed(1, "syntax error"),
        );
        let err = e.ll.apply(&policy()).await.expect_err("refused");
        assert!(err.to_string().contains("syntax error"), "{err}");
        assert!(!e.dir.path().join("state/link-layer.json").exists());
        // invalid policy
        let mut bad = policy();
        bad.ether.pop();
        assert!(matches!(
            e.ll.apply(&bad).await,
            Err(GuestdError::BadRequest(_))
        ));
        // pf state unreadable
        let e = env();
        e.runner
            .on(&[PF, "-a", "vop_ether", "-f"], CmdOutput::ok(""));
        let err = e.ll.apply(&policy()).await.expect_err("unreadable");
        assert!(err.to_string().contains("not readable"), "{err}");
        // the reload of the main ruleset fails
        let e = env();
        loaded(&e.runner);
        e.runner.on(&[PF, "-s", "ether"], CmdOutput::ok(""));
        e.runner.on(
            &[PF, "-f"],
            CmdOutput::failed(1, "rules.merged:3: syntax error"),
        );
        let err = e.ll.apply(&policy()).await.expect_err("hooks");
        assert!(err.to_string().contains("hooks not restored"), "{err}");
        // no rules.debug at all
        let e = env();
        loaded(&e.runner);
        e.runner.on(&[PF, "-s", "ether"], CmdOutput::ok(""));
        std::fs::remove_file(e.dir.path().join(RULES_DEBUG)).expect("rm");
        assert!(e.ll.apply(&policy()).await.is_err());
    }

    #[tokio::test]
    async fn stale_anchor_is_reloaded() {
        let e = env();
        loaded(&e.runner);
        e.runner.on_seq(
            &[PF, "-a", "vop_ether", "-s", "ether"],
            vec![
                FakeReply::Output(CmdOutput::ok("")),
                FakeReply::Output(CmdOutput::ok(ANCHOR_ETHER)),
            ],
        );
        let st = e.ll.apply(&policy()).await.expect("apply");
        assert!(st.effective);
        assert_eq!(count(&e.runner, &format!("{PF} -a vop_ether -f ")), 2);
        // a reload that does not help is reported
        let e = env();
        loaded(&e.runner);
        e.runner
            .on(&[PF, "-a", "vop_ether", "-s", "ether"], CmdOutput::ok(""));
        let err = e.ll.apply(&policy()).await.expect_err("stale");
        assert!(err.to_string().contains("holds 0 ether"), "{err}");
    }

    #[tokio::test]
    async fn empty_policy_needs_no_hooks() {
        let e = env();
        e.runner
            .on(&[PF, "-a", "vop_ether", "-f"], CmdOutput::ok(""));
        e.runner
            .on(&[PF, "-a", "vop_ether", "-s"], CmdOutput::ok(""));
        e.runner.on(&[PF, "-s"], CmdOutput::ok(""));
        let st =
            e.ll.apply(&LinkLayerPolicy::default())
                .await
                .expect("apply");
        assert!(st.effective && !st.hooks_loaded);
        assert_eq!(e.ll.fault(), None);
        assert_eq!(count(&e.runner, &format!("{PF} -f ")), 0);
        // the tick does nothing without ether rules
        e.runner.clear_calls();
        e.ll.tick().await;
        assert!(e.runner.calls().is_empty());
    }

    #[tokio::test]
    async fn tick_checks_after_a_filter_reload_and_periodically() {
        let e = env();
        loaded(&e.runner);
        e.ll.apply(&policy()).await.expect("apply");
        e.runner.clear_calls();
        // unchanged ruleset: no check until the full-check tick
        for _ in 0..FULL_CHECK_TICKS - 1 {
            e.ll.tick().await;
        }
        assert!(e.runner.calls().is_empty());
        e.ll.tick().await;
        assert_eq!(count(&e.runner, &format!("{PF} -s ether")), 1);
        // OPNsense rewrote and reloaded the ruleset: the hooks are gone
        e.runner.clear_calls();
        std::fs::write(
            e.dir.path().join(RULES_DEBUG),
            format!("{RULES_DEBUG_26_7}pass out all\n"),
        )
        .expect("rewrite");
        e.runner.on_seq(
            &[PF, "-s", "ether"],
            vec![
                FakeReply::Output(CmdOutput::ok("")),
                FakeReply::Output(CmdOutput::ok(MAIN_ETHER)),
            ],
        );
        e.runner.on(&[PF, "-f"], CmdOutput::ok(""));
        e.ll.tick().await;
        assert_eq!(count(&e.runner, &format!("{PF} -f ")), 1);
        let st = e.ll.last().await;
        assert!(st.effective && st.hooks_restored);
        // a failing restore is logged and reported
        e.runner.on(&[PF, "-s", "ether"], CmdOutput::ok(""));
        e.runner.on(&[PF, "-f"], CmdOutput::failed(1, "busy"));
        std::fs::write(e.dir.path().join(RULES_DEBUG), RULES_DEBUG_26_7).expect("rewrite");
        e.ll.tick().await;
        assert!(!e.ll.last().await.effective);
    }

    /// A tick during an OPNsense reload (lock held, `rules.debug` already
    /// rewritten, pf still holding the previous ruleset with the hooks)
    /// waits for the commit and checks the new ruleset.
    #[tokio::test]
    async fn tick_checks_under_the_opnsense_lock() {
        let e = env();
        loaded(&e.runner);
        let st = e.ll.apply(&policy()).await.expect("apply");
        assert_eq!(st.policy_sha256, Some(policy().digest()));
        e.runner.clear_calls();
        let rules = e.dir.path().join(RULES_DEBUG);
        let held =
            crate::sys::lock::lock_exclusive(&rules, Duration::from_millis(10)).expect("lock");
        std::fs::write(&rules, format!("{RULES_DEBUG_26_7}pass out all\n")).expect("rewrite");
        let runner = e.runner.clone();
        let reload = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            // OPNsense's `pfctl -f` commits: the hooks are gone
            runner.on_seq(
                &[PF, "-s", "ether"],
                vec![
                    FakeReply::Output(CmdOutput::ok("")),
                    FakeReply::Output(CmdOutput::ok(MAIN_ETHER)),
                ],
            );
            drop(held);
        });
        e.runner.on(&[PF, "-f"], CmdOutput::ok(""));
        e.ll.tick().await;
        reload.join().expect("reload thread");
        assert_eq!(count(&e.runner, &format!("{PF} -f ")), 1);
        let st = e.ll.last().await;
        assert!(st.effective && st.hooks_restored, "{st:?}");
    }

    /// A check that could not take the lock is not trusted: the next tick
    /// checks again although `rules.debug` did not change since.
    #[tokio::test]
    async fn a_check_without_the_lock_is_repeated() {
        let e = env();
        loaded(&e.runner);
        e.ll.apply(&policy()).await.expect("apply");
        e.runner.clear_calls();
        let rules = e.dir.path().join(RULES_DEBUG);
        let held =
            crate::sys::lock::lock_exclusive(&rules, Duration::from_millis(10)).expect("lock");
        std::fs::write(&rules, format!("{RULES_DEBUG_26_7}pass out all\n")).expect("rewrite");
        // the reload outlasts the lock wait; pf still shows the old hooks
        e.ll.tick().await;
        assert!(e.ll.last().await.effective);
        assert_eq!(count(&e.runner, &format!("{PF} -f ")), 0);
        // the reload commits (hooks gone) and releases the lock
        e.runner.on_seq(
            &[PF, "-s", "ether"],
            vec![
                FakeReply::Output(CmdOutput::ok("")),
                FakeReply::Output(CmdOutput::ok(MAIN_ETHER)),
            ],
        );
        e.runner.on(&[PF, "-f"], CmdOutput::ok(""));
        drop(held);
        e.ll.tick().await;
        assert_eq!(count(&e.runner, &format!("{PF} -f ")), 1);
        assert!(e.ll.last().await.hooks_restored);
        // now trusted: an unchanged ruleset is not checked again
        e.runner.clear_calls();
        e.ll.tick().await;
        assert!(e.runner.calls().is_empty());
    }

    #[tokio::test]
    async fn restore_reapplies_the_persisted_policy() {
        let e = env();
        loaded(&e.runner);
        // nothing persisted: nothing to do
        e.ll.restore().await;
        assert!(e.runner.calls().is_empty());
        e.ll.apply(&policy()).await.expect("apply");
        let paths = LinkLayerPaths::under(&e.dir.path().join("state"), e.dir.path());
        let fresh = LinkLayer::new(e.runner.clone(), PF, paths.clone());
        e.runner.clear_calls();
        fresh.restore().await;
        assert_eq!(count(&e.runner, &format!("{PF} -a vop_ether -f ")), 1);
        assert!(fresh.last().await.effective);
        // unreadable or invalid persisted policies are skipped
        std::fs::write(&paths.state, b"{not json").expect("w");
        e.runner.clear_calls();
        fresh.restore().await;
        assert!(e.runner.calls().is_empty());
        let mut bad = policy();
        bad.ether.pop();
        std::fs::write(&paths.state, serde_json::to_vec(&bad).expect("j")).expect("w");
        fresh.restore().await;
        assert!(e.runner.calls().is_empty());
        std::fs::remove_file(&paths.state).expect("rm");
        std::fs::create_dir(&paths.state).expect("dir");
        fresh.restore().await;
        assert!(e.runner.calls().is_empty());
        assert!(format!("{fresh:?}").contains("LinkLayer"));
    }
}
