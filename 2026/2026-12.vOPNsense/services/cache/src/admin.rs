//! Requirements: CACHE-002, CACHE-005, CACHE-008, PXY-002
//!
//! Administrative plans (design 18.6), expressed as guest operations for
//! `vop-guestd`. Nothing here executes anything; the controller sends the
//! plan and guestd runs each step with a fixed argv.
//!
//! * [`plan_conf_update`] — enable/disable, maximum object size, capacity
//!   and watermark changes: write `vop_cache.conf` and
//!   `configctl proxy reconfigure` (the proxy keeps running);
//! * [`plan_remove`] — selected objects → `squidclient -m PURGE <url>`;
//! * [`plan_purge_all`] — typed confirmation, stop squid, new `cache_dir`
//!   generation inside the cache mount, `squid -z`, start squid, delete the
//!   old generation directory (never the mount point) in the background.
//!
//! Both removal plans carry a [`PostStep`] list: the inventory must be
//! re-verified ([`Inventory::require_reverification`] then
//! [`crate::verify::full_reconcile`]) once the steps succeeded, so purged
//! objects are not listed as reusable until `store.log` catches up.

use crate::error::CacheError;
use crate::inventory::Inventory;
use crate::signed_url::{SIGNED_URL_FILE_PATH, SIGNED_URL_PATTERNS_FILE};
use crate::squid_cache_conf::{CACHE_DIR_PARENT, CACHE_MOUNT, CONF_PATH, CacheConfInput, ConfWarning, render, validate_cache_dir_path};
use crate::store_key::is_key_hash;
use serde::{Deserialize, Serialize};
use vop_contracts::guest::{CachePurgeAll, CacheRemove, ConfigctlAction};

/// Phrase the operator must type to purge the whole cache.
pub const PURGE_CONFIRMATION: &str = "PURGE CACHE";
/// `squidclient` binary in the guest.
pub const SQUIDCLIENT: &str = "/usr/local/bin/squidclient";
/// `squid` binary in the guest.
pub const SQUID: &str = "/usr/local/sbin/squid";
/// Main Squid configuration in the guest.
pub const SQUID_CONF: &str = "/usr/local/etc/squid/squid.conf";
/// Maximum URL length accepted for PURGE.
pub const MAX_PURGE_URL: usize = 8192;
/// Default Squid manager/PURGE port on 127.0.0.1 (a non-intercept
/// `http_port` the proxy include must provide).
pub const DEFAULT_MANAGER_PORT: u16 = 3128;
/// `squidclient -T` I/O timeout in seconds for PURGE and manager requests.
pub const SQUIDCLIENT_TIMEOUT_SECS: u32 = 30;

/// A file guestd writes atomically (mode `0644`, owner `root:squid`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestFileWrite {
    /// Absolute guest path.
    pub path: String,
    /// Content.
    pub content: String,
}

/// One guest step of a plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum GuestStep {
    /// Run a `configctl` action.
    Configctl(ConfigctlAction),
    /// Write a file atomically.
    WriteFile(GuestFileWrite),
    /// Run a program with a fixed argv (no shell).
    Exec {
        /// Program and arguments.
        argv: Vec<String>,
    },
    /// Delete a directory tree in the background.
    RemoveTreeBackground {
        /// Directory (a `cache_dir` generation below the cache mount; never
        /// the mount point itself).
        path: String,
    },
}

/// What the controller must do after a removal plan's guest steps
/// succeeded (in order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostStep {
    /// Call [`Inventory::require_reverification`] (nothing is listed as
    /// reusable until confirmed again).
    RequireReverification,
    /// Run [`crate::verify::full_reconcile`] once the proxy answers.
    FullReconcile,
}

/// Outcome of one `squidclient -m PURGE` run, from the HTTP status line of
/// its output (squidclient exits 0 on HTTP error replies, so the status
/// must be checked).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum PurgeOutcome {
    /// `200`: the object was purged.
    Purged,
    /// `404`: the object was already gone.
    AlreadyGone,
    /// Any other status (e.g. `403` when the PURGE access rules are not in
    /// place) or no status line: the purge failed.
    Failed {
        /// Why.
        reason: String,
    },
}

impl PurgeOutcome {
    /// True when the object is no longer in the store.
    pub fn is_success(&self) -> bool {
        matches!(self, PurgeOutcome::Purged | PurgeOutcome::AlreadyGone)
    }
}

/// Classifies the output of a PURGE run by its first HTTP status line.
pub fn purge_outcome(output: &str) -> PurgeOutcome {
    let status = output.lines().map(str::trim).find(|l| l.starts_with("HTTP/")).and_then(|l| l.split_whitespace().nth(1));
    match status {
        Some("200") => PurgeOutcome::Purged,
        Some("404") => PurgeOutcome::AlreadyGone,
        Some(s) => PurgeOutcome::Failed { reason: format!("HTTP status {s}") },
        None => PurgeOutcome::Failed { reason: "no HTTP status line in squidclient output".to_owned() },
    }
}

/// Configuration update plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfUpdatePlan {
    /// Steps in order.
    pub steps: Vec<GuestStep>,
    /// Renderer warnings (e.g. maximum larger than the store).
    pub warnings: Vec<ConfWarning>,
}

fn reconfigure() -> ConfigctlAction {
    ConfigctlAction::new("proxy", "reconfigure", &[])
}

/// Writes `vop_cache.conf` and the signed-URL list, then reconfigures the
/// proxy. Used for enable/disable, maximum object size, store size and
/// reclamation watermarks (CACHE-008: the proxy is never stopped).
pub fn plan_conf_update(input: &CacheConfInput) -> Result<ConfUpdatePlan, CacheError> {
    let r = render(input)?;
    Ok(ConfUpdatePlan {
        steps: vec![
            GuestStep::WriteFile(GuestFileWrite { path: SIGNED_URL_FILE_PATH.to_owned(), content: SIGNED_URL_PATTERNS_FILE.to_owned() }),
            GuestStep::WriteFile(GuestFileWrite { path: CONF_PATH.to_owned(), content: r.content }),
            GuestStep::Configctl(reconfigure()),
        ],
        warnings: r.warnings,
    })
}

/// A selected object to purge. guestd runs `argv`, classifies its output
/// with [`purge_outcome`] (`200` purged, `404` already gone, anything else
/// failed) and reports failures; the inventory entry leaves the reusable
/// list only through a `store.log` `RELEASE` or re-verification
/// ([`RemovePlan::post`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeTarget {
    /// Key hash.
    pub key_hash: String,
    /// `squidclient` argv (the URL is the last element).
    pub argv: Vec<String>,
}

/// Selected-removal plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovePlan {
    /// Body for `POST /v1/cache/remove`.
    pub request: CacheRemove,
    /// PURGE commands guestd runs.
    pub targets: Vec<PurgeTarget>,
    /// Keys not (or no longer) in the inventory.
    pub unknown: Vec<String>,
    /// Controller steps after the PURGEs ran.
    pub post: Vec<PostStep>,
}

/// `squidclient` argv for `PURGE <url>` against `127.0.0.1:<port>`
/// (localhost only; PURGE is denied for every other source).
pub fn purge_argv(port: u16, method: &str, url: &str) -> Result<Vec<String>, CacheError> {
    if port == 0 {
        return Err(CacheError::InvalidArgument("manager port 0".into()));
    }
    let lower = url.to_ascii_lowercase();
    let ok = (lower.starts_with("http://") || lower.starts_with("https://"))
        && url.len() <= MAX_PURGE_URL
        && !url.chars().any(|c| c.is_whitespace() || c.is_control());
    if !ok {
        return Err(CacheError::InvalidArgument("URL not purgeable".into()));
    }
    if !method.eq_ignore_ascii_case("GET") {
        return Err(CacheError::InvalidArgument(format!("only GET entries are purged, got {method}")));
    }
    let port = port.to_string();
    let timeout = SQUIDCLIENT_TIMEOUT_SECS.to_string();
    Ok([SQUIDCLIENT, "-h", "127.0.0.1", "-p", &port, "-T", &timeout, "-m", "PURGE", url]
        .iter()
        .map(|s| (*s).to_owned())
        .collect())
}

/// Plans removal of the selected objects; `port` is the manager port on
/// 127.0.0.1 (the same one [`crate::sys::SquidclientManager`] uses).
pub fn plan_remove(inv: &Inventory, keys: &[String], port: u16) -> Result<RemovePlan, CacheError> {
    if keys.is_empty() {
        return Err(CacheError::InvalidArgument("no objects selected".into()));
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut plan = RemovePlan {
        request: CacheRemove { keys: Vec::new() },
        targets: Vec::new(),
        unknown: Vec::new(),
        post: vec![PostStep::RequireReverification, PostStep::FullReconcile],
    };
    for k in keys {
        if !is_key_hash(k) {
            return Err(CacheError::InvalidArgument(format!("not a key hash: {k:?}")));
        }
        if !seen.insert(k.clone()) {
            continue;
        }
        match inv.purge_target(k) {
            Some((m, u)) => {
                plan.targets.push(PurgeTarget { key_hash: k.clone(), argv: purge_argv(port, &m, &u)? });
                plan.request.keys.push(k.clone());
            }
            None => plan.unknown.push(k.clone()),
        }
    }
    Ok(plan)
}

/// Whole-cache purge plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeAllPlan {
    /// Body for `POST /v1/cache/purge`.
    pub request: CachePurgeAll,
    /// Directory being retired.
    pub old_dir: String,
    /// New `cache_dir`.
    pub new_dir: String,
    /// Configuration that the new generation runs with.
    pub new_conf: CacheConfInput,
    /// Steps in order.
    pub steps: Vec<GuestStep>,
    /// Controller steps after the guest steps succeeded.
    pub post: Vec<PostStep>,
}

/// Plans a whole-cache purge. `confirmation` must equal
/// [`PURGE_CONFIRMATION`]; `generation` numbers the new directory
/// (`/var/squid/cache/g<generation>`, on the cache disk). The old
/// generation directory is deleted afterwards; the mount point
/// [`CACHE_MOUNT`] is never deleted.
pub fn plan_purge_all(confirmation: &str, current: &CacheConfInput, generation: u64) -> Result<PurgeAllPlan, CacheError> {
    if confirmation.trim() != PURGE_CONFIRMATION {
        return Err(CacheError::ConfirmationMismatch);
    }
    validate_cache_dir_path(&current.cache_dir_path)?;
    let new_dir = format!("{CACHE_DIR_PARENT}g{generation}");
    if new_dir == current.cache_dir_path {
        return Err(CacheError::InvalidArgument("new cache_dir generation equals the current one".into()));
    }
    let mut new_conf = current.clone();
    new_conf.cache_dir_path = new_dir.clone();
    let conf = render(&new_conf)?;
    let exec = |a: &[&str]| GuestStep::Exec { argv: a.iter().map(|s| (*s).to_owned()).collect() };
    let mut steps = vec![
        GuestStep::Configctl(ConfigctlAction::new("proxy", "stop", &[])),
        exec(&["/usr/bin/install", "-d", "-o", "squid", "-g", "squid", "-m", "0750", new_dir.as_str()]),
        GuestStep::WriteFile(GuestFileWrite { path: CONF_PATH.to_owned(), content: conf.content }),
        exec(&[SQUID, "-z", "-N", "-f", SQUID_CONF]),
        GuestStep::Configctl(ConfigctlAction::new("proxy", "start", &[])),
    ];
    // validate_cache_dir_path guarantees a subdirectory of the mount; the
    // explicit check keeps the mount point safe even if that changes.
    if current.cache_dir_path.trim_end_matches('/') != CACHE_MOUNT {
        steps.push(GuestStep::RemoveTreeBackground { path: current.cache_dir_path.clone() });
    }
    Ok(PurgeAllPlan {
        request: CachePurgeAll { confirm: true },
        old_dir: current.cache_dir_path.clone(),
        new_dir,
        new_conf,
        steps,
        post: vec![PostStep::RequireReverification, PostStep::FullReconcile],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::{Evidence, InventoryConfig};
    use crate::mgr_objects::{MgrObject, parse_entries};
    use crate::store_key::key_hash;
    use crate::store_log::parse_line;
    use vop_domain::units::UtcTimestamp;

    fn inv_with(url: &str) -> (Inventory, String) {
        let mut inv = Inventory::new(InventoryConfig::default(), UtcTimestamp(0));
        let l = format!("1765584000.000 SWAPOUT 00 00000001 4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0C 200 1765583999 -1 -1 text/plain 10/10 GET {url}");
        inv.apply_store(&parse_line(&l).expect("p"), UtcTimestamp(1));
        let o: MgrObject = parse_entries(
            "KEY 4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0C\n\tSTORE_OK NOT_IN_MEMORY SWAPOUT_DONE\n\tSwap Dir 0, File 0X1\n".as_bytes(),
        )
        .next()
        .expect("one")
        .expect("ok");
        inv.apply_evidence("4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0C", Evidence::Manager(o), UtcTimestamp(2));
        (inv, key_hash("GET", url))
    }

    #[test]
    fn conf_update_never_stops_proxy() {
        let mut i = CacheConfInput::normal(1000);
        i.enabled = false;
        let p = plan_conf_update(&i).expect("plan");
        assert_eq!(p.steps.len(), 3);
        assert!(matches!(&p.steps[0], GuestStep::WriteFile(f) if f.path == SIGNED_URL_FILE_PATH));
        assert!(matches!(&p.steps[1], GuestStep::WriteFile(f) if f.path == CONF_PATH && f.content.contains("cache deny all")));
        assert!(matches!(&p.steps[2], GuestStep::Configctl(a) if a.command_line() == "configctl proxy reconfigure"));
        for s in &p.steps {
            if let GuestStep::Configctl(a) = s {
                assert!(a.validate().is_ok());
                assert_ne!(a.action, "stop");
            }
        }
        assert!(plan_conf_update(&CacheConfInput::normal(0)).is_err());
        let j = serde_json::to_string(&p.steps[2]).expect("json");
        assert!(j.contains("\"step\":\"configctl\""), "{j}");
    }

    #[test]
    fn selected_removal() {
        let url = "https://ex.com/a.iso";
        let (inv, k) = inv_with(url);
        let other = key_hash("GET", "https://ex.com/none");
        let p = plan_remove(&inv, &[k.clone(), k.clone(), other.clone()], 3128).expect("plan");
        assert_eq!(p.request.keys, vec![k.clone()]);
        assert_eq!(p.unknown, vec![other]);
        assert_eq!(p.targets[0].argv, vec![SQUIDCLIENT, "-h", "127.0.0.1", "-p", "3128", "-T", "30", "-m", "PURGE", url]);
        assert_eq!(p.post, vec![PostStep::RequireReverification, PostStep::FullReconcile]);
        let p = plan_remove(&inv, std::slice::from_ref(&k), 3999).expect("plan");
        assert_eq!(p.targets[0].argv[4], "3999", "configurable manager port");
        assert!(plan_remove(&inv, &[], 3128).is_err());
        assert!(plan_remove(&inv, &["../etc".to_owned()], 3128).is_err());
        assert!(plan_remove(&inv, &[k], 0).is_err());
    }

    #[test]
    fn purge_argv_validation() {
        let p = DEFAULT_MANAGER_PORT;
        assert!(purge_argv(p, "GET", "ftp://x/").is_err());
        assert!(purge_argv(p, "GET", "https://x/a b").is_err());
        assert!(purge_argv(p, "GET", "https://x/\n").is_err());
        assert!(purge_argv(p, "GET", &format!("https://x/{}", "a".repeat(MAX_PURGE_URL))).is_err());
        assert!(purge_argv(p, "POST", "https://x/").is_err());
        assert!(purge_argv(p, "get", "HTTPS://x/").is_ok());
        assert!(purge_argv(0, "GET", "https://x/").is_err());
        let (inv, k) = inv_with("ftp://ex.com/a");
        assert!(plan_remove(&inv, &[k], p).is_err());
    }

    #[test]
    fn purge_outcomes_from_status_line() {
        assert_eq!(purge_outcome("HTTP/1.1 200 OK\r\nServer: squid\r\n\r\n"), PurgeOutcome::Purged);
        assert_eq!(purge_outcome("HTTP/1.1 404 Not Found\r\n"), PurgeOutcome::AlreadyGone);
        let f = purge_outcome("HTTP/1.1 403 Forbidden\r\n\r\n<html>denied</html>");
        assert_eq!(f, PurgeOutcome::Failed { reason: "HTTP status 403".into() });
        assert!(!f.is_success());
        assert!(PurgeOutcome::Purged.is_success() && PurgeOutcome::AlreadyGone.is_success());
        assert!(matches!(purge_outcome(""), PurgeOutcome::Failed { .. }));
        assert!(matches!(purge_outcome("ERROR: connect refused"), PurgeOutcome::Failed { .. }));
    }

    #[test]
    fn purge_all() {
        let cur = CacheConfInput::normal(2048);
        assert!(matches!(plan_purge_all("purge", &cur, 1), Err(CacheError::ConfirmationMismatch)));
        let p = plan_purge_all(" PURGE CACHE ", &cur, 7).expect("plan");
        assert!(p.request.confirm);
        assert_eq!(p.old_dir, "/var/squid/cache/g0");
        assert_eq!(p.new_dir, "/var/squid/cache/g7");
        assert_eq!(p.new_conf.cache_dir_path, "/var/squid/cache/g7");
        // Both generations live on the cache disk; the mount point survives.
        for d in [&p.old_dir, &p.new_dir] {
            assert!(d.starts_with(CACHE_DIR_PARENT), "{d}");
            assert_ne!(d.trim_end_matches('/'), CACHE_MOUNT);
        }
        assert!(matches!(&p.steps[0], GuestStep::Configctl(a) if a.action == "stop"));
        assert!(matches!(&p.steps[1], GuestStep::Exec { argv } if argv.last().map(String::as_str) == Some("/var/squid/cache/g7")));
        assert!(matches!(&p.steps[2], GuestStep::WriteFile(f) if f.content.contains("cache_dir aufs /var/squid/cache/g7 2048 64 256")));
        assert!(matches!(&p.steps[3], GuestStep::Exec { argv } if argv[0] == SQUID && argv[1] == "-z"));
        assert!(matches!(&p.steps[4], GuestStep::Configctl(a) if a.action == "start"));
        assert!(matches!(&p.steps[5], GuestStep::RemoveTreeBackground { path } if path == "/var/squid/cache/g0"));
        for s in &p.steps {
            if let GuestStep::RemoveTreeBackground { path } = s {
                assert_ne!(path.trim_end_matches('/'), CACHE_MOUNT, "the mount point is never deleted");
            }
        }
        assert_eq!(p.post, vec![PostStep::RequireReverification, PostStep::FullReconcile]);
        let mut same = cur.clone();
        same.cache_dir_path = "/var/squid/cache/g7".into();
        assert!(plan_purge_all(PURGE_CONFIRMATION, &same, 7).is_err());
        same.cache_dir_path = "/tmp/x".into();
        assert!(plan_purge_all(PURGE_CONFIRMATION, &same, 8).is_err());
        same.cache_dir_path = CACHE_MOUNT.into();
        assert!(plan_purge_all(PURGE_CONFIRMATION, &same, 8).is_err(), "the mount point is not a cache_dir");
        let zero = CacheConfInput::normal(0);
        assert!(plan_purge_all(PURGE_CONFIRMATION, &zero, 9).is_err());
    }
}
