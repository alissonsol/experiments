//! Requirements: CACHE-002, CACHE-005, CACHE-008, PXY-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42038141-b37b-44a1-a607-386a0cd5df38
//!
//! Administrative plans (design 18.6), expressed as guest operations for
//! `vop-guestd`. Nothing here executes anything; the controller sends the
//! plan and guestd runs each step with a fixed argv.
//!
//! * [`plan_conf_update`] — enable/disable, maximum object size, capacity
//!   and watermark changes: one `POST /v1/files`
//!   ([`GuestFileWriteRequest`]) writing `vop_signed_url.txt` and
//!   `vop_cache.conf`, then `configctl proxy reload` (`squid -k
//!   reconfigure`; the proxy keeps running; os-squid has no `proxy
//!   reconfigure`, live 26.7 finding);
//! * [`plan_remove`] — selected objects → the contract purge body
//!   ([`CachePurgeRequest::Targets`]) and the equivalent
//!   `curl -X PURGE --request-target <url>` commands (Squid 7 on OPNsense
//!   26.7 ships no `squidclient`);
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
use crate::signed_url::signed_url_file;
use crate::squid_cache_conf::{
    CACHE_DIR_PARENT, CACHE_MOUNT, CacheConfInput, ConfWarning, conf_file, validate_cache_dir_path,
};
use crate::store_key::is_cache_key_hash;
use serde::{Deserialize, Serialize};
use vop_contracts::guest::{
    CachePurgeRequest, CacheRemove, ConfigctlAction, GuestFileWrite, GuestFileWriteRequest,
    PurgeOutcome, PurgeTarget,
};

/// Phrase the operator must type to purge the whole cache.
pub const PURGE_CONFIRMATION: &str = "PURGE CACHE";
/// `curl` binary in the guest (base system of OPNsense), the cache
/// manager and PURGE client. Squid 7 no longer ships `squidclient`.
pub const CURL: &str = "/usr/local/bin/curl";
/// `squid` binary in the guest.
pub const SQUID: &str = "/usr/local/sbin/squid";
/// Main Squid configuration in the guest.
pub const SQUID_CONF: &str = "/usr/local/etc/squid/squid.conf";
/// Maximum URL length accepted for PURGE.
pub const MAX_PURGE_URL: usize = 8192;
/// Default Squid manager/PURGE port on 127.0.0.1 (the non-intercept
/// `http_port` of the proxy include, `vop_proxy::squid_conf::MANAGER_PORT`;
/// not the explicit port, which os-squid 26.7 also binds on 127.0.0.1 as
/// its intercept listener).
pub const DEFAULT_MANAGER_PORT: u16 = vop_domain::config::SQUID_MANAGER_PORT;
/// `curl --max-time` in seconds for PURGE and manager requests.
pub const MANAGER_TIMEOUT_SECS: u32 = 30;

/// Fixed `curl` argv for one cache manager request: `GET
/// http://127.0.0.1:<port>/squid-internal-mgr/<page>` (`-i`: the status
/// line and headers precede the body, as the parsers expect).
pub fn manager_argv(port: u16, page: &str, timeout_secs: u32) -> Result<Vec<String>, CacheError> {
    if port == 0 {
        return Err(CacheError::InvalidArgument("manager port 0".into()));
    }
    if page.is_empty()
        || !page
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(CacheError::InvalidArgument(format!(
            "not a cache manager page: {page:?}"
        )));
    }
    Ok([
        CURL,
        "-sS",
        "-i",
        "--noproxy",
        "*",
        "--max-time",
        &timeout_secs.max(1).to_string(),
        &format!("http://127.0.0.1:{port}/squid-internal-mgr/{page}"),
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect())
}

/// One guest step of a plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum GuestStep {
    /// Run a `configctl` action.
    Configctl(ConfigctlAction),
    /// Write a contract file atomically (`POST /v1/files`).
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

/// Classifies the output of one `curl -i -X PURGE` run by its first
/// HTTP status line (curl exits 0 on HTTP error replies, so the
/// status must be checked) into the contract [`PurgeOutcome`]: `200`
/// purged, `404` not (or no longer) cached, anything else (e.g. `403` when
/// the localhost PURGE access rules are not in place) failed.
pub fn purge_outcome(output: &str) -> PurgeOutcome {
    let status = output
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("HTTP/"))
        .and_then(|l| l.split_whitespace().nth(1));
    match status {
        Some("200") => PurgeOutcome::Purged,
        Some("404") => PurgeOutcome::NotFound,
        Some(s) => PurgeOutcome::Failed {
            detail: format!("HTTP status {s}"),
        },
        None => PurgeOutcome::Failed {
            detail: "no HTTP status line in the PURGE output".to_owned(),
        },
    }
}

/// True when the object is no longer in the store after the purge.
pub fn purge_succeeded(outcome: &PurgeOutcome) -> bool {
    matches!(outcome, PurgeOutcome::Purged | PurgeOutcome::NotFound)
}

/// Configuration update plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfUpdatePlan {
    /// Body for `POST /v1/files`: the signed-URL list and `vop_cache.conf`,
    /// then `configctl proxy reload`.
    pub request: GuestFileWriteRequest,
    /// Renderer warnings (e.g. maximum larger than the store).
    pub warnings: Vec<ConfWarning>,
}

fn reconfigure() -> ConfigctlAction {
    ConfigctlAction::new("proxy", "reload", &[])
}

/// Writes `vop_cache.conf` and the signed-URL list, then reconfigures the
/// proxy. Used for enable/disable, maximum object size, store size and
/// reclamation watermarks (CACHE-008: the proxy is never stopped).
pub fn plan_conf_update(input: &CacheConfInput) -> Result<ConfUpdatePlan, CacheError> {
    let (conf, warnings) = conf_file(input)?;
    let request = GuestFileWriteRequest {
        files: vec![signed_url_file(), conf],
        reloads: vec![reconfigure()],
    };
    request
        .validate()
        .map_err(|e| CacheError::InvalidConfig(e.to_string()))?;
    Ok(ConfUpdatePlan { request, warnings })
}

/// The PURGE command for one selected object (what guestd runs for a
/// contract [`PurgeTarget`]). guestd runs `argv`, classifies its output
/// with [`purge_outcome`] and reports failures; the inventory entry leaves
/// the reusable list only through a `store.log` `RELEASE` or
/// re-verification ([`RemovePlan::post`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeCommand {
    /// Key hash.
    pub key_hash: String,
    /// `curl` argv ([`purge_argv`]).
    pub argv: Vec<String>,
}

/// Selected-removal plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovePlan {
    /// Body for `POST /v1/cache/remove` (by key).
    pub request: CacheRemove,
    /// Body for `POST /v1/cache/purge` (by method and URL); `None` when no
    /// selected key is in the inventory.
    pub purge: Option<CachePurgeRequest>,
    /// PURGE commands guestd runs, one per purge target.
    pub targets: Vec<PurgeCommand>,
    /// Keys not (or no longer) in the inventory.
    pub unknown: Vec<String>,
    /// Controller steps after the PURGEs ran.
    pub post: Vec<PostStep>,
}

/// `curl` argv for `PURGE <url>` against `127.0.0.1:<port>` (localhost
/// only; PURGE is denied for every other source): `curl -sS -i --noproxy *
/// --max-time 30 -X PURGE --request-target <url> http://127.0.0.1:<port>/`,
/// the form guestd uses. The URL is one argv element, never interpreted
/// by a shell.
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
        return Err(CacheError::InvalidArgument(format!(
            "only GET entries are purged, got {method}"
        )));
    }
    let origin = format!("http://127.0.0.1:{port}/");
    let timeout = MANAGER_TIMEOUT_SECS.to_string();
    Ok([
        CURL,
        "-sS",
        "-i",
        "--noproxy",
        "*",
        "--max-time",
        &timeout,
        "-X",
        "PURGE",
        "--request-target",
        url,
        &origin,
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect())
}

/// Plans removal of the selected objects; `port` is the manager port on
/// 127.0.0.1 (the same one [`crate::sys::CurlManager`] uses).
pub fn plan_remove(inv: &Inventory, keys: &[String], port: u16) -> Result<RemovePlan, CacheError> {
    if keys.is_empty() {
        return Err(CacheError::InvalidArgument("no objects selected".into()));
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut purge: Vec<PurgeTarget> = Vec::new();
    let mut plan = RemovePlan {
        request: CacheRemove { keys: Vec::new() },
        purge: None,
        targets: Vec::new(),
        unknown: Vec::new(),
        post: vec![PostStep::RequireReverification, PostStep::FullReconcile],
    };
    for k in keys {
        if !is_cache_key_hash(k) {
            return Err(CacheError::InvalidArgument(format!(
                "not a key hash: {k:?}"
            )));
        }
        if !seen.insert(k.clone()) {
            continue;
        }
        match inv.purge_target(k) {
            Some((m, u)) => {
                plan.targets.push(PurgeCommand {
                    key_hash: k.clone(),
                    argv: purge_argv(port, &m, &u)?,
                });
                purge.push(PurgeTarget {
                    method: m.to_ascii_uppercase(),
                    url: u,
                });
                plan.request.keys.push(k.clone());
            }
            None => plan.unknown.push(k.clone()),
        }
    }
    if !purge.is_empty() {
        let req = CachePurgeRequest::Targets { targets: purge };
        req.validate()
            .map_err(|e| CacheError::InvalidArgument(e.to_string()))?;
        plan.purge = Some(req);
    }
    Ok(plan)
}

/// Whole-cache purge plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeAllPlan {
    /// Body for `POST /v1/cache/purge` (`{"kind":"all","confirm":true}`).
    pub request: CachePurgeRequest,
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
pub fn plan_purge_all(
    confirmation: &str,
    current: &CacheConfInput,
    generation: u64,
) -> Result<PurgeAllPlan, CacheError> {
    if confirmation.trim() != PURGE_CONFIRMATION {
        return Err(CacheError::ConfirmationMismatch);
    }
    validate_cache_dir_path(&current.cache_dir_path)?;
    let new_dir = format!("{CACHE_DIR_PARENT}g{generation}");
    if new_dir == current.cache_dir_path {
        return Err(CacheError::InvalidArgument(
            "new cache_dir generation equals the current one".into(),
        ));
    }
    let mut new_conf = current.clone();
    new_conf.cache_dir_path = new_dir.clone();
    let (conf, _warnings) = conf_file(&new_conf)?;
    let exec = |a: &[&str]| GuestStep::Exec {
        argv: a.iter().map(|s| (*s).to_owned()).collect(),
    };
    let mut steps = vec![
        GuestStep::Configctl(ConfigctlAction::new("proxy", "stop", &[])),
        exec(&[
            "/usr/bin/install",
            "-d",
            "-o",
            "squid",
            "-g",
            "squid",
            "-m",
            "0750",
            new_dir.as_str(),
        ]),
        GuestStep::WriteFile(conf),
        exec(&[SQUID, "-z", "-N", "-f", SQUID_CONF]),
        GuestStep::Configctl(ConfigctlAction::new("proxy", "start", &[])),
    ];
    // validate_cache_dir_path guarantees a subdirectory of the mount; the
    // explicit check keeps the mount point safe even if that changes.
    if current.cache_dir_path.trim_end_matches('/') != CACHE_MOUNT {
        steps.push(GuestStep::RemoveTreeBackground {
            path: current.cache_dir_path.clone(),
        });
    }
    Ok(PurgeAllPlan {
        request: CachePurgeRequest::All { confirm: true },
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
    use crate::signed_url::{SIGNED_URL_FILE_PATH, SIGNED_URL_PATTERNS_FILE};
    use crate::squid_cache_conf::CONF_PATH;
    use crate::store_key::cache_key_hash;
    use crate::store_log::parse_line;
    use vop_contracts::guest::GuestFileTarget;
    use vop_domain::units::UtcTimestamp;

    fn inv_with(url: &str) -> (Inventory, String) {
        let mut inv = Inventory::new(InventoryConfig::default(), UtcTimestamp(0));
        let l = format!(
            "1765584000.000 SWAPOUT 00 00000001 4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0C 200 1765583999 -1 -1 text/plain 10/10 GET {url}"
        );
        inv.apply_store(&parse_line(&l).expect("p"), UtcTimestamp(1));
        let o: MgrObject = parse_entries(
            "KEY 4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0C\n\tSTORE_OK NOT_IN_MEMORY SWAPOUT_DONE\n\tSwap Dir 0, File 0X1\n".as_bytes(),
        )
        .next()
        .expect("one")
        .expect("ok");
        inv.apply_evidence(
            "4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0C",
            Evidence::Manager(o),
            UtcTimestamp(2),
        );
        (inv, cache_key_hash("GET", url))
    }

    #[test]
    fn conf_update_never_stops_proxy() {
        let mut i = CacheConfInput::normal(1000);
        i.enabled = false;
        let p = plan_conf_update(&i).expect("plan");
        p.request.validate().expect("valid POST /v1/files body");
        let files = &p.request.files;
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].target, GuestFileTarget::SquidSignedUrlList);
        assert_eq!(
            (files[0].path(), files[0].content.as_slice()),
            (SIGNED_URL_FILE_PATH, SIGNED_URL_PATTERNS_FILE.as_bytes())
        );
        assert_eq!(
            (files[1].target, files[1].path()),
            (GuestFileTarget::SquidCacheInclude, CONF_PATH)
        );
        assert!(String::from_utf8_lossy(&files[1].content).contains("cache deny all"));
        assert_eq!(p.request.reloads.len(), 1);
        assert_eq!(
            p.request.reloads[0].command_line(),
            "configctl proxy reload"
        );
        assert!(p.request.reloads.iter().all(|a| a.action != "stop"));
        assert!(plan_conf_update(&CacheConfInput::normal(0)).is_err());
        let j = serde_json::to_string(&GuestStep::Configctl(reconfigure())).expect("json");
        assert!(j.contains("\"step\":\"configctl\""), "{j}");
    }

    #[test]
    fn selected_removal() {
        let url = "https://ex.com/a.iso";
        let (inv, k) = inv_with(url);
        let other = cache_key_hash("GET", "https://ex.com/none");
        let p = plan_remove(
            &inv,
            &[k.clone(), k.clone(), other.clone()],
            DEFAULT_MANAGER_PORT,
        )
        .expect("plan");
        assert_eq!(p.request.keys, vec![k.clone()]);
        let Some(CachePurgeRequest::Targets { targets }) = &p.purge else {
            panic!("purge body")
        };
        assert_eq!(
            targets,
            &vec![PurgeTarget {
                method: "GET".into(),
                url: url.into()
            }]
        );
        assert_eq!(
            targets[0].key_hash(),
            k,
            "contract key matches the inventory key"
        );
        let unknown_only = plan_remove(&inv, std::slice::from_ref(&other), 3128).expect("plan");
        assert_eq!(unknown_only.purge, None);
        assert_eq!(p.unknown, vec![other]);
        assert_eq!(
            p.targets[0].argv,
            vec![
                CURL,
                "-sS",
                "-i",
                "--noproxy",
                "*",
                "--max-time",
                "30",
                "-X",
                "PURGE",
                "--request-target",
                url,
                "http://127.0.0.1:3127/"
            ]
        );
        assert_eq!(
            p.post,
            vec![PostStep::RequireReverification, PostStep::FullReconcile]
        );
        let p = plan_remove(&inv, std::slice::from_ref(&k), 3999).expect("plan");
        assert_eq!(
            p.targets[0].argv.last().map(String::as_str),
            Some("http://127.0.0.1:3999/"),
            "configurable manager port"
        );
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
        assert!(
            purge_argv(
                p,
                "GET",
                &format!("https://x/{}", "a".repeat(MAX_PURGE_URL))
            )
            .is_err()
        );
        assert!(purge_argv(p, "POST", "https://x/").is_err());
        assert!(purge_argv(p, "get", "HTTPS://x/").is_ok());
        assert!(purge_argv(0, "GET", "https://x/").is_err());
        let (inv, k) = inv_with("ftp://ex.com/a");
        assert!(plan_remove(&inv, &[k], p).is_err());
    }

    #[test]
    fn manager_argv_is_fixed_curl() {
        assert_eq!(DEFAULT_MANAGER_PORT, 3127);
        assert_eq!(
            manager_argv(DEFAULT_MANAGER_PORT, "active_requests", 30).expect("argv"),
            vec![
                CURL,
                "-sS",
                "-i",
                "--noproxy",
                "*",
                "--max-time",
                "30",
                "http://127.0.0.1:3127/squid-internal-mgr/active_requests"
            ]
        );
        assert_eq!(manager_argv(1, "objects", 0).expect("argv")[6], "1");
        assert!(manager_argv(0, "objects", 30).is_err());
        assert!(manager_argv(1, "", 30).is_err());
        assert!(manager_argv(1, "../x", 30).is_err());
        assert!(manager_argv(1, "a b", 30).is_err());
    }

    #[test]
    fn purge_outcomes_from_status_line() {
        assert_eq!(
            purge_outcome("HTTP/1.1 200 OK\r\nServer: squid\r\n\r\n"),
            PurgeOutcome::Purged
        );
        assert_eq!(
            purge_outcome("HTTP/1.1 404 Not Found\r\n"),
            PurgeOutcome::NotFound
        );
        let f = purge_outcome("HTTP/1.1 403 Forbidden\r\n\r\n<html>denied</html>");
        assert_eq!(
            f,
            PurgeOutcome::Failed {
                detail: "HTTP status 403".into()
            }
        );
        assert!(!purge_succeeded(&f));
        assert!(purge_succeeded(&PurgeOutcome::Purged) && purge_succeeded(&PurgeOutcome::NotFound));
        assert!(matches!(purge_outcome(""), PurgeOutcome::Failed { .. }));
        assert!(matches!(
            purge_outcome("ERROR: connect refused"),
            PurgeOutcome::Failed { .. }
        ));
    }

    #[test]
    fn purge_all() {
        let cur = CacheConfInput::normal(2048);
        assert!(matches!(
            plan_purge_all("purge", &cur, 1),
            Err(CacheError::ConfirmationMismatch)
        ));
        let p = plan_purge_all(" PURGE CACHE ", &cur, 7).expect("plan");
        assert_eq!(p.request, CachePurgeRequest::All { confirm: true });
        p.request.validate().expect("valid purge body");
        assert_eq!(p.old_dir, "/var/squid/cache/g0");
        assert_eq!(p.new_dir, "/var/squid/cache/g7");
        assert_eq!(p.new_conf.cache_dir_path, "/var/squid/cache/g7");
        // Both generations live on the cache disk; the mount point survives.
        for d in [&p.old_dir, &p.new_dir] {
            assert!(d.starts_with(CACHE_DIR_PARENT), "{d}");
            assert_ne!(d.trim_end_matches('/'), CACHE_MOUNT);
        }
        assert!(matches!(&p.steps[0], GuestStep::Configctl(a) if a.action == "stop"));
        assert!(
            matches!(&p.steps[1], GuestStep::Exec { argv } if argv.last().map(String::as_str) == Some("/var/squid/cache/g7"))
        );
        assert!(
            matches!(&p.steps[2], GuestStep::WriteFile(f) if f.path() == CONF_PATH && String::from_utf8_lossy(&f.content).contains("cache_dir aufs /var/squid/cache/g7 2048 64 256"))
        );
        assert!(
            matches!(&p.steps[3], GuestStep::Exec { argv } if argv[0] == SQUID && argv[1] == "-z")
        );
        assert!(matches!(&p.steps[4], GuestStep::Configctl(a) if a.action == "start"));
        assert!(
            matches!(&p.steps[5], GuestStep::RemoveTreeBackground { path } if path == "/var/squid/cache/g0")
        );
        for s in &p.steps {
            if let GuestStep::RemoveTreeBackground { path } = s {
                assert_ne!(
                    path.trim_end_matches('/'),
                    CACHE_MOUNT,
                    "the mount point is never deleted"
                );
            }
        }
        assert_eq!(
            p.post,
            vec![PostStep::RequireReverification, PostStep::FullReconcile]
        );
        let mut same = cur.clone();
        same.cache_dir_path = "/var/squid/cache/g7".into();
        assert!(plan_purge_all(PURGE_CONFIRMATION, &same, 7).is_err());
        same.cache_dir_path = "/tmp/x".into();
        assert!(plan_purge_all(PURGE_CONFIRMATION, &same, 8).is_err());
        same.cache_dir_path = CACHE_MOUNT.into();
        assert!(
            plan_purge_all(PURGE_CONFIRMATION, &same, 8).is_err(),
            "the mount point is not a cache_dir"
        );
        let zero = CacheConfInput::normal(0);
        assert!(plan_purge_all(PURGE_CONFIRMATION, &zero, 9).is_err());
    }
}
