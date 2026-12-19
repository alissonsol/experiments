//! Requirements: PXY-001, PXY-002, CACHE-003, CACHE-007, CACHE-008, AV-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e4c655-5266-492a-8cea-eb2b7c706fd8
//!
//! Verified cache inventory (design 18.4) and cache administration (18.6).
//!
//! * Residency is confirmed only through the Squid cache manager:
//!   `GET http://<host>:<port>/squid-internal-mgr/objects` (with `curl`:
//!   Squid 7 no longer ships `squidclient`, live OPNsense 26.7) is parsed by
//!   [`parse_mgr_objects`]; an object is `Reusable` with
//!   `residency_verified_at = now` only when Squid lists it as `STORE_OK`
//!   with a swap file or in memory. Squid prints the method/URL line only
//!   for objects with a `MemObject` (in memory or in transit); a disk-only
//!   object is listed with its `KEY`, flags and `Swap Dir` alone. Such an
//!   entry is joined to `store.log` on Squid's own store key (field 5 of a
//!   `store.log` line is the same MD5 key `mgr:objects` prints) and is
//!   `Reusable` when its last `store.log` action is `SWAPOUT` (no later
//!   `RELEASE`); the URL then comes from `store.log`. This needs
//!   `cache_store_log` enabled in the Squid configuration. Objects known
//!   from `store.log` but not confirmed are reported `Unavailable` (never
//!   as resident).
//! * Enrichment: first retrieval and size from `store.log` `SWAPOUT`
//!   lines, request/hit counters and last request/hit from the access log
//!   (`logformat vop`) since guestd started counting (`tracking_since`),
//!   and the inspection verdict with its versions from `vop-icapd`
//!   `verdict` events.
//! * Identity: `key_hash` = lowercase hex SHA-256 of `"<METHOD> <url>"`
//!   (HEAD counted as GET), the Squid store key; the sanitized URL is for
//!   display only (CACHE-003).
//! * Paging: a full reconciliation is taken when no cursor is given;
//!   following pages come from that snapshot (`<generation>.<offset>`).
//! * `remove`: `PURGE <url>` per key, sent with `curl --request-target` (PURGE is allowed only
//!   from localhost). `purge_all`: stop Squid, move its content aside,
//!   create a fresh one, `squid -z -N`, start Squid, delete the old
//!   directory in the background.

use crate::config::GuestdConfig;
use crate::configctl::Configctl;
use crate::error::GuestdError;
use crate::sys::{Clock, Cmd, CommandRunner, HostOps, SysError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
pub use vop_contracts::cache_key_hash;
use vop_contracts::guest::{
    CacheInventoryPage, CachePurgeAll, CachePurgeRequest, CachePurgeResult, CacheRemove,
    ConfigctlAction, PurgeOutcome, PurgeTargetResult,
};
use vop_contracts::probe::{IcapdEvent, ObjectVerdict};
use vop_domain::cache::{CacheEntryState, CacheObject, Freshness};
use vop_domain::security::{InspectionOutcome, VerdictVersions};
use vop_domain::units::{Bytes, UtcTimestamp};

/// Prefix of the subdirectory that holds a purged store until it is deleted.
const PURGE_PREFIX: &str = ".purge-";

/// Objects per inventory page.
pub const PAGE_SIZE: usize = 500;
/// Squid cache manager path of the object list (`mgr:objects`).
pub const MGR_OBJECTS: &str = "/squid-internal-mgr/objects";
/// Timeout of one `PURGE`.
pub const PURGE_TIMEOUT: Duration = Duration::from_secs(30);

/// Classifies the `PURGE` output (`curl -i`) by the HTTP status line Squid
/// answered: `200` purged, `404` not (or no longer) cached, anything else
/// (403 without the localhost PURGE ACL, no status line because Squid is
/// unreachable, a non-zero exit) failed. Same rule as
/// `vop_cache::admin::purge_outcome`.
pub fn purge_outcome(out: &crate::sys::CmdOutput) -> PurgeOutcome {
    let status_line = out
        .stdout
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("HTTP/"));
    match status_line.and_then(|l| l.split_whitespace().nth(1)) {
        Some("200") => PurgeOutcome::Purged,
        Some("404") => PurgeOutcome::NotFound,
        Some(_) => PurgeOutcome::Failed {
            detail: status_line.unwrap_or_default().to_owned(),
        },
        None if !out.success() => PurgeOutcome::Failed {
            detail: format!("cache manager request failed: {}", out.detail()),
        },
        None => PurgeOutcome::Failed {
            detail: "no HTTP status line in the cache manager answer".into(),
        },
    }
}
/// Bytes read from the end of each log for enrichment.
pub const ENRICH_TAIL: u64 = 64 * 1024 * 1024;

fn split_url(url: &str) -> Option<(&str, &str, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    Some((
        scheme,
        authority.rsplit('@').next().unwrap_or(authority),
        path,
    ))
}

/// URL without user info, query and fragment, token-like path segments
/// redacted (display only; LOG-002). The one cache sanitizer,
/// [`vop_cache::store_key::sanitize_url`], so the guest and the controller
/// inventory show the same text.
pub fn sanitize_url(url: &str) -> String {
    vop_cache::store_key::sanitize_url(url)
}

/// Host (without port) of a URL.
pub fn origin_host(url: &str) -> String {
    split_url(url)
        .map(|(_, a, _)| {
            if let Some(v6) = a.strip_prefix('[') {
                v6.split(']').next().unwrap_or(v6).to_owned()
            } else {
                a.split(':').next().unwrap_or(a).to_owned()
            }
        })
        .unwrap_or_default()
}

/// Last non-empty path segment, else the host.
pub fn name_from_url(url: &str) -> String {
    let clean = sanitize_url(url);
    let path = split_url(&clean)
        .map(|(_, _, p)| p.to_owned())
        .unwrap_or_default();
    path.rsplit('/')
        .find(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| origin_host(url))
}

/// One entry of `mgr:objects`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MgrObject {
    /// Squid's store key (MD5 hex).
    pub squid_key: String,
    /// Method.
    pub method: Option<String>,
    /// URL.
    pub url: Option<String>,
    /// `STORE_OK`.
    pub store_ok: bool,
    /// `IN_MEMORY`.
    pub in_memory: bool,
    /// Swap file present (`Swap Dir N, File 0X...` with N ≥ 0).
    pub swapped: bool,
    /// Flags line.
    pub flags: Vec<String>,
    /// LV (last validated), LU (last used), LM (last modified), EX (expires).
    pub lv: Option<i64>,
    /// Last used.
    pub lu: Option<i64>,
    /// Last modified.
    pub lm: Option<i64>,
    /// Expires (`-1` unknown).
    pub ex: Option<i64>,
    /// Object size if reported.
    pub size: Option<u64>,
}

const METHODS: [&str; 8] = [
    "GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "PURGE",
];

/// Parses the `mgr:objects` answer (an HTTP header block, if
/// present, is skipped).
pub fn parse_mgr_objects(text: &str) -> Vec<MgrObject> {
    let body = if text.starts_with("HTTP/") {
        text.split_once("\r\n\r\n")
            .or_else(|| text.split_once("\n\n"))
            .map_or("", |(_, b)| b)
    } else {
        text
    };
    let mut out = Vec::new();
    let mut cur: Option<MgrObject> = None;
    for raw in body.lines() {
        let line = raw.trim();
        if let Some(k) = line.strip_prefix("KEY ") {
            out.extend(cur.take());
            cur = Some(MgrObject {
                squid_key: k.trim().to_owned(),
                ..MgrObject::default()
            });
            continue;
        }
        let Some(o) = cur.as_mut() else { continue };
        let first = line.split_whitespace().next().unwrap_or("");
        if first.starts_with("STORE_") {
            o.store_ok = first == "STORE_OK";
            o.in_memory = line.contains(" IN_MEMORY");
        } else if line.starts_with("LV:") {
            for part in line.split_whitespace() {
                let Some((k, v)) = part.split_once(':') else {
                    continue;
                };
                let v = v.parse::<i64>().ok();
                match k {
                    "LV" => o.lv = v,
                    "LU" => o.lu = v,
                    "LM" => o.lm = v,
                    "EX" => o.ex = v,
                    _ => {}
                }
            }
        } else if let Some(rest) = line.strip_prefix("Swap Dir ") {
            o.swapped = rest
                .split(',')
                .next()
                .and_then(|d| d.trim().parse::<i32>().ok())
                .is_some_and(|d| d >= 0);
        } else if let Some(v) = line.strip_prefix("inmem_hi:") {
            let n = v.trim().parse::<u64>().ok();
            o.size = o.size.max(n);
        } else if let Some(v) = line.strip_prefix("swapout:") {
            let n = v
                .split_whitespace()
                .next()
                .and_then(|n| n.parse::<u64>().ok());
            o.size = o.size.max(n);
        } else if line.contains(',')
            && line
                .chars()
                .all(|c| c.is_ascii_uppercase() || c == '_' || c == ',')
        {
            o.flags = line.split(',').map(str::to_owned).collect();
        } else if METHODS.contains(&first)
            && let Some(url) = line.split_whitespace().nth(1)
        {
            o.method = Some(first.to_owned());
            o.url = Some(url.to_owned());
        }
    }
    out.extend(cur);
    out
}

/// A `store.log` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreLogLine {
    /// Time (ms).
    pub ts: UtcTimestamp,
    /// Action (`SWAPOUT`, `RELEASE`, `CREATE`, `SO_FAIL`).
    pub action: String,
    /// Real object length.
    pub size: Option<u64>,
    /// Squid's store key (MD5, uppercase hex; same as `mgr:objects` `KEY`).
    pub squid_key: String,
    /// Method.
    pub method: String,
    /// URL.
    pub url: String,
}

fn parse_ts(s: &str) -> Option<UtcTimestamp> {
    let (secs, frac) = s.split_once('.').unwrap_or((s, "0"));
    let secs = secs.parse::<i64>().ok()?;
    let ms = format!("{frac:0<3}").get(..3)?.parse::<i64>().ok()?;
    Some(UtcTimestamp(secs * 1000 + ms))
}

/// Parses one `store.log` line.
pub fn parse_store_line(line: &str) -> Option<StoreLogLine> {
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() < 13 {
        return None;
    }
    let size = f[10].split('/').nth(1).and_then(|s| s.parse::<u64>().ok());
    Some(StoreLogLine {
        ts: parse_ts(f[0])?,
        action: f[1].to_owned(),
        size,
        squid_key: f[4].to_ascii_uppercase(),
        method: f[11].to_owned(),
        url: f[12].to_owned(),
    })
}

/// An access log line (`logformat vop`), reduced to what the inventory
/// needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessLine {
    /// Time.
    pub ts: UtcTimestamp,
    /// Squid result code (`TCP_HIT`, ...).
    pub code: String,
    /// HTTP status.
    pub status: u16,
    /// Method.
    pub method: String,
    /// URL.
    pub url: String,
}

/// Parses one `logformat vop` line:
/// `%ts.%03tu %>a %>p %<a %<p %Ss/%03>Hs %<st %>st %rm "%ru" ...`.
pub fn parse_access_line(line: &str) -> Option<AccessLine> {
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() < 10 {
        return None;
    }
    let (code, status) = f[5].split_once('/')?;
    Some(AccessLine {
        ts: parse_ts(f[0])?,
        code: code.to_owned(),
        status: status.parse().ok()?,
        method: f[8].to_owned(),
        url: f[9].trim_matches('"').to_owned(),
    })
}

/// Result codes served from the cache.
pub fn is_hit(code: &str) -> bool {
    matches!(
        code,
        "TCP_HIT"
            | "TCP_MEM_HIT"
            | "TCP_REFRESH_UNMODIFIED"
            | "TCP_IMS_HIT"
            | "TCP_INM_HIT"
            | "TCP_OFFLINE_HIT"
    )
}

/// Per-object access counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AccessStats {
    /// Requests.
    pub requests: u64,
    /// Hits.
    pub hits: u64,
    /// Last request.
    pub last_request: Option<UtcTimestamp>,
    /// Last hit.
    pub last_hit: Option<UtcTimestamp>,
}

/// Enrichment data from logs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Enrichment {
    /// key → (first SWAPOUT time, size, method, url).
    pub stored: BTreeMap<String, (UtcTimestamp, Option<u64>, String, String)>,
    /// key → released after the last SWAPOUT.
    pub released: BTreeMap<String, bool>,
    /// Squid store key (uppercase MD5) → (`key_hash`, released after the
    /// last SWAPOUT). Joins URL-less `mgr:objects` entries.
    pub by_squid_key: BTreeMap<String, (String, bool)>,
    /// key → access counters.
    pub access: BTreeMap<String, AccessStats>,
    /// key → verdict.
    pub verdicts: BTreeMap<String, ObjectVerdict>,
    /// Counting start.
    pub tracking_since: UtcTimestamp,
}

impl Enrichment {
    /// Adds `store.log` content.
    pub fn add_store_log(&mut self, text: &str) {
        for l in text.lines().filter_map(parse_store_line) {
            let key = cache_key_hash(&l.method, &l.url);
            match l.action.as_str() {
                "SWAPOUT" => {
                    let e = self.stored.entry(key.clone()).or_insert((
                        l.ts,
                        l.size,
                        l.method.clone(),
                        l.url.clone(),
                    ));
                    e.1 = l.size.or(e.1);
                    self.by_squid_key
                        .insert(l.squid_key.clone(), (key.clone(), false));
                    self.released.insert(key, false);
                }
                "RELEASE" => {
                    if let Some(entry) = self.by_squid_key.get_mut(&l.squid_key) {
                        entry.1 = true;
                    }
                    self.released.insert(key, true);
                }
                _ => {}
            }
        }
    }

    /// Adds access log content (lines before `tracking_since` ignored).
    pub fn add_access_log(&mut self, text: &str) {
        for l in text.lines().filter_map(parse_access_line) {
            if l.ts < self.tracking_since || !(l.method == "GET" || l.method == "HEAD") {
                continue;
            }
            let s = self
                .access
                .entry(cache_key_hash(&l.method, &l.url))
                .or_default();
            s.requests += 1;
            s.last_request = s.last_request.max(Some(l.ts));
            if is_hit(&l.code) {
                s.hits += 1;
                s.last_hit = s.last_hit.max(Some(l.ts));
            }
        }
    }

    /// Adds `vop-icapd` events (only `verdict` events are used).
    pub fn add_icapd_events(&mut self, text: &str) {
        for line in text.lines() {
            if let Ok(IcapdEvent::Verdict(v)) = IcapdEvent::parse_line(line) {
                self.verdicts.insert(v.key_hash.clone(), v);
            }
        }
    }
}

fn freshness(o: &MgrObject, now: UtcTimestamp) -> Freshness {
    if o.flags.iter().any(|f| f == "REVALIDATE_ALWAYS") {
        return Freshness::RevalidationRequired;
    }
    match o.ex {
        Some(ex) if ex > 0 && UtcTimestamp::from_secs(ex) > now => Freshness::Fresh {
            until: Some(UtcTimestamp::from_secs(ex)),
        },
        Some(ex) if ex > 0 => Freshness::Stale,
        _ => Freshness::Unknown,
    }
}

fn build_object(
    key: String,
    method_url: (&str, &str),
    size: Option<u64>,
    first: UtcTimestamp,
    e: &Enrichment,
) -> CacheObject {
    let (_, url) = method_url;
    let stats = e.access.get(&key).copied().unwrap_or_default();
    let verdict = e.verdicts.get(&key);
    CacheObject {
        sanitized_url: verdict
            .map(|v| v.sanitized_url.clone())
            .unwrap_or_else(|| sanitize_url(url)),
        origin_host: verdict
            .map(|v| v.origin_host.clone())
            .unwrap_or_else(|| origin_host(url)),
        name: verdict
            .map(|v| v.filename.clone())
            .filter(|f| !f.is_empty())
            .unwrap_or_else(|| name_from_url(url)),
        size: Bytes(size.or(verdict.map(|v| v.size.get())).unwrap_or(0)),
        first_retrieved: first,
        last_request: stats.last_request,
        last_hit: stats.last_hit,
        requests: stats.requests,
        hits: stats.hits,
        tracking_since: e.tracking_since,
        freshness: Freshness::Unknown,
        inspection: verdict.map(|v| v.outcome.clone()).unwrap_or(
            InspectionOutcome::Uninspectable {
                reason: "no recorded verdict available".into(),
            },
        ),
        verdict_versions: verdict.map(|v| VerdictVersions {
            payload_rules_version: v.payload_rules_version.clone(),
            av_sig_version: v.av_sig_version.clone(),
            policy_version: v.policy_version.clone(),
        }),
        state: CacheEntryState::Unavailable,
        residency_verified_at: None,
        key_hash: key,
    }
}

/// Reconciles cache manager objects with log enrichment.
pub fn reconcile(objs: &[MgrObject], e: &Enrichment, now: UtcTimestamp) -> Vec<CacheObject> {
    let mut out: BTreeMap<String, CacheObject> = BTreeMap::new();
    for o in objs {
        let (method, url) = match (o.method.as_deref(), o.url.as_deref()) {
            (Some(m), Some(u)) => (m, u),
            // Disk-only object: identify it through store.log.
            _ => match e.by_squid_key.get(&o.squid_key.to_ascii_uppercase()) {
                Some((key, false)) => match e.stored.get(key) {
                    Some((_, _, m, u)) => (m.as_str(), u.as_str()),
                    None => continue,
                },
                _ => continue,
            },
        };
        if !o.store_ok
            || !(o.swapped || o.in_memory)
            || o.flags.iter().any(|f| f == "SPECIAL" || f == "PRIVATE")
        {
            continue;
        }
        let key = cache_key_hash(method, url);
        let stored = e.stored.get(&key);
        let first = stored
            .map(|s| s.0)
            .or(o.lv.filter(|v| *v > 0).map(UtcTimestamp::from_secs))
            .unwrap_or(now);
        let size = o.size.filter(|s| *s > 0).or(stored.and_then(|s| s.1));
        let mut obj = build_object(key.clone(), (method, url), size, first, e);
        obj.freshness = freshness(o, now);
        obj.state = CacheEntryState::Reusable;
        obj.residency_verified_at = Some(now);
        out.insert(key, obj);
    }
    for (key, (first, size, method, url)) in &e.stored {
        if out.contains_key(key) {
            continue;
        }
        out.insert(
            key.clone(),
            build_object(key.clone(), (method, url), *size, *first, e),
        );
    }
    out.into_values().collect()
}

/// Reads at most the last `max` bytes of a file (empty if missing).
pub fn read_tail(path: &Path, max: u64) -> String {
    let Ok(mut f) = std::fs::File::open(path) else {
        return String::new();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len > max && f.seek(SeekFrom::Start(len - max)).is_err() {
        return String::new();
    }
    let mut buf = Vec::new();
    if f.read_to_end(&mut buf).is_err() {
        return String::new();
    }
    let mut s = String::from_utf8_lossy(&buf).into_owned();
    if len > max {
        // Drop the partial first line.
        s = s
            .split_once('\n')
            .map(|(_, r)| r.to_owned())
            .unwrap_or_default();
    }
    s
}

#[derive(Debug, Clone)]
struct Snapshot {
    generation: u64,
    generated_at: UtcTimestamp,
    objects: Vec<CacheObject>,
    urls: BTreeMap<String, String>,
}

/// Result of `POST /v1/cache/remove`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RemoveResult {
    /// Purged keys.
    pub purged: Vec<String>,
    /// Keys unknown to the inventory or not in the cache.
    pub not_found: Vec<String>,
    /// Keys whose PURGE failed.
    pub failed: Vec<String>,
}

/// Result of `POST /v1/cache/purge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeResult {
    /// Squid stopped.
    pub stopped: bool,
    /// New `cache_dir` initialized (`squid -z`).
    pub initialized: bool,
    /// Squid started again.
    pub started: bool,
    /// Old directory (being deleted in the background).
    pub old_dir: String,
}

/// Cache inventory and administration service.
pub struct CacheInventory {
    cfg: Arc<GuestdConfig>,
    runner: Arc<dyn CommandRunner>,
    configctl: Arc<Configctl>,
    host: Arc<dyn HostOps>,
    clock: Arc<dyn Clock>,
    tracking_since: UtcTimestamp,
    generation: AtomicU64,
    snapshot: tokio::sync::Mutex<Option<Snapshot>>,
}

impl std::fmt::Debug for CacheInventory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheInventory")
            .field("tracking_since", &self.tracking_since)
            .finish()
    }
}

impl CacheInventory {
    /// Creates the service; counting starts now.
    pub fn new(
        cfg: Arc<GuestdConfig>,
        runner: Arc<dyn CommandRunner>,
        configctl: Arc<Configctl>,
        host: Arc<dyn HostOps>,
        clock: Arc<dyn Clock>,
    ) -> CacheInventory {
        let tracking_since = clock.now();
        CacheInventory {
            cfg,
            runner,
            configctl,
            host,
            clock,
            tracking_since,
            generation: AtomicU64::new(0),
            snapshot: tokio::sync::Mutex::new(None),
        }
    }

    /// Sends one request to Squid on the manager address with `curl`
    /// (fixed argv, no proxy from the environment, `-i` so the status
    /// line and headers precede the body like the old `squidclient`
    /// output). `target` is the request target: the manager path, or an
    /// absolute URL for `PURGE` (`--request-target`).
    async fn cache_manager(
        &self,
        method: &str,
        target: &str,
        timeout: Duration,
    ) -> Result<crate::sys::CmdOutput, GuestdError> {
        let origin = format!("http://{}:{}/", self.cfg.squid.host, self.cfg.squid.port);
        let secs = timeout.as_secs().max(1).to_string();
        let mut argv = vec!["-sS", "-i", "--noproxy", "*", "--max-time", secs.as_str()];
        let url;
        if method == "GET" {
            url = format!("{origin}{}", target.trim_start_matches('/'));
            argv.push(url.as_str());
        } else {
            argv.extend_from_slice(&["-X", method, "--request-target", target, origin.as_str()]);
        }
        match self
            .runner
            .run(&Cmd::new(&self.cfg.bins.curl, &argv)?.with_timeout(timeout))
            .await
        {
            Ok(out) => Ok(out),
            // Without curl the cache manager is unreachable: the cache is
            // unavailable (503), not an internal error.
            Err(SysError::Spawn { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                Err(GuestdError::Unavailable(
                    "cache manager client missing (curl)".into(),
                ))
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Full reconciliation.
    pub async fn reconcile_now(&self) -> Result<Vec<CacheObject>, GuestdError> {
        let out = self
            .cache_manager("GET", MGR_OBJECTS, Duration::from_secs(120))
            .await?;
        if !out.success() {
            return Err(GuestdError::Unavailable(format!(
                "squid cache manager (is squid installed and running?): {}",
                out.detail()
            )));
        }
        let objs = parse_mgr_objects(&out.stdout);
        let logs = self.cfg.logs.clone();
        let tracking_since = self.tracking_since;
        let enrichment = tokio::task::spawn_blocking(move || {
            let mut e = Enrichment {
                tracking_since,
                ..Enrichment::default()
            };
            e.add_store_log(&read_tail(&logs.squid_store, ENRICH_TAIL));
            e.add_access_log(&read_tail(&logs.squid_access, ENRICH_TAIL));
            e.add_icapd_events(&read_tail(&logs.icapd_events, ENRICH_TAIL));
            e
        })
        .await
        .map_err(|e| GuestdError::Unavailable(format!("enrichment task: {e}")))?;
        let mut objects = reconcile(&objs, &enrichment, self.clock.now());
        // URLs for PURGE by key.
        let mut urls: BTreeMap<String, String> = enrichment
            .stored
            .iter()
            .map(|(k, v)| (k.clone(), v.3.clone()))
            .collect();
        for o in &objs {
            if let (Some(m), Some(u)) = (&o.method, &o.url) {
                urls.insert(cache_key_hash(m, u), u.clone());
            }
        }
        objects.sort_by(|a, b| a.key_hash.cmp(&b.key_hash));
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        *self.snapshot.lock().await = Some(Snapshot {
            generation,
            generated_at: self.clock.now(),
            objects: objects.clone(),
            urls,
        });
        Ok(objects)
    }

    /// `GET /v1/cache/inventory?cursor=`.
    pub async fn page(&self, cursor: Option<&str>) -> Result<CacheInventoryPage, GuestdError> {
        let offset = match cursor.filter(|c| !c.is_empty()) {
            None => {
                self.reconcile_now().await?;
                0
            }
            Some(c) => {
                let (g, o) = c
                    .split_once('.')
                    .and_then(|(g, o)| Some((g.parse::<u64>().ok()?, o.parse::<usize>().ok()?)))
                    .ok_or_else(|| GuestdError::BadRequest(format!("invalid cursor {c:?}")))?;
                let snap = self.snapshot.lock().await;
                if snap.as_ref().map(|s| s.generation) != Some(g) {
                    return Err(GuestdError::Conflict(
                        "stale inventory cursor; restart without a cursor".into(),
                    ));
                }
                o
            }
        };
        let snap = self.snapshot.lock().await;
        let s = snap
            .as_ref()
            .ok_or_else(|| GuestdError::Unavailable("no inventory snapshot".into()))?;
        let end = (offset + PAGE_SIZE).min(s.objects.len());
        let objects = s
            .objects
            .get(offset..end)
            .map(<[CacheObject]>::to_vec)
            .unwrap_or_default();
        let complete = end >= s.objects.len();
        Ok(CacheInventoryPage {
            objects,
            next_cursor: (!complete).then(|| format!("{}.{end}", s.generation)),
            generated_at: s.generated_at,
            complete,
        })
    }

    /// Sends one `PURGE <url>` to Squid on the manager address
    /// (`curl -X PURGE --request-target <url> http://<host>:<port>/`,
    /// fixed argv) and
    /// classifies the answer with [`purge_outcome`].
    pub async fn purge_target(&self, url: &str) -> PurgeOutcome {
        if !(url.starts_with("http://") || url.starts_with("https://"))
            || url.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return PurgeOutcome::Failed {
                detail: "invalid URL for PURGE".into(),
            };
        }
        match self.cache_manager("PURGE", url, PURGE_TIMEOUT).await {
            Ok(out) => purge_outcome(&out),
            Err(e) => PurgeOutcome::Failed {
                detail: e.to_string(),
            },
        }
    }

    /// Purges one URL; `Ok(true)` if purged, `Ok(false)` if not cached.
    pub async fn purge_url(&self, url: &str) -> Result<bool, GuestdError> {
        match self.purge_target(url).await {
            PurgeOutcome::Purged => Ok(true),
            PurgeOutcome::NotFound => Ok(false),
            PurgeOutcome::Failed { detail } => Err(GuestdError::Command {
                program: "PURGE".into(),
                detail,
            }),
        }
    }

    /// `POST /v1/cache/purge`: selected objects by method and URL (one
    /// outcome per target; a failed target does not stop the others) or
    /// the whole cache ([`CacheInventory::purge_all`]).
    pub async fn purge(&self, req: &CachePurgeRequest) -> Result<CachePurgeResult, GuestdError> {
        req.validate()?;
        match req {
            CachePurgeRequest::All { confirm } => {
                self.purge_all(&CachePurgeAll { confirm: *confirm }).await?;
                Ok(CachePurgeResult {
                    all: true,
                    targets: Vec::new(),
                })
            }
            CachePurgeRequest::Targets { targets } => {
                let mut out = Vec::with_capacity(targets.len());
                for t in targets {
                    let outcome = self.purge_target(&t.url).await;
                    if let PurgeOutcome::Failed { detail } = &outcome {
                        tracing::warn!(key = %t.key_hash(), %detail, "PURGE failed");
                    }
                    out.push(PurgeTargetResult {
                        key_hash: t.key_hash(),
                        target: t.clone(),
                        outcome,
                    });
                }
                if out.iter().any(|r| r.outcome != PurgeOutcome::NotFound) {
                    // Residency changed: the next page starts from a fresh
                    // reconciliation.
                    *self.snapshot.lock().await = None;
                }
                Ok(CachePurgeResult {
                    all: false,
                    targets: out,
                })
            }
        }
    }

    /// `POST /v1/cache/remove`.
    pub async fn remove(&self, req: &CacheRemove) -> Result<RemoveResult, GuestdError> {
        if req.keys.is_empty() || req.keys.len() > 10_000 {
            return Err(GuestdError::BadRequest("1–10000 keys required".into()));
        }
        let urls = {
            let snap = self.snapshot.lock().await;
            snap.as_ref().map(|s| s.urls.clone()).unwrap_or_default()
        };
        let urls = if urls.is_empty() {
            self.reconcile_now().await?;
            self.snapshot
                .lock()
                .await
                .as_ref()
                .map(|s| s.urls.clone())
                .unwrap_or_default()
        } else {
            urls
        };
        let mut r = RemoveResult::default();
        for k in &req.keys {
            match urls.get(k) {
                None => r.not_found.push(k.clone()),
                Some(u) => match self.purge_url(u).await {
                    Ok(true) => r.purged.push(k.clone()),
                    Ok(false) => r.not_found.push(k.clone()),
                    Err(e) => {
                        tracing::warn!(key = %k, error = %e, "PURGE failed");
                        r.failed.push(k.clone());
                    }
                },
            }
        }
        Ok(r)
    }

    /// `POST /v1/cache/purge`: full purge sequence.
    pub async fn purge_all(&self, req: &CachePurgeAll) -> Result<PurgeResult, GuestdError> {
        if !req.confirm {
            return Err(GuestdError::BadRequest("confirm must be true".into()));
        }
        let stop = ConfigctlAction::new("proxy", "stop", &[]);
        let start = ConfigctlAction::new("proxy", "start", &[]);
        self.configctl.check(&stop)?;
        self.configctl.check(&start)?;
        let dir = self.cfg.paths.squid_cache_dir.clone();
        let old: PathBuf = dir.join(format!("{PURGE_PREFIX}{}", self.clock.now().as_millis()));
        self.configctl.run(&stop).await?;
        let prepared = (|| -> Result<(), GuestdError> {
            // The directory is the mount point of the cache disk, which
            // cannot be renamed: its content moves aside within it.
            std::fs::create_dir_all(&old).map_err(|e| GuestdError::io(&old, e))?;
            for e in std::fs::read_dir(&dir).map_err(|e| GuestdError::io(&dir, e))? {
                let e = e.map_err(|e| GuestdError::io(&dir, e))?;
                // Not the store's: earlier purges and the filesystem's own
                // entries (`.snap`, `.sujournal`, `lost+found`).
                let name = e.file_name();
                let name = name.to_string_lossy();
                if !name.starts_with('.') && name != "lost+found" {
                    std::fs::rename(e.path(), old.join(e.file_name()))
                        .map_err(|err| GuestdError::io(&e.path(), err))?;
                }
            }
            self.host.chown(&dir, Some("squid"), Some("squid"))?;
            Ok(())
        })();
        let initialized = match prepared {
            Ok(()) => {
                let z = Cmd::new(&self.cfg.bins.squid, &["-z", "-N"])?
                    .with_timeout(Duration::from_secs(600));
                match self.runner.run(&z).await {
                    Ok(o) if o.success() => true,
                    Ok(o) => {
                        tracing::error!(detail = %o.detail(), "squid -z failed");
                        false
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "squid -z failed");
                        false
                    }
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "cannot prepare a fresh cache_dir");
                false
            }
        };
        let started = self.configctl.run(&start).await.is_ok();
        if old.exists() {
            let o = old.clone();
            tokio::task::spawn_blocking(move || {
                if let Err(e) = std::fs::remove_dir_all(&o) {
                    tracing::warn!(dir = %o.display(), error = %e, "removing the old cache_dir failed");
                }
            });
        }
        *self.snapshot.lock().await = None;
        if !initialized || !started {
            return Err(GuestdError::Command {
                program: "cache purge".into(),
                detail: format!("initialized={initialized} started={started}"),
            });
        }
        Ok(PurgeResult {
            stopped: true,
            initialized,
            started,
            old_dir: old.display().to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_key_hash_matches_the_shared_definition() {
        // sha256("GET http://example.com/a?b"), computed independently; the
        // same vector is pinned in vop-icapd's verdicts tests.
        let kat = "d8c6a88164582bea352e30e0ee1ceeaaffa97c018779ead5eb67f51c2bcd5369";
        assert_eq!(cache_key_hash("GET", "http://example.com/a?b"), kat);
        assert_eq!(cache_key_hash("head", "http://example.com/a?b"), kat);
        assert_eq!(cache_key_hash(" get ", " http://example.com/a?b\n"), kat);
    }
    use crate::configctl::Allowlist;
    use crate::sys::CmdOutput;
    use crate::sys::fake::{FakeClock, FakeHost, FakeReply, FakeRunner};
    use vop_domain::cache::sort_objects;

    pub(crate) const MGR: &str = "HTTP/1.1 200 OK\r\nServer: squid\r\nContent-Type: text/plain\r\n\r\n\
KEY 4D8C7B1E2F3A4B5C6D7E8F9012345678\n\
\tSTORE_OK      NOT_IN_MEMORY SWAPOUT_DONE PING_DONE   \n\
\tCACHABLE,DISPATCHED,VALIDATED\n\
\tLV:1765600000 LU:1765600100 LM:1765500000 EX:4102444800\n\
\tSwap Dir 0, File 0X00000A\n\
\tGET http://downloads.example.com/iso/os.iso?token=secret\n\
\tinmem_lo: 0\n\
\tinmem_hi: 0\n\
\tswapout: 1048576 bytes queued\n\
KEY 11112222333344445555666677778888\n\
\tSTORE_OK      IN_MEMORY     SWAPOUT_NONE PING_NONE   \n\
\tREVALIDATE_ALWAYS,CACHABLE,DISPATCHED\n\
\tLV:1765600000 LU:1765600100 LM:-1 EX:-1\n\
\tSwap Dir -1, File 0XFFFFFFFF\n\
\tGET https://cdn.example.net/\n\
\tinmem_hi: 2048\n\
KEY AAAABBBBCCCCDDDDEEEEFFFF00001111\n\
\tSTORE_PENDING NOT_IN_MEMORY SWAPOUT_WRITING PING_DONE\n\
\tLV:1765600000 LU:1765600100 LM:-1 EX:1000\n\
\tSwap Dir 0, File 0X00000B\n\
\tGET http://pending.example.org/big.bin\n\
KEY 99998888777766665555444433332222\n\
\tSTORE_OK      IN_MEMORY     SWAPOUT_NONE PING_NONE\n\
\tSPECIAL,CACHABLE\n\
\tGET http://127.0.0.1:3128/squid-internal-static/icons/x.png\n\
KEY 00000000000000000000000000000000\n\
\tSTORE_OK      NOT_IN_MEMORY SWAPOUT_DONE PING_DONE\n\
\tLV:1765600000 LU:1765600100 LM:-1 EX:1000\n\
\tSwap Dir 0, File 0X00000C\n\
\tGET http://user:pw@old.example.org:8080/a/b.tar.gz#frag\n\
KEY 0123456789ABCDEF0123456789ABCDEF\n\
\tSTORE_OK      NOT_IN_MEMORY SWAPOUT_DONE PING_DONE\n\
\tCACHABLE,VALIDATED\n\
\tLV:1765590000 LU:1765590100 LM:-1 EX:4102444800\n\
\tSwap Dir 0, File 0X00000E\n\
KEY 5555\n\
\tSTORE_OK      NOT_IN_MEMORY SWAPOUT_DONE PING_DONE\n\
\tCACHABLE,VALIDATED\n\
\tSwap Dir 0, File 0X00000D\n\
KEY FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\n\
\tSTORE_OK      NOT_IN_MEMORY SWAPOUT_DONE PING_DONE\n\
\tSwap Dir 0, File 0X00000F\n";

    pub(crate) const STORE: &str = "1765599000.100 SWAPOUT 00 0000000A 4D8C7B1E2F3A4B5C6D7E8F9012345678  200 1765598990 1765500000 4102444800 application/octet-stream 1048576/1048576 GET http://downloads.example.com/iso/os.iso?token=secret\n\
1765599100.000 SWAPOUT 00 0000000D 5555  200 1 1 -1 text/plain 10/10 GET http://gone.example.com/x.txt\n\
1765599200.000 RELEASE 00 0000000D 5555  200 1 1 -1 text/plain 10/10 GET http://gone.example.com/x.txt\n\
1765589000.000 SWAPOUT 00 0000000E 0123456789abcdef0123456789abcdef  200 1 1 -1 application/x-tar 5000/5000 GET http://mirror.example.com/pkg/big.pkg\n\
short line\n";

    pub(crate) const ACCESS: &str = "1765600001.000 192.168.1.10 51000 93.184.216.34 80 TCP_MISS/200 1048900 300 GET \"http://downloads.example.com/iso/os.iso?token=secret\" application/octet-stream tx1 1048576 0 - - HIER_DIRECT/93.184.216.34\n\
1765600002.500 192.168.1.11 51001 - - TCP_HIT/200 1048900 300 GET \"http://downloads.example.com/iso/os.iso?token=secret\" application/octet-stream tx2 1048576 0 - - HIER_NONE/-\n\
1765600003.000 192.168.1.11 51002 - - TCP_MEM_HIT/200 2300 300 HEAD \"https://cdn.example.net/\" text/html tx3 0 0 - - HIER_NONE/-\n\
1765600004.000 192.168.1.11 51003 - - TCP_MISS/200 2300 300 POST \"https://cdn.example.net/\" text/html tx4 0 0 - - HIER_NONE/-\n\
1000.000 192.168.1.11 51003 - - TCP_HIT/200 2300 300 GET \"https://cdn.example.net/\" text/html tx5 0 0 - - HIER_NONE/-\n\
garbage\n";

    fn verdict_line() -> String {
        let v = ObjectVerdict {
            key_hash: cache_key_hash(
                "GET",
                "http://downloads.example.com/iso/os.iso?token=secret",
            ),
            sanitized_url: "http://downloads.example.com/iso/os.iso".into(),
            origin_host: "downloads.example.com".into(),
            filename: "os-26.7.iso".into(),
            size: Bytes(1_048_576),
            body_sha256: "00".into(),
            etag: None,
            av_sig_version: "27500".into(),
            payload_rules_version: "r3".into(),
            policy_version: "p1".into(),
            outcome: InspectionOutcome::Clean,
            ts: UtcTimestamp(1),
        };
        format!(
            "{}\nnot json\n",
            IcapdEvent::Verdict(v).to_line().expect("line")
        )
    }

    #[test]
    fn url_helpers() {
        assert_eq!(
            sanitize_url("http://u:p@h.example:8080/a/b?c=1#f"),
            "http://h.example:8080/a/b"
        );
        assert_eq!(sanitize_url("https://h"), "https://h/");
        assert_eq!(sanitize_url("weird?x"), "weird");
        // signed-URL tokens in the path never reach the inventory
        assert_eq!(
            sanitize_url("https://cdn.example/dl/AbCdEfGhIjKlMnOpQrStUvWxYz012345/f.iso?sig=1"),
            "https://cdn.example/dl/{redacted}/f.iso"
        );
        assert_eq!(
            name_from_url("https://cdn.example/dl/AbCdEfGhIjKlMnOpQrStUvWxYz012345"),
            "{redacted}"
        );
        assert_eq!(origin_host("http://u:p@h.example:8080/a"), "h.example");
        assert_eq!(origin_host("http://[fd00::1]:3128/x"), "fd00::1");
        assert_eq!(origin_host("nope"), "");
        assert_eq!(name_from_url("http://h/a/b.iso?x=1"), "b.iso");
        assert_eq!(name_from_url("http://h/"), "h");
        assert_eq!(
            cache_key_hash("HEAD", "http://h/"),
            cache_key_hash("get", "http://h/")
        );
        assert_eq!(cache_key_hash("GET", "http://h/").len(), 64);
        assert!(is_hit("TCP_REFRESH_UNMODIFIED") && !is_hit("TCP_MISS"));
        assert_eq!(parse_ts("12.5"), Some(UtcTimestamp(12_500)));
        assert_eq!(parse_ts("12"), Some(UtcTimestamp(12_000)));
        assert_eq!(parse_ts("x"), None);
    }

    #[test]
    fn parses_mgr_objects() {
        let o = parse_mgr_objects(MGR);
        assert_eq!(o.len(), 8);
        assert!(o[0].store_ok && o[0].swapped && !o[0].in_memory);
        assert_eq!(o[0].size, Some(1_048_576));
        assert_eq!(o[0].ex, Some(4_102_444_800));
        assert_eq!(o[0].method.as_deref(), Some("GET"));
        assert!(o[1].in_memory && !o[1].swapped);
        assert_eq!(o[1].flags[0], "REVALIDATE_ALWAYS");
        assert!(!o[2].store_ok);
        assert_eq!(o[3].flags[0], "SPECIAL");
        assert_eq!(
            parse_mgr_objects(&MGR[MGR.find("KEY").expect("k")..]).len(),
            8
        );
        assert!(
            o[5].url.is_none() && o[5].method.is_none() && o[5].swapped && o[5].store_ok,
            "disk-only entry"
        );
        assert!(parse_mgr_objects("HTTP/1.1 200 OK\n").is_empty());
    }

    #[test]
    fn reconciles_with_enrichment() {
        let mut e = Enrichment {
            tracking_since: UtcTimestamp::from_secs(1_765_600_000),
            ..Enrichment::default()
        };
        e.add_store_log(STORE);
        e.add_access_log(ACCESS);
        e.add_icapd_events(&verdict_line());
        let now = UtcTimestamp::from_secs(1_765_600_500);
        let mut objs = reconcile(&parse_mgr_objects(MGR), &e, now);
        assert_eq!(objs.len(), 5, "{objs:#?}");
        sort_objects(&mut objs, vop_domain::cache::CacheSortKey::Name, false);
        let iso = objs.iter().find(|o| o.name == "os-26.7.iso").expect("iso");
        assert!(iso.is_verified_resident());
        assert_eq!(iso.requests, 2);
        assert_eq!(iso.hits, 1);
        assert_eq!(iso.last_hit, Some(UtcTimestamp(1_765_600_002_500)));
        assert_eq!(iso.first_retrieved, UtcTimestamp(1_765_599_000_100));
        assert_eq!(iso.sanitized_url, "http://downloads.example.com/iso/os.iso");
        assert!(!iso.sanitized_url.contains("token"));
        assert_eq!(iso.inspection, InspectionOutcome::Clean);
        assert_eq!(
            iso.verdict_versions
                .as_ref()
                .map(|v| v.av_sig_version.as_str()),
            Some("27500")
        );
        assert!(matches!(iso.freshness, Freshness::Fresh { .. }));
        let cdn = objs
            .iter()
            .find(|o| o.origin_host == "cdn.example.net")
            .expect("cdn");
        assert_eq!(cdn.freshness, Freshness::RevalidationRequired);
        assert_eq!(
            (cdn.requests, cdn.hits),
            (1, 1),
            "HEAD counted, POST and pre-tracking lines ignored"
        );
        assert_eq!(cdn.size, Bytes(2048));
        assert!(matches!(
            cdn.inspection,
            InspectionOutcome::Uninspectable { .. }
        ));
        let old = objs
            .iter()
            .find(|o| o.origin_host == "old.example.org")
            .expect("old");
        assert_eq!(old.freshness, Freshness::Stale);
        assert_eq!(old.name, "b.tar.gz");
        assert_eq!(old.sanitized_url, "http://old.example.org:8080/a/b.tar.gz");
        let gone = objs
            .iter()
            .find(|o| o.origin_host == "gone.example.com")
            .expect("gone");
        assert_eq!(gone.state, CacheEntryState::Unavailable);
        assert!(!gone.is_verified_resident());
        assert_eq!(e.released.values().filter(|r| **r).count(), 1);
        // Disk-only (no URL line) entry joined to store.log by Squid's key
        // (case-insensitive): confirmed resident, URL from store.log.
        let pkg = objs
            .iter()
            .find(|o| o.origin_host == "mirror.example.com")
            .expect("disk-only object");
        assert!(pkg.is_verified_resident(), "{pkg:?}");
        assert_eq!(pkg.name, "big.pkg");
        assert_eq!(pkg.size, Bytes(5000));
        assert_eq!(
            pkg.key_hash,
            cache_key_hash("GET", "http://mirror.example.com/pkg/big.pkg")
        );
        // A URL-less entry whose store.log key was RELEASEd is not
        // confirmed, and an unknown key is skipped entirely.
        assert!(!gone.is_verified_resident());
        assert_eq!(e.by_squid_key.get("5555").map(|x| x.1), Some(true));
    }

    #[test]
    fn tail_reading() {
        let dir = tempfile::tempdir().expect("tmp");
        let p = dir.path().join("x.log");
        std::fs::write(&p, "first line\nsecond\nthird\n").expect("w");
        assert_eq!(read_tail(&p, 1000), "first line\nsecond\nthird\n");
        assert_eq!(read_tail(&p, 10), "third\n");
        assert_eq!(read_tail(&dir.path().join("none"), 10), "");
    }

    const SC: &str = "/usr/local/bin/curl";
    const OBJECTS: [&str; 8] = [
        SC,
        "-sS",
        "-i",
        "--noproxy",
        "*",
        "--max-time",
        "120",
        "http://127.0.0.1:3127/squid-internal-mgr/objects",
    ];
    fn purge(url: &str) -> Vec<&str> {
        vec![
            SC,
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
            "http://127.0.0.1:3127/",
        ]
    }
    const CC: &str = "/usr/local/sbin/configctl";

    fn service(
        dir: &Path,
        runner: Arc<FakeRunner>,
        al: Allowlist,
    ) -> (CacheInventory, Arc<FakeHost>) {
        let mut cfg = GuestdConfig::default();
        cfg.logs.squid_store = dir.join("store.log");
        cfg.logs.squid_access = dir.join("access.log");
        cfg.logs.icapd_events = dir.join("icapd.ndjson");
        cfg.paths.squid_cache_dir = dir.join("cache");
        std::fs::write(&cfg.logs.squid_store, STORE).expect("w");
        std::fs::write(&cfg.logs.squid_access, ACCESS).expect("w");
        std::fs::write(&cfg.logs.icapd_events, verdict_line()).expect("w");
        let cc = Arc::new(Configctl::new(runner.clone(), CC, dir, al));
        let host = Arc::new(FakeHost::default());
        let inv = CacheInventory::new(
            Arc::new(cfg),
            runner,
            cc,
            host.clone(),
            Arc::new(FakeClock::at(1_765_600_000_000)),
        );
        (inv, host)
    }

    #[tokio::test]
    async fn pages_and_purges_by_key() {
        let dir = tempfile::tempdir().expect("tmp");
        let runner = Arc::new(FakeRunner::new());
        runner.on(&OBJECTS, CmdOutput::ok(MGR));
        let (inv, _) = service(dir.path(), runner.clone(), Allowlist::default());
        let p = inv.page(None).await.expect("page");
        assert!(p.complete && p.next_cursor.is_none());
        assert_eq!(p.objects.len(), 5);
        assert!(matches!(inv.page(Some("1.0")).await, Ok(pg) if pg.objects.len() == 5));
        assert!(matches!(
            inv.page(Some("9.0")).await,
            Err(GuestdError::Conflict(_))
        ));
        assert!(matches!(
            inv.page(Some("x")).await,
            Err(GuestdError::BadRequest(_))
        ));
        assert!(
            matches!(inv.page(Some("1.999")).await, Ok(pg) if pg.objects.is_empty() && pg.complete)
        );

        let iso = cache_key_hash(
            "GET",
            "http://downloads.example.com/iso/os.iso?token=secret",
        );
        let cdn = cache_key_hash("GET", "https://cdn.example.net/");
        let old = cache_key_hash("GET", "http://user:pw@old.example.org:8080/a/b.tar.gz#frag");
        runner.on(
            &purge("http://downloads.example.com/iso/os.iso?token=secret"),
            CmdOutput::ok("HTTP/1.1 200 OK\r\n\r\n"),
        );
        runner.on(
            &purge("https://cdn.example.net/"),
            CmdOutput::ok("HTTP/1.1 404 Not Found\r\n"),
        );
        runner.on(
            &purge("http://user:pw@old.example.org:8080/a/b.tar.gz#frag"),
            CmdOutput::failed(1, "connection refused"),
        );
        let r = inv
            .remove(&CacheRemove {
                keys: vec![iso.clone(), cdn.clone(), old.clone(), "nope".into()],
            })
            .await
            .expect("remove");
        assert_eq!(r.purged, vec![iso]);
        assert_eq!(r.not_found, vec![cdn, "nope".to_owned()]);
        assert_eq!(r.failed, vec![old]);
        assert!(inv.remove(&CacheRemove { keys: vec![] }).await.is_err());
        assert!(inv.purge_url("ftp://x").await.is_err());
        assert!(inv.purge_url("http://a b").await.is_err());
        runner.on(&OBJECTS, CmdOutput::failed(1, "Connection refused"));
        assert!(matches!(
            inv.page(None).await,
            Err(GuestdError::Unavailable(_))
        ));
        assert!(format!("{inv:?}").contains("tracking_since"));
    }

    #[tokio::test]
    async fn missing_cache_manager_client_is_unavailable() {
        let dir = tempfile::tempdir().expect("tmp");
        let runner = Arc::new(FakeRunner::new());
        runner.on_seq(&[SC], vec![FakeReply::NotFound]);
        let (inv, _) = service(dir.path(), runner.clone(), Allowlist::default());
        let err = inv.page(None).await.expect_err("no squid");
        assert!(matches!(err, GuestdError::Unavailable(_)), "{err:?}");
        assert_eq!(err.code().http_status(), 503);
        let err = inv
            .remove(&CacheRemove {
                keys: vec!["k".into()],
            })
            .await
            .expect_err("no squid");
        assert!(matches!(err, GuestdError::Unavailable(_)));
        runner.on_seq(&[SC], vec![FakeReply::Timeout]);
        assert!(matches!(
            inv.page(None).await,
            Err(GuestdError::Sys(SysError::Timeout { .. }))
        ));
    }

    #[tokio::test]
    async fn remove_reconciles_when_no_snapshot() {
        let dir = tempfile::tempdir().expect("tmp");
        let runner = Arc::new(FakeRunner::new());
        runner.on(&OBJECTS, CmdOutput::ok(MGR));
        runner.on(
            &[
                SC,
                "-sS",
                "-i",
                "--noproxy",
                "*",
                "--max-time",
                "30",
                "-X",
                "PURGE",
            ],
            CmdOutput::ok("HTTP/1.1 200 OK\n"),
        );
        let (inv, _) = service(dir.path(), runner.clone(), Allowlist::default());
        let gone = cache_key_hash("GET", "http://gone.example.com/x.txt");
        let r = inv
            .remove(&CacheRemove {
                keys: vec![gone.clone()],
            })
            .await
            .expect("remove");
        assert_eq!(r.purged, vec![gone]);
    }

    #[tokio::test]
    async fn full_purge_sequence() {
        let dir = tempfile::tempdir().expect("tmp");
        let runner = Arc::new(FakeRunner::new());
        runner.on(&[CC], CmdOutput::ok("OK"));
        runner.on(&["/usr/local/sbin/squid", "-z", "-N"], CmdOutput::ok(""));
        let mut al = Allowlist::default();
        al.parse_file("proxy", "[stop]\n[start]\n");
        let (inv, host) = service(dir.path(), runner.clone(), al);
        let cache = dir.path().join("cache");
        for d in ["00", ".snap", "lost+found"] {
            std::fs::create_dir_all(cache.join(d)).expect("mk");
        }
        assert!(
            inv.purge_all(&CachePurgeAll { confirm: false })
                .await
                .is_err()
        );
        let r = inv
            .purge_all(&CachePurgeAll { confirm: true })
            .await
            .expect("purge");
        assert!(r.stopped && r.initialized && r.started);
        assert!(cache.exists() && !cache.join("00").exists());
        assert!(
            Path::new(&r.old_dir).starts_with(&cache),
            "a mount point cannot be renamed: {}",
            r.old_dir
        );
        assert!(
            cache.join(".snap").exists() && cache.join("lost+found").exists(),
            "the filesystem's own entries stay"
        );
        assert_eq!(
            runner.call_lines(),
            vec![
                format!("{CC} proxy stop"),
                "/usr/local/sbin/squid -z -N".to_owned(),
                format!("{CC} proxy start")
            ]
        );
        assert_eq!(host.chowns()[0].1.as_deref(), Some("squid"));
        // squid -z failing reports an error but still restarts Squid.
        runner.clear_calls();
        runner.on(
            &["/usr/local/sbin/squid", "-z", "-N"],
            CmdOutput::failed(1, "FATAL"),
        );
        assert!(
            inv.purge_all(&CachePurgeAll { confirm: true })
                .await
                .is_err()
        );
        assert_eq!(
            runner.call_lines().last().map(String::as_str),
            Some("/usr/local/sbin/configctl proxy start")
        );
        // Without proxy stop/start actions nothing is touched.
        let (inv2, _) = service(dir.path(), runner, Allowlist::default());
        assert!(matches!(
            inv2.purge_all(&CachePurgeAll { confirm: true }).await,
            Err(GuestdError::ActionRefused(_))
        ));
    }

    #[test]
    fn purge_outcomes() {
        assert_eq!(
            purge_outcome(&CmdOutput::ok("HTTP/1.1 200 OK\r\nServer: squid\r\n\r\n")),
            PurgeOutcome::Purged
        );
        assert_eq!(
            purge_outcome(&CmdOutput::ok("HTTP/1.1 404 Not Found\r\n")),
            PurgeOutcome::NotFound
        );
        assert_eq!(
            purge_outcome(&CmdOutput::ok(
                "HTTP/1.1 403 Forbidden\r\n\r\n<html>denied</html>"
            )),
            PurgeOutcome::Failed {
                detail: "HTTP/1.1 403 Forbidden".into()
            }
        );
        assert!(
            matches!(purge_outcome(&CmdOutput::ok("")), PurgeOutcome::Failed { detail } if detail.contains("no HTTP status"))
        );
        assert!(
            matches!(purge_outcome(&CmdOutput::failed(1, "ERROR: connect refused")), PurgeOutcome::Failed { detail } if detail.contains("connect refused"))
        );
    }

    #[tokio::test]
    async fn purge_request_targets_and_all() {
        let dir = tempfile::tempdir().expect("tmp");
        let runner = Arc::new(FakeRunner::new());
        runner.on(&OBJECTS, CmdOutput::ok(MGR));
        let purge = |u: &str| purge(u).into_iter().map(str::to_owned).collect::<Vec<_>>();
        let a = "http://a.example/x.iso";
        let b = "https://b.example/y.bin";
        let c = "https://c.example/z";
        runner.on(
            &purge(a).iter().map(String::as_str).collect::<Vec<_>>(),
            CmdOutput::ok("HTTP/1.1 200 OK\r\n"),
        );
        runner.on(
            &purge(b).iter().map(String::as_str).collect::<Vec<_>>(),
            CmdOutput::ok("HTTP/1.1 404 Not Found\r\n"),
        );
        runner.on_seq(
            &purge(c).iter().map(String::as_str).collect::<Vec<_>>(),
            vec![crate::sys::fake::FakeReply::Timeout],
        );
        let mut al = Allowlist::default();
        al.parse_file("proxy", "[stop]\n[start]\n");
        runner.on(&[CC], CmdOutput::ok("OK"));
        runner.on(&["/usr/local/sbin/squid", "-z", "-N"], CmdOutput::ok(""));
        let (inv, _) = service(dir.path(), runner.clone(), al);
        inv.page(None).await.expect("snapshot");
        let t = |m: &str, u: &str| vop_contracts::guest::PurgeTarget {
            method: m.into(),
            url: u.into(),
        };
        let req = CachePurgeRequest::Targets {
            targets: vec![t("GET", a), t("HEAD", b), t("GET", c)],
        };
        let r = inv.purge(&req).await.expect("purge");
        assert!(!r.all);
        let outcomes: Vec<&PurgeOutcome> = r.targets.iter().map(|x| &x.outcome).collect();
        assert_eq!(
            outcomes[..2],
            [&PurgeOutcome::Purged, &PurgeOutcome::NotFound]
        );
        assert!(
            matches!(outcomes[2], PurgeOutcome::Failed { detail } if detail.contains("timed out"))
        );
        assert_eq!(
            r.targets[1].key_hash,
            cache_key_hash("GET", b),
            "HEAD shares the GET object"
        );
        assert_eq!(r.failures().count(), 1);
        assert!(
            matches!(inv.page(Some("1.0")).await, Err(GuestdError::Conflict(_))),
            "snapshot dropped after a purge"
        );
        // Invalid targets are refused before anything runs.
        runner.clear_calls();
        assert!(matches!(
            inv.purge(&CachePurgeRequest::Targets {
                targets: vec![t("get", a)]
            })
            .await,
            Err(GuestdError::Contract(_))
        ));
        assert!(matches!(
            inv.purge(&CachePurgeRequest::All { confirm: false }).await,
            Err(GuestdError::Contract(_))
        ));
        assert!(runner.calls().is_empty());
        assert!(matches!(
            inv.purge_target("http://a b").await,
            PurgeOutcome::Failed { .. }
        ));
        // Whole cache.
        let r = inv
            .purge(&CachePurgeRequest::All { confirm: true })
            .await
            .expect("all");
        assert!(r.all && r.targets.is_empty());
        assert!(runner.call_lines().contains(&format!("{CC} proxy stop")));
    }
}
