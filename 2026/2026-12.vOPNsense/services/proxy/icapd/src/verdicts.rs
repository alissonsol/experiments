//! Requirements: AV-006, AV-003, SEC-003, CACHE-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42c41cfa-7b08-4c53-b82a-79d4aa9d062c
//!
//! Object verdict store (design 14.3 step 5, 17.4, D12):
//! `/var/db/vopnsense/verdicts.sqlite` keyed by the cache key hash, holding
//! the [`ObjectVerdict`] with the payload rule, AV signature and policy
//! versions it was recorded under. At `reqmod_precache` the reuse decision
//! is taken: a current clean verdict lets a hit be served as
//! `CachedVerdict`; a stale or malicious verdict triggers a Squid `PURGE`
//! through a [`CachePurger`] (so the request becomes a fully inspected
//! miss) and the verdict is deleted. icapd cannot tell a real miss from a
//! hit at `reqmod_precache`, so under mandatory scope a key **without** a
//! verdict is purged too (AT-12, D12: a hit not covered by a current
//! verdict is never served); on a real miss Squid answers the `PURGE` with
//! 404, which counts as success.

use std::path::Path;
use std::sync::Mutex;

use async_trait::async_trait;
use rusqlite::{Connection, OptionalExtension, params};
use vop_contracts::probe::ObjectVerdict;
use vop_domain::security::{InspectionOutcome, VerdictVersions};

/// Store errors.
#[derive(Debug, thiserror::Error)]
pub enum VerdictError {
    /// SQLite error.
    #[error("verdict store: {0}")]
    Sql(#[from] rusqlite::Error),
    /// Record encoding error.
    #[error("verdict record: {0}")]
    Json(#[from] serde_json::Error),
    /// Directory creation.
    #[error("verdict store directory: {0}")]
    Io(#[from] std::io::Error),
}

/// Cache key hash: the single shared definition
/// (`vop_contracts::cache_key_hash`: lowercase hex SHA-256 of
/// `"<METHOD> <absolute URL>"`, method uppercased with `HEAD` sharing the
/// `GET` entry, both trimmed), used by `vop-cache` and `vop-guestd` too, so
/// verdict enrichment and the purge-on-stale-verdict join match.
pub use vop_contracts::cache_key_hash;

/// Versions of a recorded verdict.
pub fn versions_of(v: &ObjectVerdict) -> VerdictVersions {
    VerdictVersions {
        payload_rules_version: v.payload_rules_version.clone(),
        av_sig_version: v.av_sig_version.clone(),
        policy_version: v.policy_version.clone(),
    }
}

/// Reuse decision for one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReuseDecision {
    /// Nothing recorded.
    NoRecord,
    /// A current, non-blocking verdict exists.
    Current(VerdictVersions),
    /// Recorded under older versions.
    Stale(VerdictVersions),
    /// Recorded outcome blocks delivery (never a malicious hit).
    Blocking(InspectionOutcome),
}

/// SQLite verdict store.
pub struct VerdictStore {
    conn: Mutex<Connection>,
}

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS verdicts (
    key_hash TEXT PRIMARY KEY,
    record TEXT NOT NULL,
    payload_rules_version TEXT NOT NULL,
    av_sig_version TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    outcome TEXT NOT NULL,
    ts INTEGER NOT NULL
);";

impl VerdictStore {
    /// Opens (creating) the database.
    pub fn open(path: &Path) -> Result<Self, VerdictError> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        Self::init(Connection::open(path)?)
    }

    /// In-memory store (tests).
    pub fn open_in_memory() -> Result<Self, VerdictError> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self, VerdictError> {
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")?;
        conn.execute_batch(SCHEMA)?;
        Ok(VerdictStore {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Inserts or replaces a verdict.
    pub fn put(&self, v: &ObjectVerdict) -> Result<(), VerdictError> {
        let record = serde_json::to_string(v)?;
        self.lock().execute(
            "INSERT INTO verdicts (key_hash, record, payload_rules_version, av_sig_version, policy_version, outcome, ts)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(key_hash) DO UPDATE SET record=excluded.record,
               payload_rules_version=excluded.payload_rules_version, av_sig_version=excluded.av_sig_version,
               policy_version=excluded.policy_version, outcome=excluded.outcome, ts=excluded.ts",
            params![v.key_hash, record, v.payload_rules_version, v.av_sig_version, v.policy_version, v.outcome.kind_name(), v.ts.as_millis()],
        )?;
        Ok(())
    }

    /// Verdict of `key_hash`.
    pub fn get(&self, key_hash: &str) -> Result<Option<ObjectVerdict>, VerdictError> {
        let rec: Option<String> = self
            .lock()
            .query_row(
                "SELECT record FROM verdicts WHERE key_hash = ?1",
                params![key_hash],
                |r| r.get(0),
            )
            .optional()?;
        rec.map(|r| serde_json::from_str(&r))
            .transpose()
            .map_err(Into::into)
    }

    /// Deletes; returns true if a row existed.
    pub fn delete(&self, key_hash: &str) -> Result<bool, VerdictError> {
        Ok(self.lock().execute(
            "DELETE FROM verdicts WHERE key_hash = ?1",
            params![key_hash],
        )? > 0)
    }

    /// Number of verdicts.
    pub fn count(&self) -> Result<u64, VerdictError> {
        let n: i64 = self
            .lock()
            .query_row("SELECT COUNT(*) FROM verdicts", [], |r| r.get(0))?;
        Ok(u64::try_from(n).unwrap_or(0))
    }

    /// Number of verdicts recorded under `versions` (stats: "cache hits
    /// served under verdict vX").
    pub fn count_current(&self, versions: &VerdictVersions) -> Result<u64, VerdictError> {
        let n: i64 = self.lock().query_row(
            "SELECT COUNT(*) FROM verdicts WHERE payload_rules_version=?1 AND av_sig_version=?2 AND policy_version=?3",
            params![versions.payload_rules_version, versions.av_sig_version, versions.policy_version],
            |r| r.get(0),
        )?;
        Ok(u64::try_from(n).unwrap_or(0))
    }

    /// Reuse decision for `key_hash` under the `current` versions.
    pub fn decide(
        &self,
        key_hash: &str,
        current: &VerdictVersions,
    ) -> Result<ReuseDecision, VerdictError> {
        let Some(v) = self.get(key_hash)? else {
            return Ok(ReuseDecision::NoRecord);
        };
        if v.outcome.blocks_mandatory_delivery() {
            return Ok(ReuseDecision::Blocking(v.outcome));
        }
        let rec = versions_of(&v);
        if rec.is_current(current) {
            Ok(ReuseDecision::Current(rec))
        } else {
            Ok(ReuseDecision::Stale(rec))
        }
    }
}

/// Purge errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("cache purge failed: {0}")]
pub struct PurgeError(pub String);

/// Removes an entry from the Squid cache.
#[async_trait]
pub trait CachePurger: Send + Sync {
    /// Purges `url` (absolute).
    async fn purge(&self, url: &str) -> Result<(), PurgeError>;
}

/// Purger that records URLs (tests and dry runs).
#[derive(Debug, Default)]
pub struct RecordingPurger {
    urls: Mutex<Vec<String>>,
    fail: bool,
}

impl RecordingPurger {
    /// A purger that succeeds.
    pub fn new() -> Self {
        Self::default()
    }

    /// A purger that always fails.
    pub fn failing() -> Self {
        RecordingPurger {
            urls: Mutex::new(Vec::new()),
            fail: true,
        }
    }

    /// URLs purged.
    pub fn urls(&self) -> Vec<String> {
        self.urls.lock().map(|u| u.clone()).unwrap_or_default()
    }
}

#[async_trait]
impl CachePurger for RecordingPurger {
    async fn purge(&self, url: &str) -> Result<(), PurgeError> {
        if self.fail {
            return Err(PurgeError("refused".into()));
        }
        self.urls
            .lock()
            .map_err(|_| PurgeError("poisoned".into()))?
            .push(url.to_owned());
        Ok(())
    }
}

/// Reason recorded when a key without a verdict is purged.
pub const PURGE_UNRECORDED: &str = "no recorded verdict";

/// Result of applying the reuse decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReuseOutcome {
    /// No verdict and no purge requested (outside mandatory scope): a hit
    /// would not be covered.
    Miss,
    /// A current verdict covers a hit.
    Covered(VerdictVersions),
    /// The entry was purged (stale or blocking verdict); the request
    /// becomes a miss.
    Purged(String),
}

/// Applies the reuse decision: purges and forgets stale/blocking verdicts,
/// and with `purge_unrecorded` also purges keys that have no verdict (so a
/// cached copy without a verdict can never be served as a hit).
pub async fn apply_reuse(
    store: &VerdictStore,
    purger: &dyn CachePurger,
    key_hash: &str,
    url: &str,
    current: &VerdictVersions,
    purge_unrecorded: bool,
) -> Result<ReuseOutcome, PurgeError> {
    let decision = store
        .decide(key_hash, current)
        .map_err(|e| PurgeError(e.to_string()))?;
    let reason = match decision {
        ReuseDecision::NoRecord if purge_unrecorded => {
            purger.purge(url).await?;
            return Ok(ReuseOutcome::Purged(PURGE_UNRECORDED.into()));
        }
        ReuseDecision::NoRecord => return Ok(ReuseOutcome::Miss),
        ReuseDecision::Current(v) => return Ok(ReuseOutcome::Covered(v)),
        ReuseDecision::Stale(_) => "stale verdict versions".to_owned(),
        ReuseDecision::Blocking(o) => format!("recorded {} verdict", o.kind_name()),
    };
    purger.purge(url).await?;
    store
        .delete(key_hash)
        .map_err(|e| PurgeError(e.to_string()))?;
    Ok(ReuseOutcome::Purged(reason))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_key_hash_matches_the_shared_definition() {
        // sha256("GET http://example.com/a?b"), computed independently; the
        // same vector is pinned in vop-guestd's cache_inventory tests.
        let kat = "d8c6a88164582bea352e30e0ee1ceeaaffa97c018779ead5eb67f51c2bcd5369";
        assert_eq!(cache_key_hash("GET", "http://example.com/a?b"), kat);
        assert_eq!(cache_key_hash("head", "http://example.com/a?b"), kat);
        assert_eq!(cache_key_hash(" get ", " http://example.com/a?b\n"), kat);
        assert_ne!(cache_key_hash("POST", "http://example.com/a?b"), kat);
    }
    use vop_domain::units::{Bytes, UtcTimestamp};

    fn ver(r: &str) -> VerdictVersions {
        VerdictVersions {
            payload_rules_version: r.into(),
            av_sig_version: "27000".into(),
            policy_version: "p1".into(),
        }
    }

    fn verdict(key: &str, r: &str, outcome: InspectionOutcome) -> ObjectVerdict {
        ObjectVerdict {
            key_hash: key.into(),
            sanitized_url: "http://h/x".into(),
            origin_host: "h".into(),
            filename: "x".into(),
            size: Bytes(3),
            body_sha256: "00".into(),
            etag: Some("\"e\"".into()),
            av_sig_version: "27000".into(),
            payload_rules_version: r.into(),
            policy_version: "p1".into(),
            outcome,
            ts: UtcTimestamp(1),
        }
    }

    #[test]
    fn key_hash_rules() {
        assert_eq!(
            cache_key_hash("HEAD", "http://h/"),
            cache_key_hash("get", "http://h/")
        );
        assert_ne!(
            cache_key_hash("POST", "http://h/"),
            cache_key_hash("GET", "http://h/")
        );
        assert_eq!(cache_key_hash("GET", "u").len(), 64);
    }

    #[test]
    fn crud_and_decisions() {
        let s = VerdictStore::open_in_memory().unwrap();
        assert_eq!(s.decide("k", &ver("r1")).unwrap(), ReuseDecision::NoRecord);
        s.put(&verdict("k", "r1", InspectionOutcome::Clean))
            .unwrap();
        s.put(&verdict(
            "k",
            "r1",
            InspectionOutcome::Alerted { sid: 1, rev: 1 },
        ))
        .unwrap();
        assert_eq!(s.count().unwrap(), 1);
        assert_eq!(s.count_current(&ver("r1")).unwrap(), 1);
        assert_eq!(
            s.decide("k", &ver("r1")).unwrap(),
            ReuseDecision::Current(ver("r1"))
        );
        assert_eq!(
            s.decide("k", &ver("r2")).unwrap(),
            ReuseDecision::Stale(ver("r1"))
        );
        s.put(&verdict(
            "m",
            "r1",
            InspectionOutcome::MalwareDetected {
                name: "Eicar".into(),
            },
        ))
        .unwrap();
        assert!(matches!(
            s.decide("m", &ver("r1")).unwrap(),
            ReuseDecision::Blocking(_)
        ));
        assert!(s.delete("k").unwrap());
        assert!(!s.delete("k").unwrap());
        assert!(s.get("k").unwrap().is_none());
        let dir = tempfile::tempdir().unwrap();
        let f = VerdictStore::open(&dir.path().join("sub/verdicts.sqlite")).unwrap();
        f.put(&verdict("z", "r", InspectionOutcome::Clean)).unwrap();
        drop(f);
        assert!(
            VerdictStore::open(&dir.path().join("sub/verdicts.sqlite"))
                .unwrap()
                .get("z")
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn reuse_purges_stale_and_malicious() {
        let s = VerdictStore::open_in_memory().unwrap();
        let p = RecordingPurger::new();
        assert_eq!(
            apply_reuse(&s, &p, "k", "http://h/x", &ver("r1"), false)
                .await
                .unwrap(),
            ReuseOutcome::Miss
        );
        assert!(p.urls().is_empty());
        // Mandatory scope: no verdict ⇒ purge (fail closed when it fails).
        assert_eq!(
            apply_reuse(&s, &p, "k", "http://h/x", &ver("r1"), true)
                .await
                .unwrap(),
            ReuseOutcome::Purged(PURGE_UNRECORDED.into())
        );
        assert_eq!(p.urls(), vec!["http://h/x".to_owned()]);
        assert!(
            apply_reuse(
                &s,
                &RecordingPurger::failing(),
                "k",
                "http://h/x",
                &ver("r1"),
                true
            )
            .await
            .is_err()
        );
        s.put(&verdict("k", "r1", InspectionOutcome::Clean))
            .unwrap();
        assert_eq!(
            apply_reuse(&s, &p, "k", "http://h/x", &ver("r1"), true)
                .await
                .unwrap(),
            ReuseOutcome::Covered(ver("r1"))
        );
        assert!(matches!(
            apply_reuse(&s, &p, "k", "http://h/x", &ver("r2"), true)
                .await
                .unwrap(),
            ReuseOutcome::Purged(_)
        ));
        assert_eq!(
            p.urls(),
            vec!["http://h/x".to_owned(), "http://h/x".to_owned()]
        );
        assert!(s.get("k").unwrap().is_none());
        s.put(&verdict(
            "m",
            "r1",
            InspectionOutcome::MalwareDetected { name: "x".into() },
        ))
        .unwrap();
        let f = RecordingPurger::failing();
        assert!(
            apply_reuse(&s, &f, "m", "http://h/m", &ver("r1"), false)
                .await
                .is_err()
        );
        assert!(
            s.get("m").unwrap().is_some(),
            "verdict kept when purge failed"
        );
        assert!(
            matches!(apply_reuse(&s, &p, "m", "http://h/m", &ver("r1"), false).await.unwrap(), ReuseOutcome::Purged(r) if r.contains("malware"))
        );
    }
}
