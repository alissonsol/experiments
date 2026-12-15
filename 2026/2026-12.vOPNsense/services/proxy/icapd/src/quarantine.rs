//! Requirements: AV-005, AV-004, AV-006, CACHE-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 424bdf51-e063-4cab-9763-74c14e686588
//!
//! Restricted quarantine (design 17.3): oversize objects are stored as
//! `<dir>/<id>.body` plus `<dir>/<id>.meta.json` (headers, URL key,
//! validators, state) under a byte quota with LRU eviction. A quarantined
//! object is never served: requests for its key get a zero-body 403. The
//! reinspection API scans the stored file with clamd (`INSTREAM`) under the
//! current limits plus a payload Suricata replay; clean ⇒ `clean_verified`
//! (the next request is a normal, fully inspected miss), malware ⇒ body
//! deleted, still impossible ⇒ stays quarantined. No release by age or
//! demand. The `quarantined → reinspecting` transition is a compare-and-set
//! under the index lock (one reinspection per item at a time), and items
//! left `reinspecting` by a stopped process are reset to `quarantined` when
//! the store is opened.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use vop_contracts::guest::QuarantineList;
use vop_domain::cache::{QuarantineItem, QuarantineReason, QuarantineState};
use vop_domain::ids::QuarantineId;
use vop_domain::security::InspectionOutcome;
use vop_domain::units::{Bytes, UtcTimestamp};

use crate::clamd::AvScanner;

/// Quarantine errors.
#[derive(Debug, thiserror::Error)]
pub enum QuarantineError {
    /// File system error.
    #[error("quarantine i/o: {0}")]
    Io(#[from] std::io::Error),
    /// Metadata encoding error.
    #[error("quarantine metadata: {0}")]
    Json(#[from] serde_json::Error),
    /// Object above the ceiling or the quota.
    #[error("object exceeds the quarantine ceiling")]
    TooLarge,
    /// Unknown item.
    #[error("unknown quarantine item")]
    NotFound,
    /// Operation not valid in the item's state.
    #[error("quarantine item state does not allow this")]
    State,
}

/// Metadata stored next to the body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineMeta {
    /// Contract item.
    pub item: QuarantineItem,
    /// Absolute URL (restricted file; never logged).
    pub url: String,
    /// HTTP request head as received.
    pub request_head: String,
    /// HTTP response head as received.
    pub response_head: String,
    /// `ETag`.
    pub etag: Option<String>,
    /// `Last-Modified`.
    pub last_modified: Option<String>,
    /// Client address of the original transaction.
    pub client: Option<std::net::SocketAddr>,
    /// Origin address of the original transaction.
    pub server: Option<std::net::SocketAddr>,
    /// Last access (LRU).
    pub last_access: UtcTimestamp,
}

/// Fields describing a new quarantine object.
#[derive(Debug, Clone)]
pub struct NewObject {
    /// Cache key hash.
    pub key_hash: String,
    /// Absolute URL.
    pub url: String,
    /// Sanitized URL.
    pub sanitized_url: String,
    /// Origin host.
    pub origin_host: String,
    /// Declared length.
    pub declared_length: Option<u64>,
    /// Reason.
    pub reason: QuarantineReason,
    /// Request head.
    pub request_head: String,
    /// Response head.
    pub response_head: String,
    /// `ETag`.
    pub etag: Option<String>,
    /// `Last-Modified`.
    pub last_modified: Option<String>,
    /// Client address.
    pub client: Option<std::net::SocketAddr>,
    /// Origin address.
    pub server: Option<std::net::SocketAddr>,
}

#[derive(Default)]
struct Index {
    items: HashMap<QuarantineId, QuarantineMeta>,
}

impl Index {
    fn used(&self) -> u64 {
        self.items
            .values()
            .filter(|m| m.item.state != QuarantineState::MalwareDeleted)
            .map(|m| m.item.size.get())
            .sum()
    }
    fn by_key(&self, key: &str) -> Option<&QuarantineMeta> {
        self.items
            .values()
            .filter(|m| m.item.key_hash == key)
            .max_by_key(|m| m.item.stored_at)
    }
}

/// The quarantine store.
pub struct QuarantineStore {
    dir: PathBuf,
    quota: u64,
    index: Mutex<Index>,
}

/// An object being written.
pub struct QuarantineWriter {
    id: QuarantineId,
    part: PathBuf,
    file: tokio::fs::File,
    written: u64,
    ceiling: u64,
    obj: NewObject,
}

impl QuarantineWriter {
    /// Appends data; fails with [`QuarantineError::TooLarge`] past the ceiling.
    pub async fn write(&mut self, data: &[u8]) -> Result<(), QuarantineError> {
        if self.written + data.len() as u64 > self.ceiling {
            return Err(QuarantineError::TooLarge);
        }
        self.file.write_all(data).await?;
        self.written += data.len() as u64;
        Ok(())
    }

    /// Bytes written.
    pub fn written(&self) -> u64 {
        self.written
    }

    /// Discards the partial object.
    pub async fn discard(self) {
        drop(self.file);
        let _ = tokio::fs::remove_file(&self.part).await;
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

impl QuarantineStore {
    /// Opens the directory (creating it with mode 0700), loading existing
    /// metadata, removing partial files and resetting interrupted
    /// reinspections to `quarantined`.
    pub fn open(dir: &Path, quota: u64) -> Result<Self, QuarantineError> {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        let mut index = Index::default();
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_owned();
            if name.ends_with(".part") || name.ends_with(".tmp") {
                let _ = std::fs::remove_file(&path);
            } else if name.ends_with(".meta.json") {
                match std::fs::read(&path)
                    .ok()
                    .and_then(|b| serde_json::from_slice::<QuarantineMeta>(&b).ok())
                {
                    Some(mut m) => {
                        if m.item.state == QuarantineState::Reinspecting {
                            m.item.state = QuarantineState::Quarantined;
                            if let Err(e) = serde_json::to_vec_pretty(&m)
                                .map_err(std::io::Error::other)
                                .and_then(|b| write_atomic(&path, &b))
                            {
                                tracing::warn!(file = %name, error = %e, "interrupted reinspection reset not persisted");
                            }
                        }
                        index.items.insert(m.item.id, m);
                    }
                    None => tracing::warn!(file = %name, "unreadable quarantine metadata ignored"),
                }
            }
        }
        Ok(QuarantineStore {
            dir: dir.to_owned(),
            quota,
            index: Mutex::new(index),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Index> {
        self.index.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Path of an item's body.
    pub fn body_path(&self, id: QuarantineId) -> PathBuf {
        self.dir.join(format!("{id}.body"))
    }

    fn meta_path(&self, id: QuarantineId) -> PathBuf {
        self.dir.join(format!("{id}.meta.json"))
    }

    /// Quota.
    pub fn quota(&self) -> u64 {
        self.quota
    }

    /// Bytes used.
    pub fn used(&self) -> u64 {
        self.lock().used()
    }

    /// Starts writing a new object, bounded by `min(cache_max_object, quota)`.
    pub async fn begin(
        &self,
        obj: NewObject,
        cache_max_object: u64,
    ) -> Result<QuarantineWriter, QuarantineError> {
        let ceiling = cache_max_object.min(self.quota);
        if obj.declared_length.is_some_and(|n| n > ceiling) {
            return Err(QuarantineError::TooLarge);
        }
        let id = QuarantineId::new();
        let part = self.dir.join(format!("{id}.part"));
        let file = tokio::fs::File::create(&part).await?;
        Ok(QuarantineWriter {
            id,
            part,
            file,
            written: 0,
            ceiling,
            obj,
        })
    }

    /// Completes an object (only complete objects are stored) and evicts
    /// least recently used items to stay within the quota.
    pub async fn commit(
        &self,
        mut w: QuarantineWriter,
        now: UtcTimestamp,
    ) -> Result<QuarantineItem, QuarantineError> {
        w.file.flush().await?;
        w.file.sync_all().await?;
        drop(w.file);
        if w.obj.declared_length.is_some_and(|n| n != w.written) {
            let _ = tokio::fs::remove_file(&w.part).await;
            return Err(QuarantineError::State);
        }
        tokio::fs::rename(&w.part, self.body_path(w.id)).await?;
        let item = QuarantineItem {
            id: w.id,
            key_hash: w.obj.key_hash.clone(),
            sanitized_url: w.obj.sanitized_url.clone(),
            origin_host: w.obj.origin_host.clone(),
            size: Bytes(w.written),
            declared_length: w.obj.declared_length.map(Bytes),
            stored_at: now,
            reason: w.obj.reason,
            state: QuarantineState::Quarantined,
            last_reinspect_at: None,
            last_outcome: None,
        };
        let meta = QuarantineMeta {
            item: item.clone(),
            url: w.obj.url,
            request_head: w.obj.request_head,
            response_head: w.obj.response_head,
            etag: w.obj.etag,
            last_modified: w.obj.last_modified,
            client: w.obj.client,
            server: w.obj.server,
            last_access: now,
        };
        write_atomic(&self.meta_path(item.id), &serde_json::to_vec_pretty(&meta)?)?;
        let evicted = {
            let mut idx = self.lock();
            // A newer object for the same key replaces older ones.
            let same: Vec<QuarantineId> = idx
                .items
                .values()
                .filter(|m| {
                    m.item.key_hash == item.key_hash
                        && m.item.state != QuarantineState::Reinspecting
                })
                .map(|m| m.item.id)
                .collect();
            for id in &same {
                idx.items.remove(id);
            }
            idx.items.insert(item.id, meta);
            let mut evicted = same;
            while idx.used() > self.quota {
                let victim = idx
                    .items
                    .values()
                    .filter(|m| {
                        m.item.id != item.id && m.item.state != QuarantineState::Reinspecting
                    })
                    .min_by_key(|m| m.last_access)
                    .map(|m| m.item.id);
                match victim {
                    Some(v) => {
                        idx.items.remove(&v);
                        evicted.push(v);
                    }
                    None => break,
                }
            }
            evicted
        };
        for id in evicted {
            self.remove_files(id);
        }
        Ok(item)
    }

    fn remove_files(&self, id: QuarantineId) {
        let _ = std::fs::remove_file(self.body_path(id));
        let _ = std::fs::remove_file(self.meta_path(id));
    }

    fn persist(&self, meta: &QuarantineMeta) -> Result<(), QuarantineError> {
        write_atomic(
            &self.meta_path(meta.item.id),
            &serde_json::to_vec_pretty(meta)?,
        )?;
        Ok(())
    }

    /// Looks up the newest item for a cache key and records the access.
    pub fn lookup_key(&self, key_hash: &str, now: UtcTimestamp) -> Option<QuarantineItem> {
        let mut idx = self.lock();
        let id = idx.by_key(key_hash)?.item.id;
        let m = idx.items.get_mut(&id)?;
        m.last_access = now;
        Some(m.item.clone())
    }

    /// Metadata of an item.
    pub fn meta(&self, id: QuarantineId) -> Option<QuarantineMeta> {
        self.lock().items.get(&id).cloned()
    }

    /// Listing for `GET /v1/quarantine`.
    pub fn list(&self) -> QuarantineList {
        let idx = self.lock();
        let mut items: Vec<QuarantineItem> = idx.items.values().map(|m| m.item.clone()).collect();
        items.sort_by_key(|i| std::cmp::Reverse(i.stored_at));
        QuarantineList {
            items,
            used: Bytes(idx.used()),
            quota: Bytes(self.quota),
        }
    }

    /// Deletes an item.
    pub fn delete(&self, id: QuarantineId) -> Result<(), QuarantineError> {
        let removed = self.lock().items.remove(&id);
        if removed.is_none() {
            return Err(QuarantineError::NotFound);
        }
        self.remove_files(id);
        Ok(())
    }

    /// Releases a `clean_verified` item for its key (the request proceeds
    /// as a normal miss; the stored copy is never served).
    pub fn release_clean(&self, id: QuarantineId) -> Result<(), QuarantineError> {
        match self.meta(id).map(|m| m.item.state) {
            Some(QuarantineState::CleanVerified) => self.delete(id),
            Some(_) => Err(QuarantineError::State),
            None => Err(QuarantineError::NotFound),
        }
    }

    fn update(
        &self,
        id: QuarantineId,
        f: impl FnOnce(&mut QuarantineMeta),
    ) -> Result<QuarantineMeta, QuarantineError> {
        let meta = {
            let mut idx = self.lock();
            let m = idx.items.get_mut(&id).ok_or(QuarantineError::NotFound)?;
            f(m);
            m.clone()
        };
        self.persist(&meta)?;
        Ok(meta)
    }

    /// Compare-and-set `quarantined → reinspecting`; a concurrent
    /// reinspection of the same item gets [`QuarantineError::State`].
    fn begin_reinspection(&self, id: QuarantineId) -> Result<(), QuarantineError> {
        let meta = {
            let mut idx = self.lock();
            let m = idx.items.get_mut(&id).ok_or(QuarantineError::NotFound)?;
            if m.item.state != QuarantineState::Quarantined {
                return Err(QuarantineError::State);
            }
            m.item.state = QuarantineState::Reinspecting;
            m.clone()
        };
        if let Err(e) = self.persist(&meta) {
            // Roll back so the item stays reinspectable.
            if let Some(m) = self.lock().items.get_mut(&id) {
                m.item.state = QuarantineState::Quarantined;
            }
            return Err(e);
        }
        Ok(())
    }

    /// Reinspects an item (design 17.3 "Reinspection"). `effective_limit`
    /// must be the **verified** effective AV limit (the engine passes the
    /// last verified limits-probe result, else the configured value, which
    /// config validation keeps at or below the configured clamd limits).
    pub async fn reinspect(
        &self,
        id: QuarantineId,
        effective_limit: u64,
        scanner: &dyn AvScanner,
        replayer: &dyn PayloadReplayer,
        now: UtcTimestamp,
    ) -> Result<QuarantineItem, QuarantineError> {
        let meta = self.meta(id).ok_or(QuarantineError::NotFound)?;
        if meta.item.state != QuarantineState::Quarantined {
            return Err(QuarantineError::State);
        }
        let finish = |state: QuarantineState, outcome: InspectionOutcome| {
            self.update(id, |m| {
                m.item.state = state;
                m.item.last_outcome = Some(outcome);
                m.item.last_reinspect_at = Some(now);
            })
            .map(|m| m.item)
        };
        if meta.item.size.get() > effective_limit {
            // Still impossible with the current verified limits.
            return finish(
                QuarantineState::Quarantined,
                InspectionOutcome::LimitExceededKnown,
            );
        }
        self.begin_reinspection(id)?;
        let body = self.body_path(id);
        let av = match tokio::fs::File::open(&body).await {
            Ok(mut f) => match scanner.scan(&mut f).await {
                Ok(v) => v.outcome(),
                Err(e) => InspectionOutcome::ScanError {
                    detail: e.to_string(),
                },
            },
            Err(e) => InspectionOutcome::ScanError {
                detail: e.to_string(),
            },
        };
        let outcome = match av {
            InspectionOutcome::Clean => match replayer.replay_object(&meta, &body).await {
                Ok(o) => o,
                Err(e) => InspectionOutcome::ScanError { detail: e },
            },
            other => other,
        };
        match outcome {
            InspectionOutcome::Clean | InspectionOutcome::Alerted { .. } => {
                finish(QuarantineState::CleanVerified, outcome)
            }
            InspectionOutcome::MalwareDetected { .. } | InspectionOutcome::IpsBlocked { .. } => {
                let _ = std::fs::remove_file(&body);
                finish(QuarantineState::MalwareDeleted, outcome)
            }
            other => finish(QuarantineState::Quarantined, other),
        }
    }
}

/// Replays a stored object to the payload Suricata.
#[async_trait]
pub trait PayloadReplayer: Send + Sync {
    /// Replays and returns the payload inspection outcome.
    async fn replay_object(
        &self,
        meta: &QuarantineMeta,
        body: &Path,
    ) -> Result<InspectionOutcome, String>;
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::clamd::{ClamdError, ClamdVerdict};
    use tokio::io::{AsyncRead, AsyncReadExt};

    pub(crate) fn obj(key: &str, declared: Option<u64>) -> NewObject {
        NewObject {
            key_hash: key.into(),
            url: format!("http://h/{key}"),
            sanitized_url: format!("http://h/{key}"),
            origin_host: "h".into(),
            declared_length: declared,
            reason: QuarantineReason::KnownOversize,
            request_head: "GET / HTTP/1.1\r\n\r\n".into(),
            response_head: "HTTP/1.1 200 OK\r\n\r\n".into(),
            etag: None,
            last_modified: None,
            client: None,
            server: None,
        }
    }

    pub(crate) struct FakeScanner(pub ClamdVerdict);

    #[async_trait]
    impl AvScanner for FakeScanner {
        async fn scan(
            &self,
            data: &mut (dyn AsyncRead + Send + Unpin),
        ) -> Result<ClamdVerdict, ClamdError> {
            let mut v = Vec::new();
            data.read_to_end(&mut v).await?;
            if v.is_empty() {
                return Err(ClamdError::Protocol("empty".into()));
            }
            Ok(self.0.clone())
        }

        async fn version(&self) -> Result<String, ClamdError> {
            Ok("ClamAV 1.4.1/27500/x".into())
        }
    }

    pub(crate) struct FakeReplayer(pub Result<InspectionOutcome, String>);

    #[async_trait]
    impl PayloadReplayer for FakeReplayer {
        async fn replay_object(
            &self,
            _meta: &QuarantineMeta,
            _body: &Path,
        ) -> Result<InspectionOutcome, String> {
            self.0.clone()
        }
    }

    async fn store_obj(
        s: &QuarantineStore,
        key: &str,
        size: usize,
        now: i64,
    ) -> Result<QuarantineItem, QuarantineError> {
        let mut w = s.begin(obj(key, Some(size as u64)), u64::MAX).await?;
        w.write(&vec![b'q'; size]).await?;
        assert_eq!(w.written(), size as u64);
        s.commit(w, UtcTimestamp(now)).await
    }

    #[tokio::test]
    async fn quota_lru_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let s = QuarantineStore::open(dir.path(), 250).unwrap();
        let a = store_obj(&s, "a", 100, 1).await.unwrap();
        let b = store_obj(&s, "b", 100, 2).await.unwrap();
        // Touch a so b becomes least recently used.
        assert!(s.lookup_key("a", UtcTimestamp(3)).is_some());
        let c = store_obj(&s, "c", 100, 4).await.unwrap();
        assert!(s.meta(b.id).is_none(), "LRU item evicted");
        assert!(s.meta(a.id).is_some() && s.meta(c.id).is_some());
        assert!(!s.body_path(b.id).exists());
        assert_eq!(s.used(), 200);
        assert_eq!(s.list().items.len(), 2);
        assert_eq!(s.list().quota, Bytes(250));
        assert_eq!(s.quota(), 250);
        // Too large for the quota: refused up front.
        assert!(matches!(
            s.begin(obj("big", Some(300)), u64::MAX).await,
            Err(QuarantineError::TooLarge)
        ));
        let mut w = s.begin(obj("big", None), 50).await.unwrap();
        assert!(matches!(
            w.write(&[0u8; 60]).await,
            Err(QuarantineError::TooLarge)
        ));
        w.discard().await;
        // Declared length mismatch: incomplete objects are never stored.
        let mut w = s.begin(obj("short", Some(10)), u64::MAX).await.unwrap();
        w.write(b"abc").await.unwrap();
        assert!(matches!(
            s.commit(w, UtcTimestamp(5)).await,
            Err(QuarantineError::State)
        ));
        // A newer object replaces the older one for the same key.
        let a2 = store_obj(&s, "a", 10, 6).await.unwrap();
        assert!(s.meta(a.id).is_none());
        assert_eq!(s.lookup_key("a", UtcTimestamp(7)).unwrap().id, a2.id);
        // Reopen loads metadata and drops partial files.
        std::fs::write(dir.path().join("x.part"), b"p").unwrap();
        std::fs::write(dir.path().join("bad.meta.json"), b"{").unwrap();
        let s2 = QuarantineStore::open(dir.path(), 250).unwrap();
        assert_eq!(s2.list().items.len(), 2);
        assert!(!dir.path().join("x.part").exists());
        s2.delete(c.id).unwrap();
        assert!(matches!(s2.delete(c.id), Err(QuarantineError::NotFound)));
    }

    #[tokio::test]
    async fn reinspection_states() {
        let dir = tempfile::tempdir().unwrap();
        let s = QuarantineStore::open(dir.path(), 10_000).unwrap();
        let clean = FakeScanner(ClamdVerdict::Clean);
        let ok = FakeReplayer(Ok(InspectionOutcome::Clean));
        // Still above the limit: stays quarantined.
        let a = store_obj(&s, "a", 100, 1).await.unwrap();
        let r = s
            .reinspect(a.id, 50, &clean, &ok, UtcTimestamp(2))
            .await
            .unwrap();
        assert_eq!(
            (r.state, r.last_outcome),
            (
                QuarantineState::Quarantined,
                Some(InspectionOutcome::LimitExceededKnown)
            )
        );
        assert!(matches!(s.release_clean(a.id), Err(QuarantineError::State)));
        // Clean now: clean_verified, then released by the next request.
        let r = s
            .reinspect(a.id, 1000, &clean, &ok, UtcTimestamp(3))
            .await
            .unwrap();
        assert_eq!(r.state, QuarantineState::CleanVerified);
        assert!(matches!(
            s.reinspect(a.id, 1000, &clean, &ok, UtcTimestamp(3)).await,
            Err(QuarantineError::State)
        ));
        s.release_clean(a.id).unwrap();
        assert!(matches!(
            s.release_clean(a.id),
            Err(QuarantineError::NotFound)
        ));
        // Malware: body deleted.
        let b = store_obj(&s, "b", 100, 4).await.unwrap();
        let r = s
            .reinspect(
                b.id,
                1000,
                &FakeScanner(ClamdVerdict::Found("Eicar".into())),
                &ok,
                UtcTimestamp(5),
            )
            .await
            .unwrap();
        assert_eq!(r.state, QuarantineState::MalwareDeleted);
        assert!(!s.body_path(b.id).exists());
        // Payload IPS block counts as malicious content.
        let c = store_obj(&s, "c", 100, 6).await.unwrap();
        let r = s
            .reinspect(
                c.id,
                1000,
                &clean,
                &FakeReplayer(Ok(InspectionOutcome::IpsBlocked { sid: 1, rev: 1 })),
                UtcTimestamp(7),
            )
            .await
            .unwrap();
        assert_eq!(r.state, QuarantineState::MalwareDeleted);
        // Scanner or replay errors keep it quarantined.
        let d = store_obj(&s, "d", 100, 8).await.unwrap();
        let r = s
            .reinspect(
                d.id,
                1000,
                &clean,
                &FakeReplayer(Err("eve down".into())),
                UtcTimestamp(9),
            )
            .await
            .unwrap();
        assert_eq!(r.state, QuarantineState::Quarantined);
        assert!(matches!(
            r.last_outcome,
            Some(InspectionOutcome::ScanError { .. })
        ));
        std::fs::write(s.body_path(d.id), b"").unwrap();
        let r = s
            .reinspect(d.id, 1000, &clean, &ok, UtcTimestamp(10))
            .await
            .unwrap();
        assert!(matches!(
            r.last_outcome,
            Some(InspectionOutcome::ScanError { .. })
        ));
        std::fs::remove_file(s.body_path(d.id)).unwrap();
        let r = s
            .reinspect(d.id, 1000, &clean, &ok, UtcTimestamp(11))
            .await
            .unwrap();
        assert!(matches!(
            r.last_outcome,
            Some(InspectionOutcome::ScanError { .. })
        ));
        assert!(matches!(
            s.reinspect(QuarantineId::new(), 1, &clean, &ok, UtcTimestamp(1))
                .await,
            Err(QuarantineError::NotFound)
        ));
    }

    /// A replayer that parks until released (holds the item `reinspecting`).
    struct GateReplayer(tokio::sync::Notify);

    #[async_trait]
    impl PayloadReplayer for GateReplayer {
        async fn replay_object(
            &self,
            _meta: &QuarantineMeta,
            _body: &Path,
        ) -> Result<InspectionOutcome, String> {
            self.0.notified().await;
            Ok(InspectionOutcome::Clean)
        }
    }

    #[tokio::test]
    async fn concurrent_and_interrupted_reinspection() {
        let dir = tempfile::tempdir().unwrap();
        let s = std::sync::Arc::new(QuarantineStore::open(dir.path(), 10_000).unwrap());
        let a = store_obj(&s, "a", 100, 1).await.unwrap();
        let gate = std::sync::Arc::new(GateReplayer(tokio::sync::Notify::new()));
        let (s2, g2) = (s.clone(), gate.clone());
        let first = tokio::spawn(async move {
            s2.reinspect(
                a.id,
                1000,
                &FakeScanner(ClamdVerdict::Clean),
                g2.as_ref(),
                UtcTimestamp(2),
            )
            .await
        });
        for _ in 0..100 {
            if s.meta(a.id).unwrap().item.state == QuarantineState::Reinspecting {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(
            s.meta(a.id).unwrap().item.state,
            QuarantineState::Reinspecting
        );
        // A second, concurrent reinspection is refused.
        let ok = FakeReplayer(Ok(InspectionOutcome::Clean));
        assert!(matches!(
            s.reinspect(
                a.id,
                1000,
                &FakeScanner(ClamdVerdict::Clean),
                &ok,
                UtcTimestamp(2)
            )
            .await,
            Err(QuarantineError::State)
        ));
        // The process "stops" mid-scan: the persisted state is reinspecting;
        // reopening resets it so it can be reinspected again.
        let reopened = QuarantineStore::open(dir.path(), 10_000).unwrap();
        assert_eq!(
            reopened.meta(a.id).unwrap().item.state,
            QuarantineState::Quarantined
        );
        let persisted: QuarantineMeta =
            serde_json::from_slice(&std::fs::read(reopened.meta_path(a.id)).unwrap()).unwrap();
        assert_eq!(persisted.item.state, QuarantineState::Quarantined);
        let r = reopened
            .reinspect(
                a.id,
                1000,
                &FakeScanner(ClamdVerdict::Clean),
                &ok,
                UtcTimestamp(3),
            )
            .await
            .unwrap();
        assert_eq!(r.state, QuarantineState::CleanVerified);
        gate.0.notify_one();
        assert_eq!(
            first.await.unwrap().unwrap().state,
            QuarantineState::CleanVerified
        );
        assert!(matches!(
            s.begin_reinspection(QuarantineId::new()),
            Err(QuarantineError::NotFound)
        ));
    }
}
