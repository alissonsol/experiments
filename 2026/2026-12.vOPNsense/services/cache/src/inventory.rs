//! Requirements: PXY-001, PXY-002, PXY-003, CACHE-006, CACHE-007, AV-005, AV-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 420de82a-e382-461c-969c-153dc3468875
//!
//! Verified cache inventory (design 18.4). A pure reconciliation engine:
//!
//! 1. `store.log` events ([`Inventory::apply_store`]) make entries
//!    *pending* (`SWAPOUT`) or *unavailable* (`RELEASE`, `SO_FAIL`);
//! 2. verification evidence ([`Inventory::apply_evidence`]: a cache
//!    manager entry or the swap file with the expected key and size) turns
//!    a pending entry into a verified resident with
//!    `residency_verified_at`;
//! 3. a full reconciliation ([`Inventory::begin_reconciliation`] /
//!    [`Inventory::finish_reconciliation`]) over a streamed `mgr:objects`
//!    dump confirms residents and drops every unconfirmed entry to
//!    `Unavailable`;
//! 4. after a guest/Squid restart or a controller reconnect
//!    ([`Inventory::require_reverification`], [`Inventory::import`])
//!    nothing is listed as resident until reconciled again (CACHE-007);
//! 5. icapd [`ObjectVerdict`]s and access-log counters enrich entries
//!    (PXY-002); quarantine items are kept separately (AV-005).
//!
//! Only entries that are verified, identified (URL known) and sized are
//! listed as resident objects (PXY-001); every other field that is unknown
//! stays `None` in the domain object.

use crate::access_log::AccessRecord;
use crate::mgr_objects::MgrObject;
use crate::store_key::{cache_key_hash, display_name, origin_host, sanitize_url};
use crate::store_log::{StoreAction, StoreLogEntry};
use crate::swap_meta::SwapMeta;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use vop_contracts::api::{CacheInventoryQuery, CacheInventoryResponse, QuarantineView, SortDir};
use vop_contracts::probe::ObjectVerdict;
use vop_domain::cache::{
    CacheEntryState, CacheObject, CacheSortKey, Freshness, QuarantineItem, sort_objects,
};
use vop_domain::events::{CacheObjectEvent, ChangeKind};
use vop_domain::ids::QuarantineId;
use vop_domain::security::{InspectionOutcome, VerdictVersions};
use vop_domain::units::{Bytes, MS_PER_MIN, UtcTimestamp};

/// Full reconciliation period (design 18.4: every 15 min).
pub const RECONCILE_INTERVAL_MS: i64 = 15 * MS_PER_MIN;
/// Default page size of [`Inventory::query`].
pub const DEFAULT_PAGE: u32 = 100;
/// Maximum page size of [`Inventory::query`].
pub const MAX_PAGE: u32 = 1000;

/// Engine limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryConfig {
    /// Removed (unavailable/invalidated) entries kept for display.
    pub history_limit: usize,
    /// Per-key counters tracked (bounded memory).
    pub counter_limit: usize,
    /// Verdicts held for keys not (yet) in the inventory.
    pub pending_verdict_limit: usize,
}

impl Default for InventoryConfig {
    fn default() -> Self {
        InventoryConfig {
            history_limit: 10_000,
            counter_limit: 200_000,
            pending_verdict_limit: 50_000,
        }
    }
}

/// Residency of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Residency {
    /// Reported by an event, not yet verified (never listed as resident).
    Pending,
    /// Verified resident.
    Verified,
    /// Invalidated by security policy (malware verdict, purge).
    Invalidated,
    /// Gone or not confirmed.
    Unavailable,
}

/// One inventory entry (persisted by the controller).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryEntry {
    /// Squid MD5 store key (uppercase hex).
    pub md5: String,
    /// Identity ([`cache_key_hash`]); `None` until the URL is known.
    pub key_hash: Option<String>,
    /// Method.
    pub method: Option<String>,
    /// Full URL (identity input; never displayed).
    pub url: Option<String>,
    /// Display name from icapd (Content-Disposition), if known.
    pub filename: Option<String>,
    /// Stored body size, if known.
    pub size: Option<Bytes>,
    /// Swap location `(dir, file)`.
    pub swap: Option<(i32, u32)>,
    /// First retrieval (swap-out time, or reply date when discovered).
    pub first_retrieved: UtcTimestamp,
    /// `Expires` (epoch seconds), if known.
    pub expires: Option<i64>,
    /// Inspection outcome (if a verdict was recorded).
    pub inspection: Option<InspectionOutcome>,
    /// Verdict versions (AV-006).
    pub verdict_versions: Option<VerdictVersions>,
    /// Residency.
    pub residency: Residency,
    /// Last successful residency verification.
    pub residency_verified_at: Option<UtcTimestamp>,
    /// Last state change.
    pub changed_at: UtcTimestamp,
    /// For an [`Residency::Invalidated`] entry: Squid is known to no longer
    /// hold the object (a `RELEASE` was logged or a full reconciliation did
    /// not see it). Until then the entry is never pruned, so a
    /// still-resident malicious object can never be rediscovered as
    /// reusable without its verdict.
    #[serde(default)]
    pub store_released: bool,
}

impl InventoryEntry {
    fn new(md5: &str, first: UtcTimestamp) -> Self {
        InventoryEntry {
            md5: md5.to_ascii_uppercase(),
            key_hash: None,
            method: None,
            url: None,
            filename: None,
            size: None,
            swap: None,
            first_retrieved: first,
            expires: None,
            inspection: None,
            verdict_versions: None,
            residency: Residency::Pending,
            residency_verified_at: None,
            changed_at: first,
            store_released: false,
        }
    }

    fn identify(&mut self, method: &str, url: &str) {
        self.key_hash = Some(cache_key_hash(method, url));
        self.method = Some(method.to_ascii_uppercase());
        self.url = Some(url.to_owned());
    }

    fn is_live(&self) -> bool {
        matches!(self.residency, Residency::Pending | Residency::Verified)
    }

    /// Invalidated while Squid may still hold the object.
    fn is_invalidated_resident(&self) -> bool {
        self.residency == Residency::Invalidated && !self.store_released
    }

    /// May be dropped from history.
    fn is_prunable(&self) -> bool {
        self.residency == Residency::Unavailable
            || (self.residency == Residency::Invalidated && self.store_released)
    }
}

/// Per-key request counters (PXY-002).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    /// Requests observed.
    pub requests: u64,
    /// Cache hits observed.
    pub hits: u64,
    /// Last observed request.
    pub last_request: Option<UtcTimestamp>,
    /// Last hit.
    pub last_hit: Option<UtcTimestamp>,
    /// Last successful revalidation.
    pub revalidated_at: Option<UtcTimestamp>,
    /// Start of counting for this key.
    pub tracking_since: UtcTimestamp,
}

/// Why an entry changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeCause {
    /// Residency verified.
    Verified,
    /// Released by Squid (eviction, replacement, PURGE).
    Released,
    /// Swap-out failed.
    SwapFailed,
    /// Verification evidence contradicted the event.
    VerificationFailed,
    /// Not confirmed by a full reconciliation.
    ReconciliationDropped,
    /// Invalidated by a security verdict.
    Invalidated,
    /// Residency must be re-verified (restart, reconnect).
    AwaitingReverification,
    /// Metadata enriched.
    Enriched,
}

/// A visible inventory change (for the event bus, PXY-001).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryChange {
    /// Cause.
    pub cause: ChangeCause,
    /// Kind.
    pub kind: ChangeKind,
    /// Object after the change.
    pub object: CacheObject,
}

impl InventoryChange {
    /// Domain event for the SSE bus.
    pub fn to_event(&self) -> CacheObjectEvent {
        CacheObjectEvent {
            change: self.kind,
            object: self.object.clone(),
        }
    }

    /// True if this change is an eviction/removal by Squid (metrics).
    pub fn is_eviction(&self) -> bool {
        self.cause == ChangeCause::Released && self.kind == ChangeKind::Removed
    }
}

/// Single-entry verification evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Evidence {
    /// Cache manager entry for the key.
    Manager(MgrObject),
    /// Swap file header and size.
    SwapFile {
        /// Parsed header.
        meta: SwapMeta,
        /// File size.
        file_size: u64,
        /// Stored body size derived from the header, if determinable.
        body_size: Option<u64>,
    },
    /// Neither the manager nor the file has the object.
    Missing,
}

/// A verification to perform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyRequest {
    /// Store key.
    pub md5: String,
    /// Swap location.
    pub swap: Option<(i32, u32)>,
    /// Expected stored body size.
    pub expected_size: Option<Bytes>,
}

/// Result of attributing an access record to an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attribution {
    /// Counted for this key hash.
    Counted(String),
    /// Logged URL lacks its query and matches several entries.
    Ambiguous,
    /// Not attributable (tunnel, untracked, counter limit).
    Untracked,
}

/// Full reconciliation in progress (fed from a streamed dump).
#[derive(Debug)]
pub struct Reconciliation {
    started_at: UtcTimestamp,
    seen: HashMap<String, SeenEntry>,
    parse_errors: u64,
    fatal: Option<String>,
}

#[derive(Debug, Clone)]
struct SeenEntry {
    swap: Option<(i32, u32)>,
    timestamp: Option<i64>,
    expires: Option<i64>,
    method: Option<String>,
    url: Option<String>,
}

impl Reconciliation {
    /// Feeds one parsed dump item. A fatal stream error aborts the
    /// reconciliation (nothing is dropped on an incomplete dump).
    pub fn observe(&mut self, item: Result<MgrObject, crate::error::ParseError>) {
        match item {
            Ok(o) if o.is_disk_resident() => {
                self.seen.insert(
                    o.md5.clone(),
                    SeenEntry {
                        swap: o.swap_file.map(|f| (o.swap_dir, f)),
                        timestamp: o.timestamp,
                        expires: o.expires,
                        method: o.method,
                        url: o.url,
                    },
                );
            }
            Ok(_) => {}
            Err(e) if e.fatal => self.fatal = Some(e.reason),
            Err(_) => self.parse_errors += 1,
        }
    }

    /// Number of resident entries seen so far.
    pub fn seen(&self) -> usize {
        self.seen.len()
    }
}

/// Outcome of a full reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileReport {
    /// Entries confirmed resident.
    pub confirmed: u64,
    /// Entries dropped to `Unavailable`.
    pub dropped: u64,
    /// Resident entries discovered that were unknown.
    pub discovered: u64,
    /// Entries left untouched because they changed during the dump.
    pub changed_during_dump: u64,
    /// Malformed dump records skipped.
    pub parse_errors: u64,
    /// Key hashes of objects invalidated by a security verdict that Squid
    /// still holds (PURGE not issued, failed or pending). They stay
    /// invalidated; the controller re-issues the PURGE
    /// ([`crate::admin::plan_remove`]).
    #[serde(default)]
    pub invalidated_still_resident: Vec<String>,
    /// Completion time.
    pub finished_at: UtcTimestamp,
}

/// Reconciliation failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("reconciliation aborted: {0}")]
pub struct ReconcileAborted(pub String);

/// Serializable engine state (persisted by the controller).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InventoryState {
    /// Entries.
    pub entries: Vec<InventoryEntry>,
    /// Counters by key hash.
    pub counters: BTreeMap<String, Counters>,
    /// Quarantine items.
    pub quarantine: Vec<QuarantineItem>,
    /// Last full reconciliation.
    pub last_reconciled: Option<UtcTimestamp>,
    /// Counting start of the engine.
    pub tracking_since: UtcTimestamp,
}

/// Summary statistics.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InventoryStats {
    /// Listed verified residents.
    pub resident_objects: u64,
    /// Their bytes.
    pub resident_bytes: Bytes,
    /// Awaiting verification.
    pub pending: u64,
    /// Verified but not yet identified/sized (not listed).
    pub unidentified: u64,
    /// Unavailable or invalidated entries kept in history.
    pub history: u64,
    /// Quarantine items.
    pub quarantined: u64,
    /// Access records that could not be attributed.
    pub unattributed: u64,
}

/// The inventory engine.
#[derive(Debug, Clone)]
pub struct Inventory {
    cfg: InventoryConfig,
    entries: HashMap<String, InventoryEntry>,
    by_key: HashMap<String, String>,
    by_stripped: HashMap<String, Vec<String>>,
    counters: HashMap<String, Counters>,
    pending_verdicts: HashMap<String, ObjectVerdict>,
    quarantine: HashMap<QuarantineId, QuarantineItem>,
    last_reconciled: Option<UtcTimestamp>,
    tracking_since: UtcTimestamp,
    unattributed: u64,
    counter_limit_hit: bool,
}

fn stripped_key(method: &str, url: &str) -> Option<String> {
    let base = url.split_once('?').map(|(b, _)| b)?;
    Some(cache_key_hash(method, base))
}

impl Inventory {
    /// Empty inventory; counting starts at `now`.
    pub fn new(cfg: InventoryConfig, now: UtcTimestamp) -> Self {
        Inventory {
            cfg,
            entries: HashMap::new(),
            by_key: HashMap::new(),
            by_stripped: HashMap::new(),
            counters: HashMap::new(),
            pending_verdicts: HashMap::new(),
            quarantine: HashMap::new(),
            last_reconciled: None,
            tracking_since: now,
            unattributed: 0,
            counter_limit_hit: false,
        }
    }

    /// Restores a persisted state. Every live entry needs re-verification
    /// before it is listed again (restart reconciliation, CACHE-007).
    pub fn import(cfg: InventoryConfig, state: InventoryState) -> Self {
        let mut inv = Inventory::new(cfg, state.tracking_since);
        for mut e in state.entries {
            if e.residency == Residency::Verified {
                e.residency = Residency::Pending;
            }
            inv.insert_entry(e);
        }
        inv.counters = state.counters.into_iter().collect();
        inv.quarantine = state.quarantine.into_iter().map(|q| (q.id, q)).collect();
        // A restored state is never "reconciled" until reconciled again.
        inv.last_reconciled = None;
        inv
    }

    /// Exports the state for persistence.
    pub fn export(&self) -> InventoryState {
        let mut entries: Vec<InventoryEntry> = self.entries.values().cloned().collect();
        entries.sort_by(|a, b| a.md5.cmp(&b.md5));
        let mut quarantine: Vec<QuarantineItem> = self.quarantine.values().cloned().collect();
        quarantine.sort_by_key(|q| (q.stored_at, q.id));
        InventoryState {
            entries,
            counters: self
                .counters
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            quarantine,
            last_reconciled: self.last_reconciled,
            tracking_since: self.tracking_since,
        }
    }

    fn insert_entry(&mut self, e: InventoryEntry) {
        if let (Some(k), Some(m), Some(u)) = (&e.key_hash, &e.method, &e.url) {
            self.by_key.insert(k.clone(), e.md5.clone());
            if let Some(s) = stripped_key(m, u) {
                let v = self.by_stripped.entry(s).or_default();
                if !v.contains(k) {
                    v.push(k.clone());
                }
            }
        }
        self.entries.insert(e.md5.clone(), e);
    }

    fn reindex(&mut self, md5: &str) {
        if let Some(e) = self.entries.get(md5).cloned() {
            self.insert_entry(e);
        }
    }

    fn remove_entry(&mut self, md5: &str) {
        if let Some(e) = self.entries.remove(md5)
            && let Some(k) = &e.key_hash
        {
            if self.by_key.get(k).is_some_and(|m| m == md5) {
                self.by_key.remove(k);
            }
            if let (Some(m), Some(u)) = (&e.method, &e.url)
                && let Some(s) = stripped_key(m, u)
                && let Some(v) = self.by_stripped.get_mut(&s)
            {
                v.retain(|x| x != k);
                if v.is_empty() {
                    self.by_stripped.remove(&s);
                }
            }
        }
    }

    fn counters_for(&self, k: &str) -> Option<&Counters> {
        self.counters.get(k)
    }

    /// Domain view of an entry, if listable (identified and sized).
    fn to_object(&self, e: &InventoryEntry, now: UtcTimestamp) -> Option<CacheObject> {
        let key = e.key_hash.clone()?;
        let size = e.size?;
        let url = e.url.as_deref().unwrap_or("");
        let c = self.counters_for(&key);
        let freshness = match (c.and_then(|c| c.revalidated_at), e.expires) {
            (Some(at), _) => Freshness::Revalidated { at },
            (None, Some(exp)) if exp.saturating_mul(1000) > now.as_millis() => Freshness::Fresh {
                until: Some(UtcTimestamp::from_secs(exp)),
            },
            (None, Some(_)) => Freshness::Stale,
            (None, None) => Freshness::Unknown,
        };
        let state = match e.residency {
            Residency::Verified => CacheEntryState::Reusable,
            Residency::Invalidated => CacheEntryState::Invalidated,
            Residency::Pending | Residency::Unavailable => CacheEntryState::Unavailable,
        };
        Some(CacheObject {
            key_hash: key,
            sanitized_url: sanitize_url(url),
            origin_host: origin_host(url).unwrap_or_else(|| "-".to_owned()),
            name: display_name(
                url,
                e.filename
                    .as_deref()
                    .map(|f| format!("attachment; filename=\"{f}\""))
                    .as_deref(),
            ),
            size,
            first_retrieved: e.first_retrieved,
            last_request: c.and_then(|c| c.last_request),
            last_hit: c.and_then(|c| c.last_hit),
            requests: c.map_or(0, |c| c.requests),
            hits: c.map_or(0, |c| c.hits),
            tracking_since: c.map_or(self.tracking_since, |c| c.tracking_since),
            freshness,
            inspection: e
                .inspection
                .clone()
                .unwrap_or(InspectionOutcome::Uninspectable {
                    reason: "no recorded verdict (unavailable)".to_owned(),
                }),
            verdict_versions: e.verdict_versions.clone(),
            state,
            residency_verified_at: e.residency_verified_at,
        })
    }

    /// Sets residency and returns the visible change, if any.
    fn transition(
        &mut self,
        md5: &str,
        to: Residency,
        cause: ChangeCause,
        now: UtcTimestamp,
    ) -> Option<InventoryChange> {
        let was_listed = self.is_listed(md5, now);
        self.transition_from(md5, was_listed, to, cause, now)
    }

    fn is_listed(&self, md5: &str, now: UtcTimestamp) -> bool {
        self.entries
            .get(md5)
            .is_some_and(|e| e.residency == Residency::Verified && self.to_object(e, now).is_some())
    }

    /// Like [`Self::transition`] with the listing state captured before
    /// earlier mutations of the entry.
    fn transition_from(
        &mut self,
        md5: &str,
        was_listed: bool,
        to: Residency,
        cause: ChangeCause,
        now: UtcTimestamp,
    ) -> Option<InventoryChange> {
        let e = self.entries.get_mut(md5)?;
        e.residency = to;
        e.changed_at = now;
        if to == Residency::Verified {
            e.residency_verified_at = Some(now);
        }
        let e = self.entries.get(md5)?.clone();
        let obj = self.to_object(&e, now)?;
        let kind = match (was_listed, to == Residency::Verified) {
            (false, true) => ChangeKind::Added,
            (true, false) => ChangeKind::Removed,
            (true, true) => ChangeKind::Updated,
            (false, false) => return None,
        };
        Some(InventoryChange {
            cause,
            kind,
            object: obj,
        })
    }

    fn apply_pending_verdict(&mut self, md5: &str) {
        let Some(k) = self.entries.get(md5).and_then(|e| e.key_hash.clone()) else {
            return;
        };
        if let Some(v) = self.pending_verdicts.remove(&k) {
            self.set_verdict(md5, &v);
        }
    }

    fn set_verdict(&mut self, md5: &str, v: &ObjectVerdict) -> bool {
        let Some(e) = self.entries.get_mut(md5) else {
            return false;
        };
        if !v.filename.is_empty() {
            e.filename = Some(v.filename.clone());
        }
        if e.size.is_none() && v.size > Bytes::ZERO {
            e.size = Some(v.size);
        }
        e.inspection = Some(v.outcome.clone());
        e.verdict_versions = Some(VerdictVersions {
            payload_rules_version: v.payload_rules_version.clone(),
            av_sig_version: v.av_sig_version.clone(),
            policy_version: v.policy_version.clone(),
        });
        v.outcome.blocks_mandatory_delivery()
    }

    /// Applies one `store.log` record.
    pub fn apply_store(&mut self, ev: &StoreLogEntry, now: UtcTimestamp) -> Vec<InventoryChange> {
        let mut out = Vec::new();
        match ev.action {
            StoreAction::Swapout if ev.has_swap_file() => {
                let mut e = match self.entries.get(&ev.md5).cloned() {
                    Some(old) if old.is_live() && old.swap == ev.file.map(|f| (ev.dir, f)) => old,
                    Some(old) => {
                        // Replacement or re-admission: a new representation.
                        if let Some(c) = self.transition(
                            &ev.md5,
                            Residency::Unavailable,
                            ChangeCause::Released,
                            now,
                        ) {
                            out.push(c);
                        }
                        let mut n = InventoryEntry::new(&ev.md5, ev.ts);
                        n.filename = old.filename;
                        n
                    }
                    None => InventoryEntry::new(&ev.md5, ev.ts),
                };
                if let (Some(m), Some(u)) = (&ev.method, &ev.url) {
                    e.identify(m, u);
                }
                e.swap = ev.file.map(|f| (ev.dir, f));
                e.size = ev.real_len.map(Bytes).or(e.size);
                e.expires = ev.expires;
                if e.residency != Residency::Verified {
                    e.residency = Residency::Pending;
                }
                e.changed_at = now;
                self.insert_entry(e);
                self.apply_pending_verdict(&ev.md5);
            }
            StoreAction::Release | StoreAction::SoFail => {
                let live = self
                    .entries
                    .get(&ev.md5)
                    .is_some_and(InventoryEntry::is_live);
                let same_file = self.entries.get(&ev.md5).is_some_and(|e| {
                    !ev.has_swap_file()
                        || e.swap.is_none()
                        || e.swap == ev.file.map(|f| (ev.dir, f))
                });
                if live && same_file {
                    let cause = if ev.action == StoreAction::Release {
                        ChangeCause::Released
                    } else {
                        ChangeCause::SwapFailed
                    };
                    if let Some(c) = self.transition(&ev.md5, Residency::Unavailable, cause, now) {
                        out.push(c);
                    }
                    self.prune_history();
                } else if same_file
                    && let Some(e) = self.entries.get_mut(&ev.md5)
                    && e.is_invalidated_resident()
                {
                    // The PURGE (or eviction) of an invalidated object.
                    e.store_released = true;
                    self.prune_history();
                }
            }
            StoreAction::Swapin if ev.has_swap_file() && !self.entries.contains_key(&ev.md5) => {
                // A disk hit for an entry we do not know (e.g. after a
                // restart): evidence to verify, not proof of residency.
                let mut e = InventoryEntry::new(&ev.md5, ev.ts);
                if let (Some(m), Some(u)) = (&ev.method, &ev.url) {
                    e.identify(m, u);
                }
                e.swap = ev.file.map(|f| (ev.dir, f));
                e.size = ev.real_len.map(Bytes);
                e.expires = ev.expires;
                e.changed_at = now;
                self.insert_entry(e);
                self.apply_pending_verdict(&ev.md5);
            }
            _ => {}
        }
        out
    }

    /// Entries awaiting verification.
    pub fn verification_requests(&self) -> Vec<VerifyRequest> {
        let mut v: Vec<VerifyRequest> = self
            .entries
            .values()
            .filter(|e| e.residency == Residency::Pending)
            .map(|e| VerifyRequest {
                md5: e.md5.clone(),
                swap: e.swap,
                expected_size: e.size,
            })
            .collect();
        v.sort_by(|a, b| a.md5.cmp(&b.md5));
        v
    }

    /// Verified entries whose URL is unknown (identify from the swap
    /// header).
    pub fn identification_requests(&self) -> Vec<VerifyRequest> {
        let mut v: Vec<VerifyRequest> = self
            .entries
            .values()
            .filter(|e| e.residency == Residency::Verified && e.url.is_none())
            .map(|e| VerifyRequest {
                md5: e.md5.clone(),
                swap: e.swap,
                expected_size: e.size,
            })
            .collect();
        v.sort_by(|a, b| a.md5.cmp(&b.md5));
        v
    }

    /// Applies single-entry verification evidence.
    pub fn apply_evidence(
        &mut self,
        md5: &str,
        ev: Evidence,
        now: UtcTimestamp,
    ) -> Option<InventoryChange> {
        let md5 = md5.to_ascii_uppercase();
        let e = self.entries.get(&md5)?.clone();
        if !e.is_live() {
            return None;
        }
        let was_listed = self.is_listed(&md5, now);
        let ok = match &ev {
            Evidence::Manager(o) => {
                o.md5 == md5
                    && o.is_disk_resident()
                    && (e.swap.is_none() || e.swap == o.swap_file.map(|f| (o.swap_dir, f)))
            }
            Evidence::SwapFile {
                meta,
                file_size,
                body_size,
            } => {
                let key_ok = meta.md5.as_deref() == Some(md5.as_str());
                let body_ok = match (e.size, body_size) {
                    (Some(s), Some(b)) => s.get() == *b,
                    _ => true,
                };
                let hdr = meta.header_len as u64;
                let size_ok = match (e.size, meta.object_size) {
                    (_, Some(obj)) => {
                        *file_size == hdr.saturating_add(obj)
                            && e.size.is_none_or(|s| obj >= s.get())
                    }
                    (Some(s), None) => *file_size >= hdr.saturating_add(s.get()),
                    (None, None) => *file_size >= hdr,
                };
                key_ok && size_ok && body_ok
            }
            Evidence::Missing => false,
        };
        if !ok {
            return self.transition(
                &md5,
                Residency::Unavailable,
                ChangeCause::VerificationFailed,
                now,
            );
        }
        if let Evidence::SwapFile {
            body_size: Some(b), ..
        } = &ev
            && let Some(x) = self.entries.get_mut(&md5)
            && x.size.is_none()
        {
            x.size = Some(Bytes(*b));
        }
        // Identify from the evidence when the event lacked the URL.
        let found_url = match &ev {
            Evidence::Manager(o) => o.method.clone().zip(o.url.clone()),
            Evidence::SwapFile { meta, .. } => meta.url.clone().map(|u| ("GET".to_owned(), u)),
            Evidence::Missing => None,
        };
        if e.url.is_none()
            && let Some((m, u)) = found_url
            && let Some(x) = self.entries.get_mut(&md5)
        {
            x.identify(&m, &u);
            self.reindex(&md5);
            self.apply_pending_verdict(&md5);
        }
        self.transition_from(
            &md5,
            was_listed,
            Residency::Verified,
            ChangeCause::Verified,
            now,
        )
    }

    /// Marks every verified entry as needing re-verification (guest or
    /// Squid restart, controller reconnect). Returns the removals from the
    /// resident list.
    pub fn require_reverification(&mut self, now: UtcTimestamp) -> Vec<InventoryChange> {
        let ids: Vec<String> = self
            .entries
            .values()
            .filter(|e| e.residency == Residency::Verified)
            .map(|e| e.md5.clone())
            .collect();
        self.last_reconciled = None;
        ids.iter()
            .filter_map(|m| {
                self.transition(
                    m,
                    Residency::Pending,
                    ChangeCause::AwaitingReverification,
                    now,
                )
            })
            .collect()
    }

    /// Starts a full reconciliation.
    pub fn begin_reconciliation(&self, now: UtcTimestamp) -> Reconciliation {
        Reconciliation {
            started_at: now,
            seen: HashMap::new(),
            parse_errors: 0,
            fatal: None,
        }
    }

    /// Completes a full reconciliation: confirms residents seen in the
    /// dump, drops every live entry that was not seen (unless it changed
    /// after the dump started) and records discovered entries.
    pub fn finish_reconciliation(
        &mut self,
        rec: Reconciliation,
        now: UtcTimestamp,
    ) -> Result<(ReconcileReport, Vec<InventoryChange>), ReconcileAborted> {
        if let Some(reason) = rec.fatal {
            return Err(ReconcileAborted(reason));
        }
        let mut report = ReconcileReport {
            confirmed: 0,
            dropped: 0,
            discovered: 0,
            changed_during_dump: 0,
            parse_errors: rec.parse_errors,
            invalidated_still_resident: Vec::new(),
            finished_at: now,
        };
        let mut changes = Vec::new();
        let live: Vec<InventoryEntry> = self
            .entries
            .values()
            .filter(|e| e.is_live())
            .cloned()
            .collect();
        for e in live {
            if e.changed_at > rec.started_at {
                report.changed_during_dump += 1;
                continue;
            }
            match rec.seen.get(&e.md5) {
                Some(s) if e.swap.is_none() || e.swap == s.swap => {
                    let was_listed = self.is_listed(&e.md5, now);
                    if let Some(x) = self.entries.get_mut(&e.md5) {
                        x.swap = s.swap;
                        if x.expires.is_none() {
                            x.expires = s.expires;
                        }
                        if x.url.is_none()
                            && let (Some(m), Some(u)) = (&s.method, &s.url)
                        {
                            x.identify(m, u);
                        }
                    }
                    self.reindex(&e.md5);
                    report.confirmed += 1;
                    changes.extend(self.transition_from(
                        &e.md5,
                        was_listed,
                        Residency::Verified,
                        ChangeCause::Verified,
                        now,
                    ));
                }
                _ => {
                    report.dropped += 1;
                    changes.extend(self.transition(
                        &e.md5,
                        Residency::Unavailable,
                        ChangeCause::ReconciliationDropped,
                        now,
                    ));
                }
            }
        }
        // Invalidated entries: still held by Squid, or confirmed gone.
        let invalidated: Vec<(String, Option<String>, bool)> = self
            .entries
            .values()
            .filter(|e| e.residency == Residency::Invalidated)
            .map(|e| {
                (
                    e.md5.clone(),
                    e.key_hash.clone(),
                    e.changed_at > rec.started_at,
                )
            })
            .collect();
        for (md5, key, changed) in invalidated {
            let still = rec.seen.contains_key(&md5);
            if let Some(x) = self.entries.get_mut(&md5) {
                if still {
                    x.store_released = false;
                } else if !changed {
                    x.store_released = true;
                }
            }
            if still && let Some(k) = key {
                report.invalidated_still_resident.push(k);
            }
        }
        report.invalidated_still_resident.sort();
        for (md5, s) in rec.seen {
            // Live entries were handled above; invalidated entries keep
            // their verdict; entries released while the dump ran stay
            // released.
            if self.entries.get(&md5).is_some_and(|e| {
                e.is_live()
                    || e.residency == Residency::Invalidated
                    || e.changed_at > rec.started_at
            }) {
                continue;
            }
            let first = s.timestamp.map_or(now, UtcTimestamp::from_secs);
            let mut e = InventoryEntry::new(&md5, first);
            if let Some(old) = self.entries.get(&md5) {
                e.filename = old.filename.clone();
            }
            e.swap = s.swap;
            e.expires = s.expires;
            if let (Some(m), Some(u)) = (&s.method, &s.url) {
                e.identify(m, u);
            }
            e.residency = Residency::Verified;
            e.residency_verified_at = Some(now);
            e.changed_at = now;
            self.insert_entry(e.clone());
            self.apply_pending_verdict(&md5);
            report.discovered += 1;
            if let Some(o) = self.entries.get(&md5).and_then(|x| self.to_object(x, now)) {
                changes.push(InventoryChange {
                    cause: ChangeCause::Verified,
                    kind: ChangeKind::Added,
                    object: o,
                });
            }
        }
        self.last_reconciled = Some(now);
        self.prune_history();
        Ok((report, changes))
    }

    /// Applies an icapd verdict (enrichment; malware invalidates).
    pub fn apply_verdict(
        &mut self,
        v: &ObjectVerdict,
        now: UtcTimestamp,
    ) -> Option<InventoryChange> {
        let Some(md5) = self.by_key.get(&v.key_hash).cloned() else {
            if self.pending_verdicts.len() < self.cfg.pending_verdict_limit
                || self.pending_verdicts.contains_key(&v.key_hash)
            {
                self.pending_verdicts.insert(v.key_hash.clone(), v.clone());
            }
            return None;
        };
        let was_listed = self.is_listed(&md5, now);
        let blocks = self.set_verdict(&md5, v);
        let residency = self.entries.get(&md5).map(|e| e.residency);
        if blocks && residency != Some(Residency::Invalidated) {
            // A non-live entry (released or unconfirmed) is assumed gone
            // from the store until a reconciliation sees it again.
            let live =
                residency.is_some_and(|r| matches!(r, Residency::Pending | Residency::Verified));
            if let Some(e) = self.entries.get_mut(&md5) {
                e.store_released = !live;
            }
            return self.transition_from(
                &md5,
                was_listed,
                Residency::Invalidated,
                ChangeCause::Invalidated,
                now,
            );
        }
        if !self.is_listed(&md5, now) {
            return None;
        }
        let o = self
            .entries
            .get(&md5)
            .and_then(|e| self.to_object(e, now))?;
        let kind = if was_listed {
            ChangeKind::Updated
        } else {
            ChangeKind::Added
        };
        Some(InventoryChange {
            cause: ChangeCause::Enriched,
            kind,
            object: o,
        })
    }

    /// Adds or replaces a quarantine item (listed separately, AV-005).
    pub fn apply_quarantine(&mut self, item: QuarantineItem) {
        self.quarantine.insert(item.id, item);
    }

    /// Removes a quarantine item (deleted or reclaimed).
    pub fn remove_quarantine(&mut self, id: QuarantineId) -> Option<QuarantineItem> {
        self.quarantine.remove(&id)
    }

    /// Counts an access record for its object (PXY-002 counters).
    pub fn apply_access(&mut self, rec: &AccessRecord) -> Attribution {
        use crate::access_log::AccessClass;
        let class = rec.class();
        if matches!(class, AccessClass::Tunnel | AccessClass::ConnectSetup) || rec.url.is_empty() {
            return Attribution::Untracked;
        }
        let exact = cache_key_hash(&rec.method, &rec.url);
        // Squid's `strip_query_terms` logs `...?` without the query: such a
        // record is attributed only when exactly one entry has that base.
        let key = match rec.url.strip_suffix('?') {
            Some(base) if !self.by_key.contains_key(&exact) => {
                match self
                    .by_stripped
                    .get(&cache_key_hash(&rec.method, base))
                    .map(Vec::as_slice)
                {
                    Some([only]) => only.clone(),
                    Some(_) => {
                        self.unattributed += 1;
                        return Attribution::Ambiguous;
                    }
                    None => exact,
                }
            }
            _ => exact,
        };
        if !self.counters.contains_key(&key) && self.counters.len() >= self.cfg.counter_limit {
            self.unattributed += 1;
            self.counter_limit_hit = true;
            return Attribution::Untracked;
        }
        // Counting for a key starts with the engine unless earlier records
        // for it may have been dropped at the counter limit.
        let since = if self.counter_limit_hit {
            rec.ts
        } else {
            self.tracking_since
        };
        let c = self
            .counters
            .entry(key.clone())
            .or_insert_with(|| Counters {
                requests: 0,
                hits: 0,
                last_request: None,
                last_hit: None,
                revalidated_at: None,
                tracking_since: since,
            });
        c.requests += 1;
        c.last_request = Some(c.last_request.map_or(rec.ts, |t| t.max(rec.ts)));
        if class.served_from_cache() {
            c.hits += 1;
            c.last_hit = Some(c.last_hit.map_or(rec.ts, |t| t.max(rec.ts)));
        }
        if class == AccessClass::RevalidatedHit {
            c.revalidated_at = Some(rec.ts);
        }
        // Fill an unknown size only from a complete 200 cache hit for the
        // stored method itself (never HEAD, whose body is empty, and never
        // a miss, which may carry a replacing representation).
        if rec.status == 200
            && class == AccessClass::Hit
            && crate::store_key::store_method(&rec.method).eq_ignore_ascii_case(&rec.method)
            && rec.completed()
            && let Some(b) = rec.body_to_client
            && let Some(md5) = self.by_key.get(&key).cloned()
            && let Some(e) = self.entries.get_mut(&md5)
            && e.size.is_none()
        {
            e.size = Some(Bytes(b));
        }
        Attribution::Counted(key)
    }

    /// Bounds the history of removed entries. Invalidated entries that
    /// Squid may still hold are never pruned (they carry the verdict that
    /// keeps the object from being rediscovered as reusable).
    fn prune_history(&mut self) {
        let removed: usize = self.entries.values().filter(|e| e.is_prunable()).count();
        if removed <= self.cfg.history_limit {
            return;
        }
        let mut old: Vec<(UtcTimestamp, String)> = self
            .entries
            .values()
            .filter(|e| e.is_prunable())
            .map(|e| (e.changed_at, e.md5.clone()))
            .collect();
        old.sort();
        for (_, md5) in old.into_iter().take(removed - self.cfg.history_limit) {
            self.remove_entry(&md5);
        }
    }

    /// Every listable object (any state).
    pub fn objects(&self, now: UtcTimestamp) -> Vec<CacheObject> {
        self.entries
            .values()
            .filter_map(|e| self.to_object(e, now))
            .collect()
    }

    /// One object by key hash.
    pub fn object(&self, key: &str, now: UtcTimestamp) -> Option<CacheObject> {
        let md5 = self.by_key.get(key)?;
        self.entries.get(md5).and_then(|e| self.to_object(e, now))
    }

    /// Method and full URL of an object (PURGE target; never displayed).
    pub fn purge_target(&self, key: &str) -> Option<(String, String)> {
        let e = self.entries.get(self.by_key.get(key)?)?;
        Some((e.method.clone()?, e.url.clone()?))
    }

    /// Statistics.
    pub fn stats(&self, now: UtcTimestamp) -> InventoryStats {
        let mut s = InventoryStats {
            quarantined: self.quarantine.len() as u64,
            unattributed: self.unattributed,
            ..InventoryStats::default()
        };
        for e in self.entries.values() {
            match e.residency {
                Residency::Pending => s.pending += 1,
                Residency::Verified => match self.to_object(e, now) {
                    Some(o) => {
                        s.resident_objects += 1;
                        s.resident_bytes = s.resident_bytes.saturating_add(o.size);
                    }
                    None => s.unidentified += 1,
                },
                Residency::Invalidated | Residency::Unavailable => s.history += 1,
            }
        }
        s
    }

    /// Last full reconciliation.
    pub fn last_reconciled(&self) -> Option<UtcTimestamp> {
        self.last_reconciled
    }

    /// True when residency is uncertain: never reconciled, reconciliation
    /// overdue (more than twice the interval), or entries pending.
    pub fn uncertain(&self, now: UtcTimestamp) -> bool {
        match self.last_reconciled {
            None => true,
            Some(t) => {
                now.millis_since(t) > 2 * RECONCILE_INTERVAL_MS
                    || self
                        .entries
                        .values()
                        .any(|e| e.residency == Residency::Pending)
            }
        }
    }

    /// True when a periodic full reconciliation is due.
    pub fn reconciliation_due(&self, now: UtcTimestamp) -> bool {
        self.last_reconciled
            .is_none_or(|t| now.millis_since(t) >= RECONCILE_INTERVAL_MS)
    }

    /// Search, filter, sort and page (PXY-002, `GET /cache/inventory`).
    /// Without a state filter only verified residents are returned.
    pub fn query(&self, q: &CacheInventoryQuery, now: UtcTimestamp) -> CacheInventoryResponse {
        let want = q.state.unwrap_or(CacheEntryState::Reusable);
        let needle =
            q.q.as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_lowercase);
        let mut objs: Vec<CacheObject> = self
            .objects(now)
            .into_iter()
            .filter(|o| o.state == want)
            .filter(|o| want != CacheEntryState::Reusable || o.is_verified_resident())
            .filter(|o| {
                needle.as_deref().is_none_or(|n| {
                    o.name.to_lowercase().contains(n)
                        || o.origin_host.to_lowercase().contains(n)
                        || o.sanitized_url.to_lowercase().contains(n)
                })
            })
            .collect();
        sort_objects(
            &mut objs,
            q.sort.unwrap_or(CacheSortKey::LastRequest),
            q.dir == SortDir::Desc,
        );
        let offset: usize = q
            .cursor
            .as_deref()
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let limit = q.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE) as usize;
        let total = objs.len();
        let page: Vec<CacheObject> = objs.into_iter().skip(offset).take(limit).collect();
        let next = offset.saturating_add(limit);
        CacheInventoryResponse {
            objects: page,
            next_cursor: (next < total).then(|| next.to_string()),
            reconciled_at: self.last_reconciled,
            uncertain: self.uncertain(now),
        }
    }

    /// Quarantine listing (separate from residents, AV-005/AT-22).
    pub fn quarantine_view(&self, quota: Bytes) -> QuarantineView {
        let mut items: Vec<QuarantineItem> = self.quarantine.values().cloned().collect();
        items.sort_by_key(|q| (std::cmp::Reverse(q.stored_at), q.id));
        let used = items.iter().map(|i| i.size).sum();
        QuarantineView { items, used, quota }
    }
}

#[cfg(test)]
mod tests;
