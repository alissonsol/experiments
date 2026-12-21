//! Requirements: SEC-001, SEC-002, SEC-004, AT-11
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 427691a2-f580-4868-bdbe-2631eb2c3f3b
//!
//! IDS rule inventory, approval policy and review (design 14.2):
//!
//! * a rule update ([`IdsState::update_rules`]) builds the versioned
//!   inventory, stores it (`ids_inventory_<ts>.json`), diffs it against the
//!   previous one and `ids_rule_policy`, and reconciles the policy: new
//!   rules and rules whose identity changed become **unreviewed alerts**
//!   (an approved drop whose `msg`/`classtype` changed reverts to alert);
//! * the review queue is every unreviewed rule plus every key delivered
//!   by more than one rule file;
//! * an operator review ([`IdsState::review`]) records reviewed alerts and
//!   approved drops with approver and time; disable decisions become
//!   IDS-rule exceptions (author, time, reason);
//! * nothing is ever dropped without a reviewed, approved record, and
//!   drops are enforced only in IPS mode (`vop-filtering`
//!   `effective_action`).
//!
//! The rule texts of the last update ([`IdsState::update_rule_texts`])
//! are kept next to the versioned inventories (`ids_rules_<version>.json`)
//! and reloaded at start ([`IdsState::set_rule_texts_dir`]), so the payload
//! rule file and the icapd drop policy survive a controller restart. A
//! delivery with the same content as the current inventory changes
//! nothing (pending reviews stay valid).

use super::exceptions;
use super::ports::RuleFileText;
use crate::db::Db;
use crate::error::internal;
use parking_lot::RwLock;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use vop_contracts::api::{IdsInventory, IdsRuleReview};
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_domain::UtcTimestamp;
use vop_domain::config::IdsMode;
use vop_domain::policy::{ControlKind, Exception, ExceptionScope};
use vop_filtering::approvals::ReviewOutcome;
use vop_filtering::approvals::{PolicyContext, PolicyScope, ReviewError, apply_review, decide_all};
use vop_filtering::inventory::{
    Inventory, PolicyAction, ReviewItem, ReviewReason, RuleKey, RulePolicyRecord, diff, reconcile,
    to_api,
};
use vop_filtering::rules::{ParsedRule, RuleFile, RuleOrigin, parse_rules};
use vop_filtering::sys::{InventoryStore, MemoryInventoryStore};

/// Result of a rule update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleUpdateReport {
    /// New inventory version.
    pub version: String,
    /// Rules in the inventory.
    pub rules: usize,
    /// Review queue produced by this update.
    pub review_queue: Vec<ReviewItem>,
    /// Approved drops reverted to alert by this update.
    pub reverted_drops: usize,
    /// Malformed active rule lines (per file).
    pub parse_errors: usize,
}

/// Stored rule texts of one inventory version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRuleTexts {
    /// Inventory version the texts produced.
    pub version: String,
    /// Rule files.
    pub files: Vec<RuleFileText>,
}

/// File name of the stored rule texts of `version`.
pub fn rule_texts_file(version: &str) -> String {
    format!("ids_rules_{version}.json")
}

/// Stores `texts` in `dir` and removes the texts of older versions.
pub fn save_rule_texts(dir: &Path, texts: &StoredRuleTexts) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let name = rule_texts_file(&texts.version);
    let json = serde_json::to_vec(texts).map_err(|e| e.to_string())?;
    vop_storage::atomic::atomic_write_mode(&dir.join(&name), &json, 0o600)
        .map_err(|e| e.to_string())?;
    let rd = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in rd.filter_map(Result::ok) {
        let n = entry.file_name().to_string_lossy().into_owned();
        if n.starts_with("ids_rules_")
            && n.ends_with(".json")
            && n != name
            && let Err(e) = std::fs::remove_file(entry.path())
        {
            tracing::warn!(file = %n, error = %e, "old IDS rule texts not removed");
        }
    }
    Ok(())
}

/// Loads the stored rule texts of `version` (`None` when absent).
pub fn load_rule_texts(dir: &Path, version: &str) -> Result<Option<StoredRuleTexts>, String> {
    let path = dir.join(rule_texts_file(version));
    match std::fs::read(&path) {
        Ok(b) => {
            let t: StoredRuleTexts =
                serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", path.display()))?;
            Ok((t.version == version).then_some(t))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn parse_texts(texts: &[RuleFileText]) -> Vec<RuleFile> {
    texts
        .iter()
        .map(|t| parse_rules(&t.text, &t.name))
        .collect()
}

/// A validated review, ready to be recorded.
#[derive(Debug, Clone)]
pub struct PreparedReview {
    inv: Inventory,
    approver: String,
    now: UtcTimestamp,
    outcome: ReviewOutcome,
}

/// IDS state of the area.
pub struct IdsState {
    store: RwLock<Arc<dyn InventoryStore>>,
    inventory: RwLock<Option<Inventory>>,
    rules: RwLock<Vec<(RuleOrigin, ParsedRule)>>,
    texts_dir: RwLock<Option<PathBuf>>,
    pushed: PushMarker,
}

/// File (next to the stored rule texts) holding the inventory version of
/// the last `ids.policy` operation that succeeded.
pub const PUSHED_VERSION_FILE: &str = "ids_policy_pushed";

/// The inventory version whose IDS policy push last succeeded, persisted
/// in the rule-texts directory so a push that never succeeded is retried
/// after a controller restart too. Cloned into the `on_finish` hook of
/// the `ids.policy` operation.
#[derive(Debug, Clone, Default)]
pub struct PushMarker {
    inner: Arc<RwLock<PushMarkerState>>,
}

#[derive(Debug, Default)]
struct PushMarkerState {
    version: Option<String>,
    dir: Option<PathBuf>,
}

impl PushMarker {
    /// The recorded version.
    pub fn version(&self) -> Option<String> {
        self.inner.read().version.clone()
    }

    /// Records that the push of `version` succeeded (persisted when a
    /// directory is set; a write failure only means one extra push after a
    /// restart, so it is logged).
    pub fn mark(&self, version: &str) {
        let mut st = self.inner.write();
        st.version = Some(version.to_owned());
        if let Some(dir) = &st.dir {
            let write = std::fs::create_dir_all(dir).and_then(|()| {
                vop_storage::atomic::atomic_write_mode(
                    &dir.join(PUSHED_VERSION_FILE),
                    version.as_bytes(),
                    0o600,
                )
                .map_err(std::io::Error::other)
            });
            if let Err(e) = write {
                tracing::warn!(error = %e, "pushed IDS policy version not stored; the push is repeated after a restart");
            }
        }
    }

    fn load(&self, dir: &Path) {
        let version = match std::fs::read_to_string(dir.join(PUSHED_VERSION_FILE)) {
            Ok(v) => Some(v.trim().to_owned()).filter(|v| !v.is_empty()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                tracing::warn!(error = %e, "pushed IDS policy version unreadable; the policy is pushed again");
                None
            }
        };
        let mut st = self.inner.write();
        st.version = version;
        st.dir = Some(dir.to_path_buf());
    }
}

impl std::fmt::Debug for IdsState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdsState")
            .field(
                "version",
                &self.inventory.read().as_ref().map(|i| i.version.clone()),
            )
            .finish_non_exhaustive()
    }
}

impl Default for IdsState {
    fn default() -> Self {
        IdsState {
            store: RwLock::new(Arc::new(MemoryInventoryStore::default())),
            inventory: RwLock::new(None),
            rules: RwLock::new(Vec::new()),
            texts_dir: RwLock::new(None),
            pushed: PushMarker::default(),
        }
    }
}

fn review_error(e: &ReviewError) -> ApiError {
    let code = match e {
        ReviewError::StaleVersion { .. } => ApiErrorCode::Conflict,
        _ => ApiErrorCode::ValidationFailed,
    };
    ApiError::new(code, e.to_string())
}

/// Loads every `ids_rule_policy` row. Rows with an unknown source are
/// skipped.
pub fn load_policy(db: &Db) -> Result<Vec<RulePolicyRecord>, ApiError> {
    type Raw = (
        String,
        i64,
        i64,
        bool,
        String,
        Option<String>,
        Option<i64>,
        Option<String>,
    );
    let rows: Vec<Raw> = db
        .with(|d| -> rusqlite::Result<Vec<Raw>> {
            let mut st = d.conn().prepare(
                "SELECT source, sid, rev, reviewed, action, approved_by, approved_at, scope FROM ids_rule_policy ORDER BY source, sid",
            )?;
            st.query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            })?
            .collect()
        })
        .map_err(internal)?;
    Ok(rows
        .into_iter()
        .filter_map(|(source, sid, rev, reviewed, action, by, at, scope)| {
            Some(RulePolicyRecord {
                source: source.parse().ok()?,
                sid: u32::try_from(sid).ok()?,
                rev: u32::try_from(rev).ok()?,
                reviewed,
                action: if action == "drop" {
                    PolicyAction::Drop
                } else {
                    PolicyAction::Alert
                },
                approved_by: by,
                approved_at: at.map(UtcTimestamp::from_millis),
                scope,
            })
        })
        .collect())
}

/// Inserts or replaces policy rows and deletes `removed` in one
/// transaction.
pub fn write_policy(
    db: &Db,
    upserts: &[RulePolicyRecord],
    removed: &[RuleKey],
) -> Result<(), ApiError> {
    db.with(|d| -> rusqlite::Result<()> {
        let tx = d.conn_mut().transaction()?;
        for r in upserts {
            tx.execute(
                "INSERT OR REPLACE INTO ids_rule_policy (source, sid, rev, reviewed, action, approved_by, approved_at, scope)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    r.source.key(),
                    i64::from(r.sid),
                    i64::from(r.rev),
                    r.reviewed,
                    r.action.as_str(),
                    r.approved_by,
                    r.approved_at.map(|t| t.0),
                    r.scope,
                ],
            )?;
        }
        for k in removed {
            tx.execute(
                "DELETE FROM ids_rule_policy WHERE source = ?1 AND sid = ?2",
                params![k.source.key(), i64::from(k.sid)],
            )?;
        }
        tx.commit()
    })
    .map_err(internal)
}

impl IdsState {
    /// Uses `store` for versioned inventories and loads the latest one.
    pub fn set_store(&self, store: Arc<dyn InventoryStore>) -> Result<(), ApiError> {
        let latest = store.load_latest().map_err(internal)?;
        *self.store.write() = store;
        if latest.is_some() {
            *self.inventory.write() = latest;
        }
        Ok(())
    }

    /// Keeps the rule texts of each update in `dir` and loads those of the
    /// current inventory. Returns the number of parsed rules loaded.
    pub fn set_rule_texts_dir(&self, dir: PathBuf) -> Result<usize, ApiError> {
        let loaded = match self.inventory() {
            Some(inv) => load_rule_texts(&dir, &inv.version).map_err(internal)?,
            None => None,
        };
        self.pushed.load(&dir);
        *self.texts_dir.write() = Some(dir);
        let Some(t) = loaded else {
            return Ok(0);
        };
        let rules: Vec<_> = parse_texts(&t.files)
            .into_iter()
            .flat_map(|f| f.rules)
            .collect();
        let n = rules.len();
        *self.rules.write() = rules;
        Ok(n)
    }

    /// Processes the rule files of a rule update. `None` when the content
    /// equals the current inventory (nothing changes; the texts are
    /// reloaded if they were missing).
    pub fn update_rule_texts(
        &self,
        db: &Db,
        texts: &[RuleFileText],
        now: UtcTimestamp,
    ) -> Result<Option<RuleUpdateReport>, ApiError> {
        let files = parse_texts(texts);
        let candidate = Inventory::from_rule_files(&files, now);
        // An empty reply during guest startup cannot configure payload
        // Suricata. Keep any existing inventory and its reviewed decisions.
        if candidate.rules.is_empty() {
            return Err(ApiError::new(
                ApiErrorCode::ServiceUnavailable,
                "guest IDS inventory contains no usable rules",
            ));
        }
        if let Some(cur) = self.inventory()
            && cur.content_hash == candidate.content_hash
        {
            if self.rules.read().is_empty() {
                *self.rules.write() = files.into_iter().flat_map(|f| f.rules).collect();
                self.persist_texts(&cur.version, texts);
            }
            return Ok(None);
        }
        let report = self.update_rules(db, &files, now)?;
        self.persist_texts(&report.version, texts);
        Ok(Some(report))
    }

    fn persist_texts(&self, version: &str, texts: &[RuleFileText]) {
        let Some(dir) = self.texts_dir.read().clone() else {
            return;
        };
        let stored = StoredRuleTexts {
            version: version.to_owned(),
            files: texts.to_vec(),
        };
        if let Err(e) = save_rule_texts(&dir, &stored) {
            tracing::warn!(error = %e, "IDS rule texts not stored; the payload rules wait for the next update after a restart");
        }
    }

    /// The marker recording the last successfully pushed inventory
    /// version.
    pub fn push_marker(&self) -> PushMarker {
        self.pushed.clone()
    }

    /// True while the current inventory's IDS policy push has not
    /// succeeded (never submitted, refused, failed, or interrupted by a
    /// restart): the next rule sync pushes it again.
    pub fn push_pending(&self) -> bool {
        self.inventory()
            .is_some_and(|i| self.pushed.version().as_deref() != Some(i.version.as_str()))
    }

    /// The current inventory.
    pub fn inventory(&self) -> Option<Inventory> {
        self.inventory.read().clone()
    }

    /// Parsed rules of the last rule update.
    pub fn parsed_rules(&self) -> Vec<(RuleOrigin, ParsedRule)> {
        self.rules.read().clone()
    }

    /// Processes a rule update delivered as rule files (design 14.2).
    pub fn update_rules(
        &self,
        db: &Db,
        files: &[RuleFile],
        now: UtcTimestamp,
    ) -> Result<RuleUpdateReport, ApiError> {
        let inv = Inventory::from_rule_files(files, now);
        let store = self.store.read().clone();
        let previous = match self.inventory() {
            Some(p) => Some(p),
            None => store.load_latest().map_err(internal)?,
        };
        store.save(&inv).map_err(internal)?;
        let policy = load_policy(db)?;
        let d = diff(previous.as_ref(), &inv, &policy);
        let up = reconcile(&policy, &d, &inv);
        write_policy(db, &up.upserts, &up.removed)?;
        let reverted = up.review_queue.iter().filter(|q| q.reverted_drop).count();
        if reverted > 0 {
            tracing::warn!(
                reverted,
                "approved IDS drops reverted to alert by a rule update; review required"
            );
        }
        let report = RuleUpdateReport {
            version: inv.version.clone(),
            rules: inv.rules.len(),
            review_queue: up.review_queue,
            reverted_drops: reverted,
            parse_errors: files.iter().map(|f| f.errors.len()).sum(),
        };
        *self.rules.write() = files.iter().flat_map(|f| f.rules.iter().cloned()).collect();
        *self.inventory.write() = Some(inv);
        Ok(report)
    }

    /// The review queue: unreviewed rules and source conflicts.
    pub fn review_queue(&self, policy: &[RulePolicyRecord]) -> Vec<ReviewItem> {
        let Some(inv) = self.inventory() else {
            return Vec::new();
        };
        let reviewed: BTreeSet<RuleKey> = policy
            .iter()
            .filter(|p| p.reviewed)
            .map(RulePolicyRecord::key)
            .collect();
        let mut out: Vec<ReviewItem> = inv
            .rules
            .iter()
            .map(|r| r.key())
            .filter(|k| !reviewed.contains(k))
            .map(|key| ReviewItem {
                key,
                reason: ReviewReason::New,
                reverted_drop: false,
            })
            .collect();
        for c in &inv.conflicts {
            out.retain(|q| q.key != c.key);
            out.push(ReviewItem {
                key: c.key.clone(),
                reason: ReviewReason::SourceConflict,
                reverted_drop: false,
            });
        }
        out
    }

    /// `GET /ids/inventory`.
    pub fn view(
        &self,
        db: &Db,
        mode: IdsMode,
        now: UtcTimestamp,
    ) -> Result<IdsInventory, ApiError> {
        let Some(inv) = self.inventory() else {
            return Ok(IdsInventory {
                mode,
                version: String::new(),
                rules: Vec::new(),
                pending_review: 0,
            });
        };
        let policy = load_policy(db)?;
        let excs = exceptions::list(db)?;
        let compiled = vop_filtering::exceptions::compile(&excs, now, &inv, &|_| Vec::new());
        let decisions = decide_all(
            &inv,
            &policy,
            PolicyContext {
                mode,
                scope: PolicyScope::Network,
            },
            &compiled.disabled,
        );
        Ok(to_api(&inv, mode, &decisions, &self.review_queue(&policy)))
    }

    /// `POST /ids/rules/review`: validates and records the decisions and
    /// turns disable decisions into IDS-rule exceptions. Returns the
    /// stored records and the created exceptions.
    pub fn review(
        &self,
        db: &Db,
        approver: &str,
        review: &IdsRuleReview,
        now: UtcTimestamp,
    ) -> Result<(Vec<RulePolicyRecord>, Vec<Exception>), ApiError> {
        let p = self.prepare_review(approver, review, now)?;
        Self::commit_review(db, p)
    }

    /// Validates a review against the current inventory without storing
    /// anything (stale version: `409`; unknown or ambiguous SIDs: `422`;
    /// no inventory: invalid state).
    pub fn prepare_review(
        &self,
        approver: &str,
        review: &IdsRuleReview,
        now: UtcTimestamp,
    ) -> Result<PreparedReview, ApiError> {
        let inv = self.inventory().ok_or_else(|| {
            ApiError::new(
                ApiErrorCode::InvalidState,
                "no IDS rule inventory has been received yet",
            )
        })?;
        let outcome = apply_review(
            review,
            &inv,
            approver,
            now,
            &[PolicyScope::Network, PolicyScope::Payload],
        )
        .map_err(|e| review_error(&e))?;
        Ok(PreparedReview {
            inv,
            approver: approver.to_owned(),
            now,
            outcome,
        })
    }

    /// Records a validated review.
    pub fn commit_review(
        db: &Db,
        p: PreparedReview,
    ) -> Result<(Vec<RulePolicyRecord>, Vec<Exception>), ApiError> {
        let PreparedReview {
            inv,
            approver,
            now,
            outcome,
        } = p;
        let approver = approver.as_str();
        // A disabled rule is reviewed: it leaves the queue (as an alert
        // record, the exception does the disabling).
        let mut records = outcome.records;
        for key in &outcome.disable_requests {
            if let Some(rule) = inv.get(key) {
                records.push(RulePolicyRecord {
                    source: rule.source.clone(),
                    sid: rule.sid,
                    rev: rule.rev,
                    reviewed: true,
                    action: PolicyAction::Alert,
                    approved_by: Some(approver.trim().to_owned()),
                    approved_at: Some(now),
                    scope: None,
                });
            }
        }
        write_policy(db, &records, &[])?;
        let existing: BTreeSet<String> = exceptions::list(db)?
            .into_iter()
            .filter(|e| e.control == ControlKind::IdsRule)
            .map(|e| e.value)
            .collect();
        let mut created = Vec::new();
        for key in &outcome.disable_requests {
            let value = format!("disable:{}:sid:{}", key.source.key(), key.sid);
            if existing.contains(&value) {
                continue;
            }
            let e = Exception {
                id: vop_domain::ids::ExceptionId::new(),
                scope: ExceptionScope::Network {
                    cidr: ipnet::IpNet::V4(ipnet::Ipv4Net::default()),
                },
                control: ControlKind::IdsRule,
                value,
                author: approver.to_owned(),
                created_at: now,
                expires_at: None,
                reason: format!(
                    "disabled by the IDS rule review of inventory {}",
                    inv.version
                ),
                outcome: None,
            };
            exceptions::insert(db, &e)?;
            created.push(e);
        }
        Ok((records, created))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_contracts::api::{IdsRuleAction, IdsRuleDecision};
    use vop_filtering::rules::parse_rules;

    const RULES_V1: &str = "\
drop tcp any any -> any 80 (msg:\"ET TEST drop by default\"; sid:2000001; rev:1; classtype:trojan-activity;)
alert tcp any any -> any 443 (msg:\"ET TEST alert\"; sid:2000002; rev:3; classtype:policy-violation;)
";

    fn db() -> (tempfile::TempDir, Db) {
        let dir = tempfile::tempdir().expect("tmp");
        let db = Db::open(&dir.path().join("t.db"), dir.path()).expect("db");
        (dir, db)
    }

    fn files(text: &str) -> Vec<RuleFile> {
        vec![parse_rules(text, "emerging-test.rules")]
    }

    #[test]
    fn new_rules_are_unreviewed_alerts_and_never_drop() {
        let (_d, db) = db();
        let ids = IdsState::default();
        let now = UtcTimestamp::from_millis(1_800_000_000_000);
        let empty = ids.view(&db, IdsMode::Ips, now).expect("view");
        assert!(empty.rules.is_empty() && empty.version.is_empty());
        let rep = ids
            .update_rules(&db, &files(RULES_V1), now)
            .expect("update");
        assert_eq!(rep.rules, 2);
        assert_eq!(rep.review_queue.len(), 2);
        assert_eq!(ids.parsed_rules().len(), 2);
        let v = ids.view(&db, IdsMode::Ips, now).expect("view");
        assert_eq!(v.pending_review, 2);
        assert!(
            v.rules
                .iter()
                .all(|r| r.action == IdsRuleAction::Alert && r.pending_review),
            "{v:?}"
        );
        let policy = load_policy(&db).expect("policy");
        assert!(
            policy
                .iter()
                .all(|p| !p.reviewed && p.action == PolicyAction::Alert)
        );
    }

    #[test]
    fn review_approves_drops_only_in_ips_and_disables_by_exception() {
        let (_d, db) = db();
        let ids = IdsState::default();
        let now = UtcTimestamp::from_millis(1_800_000_000_000);
        ids.update_rules(&db, &files(RULES_V1), now)
            .expect("update");
        let version = ids.inventory().expect("inv").version;
        let stale = IdsRuleReview {
            version: "ids-old".into(),
            decisions: vec![],
        };
        assert_eq!(
            ids.review(&db, "operator", &stale, now)
                .expect_err("stale")
                .code,
            ApiErrorCode::Conflict
        );
        let unknown = IdsRuleReview {
            version: version.clone(),
            decisions: vec![IdsRuleDecision {
                sid: 9,
                action: IdsRuleAction::Drop,
            }],
        };
        assert_eq!(
            ids.review(&db, "operator", &unknown, now)
                .expect_err("sid")
                .code,
            ApiErrorCode::ValidationFailed
        );
        let review = IdsRuleReview {
            version,
            decisions: vec![
                IdsRuleDecision {
                    sid: 2_000_001,
                    action: IdsRuleAction::Drop,
                },
                IdsRuleDecision {
                    sid: 2_000_002,
                    action: IdsRuleAction::Disable,
                },
            ],
        };
        let (records, created) = ids.review(&db, "operator", &review, now).expect("review");
        assert_eq!(records.len(), 2, "the disabled rule is reviewed too");
        assert_eq!(created.len(), 1);
        assert_eq!(created[0].value, "disable:et_open:sid:2000002");
        let ips = ids.view(&db, IdsMode::Ips, now).expect("view");
        let by_sid =
            |v: &IdsInventory, sid| v.rules.iter().find(|r| r.sid == sid).map(|r| r.action);
        assert_eq!(by_sid(&ips, 2_000_001), Some(IdsRuleAction::Drop));
        assert_eq!(by_sid(&ips, 2_000_002), Some(IdsRuleAction::Disable));
        let ids_mode = ids.view(&db, IdsMode::Ids, now).expect("view");
        assert_eq!(by_sid(&ids_mode, 2_000_001), Some(IdsRuleAction::Alert));
        assert_eq!(ips.pending_review, 0, "the disabled rule is reviewed");
    }

    #[test]
    fn identity_change_reverts_an_approved_drop() {
        let (_d, db) = db();
        let ids = IdsState::default();
        let now = UtcTimestamp::from_millis(1_800_000_000_000);
        ids.update_rules(&db, &files(RULES_V1), now)
            .expect("update");
        let version = ids.inventory().expect("inv").version;
        ids.review(
            &db,
            "operator",
            &IdsRuleReview {
                version,
                decisions: vec![IdsRuleDecision {
                    sid: 2_000_001,
                    action: IdsRuleAction::Drop,
                }],
            },
            now,
        )
        .expect("review");
        let v2 = RULES_V1.replace(
            "drop by default\"; sid:2000001; rev:1",
            "renamed\"; sid:2000001; rev:2",
        );
        let rep = ids
            .update_rules(&db, &files(&v2), UtcTimestamp::from_millis(now.0 + 60_000))
            .expect("update");
        assert_eq!(rep.reverted_drops, 1);
        let v = ids.view(&db, IdsMode::Ips, now).expect("view");
        let r = v.rules.iter().find(|r| r.sid == 2_000_001).expect("rule");
        assert_eq!(r.action, IdsRuleAction::Alert);
        assert!(r.pending_review);
    }

    fn texts(text: &str) -> Vec<RuleFileText> {
        vec![RuleFileText {
            name: "emerging-test.rules".into(),
            text: text.into(),
        }]
    }

    #[test]
    fn rule_texts_are_deduplicated_persisted_and_reloaded() {
        let (dir, db) = db();
        let now = UtcTimestamp::from_millis(1_800_000_000_000);
        let store: Arc<dyn InventoryStore> =
            Arc::new(vop_filtering::sys::FsInventoryStore::new(dir.path()));
        let ids = IdsState::default();
        ids.set_store(store.clone()).expect("store");
        assert_eq!(
            ids.set_rule_texts_dir(dir.path().to_owned()).expect("dir"),
            0,
            "nothing stored yet"
        );
        let rep = ids
            .update_rule_texts(&db, &texts(RULES_V1), now)
            .expect("update")
            .expect("new inventory");
        assert_eq!(rep.rules, 2);
        let version = rep.version.clone();
        assert!(dir.path().join(rule_texts_file(&version)).exists());
        for empty in [vec![], texts("# no active rules yet\n")] {
            assert!(ids.update_rule_texts(&db, &empty, now).is_err());
            assert_eq!(ids.inventory().map(|i| i.version), Some(version.clone()));
            assert_eq!(ids.parsed_rules().len(), 2);
        }
        // The same content later changes nothing: pending reviews stay valid.
        let later = UtcTimestamp::from_millis(now.0 + 3_600_000);
        assert!(
            ids.update_rule_texts(&db, &texts(RULES_V1), later)
                .expect("same")
                .is_none()
        );
        assert_eq!(ids.inventory().map(|i| i.version), Some(version.clone()));

        // A restarted controller reloads the inventory and its rule texts.
        let restarted = IdsState::default();
        restarted.set_store(store.clone()).expect("store");
        assert_eq!(
            restarted
                .set_rule_texts_dir(dir.path().to_owned())
                .expect("dir"),
            2
        );
        assert_eq!(restarted.parsed_rules().len(), 2);

        // Missing texts are restored by a delivery of the same content.
        std::fs::remove_file(dir.path().join(rule_texts_file(&version))).expect("rm");
        let bare = IdsState::default();
        bare.set_store(store).expect("store");
        assert_eq!(
            bare.set_rule_texts_dir(dir.path().to_owned()).expect("dir"),
            0
        );
        assert!(
            bare.update_rule_texts(&db, &texts(RULES_V1), later)
                .expect("same")
                .is_none()
        );
        assert_eq!(bare.parsed_rules().len(), 2);
        assert!(dir.path().join(rule_texts_file(&version)).exists());

        // A new content version replaces the stored texts of the old one.
        let v2 = RULES_V1.replace("rev:3", "rev:4");
        let rep2 = ids
            .update_rule_texts(&db, &texts(&v2), later)
            .expect("v2")
            .expect("changed");
        assert_ne!(rep2.version, version);
        assert!(!dir.path().join(rule_texts_file(&version)).exists());
        assert!(
            load_rule_texts(dir.path(), &rep2.version)
                .expect("load")
                .is_some()
        );
    }

    #[test]
    fn rule_text_storage_errors() {
        let dir = tempfile::tempdir().expect("tmp");
        assert!(load_rule_texts(dir.path(), "v").expect("absent").is_none());
        std::fs::write(dir.path().join(rule_texts_file("v")), b"{").expect("write");
        assert!(load_rule_texts(dir.path(), "v").is_err());
        let other = StoredRuleTexts {
            version: "w".into(),
            files: vec![],
        };
        std::fs::write(
            dir.path().join(rule_texts_file("v")),
            serde_json::to_vec(&other).expect("json"),
        )
        .expect("write");
        assert!(
            load_rule_texts(dir.path(), "v")
                .expect("mismatch")
                .is_none(),
            "a renamed file is ignored"
        );
        let file = dir.path().join("plain");
        std::fs::write(&file, b"x").expect("write");
        assert!(save_rule_texts(&file, &other).is_err());
        assert!(load_rule_texts(&file, "v").is_err());
        // Without a directory nothing is persisted and nothing fails.
        let (_d, db) = db();
        let ids = IdsState::default();
        assert!(
            ids.update_rule_texts(&db, &texts(RULES_V1), UtcTimestamp::from_millis(1))
                .expect("update")
                .is_some()
        );
        // An unwritable directory is logged, the update still counts.
        let ids = IdsState::default();
        ids.set_rule_texts_dir(file).expect("dir");
        assert!(
            ids.update_rule_texts(&db, &texts(RULES_V1), UtcTimestamp::from_millis(1))
                .expect("update")
                .is_some()
        );
    }

    #[test]
    fn a_rejected_review_records_nothing() {
        let (_d, db) = db();
        let ids = IdsState::default();
        let now = UtcTimestamp::from_millis(1_800_000_000_000);
        ids.update_rules(&db, &files(RULES_V1), now)
            .expect("update");
        let before = load_policy(&db).expect("policy");
        let stale = IdsRuleReview {
            version: "old".into(),
            decisions: vec![IdsRuleDecision {
                sid: 2_000_001,
                action: IdsRuleAction::Drop,
            }],
        };
        assert!(ids.prepare_review("op", &stale, now).is_err());
        assert_eq!(load_policy(&db).expect("policy"), before);
    }

    #[test]
    fn store_reload_and_conflicts() {
        let (_d, db) = db();
        let now = UtcTimestamp::from_millis(1_800_000_000_000);
        let store: Arc<dyn InventoryStore> = Arc::new(MemoryInventoryStore::default());
        let first = IdsState::default();
        first.set_store(store.clone()).expect("store");
        let two = vec![
            parse_rules(RULES_V1, "emerging-a.rules"),
            parse_rules(RULES_V1, "emerging-b.rules"),
        ];
        let rep = first.update_rules(&db, &two, now).expect("update");
        assert!(
            rep.review_queue
                .iter()
                .any(|q| q.reason == ReviewReason::SourceConflict)
        );
        let second = IdsState::default();
        second.set_store(store).expect("store");
        assert_eq!(
            second.inventory().map(|i| i.version),
            first.inventory().map(|i| i.version)
        );
        let policy = load_policy(&db).expect("policy");
        let q = second.review_queue(&policy);
        assert!(q.iter().any(|i| i.reason == ReviewReason::SourceConflict));
        assert!(format!("{second:?}").contains("ids-"));
        assert!(IdsState::default().review_queue(&policy).is_empty());
        assert_eq!(
            IdsState::default()
                .review(
                    &db,
                    "op",
                    &IdsRuleReview {
                        version: String::new(),
                        decisions: vec![]
                    },
                    now
                )
                .expect_err("no inventory")
                .code,
            ApiErrorCode::InvalidState
        );
    }
}
