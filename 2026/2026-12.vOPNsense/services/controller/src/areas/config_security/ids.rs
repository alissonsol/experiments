//! Requirements: SEC-001, SEC-002, SEC-004, AT-11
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

use super::exceptions;
use crate::db::Db;
use crate::error::internal;
use parking_lot::RwLock;
use rusqlite::params;
use std::collections::BTreeSet;
use std::sync::Arc;
use vop_contracts::api::{IdsInventory, IdsRuleReview};
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_domain::UtcTimestamp;
use vop_domain::config::IdsMode;
use vop_domain::policy::{ControlKind, Exception, ExceptionScope};
use vop_filtering::approvals::{PolicyContext, PolicyScope, ReviewError, apply_review, decide_all};
use vop_filtering::inventory::{
    Inventory, PolicyAction, ReviewItem, ReviewReason, RuleKey, RulePolicyRecord, diff, reconcile, to_api,
};
use vop_filtering::rules::{ParsedRule, RuleFile, RuleOrigin};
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

/// IDS state of the area.
pub struct IdsState {
    store: RwLock<Arc<dyn InventoryStore>>,
    inventory: RwLock<Option<Inventory>>,
    rules: RwLock<Vec<(RuleOrigin, ParsedRule)>>,
}

impl std::fmt::Debug for IdsState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdsState")
            .field("version", &self.inventory.read().as_ref().map(|i| i.version.clone()))
            .finish_non_exhaustive()
    }
}

impl Default for IdsState {
    fn default() -> Self {
        IdsState {
            store: RwLock::new(Arc::new(MemoryInventoryStore::default())),
            inventory: RwLock::new(None),
            rules: RwLock::new(Vec::new()),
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
    type Raw = (String, i64, i64, bool, String, Option<String>, Option<i64>, Option<String>);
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
                action: if action == "drop" { PolicyAction::Drop } else { PolicyAction::Alert },
                approved_by: by,
                approved_at: at.map(UtcTimestamp::from_millis),
                scope,
            })
        })
        .collect())
}

/// Inserts or replaces policy rows and deletes `removed` in one
/// transaction.
pub fn write_policy(db: &Db, upserts: &[RulePolicyRecord], removed: &[RuleKey]) -> Result<(), ApiError> {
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

    /// The current inventory.
    pub fn inventory(&self) -> Option<Inventory> {
        self.inventory.read().clone()
    }

    /// Parsed rules of the last rule update.
    pub fn parsed_rules(&self) -> Vec<(RuleOrigin, ParsedRule)> {
        self.rules.read().clone()
    }

    /// Processes a rule update delivered as rule files (design 14.2).
    pub fn update_rules(&self, db: &Db, files: &[RuleFile], now: UtcTimestamp) -> Result<RuleUpdateReport, ApiError> {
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
            tracing::warn!(reverted, "approved IDS drops reverted to alert by a rule update; review required");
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
    pub fn view(&self, db: &Db, mode: IdsMode, now: UtcTimestamp) -> Result<IdsInventory, ApiError> {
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

    /// `POST /ids/rules/review`: records the decisions and turns disable
    /// decisions into IDS-rule exceptions. Returns the stored records and
    /// the created exceptions.
    pub fn review(
        &self,
        db: &Db,
        approver: &str,
        review: &IdsRuleReview,
        now: UtcTimestamp,
    ) -> Result<(Vec<RulePolicyRecord>, Vec<Exception>), ApiError> {
        let inv = self
            .inventory()
            .ok_or_else(|| ApiError::new(ApiErrorCode::InvalidState, "no IDS rule inventory has been received yet"))?;
        let outcome = apply_review(review, &inv, approver, now, &[PolicyScope::Network, PolicyScope::Payload])
            .map_err(|e| review_error(&e))?;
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
                reason: format!("disabled by the IDS rule review of inventory {}", inv.version),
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
        let rep = ids.update_rules(&db, &files(RULES_V1), now).expect("update");
        assert_eq!(rep.rules, 2);
        assert_eq!(rep.review_queue.len(), 2);
        assert_eq!(ids.parsed_rules().len(), 2);
        let v = ids.view(&db, IdsMode::Ips, now).expect("view");
        assert_eq!(v.pending_review, 2);
        assert!(v.rules.iter().all(|r| r.action == IdsRuleAction::Alert && r.pending_review), "{v:?}");
        let policy = load_policy(&db).expect("policy");
        assert!(policy.iter().all(|p| !p.reviewed && p.action == PolicyAction::Alert));
    }

    #[test]
    fn review_approves_drops_only_in_ips_and_disables_by_exception() {
        let (_d, db) = db();
        let ids = IdsState::default();
        let now = UtcTimestamp::from_millis(1_800_000_000_000);
        ids.update_rules(&db, &files(RULES_V1), now).expect("update");
        let version = ids.inventory().expect("inv").version;
        let stale = IdsRuleReview {
            version: "ids-old".into(),
            decisions: vec![],
        };
        assert_eq!(ids.review(&db, "operator", &stale, now).expect_err("stale").code, ApiErrorCode::Conflict);
        let unknown = IdsRuleReview {
            version: version.clone(),
            decisions: vec![IdsRuleDecision { sid: 9, action: IdsRuleAction::Drop }],
        };
        assert_eq!(ids.review(&db, "operator", &unknown, now).expect_err("sid").code, ApiErrorCode::ValidationFailed);
        let review = IdsRuleReview {
            version,
            decisions: vec![
                IdsRuleDecision { sid: 2_000_001, action: IdsRuleAction::Drop },
                IdsRuleDecision { sid: 2_000_002, action: IdsRuleAction::Disable },
            ],
        };
        let (records, created) = ids.review(&db, "operator", &review, now).expect("review");
        assert_eq!(records.len(), 2, "the disabled rule is reviewed too");
        assert_eq!(created.len(), 1);
        assert_eq!(created[0].value, "disable:et_open:sid:2000002");
        let ips = ids.view(&db, IdsMode::Ips, now).expect("view");
        let by_sid = |v: &IdsInventory, sid| v.rules.iter().find(|r| r.sid == sid).map(|r| r.action);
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
        ids.update_rules(&db, &files(RULES_V1), now).expect("update");
        let version = ids.inventory().expect("inv").version;
        ids.review(
            &db,
            "operator",
            &IdsRuleReview {
                version,
                decisions: vec![IdsRuleDecision { sid: 2_000_001, action: IdsRuleAction::Drop }],
            },
            now,
        )
        .expect("review");
        let v2 = RULES_V1.replace("drop by default\"; sid:2000001; rev:1", "renamed\"; sid:2000001; rev:2");
        let rep = ids
            .update_rules(&db, &files(&v2), UtcTimestamp::from_millis(now.0 + 60_000))
            .expect("update");
        assert_eq!(rep.reverted_drops, 1);
        let v = ids.view(&db, IdsMode::Ips, now).expect("view");
        let r = v.rules.iter().find(|r| r.sid == 2_000_001).expect("rule");
        assert_eq!(r.action, IdsRuleAction::Alert);
        assert!(r.pending_review);
    }

    #[test]
    fn store_reload_and_conflicts() {
        let (_d, db) = db();
        let now = UtcTimestamp::from_millis(1_800_000_000_000);
        let store: Arc<dyn InventoryStore> = Arc::new(MemoryInventoryStore::default());
        let first = IdsState::default();
        first.set_store(store.clone()).expect("store");
        let two = vec![parse_rules(RULES_V1, "emerging-a.rules"), parse_rules(RULES_V1, "emerging-b.rules")];
        let rep = first.update_rules(&db, &two, now).expect("update");
        assert!(rep.review_queue.iter().any(|q| q.reason == ReviewReason::SourceConflict));
        let second = IdsState::default();
        second.set_store(store).expect("store");
        assert_eq!(second.inventory().map(|i| i.version), first.inventory().map(|i| i.version));
        let policy = load_policy(&db).expect("policy");
        let q = second.review_queue(&policy);
        assert!(q.iter().any(|i| i.reason == ReviewReason::SourceConflict));
        assert!(format!("{second:?}").contains("ids-"));
        assert!(IdsState::default().review_queue(&policy).is_empty());
        assert_eq!(
            IdsState::default()
                .review(&db, "op", &IdsRuleReview { version: String::new(), decisions: vec![] }, now)
                .expect_err("no inventory")
                .code,
            ApiErrorCode::InvalidState
        );
    }
}
