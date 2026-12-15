//! Requirements: SEC-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42837b30-9ac7-4fc1-89d7-de72f2805350
//!
//! Versioned IDS rule inventory and its diff against the stored
//! `ids_rule_policy` (design 14.2, AT-11).
//!
//! * [`Inventory::build`] turns rule metadata (from guestd or from parsed
//!   rule files) into a versioned, content-hashed inventory, persisted by
//!   the controller as `ids_inventory_<ts>.json` ([`Inventory::file_name`]).
//! * [`diff`] classifies every rule as new, changed or removed. A change is
//!   [`ChangeKind::ContentOnly`] when `msg` and `classtype` are unchanged
//!   (only the revision or detection body moved); otherwise it is
//!   [`ChangeKind::IdentityChanged`].
//! * [`reconcile`] produces the `ids_rule_policy` updates: new rules are
//!   unreviewed alerts; content-only updates keep the approved action with
//!   the new revision; identity changes revert to an unreviewed alert and
//!   join the review queue.

use crate::rules::{ParsedRule, RuleAction, RuleFile, RuleOrigin};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use time::OffsetDateTime;
use vop_contracts::api::{IdsInventory, IdsRuleAction, IdsRuleEntry};
use vop_domain::config::IdsMode;
use vop_domain::units::UtcTimestamp;

/// Identity of a rule: `(source, sid)` (the `ids_rule_policy` primary key).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RuleKey {
    /// Source.
    pub source: RuleOrigin,
    /// Signature ID.
    pub sid: u32,
}

impl RuleKey {
    /// Builds a key.
    pub fn new(source: RuleOrigin, sid: u32) -> RuleKey {
        RuleKey { source, sid }
    }
}

impl std::fmt::Display for RuleKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.source, self.sid)
    }
}

/// One rule in the inventory (the metadata guestd reports, design 14.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryRule {
    /// Source.
    pub source: RuleOrigin,
    /// Signature ID.
    pub sid: u32,
    /// Generator ID.
    pub gid: u32,
    /// Revision.
    pub rev: u32,
    /// Message.
    pub msg: String,
    /// Classtype.
    pub classtype: Option<String>,
    /// Action written in the rule file (the source's default).
    pub default_action: RuleAction,
    /// Enabled by default in the source file (not commented out).
    pub enabled: bool,
    /// Rule file name.
    pub file: String,
    /// Detection-logic hash ([`ParsedRule::body_hash`]).
    pub body_hash: String,
}

impl InventoryRule {
    /// Key of the rule.
    pub fn key(&self) -> RuleKey {
        RuleKey::new(self.source.clone(), self.sid)
    }

    /// Builds the inventory entry of a parsed rule.
    pub fn from_parsed(origin: &RuleOrigin, rule: &ParsedRule, file: &str) -> InventoryRule {
        InventoryRule {
            source: origin.clone(),
            sid: rule.sid,
            gid: rule.gid,
            rev: rule.rev,
            msg: rule.msg.clone().unwrap_or_default(),
            classtype: rule.classtype.clone(),
            default_action: rule.action,
            enabled: rule.enabled,
            file: file.to_owned(),
            body_hash: rule.body_hash(),
        }
    }
}

/// Inventory build errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InventoryError {
    /// The JSON document could not be parsed or written.
    #[error("inventory JSON: {0}")]
    Json(String),
    /// The stored content hash does not match the rules.
    #[error("inventory {0} failed its content hash check")]
    Hash(String),
}

/// A versioned rule inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inventory {
    /// Version, `ids-<YYYYMMDDTHHMMSSZ>-<hash8>`.
    pub version: String,
    /// Creation time.
    pub created_at: UtcTimestamp,
    /// SHA-256 over the sorted rules.
    pub content_hash: String,
    /// Rules sorted by key.
    pub rules: Vec<InventoryRule>,
    /// Keys that appeared more than once in the input (the highest
    /// revision was kept).
    pub duplicates: Vec<RuleKey>,
    /// Keys delivered by more than one rule file. The highest revision is
    /// kept in [`Inventory::rules`], but the key never drops
    /// ([`crate::approvals::DecisionReason::SourceConflict`]) and
    /// [`reconcile`] puts it in the review queue.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<RuleConflict>,
}

/// One `(source, sid)` delivered by several rule files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleConflict {
    /// Rule.
    pub key: RuleKey,
    /// Every file that delivered the key (sorted).
    pub files: Vec<String>,
}

fn compact_ts(ts: UtcTimestamp) -> String {
    let dt = ts.to_datetime().unwrap_or(OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    )
}

fn hash_rules(rules: &[InventoryRule], conflicts: &[RuleConflict]) -> String {
    let mut h = Sha256::new();
    for c in conflicts {
        h.update(format!("conflict\x1f{}\x1f{}\n", c.key, c.files.join("\x1e")).as_bytes());
    }
    for r in rules {
        let line = format!(
            "{}\x1f{}\x1f{}\x1f{}\x1f{}\x1f{}\x1f{}\x1f{}\x1f{}\x1f{}\n",
            r.source,
            r.sid,
            r.gid,
            r.rev,
            r.msg,
            r.classtype.as_deref().unwrap_or(""),
            r.default_action.keyword(),
            r.enabled,
            r.file,
            r.body_hash
        );
        h.update(line.as_bytes());
    }
    hex::encode(h.finalize())
}

impl Inventory {
    /// Builds a versioned inventory. Duplicate keys keep the highest
    /// revision (ties keep the first seen) and are listed in
    /// [`Inventory::duplicates`]; duplicates that come from different
    /// files are also listed in [`Inventory::conflicts`].
    pub fn build(
        rules: impl IntoIterator<Item = InventoryRule>,
        created_at: UtcTimestamp,
    ) -> Inventory {
        let mut map: BTreeMap<RuleKey, InventoryRule> = BTreeMap::new();
        let mut dups = BTreeSet::new();
        let mut files: BTreeMap<RuleKey, BTreeSet<String>> = BTreeMap::new();
        for r in rules {
            let k = r.key();
            match map.get(&k) {
                Some(existing) => {
                    dups.insert(k.clone());
                    let f = files
                        .entry(k.clone())
                        .or_insert_with(|| BTreeSet::from([existing.file.clone()]));
                    f.insert(r.file.clone());
                    if r.rev > existing.rev {
                        map.insert(k, r);
                    }
                }
                None => {
                    map.insert(k, r);
                }
            }
        }
        let rules: Vec<InventoryRule> = map.into_values().collect();
        let conflicts: Vec<RuleConflict> = files
            .into_iter()
            .filter(|(_, f)| f.len() > 1)
            .map(|(key, f)| RuleConflict {
                key,
                files: f.into_iter().collect(),
            })
            .collect();
        let content_hash = hash_rules(&rules, &conflicts);
        let version = format!("ids-{}-{}", compact_ts(created_at), &content_hash[..8]);
        Inventory {
            version,
            created_at,
            content_hash,
            rules,
            duplicates: dups.into_iter().collect(),
            conflicts,
        }
    }

    /// SID → keys index (a SID may exist in several sources).
    pub fn sid_index(&self) -> BTreeMap<u32, Vec<RuleKey>> {
        let mut m: BTreeMap<u32, Vec<RuleKey>> = BTreeMap::new();
        for r in &self.rules {
            m.entry(r.sid).or_default().push(r.key());
        }
        m
    }

    /// Builds an inventory from parsed rule files.
    pub fn from_rule_files(files: &[RuleFile], created_at: UtcTimestamp) -> Inventory {
        Inventory::build(
            files.iter().flat_map(|f| {
                f.rules
                    .iter()
                    .map(move |(o, r)| InventoryRule::from_parsed(o, r, &f.file_name))
            }),
            created_at,
        )
    }

    /// File name under the state directory: `ids_inventory_<ts>.json`.
    pub fn file_name(&self) -> String {
        format!("ids_inventory_{}.json", compact_ts(self.created_at))
    }

    /// Looks up a rule.
    pub fn get(&self, key: &RuleKey) -> Option<&InventoryRule> {
        self.rules
            .binary_search_by(|r| r.source.cmp(&key.source).then(r.sid.cmp(&key.sid)))
            .ok()
            .map(|i| &self.rules[i])
    }

    /// Every key with the given SID (a SID may exist in several sources).
    pub fn keys_for_sid(&self, sid: u32) -> Vec<RuleKey> {
        self.rules
            .iter()
            .filter(|r| r.sid == sid)
            .map(InventoryRule::key)
            .collect()
    }

    /// Rule counts per source.
    pub fn counts_by_source(&self) -> BTreeMap<String, u64> {
        let mut m = BTreeMap::new();
        for r in &self.rules {
            *m.entry(r.source.key()).or_insert(0) += 1;
        }
        m
    }

    /// Enabled-rule counts per classtype (`unclassified` when absent), for
    /// the initial activation review.
    pub fn counts_by_classtype(&self) -> BTreeMap<String, u64> {
        let mut m = BTreeMap::new();
        for r in self.rules.iter().filter(|r| r.enabled) {
            *m.entry(r.classtype.clone().unwrap_or_else(|| "unclassified".into()))
                .or_insert(0) += 1;
        }
        m
    }

    /// Serializes to pretty JSON.
    pub fn to_json(&self) -> Result<String, InventoryError> {
        serde_json::to_string_pretty(self).map_err(|e| InventoryError::Json(e.to_string()))
    }

    /// Parses and verifies the content hash.
    pub fn from_json(text: &str) -> Result<Inventory, InventoryError> {
        let inv: Inventory =
            serde_json::from_str(text).map_err(|e| InventoryError::Json(e.to_string()))?;
        if hash_rules(&inv.rules, &inv.conflicts) != inv.content_hash {
            return Err(InventoryError::Hash(inv.version));
        }
        Ok(inv)
    }
}

/// Action stored in `ids_rule_policy.action`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    /// Alert only.
    Alert,
    /// Drop (IPS only, approved).
    Drop,
}

impl PolicyAction {
    /// Column text.
    pub fn as_str(self) -> &'static str {
        match self {
            PolicyAction::Alert => "alert",
            PolicyAction::Drop => "drop",
        }
    }
}

/// One `ids_rule_policy` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulePolicyRecord {
    /// Source.
    pub source: RuleOrigin,
    /// Signature ID.
    pub sid: u32,
    /// Revision the decision applies to.
    pub rev: u32,
    /// Reviewed by an operator.
    pub reviewed: bool,
    /// Approved action.
    pub action: PolicyAction,
    /// Approving operator.
    pub approved_by: Option<String>,
    /// Approval time.
    pub approved_at: Option<UtcTimestamp>,
    /// Policy scope text (see [`crate::approvals::PolicyScope`]).
    pub scope: Option<String>,
}

impl RulePolicyRecord {
    /// Key of the record.
    pub fn key(&self) -> RuleKey {
        RuleKey::new(self.source.clone(), self.sid)
    }

    /// An unreviewed alert record for `rule`.
    pub fn unreviewed(rule: &InventoryRule) -> RulePolicyRecord {
        RulePolicyRecord {
            source: rule.source.clone(),
            sid: rule.sid,
            rev: rule.rev,
            reviewed: false,
            action: PolicyAction::Alert,
            approved_by: None,
            approved_at: None,
            scope: None,
        }
    }
}

/// How a rule present in both inventories changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ChangeKind {
    /// Revision or detection body changed; `msg` and `classtype` did not.
    ContentOnly {
        /// Previous revision.
        old_rev: u32,
        /// New revision.
        new_rev: u32,
    },
    /// `msg` or `classtype` changed, or the change cannot be verified.
    IdentityChanged {
        /// Previous revision.
        old_rev: u32,
        /// New revision.
        new_rev: u32,
        /// Message changed.
        msg_changed: bool,
        /// Classtype changed.
        classtype_changed: bool,
        /// The previous metadata was not available (no stored inventory).
        unverifiable: bool,
    },
}

/// One changed rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleChange {
    /// Rule.
    pub key: RuleKey,
    /// Kind of change.
    pub kind: ChangeKind,
}

/// Inventory diff.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InventoryDiff {
    /// Rules never seen before.
    pub new: Vec<RuleKey>,
    /// Changed rules.
    pub changed: Vec<RuleChange>,
    /// Rules in the previous inventory or the policy but absent now.
    pub removed: Vec<RuleKey>,
    /// Unchanged rule count.
    pub unchanged: usize,
}

/// Diffs `current` against the `previous` inventory and the stored
/// policy. Without a previous inventory, a policy row whose revision
/// differs is treated as an unverifiable identity change (conservative).
pub fn diff(
    previous: Option<&Inventory>,
    current: &Inventory,
    policy: &[RulePolicyRecord],
) -> InventoryDiff {
    let policy_map: BTreeMap<RuleKey, &RulePolicyRecord> =
        policy.iter().map(|p| (p.key(), p)).collect();
    let mut out = InventoryDiff::default();
    for rule in &current.rules {
        let key = rule.key();
        let prev = previous.and_then(|p| p.get(&key));
        let rec = policy_map.get(&key);
        match (prev, rec) {
            (None, None) => out.new.push(key),
            (Some(p), _) => {
                let msg_changed = p.msg != rule.msg;
                let classtype_changed = p.classtype != rule.classtype;
                // The policy row may lag behind the previous inventory.
                let old_rev = rec.map_or(p.rev, |r| r.rev);
                if msg_changed || classtype_changed {
                    out.changed.push(RuleChange {
                        key,
                        kind: ChangeKind::IdentityChanged {
                            old_rev,
                            new_rev: rule.rev,
                            msg_changed,
                            classtype_changed,
                            unverifiable: false,
                        },
                    });
                } else if old_rev != rule.rev || p.body_hash != rule.body_hash {
                    out.changed.push(RuleChange {
                        key,
                        kind: ChangeKind::ContentOnly {
                            old_rev,
                            new_rev: rule.rev,
                        },
                    });
                } else {
                    out.unchanged += 1;
                }
            }
            (None, Some(r)) => {
                if r.rev == rule.rev {
                    out.unchanged += 1;
                } else {
                    out.changed.push(RuleChange {
                        key,
                        kind: ChangeKind::IdentityChanged {
                            old_rev: r.rev,
                            new_rev: rule.rev,
                            msg_changed: false,
                            classtype_changed: false,
                            unverifiable: true,
                        },
                    });
                }
            }
        }
    }
    let mut removed: BTreeSet<RuleKey> = BTreeSet::new();
    if let Some(p) = previous {
        removed.extend(
            p.rules
                .iter()
                .map(InventoryRule::key)
                .filter(|k| current.get(k).is_none()),
        );
    }
    removed.extend(
        policy_map
            .keys()
            .filter(|k| current.get(k).is_none())
            .cloned(),
    );
    out.removed = removed.into_iter().collect();
    out
}

/// Why a rule is in the review queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewReason {
    /// New rule.
    New,
    /// `msg` or `classtype` changed with the revision.
    IdentityChanged,
    /// The change could not be verified (no stored inventory).
    Unverifiable,
    /// The key is delivered by more than one rule file.
    SourceConflict,
}

/// A review-queue entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewItem {
    /// Rule.
    pub key: RuleKey,
    /// Reason.
    pub reason: ReviewReason,
    /// True if an approved drop was reverted to alert by this update.
    pub reverted_drop: bool,
}

/// `ids_rule_policy` changes produced by [`reconcile`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PolicyUpdate {
    /// Rows to insert or replace.
    pub upserts: Vec<RulePolicyRecord>,
    /// Rules no longer in the inventory (the controller may delete the
    /// rows; they never render).
    pub removed: Vec<RuleKey>,
    /// Review queue.
    pub review_queue: Vec<ReviewItem>,
}

/// Applies a diff to the policy (design 14.2).
pub fn reconcile(
    policy: &[RulePolicyRecord],
    diff: &InventoryDiff,
    current: &Inventory,
) -> PolicyUpdate {
    let policy_map: BTreeMap<RuleKey, &RulePolicyRecord> =
        policy.iter().map(|p| (p.key(), p)).collect();
    let mut out = PolicyUpdate {
        removed: diff.removed.clone(),
        ..PolicyUpdate::default()
    };
    for key in &diff.new {
        if let Some(rule) = current.get(key) {
            out.upserts.push(RulePolicyRecord::unreviewed(rule));
            out.review_queue.push(ReviewItem {
                key: key.clone(),
                reason: ReviewReason::New,
                reverted_drop: false,
            });
        }
    }
    for ch in &diff.changed {
        let Some(rule) = current.get(&ch.key) else {
            continue;
        };
        let existing = policy_map.get(&ch.key).copied();
        match &ch.kind {
            ChangeKind::ContentOnly { .. } => {
                let rec = match existing {
                    Some(r) => RulePolicyRecord {
                        rev: rule.rev,
                        ..r.clone()
                    },
                    None => RulePolicyRecord::unreviewed(rule),
                };
                if !rec.reviewed {
                    out.review_queue.push(ReviewItem {
                        key: ch.key.clone(),
                        reason: ReviewReason::New,
                        reverted_drop: false,
                    });
                }
                out.upserts.push(rec);
            }
            ChangeKind::IdentityChanged { unverifiable, .. } => {
                let reverted_drop =
                    existing.is_some_and(|r| r.reviewed && r.action == PolicyAction::Drop);
                out.upserts.push(RulePolicyRecord {
                    scope: existing.and_then(|r| r.scope.clone()),
                    ..RulePolicyRecord::unreviewed(rule)
                });
                out.review_queue.push(ReviewItem {
                    key: ch.key.clone(),
                    reason: if *unverifiable {
                        ReviewReason::Unverifiable
                    } else {
                        ReviewReason::IdentityChanged
                    },
                    reverted_drop,
                });
            }
        }
    }
    for c in &current.conflicts {
        if !out
            .review_queue
            .iter()
            .any(|q| q.key == c.key && q.reason == ReviewReason::SourceConflict)
        {
            let reverted_drop = policy_map
                .get(&c.key)
                .is_some_and(|r| r.reviewed && r.action == PolicyAction::Drop);
            out.review_queue.push(ReviewItem {
                key: c.key.clone(),
                reason: ReviewReason::SourceConflict,
                reverted_drop,
            });
        }
    }
    out
}

/// Builds the `GET /ids/inventory` response from the inventory and the
/// effective decisions (see [`crate::approvals::decide_all`]).
pub fn to_api(
    inv: &Inventory,
    mode: IdsMode,
    decisions: &crate::approvals::PolicyDecisions,
    review_queue: &[ReviewItem],
) -> IdsInventory {
    let pending: BTreeSet<&RuleKey> = review_queue.iter().map(|r| &r.key).collect();
    let rules: Vec<IdsRuleEntry> = inv
        .rules
        .iter()
        .map(|r| {
            let key = r.key();
            let action = match decisions.action(&key) {
                crate::approvals::EffectiveAction::Drop => IdsRuleAction::Drop,
                crate::approvals::EffectiveAction::Alert => IdsRuleAction::Alert,
                crate::approvals::EffectiveAction::Disabled => IdsRuleAction::Disable,
            };
            IdsRuleEntry {
                sid: r.sid,
                rev: r.rev,
                ruleset: r.source.key(),
                msg: r.msg.clone(),
                action,
                pending_review: pending.contains(&key),
            }
        })
        .collect();
    let pending_review =
        u32::try_from(rules.iter().filter(|r| r.pending_review).count()).unwrap_or(u32::MAX);
    IdsInventory {
        mode,
        version: inv.version.clone(),
        rules,
        pending_review,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{inv_rule, ts};

    #[test]
    fn build_sorts_dedupes_and_versions() {
        let mut older = inv_rule(RuleOrigin::EtOpen, 2, 1, "b", Some("c"));
        older.file = "first".into();
        let newer = inv_rule(RuleOrigin::EtOpen, 2, 3, "b", Some("c"));
        let tie = inv_rule(RuleOrigin::EtOpen, 2, 3, "tie", Some("c"));
        let inv = Inventory::build(
            vec![
                older,
                inv_rule(RuleOrigin::AbuseChSslbl, 9, 1, "s", None),
                newer,
                tie,
                inv_rule(RuleOrigin::EtOpen, 1, 1, "a", None),
            ],
            ts(),
        );
        assert_eq!(inv.rules.len(), 3);
        assert_eq!(inv.rules[0].sid, 1);
        assert_eq!(
            inv.get(&RuleKey::new(RuleOrigin::EtOpen, 2)).map(|r| r.rev),
            Some(3)
        );
        assert_eq!(
            inv.get(&RuleKey::new(RuleOrigin::EtOpen, 2))
                .map(|r| r.msg.as_str()),
            Some("b")
        );
        assert_eq!(inv.duplicates, vec![RuleKey::new(RuleOrigin::EtOpen, 2)]);
        assert!(inv.version.starts_with("ids-20261213T101542Z-"));
        assert_eq!(inv.file_name(), "ids_inventory_20261213T101542Z.json");
        assert_eq!(inv.counts_by_source().get("et_open"), Some(&2));
        assert_eq!(inv.counts_by_classtype().get("unclassified"), Some(&2));
        assert_eq!(
            inv.keys_for_sid(9),
            vec![RuleKey::new(RuleOrigin::AbuseChSslbl, 9)]
        );
        assert!(inv.get(&RuleKey::new(RuleOrigin::VopTest, 1)).is_none());
        assert_eq!(RuleKey::new(RuleOrigin::EtOpen, 5).to_string(), "et_open:5");
        assert_eq!(inv.conflicts.len(), 1, "older came from another file");
        assert_eq!(inv.conflicts[0].files.len(), 2);
        assert_eq!(inv.sid_index().get(&2).map(Vec::len), Some(1));
    }

    #[test]
    fn cross_file_collisions_are_conflicts() {
        let mut et = inv_rule(RuleOrigin::EtOpen, 7, 1, "ET real", Some("c"));
        et.file = "emerging-malware.rules".into();
        let mut spoof = inv_rule(RuleOrigin::EtOpen, 7, 9, "ET real", Some("c"));
        spoof.file = "emerging-zzz.rules".into();
        let same_file = inv_rule(RuleOrigin::EtOpen, 8, 1, "x", None);
        let inv = Inventory::build(vec![et.clone(), spoof, same_file.clone(), same_file], ts());
        assert_eq!(inv.duplicates.len(), 2);
        assert_eq!(
            inv.conflicts,
            vec![RuleConflict {
                key: et.key(),
                files: vec!["emerging-malware.rules".into(), "emerging-zzz.rules".into()]
            }]
        );
        let back = Inventory::from_json(&inv.to_json().expect("json")).expect("parse");
        assert_eq!(back, inv);
        let policy = vec![approved_drop(&et)];
        let up = reconcile(&policy, &InventoryDiff::default(), &inv);
        assert_eq!(up.review_queue.len(), 1);
        assert_eq!(up.review_queue[0].reason, ReviewReason::SourceConflict);
        assert!(up.review_queue[0].reverted_drop);
    }

    #[test]
    fn json_round_trip_and_hash_check() {
        let inv = Inventory::build(vec![inv_rule(RuleOrigin::EtOpen, 1, 1, "a", None)], ts());
        let text = inv.to_json().expect("json");
        assert_eq!(Inventory::from_json(&text).expect("parse"), inv);
        let tampered = text.replace("\"msg\": \"a\"", "\"msg\": \"z\"");
        assert!(matches!(
            Inventory::from_json(&tampered),
            Err(InventoryError::Hash(_))
        ));
        assert!(matches!(
            Inventory::from_json("{"),
            Err(InventoryError::Json(_))
        ));
    }

    fn approved_drop(r: &InventoryRule) -> RulePolicyRecord {
        RulePolicyRecord {
            reviewed: true,
            action: PolicyAction::Drop,
            approved_by: Some("op".into()),
            approved_at: Some(ts()),
            scope: Some("all".into()),
            ..RulePolicyRecord::unreviewed(r)
        }
    }

    #[test]
    fn diff_and_reconcile() {
        let a1 = inv_rule(RuleOrigin::EtOpen, 1, 1, "a", Some("trojan-activity"));
        let b1 = inv_rule(RuleOrigin::EtOpen, 2, 1, "b", Some("trojan-activity"));
        let c1 = inv_rule(RuleOrigin::EtOpen, 3, 1, "c", None);
        let gone = inv_rule(RuleOrigin::EtOpen, 4, 1, "gone", None);
        let same = inv_rule(RuleOrigin::EtOpen, 6, 1, "same", None);
        let prev = Inventory::build(
            vec![
                a1.clone(),
                b1.clone(),
                c1.clone(),
                gone.clone(),
                same.clone(),
            ],
            ts(),
        );
        let policy = vec![
            approved_drop(&a1),
            approved_drop(&b1),
            RulePolicyRecord::unreviewed(&c1),
            approved_drop(&gone),
        ];

        // a: content-only (rev bump), b: classtype changed, c: body changed same rev, d: new.
        let mut a2 = a1.clone();
        a2.rev = 2;
        let mut b2 = b1.clone();
        b2.rev = 2;
        b2.classtype = Some("policy-violation".into());
        let mut c2 = c1.clone();
        c2.body_hash = "different".into();
        let d = inv_rule(RuleOrigin::AbuseChUrlhaus, 5, 1, "d", None);
        let cur = Inventory::build(vec![a2, b2, c2, d, same], ts());

        let df = diff(Some(&prev), &cur, &policy);
        assert_eq!(df.new, vec![RuleKey::new(RuleOrigin::AbuseChUrlhaus, 5)]);
        assert_eq!(df.removed, vec![RuleKey::new(RuleOrigin::EtOpen, 4)]);
        assert_eq!(df.unchanged, 1);
        assert_eq!(df.changed.len(), 3);
        assert_eq!(
            df.changed[0].kind,
            ChangeKind::ContentOnly {
                old_rev: 1,
                new_rev: 2
            }
        );
        assert!(matches!(
            df.changed[1].kind,
            ChangeKind::IdentityChanged {
                classtype_changed: true,
                msg_changed: false,
                unverifiable: false,
                ..
            }
        ));
        assert_eq!(
            df.changed[2].kind,
            ChangeKind::ContentOnly {
                old_rev: 1,
                new_rev: 1
            }
        );

        let up = reconcile(&policy, &df, &cur);
        assert_eq!(up.removed, df.removed);
        let get = |sid: u32| {
            up.upserts
                .iter()
                .find(|r| r.sid == sid)
                .cloned()
                .expect("upsert")
        };
        let a = get(1);
        assert_eq!((a.rev, a.reviewed, a.action), (2, true, PolicyAction::Drop));
        assert_eq!(a.approved_by.as_deref(), Some("op"));
        let b = get(2);
        assert_eq!(
            (b.rev, b.reviewed, b.action),
            (2, false, PolicyAction::Alert)
        );
        assert_eq!(b.approved_by, None);
        assert_eq!(b.scope.as_deref(), Some("all"));
        let c = get(3);
        assert!(!c.reviewed);
        let d = get(5);
        assert!(!d.reviewed);
        assert_eq!(d.action, PolicyAction::Alert);
        let reasons: Vec<(u32, ReviewReason, bool)> = up
            .review_queue
            .iter()
            .map(|q| (q.key.sid, q.reason, q.reverted_drop))
            .collect();
        assert_eq!(
            reasons,
            vec![
                (5, ReviewReason::New, false),
                (2, ReviewReason::IdentityChanged, true),
                (3, ReviewReason::New, false)
            ]
        );
    }

    #[test]
    fn diff_without_previous_inventory_is_conservative() {
        let r1 = inv_rule(RuleOrigin::EtOpen, 1, 1, "a", None);
        let r2 = inv_rule(RuleOrigin::EtOpen, 2, 1, "b", None);
        let policy = vec![approved_drop(&r1), approved_drop(&r2)];
        let mut r2b = r2.clone();
        r2b.rev = 5;
        let cur = Inventory::build(vec![r1, r2b], ts());
        let df = diff(None, &cur, &policy);
        assert_eq!(df.unchanged, 1);
        assert!(matches!(
            df.changed[0].kind,
            ChangeKind::IdentityChanged {
                unverifiable: true,
                old_rev: 1,
                new_rev: 5,
                ..
            }
        ));
        let up = reconcile(&policy, &df, &cur);
        assert_eq!(up.review_queue[0].reason, ReviewReason::Unverifiable);
        assert!(up.review_queue[0].reverted_drop);
        assert!(!up.upserts[0].reviewed);
    }

    #[test]
    fn reconcile_content_only_without_policy_row_and_missing_rules() {
        let r = inv_rule(RuleOrigin::EtOpen, 1, 2, "a", None);
        let cur = Inventory::build(vec![r.clone()], ts());
        let df = InventoryDiff {
            new: vec![RuleKey::new(RuleOrigin::EtOpen, 99)],
            changed: vec![
                RuleChange {
                    key: r.key(),
                    kind: ChangeKind::ContentOnly {
                        old_rev: 1,
                        new_rev: 2,
                    },
                },
                RuleChange {
                    key: RuleKey::new(RuleOrigin::EtOpen, 98),
                    kind: ChangeKind::ContentOnly {
                        old_rev: 1,
                        new_rev: 2,
                    },
                },
            ],
            removed: vec![],
            unchanged: 0,
        };
        let up = reconcile(&[], &df, &cur);
        assert_eq!(up.upserts.len(), 1);
        assert!(!up.upserts[0].reviewed);
        assert_eq!(up.review_queue.len(), 1);
        assert_eq!(PolicyAction::Drop.as_str(), "drop");
        assert_eq!(PolicyAction::Alert.as_str(), "alert");
    }
}
