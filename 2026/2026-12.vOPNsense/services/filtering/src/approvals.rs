//! Requirements: SEC-001, SEC-002, SEC-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42f01c14-cf03-4b9c-ae18-517ecb8818ef
//!
//! Effective action computation (design 14.2):
//!
//! * an unreviewed rule alerts, in IDS and IPS mode alike;
//! * an approved `drop` becomes `drop` only in IPS mode, only while the
//!   `(source, sid)` and revision recorded in `ids_rule_policy` match the
//!   inventory (content-only updates are carried forward by
//!   [`crate::inventory::reconcile`]), only with a recorded approver, and
//!   only while the approval scope covers the instance being rendered;
//! * an IDS-rule exception that disables the rule wins over everything.
//!
//! Switching to IPS therefore enforces exactly the approved drop set and
//! never converts unreviewed rules to blocking (SEC-002).
//!
//! [`apply_review`] turns an operator review (`POST /ids/rules/review`)
//! into `ids_rule_policy` rows.

use crate::inventory::{Inventory, InventoryRule, PolicyAction, RuleKey, RulePolicyRecord};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use vop_contracts::api::{IdsRuleAction, IdsRuleReview};
use vop_domain::config::IdsMode;
use vop_domain::units::UtcTimestamp;

/// Suricata instance an approval applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyScope {
    /// Network Suricata on routed interfaces.
    Network,
    /// Payload Suricata over decrypted content.
    Payload,
}

impl PolicyScope {
    /// Scope keyword.
    pub fn as_str(self) -> &'static str {
        match self {
            PolicyScope::Network => "network",
            PolicyScope::Payload => "payload",
        }
    }

    /// True if the stored scope text (`all`, `network`, `payload` or a
    /// comma-separated list) covers `self`. A missing scope covers nothing.
    pub fn covered_by(self, scope: Option<&str>) -> bool {
        scope.is_some_and(|s| {
            s.split(',')
                .map(str::trim)
                .any(|t| t == "all" || t == self.as_str())
        })
    }
}

/// Final action of a rule in one instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectiveAction {
    /// Alert only.
    Alert,
    /// Drop / block.
    Drop,
    /// Disabled by an exception.
    Disabled,
}

impl EffectiveAction {
    /// Keyword (`alert`, `drop`, `disabled`).
    pub fn as_str(self) -> &'static str {
        match self {
            EffectiveAction::Alert => "alert",
            EffectiveAction::Drop => "drop",
            EffectiveAction::Disabled => "disabled",
        }
    }
}

/// Why the effective action was chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionReason {
    /// No reviewed policy row.
    Unreviewed,
    /// Reviewed and approved as alert.
    ReviewedAlert,
    /// Approved drop, enforced (IPS).
    ApprovedDrop,
    /// Approved drop, but the mode is IDS.
    ApprovedDropInactiveIdsMode,
    /// The approved revision differs from the inventory.
    RevisionMismatch,
    /// The approval scope does not cover this instance.
    ScopeMismatch,
    /// Reviewed drop without an approver record.
    MissingApprover,
    /// Disabled by an IDS rule exception.
    DisabledByException,
    /// The key is delivered by more than one rule file; an approved drop
    /// is withheld until the conflict is resolved.
    SourceConflict,
}

/// Effective decision for one rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    /// Rule.
    pub key: RuleKey,
    /// Revision of the inventory rule.
    pub rev: u32,
    /// Effective action.
    pub action: EffectiveAction,
    /// Reason.
    pub reason: DecisionReason,
}

/// Context of an effective-action computation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyContext {
    /// Configured mode.
    pub mode: IdsMode,
    /// Instance being rendered.
    pub scope: PolicyScope,
}

/// Computes the effective action of one rule.
pub fn effective_action(
    rule: &InventoryRule,
    record: Option<&RulePolicyRecord>,
    ctx: PolicyContext,
    disabled: &BTreeSet<RuleKey>,
) -> Decision {
    let key = rule.key();
    let (action, reason) = if disabled.contains(&key) {
        (
            EffectiveAction::Disabled,
            DecisionReason::DisabledByException,
        )
    } else {
        match record.filter(|r| r.reviewed && r.source == rule.source && r.sid == rule.sid) {
            None => (EffectiveAction::Alert, DecisionReason::Unreviewed),
            Some(r) if r.action == PolicyAction::Alert => {
                (EffectiveAction::Alert, DecisionReason::ReviewedAlert)
            }
            Some(r) if r.rev != rule.rev => {
                (EffectiveAction::Alert, DecisionReason::RevisionMismatch)
            }
            Some(r)
                if r.approved_by.as_deref().is_none_or(str::is_empty)
                    || r.approved_at.is_none() =>
            {
                (EffectiveAction::Alert, DecisionReason::MissingApprover)
            }
            Some(r) if !ctx.scope.covered_by(r.scope.as_deref()) => {
                (EffectiveAction::Alert, DecisionReason::ScopeMismatch)
            }
            Some(_) => match ctx.mode {
                IdsMode::Ips => (EffectiveAction::Drop, DecisionReason::ApprovedDrop),
                IdsMode::Ids => (
                    EffectiveAction::Alert,
                    DecisionReason::ApprovedDropInactiveIdsMode,
                ),
            },
        }
    };
    Decision {
        key,
        rev: rule.rev,
        action,
        reason,
    }
}

impl Decision {
    /// True if an operator review explicitly selected this rule (approved
    /// alert or drop, whether or not the drop is active in this mode). A
    /// rule the source ships disabled (commented out) is enabled by such a
    /// review, identically in the network and the payload instance.
    pub fn operator_selected(&self) -> bool {
        matches!(
            self.reason,
            DecisionReason::ReviewedAlert
                | DecisionReason::ApprovedDrop
                | DecisionReason::ApprovedDropInactiveIdsMode
        )
    }
}

/// Decisions for a whole inventory, indexed by [`RuleKey`] so lookups are
/// O(log n) even for inventories of 100k rules.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(from = "PolicyDecisionsRepr", into = "PolicyDecisionsRepr")]
pub struct PolicyDecisions {
    decisions: Vec<Decision>,
    index: BTreeMap<RuleKey, usize>,
}

#[derive(Serialize, Deserialize)]
struct PolicyDecisionsRepr {
    decisions: Vec<Decision>,
}

impl From<PolicyDecisionsRepr> for PolicyDecisions {
    fn from(r: PolicyDecisionsRepr) -> Self {
        PolicyDecisions::new(r.decisions)
    }
}

impl From<PolicyDecisions> for PolicyDecisionsRepr {
    fn from(d: PolicyDecisions) -> Self {
        PolicyDecisionsRepr {
            decisions: d.decisions,
        }
    }
}

impl PartialEq for PolicyDecisions {
    fn eq(&self, other: &Self) -> bool {
        self.decisions == other.decisions
    }
}

impl Eq for PolicyDecisions {}

impl PolicyDecisions {
    /// Builds the indexed set. When a key appears twice the first decision
    /// wins (inventories never contain duplicate keys).
    pub fn new(decisions: Vec<Decision>) -> PolicyDecisions {
        let mut index = BTreeMap::new();
        for (i, d) in decisions.iter().enumerate() {
            index.entry(d.key.clone()).or_insert(i);
        }
        PolicyDecisions { decisions, index }
    }

    /// Every decision, in inventory order.
    pub fn decisions(&self) -> &[Decision] {
        &self.decisions
    }

    /// Effective action of `key` (rules not in the inventory alert).
    pub fn action(&self, key: &RuleKey) -> EffectiveAction {
        self.get(key).map_or(EffectiveAction::Alert, |d| d.action)
    }

    /// Decision for `key`.
    pub fn get(&self, key: &RuleKey) -> Option<&Decision> {
        self.index.get(key).and_then(|i| self.decisions.get(*i))
    }

    /// The enforced drop set.
    pub fn drop_set(&self) -> BTreeSet<RuleKey> {
        self.with_action(EffectiveAction::Drop)
    }

    /// Rules with the given action.
    pub fn with_action(&self, action: EffectiveAction) -> BTreeSet<RuleKey> {
        self.decisions
            .iter()
            .filter(|d| d.action == action)
            .map(|d| d.key.clone())
            .collect()
    }

    /// Counts per reason.
    pub fn counts_by_reason(&self) -> BTreeMap<String, u64> {
        let mut m = BTreeMap::new();
        for d in &self.decisions {
            let k = serde_json::to_value(d.reason)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            *m.entry(k).or_insert(0) += 1;
        }
        m
    }
}

/// Computes decisions for every rule of the inventory. A key listed in
/// [`Inventory::conflicts`] (the same `(source, sid)` delivered by two
/// different files) never drops: it alerts with
/// [`DecisionReason::SourceConflict`] until the conflict is resolved.
pub fn decide_all(
    inv: &Inventory,
    policy: &[RulePolicyRecord],
    ctx: PolicyContext,
    disabled: &BTreeSet<RuleKey>,
) -> PolicyDecisions {
    let map: BTreeMap<RuleKey, &RulePolicyRecord> = policy.iter().map(|p| (p.key(), p)).collect();
    let conflicted: BTreeSet<&RuleKey> = inv.conflicts.iter().map(|c| &c.key).collect();
    PolicyDecisions::new(
        inv.rules
            .iter()
            .map(|r| {
                let mut d = effective_action(r, map.get(&r.key()).copied(), ctx, disabled);
                if conflicted.contains(&d.key) && d.action == EffectiveAction::Drop {
                    d.action = EffectiveAction::Alert;
                    d.reason = DecisionReason::SourceConflict;
                }
                d
            })
            .collect(),
    )
}

/// Review errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReviewError {
    /// The review targets another inventory version.
    #[error("review is for inventory {reviewed}, current is {current}")]
    StaleVersion {
        /// Reviewed version.
        reviewed: String,
        /// Current version.
        current: String,
    },
    /// The SID is not in the inventory.
    #[error("sid {0} is not in the inventory")]
    UnknownSid(u32),
    /// The SID exists in several sources; the review cannot tell which.
    #[error("sid {0} exists in several rule sources")]
    AmbiguousSid(u32),
    /// The approver name is empty.
    #[error("an approving operator is required")]
    MissingApprover,
    /// The scope is empty.
    #[error("an approval scope is required")]
    MissingScope,
}

/// Result of applying a review.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReviewOutcome {
    /// Rows to upsert into `ids_rule_policy`.
    pub records: Vec<RulePolicyRecord>,
    /// Rules the operator asked to disable. A disable is an IDS-rule
    /// exception (SEC-004: author, time, reason), so the controller creates
    /// an exception for each instead of storing it in `ids_rule_policy`.
    pub disable_requests: Vec<RuleKey>,
}

/// Applies an operator review to the inventory it was made against.
/// `scopes` is the instance set the approval covers (normally both).
pub fn apply_review(
    review: &IdsRuleReview,
    inv: &Inventory,
    approver: &str,
    at: UtcTimestamp,
    scopes: &[PolicyScope],
) -> Result<ReviewOutcome, ReviewError> {
    if review.version != inv.version {
        return Err(ReviewError::StaleVersion {
            reviewed: review.version.clone(),
            current: inv.version.clone(),
        });
    }
    if approver.trim().is_empty() {
        return Err(ReviewError::MissingApprover);
    }
    if scopes.is_empty() {
        return Err(ReviewError::MissingScope);
    }
    let mut sc: Vec<&str> = scopes.iter().map(|s| s.as_str()).collect();
    sc.sort_unstable();
    sc.dedup();
    let scope = sc.join(",");
    let mut out = ReviewOutcome::default();
    let by_sid = inv.sid_index();
    for d in &review.decisions {
        let keys = by_sid.get(&d.sid).map(Vec::as_slice).unwrap_or_default();
        let key = match keys {
            [] => return Err(ReviewError::UnknownSid(d.sid)),
            [k] => k.clone(),
            _ => return Err(ReviewError::AmbiguousSid(d.sid)),
        };
        let Some(rule) = inv.get(&key) else {
            return Err(ReviewError::UnknownSid(d.sid));
        };
        let action = match d.action {
            IdsRuleAction::Alert => PolicyAction::Alert,
            IdsRuleAction::Drop => PolicyAction::Drop,
            IdsRuleAction::Disable => {
                out.disable_requests.push(key);
                continue;
            }
        };
        out.records.push(RulePolicyRecord {
            source: rule.source.clone(),
            sid: rule.sid,
            rev: rule.rev,
            reviewed: true,
            action,
            approved_by: Some(approver.trim().to_owned()),
            approved_at: Some(at),
            scope: Some(scope.clone()),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::RuleOrigin;
    use crate::test_support::{inv_rule, ts};
    use vop_contracts::api::IdsRuleDecision;

    fn ctx(mode: IdsMode, scope: PolicyScope) -> PolicyContext {
        PolicyContext { mode, scope }
    }

    fn drop_rec(r: &InventoryRule, scope: &str) -> RulePolicyRecord {
        RulePolicyRecord {
            reviewed: true,
            action: PolicyAction::Drop,
            approved_by: Some("op".into()),
            approved_at: Some(ts()),
            scope: Some(scope.into()),
            ..RulePolicyRecord::unreviewed(r)
        }
    }

    #[test]
    fn unreviewed_never_drops_even_in_ips() {
        let mut r = inv_rule(RuleOrigin::EtOpen, 1, 1, "a", None);
        r.default_action = crate::rules::RuleAction::Drop;
        let none = BTreeSet::new();
        for mode in [IdsMode::Ids, IdsMode::Ips] {
            let d = effective_action(&r, None, ctx(mode, PolicyScope::Network), &none);
            assert_eq!(
                (d.action, d.reason),
                (EffectiveAction::Alert, DecisionReason::Unreviewed)
            );
            let rec = RulePolicyRecord {
                action: PolicyAction::Drop,
                ..RulePolicyRecord::unreviewed(&r)
            };
            let d = effective_action(&r, Some(&rec), ctx(mode, PolicyScope::Network), &none);
            assert_eq!(d.reason, DecisionReason::Unreviewed);
        }
    }

    #[test]
    fn approved_drop_requires_identity_scope_and_ips() {
        let r = inv_rule(RuleOrigin::EtOpen, 1, 4, "a", None);
        let none = BTreeSet::new();
        let ok = drop_rec(&r, "network,payload");
        let d = effective_action(
            &r,
            Some(&ok),
            ctx(IdsMode::Ips, PolicyScope::Network),
            &none,
        );
        assert_eq!(
            (d.action, d.reason),
            (EffectiveAction::Drop, DecisionReason::ApprovedDrop)
        );
        let d = effective_action(
            &r,
            Some(&ok),
            ctx(IdsMode::Ids, PolicyScope::Network),
            &none,
        );
        assert_eq!(
            (d.action, d.reason),
            (
                EffectiveAction::Alert,
                DecisionReason::ApprovedDropInactiveIdsMode
            )
        );

        let wrong_rev = RulePolicyRecord {
            rev: 3,
            ..ok.clone()
        };
        assert_eq!(
            effective_action(
                &r,
                Some(&wrong_rev),
                ctx(IdsMode::Ips, PolicyScope::Network),
                &none
            )
            .reason,
            DecisionReason::RevisionMismatch
        );
        let wrong_source = RulePolicyRecord {
            source: RuleOrigin::AbuseChSslbl,
            ..ok.clone()
        };
        assert_eq!(
            effective_action(
                &r,
                Some(&wrong_source),
                ctx(IdsMode::Ips, PolicyScope::Network),
                &none
            )
            .reason,
            DecisionReason::Unreviewed
        );
        let net_only = drop_rec(&r, "network");
        assert_eq!(
            effective_action(
                &r,
                Some(&net_only),
                ctx(IdsMode::Ips, PolicyScope::Payload),
                &none
            )
            .reason,
            DecisionReason::ScopeMismatch
        );
        let no_scope = RulePolicyRecord {
            scope: None,
            ..ok.clone()
        };
        assert_eq!(
            effective_action(
                &r,
                Some(&no_scope),
                ctx(IdsMode::Ips, PolicyScope::Network),
                &none
            )
            .reason,
            DecisionReason::ScopeMismatch
        );
        let all = drop_rec(&r, "all");
        assert_eq!(
            effective_action(
                &r,
                Some(&all),
                ctx(IdsMode::Ips, PolicyScope::Payload),
                &none
            )
            .action,
            EffectiveAction::Drop
        );
        let no_approver = RulePolicyRecord {
            approved_by: Some(String::new()),
            ..ok.clone()
        };
        assert_eq!(
            effective_action(
                &r,
                Some(&no_approver),
                ctx(IdsMode::Ips, PolicyScope::Network),
                &none
            )
            .reason,
            DecisionReason::MissingApprover
        );
        let no_time = RulePolicyRecord {
            approved_at: None,
            ..ok.clone()
        };
        assert_eq!(
            effective_action(
                &r,
                Some(&no_time),
                ctx(IdsMode::Ips, PolicyScope::Network),
                &none
            )
            .reason,
            DecisionReason::MissingApprover
        );
        let reviewed_alert = RulePolicyRecord {
            action: PolicyAction::Alert,
            ..ok.clone()
        };
        assert_eq!(
            effective_action(
                &r,
                Some(&reviewed_alert),
                ctx(IdsMode::Ips, PolicyScope::Network),
                &none
            )
            .reason,
            DecisionReason::ReviewedAlert
        );
        let disabled: BTreeSet<RuleKey> = [r.key()].into();
        let d = effective_action(
            &r,
            Some(&ok),
            ctx(IdsMode::Ips, PolicyScope::Network),
            &disabled,
        );
        assert_eq!(
            (d.action, d.reason),
            (
                EffectiveAction::Disabled,
                DecisionReason::DisabledByException
            )
        );
    }

    #[test]
    fn decide_all_and_queries() {
        let a = inv_rule(RuleOrigin::EtOpen, 1, 1, "a", None);
        let b = inv_rule(RuleOrigin::EtOpen, 2, 1, "b", None);
        let c = inv_rule(RuleOrigin::EtOpen, 3, 1, "c", None);
        let inv = Inventory::build(vec![a.clone(), b.clone(), c.clone()], ts());
        let policy = vec![drop_rec(&a, "all")];
        let disabled: BTreeSet<RuleKey> = [c.key()].into();
        let ips = decide_all(
            &inv,
            &policy,
            ctx(IdsMode::Ips, PolicyScope::Network),
            &disabled,
        );
        assert_eq!(ips.drop_set(), [a.key()].into());
        assert_eq!(ips.action(&b.key()), EffectiveAction::Alert);
        assert_eq!(ips.action(&c.key()), EffectiveAction::Disabled);
        assert_eq!(
            ips.action(&RuleKey::new(RuleOrigin::VopTest, 1)),
            EffectiveAction::Alert
        );
        let counts = ips.counts_by_reason();
        assert_eq!(counts.get("approved_drop"), Some(&1));
        assert_eq!(counts.get("unreviewed"), Some(&1));
        assert_eq!(counts.get("disabled_by_exception"), Some(&1));
        let ids = decide_all(
            &inv,
            &policy,
            ctx(IdsMode::Ids, PolicyScope::Network),
            &BTreeSet::new(),
        );
        assert!(ids.drop_set().is_empty(), "IDS mode never drops");
        assert_eq!(EffectiveAction::Disabled.as_str(), "disabled");
        assert_eq!(EffectiveAction::Drop.as_str(), "drop");
        assert_eq!(EffectiveAction::Alert.as_str(), "alert");
    }

    #[test]
    fn review_application() {
        let a = inv_rule(RuleOrigin::EtOpen, 1, 3, "a", None);
        let b = inv_rule(RuleOrigin::EtOpen, 2, 1, "b", None);
        let c = inv_rule(RuleOrigin::EtOpen, 3, 1, "c", None);
        let dup1 = inv_rule(RuleOrigin::EtOpen, 9, 1, "x", None);
        let dup2 = inv_rule(RuleOrigin::AbuseChSslbl, 9, 1, "y", None);
        let inv = Inventory::build(vec![a, b, c, dup1, dup2], ts());
        let review = |decisions: Vec<IdsRuleDecision>| IdsRuleReview {
            version: inv.version.clone(),
            decisions,
        };
        let scopes = [
            PolicyScope::Payload,
            PolicyScope::Network,
            PolicyScope::Network,
        ];
        let out = apply_review(
            &review(vec![
                IdsRuleDecision {
                    sid: 1,
                    action: IdsRuleAction::Drop,
                },
                IdsRuleDecision {
                    sid: 2,
                    action: IdsRuleAction::Alert,
                },
                IdsRuleDecision {
                    sid: 3,
                    action: IdsRuleAction::Disable,
                },
            ]),
            &inv,
            " op ",
            ts(),
            &scopes,
        )
        .expect("review");
        assert_eq!(out.records.len(), 2);
        assert_eq!(out.records[0].rev, 3);
        assert_eq!(out.records[0].action, PolicyAction::Drop);
        assert_eq!(out.records[0].scope.as_deref(), Some("network,payload"));
        assert_eq!(out.records[0].approved_by.as_deref(), Some("op"));
        assert_eq!(
            out.disable_requests,
            vec![RuleKey::new(RuleOrigin::EtOpen, 3)]
        );

        let policy = out.records.clone();
        let decided = decide_all(
            &inv,
            &policy,
            ctx(IdsMode::Ips, PolicyScope::Payload),
            &BTreeSet::new(),
        );
        assert_eq!(decided.drop_set().len(), 1);

        let stale = IdsRuleReview {
            version: "old".into(),
            decisions: vec![],
        };
        assert!(matches!(
            apply_review(&stale, &inv, "op", ts(), &scopes),
            Err(ReviewError::StaleVersion { .. })
        ));
        assert_eq!(
            apply_review(&review(vec![]), &inv, " ", ts(), &scopes),
            Err(ReviewError::MissingApprover)
        );
        assert_eq!(
            apply_review(&review(vec![]), &inv, "op", ts(), &[]),
            Err(ReviewError::MissingScope)
        );
        assert_eq!(
            apply_review(
                &review(vec![IdsRuleDecision {
                    sid: 77,
                    action: IdsRuleAction::Drop
                }]),
                &inv,
                "op",
                ts(),
                &scopes
            ),
            Err(ReviewError::UnknownSid(77))
        );
        assert_eq!(
            apply_review(
                &review(vec![IdsRuleDecision {
                    sid: 9,
                    action: IdsRuleAction::Drop
                }]),
                &inv,
                "op",
                ts(),
                &scopes
            ),
            Err(ReviewError::AmbiguousSid(9))
        );
        assert!(ReviewError::UnknownSid(77).to_string().contains("77"));
    }

    #[test]
    fn conflicted_keys_never_drop() {
        let mut a = inv_rule(RuleOrigin::EtOpen, 1, 1, "a", None);
        a.file = "emerging-a.rules".into();
        let mut b = a.clone();
        b.file = "emerging-b.rules".into();
        let inv = Inventory::build(vec![a.clone(), b], ts());
        let d = decide_all(
            &inv,
            &[drop_rec(&a, "all")],
            ctx(IdsMode::Ips, PolicyScope::Network),
            &BTreeSet::new(),
        );
        let got = d.get(&a.key()).expect("decision");
        assert_eq!(
            (got.action, got.reason),
            (EffectiveAction::Alert, DecisionReason::SourceConflict)
        );
        assert!(!got.operator_selected());
    }

    #[test]
    fn decisions_serde_and_selection() {
        let a = inv_rule(RuleOrigin::EtOpen, 1, 1, "a", None);
        let inv = Inventory::build(vec![a.clone()], ts());
        let d = decide_all(
            &inv,
            &[drop_rec(&a, "all")],
            ctx(IdsMode::Ids, PolicyScope::Network),
            &BTreeSet::new(),
        );
        assert!(d.decisions()[0].operator_selected());
        let json = serde_json::to_string(&d).expect("ser");
        let back: PolicyDecisions = serde_json::from_str(&json).expect("de");
        assert_eq!(back, d);
        assert_eq!(
            back.get(&a.key()).map(|x| x.reason),
            Some(DecisionReason::ApprovedDropInactiveIdsMode)
        );
        let dup = PolicyDecisions::new(vec![
            d.decisions()[0].clone(),
            Decision {
                rev: 9,
                ..d.decisions()[0].clone()
            },
        ]);
        assert_eq!(dup.get(&a.key()).map(|x| x.rev), Some(1));
    }

    #[test]
    fn large_inventory_lookups_are_fast() {
        let rules: Vec<InventoryRule> = (1..=100_000u32)
            .map(|sid| inv_rule(RuleOrigin::EtOpen, sid, 1, "m", None))
            .collect();
        let inv = Inventory::build(rules, ts());
        let policy: Vec<RulePolicyRecord> = inv
            .rules
            .iter()
            .step_by(10)
            .map(|r| drop_rec(r, "all"))
            .collect();
        let start = std::time::Instant::now();
        let d = decide_all(
            &inv,
            &policy,
            ctx(IdsMode::Ips, PolicyScope::Network),
            &BTreeSet::new(),
        );
        let ov = crate::ids_policy::overrides(&inv, &d);
        let api = crate::inventory::to_api(&inv, IdsMode::Ips, &d, &[]);
        let elapsed = start.elapsed();
        assert_eq!(ov.len(), 10_000);
        assert_eq!(api.rules.len(), 100_000);
        assert!(
            elapsed < std::time::Duration::from_secs(10),
            "took {elapsed:?}"
        );
    }

    #[test]
    fn scope_text() {
        assert!(PolicyScope::Network.covered_by(Some("all")));
        assert!(PolicyScope::Payload.covered_by(Some("network, payload")));
        assert!(!PolicyScope::Payload.covered_by(Some("network")));
        assert!(!PolicyScope::Network.covered_by(None));
    }
}
