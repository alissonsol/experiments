//! Requirements: PRE-004, PRE-005, UPD-001, UPD-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42537e15-a279-49f7-a1a8-78bb5f77b260
//! Security advisory assessment (design 11.3): source parsers/clients,
//! severity classification and the qualification gate.
//!
//! Rules:
//! * vendor-designated critical or an applicable CVSS base score ≥ 9.0 is
//!   **Critical**;
//! * a finding without severity evidence (no vendor severity, no score) is
//!   **Unassessed**, and so is a component without any successful, recent
//!   source check: missing evidence is never proof of safety;
//! * whether a finding blocks qualification is the shared domain rule
//!   `vop_domain::versions::Advisory::blocks_qualification_at` (unresolved
//!   applicable critical or unknown-severity findings, critical or
//!   unknown-severity findings whose applicability is unassessed, and any
//!   unresolved finding whose assessment evidence is missing or older than
//!   the evidence window); [`qualification_gate`] applies it to every
//!   advisory and adds the per-component source-check evidence; unresolved
//!   applicable critical findings on a live installation raise a critical
//!   alert ([`live_alerts`]).
//!
//! Sources: [`osv`] (OSV.dev querybatch, names and versions only),
//! [`ubuntu`] (`pro security-status --format json`), [`opnsense`]
//! (changelog security entries), [`freebsd`] (SA list and advisories),
//! [`vuxml`] (`pkg audit` results).

pub mod cvss;
pub mod freebsd;
pub mod opnsense;
pub mod osv;
pub mod ubuntu;
pub mod vuxml;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use vop_domain::UtcTimestamp;
use vop_domain::versions::{
    Advisory, AdvisorySeverity, AdvisorySource, Applicability, RemediationStatus,
};

/// An advisory plus the identifiers and text used for enrichment and
/// display; [`Finding::advisory`] is what the controller persists.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// The assessment record.
    pub advisory: Advisory,
    /// Aliases (CVE IDs, GHSA IDs, SA IDs).
    pub aliases: Vec<String>,
    /// One-line summary.
    pub summary: String,
}

/// Severity evidence for one identifier (from OSV, NVD or a vendor).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SeverityEvidence {
    /// Vendor severity.
    pub severity: AdvisorySeverity,
    /// CVSS base score.
    pub cvss: Option<f32>,
}

/// Fills missing severity/CVSS of `findings` from `evidence` keyed by
/// advisory ID or alias; the highest score and severity win.
pub fn enrich(findings: &mut [Finding], evidence: &BTreeMap<String, SeverityEvidence>) {
    for f in findings.iter_mut() {
        let keys = std::iter::once(&f.advisory.id).chain(f.aliases.iter());
        for k in keys {
            if let Some(e) = evidence.get(k) {
                if e.severity > f.advisory.severity {
                    f.advisory.severity = e.severity;
                }
                if let Some(s) = e.cvss
                    && f.advisory.cvss.is_none_or(|c| s > c)
                {
                    f.advisory.cvss = Some(s);
                }
            }
        }
    }
}

/// Severity class of a finding (PRE-004).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeverityClass {
    /// Vendor critical or CVSS ≥ 9.0.
    Critical,
    /// Severity known and below critical.
    NonCritical,
    /// No severity evidence.
    Unassessed,
}

/// Classifies the severity evidence of an advisory.
pub fn severity_class(a: &Advisory) -> SeverityClass {
    if a.severity == AdvisorySeverity::Critical
        || a.cvss.is_some_and(|c| c >= cvss::CRITICAL_THRESHOLD)
    {
        SeverityClass::Critical
    } else if a.severity == AdvisorySeverity::Unknown && a.cvss.is_none() {
        SeverityClass::Unassessed
    } else {
        SeverityClass::NonCritical
    }
}

/// Why a finding blocks qualification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockingReason {
    /// Unresolved applicable (or not yet assessed) critical advisory.
    UnresolvedCritical,
    /// Unresolved advisory without severity or applicability evidence.
    Unassessed,
    /// A component has no successful, recent advisory check.
    NoEvidence,
}

/// A finding that blocks qualification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlockingFinding {
    /// Component.
    pub component: String,
    /// Advisory ID (none for [`BlockingReason::NoEvidence`]).
    pub advisory_id: Option<String>,
    /// Reason.
    pub reason: BlockingReason,
    /// Remediation status of the advisory.
    pub remediation: Option<RemediationStatus>,
}

/// Evidence that a component was checked against advisory sources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentEvidence {
    /// Component name, as used in [`Advisory::component`].
    pub component: String,
    /// Installed version.
    pub version: String,
    /// Sources that answered successfully, with the check time.
    pub checked: Vec<(AdvisorySource, UtcTimestamp)>,
}

/// Result of the qualification gate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateResult {
    /// Findings that block qualification.
    pub blocking: Vec<BlockingFinding>,
    /// Applicable unresolved non-critical findings (shown, not blocking).
    pub non_blocking: Vec<String>,
}

impl GateResult {
    /// True when nothing blocks qualification.
    pub fn passes(&self) -> bool {
        self.blocking.is_empty()
    }
}

/// Default maximum age of advisory evidence: 7 days (the shared domain
/// window).
pub use vop_domain::versions::DEFAULT_MAX_EVIDENCE_AGE_MS;

/// Returns the blocking reason of one advisory at `now`, if any.
///
/// Whether it blocks is exactly the shared domain rule
/// [`Advisory::blocks_qualification_at`] (assessment evidence older than
/// `max_evidence_age_ms` counts as missing); this function only names the
/// reason: [`BlockingReason::UnresolvedCritical`] for an unresolved
/// critical finding, [`BlockingReason::Unassessed`] otherwise (unknown
/// severity, unassessed applicability or missing/stale evidence).
pub fn blocking_reason(
    a: &Advisory,
    now: UtcTimestamp,
    max_evidence_age_ms: i64,
) -> Option<BlockingReason> {
    a.blocks_qualification_at(now, max_evidence_age_ms)
        .then_some(if a.is_critical() && a.is_unresolved() {
            BlockingReason::UnresolvedCritical
        } else {
            BlockingReason::Unassessed
        })
}

/// The qualification gate (PRE-004, UPD-003): returns every blocking
/// finding for the deployed `components` given `advisories`.
pub fn qualification_gate(
    components: &[ComponentEvidence],
    advisories: &[Advisory],
    now: UtcTimestamp,
    max_evidence_age_ms: i64,
) -> GateResult {
    let mut blocking = Vec::new();
    for c in components {
        let fresh = c
            .checked
            .iter()
            .any(|(_, t)| now.as_millis().saturating_sub(t.as_millis()) <= max_evidence_age_ms);
        if !fresh {
            blocking.push(BlockingFinding {
                component: c.component.clone(),
                advisory_id: None,
                reason: BlockingReason::NoEvidence,
                remediation: None,
            });
        }
    }
    let mut non_blocking = Vec::new();
    for a in advisories {
        match blocking_reason(a, now, max_evidence_age_ms) {
            Some(reason) => blocking.push(BlockingFinding {
                component: a.component.clone(),
                advisory_id: Some(a.id.clone()),
                reason,
                remediation: Some(a.remediation),
            }),
            None => {
                if a.applicable != Applicability::NotApplicable && a.is_unresolved() {
                    non_blocking.push(a.id.clone());
                }
            }
        }
    }
    blocking.sort_by(|x, y| (&x.component, &x.advisory_id).cmp(&(&y.component, &y.advisory_id)));
    blocking.dedup();
    GateResult {
        blocking,
        non_blocking,
    }
}

/// A critical alert for a live installation (PRE-004).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CriticalAlert {
    /// Advisory ID.
    pub advisory_id: String,
    /// Component.
    pub component: String,
    /// Remediation status shown with the alert.
    pub remediation: RemediationStatus,
}

/// Critical alerts for unresolved critical findings that are applicable,
/// or not shown to be inapplicable, on a live installation (blocking under
/// the domain rule [`Advisory::blocks_qualification`]); any alert removes
/// the `qualified` badge.
pub fn live_alerts(advisories: &[Advisory]) -> Vec<CriticalAlert> {
    advisories
        .iter()
        .filter(|a| a.is_critical() && a.is_unresolved() && a.blocks_qualification())
        .map(|a| CriticalAlert {
            advisory_id: a.id.clone(),
            component: a.component.clone(),
            remediation: a.remediation,
        })
        .collect()
}

/// An operator's documented assessment of one advisory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OperatorAssessment {
    /// Applicability decided by the operator.
    pub applicable: Applicability,
    /// Severity, if the operator supplies vendor evidence.
    pub severity: Option<AdvisorySeverity>,
    /// CVSS, if the operator supplies vendor evidence.
    pub cvss: Option<f32>,
    /// Remediation status (e.g. `mitigated` by configuration).
    pub remediation: Option<RemediationStatus>,
}

/// Applies an operator assessment; `assessed_at` becomes `now`. Severity
/// can only be raised, never lowered below vendor evidence.
pub fn apply_assessment(a: &mut Advisory, assessment: &OperatorAssessment, now: UtcTimestamp) {
    a.applicable = assessment.applicable;
    if let Some(s) = assessment.severity
        && s > a.severity
    {
        a.severity = s;
    }
    if let Some(c) = assessment.cvss
        && a.cvss.is_none_or(|x| c > x)
    {
        a.cvss = Some(c);
    }
    if let Some(r) = assessment.remediation {
        a.remediation = r;
    }
    a.assessed_at = Some(now);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adv(
        id: &str,
        sev: AdvisorySeverity,
        cvss: Option<f32>,
        app: Applicability,
        rem: RemediationStatus,
    ) -> Advisory {
        Advisory {
            id: id.into(),
            source: AdvisorySource::Vuxml,
            component: "guest:squid".into(),
            severity: sev,
            cvss,
            applicable: app,
            affected_versions: "< 7.1_1".into(),
            remediation: rem,
            assessed_at: Some(UtcTimestamp(1)),
        }
    }

    use AdvisorySeverity as S;
    use Applicability as A;
    use RemediationStatus as R;

    #[test]
    fn classes() {
        assert_eq!(
            severity_class(&adv("a", S::Critical, None, A::Applicable, R::Unresolved)),
            SeverityClass::Critical
        );
        assert_eq!(
            severity_class(&adv("a", S::Low, Some(9.0), A::Applicable, R::Unresolved)),
            SeverityClass::Critical
        );
        assert_eq!(
            severity_class(&adv("a", S::High, Some(8.9), A::Applicable, R::Unresolved)),
            SeverityClass::NonCritical
        );
        assert_eq!(
            severity_class(&adv("a", S::Unknown, None, A::Applicable, R::Unresolved)),
            SeverityClass::Unassessed
        );
        assert_eq!(
            severity_class(&adv(
                "a",
                S::Unknown,
                Some(5.0),
                A::Applicable,
                R::Unresolved
            )),
            SeverityClass::NonCritical
        );
    }

    #[test]
    fn gate_blocks_and_passes() {
        let now = UtcTimestamp(10 * 86_400_000);
        let comps = vec![
            ComponentEvidence {
                component: "guest:squid".into(),
                version: "7.1".into(),
                checked: vec![(
                    AdvisorySource::Vuxml,
                    UtcTimestamp(now.as_millis() - 3_600_000),
                )],
            },
            ComponentEvidence {
                component: "guest:curl".into(),
                version: "8.17.0".into(),
                checked: vec![(AdvisorySource::Vuxml, UtcTimestamp(0))],
            },
            ComponentEvidence {
                component: "guest:none".into(),
                version: "1".into(),
                checked: vec![],
            },
        ];
        let mut advs = vec![
            adv("crit", S::Critical, None, A::Applicable, R::UpdateAvailable),
            adv(
                "crit-na",
                S::Critical,
                None,
                A::NotApplicable,
                R::Unresolved,
            ),
            adv("crit-fixed", S::Low, Some(9.8), A::Applicable, R::Resolved),
            adv(
                "crit-unassessed-app",
                S::Critical,
                None,
                A::Unassessed,
                R::Unresolved,
            ),
            adv("unknown", S::Unknown, None, A::Applicable, R::Unresolved),
            adv("medium", S::Medium, Some(5.0), A::Applicable, R::Unresolved),
            adv("mitigated", S::Unknown, None, A::Applicable, R::Mitigated),
            {
                let mut a = adv("no-time", S::High, None, A::Applicable, R::Unresolved);
                a.assessed_at = None;
                a
            },
        ];
        // Assessed an hour ago (within the evidence window) ...
        let fresh = UtcTimestamp(now.as_millis() - 3_600_000);
        advs.iter_mut()
            .filter(|a| a.assessed_at.is_some())
            .for_each(|a| a.assessed_at = Some(fresh));
        // ... except one whose "not applicable" assessment is stale.
        let mut stale = adv("stale-na", S::Low, None, A::NotApplicable, R::Unresolved);
        stale.assessed_at = Some(UtcTimestamp(
            now.as_millis() - DEFAULT_MAX_EVIDENCE_AGE_MS - 1,
        ));
        advs.push(stale);
        let g = qualification_gate(&comps, &advs, now, DEFAULT_MAX_EVIDENCE_AGE_MS);
        assert!(!g.passes());
        let ids: Vec<(Option<&str>, BlockingReason)> = g
            .blocking
            .iter()
            .map(|b| (b.advisory_id.as_deref(), b.reason))
            .collect();
        assert!(ids.contains(&(Some("crit"), BlockingReason::UnresolvedCritical)));
        assert!(ids.contains(&(
            Some("crit-unassessed-app"),
            BlockingReason::UnresolvedCritical
        )));
        assert!(ids.contains(&(Some("unknown"), BlockingReason::Unassessed)));
        assert!(ids.contains(&(Some("no-time"), BlockingReason::Unassessed)));
        assert!(
            ids.contains(&(Some("stale-na"), BlockingReason::Unassessed)),
            "stale evidence is missing evidence"
        );
        assert!(
            !ids.iter().any(|(id, _)| matches!(
                id,
                Some("crit-na" | "crit-fixed" | "medium" | "mitigated")
            ))
        );
        let no_ev: Vec<&str> = g
            .blocking
            .iter()
            .filter(|b| b.reason == BlockingReason::NoEvidence)
            .map(|b| b.component.as_str())
            .collect();
        assert_eq!(no_ev, vec!["guest:curl", "guest:none"]);
        assert_eq!(g.non_blocking, vec!["medium"]);

        let alerts = live_alerts(&advs);
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0].remediation, R::UpdateAvailable);

        let ok = qualification_gate(&comps[..1], &advs[5..7], now, DEFAULT_MAX_EVIDENCE_AGE_MS);
        assert!(ok.passes());
    }

    #[test]
    fn enrichment_and_assessment() {
        let mut f = vec![Finding {
            advisory: adv("vuxml-1", S::Unknown, None, A::Applicable, R::Unresolved),
            aliases: vec!["CVE-2026-2001".into(), "CVE-2026-2002".into()],
            summary: "squid".into(),
        }];
        let mut ev = BTreeMap::new();
        ev.insert(
            "CVE-2026-2001".to_owned(),
            SeverityEvidence {
                severity: S::High,
                cvss: Some(8.1),
            },
        );
        ev.insert(
            "CVE-2026-2002".to_owned(),
            SeverityEvidence {
                severity: S::Medium,
                cvss: Some(9.1),
            },
        );
        enrich(&mut f, &ev);
        assert_eq!(f[0].advisory.severity, S::High);
        assert_eq!(f[0].advisory.cvss, Some(9.1));
        assert_eq!(severity_class(&f[0].advisory), SeverityClass::Critical);

        let mut a = adv("x", S::Unknown, None, A::Unassessed, R::Unresolved);
        apply_assessment(
            &mut a,
            &OperatorAssessment {
                applicable: A::NotApplicable,
                severity: Some(S::Low),
                cvss: Some(3.0),
                remediation: None,
            },
            UtcTimestamp(99),
        );
        assert_eq!(
            (a.applicable, a.severity, a.cvss, a.assessed_at),
            (A::NotApplicable, S::Low, Some(3.0), Some(UtcTimestamp(99)))
        );
        assert_eq!(
            blocking_reason(&a, UtcTimestamp(100), DEFAULT_MAX_EVIDENCE_AGE_MS),
            None
        );
        // The same assessment, once older than the evidence window, blocks.
        let late = UtcTimestamp(100 + DEFAULT_MAX_EVIDENCE_AGE_MS);
        assert_eq!(
            blocking_reason(&a, late, DEFAULT_MAX_EVIDENCE_AGE_MS),
            Some(BlockingReason::Unassessed)
        );
        apply_assessment(
            &mut a,
            &OperatorAssessment {
                applicable: A::Applicable,
                severity: Some(S::Unknown),
                cvss: Some(1.0),
                remediation: Some(R::Mitigated),
            },
            UtcTimestamp(100),
        );
        assert_eq!(
            (a.severity, a.cvss, a.remediation),
            (S::Low, Some(3.0), R::Mitigated)
        );
    }
}
