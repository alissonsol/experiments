//! Requirements: PRE-004, PRE-005, IMG-001, IMG-003, UPD-001, UPD-003, MON-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4292dd10-6ef4-44e2-a0bd-4595b7fe87b7
//!
//! Version inventory, qualification matrix and security advisory types
//! (design 11.3, 22).
//!
//! Rules implemented here:
//! * critical = vendor-designated critical or applicable CVSS ≥ 9.0;
//! * missing assessment evidence is `Unassessed` and blocks `Qualified`:
//!   an advisory without an assessment time (or, with
//!   [`Advisory::blocks_qualification_at`], one assessed longer ago than
//!   the evidence window) is treated as `Unassessed` whatever its recorded
//!   applicability says;
//! * an unresolved applicable critical finding, or an unresolved
//!   applicable finding of unknown severity (no vendor severity and no
//!   score: criticality cannot be excluded), blocks qualification and
//!   removes the `Qualified` badge of a live installation.
//!
//! This is the shared rule; `vop-maintenance`'s qualification gate
//! (`running_qualification`) applies it to every advisory and adds the
//! per-component evidence checks (missing or stale source checks), so the
//! badge is never above [`effective_qualification`].

use crate::units::UtcTimestamp;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Qualification status of a component combination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum QualificationStatus {
    /// Incompatible (never substituted, UPD-003).
    Incompatible,
    /// Candidate.
    Candidate,
    /// FG-03 and relevant ATs pass.
    FunctionallyVerified,
    /// Security assessment done, no blocking finding.
    SecurityAssessed,
    /// Qualified.
    Qualified,
}

/// Status of the latest version check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum CheckStatus {
    /// Check succeeded.
    Ok,
    /// Check failed; operation is unaffected.
    CheckFailed {
        /// Error.
        error: String,
        /// Last successful check.
        last_success: Option<UtcTimestamp>,
    },
}

/// One component's installed/available/qualified versions (IMG-003).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct VersionInventoryEntry {
    /// Component, e.g. `opnsense`, `os-squid`, `suricata`, `ubuntu:libvirt0`.
    pub component: String,
    /// Installed version.
    pub installed: Option<String>,
    /// Available version.
    pub available: Option<String>,
    /// Compatible with the qualification matrix.
    pub compatible: Option<bool>,
    /// Part of the qualified combination.
    pub qualified: bool,
    /// Last check time.
    pub checked_at: UtcTimestamp,
    /// Source of the information.
    pub source: String,
    /// Check status.
    pub status: CheckStatus,
}

impl VersionInventoryEntry {
    /// True if an update is offered.
    pub fn update_available(&self) -> bool {
        matches!((&self.installed, &self.available), (Some(i), Some(a)) if i != a)
    }
}

/// A qualification matrix record (design 11.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct QualificationRecord {
    /// OPNsense version.
    pub opnsense: String,
    /// FreeBSD version.
    pub freebsd: String,
    /// Squid version.
    pub squid: String,
    /// Suricata version.
    pub suricata: String,
    /// ClamAV version.
    pub clamav: String,
    /// c-icap version.
    pub c_icap: String,
    /// Guest bundle version.
    pub guest_bundle: String,
    /// Status.
    pub status: QualificationStatus,
}

/// Advisory source (design 11.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum AdvisorySource {
    /// OPNsense security advisories.
    Opnsense,
    /// FreeBSD SAs.
    Freebsd,
    /// VuXML (`pkg audit`).
    Vuxml,
    /// OSV.dev.
    Osv,
    /// Ubuntu USN.
    Usn,
}

/// Vendor severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum AdvisorySeverity {
    /// Unknown.
    Unknown,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
    /// Critical.
    Critical,
}

/// Applicability to this installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum Applicability {
    /// Applies.
    Applicable,
    /// Does not apply.
    NotApplicable,
    /// No assessment evidence (never proof of safety).
    Unassessed,
}

/// Remediation status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum RemediationStatus {
    /// No fix applied.
    Unresolved,
    /// Fix available, not applied.
    UpdateAvailable,
    /// Mitigated by configuration.
    Mitigated,
    /// Fixed.
    Resolved,
}

/// A security advisory assessment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct Advisory {
    /// Advisory ID (e.g. `FreeBSD-SA-26:01`, `CVE-...`).
    pub id: String,
    /// Source.
    pub source: AdvisorySource,
    /// Component.
    pub component: String,
    /// Vendor severity.
    pub severity: AdvisorySeverity,
    /// CVSS base score.
    pub cvss: Option<f32>,
    /// Applicability.
    pub applicable: Applicability,
    /// Affected versions text.
    pub affected_versions: String,
    /// Remediation status.
    pub remediation: RemediationStatus,
    /// Assessment time.
    pub assessed_at: Option<UtcTimestamp>,
}

/// Default maximum age of advisory assessment evidence: 7 days (the same
/// window as `vop-maintenance`'s source-check evidence).
pub const DEFAULT_MAX_EVIDENCE_AGE_MS: i64 = 7 * 24 * 3_600_000;

impl Advisory {
    /// Critical: vendor critical or applicable CVSS ≥ 9.0 (PRE-004).
    pub fn is_critical(&self) -> bool {
        self.severity == AdvisorySeverity::Critical || self.cvss.is_some_and(|c| c >= 9.0)
    }

    /// No vendor severity and no score: criticality cannot be excluded.
    pub fn severity_unknown(&self) -> bool {
        self.severity == AdvisorySeverity::Unknown && self.cvss.is_none()
    }

    /// Neither resolved nor mitigated.
    pub fn is_unresolved(&self) -> bool {
        !matches!(
            self.remediation,
            RemediationStatus::Resolved | RemediationStatus::Mitigated
        )
    }

    /// Applicability backed by evidence: `Unassessed` when the assessment
    /// time is missing, or (with `stale_at = Some((now, max_age_ms))`)
    /// older than `max_age_ms` at `now`.
    fn evidence_applicability(
        &self,
        stale_at: Option<(UtcTimestamp, i64)>,
    ) -> (Applicability, bool) {
        let missing = match (self.assessed_at, stale_at) {
            (None, _) => true,
            (Some(t), Some((now, max_age))) => now.millis_since(t) > max_age,
            (Some(_), None) => false,
        };
        if missing {
            (Applicability::Unassessed, true)
        } else {
            (self.applicable, false)
        }
    }

    fn blocks_with(&self, stale_at: Option<(UtcTimestamp, i64)>) -> bool {
        let (applicable, evidence_missing) = self.evidence_applicability(stale_at);
        match applicable {
            Applicability::NotApplicable => false,
            Applicability::Applicable => {
                self.is_unresolved() && (self.is_critical() || self.severity_unknown())
            }
            // Not assessed: a (possibly) critical finding blocks whatever
            // its remediation says; without any assessment evidence an
            // unresolved finding of any severity blocks.
            Applicability::Unassessed => {
                self.is_critical()
                    || self.severity_unknown()
                    || (evidence_missing && self.is_unresolved())
            }
        }
    }

    /// True if this finding blocks qualification (PRE-004):
    ///
    /// * missing assessment evidence (`assessed_at` absent) makes the
    ///   applicability `Unassessed`;
    /// * `NotApplicable` (with evidence) never blocks;
    /// * `Applicable` blocks when unresolved and critical or of unknown
    ///   severity;
    /// * `Unassessed` blocks when critical or of unknown severity, and for
    ///   any unresolved finding when the assessment evidence is missing.
    pub fn blocks_qualification(&self) -> bool {
        self.blocks_with(None)
    }

    /// [`Advisory::blocks_qualification`] with stale evidence (assessed
    /// more than `max_age_ms` before `now`) treated like missing evidence.
    pub fn blocks_qualification_at(&self, now: UtcTimestamp, max_age_ms: i64) -> bool {
        self.blocks_with(Some((now, max_age_ms)))
    }
}

/// Qualification status after applying advisories: any blocking finding
/// ([`Advisory::blocks_qualification`]) caps the status at
/// `FunctionallyVerified`.
pub fn effective_qualification(
    status: QualificationStatus,
    advisories: &[Advisory],
) -> QualificationStatus {
    if advisories.iter().any(Advisory::blocks_qualification) {
        status.min(QualificationStatus::FunctionallyVerified)
    } else {
        status
    }
}

/// [`effective_qualification`] with stale assessment evidence treated as
/// missing ([`Advisory::blocks_qualification_at`]).
pub fn effective_qualification_at(
    status: QualificationStatus,
    advisories: &[Advisory],
    now: UtcTimestamp,
    max_age_ms: i64,
) -> QualificationStatus {
    if advisories
        .iter()
        .any(|a| a.blocks_qualification_at(now, max_age_ms))
    {
        status.min(QualificationStatus::FunctionallyVerified)
    } else {
        status
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::json_round_trip;

    fn adv(
        sev: AdvisorySeverity,
        cvss: Option<f32>,
        app: Applicability,
        rem: RemediationStatus,
    ) -> Advisory {
        Advisory {
            id: "CVE-2026-0001".into(),
            source: AdvisorySource::Osv,
            component: "squid".into(),
            severity: sev,
            cvss,
            applicable: app,
            affected_versions: "< 7.1".into(),
            remediation: rem,
            assessed_at: Some(UtcTimestamp(1)),
        }
    }

    #[test]
    fn critical_rules() {
        use AdvisorySeverity as S;
        use Applicability as A;
        use RemediationStatus as R;
        assert!(adv(S::Critical, None, A::Applicable, R::Unresolved).is_critical());
        assert!(adv(S::Medium, Some(9.0), A::Applicable, R::Unresolved).is_critical());
        assert!(!adv(S::High, Some(8.9), A::Applicable, R::Unresolved).is_critical());
        assert!(adv(S::Critical, None, A::Applicable, R::Unresolved).blocks_qualification());
        assert!(adv(S::Critical, None, A::Applicable, R::UpdateAvailable).blocks_qualification());
        assert!(!adv(S::Critical, None, A::Applicable, R::Resolved).blocks_qualification());
        assert!(!adv(S::Critical, None, A::Applicable, R::Mitigated).blocks_qualification());
        assert!(!adv(S::Critical, None, A::NotApplicable, R::Unresolved).blocks_qualification());
        assert!(adv(S::Critical, None, A::Unassessed, R::Unresolved).blocks_qualification());
        assert!(!adv(S::Low, None, A::Applicable, R::Unresolved).blocks_qualification());
        let mut missing = adv(S::Unknown, None, A::Unassessed, R::Unresolved);
        missing.assessed_at = None;
        assert!(
            missing.blocks_qualification(),
            "missing evidence is not proof of safety"
        );
        json_round_trip(&missing);
    }

    #[test]
    fn unknown_severity_and_missing_evidence_block() {
        use AdvisorySeverity as S;
        use Applicability as A;
        use RemediationStatus as R;
        // Applicable finding of unknown severity: criticality cannot be
        // excluded, so it blocks until resolved or mitigated.
        assert!(adv(S::Unknown, None, A::Applicable, R::Unresolved).blocks_qualification());
        assert!(adv(S::Unknown, None, A::Applicable, R::UpdateAvailable).blocks_qualification());
        assert!(!adv(S::Unknown, None, A::Applicable, R::Resolved).blocks_qualification());
        assert!(!adv(S::Unknown, None, A::Applicable, R::Mitigated).blocks_qualification());
        assert!(
            !adv(S::Unknown, Some(5.0), A::Applicable, R::Unresolved).blocks_qualification(),
            "a score is severity evidence"
        );
        assert!(adv(S::Unknown, None, A::Unassessed, R::Resolved).blocks_qualification());
        assert!(!adv(S::Unknown, None, A::NotApplicable, R::Unresolved).blocks_qualification());
        // Missing assessment evidence: recorded applicability is not trusted.
        let mut a = adv(S::Low, None, A::NotApplicable, R::Unresolved);
        assert!(!a.blocks_qualification());
        a.assessed_at = None;
        assert!(a.blocks_qualification(), "unresolved without evidence");
        a.remediation = R::Resolved;
        assert!(
            !a.blocks_qualification(),
            "resolved non-critical without evidence"
        );
        let mut c = adv(S::Critical, None, A::NotApplicable, R::Resolved);
        c.assessed_at = None;
        assert!(c.blocks_qualification(), "critical without evidence");
        let mut u = adv(S::High, None, A::Unassessed, R::UpdateAvailable);
        assert!(
            !u.blocks_qualification(),
            "assessed high, applicability open: not blocking"
        );
        u.assessed_at = None;
        assert!(u.blocks_qualification());
    }

    #[test]
    fn stale_evidence_blocks() {
        use AdvisorySeverity as S;
        use Applicability as A;
        use RemediationStatus as R;
        let a = adv(S::Critical, None, A::NotApplicable, R::Unresolved); // assessed at 1 ms
        let fresh = UtcTimestamp(1 + DEFAULT_MAX_EVIDENCE_AGE_MS);
        let stale = UtcTimestamp(2 + DEFAULT_MAX_EVIDENCE_AGE_MS);
        assert!(!a.blocks_qualification_at(fresh, DEFAULT_MAX_EVIDENCE_AGE_MS));
        assert!(a.blocks_qualification_at(stale, DEFAULT_MAX_EVIDENCE_AGE_MS));
        assert!(
            !a.blocks_qualification(),
            "without a clock only missing evidence counts"
        );
        assert_eq!(
            effective_qualification_at(
                QualificationStatus::Qualified,
                std::slice::from_ref(&a),
                fresh,
                DEFAULT_MAX_EVIDENCE_AGE_MS
            ),
            QualificationStatus::Qualified
        );
        assert_eq!(
            effective_qualification_at(
                QualificationStatus::Qualified,
                &[a],
                stale,
                DEFAULT_MAX_EVIDENCE_AGE_MS
            ),
            QualificationStatus::FunctionallyVerified
        );
        let low = adv(S::Low, None, A::Applicable, R::Unresolved);
        assert!(low.blocks_qualification_at(stale, DEFAULT_MAX_EVIDENCE_AGE_MS));
        assert!(
            !adv(S::Low, None, A::Applicable, R::Resolved)
                .blocks_qualification_at(stale, DEFAULT_MAX_EVIDENCE_AGE_MS)
        );
    }

    #[test]
    fn stricter_rule_contains_the_old_one() {
        use AdvisorySeverity as S;
        use Applicability as A;
        use RemediationStatus as R;
        // Everything the previous rule blocked is still blocked.
        let old = |a: &Advisory| {
            if !a.is_critical() {
                return a.severity == S::Unknown
                    && a.cvss.is_none()
                    && a.applicable == A::Unassessed;
            }
            match a.applicable {
                A::NotApplicable => false,
                A::Unassessed => true,
                A::Applicable => a.is_unresolved(),
            }
        };
        for sev in [S::Unknown, S::Low, S::Medium, S::High, S::Critical] {
            for cvss in [None, Some(4.0), Some(9.5)] {
                for app in [A::Applicable, A::NotApplicable, A::Unassessed] {
                    for rem in [R::Unresolved, R::UpdateAvailable, R::Mitigated, R::Resolved] {
                        for assessed in [None, Some(UtcTimestamp(1))] {
                            let mut a = adv(sev, cvss, app, rem);
                            a.assessed_at = assessed;
                            if old(&a) {
                                assert!(a.blocks_qualification(), "{a:?}");
                            }
                            if a.blocks_qualification() {
                                assert!(
                                    a.blocks_qualification_at(
                                        UtcTimestamp(1),
                                        DEFAULT_MAX_EVIDENCE_AGE_MS
                                    ),
                                    "{a:?}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn effective_status() {
        let ok = adv(
            AdvisorySeverity::Low,
            None,
            Applicability::Applicable,
            RemediationStatus::Unresolved,
        );
        let bad = adv(
            AdvisorySeverity::Critical,
            None,
            Applicability::Applicable,
            RemediationStatus::Unresolved,
        );
        assert_eq!(
            effective_qualification(QualificationStatus::Qualified, std::slice::from_ref(&ok)),
            QualificationStatus::Qualified
        );
        assert_eq!(
            effective_qualification(QualificationStatus::Qualified, &[ok, bad.clone()]),
            QualificationStatus::FunctionallyVerified
        );
        assert_eq!(
            effective_qualification(QualificationStatus::Candidate, &[bad]),
            QualificationStatus::Candidate
        );
    }

    #[test]
    fn inventory() {
        let mut e = VersionInventoryEntry {
            component: "opnsense".into(),
            installed: Some("26.7".into()),
            available: Some("26.7.1".into()),
            compatible: Some(true),
            qualified: true,
            checked_at: UtcTimestamp(5),
            source: "firmware".into(),
            status: CheckStatus::Ok,
        };
        assert!(e.update_available());
        e.available = e.installed.clone();
        assert!(!e.update_available());
        e.status = CheckStatus::CheckFailed {
            error: "dns".into(),
            last_success: None,
        };
        json_round_trip(&e);
        json_round_trip(&QualificationRecord {
            opnsense: "26.7".into(),
            freebsd: "15.0".into(),
            squid: "7".into(),
            suricata: "8".into(),
            clamav: "1.5".into(),
            c_icap: "0.6".into(),
            guest_bundle: "0.1.0".into(),
            status: QualificationStatus::Candidate,
        });
    }
}
