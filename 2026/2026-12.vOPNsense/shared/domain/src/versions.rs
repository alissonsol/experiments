//! Requirements: PRE-004, PRE-005, IMG-001, IMG-003, UPD-001, UPD-003, MON-001
//!
//! Version inventory, qualification matrix and security advisory types
//! (design 11.3, 22).
//!
//! Rules implemented here:
//! * critical = vendor-designated critical or applicable CVSS ≥ 9.0;
//! * missing assessment evidence is `Unassessed` and blocks `Qualified`;
//! * an unresolved applicable critical finding blocks qualification and
//!   removes the `Qualified` badge of a live installation.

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

impl Advisory {
    /// Critical: vendor critical or applicable CVSS ≥ 9.0 (PRE-004).
    pub fn is_critical(&self) -> bool {
        self.severity == AdvisorySeverity::Critical || self.cvss.is_some_and(|c| c >= 9.0)
    }

    /// True if this finding blocks qualification: an unresolved
    /// applicable critical, a critical whose applicability was not
    /// assessed, or a finding of unknown severity without assessment.
    pub fn blocks_qualification(&self) -> bool {
        if !self.is_critical() {
            // Unknown severity without a score and without an assessment:
            // criticality cannot be excluded.
            return self.severity == AdvisorySeverity::Unknown
                && self.cvss.is_none()
                && self.applicable == Applicability::Unassessed;
        }
        match self.applicable {
            Applicability::NotApplicable => false,
            Applicability::Unassessed => true,
            Applicability::Applicable => !matches!(
                self.remediation,
                RemediationStatus::Resolved | RemediationStatus::Mitigated
            ),
        }
    }
}

/// Qualification status after applying advisories: any blocking finding
/// caps the status at `FunctionallyVerified`.
pub fn effective_qualification(status: QualificationStatus, advisories: &[Advisory]) -> QualificationStatus {
    if advisories.iter().any(Advisory::blocks_qualification) {
        status.min(QualificationStatus::FunctionallyVerified)
    } else {
        status
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::json_round_trip;

    fn adv(sev: AdvisorySeverity, cvss: Option<f32>, app: Applicability, rem: RemediationStatus) -> Advisory {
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
        assert!(missing.blocks_qualification(), "missing evidence is not proof of safety");
        json_round_trip(&missing);
    }

    #[test]
    fn effective_status() {
        let ok = adv(AdvisorySeverity::Low, None, Applicability::Applicable, RemediationStatus::Unresolved);
        let bad = adv(AdvisorySeverity::Critical, None, Applicability::Applicable, RemediationStatus::Unresolved);
        assert_eq!(effective_qualification(QualificationStatus::Qualified, std::slice::from_ref(&ok)), QualificationStatus::Qualified);
        assert_eq!(effective_qualification(QualificationStatus::Qualified, &[ok, bad.clone()]), QualificationStatus::FunctionallyVerified);
        assert_eq!(effective_qualification(QualificationStatus::Candidate, &[bad]), QualificationStatus::Candidate);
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
        e.status = CheckStatus::CheckFailed { error: "dns".into(), last_success: None };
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
