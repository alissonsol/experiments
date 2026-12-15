//! Requirements: PRE-004, UPD-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e347cb-46cc-4fb4-9209-8a6a9c9a3afd
//! VuXML findings from `pkg audit` (run by `vop-guestd`). VuXML entries
//! carry no severity, so findings start Unassessed and are enriched by CVE
//! from OSV/NVD data with [`super::enrich`]. Remediation is
//! `update_available` when the pending firmware update brings a version
//! outside every affected range.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use vop_domain::UtcTimestamp;
use vop_domain::versions::{
    Advisory, AdvisorySeverity, AdvisorySource, Applicability, RemediationStatus,
};

use super::Finding;
use crate::updates::pkg_audit::PkgAuditPackage;
use crate::versions::compare_pkg;

/// True if `version` satisfies one VuXML range expression such as
/// `< 8.17.0_1` or `>= 7.0 < 7.1_1` (all conditions must hold). An
/// unparsable expression is treated as matching (conservative).
pub fn in_range(version: &str, expr: &str) -> bool {
    let toks: Vec<&str> = expr.split_whitespace().collect();
    if toks.is_empty() || !toks.len().is_multiple_of(2) {
        return true;
    }
    toks.chunks(2).all(|pair| {
        let o = compare_pkg(version, pair[1]);
        match pair[0] {
            "<" | "lt" => o == Ordering::Less,
            "<=" | "le" => o != Ordering::Greater,
            ">" | "gt" => o == Ordering::Greater,
            ">=" | "ge" => o != Ordering::Less,
            "=" | "eq" => o == Ordering::Equal,
            _ => true,
        }
    })
}

/// True if `version` is inside any of the `ranges` (no ranges = affected).
pub fn affected(version: &str, ranges: &[String]) -> bool {
    ranges.is_empty() || ranges.iter().any(|r| in_range(version, r))
}

/// Converts `pkg audit` results into findings. `available` maps package
/// names to the version offered by the pending firmware update.
pub fn to_findings(
    pkgs: &[PkgAuditPackage],
    available: &BTreeMap<String, String>,
    now: UtcTimestamp,
) -> Vec<Finding> {
    let mut out = Vec::new();
    for p in pkgs {
        for (n, issue) in p.issues.iter().enumerate() {
            let remediation = match available.get(&p.name) {
                Some(v) if !affected(v, &issue.affected) => RemediationStatus::UpdateAvailable,
                _ => RemediationStatus::Unresolved,
            };
            let applicable = if affected(&p.version, &issue.affected) {
                Applicability::Applicable
            } else {
                // pkg audit reported it, but the ranges do not match the
                // installed version: needs an operator assessment.
                Applicability::Unassessed
            };
            out.push(Finding {
                advisory: Advisory {
                    id: issue
                        .vuxml_id()
                        .unwrap_or_else(|| format!("vuxml-{}-{}", p.name, n + 1)),
                    source: AdvisorySource::Vuxml,
                    component: format!("guest:{}", p.name),
                    severity: AdvisorySeverity::Unknown,
                    cvss: None,
                    applicable,
                    affected_versions: issue.affected.join(" || "),
                    remediation,
                    assessed_at: Some(now),
                },
                aliases: issue.cves.clone(),
                summary: issue.description.clone(),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::advisories::{SeverityClass, SeverityEvidence, enrich, severity_class};
    use crate::updates::pkg_audit::{PkgAuditIssue, parse_pkg_audit};

    #[test]
    fn ranges() {
        assert!(in_range("8.17.0", "< 8.17.0_1"));
        assert!(!in_range("8.17.0_1", "< 8.17.0_1"));
        assert!(in_range("7.0.5", ">= 7.0 < 7.1_1"));
        assert!(!in_range("6.9", ">= 7.0 < 7.1_1"));
        assert!(in_range("7.1", "le 7.1"));
        assert!(in_range("7.2", "gt 7.1"));
        assert!(in_range("7.1", "eq 7.1"));
        assert!(in_range("7.1", "?? 7.1"));
        assert!(in_range("7.1", "<"));
        assert!(affected("1", &[]));
    }

    #[test]
    fn findings_from_pkg_audit() {
        let pkgs = parse_pkg_audit(include_str!("../testdata/pkg_audit.json")).unwrap();
        let mut avail = BTreeMap::new();
        avail.insert("curl".to_owned(), "8.17.0_1".to_owned());
        avail.insert("squid".to_owned(), "7.1".to_owned());
        let mut f = to_findings(&pkgs, &avail, UtcTimestamp(1));
        assert_eq!(f.len(), 3);
        assert_eq!(f[0].advisory.component, "guest:curl");
        assert_eq!(
            f[0].advisory.remediation,
            RemediationStatus::UpdateAvailable
        );
        assert_eq!(f[1].advisory.remediation, RemediationStatus::Unresolved);
        assert_eq!(
            f[2].advisory.applicable,
            Applicability::Unassessed,
            "range < 7.0 does not match 7.1"
        );
        assert_eq!(severity_class(&f[1].advisory), SeverityClass::Unassessed);
        let mut ev = BTreeMap::new();
        ev.insert(
            "CVE-2026-2001".to_owned(),
            SeverityEvidence {
                severity: AdvisorySeverity::Critical,
                cvss: Some(9.1),
            },
        );
        enrich(&mut f, &ev);
        assert_eq!(severity_class(&f[1].advisory), SeverityClass::Critical);
        let odd = vec![PkgAuditPackage {
            name: "x".into(),
            version: "1".into(),
            issues: vec![PkgAuditIssue {
                affected: vec![],
                description: String::new(),
                cves: vec![],
                url: None,
            }],
        }];
        assert_eq!(
            to_findings(&odd, &BTreeMap::new(), UtcTimestamp(1))[0]
                .advisory
                .id,
            "vuxml-x-1"
        );
    }
}
