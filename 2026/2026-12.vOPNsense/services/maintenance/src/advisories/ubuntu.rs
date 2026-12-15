//! Requirements: PRE-004, UPD-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 427cf0a5-70ea-414f-a47e-a592908216da
//! Parser for `pro security-status --format json` (Ubuntu security
//! updates pending on the host). The tool reports which installed packages
//! have security updates, not their severity, so findings are created with
//! unknown severity (Unassessed until enriched from OSV/USN data) and
//! remediation `update_available` or `unresolved` (ESM not attached).
//!
//! Severity enrichment: [`osv_queries`] builds OSV.dev queries in the
//! [`OSV_ECOSYSTEM`] (`Ubuntu:26.04:LTS`) for the affected packages at
//! their installed versions; [`link_osv_findings`] attaches the returned
//! OSV/USN IDs and CVE aliases to the matching security-status findings and
//! fills their severity, so a pending update is only Unassessed when no
//! source provides severity evidence.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use vop_domain::UtcTimestamp;
use vop_domain::versions::{
    Advisory, AdvisorySeverity, AdvisorySource, Applicability, RemediationStatus,
};

use super::osv::OsvPackage;
use super::{Finding, SeverityEvidence};
use crate::error::{MaintenanceError, MaintenanceResult};
use crate::sys::CommandSpec;

/// `pro security-status --format json` (unprivileged).
pub fn security_status_command() -> CommandSpec {
    CommandSpec::new(
        "/usr/bin/pro",
        &["security-status", "--format", "json"],
        Duration::from_secs(120),
    )
}

/// One package with a pending security update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityPackage {
    /// Package name.
    pub package: String,
    /// Version that fixes the issues.
    pub version: String,
    /// Service (`standard-security`, `esm-infra`, `esm-apps`).
    pub service_name: String,
    /// Status (`upgrade_available`, `pending_attach`, ...).
    pub status: String,
    /// Archive origin.
    #[serde(default)]
    pub origin: Option<String>,
}

/// Summary counters.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SecuritySummary {
    /// Installed packages.
    #[serde(default)]
    pub num_installed_packages: u64,
    /// Standard security updates available.
    #[serde(default)]
    pub num_standard_security_updates: u64,
    /// ESM infra updates.
    #[serde(default)]
    pub num_esm_infra_updates: u64,
    /// ESM apps updates.
    #[serde(default)]
    pub num_esm_apps_updates: u64,
}

/// Parsed security status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityStatus {
    /// Packages with pending security updates.
    pub packages: Vec<SecurityPackage>,
    /// Summary.
    pub summary: SecuritySummary,
}

/// Parses the JSON output.
pub fn parse_security_status(json: &str) -> MaintenanceResult<SecurityStatus> {
    #[derive(Deserialize)]
    struct Raw {
        #[serde(default)]
        packages: Vec<SecurityPackage>,
        summary: Option<SecuritySummary>,
        #[serde(rename = "_schema_version")]
        schema: Option<String>,
    }
    let raw: Raw = serde_json::from_str(json)
        .map_err(|e| MaintenanceError::parse("pro security-status", e))?;
    if raw.schema.is_none() && raw.summary.is_none() {
        return Err(MaintenanceError::parse(
            "pro security-status",
            "missing _schema_version and summary",
        ));
    }
    Ok(SecurityStatus {
        packages: raw.packages,
        summary: raw.summary.unwrap_or_default(),
    })
}

/// Converts pending security updates into findings.
pub fn to_findings(status: &SecurityStatus, now: UtcTimestamp) -> Vec<Finding> {
    status
        .packages
        .iter()
        .map(|p| {
            let remediation = if p.status == "upgrade_available" {
                RemediationStatus::UpdateAvailable
            } else {
                RemediationStatus::Unresolved
            };
            Finding {
                advisory: Advisory {
                    id: format!("ubuntu-security:{}:{}", p.package, p.version),
                    source: AdvisorySource::Usn,
                    component: format!("ubuntu:{}", p.package),
                    severity: AdvisorySeverity::Unknown,
                    cvss: None,
                    applicable: Applicability::Applicable,
                    affected_versions: format!("< {}", p.version),
                    remediation,
                    assessed_at: Some(now),
                },
                aliases: Vec::new(),
                summary: format!(
                    "{} security update ({}, {})",
                    p.package, p.service_name, p.status
                ),
            }
        })
        .collect()
}

/// OSV ecosystem of the pinned host release.
pub const OSV_ECOSYSTEM: &str = "Ubuntu:26.04:LTS";

/// OSV.dev queries for the packages with pending security updates, at the
/// installed version (`installed`: package name -> installed version, e.g.
/// from `apt list --upgradable`). Packages without a known installed
/// version are skipped (they stay Unassessed). Only names and versions
/// are sent (PRE-004 privacy rule of the OSV client).
pub fn osv_queries(
    status: &SecurityStatus,
    installed: &BTreeMap<String, String>,
) -> Vec<OsvPackage> {
    let mut seen = std::collections::BTreeSet::new();
    status
        .packages
        .iter()
        .filter_map(|p| {
            let version = installed.get(&p.package)?;
            seen.insert(p.package.clone()).then(|| OsvPackage {
                ecosystem: OSV_ECOSYSTEM.to_owned(),
                name: p.package.clone(),
                version: version.clone(),
            })
        })
        .collect()
}

/// Links OSV findings (from [`super::osv::OsvClient::assess`] over
/// [`osv_queries`]) to the security-status findings of the same package:
/// the OSV ID and its aliases (USN, CVE) are added to the finding's
/// aliases and the highest OSV severity/CVSS is applied through
/// [`super::enrich`].
pub fn link_osv_findings(findings: &mut [Finding], osv: &[Finding]) {
    let mut evidence: BTreeMap<String, SeverityEvidence> = BTreeMap::new();
    for o in osv {
        evidence
            .entry(o.advisory.id.clone())
            .and_modify(|e| {
                e.severity = e.severity.max(o.advisory.severity);
                e.cvss = match (e.cvss, o.advisory.cvss) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (a, b) => a.or(b),
                };
            })
            .or_insert(SeverityEvidence {
                severity: o.advisory.severity,
                cvss: o.advisory.cvss,
            });
    }
    for f in findings.iter_mut() {
        let Some(pkg) = f.advisory.component.strip_prefix("ubuntu:") else {
            continue;
        };
        let component = format!("{OSV_ECOSYSTEM}:{pkg}");
        for o in osv.iter().filter(|o| o.advisory.component == component) {
            for id in std::iter::once(&o.advisory.id).chain(o.aliases.iter()) {
                if !f.aliases.contains(id) {
                    f.aliases.push(id.clone());
                }
            }
        }
    }
    super::enrich(findings, &evidence);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sample() {
        let s =
            parse_security_status(include_str!("../testdata/pro_security_status.json")).unwrap();
        assert_eq!(s.packages.len(), 3);
        assert_eq!(s.summary.num_standard_security_updates, 2);
        assert_eq!(s.summary.num_installed_packages, 1532);
        let f = to_findings(&s, UtcTimestamp(3));
        assert_eq!(f[0].advisory.component, "ubuntu:openssl");
        assert_eq!(
            f[0].advisory.remediation,
            RemediationStatus::UpdateAvailable
        );
        assert_eq!(f[2].advisory.remediation, RemediationStatus::Unresolved);
        assert_eq!(
            super::super::severity_class(&f[0].advisory),
            super::super::SeverityClass::Unassessed
        );
        assert_eq!(
            security_status_command().argv(),
            vec!["/usr/bin/pro", "security-status", "--format", "json"]
        );
    }

    #[test]
    fn osv_enrichment() {
        let s =
            parse_security_status(include_str!("../testdata/pro_security_status.json")).unwrap();
        let mut installed = BTreeMap::new();
        installed.insert("openssl".to_owned(), "3.5.3-1ubuntu1".to_owned());
        let q = osv_queries(&s, &installed);
        assert_eq!(q.len(), 1);
        assert_eq!(q[0].ecosystem, OSV_ECOSYSTEM);
        assert_eq!(q[0].version, "3.5.3-1ubuntu1");
        let mut f = to_findings(&s, UtcTimestamp(3));
        let osv_adv = |id: &str, sev, cvss| Finding {
            advisory: Advisory {
                id: id.into(),
                source: AdvisorySource::Osv,
                component: format!("{OSV_ECOSYSTEM}:openssl"),
                severity: sev,
                cvss,
                applicable: Applicability::Applicable,
                affected_versions: "x".into(),
                remediation: RemediationStatus::UpdateAvailable,
                assessed_at: Some(UtcTimestamp(3)),
            },
            aliases: vec!["CVE-2026-31337".into()],
            summary: String::new(),
        };
        let osv = vec![
            osv_adv("UBUNTU-CVE-2026-31337", AdvisorySeverity::High, Some(7.5)),
            osv_adv("UBUNTU-CVE-2026-31337", AdvisorySeverity::Medium, Some(9.1)),
            osv_adv("USN-8000-1", AdvisorySeverity::Medium, None),
        ];
        link_osv_findings(&mut f, &osv);
        assert!(f[0].aliases.contains(&"USN-8000-1".to_owned()));
        assert!(f[0].aliases.contains(&"CVE-2026-31337".to_owned()));
        assert_eq!(f[0].advisory.severity, AdvisorySeverity::High);
        assert_eq!(f[0].advisory.cvss, Some(9.1));
        assert_eq!(
            super::super::severity_class(&f[0].advisory),
            super::super::SeverityClass::Critical
        );
        // Other packages are untouched and remain Unassessed.
        assert!(f[1].aliases.is_empty());
        assert_eq!(
            super::super::severity_class(&f[1].advisory),
            super::super::SeverityClass::Unassessed
        );
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_security_status("{}").is_err());
        assert!(parse_security_status("[").is_err());
        let s = parse_security_status(r#"{"_schema_version":"0.1"}"#).unwrap();
        assert!(s.packages.is_empty());
    }
}
