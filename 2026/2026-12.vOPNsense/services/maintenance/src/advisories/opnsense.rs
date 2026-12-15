//! Requirements: PRE-004, UPD-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 428a3cf9-afb6-48e8-a754-37a80111766e
//! OPNsense advisory feed: security entries from the release changelog
//! (HTML release notes or the plain-text changelog). An entry is a
//! security entry if it mentions `security`, a CVE ID or a FreeBSD SA.
//! Entries of releases newer than the installed version are applicable
//! with an update available; entries of the installed or older releases
//! are resolved.

use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use vop_domain::UtcTimestamp;
use vop_domain::versions::{
    Advisory, AdvisorySeverity, AdvisorySource, Applicability, RemediationStatus,
};

use super::Finding;
use crate::error::{MaintenanceError, MaintenanceResult};
use crate::versions::compare_pkg;

static VERSION_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"^(\d{2}\.\d{1,2}(?:\.\d+)?(?:_\d+)?)(?:\s*\(.*\))?$").ok());
static CVE_RE: Lazy<Option<Regex>> = Lazy::new(|| Regex::new(r"CVE-\d{4}-\d{4,7}").ok());
static SA_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"FreeBSD-SA-\d{2}:\d{2}\.[A-Za-z0-9_-]+").ok());
static TAG_RE: Lazy<Option<Regex>> = Lazy::new(|| Regex::new(r"(?s)<[^>]*>").ok());

/// One security entry of the changelog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangelogEntry {
    /// Release that contains the fix.
    pub version: String,
    /// Entry text.
    pub text: String,
    /// CVE IDs mentioned.
    pub cves: Vec<String>,
    /// FreeBSD SA IDs mentioned.
    pub sas: Vec<String>,
    /// The entry calls the fix critical.
    pub critical: bool,
}

fn matches(re: &Lazy<Option<Regex>>, text: &str) -> Vec<String> {
    re.as_ref()
        .map(|r| r.find_iter(text).map(|m| m.as_str().to_owned()).collect())
        .unwrap_or_default()
}

fn decode_entities(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
}

/// Converts HTML to one text line per block element.
fn html_to_lines(html: &str) -> String {
    match TAG_RE.as_ref() {
        Some(re) => decode_entities(&re.replace_all(html, "\n")),
        None => html.to_owned(),
    }
}

/// Parses an HTML or text changelog into security entries, newest first
/// as they appear. Fails closed: input without any release heading
/// (empty, truncated or garbled) is a parse error, never a successful
/// check with zero entries (PRE-004).
pub fn parse_changelog(input: &str) -> MaintenanceResult<Vec<ChangelogEntry>> {
    let text = if input.contains('<') && input.contains('>') {
        html_to_lines(input)
    } else {
        input.to_owned()
    };
    let mut current: Option<String> = None;
    let mut headings = 0usize;
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.chars().all(|c| c == '-') {
            continue;
        }
        if let Some(c) = VERSION_RE.as_ref().and_then(|r| r.captures(line))
            && let Some(v) = c.get(1)
        {
            current = Some(v.as_str().to_owned());
            headings += 1;
            continue;
        }
        let Some(version) = &current else { continue };
        let entry = line.strip_prefix("o ").unwrap_or(line).trim();
        // Only list entries (`area: text`) are considered, not prose.
        if !entry.contains(": ") {
            continue;
        }
        let lower = entry.to_ascii_lowercase();
        let cves = matches(&CVE_RE, entry);
        let sas = matches(&SA_RE, entry);
        if lower.contains("security") || !cves.is_empty() || !sas.is_empty() {
            out.push(ChangelogEntry {
                version: version.clone(),
                text: entry.to_owned(),
                cves,
                sas,
                critical: lower.contains("critical"),
            });
        }
    }
    if headings == 0 {
        return Err(MaintenanceError::parse(
            "OPNsense changelog",
            "no release heading found",
        ));
    }
    Ok(out)
}

/// Converts entries into findings relative to the installed version
/// (either spelling: the guest's `26.7.11p1` is compared as the package
/// version `26.7.11_1`, so a fix released in `26.7.11_2` stays open).
pub fn to_findings(entries: &[ChangelogEntry], installed: &str, now: UtcTimestamp) -> Vec<Finding> {
    let installed = crate::versions::opnsense_package_version(installed);
    entries
        .iter()
        .enumerate()
        .map(|(n, e)| {
            let newer = compare_pkg(&e.version, &installed) == std::cmp::Ordering::Greater;
            let id = e
                .sas
                .first()
                .or_else(|| e.cves.first())
                .cloned()
                .unwrap_or_else(|| format!("opnsense-{}-{}", e.version, n + 1));
            let mut aliases: Vec<String> = e
                .cves
                .iter()
                .chain(e.sas.iter())
                .filter(|a| **a != id)
                .cloned()
                .collect();
            aliases.dedup();
            Finding {
                advisory: Advisory {
                    id,
                    source: AdvisorySource::Opnsense,
                    component: "opnsense".to_owned(),
                    severity: if e.critical {
                        AdvisorySeverity::Critical
                    } else {
                        AdvisorySeverity::Unknown
                    },
                    cvss: None,
                    applicable: Applicability::Applicable,
                    affected_versions: format!("< {}", e.version),
                    remediation: if newer {
                        RemediationStatus::UpdateAvailable
                    } else {
                        RemediationStatus::Resolved
                    },
                    assessed_at: Some(now),
                },
                aliases,
                summary: e.text.clone(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_html_changelog() {
        let e = parse_changelog(include_str!("../testdata/opnsense_changelog.html")).unwrap();
        let summary: Vec<(&str, bool)> =
            e.iter().map(|x| (x.version.as_str(), x.critical)).collect();
        assert_eq!(
            summary,
            vec![
                ("26.7.2", false),
                ("26.7.2", false),
                ("26.7.2", true),
                ("26.7.1", false),
                ("26.7", false)
            ]
        );
        assert_eq!(e[0].sas, vec!["FreeBSD-SA-26:12.openssl"]);
        assert_eq!(e[1].cves, vec!["CVE-2026-1001", "CVE-2026-1002"]);
        assert!(!e.iter().any(|x| x.text.contains("os-squid 1.3")));

        let f = to_findings(&e, "26.7.1", UtcTimestamp(1));
        assert_eq!(f[0].advisory.id, "FreeBSD-SA-26:12.openssl");
        assert_eq!(f[0].aliases, vec!["CVE-2026-31337"]);
        assert_eq!(f[2].advisory.severity, AdvisorySeverity::Critical);
        assert_eq!(
            f[2].advisory.remediation,
            RemediationStatus::UpdateAvailable
        );
        assert_eq!(f[3].advisory.id, "opnsense-26.7.1-4");
        assert_eq!(f[3].advisory.remediation, RemediationStatus::Resolved);
        assert_eq!(f[4].advisory.remediation, RemediationStatus::Resolved);
    }

    #[test]
    fn installed_version_in_either_spelling() {
        let entry = |v: &str| ChangelogEntry {
            version: v.into(),
            text: "security fix".into(),
            cves: vec![format!("CVE-2026-{}", v.len() + 1000)],
            sas: Vec::new(),
            critical: false,
        };
        let entries = [entry("26.7.11_1"), entry("26.7.11_2"), entry("26.7.12")];
        for installed in ["26.7.11p1", "26.7.11_1"] {
            let open: Vec<bool> = to_findings(&entries, installed, UtcTimestamp(1))
                .iter()
                .map(|f| f.advisory.remediation == RemediationStatus::UpdateAvailable)
                .collect();
            assert_eq!(open, vec![false, true, true], "{installed}");
        }
    }

    #[test]
    fn parses_text_changelog() {
        let e = parse_changelog(include_str!("../testdata/opnsense_changelog.txt")).unwrap();
        assert_eq!(e.len(), 3);
        assert_eq!(e[0].version, "26.7.2");
        assert!(e[1].critical);
        assert_eq!(e[2].version, "26.7.1");
        assert!(parse_changelog("o ports: before any version (security)\n").is_err());
        assert!(parse_changelog("").is_err());
        assert!(parse_changelog("<html><body>503 Service Unavailable</body></html>").is_err());
        let none = parse_changelog("26.7.3\n\no ui: cosmetic fix\n").unwrap();
        assert!(
            none.is_empty(),
            "a release without security entries is a valid empty result"
        );
        assert_eq!(decode_entities("a &amp;lt; b"), "a &lt; b");
    }
}
