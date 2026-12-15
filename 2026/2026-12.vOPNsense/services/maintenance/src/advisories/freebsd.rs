//! Requirements: PRE-004, UPD-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a8c6bc-681a-4d0a-bc6f-468e038c9bbe
//! FreeBSD security advisories: the advisory index page
//! (`https://www.freebsd.org/security/advisories/`) and individual `.asc`
//! advisories (Topic, Corrected, CVE Name). Applicability to the guest is
//! decided from the `Corrected:` line of the guest's release branch
//! (`15.0-RELEASE-pN`): a lower installed patch level is applicable with an
//! update available; a missing line leaves applicability Unassessed.

use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use vop_domain::UtcTimestamp;
use vop_domain::versions::{
    Advisory, AdvisorySeverity, AdvisorySource, Applicability, RemediationStatus,
};

use super::Finding;
use crate::error::{MaintenanceError, MaintenanceResult};

static SA_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"FreeBSD-SA-(\d{2}):(\d{2})\.([A-Za-z0-9_-]+)").ok());
static DATE_RE: Lazy<Option<Regex>> = Lazy::new(|| Regex::new(r"\b(\d{4}-\d{2}-\d{2})\b").ok());
static ROW_RE: Lazy<Option<Regex>> = Lazy::new(|| Regex::new(r"(?i)<tr[\s>]").ok());
static REL_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"(\d+\.\d+)-RELEASE(?:-p(\d+))?").ok());
static CVE_RE: Lazy<Option<Regex>> = Lazy::new(|| Regex::new(r"CVE-\d{4}-\d{4,7}").ok());

/// An entry of the advisory index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaListEntry {
    /// `FreeBSD-SA-26:12.openssl`.
    pub id: String,
    /// Topic word (`openssl`).
    pub topic: String,
    /// Publication date (`2026-12-09`) when listed.
    pub date: Option<String>,
}

/// Parses the advisory index page; errata notices (EN) are skipped.
///
/// Layout-independent: advisory IDs are found anywhere (link targets or
/// text) and deduplicated in order of first appearance; the date is the
/// first `YYYY-MM-DD` in the same table row (or line, without rows), in
/// any column. Fails closed: a page from which no advisory ID can be
/// extracted is a parse error, so a changed or garbled page never counts
/// as a successful check (PRE-004).
pub fn parse_sa_list(html: &str) -> MaintenanceResult<Vec<SaListEntry>> {
    let unavailable = || MaintenanceError::parse("FreeBSD advisory list", "pattern unavailable");
    let sa = SA_RE.as_ref().ok_or_else(unavailable)?;
    let date_re = DATE_RE.as_ref().ok_or_else(unavailable)?;
    let row_re = ROW_RE.as_ref().ok_or_else(unavailable)?;
    let chunks: Vec<&str> = if row_re.is_match(html) {
        row_re.split(html).collect()
    } else {
        html.lines().collect()
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for chunk in chunks {
        let date = date_re
            .captures(chunk)
            .and_then(|c| c.get(1))
            .map(|d| d.as_str().to_owned());
        for c in sa.captures_iter(chunk) {
            let (Some(y), Some(n), Some(t)) = (c.get(1), c.get(2), c.get(3)) else {
                continue;
            };
            // `FreeBSD-SA-26:12.openssl.asc`: the regex stops at the dot.
            let id = format!("FreeBSD-SA-{}:{}.{}", y.as_str(), n.as_str(), t.as_str());
            if seen.insert(id.clone()) {
                out.push(SaListEntry {
                    id,
                    topic: t.as_str().to_owned(),
                    date: date.clone(),
                });
            }
        }
    }
    if out.is_empty() {
        let detail = if html.contains("FreeBSD-SA-") {
            "advisory IDs present but none could be extracted"
        } else {
            "no advisories found"
        };
        return Err(MaintenanceError::parse("FreeBSD advisory list", detail));
    }
    Ok(out)
}

/// A FreeBSD release and patch level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FreebsdRelease {
    /// Major.
    pub major: u32,
    /// Minor.
    pub minor: u32,
    /// Patch level (`-pN`, 0 if absent).
    pub patch: u32,
}

impl FreebsdRelease {
    /// Parses `FreeBSD 15.0-RELEASE-p2` or `15.0-RELEASE-p2`.
    pub fn parse(s: &str) -> Option<Self> {
        let c = REL_RE.as_ref()?.captures(s)?;
        let (maj, min) = c.get(1)?.as_str().split_once('.')?;
        Some(Self {
            major: maj.parse().ok()?,
            minor: min.parse().ok()?,
            patch: c.get(2).map_or(Some(0), |p| p.as_str().parse().ok())?,
        })
    }
}

/// A parsed `.asc` advisory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaDetail {
    /// Advisory ID.
    pub id: String,
    /// Topic line.
    pub topic: String,
    /// Fixed releases (`releng` entries).
    pub corrected: Vec<FreebsdRelease>,
    /// CVE IDs.
    pub cves: Vec<String>,
}

/// Parses a FreeBSD `.asc` advisory.
pub fn parse_sa_asc(text: &str) -> MaintenanceResult<SaDetail> {
    let id = text
        .lines()
        .map(str::trim)
        .find_map(|l| {
            l.split_whitespace()
                .next()
                .filter(|w| w.starts_with("FreeBSD-SA-"))
        })
        .ok_or_else(|| MaintenanceError::parse("FreeBSD advisory", "missing advisory ID"))?
        .to_owned();
    let mut topic = String::new();
    let mut corrected = Vec::new();
    let mut cves = Vec::new();
    let mut in_corrected = false;
    for line in text.lines() {
        if let Some(t) = line.strip_prefix("Topic:") {
            topic = t.trim().to_owned();
        }
        if line.starts_with("Corrected:") {
            in_corrected = true;
        } else if !line.starts_with(' ') {
            in_corrected = false;
        }
        if in_corrected
            && line.contains("releng/")
            && let Some(r) = FreebsdRelease::parse(line)
        {
            corrected.push(r);
        }
        if line.starts_with("CVE Name:")
            && let Some(re) = CVE_RE.as_ref()
        {
            cves.extend(re.find_iter(line).map(|m| m.as_str().to_owned()));
        }
    }
    Ok(SaDetail {
        id,
        topic,
        corrected,
        cves,
    })
}

/// Assesses an advisory against the guest release.
pub fn to_finding(sa: &SaDetail, guest: FreebsdRelease, now: UtcTimestamp) -> Finding {
    let fix = sa
        .corrected
        .iter()
        .find(|r| r.major == guest.major && r.minor == guest.minor);
    let (applicable, remediation, affected) = match fix {
        Some(f) if guest.patch >= f.patch => (
            Applicability::Applicable,
            RemediationStatus::Resolved,
            format!("< {}.{}-RELEASE-p{}", f.major, f.minor, f.patch),
        ),
        Some(f) => (
            Applicability::Applicable,
            RemediationStatus::UpdateAvailable,
            format!("< {}.{}-RELEASE-p{}", f.major, f.minor, f.patch),
        ),
        None => (
            Applicability::Unassessed,
            RemediationStatus::Unresolved,
            "release branch not listed".to_owned(),
        ),
    };
    Finding {
        advisory: Advisory {
            id: sa.id.clone(),
            source: AdvisorySource::Freebsd,
            component: "freebsd".to_owned(),
            severity: AdvisorySeverity::Unknown,
            cvss: None,
            applicable,
            affected_versions: affected,
            remediation,
            assessed_at: Some(now),
        },
        aliases: sa.cves.clone(),
        summary: sa.topic.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_index() {
        let l = parse_sa_list(include_str!("../testdata/freebsd_advisories.html")).unwrap();
        let ids: Vec<&str> = l.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "FreeBSD-SA-26:12.openssl",
                "FreeBSD-SA-26:11.pf",
                "FreeBSD-SA-26:10.ktrace"
            ]
        );
        assert_eq!(l[1].date.as_deref(), Some("2026-11-18"));
        assert_eq!(l[1].topic, "pf");
        assert!(parse_sa_list("<html></html>").is_err());
        assert!(parse_sa_list("<p>FreeBSD-SA-XX:YY garbled</p>").is_err());
    }

    #[test]
    fn parses_index_with_other_layouts() {
        // Date first, extra markup, link text differs from the target.
        let html = r#"<table><tr><th>Date</th><th>Advisory</th></tr>
<TR class="x"><td><span>2026-12-09</span></td><td><a href="/security/advisories/FreeBSD-SA-26:12.openssl.asc"><b>OpenSSL</b></a></td></TR>
<tr><td>2026-11-18</td><td><a href="/security/advisories/FreeBSD-SA-26:11.pf.asc">FreeBSD-SA-26:11.pf</a></td></tr>
</table>"#;
        let l = parse_sa_list(html).unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].id, "FreeBSD-SA-26:12.openssl");
        assert_eq!(l[0].date.as_deref(), Some("2026-12-09"));
        assert_eq!(l[1].date.as_deref(), Some("2026-11-18"));
        // Plain list without table rows and without dates.
        let l = parse_sa_list("FreeBSD-SA-26:10.ktrace\nFreeBSD-SA-26:09.libc\n").unwrap();
        assert_eq!(
            l.iter().map(|e| e.topic.as_str()).collect::<Vec<_>>(),
            vec!["ktrace", "libc"]
        );
        assert!(l.iter().all(|e| e.date.is_none()));
    }

    #[test]
    fn parses_asc_and_assesses() {
        let sa = parse_sa_asc(include_str!("../testdata/freebsd_sa_openssl.asc")).unwrap();
        assert_eq!(sa.id, "FreeBSD-SA-26:12.openssl");
        assert_eq!(sa.topic, "OpenSSL multiple vulnerabilities");
        assert_eq!(sa.cves, vec!["CVE-2026-31337", "CVE-2026-31338"]);
        assert_eq!(sa.corrected.len(), 2);
        let g = FreebsdRelease::parse("FreeBSD 15.0-RELEASE-p2").unwrap();
        assert_eq!(
            g,
            FreebsdRelease {
                major: 15,
                minor: 0,
                patch: 2
            }
        );
        let f = to_finding(&sa, g, UtcTimestamp(1));
        assert_eq!(f.advisory.remediation, RemediationStatus::UpdateAvailable);
        assert_eq!(f.advisory.affected_versions, "< 15.0-RELEASE-p3");
        let f = to_finding(
            &sa,
            FreebsdRelease::parse("15.0-RELEASE-p3").unwrap(),
            UtcTimestamp(1),
        );
        assert_eq!(f.advisory.remediation, RemediationStatus::Resolved);
        let f = to_finding(
            &sa,
            FreebsdRelease::parse("16.0-RELEASE").unwrap(),
            UtcTimestamp(1),
        );
        assert_eq!(f.advisory.applicable, Applicability::Unassessed);
        assert!(parse_sa_asc("nothing here").is_err());
        assert_eq!(FreebsdRelease::parse("nope"), None);
    }
}
