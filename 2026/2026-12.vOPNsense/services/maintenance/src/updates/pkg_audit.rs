//! Requirements: PRE-004, UPD-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 421a8358-5c3e-4d67-992e-8b1b591a6253
//! Parser for `pkg audit -F --raw=json` (VuXML matches of the installed
//! guest packages), returned by `vop-guestd` as JSON.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{MaintenanceError, MaintenanceResult};

/// One VuXML issue affecting an installed package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkgAuditIssue {
    /// Affected version ranges (`< 8.17.0_1`).
    pub affected: Vec<String>,
    /// VuXML description (`curl -- multiple vulnerabilities`).
    pub description: String,
    /// CVE identifiers.
    pub cves: Vec<String>,
    /// VuXML URL.
    pub url: Option<String>,
}

impl PkgAuditIssue {
    /// VuXML identifier (UUID from the URL), falling back to the first CVE.
    pub fn vuxml_id(&self) -> Option<String> {
        self.url
            .as_deref()
            .and_then(|u| u.rsplit('/').next())
            .and_then(|f| f.strip_suffix(".html"))
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| self.cves.first().cloned())
    }
}

/// A vulnerable package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkgAuditPackage {
    /// Package name.
    pub name: String,
    /// Installed version.
    pub version: String,
    /// Issues.
    pub issues: Vec<PkgAuditIssue>,
}

fn strings(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_owned))
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

/// Parses `pkg audit` JSON output. Packages are sorted by name.
pub fn parse_pkg_audit(json: &str) -> MaintenanceResult<Vec<PkgAuditPackage>> {
    const WHAT: &str = "pkg audit JSON";
    let v: Value = serde_json::from_str(json).map_err(|e| MaintenanceError::parse(WHAT, e))?;
    let Some(pkgs) = v.get("packages") else {
        // `pkg audit` omits `packages` when nothing is vulnerable.
        return if v.get("pkg_count").is_some() {
            Ok(Vec::new())
        } else {
            Err(MaintenanceError::parse(
                WHAT,
                "missing packages and pkg_count",
            ))
        };
    };
    let Value::Object(map) = pkgs else {
        return Err(MaintenanceError::parse(WHAT, "packages is not an object"));
    };
    let mut out = Vec::new();
    for (name, p) in map {
        let version = p
            .get("version")
            .and_then(Value::as_str)
            .ok_or_else(|| MaintenanceError::parse(WHAT, format!("{name}: missing version")))?;
        let issues = match p.get("issues") {
            Some(Value::Array(items)) => items
                .iter()
                .map(|i| PkgAuditIssue {
                    affected: strings(i.get("Affected versions")),
                    description: i
                        .get("description")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    cves: strings(i.get("cve")),
                    url: i.get("url").and_then(Value::as_str).map(str::to_owned),
                })
                .collect(),
            Some(_) => {
                return Err(MaintenanceError::parse(
                    WHAT,
                    format!("{name}: issues is not an array"),
                ));
            }
            None => Vec::new(),
        };
        out.push(PkgAuditPackage {
            name: name.clone(),
            version: version.to_owned(),
            issues,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sample() {
        let p = parse_pkg_audit(include_str!("../testdata/pkg_audit.json")).unwrap();
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].name, "curl");
        assert_eq!(p[0].issues[0].cves, vec!["CVE-2026-1001", "CVE-2026-1002"]);
        assert_eq!(
            p[0].issues[0].vuxml_id().as_deref(),
            Some("1b2c3d4e-c0de-11f0-8000-a8a1599412c6")
        );
        assert_eq!(p[1].issues.len(), 2);
        assert!(p[1].issues[1].cves.is_empty());
        assert_eq!(p[1].issues[0].affected, vec!["< 7.1_1"]);
    }

    #[test]
    fn edge_cases() {
        assert!(parse_pkg_audit(r#"{"pkg_count":0}"#).unwrap().is_empty());
        assert!(parse_pkg_audit("{}").is_err());
        assert!(parse_pkg_audit("x").is_err());
        assert!(parse_pkg_audit(r#"{"packages":[]}"#).is_err());
        assert!(parse_pkg_audit(r#"{"packages":{"a":{}}}"#).is_err());
        assert!(parse_pkg_audit(r#"{"packages":{"a":{"version":"1","issues":{}}}}"#).is_err());
        let p = parse_pkg_audit(r#"{"packages":{"a":{"version":"1"}}}"#).unwrap();
        assert!(p[0].issues.is_empty());
        let p = parse_pkg_audit(r#"{"packages":{"a":{"version":"1","issues":[{"cve":"CVE-1"}]}}}"#)
            .unwrap();
        assert_eq!(p[0].issues[0].vuxml_id().as_deref(), Some("CVE-1"));
        let i = PkgAuditIssue {
            affected: vec![],
            description: String::new(),
            cves: vec![],
            url: None,
        };
        assert_eq!(i.vuxml_id(), None);
    }
}
