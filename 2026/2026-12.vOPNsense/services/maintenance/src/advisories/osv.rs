//! Requirements: PRE-004, UPD-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 420e6885-d1bf-4c5f-a683-fc7c6d8c1245
//! OSV.dev client (`POST /v1/querybatch`, `GET /v1/vulns/{id}`) for Rust
//! crates and npm packages. Privacy rule: requests carry only ecosystem,
//! package name and version; no host-identifying data and no extra headers.

use std::collections::BTreeMap;
use std::time::Duration;

use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use vop_domain::UtcTimestamp;
use vop_domain::versions::{
    Advisory, AdvisorySeverity, AdvisorySource, Applicability, RemediationStatus,
};

use super::Finding;
use super::cvss::base_score_v3;
use crate::error::{MaintenanceError, MaintenanceResult};

/// Public OSV API base URL.
pub const DEFAULT_BASE_URL: &str = "https://api.osv.dev";
/// Maximum queries per batch accepted by OSV.
pub const MAX_BATCH: usize = 1000;
/// Request timeout.
pub const TIMEOUT: Duration = Duration::from_secs(30);
const SOURCE: &str = "osv.dev";

static OSV_ID_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$").ok());

/// One package to query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsvPackage {
    /// OSV ecosystem (`crates.io`, `npm`).
    pub ecosystem: String,
    /// Package name.
    pub name: String,
    /// Exact version.
    pub version: String,
}

#[derive(Serialize)]
struct QueryPackage<'a> {
    name: &'a str,
    ecosystem: &'a str,
}

#[derive(Serialize)]
struct Query<'a> {
    package: QueryPackage<'a>,
    version: &'a str,
}

#[derive(Serialize)]
struct BatchRequest<'a> {
    queries: Vec<Query<'a>>,
}

#[derive(Deserialize)]
struct BatchVuln {
    id: String,
}

#[derive(Deserialize)]
struct BatchResult {
    #[serde(default)]
    vulns: Vec<BatchVuln>,
}

#[derive(Deserialize)]
struct BatchResponse {
    #[serde(default)]
    results: Vec<BatchResult>,
}

/// `severity[]` entry of an OSV record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsvSeverity {
    /// `CVSS_V3`, `CVSS_V4`, ...
    #[serde(rename = "type")]
    pub kind: String,
    /// Vector string.
    pub score: String,
}

/// Range event.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OsvEvent {
    /// Introduced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introduced: Option<String>,
    /// Fixed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed: Option<String>,
    /// Last affected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_affected: Option<String>,
}

/// Affected range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsvRange {
    /// Range type.
    #[serde(rename = "type")]
    pub kind: String,
    /// Events.
    #[serde(default)]
    pub events: Vec<OsvEvent>,
}

/// Affected package entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsvAffected {
    /// Ranges.
    #[serde(default)]
    pub ranges: Vec<OsvRange>,
}

/// The parts of an OSV vulnerability record used here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsvVuln {
    /// ID.
    pub id: String,
    /// Summary.
    #[serde(default)]
    pub summary: Option<String>,
    /// Aliases.
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Severity vectors.
    #[serde(default)]
    pub severity: Vec<OsvSeverity>,
    /// Affected entries.
    #[serde(default)]
    pub affected: Vec<OsvAffected>,
    /// Database-specific data (GHSA `severity`).
    #[serde(default)]
    pub database_specific: Option<serde_json::Value>,
}

impl OsvVuln {
    /// Highest computable CVSS v3 base score.
    pub fn cvss(&self) -> Option<f32> {
        self.severity
            .iter()
            .filter(|s| s.kind == "CVSS_V3")
            .filter_map(|s| base_score_v3(&s.score).ok())
            .fold(None, |acc: Option<f32>, s| {
                Some(acc.map_or(s, |a| a.max(s)))
            })
    }

    /// Vendor severity from `database_specific.severity`.
    pub fn vendor_severity(&self) -> AdvisorySeverity {
        let s = self
            .database_specific
            .as_ref()
            .and_then(|d| d.get("severity"))
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_ascii_uppercase();
        match s.as_str() {
            "CRITICAL" => AdvisorySeverity::Critical,
            "HIGH" => AdvisorySeverity::High,
            "MODERATE" | "MEDIUM" => AdvisorySeverity::Medium,
            "LOW" => AdvisorySeverity::Low,
            _ => AdvisorySeverity::Unknown,
        }
    }

    /// Fixed versions listed in the ranges.
    pub fn fixed_versions(&self) -> Vec<String> {
        self.affected
            .iter()
            .flat_map(|a| a.ranges.iter())
            .flat_map(|r| r.events.iter())
            .filter_map(|e| e.fixed.clone())
            .collect()
    }

    /// Human-readable range text (`>= 1.0.0, < 1.13.2`).
    pub fn affected_text(&self) -> String {
        let mut parts = Vec::new();
        for r in self.affected.iter().flat_map(|a| a.ranges.iter()) {
            let mut p = Vec::new();
            for e in &r.events {
                if let Some(i) = e.introduced.as_deref().filter(|i| *i != "0") {
                    p.push(format!(">= {i}"));
                }
                if let Some(f) = &e.fixed {
                    p.push(format!("< {f}"));
                }
                if let Some(l) = &e.last_affected {
                    p.push(format!("<= {l}"));
                }
            }
            if p.is_empty() {
                p.push("all versions".to_owned());
            }
            parts.push(p.join(", "));
        }
        parts.join("; ")
    }

    /// Converts into a finding for `pkg`. OSV only returns a record for an
    /// exact affected version, so applicability is `Applicable`.
    pub fn to_finding(&self, pkg: &OsvPackage, now: UtcTimestamp) -> Finding {
        let remediation = if self.fixed_versions().is_empty() {
            RemediationStatus::Unresolved
        } else {
            RemediationStatus::UpdateAvailable
        };
        Finding {
            advisory: Advisory {
                id: self.id.clone(),
                source: AdvisorySource::Osv,
                component: format!("{}:{}", pkg.ecosystem, pkg.name),
                severity: self.vendor_severity(),
                cvss: self.cvss(),
                applicable: Applicability::Applicable,
                affected_versions: self.affected_text(),
                remediation,
                assessed_at: Some(now),
            },
            aliases: self.aliases.clone(),
            summary: self.summary.clone().unwrap_or_default(),
        }
    }
}

fn http_err(e: impl std::fmt::Display) -> MaintenanceError {
    MaintenanceError::Http {
        source_name: SOURCE,
        detail: e.to_string(),
    }
}

/// OSV.dev client.
#[derive(Debug, Clone)]
pub struct OsvClient {
    base: String,
    http: reqwest::Client,
}

/// Accepts `https://` URLs, and plain `http://` only when the host is
/// exactly a loopback name or address (`127.0.0.1`, `::1`, `localhost`),
/// for tests. Credentials in the URL are refused.
fn check_base_url(base: &str) -> MaintenanceResult<()> {
    let url = reqwest::Url::parse(base).map_err(|e| MaintenanceError::invalid("base_url", e))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(MaintenanceError::invalid(
            "base_url",
            "credentials are not allowed",
        ));
    }
    // `host_str` is normalized by the URL parser (lowercase, IPv6 in brackets).
    let host = url.host_str().unwrap_or_default();
    let loopback = matches!(host, "localhost" | "127.0.0.1" | "[::1]");
    match url.scheme() {
        "https" if !host.is_empty() => Ok(()),
        "http" if loopback => Ok(()),
        _ => Err(MaintenanceError::invalid(
            "base_url",
            "must be https (or http on loopback for tests)",
        )),
    }
}

impl OsvClient {
    /// Creates a client for `base_url` (normally [`DEFAULT_BASE_URL`]).
    pub fn new(base_url: &str) -> MaintenanceResult<Self> {
        let base = base_url.trim_end_matches('/');
        check_base_url(base)?;
        let http = reqwest::Client::builder()
            .timeout(TIMEOUT)
            .user_agent("vopnsense-advisories")
            .build()
            .map_err(http_err)?;
        Ok(Self {
            base: base.to_owned(),
            http,
        })
    }

    /// Queries vulnerability IDs for each package (result `i` belongs to
    /// `pkgs[i]`). Large inputs are split into batches of [`MAX_BATCH`].
    pub async fn query_batch(&self, pkgs: &[OsvPackage]) -> MaintenanceResult<Vec<Vec<String>>> {
        let mut out = Vec::with_capacity(pkgs.len());
        for chunk in pkgs.chunks(MAX_BATCH) {
            let body = BatchRequest {
                queries: chunk
                    .iter()
                    .map(|p| Query {
                        package: QueryPackage {
                            name: &p.name,
                            ecosystem: &p.ecosystem,
                        },
                        version: &p.version,
                    })
                    .collect(),
            };
            let resp = self
                .http
                .post(format!("{}/v1/querybatch", self.base))
                .json(&body)
                .send()
                .await
                .map_err(http_err)?
                .error_for_status()
                .map_err(http_err)?;
            let parsed: BatchResponse = resp.json().await.map_err(http_err)?;
            if parsed.results.len() != chunk.len() {
                return Err(MaintenanceError::parse(
                    "OSV querybatch response",
                    format!(
                        "{} results for {} queries",
                        parsed.results.len(),
                        chunk.len()
                    ),
                ));
            }
            out.extend(
                parsed
                    .results
                    .into_iter()
                    .map(|r| r.vulns.into_iter().map(|v| v.id).collect()),
            );
        }
        Ok(out)
    }

    /// Fetches one vulnerability record.
    pub async fn vuln(&self, id: &str) -> MaintenanceResult<OsvVuln> {
        if !OSV_ID_RE.as_ref().is_some_and(|r| r.is_match(id)) {
            return Err(MaintenanceError::invalid("osv id", "unexpected characters"));
        }
        self.http
            .get(format!("{}/v1/vulns/{id}", self.base))
            .send()
            .await
            .map_err(http_err)?
            .error_for_status()
            .map_err(http_err)?
            .json()
            .await
            .map_err(http_err)
    }

    /// Queries all packages and returns one finding per (package, vuln).
    pub async fn assess(
        &self,
        pkgs: &[OsvPackage],
        now: UtcTimestamp,
    ) -> MaintenanceResult<Vec<Finding>> {
        let ids = self.query_batch(pkgs).await?;
        let mut cache: BTreeMap<String, OsvVuln> = BTreeMap::new();
        let mut out = Vec::new();
        for (pkg, vulns) in pkgs.iter().zip(ids) {
            for id in vulns {
                if !cache.contains_key(&id) {
                    let v = self.vuln(&id).await?;
                    cache.insert(id.clone(), v);
                }
                if let Some(v) = cache.get(&id) {
                    out.push(v.to_finding(pkg, now));
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_json, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn pkgs() -> Vec<OsvPackage> {
        vec![
            OsvPackage {
                ecosystem: "crates.io".into(),
                name: "hyper".into(),
                version: "1.13.1".into(),
            },
            OsvPackage {
                ecosystem: "npm".into(),
                name: "left-pad".into(),
                version: "1.3.0".into(),
            },
        ]
    }

    #[tokio::test]
    async fn querybatch_and_details() {
        let server = MockServer::start().await;
        let expected = serde_json::json!({"queries": [
            {"package": {"name": "hyper", "ecosystem": "crates.io"}, "version": "1.13.1"},
            {"package": {"name": "left-pad", "ecosystem": "npm"}, "version": "1.3.0"}
        ]});
        Mock::given(method("POST"))
            .and(path("/v1/querybatch"))
            .and(body_json(&expected))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(include_str!("../testdata/osv_querybatch_response.json")),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/vulns/RUSTSEC-2026-0007"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(include_str!("../testdata/osv_vuln_rustsec.json")),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/vulns/GHSA-abcd-1234-wxyz"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(include_str!("../testdata/osv_vuln_ghsa.json")),
            )
            .expect(1)
            .mount(&server)
            .await;
        let c = OsvClient::new(&server.uri()).unwrap();
        let f = c.assess(&pkgs(), UtcTimestamp(7)).await.unwrap();
        assert_eq!(f.len(), 2);
        let r = &f[0].advisory;
        assert_eq!(r.id, "RUSTSEC-2026-0007");
        assert_eq!(r.component, "crates.io:hyper");
        assert_eq!(r.cvss, Some(9.8));
        assert_eq!(r.remediation, RemediationStatus::UpdateAvailable);
        assert_eq!(r.affected_versions, ">= 1.0.0, < 1.13.2");
        assert_eq!(
            super::super::severity_class(r),
            super::super::SeverityClass::Critical
        );
        assert!(f[0].aliases.contains(&"CVE-2026-40001".to_owned()));
        let g = &f[1].advisory;
        assert_eq!(g.severity, AdvisorySeverity::Medium);
        assert_eq!(g.cvss, None, "CVSS v4 vectors are not converted");
        assert_eq!(g.remediation, RemediationStatus::Unresolved);
        assert_eq!(g.affected_versions, "all versions");
        // Requests carried only the package data.
        let reqs = server.received_requests().await.unwrap();
        let post = reqs.iter().find(|r| r.method.as_str() == "POST").unwrap();
        let body: serde_json::Value = serde_json::from_slice(&post.body).unwrap();
        assert_eq!(body, expected);
        assert!(
            post.headers.get("cookie").is_none() && post.headers.get("authorization").is_none()
        );
    }

    #[tokio::test]
    async fn errors_are_reported() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/querybatch"))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"results":[{}]}"#))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/vulns/X-1"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        let c = OsvClient::new(&format!("{}/", server.uri())).unwrap();
        let e = c.query_batch(&pkgs()).await.unwrap_err();
        assert!(e.to_string().contains("1 results for 2 queries"), "{e}");
        let e = c.vuln("X-1").await.unwrap_err();
        assert!(matches!(e, MaintenanceError::Http { .. }));
        assert!(matches!(
            c.vuln("../etc/passwd").await,
            Err(MaintenanceError::InvalidArgument { .. })
        ));
        assert!(OsvClient::new("http://example.com").is_err());
        for bad in [
            "http://localhost.example.net",
            "http://127.0.0.1.attacker.tld",
            "http://127.0.0.2",
            "ftp://api.osv.dev",
            "https://user:pw@api.osv.dev",
            "not a url",
        ] {
            assert!(OsvClient::new(bad).is_err(), "{bad}");
        }
        for good in [
            "https://api.osv.dev",
            "http://localhost:8080",
            "http://[::1]:1",
            "http://127.0.0.1",
        ] {
            assert!(OsvClient::new(good).is_ok(), "{good}");
        }
        let unreachable = OsvClient::new("http://127.0.0.1:9").unwrap();
        assert!(unreachable.query_batch(&pkgs()).await.is_err());
        assert!(c.query_batch(&[]).await.unwrap().is_empty());
    }

    #[test]
    fn vuln_helpers() {
        let mut v: OsvVuln =
            serde_json::from_str(include_str!("../testdata/osv_vuln_rustsec.json")).unwrap();
        assert_eq!(v.vendor_severity(), AdvisorySeverity::Unknown);
        v.database_specific = Some(serde_json::json!({"severity": "critical"}));
        assert_eq!(v.vendor_severity(), AdvisorySeverity::Critical);
        v.database_specific = Some(serde_json::json!({"severity": "HIGH"}));
        assert_eq!(v.vendor_severity(), AdvisorySeverity::High);
        v.database_specific = Some(serde_json::json!({"severity": "LOW"}));
        assert_eq!(v.vendor_severity(), AdvisorySeverity::Low);
        v.affected[0].ranges[0].events.push(OsvEvent {
            last_affected: Some("0.9".into()),
            ..Default::default()
        });
        assert!(v.affected_text().ends_with("<= 0.9"));
        v.severity.push(OsvSeverity {
            kind: "CVSS_V3".into(),
            score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H".into(),
        });
        assert_eq!(v.cvss(), Some(10.0));
    }
}
