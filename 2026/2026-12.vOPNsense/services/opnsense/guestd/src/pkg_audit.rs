//! Requirements: PRE-004, PRE-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4212f5d6-960f-42b8-a660-644dc41abd71
//!
//! `POST /v1/pkg/audit` (design 11.3): runs `pkg audit -F --raw=json`
//! (VuXML) and converts its JSON into [`PkgAuditReport`]. `pkg audit` exits
//! 1 when vulnerable packages are found, which is a successful run.

use crate::error::GuestdError;
use crate::sys::{Clock, Cmd, CommandRunner};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use vop_contracts::guest::{PkgAuditReport, PkgVulnerability};

#[derive(Debug, Deserialize)]
struct RawReport {
    #[serde(default)]
    packages: BTreeMap<String, RawPackage>,
}

#[derive(Debug, Deserialize)]
struct RawPackage {
    #[serde(default)]
    version: String,
    #[serde(default)]
    issues: Vec<RawIssue>,
}

#[derive(Debug, Deserialize)]
struct RawIssue {
    #[serde(default)]
    description: String,
    #[serde(default)]
    cve: Vec<String>,
    #[serde(default)]
    url: String,
}

/// VuXML id from a vuxml URL (`.../vuxml/<id>.html`).
fn vuxml_id(url: &str) -> String {
    url.rsplit('/')
        .next()
        .map(|s| s.trim_end_matches(".html").to_owned())
        .unwrap_or_default()
}

/// Parses `pkg audit --raw=json` output.
pub fn parse_pkg_audit(json: &str) -> Result<Vec<PkgVulnerability>, GuestdError> {
    let raw: RawReport =
        serde_json::from_str(json.trim()).map_err(|e| GuestdError::parse("pkg audit", e))?;
    let mut out = Vec::new();
    for (name, p) in raw.packages {
        for i in p.issues {
            out.push(PkgVulnerability {
                package: name.clone(),
                version: p.version.clone(),
                vuxml_id: vuxml_id(&i.url),
                cves: i.cve,
                description: i.description,
            });
        }
    }
    Ok(out)
}

/// Runs the audit.
pub async fn run_audit(
    runner: &Arc<dyn CommandRunner>,
    pkg: &str,
    clock: &Arc<dyn Clock>,
) -> Result<PkgAuditReport, GuestdError> {
    let cmd = Cmd::new(pkg, &["audit", "-F", "--raw=json"])?.with_timeout(Duration::from_secs(300));
    let out = runner.run(&cmd).await?;
    if !matches!(out.status, Some(0) | Some(1)) {
        return Err(GuestdError::Command {
            program: "pkg audit -F".into(),
            detail: out.detail(),
        });
    }
    // `pkg` may print progress lines before the JSON document.
    let json = out.stdout.find('{').map_or("", |i| &out.stdout[i..]);
    Ok(PkgAuditReport {
        ran_at: clock.now(),
        vulnerable: parse_pkg_audit(json)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::CmdOutput;
    use crate::sys::fake::{FakeClock, FakeRunner};

    const RAW: &str = r#"vulnxml file up-to-date
{"pkg_count":1,"packages":{"squid":{"version":"6.12","issue_count":1,"issues":[{"Affected":["<6.13"],"description":"squid -- denial of service","cve":["CVE-2026-0001"],"url":"https://vuxml.freebsd.org/freebsd/0a1b2c3d-0000-11f0-8000-000000000000.html"}]}}}"#;

    #[tokio::test]
    async fn audit_parses_and_tolerates_exit_one() {
        let runner = Arc::new(FakeRunner::new());
        let r: Arc<dyn CommandRunner> = runner.clone();
        let clock: Arc<dyn Clock> = Arc::new(FakeClock::at(3));
        runner.on(
            &["/usr/sbin/pkg", "audit", "-F", "--raw=json"],
            CmdOutput {
                status: Some(1),
                stdout: RAW.into(),
                stderr: String::new(),
            },
        );
        let rep = run_audit(&r, "/usr/sbin/pkg", &clock).await.expect("audit");
        assert_eq!(rep.vulnerable.len(), 1);
        assert_eq!(
            rep.vulnerable[0].vuxml_id,
            "0a1b2c3d-0000-11f0-8000-000000000000"
        );
        assert_eq!(rep.vulnerable[0].cves, vec!["CVE-2026-0001"]);
        runner.on(&["/usr/sbin/pkg"], CmdOutput::ok("{\"pkg_count\":0}"));
        assert!(
            run_audit(&r, "/usr/sbin/pkg", &clock)
                .await
                .expect("clean")
                .vulnerable
                .is_empty()
        );
        runner.on(
            &["/usr/sbin/pkg"],
            CmdOutput::failed(3, "pkg: fetch failed"),
        );
        assert!(run_audit(&r, "/usr/sbin/pkg", &clock).await.is_err());
        runner.on(&["/usr/sbin/pkg"], CmdOutput::ok("no json"));
        assert!(run_audit(&r, "/usr/sbin/pkg", &clock).await.is_err());
    }
}
