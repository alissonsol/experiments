//! Requirements: QUAL-003, QUAL-004, REL-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 427233c9-f25a-475f-be73-cec1686dea12
//!
//! Run summary (`summary.json` and `summary.md`): one row per test with its
//! verdict and reason, and explicit Pass/Fail/Blocked/Skipped counts. The
//! summary never rounds blocked or skipped tests into passes and states
//! that nothing is qualified unless every required test passed.

use crate::results::{Counts, TestResult, Verdict};
use serde::{Deserialize, Serialize};

/// Schema identifier of `summary.json`.
pub const SUMMARY_SCHEMA: &str = "vop-qual/summary/v1";

/// One row of the summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryRow {
    /// Test id.
    pub id: String,
    /// Title.
    pub title: String,
    /// Verdict and reason.
    #[serde(flatten)]
    pub verdict: Verdict,
}

/// The run summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunSummary {
    /// [`SUMMARY_SCHEMA`].
    pub schema: String,
    /// Run id.
    pub run_id: String,
    /// Suite name.
    pub suite: String,
    /// Harness version.
    pub harness_version: String,
    /// Start (RFC 3339).
    pub started_at: String,
    /// End (RFC 3339).
    pub ended_at: String,
    /// Authorization status (`None` = authorized).
    pub not_authorized: Option<String>,
    /// SHA-256 of the environment file.
    pub environment_sha256: String,
    /// Evidence directory of the run.
    pub evidence_dir: String,
    /// Explicit counts.
    pub counts: Counts,
    /// Rows in execution order.
    pub tests: Vec<SummaryRow>,
}

impl RunSummary {
    /// Builds the summary from results.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        run_id: &str,
        suite: &str,
        started_at: String,
        ended_at: String,
        not_authorized: Option<String>,
        environment_sha256: String,
        evidence_dir: String,
        results: &[TestResult],
    ) -> Self {
        RunSummary {
            schema: SUMMARY_SCHEMA.into(),
            run_id: run_id.into(),
            suite: suite.into(),
            harness_version: env!("CARGO_PKG_VERSION").into(),
            started_at,
            ended_at,
            not_authorized,
            environment_sha256,
            evidence_dir,
            counts: Counts::of(results.iter().map(|r| &r.verdict)),
            tests: results
                .iter()
                .map(|r| SummaryRow {
                    id: r.test_id.clone(),
                    title: r.title.clone(),
                    verdict: r.verdict.clone(),
                })
                .collect(),
        }
    }

    /// One-line status.
    pub fn status_line(&self) -> String {
        let c = &self.counts;
        format!(
            "{} run {}: {} tests — pass {}, fail {}, blocked {}, skipped {}",
            self.suite, self.run_id, c.total, c.pass, c.fail, c.blocked, c.skipped
        )
    }

    /// Markdown rendering.
    pub fn to_markdown(&self) -> String {
        let c = &self.counts;
        let mut md = format!(
            "# vop-qual {} run `{}`\n\nHarness {}  \nStarted: {}  \nEnded: {}  \nEnvironment file SHA-256: `{}`  \nEvidence: `{}`\n\n",
            self.suite,
            self.run_id,
            self.harness_version,
            self.started_at,
            self.ended_at,
            self.environment_sha256,
            self.evidence_dir
        );
        if let Some(reason) = &self.not_authorized {
            md.push_str(&format!("**{reason}.** Every test is Blocked.\n\n"));
        }
        md.push_str(&format!(
            "| Total | Pass | Fail | Blocked | Skipped |\n|---:|---:|---:|---:|---:|\n| {} | {} | {} | {} | {} |\n\n",
            c.total, c.pass, c.fail, c.blocked, c.skipped
        ));
        md.push_str("| Test | Title | Verdict | Reason |\n|---|---|---|---|\n");
        for row in &self.tests {
            md.push_str(&format!(
                "| [{id}]({id}/procedure.md) | {} | {} | {} |\n",
                escape_cell(&row.title),
                row.verdict.label().to_ascii_uppercase(),
                escape_cell(row.verdict.reason()),
                id = row.id,
            ));
        }
        md.push_str(if c.all_passed() {
            "\nEvery test of this run passed. Qualification still requires every mandatory test and gate of the specification to pass with preserved evidence.\n"
        } else {
            "\nThis run does not demonstrate qualification: Blocked and Skipped tests are not passes (QUAL-003).\n"
        });
        md
    }
}

fn escape_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::results::Verdict;

    fn result(id: &str, verdict: Verdict) -> TestResult {
        TestResult {
            run_id: "r".into(),
            test_id: id.into(),
            kind: "acceptance".into(),
            title: format!("title|{id}"),
            requirements: vec![],
            configuration: serde_json::Value::Null,
            inputs: serde_json::Value::Null,
            procedure: vec![],
            expected: String::new(),
            observed: String::new(),
            started_at: String::new(),
            ended_at: String::new(),
            steps: vec![],
            verdict,
        }
    }

    #[test]
    fn counts_and_markdown() {
        let results = vec![
            result("AT-01", Verdict::Pass),
            result(
                "AT-02",
                Verdict::Fail {
                    reason: "step 1: x".into(),
                },
            ),
            result(
                "AT-03",
                Verdict::Blocked {
                    reason: "no\nclient".into(),
                },
            ),
            result(
                "AT-04",
                Verdict::Skipped {
                    reason: "excluded".into(),
                },
            ),
            result("AT-05", Verdict::Blocked { reason: "b".into() }),
        ];
        let s = RunSummary::new(
            "r1",
            "acceptance",
            "t0".into(),
            "t1".into(),
            None,
            "abc".into(),
            "/e/r1".into(),
            &results,
        );
        assert_eq!(
            s.counts,
            Counts {
                total: 5,
                pass: 1,
                fail: 1,
                blocked: 2,
                skipped: 1
            }
        );
        assert_eq!(
            s.status_line(),
            "acceptance run r1: 5 tests — pass 1, fail 1, blocked 2, skipped 1"
        );
        let md = s.to_markdown();
        assert!(md.contains("| 5 | 1 | 1 | 2 | 1 |"));
        assert!(
            md.contains("| [AT-03](AT-03/procedure.md) | title\\|AT-03 | BLOCKED | no client |")
        );
        assert!(md.contains("does not demonstrate qualification"));
        assert!(!md.contains("Every test is Blocked"));
        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json["tests"][1]["verdict"], "fail");
        assert_eq!(json["counts"]["blocked"], 2);
        let back: RunSummary = serde_json::from_value(json).unwrap();
        assert_eq!(back, s);

        let all = RunSummary::new(
            "r2",
            "feasibility",
            "a".into(),
            "b".into(),
            Some("no flag".into()),
            "h".into(),
            "d".into(),
            &results[..1],
        );
        let md = all.to_markdown();
        assert!(md.contains("Every test of this run passed"));
        assert!(md.contains("**no flag.** Every test is Blocked."));
    }
}
