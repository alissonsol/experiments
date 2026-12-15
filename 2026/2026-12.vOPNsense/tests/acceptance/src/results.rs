//! Requirements: QUAL-003, REL-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4211c51f-2449-44cb-a345-1d63d0fefed2
//!
//! Verdicts and result records. A test passes only if every step of its
//! procedure was executed and passed; `Blocked` and `Skipped` never count as
//! `Pass` (QUAL-003, REL-003). The run summary carries explicit
//! Pass/Fail/Blocked/Skipped counts.

use serde::{Deserialize, Serialize};

/// Final verdict of a test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum Verdict {
    /// Every step executed and passed.
    Pass,
    /// A step observed a result contrary to the expected result.
    Fail {
        /// Why.
        reason: String,
    },
    /// The test could not be executed or completed.
    Blocked {
        /// Why.
        reason: String,
    },
    /// Excluded by the operator for this run.
    Skipped {
        /// Why.
        reason: String,
    },
}

impl Verdict {
    /// Lowercase label.
    pub fn label(&self) -> &'static str {
        match self {
            Verdict::Pass => "pass",
            Verdict::Fail { .. } => "fail",
            Verdict::Blocked { .. } => "blocked",
            Verdict::Skipped { .. } => "skipped",
        }
    }

    /// Reason text (empty for `Pass`).
    pub fn reason(&self) -> &str {
        match self {
            Verdict::Pass => "",
            Verdict::Fail { reason }
            | Verdict::Blocked { reason }
            | Verdict::Skipped { reason } => reason,
        }
    }

    /// True only for `Pass`.
    pub fn is_pass(&self) -> bool {
        matches!(self, Verdict::Pass)
    }
}

/// Outcome of one procedure step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum StepOutcome {
    /// Observed as expected.
    Pass,
    /// Observed contrary to expectation.
    Fail {
        /// Why.
        reason: String,
    },
    /// Could not be executed or concluded.
    Blocked {
        /// Why.
        reason: String,
    },
    /// Not executed (an earlier step did not pass, or the test was blocked
    /// before execution).
    NotExecuted,
}

impl StepOutcome {
    /// Convenience constructor.
    pub fn fail(reason: impl Into<String>) -> Self {
        StepOutcome::Fail {
            reason: reason.into(),
        }
    }

    /// Convenience constructor.
    pub fn blocked(reason: impl Into<String>) -> Self {
        StepOutcome::Blocked {
            reason: reason.into(),
        }
    }
}

/// Recorded result of one step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepRecord {
    /// 1-based index.
    pub index: usize,
    /// Description (procedure line).
    pub description: String,
    /// Step definition.
    pub step: serde_json::Value,
    /// Start time (RFC 3339), if executed.
    pub started_at: Option<String>,
    /// End time (RFC 3339), if executed.
    pub ended_at: Option<String>,
    /// Outcome.
    pub outcome: StepOutcome,
    /// Observed result in words.
    pub observed: String,
    /// Raw measurements (API bodies, exit codes, counts).
    pub raw: serde_json::Value,
    /// Log file name under `logs/`, if any.
    pub log: Option<String>,
}

/// QUAL-003 record of one test.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TestResult {
    /// Run id.
    pub run_id: String,
    /// Test id.
    pub test_id: String,
    /// `acceptance` or `feasibility`.
    pub kind: String,
    /// Title.
    pub title: String,
    /// Requirements covered.
    pub requirements: Vec<String>,
    /// Configuration reference: environment file digest and appliance
    /// snapshot files of the run.
    pub configuration: serde_json::Value,
    /// Inputs (actions and argv used, origin objects).
    pub inputs: serde_json::Value,
    /// Procedure lines.
    pub procedure: Vec<String>,
    /// Expected result (spec text).
    pub expected: String,
    /// Observed result in words.
    pub observed: String,
    /// Start time.
    pub started_at: String,
    /// End time.
    pub ended_at: String,
    /// Steps with raw measurements.
    pub steps: Vec<StepRecord>,
    /// Verdict.
    #[serde(flatten)]
    pub verdict: Verdict,
}

/// Explicit counts of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Counts {
    /// Tests in the run.
    pub total: usize,
    /// Passed.
    pub pass: usize,
    /// Failed.
    pub fail: usize,
    /// Blocked.
    pub blocked: usize,
    /// Skipped.
    pub skipped: usize,
}

impl Counts {
    /// Counts verdicts.
    pub fn of<'a>(verdicts: impl IntoIterator<Item = &'a Verdict>) -> Counts {
        let mut c = Counts::default();
        for v in verdicts {
            c.total += 1;
            match v {
                Verdict::Pass => c.pass += 1,
                Verdict::Fail { .. } => c.fail += 1,
                Verdict::Blocked { .. } => c.blocked += 1,
                Verdict::Skipped { .. } => c.skipped += 1,
            }
        }
        c
    }

    /// True only if at least one test ran and all of them passed.
    pub fn all_passed(&self) -> bool {
        self.total > 0 && self.pass == self.total
    }

    /// Process exit code: 0 all passed, 3 any failure, 4 otherwise
    /// (blocked, skipped or empty).
    pub fn exit_code(&self) -> u8 {
        if self.fail > 0 {
            3
        } else if self.all_passed() {
            0
        } else {
            4
        }
    }
}

/// Combines step outcomes into a verdict: any failure fails, any blocked or
/// unexecuted step blocks, and only a complete list of passes passes.
pub fn combine(steps: &[StepRecord]) -> Verdict {
    if steps.is_empty() {
        return Verdict::Blocked {
            reason: "procedure has no steps".into(),
        };
    }
    if let Some((i, reason)) = steps.iter().find_map(|s| match &s.outcome {
        StepOutcome::Fail { reason } => Some((s.index, reason)),
        _ => None,
    }) {
        return Verdict::Fail {
            reason: format!("step {i}: {reason}"),
        };
    }
    if let Some((i, reason)) = steps.iter().find_map(|s| match &s.outcome {
        StepOutcome::Blocked { reason } => Some((s.index, reason)),
        _ => None,
    }) {
        return Verdict::Blocked {
            reason: format!("step {i}: {reason}"),
        };
    }
    if let Some(s) = steps.iter().find(|s| s.outcome == StepOutcome::NotExecuted) {
        return Verdict::Blocked {
            reason: format!("step {} was not executed", s.index),
        };
    }
    Verdict::Pass
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(index: usize, outcome: StepOutcome) -> StepRecord {
        StepRecord {
            index,
            description: String::new(),
            step: serde_json::Value::Null,
            started_at: None,
            ended_at: None,
            outcome,
            observed: String::new(),
            raw: serde_json::Value::Null,
            log: None,
        }
    }

    #[test]
    fn combine_rules() {
        assert!(matches!(combine(&[]), Verdict::Blocked { .. }));
        assert_eq!(
            combine(&[rec(1, StepOutcome::Pass), rec(2, StepOutcome::Pass)]),
            Verdict::Pass
        );
        let v = combine(&[
            rec(1, StepOutcome::blocked("b")),
            rec(2, StepOutcome::fail("f")),
        ]);
        assert_eq!(
            v,
            Verdict::Fail {
                reason: "step 2: f".into()
            }
        );
        let v = combine(&[rec(1, StepOutcome::Pass), rec(2, StepOutcome::blocked("b"))]);
        assert_eq!(
            v,
            Verdict::Blocked {
                reason: "step 2: b".into()
            }
        );
        let v = combine(&[rec(1, StepOutcome::Pass), rec(2, StepOutcome::NotExecuted)]);
        assert_eq!(
            v,
            Verdict::Blocked {
                reason: "step 2 was not executed".into()
            }
        );
    }

    #[test]
    fn counts_and_exit_codes() {
        let pass = Verdict::Pass;
        let fail = Verdict::Fail { reason: "x".into() };
        let blocked = Verdict::Blocked { reason: "y".into() };
        let skipped = Verdict::Skipped { reason: "z".into() };
        let c = Counts::of([&pass, &fail, &blocked, &skipped, &blocked]);
        assert_eq!(
            c,
            Counts {
                total: 5,
                pass: 1,
                fail: 1,
                blocked: 2,
                skipped: 1
            }
        );
        assert_eq!(c.exit_code(), 3);
        assert!(!c.all_passed());
        let c = Counts::of([&pass, &pass]);
        assert!(c.all_passed());
        assert_eq!(c.exit_code(), 0);
        let c = Counts::of([&pass, &skipped]);
        assert_eq!(c.exit_code(), 4);
        assert_eq!(Counts::of([]).exit_code(), 4);
        assert!(!Counts::default().all_passed());
    }

    #[test]
    fn verdict_helpers_and_serde() {
        assert_eq!(Verdict::Pass.label(), "pass");
        assert_eq!(Verdict::Pass.reason(), "");
        assert!(Verdict::Pass.is_pass());
        let b = Verdict::Blocked { reason: "r".into() };
        assert_eq!(b.label(), "blocked");
        assert_eq!(b.reason(), "r");
        assert!(!b.is_pass());
        assert_eq!(Verdict::Fail { reason: "r".into() }.label(), "fail");
        assert_eq!(Verdict::Skipped { reason: "s".into() }.label(), "skipped");
        let json = serde_json::to_value(&b).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"verdict": "blocked", "reason": "r"})
        );
        let back: Verdict = serde_json::from_value(json).unwrap();
        assert_eq!(back, b);
        let o = serde_json::to_value(StepOutcome::NotExecuted).unwrap();
        assert_eq!(o, serde_json::json!({"outcome": "not_executed"}));
    }
}
