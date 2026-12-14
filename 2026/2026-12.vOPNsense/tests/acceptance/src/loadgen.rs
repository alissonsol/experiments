//! Requirements: TEST-P05, PERF-001, PERF-002, PERF-003, QUAL-003
//!
//! AT-32/FG-07 reuse the TEST-P05 computation of `vop-loadgen` by running
//! its binary (`vop-loadgen matrix --evidence-root R --run-id I`) rather
//! than linking it. Exit 0 = every cell passes, 3 = fail, 4 = blocked; any
//! other exit is an execution error and blocks the test.

use crate::api_checks::StepRun;
use crate::remote::{CommandRunner, render_log};
use crate::results::StepOutcome;
use serde_json::{Value, json};
use std::path::Path;
use std::time::Duration;

/// Builds the fixed argv.
pub fn matrix_argv(loadgen: &Path, evidence_root: &Path, run_id: &str) -> Vec<String> {
    vec![
        loadgen.to_string_lossy().into_owned(),
        "matrix".into(),
        "--evidence-root".into(),
        evidence_root.to_string_lossy().into_owned(),
        "--run-id".into(),
        run_id.into(),
    ]
}

/// Runs the matrix verdict.
pub async fn run_matrix(
    runner: &dyn CommandRunner,
    loadgen: &Path,
    evidence_root: &Path,
    run_id: &str,
    timeout: Duration,
) -> StepRun {
    let argv = matrix_argv(loadgen, evidence_root, run_id);
    let output = match runner.run(&argv, timeout).await {
        Ok(o) => o,
        Err(e) => {
            let msg = format!("cannot run {}: {e}", argv[0]);
            return StepRun {
                outcome: StepOutcome::blocked(msg.clone()),
                observed: msg,
                raw: json!({ "argv": argv }),
                log: None,
            };
        }
    };
    let matrix_path = evidence_root.join(run_id).join("matrix.json");
    let matrix: Value = std::fs::read(&matrix_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null);
    let raw = json!({ "argv": argv, "status": output.status, "matrix_json": matrix_path, "matrix": matrix });
    let (outcome, observed) = match (output.timed_out, output.status) {
        (true, _) => (
            StepOutcome::blocked("vop-loadgen matrix timed out"),
            "timed out".to_owned(),
        ),
        (false, Some(0)) => (
            StepOutcome::Pass,
            "every TEST-P01..P04 cell passed (vop-loadgen exit 0)".to_owned(),
        ),
        (false, Some(3)) => (
            StepOutcome::fail("vop-loadgen reports a failing trial (exit 3)"),
            "at least one trial failed".to_owned(),
        ),
        (false, Some(4)) => (
            StepOutcome::blocked("vop-loadgen reports blocked or missing cells (exit 4)"),
            "matrix blocked".to_owned(),
        ),
        (false, other) => (
            StepOutcome::blocked(format!("vop-loadgen matrix error (exit {other:?})")),
            "execution error".to_owned(),
        ),
    };
    StepRun {
        outcome,
        observed,
        raw,
        log: Some(render_log(&argv, &output)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::CommandOutput;
    use async_trait::async_trait;

    struct Fixed(Option<i32>, bool);

    #[async_trait]
    impl CommandRunner for Fixed {
        async fn run(&self, argv: &[String], _t: Duration) -> std::io::Result<CommandOutput> {
            if argv[0] == "missing" {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no such file",
                ));
            }
            Ok(CommandOutput {
                status: self.0,
                timed_out: self.1,
                ..Default::default()
            })
        }
    }

    #[tokio::test]
    async fn maps_exit_codes() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("r1")).unwrap();
        std::fs::write(dir.path().join("r1/matrix.json"), br#"{"verdict":"pass"}"#).unwrap();
        let lg = Path::new("vop-loadgen");
        let t = Duration::from_secs(1);
        let r = run_matrix(&Fixed(Some(0), false), lg, dir.path(), "r1", t).await;
        assert_eq!(r.outcome, StepOutcome::Pass);
        assert_eq!(r.raw["matrix"]["verdict"], "pass");
        assert!(r.log.is_some());
        let r = run_matrix(&Fixed(Some(3), false), lg, dir.path(), "r2", t).await;
        assert!(matches!(r.outcome, StepOutcome::Fail { .. }));
        assert_eq!(r.raw["matrix"], Value::Null);
        for (status, timed_out) in [(Some(4), false), (Some(2), false), (None, true)] {
            let r = run_matrix(&Fixed(status, timed_out), lg, dir.path(), "r1", t).await;
            assert!(
                matches!(r.outcome, StepOutcome::Blocked { .. }),
                "{status:?}"
            );
        }
        let r = run_matrix(
            &Fixed(Some(0), false),
            Path::new("missing"),
            dir.path(),
            "r1",
            t,
        )
        .await;
        assert!(matches!(r.outcome, StepOutcome::Blocked { .. }));
        assert_eq!(
            matrix_argv(lg, Path::new("/e"), "x"),
            vec![
                "vop-loadgen",
                "matrix",
                "--evidence-root",
                "/e",
                "--run-id",
                "x"
            ]
        );
    }
}
