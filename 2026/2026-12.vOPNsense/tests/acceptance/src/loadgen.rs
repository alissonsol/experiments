//! Requirements: TEST-P05, PERF-001, PERF-002, PERF-003, QUAL-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e17bc2-7267-473b-9969-43990cd4e748
//!
//! AT-32/FG-07 reuse the TEST-P05 computation of `vop-loadgen` by running
//! its binary (`vop-loadgen matrix --evidence-root R --run-id I`) rather
//! than linking it. Exit 0 = every cell passes, 3 = fail, 4 = blocked; any
//! other exit is an execution error and blocks the test.
//!
//! A passing matrix only counts for the appliance as configured in this run
//! (QUAL-001: version or policy changes require the affected tests to be
//! repeated; AT-32: "under the recorded security configuration").
//! [`bind_to_appliance`] therefore reads every trial evidence file the
//! matrix lists and requires its operator-declared security configuration
//! (`vop-loadgen --configuration`, stored as
//! `configuration.declared_security_configuration`) to name the applied
//! configuration revision and the exact component versions captured from
//! the controller, the IDS/IPS mode of its cell (when declared), and a start
//! time after the revision was applied. Otherwise the step is `Blocked`.

use crate::api_checks::StepRun;
use crate::inventory::normalize;
use crate::remote::{CommandRunner, render_log};
use crate::resources::Window;
use crate::results::StepOutcome;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Component, Path};
use std::time::Duration;
use vop_contracts::api::VersionsReport;
use vop_domain::UtcTimestamp;

/// Maximum binding problems quoted in the verdict text (all are kept in
/// the raw evidence).
const MAX_QUOTED: usize = 10;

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

/// The appliance configuration the trials must have been recorded under.
#[derive(Debug, Clone, PartialEq)]
pub struct Baseline {
    /// Applied configuration revision (JSON form of `ConfigView.revision`).
    pub config_revision: Value,
    /// When it was applied, if known.
    pub applied_at: Option<UtcTimestamp>,
    /// Installed component versions (normalized names).
    pub versions: BTreeMap<String, String>,
}

impl Baseline {
    /// Builds the baseline from the `GET /config` and `GET /versions`
    /// bodies captured in this run.
    pub fn from_snapshot(config: &Value, versions: &Value) -> Result<Baseline, String> {
        let config_revision = config.get("revision").cloned().unwrap_or(Value::Null);
        if config_revision.is_null() {
            return Err("the appliance reports no applied configuration revision".into());
        }
        let applied_at = match config.get("applied_at") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                serde_json::from_value::<UtcTimestamp>(v.clone())
                    .map_err(|e| format!("GET /config applied_at is not a timestamp: {e}"))?,
            ),
        };
        let report: VersionsReport = serde_json::from_value(versions.clone())
            .map_err(|e| format!("GET /versions does not match the contract: {e}"))?;
        let versions: BTreeMap<String, String> = report
            .inventory
            .iter()
            .filter_map(|e| Some((normalize(&e.component), e.installed.clone()?)))
            .collect();
        if versions.is_empty() {
            return Err("GET /versions reports no installed component".into());
        }
        Ok(Baseline {
            config_revision,
            applied_at,
            versions,
        })
    }
}

fn trial_evidence_paths(matrix: &Value) -> Vec<String> {
    ["cells", "report_only"]
        .iter()
        .filter_map(|k| matrix.get(*k).and_then(Value::as_array))
        .flatten()
        .filter_map(|cell| cell.get("trials").and_then(Value::as_array))
        .flatten()
        .filter_map(|t| t.get("evidence").and_then(Value::as_str).map(str::to_owned))
        .collect()
}

/// The start and end (`started_at`, `finished_at`) of every trial the
/// matrix lists, labelled with its evidence path; trials without valid
/// times are left out. These are the windows of the host resource record
/// ([`crate::resources`], PERF-003).
pub fn trial_windows(run_dir: &Path, matrix: &Value) -> Vec<Window> {
    trial_evidence_paths(matrix)
        .into_iter()
        .filter(|rel| is_contained(rel))
        .filter_map(|rel| {
            let ev: Value =
                serde_json::from_slice(&std::fs::read(run_dir.join(&rel)).ok()?).ok()?;
            let from = UtcTimestamp::parse_rfc3339(ev["started_at"].as_str()?).ok()?;
            let to = UtcTimestamp::parse_rfc3339(ev["finished_at"].as_str()?).ok()?;
            (to >= from).then_some(Window {
                label: rel,
                from,
                to,
            })
        })
        .collect()
}

fn is_contained(rel: &str) -> bool {
    let p = Path::new(rel);
    !rel.is_empty() && p.components().all(|c| matches!(c, Component::Normal(_)))
}

/// Every way the trial evidence of `run_dir` does not match `baseline`.
/// Returns the problems and the number of trials checked.
pub fn binding_problems(
    run_dir: &Path,
    matrix: &Value,
    baseline: &Baseline,
) -> (Vec<String>, usize) {
    let paths = trial_evidence_paths(matrix);
    if paths.is_empty() {
        return (
            vec!["matrix.json lists no trial evidence to bind to the appliance".into()],
            0,
        );
    }
    let mut problems = Vec::new();
    for rel in &paths {
        if !is_contained(rel) {
            problems.push(format!("{rel}: evidence path escapes the run directory"));
            continue;
        }
        let ev: Value = match std::fs::read(run_dir.join(rel))
            .map_err(|e| e.to_string())
            .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
        {
            Ok(v) => v,
            Err(e) => {
                problems.push(format!("{rel}: unreadable trial evidence: {e}"));
                continue;
            }
        };
        check_trial(rel, &ev, baseline, &mut problems);
    }
    (problems, paths.len())
}

fn check_trial(rel: &str, ev: &Value, baseline: &Baseline, problems: &mut Vec<String>) {
    let decl = &ev["configuration"]["declared_security_configuration"];
    if !decl.is_object() {
        problems.push(format!(
            "{rel}: does not record the appliance configuration (vop-loadgen --configuration with config_revision and versions)"
        ));
        return;
    }
    if decl["config_revision"] != baseline.config_revision {
        problems.push(format!(
            "{rel}: recorded under configuration revision {}, the appliance has {}",
            decl["config_revision"], baseline.config_revision
        ));
    }
    let declared: BTreeMap<String, &Value> = decl["versions"]
        .as_object()
        .map(|m| m.iter().map(|(k, v)| (normalize(k), v)).collect())
        .unwrap_or_default();
    for (component, installed) in &baseline.versions {
        match declared.get(component).and_then(|v| v.as_str()) {
            Some(v) if v == installed => {}
            Some(v) => problems.push(format!(
                "{rel}: {component} {v} recorded, the appliance has {installed}"
            )),
            None => problems.push(format!("{rel}: does not record the {component} version")),
        }
    }
    if let (Some(declared_mode), Some(cell_mode)) =
        (decl["ids_mode"].as_str(), ev["cell"]["mode"].as_str())
        && declared_mode != cell_mode
    {
        problems.push(format!(
            "{rel}: cell mode {cell_mode} but the appliance was in {declared_mode} mode"
        ));
    }
    match ev["started_at"].as_str().map(UtcTimestamp::parse_rfc3339) {
        Some(Ok(started)) => {
            if let Some(applied) = baseline.applied_at
                && started < applied
            {
                problems.push(format!(
                    "{rel}: started {} before the configuration revision was applied ({})",
                    started.to_rfc3339(),
                    applied.to_rfc3339()
                ));
            }
        }
        _ => problems.push(format!("{rel}: no valid started_at")),
    }
}

/// Re-judges a matrix step against the appliance configuration captured in
/// this run: a `Pass` whose trials were recorded under another
/// configuration, other versions or before the applied revision becomes
/// `Blocked`. `Fail` and `Blocked` are kept (a failure is never hidden).
pub fn bind_to_appliance(
    mut run: StepRun,
    run_dir: &Path,
    config: Result<Value, String>,
    versions: Result<Value, String>,
) -> StepRun {
    if run.outcome != StepOutcome::Pass {
        return run;
    }
    let baseline = config.and_then(|c| versions.and_then(|v| Baseline::from_snapshot(&c, &v)));
    let baseline = match baseline {
        Ok(b) => b,
        Err(e) => {
            let msg =
                format!("cannot bind the performance trials to this appliance configuration: {e}");
            run.raw["binding"] = json!({ "error": e });
            run.outcome = StepOutcome::blocked(msg.clone());
            run.observed = msg;
            return run;
        }
    };
    let (problems, trials) = binding_problems(run_dir, &run.raw["matrix"], &baseline);
    run.raw["binding"] = json!({
        "config_revision": baseline.config_revision,
        "applied_at": baseline.applied_at.map(UtcTimestamp::to_rfc3339),
        "versions": baseline.versions,
        "trials": trials,
        "problems": problems,
    });
    if problems.is_empty() {
        run.observed = format!(
            "{}; {trials} trial(s) recorded under configuration revision {} with the captured component versions",
            run.observed, baseline.config_revision
        );
    } else {
        let quoted: Vec<&str> = problems
            .iter()
            .take(MAX_QUOTED)
            .map(String::as_str)
            .collect();
        let more = problems.len().saturating_sub(MAX_QUOTED);
        let msg = format!(
            "the performance trials do not match the appliance configuration recorded in this run (QUAL-001): {}{}",
            quoted.join("; "),
            if more > 0 {
                format!("; and {more} more")
            } else {
                String::new()
            }
        );
        run.outcome = StepOutcome::blocked(msg.clone());
        run.observed = msg;
    }
    run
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

    fn entry(component: &str, installed: Option<&str>) -> Value {
        let mut e = crate::testkit::version(component, Some(true));
        e.installed = installed.map(str::to_owned);
        serde_json::to_value(e).unwrap()
    }

    fn baseline() -> Baseline {
        Baseline::from_snapshot(
            &json!({ "revision": 3, "applied_at": 1_000, "config": {} }),
            &json!({ "inventory": [
                entry("opnsense", Some("26.7")),
                entry("guest:c_icap", Some("0.6")),
                entry("freebsd", None),
            ], "qualification": null }),
        )
        .unwrap()
    }

    fn trial(decl: Value, started: &str, mode: &str) -> Value {
        json!({
            "cell": { "mode": mode },
            "started_at": started,
            "configuration": { "declared_security_configuration": decl, "tool": {} },
        })
    }

    fn good_decl() -> Value {
        json!({ "config_revision": 3, "versions": { "opnsense": "26.7", "c-icap": "0.6" }, "ids_mode": "ips" })
    }

    fn write_run(dir: &Path, trials: &[Value]) -> Value {
        let mut summaries = Vec::new();
        for (i, t) in trials.iter().enumerate() {
            let rel = format!("TEST-P02/cell/trial-{}/attempt-1/evidence.json", i + 1);
            let path = dir.join(&rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, serde_json::to_vec(t).unwrap()).unwrap();
            summaries.push(json!({ "trial": i + 1, "evidence": rel }));
        }
        json!({ "cells": [ { "trials": summaries } ], "report_only": [] })
    }

    #[test]
    fn baseline_from_snapshot() {
        let b = baseline();
        assert_eq!(b.config_revision, json!(3));
        assert_eq!(b.applied_at, Some(UtcTimestamp(1_000)));
        assert_eq!(b.versions.len(), 2, "uninstalled components are not bound");
        assert_eq!(b.versions["c-icap"], "0.6");
        let v = json!({ "inventory": [], "qualification": null });
        assert!(
            Baseline::from_snapshot(&json!({ "revision": null }), &v)
                .unwrap_err()
                .contains("no applied")
        );
        assert!(
            Baseline::from_snapshot(&json!({ "revision": 1, "applied_at": "x" }), &v)
                .unwrap_err()
                .contains("applied_at")
        );
        assert!(
            Baseline::from_snapshot(&json!({ "revision": 1 }), &json!({}))
                .unwrap_err()
                .contains("contract")
        );
        assert!(
            Baseline::from_snapshot(&json!({ "revision": 1 }), &v)
                .unwrap_err()
                .contains("no installed")
        );
    }

    #[test]
    fn binding_detects_every_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let b = baseline();
        let ok = trial(good_decl(), "1970-01-01T00:00:02Z", "ips");
        let matrix = write_run(dir.path(), std::slice::from_ref(&ok));
        assert_eq!(binding_problems(dir.path(), &matrix, &b), (vec![], 1));

        let mut other_versions = good_decl();
        other_versions["versions"]["opnsense"] = json!("26.1");
        other_versions["versions"]
            .as_object_mut()
            .unwrap()
            .remove("c-icap");
        let mut other_rev = good_decl();
        other_rev["config_revision"] = json!(2);
        let matrix = write_run(
            dir.path(),
            &[
                trial(other_versions, "1970-01-01T00:00:02Z", "ips"),
                trial(other_rev, "1970-01-01T00:00:02Z", "ids"),
                trial(good_decl(), "1970-01-01T00:00:00Z", "ips"),
                trial(Value::Null, "1970-01-01T00:00:02Z", "ips"),
                trial(good_decl(), "not a time", "ips"),
            ],
        );
        let (p, n) = binding_problems(dir.path(), &matrix, &b);
        assert_eq!(n, 5);
        let joined = p.join("\n");
        for needle in [
            "opnsense 26.1 recorded, the appliance has 26.7",
            "does not record the c-icap version",
            "configuration revision 2, the appliance has 3",
            "cell mode ids but the appliance was in ips mode",
            "before the configuration revision was applied",
            "does not record the appliance configuration",
            "no valid started_at",
        ] {
            assert!(joined.contains(needle), "missing {needle}: {joined}");
        }
        let escaping = json!({ "cells": [ { "trials": [ { "evidence": "../x.json" }, { "evidence": "missing.json" } ] } ] });
        let (p, _) = binding_problems(dir.path(), &escaping, &b);
        assert!(
            p[0].contains("escapes") && p[1].contains("unreadable"),
            "{p:?}"
        );
        let (p, n) = binding_problems(dir.path(), &json!({}), &b);
        assert!(p[0].contains("no trial evidence") && n == 0);
    }

    #[test]
    fn bind_rejudges_only_passing_matrices() {
        let dir = tempfile::tempdir().unwrap();
        let pass = |matrix: Value| StepRun {
            outcome: StepOutcome::Pass,
            observed: "ok".into(),
            raw: json!({ "matrix": matrix }),
            log: None,
        };
        let cfg = || Ok(json!({ "revision": 3, "applied_at": 1_000 }));
        let versions =
            || Ok(json!({ "inventory": [entry("opnsense", Some("26.7"))], "qualification": null }));
        let mut decl = good_decl();
        decl["versions"] = json!({ "opnsense": "26.7" });
        let matrix = write_run(
            dir.path(),
            &[trial(decl.clone(), "2026-12-01T00:00:00Z", "ips")],
        );
        let r = bind_to_appliance(pass(matrix.clone()), dir.path(), cfg(), versions());
        assert_eq!(r.outcome, StepOutcome::Pass, "{}", r.observed);
        assert!(
            r.observed
                .contains("1 trial(s) recorded under configuration revision 3")
        );
        assert_eq!(r.raw["binding"]["trials"], 1);

        decl["versions"]["opnsense"] = json!("25.7");
        let many: Vec<Value> = (0..12)
            .map(|_| trial(decl.clone(), "2026-12-01T00:00:00Z", "ips"))
            .collect();
        let matrix = write_run(dir.path(), &many);
        let r = bind_to_appliance(pass(matrix), dir.path(), cfg(), versions());
        assert!(
            matches!(&r.outcome, StepOutcome::Blocked { reason } if reason.contains("QUAL-001") && reason.contains("and 2 more")),
            "{:?}",
            r.outcome
        );
        assert_eq!(r.raw["binding"]["problems"].as_array().unwrap().len(), 12);

        let r = bind_to_appliance(
            pass(Value::Null),
            dir.path(),
            Err("GET /config returned HTTP 500".into()),
            versions(),
        );
        assert!(
            matches!(&r.outcome, StepOutcome::Blocked { reason } if reason.contains("HTTP 500"))
        );
        let failed = StepRun {
            outcome: StepOutcome::fail("x"),
            ..pass(Value::Null)
        };
        let r = bind_to_appliance(failed.clone(), dir.path(), Err("e".into()), Err("e".into()));
        assert_eq!(r, failed, "a failing matrix is never re-judged");
    }
}
