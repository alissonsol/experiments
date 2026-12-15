//! Requirements: QUAL-001, QUAL-002, QUAL-003, QUAL-004, REL-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 423157db-375b-4d13-b567-9bdcb1b31c02
//!
//! Command line of `vop-qual`:
//!
//! ```text
//! vop-qual <acceptance|feasibility|performance|soak|list>
//!          [--test AT-xx[,..]] [--skip ID[,..]] --env qual-env.toml
//!          [--authorized-test-environment] [--evidence-dir DIR]
//!          [--run-id ID] [--json]
//! ```
//!
//! Exit codes: 0 every selected test passed; 3 at least one failed; 4
//! blocked or skipped tests and no failure; 64 usage; 70 evidence could not
//! be written; 78 invalid or missing environment file or evidence location.

use crate::catalog;
use crate::env::QualEnv;
use crate::evidence::EvidenceRun;
use crate::model::{Suite, TestDef};
use crate::remote::CommandRunner;
use crate::results::TestResult;
use crate::runner::{Harness, HarnessConfig, Timing};
use crate::summary::RunSummary;
use crate::uds::{ApiTransport, UdsClient};
use clap::{Parser, ValueEnum};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use vop_domain::UtcTimestamp;

/// Usage error.
pub const EXIT_USAGE: u8 = 64;
/// Evidence I/O error.
pub const EXIT_SOFTWARE: u8 = 70;
/// Configuration error.
pub const EXIT_CONFIG: u8 = 78;

/// Selected suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SuiteArg {
    /// AT-01..AT-39.
    Acceptance,
    /// FG-01..FG-08.
    Feasibility,
    /// AT-32 and FG-07 (TEST-P01..P05).
    Performance,
    /// AT-33 (24 h soak).
    Soak,
    /// Print the registry.
    List,
}

impl SuiteArg {
    fn suite(self) -> Option<Suite> {
        match self {
            SuiteArg::Acceptance => Some(Suite::Acceptance),
            SuiteArg::Feasibility => Some(Suite::Feasibility),
            SuiteArg::Performance => Some(Suite::Performance),
            SuiteArg::Soak => Some(Suite::Soak),
            SuiteArg::List => None,
        }
    }
}

/// Parsed arguments.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "vop-qual",
    version,
    about = "vOPNsense qualification harness (AT-01..AT-39, FG-01..FG-08)"
)]
pub struct Cli {
    /// Suite to run, or `list`.
    #[arg(value_enum)]
    pub suite: SuiteArg,
    /// Only these tests (comma-separated or repeated).
    #[arg(long = "test", visible_alias = "only", value_delimiter = ',')]
    pub tests: Vec<String>,
    /// Record these tests as Skipped (operator exclusion).
    #[arg(long, value_delimiter = ',')]
    pub skip: Vec<String>,
    /// Qualification environment file (qual-env.toml).
    #[arg(long)]
    pub env: Option<PathBuf>,
    /// Confirms that the environment is an explicitly authorized,
    /// controlled qualification environment.
    #[arg(long)]
    pub authorized_test_environment: bool,
    /// Evidence root (default: `evidence_dir` of the environment file, then
    /// `<runtime_root>/evidence`).
    #[arg(long)]
    pub evidence_dir: Option<PathBuf>,
    /// Run id (default: UTC timestamp, suite and a random suffix).
    #[arg(long)]
    pub run_id: Option<String>,
    /// Print JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

/// Side-effecting dependencies (real or fake).
pub trait Deps {
    /// Controller API transport for a socket.
    fn api(&self, socket: &str) -> Arc<dyn ApiTransport>;
    /// Command runner.
    fn commands(&self) -> Arc<dyn CommandRunner>;
    /// Tunables.
    fn timing(&self) -> Timing;
}

/// Production dependencies.
#[derive(Debug, Clone, Copy, Default)]
pub struct RealDeps;

impl Deps for RealDeps {
    fn api(&self, socket: &str) -> Arc<dyn ApiTransport> {
        Arc::new(UdsClient::new(socket, Duration::from_secs(30)))
    }

    fn commands(&self) -> Arc<dyn CommandRunner> {
        Arc::new(crate::sys::process::ProcessRunner)
    }

    fn timing(&self) -> Timing {
        Timing::default()
    }
}

/// Parses `args` and runs; returns the exit code.
pub async fn main_with(
    args: impl IntoIterator<Item = OsString>,
    out: &mut dyn Write,
    err: &mut dyn Write,
    deps: &dyn Deps,
) -> u8 {
    match Cli::try_parse_from(args) {
        Ok(cli) => execute(cli, out, err, deps).await,
        Err(e) => {
            use clap::error::ErrorKind;
            let text = e.render().to_string();
            if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) {
                let _ = out.write_all(text.as_bytes());
                0
            } else {
                let _ = err.write_all(text.as_bytes());
                EXIT_USAGE
            }
        }
    }
}

fn fail(err: &mut dyn Write, code: u8, msg: impl std::fmt::Display) -> u8 {
    let _ = writeln!(err, "vop-qual: {msg}");
    code
}

/// Prints the registry.
pub fn list(out: &mut dyn Write, as_json: bool) -> std::io::Result<()> {
    if as_json {
        let items: Vec<_> = catalog::all()
            .map(|t| {
                json!({
                    "id": t.id, "kind": t.kind, "title": t.title, "requirements": t.requirements,
                    "suites": t.suites, "expected": t.expected, "procedure": t.procedure(),
                    "actions": t.actions(),
                })
            })
            .collect();
        writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&items).unwrap_or_default()
        )
    } else {
        for t in catalog::all() {
            let suites: Vec<&str> = t.suites.iter().map(|s| s.as_str()).collect();
            writeln!(
                out,
                "{}  {}  [{}]  ({})",
                t.id,
                t.title,
                t.requirements.join(", "),
                suites.join(", ")
            )?;
        }
        Ok(())
    }
}

/// Valid run id: `[A-Za-z0-9][A-Za-z0-9_.-]{0,95}`.
pub fn valid_run_id(id: &str) -> bool {
    let mut chars = id.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        && id.len() <= 96
}

fn generate_run_id(suite: &str) -> String {
    let now = time::OffsetDateTime::now_utc();
    let stamp = now
        .format(time::macros::format_description!(
            "[year][month][day]T[hour][minute][second]Z"
        ))
        .unwrap_or_else(|_| now.unix_timestamp().to_string());
    let suffix: String = uuid::Uuid::new_v4()
        .simple()
        .to_string()
        .chars()
        .take(8)
        .collect();
    format!("{stamp}-{suite}-{suffix}")
}

fn select(
    suite: Suite,
    wanted: &[String],
    skip: &[String],
) -> Result<(Vec<&'static TestDef>, BTreeSet<String>), String> {
    let in_suite = catalog::suite(suite);
    let selected: Vec<&'static TestDef> = if wanted.is_empty() {
        in_suite.clone()
    } else {
        let mut ids = BTreeSet::new();
        for w in wanted {
            let t = catalog::find(w.trim()).ok_or_else(|| format!("unknown test id {w:?}"))?;
            if !t.in_suite(suite) {
                return Err(format!(
                    "{} is not part of the {} suite",
                    t.id,
                    suite.as_str()
                ));
            }
            ids.insert(t.id);
        }
        in_suite
            .into_iter()
            .filter(|t| ids.contains(t.id))
            .collect()
    };
    let mut skips = BTreeSet::new();
    for s in skip {
        let t =
            catalog::find(s.trim()).ok_or_else(|| format!("unknown test id {s:?} in --skip"))?;
        if !selected.iter().any(|x| x.id == t.id) {
            return Err(format!("--skip {} is not among the selected tests", t.id));
        }
        skips.insert(t.id.to_owned());
    }
    Ok((selected, skips))
}

/// Runs parsed arguments.
pub async fn execute(cli: Cli, out: &mut dyn Write, err: &mut dyn Write, deps: &dyn Deps) -> u8 {
    let Some(suite) = cli.suite.suite() else {
        return match list(out, cli.json) {
            Ok(()) => 0,
            Err(e) => fail(err, EXIT_SOFTWARE, e),
        };
    };
    let (selected, skips) = match select(suite, &cli.tests, &cli.skip) {
        Ok(s) => s,
        Err(e) => return fail(err, EXIT_USAGE, e),
    };
    let Some(env_path) = cli.env.clone() else {
        return fail(err, EXIT_USAGE, "--env <qual-env.toml> is required");
    };
    let bytes = match std::fs::read(&env_path) {
        Ok(b) => b,
        Err(e) => {
            return fail(
                err,
                EXIT_CONFIG,
                format!("cannot read {}: {e}", env_path.display()),
            );
        }
    };
    let env_sha256 = hex::encode(Sha256::digest(&bytes));
    let env = match std::str::from_utf8(&bytes)
        .map_err(|e| e.to_string())
        .and_then(|t| QualEnv::parse(t).map_err(|e| e.to_string()))
    {
        Ok(env) => env,
        Err(e) => return fail(err, EXIT_CONFIG, format!("{}: {e}", env_path.display())),
    };
    let root = cli
        .evidence_dir
        .clone()
        .or_else(|| env.evidence_dir.clone())
        .or_else(|| {
            env.appliance
                .runtime_root
                .as_ref()
                .map(|r| r.join("evidence"))
        });
    let Some(root) = root else {
        return fail(
            err,
            EXIT_CONFIG,
            "no evidence location: pass --evidence-dir or set evidence_dir in the environment file",
        );
    };
    let run_id = match &cli.run_id {
        Some(id) if valid_run_id(id) => id.clone(),
        Some(id) => return fail(err, EXIT_USAGE, format!("invalid --run-id {id:?}")),
        None => generate_run_id(suite.as_str()),
    };
    let harness = Harness::new(HarnessConfig {
        api: deps.api(&env.appliance.api_socket),
        commands: deps.commands(),
        timing: deps.timing(),
        env,
        env_sha256: env_sha256.clone(),
        cli_authorized: cli.authorized_test_environment,
        run_id: run_id.clone(),
    });
    match run(&harness, suite, &selected, &skips, &root, &env_path).await {
        Ok(summary) => {
            let printed = if cli.json {
                writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(&summary).unwrap_or_default()
                )
            } else {
                let mut text = String::new();
                for row in &summary.tests {
                    let reason = row.verdict.reason();
                    text.push_str(&format!(
                        "{:<6} {:<8} {}{}\n",
                        row.id,
                        row.verdict.label().to_ascii_uppercase(),
                        row.title,
                        if reason.is_empty() {
                            String::new()
                        } else {
                            format!(" — {reason}")
                        }
                    ));
                }
                writeln!(
                    out,
                    "{text}{}\nevidence: {}",
                    summary.status_line(),
                    summary.evidence_dir
                )
            };
            if let Err(e) = printed {
                return fail(err, EXIT_SOFTWARE, e);
            }
            summary.counts.exit_code()
        }
        Err(e) => fail(err, EXIT_SOFTWARE, e),
    }
}

async fn run(
    harness: &Harness,
    suite: Suite,
    selected: &[&'static TestDef],
    skips: &BTreeSet<String>,
    root: &std::path::Path,
    env_path: &std::path::Path,
) -> Result<RunSummary, crate::evidence::EvidenceError> {
    let started = UtcTimestamp::now().to_rfc3339();
    let run = EvidenceRun::create(root, harness.run_id())?;
    let not_authorized = harness.authorization().err();
    run.write_json(
        "run.json",
        &json!({
            "run_id": harness.run_id(),
            "suite": suite.as_str(),
            "harness_version": env!("CARGO_PKG_VERSION"),
            "started_at": started,
            "authorized": not_authorized.is_none(),
            "not_authorized": not_authorized,
            "environment_file": env_path.display().to_string(),
            "selected": selected.iter().map(|t| t.id).collect::<Vec<_>>(),
            "skipped": skips,
        }),
    )?;
    run.write_json("environment.json", harness.env())?;
    let snapshot = harness.snapshot(&run).await?;
    let mut results: Vec<TestResult> = Vec::new();
    for def in selected {
        let dir = run.begin_test(def.id)?;
        let result = if skips.contains(def.id) {
            let r = harness.skipped(def, "excluded by the operator (--skip)");
            dir.finish(def, &r)?;
            r
        } else {
            harness.run_test(def, &dir, &snapshot).await?
        };
        results.push(result);
    }
    let summary = RunSummary::new(
        harness.run_id(),
        suite.as_str(),
        started,
        UtcTimestamp::now().to_rfc3339(),
        not_authorized,
        harness.env_sha256().to_owned(),
        run.dir().display().to_string(),
        &results,
    );
    run.write_json("summary.json", &summary)?;
    run.write_file("summary.md", summary.to_markdown().as_bytes())?;
    run.seal()?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_ids() {
        assert!(valid_run_id("20261214T000000Z-acceptance-abcd1234"));
        assert!(!valid_run_id("../x"));
        assert!(!valid_run_id(""));
        assert!(!valid_run_id(&"a".repeat(97)));
        let id = generate_run_id("soak");
        assert!(valid_run_id(&id), "{id}");
        assert!(id.contains("-soak-"));
    }

    #[test]
    fn selection_rules() {
        let (s, k) = select(Suite::Acceptance, &[], &[]).unwrap();
        assert_eq!(s.len(), 39);
        assert!(k.is_empty());
        let (s, k) = select(
            Suite::Acceptance,
            &["at-07".into(), "AT-02".into()],
            &["AT-07".into()],
        )
        .unwrap();
        assert_eq!(
            s.iter().map(|t| t.id).collect::<Vec<_>>(),
            vec!["AT-02", "AT-07"]
        );
        assert!(k.contains("AT-07"));
        assert!(
            select(Suite::Acceptance, &["AT-99".into()], &[])
                .unwrap_err()
                .contains("unknown")
        );
        assert!(
            select(Suite::Performance, &["AT-01".into()], &[])
                .unwrap_err()
                .contains("not part")
        );
        assert!(
            select(Suite::Soak, &[], &["AT-01".into()])
                .unwrap_err()
                .contains("not among")
        );
        assert!(
            select(Suite::Soak, &[], &["XX".into()])
                .unwrap_err()
                .contains("unknown")
        );
        let deps = RealDeps;
        let _ = deps.api("/nonexistent.sock");
        let _ = deps.commands();
        assert_eq!(deps.timing(), Timing::default());
    }
}
