//! Requirements: QUAL-003, QUAL-001, REL-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 421b6344-feb0-4346-b031-9b5ce4510a32
//!
//! Write-once evidence layout:
//!
//! ```text
//! <evidence-dir>/<run-id>/
//!   run.json, environment.json, appliance/*.json   (configuration snapshot)
//!   <test-id>/result.json, procedure.md, logs/*, hashes.sha256
//!   summary.json, summary.md, hashes.sha256
//! ```
//!
//! Files are created exclusively (an existing file is never replaced) and
//! every directory ends with a `hashes.sha256` in `sha256sum` format.

use crate::model::TestDef;
use crate::results::{StepOutcome, TestResult};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

/// Name of the hash manifest in each directory.
pub const HASHES_FILE: &str = "hashes.sha256";

/// Evidence I/O errors.
#[derive(Debug, thiserror::Error)]
pub enum EvidenceError {
    /// Filesystem error.
    #[error("evidence {path}: {source}")]
    Io {
        /// Path.
        path: PathBuf,
        /// Cause.
        source: std::io::Error,
    },
    /// A relative name escaped its directory.
    #[error("invalid evidence file name {0:?}")]
    BadName(String),
    /// Serialization failed.
    #[error("cannot serialize evidence: {0}")]
    Json(#[from] serde_json::Error),
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> EvidenceError + '_ {
    move |source| EvidenceError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn checked_join(dir: &Path, rel: &str) -> Result<PathBuf, EvidenceError> {
    let p = Path::new(rel);
    let ok = !rel.is_empty() && p.components().all(|c| matches!(c, Component::Normal(_)));
    if ok {
        Ok(dir.join(p))
    } else {
        Err(EvidenceError::BadName(rel.to_owned()))
    }
}

fn create_new(path: &Path, bytes: &[u8]) -> Result<(), EvidenceError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(io_err(parent))?;
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(io_err(path))?;
    f.write_all(bytes).map_err(io_err(path))?;
    f.sync_all().map_err(io_err(path))
}

/// Hex SHA-256 of a file, streamed.
pub fn sha256_file(path: &Path) -> Result<String, EvidenceError> {
    let mut hasher = Sha256::new();
    let mut f = File::open(path).map_err(io_err(path))?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(io_err(path))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// SHA-256 of every file below `dir` (except the manifest), sorted by path.
pub fn hash_tree(dir: &Path) -> Result<Vec<(String, String)>, EvidenceError> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).map_err(io_err(&d))? {
            let entry = entry.map_err(io_err(&d))?;
            let path = entry.path();
            let ft = entry.file_type().map_err(io_err(&path))?;
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let rel = path
                    .strip_prefix(dir)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .into_owned();
                if rel == HASHES_FILE {
                    continue;
                }
                out.push((rel, sha256_file(&path)?));
            }
        }
    }
    out.sort();
    Ok(out)
}

fn write_hashes(dir: &Path) -> Result<(), EvidenceError> {
    let lines: String = hash_tree(dir)?
        .into_iter()
        .map(|(p, h)| format!("{h}  {p}\n"))
        .collect();
    create_new(&dir.join(HASHES_FILE), lines.as_bytes())
}

/// The evidence directory of one run.
#[derive(Debug, Clone)]
pub struct EvidenceRun {
    dir: PathBuf,
}

impl EvidenceRun {
    /// Creates `<root>/<run_id>`; fails if it already exists.
    pub fn create(root: &Path, run_id: &str) -> Result<Self, EvidenceError> {
        std::fs::create_dir_all(root).map_err(io_err(root))?;
        let dir = checked_join(root, run_id)?;
        std::fs::create_dir(&dir).map_err(io_err(&dir))?;
        Ok(EvidenceRun { dir })
    }

    /// Run directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Writes a run-level file (relative name, write-once).
    pub fn write_file(&self, rel: &str, bytes: &[u8]) -> Result<PathBuf, EvidenceError> {
        let path = checked_join(&self.dir, rel)?;
        create_new(&path, bytes)?;
        Ok(path)
    }

    /// Writes a run-level JSON file.
    pub fn write_json(
        &self,
        rel: &str,
        value: &impl serde::Serialize,
    ) -> Result<PathBuf, EvidenceError> {
        let mut bytes = serde_json::to_vec_pretty(value)?;
        bytes.push(b'\n');
        self.write_file(rel, &bytes)
    }

    /// Creates the directory of one test.
    pub fn begin_test(&self, test_id: &str) -> Result<TestDir, EvidenceError> {
        let dir = checked_join(&self.dir, test_id)?;
        std::fs::create_dir(&dir).map_err(io_err(&dir))?;
        Ok(TestDir { dir })
    }

    /// Writes the run-level hash manifest (covers every file of the run).
    pub fn seal(&self) -> Result<(), EvidenceError> {
        write_hashes(&self.dir)
    }
}

/// The evidence directory of one test.
#[derive(Debug, Clone)]
pub struct TestDir {
    dir: PathBuf,
}

impl TestDir {
    /// Directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Writes `logs/<name>` (write-once); returns the relative name.
    pub fn write_log(&self, name: &str, bytes: &[u8]) -> Result<String, EvidenceError> {
        let rel = format!("logs/{name}");
        create_new(&checked_join(&self.dir, &rel)?, bytes)?;
        Ok(rel)
    }

    /// Appends to `logs/<name>` (used for long-running sample streams).
    pub fn append_log(&self, name: &str, bytes: &[u8]) -> Result<String, EvidenceError> {
        let rel = format!("logs/{name}");
        let path = checked_join(&self.dir, &rel)?;
        let logs = self.dir.join("logs");
        std::fs::create_dir_all(&logs).map_err(io_err(&logs))?;
        let mut f = OpenOptions::new()
            .append(true)
            .create(true)
            .open(&path)
            .map_err(io_err(&path))?;
        f.write_all(bytes).map_err(io_err(&path))?;
        Ok(rel)
    }

    /// Writes `result.json`, `procedure.md` and the hash manifest.
    pub fn finish(&self, def: &TestDef, result: &TestResult) -> Result<(), EvidenceError> {
        let mut json = serde_json::to_vec_pretty(result)?;
        json.push(b'\n');
        create_new(&self.dir.join("result.json"), &json)?;
        create_new(
            &self.dir.join("procedure.md"),
            render_procedure(def, result).as_bytes(),
        )?;
        write_hashes(&self.dir)
    }
}

fn outcome_label(o: &StepOutcome) -> String {
    match o {
        StepOutcome::Pass => "pass".into(),
        StepOutcome::Fail { reason } => format!("FAIL: {reason}"),
        StepOutcome::Blocked { reason } => format!("BLOCKED: {reason}"),
        StepOutcome::NotExecuted => "not executed".into(),
    }
}

/// Renders `procedure.md`.
pub fn render_procedure(def: &TestDef, result: &TestResult) -> String {
    let mut md = format!(
        "# {} — {}\n\nRun: `{}`  \nRequirements: {}  \nStarted: {}  \nEnded: {}\n\n## Expected result (specification)\n\n{}\n\n## Procedure\n\n",
        def.id,
        def.title,
        result.run_id,
        def.requirements.join(", "),
        result.started_at,
        result.ended_at,
        def.expected
    );
    for (line, rec) in def.procedure().iter().zip(result.steps.iter()) {
        md.push_str(&format!("{line}  \n   → {}", outcome_label(&rec.outcome)));
        if !rec.observed.is_empty() {
            md.push_str(&format!(" — observed: {}", rec.observed));
        }
        md.push('\n');
    }
    md.push_str(&format!(
        "\n## Verdict\n\n**{}**{}\n\nBlocked, skipped or unexecuted tests never count as passes (QUAL-003).\n",
        result.verdict.label().to_ascii_uppercase(),
        if result.verdict.reason().is_empty() { String::new() } else { format!(": {}", result.verdict.reason()) }
    ));
    md
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog;
    use crate::results::{StepRecord, Verdict};

    fn result_for(def: &TestDef) -> TestResult {
        TestResult {
            run_id: "r1".into(),
            test_id: def.id.into(),
            kind: "acceptance".into(),
            title: def.title.into(),
            requirements: def.requirements.iter().map(|s| s.to_string()).collect(),
            configuration: serde_json::Value::Null,
            inputs: serde_json::Value::Null,
            procedure: def.procedure(),
            expected: def.expected.into(),
            observed: "o".into(),
            started_at: "t0".into(),
            ended_at: "t1".into(),
            steps: def
                .steps
                .iter()
                .enumerate()
                .map(|(i, s)| StepRecord {
                    index: i + 1,
                    description: s.describe(),
                    step: serde_json::Value::Null,
                    started_at: None,
                    ended_at: None,
                    outcome: if i == 0 {
                        StepOutcome::fail("x")
                    } else {
                        StepOutcome::NotExecuted
                    },
                    observed: if i == 0 { "seen".into() } else { String::new() },
                    raw: serde_json::Value::Null,
                    log: None,
                })
                .collect(),
            verdict: Verdict::Fail {
                reason: "step 1: x".into(),
            },
        }
    }

    #[test]
    fn layout_is_write_once_and_hashed() {
        let root = tempfile::tempdir().unwrap();
        let run = EvidenceRun::create(&root.path().join("ev"), "run-1").unwrap();
        assert!(EvidenceRun::create(&root.path().join("ev"), "run-1").is_err());
        assert!(EvidenceRun::create(root.path(), "../x").is_err());
        run.write_json("run.json", &serde_json::json!({"a": 1}))
            .unwrap();
        assert!(run.write_file("run.json", b"again").is_err());
        assert!(matches!(
            run.write_file("../escape", b"x"),
            Err(EvidenceError::BadName(_))
        ));
        assert!(run.write_file("", b"x").is_err());
        run.write_file("appliance/config.json", b"{}").unwrap();

        let def = catalog::find("AT-07").unwrap();
        let t = run.begin_test(def.id).unwrap();
        assert!(run.begin_test(def.id).is_err());
        assert_eq!(
            t.write_log("step-01.log", b"hello").unwrap(),
            "logs/step-01.log"
        );
        assert!(t.write_log("step-01.log", b"again").is_err());
        t.append_log("samples.jsonl", b"{}\n").unwrap();
        t.append_log("samples.jsonl", b"{}\n").unwrap();
        assert!(t.write_log("../x", b"").is_err());
        assert!(t.append_log("../x", b"").is_err());
        t.finish(def, &result_for(def)).unwrap();

        let dir = t.dir();
        for f in [
            "result.json",
            "procedure.md",
            "logs/step-01.log",
            "logs/samples.jsonl",
            HASHES_FILE,
        ] {
            assert!(dir.join(f).is_file(), "{f}");
        }
        let hashes = std::fs::read_to_string(dir.join(HASHES_FILE)).unwrap();
        assert!(hashes.contains("  result.json\n"));
        assert!(hashes.contains("  logs/samples.jsonl\n"));
        assert!(!hashes.contains(HASHES_FILE));
        let expected = hex::encode(Sha256::digest(b"hello"));
        assert!(hashes.contains(&format!("{expected}  logs/step-01.log\n")));

        let md = std::fs::read_to_string(dir.join("procedure.md")).unwrap();
        assert!(md.starts_with("# AT-07 — "));
        assert!(md.contains("FAIL: x — observed: seen"));
        assert!(md.contains("not executed"));
        assert!(md.contains("**FAIL**: step 1: x"));
        let back: TestResult =
            serde_json::from_slice(&std::fs::read(dir.join("result.json")).unwrap()).unwrap();
        assert_eq!(
            back.verdict,
            Verdict::Fail {
                reason: "step 1: x".into()
            }
        );

        run.seal().unwrap();
        let top = std::fs::read_to_string(run.dir().join(HASHES_FILE)).unwrap();
        assert!(top.contains("  AT-07/result.json\n"));
        assert!(top.contains("  AT-07/hashes.sha256\n"));
        assert!(top.contains("  appliance/config.json\n"));
        assert!(run.seal().is_err(), "seal is write-once");
    }

    #[test]
    fn labels_and_pass_rendering() {
        assert_eq!(outcome_label(&StepOutcome::Pass), "pass");
        assert!(outcome_label(&StepOutcome::blocked("b")).starts_with("BLOCKED"));
        let def = catalog::find("FG-03").unwrap();
        let mut r = result_for(def);
        r.verdict = Verdict::Pass;
        let md = render_procedure(def, &r);
        assert!(md.contains("**PASS**\n"));
        assert!(hash_tree(Path::new("/nonexistent/vop-qual")).is_err());
    }
}
