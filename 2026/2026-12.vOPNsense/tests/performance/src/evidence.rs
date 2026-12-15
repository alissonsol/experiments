//! Requirements: QUAL-003, TEST-P05, PERF-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4206dfdb-7f41-4cc2-a9a6-cce68c9806e5
//!
//! Evidence files for performance trials. Layout under the run directory
//! `<root>/<run-id>/`:
//!
//! * `<test-id>/<cell-slug>/trial-<n>/attempt-<k>/attempt.json` — written
//!   when an attempt starts (cell, trial, attempt, start time);
//! * `.../attempt-<k>/raw.json` — raw measurements;
//! * `.../attempt-<k>/evidence.json` — trial evidence (QUAL-003 fields: test
//!   id, requirements, configuration, versions, procedure, expected and
//!   observed results, timestamps and verdict);
//! * `<test-id>/prepopulation/*.json` — TEST-P04 prepopulation records;
//! * `matrix.json` — matrix evaluation;
//! * `manifest.json` — SHA-256 of every file.
//!
//! Trial evidence is write-once (QUAL-003, TEST-P05): every execution of a
//! trial gets a new attempt directory, files are created exclusively and
//! never replaced, and an attempt that started but recorded no evidence is
//! reported as an interrupted (`blocked`) attempt. Only the derived
//! `matrix.json` and `manifest.json` are rewritten (atomically).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::goodput::{Judgement, Verdict};
use crate::matrix::{CellId, TrialSummary};

/// Evidence schema identifier.
pub const SCHEMA: &str = "vop-loadgen/evidence/v1";

/// Evidence I/O errors.
#[derive(Debug, thiserror::Error)]
pub enum EvidenceError {
    /// Filesystem failure.
    #[error("evidence I/O error at {path}: {source}")]
    Io {
        /// Path.
        path: PathBuf,
        /// Cause.
        source: std::io::Error,
    },
    /// (De)serialization failure.
    #[error("evidence JSON error at {path}: {source}")]
    Json {
        /// Path.
        path: PathBuf,
        /// Cause.
        source: serde_json::Error,
    },
    /// Unsafe identifier.
    #[error("invalid identifier {0:?}: use [A-Za-z0-9._-]")]
    InvalidId(String),
    /// Write-once evidence already exists.
    #[error("evidence {0} already exists; recorded evidence is never replaced")]
    Exists(PathBuf),
    /// Evidence does not belong to the attempt it is written to.
    #[error("evidence mismatch: {0}")]
    Mismatch(String),
    /// Too many attempts of one trial.
    #[error("trial directory {0} has no free attempt slot")]
    NoAttemptSlot(PathBuf),
}

/// Upper bound of attempts per trial number.
pub const MAX_ATTEMPTS: u32 = 1000;

fn first_attempt() -> u32 {
    1
}

/// One trial's evidence record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrialEvidence {
    /// Schema id.
    pub schema: String,
    /// Run id.
    pub run_id: String,
    /// Test id, e.g. `TEST-P02`.
    pub test_id: String,
    /// Requirements covered.
    pub requirements: Vec<String>,
    /// Matrix cell.
    pub cell: CellId,
    /// Trial number.
    pub trial: u32,
    /// Attempt of this trial number.
    #[serde(default = "first_attempt")]
    pub attempt: u32,
    /// RFC 3339 start time.
    pub started_at: String,
    /// RFC 3339 end time.
    pub finished_at: String,
    /// Configuration (driver/iperf parameters, operator-declared security
    /// configuration).
    pub configuration: serde_json::Value,
    /// Tool and component versions.
    pub versions: BTreeMap<String, String>,
    /// Procedure followed.
    pub procedure: String,
    /// Expected result.
    pub expected: String,
    /// Observed result (goodput, latency, exclusions, origin checks).
    pub observed: serde_json::Value,
    /// Raw measurement file (relative to the run directory) and its SHA-256.
    pub raw: Option<RawRef>,
    /// Verdict.
    pub judgement: Judgement,
    /// Measured goodput.
    pub goodput_bits_per_second: f64,
    /// Counted bytes.
    pub counted_bytes: u64,
}

/// Reference to a raw measurement file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawRef {
    /// Path relative to the run directory.
    pub path: String,
    /// SHA-256 hex of the file.
    pub sha256: String,
}

impl TrialEvidence {
    /// Matrix summary of this trial.
    pub fn summary(&self, evidence_path: Option<String>) -> TrialSummary {
        TrialSummary {
            cell: self.cell,
            trial: self.trial,
            attempt: self.attempt,
            goodput_bits_per_second: self.goodput_bits_per_second,
            counted_bytes: self.counted_bytes,
            judgement: self.judgement.clone(),
            evidence: evidence_path,
        }
    }
}

/// Current UTC time in RFC 3339.
pub fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

fn safe_id(id: &str) -> Result<(), EvidenceError> {
    let ok = !id.is_empty()
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(EvidenceError::InvalidId(id.to_owned()))
    }
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> EvidenceError + '_ {
    move |source| EvidenceError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Writes `bytes` to `path` atomically, creating parent directories.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), EvidenceError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(io(parent))?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    std::fs::write(&tmp, bytes).map_err(io(&tmp))?;
    std::fs::rename(&tmp, path).map_err(io(path))
}

/// Creates `path` exclusively and writes `bytes` (never replaces a file).
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<(), EvidenceError> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(io(parent))?;
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                EvidenceError::Exists(path.to_path_buf())
            } else {
                io(path)(e)
            }
        })?;
    file.write_all(bytes).map_err(io(path))?;
    file.sync_all().map_err(io(path))
}

/// Reads and deserializes a JSON file.
pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, EvidenceError> {
    let text = std::fs::read_to_string(path).map_err(io(path))?;
    serde_json::from_str(&text).map_err(|source| EvidenceError::Json {
        path: path.to_path_buf(),
        source,
    })
}

/// Writer rooted at one run directory.
#[derive(Debug, Clone)]
pub struct EvidenceWriter {
    run_dir: PathBuf,
    run_id: String,
}

impl EvidenceWriter {
    /// Uses `<root>/<run_id>/`.
    pub fn new(root: &Path, run_id: &str) -> Result<Self, EvidenceError> {
        safe_id(run_id)?;
        Ok(Self {
            run_dir: root.join(run_id),
            run_id: run_id.to_owned(),
        })
    }

    /// Run directory.
    pub fn run_dir(&self) -> &Path {
        &self.run_dir
    }

    /// Run id.
    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    fn trial_dir(&self, cell: &CellId, trial: u32) -> PathBuf {
        self.run_dir
            .join(cell.profile.as_str())
            .join(cell.slug())
            .join(format!("trial-{trial}"))
    }

    fn rel(&self, path: &Path) -> String {
        path.strip_prefix(&self.run_dir)
            .unwrap_or(path)
            .to_string_lossy()
            .into_owned()
    }

    /// Serializes `value` to `<run_dir>/<rel>`, replacing it atomically (for
    /// derived files such as `matrix.json`).
    pub fn write_json<T: Serialize>(&self, rel: &str, value: &T) -> Result<PathBuf, EvidenceError> {
        let path = self.run_dir.join(rel);
        let bytes = to_json(&path, value)?;
        write_atomic(&path, &bytes)?;
        Ok(path)
    }

    /// Writes `value` to a new, uniquely named file `<dir_rel>/<stem>-<unique>.json`
    /// (never replacing anything) and returns its path.
    pub fn write_unique_json<T: Serialize>(
        &self,
        dir_rel: &str,
        stem: &str,
        value: &T,
    ) -> Result<PathBuf, EvidenceError> {
        safe_id(stem)?;
        let name = format!(
            "{stem}-{}-{}.json",
            time::OffsetDateTime::now_utc().unix_timestamp(),
            uuid::Uuid::new_v4().simple()
        );
        let path = self.run_dir.join(dir_rel).join(name);
        let bytes = to_json(&path, value)?;
        write_new(&path, &bytes)?;
        Ok(path)
    }

    /// Reads every JSON file directly or indirectly under `<run_dir>/<dir_rel>`.
    pub fn read_json_files(
        &self,
        dir_rel: &str,
    ) -> Result<Vec<(String, serde_json::Value)>, EvidenceError> {
        let mut out = Vec::new();
        for file in list_files(&self.run_dir.join(dir_rel))? {
            if file.extension().is_some_and(|e| e == "json") {
                out.push((self.rel(&file), read_json(&file)?));
            }
        }
        Ok(out)
    }

    /// Starts a new attempt of `trial` in `cell`: reserves the next free
    /// `attempt-<k>` directory exclusively and records the start.
    pub fn begin_attempt(&self, cell: &CellId, trial: u32) -> Result<Attempt, EvidenceError> {
        let trial_dir = self.trial_dir(cell, trial);
        std::fs::create_dir_all(&trial_dir).map_err(io(&trial_dir))?;
        for attempt in 1..=MAX_ATTEMPTS {
            let dir = trial_dir.join(format!("attempt-{attempt}"));
            match std::fs::create_dir(&dir) {
                Ok(()) => {
                    let a = Attempt {
                        rel_dir: self.rel(&dir),
                        dir,
                        cell: *cell,
                        trial,
                        attempt,
                    };
                    let intent = AttemptIntent {
                        schema: SCHEMA.to_owned(),
                        run_id: self.run_id.clone(),
                        cell: *cell,
                        trial,
                        attempt,
                        started_at: now_rfc3339(),
                    };
                    let path = a.dir.join(ATTEMPT_FILE);
                    write_new(&path, &to_json(&path, &intent)?)?;
                    return Ok(a);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(io(&dir)(e)),
            }
        }
        Err(EvidenceError::NoAttemptSlot(trial_dir))
    }

    /// Reads every recorded attempt of the run. Attempts that started but
    /// have no evidence are reported as blocked (interrupted).
    pub fn read_trials(&self) -> Result<Vec<TrialSummary>, EvidenceError> {
        let mut dirs = BTreeMap::new();
        for file in list_files(&self.run_dir)? {
            let name = file.file_name().map(|n| n.to_string_lossy().into_owned());
            if let (Some(name), Some(dir)) = (name, file.parent())
                && (name == EVIDENCE_FILE || name == ATTEMPT_FILE)
            {
                let has_evidence: &mut bool = dirs.entry(dir.to_path_buf()).or_default();
                *has_evidence |= name == EVIDENCE_FILE;
            }
        }
        let mut out = Vec::new();
        for (dir, has_evidence) in dirs {
            if has_evidence {
                let file = dir.join(EVIDENCE_FILE);
                let ev: TrialEvidence = read_json(&file)?;
                out.push(ev.summary(Some(self.rel(&file))));
            } else {
                let file = dir.join(ATTEMPT_FILE);
                let intent: AttemptIntent = read_json(&file)?;
                out.push(TrialSummary {
                    cell: intent.cell,
                    trial: intent.trial,
                    attempt: intent.attempt,
                    goodput_bits_per_second: 0.0,
                    counted_bytes: 0,
                    judgement: Judgement::with(
                        Verdict::Blocked,
                        format!(
                            "attempt started at {} recorded no evidence (interrupted)",
                            intent.started_at
                        ),
                    ),
                    evidence: Some(self.rel(&file)),
                });
            }
        }
        out.sort_by_key(|t| (t.cell, t.trial, t.attempt));
        Ok(out)
    }

    /// Writes `manifest.json` with the SHA-256 of every other file.
    pub fn write_manifest(&self) -> Result<PathBuf, EvidenceError> {
        let mut files = BTreeMap::new();
        for file in list_files(&self.run_dir)? {
            let rel = self.rel(&file);
            if rel == "manifest.json" {
                continue;
            }
            let bytes = std::fs::read(&file).map_err(io(&file))?;
            files.insert(rel, hex::encode(Sha256::digest(&bytes)));
        }
        let manifest = serde_json::json!({
            "schema": SCHEMA,
            "run_id": self.run_id,
            "generated_at": now_rfc3339(),
            "files": files,
        });
        self.write_json("manifest.json", &manifest)
    }
}

fn to_json<T: Serialize>(path: &Path, value: &T) -> Result<Vec<u8>, EvidenceError> {
    serde_json::to_vec_pretty(value).map_err(|source| EvidenceError::Json {
        path: path.to_path_buf(),
        source,
    })
}

/// File recording the start of an attempt.
pub const ATTEMPT_FILE: &str = "attempt.json";
/// Trial evidence file of an attempt.
pub const EVIDENCE_FILE: &str = "evidence.json";
/// Raw measurement file of an attempt.
pub const RAW_FILE: &str = "raw.json";

/// Start record of an attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptIntent {
    /// Schema id.
    pub schema: String,
    /// Run id.
    pub run_id: String,
    /// Cell.
    pub cell: CellId,
    /// Trial number.
    pub trial: u32,
    /// Attempt number.
    pub attempt: u32,
    /// RFC 3339 start time.
    pub started_at: String,
}

/// One reserved attempt directory; its files are write-once.
#[derive(Debug, Clone)]
pub struct Attempt {
    dir: PathBuf,
    rel_dir: String,
    cell: CellId,
    trial: u32,
    attempt: u32,
}

impl Attempt {
    /// Attempt number (1-based).
    pub fn number(&self) -> u32 {
        self.attempt
    }

    /// Directory of the attempt.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Writes the raw measurements once and returns the reference.
    pub fn write_raw<T: Serialize>(&self, raw: &T) -> Result<RawRef, EvidenceError> {
        let path = self.dir.join(RAW_FILE);
        let bytes = serde_json::to_vec(raw).map_err(|source| EvidenceError::Json {
            path: path.clone(),
            source,
        })?;
        write_new(&path, &bytes)?;
        Ok(RawRef {
            path: format!("{}/{RAW_FILE}", self.rel_dir),
            sha256: hex::encode(Sha256::digest(&bytes)),
        })
    }

    /// Writes the trial evidence once and returns its path.
    pub fn write_trial(&self, evidence: &TrialEvidence) -> Result<PathBuf, EvidenceError> {
        if evidence.cell != self.cell
            || evidence.trial != self.trial
            || evidence.attempt != self.attempt
        {
            return Err(EvidenceError::Mismatch(format!(
                "evidence for {} trial {} attempt {} written to {}",
                evidence.cell.label(),
                evidence.trial,
                evidence.attempt,
                self.rel_dir
            )));
        }
        let path = self.dir.join(EVIDENCE_FILE);
        write_new(&path, &to_json(&path, evidence)?)?;
        Ok(path)
    }
}

/// Recursively lists regular files under `dir` (sorted; missing dir = empty).
pub fn list_files(dir: &Path) -> Result<Vec<PathBuf>, EvidenceError> {
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).map_err(io(&d))? {
            let entry = entry.map_err(io(&d))?;
            let path = entry.path();
            let ft = entry.file_type().map_err(io(&path))?;
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                out.push(path);
            }
        }
    }
    out.sort();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::goodput::Verdict;
    use crate::matrix::{Profile, required_cells};

    fn evidence(cell: CellId, trial: u32) -> TrialEvidence {
        TrialEvidence {
            schema: SCHEMA.into(),
            run_id: "run1".into(),
            test_id: cell.profile.as_str().into(),
            requirements: cell
                .profile
                .requirements()
                .iter()
                .map(|s| s.to_string())
                .collect(),
            cell,
            trial,
            attempt: 1,
            started_at: now_rfc3339(),
            finished_at: now_rfc3339(),
            configuration: serde_json::json!({"flows": 8}),
            versions: BTreeMap::from([("vop-loadgen".to_string(), "0.1.0".to_string())]),
            procedure: "p".into(),
            expected: "e".into(),
            observed: serde_json::json!({}),
            raw: None,
            judgement: Judgement::pass(),
            goodput_bits_per_second: 1.2e9,
            counted_bytes: 45_000_000_000,
        }
    }

    #[test]
    fn writes_reads_and_manifests() {
        let dir = tempfile::tempdir().unwrap();
        let w = EvidenceWriter::new(dir.path(), "run1").unwrap();
        assert_eq!(w.run_id(), "run1");
        assert!(w.read_trials().unwrap().is_empty());
        let cell = required_cells(Profile::P02)[0];
        let a = w.begin_attempt(&cell, 1).unwrap();
        assert_eq!(a.number(), 1);
        assert!(a.dir().starts_with(w.run_dir()));
        let raw = a.write_raw(&vec![1, 2, 3]).unwrap();
        assert!(
            raw.path.ends_with("trial-1/attempt-1/raw.json"),
            "{}",
            raw.path
        );
        let mut ev = evidence(cell, 1);
        ev.raw = Some(raw.clone());
        let p = a.write_trial(&ev).unwrap();
        assert!(p.starts_with(w.run_dir()));
        let b = w.begin_attempt(&cell, 2).unwrap();
        b.write_trial(&evidence(cell, 2)).unwrap();
        let back: TrialEvidence = read_json(&p).unwrap();
        assert_eq!(back, ev);
        let trials = w.read_trials().unwrap();
        assert_eq!(trials.len(), 2);
        assert_eq!(trials[0].judgement.verdict, Verdict::Pass);
        assert!(
            trials[0]
                .evidence
                .as_deref()
                .unwrap()
                .starts_with("TEST-P02/")
        );
        let m = w.write_manifest().unwrap();
        let manifest: serde_json::Value = read_json(&m).unwrap();
        let files = manifest["files"].as_object().unwrap();
        // 2 x attempt.json, 2 x evidence.json, 1 x raw.json.
        assert_eq!(files.len(), 5);
        assert_eq!(files[&raw.path], raw.sha256.as_str());
        // Re-writing the manifest does not include itself.
        let m = w.write_manifest().unwrap();
        let manifest: serde_json::Value = read_json(&m).unwrap();
        assert_eq!(manifest["files"].as_object().unwrap().len(), 5);
    }

    #[test]
    fn evidence_is_write_once_and_reruns_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let w = EvidenceWriter::new(dir.path(), "run1").unwrap();
        let cell = required_cells(Profile::P03)[0];
        // Trial 2 fails ...
        let first = w.begin_attempt(&cell, 2).unwrap();
        let mut failed = evidence(cell, 2);
        failed.judgement = Judgement::with(Verdict::Fail, "below target");
        first.write_trial(&failed).unwrap();
        // ... it can never be overwritten ...
        assert!(matches!(
            first.write_trial(&evidence(cell, 2)),
            Err(EvidenceError::Exists(_))
        ));
        assert!(matches!(
            first.write_raw(&1).and_then(|_| first.write_raw(&2)),
            Err(EvidenceError::Exists(_))
        ));
        // ... and a passing re-run is a second attempt beside it.
        let second = w.begin_attempt(&cell, 2).unwrap();
        assert_eq!(second.number(), 2);
        let mut rerun = evidence(cell, 2);
        assert!(matches!(
            second.write_trial(&rerun),
            Err(EvidenceError::Mismatch(_))
        ));
        rerun.attempt = 2;
        second.write_trial(&rerun).unwrap();
        for n in [1, 3] {
            w.begin_attempt(&cell, n)
                .unwrap()
                .write_trial(&evidence(cell, n))
                .unwrap();
        }
        let trials = w.read_trials().unwrap();
        assert_eq!(trials.len(), 4);
        let j = crate::matrix::judge_cell(&trials);
        assert_eq!(j.verdict, Verdict::Fail, "{j:?}");
        // An attempt that never recorded evidence is visible as blocked.
        let cell4 = required_cells(Profile::P04)[0];
        w.begin_attempt(&cell4, 1).unwrap();
        let trials = w.read_trials().unwrap();
        let orphan = trials.iter().find(|t| t.cell == cell4).unwrap();
        assert_eq!(orphan.judgement.verdict, Verdict::Blocked);
        assert!(orphan.judgement.reasons[0].contains("interrupted"));
    }

    #[test]
    fn unique_json_files() {
        let dir = tempfile::tempdir().unwrap();
        let w = EvidenceWriter::new(dir.path(), "run1").unwrap();
        assert!(
            w.read_json_files("TEST-P04/prepopulation")
                .unwrap()
                .is_empty()
        );
        let a = w
            .write_unique_json(
                "TEST-P04/prepopulation",
                "prepop",
                &serde_json::json!({"a": 1}),
            )
            .unwrap();
        let b = w
            .write_unique_json(
                "TEST-P04/prepopulation",
                "prepop",
                &serde_json::json!({"a": 2}),
            )
            .unwrap();
        assert_ne!(a, b);
        std::fs::write(a.with_extension("txt"), "ignored").unwrap();
        let all = w.read_json_files("TEST-P04/prepopulation").unwrap();
        assert_eq!(all.len(), 2);
        assert!(all[0].0.starts_with("TEST-P04/prepopulation/prepop-"));
        assert!(w.write_unique_json("x", "a/b", &1).is_err());
        assert!(write_new(&a, b"x").is_err());
        // Read-only directory: creating fails with an I/O error.
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, "x").unwrap();
        assert!(matches!(
            write_new(&blocker.join("f"), b"x"),
            Err(EvidenceError::Io { .. })
        ));
    }

    #[test]
    fn rejects_bad_ids_and_reports_errors() {
        let dir = tempfile::tempdir().unwrap();
        for bad in ["", "..", ".", "a/b"] {
            assert!(EvidenceWriter::new(dir.path(), bad).is_err());
        }
        let bad_json = dir.path().join("x.json");
        std::fs::write(&bad_json, "{").unwrap();
        let err = read_json::<serde_json::Value>(&bad_json).unwrap_err();
        assert!(matches!(err, EvidenceError::Json { .. }));
        let err = read_json::<serde_json::Value>(&dir.path().join("missing")).unwrap_err();
        assert!(err.to_string().contains("missing"));
        let blocker = dir.path().join("file");
        std::fs::write(&blocker, "x").unwrap();
        assert!(write_atomic(&blocker.join("a").join("b"), b"x").is_err());
        let w = EvidenceWriter::new(dir.path(), "r").unwrap();
        std::fs::create_dir_all(w.run_dir().join("TEST-P01")).unwrap();
        std::fs::write(w.run_dir().join("TEST-P01").join(EVIDENCE_FILE), "[]").unwrap();
        assert!(w.read_trials().is_err());
        std::fs::remove_file(w.run_dir().join("TEST-P01").join(EVIDENCE_FILE)).unwrap();
        std::fs::write(w.run_dir().join("TEST-P01").join(ATTEMPT_FILE), "[]").unwrap();
        assert!(w.read_trials().is_err());
        assert!(list_files(&blocker).is_err());
        // A trial directory that is a file cannot hold attempts.
        let cell = required_cells(Profile::P01)[0];
        let w2 = EvidenceWriter::new(dir.path(), "r2").unwrap();
        let trial_dir = w2.trial_dir(&cell, 1);
        std::fs::create_dir_all(trial_dir.parent().unwrap()).unwrap();
        std::fs::write(&trial_dir, "x").unwrap();
        assert!(w2.begin_attempt(&cell, 1).is_err());
        // Exhausted attempt slots.
        let w3 = EvidenceWriter::new(dir.path(), "r3").unwrap();
        let trial_dir = w3.trial_dir(&cell, 1);
        for k in 1..=MAX_ATTEMPTS {
            std::fs::create_dir_all(trial_dir.join(format!("attempt-{k}"))).unwrap();
        }
        assert!(matches!(
            w3.begin_attempt(&cell, 1),
            Err(EvidenceError::NoAttemptSlot(_))
        ));
    }
}
