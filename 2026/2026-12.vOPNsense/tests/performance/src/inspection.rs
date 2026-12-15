//! Requirements: TEST-P02, TEST-P03, TEST-P04, PERF-002, QUAL-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 423f4ee1-0e65-400f-be38-07ebdc9f3021
//!
//! Appliance inspection evidence for TEST-P02..P04. The appliance-side
//! exporter writes a JSON document (schema [`SCHEMA`]) naming the run, the
//! matrix cell, the trial, the time span it covers and, per object, whether
//! the antivirus scan and the (decrypted-payload) IDS/IPS inspection
//! completed. A trial is `blocked` unless such a document exists, parses,
//! names this run, cell and trial and spans the whole trial; each verified
//! response whose object lacks completed scans is excluded from the count
//! ("no missing scan may be counted", TEST-P03).

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::goodput::ResponseRecord;
use crate::matrix::CellId;

/// Schema identifier of inspection evidence.
pub const SCHEMA: &str = "vop-loadgen/inspection/v1";
/// Status value of a completed scan.
pub const COMPLETE: &str = "complete";

/// Scan status of one object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectedObject {
    /// Object key `<size>/<seed>`.
    pub object: String,
    /// Antivirus (ICAP) scan status; `complete` when fully scanned.
    pub antivirus: String,
    /// IDS/IPS inspection status of the (decrypted) payload.
    pub ids: String,
}

/// Inspection evidence document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectionEvidence {
    /// Must be [`SCHEMA`].
    pub schema: String,
    /// Run id.
    pub run_id: String,
    /// Cell label, e.g. `TEST-P03/downstream/ipv4/ids/explicit`.
    pub cell: String,
    /// Trial number.
    pub trial: u32,
    /// RFC 3339 start of the covered span.
    pub from: String,
    /// RFC 3339 end of the covered span.
    pub to: String,
    /// Per-object scan results.
    pub objects: Vec<InspectedObject>,
}

/// Summary of the inspection check stored in trial evidence.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectionCheck {
    /// Evidence file.
    pub path: String,
    /// SHA-256 hex of the evidence file.
    pub sha256: String,
    /// Objects reported by the appliance.
    pub objects_reported: usize,
    /// Verified responses excluded for missing or incomplete scans.
    pub exclusions: BTreeMap<u64, String>,
}

fn parse_time(what: &str, s: &str) -> Result<OffsetDateTime, String> {
    OffsetDateTime::parse(s, &Rfc3339).map_err(|e| format!("{what} {s:?} is not RFC 3339: {e}"))
}

/// Checks that `ev` belongs to this run, cell and trial and covers the trial
/// span `[started_at, finished_at]`. Returns every problem found.
pub fn validate(
    ev: &InspectionEvidence,
    run_id: &str,
    cell: &CellId,
    trial: u32,
    started_at: &str,
    finished_at: &str,
) -> Result<(), Vec<String>> {
    let mut problems = Vec::new();
    if ev.schema != SCHEMA {
        problems.push(format!("schema {:?} is not {SCHEMA:?}", ev.schema));
    }
    if ev.run_id != run_id {
        problems.push(format!("run id {:?} is not {run_id:?}", ev.run_id));
    }
    if ev.cell != cell.label() {
        problems.push(format!("cell {:?} is not {:?}", ev.cell, cell.label()));
    }
    if ev.trial != trial {
        problems.push(format!("trial {} is not {trial}", ev.trial));
    }
    let span = (
        parse_time("evidence start", &ev.from),
        parse_time("evidence end", &ev.to),
        parse_time("trial start", started_at),
        parse_time("trial end", finished_at),
    );
    match span {
        (Ok(from), Ok(to), Ok(start), Ok(end)) => {
            if from > start || to < end {
                problems.push(format!(
                    "evidence span {}..{} does not cover the trial {started_at}..{finished_at}",
                    ev.from, ev.to
                ));
            }
        }
        (a, b, c, d) => problems.extend([a.err(), b.err(), c.err(), d.err()].into_iter().flatten()),
    }
    if ev.objects.is_empty() {
        problems.push("no inspected objects listed".to_owned());
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// Verified responses whose object has no completed antivirus and IDS/IPS
/// result in `ev`.
pub fn object_exclusions(
    ev: &InspectionEvidence,
    records: &[ResponseRecord],
) -> BTreeMap<u64, String> {
    let by_object: HashMap<&str, &InspectedObject> =
        ev.objects.iter().map(|o| (o.object.as_str(), o)).collect();
    let mut out = BTreeMap::new();
    for r in records.iter().filter(|r| r.is_verified()) {
        let reason = match by_object.get(r.object.as_str()) {
            None => Some(format!("no inspection result for {}", r.object)),
            Some(o) if o.antivirus != COMPLETE || o.ids != COMPLETE => Some(format!(
                "inspection of {} incomplete (antivirus {}, ids {})",
                r.object, o.antivirus, o.ids
            )),
            Some(_) => None,
        };
        if let Some(reason) = reason {
            out.insert(r.id, reason);
        }
    }
    out
}

/// Reads and parses the evidence file, retrying until it is valid JSON of
/// the expected shape or `wait` elapses (the appliance exporter may write it
/// while the trial finishes). Returns the document and the file's SHA-256.
pub async fn load(path: &Path, wait: Duration) -> Result<(InspectionEvidence, String), String> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let attempt = match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice::<InspectionEvidence>(&bytes)
                .map(|ev| (ev, hex::encode(Sha256::digest(&bytes))))
                .map_err(|e| format!("{}: {e}", path.display())),
            Err(e) => Err(format!("{}: {e}", path.display())),
        };
        let now = tokio::time::Instant::now();
        match attempt {
            Ok(v) => return Ok(v),
            Err(e) if now >= deadline => return Err(e),
            Err(_) => {
                let pause = (deadline - now).min(Duration::from_millis(250));
                tokio::time::sleep(pause).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::goodput::ResponseOutcome;
    use crate::matrix::{Profile, required_cells};

    fn doc(cell: &CellId) -> InspectionEvidence {
        InspectionEvidence {
            schema: SCHEMA.into(),
            run_id: "r1".into(),
            cell: cell.label(),
            trial: 1,
            from: "2026-12-13T10:00:00Z".into(),
            to: "2026-12-13T11:00:00Z".into(),
            objects: vec![
                InspectedObject {
                    object: "10/a".into(),
                    antivirus: COMPLETE.into(),
                    ids: COMPLETE.into(),
                },
                InspectedObject {
                    object: "10/b".into(),
                    antivirus: "skipped".into(),
                    ids: COMPLETE.into(),
                },
            ],
        }
    }

    fn rec(id: u64, object: &str, outcome: ResponseOutcome) -> ResponseRecord {
        ResponseRecord {
            id,
            flow: 0,
            url: String::new(),
            object: object.into(),
            request_ns: 0,
            first_byte_ns: Some(1),
            completed_ns: Some(2),
            status: Some(200),
            expected_len: 10,
            expected_sha256: None,
            received_len: 10,
            received_sha256: None,
            outcome,
            cache_headers: BTreeMap::new(),
            timeline: vec![],
            peer_cert_sha256: None,
        }
    }

    #[test]
    fn validation() {
        let cell = required_cells(Profile::P03)[0];
        let d = doc(&cell);
        let (s, e) = ("2026-12-13T10:10:00Z", "2026-12-13T10:20:00Z");
        assert!(validate(&d, "r1", &cell, 1, s, e).is_ok());
        let other = required_cells(Profile::P03)[1];
        let errs = validate(&d, "r2", &other, 2, s, "2026-12-13T12:00:00Z").unwrap_err();
        assert_eq!(errs.len(), 4, "{errs:?}");
        let mut bad = d.clone();
        bad.schema = "x".into();
        bad.from = "yesterday".into();
        bad.objects.clear();
        let errs = validate(&bad, "r1", &cell, 1, s, "nope").unwrap_err();
        assert_eq!(errs.len(), 4, "{errs:?}");
    }

    #[test]
    fn objects_need_complete_scans() {
        let cell = required_cells(Profile::P02)[0];
        let d = doc(&cell);
        let ex = object_exclusions(
            &d,
            &[
                rec(1, "10/a", ResponseOutcome::Verified),
                rec(2, "10/b", ResponseOutcome::Verified),
                rec(3, "10/c", ResponseOutcome::Verified),
                rec(4, "10/c", ResponseOutcome::HashMismatch),
            ],
        );
        assert_eq!(ex.len(), 2);
        assert!(ex[&2].contains("antivirus skipped"));
        assert!(ex[&3].contains("no inspection result"));
    }

    #[tokio::test]
    async fn loading_waits_for_a_valid_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("insp.json");
        let err = load(&path, Duration::ZERO).await.unwrap_err();
        assert!(err.contains("insp.json"));
        std::fs::write(&path, "{}").unwrap();
        assert!(load(&path, Duration::from_millis(30)).await.is_err());
        let cell = required_cells(Profile::P02)[0];
        let writer = {
            let path = path.clone();
            let text = serde_json::to_string(&doc(&cell)).unwrap();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                std::fs::write(path, text).unwrap();
            })
        };
        let (ev, sha) = load(&path, Duration::from_secs(10)).await.unwrap();
        writer.await.unwrap();
        assert_eq!(ev.trial, 1);
        assert_eq!(sha.len(), 64);
    }
}
