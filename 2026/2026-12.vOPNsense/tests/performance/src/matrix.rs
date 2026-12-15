//! Requirements: TEST-P01, TEST-P02, TEST-P03, TEST-P04, TEST-P05, PERF-002, QUAL-003, QUAL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 424c1327-065d-44e9-b345-be3e5596514c
//!
//! Trial matrix for TEST-P01..P04: profile x direction x IP family x
//! IDS/IPS mode x proxy access type, three trials per cell. A cell passes
//! only if exactly the required trials are present and every one passed;
//! a failing trial cannot be averaged away and a missing trial is `Blocked`.
//! Every executed attempt of a trial stays on record: a trial number with
//! more than one attempt never passes (any failing attempt fails the cell).
//!
//! TEST-P01 also requires report-only results without a threshold
//! (PERF-002/003, TEST-P05, AT-32): simultaneous bidirectional throughput and
//! UDP loss in both directions, per family and mode. The matrix is `Blocked`
//! until each of them has a conformant report.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::goodput::{Judgement, REQUIRED_TRIALS, Verdict};

macro_rules! string_enum {
    ($(#[$m:meta])* $name:ident { $($(#[$vm:meta])* $variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        pub enum $name {
            $($(#[$vm])* #[serde(rename = $text)] $variant),+
        }

        impl $name {
            /// All values.
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            /// Canonical text.
            pub fn as_str(&self) -> &'static str {
                match self { $($name::$variant => $text),+ }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = String;
            fn from_str(s: &str) -> Result<Self, String> {
                let lower = s.to_ascii_lowercase();
                $(if lower == $text.to_ascii_lowercase() { return Ok($name::$variant); })+
                Err(format!("unknown {} {s:?}; expected one of: {}", stringify!($name),
                    [$($text),+].join(", ")))
            }
        }
    };
}

string_enum!(
    /// Performance profile.
    Profile {
        /// Routed goodput (iperf3).
        P01 => "TEST-P01",
        /// HTTP cache miss.
        P02 => "TEST-P02",
        /// Inspected HTTPS cache miss.
        P03 => "TEST-P03",
        /// Inspected HTTPS cache hit.
        P04 => "TEST-P04",
    }
);

string_enum!(
    /// Traffic direction relative to the protected LAN.
    Direction {
        /// LAN to WAN.
        Upstream => "upstream",
        /// WAN to LAN (downloads).
        Downstream => "downstream",
        /// Simultaneous, report only.
        Bidirectional => "bidirectional",
        /// UDP loss report, LAN to WAN (report only).
        UdpUpstream => "udp-upstream",
        /// UDP loss report, WAN to LAN (report only).
        UdpDownstream => "udp-downstream",
    }
);

string_enum!(
    /// IP family.
    Family {
        /// IPv4.
        Ipv4 => "ipv4",
        /// IPv6.
        Ipv6 => "ipv6",
    }
);

string_enum!(
    /// Network security mode.
    SecurityMode {
        /// Detection.
        Ids => "ids",
        /// Prevention.
        Ips => "ips",
    }
);

string_enum!(
    /// How traffic reaches the appliance.
    AccessType {
        /// Routed, no proxy (TEST-P01).
        Routed => "routed",
        /// Transparent interception.
        Transparent => "transparent",
        /// Explicit proxy.
        Explicit => "explicit",
    }
);

impl Profile {
    /// Accepts `p01`, `TEST-P01`, etc.
    pub fn parse_loose(s: &str) -> Result<Self, String> {
        let upper = s.to_ascii_uppercase();
        let full = if upper.starts_with("TEST-") {
            upper
        } else {
            format!("TEST-{upper}")
        };
        full.parse()
    }

    /// Specification requirements covered by the profile.
    pub fn requirements(&self) -> Vec<&'static str> {
        let mut r = vec!["PERF-001", "PERF-002", "PERF-003", "TEST-P05", "QUAL-003"];
        r.push(self.as_str());
        r
    }
}

/// One matrix cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CellId {
    /// Profile.
    pub profile: Profile,
    /// Direction.
    pub direction: Direction,
    /// IP family.
    pub family: Family,
    /// Security mode.
    pub mode: SecurityMode,
    /// Access type.
    pub access: AccessType,
}

impl CellId {
    /// Stable label, e.g. `TEST-P02/downstream/ipv4/ids/transparent`.
    pub fn label(&self) -> String {
        format!(
            "{}/{}/{}/{}/{}",
            self.profile, self.direction, self.family, self.mode, self.access
        )
    }

    /// File-system-safe form of the label.
    pub fn slug(&self) -> String {
        self.label().replace('/', "_")
    }

    /// Whether the cell carries a pass/fail threshold (bidirectional and UDP
    /// cells are report-only).
    pub fn is_required(&self) -> bool {
        matches!(self.direction, Direction::Upstream | Direction::Downstream)
    }

    /// Checks that the combination exists in the protocol.
    pub fn validate(&self) -> Result<(), String> {
        let ok = match self.profile {
            Profile::P01 => self.access == AccessType::Routed,
            _ => self.access != AccessType::Routed && self.direction == Direction::Downstream,
        };
        if ok {
            Ok(())
        } else {
            Err(format!(
                "{} is not part of the TEST-P01..P04 matrix",
                self.label()
            ))
        }
    }
}

/// Required cells of `profile` (report-only cells excluded).
pub fn required_cells(profile: Profile) -> Vec<CellId> {
    let (directions, accesses): (&[Direction], &[AccessType]) = match profile {
        Profile::P01 => (
            &[Direction::Upstream, Direction::Downstream],
            &[AccessType::Routed],
        ),
        _ => (
            &[Direction::Downstream],
            &[AccessType::Transparent, AccessType::Explicit],
        ),
    };
    let mut cells = Vec::new();
    for &direction in directions {
        for &family in Family::ALL {
            for &mode in SecurityMode::ALL {
                for &access in accesses {
                    cells.push(CellId {
                        profile,
                        direction,
                        family,
                        mode,
                        access,
                    });
                }
            }
        }
    }
    cells
}

/// Report-only cells that must be recorded for `profile` (TEST-P01:
/// bidirectional and UDP up/down per family and mode).
pub fn required_reports(profile: Profile) -> Vec<CellId> {
    if profile != Profile::P01 {
        return Vec::new();
    }
    let mut cells = Vec::new();
    for &direction in &[
        Direction::Bidirectional,
        Direction::UdpUpstream,
        Direction::UdpDownstream,
    ] {
        for &family in Family::ALL {
            for &mode in SecurityMode::ALL {
                cells.push(CellId {
                    profile,
                    direction,
                    family,
                    mode,
                    access: AccessType::Routed,
                });
            }
        }
    }
    cells
}

fn first_attempt() -> u32 {
    1
}

/// Summary of one recorded trial attempt, as stored in evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrialSummary {
    /// Cell.
    pub cell: CellId,
    /// Trial number (1-based).
    pub trial: u32,
    /// Attempt of this trial number (1-based; every attempt is kept).
    #[serde(default = "first_attempt")]
    pub attempt: u32,
    /// Measured goodput.
    pub goodput_bits_per_second: f64,
    /// Counted bytes.
    pub counted_bytes: u64,
    /// Verdict.
    pub judgement: Judgement,
    /// Evidence file, relative to the run directory.
    pub evidence: Option<String>,
}

/// Evaluation of one cell.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CellReport {
    /// Cell.
    pub cell: CellId,
    /// Label.
    pub label: String,
    /// Every recorded trial (none dropped).
    pub trials: Vec<TrialSummary>,
    /// Cell verdict.
    pub judgement: Judgement,
}

/// Evaluation of the requested profiles.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MatrixReport {
    /// Profiles evaluated.
    pub profiles: Vec<Profile>,
    /// Required cells.
    pub cells: Vec<CellReport>,
    /// Report-only cells (required reports first, then any others).
    pub report_only: Vec<CellReport>,
    /// Overall verdict.
    pub overall: Verdict,
}

fn attempt_label(t: &TrialSummary) -> String {
    if t.attempt > 1 {
        format!("trial {} attempt {}", t.trial, t.attempt)
    } else {
        format!("trial {}", t.trial)
    }
}

/// Judges one required cell from all of its recorded attempts.
pub fn judge_cell(trials: &[TrialSummary]) -> Judgement {
    let mut reasons = Vec::new();
    let mut attempts: BTreeMap<u32, usize> = BTreeMap::new();
    for t in trials {
        *attempts.entry(t.trial).or_default() += 1;
    }
    let failed: Vec<&TrialSummary> = trials
        .iter()
        .filter(|t| t.judgement.verdict == Verdict::Fail)
        .collect();
    if !failed.is_empty() {
        for t in failed {
            reasons.push(format!(
                "{} failed: {}",
                attempt_label(t),
                t.judgement.reasons.join("; ")
            ));
        }
        return Judgement {
            verdict: Verdict::Fail,
            reasons,
        };
    }
    for t in trials
        .iter()
        .filter(|t| t.judgement.verdict == Verdict::Blocked)
    {
        reasons.push(format!(
            "{} blocked: {}",
            attempt_label(t),
            t.judgement.reasons.join("; ")
        ));
    }
    for (trial, n) in attempts.iter().filter(|(_, n)| **n > 1) {
        reasons.push(format!(
            "trial {trial} was executed {n} times; every attempt stays on record and a repeated \
             trial cannot replace an earlier one (record the cell in a new run)"
        ));
    }
    let numbers: BTreeSet<u32> = attempts.keys().copied().collect();
    let expected: BTreeSet<u32> = (1..=REQUIRED_TRIALS).collect();
    let missing: Vec<String> = expected.difference(&numbers).map(u32::to_string).collect();
    if !missing.is_empty() {
        reasons.push(format!("missing trial(s) {}", missing.join(", ")));
    }
    let extra: Vec<String> = numbers.difference(&expected).map(u32::to_string).collect();
    if !extra.is_empty() {
        reasons.push(format!(
            "unexpected trial number(s) {}; exactly {REQUIRED_TRIALS} independent trials are required",
            extra.join(", ")
        ));
    }
    if reasons.is_empty() {
        Judgement::pass()
    } else {
        Judgement {
            verdict: Verdict::Blocked,
            reasons,
        }
    }
}

/// Judges a report-only cell: it is satisfied by at least one conformant
/// report (verdict `Pass`); there is no threshold.
pub fn judge_report(trials: &[TrialSummary]) -> Judgement {
    if trials.iter().any(|t| t.judgement.verdict == Verdict::Pass) {
        return Judgement::with(Verdict::Pass, "report only; no threshold");
    }
    let mut reasons = vec!["no conformant report recorded".to_owned()];
    for t in trials {
        reasons.push(format!(
            "{} {:?}: {}",
            attempt_label(t),
            t.judgement.verdict,
            t.judgement.reasons.join("; ")
        ));
    }
    Judgement {
        verdict: Verdict::Blocked,
        reasons,
    }
}

/// Evaluates all recorded trials for `profiles`.
pub fn evaluate(trials: &[TrialSummary], profiles: &[Profile]) -> MatrixReport {
    let mut by_cell: BTreeMap<CellId, Vec<TrialSummary>> = BTreeMap::new();
    for t in trials.iter().filter(|t| profiles.contains(&t.cell.profile)) {
        by_cell.entry(t.cell).or_default().push(t.clone());
    }
    for list in by_cell.values_mut() {
        list.sort_by_key(|t| (t.trial, t.attempt));
    }
    let mut cells = Vec::new();
    for &profile in profiles {
        for cell in required_cells(profile) {
            let trials = by_cell.remove(&cell).unwrap_or_default();
            cells.push(CellReport {
                cell,
                label: cell.label(),
                judgement: judge_cell(&trials),
                trials,
            });
        }
    }
    let mut report_only = Vec::new();
    for &profile in profiles {
        for cell in required_reports(profile) {
            let trials = by_cell.remove(&cell).unwrap_or_default();
            report_only.push(CellReport {
                cell,
                label: cell.label(),
                judgement: judge_report(&trials),
                trials,
            });
        }
    }
    let overall = cells
        .iter()
        .chain(report_only.iter())
        .map(|c| c.judgement.verdict)
        .max()
        .unwrap_or(Verdict::Blocked);
    report_only.extend(by_cell.into_iter().map(|(cell, trials)| CellReport {
        cell,
        label: cell.label(),
        judgement: if cell.validate().is_err() {
            Judgement::with(Verdict::Blocked, "cell is not part of the protocol matrix")
        } else {
            judge_report(&trials)
        },
        trials,
    }));
    MatrixReport {
        profiles: profiles.to_vec(),
        cells,
        report_only,
        overall,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cell(profile: Profile) -> CellId {
        required_cells(profile)[0]
    }

    fn trial(cell: CellId, n: u32, verdict: Verdict) -> TrialSummary {
        TrialSummary {
            cell,
            trial: n,
            attempt: 1,
            goodput_bits_per_second: 1.1e9,
            counted_bytes: 1,
            judgement: Judgement {
                verdict,
                reasons: if verdict == Verdict::Pass {
                    vec![]
                } else {
                    vec!["r".into()]
                },
            },
            evidence: None,
        }
    }

    #[test]
    fn matrix_sizes() {
        assert_eq!(required_cells(Profile::P01).len(), 8);
        for p in [Profile::P02, Profile::P03, Profile::P04] {
            let cells = required_cells(p);
            assert_eq!(cells.len(), 8);
            assert!(cells.iter().all(|c| c.direction == Direction::Downstream));
            assert!(cells.iter().all(|c| c.validate().is_ok()));
        }
        assert!(
            required_cells(Profile::P01)
                .iter()
                .all(|c| c.validate().is_ok())
        );
    }

    #[test]
    fn parsing_and_labels() {
        assert_eq!(Profile::parse_loose("p03"), Ok(Profile::P03));
        assert_eq!(Profile::parse_loose("TEST-P04"), Ok(Profile::P04));
        assert!(Profile::parse_loose("p9").is_err());
        assert_eq!("IPv6".parse::<Family>(), Ok(Family::Ipv6));
        assert!(
            "x".parse::<SecurityMode>()
                .unwrap_err()
                .contains("ids, ips")
        );
        assert_eq!("explicit".parse::<AccessType>(), Ok(AccessType::Explicit));
        assert_eq!(
            "bidirectional".parse::<Direction>(),
            Ok(Direction::Bidirectional)
        );
        let c = cell(Profile::P02);
        assert_eq!(c.label(), "TEST-P02/downstream/ipv4/ids/transparent");
        assert_eq!(c.slug(), "TEST-P02_downstream_ipv4_ids_transparent");
        assert!(Profile::P01.requirements().contains(&"TEST-P01"));
        let bad = CellId {
            access: AccessType::Routed,
            ..c
        };
        assert!(bad.validate().is_err());
        let bad = CellId {
            access: AccessType::Explicit,
            ..cell(Profile::P01)
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn cell_verdicts_never_average() {
        let c = cell(Profile::P02);
        let pass3: Vec<_> = (1..=3).map(|n| trial(c, n, Verdict::Pass)).collect();
        assert_eq!(judge_cell(&pass3).verdict, Verdict::Pass);

        let mut one_fail = pass3.clone();
        one_fail[1] = trial(c, 2, Verdict::Fail);
        one_fail[1].goodput_bits_per_second = 0.99e9;
        let j = judge_cell(&one_fail);
        assert_eq!(j.verdict, Verdict::Fail);
        assert!(j.reasons[0].contains("trial 2"));

        assert_eq!(judge_cell(&pass3[..2]).verdict, Verdict::Blocked);
        assert_eq!(judge_cell(&[]).verdict, Verdict::Blocked);

        let mut blocked = pass3.clone();
        blocked[2] = trial(c, 3, Verdict::Blocked);
        assert_eq!(judge_cell(&blocked).verdict, Verdict::Blocked);

        let mut extra = pass3.clone();
        extra.push(trial(c, 4, Verdict::Pass));
        assert!(judge_cell(&extra).reasons[0].contains("unexpected"));

        let mut dup = pass3.clone();
        let mut again = trial(c, 3, Verdict::Pass);
        again.attempt = 2;
        dup.push(again);
        let j = judge_cell(&dup);
        assert_eq!(j.verdict, Verdict::Blocked);
        assert!(j.reasons[0].contains("executed 2 times"), "{j:?}");
    }

    #[test]
    fn rerun_cannot_replace_a_failing_attempt() {
        let c = cell(Profile::P03);
        let mut trials: Vec<_> = (1..=3).map(|n| trial(c, n, Verdict::Pass)).collect();
        let mut failed = trial(c, 2, Verdict::Fail);
        failed.attempt = 1;
        trials[1].attempt = 2;
        trials.push(failed);
        let j = judge_cell(&trials);
        assert_eq!(j.verdict, Verdict::Fail);
        assert!(j.reasons[0].contains("trial 2 failed"), "{j:?}");
        // A blocked first attempt followed by a pass is still not a pass.
        let mut trials: Vec<_> = (1..=3).map(|n| trial(c, n, Verdict::Pass)).collect();
        let mut blocked = trial(c, 1, Verdict::Blocked);
        blocked.attempt = 2;
        trials.push(blocked);
        let j = judge_cell(&trials);
        assert_eq!(j.verdict, Verdict::Blocked);
        assert!(j.reasons[0].contains("trial 1 attempt 2 blocked"), "{j:?}");
    }

    #[test]
    fn reports_need_one_conformant_result() {
        let c = required_reports(Profile::P01)[0];
        assert!(!c.is_required());
        assert_eq!(judge_report(&[]).verdict, Verdict::Blocked);
        let j = judge_report(&[trial(c, 1, Verdict::Blocked)]);
        assert_eq!(j.verdict, Verdict::Blocked);
        assert!(j.reasons[1].contains("Blocked"), "{j:?}");
        let j = judge_report(&[trial(c, 1, Verdict::Fail), trial(c, 2, Verdict::Pass)]);
        assert_eq!(j.verdict, Verdict::Pass);
        assert_eq!(required_reports(Profile::P01).len(), 12);
        assert!(required_reports(Profile::P02).is_empty());
        assert_eq!("udp-downstream".parse(), Ok(Direction::UdpDownstream));
    }

    #[test]
    fn matrix_evaluation() {
        let mut trials = Vec::new();
        for c in required_cells(Profile::P01) {
            for n in 1..=3 {
                trials.push(trial(c, n, Verdict::Pass));
            }
        }
        // Required trials alone are not enough: reports are missing.
        let report = evaluate(&trials, &[Profile::P01]);
        assert_eq!(report.overall, Verdict::Blocked);
        assert_eq!(report.report_only.len(), 12);
        for c in required_reports(Profile::P01) {
            trials.push(trial(c, 1, Verdict::Pass));
        }
        let report = evaluate(&trials, &[Profile::P01]);
        assert_eq!(report.overall, Verdict::Pass);
        assert_eq!(report.cells.len(), 8);
        assert_eq!(report.report_only.len(), 12);

        trials.push(trial(cell(Profile::P02), 1, Verdict::Pass));
        let report = evaluate(&trials, &[Profile::P01, Profile::P02]);
        assert_eq!(report.overall, Verdict::Blocked);

        trials[0] = trial(cell(Profile::P01), 1, Verdict::Fail);
        let report = evaluate(&trials, &[Profile::P01, Profile::P02]);
        assert_eq!(report.overall, Verdict::Fail);

        let stray = CellId {
            access: AccessType::Routed,
            ..cell(Profile::P03)
        };
        let report = evaluate(&[trial(stray, 1, Verdict::Pass)], &[Profile::P03]);
        assert_eq!(report.report_only[0].judgement.verdict, Verdict::Blocked);
        assert_eq!(evaluate(&[], &[]).overall, Verdict::Blocked);
    }
}
