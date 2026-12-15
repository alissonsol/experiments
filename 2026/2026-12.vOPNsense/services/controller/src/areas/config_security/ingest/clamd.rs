//! Requirements: AV-001, AV-003, AV-004, LOG-003, FLT-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42db9864-21a0-4ca5-8699-1765bd5b068e
//!
//! clamd log ingestion (`clamd` records of `GET /v1/stream`, design 11.5
//! "clamd verdicts", 17.1, 19). guestd's composed `clamd.conf` writes
//! clamd's own log (`LogFile /var/log/clamav/clamd.log`, `LogTime yes`,
//! design 0.3 "clamd log on 26.7"); the guest runs on UTC
//! (`provision::GUEST_TIMEZONE`), so the `ctime` prefix is a UTC time.
//! clamd 1.5 writes one line per verdict:
//!
//! ```text
//! Tue Dec 15 10:13:44 2026 -> /var/tmp/CI_TMP_Ab12Cd: Unix.Trojan.Mirai-7100807-0 FOUND
//! Tue Dec 15 10:15:00 2026 -> instream(local): Win.Test.EICAR_HDB-1 FOUND
//! Tue Dec  5 09:01:02 2026 -> /root/x: Win.Test.EICAR_HDB-1(44d8…:68) FOUND
//! ```
//!
//! (`<target>: <signature>(<hash>:<size>) FOUND` with
//! `ExtendedDetectionInfo`). Only `FOUND` lines are verdicts; everything
//! else (start-up and database messages, `SelfCheck`, `OK` lines of
//! `LogClean`, `ERROR`/`WARNING` lines, the size and rotation notices
//! clamd writes without a time prefix, partial or binary lines) is
//! ignored without an error: most of the log is not about verdicts.
//! `Heuristics.Limits.Exceeded.*` signatures (`AlertExceedsMax yes`) are
//! scan-limit outcomes, mapped as vop-icapd maps them
//! ([`InspectionOutcome::LimitExceededKnown`]).
//!
//! The **target** tells the scan's client apart (clamd 1.5
//! `scanner.c`):
//!
//! * `instream(local)`: an `INSTREAM` over the Unix socket. vop-icapd is
//!   the product's only `INSTREAM` client (`clamd_socket`, a Unix socket:
//!   limits probe, quarantine reinspection) and reports its results
//!   through `icapd.events`, so these lines are **skipped** (no double
//!   count; a manual `clamdscan --stream` over the Unix socket looks the
//!   same and is skipped too).
//! * a path whose file name starts with `CI_TMP_`: c-icap's `clamd_mod`
//!   (`zSCAN <spool file>` over loopback TCP, design 17.1); the proxied
//!   download was refused by c-icap (its block page, or an aborted
//!   transfer when part of the body was already streamed while scanning).
//!   No client, URL or transaction is known from clamd's log.
//! * other paths, `fd[N]` (`FILDES`) and `instream(<ip>@<port>)` (an
//!   `INSTREAM` over TCP, which vop-icapd never uses): on-demand scans by a
//!   local client (clamdscan and the like); reported as alerts, nothing
//!   was blocked.
//!
//! **guestd's c-icap self-check.** guestd sends the EICAR test file
//! through c-icap once per c-icap process (`cicap_overlay.rs`), and clamd
//! logs it as an EICAR detection on a `CI_TMP_` spool file, exactly like a
//! client's EICAR test download through the proxy (same signature, same
//! size, random spool name; guestd health reports no self-check time).
//! clamd's log cannot tell them apart, so every EICAR detection on a c-icap
//! spool file, whenever it happens, is classified as a **possible
//! self-check**: severity `info` and a description that says so, otherwise
//! handled like every other verdict (action `blocked`, outcome
//! `malware_detected`, published on the bus and stored). Every consumer
//! (live view, live metrics, telemetry statistics) therefore counts the
//! same record; one such event per c-icap start is expected noise (design
//! 0.3, operations 4.8), and a client's EICAR test (AT-15) stays visible
//! (AV-003). Other signatures on spool files are reported with their
//! normal severity.
//!
//! Event IDs are derived from the stream position (`clamd:<inode>:<offset>`
//! plus the outcome kind), unique per log line across rotations (LOG-003).

use vop_contracts::guest::StreamRecord;
use vop_domain::UtcTimestamp;
use vop_domain::ids::EventId;
use vop_domain::security::{
    Action, Component, EventCategory, InspectionOutcome, SecurityEvent, Severity,
};

/// Event source name (event ID prefix).
pub const SOURCE: &str = "clamd";
/// Prefix of c-icap's temporary body files (`ci_simple_file`).
pub const CICAP_SPOOL_PREFIX: &str = "CI_TMP_";
/// Signature prefix of clamd's limit alerts (`AlertExceedsMax yes`).
pub const LIMITS_PREFIX: &str = "Heuristics.Limits.Exceeded";
/// clamd's `INSTREAM` target over its Unix socket (vop-icapd).
pub const INSTREAM_LOCAL: &str = "instream(local)";
/// Longest signature name accepted.
pub const MAX_SIGNATURE: usize = 256;
/// Separator between clamd's `LogTime` prefix and the message.
const TIME_SEPARATOR: &str = " -> ";

/// Who asked clamd for the scan (from the logged target).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanClient {
    /// `INSTREAM` over the Unix socket: vop-icapd (reported by icapd).
    IcapdInstream,
    /// A c-icap spool file (`zSCAN` by `clamd_mod`).
    CicapSpool,
    /// An `INSTREAM` over TCP (`instream(<ip>@<port>)`).
    TcpInstream,
    /// A file descriptor passed with `FILDES` (`fd[N]`).
    Fildes,
    /// Any other absolute path (an on-demand file scan).
    File,
}

impl ScanClient {
    /// Classifies a logged target; `None` for anything clamd does not log
    /// as a scan target.
    pub fn of_target(target: &str) -> Option<ScanClient> {
        if target == INSTREAM_LOCAL {
            return Some(ScanClient::IcapdInstream);
        }
        if let Some(inner) = target
            .strip_prefix("instream(")
            .and_then(|t| t.strip_suffix(')'))
        {
            return (!inner.is_empty() && inner.contains('@')).then_some(ScanClient::TcpInstream);
        }
        if let Some(n) = target.strip_prefix("fd[").and_then(|t| t.strip_suffix(']')) {
            return (!n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                .then_some(ScanClient::Fildes);
        }
        if !target.starts_with('/') {
            return None;
        }
        let name = target.rsplit('/').next().unwrap_or_default();
        Some(if name.starts_with(CICAP_SPOOL_PREFIX) {
            ScanClient::CicapSpool
        } else {
            ScanClient::File
        })
    }
}

/// What clamd found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// A malware (or test) signature.
    Malware(String),
    /// A scan limit was exceeded (`Heuristics.Limits.Exceeded.*`).
    LimitExceeded(String),
}

impl Finding {
    fn of_signature(sig: String) -> Finding {
        if sig.starts_with(LIMITS_PREFIX) {
            Finding::LimitExceeded(sig)
        } else {
            Finding::Malware(sig)
        }
    }

    /// The signature name.
    pub fn signature(&self) -> &str {
        match self {
            Finding::Malware(s) | Finding::LimitExceeded(s) => s,
        }
    }

    /// The inspection outcome (as vop-icapd's clamd client maps it).
    pub fn outcome(&self) -> InspectionOutcome {
        match self {
            Finding::Malware(name) => InspectionOutcome::MalwareDetected { name: name.clone() },
            Finding::LimitExceeded(_) => InspectionOutcome::LimitExceededKnown,
        }
    }

    /// True for the EICAR test file signatures.
    pub fn is_eicar(&self) -> bool {
        matches!(self, Finding::Malware(s) if s.to_ascii_lowercase().contains("eicar"))
    }
}

/// One clamd verdict line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// The `LogTime` prefix, if the line has a valid one.
    pub at: Option<UtcTimestamp>,
    /// Who asked for the scan.
    pub client: ScanClient,
    /// What was found.
    pub finding: Finding,
}

/// Parses clamd's `ctime` prefix (`Tue Dec 15 10:13:44 2026`, the day
/// space-padded) as a UTC time.
pub fn parse_ctime(text: &str) -> Option<UtcTimestamp> {
    let parts: Vec<&str> = text.split_whitespace().collect();
    let [weekday, month, day, hms, year] = parts.as_slice() else {
        return None;
    };
    if weekday.len() != 3 || !weekday.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let month = match *month {
        "Jan" => time::Month::January,
        "Feb" => time::Month::February,
        "Mar" => time::Month::March,
        "Apr" => time::Month::April,
        "May" => time::Month::May,
        "Jun" => time::Month::June,
        "Jul" => time::Month::July,
        "Aug" => time::Month::August,
        "Sep" => time::Month::September,
        "Oct" => time::Month::October,
        "Nov" => time::Month::November,
        "Dec" => time::Month::December,
        _ => return None,
    };
    let day: u8 = day.parse().ok()?;
    let year: i32 = year.parse().ok()?;
    let mut hms = hms.split(':').map(|p| p.parse::<u8>().ok());
    let (Some(Some(h)), Some(Some(m)), Some(Some(s)), None) =
        (hms.next(), hms.next(), hms.next(), hms.next())
    else {
        return None;
    };
    let date = time::Date::from_calendar_date(year, month, day).ok()?;
    let t = time::Time::from_hms(h, m, s).ok()?;
    Some(UtcTimestamp::from_datetime(
        time::PrimitiveDateTime::new(date, t).assume_utc(),
    ))
}

/// The signature of `<signature>` or `<signature>(<hash>:<size>)`
/// (`ExtendedDetectionInfo`); `None` when it is not a plausible name.
fn signature(text: &str) -> Option<String> {
    let name = match text.strip_suffix(')').and_then(|t| t.rsplit_once('(')) {
        Some((name, info))
            if info.rsplit_once(':').is_some_and(|(h, n)| {
                !h.is_empty() && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
            }) =>
        {
            name
        }
        _ => text,
    };
    let plausible = !name.is_empty()
        && name.len() <= MAX_SIGNATURE
        && name.bytes().all(|b| b.is_ascii_graphic());
    plausible.then(|| name.to_owned())
}

/// Parses one clamd log line: `Some` for a verdict (`FOUND`), `None` for
/// every other line (never an error).
pub fn parse_line(line: &str) -> Option<Verdict> {
    let line = line.trim_end_matches(['\r', '\n']);
    let (at, msg) = match line.split_once(TIME_SEPARATOR) {
        Some((prefix, rest)) => match parse_ctime(prefix) {
            Some(at) => (Some(at), rest),
            None => (None, line),
        },
        None => (None, line),
    };
    let body = msg.strip_suffix(" FOUND")?;
    let (target, sig) = body.rsplit_once(": ")?;
    let client = ScanClient::of_target(target)?;
    let finding = Finding::of_signature(signature(sig)?);
    Some(Verdict {
        at,
        client,
        finding,
    })
}

/// What ingestion does with one clamd record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Disposition {
    /// A security event: stored and published.
    Report(Box<SecurityEvent>),
    /// A possible c-icap self-check (severity `info`): stored and
    /// published like [`Disposition::Report`], counted apart.
    PossibleSelfCheck(Box<SecurityEvent>),
    /// vop-icapd's own `INSTREAM` scan, reported through `icapd.events`.
    ReportedByIcapd,
    /// Not a verdict.
    Ignored,
}

/// Classifies a clamd stream record; `now` is the ingest time (and the
/// source time of a line without a `LogTime` prefix).
pub fn classify(rec: &StreamRecord, now: UtcTimestamp) -> Disposition {
    let Some(v) = parse_line(&rec.payload) else {
        return Disposition::Ignored;
    };
    if v.client == ScanClient::IcapdInstream {
        return Disposition::ReportedByIcapd;
    }
    let self_check = v.client == ScanClient::CicapSpool && v.finding.is_eicar();
    let ev = Box::new(security_event(rec, &v, self_check, now));
    if self_check {
        Disposition::PossibleSelfCheck(ev)
    } else {
        Disposition::Report(ev)
    }
}

fn description(v: &Verdict, self_check: bool) -> String {
    let sig = v.finding.signature();
    if self_check {
        return format!(
            "EICAR test file ({sig}) detected by clamd in a c-icap scan: guestd's c-icap AV self-check (once per c-icap start) or a client's EICAR test download; clamd's log cannot tell them apart"
        );
    }
    let what = match &v.finding {
        Finding::Malware(_) => format!("malware {sig} detected by clamd"),
        Finding::LimitExceeded(_) => format!("scan limit exceeded ({sig}), scan incomplete"),
    };
    match v.client {
        ScanClient::CicapSpool => format!(
            "{what} in a proxied download scanned by c-icap; c-icap refused delivery (block page, or an aborted transfer if part of the body was already streamed while scanning)"
        ),
        ScanClient::TcpInstream => {
            format!("{what} in an on-demand scan by a local clamd client (INSTREAM over TCP)")
        }
        ScanClient::Fildes => {
            format!("{what} in an on-demand scan by a local clamd client (file descriptor)")
        }
        ScanClient::File | ScanClient::IcapdInstream => {
            format!(
                "{what} in an on-demand file scan on the guest (clamdscan or another local client)"
            )
        }
    }
}

/// The security event of a verdict (no client, address, URL or path: the
/// log does not attribute c-icap scans, and paths are not reported).
fn security_event(
    rec: &StreamRecord,
    v: &Verdict,
    self_check: bool,
    now: UtcTimestamp,
) -> SecurityEvent {
    let outcome = v.finding.outcome();
    let severity = match (&v.finding, self_check) {
        (_, true) => Severity::Info,
        (Finding::Malware(_), false) => Severity::High,
        (Finding::LimitExceeded(_), false) => Severity::Medium,
    };
    let action = if v.client == ScanClient::CicapSpool {
        Action::Blocked
    } else {
        Action::Alerted
    };
    SecurityEvent {
        id: EventId::derive(
            SOURCE,
            &[
                &rec.inode.to_string(),
                &rec.offset.to_string(),
                outcome.kind_name(),
            ],
        ),
        source_ts: v.at.unwrap_or(now),
        ingest_ts: now,
        component: Component::Antivirus,
        category: EventCategory::Malware,
        severity,
        src: None,
        dst: None,
        proto: None,
        iface: None,
        vlan: None,
        rule: None,
        description: description(v, self_check),
        action,
        outcome,
        client_id: None,
        request_id: None,
        bytes_before_action: None,
        treatment: None,
    }
}

#[cfg(test)]
mod tests;
