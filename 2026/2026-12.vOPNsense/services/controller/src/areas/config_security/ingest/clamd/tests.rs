//! Requirements: AV-001, AV-003, AV-004, LOG-003, FLT-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 422b0635-9d25-4d3d-ba4b-fba2d8b42c69
//!
//! Unit tests of the clamd log parser with realistic clamd 1.5 lines
//! (`LogTime yes`): verdict targets, limit signatures,
//! `ExtendedDetectionInfo`, the self-check classification, and the lines
//! that are not verdicts.

use super::*;
use vop_contracts::guest::{StreamKind, StreamSource};

fn rec(offset: u64, payload: &str) -> StreamRecord {
    StreamRecord {
        source: StreamSource::Clamd,
        inode: 77,
        offset,
        kind: StreamKind::Data,
        payload: payload.to_owned(),
    }
}

fn ts(text: &str) -> UtcTimestamp {
    UtcTimestamp::parse_rfc3339(text).expect("ts")
}

const NOW: UtcTimestamp = UtcTimestamp::from_millis(1_797_300_000_000);

fn event(d: Disposition) -> SecurityEvent {
    match d {
        Disposition::Report(e) | Disposition::PossibleSelfCheck(e) => *e,
        other => panic!("not an event: {other:?}"),
    }
}

#[test]
fn ctime_prefixes() {
    assert_eq!(
        parse_ctime("Tue Dec 15 10:13:44 2026"),
        Some(ts("2026-12-15T10:13:44Z"))
    );
    assert_eq!(
        parse_ctime("Sat Dec  5 09:01:02 2026"),
        Some(ts("2026-12-05T09:01:02Z"))
    );
    for m in [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
    ] {
        assert!(
            parse_ctime(&format!("Mon {m} 1 00:00:00 2026")).is_some(),
            "{m}"
        );
    }
    for bad in [
        "",
        "Tue Dec 15 10:13:44",
        "Tue Foo 15 10:13:44 2026",
        "Tuesday Dec 15 10:13:44 2026",
        "T1e Dec 15 10:13:44 2026",
        "Tue Dec xx 10:13:44 2026",
        "Tue Dec 15 10:13:44 year",
        "Tue Dec 15 10:13 2026",
        "Tue Dec 15 10:13:44:01 2026",
        "Tue Dec 15 10:aa:44 2026",
        "Tue Dec 15 25:13:44 2026",
        "Tue Feb 30 10:13:44 2026",
        "Tue Dec 15 10:13:44 2026 extra",
    ] {
        assert_eq!(parse_ctime(bad), None, "{bad:?}");
    }
}

#[test]
fn scan_targets() {
    use ScanClient as C;
    let cases = [
        ("instream(local)", Some(C::IcapdInstream)),
        ("instream(127.0.0.1@43122)", Some(C::TcpInstream)),
        ("instream()", None),
        ("instream(127.0.0.1)", None),
        ("fd[12]", Some(C::Fildes)),
        ("fd[]", None),
        ("fd[x]", None),
        ("/var/tmp/CI_TMP_q2Xk9L", Some(C::CicapSpool)),
        ("/tmp/CI_TMP_abc", Some(C::CicapSpool)),
        ("/var/tmp/CI_TMP_dir/sample.bin", Some(C::File)),
        ("/root/sample.bin", Some(C::File)),
        ("/", Some(C::File)),
        ("relative/CI_TMP_x", None),
        ("stream", None),
        ("", None),
    ];
    for (target, want) in cases {
        assert_eq!(ScanClient::of_target(target), want, "{target:?}");
    }
}

#[test]
fn verdict_lines() {
    let v = parse_line(
        "Tue Dec 15 10:13:44 2026 -> /var/tmp/CI_TMP_Ab12Cd: Unix.Trojan.Mirai-7100807-0 FOUND",
    )
    .expect("verdict");
    assert_eq!(v.at, Some(ts("2026-12-15T10:13:44Z")));
    assert_eq!(v.client, ScanClient::CicapSpool);
    assert_eq!(
        v.finding,
        Finding::Malware("Unix.Trojan.Mirai-7100807-0".into())
    );
    assert!(!v.finding.is_eicar());

    let v = parse_line(
        "Tue Dec 15 10:14:00 2026 -> /var/tmp/CI_TMP_Zz99Yy: Heuristics.Limits.Exceeded.MaxFileSize FOUND",
    )
    .expect("limit");
    assert_eq!(
        v.finding,
        Finding::LimitExceeded("Heuristics.Limits.Exceeded.MaxFileSize".into())
    );
    assert_eq!(v.finding.outcome(), InspectionOutcome::LimitExceededKnown);
    assert_eq!(
        v.finding.signature(),
        "Heuristics.Limits.Exceeded.MaxFileSize"
    );

    // ExtendedDetectionInfo, a padded day and a CRLF ending.
    let v = parse_line(
        "Sat Dec  5 09:01:02 2026 -> /root/samples/a: b.bin: Win.Test.EICAR_HDB-1(44d88612fea8a8f36de82e1278abb02f:68) FOUND\r",
    )
    .expect("extended");
    assert_eq!(v.at, Some(ts("2026-12-05T09:01:02Z")));
    assert_eq!(v.client, ScanClient::File);
    assert_eq!(v.finding, Finding::Malware("Win.Test.EICAR_HDB-1".into()));
    assert!(v.finding.is_eicar());

    // A name with parentheses that are not detection info is kept.
    let v = parse_line("fd[9]: Odd.Name(x) FOUND").expect("parens");
    assert_eq!(v.finding.signature(), "Odd.Name(x)");
    let v = parse_line("fd[9]: Odd.Name(abc:12x) FOUND").expect("parens");
    assert_eq!(v.finding.signature(), "Odd.Name(abc:12x)");
    let v = parse_line("fd[9]: Odd.Name(:12) FOUND").expect("parens");
    assert_eq!(v.finding.signature(), "Odd.Name(:12)");
    let v = parse_line("fd[9]: Odd.Name(abc:) FOUND").expect("parens");
    assert_eq!(v.finding.signature(), "Odd.Name(abc:)");

    // Without LogTime the line has no source time.
    let v = parse_line("instream(local): Eicar-Signature FOUND").expect("no time");
    assert_eq!(v.at, None);
    assert_eq!(v.client, ScanClient::IcapdInstream);
}

#[test]
fn non_verdict_lines_are_ignored() {
    let long_sig = format!("fd[1]: {} FOUND", "A".repeat(MAX_SIGNATURE + 1));
    let lines = [
        "",
        "+++ Started at Tue Dec 15 10:00:00 2026",
        "--------------------------------------",
        "Tue Dec 15 10:00:01 2026 -> clamd daemon 1.5.1 (OS: freebsd15.1, ARCH: x86_64, CPU: x86_64)",
        "Tue Dec 15 10:00:01 2026 -> Log file size limited to 16777216 bytes.",
        "Tue Dec 15 10:00:01 2026 -> Reading databases from /var/db/clamav",
        "Tue Dec 15 10:00:20 2026 -> Loaded 8708077 signatures.",
        "Tue Dec 15 10:00:21 2026 -> TCP: Bound to [127.0.0.1]:3310",
        "Tue Dec 15 10:00:21 2026 -> LOCAL: Unix socket file /var/run/clamav/clamd.sock",
        "Tue Dec 15 10:00:21 2026 -> Limits: MaxScanSize limit set to 419430400 bytes.",
        "Tue Dec 15 10:00:21 2026 -> Heuristic alerts enabled.",
        "Tue Dec 15 10:10:21 2026 -> SelfCheck: Database status OK.",
        "Tue Dec 15 10:11:00 2026 -> /var/tmp/CI_TMP_x: OK",
        "Tue Dec 15 10:11:01 2026 -> instream(local): OK",
        "Tue Dec 15 10:11:02 2026 -> WARNING: lstat() failed on: /var/tmp/CI_TMP_gone",
        "Tue Dec 15 10:11:03 2026 -> /var/tmp/CI_TMP_gone: File path check failure: No such file or directory. ERROR",
        "Tue Dec 15 10:11:04 2026 -> instream(local): INSTREAM size limit exceeded. ERROR",
        "Log size = 16777300, max = 16777216",
        "LOGGING DISABLED (Maximal log file size exceeded).",
        "Tue Dec 15 10:11:05 2026 -> : FOUND",
        "Tue Dec 15 10:11:05 2026 -> /var/tmp/CI_TMP_x:  FOUND",
        "Tue Dec 15 10:11:05 2026 -> /var/tmp/CI_TMP_x: two words FOUND",
        "Tue Dec 15 10:11:05 2026 -> relative: Win.Test.EICAR_HDB-1 FOUND",
        "Tue Dec 15 10:11:05 2026 -> /var/tmp/CI_TMP_x Win.Test.EICAR_HDB-1 FOUND",
        "Tue Dec 15 10:11:05 2026 -> /var/tmp/CI_TMP_x: Win.Test.EICAR_HDB-1 FOUND extra",
        // An unparseable time prefix is part of the target, which then
        // is not a scan target.
        "Tue Foo 15 10:11:05 2026 -> /var/tmp/CI_TMP_x: Win.Test.EICAR_HDB-1 FOUND",
        "Tue Dec 15 10:11:0",
        "\u{0}\u{1}\u{fffd} FOUND",
        "/var/tmp/CI_TMP_x: Win.Test.EIC\u{e9}AR FOUND",
        &long_sig,
    ];
    for l in lines {
        assert_eq!(parse_line(l), None, "{l:?}");
        assert_eq!(classify(&rec(1, l), NOW), Disposition::Ignored, "{l:?}");
    }
}

#[test]
fn cicap_detections_are_reported_as_blocked() {
    let line =
        "Tue Dec 15 10:13:44 2026 -> /var/tmp/CI_TMP_Ab12Cd: Unix.Trojan.Mirai-7100807-0 FOUND";
    let d = classify(&rec(4096, line), NOW);
    assert!(matches!(d, Disposition::Report(_)), "{d:?}");
    let e = event(d);
    assert_eq!(e.id.as_str(), "clamd:77:4096:malware_detected");
    assert_eq!(e.source_ts, ts("2026-12-15T10:13:44Z"));
    assert_eq!(e.ingest_ts, NOW);
    assert_eq!(e.component, Component::Antivirus);
    assert_eq!(e.category, EventCategory::Malware);
    assert_eq!(e.severity, Severity::High);
    assert_eq!(e.action, Action::Blocked);
    assert_eq!(
        e.outcome,
        InspectionOutcome::MalwareDetected {
            name: "Unix.Trojan.Mirai-7100807-0".into()
        }
    );
    assert!(e.description.contains("Unix.Trojan.Mirai-7100807-0"));
    assert!(e.description.contains("c-icap"));
    // Nothing the log cannot know, and no path.
    assert!(!e.description.contains("CI_TMP"), "{}", e.description);
    assert_eq!(
        (e.src, e.dst, e.client_id, e.request_id.as_deref()),
        (None, None, None, None)
    );
    assert_eq!(
        (e.rule, e.bytes_before_action, e.treatment),
        (None, None, None)
    );

    let limit = "Tue Dec 15 10:14:00 2026 -> /var/tmp/CI_TMP_Zz99Yy: Heuristics.Limits.Exceeded.MaxScanSize FOUND";
    let e = event(classify(&rec(4200, limit), NOW));
    assert_eq!(e.id.as_str(), "clamd:77:4200:limit_exceeded_known");
    assert_eq!(e.severity, Severity::Medium);
    assert_eq!(e.action, Action::Blocked);
    assert_eq!(e.outcome, InspectionOutcome::LimitExceededKnown);
    assert!(
        e.description.contains("scan incomplete"),
        "{}",
        e.description
    );
    assert!(e.description.contains("MaxScanSize"));
}

#[test]
fn eicar_on_a_cicap_spool_file_is_a_possible_self_check() {
    let line = "Tue Dec 15 10:12:01 2026 -> /var/tmp/CI_TMP_q2Xk9L: Win.Test.EICAR_HDB-1 FOUND";
    let d = classify(&rec(10, line), NOW);
    assert!(matches!(d, Disposition::PossibleSelfCheck(_)), "{d:?}");
    let e = event(d);
    assert_eq!(e.severity, Severity::Info);
    assert_eq!(e.action, Action::Blocked);
    assert_eq!(
        e.outcome,
        InspectionOutcome::MalwareDetected {
            name: "Win.Test.EICAR_HDB-1".into()
        }
    );
    assert!(e.description.contains("self-check"), "{}", e.description);
    assert!(e.description.contains("cannot tell them apart"));
    // An EICAR limit alert is not a self-check.
    let limit = "Tue Dec 15 10:12:01 2026 -> /var/tmp/CI_TMP_q2Xk9L: Heuristics.Limits.Exceeded.MaxFileSize FOUND";
    assert!(matches!(
        classify(&rec(11, limit), NOW),
        Disposition::Report(_)
    ));
}

#[test]
fn icapd_instream_scans_are_skipped() {
    for line in [
        "Tue Dec 15 10:15:00 2026 -> instream(local): Win.Test.EICAR_HDB-1 FOUND",
        "Tue Dec 15 10:15:01 2026 -> instream(local): Heuristics.Limits.Exceeded.MaxRecursion FOUND",
        "Tue Dec 15 10:15:02 2026 -> instream(local): Unix.Trojan.Mirai-7100807-0 FOUND",
    ] {
        assert_eq!(
            classify(&rec(1, line), NOW),
            Disposition::ReportedByIcapd,
            "{line}"
        );
    }
}

#[test]
fn on_demand_scans_are_alerts() {
    let cases = [
        (
            "Tue Dec 15 10:15:02 2026 -> instream(127.0.0.1@43122): Win.Test.EICAR_HDB-1 FOUND",
            "INSTREAM over TCP",
        ),
        (
            "Tue Dec 15 10:15:03 2026 -> fd[12]: Eicar-Signature FOUND",
            "file descriptor",
        ),
        (
            "Tue Dec 15 10:15:04 2026 -> /root/sample.bin: Win.Test.EICAR_HDB-1 FOUND",
            "on-demand file scan",
        ),
        (
            "Tue Dec 15 10:15:05 2026 -> /root/archive.tar: Heuristics.Limits.Exceeded.MaxRecursion FOUND",
            "on-demand file scan",
        ),
    ];
    for (line, what) in cases {
        let d = classify(&rec(5, line), NOW);
        assert!(matches!(d, Disposition::Report(_)), "{line}: {d:?}");
        let e = event(d);
        assert_eq!(e.action, Action::Alerted, "{line}");
        assert!(e.description.contains(what), "{}", e.description);
        assert!(!e.description.contains("/root"), "{}", e.description);
        assert!(!e.description.contains("43122"), "{}", e.description);
    }
    // No LogTime prefix: the ingest time is the source time.
    let e = event(classify(
        &rec(6, "/root/x: Win.Test.EICAR_HDB-1 FOUND"),
        NOW,
    ));
    assert_eq!(e.source_ts, NOW);
    assert_eq!(e.severity, Severity::High);
}
