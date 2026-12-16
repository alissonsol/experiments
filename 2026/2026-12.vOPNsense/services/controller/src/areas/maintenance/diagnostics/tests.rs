//! Requirements: CFG-002, LOG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4262d5ed-a51b-4e51-b958-7b88d885e437
//!
//! Diagnostics internals: host log collection (journal through the
//! runner, bootstrap transcript), log tails, known secrets (binary values,
//! unreadable store) and bundles of a previous controller run.

use super::*;
use crate::app::{AppContext, FakeApp};
use crate::areas::maintenance::backend::FakeBackend;
use std::sync::Arc;
use vop_maintenance::sys::{CommandOutput, FakeCommandRunner};

fn fx() -> (tempfile::TempDir, FakeApp, Arc<FakeBackend>) {
    let dir = tempfile::tempdir().expect("tmp");
    let app = AppContext::fake(dir.path()).expect("fake");
    let b = FakeBackend::healthy(dir.path());
    app.ctx.areas.maintenance.set_backend(b.clone());
    (dir, app, b)
}

fn argv() -> Vec<String> {
    journal_command().argv()
}

fn refs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

#[test]
fn journal_command_is_fixed() {
    let v = argv();
    assert_eq!(v[0], JOURNALCTL);
    for u in JOURNAL_UNITS {
        assert!(v.iter().any(|a| a == u), "{u}");
    }
    assert!(v.iter().any(|a| a == "--no-pager"));
    // systemd-oomd's kills (HW-06) have their own command and line budget.
    let h = host_journal_command().argv();
    assert_eq!(
        refs(&h),
        [
            JOURNALCTL,
            "-u",
            "systemd-oomd.service",
            "-n",
            HOST_JOURNAL_LINES,
            "-o",
            "short-iso-precise",
            "--no-pager",
            "-q"
        ]
    );
    assert!(!v.iter().any(|a| a == "systemd-oomd.service"));
}

#[test]
fn tails_keep_the_newest_lines() {
    assert_eq!(tail_bytes("short"), "short");
    let mut text = String::new();
    let mut i = 0;
    while text.len() <= MAX_LOG_BYTES + 100 {
        text.push_str(&format!("line {i} é\n"));
        i += 1;
    }
    let t = tail_bytes(&text);
    assert!(t.len() <= MAX_LOG_BYTES);
    assert!(t.starts_with("line "));
    assert!(t.ends_with(&format!("line {} é\n", i - 1)));
}

#[tokio::test]
async fn host_logs_collect_journal_and_transcript() {
    let dir = tempfile::tempdir().expect("tmp");
    let runner = FakeCommandRunner::new();
    runner.answer(&refs(&argv()), "Dec 14 vopnsensed[1]: started\n");
    std::fs::create_dir_all(dir.path().join("guest")).expect("dir");
    std::fs::write(dir.path().join(BOOTSTRAP_TRANSCRIPT), b"login: root\n").expect("write");
    let oomd = host_journal_command().argv();
    runner.answer(
        &refs(&oomd),
        "2026-12-16T03:12:44.123456+00:00 ms-a2 systemd-oomd[1123]: Killed /user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-code-4242.scope due to memory pressure for /user.slice/user-1000.slice/user@1000.service being 63.12% > 50.00% for > 20s with reclaim activity\n",
    );
    let files = host_logs(&runner, Some(dir.path())).await;
    assert_eq!(files[0].path, "journal.txt");
    assert!(String::from_utf8_lossy(&files[0].content).contains("started"));
    assert_eq!(files[1].path, "guest-bootstrap-transcript.log");
    assert_eq!(files[2].path, "host-journal.txt");
    assert!(String::from_utf8_lossy(&files[2].content).contains("systemd-oomd[1123]: Killed"));
    // A failing or missing journal becomes a note; no transcript, no file.
    runner.push(
        &refs(&argv()),
        Ok(CommandOutput {
            status: Some(1),
            stdout: String::new(),
            stderr: "No journal files were opened due to insufficient permissions.\n".into(),
        }),
    );
    let files = host_logs(&runner, None).await;
    assert_eq!(files.len(), 2);
    assert!(String::from_utf8_lossy(&files[0].content).contains("insufficient permissions"));
    assert_eq!(files[1].path, "host-journal.txt");
    assert!(String::from_utf8_lossy(&files[1].content).starts_with("journal unavailable"));
    let files = host_logs(&runner, Some(&dir.path().join("none"))).await;
    assert!(String::from_utf8_lossy(&files[0].content).starts_with("journal unavailable"));
    // An unreadable transcript (a directory) is noted.
    let odd = tempfile::tempdir().expect("tmp");
    std::fs::create_dir_all(odd.path().join(BOOTSTRAP_TRANSCRIPT)).expect("dir");
    let files = host_logs(&runner, Some(odd.path())).await;
    assert!(String::from_utf8_lossy(&files[1].content).contains("unreadable"));
}

#[tokio::test]
async fn backend_logs_are_redacted_in_the_bundle() {
    let (_d, app, b) = fx();
    let ctx = &app.ctx;
    b.put_secret("pppoe", "Leaky-Pppoe-Value-1")
        .expect("secret");
    b.put_secret_bytes("wg", &[0xff, 0x00, 0x10, 0x80])
        .expect("secret");
    let known = known_secrets(ctx).expect("known");
    let exposed: Vec<String> = known.iter().map(|k| k.expose().clone()).collect();
    assert!(exposed.contains(&"Leaky-Pppoe-Value-1".to_owned()));
    assert!(exposed.contains(&"ff001080".to_owned()));
    assert!(exposed.contains(&"/wAQgA==".to_owned()));
    b.script.lock().logs = vec![BundleFile {
        path: "vopnsensed.log".into(),
        content: b"connecting with Leaky-Pppoe-Value-1 (key ff001080)\n".to_vec(),
    }];
    let req = DiagnosticsRequest {
        console_tail: false,
        privileged_journal: false,
        config: false,
        events_since: None,
        note: None,
    };
    let job = run(ctx, &req, OperationId::new()).await.expect("bundle");
    assert!(job.known_secret_scan.is_none());
    let bytes = std::fs::read(&job.path).expect("read");
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(bytes)).expect("zip");
    let mut log = String::new();
    std::io::Read::read_to_string(
        &mut z.by_name("logs/vopnsensed.log").expect("log"),
        &mut log,
    )
    .expect("read");
    assert!(log.contains("connecting with"), "{log}");
    assert!(
        !log.contains("Leaky-Pppoe-Value-1") && !log.contains("ff001080"),
        "{log}"
    );
}

#[tokio::test]
async fn unreadable_secret_store_is_reported_not_silent() {
    let (_d, app, b) = fx();
    let ctx = &app.ctx;
    b.script.lock().secret_store_error = Some("master key credential missing".into());
    let e = known_secrets(ctx).expect_err("store unreadable");
    assert!(e.contains("master key"));
    let req = DiagnosticsRequest {
        console_tail: false,
        privileged_journal: false,
        config: false,
        events_since: None,
        note: None,
    };
    let job = run(ctx, &req, OperationId::new()).await.expect("bundle");
    let note = job.known_secret_scan.clone().expect("note");
    assert!(
        note.starts_with("known_secret_scan: skipped (master key"),
        "{note}"
    );
    let bytes = std::fs::read(&job.path).expect("read");
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(bytes)).expect("zip");
    assert!(z.by_name("logs/known-secret-scan.txt").is_ok());
}

#[tokio::test]
async fn bundles_of_a_previous_run_are_found_on_disk() {
    let (_d, app, _b) = fx();
    let ctx = &app.ctx;
    let id = OperationId::new();
    assert!(job_from_disk(ctx, id).is_none());
    let req = DiagnosticsRequest {
        console_tail: false,
        privileged_journal: false,
        config: false,
        events_since: None,
        note: None,
    };
    let made = run(ctx, &req, id).await.expect("bundle");
    let found = job_from_disk(ctx, id).expect("on disk");
    assert_eq!(found.result, made.result);
    assert_eq!(
        skipped_note("x"),
        "known_secret_scan: skipped (x); only the pattern scanner ran"
    );
}
