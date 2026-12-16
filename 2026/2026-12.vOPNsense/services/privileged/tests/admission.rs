//! Requirements: APP-002, FAIL-004, DAT-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42457927-0578-4b2b-b2ec-9b3ac2836105
//!
//! Admission: wrong peer, missing/replayed/foreign tokens, path traversal,
//! persistence of the replay guard across restarts, and journal outcomes.

mod common;

use common::*;
use std::sync::Arc;
use vop_contracts::privileged::{
    ApprovalPurpose, ApprovalToken, JournalOutcome, PrivErrorCode, PrivOp, PrivRequest,
};
use vopnsense_privileged::neighbor::RecordingAnnouncer;
use vopnsense_privileged::ops::StaticAccounts;
use vopnsense_privileged::{FakeExecutor, Helper, HelperConfig};

fn sysctl_op() -> PrivOp {
    PrivOp::SetSysctl {
        key: "net.ipv4.ip_forward".into(),
        value: "1".into(),
    }
}

#[tokio::test]
async fn wrong_peer_uid_is_denied_and_journaled() {
    let h = Harness::with_uid(my_uid().wrapping_add(1));
    let r = h.approved(sysctl_op()).await;
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied);
    assert!(h.argvs().is_empty());
    let entries = h
        .helper
        .context()
        .journal
        .read_since(None, 10)
        .expect("journal");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].outcome, JournalOutcome::Denied);
    assert_eq!(entries[0].peer_uid, my_uid());
    assert!(entries[0].approval_present);
}

#[tokio::test]
async fn required_approval_missing_or_invalid() {
    let h = Harness::new();
    let r = h.unapproved(sysctl_op()).await;
    assert_eq!(err_code(&r), PrivErrorCode::ApprovalInvalid);
    assert!(err_message(&r).contains("approval token required"));
    // a token for a different operation
    let other = PrivOp::SetSysctl {
        key: "net.ipv4.ip_forward".into(),
        value: "0".into(),
    };
    let tok = ApprovalToken::issue_op(&key(), &other, now()).expect("tok");
    let r = h
        .helper
        .handle(my_uid(), PrivRequest::new(sysctl_op(), Some(tok)))
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::ApprovalInvalid);
    // a token signed with another key
    let bad_key = vop_contracts::privileged::ApprovalKey::new(vec![1; 32]).expect("k");
    let tok = ApprovalToken::issue_op(&bad_key, &sysctl_op(), now()).expect("tok");
    let r = h
        .helper
        .handle(my_uid(), PrivRequest::new(sysctl_op(), Some(tok)))
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::ApprovalInvalid);
    // a token for another purpose (domain separation)
    let tok = ApprovalToken::issue(&key(), ApprovalPurpose::ConfigPlan, &sysctl_op(), now())
        .expect("tok");
    let r = h
        .helper
        .handle(my_uid(), PrivRequest::new(sysctl_op(), Some(tok)))
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::ApprovalInvalid);
    // an expired token
    let tok = ApprovalToken::issue_op(&key(), &sysctl_op(), now().plus_millis(-10 * 60 * 1000))
        .expect("tok");
    let r = h
        .helper
        .handle(my_uid(), PrivRequest::new(sysctl_op(), Some(tok)))
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::ApprovalInvalid);
    assert!(h.argvs().is_empty(), "nothing executed without approval");
    let entries = h
        .helper
        .context()
        .journal
        .read_since(None, 100)
        .expect("journal");
    assert_eq!(entries.len(), 5);
    assert!(entries.iter().all(|e| e.outcome == JournalOutcome::Denied));
}

#[tokio::test]
async fn token_replay_rejected_even_after_restart() {
    let h = Harness::new();
    let tok = ApprovalToken::issue_op(&key(), &sysctl_op(), now()).expect("tok");
    let req = PrivRequest::new(sysctl_op(), Some(tok.clone()));
    let r = h.helper.handle(my_uid(), req.clone()).await;
    assert_eq!(ok_message(&r), "net.ipv4.ip_forward = 1");
    let r = h.helper.handle(my_uid(), req.clone()).await;
    assert_eq!(err_code(&r), PrivErrorCode::ApprovalInvalid);
    assert!(err_message(&r).contains("already used"));
    // a new helper instance on the same state file still refuses it
    let mut cfg = HelperConfig::new(my_uid(), key(), h.paths.clone());
    cfg.journal_keep = 2;
    let restarted = Helper::new(
        cfg,
        Arc::new(FakeExecutor::new()),
        Arc::new(RecordingAnnouncer::new()),
        Arc::new(StaticAccounts::default()),
        Arc::new(now),
    )
    .expect("restart");
    let mut again = PrivRequest::new(sysctl_op(), Some(tok));
    again.request_id = "replay-after-restart".into();
    let r = restarted.handle(my_uid(), again).await;
    assert_eq!(err_code(&r), PrivErrorCode::ApprovalInvalid);
    assert_eq!(h.argvs().len(), 1);
}

#[tokio::test]
async fn corrupt_state_file_prevents_start() {
    let h = Harness::new();
    std::fs::create_dir_all(&h.paths.state_dir).expect("mkdir");
    std::fs::write(&h.paths.state_file, "garbage").expect("w");
    let res = Helper::new(
        HelperConfig::new(my_uid(), key(), h.paths.clone()),
        Arc::new(FakeExecutor::new()),
        Arc::new(RecordingAnnouncer::new()),
        Arc::new(StaticAccounts::default()),
        Arc::new(now),
    );
    assert!(res.is_err());
}

#[tokio::test]
async fn path_traversal_rejected() {
    let h = Harness::new();
    for p in [
        "/srv/../etc/shadow",
        "relative/x",
        "/etc/vopnsense",
        "/srv",
        "/srv/./x",
        "/srv//x",
        "/srv/x/",
    ] {
        let r = h
            .approved(PrivOp::CreateRuntimeRoot { path: p.into() })
            .await;
        assert_eq!(err_code(&r), PrivErrorCode::InvalidArgument, "{p}");
    }
    for id in ["..", "../../etc", "a/../b", "x/y"] {
        let r = h
            .with_grant(
                PrivOp::FallbackActivate {
                    profile_id: id.into(),
                },
                1,
            )
            .await;
        assert_eq!(err_code(&r), PrivErrorCode::InvalidArgument, "{id}");
    }
    assert!(h.argvs().is_empty());
    let entries = h
        .helper
        .context()
        .journal
        .read_since(None, 100)
        .expect("journal");
    assert!(entries.iter().all(|e| e.outcome == JournalOutcome::Invalid));
}

#[tokio::test]
async fn invalid_request_id_is_a_protocol_error() {
    let h = Harness::new();
    let mut req = PrivRequest::new(PrivOp::CaptureHostNetwork, None);
    req.request_id = "has space".into();
    let r = h.helper.handle(my_uid(), req).await;
    assert_eq!(err_code(&r), PrivErrorCode::Protocol);
    assert_eq!(r.request_id, "");
}

#[tokio::test]
async fn no_approval_ops_accept_a_valid_token_but_reject_a_bad_one() {
    let h = Harness::new();
    let op = PrivOp::SetLinkState {
        iface: "br-wan".into(),
        up: true,
    };
    let r = h.approved(op.clone()).await;
    assert_eq!(ok_message(&r), "br-wan set up");
    let tok = ApprovalToken::issue_op(&key(), &sysctl_op(), now()).expect("tok");
    let r = h
        .helper
        .handle(my_uid(), PrivRequest::new(op, Some(tok)))
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::ApprovalInvalid);
}

#[tokio::test]
async fn long_package_operation_does_not_delay_fail_open() {
    use std::sync::Arc;
    use std::time::Duration;
    use vopnsense_privileged::CommandOutput;
    use vopnsense_privileged::commands::{APT_GET, SYSTEMD_RUN};
    let h = Harness::new();
    // apt-get upgrade hangs until the gate opens
    let gate = Arc::new(tokio::sync::Notify::new());
    let upgrade_unit = "--unit=vopnsense-apt-up1";
    h.exec.on_gated(
        &[SYSTEMD_RUN, upgrade_unit],
        gate.clone(),
        CommandOutput::ok(""),
    );
    let op = PrivOp::AptUpgrade {
        mode: vop_contracts::privileged::AptMode::Safe,
        phased: false,
    };
    let tok = vop_contracts::privileged::ApprovalToken::issue_op(&key(), &op, now()).expect("tok");
    let mut req = vop_contracts::privileged::PrivRequest::new(op, Some(tok));
    req.request_id = "up1".into();
    let helper = h.helper.clone();
    let upgrade = tokio::spawn(async move { helper.handle(my_uid(), req).await });
    // wait until the gated apt-get upgrade is running (holding the package
    // lock): the fake executor records a call before it waits on the gate
    let at_gate = || {
        h.argvs()
            .iter()
            .any(|a| a.get(1).is_some_and(|x| x == upgrade_unit) && a.contains(&APT_GET.to_owned()))
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        while !at_gate() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("apt upgrade never reached the gate");
    assert!(at_gate(), "apt upgrade never reached the gate");
    assert!(
        !upgrade.is_finished(),
        "the upgrade must still hold the lock"
    );
    // fail-open and fail-closed operations proceed meanwhile
    let r = tokio::time::timeout(
        Duration::from_secs(5),
        h.with_grant(PrivOp::FallbackDeactivate, 1),
    )
    .await
    .expect("fallback not blocked by apt");
    assert_eq!(ok_message(&r), "fallback not active");
    let failclosed = PrivOp::NftApply {
        table: "vopnsense_failclosed".into(),
        ruleset: "table inet vopnsense_failclosed { chain forward { type filter hook forward priority -200; policy accept; iifname \"br-lan\" counter drop; } }"
            .into(),
    };
    let r = tokio::time::timeout(Duration::from_secs(5), h.unapproved(failclosed))
        .await
        .expect("fail-closed not blocked by apt");
    assert_eq!(
        ok_message(&r),
        "nftables table vopnsense_failclosed applied"
    );
    let r = tokio::time::timeout(
        Duration::from_secs(5),
        h.unapproved(PrivOp::SetLinkState {
            iface: "br-lan".into(),
            up: false,
        }),
    )
    .await
    .expect("link state not blocked by apt");
    assert_eq!(ok_message(&r), "br-lan set down");
    assert!(!upgrade.is_finished());
    gate.notify_one();
    let r = tokio::time::timeout(Duration::from_secs(5), upgrade)
        .await
        .expect("upgrade done")
        .expect("join");
    assert!(ok_message(&r).contains("upgrade"), "{}", ok_message(&r));
}

fn new_helper(
    paths: vopnsense_privileged::HelperPaths,
) -> Result<Helper, vopnsense_privileged::server::HelperError> {
    Helper::new(
        HelperConfig::new(my_uid(), key(), paths),
        Arc::new(FakeExecutor::new()),
        Arc::new(RecordingAnnouncer::new()),
        Arc::new(StaticAccounts::default()),
        Arc::new(now),
    )
}

#[tokio::test]
async fn insecure_state_directory_prevents_start() {
    use std::os::unix::fs::PermissionsExt;
    use vopnsense_privileged::server::HelperError;
    let h = Harness::new();
    // the base state directory writable by others (for example the
    // controller's home): the private directory could be renamed away
    let base = h.paths.state_dir.parent().expect("base").to_path_buf();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o777)).expect("chmod");
    assert!(matches!(
        new_helper(h.paths.clone()),
        Err(HelperError::InsecureStateDir(_))
    ));
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    assert!(new_helper(h.paths.clone()).is_ok());
    // the private directory itself group-writable
    std::fs::set_permissions(&h.paths.state_dir, std::fs::Permissions::from_mode(0o770))
        .expect("chmod");
    let err = new_helper(h.paths.clone()).expect_err("insecure");
    assert!(
        err.to_string().contains("writable by group or others"),
        "{err}"
    );
    std::fs::set_permissions(&h.paths.state_dir, std::fs::Permissions::from_mode(0o700))
        .expect("chmod");
    // the private directory replaced by a symlink
    let moved = base.join("moved");
    std::fs::rename(&h.paths.state_dir, &moved).expect("mv");
    std::os::unix::fs::symlink(&moved, &h.paths.state_dir).expect("ln");
    assert!(matches!(
        new_helper(h.paths.clone()),
        Err(HelperError::InsecureStateDir(_))
    ));
    // a custom journal location in an unsafe directory
    std::fs::remove_file(&h.paths.state_dir).expect("rm");
    std::fs::rename(&moved, &h.paths.state_dir).expect("mv back");
    let open = h.root().join("open");
    std::fs::create_dir_all(&open).expect("mkdir");
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).expect("chmod");
    let mut p = h.paths.clone();
    p.journal = open.join("journal.jsonl");
    assert!(matches!(
        new_helper(p),
        Err(HelperError::InsecureStateDir(_))
    ));
}
