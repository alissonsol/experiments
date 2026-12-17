//! Requirements: NET-010, DEV-006, FAIL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a80ea6-6f7a-4f0f-8108-8768958cb344
//!
//! Deactivate-and-restore (design 12): requires `DEACTIVATE`; stops the
//! VM, removes the vOPNsense nft tables, restores the pre-activation
//! capture and disables the service autostart; the VM and its disks are
//! kept, and a controller restart afterwards starts nothing. The
//! fallback is torn down even while fail-open forwards during a VM
//! restart.

use vop_contracts::privileged::{PrivOp, PrivOutput};
use vop_domain::config::FailOpenDisclosure;
use vop_domain::operation::{Operation, OperationState};
use vop_domain::policy::FailurePolicy;
use vop_domain::state::{AppState as Shown, LifecyclePhase};
use vopnsensed::app::Mode;
use vopnsensed::areas::lifecycle::{self, fakes::Harness, network};
use vopnsensed::privileged_client::PrivError;
use vopnsensed::testkit::valid_config;

async fn restore_backup(h: &Harness, capture_id: Option<&str>) -> Operation {
    let (status, body) = h
        .call(
            "POST",
            "/network/deactivate-restore",
            Some(serde_json::json!({"capture_id": capture_id, "confirmation": "DEACTIVATE"})),
        )
        .await;
    assert_eq!(status, 202, "{body}");
    h.wait_op(&body).await.expect("restore")
}

#[tokio::test]
async fn original_backup_is_default_on_upgrade_and_later_backups_are_selectable() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    h.runtime_root(&dir.path().join("root")).expect("root");
    let original = network::capture(h.ctx(), "pre-activation", true)
        .await
        .expect("first");
    let retry = network::capture(h.ctx(), "pre-activation", true)
        .await
        .expect("retry");
    let later = network::capture(h.ctx(), "pre-change", false)
        .await
        .expect("later");
    // Versions which replaced activation_capture on each attempt still
    // recorded the backups in order.
    h.ctx()
        .areas
        .lifecycle
        .store(h.ctx())
        .update(|p| p.activation_capture = Some(retry.id.clone()))
        .expect("old state");
    h.forget_process_state();
    let (_, backups) = h.call("GET", "/network/host-captures", None).await;
    assert_eq!(backups["captures"][0]["id"], original.id);
    assert_eq!(backups["captures"][1]["id"], retry.id);
    assert_eq!(backups["captures"][2]["id"], later.id);
    for (requested, expected) in [(None, &original.id), (Some(later.id.as_str()), &later.id)] {
        let before = h.app.privileged.requests().len();
        let op = restore_backup(&h, requested).await;
        assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
        let requests = h.app.privileged.requests();
        let ids: Vec<_> = requests[before..]
            .iter()
            .filter_map(|r| match &r.op {
                PrivOp::ValidateHostCapture { capture_id }
                | PrivOp::RestoreHostNetwork { capture_id } => Some(capture_id),
                _ => None,
            })
            .collect();
        assert_eq!(ids, [expected, expected]);
    }
    h.ctx().areas.lifecycle.stop();
}

#[tokio::test]
async fn invalid_backup_does_not_stop_vm_or_touch_host_network() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    let op = h
        .activate(&dir.path().join("root"), valid_config())
        .await
        .expect("activate");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    for result in [
        Err(PrivError::Unavailable("backup missing".into())),
        Ok(PrivOutput::Journal {
            entries: Vec::new(),
        }),
    ] {
        h.app.privileged.script("validate_host_capture", result);
        let mark = h.priv_ops().len();
        let op = restore_backup(&h, None).await;
        assert_eq!(op.state, OperationState::Failed, "{op:?}");
        assert!(h.vm_running());
        assert!(h.ctx().setup.read().activated);
        assert!(
            !h.priv_ops()[mark..]
                .iter()
                .any(|o| o == "fallback_deactivate"
                    || o.starts_with("nft_apply")
                    || o == "restore_host_network"
                    || o == "service_control")
        );
    }
    h.ctx().areas.lifecycle.stop();
}

#[tokio::test]
async fn failed_shutdown_resumes_automatic_recovery_without_restoring_the_host() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    let op = h
        .activate(&dir.path().join("root"), valid_config())
        .await
        .expect("activate");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    for timeout in [true, false] {
        h.app.hypervisor.set_acpi_honored(!timeout);
        if !timeout {
            h.app
                .hypervisor
                .fail_next("shutdown_graceful", 1, "virsh failed");
        }
        let l = &h.ctx().areas.lifecycle;
        let before = l.subscribe_recovery().expect("active recovery");
        let mark = h.priv_ops().len();
        let op = restore_backup(&h, None).await;
        assert_ne!(op.state, OperationState::Succeeded, "{op:?}");
        assert!(h.vm_running());
        assert!(h.ctx().setup.read().activated);
        let after = l.subscribe_recovery().expect("resumed recovery");
        assert!(!before.same_channel(&after));
        assert!(
            !h.priv_ops()[mark..]
                .iter()
                .any(|o| o == "fallback_deactivate"
                    || o == "restore_host_network"
                    || o == "service_control")
        );
    }
    let op = restore_backup(&h, None).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(!h.vm_running());
    h.ctx().areas.lifecycle.stop();
}

#[tokio::test]
async fn unconfirmed_restore_leaves_the_route_guard_and_backup_in_place_for_retry() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    h.runtime_root(&dir.path().join("root")).expect("root");
    network::capture(h.ctx(), "pre-activation", true)
        .await
        .expect("backup");
    h.app.privileged.script(
        "restore_host_network",
        Ok(PrivOutput::FallbackDeactivated {
            message: "unrelated".into(),
            leases: None,
        }),
    );
    let failed = restore_backup(&h, None).await;
    assert_eq!(failed.state, OperationState::Failed, "{failed:?}");
    assert!(
        !h.priv_ops()
            .iter()
            .any(|o| o == "nft_apply:vopnsense_failclosed:remove" || o == "service_control")
    );
    let retry = restore_backup(&h, None).await;
    assert_eq!(retry.state, OperationState::Succeeded, "{retry:?}");
    h.ctx().areas.lifecycle.stop();
}

#[tokio::test]
async fn restore_warnings_and_deactivation_survive_autostart_failure() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    let op = h
        .activate(&dir.path().join("root"), valid_config())
        .await
        .expect("activate");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    h.fakes.host.set_nics(Vec::new());
    let warning = "restored (warnings: profile added after backup left in place)";
    h.app.privileged.script(
        "restore_host_network",
        Ok(PrivOutput::Done {
            message: warning.into(),
        }),
    );
    h.app.privileged.script(
        "service_control",
        Err(PrivError::Unavailable("systemd unavailable".into())),
    );
    let op = restore_backup(&h, None).await;
    assert_eq!(op.state, OperationState::Failed, "{op:?}");
    assert!(
        op.message
            .as_deref()
            .is_some_and(|m| m.contains("Ubuntu network restored"))
    );
    assert!(
        op.steps.iter().any(|s| s.name == "restore host network"
            && s.message.as_deref().is_some_and(|m| m.contains(warning))),
        "{op:?}"
    );
    assert!(!h.vm_running());
    assert!(!h.ctx().setup.read().activated);
    h.forget_process_state();
    assert!(
        !h.ctx()
            .areas
            .lifecycle
            .store(h.ctx())
            .load()
            .expect("state")
            .activated
    );
}

#[tokio::test]
async fn deactivate_and_restore() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    let op = h
        .activate(&dir.path().join("root"), valid_config())
        .await
        .expect("activate");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let (s, _) = h
        .call(
            "POST",
            "/network/deactivate-restore",
            Some(serde_json::json!({"confirmation": "deactivate"})),
        )
        .await;
    assert_eq!(s, 422);
    let (s, _) = h
        .call(
            "POST",
            "/network/deactivate-restore",
            Some(serde_json::json!({"capture_id": "cap-unknown", "confirmation": "DEACTIVATE"})),
        )
        .await;
    assert_eq!(s, 404);
    let before = h.priv_ops().len();
    let (s, body) = h
        .call(
            "POST",
            "/network/deactivate-restore",
            Some(serde_json::json!({"confirmation": "DEACTIVATE"})),
        )
        .await;
    assert_eq!(s, 202, "{body}");
    let op = h.wait_op(&body).await.expect("op");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let ops = h.priv_ops().split_off(before);
    let restore = ops
        .iter()
        .position(|o| o == "restore_host_network")
        .expect("restore");
    for t in [
        "vopnsense_fallback",
        "vopnsense_bridge",
        "vopnsense_boot_guard",
    ] {
        let i = ops
            .iter()
            .position(|o| o == &format!("nft_apply:{t}:remove"))
            .unwrap_or_else(|| panic!("{t} not removed: {ops:?}"));
        assert!(i < restore, "{ops:?}");
    }
    // the route guard goes only after the restore deleted the bridges
    let route_guard = ops
        .iter()
        .position(|o| o == "nft_apply:vopnsense_failclosed:remove")
        .unwrap_or_else(|| panic!("route guard not removed: {ops:?}"));
    assert!(restore < route_guard, "{ops:?}");
    assert!(ops.iter().any(|o| o == "service_control"), "{ops:?}");
    // Always sent (idempotent in the helper), before the restore.
    let fb = ops
        .iter()
        .position(|o| o == "fallback_deactivate")
        .expect("fallback_deactivate");
    assert!(fb < restore, "{ops:?}");
    assert!(!h.vm_running());
    assert!(h.vm().is_some(), "VM definition kept");
    assert!(!h.ctx().setup.read().activated);
    let (s, vm) = h.call("GET", "/vm", None).await;
    assert_eq!(s, 200);
    assert_eq!(vm["state"], "shut_off");
    // A controller restart after deactivation starts nothing: no boot
    // guard, no VM start (NET-010).
    let ctx = h.ctx().clone();
    ctx.areas.lifecycle.stop();
    let uuid = h.vm().expect("vm");
    let starts = h.app.hypervisor.domain(uuid).map_or(0, |d| d.starts);
    let before = h.priv_ops().len();
    ctx.state
        .set_phase(LifecyclePhase::Starting, Some("controller starting".into()));
    lifecycle::start(ctx.clone()).await;
    assert!(
        h.until(5, |h| h.ctx().state.snapshot().state
            == Shown::ConfigurationRequired)
            .await,
        "{:?}",
        h.ctx().state.snapshot()
    );
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(
        h.app.hypervisor.domain(uuid).map_or(0, |d| d.starts),
        starts,
        "VM not started"
    );
    let after = h.priv_ops().split_off(before);
    assert!(
        !after.iter().any(|o| o.starts_with("nft_apply")),
        "{after:?}"
    );
    assert!(!h.ctx().setup.read().activated);
    ctx.areas.lifecycle.stop();
}

/// Fail-open is forwarding while recovery restarts the VM (domain
/// active): deactivate-and-restore still tears the fallback down before
/// the host network is restored.
#[tokio::test]
async fn deactivate_during_fail_open_tears_down_the_fallback() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    let mut cfg = valid_config();
    cfg.failure.policy = FailurePolicy::FailOpen;
    cfg.failure.disclosures_acknowledged = FailOpenDisclosure::ALL.to_vec();
    let op = h
        .activate(&dir.path().join("root"), cfg)
        .await
        .expect("activate");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let uuid = h.vm().expect("vm");
    let before = h.priv_ops().len();
    // The restarted guest never becomes healthy: fallback stays active.
    h.fakes.guest.set_health(None);
    h.app.hypervisor.inject_crash(uuid);
    assert!(
        h.until(20, |h| h
            .priv_ops()
            .split_off(before)
            .iter()
            .any(|o| o == "fallback_activate"))
            .await,
        "{:?}",
        h.priv_ops().split_off(before)
    );
    assert!(
        h.until(20, Harness::vm_running).await,
        "recovery restarted the VM"
    );
    let mark = h.priv_ops().len();
    let (s, body) = h
        .call(
            "POST",
            "/network/deactivate-restore",
            Some(serde_json::json!({"confirmation": "DEACTIVATE"})),
        )
        .await;
    assert_eq!(s, 202, "{body}");
    let op = h.wait_op(&body).await.expect("op");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let ops = h.priv_ops().split_off(mark);
    let fb = ops
        .iter()
        .position(|o| o == "fallback_deactivate")
        .expect("fallback_deactivate");
    let restore = ops
        .iter()
        .position(|o| o == "restore_host_network")
        .expect("restore");
    assert!(fb < restore, "{ops:?}");
    assert!(!h.vm_running());
    assert_eq!(h.ctx().state.snapshot().state, Shown::Stopped);
    assert!(h.ctx().state.inputs().failure.is_none());
    assert!(h.ctx().state.inputs().recovering.is_none());
    h.ctx().areas.lifecycle.stop();
}
