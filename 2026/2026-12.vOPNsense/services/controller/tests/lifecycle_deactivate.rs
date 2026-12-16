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

use vop_domain::config::FailOpenDisclosure;
use vop_domain::operation::OperationState;
use vop_domain::policy::FailurePolicy;
use vop_domain::state::{AppState as Shown, LifecyclePhase};
use vopnsensed::app::Mode;
use vopnsensed::areas::lifecycle::{self, fakes::Harness};
use vopnsensed::testkit::valid_config;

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
    h.ctx().areas.lifecycle.stop();
}
