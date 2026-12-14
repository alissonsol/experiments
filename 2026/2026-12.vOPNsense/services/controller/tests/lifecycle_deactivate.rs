//! Requirements: NET-010, DEV-006, FAIL-004
//!
//! Deactivate-and-restore (design 12): requires `DEACTIVATE`; stops the
//! VM, removes the vOPNsense nft tables, restores the pre-activation
//! capture and disables the service autostart; the VM and its disks are
//! kept.

use vop_domain::operation::OperationState;
use vopnsensed::app::Mode;
use vopnsensed::areas::lifecycle::fakes::Harness;
use vopnsensed::testkit::valid_config;

#[tokio::test]
async fn deactivate_and_restore() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal).await.expect("harness");
    let op = h.activate(&dir.path().join("root"), valid_config()).await.expect("activate");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let (s, _) = h
        .call("POST", "/network/deactivate-restore", Some(serde_json::json!({"confirmation": "deactivate"})))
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
        .call("POST", "/network/deactivate-restore", Some(serde_json::json!({"confirmation": "DEACTIVATE"})))
        .await;
    assert_eq!(s, 202, "{body}");
    let op = h.wait_op(&body).await.expect("op");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let ops = h.priv_ops().split_off(before);
    let restore = ops.iter().position(|o| o == "restore_host_network").expect("restore");
    for t in ["vopnsense_fallback", "vopnsense_bridge", "vopnsense_boot_guard"] {
        let i = ops
            .iter()
            .position(|o| o == &format!("nft_apply:{t}:remove"))
            .unwrap_or_else(|| panic!("{t} not removed: {ops:?}"));
        assert!(i < restore, "{ops:?}");
    }
    assert!(ops.iter().any(|o| o == "service_control"), "{ops:?}");
    assert!(!ops.iter().any(|o| o == "fallback_deactivate"), "no fallback active");
    assert!(!h.vm_running());
    assert!(h.vm().is_some(), "VM definition kept");
    assert!(!h.ctx().setup.read().activated);
    let (s, vm) = h.call("GET", "/vm", None).await;
    assert_eq!(s, 200);
    assert_eq!(vm["state"], "shut_off");
    h.ctx().areas.lifecycle.stop();
}
