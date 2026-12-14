//! Requirements: APP-001, APP-005, VM-001, NET-001, NET-010, D09
//!
//! Activation through `POST /setup/activate` with the lifecycle fakes:
//! the happy path (capture → topology → boot guard → VM with links down →
//! bootstrap → configuration → links up once healthy) and the rollback of
//! a failed bootstrap (VM stopped, boot guard removed, host network
//! restored from the pre-activation capture).

use vop_domain::operation::OperationState;
use vop_domain::state::AppState as Shown;
use vopnsensed::app::Mode;
use vopnsensed::areas::lifecycle::fakes::Harness;
use vopnsensed::testkit::valid_config;

fn pos(ops: &[String], name: &str) -> usize {
    ops.iter()
        .position(|o| o == name)
        .unwrap_or_else(|| panic!("{name} not requested: {ops:?}"))
}

#[tokio::test]
async fn activation_happy_path() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    let (s, _) = h
        .call(
            "POST",
            "/setup/activate",
            Some(serde_json::json!({"draft": 1, "plan_hash": "x", "confirmation": "activate"})),
        )
        .await;
    assert_eq!(s, 422, "wrong phrase");
    let op = h
        .activate(&dir.path().join("root"), valid_config())
        .await
        .expect("activate");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let ops = h.priv_ops();
    let capture = pos(&ops, "capture_host_network");
    let topo = pos(&ops, "apply_host_topology");
    let guard = pos(&ops, "nft_apply:vopnsense_boot_guard");
    let release = pos(&ops, "nft_apply:vopnsense_boot_guard:remove");
    assert!(capture < topo && topo < guard && guard < release, "{ops:?}");
    assert!(h.vm_running());
    assert!(h.links_up());
    assert_eq!(
        h.fakes.provisioner.calls(),
        vec!["prepare_image", "prepare_disks", "bootstrap"]
    );
    let ctx = h.ctx();
    assert!(ctx.setup.read().activated);
    assert!(ctx.config_txn.applied().expect("applied").is_some());
    let (s, caps) = h.call("GET", "/network/host-captures", None).await;
    assert_eq!(s, 200);
    assert_eq!(caps["captures"].as_array().map(Vec::len), Some(1));
    let (s, vm) = h.call("GET", "/vm", None).await;
    assert_eq!(s, 200);
    assert_eq!(vm["state"], "running");
    assert!(
        h.until(10, |h| h.ctx().state.snapshot().state != Shown::Starting)
            .await
    );
    let (s, f) = h.call("GET", "/failure", None).await;
    assert_eq!(s, 200);
    assert_eq!(f["policy"], "fail_closed");
    assert!(f["active"].is_null());
    ctx.areas.lifecycle.stop();
}

#[tokio::test]
async fn activation_rollback_on_bootstrap_failure() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    h.fakes.provisioner.fail("bootstrap");
    let op = h
        .activate(&dir.path().join("root"), valid_config())
        .await
        .expect("activate");
    assert_ne!(op.state, OperationState::Succeeded);
    assert!(
        matches!(
            op.state,
            OperationState::RolledBack | OperationState::Failed
        ),
        "{op:?}"
    );
    let ops = h.priv_ops();
    let topo = pos(&ops, "apply_host_topology");
    let guard = pos(&ops, "nft_apply:vopnsense_boot_guard");
    let guard_off = pos(&ops, "nft_apply:vopnsense_boot_guard:remove");
    assert!(
        ops.iter().any(|o| o == "restore_host_network"),
        "{op:?} {ops:?}"
    );
    let restore = pos(&ops, "restore_host_network");
    assert!(
        topo < guard && guard < guard_off && guard_off < restore,
        "undo in reverse order: {ops:?}"
    );
    assert!(!h.vm_running(), "VM stopped by the rollback");
    assert!(!h.links_up());
    assert!(!h.ctx().setup.read().activated);
    assert!(
        h.ctx().config_txn.applied().expect("applied").is_none(),
        "configuration not applied"
    );
    h.ctx().areas.lifecycle.stop();
}
