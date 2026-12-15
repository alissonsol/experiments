//! Requirements: VM-005, FAIL-003, FAIL-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 420180ac-ad36-49d4-bdc4-796c94fe373d
//!
//! VM-005: a VM that crashes four times within ten minutes is restarted
//! (links down, policy applied) three times; the fourth crash reaches the
//! limit and the appliance reports `Error` while keeping the fail-closed
//! policy. An operator restart clears the history.

use vop_domain::state::AppState as Shown;
use vopnsensed::app::Mode;
use vopnsensed::areas::lifecycle::fakes::Harness;
use vopnsensed::testkit::valid_config;

#[tokio::test]
async fn four_crashes_in_ten_minutes_is_error() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    let op = h
        .activate(&dir.path().join("root"), valid_config())
        .await
        .expect("activate");
    assert_eq!(
        op.state,
        vop_domain::operation::OperationState::Succeeded,
        "{op:?}"
    );
    let ctx = h.ctx().clone();
    let uuid = h.vm().expect("vm");
    for i in 1..=3 {
        let starts = h.app.hypervisor.domain(uuid).map_or(0, |d| d.starts);
        h.app.hypervisor.inject_crash(uuid);
        assert!(
            h.until(20, |h| h
                .app
                .hypervisor
                .domain(uuid)
                .is_some_and(|d| d.starts > starts)
                && h.links_up())
                .await,
            "restart {i} with links raised again"
        );
        assert!(
            h.until(10, |h| h.ctx().state.snapshot().state != Shown::Error)
                .await
        );
    }
    h.app.hypervisor.inject_crash(uuid);
    assert!(
        h.until(20, |h| h.ctx().state.snapshot().state == Shown::Error)
            .await,
        "{:?}",
        ctx.state.snapshot()
    );
    assert!(!h.vm_running(), "no fourth restart");
    let (s, ev) = h.call("GET", "/failure/events", None).await;
    assert_eq!(s, 200);
    assert!(
        ev["events"].as_array().is_some_and(|e| !e.is_empty()),
        "{ev}"
    );
    let (s, f) = h.call("GET", "/failure", None).await;
    assert_eq!(s, 200);
    assert_eq!(f["policy"], "fail_closed");
    // The operator restart clears the limit and recovery restarts the VM.
    let (s, body) = h
        .call("POST", "/vm/restart", Some(serde_json::json!({})))
        .await;
    assert_eq!(s, 202, "{body}");
    let op = h.wait_op(&body).await.expect("restart op");
    assert_eq!(
        op.state,
        vop_domain::operation::OperationState::Succeeded,
        "{op:?}"
    );
    assert!(h.until(20, |h| h.vm_running() && h.links_up()).await);
    assert!(
        h.until(10, |h| h.ctx().state.snapshot().state != Shown::Error)
            .await
    );
    ctx.areas.lifecycle.stop();
}
