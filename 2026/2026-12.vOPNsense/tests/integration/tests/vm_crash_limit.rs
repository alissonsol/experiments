//! Requirements: VM-005, FAIL-003, FAIL-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e713a0-485e-45d0-b0bb-8c3f5bcf4b2a
//!
//! VM crash ×4 within 10 minutes ⇒ `Error` (VM-005): the fake libvirt
//! reports three crashes, each followed by an automatic restart with the
//! links down, the fail-closed policy and the links raised again once the
//! mTLS guest is healthy; the fourth crash within the window exceeds the
//! limit, the appliance shows `Error`, the VM stays stopped and the
//! selected policy (fail-closed) is kept. An operator restart clears the
//! limit.
//!
//! Only deterministic outcomes are asserted: the restart count, the
//! `restart-limit-reached` alarm and at least one VM-class failure event.
//! How many events are recorded depends on whether a crash lands inside a
//! failure episode that is still open (the restart-success window is five
//! minutes), so the event count is not asserted.

use vop_domain::operation::OperationState;
use vop_domain::state::AppState as Shown;
use vop_itest::Itest;
use vopnsensed::testkit::valid_config;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn four_crashes_within_ten_minutes_is_error() {
    let h = Itest::new().await.expect("harness");
    let op = h.activate(valid_config()).await.expect("activate");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(h.until(10, |h| h.links_up()).await);
    let first_start = h.vm_starts();
    for i in 1..=3 {
        let starts = h.vm_starts();
        assert!(h.crash_vm());
        assert!(
            h.until(20, |h| h.vm_starts() > starts && h.links_up())
                .await,
            "restart {i} with links raised again"
        );
        assert!(
            h.until(10, |h| h.shown_state() != Shown::Error).await,
            "{:?}",
            h.ctx.state.snapshot()
        );
    }
    assert!(h.crash_vm());
    assert!(
        h.until(20, |h| h.shown_state() == Shown::Error).await,
        "{:?}",
        h.ctx.state.snapshot()
    );
    assert!(!h.vm_running(), "no fourth restart");
    assert_eq!(
        h.vm_starts(),
        first_start + 3,
        "exactly three automatic restarts"
    );
    assert!(
        h.until(10, |h| h
            .ctx
            .state
            .snapshot()
            .alarms
            .iter()
            .any(|a| a.code == "restart-limit-reached"))
            .await,
        "{:?}",
        h.ctx.state.snapshot().alarms
    );
    let (s, f) = h.json("GET", "/failure", None).await;
    assert_eq!(s, 200);
    assert_eq!(f["policy"], "fail_closed");
    let (s, ev) = h.json("GET", "/failure/events", None).await;
    assert_eq!(s, 200);
    assert!(
        ev["events"]
            .as_array()
            .is_some_and(|e| e.iter().any(|x| x["class"] == "vm")),
        "{ev}"
    );
    let (s, st) = h.json("GET", "/state", None).await;
    assert_eq!(s, 200);
    assert_eq!(st["state"], "error", "{st}");
    // Fail-closed never enabled host forwarding through the helper.
    assert!(
        !h.priv_ops().iter().any(|o| o == "fallback_activate"),
        "{:?}",
        h.priv_ops()
    );
    // The operator restart clears the limit; recovery brings the VM back.
    let (s, body) = h
        .json("POST", "/vm/restart", Some(serde_json::json!({})))
        .await;
    assert_eq!(s, 202, "{body}");
    let op = h.wait_accepted(&body).await.expect("restart op");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(h.until(20, |h| h.vm_running() && h.links_up()).await);
    assert!(h.until(10, |h| h.shown_state() != Shown::Error).await);
}
