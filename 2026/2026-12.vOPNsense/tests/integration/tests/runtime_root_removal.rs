//! Requirements: DAT-001, FAIL-002, FAIL-006, APP-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4270eabb-009c-45cc-a5e2-41c70963e7d0
//!
//! Runtime root removal (design 5.1, AT-30, 7.1): after activation with
//! the fail-closed policy, the runtime root directory disappears. The next
//! health check marks `runtime-storage` failed with a critical alarm,
//! recovery classifies the failure as `RuntimeStorage` (configuration
//! changes blocked, failure event recorded), and the appliance shows
//! `Error` (runtime root missing in fail-closed). While the guest heartbeat
//! continues forwarding is kept; once it stops as well, the selected
//! policy (fail-closed: links down, no host fallback) is applied. The
//! directory and its marker are never re-created automatically; after the
//! operator restores it, the next check clears the condition.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use vop_domain::capability::{CapStatus, CapabilityId};
use vop_domain::operation::OperationState;
use vop_domain::state::AppState as Shown;
use vop_itest::Itest;
use vopnsensed::testkit::valid_config;
use vopnsensed::ticks::{HealthOutcome, check_runtime_root_bounded};

async fn check(h: &Itest, flag: &Arc<AtomicBool>) -> HealthOutcome {
    check_runtime_root_bounded(&h.ctx, flag, Duration::from_secs(5))
        .await
        .expect("a runtime root is configured")
}

fn storage_cap(h: &Itest) -> CapStatus {
    h.ctx
        .state
        .snapshot()
        .capabilities
        .iter()
        .find(|c| c.id == CapabilityId::RuntimeStorage)
        .map_or(CapStatus::Unknown, |c| c.status)
}

fn alarm_codes(h: &Itest) -> Vec<String> {
    h.ctx
        .state
        .snapshot()
        .alarms
        .iter()
        .map(|a| a.code.clone())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn runtime_root_removal_is_error_with_the_selected_policy() {
    let h = Itest::new().await.expect("harness");
    let op = h.activate(valid_config()).await.expect("activate");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(h.until(10, |h| h.links_up()).await);
    let flag = Arc::new(AtomicBool::new(false));
    assert!(check(&h, &flag).await.is_ok());
    assert_eq!(storage_cap(&h), CapStatus::Verified);

    // The operator (or a failing disk) removes the runtime root; keep it
    // aside so it can be restored afterwards.
    let aside = h.dir.path().join("root.aside");
    std::fs::rename(&h.root_path, &aside).expect("move root away");
    let outcome = check(&h, &flag).await;
    assert!(!outcome.is_ok(), "{outcome:?}");

    // Visible: failed capability and critical alarm.
    assert_eq!(storage_cap(&h), CapStatus::Failed);
    assert!(
        alarm_codes(&h)
            .iter()
            .any(|c| c == vopnsensed::ticks::ROOT_ALARM),
        "{:?}",
        alarm_codes(&h)
    );
    // Classified by recovery: configuration changes blocked, failure event.
    assert!(
        h.until(10, |h| h
            .ctx
            .areas
            .lifecycle
            .config_changes_blocked()
            .is_some())
            .await,
        "configuration changes not blocked; alarms {:?}",
        alarm_codes(&h)
    );
    assert!(
        h.until(10, |h| alarm_codes(h)
            .iter()
            .any(|c| c == "runtime-storage-failed"))
            .await,
        "{:?}",
        alarm_codes(&h)
    );
    let mut storage_event = false;
    for _ in 0..100 {
        let (s, ev) = h.json("GET", "/failure/events", None).await;
        assert_eq!(s, 200);
        storage_event = ev["events"]
            .as_array()
            .is_some_and(|e| e.iter().any(|x| x["class"] == "runtime_storage"));
        if storage_event {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(storage_event, "runtime storage failure event recorded");
    // Fail-closed with the root missing ⇒ Error.
    assert!(
        h.until(10, |h| h.shown_state() == Shown::Error).await,
        "{:?}",
        h.ctx.state.snapshot()
    );
    let (_, st) = h.json("GET", "/state", None).await;
    assert_eq!(st["state"], "error", "{st}");
    // Configuration changes through the API are refused.
    let (s, body) = h
        .json(
            "PUT",
            "/failure/policy",
            Some(serde_json::json!({"policy": "fail_open", "acknowledged": vop_domain::config::FailOpenDisclosure::ALL})),
        )
        .await;
    assert!((400..500).contains(&s), "{s} {body}");
    // Forwarding continues while the VM runs and the heartbeat continues.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(h.links_up(), "forwarding kept while the guest is healthy");
    // Nothing re-created the root.
    assert!(!h.root_path.exists(), "runtime root re-created");

    // The heartbeat stops too: the selected policy (fail-closed) applies.
    h.guest.set_health(None);
    assert!(
        h.until(30, |h| !h.links_up()).await,
        "fail-closed takes the links down"
    );
    assert!(
        !h.priv_ops().iter().any(|o| o == "fallback_activate"),
        "{:?}",
        h.priv_ops()
    );
    let (_, f) = h.json("GET", "/failure", None).await;
    assert_eq!(f["policy"], "fail_closed", "{f}");
    assert!(!h.root_path.exists(), "runtime root re-created");
    // Error persists through recovery's status updates (heartbeat loss,
    // episode changes) and further health checks while the root is missing.
    for _ in 0..5 {
        assert!(!check(&h, &flag).await.is_ok());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            h.shown_state(),
            Shown::Error,
            "{:?}",
            h.ctx.state.snapshot()
        );
    }

    // The operator restores the directory: the next check clears the fault.
    std::fs::rename(&aside, &h.root_path).expect("restore root");
    h.guest.set_health(Some(vop_itest::guestd::healthy()));
    assert!(check(&h, &flag).await.is_ok());
    assert_eq!(storage_cap(&h), CapStatus::Verified);
    assert!(
        h.until(10, |h| h
            .ctx
            .areas
            .lifecycle
            .config_changes_blocked()
            .is_none())
            .await
    );
    assert!(
        h.until(20, |h| h.shown_state() != Shown::Error).await,
        "{:?}",
        h.ctx.state.snapshot()
    );
}
