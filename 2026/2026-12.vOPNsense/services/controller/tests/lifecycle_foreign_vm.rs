//! Requirements: VM-002, VM-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a01746-3d20-4a67-afab-bff9e6645742
//!
//! Foreign VM approval flow (VM-002): activation requests one approval per
//! foreign VM before shutting any down; approved VMs are shut down through
//! the privileged helper before the host network changes, a denial aborts
//! the activation with nothing shut down and nothing changed.

use std::time::Duration;
use vop_domain::operation::OperationState;
use vopnsensed::app::Mode;
use vopnsensed::areas::lifecycle::fakes::{self, Harness};
use vopnsensed::testkit::valid_config;

fn decider(h: &Harness, approve: bool, want: usize) -> tokio::task::JoinHandle<usize> {
    let h = h.clone();
    tokio::spawn(async move {
        let mut n = 0;
        for _ in 0..1000 {
            n += h.decide_pending(approve).await;
            if n >= want {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        n
    })
}

#[tokio::test]
async fn foreign_vms_are_shut_down_after_approval() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    h.fakes
        .host
        .queue_exclusivity(vec![fakes::exclusivity_with(vec![
            fakes::foreign_vm("win11"),
            fakes::foreign_vm("lab"),
        ])]);
    let (s, r) = h.call("GET", "/vm/foreign", None).await;
    assert_eq!(s, 200);
    assert_eq!(r["vms"].as_array().map(Vec::len), Some(2));
    let d = decider(&h, true, 2);
    // Detection before the approvals, then clean after the shutdowns.
    h.fakes.host.queue_exclusivity(vec![
        fakes::exclusivity_with(vec![fakes::foreign_vm("win11"), fakes::foreign_vm("lab")]),
        fakes::exclusivity_with(vec![]),
    ]);
    let op = h
        .activate(&dir.path().join("root"), valid_config())
        .await
        .expect("activate");
    assert_eq!(d.await.expect("join"), 2);
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let ops = h.priv_ops();
    let shut: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter(|(_, o)| *o == "shutdown_foreign_vm")
        .map(|(i, _)| i)
        .collect();
    assert_eq!(shut.len(), 2, "{ops:?}");
    let topo = ops
        .iter()
        .position(|o| o == "apply_host_topology")
        .expect("topology");
    assert!(shut.iter().all(|i| *i < topo), "{ops:?}");
    h.ctx().areas.lifecycle.stop();
}

#[tokio::test]
async fn denied_foreign_vm_aborts_activation() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    h.fakes
        .host
        .queue_exclusivity(vec![fakes::exclusivity_with(vec![fakes::foreign_vm(
            "win11",
        )])]);
    let d = decider(&h, false, 1);
    let op = h
        .activate(&dir.path().join("root"), valid_config())
        .await
        .expect("activate");
    assert_eq!(d.await.expect("join"), 1);
    assert_ne!(op.state, OperationState::Succeeded);
    assert!(op.message.unwrap_or_default().contains("denied"));
    let ops = h.priv_ops();
    assert!(
        !ops.iter()
            .any(|o| o == "shutdown_foreign_vm" || o == "apply_host_topology"),
        "{ops:?}"
    );
    assert!(h.vm().is_none(), "nothing defined");
}
