//! Requirements: APP-005, APP-006, VM-001, NET-010, FAIL-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42047795-9c9d-4e6b-abbd-2e1d1bd21bb9
//!
//! Startup ordering (design 4.4): after a controller restart with the VM
//! shut off, the boot guard is loaded before the VM starts, the VM starts
//! with its forwarding links down, and the links stay down (guard loaded,
//! state `Starting`) until the guest is independently verified healthy;
//! only then are the links raised and the guard released.

use std::time::Duration;
use vop_domain::state::{AppState as Shown, LifecyclePhase};
use vopnsensed::app::Mode;
use vopnsensed::areas::lifecycle::{self, fakes, fakes::Harness};
use vopnsensed::testkit::valid_config;

#[tokio::test]
async fn startup_keeps_links_down_until_healthy() {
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
    // Controller restart: background work gone, VM off, guest silent.
    ctx.areas.lifecycle.stop();
    let uuid = h.vm().expect("vm");
    h.app
        .hypervisor
        .set_state(uuid, vop_virt::DomainState::ShutOff);
    h.fakes.guest.set_health(None);
    ctx.state
        .set_phase(LifecyclePhase::Starting, Some("controller starting".into()));
    let before = h.priv_ops().len();
    let hv_before = h.app.hypervisor.calls().len();
    lifecycle::start(ctx.clone()).await;
    assert!(h.until(10, Harness::vm_running).await, "VM started");
    // The first change is the boot guard; the read-only forwarding status
    // queries (the prerequisites' route guard check, then bring-up's
    // "is the route guard loaded") change nothing. The harness reports
    // the route guard loaded, so bring-up does not load it.
    let all: Vec<String> = h.priv_ops().split_off(before);
    let ops: Vec<&String> = all
        .iter()
        .filter(|o| o.as_str() != "host_forwarding_status")
        .collect();
    assert_eq!(
        ops.first().map(|s| s.as_str()),
        Some("nft_apply:vopnsense_boot_guard"),
        "{all:?}"
    );
    let guard = all
        .iter()
        .position(|o| o == "nft_apply:vopnsense_boot_guard")
        .expect("boot guard");
    assert!(
        all[guard..].iter().any(|o| o == "host_forwarding_status"),
        "bring-up checks the route guard: {all:?}"
    );
    assert!(
        !all.iter()
            .any(|o| o.starts_with("nft_apply:vopnsense_failclosed")),
        "{all:?}"
    );
    let calls: Vec<String> = h.app.hypervisor.calls().split_off(hv_before);
    assert!(calls.iter().any(|c| c.starts_with("start")), "{calls:?}");
    // Unhealthy guest: links stay down, guard stays, still starting.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!h.links_up(), "links down until healthy");
    assert!(
        !h.priv_ops()
            .split_off(before)
            .iter()
            .any(|o| o == "nft_apply:vopnsense_boot_guard:remove")
    );
    assert_eq!(ctx.state.snapshot().state, Shown::Starting);
    // Healthy guest: links up, guard released, startup over.
    h.fakes.guest.set_health(Some(fakes::healthy_guest()));
    assert!(
        h.until(20, Harness::links_up).await,
        "links raised once healthy"
    );
    assert!(
        h.until(10, |h| h
            .priv_ops()
            .split_off(before)
            .iter()
            .any(|o| o == "nft_apply:vopnsense_boot_guard:remove"))
            .await
    );
    assert!(
        h.until(10, |h| h.ctx().state.snapshot().state != Shown::Starting)
            .await
    );
    ctx.areas.lifecycle.stop();
}

#[tokio::test]
async fn startup_without_activation_requires_configuration() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    lifecycle::start(h.ctx().clone()).await;
    assert!(
        h.until(5, |h| h.ctx().state.snapshot().state
            == Shown::ConfigurationRequired)
            .await,
        "{:?}",
        h.ctx().state.snapshot()
    );
}
