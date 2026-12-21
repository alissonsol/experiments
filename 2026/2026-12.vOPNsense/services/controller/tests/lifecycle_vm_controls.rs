//! Requirements: VM-001, VM-004, APP-004, FAIL-001, FAIL-005, PRE-001, NET-009
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42db1b51-e24f-49e3-adc1-eba990067526
//!
//! The remaining lifecycle endpoints through the router: VM stop, start,
//! restart and forced stop (typed `FORCE STOP`), the failure policy change
//! with its disclosures, host discovery and the network views.

use vop_domain::operation::OperationState;
use vop_domain::state::AppState as Shown;
use vopnsensed::app::Mode;
use vopnsensed::areas::lifecycle::fakes::Harness;
use vopnsensed::testkit::valid_config;

async fn run(h: &Harness, method: &str, path: &str, body: serde_json::Value) -> OperationState {
    let (s, b) = h.call(method, path, Some(body)).await;
    assert_eq!(s, 202, "{path}: {b}");
    h.wait_op(&b).await.expect("op").state
}

#[tokio::test]
async fn failed_restart_and_force_stop_keep_monitoring_the_next_outage() {
    use std::time::Duration;
    use vop_opnsense::api::{ApiCredentials, OpnApiClient};
    use vop_virt::{Hypervisor, ShutdownOutcome};

    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    let op = h
        .activate(&dir.path().join("root"), valid_config())
        .await
        .expect("activation");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let uuid = h.vm().expect("vm");
    let ctx = h.ctx();
    ctx.ports.opn_api.set(OpnApiClient::with_client(
        reqwest::Url::parse("https://127.0.0.1/").expect("url"),
        ApiCredentials {
            key: "test".into(),
            secret: vop_domain::secret::Secret::new("test".into()),
        },
        reqwest::Client::new(),
    ));
    for (path, body, fail) in [
        ("/vm/restart", serde_json::json!({}), "shutdown_graceful"),
        (
            "/vm/force-stop",
            serde_json::json!({"confirmation": "FORCE STOP"}),
            "destroy",
        ),
    ] {
        h.app.hypervisor.fail_next(fail, 1, "virsh failed");
        assert_ne!(run(&h, "POST", path, body).await, OperationState::Succeeded);
        assert!(h.vm_running());
        assert!(ctx.ports.guest.is_connected());
        assert!(ctx.ports.opn_api.client().is_ok());
        assert!(ctx.areas.lifecycle.subscribe_recovery().is_some());
    }

    // A power-off outside the controller must not consume the failed
    // operator stops as an excuse to suppress automatic recovery.
    let starts = h.app.hypervisor.domain(uuid).expect("vm").starts;
    assert_eq!(
        h.app
            .hypervisor
            .shutdown_graceful(uuid, Duration::from_secs(1))
            .await
            .expect("outage"),
        ShutdownOutcome::Stopped
    );
    assert!(
        h.until(10, |h| h
            .app
            .hypervisor
            .domain(uuid)
            .is_some_and(|d| d.starts > starts)
            && h.links_up())
            .await
    );

    assert_eq!(
        run(&h, "POST", "/vm/stop", serde_json::json!({})).await,
        OperationState::Succeeded
    );
    assert!(!ctx.ports.guest.is_connected());
    assert!(ctx.ports.opn_api.client().is_err());
    assert!(ctx.areas.lifecycle.subscribe_recovery().is_none());
    ctx.areas.lifecycle.stop();
}

#[tokio::test]
async fn vm_controls_and_policy() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    let (s, _) = h
        .call("POST", "/vm/start", Some(serde_json::json!({})))
        .await;
    assert_eq!(s, 409, "nothing to start before activation");
    let op = h
        .activate(&dir.path().join("root"), valid_config())
        .await
        .expect("activate");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let empty = serde_json::json!({});
    let (s, _) = h.call("POST", "/vm/start", Some(empty.clone())).await;
    assert_eq!(s, 409, "already running");

    let (s, _) = h
        .call(
            "POST",
            "/vm/restart",
            Some(serde_json::json!({"update_cache_agent": true})),
        )
        .await;
    assert_eq!(s, 422, "agent installation requires UPDATE");
    // The fake provisioner cannot stage an agent. That failure must
    // happen before any disruption of the running appliance.
    let starts = h
        .app
        .hypervisor
        .domain(h.vm().expect("vm"))
        .expect("domain")
        .starts;
    assert_ne!(
        run(
            &h,
            "POST",
            "/vm/restart",
            serde_json::json!({"update_cache_agent": true, "confirmation":"UPDATE"})
        )
        .await,
        OperationState::Succeeded
    );
    assert!(h.vm_running());
    assert_eq!(
        h.app
            .hypervisor
            .domain(h.vm().expect("vm"))
            .expect("domain")
            .starts,
        starts
    );

    assert_eq!(
        run(&h, "POST", "/vm/stop", empty.clone()).await,
        OperationState::Succeeded
    );
    assert!(!h.vm_running());
    assert_eq!(h.ctx().state.snapshot().state, Shown::Stopped);
    // VM-004: a start brings the disks to the approved sizes first; a
    // failure there is an alarm, not a router that stays off.
    let before = h.fakes.provisioner.disks().len();
    h.fakes.provisioner.fail("ensure_disks");
    assert_eq!(
        run(&h, "POST", "/vm/start", empty.clone()).await,
        OperationState::Succeeded
    );
    assert!(h.until(20, |h| h.vm_running() && h.links_up()).await);
    let disks = h.fakes.provisioner.disks();
    assert_eq!(disks.len(), before + 1);
    assert_eq!(
        disks.last(),
        Some(&(valid_config().resources.clone(), false))
    );
    assert!(h.ctx().state.alarms().iter().any(|a| a.code == "vm-disks"));
    assert!(
        h.until(10, |h| h.ctx().state.snapshot().state != Shown::Stopped)
            .await
    );

    assert_eq!(
        run(&h, "POST", "/vm/restart", empty.clone()).await,
        OperationState::Succeeded
    );
    assert!(h.until(20, |h| h.vm_running() && h.links_up()).await);

    let (s, _) = h
        .call(
            "POST",
            "/vm/force-stop",
            Some(serde_json::json!({"confirmation": "force stop"})),
        )
        .await;
    assert_eq!(s, 422);
    let st = run(
        &h,
        "POST",
        "/vm/force-stop",
        serde_json::json!({"confirmation": "FORCE STOP"}),
    )
    .await;
    assert_eq!(st, OperationState::Succeeded);
    assert!(!h.vm_running());
    assert_eq!(
        run(&h, "POST", "/vm/start", empty.clone()).await,
        OperationState::Succeeded
    );
    assert!(h.until(20, |h| h.vm_running() && h.links_up()).await);

    // A graceful stop that times out fails and keeps recovery running.
    h.app.hypervisor.set_acpi_honored(false);
    assert_ne!(
        run(&h, "POST", "/vm/stop", empty.clone()).await,
        OperationState::Succeeded
    );
    assert!(h.vm_running());
    assert!(
        h.until(5, |h| h.ctx().areas.lifecycle.recovery_status().is_some())
            .await
    );
    h.app.hypervisor.set_acpi_honored(true);

    // Failure policy: fail-open needs every disclosure.
    let (s, _) = h
        .call(
            "PUT",
            "/failure/policy",
            Some(
                serde_json::json!({"policy": "fail_open", "acknowledged": ["absent_protections"]}),
            ),
        )
        .await;
    assert_eq!(s, 422);
    let st = run(
        &h,
        "PUT",
        "/failure/policy",
        serde_json::json!({"policy": "fail_open", "acknowledged": ["absent_protections", "explicit_proxy_unavailable"]}),
    )
    .await;
    assert_eq!(st, OperationState::Succeeded);
    assert!(
        h.until(10, |h| h.ctx().state.inputs().failure.is_none())
            .await
    );
    let (_, applied) = h
        .ctx()
        .config_txn
        .applied()
        .expect("applied")
        .map(|(id, c, _)| (id, c))
        .expect("some");
    assert_eq!(
        applied.failure.policy,
        vop_domain::policy::FailurePolicy::FailOpen
    );
    assert!(
        h.until(10, |h| {
            h.ctx()
                .areas
                .lifecycle
                .recovery_status()
                .is_some_and(|s| s.selected_policy == vop_domain::policy::FailurePolicy::FailOpen)
        })
        .await
    );

    // Discovery and network views.
    let (s, inv) = h.call("GET", "/host/inventory", None).await;
    assert_eq!(s, 200);
    assert_eq!(inv["nics"].as_array().map(Vec::len), Some(2));
    let (s, p) = h.call("GET", "/host/prerequisites", None).await;
    assert_eq!(s, 200, "{p}");
    assert_eq!(
        run(&h, "POST", "/host/rediscover", empty.clone()).await,
        OperationState::Succeeded
    );
    let (s, _) = h
        .call("POST", "/host/prerequisites/install", Some(empty.clone()))
        .await;
    assert_eq!(s, 409, "nothing to install");
    let (s, l) = h.call("GET", "/network/interfaces", None).await;
    assert_eq!(s, 200);
    assert!(
        l["interfaces"]
            .as_array()
            .is_some_and(|i| i.iter().any(|x| x["role"] == "wan")),
        "{l}"
    );
    let (s, _) = h.call("GET", "/network/mgmt-proposal", None).await;
    assert_eq!(s, 200);
    let (s, _) = h.call("GET", "/vm/console-tail", None).await;
    assert_eq!(s, 503);
    let (s, _) = h
        .call(
            "POST",
            "/setup/runtime-root",
            Some(serde_json::json!({"path": "/srv/other"})),
        )
        .await;
    assert_eq!(s, 409, "fixed after activation");
    h.ctx().areas.lifecycle.stop();
}
