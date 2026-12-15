//! Requirements: FAIL-004, FAIL-005, FAIL-006, VM-005, PRX-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 424576d1-9862-4feb-8c16-a70820770b6b
//!
//! Fail-open entry and exit (design 13.3): with fail-open selected (every
//! disclosure acknowledged) a VM failure activates the pre-rendered
//! fallback profile and verifies it; once the restarted guest is healthy
//! the fallback is deactivated, its leases are imported into the guest and
//! only then are the VM links raised again. A fail-open inspection outage
//! (design 13.2) moves the enrolled clients the proxy area forwarded to
//! recovery from `vop_enrolled4/6` into `vop_failopen` (no MAC tagged
//! meanwhile) and restores them once inspection verifies again.

use vop_contracts::guest::GuestServiceName;
use vop_domain::config::FailOpenDisclosure;
use vop_domain::policy::FailurePolicy;
use vopnsensed::app::Mode;
use vopnsensed::areas::lifecycle::fakes::Harness;
use vopnsensed::areas::proxy_ca_cache::clients;
use vopnsensed::testkit::valid_config;

fn pos(ops: &[String], name: &str) -> usize {
    ops.iter()
        .position(|o| o == name)
        .unwrap_or_else(|| panic!("{name} not requested: {ops:?}"))
}

#[tokio::test]
async fn fail_open_entry_and_exit() {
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
    assert_eq!(
        op.state,
        vop_domain::operation::OperationState::Succeeded,
        "{op:?}"
    );
    let ctx = h.ctx().clone();
    assert!(
        h.until(10, |h| {
            h.ctx()
                .state
                .capability(vop_domain::capability::CapabilityId::Fallback)
                .is_some_and(|c| c.status == vop_domain::capability::CapStatus::Verified)
        })
        .await,
        "fallback profile rendered"
    );
    let (_, f) = h.call("GET", "/failure", None).await;
    assert_eq!(f["policy"], "fail_open");
    let before = h.priv_ops().len();
    let imported = h.fakes.guest.imported().len();
    let uuid = h.vm().expect("vm");
    let starts = h.app.hypervisor.domain(uuid).map_or(0, |d| d.starts);
    h.app.hypervisor.inject_crash(uuid);
    assert!(
        h.until(20, |h| h
            .priv_ops()
            .split_off(before)
            .iter()
            .any(|o| o == "fallback_deactivate"))
            .await,
        "{:?}",
        h.priv_ops().split_off(before)
    );
    assert!(
        h.until(20, |h| h
            .app
            .hypervisor
            .domain(uuid)
            .is_some_and(|d| d.starts > starts)
            && h.links_up())
            .await
    );
    let ops = h.priv_ops().split_off(before);
    let act = pos(&ops, "fallback_activate");
    let ver = pos(&ops, "fallback_verify");
    let deact = pos(&ops, "fallback_deactivate");
    assert!(act < ver && ver < deact, "{ops:?}");
    // Policy grants on the fallback operations.
    assert!(
        h.app
            .privileged
            .requests()
            .iter()
            .filter(|r| matches!(
                r.op,
                vop_contracts::privileged::PrivOp::FallbackActivate { .. }
            ))
            .all(|r| r.policy_grant.is_some())
    );
    assert!(
        h.until(10, |h| h.fakes.guest.imported().len() > imported)
            .await,
        "leases imported"
    );
    let (_, ev) = h.call("GET", "/failure/events", None).await;
    assert!(
        ev["events"]
            .as_array()
            .is_some_and(|e| e.iter().any(|x| x["policy"] == "fail_open")),
        "{ev}"
    );
    ctx.areas.lifecycle.stop();
}

/// FAIL-001: a selected fail-open path is mandatory and counts only after
/// the helper validated the stored profile; a profile that fails the dry
/// run leaves the capability failed and the state degraded.
#[tokio::test]
async fn fail_open_with_an_invalid_fallback_profile_is_degraded() {
    use vop_contracts::privileged::{PrivErrorCode, PrivOp};
    use vop_domain::capability::{CapStatus, CapabilityId};
    use vopnsensed::privileged_client::PrivError;
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    let validate = PrivOp::FallbackValidate {
        profile_id: "x".into(),
    }
    .name();
    for _ in 0..200 {
        h.app.privileged.script(
            validate,
            Err(PrivError::Refused {
                code: PrivErrorCode::ExecutionFailed,
                message: "dnsmasq: syntax check failed".into(),
            }),
        );
    }
    let mut cfg = valid_config();
    cfg.failure.policy = FailurePolicy::FailOpen;
    cfg.failure.disclosures_acknowledged = FailOpenDisclosure::ALL.to_vec();
    let op = h
        .activate(&dir.path().join("root"), cfg)
        .await
        .expect("activate");
    assert_eq!(
        op.state,
        vop_domain::operation::OperationState::Succeeded,
        "{op:?}"
    );
    assert!(
        h.until(10, |h| h
            .ctx()
            .state
            .capability(CapabilityId::Fallback)
            .is_some_and(|c| c.status == CapStatus::Failed))
            .await,
        "{:?}",
        h.ctx().state.capability(CapabilityId::Fallback)
    );
    let cap = h
        .ctx()
        .state
        .capability(CapabilityId::Fallback)
        .expect("fallback");
    assert!(cap.mandatory && cap.enabled, "{cap:?}");
    assert!(cap.detail.contains("syntax check failed"), "{cap:?}");
    assert!(h.priv_ops().iter().any(|o| o == "fallback_validate"));
    let snap = h.ctx().state.tick();
    assert_ne!(
        snap.state,
        vop_domain::state::AppState::Operational,
        "{snap:?}"
    );
    assert!(
        h.ctx()
            .state
            .alarms()
            .iter()
            .any(|a| a.code == "fallback-profile"),
        "alarm raised"
    );
    h.ctx().areas.lifecycle.stop();
}

fn entries(h: &Harness, table: &str) -> Option<Vec<ipnet::IpNet>> {
    h.last_alias(table).map(|a| a.entries)
}

#[tokio::test]
async fn fail_open_inspection_outage_routes_the_enrolled_clients_and_restores_them() {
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
    assert_eq!(
        op.state,
        vop_domain::operation::OperationState::Succeeded,
        "{op:?}"
    );
    let ctx = h.ctx().clone();
    let (v4, v6) = h.enroll_client().await.expect("enroll");
    assert_eq!(entries(&h, "vop_enrolled4"), Some(vec![v4]));
    assert_eq!(entries(&h, "vop_enrolled6"), Some(vec![v6]));
    assert_eq!(
        ctx.areas.lifecycle.last_enrolled().map(|s| s.all()),
        Some(vec![v4, v6])
    );

    h.fakes.guest.set_service(GuestServiceName::Squid, false);
    assert!(
        h.until(20, |h| entries(h, "vop_failopen") == Some(vec![v4, v6])
            && entries(h, "vop_enrolled4") == Some(vec![])
            && entries(h, "vop_enrolled6") == Some(vec![]))
            .await,
        "{:?}",
        h.fakes.guest.aliases()
    );
    assert!(ctx.areas.lifecycle.owns_enrolled_tables());
    // Nothing tagged while the tables are empty (FAIL-004).
    assert!(
        h.fakes
            .guest
            .link_layer()
            .last()
            .is_some_and(|p| p.ether.is_empty() && p.tagged.is_empty()),
        "{:?}",
        h.fakes.guest.link_layer().last()
    );
    // Fail-open never blocks.
    assert!(entries(&h, "vop_inspect_down4").is_none_or(|e| e.is_empty()));
    let m = clients::refresh_tables(&ctx).await.expect("refresh");
    assert!(m.contains("held back"), "{m}");
    assert_eq!(entries(&h, "vop_enrolled4"), Some(vec![]));

    h.fakes.guest.set_service(GuestServiceName::Squid, true);
    assert!(
        h.until(20, |h| entries(h, "vop_enrolled4") == Some(vec![v4])
            && entries(h, "vop_enrolled6") == Some(vec![v6])
            && entries(h, "vop_failopen") == Some(vec![])
            && !clients::recovery_owns_tables(h.ctx()))
            .await,
        "{:?}",
        h.fakes.guest.aliases()
    );
    let m = clients::refresh_tables(&ctx).await.expect("refresh");
    assert!(
        m.contains("interception tables pushed (1 IPv4, 1 IPv6)"),
        "{m}"
    );
    ctx.areas.lifecycle.stop();
}
