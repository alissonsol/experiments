//! Requirements: FAIL-004, FAIL-005, FAIL-006, VM-005
//!
//! Fail-open entry and exit (design 13.3): with fail-open selected (every
//! disclosure acknowledged) a VM failure activates the pre-rendered
//! fallback profile and verifies it; once the restarted guest is healthy
//! the fallback is deactivated, its leases are imported into the guest and
//! only then are the VM links raised again.

use vop_domain::config::FailOpenDisclosure;
use vop_domain::policy::FailurePolicy;
use vopnsensed::app::Mode;
use vopnsensed::areas::lifecycle::fakes::Harness;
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
