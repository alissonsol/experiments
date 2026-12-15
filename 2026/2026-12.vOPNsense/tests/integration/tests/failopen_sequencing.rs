//! Requirements: FAIL-004, FAIL-005, FAIL-006, VM-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 420530f2-1242-4012-a932-b492a13abdbe
//!
//! Fail-open entry and exit sequencing (design 13.3) with the real helper:
//! with fail-open selected (every disclosure acknowledged), the controller
//! pre-renders the fallback profile into the runtime root; a VM crash makes
//! recovery send `FallbackActivate` with a policy grant, the helper
//! validates the profile, loads `inet vopnsense_fallback`, assigns the
//! gateway addresses, starts dnsmasq and brings the WAN up (modelled
//! host), then `FallbackVerify` passes from the real read-back; once the
//! restarted guest is healthy, `FallbackDeactivate` tears it down, the
//! leases are imported into the guest **before** the VM links are raised.

use vop_contracts::privileged::PrivOp;
use vop_domain::config::FailOpenDisclosure;
use vop_domain::operation::OperationState;
use vop_domain::policy::FailurePolicy;
use vop_itest::Itest;
use vopnsensed::testkit::valid_config;

fn pos(ops: &[String], name: &str) -> usize {
    ops.iter()
        .position(|o| o == name)
        .unwrap_or_else(|| panic!("{name} not requested: {ops:?}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fail_open_entry_and_exit_sequencing() {
    let h = Itest::new().await.expect("harness");
    let mut cfg = valid_config();
    cfg.failure.policy = FailurePolicy::FailOpen;
    cfg.failure.disclosures_acknowledged = FailOpenDisclosure::ALL.to_vec();
    let op = h.activate(cfg).await.expect("activate");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(h.until(10, |h| h.links_up()).await);
    assert!(
        h.until(10, |h| h
            .root_path
            .join("fallback")
            .read_dir()
            .is_ok_and(|mut d| d.next().is_some()))
            .await,
        "fallback profile rendered into the runtime root"
    );
    let (_, f) = h.json("GET", "/failure", None).await;
    assert_eq!(f["policy"], "fail_open");
    let before = h.priv_ops().len();
    let imported = h.guest.imported().len();
    let starts = h.vm_starts();
    h.observe_lease_imports();
    assert!(h.crash_vm());
    assert!(
        h.until(30, |h| h
            .priv_ops()
            .split_off(before)
            .iter()
            .any(|o| o == "fallback_deactivate"))
            .await,
        "{:?} failed={:?}",
        h.priv_ops().split_off(before),
        h.privileged.failed()
    );
    assert!(
        h.until(20, |h| h.vm_starts() > starts && h.links_up())
            .await
    );
    let ops = h.priv_ops().split_off(before);
    let act = pos(&ops, "fallback_activate");
    let ver = pos(&ops, "fallback_verify");
    let deact = pos(&ops, "fallback_deactivate");
    assert!(act < ver && ver < deact, "{ops:?}");
    // Policy grants on both fallback operations; the helper accepted them.
    let reqs = h.privileged.requests();
    assert!(
        reqs.iter()
            .filter(|r| matches!(
                r.op,
                PrivOp::FallbackActivate { .. } | PrivOp::FallbackDeactivate
            ))
            .all(|r| r.policy_grant.is_some())
    );
    let journal = h.helper.journal_ops();
    assert!(
        journal.iter().any(|j| j == "fallback_activate:applied"),
        "{journal:?}"
    );
    assert!(
        journal.iter().any(|j| j == "fallback_deactivate:applied"),
        "{journal:?}"
    );
    // The modelled host went through fail-open and back.
    let calls = h.helper.host.calls();
    let dnsmasq_started = calls
        .iter()
        .position(|c| c.iter().any(|a| a == "--unit=vopnsense-fallback-dnsmasq"))
        .expect("dnsmasq started");
    let dnsmasq_stopped = calls
        .iter()
        .rposition(|c| {
            c.iter().any(|a| a == "stop")
                && c.iter()
                    .any(|a| a.starts_with("vopnsense-fallback-dnsmasq"))
        })
        .expect("dnsmasq stopped");
    assert!(dnsmasq_started < dnsmasq_stopped);
    assert!(
        !h.helper.host.table_loaded("inet", "vopnsense_fallback"),
        "{:?}",
        h.helper.host.tables()
    );
    assert!(!h.helper.host.unit_running("vopnsense-fallback-dnsmasq"));
    // Leases were handed to the guest after the fallback ended and while
    // both VM links were still down (design 13.3 exit order:
    // FallbackDeactivate, lease import, links up).
    assert!(
        h.until(10, |h| h.guest.imported().len() > imported).await,
        "leases imported"
    );
    let notes = h.guest.import_notes();
    assert!(!notes.is_empty(), "import observed");
    for n in &notes {
        assert_eq!(
            n["links_up"], false,
            "lease import with a VM link up: {notes:?}"
        );
        let ops: Vec<String> = serde_json::from_value(n["ops"].clone()).expect("ops");
        let ops = ops.split_at(before.min(ops.len())).1;
        assert!(
            ops.iter().any(|o| o == "fallback_deactivate"),
            "import before fallback_deactivate: {ops:?}"
        );
    }
    let (_, ev) = h.json("GET", "/failure/events", None).await;
    assert!(
        ev["events"]
            .as_array()
            .is_some_and(|e| e.iter().any(|x| x["policy"] == "fail_open")),
        "{ev}"
    );
}
