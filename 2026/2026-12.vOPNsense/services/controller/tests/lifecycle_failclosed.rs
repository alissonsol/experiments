//! Requirements: FAIL-003, FAIL-005, PRX-003, PRX-007
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 428a73e6-2c29-4c31-b491-659f27905239
//!
//! Fail-closed inspection outage (design 13.2) with an enrolled client: the
//! proxy area forwards the enrolled set to recovery (also to a recovery
//! runtime started after the set was computed), so a Squid outage puts the
//! client's addresses into `vop_inspect_down4/6` and kills their states;
//! addresses learned during the outage are blocked too; the proxy area's
//! own table pushes are held back while recovery owns the tables, and the
//! tables are restored (block tables empty, enrolled tables intact) once
//! inspection verifies again. A controller that restarts into a failed
//! guest (VM running, or booted by the startup sequence) blocks the set
//! the previous run persisted before the proxy area classified again, and
//! never empties the guest's enrolled tables; without a persisted set,
//! recovery classifies the guest's leases at start.

use vop_contracts::guest::{GuestServiceName, NdpObservation};
use vopnsensed::app::Mode;
use vopnsensed::areas::lifecycle::fakes::Harness;
use vopnsensed::areas::proxy_ca_cache::clients;
use vopnsensed::testkit::valid_config;

fn entries(h: &Harness, table: &str) -> Option<Vec<ipnet::IpNet>> {
    h.last_alias(table).map(|a| a.entries)
}

#[tokio::test]
async fn fail_closed_outage_blocks_the_enrolled_clients_and_restores_them() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    let cfg = valid_config();
    let op = h
        .activate(&dir.path().join("root"), cfg.clone())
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
    let fwd = ctx.areas.lifecycle.last_enrolled().expect("forwarded");
    assert_eq!(fwd.all(), vec![v4, v6]);

    // A runtime started after the set was computed (restart, or a
    // controller that comes up into an already-failed guest) gets it too.
    vopnsensed::areas::lifecycle::recovery::start(&ctx, &cfg, false)
        .await
        .expect("recovery restarted");
    assert!(!ctx.areas.lifecycle.owns_enrolled_tables());

    h.fakes.guest.set_service(GuestServiceName::Squid, false);
    assert!(
        h.until(20, |h| entries(h, "vop_inspect_down4") == Some(vec![v4])
            && entries(h, "vop_inspect_down6") == Some(vec![v6]))
            .await,
        "{:?}",
        h.fakes.guest.aliases()
    );
    assert!(
        h.until(10, |h| h
            .fakes
            .guest
            .killed()
            .iter()
            .any(|k| k.addrs.contains(&v4) && k.addrs.contains(&v6)))
            .await,
        "{:?}",
        h.fakes.guest.killed()
    );
    assert!(ctx.areas.lifecycle.owns_enrolled_tables());
    assert!(
        h.until(10, |h| h.ctx().state.inputs().failure.is_some_and(|f| f
            .policy
            == vop_domain::policy::FailurePolicy::FailClosed))
            .await
    );
    // Fail-closed keeps the rdr tables: the enrolled tables still hold the
    // client.
    assert_eq!(entries(&h, "vop_enrolled4"), Some(vec![v4]));
    assert_eq!(entries(&h, "vop_enrolled6"), Some(vec![v6]));

    // An address learned during the outage: the proxy area holds its own
    // push back but forwards the set, and recovery blocks it.
    let pushes = h.fakes.guest.aliases().len();
    let late_addr: std::net::Ipv6Addr = "fd00::beef".parse().expect("addr");
    let late = ipnet::IpNet::V6(ipnet::Ipv6Net::from(late_addr));
    ctx.areas.proxy_ca_cache.ingest_ndp(&[NdpObservation {
        network: "LAN".into(),
        address: late_addr,
        mac: "02:00:00:00:00:01".parse().expect("mac"),
        seen_at: ctx.clock.now(),
    }]);
    let m = clients::refresh_tables(&ctx).await.expect("refresh");
    assert!(m.contains("held back"), "{m}");
    assert!(
        h.until(10, |h| entries(h, "vop_inspect_down6")
            .is_some_and(|e| e.contains(&v6) && e.contains(&late)))
            .await,
        "{:?}",
        h.fakes.guest.aliases()
    );
    // Recovery (the only writer now) also keeps the rdr table current.
    assert!(
        h.fakes.guest.aliases()[pushes..]
            .iter()
            .any(|a| a.name == "vop_enrolled6" && a.entries.contains(&late)),
        "{:?}",
        &h.fakes.guest.aliases()[pushes..]
    );

    // Inspection verifies again: block tables emptied, enrolled tables
    // restored with the current set, ownership handed back.
    h.fakes.guest.set_service(GuestServiceName::Squid, true);
    assert!(
        h.until(20, |h| entries(h, "vop_inspect_down4") == Some(vec![])
            && entries(h, "vop_inspect_down6") == Some(vec![])
            && !clients::recovery_owns_tables(h.ctx()))
            .await,
        "{:?}",
        h.fakes.guest.aliases()
    );
    assert_eq!(entries(&h, "vop_enrolled4"), Some(vec![v4]));
    assert!(
        h.until(10, |h| entries(h, "vop_enrolled6")
            .is_some_and(|e| e.contains(&v6) && e.contains(&late)))
            .await,
        "{:?}",
        h.fakes.guest.aliases()
    );
    // The held-back proxy push resumes.
    let m = clients::refresh_tables(&ctx).await.expect("refresh");
    assert!(
        m.contains("interception tables pushed (1 IPv4, 2 IPv6)"),
        "{m}"
    );
    ctx.areas.lifecycle.stop();
}

/// Updates of `vop_enrolled4/6` after `from` that empty them.
fn emptied(h: &Harness, from: usize) -> Vec<String> {
    h.fakes.guest.aliases()[from..]
        .iter()
        .filter(|a| a.name.starts_with("vop_enrolled") && a.entries.is_empty())
        .map(|a| a.name.clone())
        .collect()
}

#[tokio::test]
async fn a_restarted_controller_blocks_the_persisted_enrolled_set_at_once() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    let cfg = valid_config();
    let op = h
        .activate(&dir.path().join("root"), cfg.clone())
        .await
        .expect("activate");
    assert_eq!(
        op.state,
        vop_domain::operation::OperationState::Succeeded,
        "{op:?}"
    );
    let ctx = h.ctx().clone();
    let (v4, v6) = h.enroll_client().await.expect("enroll");

    // Controller restart into an already-failed guest (the VM keeps
    // running, Squid is down): nothing in memory, the proxy area has not
    // classified yet. The IPv6 address was learned from NDP only, so it can
    // only come from the set the previous run persisted.
    h.forget_process_state();
    assert!(ctx.areas.lifecycle.last_enrolled().is_none());
    h.fakes.guest.set_service(GuestServiceName::Squid, false);
    let from = h.fakes.guest.aliases().len();
    vopnsensed::areas::lifecycle::start(ctx.clone()).await;
    assert!(
        h.until(10, |h| h
            .ctx()
            .areas
            .lifecycle
            .last_enrolled()
            .map(|s| s.all())
            == Some(vec![v4, v6]))
            .await,
        "loaded from lifecycle.json"
    );
    // The proxy area's first classification of this run holds no guest
    // observation yet (no lease read, no NDP entry): it does not replace
    // the set with its empty result.
    let _ = clients::refresh_tables(&ctx).await;
    assert_eq!(
        ctx.areas.lifecycle.last_enrolled().map(|s| s.all()),
        Some(vec![v4, v6])
    );
    assert!(
        h.until(20, |h| entries(h, "vop_inspect_down4") == Some(vec![v4])
            && entries(h, "vop_inspect_down6") == Some(vec![v6]))
            .await,
        "{:?}",
        h.fakes.guest.aliases()
    );
    assert!(
        emptied(&h, from).is_empty(),
        "{:?}",
        h.fakes.guest.aliases()
    );

    // Inspection verifies again: blocks lifted, the guest's enrolled
    // tables never emptied.
    h.fakes.guest.set_service(GuestServiceName::Squid, true);
    assert!(
        h.until(20, |h| entries(h, "vop_inspect_down4") == Some(vec![])
            && entries(h, "vop_inspect_down6") == Some(vec![])
            && !clients::recovery_owns_tables(h.ctx()))
            .await,
        "{:?}",
        h.fakes.guest.aliases()
    );
    assert!(
        emptied(&h, from).is_empty(),
        "{:?}",
        h.fakes.guest.aliases()
    );
    assert_eq!(entries(&h, "vop_enrolled4"), Some(vec![v4]));
    assert_eq!(entries(&h, "vop_enrolled6"), Some(vec![v6]));
    ctx.areas.lifecycle.stop();
}

#[tokio::test]
async fn a_controller_booting_into_a_failed_guest_never_empties_the_enrolled_tables() {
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
    let (v4, v6) = h.enroll_client().await.expect("enroll");

    // Controller restart with the VM off: the startup sequence boots it,
    // and the guest comes up with Squid down (an inspection outage entered
    // at boot marks every recovery table unknown and writes them all
    // before the links are raised).
    h.forget_process_state();
    let uuid = h.vm().expect("vm");
    h.app
        .hypervisor
        .set_state(uuid, vop_virt::DomainState::ShutOff);
    h.fakes.guest.set_service(GuestServiceName::Squid, false);
    let from = h.fakes.guest.aliases().len();
    vopnsensed::areas::lifecycle::start(ctx.clone()).await;
    assert!(
        h.until(30, |h| entries(h, "vop_inspect_down4") == Some(vec![v4])
            && entries(h, "vop_inspect_down6") == Some(vec![v6]))
            .await,
        "{:?}",
        h.fakes.guest.aliases()
    );
    assert!(
        h.until(10, |h| entries(h, "vop_enrolled4") == Some(vec![v4])
            && entries(h, "vop_enrolled6") == Some(vec![v6]))
            .await,
        "{:?}",
        h.fakes.guest.aliases()
    );
    assert!(
        emptied(&h, from).is_empty(),
        "{:?}",
        h.fakes.guest.aliases()
    );
    ctx.areas.lifecycle.stop();
}

#[tokio::test]
async fn without_a_persisted_set_recovery_classifies_the_guest_leases_at_start() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    let cfg = valid_config();
    let op = h
        .activate(&dir.path().join("root"), cfg.clone())
        .await
        .expect("activate");
    assert_eq!(
        op.state,
        vop_domain::operation::OperationState::Succeeded,
        "{op:?}"
    );
    let ctx = h.ctx().clone();
    let (v4, _) = h.enroll_client().await.expect("enroll");

    // A state directory written before the set was persisted (upgrade):
    // recovery reads the guest's leases itself before its first input.
    h.forget_process_state();
    ctx.areas
        .lifecycle
        .store(&ctx)
        .update(|p| p.enrolled = None)
        .expect("store");
    h.fakes.guest.set_service(GuestServiceName::Squid, false);
    vopnsensed::areas::lifecycle::start(ctx.clone()).await;
    assert!(
        h.until(10, |h| h
            .ctx()
            .areas
            .lifecycle
            .last_enrolled()
            .map(|s| s.all())
            == Some(vec![v4]))
            .await,
        "classified from the leases (NDP not seen yet in this run)"
    );
    assert_eq!(
        ctx.areas
            .lifecycle
            .store(&ctx)
            .load()
            .expect("load")
            .enrolled
            .map(|s| s.all()),
        Some(vec![v4])
    );
    assert!(
        h.until(20, |h| entries(h, "vop_inspect_down4") == Some(vec![v4]))
            .await,
        "{:?}",
        h.fakes.guest.aliases()
    );
    ctx.areas.lifecycle.stop();
}
