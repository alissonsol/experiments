//! Requirements: CFG-001, NET-010
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 424be7a7-2bbc-4c59-bde1-5ca635fe6bcf
//!
//! Unit tests of the diff classification and the planned steps.

use super::*;

fn d(path: &str, before: Option<&str>, after: Option<&str>) -> ConfigDiff {
    ConfigDiff {
        path: path.to_owned(),
        before: before.map(str::to_owned),
        after: after.map(str::to_owned),
    }
}

#[tokio::test]
async fn activation_cicap_requires_fresh_health_after_a_single_targeted_restart() {
    use crate::areas::config_security::testing::{RecordingPorts, healthy};
    use GuestServiceName::{CIcap, Clamd};
    let ports = Arc::new(RecordingPorts::default());
    let cx = StepCx::detached(vop_domain::ids::OperationId::new());
    let step = ActivationCicap {
        ports: ports.clone(),
        poll: std::time::Duration::ZERO,
    };
    ports.set_health(Ok(healthy(&[Clamd, CIcap])));
    step.run(&cx).await.expect("already healthy");
    assert_eq!(ports.calls(), ["guest-health"]);

    ports.reset();
    ports.set_health(Ok(healthy(&[Clamd])));
    let recover = async {
        while ports.rec.lock().applies.is_empty() {
            tokio::task::yield_now().await;
        }
        ports.set_health(Ok(healthy(&[Clamd, CIcap])));
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        tokio::join!(step.run(&cx), recover)
    })
    .await
    .expect("restart");
    result.expect("rechecked after restart");
    assert_eq!(
        ports.calls(),
        [
            "guest-health",
            "guest-health",
            "guest-reload",
            "guest-health"
        ]
    );
    assert_eq!(
        ports.rec.lock().applies,
        [ConfigApply {
            sections: vec![],
            reloads: vec![vop_malware::cicap_conf::cicap_reload()],
        }]
    );

    ports.reset();
    let mut bad = healthy(&[Clamd, CIcap]);
    bad.services[1].running = false;
    bad.services[1].detail = "unverified\nprocess".into();
    ports.set_health(Ok(bad));
    let err = step.run(&cx).await.expect_err("still down");
    assert!(err.0.contains("CIcap: unverifiedprocess"), "{err:?}");
    assert_eq!(ports.rec.lock().applies.len(), 1);
    ports.reset();
    ports.reject_once("guest-reload");
    assert!(
        step.run(&cx)
            .await
            .expect_err("rejected")
            .0
            .contains("restart failed")
    );
    ports.reset();
    ports.set_health(Ok(healthy(&[CIcap])));
    assert!(
        step.run(&cx)
            .await
            .expect_err("missing scanner")
            .0
            .contains("Clamd")
    );
    let mut bad = healthy(&[Clamd]);
    bad.pf_enabled = false;
    ports.set_health(Ok(bad));
    assert!(step.run(&cx).await.expect_err("pf").0.contains("pf"));
    assert!(ports.rec.lock().applies.is_empty());
}

#[test]
fn only_the_opted_in_host_depends_on_the_untagged_lan_prefix_and_gateway() {
    let mut cfg = crate::testkit::valid_config();
    let client = d("lan.host_ipv4", None, Some("192.168.1.2"));
    assert!(stages_for_target(&[client], &cfg).host);
    for field in ["lan.untagged.v4", "lan.untagged.gw4"] {
        let diff = [d(field, Some("a"), Some("b"))];
        cfg.lan.host_ipv4 = None;
        assert!(!stages_for_target(&diff, &cfg).host);
        cfg.lan.host_ipv4 = Some("192.168.1.2".parse().expect("address"));
        assert!(stages_for_target(&diff, &cfg).host);
    }
}

#[tokio::test]
async fn a_rejected_ubuntu_lan_client_change_restores_the_previous_topology() {
    use crate::areas::config_security::testing::Harness;
    use vop_domain::operation::OperationState;

    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    let mut cfg = crate::testkit::valid_config();
    let (_, initial) = h.apply(cfg.clone()).await;
    assert_eq!(initial.state, OperationState::Succeeded, "{initial:?}");
    h.ports.reset();

    let address = "192.168.1.2".parse().expect("address");
    cfg.lan.host_ipv4 = Some(address);
    let (revision, op) = h.apply(cfg.clone()).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let prev = h.ports.rec.lock().topologies.clone();
    assert_eq!(prev.len(), 1);
    assert_eq!(prev[0].host_client.expect("client").address, address);

    h.ports.reset();
    h.ports.fail_once("host-topology");
    cfg.lan.host_ipv4 = None;
    let (_, failed) = h.apply(cfg).await;
    assert_ne!(failed.state, OperationState::Succeeded, "{failed:?}");
    assert_eq!(
        h.ports.calls(),
        ["capture-host-network", "host-topology", "host-topology"]
    );
    assert_eq!(h.ports.rec.lock().topologies, prev);
    assert_eq!(
        h.ctx()
            .config_txn
            .applied()
            .expect("lookup")
            .expect("revision")
            .0,
        revision
    );
}

#[test]
fn diffs_map_to_stages() {
    assert_eq!(stages(&[]), Stages::default());
    let s = stages(&[d("dns.local_domain", Some("a"), Some("b"))]);
    assert_eq!(
        (s.host, s.vm, s.guest, s.guest_impact),
        (false, false, true, Some(ImpactKind::Reload))
    );
    let s = stages(&[
        d("lan.untagged", Some("null"), Some("{}")),
        d("dns.dot", None, None),
    ]);
    assert!(s.host && s.guest);
    assert_eq!(s.guest_impact, Some(ImpactKind::BriefInterruption));
    let s = stages(&[d("lan.untagged.v4", Some("a"), Some("b"))]);
    assert!(!s.host && s.guest);
    let s = stages(&[d("resources.memory", Some("1"), Some("2"))]);
    assert_eq!((s.host, s.vm, s.guest), (false, true, false));
    let s = stages(&[d("resources.cache_disk", Some("1"), Some("0"))]);
    assert_eq!(
        (s.host, s.vm, s.guest, s.guest_impact),
        (false, true, true, Some(ImpactKind::Reload))
    );
    let s = stages(&[
        d("vlans", None, Some("[]")),
        d("interfaces.wan", None, None),
    ]);
    assert_eq!(s.guest_impact, Some(ImpactKind::ForwardingInterruption));
    let s = stages(&[d("wan.mac", None, Some("52:54:00:00:00:01"))]);
    assert_eq!((s.host, s.vm, s.guest), (false, true, true));
    assert!(!stages(&[d("wan.mtu", None, None)]).vm);
    let s = stages(&[d("wan.mode4", None, None)]);
    assert_eq!(s.guest_impact, Some(ImpactKind::BriefInterruption));
    assert_eq!(
        stages(&[d("ids.mode", Some("ids"), Some("ips"))]).guest_impact,
        Some(ImpactKind::BriefInterruption)
    );
    assert_eq!(
        stages(&[d("ids.sources", None, None)]).guest_impact,
        Some(ImpactKind::Reload)
    );
    assert_eq!(
        stages(&[d("telemetry.retention_days", None, None)]),
        Stages::default()
    );
}

/// Removing the cache disk puts the store on the system disk: the size of
/// the old disk would fill it.
#[test]
fn the_store_fits_the_disks_of_the_rendered_configuration() {
    use vop_domain::Bytes;
    let mut cfg = DesiredConfig::default();
    cfg.resources.system_disk = Bytes::from_gib(40);
    cfg.resources.cache_disk = Bytes::from_gib(100);
    assert_eq!(store_limit_mb(&cfg, None), 10 * 1024);
    assert_eq!(store_limit_mb(&cfg, Some(Bytes::from_gib(100))), 80 * 1024);
    assert_eq!(store_limit_mb(&cfg, Some(Bytes::from_gib(90))), 71 * 1024);
    cfg.resources.cache_disk = Bytes::ZERO;
    assert_eq!(store_limit_mb(&cfg, Some(Bytes::from_gib(100))), 10 * 1024);
}

#[test]
fn the_management_network_is_fixed_while_active() {
    let mgmt = [d("mgmt.v4", Some("a"), Some("b"))];
    let other = [d("dns.dot", None, None)];
    assert!(refuse_active_mgmt_change(false, &mgmt).is_ok());
    assert!(refuse_active_mgmt_change(true, &other).is_ok());
    let e = refuse_active_mgmt_change(true, &mgmt).expect_err("refused");
    assert_eq!(
        e.code,
        vop_contracts::errors::ApiErrorCode::ValidationFailed
    );
}

#[test]
fn planned_steps_follow_the_stages() {
    let all = Stages {
        host: true,
        vm: true,
        guest: true,
        guest_impact: Some(ImpactKind::ForwardingInterruption),
    };
    let steps = plan_steps(all, 3, &["note one".to_owned()], &PlannedReloads::default());
    let names: Vec<&str> = steps.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "host-topology",
            "vm-definition",
            "guest-config",
            "guest-files",
            "service-reloads",
            "enrollment-aliases",
            "fallback-profile",
            "verify"
        ]
    );
    assert!(steps[0].privileged);
    assert!(steps[2].description.contains("note one"));
    assert_eq!(steps[2].expected_interruption_ms, Some(10_000));
    let brief = Stages {
        guest: true,
        guest_impact: Some(ImpactKind::BriefInterruption),
        ..Stages::default()
    };
    let none = PlannedReloads::default();
    assert_eq!(
        plan_steps(brief, 1, &[], &none)[0].expected_interruption_ms,
        Some(3_000)
    );
    let record = plan_steps(Stages::default(), 1, &[], &none);
    assert_eq!(record.len(), 1);
    assert_eq!(record[0].name, "record");
    assert!(plan_steps(Stages::default(), 0, &[], &none).is_empty());

    // The reloads that will run set the impact (a LAN reconfigure
    // interrupts forwarding) and are listed.
    let reload_only = Stages {
        guest: true,
        guest_impact: Some(ImpactKind::Reload),
        ..Stages::default()
    };
    let planned = PlannedReloads {
        commands: vec!["interface reconfigure lan".into()],
        impact: Some(ImpactKind::ForwardingInterruption),
    };
    let steps = plan_steps(reload_only, 1, &[], &planned);
    let reload = steps
        .iter()
        .find(|s| s.name == "service-reloads")
        .expect("reloads");
    assert_eq!(reload.impact, ImpactKind::ForwardingInterruption);
    assert!(reload.description.contains("interface reconfigure lan"));
    assert_eq!(steps[0].impact, ImpactKind::ForwardingInterruption);
    let nothing = PlannedReloads {
        commands: vec![],
        impact: Some(ImpactKind::None),
    };
    let steps = plan_steps(reload_only, 1, &[], &nothing);
    let reload = steps
        .iter()
        .find(|s| s.name == "service-reloads")
        .expect("reloads");
    assert_eq!(
        (reload.impact, reload.description.as_str()),
        (ImpactKind::None, "no guest service needs a reload")
    );
}

#[test]
fn reload_impact_follows_the_interfaces_and_ids_mode() {
    let cfg = crate::testkit::valid_config();
    let map = InterfaceMap::assign(&cfg, None).expect("map");
    let a = |svc: &str, act: &str, args: &[&str]| ConfigctlAction::new(svc, act, args);
    assert_eq!(reload_impact(&[], &map, IdsMode::Ids), ImpactKind::None);
    assert_eq!(
        reload_impact(&[a("filter", "reload", &[])], &map, IdsMode::Ids),
        ImpactKind::Reload
    );
    assert_eq!(
        reload_impact(
            &[a("interface", "reconfigure", &[&map.wan.key])],
            &map,
            IdsMode::Ids
        ),
        ImpactKind::ForwardingInterruption
    );
    assert_eq!(
        reload_impact(
            &[a("interface", "reconfigure", &[&map.mgmt.key])],
            &map,
            IdsMode::Ids
        ),
        ImpactKind::BriefInterruption
    );
    assert_eq!(
        reload_impact(
            &[a("interface", "routes", &["configure"])],
            &map,
            IdsMode::Ids
        ),
        ImpactKind::BriefInterruption
    );
    assert_eq!(
        reload_impact(&[a("ids", "restart", &[])], &map, IdsMode::Ids),
        ImpactKind::Reload
    );
    assert_eq!(
        reload_impact(&[a("ids", "restart", &[])], &map, IdsMode::Ips),
        ImpactKind::BriefInterruption
    );
    let p = PlannedReloads::of(&[a("ids", "restart", &[])], &map, IdsMode::Ips);
    assert_eq!(p.commands, ["configctl ids restart"]);
}

#[test]
fn failed_applies_name_the_failed_reloads() {
    let r = ConfigApplyResult {
        applied: false,
        backup: String::new(),
        reloads: vec![vop_contracts::guest::ReloadResult {
            action: "filter reload".into(),
            ok: false,
            detail: "exit 1".into(),
        }],
        rolled_back: false,
    };
    let e = check_apply("service reload", &r).expect_err("failed");
    assert_eq!(
        e.to_string(),
        "service reload failed: filter reload (exit 1)"
    );
}

#[tokio::test]
async fn a_dropped_context_is_unavailable() {
    let p = VopPipeline::new(Weak::new());
    let cfg = crate::testkit::valid_config();
    let e = p
        .plan(PlanInput {
            draft: RevisionId(1),
            applied: None,
            proposed: &cfg,
            diff: &[],
        })
        .await
        .expect_err("gone");
    assert_eq!(e.code, ApiErrorCode::ServiceUnavailable);
}

#[test]
fn render_failures_are_validation_errors() {
    let e = render_error(&render::RenderFailure {
        producer: "firewall",
        reason: "bad".into(),
    });
    assert_eq!(e.code, ApiErrorCode::ValidationFailed);
}

#[test]
fn verification_requires_clamd_and_c_icap_when_their_models_are_delivered() {
    let mut cfg = crate::testkit::valid_config();
    let facts = render::RenderFacts {
        caps: vop_opnsense::compat::lookup(DEFAULT_SERIES).expect("caps"),
        webgui_certref: render::DEFAULT_WEBGUI_CERTREF.to_owned(),
        ca_refid: None,
        pppoe_password: None,
        host_nics: None,
        cache_dir_mb: None,
        ids: render::IdsSnapshot::default(),
        hyperscan: Some(false),
        delegated_v6: None,
        now: UtcTimestamp::from_millis(1_800_000_000_000),
    };
    let plain = render::render(RevisionId(1), &cfg, &facts, None, None).expect("render");
    let req = required_services(&plain, Scope::All);
    assert!(!req.contains(&GuestServiceName::Clamd) && !req.contains(&GuestServiceName::CIcap));

    cfg.av.approved_limits = Some(vop_domain::config::AvLimits::proposal(
        vop_domain::units::Bytes(64 << 20),
    ));
    let av = render::render(RevisionId(2), &cfg, &facts, None, None).expect("render");
    let req = required_services(&av, Scope::All);
    assert!(
        req.contains(&GuestServiceName::Clamd) && req.contains(&GuestServiceName::CIcap),
        "{req:?}"
    );
    // IDS-only and proxy-only refreshes do not touch the antivirus.
    for scope in [Scope::Ids, Scope::Proxy] {
        let req = required_services(&av, scope);
        assert!(
            !req.contains(&GuestServiceName::Clamd),
            "{scope:?}: {req:?}"
        );
    }
}
