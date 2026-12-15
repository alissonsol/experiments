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
    let s = stages(&[
        d("vlans", None, Some("[]")),
        d("interfaces.wan", None, None),
    ]);
    assert_eq!(s.guest_impact, Some(ImpactKind::ForwardingInterruption));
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
