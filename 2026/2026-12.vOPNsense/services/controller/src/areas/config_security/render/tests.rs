//! Requirements: CFG-001, SEC-004, FLT-003
//!
//! Unit tests of the revision renderer: producer gating and notes, IDS
//! files with the payload drop policy, exception outcomes, digests and
//! failures.

use super::*;
use crate::testkit::valid_config;
use vop_domain::config::{AvLimits, WanMode};
use vop_domain::ids::ExceptionId;
use vop_domain::policy::{ControlKind, ExceptionScope};
use vop_domain::secret::SecretRef;
use vop_domain::units::Bytes;
use vop_filtering::inventory::PolicyAction;
use vop_filtering::rules::parse_rules;

const RULES: &str = "\
alert tcp any any -> any 80 (msg:\"ET TEST one\"; sid:2000001; rev:1; classtype:trojan-activity;)
alert tcp any any -> any 443 (msg:\"ET TEST two\"; sid:2000002; rev:3; classtype:policy-violation;)
";

fn now() -> UtcTimestamp {
    UtcTimestamp::from_millis(1_800_000_000_000)
}

fn facts() -> RenderFacts {
    RenderFacts {
        caps: vop_opnsense::compat::lookup("26.7").expect("caps"),
        webgui_certref: DEFAULT_WEBGUI_CERTREF.to_owned(),
        ca_refid: None,
        pppoe_password: None,
        host_nics: HostNics::new("enp1s0", "enp2s0").ok(),
        cache_dir_mb: None,
        ids: IdsSnapshot::default(),
        now: now(),
    }
}

fn with_rules(f: &mut RenderFacts) {
    let file = parse_rules(RULES, "emerging-test.rules");
    f.ids.inventory = Some(Inventory::from_rule_files(std::slice::from_ref(&file), now()));
    f.ids.rules = file.rules.clone();
}

fn exception(scope: ExceptionScope, value: &str) -> Exception {
    Exception {
        id: ExceptionId::new(),
        scope,
        control: ControlKind::IdsRule,
        value: value.to_owned(),
        author: "operator".into(),
        created_at: now(),
        expires_at: None,
        reason: "test".into(),
        outcome: None,
    }
}

#[test]
fn producers_are_gated_by_their_facts() {
    let mut f = facts();
    f.host_nics = None;
    let r = render(RevisionId(1), &valid_config(), &f, None, None).expect("render");
    assert!(r.host_spec.is_none());
    assert!(r.files.is_empty());
    for n in ["host topology not rendered", "cache include not rendered", "IDS policy not rendered"] {
        assert!(r.notes.iter().any(|x| x.starts_with(n)), "{n}: {:?}", r.notes);
    }
    assert!(r.sections.get("OPNsense/IDS").is_none());
    assert!(r.file_targets().is_empty());
    let body = r.sections_apply(None).expect("apply");
    assert!(body.reloads.is_empty() && !body.sections.is_empty());
    assert_eq!(r.reload_apply().sections.len(), 0);
    assert!(!r.restore_apply().expect("restore").reloads.is_empty());
    let again = render(RevisionId(1), &valid_config(), &f, Some(&r.map), Some(&r.map)).expect("render");
    assert_eq!(again.sections_digest(), r.sections_digest());
    assert_eq!(again.files_digest(), r.files_digest());
    assert!(r.sections_apply(Some(&r.sections.extra_fingerprint())).is_ok());
}

#[test]
fn approved_exclusions_without_a_ca_render_the_rules_but_no_proxy_model() {
    let mut cfg = valid_config();
    cfg.exclusions.version = "2026.12".into();
    cfg.exclusions.approved_at = Some(now());
    cfg.exclusions.approved_by = Some("operator".into());
    let r = render(RevisionId(2), &cfg, &facts(), None, None).expect("render");
    assert!(r.notes.iter().any(|n| n.starts_with("proxy model not rendered")), "{:?}", r.notes);
    assert!(r.file_targets().contains(&GuestFileTarget::SquidVopInclude));
}

#[test]
fn pppoe_without_a_password_fails_the_config_producer() {
    let mut cfg = valid_config();
    cfg.wan.mode4 = WanMode::Pppoe {
        user: "u".into(),
        secret: SecretRef::new("pppoe-wan"),
        service: None,
    };
    let e = render(RevisionId(3), &cfg, &facts(), None, None).expect_err("password");
    assert_eq!(e.producer, "config.xml");
    assert!(e.to_string().contains("config.xml"), "{e}");
    let mut f = facts();
    f.pppoe_password = Some(Secret::new("pw".into()));
    assert!(render(RevisionId(3), &cfg, &f, None, None).is_ok());
}

#[test]
fn ids_files_carry_the_payload_drop_policy_and_exception_outcomes() {
    let mut cfg = valid_config();
    cfg.ids.mode = vop_domain::config::IdsMode::Ips;
    cfg.av.approved_limits = Some(AvLimits::proposal(Bytes(1 << 30)));
    let mut f = facts();
    with_rules(&mut f);
    let inv = f.ids.inventory.clone().expect("inv");
    let key = inv.rules[0].key();
    f.ids.policy.push(RulePolicyRecord {
        source: key.source.clone(),
        sid: key.sid,
        rev: inv.rules[0].rev,
        reviewed: true,
        action: PolicyAction::Drop,
        approved_by: Some("operator".into()),
        approved_at: Some(now()),
        scope: Some("network,payload".into()),
    });
    let client = ClientId::new();
    f.ids.client_addrs.insert(client, vec!["192.168.20.50".parse().expect("ip")]);
    let ok = exception(ExceptionScope::Client { client_id: client }, "sid:2000002");
    let unknown_client = exception(ExceptionScope::Client { client_id: ClientId::new() }, "sid:2000002");
    f.ids.exceptions = vec![ok.clone(), unknown_client.clone()];
    let r = render(RevisionId(4), &cfg, &f, None, None).expect("render");
    let targets = r.file_targets();
    assert!(targets.contains(&GuestFileTarget::IcapdDropPolicy), "{targets:?}");
    let policy = r
        .files
        .iter()
        .find(|x| x.target == GuestFileTarget::IcapdDropPolicy)
        .map(|x| String::from_utf8_lossy(&x.content).into_owned())
        .expect("policy");
    let v: serde_json::Value = serde_json::from_str(&policy).expect("json");
    assert_eq!(v["drop"][0]["sid"], 2_000_001, "{policy}");
    assert_eq!(v["sid_sources"]["2000002"], "et_open");
    assert!(r.exception_outcomes[&ok.id.to_string()].len() > 0);
    assert!(r.exception_outcomes[&unknown_client.id.to_string()].starts_with("rejected:"), "{:?}", r.exception_outcomes);
    assert!(r.sections.reloads.iter().any(|a| a.service == "ids"));

    // Without the rule texts only the threshold file is written.
    f.ids.rules.clear();
    let r = render(RevisionId(4), &cfg, &f, None, None).expect("render");
    assert_eq!(r.file_targets().into_iter().collect::<Vec<_>>(), [GuestFileTarget::SuricataThreshold]);
    // Without approved AV limits neither.
    cfg.av.approved_limits = None;
    let r = render(RevisionId(4), &cfg, &f, None, None).expect("render");
    assert!(r.notes.iter().any(|n| n.starts_with("payload suricata not rendered")), "{:?}", r.notes);
}

#[test]
fn failures_name_their_producer() {
    let e = fail("x", "boom");
    assert_eq!((e.producer, e.reason.as_str()), ("x", "boom"));
}
