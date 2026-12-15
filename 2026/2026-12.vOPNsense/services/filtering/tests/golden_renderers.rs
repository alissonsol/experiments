//! Requirements: SEC-001, SEC-002, SEC-003, SEC-004, SEC-005, LOG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42577452-df67-4de2-8bb6-d8475369f464
//!
//! Golden tests for every rendered artifact (OPNsense IDS section,
//! threshold.config, suricata-payload.yaml, vop-payload.rules) plus
//! semantic assertions on the parsed-back output.

mod common;

use common::{fixture, golden, repo_fixture, ts, xml_leaves, yaml_paths};
use std::collections::BTreeSet;
use vop_domain::config::{AvLimits, IdsMode, RuleSource};
use vop_domain::ids::{ClientId, ExceptionId};
use vop_domain::policy::{ControlKind, Exception, ExceptionScope};
use vop_domain::units::Bytes;
use vop_filtering::approvals::{PolicyContext, PolicyDecisions, PolicyScope, decide_all};
use vop_filtering::exceptions::{CompiledExceptions, compile, render_threshold_config};
use vop_filtering::ids_policy::{IdsPolicyInputs, OPNSENSE_IDS_MODEL_VERSION, render_ids_section};
use vop_filtering::inventory::{Inventory, PolicyAction, RuleKey, RulePolicyRecord};
use vop_filtering::net::Cidr;
use vop_filtering::payload_suricata::{
    PayloadSuricataInputs, render_payload_rules, render_payload_yaml,
};
use vop_filtering::rules::{ParsedRule, RuleFile, RuleOrigin, parse_rules};

fn rule_files() -> Vec<RuleFile> {
    vec![
        parse_rules(
            &fixture("rules/emerging-sample.rules"),
            "emerging-sample.rules",
        ),
        parse_rules(
            &fixture("rules/abuse.ch.sslblacklist.rules"),
            "abuse.ch.sslblacklist.rules",
        ),
        parse_rules(
            &fixture("rules/abuse.ch.urlhaus.rules"),
            "abuse.ch.urlhaus.rules",
        ),
        parse_rules(
            &fixture("rules/abuse.ch.threatfox.rules"),
            "abuse.ch.threatfox.rules",
        ),
        parse_rules(&repo_fixture("suricata/vop-test.rules"), "vop-test.rules"),
    ]
}

fn home_net() -> Vec<Cidr> {
    ["192.168.1.0/24", "192.168.20.0/24", "2001:db8:20::/64"]
        .iter()
        .map(|s| s.parse().expect("cidr"))
        .collect()
}

fn approve(inv: &Inventory, source: RuleOrigin, sid: u32, scope: &str) -> RulePolicyRecord {
    let rule = inv
        .get(&RuleKey::new(source, sid))
        .expect("rule in inventory");
    RulePolicyRecord {
        reviewed: true,
        action: PolicyAction::Drop,
        approved_by: Some("operator".into()),
        approved_at: Some(ts()),
        scope: Some(scope.into()),
        ..RulePolicyRecord::unreviewed(rule)
    }
}

fn exception(id: &str, scope: ExceptionScope, value: &str, reason: &str) -> Exception {
    Exception {
        id: ExceptionId::from_uuid(id.parse().expect("uuid")),
        scope,
        control: ControlKind::IdsRule,
        value: value.into(),
        author: "operator".into(),
        created_at: ts(),
        expires_at: None,
        reason: reason.into(),
        outcome: None,
    }
}

struct World {
    inv: Inventory,
    policy: Vec<RulePolicyRecord>,
    exceptions: CompiledExceptions,
    client: ClientId,
}

fn world() -> World {
    let inv = Inventory::from_rule_files(&rule_files(), ts());
    let policy = vec![
        approve(&inv, RuleOrigin::EtOpen, 2024218, "all"),
        approve(&inv, RuleOrigin::AbuseChSslbl, 902200301, "network"),
        approve(&inv, RuleOrigin::VopTest, 9900011, "payload"),
        approve(&inv, RuleOrigin::VopTest, 9900001, "all"),
    ];
    let client = ClientId::from_uuid(
        "6f1c2c7e-0000-4000-8000-000000000001"
            .parse()
            .expect("uuid"),
    );
    let list = vec![
        exception(
            "00000000-0000-4000-8000-0000000000a1",
            ExceptionScope::Network {
                cidr: "192.168.20.0/24".parse().expect("net"),
            },
            "sid:2013028",
            "build hosts use curl",
        ),
        exception(
            "00000000-0000-4000-8000-0000000000a2",
            ExceptionScope::Ip {
                addr: "203.0.113.10".parse().expect("ip"),
            },
            "et_open:sid:2023883@by_dst",
            "internal resolver test target",
        ),
        exception(
            "00000000-0000-4000-8000-0000000000a3",
            ExceptionScope::Client { client_id: client },
            "sid:2035000",
            "lab device",
        ),
        exception(
            "00000000-0000-4000-8000-0000000000a4",
            ExceptionScope::Network {
                cidr: "::/0".parse().expect("net"),
            },
            "disable:sid:9900029",
            "marker 9 reserved for the soak test",
        ),
        exception(
            "00000000-0000-4000-8000-0000000000a5",
            ExceptionScope::Network {
                cidr: "0.0.0.0/0".parse().expect("net"),
            },
            "sid:2013028;limit=1/3600",
            "curl alerts are noisy everywhere; keep one per hour per host",
        ),
    ];
    let exceptions = compile(&list, ts(), &inv, &|c| {
        if *c == client {
            vec![
                "192.168.1.50".parse().expect("ip"),
                "2001:db8:20::50".parse().expect("ip"),
            ]
        } else {
            vec![]
        }
    });
    assert!(exceptions.rejected.is_empty(), "{:?}", exceptions.rejected);
    World {
        inv,
        policy,
        exceptions,
        client,
    }
}

fn decisions(w: &World, mode: IdsMode, scope: PolicyScope) -> PolicyDecisions {
    decide_all(
        &w.inv,
        &w.policy,
        PolicyContext { mode, scope },
        &w.exceptions.disabled,
    )
}

fn ids_inputs<'a>(w: &'a World, mode: IdsMode, d: &'a PolicyDecisions) -> IdsPolicyInputs<'a> {
    IdsPolicyInputs {
        mode,
        interfaces: vec!["wan".into(), "lan".into()],
        home_net: home_net(),
        hyperscan: true,
        sources: vec![
            RuleSource::EtOpen,
            RuleSource::AbuseChSslbl,
            RuleSource::AbuseChUrlhaus,
            RuleSource::AbuseChThreatfox,
        ],
        inventory: &w.inv,
        decisions: d,
        model_version: OPNSENSE_IDS_MODEL_VERSION.into(),
    }
}

#[test]
fn inventory_of_fixture_rules() {
    let w = world();
    let files = rule_files();
    assert!(
        files.iter().all(|f| f.errors.is_empty()),
        "{:?}",
        files.iter().map(|f| &f.errors).collect::<Vec<_>>()
    );
    let by_source = w.inv.counts_by_source();
    assert_eq!(by_source.get("et_open"), Some(&6));
    assert_eq!(by_source.get("abuse_ch_sslbl"), Some(&1));
    assert_eq!(by_source.get("abuse_ch_urlhaus"), Some(&1));
    assert_eq!(by_source.get("abuse_ch_threatfox"), Some(&1));
    assert_eq!(by_source.get("vop_test"), Some(&27));
    assert_eq!(w.inv.counts_by_classtype().get("misc-activity"), Some(&28));
    let vop = &files[4];
    assert!(vop.rules.iter().all(|(o, r)| *o == RuleOrigin::VopTest
        && r.enabled
        && r.metadata_value("vopnsense_test").is_some()));
    let sids: BTreeSet<u32> = vop.rules.iter().map(|(_, r)| r.sid).collect();
    assert_eq!(sids.len(), 27);
    assert!(sids.iter().all(|s| (9_900_001..=9_900_099).contains(s)));
    assert_eq!(w.exceptions.applied.len(), 5);
    let _ = w.client;
}

#[test]
fn ids_section_ips_golden_and_semantics() {
    let w = world();
    let d = decisions(&w, IdsMode::Ips, PolicyScope::Network);
    let section = render_ids_section(&ids_inputs(&w, IdsMode::Ips, &d)).expect("render");
    assert_eq!(section.xpath, "OPNsense/IDS");
    section.validate().expect("owned xpath, single element");
    golden("ids-section-ips.xml", &section.xml);

    let leaves = xml_leaves(&section.xml).expect("well-formed");
    let one = |p: &str| {
        leaves
            .get(p)
            .and_then(|v| v.first())
            .cloned()
            .unwrap_or_default()
    };
    assert_eq!(one("IDS/general/mode"), "netmap");
    // 26.7 IDS model fields only (the model drops others; guestd's
    // model-defaults step then fails the apply closed).
    for path in leaves.keys() {
        if let Some(f) = path.strip_prefix("IDS/files/file/") {
            assert!(
                ["filename", "enabled"].contains(&f),
                "{path} is no 26.7 IDS field"
            );
        }
        if let Some(f) = path.strip_prefix("IDS/rules/rule/") {
            assert!(
                ["sid", "enabled", "action"].contains(&f),
                "{path} is no 26.7 IDS field"
            );
        }
        assert_ne!(path, "IDS/general/ips", "26.7 uses general/mode");
    }
    assert_eq!(one("IDS/general/interfaces"), "wan,lan");
    assert_eq!(one("IDS/general/MPMAlgo"), "hs");
    assert_eq!(one("IDS/general/promisc"), "1");
    assert_eq!(
        one("IDS/general/homenet"),
        "192.168.1.0/24,192.168.20.0/24,2001:db8:20::/64"
    );
    assert_eq!(one("IDS/general/LogPayload"), "0");
    let sids = &leaves["IDS/rules/rule/sid"];
    let actions = &leaves["IDS/rules/rule/action"];
    let enabled = &leaves["IDS/rules/rule/enabled"];
    let rows: Vec<(&str, &str, &str)> = sids
        .iter()
        .zip(actions)
        .zip(enabled)
        .map(|((s, a), e)| (s.as_str(), a.as_str(), e.as_str()))
        .collect();
    // Approved drop set only (network scope): 2024218 (all), 902200301 (network), 9900001 (all).
    // 2402000 ships as `drop` but is unreviewed: forced to alert.
    // 9900029 is disabled by an exception; 9900011 is payload-only.
    assert_eq!(
        rows,
        vec![
            ("2024218", "drop", "1"),
            ("2402000", "alert", "1"),
            ("9900001", "drop", "1"),
            ("9900029", "alert", "0"),
            ("902200301", "drop", "1"),
        ]
    );
    assert_eq!(
        actions.iter().filter(|a| *a == "drop").count(),
        d.drop_set().len()
    );
    let files = &leaves["IDS/files/file/filename"];
    assert!(files.contains(&"emerging-malware.rules".to_owned()));
    assert!(files.contains(&"abuse.ch.threatfox.rules".to_owned()));
    assert!(files.contains(&"abuse.ch.urlhaus.rules".to_owned()));
    assert!(files.contains(&"abuse.ch.sslblacklist.rules".to_owned()));
}

#[test]
fn ids_section_ids_mode_never_drops() {
    let w = world();
    let d = decisions(&w, IdsMode::Ids, PolicyScope::Network);
    assert!(d.drop_set().is_empty());
    let mut i = ids_inputs(&w, IdsMode::Ids, &d);
    i.hyperscan = false;
    i.sources = vec![RuleSource::EtOpen];
    let section = render_ids_section(&i).expect("render");
    golden("ids-section-ids.xml", &section.xml);
    let leaves = xml_leaves(&section.xml).expect("well-formed");
    assert_eq!(leaves["IDS/general/mode"], vec!["pcap".to_owned()]);
    assert_eq!(leaves["IDS/general/MPMAlgo"], vec!["ac".to_owned()]);
    assert!(!leaves["IDS/rules/rule/action"].iter().any(|a| a == "drop"));
    assert!(
        !leaves["IDS/files/file/filename"]
            .iter()
            .any(|f| f.starts_with("abuse.ch"))
    );
}

#[test]
fn threshold_config_golden_and_semantics() {
    let w = world();
    let text = render_threshold_config(&w.exceptions);
    golden("threshold.config", &text);
    let rules: Vec<&str> = text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .collect();
    assert_eq!(rules.len(), 5);
    for l in &rules {
        assert!(
            l.starts_with("suppress gen_id 1, sig_id ")
                || l.starts_with("threshold gen_id 1, sig_id "),
            "{l}"
        );
        assert!(
            !l.contains("sig_id 0") && !l.contains("/0\n") && !l.ends_with("/0"),
            "{l}"
        );
    }
    assert!(rules.contains(&"suppress gen_id 1, sig_id 2023883, track by_dst, ip 203.0.113.10/32"));
    assert!(
        rules.contains(
            &"suppress gen_id 1, sig_id 2035000, track by_either, ip 2001:db8:20::50/128"
        )
    );
    assert!(
        rules.contains(&"suppress gen_id 1, sig_id 2013028, track by_either, ip 192.168.20.0/24")
    );
    // The only threshold is the explicitly global one.
    let thresholds: Vec<&&str> = rules
        .iter()
        .filter(|l| l.starts_with("threshold"))
        .collect();
    assert_eq!(
        thresholds,
        vec![
            &"threshold gen_id 1, sig_id 2013028, type limit, track by_src, count 1, seconds 3600"
        ]
    );
    assert!(
        w.exceptions
            .applied
            .iter()
            .any(|a| a.outcome.contains("for every host"))
    );
    assert!(!text.contains("9900029"), "a disable is not a suppression");
    for a in &w.exceptions.applied {
        assert!(!a.outcome.is_empty());
    }
}

fn parsed_rules() -> Vec<(RuleOrigin, ParsedRule)> {
    rule_files().into_iter().flat_map(|f| f.rules).collect()
}

#[test]
fn payload_rules_golden_and_semantics() {
    let w = world();
    let d = decisions(&w, IdsMode::Ips, PolicyScope::Payload);
    let out = render_payload_rules(&w.inv, &d, &parsed_rules());
    golden("vop-payload.rules", &out.text);
    // 36 inventory rules − 1 commented ET rule − 1 disabled marker − 5 rules
    // the HTTP/1.1 replay cannot match (2× dns, smb, 2× tls).
    assert_eq!(out.disabled, 2);
    assert_eq!(out.unsupported_protocol, 5);
    assert_eq!(out.included, 29);
    // Payload scope drop set: 9900011 (payload), 9900001 (all); 2024218 (all)
    // is SMB and not replayed; 902200301 is network only.
    assert_eq!(out.drop_rules, 2);
    let reparsed = parse_rules(&out.text, "vop-payload.rules");
    assert!(reparsed.errors.is_empty(), "{:?}", reparsed.errors);
    assert_eq!(reparsed.rules.len(), 29);
    for (_, r) in &reparsed.rules {
        assert!(
            ["http", "tcp", "ip"].contains(&r.header.proto.as_str()),
            "sid {}",
            r.sid
        );
        assert_eq!(
            r.action.keyword(),
            "alert",
            "capture mode: every rule alerts"
        );
        assert_eq!(
            r.metadata.iter().filter(|(k, _)| k == "vop_action").count(),
            1
        );
        assert_eq!(
            r.metadata.iter().filter(|(k, _)| k == "vop_source").count(),
            1
        );
        let a = r.metadata_value("vop_action").expect("vop_action");
        let drop = [9900011, 9900001].contains(&r.sid);
        assert_eq!(a, if drop { "drop" } else { "alert" }, "sid {}", r.sid);
        assert!(r.metadata_value("vop_source").is_some());
    }
    let ids = decisions(&w, IdsMode::Ids, PolicyScope::Payload);
    assert_eq!(
        render_payload_rules(&w.inv, &ids, &parsed_rules()).drop_rules,
        0
    );
}

#[test]
fn payload_yaml_golden_and_semantics() {
    let w = world();
    let limits = AvLimits::proposal(Bytes::from_mib(768));
    let mut i = PayloadSuricataInputs::new(home_net(), Some(&limits), &w.inv.version);
    i.hyperscan = true;
    let yaml = render_payload_yaml(&i).expect("render");
    golden("suricata-payload.yaml", &yaml);
    assert!(yaml.starts_with("%YAML 1.1\n---\n"));
    assert!(!yaml.contains("{{") && !yaml.contains("}}"));
    let p = yaml_paths(&yaml);
    let one = |k: &str| {
        p.get(k)
            .and_then(|v| v.first())
            .cloned()
            .unwrap_or_else(|| panic!("missing {k}"))
    };
    let all = |k: &str| p.get(k).cloned().unwrap_or_else(|| panic!("missing {k}"));
    assert_eq!(
        one("vars.address-groups.HOME_NET"),
        "[192.168.1.0/24,192.168.20.0/24,2001:db8:20::/64]"
    );
    assert_eq!(one("vars.address-groups.EXTERNAL_NET"), "!$HOME_NET");
    assert_eq!(
        all("pcap.-.interface"),
        vec!["tap0".to_owned(), "default".to_owned()]
    );
    assert_eq!(one("host-mode"), "sniffer-only");
    let htp = "app-layer.protocols.http.libhtp.default-config";
    assert_eq!(one(&format!("{htp}.request-body-limit")), "0");
    assert_eq!(one(&format!("{htp}.response-body-limit")), "0");
    assert_eq!(
        one(&format!("{htp}.compression-bomb-limit")),
        (768 * Bytes::MIB).to_string()
    );
    assert_eq!(one(&format!("{htp}.decompression-time-limit")), "1000000");
    assert_eq!(
        one(&format!("{htp}.response-body-decompress-layer-limit")),
        "16"
    );
    assert_eq!(one("app-layer.protocols.http2.enabled"), "no");
    assert_eq!(one("stream.reassembly.depth"), "0");
    // Closed replay flows are logged at once (icapd waits at most 2 s).
    for proto in ["default", "tcp"] {
        assert_eq!(
            one(&format!("flow-timeouts.{proto}.closed")),
            "0",
            "{proto}"
        );
        assert_eq!(
            one(&format!("flow-timeouts.{proto}.emergency-closed")),
            "0",
            "{proto}"
        );
        let new: u32 = one(&format!("flow-timeouts.{proto}.new"))
            .parse()
            .expect("n");
        assert!(new <= 5, "{proto}");
    }
    let hash: u32 = one("flow.hash-size").parse().expect("hash-size");
    assert!(hash <= 4096);
    assert_eq!(one("flow.managers"), "1");
    assert!(
        all("outputs.-.eve-log.types.-")
            .iter()
            .filter(|t| *t == "flow")
            .count()
            == 2,
        "flow records on both eve outputs"
    );
    assert_eq!(
        all("outputs.-.eve-log.filetype"),
        vec!["unix_stream".to_owned(), "regular".to_owned()]
    );
    assert_eq!(
        all("outputs.-.eve-log.filename"),
        vec![
            "/var/run/vopnsense/payload-eve.sock".to_owned(),
            "/var/log/vopnsense/payload-suricata/eve.json".to_owned()
        ]
    );
    for k in [
        "payload",
        "payload-printable",
        "packet",
        "http-body",
        "http-body-printable",
    ] {
        let v = all(&format!("outputs.-.eve-log.types.-.alert.{k}"));
        assert_eq!(v, vec!["no".to_owned(), "no".to_owned()], "{k}");
    }
    assert_eq!(
        all("outputs.-.eve-log.types.-.alert.metadata"),
        vec!["yes".to_owned(), "yes".to_owned()]
    );
    assert_eq!(all("rule-files.-"), vec!["vop-payload.rules".to_owned()]);
    assert_eq!(one("mpm-algo"), "hs");
    assert_eq!(
        one("threshold-file"),
        "/usr/local/etc/vopnsense/payload-suricata/threshold.config"
    );
    assert_eq!(
        one("default-rule-path"),
        "/usr/local/etc/vopnsense/payload-suricata/rules"
    );
}
