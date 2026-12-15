//! Requirements: FLT-001, FLT-002, SEC-001, SEC-003, LOG-002, LOG-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 423a1310-74e0-4eb6-8af9-664758bebddb
//!
//! Realistic eve JSON samples from both Suricata instances, one per event
//! type, normalised into security events and flow records.

mod common;

use common::{fixture, ts};
use std::collections::BTreeSet;
use vop_contracts::guest::{StreamKind, StreamRecord, StreamSource};
use vop_domain::enrollment::FlowTreatment;
use vop_domain::ids::ClientId;
use vop_domain::security::{Action, Component, EventCategory, InspectionOutcome, Severity};
use vop_filtering::coverage::CoverageCounters;
use vop_filtering::events::eve::normalize_eve_line;
use vop_filtering::events::{
    Attribution, EveInstance, NoContext, Normalized, StaticContext, normalize_stream_record,
};
use vop_filtering::inventory::Inventory;
use vop_filtering::rules::parse_rules;

fn lines(name: &str) -> Vec<String> {
    fixture(name)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(str::to_owned)
        .collect()
}

fn inventory() -> Inventory {
    let files = vec![
        parse_rules(
            &fixture("rules/emerging-sample.rules"),
            "emerging-sample.rules",
        ),
        parse_rules(
            &fixture("rules/abuse.ch.sslblacklist.rules"),
            "abuse.ch.sslblacklist.rules",
        ),
    ];
    Inventory::from_rule_files(&files, ts())
}

#[test]
fn network_instance_events() {
    let client = ClientId::new();
    let ctx = StaticContext::from_inventory(&inventory()).with_client(
        "192.168.20.0/24".parse().expect("net"),
        Attribution {
            client_id: Some(client),
            treatment: Some(FlowTreatment::DirectRoute),
            vlan: Some(20),
            iface: None,
        },
    );
    let out: Vec<Normalized> = lines("eve/network.ndjson")
        .iter()
        .map(|l| normalize_eve_line(l, EveInstance::Network, ts(), &ctx).expect("normalize"))
        .collect();
    assert_eq!(out.len(), 9);

    // alert (IDS): alerted, never blocked.
    let e = out[0].event().expect("alert");
    assert!(matches!(out[0], Normalized::Security(_)));
    assert_eq!(
        (e.component, e.category),
        (Component::NetworkSuricata, EventCategory::RoutedIds)
    );
    assert_eq!(e.action, Action::Alerted);
    assert!(!e.action.is_blocking());
    assert_eq!(
        e.outcome,
        InspectionOutcome::Alerted {
            sid: 2013028,
            rev: 7
        }
    );
    assert_eq!(e.severity, Severity::Medium);
    assert_eq!(e.vlan, Some(20));
    assert_eq!(e.iface.as_deref(), Some("vtnet1"));
    assert_eq!(
        e.src.map(|s| s.to_string()).as_deref(),
        Some("192.168.20.15:51544")
    );
    assert_eq!(
        e.dst.map(|s| s.to_string()).as_deref(),
        Some("203.0.113.10:80")
    );
    assert_eq!(e.proto.as_deref(), Some("tcp"));
    assert_eq!(e.client_id, Some(client));
    assert_eq!(e.treatment, Some(FlowTreatment::DirectRoute));
    let rule = e.rule.as_ref().expect("rule");
    assert_eq!(
        (rule.source.as_str(), rule.sid, rule.rev),
        ("et_open", 2013028, 7)
    );
    assert_eq!(
        rule.classtype.as_deref(),
        Some("Attempted Information Leak")
    );
    assert_eq!(e.description, "ET POLICY curl User-Agent Outbound");
    assert_eq!(e.source_ts.as_millis(), ts().as_millis() + 123);
    assert_eq!(
        e.id.as_str(),
        format!(
            "eve-network:1846234567890123:alert:{}:2013028:0",
            ts().as_millis() + 123
        )
    );

    // alert (IPS blocked, IPv6, abuse.ch).
    let e = out[1].event().expect("blocked alert");
    assert_eq!(e.action, Action::Blocked);
    assert_eq!(
        e.outcome,
        InspectionOutcome::IpsBlocked {
            sid: 902200301,
            rev: 1
        }
    );
    assert_eq!(e.severity, Severity::High);
    assert_eq!(
        e.rule.as_ref().map(|r| r.source.as_str()),
        Some("abuse_ch_sslbl")
    );
    assert!(e.src.is_some_and(|s| s.is_ipv6()));
    assert_eq!(e.client_id, None);

    // drop carrying its alert: evidence of an enforcement, not a new block.
    assert!(matches!(out[2], Normalized::DropDetail(_)));
    let e = out[2].event().expect("drop");
    assert_eq!(e.action, Action::Blocked);
    assert_eq!(
        e.outcome,
        InspectionOutcome::IpsBlocked {
            sid: 2024218,
            rev: 3
        }
    );
    assert!(e.description.starts_with("dropped: ET EXPLOIT"));

    // anomaly.
    let e = out[3].event().expect("anomaly");
    assert_eq!(e.action, Action::Alerted);
    assert_eq!(e.vlan, Some(30));
    assert_eq!(e.description, "decode anomaly ipv4.trunc_pkt");
    assert!(e.rule.is_none());

    // http, tls, fileinfo are observations; no URL or query leaks (LOG-002).
    for (i, needle) in [
        (4, "HTTP GET example.com status 200"),
        (5, "TLS 1.3 sni www.example.org"),
        (6, "file setup.exe (104857 bytes, CLOSED)"),
    ] {
        assert!(matches!(out[i], Normalized::Observation(_)), "{i}");
        let e = out[i].event().expect("observation");
        assert_eq!(e.action, Action::Allowed);
        assert_eq!(e.severity, Severity::Info);
        assert_eq!(e.outcome, InspectionOutcome::NotApplicable);
        assert!(e.description.starts_with(needle), "{}", e.description);
        assert!(!e.description.contains("SECRET") && !e.description.contains('?'));
    }
    assert!(
        out[5]
            .event()
            .expect("tls")
            .description
            .contains("payload not inspected")
    );

    // flow → counters.
    let Normalized::Flow(f) = &out[7] else {
        panic!("flow expected")
    };
    assert_eq!(f.instance, EveInstance::Network);
    assert_eq!(
        (
            f.pkts_toserver,
            f.pkts_toclient,
            f.bytes_toserver,
            f.bytes_toclient
        ),
        (6, 5, 610, 4200)
    );
    assert_eq!(f.state.as_deref(), Some("closed"));
    assert_eq!(f.reason.as_deref(), Some("timeout"));
    assert!(f.alerted);
    assert!(f.start.is_some() && f.end.is_some());
    assert_eq!(f.treatment, Some(FlowTreatment::DirectRoute));
    let c = f.counters();
    assert_eq!(
        (c.bytes.get(), c.packets, c.flows, c.requests),
        (4810, 11, 1, 0)
    );

    assert_eq!(out[8], Normalized::Ignored("stats".into()));

    // Dedupe keys are unique across the sample and stable.
    let ids: BTreeSet<String> = out
        .iter()
        .filter_map(|n| n.event())
        .map(|e| e.id.0.clone())
        .collect();
    assert_eq!(ids.len(), 7);
    let again = normalize_eve_line(
        &lines("eve/network.ndjson")[0],
        EveInstance::Network,
        ts(),
        &NoContext,
    )
    .expect("again");
    assert_eq!(again.event().map(|e| &e.id), out[0].event().map(|e| &e.id));
}

#[test]
fn payload_instance_events() {
    let client = ClientId::new();
    let ctx = StaticContext::default().with_client(
        "192.168.20.0/24".parse().expect("net"),
        Attribution {
            client_id: Some(client),
            treatment: Some(FlowTreatment::TransparentInterception),
            vlan: Some(20),
            iface: Some("vlan0.20".into()),
        },
    );
    let out: Vec<Normalized> = lines("eve/payload.ndjson")
        .iter()
        .map(|l| normalize_eve_line(l, EveInstance::Payload, ts(), &ctx).expect("normalize"))
        .collect();
    let e = out[0].event().expect("alert");
    assert_eq!(
        (e.component, e.category),
        (Component::PayloadSuricata, EventCategory::PayloadIds)
    );
    // vop_action drop in the metadata does not make the alert a block:
    // icapd reports the enforcement as its own event (FLT-001).
    assert_eq!(e.action, Action::Alerted);
    assert_eq!(
        e.outcome,
        InspectionOutcome::Alerted {
            sid: 9900011,
            rev: 1
        }
    );
    assert_eq!(e.rule.as_ref().map(|r| r.source.as_str()), Some("vop_test"));
    assert_eq!(e.iface.as_deref(), Some("tap0"));
    assert_eq!(e.vlan, Some(20), "VLAN comes from the attributed client");
    assert_eq!(e.client_id, Some(client));
    assert!(e.id.as_str().starts_with("eve-payload:99000001:alert:"));

    let e = out[1].event().expect("v6 alert");
    assert_eq!(e.client_id, None);
    assert!(e.dst.is_some_and(|d| d.is_ipv6()));

    let e = out[2].event().expect("anomaly");
    assert_eq!(e.category, EventCategory::PayloadIds);
    assert!(
        e.description
            .contains("applayer anomaly UNABLE_TO_MATCH_RESPONSE_TO_REQUEST, layer proto_parser")
    );

    let e = out[3].event().expect("truncated file");
    assert_eq!(e.severity, Severity::Low);
    assert!(
        matches!(&e.outcome, InspectionOutcome::Uninspectable { reason } if reason.contains("TRUNCATED with gaps"))
    );

    let Normalized::Flow(f) = &out[4] else {
        panic!("flow")
    };
    assert_eq!(f.instance, EveInstance::Payload);
    assert_eq!(f.treatment, Some(FlowTreatment::TransparentInterception));
    let mut counters = CoverageCounters::default();
    for n in &out {
        counters.record(n);
    }
    let t = counters.get(FlowTreatment::TransparentInterception);
    assert_eq!(t.inspected.bytes.get(), 13520);
    assert_eq!(
        t.routed.bytes.get(),
        0,
        "payload replays are not routed traffic"
    );
    assert_eq!(t.alerts, 1);
    assert_eq!(t.blocks, 0);
}

#[test]
fn ips_alert_and_drop_pair_counts_one_block() {
    let client = ClientId::new();
    let ctx = StaticContext::from_inventory(&inventory()).with_client(
        "192.168.1.0/24".parse().expect("net"),
        Attribution {
            client_id: Some(client),
            treatment: Some(FlowTreatment::DirectRoute),
            ..Attribution::default()
        },
    );
    let out: Vec<Normalized> = lines("eve/ips-drop-pair.ndjson")
        .iter()
        .map(|l| normalize_eve_line(l, EveInstance::Network, ts(), &ctx).expect("normalize"))
        .collect();
    assert!(matches!(out[0], Normalized::Security(_)));
    assert!(
        out[1..]
            .iter()
            .all(|n| matches!(n, Normalized::DropDetail(_)))
    );
    for n in &out {
        let e = n.event().expect("event");
        assert_eq!(e.action, Action::Blocked);
        assert_eq!(
            e.client_id,
            Some(client),
            "attributed to the protected host (destination)"
        );
    }
    let ids: BTreeSet<String> = out
        .iter()
        .filter_map(|n| n.event())
        .map(|e| e.id.0.clone())
        .collect();
    assert_eq!(ids.len(), 4, "every record is stored once");
    let mut counters = CoverageCounters::default();
    for n in &out {
        counters.record(n);
    }
    assert_eq!(counters.total_blocks(), 1);
    assert_eq!(counters.get(FlowTreatment::DirectRoute).blocks, 1);
    let stats = counters.to_filtering_stats(ts(), ts(), 5);
    assert_eq!(stats.blocks, 1);
    assert_eq!(stats.top_rules[0].count, 1);
}

#[test]
fn stream_records_dispatch_by_source() {
    let rec = |source, payload: &str| StreamRecord {
        source,
        inode: 7,
        offset: 100,
        kind: StreamKind::Data,
        payload: payload.to_owned(),
    };
    let alert = &lines("eve/network.ndjson")[0];
    let out = normalize_stream_record(&rec(StreamSource::EveNetwork, alert), ts(), &NoContext)
        .expect("net");
    assert_eq!(
        out[0].event().map(|e| e.category),
        Some(EventCategory::RoutedIds)
    );
    let out = normalize_stream_record(&rec(StreamSource::EvePayload, alert), ts(), &NoContext)
        .expect("payload");
    assert_eq!(
        out[0].event().map(|e| e.category),
        Some(EventCategory::PayloadIds)
    );
    let fl = fixture("filterlog/filter.log");
    let first = fl.lines().next().expect("line");
    let out = normalize_stream_record(&rec(StreamSource::Filterlog, first), ts(), &NoContext)
        .expect("fl");
    assert_eq!(
        out[0].event().map(|e| e.category),
        Some(EventCategory::Firewall)
    );
}
