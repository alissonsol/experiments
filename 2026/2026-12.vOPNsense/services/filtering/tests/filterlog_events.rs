//! Requirements: FLT-001, NET-007, LOG-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4201ac86-18e0-42e3-b67a-bb11d585e868
//!
//! OPNsense filterlog lines (IPv4/IPv6, TCP/UDP/ICMP) normalised into
//! firewall events.

mod common;

use common::{fixture, ts};
use vop_domain::enrollment::FlowTreatment;
use vop_domain::ids::ClientId;
use vop_domain::security::{Action, Component, EventCategory, InspectionOutcome, Severity};
use vop_filtering::events::filterlog::{
    Direction, PfAction, normalize_filterlog_line, parse_filterlog_line,
};
use vop_filtering::events::{
    Attribution, NoContext, NormalizeError, StaticContext, StreamPosition,
};

#[test]
fn parses_every_sample_line() {
    let text = fixture("filterlog/filter.log");
    let entries: Vec<_> = text
        .lines()
        .map(|l| parse_filterlog_line(l).expect("parse"))
        .collect();
    assert_eq!(entries.len(), 6);

    let tcp4 = &entries[0];
    assert_eq!(tcp4.rule_number, Some(82));
    assert_eq!(tcp4.tracker, "fae559338f65e11c53669fc3642c93c2");
    assert_eq!(tcp4.iface, "vtnet0");
    assert_eq!(tcp4.action, PfAction::Block);
    assert_eq!(tcp4.direction, Direction::In);
    assert_eq!(
        (tcp4.ip_version, tcp4.proto.as_str(), tcp4.proto_num),
        (4, "tcp", Some(6))
    );
    assert_eq!((tcp4.src_port, tcp4.dst_port), (Some(44321), Some(22)));
    assert_eq!(tcp4.tcp_flags.as_deref(), Some("S"));
    assert_eq!(tcp4.ttl, Some(52));
    assert_eq!(tcp4.length, Some(60));
    assert_eq!(tcp4.ts, Some(ts()));

    let udp4 = &entries[1];
    assert_eq!(
        (
            udp4.action.clone(),
            udp4.proto.as_str(),
            udp4.dst_port,
            udp4.data_len
        ),
        (PfAction::Pass, "udp", Some(53), Some(56))
    );

    let tcp6 = &entries[2];
    assert_eq!(
        (tcp6.ip_version, tcp6.proto.as_str(), tcp6.proto_num),
        (6, "tcp", Some(6))
    );
    assert_eq!(tcp6.src.to_string(), "2001:db8:bad::7");
    assert_eq!(tcp6.dst_port, Some(443));
    assert_eq!(tcp6.ttl, Some(57));

    let icmp6 = &entries[3];
    assert_eq!(icmp6.proto, "ipv6-icmp");
    assert_eq!(icmp6.icmp_type.as_deref(), Some("routeradvertisement"));
    assert_eq!(icmp6.direction, Direction::Out);
    assert_eq!(icmp6.src_port, None);

    let icmp4 = &entries[4];
    assert_eq!(icmp4.icmp_type.as_deref(), Some("request"));

    let udp6 = &entries[5];
    assert_eq!(
        (udp6.proto.as_str(), udp6.src_port, udp6.dst_port),
        ("udp", Some(53), Some(53212))
    );
}

#[test]
fn normalises_into_firewall_events() {
    let client = ClientId::new();
    let ctx = StaticContext::default().with_client(
        "2001:db8:20::/64".parse().expect("net"),
        Attribution {
            client_id: Some(client),
            treatment: Some(FlowTreatment::ExplicitInterception),
            ..Attribution::default()
        },
    );
    let text = fixture("filterlog/filter.log");
    let events: Vec<_> = text
        .lines()
        .map(|l| normalize_filterlog_line(l, None, ts(), &ctx).expect("event"))
        .collect();

    let e = &events[0];
    assert_eq!(
        (e.component, e.category),
        (Component::Firewall, EventCategory::Firewall)
    );
    assert_eq!(e.action, Action::Blocked);
    assert_eq!(e.severity, Severity::Low);
    assert_eq!(e.outcome, InspectionOutcome::NotApplicable);
    assert_eq!(
        e.rule.as_ref().map(|r| (r.source.as_str(), r.sid)),
        Some(("pf", 82))
    );
    assert_eq!(
        e.description,
        "pf block in on vtnet0 (rule 82, match, IPv4)"
    );
    assert_eq!(
        e.id.as_str(),
        format!(
            "filterlog:82:fae559338f65e11c53669fc3642c93c2:{}:198.51.100.7:44321:203.0.113.2:22",
            ts().as_millis()
        )
    );

    assert_eq!(events[1].action, Action::Allowed);
    assert_eq!(events[1].vlan, Some(20), "vlan0.20");
    assert_eq!(events[3].vlan, Some(30), "vtnet1_vlan30");
    assert_eq!(events[0].vlan, None);

    let v6 = &events[2];
    assert_eq!(v6.client_id, Some(client), "attributed by destination");
    assert_eq!(v6.treatment, Some(FlowTreatment::ExplicitInterception));
    assert_eq!(v6.source_ts.as_millis(), ts().as_millis() + 2000);

    let ids: std::collections::BTreeSet<_> = events.iter().map(|e| e.id.clone()).collect();
    assert_eq!(ids.len(), events.len());
}

#[test]
fn bare_csv_is_keyed_by_stream_position() {
    let line = "82,,,t,vtnet0,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,198.51.100.7,203.0.113.2,44321,22,0,S";
    let ingest = vop_domain::units::UtcTimestamp(42_000);
    let pos = StreamPosition {
        inode: 11,
        offset: 4096,
    };
    let e = normalize_filterlog_line(line, Some(pos), ingest, &NoContext).expect("event");
    assert_eq!(e.source_ts, ingest);
    assert_eq!(e.ingest_ts, ingest);
    // A replay after a checkpoint (later ingest time) yields the same key.
    let again = normalize_filterlog_line(
        line,
        Some(pos),
        vop_domain::units::UtcTimestamp(99_000),
        &NoContext,
    )
    .expect("event");
    assert_eq!(again.id, e.id);
    let other = normalize_filterlog_line(
        line,
        Some(StreamPosition {
            inode: 11,
            offset: 5000,
        }),
        ingest,
        &NoContext,
    )
    .expect("event");
    assert_ne!(other.id, e.id);
    assert_eq!(
        normalize_filterlog_line(line, None, ingest, &NoContext),
        Err(NormalizeError::NoDedupeKey)
    );
}

#[test]
fn attribution_follows_direction() {
    let server = ClientId::new();
    let client = ClientId::new();
    let ctx = StaticContext::default()
        .with_client(
            "192.168.1.1/32".parse().expect("n"),
            Attribution {
                client_id: Some(server),
                ..Attribution::default()
            },
        )
        .with_client(
            "192.168.1.20/32".parse().expect("n"),
            Attribution {
                client_id: Some(client),
                ..Attribution::default()
            },
        );
    let text = fixture("filterlog/filter.log");
    // Line 5: `pass out` on vtnet1 from 192.168.1.1 to 192.168.1.20: the
    // host on the interface's side is the destination.
    let line = text.lines().nth(4).expect("line 5");
    let e = normalize_filterlog_line(line, None, ts(), &ctx).expect("event");
    assert_eq!(e.client_id, Some(client));
    let inbound = line.replace(",pass,out,", ",pass,in,");
    let e = normalize_filterlog_line(&inbound, None, ts(), &ctx).expect("event");
    assert_eq!(e.client_id, Some(server));
}
