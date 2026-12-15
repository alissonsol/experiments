//! Requirements: FLT-001, NET-007, LOG-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42b4ca4c-502b-4500-aa02-f4933a37074c
//!
//! pf filterlog parsing (OPNsense format) and normalisation into firewall
//! [`SecurityEvent`]s.
//!
//! CSV layout: `rulenr, subrulenr, anchor, tracker, interface, reason,
//! action, direction, ipversion`, then for IPv4 `tos, ecn, ttl, id,
//! offset, flags, protonum, protoname, length, src, dst` and for IPv6
//! `class, flowlabel, hoplimit, protoname, protonum, length, src, dst`,
//! followed by the protocol data (`srcport, dstport, datalen[, tcpflags,
//! seq, ack, window, urg, options]` for TCP/UDP, the ICMP type for ICMP).
//! The line may carry an RFC 5424 or BSD syslog prefix; its timestamp is
//! used when present.
//!
//! Dedupe key: `filterlog:<rule>:<tracker>:<ts_ms>:<src>:<sport>:<dst>:<dport>`.
//! A line without a syslog timestamp is keyed by its stream position
//! instead (`filterlog:pos:<inode>:<offset>:...`), so a replay after a
//! checkpoint yields the same key (LOG-003); without either the line is
//! rejected ([`NormalizeError::NoDedupeKey`]).
//!
//! Attribution: for `in` the packet entered the firewall from the source's
//! network, so the source is tried first; for `out` the destination.

use super::{EventContext, NormalizeError, StreamPosition, attribute_endpoints, parse_timestamp};
use crate::net::vlan_from_iface;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use vop_domain::ids::EventId;
use vop_domain::security::{
    Action, Component, EventCategory, InspectionOutcome, RuleRef, SecurityEvent, Severity,
};
use vop_domain::units::UtcTimestamp;

/// pf action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PfAction {
    /// Passed.
    Pass,
    /// Blocked.
    Block,
    /// Redirected (rdr).
    Rdr,
    /// NAT.
    Nat,
    /// Bidirectional NAT.
    Binat,
    /// Another action word.
    Other(String),
}

/// Packet direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Inbound on the interface.
    In,
    /// Outbound on the interface.
    Out,
}

/// One parsed filterlog entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterlogEntry {
    /// Timestamp from the syslog prefix.
    pub ts: Option<UtcTimestamp>,
    /// pf rule number.
    pub rule_number: Option<u32>,
    /// Sub-rule number.
    pub sub_rule: Option<u32>,
    /// Anchor.
    pub anchor: String,
    /// Rule tracker / label.
    pub tracker: String,
    /// Interface device.
    pub iface: String,
    /// Reason (`match`, `bad-offset`, ...).
    pub reason: String,
    /// Action.
    pub action: PfAction,
    /// Direction.
    pub direction: Direction,
    /// 4 or 6.
    pub ip_version: u8,
    /// Protocol name (lower case).
    pub proto: String,
    /// Protocol number.
    pub proto_num: Option<u8>,
    /// Packet length.
    pub length: Option<u32>,
    /// TTL / hop limit.
    pub ttl: Option<u8>,
    /// Source address.
    pub src: IpAddr,
    /// Destination address.
    pub dst: IpAddr,
    /// Source port.
    pub src_port: Option<u16>,
    /// Destination port.
    pub dst_port: Option<u16>,
    /// Payload length.
    pub data_len: Option<u32>,
    /// TCP flags.
    pub tcp_flags: Option<String>,
    /// ICMP type text.
    pub icmp_type: Option<String>,
}

fn err(msg: &str) -> NormalizeError {
    NormalizeError::Filterlog(msg.to_owned())
}

fn opt_num<T: std::str::FromStr>(s: Option<&&str>) -> Option<T> {
    s.and_then(|x| x.trim().parse().ok())
}

/// Skips RFC 5424 structured data (`-` or one or more `[...]` elements).
fn skip_sd(s: &str) -> &str {
    let s = s.trim_start();
    if let Some(r) = s.strip_prefix('-') {
        return r.trim_start();
    }
    let mut rest = s;
    while rest.starts_with('[') {
        let mut quoted = false;
        let mut escaped = false;
        let mut end = None;
        for (i, c) in rest.char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            match c {
                '\\' => escaped = true,
                '"' => quoted = !quoted,
                ']' if !quoted => {
                    end = Some(i);
                    break;
                }
                _ => {}
            }
        }
        match end {
            Some(i) => rest = &rest[i + 1..],
            None => return "",
        }
    }
    rest.trim_start()
}

/// Splits a syslog-wrapped line into its timestamp and the CSV body.
pub fn split_syslog(line: &str) -> (Option<UtcTimestamp>, &str) {
    let s = line.trim();
    let body = match s.strip_prefix('<') {
        Some(r) => match r.find('>') {
            Some(i) => &r[i + 1..],
            None => return (None, s),
        },
        None => s,
    };
    if let Some(r5424) = body.strip_prefix("1 ") {
        // TIMESTAMP HOST APP PROCID MSGID SD MSG
        let mut rest = r5424;
        let mut fields = Vec::with_capacity(5);
        for _ in 0..5 {
            let r = rest.trim_start();
            let end = r.find(' ').unwrap_or(r.len());
            fields.push(&r[..end]);
            rest = &r[end..];
        }
        let ts = fields.first().and_then(|t| parse_timestamp(t));
        return (ts, skip_sd(rest));
    }
    if let Some(pos) = body.find("filterlog") {
        let ts = body.split_whitespace().next().and_then(parse_timestamp);
        let after = &body[pos..];
        return match after.find(": ") {
            Some(i) => (ts, after[i + 2..].trim()),
            None => (ts, body),
        };
    }
    (None, body)
}

/// Parses a filterlog line (with or without a syslog prefix).
pub fn parse_filterlog_line(line: &str) -> Result<FilterlogEntry, NormalizeError> {
    let (ts, csv) = split_syslog(line);
    let f: Vec<&str> = csv.split(',').collect();
    if f.len() < 9 {
        return Err(err("fewer than 9 fields"));
    }
    let action = match f[6] {
        "pass" => PfAction::Pass,
        "block" => PfAction::Block,
        "rdr" => PfAction::Rdr,
        "nat" => PfAction::Nat,
        "binat" => PfAction::Binat,
        "" => return Err(err("empty action")),
        other => PfAction::Other(other.to_owned()),
    };
    let direction = match f[7] {
        "in" => Direction::In,
        "out" => Direction::Out,
        _ => return Err(err("invalid direction")),
    };
    let (ip_version, proto, proto_num, length, ttl, src, dst, data_at) = match f[8] {
        "4" => {
            if f.len() < 20 {
                return Err(err("truncated IPv4 header fields"));
            }
            (
                4u8,
                f[16],
                opt_num::<u8>(f.get(15)),
                opt_num::<u32>(f.get(17)),
                opt_num::<u8>(f.get(11)),
                f[18],
                f[19],
                20usize,
            )
        }
        "6" => {
            if f.len() < 17 {
                return Err(err("truncated IPv6 header fields"));
            }
            (
                6u8,
                f[12],
                opt_num::<u8>(f.get(13)),
                opt_num::<u32>(f.get(14)),
                opt_num::<u8>(f.get(11)),
                f[15],
                f[16],
                17usize,
            )
        }
        _ => return Err(err("unsupported IP version")),
    };
    let src: IpAddr = src.parse().map_err(|_| err("invalid source address"))?;
    let dst: IpAddr = dst
        .parse()
        .map_err(|_| err("invalid destination address"))?;
    let proto = proto.to_ascii_lowercase();
    let data = &f[data_at.min(f.len())..];
    let mut e = FilterlogEntry {
        ts,
        rule_number: f[0].parse().ok(),
        sub_rule: f[1].parse().ok(),
        anchor: f[2].to_owned(),
        tracker: f[3].to_owned(),
        iface: f[4].to_owned(),
        reason: f[5].to_owned(),
        action,
        direction,
        ip_version,
        proto,
        proto_num,
        length,
        ttl,
        src,
        dst,
        src_port: None,
        dst_port: None,
        data_len: None,
        tcp_flags: None,
        icmp_type: None,
    };
    match e.proto.as_str() {
        "tcp" | "udp" => {
            e.src_port = opt_num(data.first());
            e.dst_port = opt_num(data.get(1));
            e.data_len = opt_num(data.get(2));
            if e.proto == "tcp" {
                e.tcp_flags = data
                    .get(3)
                    .filter(|x| !x.is_empty())
                    .map(|x| (*x).to_owned());
            }
            if e.src_port.is_none() || e.dst_port.is_none() {
                return Err(err("missing ports"));
            }
        }
        "icmp" | "ipv6-icmp" | "icmp6" => {
            e.icmp_type = data
                .first()
                .filter(|x| !x.is_empty())
                .map(|x| (*x).to_owned());
        }
        _ => {}
    }
    if e.iface.is_empty() {
        return Err(err("missing interface"));
    }
    Ok(e)
}

impl FilterlogEntry {
    /// Source socket address (port 0 without ports).
    pub fn src_addr(&self) -> SocketAddr {
        SocketAddr::new(self.src, self.src_port.unwrap_or(0))
    }

    /// Destination socket address (port 0 without ports).
    pub fn dst_addr(&self) -> SocketAddr {
        SocketAddr::new(self.dst, self.dst_port.unwrap_or(0))
    }

    /// Normalises into a firewall event. Without a syslog timestamp the
    /// event time is `ingest_ts` and the dedupe key is derived from
    /// `position`; without both the line is rejected.
    pub fn to_event(
        &self,
        position: Option<StreamPosition>,
        ingest_ts: UtcTimestamp,
        ctx: &dyn EventContext,
    ) -> Result<SecurityEvent, NormalizeError> {
        let (ts, key_head) = match (self.ts, position) {
            (Some(ts), _) => (ts, ts.as_millis().to_string()),
            (None, Some(p)) => (ingest_ts, format!("pos:{}:{}", p.inode, p.offset)),
            (None, None) => return Err(NormalizeError::NoDedupeKey),
        };
        let vlan = vlan_from_iface(&self.iface);
        let src = self.src_addr();
        let dst = self.dst_addr();
        let (action, severity) = match self.action {
            PfAction::Block => (Action::Blocked, Severity::Low),
            _ => (Action::Allowed, Severity::Info),
        };
        let action_word = match &self.action {
            PfAction::Pass => "pass",
            PfAction::Block => "block",
            PfAction::Rdr => "rdr",
            PfAction::Nat => "nat",
            PfAction::Binat => "binat",
            PfAction::Other(o) => o.as_str(),
        };
        let dir = match self.direction {
            Direction::In => "in",
            Direction::Out => "out",
        };
        let rule_txt = self
            .rule_number
            .map_or_else(|| "-".to_owned(), |r| r.to_string());
        let id = EventId::derive(
            "filterlog",
            &[
                &rule_txt,
                &self.tracker,
                &key_head,
                &self.src.to_string(),
                &self.src_port.unwrap_or(0).to_string(),
                &self.dst.to_string(),
                &self.dst_port.unwrap_or(0).to_string(),
            ],
        );
        let (first, second) = match self.direction {
            Direction::In => (src, dst),
            Direction::Out => (dst, src),
        };
        let attr = attribute_endpoints(ctx, Some(first), Some(second), vlan, ts);
        Ok(SecurityEvent {
            id,
            source_ts: ts,
            ingest_ts,
            component: Component::Firewall,
            category: EventCategory::Firewall,
            severity,
            src: Some(src),
            dst: Some(dst),
            proto: Some(self.proto.clone()),
            iface: Some(self.iface.clone()),
            vlan,
            rule: self.rule_number.map(|sid| RuleRef {
                source: "pf".into(),
                sid,
                rev: 0,
                msg: ctx
                    .pf_rule_descr(&self.tracker)
                    .or_else(|| (!self.tracker.is_empty()).then(|| self.tracker.clone())),
                classtype: None,
            }),
            description: format!(
                "pf {action_word} {dir} on {} (rule {rule_txt}, {}, IPv{})",
                self.iface, self.reason, self.ip_version
            ),
            action,
            outcome: InspectionOutcome::NotApplicable,
            client_id: attr.as_ref().and_then(|a| a.client_id),
            request_id: None,
            bytes_before_action: None,
            treatment: attr.and_then(|a| a.treatment),
        })
    }
}

/// Parses and normalises one filterlog line. `position` (the guestd
/// stream position) keys lines without a syslog timestamp; the ingest time
/// then stands in for the event time.
pub fn normalize_filterlog_line(
    line: &str,
    position: Option<StreamPosition>,
    ingest_ts: UtcTimestamp,
    ctx: &dyn EventContext,
) -> Result<SecurityEvent, NormalizeError> {
    parse_filterlog_line(line)?.to_event(position, ingest_ts, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::NoContext;
    use crate::test_support::ts;

    #[test]
    fn syslog_prefixes() {
        let (t, b) = split_syslog(
            r#"<134>1 2026-12-13T10:15:42+00:00 fw.local filterlog 123 - [meta sequenceId="1" x="a]b"][e] 1,2"#,
        );
        assert_eq!(t, Some(ts()));
        assert_eq!(b, "1,2");
        let (t, b) = split_syslog("<134>1 2026-12-13T10:15:42Z fw filterlog 1 - - 3,4");
        assert_eq!(t, Some(ts()));
        assert_eq!(b, "3,4");
        let (t, b) = split_syslog("<134>Dec 13 10:15:42 fw filterlog[123]: 5,6");
        assert_eq!(t, None);
        assert_eq!(b, "5,6");
        let (t, b) = split_syslog("2026-12-13T10:15:42Z fw filterlog[9]: 7,8");
        assert_eq!(t, Some(ts()));
        assert_eq!(b, "7,8");
        assert_eq!(split_syslog("x filterlog nothing").1, "x filterlog nothing");
        assert_eq!(split_syslog("<134 broken").1, "<134 broken");
        assert_eq!(
            split_syslog("<1>1 2026-12-13T10:15:42Z h a p m [unterminated").1,
            ""
        );
        assert_eq!(split_syslog("9,9").1, "9,9");
    }

    #[test]
    fn malformed_lines() {
        let v4 = "82,,,t,vtnet0,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,198.51.100.7,203.0.113.2,44321,22,0,S";
        assert!(parse_filterlog_line(v4).is_ok());
        for bad in [
            "1,2,3",
            "82,,,t,vtnet0,match,,in,4,0x0,,64,1,0,DF,6,tcp,60,198.51.100.7,203.0.113.2,1,2,0",
            "82,,,t,vtnet0,match,block,sideways,4,0x0,,64,1,0,DF,6,tcp,60,198.51.100.7,203.0.113.2,1,2,0",
            "82,,,t,vtnet0,match,block,in,5,0x0,,64,1,0,DF,6,tcp,60,198.51.100.7,203.0.113.2,1,2,0",
            "82,,,t,vtnet0,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,198.51.100.7",
            "82,,,t,vtnet0,match,block,in,6,0x00,0x0,64,tcp,6,60,2001:db8::1",
            "82,,,t,vtnet0,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,bogus,203.0.113.2,1,2,0",
            "82,,,t,vtnet0,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,198.51.100.7,bogus,1,2,0",
            "82,,,t,vtnet0,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,198.51.100.7,203.0.113.2",
            "82,,,t,,match,block,in,4,0x0,,64,1,0,DF,17,udp,60,198.51.100.7,203.0.113.2,1,2,0",
        ] {
            assert!(
                matches!(parse_filterlog_line(bad), Err(NormalizeError::Filterlog(_))),
                "{bad}"
            );
        }
        let other =
            "82,,,t,vtnet0,match,scrub,out,4,0x0,,64,1,0,DF,112,carp,60,198.51.100.7,224.0.0.18,";
        let e = parse_filterlog_line(other).expect("carp");
        assert_eq!(e.action, PfAction::Other("scrub".into()));
        assert_eq!(e.direction, Direction::Out);
        let ev = e.to_event(None, ts(), &NoContext).expect_err("no key");
        assert_eq!(ev, NormalizeError::NoDedupeKey);
        let pos = Some(StreamPosition {
            inode: 3,
            offset: 9,
        });
        let ev = e.to_event(pos, ts(), &NoContext).expect("event");
        assert_eq!(ev.action, Action::Allowed);
        assert!(ev.description.contains("scrub out"));
        for (a, w) in [
            ("rdr", PfAction::Rdr),
            ("nat", PfAction::Nat),
            ("binat", PfAction::Binat),
        ] {
            let l = other.replace("scrub", a);
            let e = parse_filterlog_line(&l).expect("parse");
            assert_eq!(e.action, w);
            assert!(
                e.to_event(pos, ts(), &NoContext)
                    .expect("event")
                    .description
                    .contains(a)
            );
        }
        let no_rule =
            "x,,,,vtnet0,match,pass,in,4,0x0,,64,1,0,DF,112,carp,60,198.51.100.7,224.0.0.18,";
        let ev = parse_filterlog_line(no_rule)
            .expect("p")
            .to_event(pos, ts(), &NoContext)
            .expect("event");
        assert!(ev.rule.is_none());
        assert!(
            ev.id.as_str().starts_with("filterlog:-::pos:3:9:"),
            "{}",
            ev.id.as_str()
        );
    }

    /// The pf rule label resolves to its `vop:` descr through the context;
    /// a block by a fail-closed rule is then a failure-policy block.
    #[test]
    fn rule_descr_from_context_marks_fail_closed_blocks() {
        use crate::events::{StaticContext, is_fail_closed_block};
        let l = "<134>1 2026-12-13T10:15:42Z fw filterlog 1 - - 82,,,abc123,vtnet1,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,192.168.1.20,203.0.113.2,44321,443,0,S";
        let e = parse_filterlog_line(l).expect("parse");
        let plain = e.to_event(None, ts(), &NoContext).expect("event");
        assert_eq!(
            plain.rule.as_ref().and_then(|r| r.msg.as_deref()),
            Some("abc123")
        );
        assert!(!is_fail_closed_block(&plain));
        let ctx = StaticContext::default().with_pf_rule("abc123", "vop:prx:inspect-down:lan:inet");
        let ev = normalize_filterlog_line(l, None, ts(), &ctx).expect("event");
        assert_eq!(
            ev.rule.as_ref().and_then(|r| r.msg.as_deref()),
            Some("vop:prx:inspect-down:lan:inet")
        );
        assert!(is_fail_closed_block(&ev));
        let pass = l.replace(",block,", ",pass,");
        assert!(!is_fail_closed_block(
            &normalize_filterlog_line(&pass, None, ts(), &ctx).expect("event")
        ));
        let other = StaticContext::default().with_pf_rule("abc123", "vop:iso:opt2");
        assert!(!is_fail_closed_block(
            &normalize_filterlog_line(l, None, ts(), &other).expect("event")
        ));
    }
}
