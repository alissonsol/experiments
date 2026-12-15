//! Requirements: FLT-001, FLT-002, SEC-001, SEC-003, SEC-005, LOG-002, LOG-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d90ce5-0f54-4a24-b7da-b4039cea5893
//!
//! Suricata eve JSON normalisation for both instances.
//!
//! | `event_type` | Result | Action |
//! |---|---|---|
//! | `alert` | [`Normalized::Security`] | `blocked` → `Blocked` (IPS), anything else → `Alerted` |
//! | `drop` with an `alert` object, or reason `rules` / `flow drop` | [`Normalized::DropDetail`] | `Blocked` (evidence of the block already reported by the `blocked` alert; not counted again) |
//! | other `drop` (stream/decode/memcap/exception policy) | [`Normalized::Security`] | `Blocked` |
//! | `anomaly` | [`Normalized::Security`] | `Alerted` (no signature) |
//! | `http`, `tls`, `fileinfo` | [`Normalized::Observation`] | `Allowed` |
//! | `flow` | [`Normalized::Flow`] | counters only |
//! | others | [`Normalized::Ignored`] | |
//!
//! The network instance maps to [`EventCategory::RoutedIds`] /
//! [`Component::NetworkSuricata`], the payload instance to
//! [`EventCategory::PayloadIds`] / [`Component::PayloadSuricata`]. The
//! payload instance runs in capture mode, so its alerts are always
//! `Alerted`; an IPS block of decrypted content is reported by icapd as a
//! separate event (FLT-001: never mislabel an alert as a block). A
//! `vop_source` field in the record overrides the instance. Descriptions
//! never include URLs, bodies or header values (LOG-002).
//!
//! The rule source comes from the alert's `vop_source` metadata only when
//! the key appears exactly once (the payload renderer strips any
//! rule-supplied `vop_*` pairs, so a repeated key means a forged rule);
//! otherwise from [`EventContext::rule_source`] and, for labelling only,
//! from the message prefix.
//!
//! Client attribution looks at the client side of the flow first: the
//! eve `flow.src_ip` when present, otherwise the destination for
//! `direction: to_client` records (responses), otherwise the source.
//!
//! Dedupe key (LOG-003): `eve-<instance>:<flow_id>:<event_type>:<ts_ms>:<sid|->`
//! plus `tx_id` and, for anomalies and files, the anomaly event or file
//! identifier, so distinct records of one flow never collide.

use super::{
    EveInstance, EventContext, FlowRecord, NormalizeError, Normalized, attribute_endpoints,
    parse_timestamp,
};
use crate::rules::RuleOrigin;
use serde_json::Value;
use std::net::{IpAddr, SocketAddr};
use vop_domain::ids::EventId;
use vop_domain::security::{
    Action, Component, EventCategory, InspectionOutcome, RuleRef, SecurityEvent, Severity,
};
use vop_domain::units::UtcTimestamp;

fn s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

fn u(v: &Value, k: &str) -> Option<u64> {
    v.get(k).and_then(Value::as_u64)
}

fn endpoint(v: &Value, ip_key: &str, port_key: &str) -> Option<SocketAddr> {
    let ip: IpAddr = s(v, ip_key)?.parse().ok()?;
    let port = u(v, port_key)
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or(0);
    Some(SocketAddr::new(ip, port))
}

fn vlan(v: &Value) -> Option<u16> {
    let first = v.get("vlan")?.as_array()?.first()?.as_u64()?;
    u16::try_from(first)
        .ok()
        .filter(|id| (1..=4094).contains(id))
}

fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// The single value of a metadata key; `None` when the key is absent or
/// appears more than once (never trust a repeated controller key).
fn single_meta<'a>(alert: &'a Value, key: &str) -> Option<&'a str> {
    match alert.get("metadata")?.get(key)?.as_array()?.as_slice() {
        [one] => one.as_str(),
        _ => None,
    }
}

/// True if the record's source address is the client side of the flow.
fn src_is_client(v: &Value, event_type: &str) -> bool {
    if event_type == "flow" {
        return true;
    }
    if let (Some(flow_src), Some(src)) =
        (v.get("flow").and_then(|f| s(f, "src_ip")), s(v, "src_ip"))
    {
        return flow_src == src;
    }
    s(v, "direction") != Some("to_client")
}

struct Common {
    instance: EveInstance,
    event_type: String,
    ts: UtcTimestamp,
    flow_id: u64,
    src: Option<SocketAddr>,
    dst: Option<SocketAddr>,
    proto: Option<String>,
    iface: Option<String>,
    vlan: Option<u16>,
    tx_id: Option<u64>,
    src_is_client: bool,
}

impl Common {
    fn attribution(&self, ctx: &dyn EventContext) -> Option<super::Attribution> {
        let (client, peer) = if self.src_is_client {
            (self.src, self.dst)
        } else {
            (self.dst, self.src)
        };
        attribute_endpoints(ctx, client, peer, self.vlan, self.ts)
    }

    fn id(&self, sid: Option<u32>, extra: &[&str]) -> EventId {
        let flow = self.flow_id.to_string();
        let ts = self.ts.as_millis().to_string();
        let sid = sid.map_or_else(|| "-".to_owned(), |s| s.to_string());
        let tx = self.tx_id.map(|t| t.to_string());
        let mut parts: Vec<&str> = vec![&flow, &self.event_type, &ts, &sid];
        if let Some(t) = &tx {
            parts.push(t);
        }
        parts.extend_from_slice(extra);
        EventId::derive(self.instance.source_name(), &parts)
    }

    fn category(&self) -> (Component, EventCategory) {
        match self.instance {
            EveInstance::Network => (Component::NetworkSuricata, EventCategory::RoutedIds),
            EveInstance::Payload => (Component::PayloadSuricata, EventCategory::PayloadIds),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_event(
    c: &Common,
    id: EventId,
    severity: Severity,
    rule: Option<RuleRef>,
    description: String,
    action: Action,
    outcome: InspectionOutcome,
    ingest_ts: UtcTimestamp,
    ctx: &dyn EventContext,
) -> SecurityEvent {
    let (component, category) = c.category();
    let attr = c.attribution(ctx);
    let request_id = match c.instance {
        EveInstance::Payload => ctx.request_for_flow(c.instance, c.flow_id),
        EveInstance::Network => None,
    };
    SecurityEvent {
        id,
        source_ts: c.ts,
        ingest_ts,
        component,
        category,
        severity,
        src: c.src,
        dst: c.dst,
        proto: c.proto.clone(),
        iface: c
            .iface
            .clone()
            .or_else(|| attr.as_ref().and_then(|a| a.iface.clone())),
        vlan: c.vlan.or_else(|| attr.as_ref().and_then(|a| a.vlan)),
        rule,
        description,
        action,
        outcome,
        client_id: attr.as_ref().and_then(|a| a.client_id),
        request_id,
        bytes_before_action: None,
        treatment: attr.and_then(|a| a.treatment),
    }
}

fn rule_ref(alert: &Value, ctx: &dyn EventContext) -> Result<RuleRef, NormalizeError> {
    let sid = u(alert, "signature_id")
        .and_then(|x| u32::try_from(x).ok())
        .ok_or(NormalizeError::Field("alert.signature_id"))?;
    let gid = u(alert, "gid")
        .and_then(|x| u32::try_from(x).ok())
        .unwrap_or(1);
    let rev = u(alert, "rev")
        .and_then(|x| u32::try_from(x).ok())
        .unwrap_or(0);
    let msg = s(alert, "signature").map(str::to_owned);
    let source = single_meta(alert, "vop_source")
        .and_then(|k| k.parse::<RuleOrigin>().ok())
        .or_else(|| ctx.rule_source(gid, sid))
        .or_else(|| msg.as_deref().and_then(RuleOrigin::guess_from_msg))
        .map_or_else(|| "unknown".to_owned(), |o| o.key());
    Ok(RuleRef {
        source,
        sid,
        rev,
        msg,
        classtype: s(alert, "category").map(str::to_owned),
    })
}

fn severity_of(alert: &Value) -> Severity {
    u(alert, "severity")
        .and_then(|x| u8::try_from(x).ok())
        .map_or(Severity::Medium, Severity::from_suricata_priority)
}

/// Normalises one eve JSON line. `default_instance` is the stream the line
/// came from; a `vop_source` field (`network`/`payload`) overrides it.
pub fn normalize_eve_line(
    line: &str,
    default_instance: EveInstance,
    ingest_ts: UtcTimestamp,
    ctx: &dyn EventContext,
) -> Result<Normalized, NormalizeError> {
    let v: Value = serde_json::from_str(line).map_err(|e| NormalizeError::Json(e.to_string()))?;
    normalize_eve(&v, default_instance, ingest_ts, ctx)
}

/// Normalises one parsed eve record.
pub fn normalize_eve(
    v: &Value,
    default_instance: EveInstance,
    ingest_ts: UtcTimestamp,
    ctx: &dyn EventContext,
) -> Result<Normalized, NormalizeError> {
    let event_type = s(v, "event_type")
        .ok_or(NormalizeError::Field("event_type"))?
        .to_owned();
    let instance = match s(v, "vop_source") {
        Some("network") => EveInstance::Network,
        Some("payload") => EveInstance::Payload,
        _ => default_instance,
    };
    let ts_text = s(v, "timestamp").ok_or(NormalizeError::Field("timestamp"))?;
    let ts =
        parse_timestamp(ts_text).ok_or_else(|| NormalizeError::Timestamp(ts_text.to_owned()))?;
    let c = Common {
        instance,
        event_type: event_type.clone(),
        ts,
        flow_id: u(v, "flow_id").unwrap_or(0),
        src: endpoint(v, "src_ip", "src_port"),
        dst: endpoint(v, "dest_ip", "dest_port"),
        proto: s(v, "proto").map(str::to_ascii_lowercase),
        iface: s(v, "in_iface").map(str::to_owned),
        vlan: vlan(v),
        tx_id: u(v, "tx_id"),
        src_is_client: src_is_client(v, &event_type),
    };
    match event_type.as_str() {
        "alert" => {
            let alert = v.get("alert").ok_or(NormalizeError::Field("alert"))?;
            let rule = rule_ref(alert, ctx)?;
            let blocked = s(alert, "action") == Some("blocked");
            let (action, outcome) = if blocked {
                (
                    Action::Blocked,
                    InspectionOutcome::IpsBlocked {
                        sid: rule.sid,
                        rev: rule.rev,
                    },
                )
            } else {
                (
                    Action::Alerted,
                    InspectionOutcome::Alerted {
                        sid: rule.sid,
                        rev: rule.rev,
                    },
                )
            };
            let description = rule
                .msg
                .clone()
                .unwrap_or_else(|| format!("signature {}", rule.sid));
            let id = c.id(Some(rule.sid), &[]);
            Ok(Normalized::Security(Box::new(build_event(
                &c,
                id,
                severity_of(alert),
                Some(rule.clone()),
                description,
                action,
                outcome,
                ingest_ts,
                ctx,
            ))))
        }
        "drop" => {
            let rule = match v.get("alert") {
                Some(a) => Some(rule_ref(a, ctx)?),
                None => None,
            };
            let severity = v.get("alert").map_or(Severity::Medium, severity_of);
            let reason = v
                .get("drop")
                .and_then(|d| s(d, "reason"))
                .unwrap_or("rules");
            let description = match &rule {
                Some(r) => format!(
                    "dropped: {}",
                    r.msg
                        .clone()
                        .unwrap_or_else(|| format!("signature {}", r.sid))
                ),
                None => format!("packet dropped by IPS ({reason})"),
            };
            let outcome = rule.as_ref().map_or(InspectionOutcome::NotApplicable, |r| {
                InspectionOutcome::IpsBlocked {
                    sid: r.sid,
                    rev: r.rev,
                }
            });
            let id = c.id(rule.as_ref().map(|r| r.sid), &[]);
            // A signature drop is reported by its `blocked` alert record;
            // this packet record (and every later packet of the dropped
            // flow) is evidence only, never a second block.
            let linked = rule.is_some() || matches!(reason, "rules" | "flow drop");
            let event = Box::new(build_event(
                &c,
                id,
                severity,
                rule,
                description,
                Action::Blocked,
                outcome,
                ingest_ts,
                ctx,
            ));
            Ok(if linked {
                Normalized::DropDetail(event)
            } else {
                Normalized::Security(event)
            })
        }
        "anomaly" => {
            let a = v.get("anomaly").ok_or(NormalizeError::Field("anomaly"))?;
            let kind = s(a, "type").unwrap_or("unknown");
            let ev = s(a, "event").unwrap_or("unknown");
            let layer = s(a, "layer")
                .map(|l| format!(", layer {l}"))
                .unwrap_or_default();
            let id = c.id(None, &[ev]);
            Ok(Normalized::Security(Box::new(build_event(
                &c,
                id,
                Severity::Low,
                None,
                format!("{kind} anomaly {ev}{layer}"),
                Action::Alerted,
                InspectionOutcome::NotApplicable,
                ingest_ts,
                ctx,
            ))))
        }
        "http" => {
            let h = v.get("http").ok_or(NormalizeError::Field("http"))?;
            let method = s(h, "http_method").unwrap_or("?");
            let host = s(h, "hostname").unwrap_or("?");
            let status = u(h, "status")
                .map(|x| format!(" status {x}"))
                .unwrap_or_default();
            let id = c.id(None, &[]);
            Ok(Normalized::Observation(Box::new(build_event(
                &c,
                id,
                Severity::Info,
                None,
                format!("HTTP {method} {host}{status}"),
                Action::Allowed,
                InspectionOutcome::NotApplicable,
                ingest_ts,
                ctx,
            ))))
        }
        "tls" => {
            let t = v.get("tls").ok_or(NormalizeError::Field("tls"))?;
            let version = s(t, "version").unwrap_or("TLS");
            let sni = s(t, "sni").map(|x| format!(" sni {x}")).unwrap_or_default();
            let id = c.id(None, &[]);
            Ok(Normalized::Observation(Box::new(build_event(
                &c,
                id,
                Severity::Info,
                None,
                format!("{version}{sni} (handshake metadata only; payload not inspected)"),
                Action::Allowed,
                InspectionOutcome::NotApplicable,
                ingest_ts,
                ctx,
            ))))
        }
        "fileinfo" => {
            let f = v.get("fileinfo").ok_or(NormalizeError::Field("fileinfo"))?;
            let name = s(f, "filename").map(basename).unwrap_or("?");
            let size = u(f, "size").unwrap_or(0);
            let state = s(f, "state").unwrap_or("UNKNOWN");
            let gaps = f.get("gaps").and_then(Value::as_bool).unwrap_or(false);
            let incomplete = gaps || state == "TRUNCATED" || state == "ERROR";
            let outcome = if incomplete && instance == EveInstance::Payload {
                InspectionOutcome::Uninspectable {
                    reason: format!(
                        "payload file {state}{}",
                        if gaps { " with gaps" } else { "" }
                    ),
                }
            } else {
                InspectionOutcome::NotApplicable
            };
            let file_id = u(f, "file_id")
                .map(|x| x.to_string())
                .unwrap_or_else(|| name.to_owned());
            let id = c.id(None, &[&file_id]);
            Ok(Normalized::Observation(Box::new(build_event(
                &c,
                id,
                if incomplete {
                    Severity::Low
                } else {
                    Severity::Info
                },
                None,
                format!("file {name} ({size} bytes, {state})"),
                Action::Allowed,
                outcome,
                ingest_ts,
                ctx,
            ))))
        }
        "flow" => {
            let f = v.get("flow").ok_or(NormalizeError::Field("flow"))?;
            let attr = c.attribution(ctx);
            Ok(Normalized::Flow(Box::new(FlowRecord {
                instance,
                flow_id: c.flow_id,
                ts: c.ts,
                start: s(f, "start").and_then(parse_timestamp),
                end: s(f, "end").and_then(parse_timestamp),
                src: c.src,
                dst: c.dst,
                proto: c.proto.clone(),
                app_proto: s(v, "app_proto").map(str::to_owned),
                iface: c.iface.clone(),
                vlan: c.vlan.or_else(|| attr.as_ref().and_then(|a| a.vlan)),
                pkts_toserver: u(f, "pkts_toserver").unwrap_or(0),
                pkts_toclient: u(f, "pkts_toclient").unwrap_or(0),
                bytes_toserver: u(f, "bytes_toserver").unwrap_or(0),
                bytes_toclient: u(f, "bytes_toclient").unwrap_or(0),
                state: s(f, "state").map(str::to_owned),
                reason: s(f, "reason").map(str::to_owned),
                alerted: f.get("alerted").and_then(Value::as_bool).unwrap_or(false),
                client_id: attr.as_ref().and_then(|a| a.client_id),
                treatment: attr.and_then(|a| a.treatment),
            })))
        }
        other => Ok(Normalized::Ignored(other.to_owned())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{Attribution, NoContext, StaticContext};
    use crate::test_support::ts;
    use vop_domain::enrollment::FlowTreatment;
    use vop_domain::ids::ClientId;

    fn sec(n: Normalized) -> SecurityEvent {
        match n {
            Normalized::Security(e) | Normalized::Observation(e) | Normalized::DropDetail(e) => *e,
            other => panic!("not an event: {other:?}"),
        }
    }

    #[test]
    fn alert_minimal_and_errors() {
        let line = r#"{"timestamp":"2026-12-13T10:15:42Z","event_type":"alert","src_ip":"10.0.0.1","dest_ip":"10.0.0.2","proto":"ICMP","alert":{"signature_id":5}}"#;
        let e = sec(normalize_eve_line(line, EveInstance::Network, ts(), &NoContext).expect("ok"));
        assert_eq!(e.src.map(|s| s.port()), Some(0));
        assert_eq!(e.severity, Severity::Medium);
        assert_eq!(e.description, "signature 5");
        assert_eq!(e.rule.as_ref().map(|r| r.source.as_str()), Some("unknown"));
        assert_eq!(e.id.as_str(), format!("eve-network:0:alert:{}:5", ts().0));
        assert_eq!(e.proto.as_deref(), Some("icmp"));

        assert!(matches!(
            normalize_eve_line("{", EveInstance::Network, ts(), &NoContext),
            Err(NormalizeError::Json(_))
        ));
        assert_eq!(
            normalize_eve_line(
                r#"{"timestamp":"2026-12-13T10:15:42Z"}"#,
                EveInstance::Network,
                ts(),
                &NoContext
            ),
            Err(NormalizeError::Field("event_type"))
        );
        assert_eq!(
            normalize_eve_line(
                r#"{"event_type":"alert"}"#,
                EveInstance::Network,
                ts(),
                &NoContext
            ),
            Err(NormalizeError::Field("timestamp"))
        );
        assert!(matches!(
            normalize_eve_line(
                r#"{"event_type":"alert","timestamp":"x"}"#,
                EveInstance::Network,
                ts(),
                &NoContext
            ),
            Err(NormalizeError::Timestamp(_))
        ));
        for (t, f) in [
            ("alert", "alert"),
            ("anomaly", "anomaly"),
            ("http", "http"),
            ("tls", "tls"),
            ("fileinfo", "fileinfo"),
            ("flow", "flow"),
        ] {
            let l = format!(r#"{{"event_type":"{t}","timestamp":"2026-12-13T10:15:42Z"}}"#);
            assert_eq!(
                normalize_eve_line(&l, EveInstance::Network, ts(), &NoContext),
                Err(NormalizeError::Field(f))
            );
        }
        let l = r#"{"event_type":"alert","timestamp":"2026-12-13T10:15:42Z","alert":{}}"#;
        assert_eq!(
            normalize_eve_line(l, EveInstance::Network, ts(), &NoContext),
            Err(NormalizeError::Field("alert.signature_id"))
        );
        let l = r#"{"event_type":"stats","timestamp":"2026-12-13T10:15:42Z"}"#;
        assert_eq!(
            normalize_eve_line(l, EveInstance::Network, ts(), &NoContext),
            Ok(Normalized::Ignored("stats".into()))
        );
    }

    #[test]
    fn drop_without_alert_and_vop_source_override() {
        let l = r#"{"timestamp":"2026-12-13T10:15:42Z","flow_id":9,"event_type":"drop","vop_source":"payload","src_ip":"10.0.0.1","src_port":1,"dest_ip":"10.0.0.2","dest_port":2,"proto":"TCP","vlan":[0],"drop":{"len":60,"reason":"stream memcap"}}"#;
        let n = normalize_eve_line(l, EveInstance::Network, ts(), &NoContext).expect("ok");
        assert!(
            matches!(n, Normalized::Security(_)),
            "a non-signature drop is its own block"
        );
        let e = sec(n);
        assert_eq!(e.category, EventCategory::PayloadIds);
        assert_eq!(e.action, Action::Blocked);
        assert_eq!(e.outcome, InspectionOutcome::NotApplicable);
        assert_eq!(e.description, "packet dropped by IPS (stream memcap)");
        assert_eq!(e.vlan, None);
        for reason in [
            r#""reason":"rules""#,
            r#""reason":"flow drop""#,
            r#""len":1"#,
        ] {
            let l = format!(
                r#"{{"timestamp":"2026-12-13T10:15:42Z","flow_id":9,"event_type":"drop","src_ip":"10.0.0.1","dest_ip":"10.0.0.2","proto":"TCP","drop":{{{reason}}}}}"#
            );
            let n = normalize_eve_line(&l, EveInstance::Network, ts(), &NoContext).expect("ok");
            assert!(matches!(n, Normalized::DropDetail(_)), "{reason}");
        }
        let l = r#"{"timestamp":"2026-12-13T10:15:42Z","event_type":"alert","vop_source":"network","alert":{"signature_id":5,"signature":"ThreatFox botnet"}}"#;
        let e = sec(normalize_eve_line(l, EveInstance::Payload, ts(), &NoContext).expect("ok"));
        assert_eq!(e.category, EventCategory::RoutedIds);
        assert_eq!(e.rule.map(|r| r.source), Some("abuse_ch_threatfox".into()));
    }

    #[test]
    fn attribution_fills_payload_vlan_and_request() {
        struct Ctx(ClientId);
        impl EventContext for Ctx {
            fn attribute(
                &self,
                addr: IpAddr,
                _v: Option<u16>,
                _t: UtcTimestamp,
            ) -> Option<Attribution> {
                (addr.to_string() == "192.168.20.15").then(|| Attribution {
                    client_id: Some(self.0),
                    treatment: Some(FlowTreatment::TransparentInterception),
                    vlan: Some(20),
                    iface: Some("vlan0.20".into()),
                })
            }
            fn request_for_flow(&self, _i: EveInstance, flow_id: u64) -> Option<String> {
                Some(format!("tx-{flow_id}"))
            }
        }
        let client = ClientId::new();
        let l = r#"{"timestamp":"2026-12-13T10:15:42Z","flow_id":77,"event_type":"alert","src_ip":"203.0.113.10","src_port":443,"dest_ip":"192.168.20.15","dest_port":50000,"proto":"TCP","alert":{"action":"allowed","signature_id":9900011,"rev":1,"severity":3,"signature":"VOPNSENSE TEST response body marker 1"}}"#;
        let e = sec(normalize_eve_line(l, EveInstance::Payload, ts(), &Ctx(client)).expect("ok"));
        assert_eq!(e.client_id, Some(client));
        assert_eq!(e.vlan, Some(20));
        assert_eq!(e.iface.as_deref(), Some("vlan0.20"));
        assert_eq!(e.request_id.as_deref(), Some("tx-77"));
        assert_eq!(e.treatment, Some(FlowTreatment::TransparentInterception));
        assert_eq!(e.rule.map(|r| r.source), Some("vop_test".into()));
        let ctx = StaticContext::default();
        let e = sec(normalize_eve_line(l, EveInstance::Network, ts(), &ctx).expect("ok"));
        assert_eq!(e.request_id, None);
    }

    #[test]
    fn attribution_prefers_the_client_side() {
        let server = ClientId::new();
        let client = ClientId::new();
        let ctx = StaticContext::default()
            .with_client(
                "192.168.1.5/32".parse().expect("n"),
                Attribution {
                    client_id: Some(server),
                    ..Attribution::default()
                },
            )
            .with_client(
                "192.168.20.0/24".parse().expect("n"),
                Attribution {
                    client_id: Some(client),
                    ..Attribution::default()
                },
            );
        // Response alert: the packet goes server -> client.
        let resp = r#"{"timestamp":"2026-12-13T10:15:42Z","flow_id":1,"event_type":"alert","src_ip":"192.168.1.5","src_port":80,"dest_ip":"192.168.20.15","dest_port":50000,"proto":"TCP","direction":"to_client","alert":{"signature_id":1}}"#;
        assert_eq!(
            sec(normalize_eve_line(resp, EveInstance::Payload, ts(), &ctx).expect("ok")).client_id,
            Some(client)
        );
        // Flow orientation from the embedded flow object wins.
        let flow_obj = r#"{"timestamp":"2026-12-13T10:15:42Z","flow_id":1,"event_type":"alert","src_ip":"192.168.1.5","dest_ip":"192.168.20.15","proto":"TCP","flow":{"src_ip":"192.168.20.15","dest_ip":"192.168.1.5"},"alert":{"signature_id":1}}"#;
        assert_eq!(
            sec(normalize_eve_line(flow_obj, EveInstance::Network, ts(), &ctx).expect("ok"))
                .client_id,
            Some(client)
        );
        let flow_same = r#"{"timestamp":"2026-12-13T10:15:42Z","flow_id":1,"event_type":"alert","src_ip":"192.168.1.5","dest_ip":"192.168.20.15","proto":"TCP","flow":{"src_ip":"192.168.1.5"},"alert":{"signature_id":1}}"#;
        assert_eq!(
            sec(normalize_eve_line(flow_same, EveInstance::Network, ts(), &ctx).expect("ok"))
                .client_id,
            Some(server)
        );
        // Request alert: source is the client.
        let req = r#"{"timestamp":"2026-12-13T10:15:42Z","flow_id":1,"event_type":"alert","src_ip":"192.168.20.15","dest_ip":"192.168.1.5","proto":"TCP","direction":"to_server","alert":{"signature_id":1}}"#;
        assert_eq!(
            sec(normalize_eve_line(req, EveInstance::Payload, ts(), &ctx).expect("ok")).client_id,
            Some(client)
        );
    }

    #[test]
    fn repeated_vop_source_is_not_trusted() {
        let l = r#"{"timestamp":"2026-12-13T10:15:42Z","event_type":"alert","alert":{"signature_id":5,"signature":"local","metadata":{"vop_source":["et_open","custom_local"]}}}"#;
        let e = sec(normalize_eve_line(l, EveInstance::Payload, ts(), &NoContext).expect("ok"));
        assert_eq!(e.rule.map(|r| r.source), Some("unknown".into()));
        let l = r#"{"timestamp":"2026-12-13T10:15:42Z","event_type":"alert","alert":{"signature_id":5,"metadata":{"vop_source":["custom_local"]}}}"#;
        let e = sec(normalize_eve_line(l, EveInstance::Payload, ts(), &NoContext).expect("ok"));
        assert_eq!(e.rule.map(|r| r.source), Some("custom_local".into()));
    }
}
