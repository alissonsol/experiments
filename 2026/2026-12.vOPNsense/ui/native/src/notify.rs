//! Requirements: GUI-001, GUI-002, MON-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42540194-a2bf-4d09-b92b-0efbedc5901e
//!
//! Desktop notification decisions of the native shell (design 21.3, 21.4,
//! D11). The shell watches the relayed event stream: every unacknowledged
//! attention item (finished long operation, critical alarm, required
//! approval) and every active, unacknowledged critical alarm raises one
//! desktop notification, and the tray keeps flashing while any attention item
//! is unacknowledged. An acknowledgement from any GUI or session (broadcast
//! as an `attention` event) stops it everywhere. After a (re)connect the
//! pending set is rebuilt from `GET /attention` and `GET /state`.
//!
//! Only the fields needed here are read from the JSON, so the shell keeps
//! working when the contracts gain fields. Notification texts never contain
//! secrets: they carry kinds, outcomes and the alarm's operator message.

use serde_json::Value;
use std::collections::{BTreeSet, HashSet};

/// Longest notification body (characters).
pub const MAX_BODY_CHARS: usize = 240;

/// A desktop notification to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    /// Title.
    pub title: String,
    /// Body.
    pub body: String,
    /// Critical (alarm or failure).
    pub critical: bool,
}

/// Extracts `(kind, payload)` from one SSE message, mirroring the
/// TypeScript `parseStreamEvent`: `data` is a `DomainEvent`
/// (`{"type", "data"}`), a `SequencedEvent` (`{"seq", "event"}`), or a bare
/// payload named by the SSE event.
pub fn parse_domain_event(name: &str, data: &str) -> Option<(String, Value)> {
    let parsed: Value = serde_json::from_str(data).ok()?;
    let obj = parsed.as_object()?;
    let ev = match (obj.get("event"), obj.get("seq")) {
        (Some(e @ Value::Object(_)), Some(Value::Number(_))) => e,
        _ => &parsed,
    };
    if let Some(kind) = ev.get("type").and_then(Value::as_str) {
        return ev.get("data").map(|d| (kind.to_owned(), d.clone()));
    }
    (name != "message").then(|| (name.to_owned(), ev.clone()))
}

/// Stable string key of an identifier value.
fn key(v: Option<&Value>) -> Option<String> {
    match v? {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn is_set(v: Option<&Value>) -> bool {
    v.is_some_and(|x| !x.is_null())
}

fn truncate(s: &str) -> String {
    if s.chars().count() <= MAX_BODY_CHARS {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(MAX_BODY_CHARS - 1).collect();
    out.push('…');
    out
}

/// Notification text for an attention item.
pub fn attention_notification(item: &Value) -> Notification {
    let kind = item.get("kind");
    let tag = kind
        .and_then(|k| k.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let critical = item.get("severity").and_then(Value::as_str) == Some("critical");
    match tag {
        "operation_completed" => {
            let outcome = kind
                .and_then(|k| k.get("outcome"))
                .and_then(Value::as_str)
                .unwrap_or("finished");
            let (title, verb) = match outcome {
                "succeeded" => ("Operation finished", "succeeded"),
                "failed" => ("Operation failed", "failed"),
                "rolled_back" => ("Operation rolled back", "was rolled back"),
                "cancelled" => ("Operation cancelled", "was cancelled"),
                _ => ("Operation finished", "finished"),
            };
            Notification {
                title: title.to_owned(),
                body: format!(
                    "A long-running operation {verb}. Open vOPNsense to review and acknowledge it."
                ),
                critical: critical || outcome != "succeeded",
            }
        }
        "critical_alarm" => Notification {
            title: "Critical alarm".to_owned(),
            body: "A critical alarm needs attention. Open vOPNsense to review and acknowledge it."
                .to_owned(),
            critical: true,
        },
        "approval_required" => Notification {
            title: "Approval required".to_owned(),
            body: "An action is waiting for operator approval in vOPNsense.".to_owned(),
            critical,
        },
        _ => Notification {
            title: "vOPNsense needs attention".to_owned(),
            body: "Open vOPNsense to review and acknowledge the pending item.".to_owned(),
            critical,
        },
    }
}

/// Tracks unacknowledged attention items and notified alarms. The notified
/// sets are pruned on acknowledgement, clearing and reseeding, so a GUI left
/// in the tray for weeks keeps only the IDs still relevant.
#[derive(Debug, Default, Clone)]
pub struct AttentionTracker {
    pending: BTreeSet<String>,
    notified_items: HashSet<String>,
    notified_alarms: HashSet<String>,
}

impl AttentionTracker {
    /// An empty tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of unacknowledged items.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// True while the tray must flash.
    pub fn flashing(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Applies one attention item (created or acknowledged).
    pub fn on_attention(&mut self, item: &Value) -> Option<Notification> {
        let id = key(item.get("id"))?;
        if is_set(item.get("acknowledged_at")) {
            self.pending.remove(&id);
            self.notified_items.remove(&id);
            return None;
        }
        self.pending.insert(id.clone());
        if !self.notified_items.insert(id) {
            return None;
        }
        // The alarm itself may already have been notified (or will be, by its
        // own event); one notification per critical alarm.
        let kind = item.get("kind");
        if kind.and_then(|k| k.get("kind")).and_then(Value::as_str) == Some("critical_alarm")
            && let Some(alarm) = key(kind.and_then(|k| k.get("alarm_id")))
            && !self.notified_alarms.insert(alarm)
        {
            return None;
        }
        Some(attention_notification(item))
    }

    /// Applies one alarm; notifies an active, unacknowledged critical alarm once.
    pub fn on_alarm(&mut self, alarm: &Value) -> Option<Notification> {
        let id = key(alarm.get("id"))?;
        if is_set(alarm.get("cleared_at")) {
            self.notified_alarms.remove(&id);
            return None;
        }
        if alarm.get("severity").and_then(Value::as_str) != Some("critical")
            || is_set(alarm.get("acknowledged_at"))
        {
            return None;
        }
        if !self.notified_alarms.insert(id) {
            return None;
        }
        let message = alarm
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("A critical alarm was raised.");
        Some(Notification {
            title: "Critical alarm".to_owned(),
            body: truncate(message),
            critical: true,
        })
    }

    /// Alarms contained in a state snapshot; notified alarms no longer
    /// listed (cleared while disconnected) are forgotten.
    pub fn on_snapshot(&mut self, snapshot: &Value) -> Vec<Notification> {
        let Some(alarms) = snapshot.get("alarms").and_then(Value::as_array) else {
            return Vec::new();
        };
        let present: HashSet<String> = alarms.iter().filter_map(|a| key(a.get("id"))).collect();
        self.notified_alarms.retain(|id| present.contains(id));
        alarms.iter().filter_map(|a| self.on_alarm(a)).collect()
    }

    /// Replaces the pending set with `GET /attention` (`{"items": [...]}`);
    /// items not seen before are notified.
    pub fn reseed(&mut self, list: &Value) -> Vec<Notification> {
        let Some(items) = list.get("items").and_then(Value::as_array) else {
            return Vec::new();
        };
        self.pending.clear();
        let present: HashSet<String> = items.iter().filter_map(|i| key(i.get("id"))).collect();
        self.notified_items.retain(|id| present.contains(id));
        items.iter().filter_map(|i| self.on_attention(i)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn item(id: &str, kind: Value, severity: &str, acked: bool) -> Value {
        json!({
            "id": id,
            "kind": kind,
            "severity": severity,
            "created_at": 1,
            "acknowledged_by": if acked { json!({"uid": 1000, "user": "op"}) } else { Value::Null },
            "acknowledged_at": if acked { json!(2) } else { Value::Null },
        })
    }

    fn op(outcome: &str) -> Value {
        json!({"kind": "operation_completed", "operation_id": "op-1", "outcome": outcome})
    }

    fn alarm(id: &str, severity: &str) -> Value {
        json!({"id": id, "code": "restart-limit-reached", "severity": severity, "component": "vm",
               "message": "The VM restart limit was reached.", "remediation": null, "raised_at": 1,
               "cleared_at": null, "acknowledged_by": null, "acknowledged_at": null})
    }

    #[test]
    fn parses_the_stream_event_shapes() {
        let d = parse_domain_event(
            "state",
            r#"{"type":"state","data":{"state":"operational"}}"#,
        )
        .unwrap();
        assert_eq!(
            (d.0.as_str(), d.1["state"].as_str()),
            ("state", Some("operational"))
        );
        let s = parse_domain_event(
            "message",
            r#"{"seq":4,"at":1,"event":{"type":"alarm","data":{"id":"a"}}}"#,
        )
        .unwrap();
        assert_eq!(s.0, "alarm");
        let b = parse_domain_event("attention", r#"{"id":"x"}"#).unwrap();
        assert_eq!((b.0.as_str(), b.1["id"].as_str()), ("attention", Some("x")));
        assert_eq!(parse_domain_event("message", r#"{"id":"x"}"#), None);
        assert_eq!(parse_domain_event("state", r#"{"type":"state"}"#), None);
        assert_eq!(parse_domain_event("state", "not json"), None);
        assert_eq!(parse_domain_event("state", "[1]"), None);
    }

    #[test]
    fn notifies_each_unacknowledged_item_once_and_flashes_until_acknowledged() {
        let mut t = AttentionTracker::new();
        assert!(!t.flashing());
        let n = t
            .on_attention(&item("i1", op("failed"), "warning", false))
            .unwrap();
        assert_eq!(n.title, "Operation failed");
        assert!(n.critical);
        assert!(t.flashing());
        assert_eq!(
            t.on_attention(&item("i1", op("failed"), "warning", false)),
            None,
            "no repeat"
        );
        let n2 = t
            .on_attention(&item(
                "i2",
                json!({"kind": "approval_required", "approval_id": "ap"}),
                "warning",
                false,
            ))
            .unwrap();
        assert_eq!(n2.title, "Approval required");
        assert!(!n2.critical);
        assert_eq!(t.pending(), 2);
        assert_eq!(
            t.on_attention(&item("i1", op("failed"), "warning", true)),
            None
        );
        assert_eq!(t.pending(), 1);
        t.on_attention(&item(
            "i2",
            json!({"kind": "approval_required"}),
            "warning",
            true,
        ));
        assert!(!t.flashing());
        // Items without an id are ignored.
        assert_eq!(t.on_attention(&json!({"kind": op("succeeded")})), None);
    }

    #[test]
    fn operation_outcomes_have_distinct_texts() {
        for (outcome, title, critical) in [
            ("succeeded", "Operation finished", false),
            ("failed", "Operation failed", true),
            ("rolled_back", "Operation rolled back", true),
            ("cancelled", "Operation cancelled", true),
            ("weird", "Operation finished", true),
        ] {
            let n = attention_notification(&item("x", op(outcome), "info", false));
            assert_eq!(
                (n.title.as_str(), n.critical),
                (title, critical),
                "{outcome}"
            );
        }
        let unknown =
            attention_notification(&item("x", json!({"kind": "other"}), "critical", false));
        assert_eq!(unknown.title, "vOPNsense needs attention");
        assert!(unknown.critical);
    }

    #[test]
    fn critical_alarms_notify_once_across_alarm_and_attention_events() {
        let mut t = AttentionTracker::new();
        let n = t.on_alarm(&alarm("a1", "critical")).unwrap();
        assert_eq!(n.body, "The VM restart limit was reached.");
        assert_eq!(t.on_alarm(&alarm("a1", "critical")), None);
        // The attention item for the same alarm flashes but does not notify again.
        let ai = item(
            "i9",
            json!({"kind": "critical_alarm", "alarm_id": "a1"}),
            "critical",
            false,
        );
        assert_eq!(t.on_attention(&ai), None);
        assert!(t.flashing());
        // Attention first, then the alarm event.
        let aj = item(
            "i10",
            json!({"kind": "critical_alarm", "alarm_id": "a2"}),
            "critical",
            false,
        );
        assert_eq!(t.on_attention(&aj).unwrap().title, "Critical alarm");
        assert_eq!(t.on_alarm(&alarm("a2", "critical")), None);
        // Non-critical, cleared or acknowledged alarms do not notify.
        assert_eq!(t.on_alarm(&alarm("w", "warning")), None);
        let mut cleared = alarm("c", "critical");
        cleared["cleared_at"] = json!(5);
        assert_eq!(t.on_alarm(&cleared), None);
        let mut acked = alarm("k", "critical");
        acked["acknowledged_at"] = json!(5);
        assert_eq!(t.on_alarm(&acked), None);
        assert_eq!(t.on_alarm(&json!({"severity": "critical"})), None, "no id");
        let mut numeric = alarm("n", "critical");
        numeric["id"] = json!(42);
        numeric["message"] = Value::Null;
        assert_eq!(
            t.on_alarm(&numeric).unwrap().body,
            "A critical alarm was raised."
        );
    }

    #[test]
    fn long_alarm_messages_are_truncated() {
        let mut t = AttentionTracker::new();
        let mut a = alarm("long", "critical");
        a["message"] = json!("é".repeat(1000));
        let n = t.on_alarm(&a).unwrap();
        assert_eq!(n.body.chars().count(), MAX_BODY_CHARS);
        assert!(n.body.ends_with('…'));
    }

    #[test]
    fn snapshots_and_reseeding() {
        let mut t = AttentionTracker::new();
        let snap = json!({"state": "degraded", "alarms": [alarm("a1", "critical"), alarm("a2", "warning")]});
        assert_eq!(t.on_snapshot(&snap).len(), 1);
        assert_eq!(t.on_snapshot(&snap).len(), 0);
        assert!(t.on_snapshot(&json!({})).is_empty());

        t.on_attention(&item("old", op("succeeded"), "info", false));
        let list = json!({"items": [item("old", op("succeeded"), "info", false), item("new", op("failed"), "warning", false)]});
        let n = t.reseed(&list);
        assert_eq!(n.len(), 1, "only the unseen item notifies");
        assert_eq!(t.pending(), 2);
        // Acknowledged elsewhere while disconnected: the reseed drops it.
        let n = t.reseed(&json!({"items": [item("new", op("failed"), "warning", false)]}));
        assert!(n.is_empty());
        assert_eq!(t.pending(), 1);
        assert!(t.reseed(&json!({"unexpected": true})).is_empty());
        assert_eq!(t.pending(), 1, "a malformed list keeps the current set");
    }

    #[test]
    fn notified_sets_are_pruned() {
        let mut t = AttentionTracker::new();
        t.on_attention(&item("i1", op("failed"), "warning", false));
        t.on_attention(&item("i2", op("failed"), "warning", false));
        assert_eq!(t.notified_items.len(), 2);
        t.on_attention(&item("i1", op("failed"), "warning", true));
        assert_eq!(
            t.notified_items.len(),
            1,
            "acknowledged items are forgotten"
        );
        t.reseed(&json!({"items": []}));
        assert!(
            t.notified_items.is_empty(),
            "reseed keeps only listed items"
        );

        t.on_alarm(&alarm("a1", "critical"));
        t.on_alarm(&alarm("a2", "critical"));
        let mut cleared = alarm("a1", "critical");
        cleared["cleared_at"] = json!(9);
        assert_eq!(t.on_alarm(&cleared), None);
        assert_eq!(t.notified_alarms.len(), 1, "cleared alarms are forgotten");
        // a2 is still active and listed: not notified again, kept.
        assert!(
            t.on_snapshot(&json!({"alarms": [alarm("a2", "critical")]}))
                .is_empty()
        );
        assert_eq!(t.notified_alarms.len(), 1);
        t.on_snapshot(&json!({"alarms": []}));
        assert!(
            t.notified_alarms.is_empty(),
            "alarms gone from the snapshot are forgotten"
        );
    }
}
