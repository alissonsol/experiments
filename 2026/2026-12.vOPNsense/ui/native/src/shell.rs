//! Requirements: GUI-001, GUI-002, MON-001, APP-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42603374-55c3-47c8-8d4a-f767c2335646
//!
//! State of the native shell outside the webview: it consumes the relayed
//! stream ([`RelayPayload`]) to keep the tray model and the attention
//! tracker current, decides the desktop notifications, and asks for a
//! reseed (`GET /state`, `GET /attention`) whenever the stream (re)opens or a
//! `resync` arrives. The Tauri glue in `app.rs` only executes the returned
//! [`Effects`]. Closing the window never touches the controller (APP-005).

use crate::notify::{AttentionTracker, Notification, parse_domain_event};
use crate::relay::{RelayPayload, StreamStatus};
use crate::tray::{TrayModel, TrayView};
use crate::uds_bridge::UdsBridge;
use serde_json::Value;
use vop_contracts::api::paths;

/// What the glue must do after an input.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Effects {
    /// Desktop notifications to show.
    pub notifications: Vec<Notification>,
    /// The tray view changed.
    pub tray_changed: bool,
    /// Fetch a [`Seed`] and apply it with this version using [`ShellState::on_seed`].
    pub seed: Option<SeedVersion>,
}

/// The two reads can race independent updates from the live relay.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SeedVersion {
    state: u64,
    alarms: u64,
    attention: u64,
}

/// Snapshot used to rebuild the shell state after a (re)connect.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Seed {
    /// `GET /state` (`StateSnapshot`), if it answered.
    pub state: Option<Value>,
    /// `GET /attention` (`AttentionList`), if it answered.
    pub attention: Option<Value>,
}

/// Fetches the seed over the bridge; failed parts are `None`.
pub async fn fetch_seed(bridge: &UdsBridge) -> Seed {
    let (state, attention) = tokio::join!(
        bridge.get_json(paths::STATE),
        bridge.get_json(paths::ATTENTION),
    );
    Seed {
        state: state.ok(),
        attention: attention.ok(),
    }
}

/// Tray and notification state of the shell.
#[derive(Debug, Default, Clone)]
pub struct ShellState {
    tray: TrayModel,
    tracker: AttentionTracker,
    version: SeedVersion,
}

impl ShellState {
    /// Initial state (connecting, nothing pending).
    pub fn new() -> Self {
        Self::default()
    }

    /// Current tray view.
    pub fn view(&self) -> TrayView {
        self.tray.view()
    }

    /// Current stream status (repeated to a webview that subscribes late).
    pub fn connection(&self) -> StreamStatus {
        self.tray.connection
    }

    fn finish(
        &mut self,
        before: TrayView,
        notifications: Vec<Notification>,
        needs_seed: bool,
    ) -> Effects {
        self.tray.pending_attention = self.tracker.pending();
        Effects {
            notifications,
            tray_changed: self.tray.view() != before,
            seed: needs_seed.then_some(self.version),
        }
    }

    fn apply_snapshot(&mut self, snapshot: &Value, alarms_current: bool) -> Vec<Notification> {
        if let Some(s) = snapshot.get("state").and_then(Value::as_str) {
            self.tray.state = Some(s.to_owned());
        }
        if alarms_current {
            self.tracker.on_snapshot(snapshot)
        } else {
            Vec::new()
        }
    }

    /// Applies one relay payload.
    pub fn on_payload(&mut self, payload: &RelayPayload) -> Effects {
        let before = self.view();
        match payload {
            RelayPayload::Status { status } => {
                self.version.state += 1;
                self.version.attention += 1;
                self.tray.connection = *status;
                let reopened = *status == StreamStatus::Open;
                if !reopened {
                    self.tray.state = None;
                }
                self.finish(before, Vec::new(), reopened)
            }
            RelayPayload::Message { event, data, .. } => {
                let Some((kind, body)) = parse_domain_event(event, data) else {
                    return self.finish(before, Vec::new(), false);
                };
                let mut notes = Vec::new();
                let mut seed = false;
                match kind.as_str() {
                    "state" => {
                        self.version.state += 1;
                        notes = self.apply_snapshot(&body, true);
                    }
                    "alarm" => {
                        self.version.alarms += 1;
                        notes.extend(self.tracker.on_alarm(&body));
                    }
                    "attention" => {
                        self.version.attention += 1;
                        notes.extend(self.tracker.on_attention(&body));
                    }
                    "resync" => {
                        self.version.state += 1;
                        self.version.attention += 1;
                        seed = true;
                    }
                    _ => {}
                }
                self.finish(before, notes, seed)
            }
        }
    }

    /// Apply only the parts still current after the asynchronous reads.
    pub fn on_seed(&mut self, version: SeedVersion, seed: &Seed) -> Effects {
        let before = self.view();
        let mut notes = Vec::new();
        if version.state == self.version.state
            && let Some(s) = &seed.state
        {
            notes.extend(self.apply_snapshot(s, version.alarms == self.version.alarms));
        }
        if version.attention == self.version.attention
            && let Some(a) = &seed.attention
        {
            notes.extend(self.tracker.reseed(a));
        }
        self.finish(before, notes, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{TestDir, TestServer};
    use crate::tray::TrayColour;
    use crate::uds_bridge::BridgeConfig;
    use serde_json::json;

    fn msg(event: &str, data: Value) -> RelayPayload {
        RelayPayload::Message {
            event: event.into(),
            data: data.to_string(),
            id: None,
        }
    }

    fn attention(id: &str, acked: bool) -> Value {
        json!({"id": id, "kind": {"kind": "approval_required", "approval_id": "ap1"}, "severity": "warning",
               "created_at": 1, "acknowledged_by": null, "acknowledged_at": if acked { json!(3) } else { Value::Null }})
    }

    #[test]
    fn status_drives_the_tray_and_reseeds_on_open() {
        let mut s = ShellState::new();
        assert_eq!(s.connection(), StreamStatus::Connecting);
        let e = s.on_payload(&RelayPayload::status(StreamStatus::Open));
        assert!(e.seed.is_some());
        assert!(
            e.tray_changed,
            "tooltip changes from not connected to unknown"
        );
        let e = s.on_payload(&RelayPayload::status(StreamStatus::Open));
        assert!(!e.tray_changed);
        let e = s.on_payload(&msg(
            "state",
            json!({"type": "state", "data": {"state": "operational", "alarms": []}}),
        ));
        assert!(e.tray_changed);
        assert_eq!(s.view().colour, TrayColour::Green);
        let e = s.on_payload(&RelayPayload::status(StreamStatus::Reconnecting));
        assert!(e.seed.is_none());
        assert_eq!(s.view().colour, TrayColour::Grey);
        assert_eq!(s.connection(), StreamStatus::Reconnecting);
    }

    #[test]
    fn events_notify_and_flash_until_acknowledged() {
        let mut s = ShellState::new();
        s.on_payload(&RelayPayload::status(StreamStatus::Open));
        let e = s.on_payload(&msg(
            "attention",
            json!({"type": "attention", "data": attention("i1", false)}),
        ));
        assert_eq!(e.notifications.len(), 1);
        assert!(e.tray_changed);
        assert!(s.view().flashing);
        let alarm = json!({"id": "a1", "severity": "critical", "message": "WAN down", "cleared_at": null, "acknowledged_at": null});
        let e = s.on_payload(&msg("alarm", json!({"type": "alarm", "data": alarm})));
        assert_eq!(e.notifications[0].body, "WAN down");
        let e = s.on_payload(&msg(
            "attention",
            json!({"type": "attention", "data": attention("i1", true)}),
        ));
        assert!(e.notifications.is_empty());
        assert!(
            !s.view().flashing,
            "acknowledged in any GUI stops the flashing"
        );
        assert!(
            s.on_payload(&msg(
                "resync",
                json!({"type": "resync", "data": {"reason": "lagged", "skipped": 3}})
            ))
            .seed
            .is_some()
        );
        let e = s.on_payload(&msg("metric", json!({"type": "metric", "data": {}})));
        assert_eq!(e, Effects::default());
        assert_eq!(
            s.on_payload(&msg("state", json!("garbage"))),
            Effects::default()
        );
    }

    #[test]
    fn seeds_rebuild_the_state() {
        let mut s = ShellState::new();
        s.on_payload(&RelayPayload::status(StreamStatus::Open));
        let seed = Seed {
            state: Some(json!({"state": "fail_closed", "alarms": [
                {"id": "a9", "severity": "critical", "message": "VM failed", "cleared_at": null, "acknowledged_at": null}
            ]})),
            attention: Some(json!({"items": [attention("p1", false)]})),
        };
        let e = s.on_seed(s.version, &seed);
        assert_eq!(e.notifications.len(), 2);
        assert!(e.tray_changed);
        assert_eq!(s.view().colour, TrayColour::Red);
        assert!(s.view().flashing);
        assert_eq!(s.on_seed(s.version, &Seed::default()), Effects::default());
        let e = s.on_seed(
            s.version,
            &Seed {
                state: None,
                attention: Some(json!({"items": []})),
            },
        );
        assert!(e.tray_changed);
        assert!(!s.view().flashing);
    }

    #[test]
    fn late_reads_cannot_hide_failure_or_reinstate_acknowledged_items() {
        let mut s = ShellState::new();
        let initial = s
            .on_payload(&RelayPayload::status(StreamStatus::Open))
            .seed
            .unwrap();
        let seed = Seed {
            state: Some(json!({"state": "operational", "alarms": []})),
            attention: Some(json!({"items": [attention("a1", false)]})),
        };
        s.on_payload(&msg("state", json!({"state": "fail_closed", "alarms": []})));
        s.on_seed(initial, &seed);
        assert_eq!(s.view().colour, TrayColour::Red);
        assert!(s.view().flashing);
        let resync = s.on_payload(&msg("resync", json!({}))).seed.unwrap();
        s.on_payload(&msg("attention", attention("a1", true)));
        s.on_payload(&msg("alarm", json!({"id": "a2", "severity": "warning"})));
        s.on_seed(resync, &seed);
        assert!(!s.view().flashing);
        assert_eq!(s.view().colour, TrayColour::Green);
        s.on_payload(&RelayPayload::status(StreamStatus::Reconnecting));
        s.on_payload(&RelayPayload::status(StreamStatus::Open));
        s.on_seed(resync, &seed);
        assert_eq!(s.view().colour, TrayColour::Grey);
        assert!(!s.view().flashing);
    }

    #[tokio::test]
    async fn fetches_the_seed_over_the_socket() {
        let dir = TestDir::new("shell-seed");
        let srv = TestServer::start(&dir.path().join("api.sock")).await;
        let bridge = UdsBridge::new(vec![srv.endpoint()], BridgeConfig::default());
        let seed = fetch_seed(&bridge).await;
        assert_eq!(
            seed.state.as_ref().map(|s| s["state"].clone()),
            Some(json!("operational"))
        );
        assert_eq!(
            seed.attention
                .as_ref()
                .map(|a| a["items"].as_array().map(Vec::len)),
            Some(Some(1))
        );
        let none = UdsBridge::new(
            vec![crate::uds_bridge::Endpoint::Path(dir.path().join("x.sock"))],
            BridgeConfig::default(),
        );
        assert_eq!(fetch_seed(&none).await, Seed::default());
    }
}
