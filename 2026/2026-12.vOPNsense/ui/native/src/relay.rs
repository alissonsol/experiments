//! Requirements: GUI-002, MON-001, APP-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42653c8c-d981-4fb1-a85e-f4b76d16397a
//!
//! Relay of the controller's live event stream into the webview (design
//! 21.1): the shell keeps one `GET /api/v1/events/stream` open over the Unix
//! socket, parses it ([`crate::sse`]) and hands every message, plus the
//! connection status, to a [`RelaySink`] (the Tauri event `vop-event`, the
//! tray and the notifier). When the stream breaks it reconnects with
//! exponential backoff, sends `Last-Event-ID`, and after a successful
//! reconnect delivers a synthetic `resync` message so the GUI reloads its
//! snapshot. A silent stream is treated as broken after the idle timeout.

use crate::sse::SseParser;
use crate::uds_bridge::UdsBridge;
use http_body_util::BodyExt;
use serde::Serialize;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

/// Stream connection status (same names as the TypeScript `ConnectionStatus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamStatus {
    /// First connection attempt.
    Connecting,
    /// Stream open.
    Open,
    /// Interrupted; retrying.
    Reconnecting,
    /// Relay stopped.
    Closed,
}

/// Payload of the Tauri event `vop-event`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RelayPayload {
    /// One SSE message (`data` is the raw JSON text).
    Message {
        /// SSE event name.
        event: String,
        /// SSE data.
        data: String,
        /// SSE last event ID.
        id: Option<String>,
    },
    /// Connection status.
    Status {
        /// Status.
        status: StreamStatus,
    },
}

impl RelayPayload {
    /// Status payload.
    pub fn status(status: StreamStatus) -> Self {
        RelayPayload::Status { status }
    }

    /// Synthetic `resync` message (a `DomainEvent::Resync`).
    pub fn resync(reason: &str) -> Self {
        RelayPayload::Message {
            event: "resync".to_owned(),
            data:
                serde_json::json!({"type": "resync", "data": {"reason": reason, "skipped": null}})
                    .to_string(),
            id: None,
        }
    }
}

/// Receives relay output.
pub trait RelaySink: Send + Sync {
    /// Delivers one payload (called in stream order).
    fn deliver(&self, payload: RelayPayload);
}

/// Smallest reconnect delay a server `retry:` can request.
pub const MIN_RETRY: Duration = Duration::from_millis(250);

/// Exponential backoff.
#[derive(Debug, Clone)]
pub struct Backoff {
    base: Duration,
    max: Duration,
    attempt: u32,
}

impl Backoff {
    /// Backoff starting at `base`, capped at `max`.
    pub fn new(base: Duration, max: Duration) -> Self {
        Backoff {
            base,
            max,
            attempt: 0,
        }
    }

    /// Next delay (doubles each call up to the cap).
    pub fn next_delay(&mut self) -> Duration {
        let factor = 1u32.checked_shl(self.attempt.min(16)).unwrap_or(u32::MAX);
        self.attempt = self.attempt.saturating_add(1);
        self.base.saturating_mul(factor).min(self.max)
    }

    /// Back to the first delay (after a successful connection).
    pub fn reset(&mut self) {
        self.attempt = 0;
    }

    /// Server-requested base delay (`retry:`), at least [`MIN_RETRY`] and
    /// at most the cap, so a `retry: 0` cannot cause a reconnect loop.
    pub fn set_base(&mut self, base: Duration) {
        self.base = base.max(MIN_RETRY).min(self.max);
    }
}

/// Relay settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayConfig {
    /// First reconnect delay.
    pub backoff_initial: Duration,
    /// Longest reconnect delay.
    pub backoff_max: Duration,
    /// A stream silent this long is considered broken (the controller sends
    /// metrics every 2 s and keepalive comments).
    pub idle_timeout: Duration,
}

impl Default for RelayConfig {
    fn default() -> Self {
        RelayConfig {
            backoff_initial: Duration::from_millis(500),
            backoff_max: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(60),
        }
    }
}

/// Resolves once `stop` is `true` or its sender is gone.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    loop {
        if *stop.borrow_and_update() {
            return;
        }
        if stop.changed().await.is_err() {
            return;
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum StreamEnd {
    Stopped,
    Broken,
}

/// Runs the relay until `stop` becomes `true` (or its sender is dropped);
/// delivers `Closed` last.
pub async fn run_relay(
    bridge: Arc<UdsBridge>,
    sink: Arc<dyn RelaySink>,
    cfg: RelayConfig,
    mut stop: watch::Receiver<bool>,
) {
    let mut backoff = Backoff::new(cfg.backoff_initial, cfg.backoff_max);
    let mut last_id: Option<String> = None;
    let mut interrupted = false;
    sink.deliver(RelayPayload::status(StreamStatus::Connecting));
    loop {
        let opened = tokio::select! {
            r = bridge.open_stream(last_id.as_deref()) => r,
            () = stopped(&mut stop) => break,
        };
        if let Ok(mut body) = opened {
            sink.deliver(RelayPayload::status(StreamStatus::Open));
            if interrupted {
                sink.deliver(RelayPayload::resync("reconnected"));
            }
            backoff.reset();
            let mut parser = SseParser::resume(last_id.clone());
            let end = loop {
                tokio::select! {
                    () = stopped(&mut stop) => break StreamEnd::Stopped,
                    f = tokio::time::timeout(cfg.idle_timeout, body.frame()) => match f {
                        Ok(Some(Ok(frame))) => {
                            let Ok(data) = frame.into_data() else { continue };
                            match parser.feed(&data) {
                                Ok(msgs) => {
                                    for m in msgs {
                                        sink.deliver(RelayPayload::Message { event: m.event, data: m.data, id: m.id });
                                    }
                                    if parser.last_event_id() != last_id.as_deref() {
                                        last_id = parser.last_event_id().map(str::to_owned);
                                    }
                                }
                                Err(_) => break StreamEnd::Broken,
                            }
                        }
                        // Timeout, end of stream or a transport error.
                        _ => break StreamEnd::Broken,
                    },
                }
            };
            if let Some(ms) = parser.retry_ms() {
                backoff.set_base(Duration::from_millis(ms));
            }
            if end == StreamEnd::Stopped {
                break;
            }
        }
        interrupted = true;
        sink.deliver(RelayPayload::status(StreamStatus::Reconnecting));
        let delay = backoff.next_delay();
        tokio::select! {
            () = tokio::time::sleep(delay) => {}
            () = stopped(&mut stop) => break,
        }
    }
    sink.deliver(RelayPayload::status(StreamStatus::Closed));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{StreamScript, TestDir, TestServer};
    use crate::uds_bridge::{BridgeConfig, Endpoint};
    use std::sync::Mutex;

    #[derive(Default)]
    struct Recorder(Mutex<Vec<RelayPayload>>);

    impl RelaySink for Recorder {
        fn deliver(&self, payload: RelayPayload) {
            if let Ok(mut v) = self.0.lock() {
                v.push(payload);
            }
        }
    }

    impl Recorder {
        fn take(&self) -> Vec<RelayPayload> {
            self.0.lock().map(|v| v.clone()).unwrap_or_default()
        }

        fn events(&self) -> Vec<String> {
            self.take()
                .into_iter()
                .map(|p| match p {
                    RelayPayload::Message { event, id, .. } => {
                        format!("{event}#{}", id.unwrap_or_default())
                    }
                    RelayPayload::Status { status } => format!("{status:?}"),
                })
                .collect()
        }
    }

    fn fast() -> RelayConfig {
        RelayConfig {
            backoff_initial: Duration::from_millis(20),
            backoff_max: Duration::from_millis(80),
            idle_timeout: Duration::from_secs(5),
        }
    }

    async fn wait_for(rec: &Recorder, pred: impl Fn(&[RelayPayload]) -> bool) {
        for _ in 0..500 {
            if pred(&rec.take()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("condition not reached: {:?}", rec.events());
    }

    #[test]
    fn backoff_doubles_caps_and_resets() {
        let mut b = Backoff::new(Duration::from_millis(100), Duration::from_millis(500));
        let d: Vec<u128> = (0..5).map(|_| b.next_delay().as_millis()).collect();
        assert_eq!(d, vec![100, 200, 400, 500, 500]);
        b.reset();
        assert_eq!(b.next_delay(), Duration::from_millis(100));
        b.set_base(Duration::from_secs(10));
        assert_eq!(b.next_delay(), Duration::from_millis(500));
        // `retry: 0` (or tiny values) cannot cause a tight reconnect loop.
        let mut z = Backoff::new(Duration::from_millis(100), Duration::from_secs(30));
        z.set_base(Duration::ZERO);
        assert_eq!(z.next_delay(), MIN_RETRY);
        z.set_base(Duration::from_millis(1));
        z.reset();
        assert_eq!(z.next_delay(), MIN_RETRY);
        let mut long = Backoff::new(Duration::from_millis(1), Duration::from_secs(60));
        for _ in 0..100 {
            assert!(long.next_delay() <= Duration::from_secs(60));
        }
    }

    #[test]
    fn payloads_serialize_for_the_webview() {
        assert_eq!(
            serde_json::to_value(RelayPayload::status(StreamStatus::Reconnecting)).unwrap(),
            serde_json::json!({"type": "status", "status": "reconnecting"})
        );
        let RelayPayload::Message { event, data, id } = RelayPayload::resync("reconnected") else {
            panic!("message expected")
        };
        assert_eq!((event.as_str(), id), ("resync", None));
        let v: serde_json::Value = serde_json::from_str(&data).unwrap();
        assert_eq!(v["data"]["reason"], "reconnected");
        assert_eq!(
            serde_json::to_value(RelayPayload::Message {
                event: "state".into(),
                data: "{}".into(),
                id: Some("3".into())
            })
            .unwrap(),
            serde_json::json!({"type": "message", "event": "state", "data": "{}", "id": "3"})
        );
        assert_eq!(RelayConfig::default().idle_timeout, Duration::from_secs(60));
    }

    #[tokio::test]
    async fn relays_messages_reconnects_with_last_event_id_and_resyncs() {
        let dir = TestDir::new("relay-main");
        let srv = TestServer::start(&dir.path().join("api.sock")).await;
        srv.push_stream(StreamScript::events(
            &[
                ("state", "1", "{\"type\":\"state\",\"data\":{}}"),
                ("metric", "2", "{}"),
            ],
            false,
        ));
        srv.push_stream(StreamScript::status(503));
        srv.push_stream(StreamScript::events(&[("alarm", "3", "{}")], true));
        let bridge = Arc::new(UdsBridge::new(
            vec![srv.endpoint()],
            BridgeConfig::default(),
        ));
        let rec = Arc::new(Recorder::default());
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(run_relay(bridge, rec.clone(), fast(), rx));
        wait_for(&rec, |p| {
            p.iter()
                .any(|x| matches!(x, RelayPayload::Message { event, .. } if event == "alarm"))
        })
        .await;
        tx.send(true).unwrap();
        task.await.unwrap();
        assert_eq!(
            rec.events(),
            vec![
                "Connecting",
                "Open",
                "state#1",
                "metric#2",
                "Reconnecting",
                "Reconnecting",
                "Open",
                "resync#",
                "alarm#3",
                "Closed"
            ]
        );
        assert_eq!(
            srv.last_event_ids(),
            vec![None, Some("2".into()), Some("2".into())]
        );
    }

    #[tokio::test]
    async fn reconnects_from_last_complete_event_and_honours_an_id_reset() {
        let dir = TestDir::new("relay-partial");
        let srv = TestServer::start(&dir.path().join("api.sock")).await;
        srv.push_stream(StreamScript::raw(
            b"id: 7\ndata: {}\n\nid: 8\ndata: cut",
            false,
        ));
        srv.push_stream(StreamScript::raw(b": keepalive\n\n", false));
        srv.push_stream(StreamScript::raw(b"id: 8\ndata: {}\n\nid:\n\n", false));
        srv.push_stream(StreamScript::events(&[("state", "9", "{}")], true));
        let bridge = Arc::new(UdsBridge::new(
            vec![srv.endpoint()],
            BridgeConfig::default(),
        ));
        let rec = Arc::new(Recorder::default());
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(run_relay(bridge, rec.clone(), fast(), rx));
        wait_for(&rec, |_| rec.events().contains(&"state#9".to_owned())).await;
        tx.send(true).unwrap();
        task.await.unwrap();
        assert_eq!(
            srv.last_event_ids(),
            vec![None, Some("7".into()), Some("7".into()), None]
        );
        assert!(rec.events().contains(&"message#8".to_owned()));
    }

    #[tokio::test]
    async fn retries_until_the_controller_appears_then_stops_when_the_sender_drops() {
        let dir = TestDir::new("relay-late");
        let path = dir.path().join("api.sock");
        let bridge = Arc::new(UdsBridge::new(
            vec![Endpoint::Path(path.clone())],
            BridgeConfig::default(),
        ));
        let rec = Arc::new(Recorder::default());
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(run_relay(bridge, rec.clone(), fast(), rx));
        wait_for(&rec, |p| {
            p.iter()
                .filter(|x| **x == RelayPayload::status(StreamStatus::Reconnecting))
                .count()
                >= 2
        })
        .await;
        let srv = TestServer::start(&path).await;
        srv.push_stream(StreamScript::events(&[("state", "9", "{}")], true));
        wait_for(&rec, |p| {
            p.iter()
                .any(|x| matches!(x, RelayPayload::Message { event, .. } if event == "state"))
        })
        .await;
        drop(tx);
        task.await.unwrap();
        let ev = rec.events();
        assert_eq!(ev.first().map(String::as_str), Some("Connecting"));
        assert!(ev.contains(&"resync#".to_owned()), "{ev:?}");
        assert_eq!(ev.last().map(String::as_str), Some("Closed"));
    }

    #[tokio::test]
    async fn idle_streams_and_server_retry_hints_reconnect() {
        let dir = TestDir::new("relay-idle");
        let srv = TestServer::start(&dir.path().join("api.sock")).await;
        // Opens, sends a retry hint and an id, then stays silent.
        srv.push_stream(StreamScript::raw(b"retry: 10\nid: 77\n: hello\n\n", true));
        srv.push_stream(StreamScript::events(&[("config", "78", "{}")], true));
        let bridge = Arc::new(UdsBridge::new(
            vec![srv.endpoint()],
            BridgeConfig::default(),
        ));
        let rec = Arc::new(Recorder::default());
        let (tx, rx) = watch::channel(false);
        let cfg = RelayConfig {
            idle_timeout: Duration::from_millis(150),
            ..fast()
        };
        let task = tokio::spawn(run_relay(bridge, rec.clone(), cfg, rx));
        wait_for(&rec, |p| {
            p.iter()
                .any(|x| matches!(x, RelayPayload::Message { event, .. } if event == "config"))
        })
        .await;
        tx.send(true).unwrap();
        task.await.unwrap();
        assert_eq!(
            srv.last_event_ids().get(1).cloned().flatten().as_deref(),
            Some("77")
        );
    }

    #[tokio::test]
    async fn oversized_streams_are_dropped_and_stop_while_connecting_or_waiting() {
        let dir = TestDir::new("relay-overflow");
        let srv = TestServer::start(&dir.path().join("api.sock")).await;
        let huge = vec![b'x'; crate::sse::MAX_LINE + 10];
        srv.push_stream(StreamScript::raw(&huge, true));
        let bridge = Arc::new(UdsBridge::new(
            vec![srv.endpoint()],
            BridgeConfig::default(),
        ));
        let rec = Arc::new(Recorder::default());
        let (tx, rx) = watch::channel(false);
        let cfg = RelayConfig {
            backoff_initial: Duration::from_secs(30),
            backoff_max: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(30),
        };
        let task = tokio::spawn(run_relay(bridge, rec.clone(), cfg, rx));
        // Overflow breaks the stream; the relay then waits 30 s, and stop ends the wait.
        wait_for(&rec, |p| {
            p.contains(&RelayPayload::status(StreamStatus::Open)) && srv.stream_requests() >= 1
        })
        .await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rec.events().last().map(String::as_str), Some("Closed"));

        // Stop while the connection attempt is pending (server never answers).
        let hang = TestServer::start(&dir.path().join("hang.sock")).await;
        hang.set_stream_hang(true);
        let bridge = Arc::new(UdsBridge::new(
            vec![hang.endpoint()],
            BridgeConfig::default(),
        ));
        let rec = Arc::new(Recorder::default());
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(run_relay(bridge, rec.clone(), fast(), rx));
        wait_for(&rec, |_| hang.stream_requests() >= 1).await;
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rec.events(), vec!["Connecting", "Closed"]);
    }
}
