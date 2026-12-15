//! Requirements: GUI-001, GUI-002, LOG-003, MON-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4249abc1-2119-453f-953c-eda8e1f4f2bd
//!
//! Event bus (design 7.4): a `tokio::sync::broadcast` channel of
//! sequenced [`DomainEvent`]s (capacity 65,536) feeding the SSE fan-out of
//! both GUIs, plus a bounded history for `GET /events?since=&kind=` and for
//! SSE reconnects with `Last-Event-ID`. A subscriber that lags behind the
//! channel receives a `resync` event and reloads its snapshot.

use crate::clock::Clock;
use axum::response::sse::Event;
use futures::Stream;
use parking_lot::Mutex;
use std::collections::{BTreeSet, VecDeque};
use std::convert::Infallible;
use std::sync::Arc;
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;
use vop_contracts::api::{EventsPage, EventsQuery, SequencedEvent, page_size};
use vop_domain::events::{DomainEvent, EventKind, ResyncNotice};

/// Broadcast channel capacity (design 7.4).
pub const BUS_CAPACITY: usize = 65_536;
/// Events kept for `GET /events` and SSE replay.
pub const HISTORY_LEN: usize = 10_000;

/// The controller event bus.
#[derive(Debug)]
pub struct EventBus {
    tx: broadcast::Sender<SequencedEvent>,
    inner: Mutex<History>,
    clock: Arc<dyn Clock>,
}

#[derive(Debug)]
struct History {
    next_seq: u64,
    events: VecDeque<SequencedEvent>,
    cap: usize,
}

impl EventBus {
    /// A bus with the design capacity.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self::with_capacity(clock, BUS_CAPACITY, HISTORY_LEN)
    }

    /// A bus with explicit channel and history sizes (tests).
    pub fn with_capacity(clock: Arc<dyn Clock>, channel: usize, history: usize) -> Self {
        let (tx, _) = broadcast::channel(channel.max(1));
        EventBus {
            tx,
            inner: Mutex::new(History {
                next_seq: 1,
                events: VecDeque::with_capacity(history.min(HISTORY_LEN)),
                cap: history.max(1),
            }),
            clock,
        }
    }

    /// Publishes `event` and returns its sequence number. Sequence numbers
    /// are assigned and broadcast under one lock, so every subscriber sees
    /// them in increasing order.
    pub fn publish(&self, event: DomainEvent) -> u64 {
        let mut h = self.inner.lock();
        let seq = h.next_seq;
        h.next_seq += 1;
        let ev = SequencedEvent {
            seq,
            at: self.clock.now(),
            event,
        };
        if h.events.len() == h.cap {
            h.events.pop_front();
        }
        h.events.push_back(ev.clone());
        // No receiver is not an error: the history still records the event.
        let _ = self.tx.send(ev);
        seq
    }

    /// A new live subscription.
    pub fn subscribe(&self) -> broadcast::Receiver<SequencedEvent> {
        self.tx.subscribe()
    }

    /// Sequence number of the newest published event (0 if none).
    pub fn last_seq(&self) -> u64 {
        self.inner.lock().next_seq - 1
    }

    /// Subscribes and returns the history after `since` atomically, so no
    /// event is lost or duplicated between replay and live delivery.
    pub fn subscribe_from(
        &self,
        since: u64,
    ) -> (Vec<SequencedEvent>, broadcast::Receiver<SequencedEvent>) {
        let h = self.inner.lock();
        let rx = self.tx.subscribe();
        let replay = h.events.iter().filter(|e| e.seq > since).cloned().collect();
        (replay, rx)
    }

    /// `GET /events?since=&kind=&limit=`.
    pub fn query(&self, q: &EventsQuery) -> EventsPage {
        let kinds: BTreeSet<EventKind> = q.kinds().into_iter().collect();
        let since = q.since.unwrap_or(0);
        let limit = page_size(q.limit) as usize;
        let h = self.inner.lock();
        let mut matching = h
            .events
            .iter()
            .filter(|e| e.seq > since && (kinds.is_empty() || kinds.contains(&e.event.kind())));
        let events: Vec<SequencedEvent> = matching.by_ref().take(limit).cloned().collect();
        let more = matching.next().is_some();
        let next_since = events.last().map_or(since, |e| e.seq);
        EventsPage {
            events,
            next_since,
            more,
        }
    }
}

/// Converts a sequenced event into an SSE frame (`event: <name>`,
/// `id: <seq>`, `data: <json>`).
pub fn sse_frame(ev: &SequencedEvent) -> Event {
    let data = ev.event.sse_data().unwrap_or_else(|_| "null".to_owned());
    Event::default()
        .event(ev.event.sse_name())
        .id(ev.seq.to_string())
        .data(data)
}

fn resync_frame(skipped: Option<u64>, reason: &str) -> Event {
    let ev = DomainEvent::Resync(ResyncNotice {
        reason: reason.to_owned(),
        skipped,
    });
    let data = ev.sse_data().unwrap_or_else(|_| "null".to_owned());
    Event::default().event(ev.sse_name()).data(data)
}

/// SSE stream for one client: replay of `replay`, then live events,
/// optionally filtered by `kinds`. A lagging client gets a `resync` frame
/// with the number of skipped events and continues with live events.
pub fn sse_stream(
    replay: Vec<SequencedEvent>,
    rx: broadcast::Receiver<SequencedEvent>,
    kinds: BTreeSet<EventKind>,
) -> impl Stream<Item = Result<Event, Infallible>> + Send + 'static {
    let wanted =
        move |k: EventKind| kinds.is_empty() || kinds.contains(&k) || k == EventKind::Resync;
    let last = replay.last().map_or(0, |e| e.seq);
    let wanted_replay = wanted.clone();
    let replayed = futures::stream::iter(
        replay
            .into_iter()
            .filter(move |e| wanted_replay(e.event.kind()))
            .map(|e| Ok(sse_frame(&e))),
    );
    let live = futures::stream::unfold((rx, last), move |(mut rx, last)| {
        let wanted = wanted.clone();
        async move {
            loop {
                match rx.recv().await {
                    Ok(e) if e.seq <= last || !wanted(e.event.kind()) => continue,
                    Ok(e) => return Some((Ok(sse_frame(&e)), (rx, e.seq))),
                    Err(RecvError::Lagged(n)) => {
                        return Some((
                            Ok(resync_frame(
                                Some(n),
                                "subscriber lagged behind the event bus",
                            )),
                            (rx, last),
                        ));
                    }
                    Err(RecvError::Closed) => return None,
                }
            }
        }
    });
    futures::StreamExt::chain(replayed, live)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use futures::StreamExt;
    use vop_domain::UtcTimestamp;
    use vop_domain::events::ResyncNotice;

    fn bus(channel: usize, history: usize) -> EventBus {
        EventBus::with_capacity(
            Arc::new(ManualClock::new(UtcTimestamp::from_millis(5))),
            channel,
            history,
        )
    }

    fn note(n: u64) -> DomainEvent {
        DomainEvent::Resync(ResyncNotice {
            reason: format!("n{n}"),
            skipped: Some(n),
        })
    }

    fn metric() -> DomainEvent {
        DomainEvent::Metric(vop_domain::events::MetricSample {
            name: "m".into(),
            ts: UtcTimestamp::from_millis(1),
            value: Some(1.0),
            unit: vop_domain::events::MetricUnit::Count,
            interval_ms: 2000,
            labels: Default::default(),
        })
    }

    #[test]
    fn publish_assigns_increasing_sequence_and_bounds_history() {
        let b = bus(16, 3);
        assert_eq!(b.last_seq(), 0);
        for i in 0..5 {
            assert_eq!(b.publish(note(i)), i + 1);
        }
        assert_eq!(b.last_seq(), 5);
        let page = b.query(&EventsQuery::default());
        assert_eq!(
            page.events.iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![3, 4, 5]
        );
        assert!(!page.more);
        assert_eq!(page.next_since, 5);
        assert_eq!(page.events[0].at.as_millis(), 5);
    }

    #[test]
    fn query_filters_by_kind_since_and_limit() {
        let b = bus(16, 100);
        b.publish(note(1));
        b.publish(metric());
        b.publish(metric());
        b.publish(note(2));
        let q = EventsQuery {
            since: Some(1),
            kind: Some("metric".into()),
            limit: Some(1),
        };
        let page = b.query(&q);
        assert_eq!(page.events.len(), 1);
        assert_eq!(page.events[0].seq, 2);
        assert!(page.more);
        assert_eq!(page.next_since, 2);
        let empty = b.query(&EventsQuery {
            since: Some(10),
            kind: None,
            limit: None,
        });
        assert!(empty.events.is_empty());
        assert_eq!(empty.next_since, 10);
    }

    #[tokio::test]
    async fn sse_replays_then_streams_live_without_duplicates() {
        let b = Arc::new(bus(16, 100));
        b.publish(note(1));
        b.publish(note(2));
        let (replay, rx) = b.subscribe_from(1);
        assert_eq!(replay.len(), 1);
        let mut s = Box::pin(sse_stream(replay, rx, BTreeSet::new()));
        b.publish(note(3));
        let first = s.next().await.expect("replayed").expect("ok");
        let second = s.next().await.expect("live").expect("ok");
        let text = format!("{first:?}{second:?}");
        assert!(text.contains("n2") && text.contains("n3"), "{text}");
    }

    #[tokio::test]
    async fn sse_filters_kinds_and_resyncs_on_lag() {
        let b = Arc::new(bus(2, 100));
        let rx = b.subscribe();
        let kinds: BTreeSet<EventKind> = [EventKind::Metric].into_iter().collect();
        for i in 0..5 {
            b.publish(DomainEvent::Config(vop_domain::events::ConfigEvent {
                revision: vop_domain::RevisionId(i),
                change: vop_domain::events::ConfigChange::Applied,
                ts: UtcTimestamp::from_millis(1),
            }));
        }
        b.publish(metric());
        let mut s = Box::pin(sse_stream(Vec::new(), rx, kinds));
        let first = format!("{:?}", s.next().await.expect("frame").expect("ok"));
        assert!(
            first.contains("resync") && first.contains("lagged"),
            "{first}"
        );
        let next = format!("{:?}", s.next().await.expect("frame").expect("ok"));
        assert!(next.contains("metric"), "{next}");
        drop(b);
        assert!(s.next().await.is_none());
    }

    #[test]
    fn frames_carry_name_and_id() {
        let ev = SequencedEvent {
            seq: 9,
            at: UtcTimestamp::from_millis(1),
            event: metric(),
        };
        let f = format!("{:?}", sse_frame(&ev));
        assert!(f.contains("metric") && f.contains('9'), "{f}");
    }
}
