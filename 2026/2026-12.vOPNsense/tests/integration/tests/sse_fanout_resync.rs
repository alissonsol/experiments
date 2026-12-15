//! Requirements: GUI-002, APP-006, MON-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42c3b387-9ae0-46af-8eb6-b15bb4ec12c0
//!
//! Server-sent events over the controller's real Unix socket transport
//! (design 7.4): every subscriber receives every event in sequence order
//! (fan-out), a kind filter only passes the wanted kinds, a reconnect with
//! `?since=` replays what was missed, and a client that stops reading
//! while more than the bus capacity is published receives a `resync`
//! frame with the number of skipped events and then continues with live
//! events.

use std::time::Duration;
use vop_domain::attention::AttentionItem;
use vop_domain::events::DomainEvent;
use vop_domain::ids::AlarmId;
use vop_itest::Itest;
use vop_itest::http::Sse;
use vopnsensed::clock::Clock;
use vopnsensed::events::BUS_CAPACITY;

const STREAM: &str = "/api/v1/events/stream";

fn publish(h: &Itest, n: usize) -> Vec<u64> {
    (0..n)
        .map(|_| {
            h.ctx
                .bus
                .publish(DomainEvent::Attention(AttentionItem::for_alarm(
                    AlarmId::new(),
                    h.clock.now(),
                )))
        })
        .collect()
}

async fn ids(sse: &mut Sse, n: usize) -> Vec<u64> {
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        let Some(ev) = sse.next(Duration::from_secs(10)).await else {
            break;
        };
        if ev.event == "attention" {
            out.push(ev.id.and_then(|i| i.parse().ok()).unwrap_or(0));
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fan_out_filter_and_replay() {
    let h = Itest::new().await.expect("harness");
    let mut a = Sse::open(&h.api_socket, STREAM).await.expect("a");
    let mut b = Sse::open(&h.api_socket, STREAM).await.expect("b");
    let mut only_state = Sse::open(&h.api_socket, &format!("{STREAM}?kind=state"))
        .await
        .expect("filtered");
    assert_eq!((a.status, b.status, only_state.status), (200, 200, 200));
    // The streams are registered once the handler ran; give it a moment.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let sent = publish(&h, 500);
    assert_eq!(ids(&mut a, 500).await, sent, "subscriber a");
    assert_eq!(ids(&mut b, 500).await, sent, "subscriber b");
    // The state-only subscriber sees a state change but no attention item.
    h.ctx.state.raise_alarm(
        "itest_state_change",
        vop_domain::alarm::AlarmSeverity::Warning,
        vop_domain::security::Component::Controller,
        "state change for the filtered stream",
    );
    let first = only_state
        .next(Duration::from_secs(10))
        .await
        .expect("filtered event");
    assert_ne!(first.event, "attention", "{first:?}");

    // A reconnecting client resumes from its last id.
    drop(b);
    let resume_from = sent[249];
    let mut c = Sse::open(&h.api_socket, &format!("{STREAM}?since={resume_from}"))
        .await
        .expect("resume");
    assert_eq!(
        ids(&mut c, 250).await,
        sent[250..].to_vec(),
        "replay after reconnect"
    );
    let more = publish(&h, 3);
    assert_eq!(ids(&mut c, 3).await, more, "live after replay");
    assert_eq!(ids(&mut a, 3).await, more);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lagging_subscriber_gets_resync_then_live_events() {
    let h = Itest::new().await.expect("harness");
    let mut fast = Sse::open(&h.api_socket, STREAM).await.expect("fast");
    let mut slow = Sse::open(&h.api_socket, STREAM).await.expect("slow");
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The slow client reads nothing while far more than the bus capacity
    // (plus what the socket buffers hold) is published.
    let total = BUS_CAPACITY * 3;
    let reader = tokio::spawn(async move {
        let mut n = 0usize;
        let mut resyncs = 0usize;
        while n < total {
            match fast.next(Duration::from_secs(2)).await {
                Some(ev) if ev.event == "attention" => n += 1,
                Some(ev) if ev.event == "resync" => resyncs += 1,
                Some(_) => {}
                None => break,
            }
        }
        (n, resyncs, fast)
    });
    let mut published = 0usize;
    while published < total {
        publish(&h, 4096);
        published += 4096;
        tokio::task::yield_now().await;
    }
    let (fast_seen, fast_resyncs, mut fast) = reader.await.expect("reader");
    // Now the slow client reads: it lagged and is told to reload.
    let mut resync = None;
    let mut before = 0usize;
    while let Some(ev) = slow.next(Duration::from_secs(30)).await {
        if ev.event == "resync" {
            resync = Some(ev);
            break;
        }
        before += 1;
    }
    let resync = resync.expect("resync frame");
    let notice = resync.json();
    assert!(
        notice["reason"]
            .as_str()
            .is_some_and(|r| r.contains("lagged")),
        "{notice}"
    );
    let skipped = notice["skipped"].as_u64().expect("skipped count");
    assert!(skipped > 0, "{notice}");
    assert!(
        before < total,
        "the slow client did not receive everything ({before})"
    );
    assert!(
        before as u64 + skipped <= total as u64,
        "delivered {before} + skipped {skipped} > published {total}"
    );
    // The client continues with live events after the resync notice.
    let marker = publish(&h, 1)[0];
    let mut got_marker = false;
    while let Some(ev) = slow.next(Duration::from_secs(30)).await {
        if ev.id.as_deref() == Some(marker.to_string().as_str()) {
            got_marker = true;
            break;
        }
    }
    assert!(got_marker, "live delivery after resync");
    // The reading subscriber was not affected by the slow one.
    assert!(fast_seen + fast_resyncs > 0);
    assert_eq!(ids(&mut fast, 1).await.last().copied(), Some(marker));
    eprintln!(
        "fast: {fast_seen} events, {fast_resyncs} resyncs; slow: {before} before resync, {skipped} skipped"
    );
}
