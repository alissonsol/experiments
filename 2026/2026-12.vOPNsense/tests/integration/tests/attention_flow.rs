//! Requirements: GUI-001, GUI-002, APP-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 426ac9d3-9856-45fc-b684-c666826ac8b0
//!
//! Attention flow (decision D11, design 21.3): an operator-started
//! operation that takes longer than 5 s completes ⇒ an attention item is
//! persisted and broadcast as an SSE `attention` event to every
//! subscriber ⇒ one GUI (the browser, over HTTPS with CSRF) acknowledges
//! it ⇒ the acknowledgement is broadcast so the other GUI stops too; the
//! item leaves the pending list and a second acknowledgement is
//! idempotent (no further broadcast). A short operation creates no item.

use std::sync::Arc;
use std::time::Duration;
use vop_domain::operation::{OperationState, ResourceDomain};
use vop_itest::harness::Send;
use vop_itest::http::{Sse, SseEvent};
use vop_itest::{Builder, Itest};
use vopnsensed::ops::{FnStep, OpSpec, Origin};
use vopnsensed::testkit::operator;

const STREAM: &str = "/api/v1/events/stream?kind=attention";

/// Submits an operator (GUI) operation whose single step advances the
/// controller clock by `ms`; returns its id once it finished.
async fn long_op(h: &Itest, ms: i64) -> String {
    let clock = h.clock.clone();
    let step = FnStep::new(
        "wait",
        Arc::new(move |_cx| {
            let clock = clock.clone();
            Box::pin(async move {
                clock.advance_ms(ms);
                Ok(())
            })
        }),
    );
    let id = h
        .ctx
        .ops
        .submit(
            OpSpec::new("itest.long", ResourceDomain::Independent)
                .step(step)
                .by(Some(operator()), Origin::Gui),
        )
        .expect("submit");
    let op = h.wait_op(id).await.expect("finished");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    id.to_string()
}

async fn next_attention(sse: &mut Sse) -> SseEvent {
    sse.next_named("attention", Duration::from_secs(10))
        .await
        .expect("attention event")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn long_operation_attention_ack_broadcast() {
    let h = Builder::new().https().start().await.expect("harness");
    let browser = h.browser_login().await.expect("browser");
    let mut native = Sse::open(&h.api_socket, STREAM)
        .await
        .expect("native stream");
    let mut second = Sse::open(&h.api_socket, STREAM)
        .await
        .expect("second stream");
    tokio::time::sleep(Duration::from_millis(100)).await;

    // A short operation (≤ 5 s) creates no item.
    long_op(&h, 1_000).await;
    assert!(
        native.next(Duration::from_millis(300)).await.is_none(),
        "no item for a short operation"
    );

    let op_id = long_op(&h, 6_000).await;
    let a = next_attention(&mut native).await;
    let b = next_attention(&mut second).await;
    assert_eq!(a.data, b.data, "same item fanned out");
    assert!(a.data.contains(&op_id), "{}", a.data);
    let item = a.json();
    assert!(item["acknowledged_at"].is_null(), "{item}");
    let item_id = item["id"].as_str().expect("item id").to_owned();
    // Persisted and listed as pending.
    let (s, list) = h.json("GET", "/attention", None).await;
    assert_eq!(s, 200);
    assert!(list.to_string().contains(&item_id), "{list}");

    // The browser acknowledges it.
    let r = browser
        .send(
            "POST",
            &format!("/attention/{item_id}/ack"),
            None,
            Send {
                csrf: true,
                ..Send::default()
            },
        )
        .await
        .expect("ack");
    assert_eq!(r.status, 200, "{}", r.text());
    // Both native subscribers get the acknowledgement.
    for sse in [&mut native, &mut second] {
        let ack = next_attention(sse).await.json();
        assert_eq!(ack["id"], item_id.as_str(), "{ack}");
        assert!(!ack["acknowledged_at"].is_null(), "{ack}");
        assert!(
            ack.to_string().contains("tester") || ack.to_string().contains("operator"),
            "{ack}"
        );
    }
    let (_, list) = h.json("GET", "/attention", None).await;
    assert!(!list.to_string().contains(&item_id), "{list}");
    // Idempotent: a second acknowledgement broadcasts nothing.
    let (s, _) = h
        .json("POST", &format!("/attention/{item_id}/ack"), None)
        .await;
    assert_eq!(s, 200);
    assert!(native.next(Duration::from_millis(300)).await.is_none());
    // Unknown items are 404.
    let (s, _) = h
        .json(
            "POST",
            &format!("/attention/{}/ack", uuid::Uuid::new_v4()),
            None,
        )
        .await;
    assert_eq!(s, 404);
}
