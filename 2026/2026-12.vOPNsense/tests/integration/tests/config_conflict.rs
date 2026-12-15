//! Requirements: CFG-001, CFG-002, GUI-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42b29914-1751-487e-8bd8-9e6fc826e9ec
//!
//! Concurrent configuration edits (design 7.3) from two GUIs at once: the
//! native GUI on the Unix socket and the browser GUI over HTTPS.
//!
//! * Both patch the same draft with `expected` = that draft: one wins, the
//!   other gets `409 Conflict` (the patched draft was superseded).
//! * Two drafts on the same base: the first is planned, approved and
//!   applied; planning the second then answers `409` with a three-way
//!   diff (base, ours, theirs) naming the base and the applied revision.
//! * A draft created by the browser on a stale base (a real revision that
//!   is no longer the applied one) is refused the same way.

use vop_itest::harness::{Browser, Send};
use vop_itest::{Builder, Itest};
use vopnsensed::testkit::valid_config;

async fn plan_approve_apply_socket(h: &Itest, id: u64) -> (u16, serde_json::Value) {
    let (s, plan) = h
        .json("POST", &format!("/config/drafts/{id}/plan"), None)
        .await;
    if s != 200 {
        return (s, plan);
    }
    let hash = plan["plan_hash"].clone();
    let (s, a) = h
        .json(
            "POST",
            &format!("/config/drafts/{id}/approve"),
            Some(serde_json::json!({"plan_hash": hash, "confirmation": "APPLY"})),
        )
        .await;
    if s != 200 {
        return (s, a);
    }
    let (s, body) = h
        .json(
            "POST",
            &format!("/config/drafts/{id}/apply"),
            Some(serde_json::json!({"plan_hash": hash})),
        )
        .await;
    if s != 202 {
        return (s, body);
    }
    let op = h.wait_accepted(&body).await.expect("apply op");
    (200, serde_json::to_value(op).unwrap_or_default())
}

async fn browser_json(
    b: &Browser,
    method: &str,
    path: &str,
    body: Option<serde_json::Value>,
) -> (u16, serde_json::Value) {
    let r = b
        .send(
            method,
            path,
            body,
            Send {
                csrf: true,
                ..Send::default()
            },
        )
        .await
        .expect("browser");
    (r.status, r.json())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_edits_conflict_with_409() {
    let h = Builder::new().https().start().await.expect("harness");
    let b = h.browser_login().await.expect("browser");
    let cfg = serde_json::to_value(valid_config()).expect("cfg");
    let (s, d) = h
        .json(
            "POST",
            "/config/drafts",
            Some(serde_json::json!({ "config": cfg })),
        )
        .await;
    assert_eq!(s, 200, "{d}");
    let draft = d["id"].as_u64().expect("id");

    // Both GUIs patch the same draft concurrently.
    let path = format!("/config/drafts/{draft}");
    let native = h.json(
        "PATCH",
        &path,
        Some(serde_json::json!({"expected": draft, "patch": {"dns": {"local_domain": "native.arpa"}}})),
    );
    let browser = browser_json(
        &b,
        "PATCH",
        &path,
        Some(
            serde_json::json!({"expected": draft, "patch": {"dns": {"local_domain": "browser.arpa"}}}),
        ),
    );
    let ((s1, a), (s2, c)) = tokio::join!(native, browser);
    let mut statuses = [s1, s2];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 409], "native {s1} {a}, browser {s2} {c}");
    let (winner, loser) = if s1 == 200 { (a, c) } else { (c, a) };
    assert_eq!(loser["code"], "conflict", "{loser}");
    let live = winner["id"].as_u64().expect("new draft");
    assert_ne!(live, draft);
    // A patch on the superseded draft keeps failing; the live one works.
    let (s, _) = h
        .json(
            "PATCH",
            &format!("/config/drafts/{draft}"),
            Some(serde_json::json!({"expected": draft, "patch": {}})),
        )
        .await;
    assert_eq!(s, 409);
    let (s, _) = h
        .json(
            "PATCH",
            &format!("/config/drafts/{live}"),
            Some(serde_json::json!({"expected": draft, "patch": {}})),
        )
        .await;
    assert_eq!(s, 409, "expected must name the patched draft");

    // A second draft on the same (empty) base from the browser.
    let mut other = valid_config();
    other.vlans.clear();
    let (s, d2) = browser_json(
        &b,
        "POST",
        "/config/drafts",
        Some(serde_json::json!({ "config": other })),
    )
    .await;
    assert_eq!(s, 200, "{d2}");
    let second = d2["id"].as_u64().expect("id");

    // The native GUI applies its draft first.
    let (s, op) = plan_approve_apply_socket(&h, live).await;
    assert_eq!(s, 200, "{op}");
    assert_eq!(op["state"], "succeeded", "{op}");
    // The revision is marked applied by the operation's completion hook.
    let applied_id = |h: &Itest| h.ctx.config_txn.applied().ok().flatten().map(|(id, ..)| id);
    assert!(h.until(10, |h| applied_id(h).is_some()).await, "{op}");
    let applied = applied_id(&h);

    // The browser's draft is now stale: 409 with the three-way diff.
    let (s, e) = browser_json(&b, "POST", &format!("/config/drafts/{second}/plan"), None).await;
    assert_eq!(s, 409, "{e}");
    assert_eq!(e["code"], "conflict");
    let conflict = &e["conflict"];
    assert_eq!(
        conflict["current_revision"],
        serde_json::to_value(applied).expect("id")
    );
    let diff = conflict["diff"].as_array().expect("diff");
    assert!(!diff.is_empty(), "{e}");
    assert!(
        diff.iter()
            .any(|d| d["path"].as_str().is_some_and(|p| p.contains("vlans"))),
        "{e}"
    );
    // Applying the stale draft is refused: it was never approved (no
    // approval can exist for its stale plan), checked before the base.
    let (s, e) = browser_json(
        &b,
        "POST",
        &format!("/config/drafts/{second}/apply"),
        Some(serde_json::json!({"plan_hash": "0"})),
    )
    .await;
    assert_eq!(s, 428, "{e}");
    assert_eq!(e["code"], "approval_required", "{e}");
    // The browser creates a draft on the revision it started from before
    // the native apply (the superseded draft, not the applied revision):
    // refused with the three-way diff naming the applied revision.
    let (s, e) = browser_json(
        &b,
        "POST",
        "/config/drafts",
        Some(serde_json::json!({"base": draft, "config": valid_config()})),
    )
    .await;
    assert_eq!(s, 409, "{e}");
    assert_eq!(e["code"], "conflict", "{e}");
    assert_eq!(
        e["conflict"]["current_revision"],
        serde_json::to_value(applied).expect("id"),
        "{e}"
    );
    assert!(
        e["conflict"]["diff"]
            .as_array()
            .is_some_and(|d| d.iter().any(|x| x["path"]
                .as_str()
                .is_some_and(|p| p.contains("local_domain")))),
        "{e}"
    );
    // The applied revision is unchanged by the refused attempts.
    assert_eq!(
        h.ctx
            .config_txn
            .applied()
            .expect("applied")
            .map(|(id, ..)| id),
        applied
    );
}
