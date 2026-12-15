//! Requirements: APP-003, GUI-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d08d06-82d0-4e59-87c4-64ba5f43bf06
//!
//! Access control on the controller's real transports (design 4.1, 20.1):
//!
//! * Unix socket: the peer uid from `SO_PEERCRED` is authorized by a live
//!   group lookup in the configurable admin group; a non-member is
//!   refused, and losing membership takes effect on the next request;
//! * one-time login token (socket only) → `POST /session/login` over
//!   loopback HTTPS → session and CSRF cookies; the token is single use;
//! * HTTPS: no cookie ⇒ 401, mutation without the CSRF header ⇒ 403
//!   `csrf_failed`, wrong `Host` ⇒ 421 `invalid_host`, cross-site
//!   `Origin` ⇒ 403, logout ends the session.

use vop_itest::harness::{Builder, Send};
use vop_itest::helper::my_uid;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_credentials_with_a_configurable_admin_group() {
    let h = Builder::new()
        .admin_group("lan-operators")
        .start()
        .await
        .expect("harness");
    let r = h.call("GET", "/session", None).await.expect("session");
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(r.json()["uid"], my_uid());
    // Membership is looked up live: the default group is not the
    // configured one, so moving the test uid there loses access at once.
    h.accounts
        .set_groups(my_uid(), &[vop_contracts::api::ADMIN_GROUP]);
    let r = h.call("GET", "/state", None).await.expect("state");
    assert_eq!(r.status, 403, "{}", r.text());
    assert_eq!(r.json()["code"], "forbidden");
    h.accounts.set_groups(my_uid(), &["lan-operators"]);
    assert_eq!(
        h.call("GET", "/state", None).await.expect("state").status,
        200
    );
    // Mutations over the socket need no CSRF token (no ambient authority).
    let r = h
        .call("POST", "/attention/ack-all", None)
        .await
        .expect("ack-all");
    assert_eq!(r.status, 200, "{}", r.text());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn non_admin_peer_is_denied_everything() {
    let h = Builder::new()
        .self_admin(false)
        .start()
        .await
        .expect("harness");
    for (m, p) in [
        ("GET", "/state"),
        ("GET", "/session"),
        ("POST", "/session/login-token"),
        ("GET", "/events"),
    ] {
        let r = h.call(m, p, None).await.expect("call");
        assert_eq!(r.status, 403, "{m} {p}: {}", r.text());
    }
    // Nothing was audited as a successful mutation.
    assert!(h.login_token().await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn browser_login_csrf_host_and_origin() {
    let h = Builder::new().https().start().await.expect("harness");
    // The login endpoint refuses the socket.
    let r = h
        .call(
            "POST",
            "/session/login",
            Some(serde_json::json!({"ott": "00"})),
        )
        .await
        .expect("socket login");
    assert_eq!(r.status, 400, "{}", r.text());
    let token = h.login_token().await.expect("token");
    assert_eq!(token.len(), 64, "256-bit hex token");
    let (client, base) = h.https_client().expect("client");
    let login = |t: String| {
        let (client, base) = (client.clone(), base.clone());
        async move {
            client
                .post(format!("{base}/api/v1/session/login"))
                .json(&serde_json::json!({ "ott": t }))
                .send()
                .await
                .expect("login")
        }
    };
    let ok = login(token.clone()).await;
    assert_eq!(ok.status().as_u16(), 200);
    let cookies: Vec<String> = ok
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_owned))
        .collect();
    assert!(
        cookies.iter().any(|c| c.starts_with("vop_session=")
            && c.contains("HttpOnly")
            && c.contains("Secure")
            && c.contains("SameSite=Strict")),
        "{cookies:?}"
    );
    // Single use.
    let again = login(token).await;
    assert_eq!(again.status().as_u16(), 401);
    assert_eq!(login("ab".repeat(32)).await.status().as_u16(), 401);

    let b = h.browser_login().await.expect("browser");
    let r = b
        .send("GET", "/session", None, Send::default())
        .await
        .expect("session");
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(r.json()["csrf_token"], b.csrf.as_str());
    assert_eq!(
        r.headers
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    // Anonymous ⇒ 401.
    let r = b
        .send(
            "GET",
            "/state",
            None,
            Send {
                anonymous: true,
                ..Send::default()
            },
        )
        .await
        .expect("anon");
    assert_eq!(r.status, 401);
    assert_eq!(r.json()["code"], "unauthenticated");
    // Mutation without the CSRF header ⇒ 403 csrf_failed; with it ⇒ 200.
    let r = b
        .send("POST", "/attention/ack-all", None, Send::default())
        .await
        .expect("no csrf");
    assert_eq!(r.status, 403, "{}", r.text());
    assert_eq!(r.json()["code"], "csrf_failed");
    let r = b
        .send(
            "POST",
            "/attention/ack-all",
            None,
            Send {
                csrf: true,
                ..Send::default()
            },
        )
        .await
        .expect("csrf");
    assert_eq!(r.status, 200, "{}", r.text());
    // Wrong Host (DNS rebinding) ⇒ 421 before authentication.
    let r = b
        .send(
            "GET",
            "/state",
            None,
            Send {
                host: Some("evil.example:47443"),
                ..Send::default()
            },
        )
        .await
        .expect("host");
    assert_eq!(r.status, 421);
    assert_eq!(r.json()["code"], "invalid_host");
    // Cross-site Origin ⇒ 403; same origin passes.
    let r = b
        .send(
            "POST",
            "/attention/ack-all",
            None,
            Send {
                csrf: true,
                origin: Some("https://evil.example"),
                ..Send::default()
            },
        )
        .await
        .expect("origin");
    assert_eq!(r.status, 403);
    let same = format!("https://127.0.0.1:{}", h.https_port.expect("port"));
    let r = b
        .send(
            "POST",
            "/attention/ack-all",
            None,
            Send {
                csrf: true,
                origin: Some(&same),
                ..Send::default()
            },
        )
        .await
        .expect("same origin");
    assert_eq!(r.status, 200, "{}", r.text());
    // Browser sessions cannot mint login tokens.
    let r = b
        .send(
            "POST",
            "/session/login-token",
            None,
            Send {
                csrf: true,
                ..Send::default()
            },
        )
        .await
        .expect("ott");
    assert_eq!(r.status, 403);
    // Logout ends the session.
    let r = b
        .send(
            "POST",
            "/session/logout",
            None,
            Send {
                csrf: true,
                ..Send::default()
            },
        )
        .await
        .expect("logout");
    assert_eq!(r.status, 200);
    let r = b
        .send("GET", "/state", None, Send::default())
        .await
        .expect("after logout");
    assert_eq!(r.status, 401);
    // A session of a user who left the admin group is refused.
    let b2 = h.browser_login().await.expect("second login");
    h.accounts.set_groups(my_uid(), &["users"]);
    h.clock
        .advance_ms(vop_contracts::api::SESSION_RECHECK_MS + 1);
    let r = b2
        .send("GET", "/state", None, Send::default())
        .await
        .expect("revoked");
    assert!(matches!(r.status, 401 | 403), "{} {}", r.status, r.text());
}
