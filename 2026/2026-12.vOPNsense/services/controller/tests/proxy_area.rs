//! Requirements: PRX-001, PRX-005, PRX-007, CERT-001, CERT-002, CERT-005, CACHE-003, CACHE-005, CACHE-008, AV-002, AV-005, PXY-002, PXY-003
//!
//! Proxy, CA & cache area through the HTTP router: enrollment (pending to
//! active through the probe code), de-enrollment killing states, the
//! enrollment package without private keys, CA rotation commit / abort and
//! compromise, cache purge with re-verification, quarantine reinspection
//! within verified limits and AV limit mismatch reporting. The guest is a
//! wiremock server on 127.0.0.1; the inspection CA uses ECDSA keys in an
//! in-memory store. Everything lives in temporary directories.

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::io::Read;
use std::net::IpAddr;
use std::sync::Arc;
use tower::ServiceExt;
use vop_certs::ca::{ApplianceIdentity, MemoryCaStore};
use vop_certs::export::ClientScripts;
use vop_certs::keys::KeyGenerator;
use vop_contracts::api::{ApplyDraft, ApproveDraft, CreateDraft};
use vop_contracts::guest::{
    AvLimitsProvenance, CacheInventoryPage, EffectiveLimits, Lease4, Leases, LimitMismatch,
    QuarantineList,
};
use vop_contracts::probe::{IcapdEvent, ProbeCompleted, probe_mac, verification_code};
use vop_domain::cache::{
    CacheEntryState, CacheObject, Freshness, QuarantineItem, QuarantineReason, QuarantineState,
};
use vop_domain::config::{AvLimits, CaAlgorithm, DesiredConfig};
use vop_domain::enrollment::FlowTreatment;
use vop_domain::events::{ProxyResult, ProxyTransaction};
use vop_domain::ids::{OperationId, QuarantineId};
use vop_domain::operation::{Operation, OperationState};
use vop_domain::security::InspectionOutcome;
use vop_domain::{Bytes, Secret, UtcTimestamp};
use vopnsensed::app::{AppContext, AppState, FakeApp};
use vopnsensed::areas::proxy_ca_cache::{self, CaBackend, TrustStorePort, TrustStoreUpdate};
use vopnsensed::auth::ConnInfo;
use vopnsensed::ops::Origin;
use vopnsensed::testkit::{operator, valid_config};
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ADMIN: ConnInfo = ConnInfo::Uds {
    uid: 1000,
    gid: 1000,
    pid: Some(1),
};
const KEY: [u8; 32] = [7; 32];
const CLIENT_IP: &str = "192.168.1.50";

#[derive(Default)]
struct RecordingTrust {
    updates: Mutex<Vec<(Vec<u32>, Option<u32>)>>,
    fail: Mutex<bool>,
}

#[async_trait]
impl TrustStorePort for RecordingTrust {
    async fn apply(&self, update: &TrustStoreUpdate) -> Result<(), String> {
        if *self.fail.lock() {
            return Err("trust store unavailable".into());
        }
        assert!(
            update
                .signing
                .as_ref()
                .is_none_or(|s| s.key_pem.expose().contains("PRIVATE KEY"))
        );
        self.updates.lock().push((
            update.trusted.iter().map(|t| t.generation).collect(),
            update.signing.as_ref().map(|s| s.generation),
        ));
        Ok(())
    }
}

struct Fx {
    _dir: tempfile::TempDir,
    app: FakeApp,
    router: Router,
    guest: MockServer,
    trust: Arc<RecordingTrust>,
}

struct Resp {
    status: u16,
    headers: axum::http::HeaderMap,
    body: Value,
    bytes: Vec<u8>,
}

impl Fx {
    fn ctx(&self) -> &AppState {
        &self.app.ctx
    }

    async fn call(&self, m: &str, p: &str, body: Option<Value>) -> Resp {
        let mut b = Request::builder().method(m).uri(format!("/api/v1{p}"));
        if body.is_some() {
            b = b.header("content-type", "application/json");
        }
        let mut r = b
            .body(body.map_or_else(Body::empty, |v| Body::from(v.to_string())))
            .expect("request");
        r.extensions_mut().insert(ADMIN);
        let resp = self.router.clone().oneshot(r).await.expect("infallible");
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec();
        Resp {
            status,
            headers,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            bytes,
        }
    }

    /// Calls a long-running endpoint and waits for its operation.
    async fn run(&self, m: &str, p: &str, body: Option<Value>) -> Operation {
        let r = self.call(m, p, body).await;
        assert_eq!(r.status, 202, "{m} {p}: {}", r.body);
        let id: OperationId =
            serde_json::from_value(r.body["operation_id"].clone()).expect("operation id");
        self.ctx().ops.wait(id).await.expect("operation")
    }

    async fn requests(&self, m: &str, p: &str) -> Vec<Value> {
        self.guest
            .received_requests()
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|r| r.method.as_str() == m && r.url.path() == p)
            .map(|r| serde_json::from_slice(&r.body).unwrap_or(Value::Null))
            .collect()
    }

    async fn active_fp(&self) -> String {
        let r = self.call("GET", "/ca", None).await;
        r.body["generations"]
            .as_array()
            .expect("generations")
            .iter()
            .find(|g| g["state"] == "active")
            .and_then(|g| g["fp_sha256"].as_str())
            .expect("active generation")
            .to_owned()
    }
}

fn config() -> DesiredConfig {
    let mut c = valid_config();
    c.ca.algorithm = CaAlgorithm::EcdsaP256;
    c
}

async fn apply_config(ctx: &AppState, cfg: DesiredConfig) {
    let base = ctx
        .config_txn
        .applied()
        .expect("applied")
        .map(|(id, ..)| id);
    let d = ctx
        .config_txn
        .create_draft(
            &operator(),
            CreateDraft {
                base,
                config: Some(cfg),
                secrets: Default::default(),
            },
        )
        .expect("draft");
    let plan = ctx.config_txn.plan(d.id).await.expect("plan");
    ctx.config_txn
        .approve(
            &operator(),
            d.id,
            &ApproveDraft {
                plan_hash: plan.plan_hash.clone(),
                confirmation: Some("APPLY".into()),
            },
        )
        .expect("approve");
    let op = ctx
        .config_txn
        .apply(
            &operator(),
            Origin::Gui,
            d.id,
            &ApplyDraft {
                plan_hash: plan.plan_hash,
            },
        )
        .await
        .expect("apply");
    let op = ctx.ops.wait(op).await.expect("op");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
}

fn scripts() -> ClientScripts {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/client");
    ClientScripts::from_dir(&dir).expect("client scripts")
}

async fn mount_lease(fx: &Fx, mac: &str, ip: &str) {
    let now = fx.ctx().clock.now();
    let leases = Leases {
        collected_at: now,
        dhcp4: vec![Lease4 {
            network: "LAN".into(),
            mac: mac.parse().expect("mac"),
            ip: ip.parse().expect("ip"),
            hostname: None,
            client_id: None,
            expires_at: UtcTimestamp(now.0 + 3_600_000),
        }],
        ..Leases::default()
    };
    Mock::given(method("GET"))
        .and(path("/v1/leases"))
        .respond_with(ResponseTemplate::new(200).set_body_json(leases))
        .mount(&fx.guest)
        .await;
}

async fn mount_defaults(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/v1/pf/kill-states"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"killed": 3})))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/cache/admission"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "state": "allow", "since": 0, "changed": true
        })))
        .mount(server)
        .await;
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(200))
        .with_priority(10)
        .mount(server)
        .await;
}

/// A fixture with an applied configuration, a connected fake guest, the
/// CA backend (first generation provisioned) and the probe key.
async fn fx() -> Fx {
    let fx = fx_bare().await;
    apply_config(fx.ctx(), config()).await;
    install_ca(&fx);
    proxy_ca_cache::ca::startup_check(fx.ctx())
        .await
        .expect("startup check");
    fx
}

fn install_ca(fx: &Fx) {
    let area = &fx.ctx().areas.proxy_ca_cache;
    area.install_ca(CaBackend {
        store: Box::new(MemoryCaStore::new()),
        keygen: KeyGenerator::ecdsa_only(),
        identity: ApplianceIdentity {
            short_id: "test01".into(),
            root_uuid_prefix: "0123abcd".into(),
        },
        scripts: Some(scripts()),
        rotation_file: Some(fx._dir.path().join("rotation.json")),
    })
    .expect("install");
    area.set_trust_store(fx.trust.clone());
    area.set_probe_key(Secret::new(KEY.to_vec())).expect("key");
}

async fn fx_bare() -> Fx {
    let dir = tempfile::tempdir().expect("tmp");
    let app = AppContext::fake(dir.path()).expect("fake");
    let router = vopnsensed::api::router(app.ctx.clone());
    let guest = MockServer::start().await;
    app.ctx.ports.guest.set(
        reqwest::Url::parse(&format!("{}/", guest.uri())).expect("url"),
        reqwest::Client::new(),
    );
    Fx {
        _dir: dir,
        app,
        router,
        guest,
        trust: Arc::default(),
    }
}

async fn authorize(fx: &Fx, mac: &str, ip: &str, enroll: bool) -> String {
    let op = fx
        .run(
            "POST",
            "/clients",
            Some(json!({
                "display_name": "Laptop",
                "kind": "device",
                "mac": mac,
                "network": "LAN",
                "dhcp4_reservation": ip,
                "duid": null,
                "enroll": enroll,
            })),
        )
        .await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let list = fx.call("GET", "/clients", None).await;
    list.body["clients"]
        .as_array()
        .expect("clients")
        .iter()
        .find(|c| c["binding"]["dhcp4_reservation"] == ip)
        .and_then(|c| c["client"]["id"].as_str())
        .expect("client id")
        .to_owned()
}

async fn client_status(fx: &Fx, id: &str) -> Option<String> {
    let list = fx.call("GET", "/clients", None).await;
    list.body["clients"]
        .as_array()
        .expect("clients")
        .iter()
        .find(|c| c["client"]["id"] == id)
        .and_then(|c| c["client"]["status"].as_str())
        .map(str::to_owned)
}

/// Arms the probe and simulates the client utility answering it; returns
/// the verification code shown to the operator.
async fn arm_and_complete(fx: &Fx, id: &str, ip: &str, fp: &str) -> String {
    let before = fx.requests("POST", "/v1/probe/arm").await.len();
    let op = fx
        .run("POST", &format!("/clients/{id}/probe-arm"), None)
        .await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let arms = fx.requests("POST", "/v1/probe/arm").await;
    assert_eq!(arms.len(), before + 1);
    let nonce = arms[before]["nonce"].as_str().expect("nonce").to_owned();
    let ip: IpAddr = ip.parse().expect("ip");
    let client_nonce = "ab".repeat(16);
    let mac = probe_mac(&KEY, &nonce, ip, fp, &client_nonce).expect("mac");
    let code = verification_code(&mac);
    fx.ctx()
        .areas
        .proxy_ca_cache
        .ingest_icapd(&IcapdEvent::ProbeCompleted(ProbeCompleted {
            ts: fx.ctx().clock.now(),
            client_ip: ip,
            client_nonce,
            arm_nonce: nonce,
            ca_fp: fp.to_owned(),
            code: code.clone(),
        }));
    code
}

async fn enroll_active(fx: &Fx) -> String {
    let id = authorize(fx, "02:00:00:00:00:10", CLIENT_IP, true).await;
    let fp = fx.active_fp().await;
    let code = arm_and_complete(fx, &id, CLIENT_IP, &fp).await;
    let r = fx
        .call(
            "POST",
            &format!("/clients/{id}/verify-code"),
            Some(json!({"code": code.to_lowercase()})),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["client"]["status"], "active");
    id
}

async fn wait_for<F, Fut>(mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..200 {
        if f().await {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("condition not reached");
}

// ------------------------------------------------------------ clients

#[tokio::test]
async fn enrollment_goes_from_pending_to_active_through_the_probe_code() {
    let fx = fx().await;
    mount_defaults(&fx.guest).await;
    let id = authorize(&fx, "02:00:00:00:00:10", CLIENT_IP, true).await;
    assert_eq!(
        client_status(&fx, &id).await.as_deref(),
        Some("authorized_unverified")
    );
    // No probe armed yet.
    let r = fx
        .call(
            "POST",
            &format!("/clients/{id}/verify-code"),
            Some(json!({"code": "AAAA-BBBB"})),
        )
        .await;
    assert_eq!(r.body["code"], "invalid_state", "{}", r.body);
    // Armed but not answered.
    let fp = fx.active_fp().await;
    let op = fx
        .run("POST", &format!("/clients/{id}/probe-arm"), None)
        .await;
    assert_eq!(op.state, OperationState::Succeeded);
    let r = fx
        .call(
            "POST",
            &format!("/clients/{id}/verify-code"),
            Some(json!({"code": "AAAA-BBBB"})),
        )
        .await;
    assert_eq!(r.body["code"], "conflict", "{}", r.body);
    // Answered; a wrong code fails the probe.
    arm_and_complete(&fx, &id, CLIENT_IP, &fp).await;
    let r = fx
        .call(
            "POST",
            &format!("/clients/{id}/verify-code"),
            Some(json!({"code": "0000-0000"})),
        )
        .await;
    assert_eq!(r.body["code"], "validation_failed", "{}", r.body);
    assert_ne!(client_status(&fx, &id).await.as_deref(), Some("active"));
    // Re-arm and type the right code.
    let code = arm_and_complete(&fx, &id, CLIENT_IP, &fp).await;
    let r = fx
        .call(
            "POST",
            &format!("/clients/{id}/verify-code"),
            Some(json!({"code": code})),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["client"]["status"], "active");
    assert_eq!(r.body["client"]["ca_fp_sha256"].as_str(), Some(fp.as_str()));
    // The enrolled table reaches the guest once the lease is observed.
    mount_lease(&fx, "02:00:00:00:00:10", CLIENT_IP).await;
    proxy_ca_cache::tick(&fx.ctx().clone(), 1).await;
    wait_for(|| async {
        fx.requests("PUT", "/v1/aliases/vop_enrolled4")
            .await
            .iter()
            .any(|b| b.to_string().contains(CLIENT_IP))
    })
    .await;
    // Duplicates and bad input are refused.
    let r = fx
        .call(
            "POST",
            "/clients",
            Some(json!({"display_name": "Dup", "kind": "device", "mac": "02:00:00:00:00:10",
                "network": "LAN", "dhcp4_reservation": "192.168.1.51", "duid": null, "enroll": true})),
        )
        .await;
    assert_eq!(r.body["code"], "conflict");
    for (mac, net, ip, duid) in [
        ("03:00:00:00:00:10", "LAN", Some("192.168.1.52"), None),
        ("02:00:00:00:00:11", "Nope", Some("192.168.1.52"), None),
        ("02:00:00:00:00:11", "LAN", Some("192.168.1.1"), None),
        ("02:00:00:00:00:11", "LAN", None, None),
        ("02:00:00:00:00:11", "LAN", Some("192.168.1.53"), Some("zz")),
    ] {
        let r = fx
            .call(
                "POST",
                "/clients",
                Some(
                    json!({"display_name": "X", "kind": "device", "mac": mac, "network": net,
                    "dhcp4_reservation": ip, "duid": duid, "enroll": true}),
                ),
            )
            .await;
        assert_eq!(
            r.body["code"], "validation_failed",
            "{mac} {net} {ip:?}: {}",
            r.body
        );
    }
}

#[tokio::test]
async fn de_enroll_kills_the_client_states() {
    let fx = fx().await;
    mount_defaults(&fx.guest).await;
    let id = enroll_active(&fx).await;
    let op = fx
        .run(
            "POST",
            &format!("/clients/{id}/de-enroll"),
            Some(json!({"reason": "opted out", "keep_as_direct": true})),
        )
        .await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let kills = fx.requests("POST", "/v1/pf/kill-states").await;
    assert_eq!(kills.len(), 1);
    assert!(
        kills[0]["addrs"].to_string().contains(CLIENT_IP),
        "{}",
        kills[0]
    );
    assert_eq!(client_status(&fx, &id).await.as_deref(), Some("direct"));
    // Re-enable, then disable (kills again), then remove for good.
    let op = fx.run("POST", &format!("/clients/{id}/enable"), None).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert_eq!(
        client_status(&fx, &id).await.as_deref(),
        Some("authorized_unverified")
    );
    let op = fx
        .run("POST", &format!("/clients/{id}/disable"), None)
        .await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert_eq!(client_status(&fx, &id).await.as_deref(), Some("disabled"));
    let r = fx
        .call("POST", &format!("/clients/{id}/disable"), None)
        .await;
    assert_eq!(r.body["code"], "invalid_state");
    let op = fx.run("POST", &format!("/clients/{id}/enable"), None).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let r = fx
        .call(
            "POST",
            &format!("/clients/{id}/de-enroll"),
            Some(json!({"reason": " ", "keep_as_direct": false})),
        )
        .await;
    assert_eq!(r.body["code"], "validation_failed");
    let op = fx
        .run(
            "POST",
            &format!("/clients/{id}/de-enroll"),
            Some(json!({"reason": "returned", "keep_as_direct": false})),
        )
        .await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert_eq!(client_status(&fx, &id).await, None);
    let r = fx
        .call("POST", &format!("/clients/{id}/disable"), None)
        .await;
    assert_eq!(r.status, 404);
    let r = fx.call("POST", "/clients/not-an-id/disable", None).await;
    assert_eq!(r.status, 400);
}

#[tokio::test]
async fn recovery_holds_back_table_pushes() {
    let fx = fx().await;
    mount_defaults(&fx.guest).await;
    fx.ctx().state.set_recovering(Some("test".into()));
    authorize(&fx, "02:00:00:00:00:20", "192.168.1.60", true).await;
    assert!(
        fx.requests("PUT", "/v1/aliases/vop_enrolled4")
            .await
            .is_empty()
    );
    fx.ctx().state.set_recovering(None);
    proxy_ca_cache::tick(&fx.ctx().clone(), 1).await;
    assert!(
        !fx.requests("PUT", "/v1/aliases/vop_enrolled4")
            .await
            .is_empty()
    );
}

// ----------------------------------------------------------------- CA

#[tokio::test]
async fn package_export_contains_no_private_key() {
    let fx = fx().await;
    let r = fx.call("GET", "/ca/package", None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.bytes));
    assert_eq!(r.headers["content-type"], "application/zip");
    let sha = r.headers["x-vop-zip-sha256"]
        .to_str()
        .expect("sha")
        .to_owned();
    assert_eq!(
        sha,
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&r.bytes))
    );
    assert!(r.headers.contains_key("x-vop-ca-fingerprint"));
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(r.bytes.clone())).expect("zip");
    assert!(zip.len() >= 4);
    for i in 0..zip.len() {
        let mut f = zip.by_index(i).expect("entry");
        let mut content = Vec::new();
        f.read_to_end(&mut content).expect("read");
        let text = String::from_utf8_lossy(&content);
        assert!(
            !text.contains("-----BEGIN PRIVATE KEY-----"),
            "{:?} holds a key",
            f.name()
        );
        assert!(
            !text.contains("-----BEGIN EC PRIVATE KEY-----"),
            "{:?}",
            f.name()
        );
        let name = f.name().map(|n| n.to_string()).unwrap_or_default();
        vop_certs::export::ensure_public(&name, &content).expect("public content");
    }
    // Explicit generation, unknown generation.
    let r = fx.call("GET", "/ca/package?generation=1", None).await;
    assert_eq!(r.status, 200);
    let r = fx.call("GET", "/ca/package?generation=9", None).await;
    assert_eq!(r.status, 404);
}

#[tokio::test]
async fn ca_endpoints_without_a_backend() {
    let fx = fx_bare().await;
    let r = fx.call("GET", "/ca", None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body["generations"], json!([]));
    let r = fx.call("GET", "/ca/package", None).await;
    assert_eq!(r.status, 503);
    let r = fx.call("POST", "/ca/rotate", None).await;
    assert_eq!(r.status, 503);
    let r = fx
        .call(
            "PUT",
            "/ca/download-page",
            Some(json!({"enabled": false, "networks": [], "auto_disable_hours": null})),
        )
        .await;
    assert_eq!(r.body["code"], "invalid_state");
}

#[tokio::test]
async fn rotation_commit_and_abort() {
    let fx = fx().await;
    mount_defaults(&fx.guest).await;
    // Abort before commit: next is retired, the guest trusts gen 1 only.
    let op = fx.run("POST", "/ca/rotate", None).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let r = fx.call("GET", "/ca", None).await;
    assert_eq!(r.body["generations"].as_array().map(Vec::len), Some(2));
    assert!(!r.body["rotation"].is_null());
    assert_eq!(
        fx.trust.updates.lock().last().cloned(),
        Some((vec![1, 2], Some(1)))
    );
    let r = fx.call("POST", "/ca/rotate", None).await;
    assert_eq!(r.body["code"], "conflict");
    let op = fx.run("POST", "/ca/rotation/abort", None).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert_eq!(
        fx.trust.updates.lock().last().cloned(),
        Some((vec![1], Some(1)))
    );
    let r = fx.call("GET", "/ca", None).await;
    let states: Vec<String> = r.body["generations"]
        .as_array()
        .expect("gens")
        .iter()
        .map(|g| g["state"].as_str().unwrap_or_default().to_owned())
        .collect();
    assert!(states.contains(&"retired".to_owned()), "{states:?}");
    let r = fx.call("POST", "/ca/rotation/abort", None).await;
    assert_eq!(r.body["code"], "invalid_state");
    let r = fx.call("POST", "/ca/rotation/commit", None).await;
    assert_eq!(r.body["code"], "invalid_state");

    // Rotate again with an active client; it re-verifies against next.
    let id = enroll_active(&fx).await;
    let op = fx.run("POST", "/ca/rotate", None).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let next = fx.ctx().areas.proxy_ca_cache.rotation().expect("rotation");
    let next_fp = {
        let r = fx.call("GET", "/ca", None).await;
        r.body["generations"]
            .as_array()
            .expect("gens")
            .iter()
            .find(|g| g["state"] == "next")
            .and_then(|g| g["fp_sha256"].as_str())
            .expect("next")
            .to_owned()
    };
    let code = arm_and_complete(&fx, &id, CLIENT_IP, &next_fp).await;
    let r = fx
        .call(
            "POST",
            &format!("/clients/{id}/verify-code"),
            Some(json!({"code": code})),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["client"]["status"], "active");
    let rot = fx.ctx().areas.proxy_ca_cache.rotation().expect("rotation");
    assert!(rot.unverified().is_empty());
    let r = fx
        .call(
            "POST",
            "/ca/rotation/commit",
            Some(json!({"confirmed_unverified": "x"})),
        )
        .await;
    assert_eq!(r.status, 400);
    let op = fx.run("POST", "/ca/rotation/commit", None).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let r = fx.call("GET", "/ca", None).await;
    let active = r.body["generations"]
        .as_array()
        .expect("gens")
        .iter()
        .find(|g| g["state"] == "active")
        .and_then(|g| g["generation"].as_u64());
    assert_eq!(active, Some(u64::from(next.to_generation)));
    assert_eq!(
        fx.trust.updates.lock().last().and_then(|u| u.1),
        Some(next.to_generation)
    );
    // After the overlap the previous generation is retired by the tick.
    fx.app.clock.advance_ms(40 * 24 * 3600 * 1000);
    proxy_ca_cache::tick(&fx.ctx().clone(), 1).await;
    wait_for(|| async {
        !fx.ctx()
            .areas
            .proxy_ca_cache
            .removal_instructions()
            .is_empty()
    })
    .await;
    assert!(
        fx.ctx()
            .state
            .alarms()
            .iter()
            .any(|a| a.code.starts_with("ca-remove-anchor-"))
    );
}

#[tokio::test]
async fn rotation_without_trust_store_is_undone() {
    let fx = fx().await;
    mount_defaults(&fx.guest).await;
    *fx.trust.fail.lock() = true;
    let op = fx.run("POST", "/ca/rotate", None).await;
    assert_ne!(op.state, OperationState::Succeeded, "{op:?}");
    *fx.trust.fail.lock() = false;
    let r = fx.call("GET", "/ca", None).await;
    assert!(
        !r.body["generations"]
            .as_array()
            .expect("gens")
            .iter()
            .any(|g| g["state"] == "next"),
        "{}",
        r.body
    );
    // A new rotation can start afterwards.
    let op = fx.run("POST", "/ca/rotate", None).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
}

#[tokio::test]
async fn compromise_withdraws_the_generation_and_rotates() {
    let fx = fx().await;
    mount_defaults(&fx.guest).await;
    let r = fx
        .call(
            "POST",
            "/ca/compromised",
            Some(json!({"generation": 1, "confirmation": "yes"})),
        )
        .await;
    assert_eq!(r.body["code"], "validation_failed");
    let r = fx
        .call(
            "POST",
            "/ca/compromised",
            Some(json!({"generation": 7, "confirmation": "COMPROMISED"})),
        )
        .await;
    assert_eq!(r.status, 404);
    let op = fx
        .run(
            "POST",
            "/ca/compromised",
            Some(json!({"generation": 1, "confirmation": "COMPROMISED"})),
        )
        .await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let r = fx.call("GET", "/ca", None).await;
    let gens = r.body["generations"].as_array().expect("gens").clone();
    assert!(
        gens.iter()
            .any(|g| g["generation"] == 1 && g["state"] == "compromised"),
        "{gens:?}"
    );
    assert!(gens.iter().any(|g| g["state"] == "next"), "{gens:?}");
    assert!(
        fx.ctx()
            .state
            .alarms()
            .iter()
            .any(|a| a.code == "ca-interception-stopped")
    );
    let r = fx
        .call(
            "POST",
            "/ca/compromised",
            Some(json!({"generation": 1, "confirmation": "COMPROMISED"})),
        )
        .await;
    assert_eq!(r.body["code"], "conflict");
    // The replacement is committed (no enrolled client to verify).
    let op = fx.run("POST", "/ca/rotation/commit", Some(json!({}))).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
}

#[tokio::test]
async fn download_page_is_a_configuration_change_and_is_pushed() {
    let fx = fx().await;
    mount_defaults(&fx.guest).await;
    let r = fx.call("GET", "/ca/download-page", None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body["enabled"], false);
    for body in [
        json!({"enabled": true, "networks": [], "auto_disable_hours": null}),
        json!({"enabled": true, "networks": ["WAN"], "auto_disable_hours": null}),
        json!({"enabled": true, "networks": ["LAN"], "auto_disable_hours": 500}),
    ] {
        let r = fx.call("PUT", "/ca/download-page", Some(body)).await;
        assert_eq!(r.body["code"], "validation_failed", "{}", r.body);
    }
    let op = fx
        .run(
            "PUT",
            "/ca/download-page",
            Some(json!({"enabled": true, "networks": ["LAN"], "auto_disable_hours": 24})),
        )
        .await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let mut cfg = config();
    cfg.enroll_page.enabled_networks = vec!["LAN".into()];
    cfg.enroll_page.auto_disable_after_hours = Some(24);
    apply_config(fx.ctx(), cfg).await;
    proxy_ca_cache::tick(&fx.ctx().clone(), 1).await;
    let pushes = fx.requests("PUT", "/v1/enroll-page").await;
    assert_eq!(pushes.len(), 1);
    // Unchanged: no second push.
    proxy_ca_cache::tick(&fx.ctx().clone(), 1).await;
    assert_eq!(fx.requests("PUT", "/v1/enroll-page").await.len(), 1);
    fx.ctx().areas.proxy_ca_cache.record_page_download();
    let r = fx.call("GET", "/ca/download-page", None).await;
    assert_eq!(r.body["enabled"], true, "{}", r.body);
    assert_eq!(r.body["downloads"], 1);
    assert!(!r.body["disable_at"].is_null());
    // After the deadline the page is switched off.
    fx.app.clock.advance_ms(25 * 3600 * 1000);
    proxy_ca_cache::tick(&fx.ctx().clone(), 1).await;
    assert_eq!(fx.requests("PUT", "/v1/enroll-page").await.len(), 2);
}

// --------------------------------------------------------------- cache

fn object(key: &str, name: &str, at: UtcTimestamp) -> CacheObject {
    CacheObject {
        key_hash: key.into(),
        sanitized_url: format!("https://dl.example.com/{name}"),
        origin_host: "dl.example.com".into(),
        name: name.into(),
        size: Bytes::from_mib(5),
        first_retrieved: at,
        last_request: Some(at),
        last_hit: None,
        requests: 2,
        hits: 1,
        tracking_since: at,
        freshness: Freshness::Stale,
        inspection: InspectionOutcome::Clean,
        verdict_versions: None,
        state: CacheEntryState::Reusable,
        residency_verified_at: Some(at),
    }
}

fn page(objects: Vec<CacheObject>, at: UtcTimestamp) -> CacheInventoryPage {
    CacheInventoryPage {
        objects,
        next_cursor: None,
        generated_at: at,
        complete: true,
    }
}

#[tokio::test]
async fn cache_purge_is_followed_by_reverification() {
    let fx = fx().await;
    let old = UtcTimestamp(fx.ctx().clock.now().0 - 3_600_000);
    Mock::given(method("GET"))
        .and(path("/v1/cache/inventory"))
        .respond_with(ResponseTemplate::new(200).set_body_json(page(
            vec![object("k1", "a.iso", old), object("k2", "b.msi", old)],
            old,
        )))
        .up_to_n_times(1)
        .mount(&fx.guest)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/cache/inventory"))
        .respond_with(ResponseTemplate::new(200).set_body_json(page(vec![], old)))
        .mount(&fx.guest)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/cache/purge"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"all": true, "targets": []})))
        .mount(&fx.guest)
        .await;
    mount_defaults(&fx.guest).await;
    let r = fx.call("GET", "/cache/inventory", None).await;
    assert_eq!(r.body["uncertain"], true);
    assert_eq!(
        proxy_ca_cache::cache::reconcile(fx.ctx())
            .await
            .expect("reconcile"),
        2
    );
    let r = fx
        .call(
            "GET",
            "/cache/inventory?q=ISO&sort=name&dir=asc&limit=1",
            None,
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["objects"].as_array().map(Vec::len), Some(1));
    assert_eq!(r.body["uncertain"], false);
    let r = fx.call("GET", "/cache/inventory?limit=1", None).await;
    assert_eq!(r.body["next_cursor"], "1");
    let r = fx.call("GET", "/cache/inventory?cursor=x", None).await;
    assert_eq!(r.status, 400);
    let r = fx
        .call(
            "POST",
            "/cache/purge",
            Some(json!({"confirmation": "purge?"})),
        )
        .await;
    assert_eq!(r.body["code"], "validation_failed");
    let op = fx
        .run(
            "POST",
            "/cache/purge",
            Some(json!({"confirmation": "PURGE"})),
        )
        .await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert_eq!(
        fx.requests("POST", "/v1/cache/purge").await[0],
        json!({"kind": "all", "confirm": true})
    );
    let r = fx.call("GET", "/cache/inventory", None).await;
    assert_eq!(r.body["objects"], json!([]));
    assert_eq!(r.body["uncertain"], false);
    assert!(!r.body["reconciled_at"].is_null());
}

#[tokio::test]
async fn cache_purge_fails_when_objects_survive() {
    let fx = fx().await;
    let old = UtcTimestamp(fx.ctx().clock.now().0 - 3_600_000);
    Mock::given(method("GET"))
        .and(path("/v1/cache/inventory"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(page(vec![object("k1", "a.iso", old)], old)),
        )
        .mount(&fx.guest)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/cache/purge"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"all": true, "targets": []})))
        .mount(&fx.guest)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/cache/remove"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&fx.guest)
        .await;
    let op = fx
        .run(
            "POST",
            "/cache/purge",
            Some(json!({"confirmation": "PURGE"})),
        )
        .await;
    assert_eq!(op.state, OperationState::Failed, "{op:?}");
    assert!(format!("{op:?}").contains("still resident"));
    // Single-object removal: unknown key, then a surviving object.
    let r = fx.call("DELETE", "/cache/objects/nope", None).await;
    assert_eq!(r.status, 404);
    let op = fx.run("DELETE", "/cache/objects/k1", None).await;
    assert_eq!(op.state, OperationState::Failed, "{op:?}");
    assert_eq!(
        fx.requests("POST", "/v1/cache/remove").await[0],
        json!({"keys": ["k1"]})
    );
}

#[tokio::test]
async fn cache_object_removal_is_reverified() {
    let fx = fx().await;
    let old = UtcTimestamp(fx.ctx().clock.now().0 - 3_600_000);
    Mock::given(method("GET"))
        .and(path("/v1/cache/inventory"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(CacheInventoryPage {
                next_cursor: Some("p2".into()),
                complete: false,
                ..page(vec![object("k1", "a.iso", old)], old)
            }),
        )
        .up_to_n_times(1)
        .mount(&fx.guest)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/cache/inventory"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(page(vec![object("k2", "b.iso", old)], old)),
        )
        .up_to_n_times(1)
        .mount(&fx.guest)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/cache/inventory"))
        .respond_with(ResponseTemplate::new(200).set_body_json(page(vec![], old)))
        .mount(&fx.guest)
        .await;
    mount_defaults(&fx.guest).await;
    assert_eq!(
        proxy_ca_cache::cache::reconcile(fx.ctx())
            .await
            .expect("reconcile"),
        2
    );
    let op = fx.run("DELETE", "/cache/objects/k1", None).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
}

#[tokio::test]
async fn capacity_and_admission() {
    let fx = fx().await;
    mount_defaults(&fx.guest).await;
    let r = fx.call("GET", "/cache/capacity", None).await;
    assert_eq!(r.status, 503, "{}", r.body);
    let area = &fx.ctx().areas.proxy_ca_cache;
    area.set_fs_stats(Arc::new(vop_host::storage::FakeFsStats::new().with(
        "/srv/vopnsense",
        1 << 40,
        1 << 39,
    )));
    let r = fx.call("GET", "/cache/capacity", None).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["admission_allowed"], true);
    proxy_ca_cache::tick(&fx.ctx().clone(), 0).await;
    assert_eq!(fx.requests("POST", "/v1/cache/admission").await.len(), 1);
    proxy_ca_cache::cache::check_capacity(fx.ctx())
        .await
        .expect("check");
    assert_eq!(fx.requests("POST", "/v1/cache/admission").await.len(), 1);
    area.set_fs_stats(Arc::new(vop_host::storage::FakeFsStats::new().with(
        "/srv/vopnsense",
        1 << 40,
        1 << 30,
    )));
    proxy_ca_cache::cache::check_capacity(fx.ctx())
        .await
        .expect("check");
    let pushes = fx.requests("POST", "/v1/cache/admission").await;
    assert_eq!(pushes.len(), 2);
    assert_eq!(pushes[1]["state"], "stop");
    assert!(
        fx.ctx()
            .state
            .alarms()
            .iter()
            .any(|a| a.code == "cache-admission-stopped")
    );
    let r = fx.call("GET", "/proxy/metrics", None).await;
    assert_eq!(r.status, 200, "{}", r.body);
}

// ------------------------------------------------------- quarantine/AV

fn qitem(size: Bytes) -> QuarantineItem {
    QuarantineItem {
        id: QuarantineId::new(),
        key_hash: "q".into(),
        sanitized_url: "https://dl.example.com/big.zip".into(),
        origin_host: "dl.example.com".into(),
        size,
        declared_length: Some(size),
        stored_at: UtcTimestamp(1_700_000_000_000),
        reason: QuarantineReason::KnownOversize,
        state: QuarantineState::Quarantined,
        last_reinspect_at: None,
        last_outcome: None,
    }
}

fn effective(
    configured: &AvLimits,
    observed: &AvLimits,
    mismatches: Vec<LimitMismatch>,
) -> EffectiveLimits {
    EffectiveLimits {
        configured: configured.clone(),
        observed: observed.clone(),
        verified_at: UtcTimestamp(1_700_000_000_000),
        clamav_version: "1.4.3".into(),
        signature_version: "27500".into(),
        mismatches,
        provenance: AvLimitsProvenance::default(),
        supported_formats: vec!["zip".into()],
    }
}

async fn configured_limits(fx: &Fx) -> AvLimits {
    let r = fx.call("GET", "/av/limits", None).await;
    assert_eq!(r.status, 200, "{}", r.body);
    serde_json::from_value(r.body["configured"].clone()).expect("limits")
}

#[tokio::test]
async fn quarantine_reinspection_only_within_verified_limits() {
    let fx = fx().await;
    let small = qitem(Bytes::from_mib(1));
    let huge = qitem(Bytes::from_gib(100));
    Mock::given(method("GET"))
        .and(path("/v1/quarantine"))
        .respond_with(ResponseTemplate::new(200).set_body_json(QuarantineList {
            items: vec![small.clone(), huge.clone()],
            used: Bytes::from_gib(100),
            quota: Bytes::from_gib(200),
        }))
        .mount(&fx.guest)
        .await;
    let limits = configured_limits(&fx).await;
    Mock::given(method("GET"))
        .and(path("/v1/limits"))
        .respond_with(ResponseTemplate::new(200).set_body_json(effective(&limits, &limits, vec![])))
        .mount(&fx.guest)
        .await;
    Mock::given(method("POST"))
        .and(path_regex("^/v1/quarantine/.*/reinspect$"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&fx.guest)
        .await;
    let r = fx.call("GET", "/cache/quarantine", None).await;
    assert_eq!(r.body["items"].as_array().map(Vec::len), Some(2));
    assert_eq!(r.body["quota"], json!(Bytes::from_gib(200)));
    // Not verified yet.
    let r = fx
        .call(
            "POST",
            &format!("/cache/quarantine/{}/reinspect", small.id),
            None,
        )
        .await;
    assert_eq!(r.body["code"], "invalid_state", "{}", r.body);
    let op = fx.run("POST", "/av/limits/verify", None).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(fx.ctx().areas.proxy_ca_cache.verified_limits().is_some());
    let r = fx
        .call(
            "POST",
            &format!("/cache/quarantine/{}/reinspect", huge.id),
            None,
        )
        .await;
    assert_eq!(r.body["code"], "invalid_state", "{}", r.body);
    assert!(
        r.body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("exceeds")
    );
    let op = fx
        .run(
            "POST",
            &format!("/cache/quarantine/{}/reinspect", small.id),
            None,
        )
        .await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert_eq!(
        fx.requests("POST", &format!("/v1/quarantine/{}/reinspect", small.id))
            .await
            .len(),
        1
    );
    let r = fx
        .call(
            "POST",
            &format!("/cache/quarantine/{}/reinspect", QuarantineId::new()),
            None,
        )
        .await;
    assert_eq!(r.status, 404);
    let r = fx
        .call("POST", "/cache/quarantine/bad/reinspect", None)
        .await;
    assert_eq!(r.status, 400);
}

#[tokio::test]
async fn av_limit_verification_reports_mismatches() {
    let fx = fx().await;
    let limits = configured_limits(&fx).await;
    let mut observed = limits.clone();
    observed.max_scan_size = Bytes::from_mib(25);
    Mock::given(method("GET"))
        .and(path("/v1/limits"))
        .respond_with(ResponseTemplate::new(200).set_body_json(effective(
            &limits,
            &observed,
            vec![LimitMismatch {
                field: "max_scan_size".into(),
                configured: limits.max_scan_size.to_string(),
                observed: "25 MiB".into(),
            }],
        )))
        .up_to_n_times(1)
        .mount(&fx.guest)
        .await;
    let mut other = limits.clone();
    other.max_files += 1;
    Mock::given(method("GET"))
        .and(path("/v1/limits"))
        .respond_with(ResponseTemplate::new(200).set_body_json(effective(&other, &other, vec![])))
        .mount(&fx.guest)
        .await;
    let op = fx.run("POST", "/av/limits/verify", None).await;
    assert_eq!(op.state, OperationState::Failed, "{op:?}");
    let r = fx.call("GET", "/av/limits", None).await;
    let mismatches = r.body["mismatches"].as_array().expect("mismatches").clone();
    assert_eq!(mismatches.len(), 1);
    assert!(
        mismatches[0]
            .as_str()
            .unwrap_or_default()
            .contains("max_scan_size")
    );
    assert!(r.body["effective"].is_null());
    assert!(
        fx.ctx()
            .state
            .alarms()
            .iter()
            .any(|a| a.code == "av-limits-mismatch")
    );
    // The guest runs other configured limits than the controller's.
    let op = fx.run("POST", "/av/limits/verify", None).await;
    assert_eq!(op.state, OperationState::Failed, "{op:?}");
    let r = fx.call("GET", "/av/limits", None).await;
    assert!(r.body["mismatches"].to_string().contains("configured"));
}

// --------------------------------------------------------------- proxy

fn txn(result: ProxyResult, treatment: FlowTreatment, host: &str, ts: i64) -> ProxyTransaction {
    ProxyTransaction {
        txid: format!("t{ts}"),
        ts: UtcTimestamp(ts),
        client_addr: CLIENT_IP.parse().ok(),
        client_id: None,
        method: "GET".into(),
        sanitized_url: format!("https://{host}/x"),
        origin_host: host.into(),
        status: 200,
        result,
        bytes_to_client: Bytes::from_kib(10),
        bytes_from_origin: Bytes::from_kib(10),
        treatment,
        reason: None,
        outcome: InspectionOutcome::Clean,
    }
}

#[tokio::test]
async fn transactions_metrics_and_exclusions() {
    let fx = fx_bare().await;
    let area = &fx.ctx().areas.proxy_ca_cache;
    let t = FlowTreatment::TransparentInterception;
    for (i, (r, tr, h)) in [
        (ProxyResult::Hit, t, "a.example"),
        (ProxyResult::Miss, t, "b.example"),
        (ProxyResult::RevalidatedHit, t, "a.example"),
        (
            ProxyResult::Tunnel,
            FlowTreatment::ApprovedTunnel,
            "bank.example",
        ),
        (
            ProxyResult::Excluded,
            FlowTreatment::ApprovedTunnel,
            "health.example",
        ),
        (ProxyResult::Miss, FlowTreatment::DirectRoute, "c.example"),
    ]
    .into_iter()
    .enumerate()
    {
        area.ingest_icapd(&IcapdEvent::Transaction(txn(r, tr, h, 1000 + i as i64)));
    }
    let r = fx
        .call("GET", "/proxy/transactions?host=A.EXAMPLE", None)
        .await;
    assert_eq!(
        r.body["transactions"].as_array().map(Vec::len),
        Some(2),
        "{}",
        r.body
    );
    let r = fx.call("GET", "/proxy/transactions?result=hit", None).await;
    assert_eq!(r.body["transactions"].as_array().map(Vec::len), Some(1));
    let r = fx.call("GET", "/proxy/transactions?limit=2", None).await;
    assert_eq!(r.body["next_cursor"], "2");
    assert_eq!(r.body["transactions"][0]["origin_host"], "c.example");
    let r = fx
        .call("GET", "/proxy/transactions?from=1004&to=1005", None)
        .await;
    assert_eq!(r.body["transactions"].as_array().map(Vec::len), Some(2));
    let r = fx.call("GET", "/proxy/transactions?cursor=z", None).await;
    assert_eq!(r.status, 400);
    let st = {
        let p = proxy_ca_cache::proxy::ProxyState::default();
        assert!(p.is_empty());
        p
    };
    assert_eq!(st.len(), 0);
    // Metrics need the capacity basis.
    let r = fx.call("GET", "/proxy/metrics", None).await;
    assert_eq!(r.status, 503);
    apply_config(fx.ctx(), config()).await;
    area.set_fs_stats(Arc::new(vop_host::storage::FakeFsStats::new().with(
        "/srv/vopnsense",
        1 << 40,
        1 << 39,
    )));
    let r = fx.call("GET", "/proxy/metrics", None).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["cache"]["metrics"]["eligible_completed"], 3);
    assert_eq!(r.body["cache"]["metrics"]["hits_completed"], 2);
    assert_eq!(r.body["cache"]["metrics"]["revalidations"], 1);
    assert_eq!(r.body["tunnelled"]["requests"], 2);
    assert_eq!(r.body["direct"]["requests"], 1);
    // Exclusions: the shipped proposal, then an approved draft.
    let r = fx.call("GET", "/proxy/exclusions", None).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let policy = r.body["policy"].clone();
    assert!(policy["approved_at"].is_null());
    let op = fx
        .run("PUT", "/proxy/exclusions", Some(json!({"policy": policy})))
        .await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let mut bad = r.body["policy"].clone();
    bad["entries"] = json!([{"target": {"kind": "domain", "name": "bad domain"}, "category": "banking", "note": null}]);
    let r = fx
        .call("PUT", "/proxy/exclusions", Some(json!({"policy": bad})))
        .await;
    assert!(r.status == 422 || r.status == 400, "{}", r.body);
}

#[tokio::test]
async fn transaction_window_is_bounded() {
    let mut st = proxy_ca_cache::proxy::ProxyState::default();
    for i in 0..(proxy_ca_cache::proxy::WINDOW + 3) {
        st.record(txn(
            ProxyResult::Miss,
            FlowTreatment::TransparentInterception,
            "a",
            i as i64,
        ));
    }
    assert_eq!(st.len(), proxy_ca_cache::proxy::WINDOW);
    let (m, _, _) = proxy_ca_cache::proxy::window_metrics(&st, UtcTimestamp(1));
    assert_eq!(m.window_start, UtcTimestamp(3));
}

// ------------------------------------------------- lifecycle and edges

#[tokio::test]
async fn ca_startup_reports_expiry_and_invalid_pairs() {
    let fx = fx().await;
    let backend_debug = format!(
        "{:?}",
        CaBackend {
            store: Box::new(MemoryCaStore::new()),
            keygen: KeyGenerator::ecdsa_only(),
            identity: ApplianceIdentity {
                short_id: "x".into(),
                root_uuid_prefix: "y".into(),
            },
            scripts: None,
            rotation_file: None,
        }
    );
    assert!(backend_debug.contains("CaBackend"));
    assert!(format!("{:?}", fx.ctx().areas.proxy_ca_cache).contains("ca_installed: true"));
    let day: i64 = 24 * 3600 * 1000;
    fx.app.clock.advance_ms(1800 * day);
    proxy_ca_cache::ca::startup_check(fx.ctx())
        .await
        .expect("check");
    assert!(
        fx.ctx()
            .state
            .alarms()
            .iter()
            .any(|a| a.code == "ca-expiry" && a.is_active())
    );
    fx.app.clock.advance_ms(60 * day);
    proxy_ca_cache::ca::startup_check(fx.ctx())
        .await
        .expect("check");
    assert!(
        fx.ctx()
            .state
            .alarms()
            .iter()
            .any(|a| (a.code == "ca-expiry" || a.code == "ca-identity-failed") && a.is_active())
    );

    // A stored pair that does not validate: failed, never regenerated.
    let fx = fx_bare().await;
    apply_config(fx.ctx(), config()).await;
    let mut store = MemoryCaStore::new();
    vop_certs::ca::provision_initial(
        &mut store,
        &KeyGenerator::ecdsa_only(),
        &config().ca,
        &ApplianceIdentity {
            short_id: "t".into(),
            root_uuid_prefix: "u".into(),
        },
        time::OffsetDateTime::now_utc(),
    )
    .expect("provision");
    store.replace_fingerprint(1, &"00".repeat(32));
    fx.ctx()
        .areas
        .proxy_ca_cache
        .install_ca(CaBackend {
            store: Box::new(store),
            keygen: KeyGenerator::ecdsa_only(),
            identity: ApplianceIdentity {
                short_id: "t".into(),
                root_uuid_prefix: "u".into(),
            },
            scripts: None,
            rotation_file: None,
        })
        .expect("install");
    proxy_ca_cache::ca::startup_check(fx.ctx())
        .await
        .expect("check");
    assert!(
        fx.ctx()
            .state
            .alarms()
            .iter()
            .any(|a| a.code == "ca-identity-failed")
    );
    let r = fx.call("GET", "/ca/package", None).await;
    assert_eq!(r.status, 503, "{}", r.body);
}

#[tokio::test]
async fn commit_with_unverified_clients_notifies_and_compromised_next_aborts() {
    let fx = fx().await;
    mount_defaults(&fx.guest).await;
    enroll_active(&fx).await;
    let op = fx.run("POST", "/ca/rotate", None).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let op = fx
        .run(
            "POST",
            "/ca/rotation/commit",
            Some(json!({"confirmed_unverified": 1})),
        )
        .await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(
        fx.ctx()
            .state
            .alarms()
            .iter()
            .any(|a| a.code == "ca-rotation-unverified-clients")
    );
    // The retired generation is no longer distributed.
    let r = fx.call("GET", "/ca/package?generation=1", None).await;
    assert_eq!(r.body["code"], "invalid_state", "{}", r.body);
    // A new rotation whose pending generation is compromised is aborted.
    let op = fx.run("POST", "/ca/rotate", None).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let next = fx
        .ctx()
        .areas
        .proxy_ca_cache
        .rotation()
        .expect("rotation")
        .to_generation;
    let op = fx
        .run(
            "POST",
            "/ca/compromised",
            Some(json!({"generation": next, "confirmation": "COMPROMISED"})),
        )
        .await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let r = fx.call("GET", "/ca", None).await;
    assert!(r.body["rotation"].is_null(), "{}", r.body);
}

#[tokio::test]
async fn probes_expire_and_trust_failures_are_flagged() {
    let fx = fx().await;
    mount_defaults(&fx.guest).await;
    mount_lease(&fx, "02:00:00:00:00:10", CLIENT_IP).await;
    let id = enroll_active(&fx).await;
    proxy_ca_cache::tick(&fx.ctx().clone(), 1).await;
    for i in 0..20 {
        proxy_ca_cache::clients::record_trust_failure(
            fx.ctx(),
            vop_proxy::enrollment::TrustFailureObservation {
                client: CLIENT_IP.parse().expect("ip"),
                at: UtcTimestamp(fx.ctx().clock.now().0 + i),
            },
        )
        .expect("record");
    }
    let list = fx.call("GET", "/clients", None).await;
    let c = list.body["clients"][0]["client"].clone();
    assert_eq!(c["trust_failed"], true, "{c}");
    assert!(
        !list.body["clients"][0]["addresses"]
            .as_array()
            .expect("addrs")
            .is_empty()
    );

    let other = authorize(&fx, "02:00:00:00:00:30", "192.168.1.70", true).await;
    let op = fx
        .run("POST", &format!("/clients/{other}/probe-arm"), None)
        .await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    fx.app.clock.advance_ms(3_600_000);
    let r = fx
        .call(
            "POST",
            &format!("/clients/{other}/verify-code"),
            Some(json!({"code": "AAAA-BBBB"})),
        )
        .await;
    assert_eq!(r.body["code"], "validation_failed", "{}", r.body);
    let op = fx
        .run("POST", &format!("/clients/{other}/probe-arm"), None)
        .await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    fx.app.clock.advance_ms(3_600_000);
    proxy_ca_cache::tick(&fx.ctx().clone(), 1).await;
    assert_ne!(client_status(&fx, &other).await.as_deref(), Some("active"));
    assert_eq!(client_status(&fx, &id).await.as_deref(), Some("active"));
}

#[tokio::test]
async fn direct_and_managed_clients() {
    let fx = fx().await;
    mount_defaults(&fx.guest).await;
    let id = authorize(&fx, "02:00:00:00:00:40", "192.168.1.80", false).await;
    assert_eq!(client_status(&fx, &id).await.as_deref(), Some("direct"));
    let r = fx
        .call("POST", &format!("/clients/{id}/probe-arm"), None)
        .await;
    assert_eq!(r.status, 409, "{}", r.body);
    for (mac, ip, kind) in [
        ("02:00:00:00:00:41", "192.168.1.80", "device"),
        (
            "02:00:00:00:00:42",
            "192.168.1.81",
            "managed_network_member",
        ),
    ] {
        let r = fx
            .call(
                "POST",
                "/clients",
                Some(
                    json!({"display_name": "M", "kind": kind, "mac": mac, "network": "LAN",
                    "dhcp4_reservation": ip, "duid": "00:01:aa:bb", "enroll": true}),
                ),
            )
            .await;
        assert!(r.status == 409 || r.status == 422, "{}", r.body);
    }
    // Without a guest the probe cannot be armed and the arming is undone.
    fx.ctx().ports.guest.clear();
    let id = authorize(&fx, "02:00:00:00:00:43", "192.168.1.83", true).await;
    let op = fx
        .run("POST", &format!("/clients/{id}/probe-arm"), None)
        .await;
    assert_eq!(op.state, OperationState::Failed, "{op:?}");
    let r = fx
        .call(
            "POST",
            &format!("/clients/{id}/verify-code"),
            Some(json!({"code": "AAAA-BBBB"})),
        )
        .await;
    assert_eq!(r.body["code"], "invalid_state");
}

#[tokio::test]
async fn background_loop_and_ignored_records() {
    let fx = fx().await;
    let area = &fx.ctx().areas.proxy_ca_cache;
    area.ingest_icapd(&IcapdEvent::Quarantine(qitem(Bytes::from_mib(2))));
    let r = fx.call("GET", "/cache/quarantine", None).await;
    assert_eq!(
        r.body["items"].as_array().map(Vec::len),
        Some(1),
        "{}",
        r.body
    );
    proxy_ca_cache::start(fx.ctx().clone()).await;
    fx.ctx().shutdown.cancel();
    tokio::task::yield_now().await;
}
