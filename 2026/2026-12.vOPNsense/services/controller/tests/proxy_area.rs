//! Requirements: PRX-001, PRX-003, PRX-005, PRX-006, PRX-007, CERT-001, CERT-002, CERT-004, CERT-005, NET-004, NET-005, CACHE-003, CACHE-005, CACHE-008, AV-002, AV-005, PXY-002, PXY-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42f27bc0-84b5-428f-a930-2b018ec8b1b1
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
use vop_domain::config::{AvLimits, CaAlgorithm, DesiredConfig, Reservation};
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
    /// The last signing pair pushed (certificate PEM, key PEM).
    signing_pair: Mutex<Option<(String, String)>>,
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
        if let Some(sig) = &update.signing {
            let cert = update
                .trusted
                .iter()
                .find(|t| t.generation == sig.generation)
                .map(|t| t.cert_pem.clone())
                .expect("signing generation is trusted");
            *self.signing_pair.lock() = Some((cert, sig.key_pem.expose().clone()));
        }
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

fn lan_lease(fx: &Fx, mac: &str, ip: &str) -> Lease4 {
    Lease4 {
        network: "LAN".into(),
        mac: mac.parse().expect("mac"),
        ip: ip.parse().expect("ip"),
        hostname: None,
        client_id: None,
        expires_at: UtcTimestamp(fx.ctx().clock.now().0 + 3_600_000),
    }
}

async fn mount_lease(fx: &Fx, mac: &str, ip: &str) {
    mount_leases(fx, vec![lan_lease(fx, mac, ip)]).await;
}

async fn mount_leases(fx: &Fx, dhcp4: Vec<Lease4>) {
    let leases = Leases {
        collected_at: fx.ctx().clock.now(),
        dhcp4,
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
        .respond_with(|request: &wiremock::Request| {
            let mut reply: Value = request.body_json().expect("cache admission");
            reply["changed"] = json!(true);
            ResponseTemplate::new(200).set_body_json(reply)
        })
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
async fn dhcp_discovery_lists_only_live_protected_clients() {
    let fx = fx().await;
    let mut laptop = lan_lease(&fx, "02:00:00:00:00:10", "192.168.1.120");
    laptop.hostname = Some("laptop".into());
    let mut expired = lan_lease(&fx, "02:00:00:00:00:11", "192.168.1.121");
    expired.expires_at = fx.ctx().clock.now();
    let mut wan = lan_lease(&fx, "02:00:00:00:00:12", "192.168.1.122");
    wan.network = "WAN".into();
    let gateway = lan_lease(&fx, "02:00:00:00:00:13", "192.168.1.1");
    let outside = lan_lease(&fx, "02:00:00:00:00:14", "192.168.20.124");
    mount_leases(&fx, vec![expired, wan, gateway, outside, laptop.clone()]).await;

    let found = fx.call("GET", "/clients/dhcp", None).await;
    assert_eq!(found.status, 200, "{}", found.body);
    assert_eq!(
        found.body["clients"],
        json!([{
            "network": "LAN", "mac": laptop.mac, "ip": laptop.ip,
            "hostname": "laptop", "expires_at": laptop.expires_at,
            "needs_reservation": true, "blocked_reason": null
        }])
    );
    let selection = json!({"network":"LAN", "mac":laptop.mac, "ip":laptop.ip});
    let r = fx
        .call(
            "POST",
            "/clients/dhcp",
            Some(json!({"clients":[selection]})),
        )
        .await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert_eq!(
        fx.call("GET", "/clients", None).await.body["clients"],
        json!([])
    );
}

#[tokio::test]
async fn dhcp_authorization_requires_a_selection_and_a_reachable_guest() {
    let fx = fx().await;
    let r = fx
        .call("POST", "/clients/dhcp", Some(json!({"clients":[]})))
        .await;
    assert_eq!(r.status, 422, "{}", r.body);
    // The guest is connected but its lease endpoint returns an error.
    let r = fx.call("GET", "/clients/dhcp", None).await;
    assert_eq!(r.status, 503, "{}", r.body);
    let selection =
        json!({"clients":[{"network":"LAN","mac":"02:00:00:00:00:10","ip":"192.168.1.120"}]});
    // A previously collected snapshot is unsafe even before lease expiry.
    mount_lease(&fx, "02:00:00:00:00:10", "192.168.1.120").await;
    fx.app.clock.advance_ms(60_001);
    let r = fx
        .call("POST", "/clients/dhcp", Some(selection.clone()))
        .await;
    assert_eq!(r.status, 503, "{}", r.body);
    fx.ctx().ports.guest.clear();
    let r = fx.call("POST", "/clients/dhcp", Some(selection)).await;
    assert_eq!(r.status, 503, "{}", r.body);
    assert_eq!(
        fx.call("GET", "/clients", None).await.body["clients"],
        json!([])
    );
}

#[tokio::test]
async fn dhcp_authorization_rechecks_the_batch_and_keeps_trust_unverified() {
    let fx = fx().await;
    let mut laptop = lan_lease(&fx, "02:00:00:00:00:10", "192.168.1.120");
    laptop.hostname = Some("laptop".into());
    let phone = lan_lease(&fx, "02:00:00:00:00:11", "192.168.1.121");
    let mut cfg = config();
    let lan = cfg.lan.untagged.as_mut().expect("LAN");
    for lease in [&laptop, &phone] {
        lan.reservations.push(Reservation {
            mac: lease.mac,
            ip: lease.ip,
            hostname: None,
            duid: None,
            ipv6: None,
        });
    }
    apply_config(fx.ctx(), cfg).await;
    mount_leases(&fx, vec![laptop.clone(), phone.clone()]).await;
    let found = fx.call("GET", "/clients/dhcp", None).await;
    assert_eq!(found.status, 200, "{}", found.body);
    let devices = found.body["clients"].as_array().expect("devices");
    assert_eq!(devices.len(), 2);
    assert!(
        devices
            .iter()
            .all(|d| d["needs_reservation"] == false && d["blocked_reason"].is_null())
    );
    let first = json!({"network":"LAN", "mac":laptop.mac, "ip":laptop.ip});
    let second = json!({"network":"LAN", "mac":phone.mac, "ip":phone.ip});

    // The phone disappears between discovery and approval. Even the first
    // selection must remain unbound when the last selection goes stale.
    fx.guest.reset().await;
    mount_defaults(&fx.guest).await;
    mount_leases(&fx, vec![laptop.clone()]).await;
    let batch = json!({"clients":[first, second]});
    let stale = fx.call("POST", "/clients/dhcp", Some(batch)).await;
    assert_eq!(stale.status, 409, "{}", stale.body);
    assert_eq!(
        fx.call("GET", "/clients", None).await.body["clients"],
        json!([])
    );

    let selection = json!({"clients":[first]});
    let op = fx
        .run("POST", "/clients/dhcp", Some(selection.clone()))
        .await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let list = fx.call("GET", "/clients", None).await;
    let rows = list.body["clients"].as_array().expect("clients");
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row["client"]["status"], "authorized_unverified");
    assert_eq!(row["client"]["display_name"], "laptop");
    assert_eq!(row["binding"]["mac"], json!(laptop.mac));
    assert_eq!(row["binding"]["dhcp4_reservation"], json!(laptop.ip));
    assert_eq!(row["binding"]["network_id"], "LAN");
    let enrolled = last_alias(&fx, "vop_enrolled4").await.expect("pushed");
    assert!(!contains_ip(&enrolled, &laptop.ip.to_string()));

    let again = fx.call("GET", "/clients/dhcp", None).await;
    assert!(again.body["clients"][0]["blocked_reason"].is_string());
    let repeat = fx.call("POST", "/clients/dhcp", Some(selection)).await;
    assert_eq!(repeat.status, 409, "{}", repeat.body);
    assert_eq!(fx.call("GET", "/clients", None).await.body, list.body);
}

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

/// Entries of the last `PUT /v1/aliases/<name>` sent to the guest.
async fn last_alias(fx: &Fx, name: &str) -> Option<Vec<String>> {
    fx.requests("PUT", &format!("/v1/aliases/{name}"))
        .await
        .last()
        .map(|b| {
            b["entries"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|e| e.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        })
}

fn contains_ip(entries: &[String], ip: &str) -> bool {
    entries
        .iter()
        .any(|e| e == ip || e.starts_with(&format!("{ip}/")))
}

#[tokio::test]
async fn de_enroll_kills_the_client_states() {
    let fx = fx().await;
    mount_defaults(&fx.guest).await;
    mount_lease(&fx, "02:00:00:00:00:10", CLIENT_IP).await;
    let id = enroll_active(&fx).await;
    proxy_ca_cache::tick(&fx.ctx().clone(), 1).await;
    let before = last_alias(&fx, "vop_enrolled4").await.expect("pushed");
    assert!(contains_ip(&before, CLIENT_IP), "{before:?}");
    // PRX-007: the tick that first puts the address into the interception
    // table kills its direct states, and only those of that address.
    let tick_kills = fx.requests("POST", "/v1/pf/kill-states").await;
    assert_eq!(tick_kills.len(), 1, "{tick_kills:?}");
    let addrs = tick_kills[0]["addrs"].as_array().expect("addrs");
    assert_eq!(addrs.len(), 1, "{}", tick_kills[0]);
    assert!(
        addrs[0]
            .as_str()
            .is_some_and(|a| contains_ip(&[a.to_owned()], CLIENT_IP)),
        "{}",
        tick_kills[0]
    );
    let op = fx
        .run(
            "POST",
            &format!("/clients/{id}/de-enroll"),
            Some(json!({"reason": "opted out", "keep_as_direct": true})),
        )
        .await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let kills = fx.requests("POST", "/v1/pf/kill-states").await;
    assert_eq!(kills.len(), tick_kills.len() + 1, "{kills:?}");
    let last = kills.last().expect("de-enroll kill");
    assert!(last["addrs"].to_string().contains(CLIENT_IP), "{last}");
    assert_eq!(client_status(&fx, &id).await.as_deref(), Some("direct"));
    let after = last_alias(&fx, "vop_enrolled4").await.expect("pushed");
    assert!(!contains_ip(&after, CLIENT_IP), "{after:?}");
    // Re-enable, then disable, then de-enroll again.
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
    let after = last_alias(&fx, "vop_enrolled4").await.expect("pushed");
    assert!(!contains_ip(&after, CLIENT_IP), "{after:?}");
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
    // The record is kept as direct with its reason (design 15.4), even
    // without keep_as_direct.
    assert_eq!(client_status(&fx, &id).await.as_deref(), Some("direct"));
    let list = fx.call("GET", "/clients", None).await;
    let c = list.body["clients"]
        .as_array()
        .expect("clients")
        .iter()
        .find(|c| c["client"]["id"] == id.as_str())
        .cloned()
        .expect("client kept");
    assert!(
        c["client"]["reason"].to_string().contains("returned"),
        "{c}"
    );
    assert_eq!(c["binding"]["dhcp4_reservation"], CLIENT_IP);
    let r = fx
        .call(
            "POST",
            &format!("/clients/{}/disable", vop_domain::ids::ClientId::new()),
            None,
        )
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
async fn a_compromised_pair_restored_from_a_backup_is_refused() {
    let fx = fx().await;
    mount_defaults(&fx.guest).await;
    proxy_ca_cache::ca::distribute_now(fx.ctx(), None)
        .await
        .expect("distribute");
    let (cert, key) = fx.trust.signing_pair.lock().clone().expect("signing pair");
    let fp = fx.active_fp().await;
    // Restoring the active pair keeps it as is.
    assert_eq!(
        proxy_ca_cache::ca::install_restored(fx.ctx(), cert.as_bytes(), key.as_bytes()),
        Ok(1)
    );
    assert!(!proxy_ca_cache::ca::is_compromised_fp(fx.ctx(), &fp));
    let op = fx
        .run(
            "POST",
            "/ca/compromised",
            Some(json!({"generation": 1, "confirmation": "COMPROMISED"})),
        )
        .await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let area = &fx.ctx().areas.proxy_ca_cache;
    assert!(area.interception_stopped().is_some());
    assert!(proxy_ca_cache::ca::is_compromised_fp(fx.ctx(), &fp));
    assert!(!proxy_ca_cache::ca::is_compromised_fp(
        fx.ctx(),
        "not a fingerprint"
    ));
    // The backup list says why "Restore with its CA" would be refused.
    let blocked = vopnsensed::areas::maintenance::backups::ca_restore_blocked(fx.ctx(), Some(&fp));
    assert!(
        blocked
            .as_deref()
            .is_some_and(|r| r.contains("compromised")),
        "{blocked:?}"
    );
    assert_eq!(
        vopnsensed::areas::maintenance::backups::ca_restore_blocked(fx.ctx(), None),
        None
    );
    let before = fx.call("GET", "/ca", None).await.body["generations"].clone();
    // A backup from before the compromise holds generation 1's pair.
    let e = proxy_ca_cache::ca::install_restored(fx.ctx(), cert.as_bytes(), key.as_bytes())
        .expect_err("compromised pair");
    assert!(e.contains("marked compromised"), "{e}");
    assert!(area.interception_stopped().is_some());
    assert!(
        fx.ctx()
            .state
            .alarms()
            .iter()
            .any(|a| a.code == "ca-interception-stopped")
    );
    let after = fx.call("GET", "/ca", None).await.body["generations"].clone();
    assert_eq!(before, after, "no generation was added or changed");
}

#[tokio::test]
async fn download_page_is_a_configuration_change_and_is_pushed() {
    let fx = fx().await;
    mount_defaults(&fx.guest).await;
    let last = Arc::new(Mutex::new(Value::Null));
    let save = last.clone();
    Mock::given(method("PUT"))
        .and(path("/v1/enroll-page"))
        .respond_with(move |req: &wiremock::Request| {
            let update: vop_contracts::guest::EnrollPageUpdate = req.body_json().expect("page");
            let status = json!({
                "enabled": update.enabled,
                "setup_ready": update.setup.is_some(),
                "listening": update.networks.iter().map(|n|std::net::SocketAddr::new(n.gateway,update.port).to_string()).collect::<Vec<_>>(),
                "errors": [], "disable_at":update.disable_at,
                "files": update.files.iter().map(|f|&f.name).collect::<Vec<_>>(),
            });
            *save.lock() = status.clone();
            ResponseTemplate::new(200).set_body_json(status)
        })
        .mount(&fx.guest)
        .await;
    let read = last.clone();
    Mock::given(method("GET"))
        .and(path("/v1/enroll-page"))
        .respond_with(move |_: &wiremock::Request| {
            let status = read.lock().clone();
            if status.is_null() {
                return ResponseTemplate::new(405);
            }
            ResponseTemplate::new(200).set_body_json(status)
        })
        .mount(&fx.guest)
        .await;
    let r = fx.call("GET", "/ca/download-page", None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body["enabled"], false);
    assert_eq!(r.body["setup_ready"], false);
    let identity = fx.call("GET", "/ca", None).await;
    for hash in ["zip_sha256", "install_script_sha256"] {
        assert_eq!(
            identity.body[hash].as_str().expect("trusted digest").len(),
            64
        );
    }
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
    let r = fx.call("GET", "/ca/download-page", None).await;
    assert_eq!(r.body["setup_ready"], false);
    assert_eq!(r.body["pac_urls"], json!([]));
    proxy_ca_cache::tick(&fx.ctx().clone(), 1).await;
    let pushes = fx.requests("PUT", "/v1/enroll-page").await;
    assert_eq!(pushes.len(), 1);
    // Unchanged: no second push.
    proxy_ca_cache::tick(&fx.ctx().clone(), 1).await;
    assert_eq!(fx.requests("PUT", "/v1/enroll-page").await.len(), 1);
    fx.ctx().areas.proxy_ca_cache.record_page_download();
    let r = fx.call("GET", "/ca/download-page", None).await;
    assert_eq!(r.body["enabled"], true, "{}", r.body);
    assert_eq!(r.body["setup_ready"], true, "{}", r.body);
    assert!(
        r.body["pac_urls"]
            .as_array()
            .expect("PAC URLs")
            .contains(&json!("http://192.168.1.1:8089/enroll/proxy.pac"))
    );
    assert_eq!(r.body["downloads"], 1);
    assert!(!r.body["disable_at"].is_null());
    // A legacy guest can serve downloads but has no status endpoint.
    let mut status = last.lock().take();
    proxy_ca_cache::tick(&fx.ctx().clone(), 1).await;
    assert_eq!(fx.requests("PUT", "/v1/enroll-page").await.len(), 1);
    let r = fx.call("GET", "/ca/download-page", None).await;
    assert_eq!(r.body["setup_ready"], false);
    assert_eq!(r.body["pac_urls"], json!([]));
    // A dead listener must invalidate the cached acknowledgement.
    status["listening"] = json!([]);
    *last.lock() = status;
    proxy_ca_cache::tick(&fx.ctx().clone(), 1).await;
    assert_eq!(fx.requests("PUT", "/v1/enroll-page").await.len(), 2);
    // After the deadline the page is switched off.
    fx.app.clock.advance_ms(25 * 3600 * 1000);
    proxy_ca_cache::tick(&fx.ctx().clone(), 1).await;
    assert_eq!(fx.requests("PUT", "/v1/enroll-page").await.len(), 3);
    let r = fx.call("GET", "/ca/download-page", None).await;
    assert_eq!(r.body["setup_ready"], false);
    assert_eq!(r.body["pac_urls"], json!([]));
}

#[tokio::test]
async fn download_page_retries_binding_failures_and_hides_unavailable_pac() {
    let fx = fx().await;
    let mut cfg = config();
    cfg.enroll_page.enabled_networks = vec!["LAN".into()];
    cfg.enroll_page.auto_disable_after_hours = None;
    cfg.proxy.explicit_enabled = false;
    apply_config(fx.ctx(), cfg).await;
    Mock::given(method("PUT"))
        .and(path("/v1/enroll-page"))
        .respond_with(move |req: &wiremock::Request| {
            let u: vop_contracts::guest::EnrollPageUpdate = req.body_json().expect("page");
            let setup = u.setup.expect("guided");
            assert_eq!(setup.active_generation, 1);
            assert_eq!(setup.explicit_port, None);
            assert_eq!(setup.probe_host, "enroll-probe.vopnsense.internal");
            assert_eq!(u.disable_at, None);
            ResponseTemplate::new(200).set_body_json(json!({
                "enabled":true,"listening":[],"errors":["could not bind"],"files":[],
            }))
        })
        .mount(&fx.guest)
        .await;
    for _ in 0..2 {
        assert!(
            proxy_ca_cache::ca::sync_enroll_page(fx.ctx())
                .await
                .is_err()
        );
    }
    assert_eq!(fx.requests("PUT", "/v1/enroll-page").await.len(), 2);
    let r = fx.call("GET", "/ca/download-page", None).await;
    assert_eq!(r.body["setup_ready"], false);
    assert!(r.body["setup_issue"].is_string());
    assert_eq!(r.body["pac_urls"], json!([]));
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
    // No cache disk: the store is on the 40 GiB system disk, whatever the
    // host has free.
    assert_eq!(r.body["squid_cache_dir"], 10_u64 << 30);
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

#[tokio::test]
async fn failed_admission_transitions_are_retried_and_hysteresis_is_reported() {
    use proxy_ca_cache::cache::{admission_blocked, capacity_now, check_capacity};
    let fx = fx().await;
    mount_defaults(&fx.guest).await;
    let ctx = fx.ctx();
    let free = |gib| {
        ctx.areas.proxy_ca_cache.set_fs_stats(Arc::new(
            vop_host::storage::FakeFsStats::new().with("/srv/vopnsense", 1000_u64 << 30, gib << 30),
        ));
    };
    free(600_u64);
    check_capacity(ctx).await.expect("initial allow");
    assert!(!admission_blocked(ctx));
    let url = "/v1/cache/admission";
    Mock::given(method("POST"))
        .and(path(url))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&fx.guest)
        .await;
    free(99);
    assert!(check_capacity(ctx).await.is_err());
    assert!(admission_blocked(ctx));
    free(104);
    assert!(!capacity_now(ctx).expect("capacity").admission_allowed);
    check_capacity(ctx).await.expect("stop again");
    assert!(admission_blocked(ctx));
    free(105);
    Mock::given(method("POST"))
        .and(path(url))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"state":"stop", "since":0, "changed":false})),
        )
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&fx.guest)
        .await;
    assert!(check_capacity(ctx).await.is_err());
    assert!(admission_blocked(ctx));
    check_capacity(ctx).await.expect("allow again");
    assert!(!admission_blocked(ctx));
    let pushes = fx.requests("POST", url).await;
    let states: Vec<_> = pushes
        .iter()
        .map(|entry| entry["state"].as_str().expect("state"))
        .collect();
    assert_eq!(states, ["allow", "stop", "stop", "allow", "allow"]);
}

#[tokio::test]
async fn capacity_follows_the_measured_mount_after_a_vm_restart() {
    use proxy_ca_cache::cache::{capacity_now, observe_guest_disks};
    use vop_contracts::guest::DiskUse;
    use vopnsensed::areas::config_security::{pipeline::gather_facts, testing::RecordingPorts};
    use vopnsensed::config_txn::SecretInputs;
    let fx = fx_bare().await;
    let ctx = fx.ctx();
    let mut cfg = config();
    cfg.resources.cache_disk = Bytes::from_gib(100);
    apply_config(ctx, cfg.clone()).await;
    ctx.areas
        .proxy_ca_cache
        .set_fs_stats(Arc::new(vop_host::storage::FakeFsStats::new().with(
            "/srv/vopnsense",
            1 << 40,
            1 << 39,
        )));
    let grant = || {
        ctx.areas
            .config_security
            .external_facts()
            .cache_dir_mb
            .expect("grant")
    };
    assert_eq!(
        capacity_now(ctx).expect("capacity").squid_cache_dir,
        Bytes::from_gib(10)
    );
    let mut h = vopnsensed::areas::config_security::testing::healthy(&[]);
    h.disks = ["/", "/var/squid/cache"]
        .map(|path| DiskUse {
            mount: path.into(),
            total: Bytes::from_gib(40),
            used: Bytes::from_gib(5),
        })
        .to_vec();
    assert_eq!(observe_guest_disks(ctx, Some(&h)), None);
    assert_eq!(grant(), 10 * 1024);
    h.disks[1].total = Bytes::from_gib(90);
    // The render can race ahead of the first monitor callback.
    let ports = RecordingPorts::default();
    ports.set_health(Ok(h.clone()));
    let rendered = gather_facts(
        ctx,
        &ctx.areas.config_security,
        &ports,
        &cfg,
        &SecretInputs::new(),
    )
    .await
    .expect("post-restart render");
    assert_eq!(rendered.cache_dir_mb, Some(71 * 1024));
    assert_eq!(
        observe_guest_disks(ctx, Some(&h)),
        Some(Bytes::from_gib(90))
    );
    assert_eq!(grant(), 71 * 1024);
    assert_eq!(
        capacity_now(ctx).expect("capacity").squid_cache_dir,
        Bytes::from_gib(71)
    );
    observe_guest_disks(ctx, None);
    assert_eq!(grant(), 10 * 1024);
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
async fn av_setup_preview_uses_the_initial_values_without_creating_a_draft() {
    let fx = fx_bare().await;
    let txn = &fx.ctx().config_txn;
    let initial = txn.view().expect("initial settings").config;
    let (expected, budget) = proxy_ca_cache::av::configured(&initial).expect("limits");
    let r = fx.call("GET", "/av/limits?setup=true", None).await;
    assert_eq!(r.body["proposal_memory"], json!(initial.resources.memory));
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["configured"], json!(expected));
    assert_eq!(r.body["budget"], json!(budget));
    assert!(r.body["verified_at"].is_null());
    assert!(txn.revisions().expect("revisions").revisions.is_empty());
    for (query, status) in [
        ("draft=999", 404),
        ("draft=bad", 400),
        ("draft=1&setup=true", 400),
    ] {
        let r = fx.call("GET", &format!("/av/limits?{query}"), None).await;
        assert_eq!(r.status, status, "{query}: {}", r.body);
    }
}

#[tokio::test]
async fn av_preview_uses_the_named_drafts_memory_and_never_claims_verification() {
    let fx = fx().await;
    let txn = &fx.ctx().config_txn;
    let current = configured_limits(&fx).await;
    proxy_ca_cache::av::record(fx.ctx(), &current, effective(&current, &current, vec![]));
    let active = fx.call("GET", "/av/limits", None).await;
    assert_eq!(active.body["effective"], json!(current));
    assert!(active.body.get("proposal_memory").is_none());

    let mut cfg = config();
    cfg.resources.memory = Bytes::from_mib(23_040);
    let (proposed, budget) = proxy_ca_cache::av::configured(&cfg).expect("new limits");
    assert_ne!(proposed, current);
    // A copied approval belongs to the earlier, smaller memory allocation.
    cfg.av.approved_limits = Some(current.clone());
    let draft = txn
        .create_draft(
            &operator(),
            CreateDraft {
                config: Some(cfg),
                ..CreateDraft::default()
            },
        )
        .expect("draft");
    let other = txn
        .create_draft(&operator(), CreateDraft::default())
        .expect("newer draft");
    let preview = fx
        .call("GET", &format!("/av/limits?draft={}", draft.id.0), None)
        .await;
    assert_eq!(preview.status, 200, "{}", preview.body);
    assert_eq!(preview.body["configured"], json!(proposed));
    assert_eq!(preview.body["budget"], json!(budget));
    assert_eq!(
        preview.body["proposal_memory"],
        json!(draft.config.resources.memory)
    );
    assert!(preview.body["effective"].is_null());
    // Even a matching suggestion is not a live verification.
    for query in ["setup=true".to_string(), format!("draft={}", other.id.0)] {
        let r = fx.call("GET", &format!("/av/limits?{query}"), None).await;
        assert_eq!(r.status, 200, "{}", r.body);
        assert_eq!(r.body["configured"], json!(current));
        assert!(r.body["verified_at"].is_null());
        assert!(r.body["effective"].is_null());
        assert!(r.body["provenance"].is_null());
        assert_eq!(r.body["supported_formats"], json!([]));
    }
    assert_eq!(txn.draft(draft.id).expect("unchanged"), draft);
    assert_eq!(fx.call("GET", "/av/limits", None).await.body, active.body);
    assert!(fx.requests("GET", "/v1/limits").await.is_empty());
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

// ------------------------------------------------- failure paths (review)

fn cap_status(fx: &Fx) -> Option<vop_domain::capability::CapStatus> {
    fx.ctx()
        .state
        .capability(vop_domain::capability::CapabilityId::TlsInspection)
        .map(|c| c.status)
}

fn alarm_active(fx: &Fx, code: &str) -> bool {
    fx.ctx()
        .state
        .alarms()
        .iter()
        .any(|a| a.code == code && a.is_active())
}

/// Simulates a lifecycle health poll that finds Squid and icapd running.
fn health_poll_says_ok(fx: &Fx) {
    let now = fx.ctx().clock.now();
    fx.ctx()
        .state
        .update_capability(vop_domain::capability::CapabilityId::TlsInspection, |c| {
            c.mark_verified(now, "Squid and vop-icapd running")
        });
}

async fn gen_states(fx: &Fx) -> Vec<(u64, String)> {
    let r = fx.call("GET", "/ca", None).await;
    r.body["generations"]
        .as_array()
        .expect("generations")
        .iter()
        .map(|g| {
            (
                g["generation"].as_u64().unwrap_or_default(),
                g["state"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect()
}

#[tokio::test]
async fn compromise_is_fail_safe_when_the_guest_push_fails() {
    use vop_domain::capability::CapStatus;
    let fx = fx().await;
    mount_defaults(&fx.guest).await;
    *fx.trust.fail.lock() = true;
    let op = fx
        .run(
            "POST",
            "/ca/compromised",
            Some(json!({"generation": 1, "confirmation": "COMPROMISED"})),
        )
        .await;
    // The guest could not be updated: the operation reports it...
    assert_eq!(op.state, OperationState::Failed, "{op:?}");
    // ...but every local safety action ran.
    let states = gen_states(&fx).await;
    assert!(states.contains(&(1, "compromised".into())), "{states:?}");
    assert!(states.iter().any(|(_, s)| s == "next"), "{states:?}");
    assert!(alarm_active(&fx, proxy_ca_cache::ca::STOPPED_ALARM));
    assert!(alarm_active(&fx, proxy_ca_cache::ca::KEY_ON_GUEST_ALARM));
    assert!(
        fx.ctx()
            .state
            .alarms()
            .iter()
            .any(|a| a.code.starts_with("ca-critical-"))
    );
    let area = &fx.ctx().areas.proxy_ca_cache;
    assert!(!area.removal_instructions().is_empty());
    assert_eq!(
        area.interception_stopped(),
        Some(vop_domain::policy::FailurePolicy::FailClosed)
    );
    let pending = area.pending_trust_distribution().expect("pending");
    assert!(!pending.0.contains(&1), "{pending:?}");
    assert_eq!(pending.1, None);
    // A guest health poll cannot clear the stop.
    assert_eq!(cap_status(&fx), Some(CapStatus::Failed));
    health_poll_says_ok(&fx);
    assert_eq!(cap_status(&fx), Some(CapStatus::Failed));
    // The removal is retried by the background loop once the guest is back.
    *fx.trust.fail.lock() = false;
    proxy_ca_cache::tick(&fx.ctx().clone(), 1).await;
    wait_for(|| async {
        fx.ctx()
            .areas
            .proxy_ca_cache
            .pending_trust_distribution()
            .is_none()
    })
    .await;
    assert!(!alarm_active(&fx, proxy_ca_cache::ca::KEY_ON_GUEST_ALARM));
    let last = fx.trust.updates.lock().last().cloned().expect("pushed");
    assert!(!last.0.contains(&1) && last.1.is_none(), "{last:?}");
    // icapd stopped vouching for the compromised fingerprint.
    let files = fx.requests("POST", "/v1/files").await;
    let fp_file = files.last().expect("fingerprint file").to_string();
    assert!(fp_file.contains("ca_fingerprint"), "{fp_file}");
    // The health poll still cannot restore inspection; only the commit
    // of the replacement does.
    health_poll_says_ok(&fx);
    assert_eq!(cap_status(&fx), Some(CapStatus::Failed));
    let op = fx.run("POST", "/ca/rotation/commit", Some(json!({}))).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(!alarm_active(&fx, proxy_ca_cache::ca::STOPPED_ALARM));
    assert_eq!(fx.ctx().areas.proxy_ca_cache.interception_stopped(), None);
    health_poll_says_ok(&fx);
    assert_eq!(cap_status(&fx), Some(CapStatus::Verified));
}

#[tokio::test]
async fn compromise_without_a_trust_store_port_still_stops_interception() {
    let fx = fx_bare().await;
    apply_config(fx.ctx(), config()).await;
    mount_defaults(&fx.guest).await;
    let area = &fx.ctx().areas.proxy_ca_cache;
    area.install_ca(CaBackend {
        store: Box::new(MemoryCaStore::new()),
        keygen: KeyGenerator::ecdsa_only(),
        identity: ApplianceIdentity {
            short_id: "test02".into(),
            root_uuid_prefix: "4567abcd".into(),
        },
        scripts: Some(scripts()),
        rotation_file: None,
    })
    .expect("install");
    // The start-up check runs from the background loop once installed.
    assert!(area.rotation().is_none());
    proxy_ca_cache::tick(&fx.ctx().clone(), 1).await;
    assert!(gen_states(&fx).await.contains(&(1, "active".into())));
    let op = fx
        .run(
            "POST",
            "/ca/compromised",
            Some(json!({"generation": 1, "confirmation": "COMPROMISED"})),
        )
        .await;
    assert_eq!(op.state, OperationState::Failed, "{op:?}");
    assert!(alarm_active(&fx, proxy_ca_cache::ca::STOPPED_ALARM));
    assert!(alarm_active(&fx, proxy_ca_cache::ca::KEY_ON_GUEST_ALARM));
    assert!(area.interception_stopped().is_some());
    assert!(area.pending_trust_distribution().is_some());
}

#[tokio::test]
async fn fail_open_stop_routes_enrolled_clients_directly() {
    let fx = fx().await;
    mount_defaults(&fx.guest).await;
    mount_lease(&fx, "02:00:00:00:00:10", CLIENT_IP).await;
    enroll_active(&fx).await;
    proxy_ca_cache::tick(&fx.ctx().clone(), 1).await;
    let before = last_alias(&fx, "vop_enrolled4").await.expect("pushed");
    assert!(contains_ip(&before, CLIENT_IP), "{before:?}");
    proxy_ca_cache::ca::stop_interception(fx.ctx(), vop_domain::policy::FailurePolicy::FailOpen);
    proxy_ca_cache::tick(&fx.ctx().clone(), 1).await;
    let after = last_alias(&fx, "vop_enrolled4").await.expect("pushed");
    assert!(after.is_empty(), "{after:?}");
    assert!(alarm_active(&fx, proxy_ca_cache::ca::STOPPED_ALARM));
    let msg = fx
        .ctx()
        .state
        .alarms()
        .into_iter()
        .find(|a| a.code == proxy_ca_cache::ca::STOPPED_ALARM)
        .map(|a| a.message)
        .unwrap_or_default();
    assert!(msg.contains("fail-open"), "{msg}");
}

fn db_backend(fx: &Fx, master: &vop_storage::secrets::MasterKey) -> CaBackend {
    CaBackend {
        store: Box::new(proxy_ca_cache::ca_store::DbCaStore::new(
            fx.ctx().db.clone(),
            &fx._dir.path().join("ca-inspection"),
            master.derive("inspection-ca").expect("subkey"),
        )),
        keygen: KeyGenerator::ecdsa_only(),
        identity: ApplianceIdentity {
            short_id: "test03".into(),
            root_uuid_prefix: "89abcdef".into(),
        },
        scripts: Some(scripts()),
        rotation_file: Some(fx._dir.path().join("rotation-db.json")),
    }
}

#[tokio::test]
async fn startup_restores_an_unfinished_compromise_stop() {
    let fx = fx_bare().await;
    apply_config(fx.ctx(), config()).await;
    mount_defaults(&fx.guest).await;
    let master = vop_storage::secrets::MasterKey::generate();
    let area = &fx.ctx().areas.proxy_ca_cache;
    area.install_ca(db_backend(&fx, &master)).expect("install");
    area.set_trust_store(fx.trust.clone());
    proxy_ca_cache::ca::startup_check(fx.ctx())
        .await
        .expect("check");
    let op = fx
        .run(
            "POST",
            "/ca/compromised",
            Some(json!({"generation": 1, "confirmation": "COMPROMISED"})),
        )
        .await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(area.interception_stopped().is_some());
    // A new controller run over the same persistent store: the stop is
    // re-derived from the generation states by the start-up check.
    fx.ctx()
        .state
        .clear_alarm(proxy_ca_cache::ca::STOPPED_ALARM);
    fx.ctx()
        .state
        .release_capability(vop_domain::capability::CapabilityId::TlsInspection);
    area.install_ca(db_backend(&fx, &master))
        .expect("reinstall");
    assert!(area.interception_stopped().is_none());
    proxy_ca_cache::tick(&fx.ctx().clone(), 1).await;
    assert!(area.interception_stopped().is_some());
    assert!(alarm_active(&fx, proxy_ca_cache::ca::STOPPED_ALARM));
    assert!(
        fx.ctx()
            .state
            .capability_held(vop_domain::capability::CapabilityId::TlsInspection)
    );
}

#[tokio::test]
async fn commit_with_a_failing_trust_store_changes_nothing() {
    let fx = fx().await;
    mount_defaults(&fx.guest).await;
    let op = fx.run("POST", "/ca/rotate", None).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let rotation = fx.ctx().areas.proxy_ca_cache.rotation().expect("rotation");
    *fx.trust.fail.lock() = true;
    let op = fx.run("POST", "/ca/rotation/commit", None).await;
    assert_eq!(op.state, OperationState::Failed, "{op:?}");
    let states = gen_states(&fx).await;
    assert!(states.contains(&(1, "active".into())), "{states:?}");
    assert!(
        states.contains(&(u64::from(rotation.to_generation), "next".into())),
        "{states:?}"
    );
    let still = fx.ctx().areas.proxy_ca_cache.rotation().expect("rotation");
    assert_eq!(still.phase, vop_certs::rotation::RotationPhase::Verifying);
    // The package, GET /ca and the guest agree on generation 1.
    let r = fx.call("GET", "/ca/package", None).await;
    assert_eq!(r.status, 200);
    *fx.trust.fail.lock() = false;
    let op = fx.run("POST", "/ca/rotation/commit", None).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let states = gen_states(&fx).await;
    assert!(
        states.contains(&(u64::from(rotation.to_generation), "active".into())),
        "{states:?}"
    );
    assert!(states.contains(&(1, "retired".into())), "{states:?}");
    assert_eq!(
        fx.trust.updates.lock().last().cloned(),
        Some((
            vec![1, rotation.to_generation],
            Some(rotation.to_generation)
        ))
    );
    assert!(
        fx.ctx()
            .areas
            .proxy_ca_cache
            .pending_trust_distribution()
            .is_none()
    );
}

#[tokio::test]
async fn abort_with_a_failing_trust_store_is_retried() {
    let fx = fx().await;
    mount_defaults(&fx.guest).await;
    let op = fx.run("POST", "/ca/rotate", None).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    *fx.trust.fail.lock() = true;
    let op = fx.run("POST", "/ca/rotation/abort", None).await;
    assert_eq!(op.state, OperationState::Failed, "{op:?}");
    assert!(alarm_active(&fx, proxy_ca_cache::ca::TRUST_PENDING_ALARM));
    assert_eq!(
        fx.ctx().areas.proxy_ca_cache.pending_trust_distribution(),
        Some((vec![1], Some(1)))
    );
    *fx.trust.fail.lock() = false;
    proxy_ca_cache::tick(&fx.ctx().clone(), 1).await;
    wait_for(|| async { !alarm_active(&fx, proxy_ca_cache::ca::TRUST_PENDING_ALARM) }).await;
    assert_eq!(
        fx.trust.updates.lock().last().cloned(),
        Some((vec![1], Some(1)))
    );
}

#[tokio::test]
async fn rotation_records_the_audited_approval() {
    let fx = fx().await;
    mount_defaults(&fx.guest).await;
    let op = fx.run("POST", "/ca/rotate", None).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let rotation = fx.ctx().areas.proxy_ca_cache.rotation().expect("rotation");
    let approval = fx
        .ctx()
        .approvals
        .get(rotation.approval_id)
        .expect("the rotation references the recorded approval");
    assert_eq!(
        approval.kind,
        vop_domain::approval::ApprovalKind::CaRotation
    );
}

#[tokio::test]
async fn trust_failures_from_the_stream_flag_the_client() {
    let fx = fx().await;
    mount_defaults(&fx.guest).await;
    mount_lease(&fx, "02:00:00:00:00:10", CLIENT_IP).await;
    let id = enroll_active(&fx).await;
    proxy_ca_cache::tick(&fx.ctx().clone(), 1).await;
    proxy_ca_cache::spawn_event_listener(fx.ctx());
    // Three access-log records, normalized and published exactly as the
    // guest stream ingestion does.
    let now_s = fx.ctx().clock.now().0 / 1000;
    for i in 0..3 {
        let line = format!(
            "{}.000 {CLIENT_IP} 5123{i} - - NONE_NONE/000 0 0 NONE \"error:transaction-end-before-headers\" - - - - ERR_SECURE_ACCEPT_FAIL bump HIER_NONE",
            now_s + i
        );
        let rec = vop_contracts::guest::StreamRecord {
            source: vop_contracts::guest::StreamSource::SquidAccess,
            inode: 1,
            offset: 100 + u64::try_from(i).expect("i"),
            kind: vop_contracts::guest::StreamKind::Data,
            payload: line.clone(),
        };
        let a = vop_cache::access_log::parse_line(&line).expect("access line");
        let tx = vopnsensed::areas::config_security::ingest::access_transaction(&a, &rec)
            .expect("transaction");
        fx.ctx()
            .bus
            .publish(vop_domain::events::DomainEvent::ProxyTx(tx));
    }
    wait_for(|| async {
        let list = fx.call("GET", "/clients", None).await;
        list.body["clients"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|c| c["client"]["id"] == id.as_str() && c["client"]["trust_failed"] == true)
    })
    .await;
    assert!(
        fx.ctx()
            .state
            .alarms()
            .iter()
            .any(|a| a.message.contains("Install-vOPNsenseCA.ps1") || a.code.contains("trust")),
        "{:?}",
        fx.ctx().state.alarms()
    );
    fx.ctx().shutdown.cancel();
}

#[tokio::test]
async fn trust_failures_from_cache_log_lines_are_queued() {
    let fx = fx().await;
    mount_defaults(&fx.guest).await;
    mount_lease(&fx, "02:00:00:00:00:10", CLIENT_IP).await;
    let id = enroll_active(&fx).await;
    proxy_ca_cache::tick(&fx.ctx().clone(), 1).await;
    let area = &fx.ctx().areas.proxy_ca_cache;
    let now = fx.ctx().clock.now();
    assert!(!area.ingest_squid_line(
        vop_contracts::guest::StreamSource::SquidCache,
        "2026/12/13 10:00:00 kid1| accepting a connection",
        now
    ));
    assert!(!area.ingest_squid_line(
        vop_contracts::guest::StreamSource::Icapd,
        "unknown ca remote=192.168.1.50:5000",
        now
    ));
    for i in 0..3 {
        assert!(area.ingest_squid_line(
            vop_contracts::guest::StreamSource::SquidCache,
            &format!("kid1| Error negotiating SSL connection: SSL_accept failed remote={CLIENT_IP}:{} unknown ca", 50000 + i),
            UtcTimestamp(now.0 + i),
        ));
    }
    proxy_ca_cache::tick(&fx.ctx().clone(), 1).await;
    let list = fx.call("GET", "/clients", None).await;
    let c = list.body["clients"]
        .as_array()
        .expect("clients")
        .iter()
        .find(|c| c["client"]["id"] == id.as_str())
        .cloned()
        .expect("client");
    assert_eq!(c["client"]["trust_failed"], true, "{c}");
}

#[tokio::test]
async fn av_verification_is_ignored_after_the_limits_change() {
    let fx = fx().await;
    let small = qitem(Bytes::from_mib(1));
    Mock::given(method("GET"))
        .and(path("/v1/quarantine"))
        .respond_with(ResponseTemplate::new(200).set_body_json(QuarantineList {
            items: vec![small.clone()],
            used: Bytes::from_mib(1),
            quota: Bytes::from_gib(1),
        }))
        .mount(&fx.guest)
        .await;
    let limits = configured_limits(&fx).await;
    Mock::given(method("GET"))
        .and(path("/v1/limits"))
        .respond_with(ResponseTemplate::new(200).set_body_json(effective(&limits, &limits, vec![])))
        .mount(&fx.guest)
        .await;
    let op = fx.run("POST", "/av/limits/verify", None).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let r = fx.call("GET", "/av/limits", None).await;
    assert!(!r.body["effective"].is_null(), "{}", r.body);
    // The operator lowers the approved limits: the old verification no
    // longer counts.
    let mut cfg = fx
        .ctx()
        .config_txn
        .applied()
        .expect("applied")
        .expect("cfg")
        .1;
    let mut lower = limits.clone();
    lower.max_file_size = Bytes::from_mib(1);
    lower.max_scan_size = Bytes::from_mib(1);
    lower.stream_max_length = Bytes::from_mib(1);
    cfg.av.approved_limits = Some(lower);
    apply_config(fx.ctx(), cfg).await;
    let r = fx.call("GET", "/av/limits", None).await;
    assert!(r.body["effective"].is_null(), "{}", r.body);
    let r = fx
        .call(
            "POST",
            &format!("/cache/quarantine/{}/reinspect", small.id),
            None,
        )
        .await;
    assert_eq!(r.body["code"], "invalid_state", "{}", r.body);
}

/// Before the first activation no disks are applied: the render gets what
/// the host grants and limits it to the configured disks itself. The
/// defaults (no cache disk) would hide a configured cache disk. Afterwards
/// the applied disks limit it, since a running guest gets new ones only at
/// its next restart.
#[tokio::test]
async fn the_first_activation_is_not_limited_by_default_disks() {
    let fx = fx_bare().await;
    mount_defaults(&fx.guest).await;
    let root = vop_storage::RuntimeRoot::initialize_new_with(
        fx._dir.path().join("root"),
        Arc::new(vop_storage::fsprobe::FakeFsProbe::ext4(
            fx._dir.path(),
            u64::MAX / 4,
        )),
        vop_storage::runtime_root::RootPolicy::new(None, None, 0),
    )
    .expect("runtime root");
    let path = root.path().display().to_string();
    fx.ctx().set_runtime_root(root);
    let area = &fx.ctx().areas.proxy_ca_cache;
    area.set_fs_stats(Arc::new(vop_host::storage::FakeFsStats::new().with(
        &path,
        1 << 40,
        1 << 39,
    )));
    let granted = || {
        fx.ctx()
            .areas
            .config_security
            .external_facts()
            .cache_dir_mb
            .expect("granted")
    };
    let r = proxy_ca_cache::cache::capacity_now(fx.ctx()).expect("capacity");
    assert_eq!(r.squid_cache_dir, Bytes::from_gib(10));
    assert!(granted() > 100 * 1024, "{} MB", granted());

    apply_config(fx.ctx(), config()).await;
    proxy_ca_cache::cache::capacity_now(fx.ctx()).expect("capacity");
    assert_eq!(granted(), 10 * 1024);
}

#[tokio::test]
async fn capacity_counts_the_committed_budgets() {
    let fx = fx().await;
    mount_defaults(&fx.guest).await;
    let area = &fx.ctx().areas.proxy_ca_cache;
    let defaults = proxy_ca_cache::cache::StorageBudgets::default();
    assert!(defaults.images > Bytes::ZERO && defaults.backups > Bytes::ZERO);
    area.set_fs_stats(Arc::new(vop_host::storage::FakeFsStats::new().with(
        "/srv/vopnsense",
        1 << 40,
        1 << 39,
    )));
    let r = fx.call("GET", "/cache/capacity", None).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let committed_default = r.body["committed"].as_u64().expect("committed");
    area.set_storage_budgets(proxy_ca_cache::cache::StorageBudgets {
        images: Bytes::ZERO,
        backups: Bytes::ZERO,
        fallback_evidence: Bytes::ZERO,
    });
    let r = fx.call("GET", "/cache/capacity", None).await;
    let committed_zero = r.body["committed"].as_u64().expect("committed");
    assert_eq!(
        committed_default - committed_zero,
        defaults.images.0 + defaults.backups.0 + defaults.fallback_evidence.0
    );
}

/// A second ECDSA CA pair (PEM) unknown to the fixture's store.
fn foreign_pair() -> (String, String) {
    use vop_certs::ca::CaStore;
    let mut store = MemoryCaStore::new();
    vop_certs::ca::provision_initial(
        &mut store,
        &KeyGenerator::ecdsa_only(),
        &config().ca,
        &ApplianceIdentity {
            short_id: "other".into(),
            root_uuid_prefix: "fedcba98".into(),
        },
        time::OffsetDateTime::now_utc(),
    )
    .expect("provision");
    let stored = store.load(1).expect("load").expect("gen 1");
    (
        vop_certs::keys::cert_to_pem(&stored.cert_der.expect("cert")),
        vop_certs::keys::key_to_pem(&stored.key.expect("key"))
            .expose()
            .clone(),
    )
}

#[tokio::test]
async fn a_restored_ca_replaces_the_active_generation_and_is_distributed() {
    let fx = fx().await;
    let ctx = fx.ctx();
    let (cert, key) = foreign_pair();
    // Not a pair: refused, nothing changes.
    let (other_cert, _) = foreign_pair();
    assert!(
        proxy_ca_cache::ca::install_restored(ctx, other_cert.as_bytes(), key.as_bytes()).is_err()
    );
    assert!(proxy_ca_cache::ca::install_restored(ctx, b"junk", key.as_bytes()).is_err());
    assert!(proxy_ca_cache::ca::install_restored(ctx, cert.as_bytes(), &[0xff, 0xfe]).is_err());
    assert_eq!(
        proxy_ca_cache::ca::trust_from_store(ctx),
        Some((vec![1], Some(1)))
    );

    let g = proxy_ca_cache::ca::install_restored(ctx, cert.as_bytes(), key.as_bytes())
        .expect("install");
    assert_eq!(g, 2);
    assert_eq!(
        ctx.areas.proxy_ca_cache.pending_trust_distribution(),
        Some((vec![2], Some(2)))
    );
    assert!(
        ctx.state
            .alarms()
            .iter()
            .any(|a| a.code == proxy_ca_cache::ca::RESTORED_ALARM)
    );
    assert_eq!(
        proxy_ca_cache::ca::trust_from_store(ctx),
        Some((vec![2], Some(2)))
    );
    // The identical pair again keeps generation 2.
    assert_eq!(
        proxy_ca_cache::ca::install_restored(ctx, cert.as_bytes(), key.as_bytes()).expect("again"),
        2
    );
    // The background loop runs the start-up check and distributes it.
    Mock::given(method("POST"))
        .and(path("/v1/files"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "applied": true, "files": [], "reloads": [], "rolled_back": false
        })))
        .mount(&fx.guest)
        .await;
    // (The enrollment page sync at its end has no emulated guest route.)
    let _ = proxy_ca_cache::ca::periodic(ctx).await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while ctx
        .areas
        .proxy_ca_cache
        .pending_trust_distribution()
        .is_some()
    {
        assert!(std::time::Instant::now() < deadline, "not distributed");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(fx.trust.updates.lock().last(), Some(&(vec![2], Some(2))));
    assert_eq!(
        ctx.areas
            .config_security
            .external_facts()
            .ca_refid
            .as_deref(),
        Some("vopica2")
    );
    assert!(ctx.wiring.proxy_refresh_pending());
}
