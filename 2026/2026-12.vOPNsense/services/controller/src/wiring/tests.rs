//! Requirements: CERT-001, CERT-005, PRX-004, CACHE-005, MON-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42aa0041-11bd-438b-8e45-995e86532520
//!
//! Unit tests of the runtime wiring: CA backend, trust-store port over a
//! 127.0.0.1 guest (wiremock), probe key delivery per connection, the
//! signing `refid` and proxy refresh, storage budgets, platform facts and
//! the metric tick.

use super::*;
use crate::app::FakeApp;
use std::sync::Mutex as StdMutex;
use vop_contracts::guest::{
    ConfigApplyResult, GuestFileWriteResult, InspectionCaEntry, InspectionTrustResult,
    InspectionTrustStatus, InspectionTrustUpdate, paths as gp,
};
use vop_storage::RootPolicy;
use vop_storage::fsprobe::FakeFsProbe;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

/// Answers `PUT /v1/trust/inspection-ca` with exactly the requested
/// entries (or with `mismatch`: an empty store) and records requests.
#[derive(Clone, Default)]
struct TrustEcho {
    seen: Arc<StdMutex<Vec<InspectionTrustUpdate>>>,
    mismatch: bool,
}

impl Respond for TrustEcho {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let Ok(u) = serde_json::from_slice::<InspectionTrustUpdate>(&req.body) else {
            return ResponseTemplate::new(422);
        };
        let signing = u.signing.as_ref().map(|k| k.generation);
        let entries = if self.mismatch {
            Vec::new()
        } else {
            u.trusted
                .iter()
                .map(|c| InspectionCaEntry {
                    generation: c.generation,
                    refid: vop_contracts::guest::trust::inspection_ca_refid(c.generation),
                    sha256: c.fingerprint().unwrap_or_default(),
                    has_key: Some(c.generation) == signing,
                })
                .collect()
        };
        if let Ok(mut g) = self.seen.lock() {
            g.push(u);
        }
        ResponseTemplate::new(200).set_body_json(InspectionTrustResult {
            status: InspectionTrustStatus { entries },
            apply: applied(),
            backups_scrubbed: 0,
            key_files_removed: Vec::new(),
        })
    }
}

fn applied() -> ConfigApplyResult {
    ConfigApplyResult {
        applied: true,
        backup: "b".into(),
        reloads: Vec::new(),
        rolled_back: false,
    }
}

fn files_ok() -> GuestFileWriteResult {
    GuestFileWriteResult {
        applied: true,
        files: Vec::new(),
        reloads: Vec::new(),
        rolled_back: false,
    }
}

fn connect(ctx: &AppState, server: &MockServer) {
    ctx.ports.guest.set(
        reqwest::Url::parse(&format!("{}/", server.uri())).expect("url"),
        reqwest::Client::new(),
    );
}

fn with_root(app: &FakeApp, dir: &Path) -> RuntimeRoot {
    let probe = Arc::new(FakeFsProbe::ext4(dir, u64::MAX / 4));
    let root =
        RuntimeRoot::initialize_new_with(dir.join("root"), probe, RootPolicy::new(None, None, 0))
            .expect("root");
    app.ctx.set_runtime_root(root.clone());
    root
}

fn deps() -> WiringDeps {
    WiringDeps {
        keygen: KeyGenerator::ecdsa_only(),
        scripts: None,
        host_sampler: Some(Box::new(|now| {
            vec![metrics::sample(
                "host.cpu.util",
                now,
                Some(1.0),
                vop_domain::events::MetricUnit::Percent,
                Duration::from_secs(2),
                &[],
            )]
        })),
    }
}

async fn guest(echo: TrustEcho) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path(gp::INSPECTION_CA))
        .respond_with(echo)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(gp::FILES))
        .respond_with(ResponseTemplate::new(200).set_body_json(files_ok()))
        .mount(&server)
        .await;
    // Squid runs: the trust update restarts it.
    Mock::given(method("GET"))
        .and(path(gp::HEALTH))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(crate::areas::lifecycle::fakes::healthy_guest()),
        )
        .mount(&server)
        .await;
    server
}

/// Applies a valid configuration with an ECDSA inspection CA (the test
/// key generator makes no RSA keys).
fn ecdsa_config() -> vop_domain::config::DesiredConfig {
    let mut cfg = crate::testkit::valid_config();
    cfg.ca.algorithm = vop_domain::config::CaAlgorithm::EcdsaP256;
    cfg
}

async fn apply_ecdsa(ctx: &AppState) {
    use vop_contracts::api::{ApplyDraft, ApproveDraft, CreateDraft};
    let cfg = ecdsa_config();
    let op = crate::testkit::operator();
    let base = ctx
        .config_txn
        .applied()
        .expect("applied")
        .map(|(id, ..)| id);
    let d = ctx
        .config_txn
        .create_draft(
            &op,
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
            &op,
            d.id,
            &ApproveDraft {
                plan_hash: plan.plan_hash.clone(),
                confirmation: Some("APPLY".into()),
            },
        )
        .expect("approve");
    let id = ctx
        .config_txn
        .apply(
            &op,
            crate::ops::Origin::Gui,
            d.id,
            &ApplyDraft {
                plan_hash: plan.plan_hash,
            },
        )
        .await
        .expect("apply");
    let o = ctx.ops.wait(id).await.expect("op");
    assert_eq!(
        o.state,
        vop_domain::operation::OperationState::Succeeded,
        "{o:?}"
    );
}

#[tokio::test]
async fn wiring_installs_the_ca_and_distributes_it() {
    let dir = tempfile::tempdir().expect("tmp");
    let app = AppContext::fake(&dir.path().join("app")).expect("fake");
    let ctx = app.ctx.clone();
    assert_eq!(wire_runtime(&ctx, deps()), Err(WiringError::NoRuntimeRoot));
    assert!(!ctx.wiring.is_wired());
    let root = with_root(&app, dir.path());
    wire_runtime(&ctx, deps()).expect("wire");
    assert!(ctx.wiring.is_wired());
    assert!(ctx.areas.proxy_ca_cache.probe_key().is_some());
    assert!(format!("{:?}", ctx.wiring).contains("wired: true"));
    assert!(format!("{:?}", deps()).contains("host_sampler: true"));
    // No generation yet: nothing to distribute or reference.
    assert_eq!(ca::trust_from_store(&ctx), None);
    assert!(!ca::seed_trust(&ctx));
    assert!(
        ctx.areas
            .config_security
            .external_facts()
            .ca_refid
            .is_none()
    );

    let echo = TrustEcho::default();
    let server = guest(echo.clone()).await;
    connect(&ctx, &server);
    apply_ecdsa(&ctx).await;
    // Activation path: start-up check (first generation), then push.
    let m = ca::distribute_now(&ctx, None)
        .await
        .expect("distribute")
        .expect("report");
    assert!(m.contains("generations [1]"), "{m}");
    let sent = echo.seen.lock().expect("seen").clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].signing.as_ref().map(|k| k.generation), Some(1));
    assert_eq!(
        sent[0]
            .reloads
            .iter()
            .map(|a| a.command_line())
            .collect::<Vec<_>>(),
        [
            "configctl template reload OPNsense/Proxy",
            "configctl proxy restart"
        ]
    );
    assert_eq!(
        ctx.areas
            .config_security
            .external_facts()
            .ca_refid
            .as_deref(),
        Some("vopica1")
    );
    assert!(ctx.wiring.proxy_refresh_pending());
    // The applied revision's proxy model is re-delivered once.
    refresh_proxy(&ctx).await;
    assert!(!refresh_proxy(&ctx).await);
    // Up to date: no second push.
    let m = ca::distribute_now(&ctx, None)
        .await
        .expect("distribute")
        .expect("report");
    assert!(m.contains("up to date"), "{m}");
    assert!(root.dir(Subdir::CaInspection).exists());

    // A restart re-wires from the store: the refid is known at once and
    // the store state is distributed again on the next periodic run.
    wire_runtime(&ctx, deps()).expect("rewire");
    assert_eq!(ca::trust_from_store(&ctx), Some((vec![1], Some(1))));
    ca::startup_check(&ctx).await.expect("startup");
    assert!(ca::seed_trust(&ctx));
    assert!(!ca::seed_trust(&ctx), "already pending");
}

#[tokio::test]
async fn inspection_identity_is_rechecked_while_active() {
    use vop_domain::capability::{CapStatus, CapabilityId};
    let dir = tempfile::tempdir().expect("tmp");
    let app = AppContext::fake(&dir.path().join("app")).expect("fake");
    let ctx = &app.ctx;
    let root = with_root(&app, dir.path());
    apply_ecdsa(ctx).await;
    assert!(try_wire(ctx, deps()).await);
    ca::startup_check(ctx).await.expect("startup");
    let identity = || {
        ctx.state
            .capability(CapabilityId::CaIdentity)
            .expect("identity")
    };
    assert_eq!(identity().status, CapStatus::Verified);
    app.clock.advance_ms(26_000);
    ctx.setup.write().activated = true;
    let _ = ca::periodic(ctx).await;
    assert_eq!(identity().last_verified, Some(ctx.clock.now()));
    // A tick may also submit the pending guest trust distribution.
    if let Some(id) = ctx.ops.busy(vop_domain::operation::ResourceDomain::Ca) {
        ctx.ops.wait(id).await.expect("trust distribution");
    }
    let store = root.dir(Subdir::CaInspection);
    std::fs::rename(&store, dir.path().join("saved-ca")).expect("move test store");
    let _ = ca::periodic(ctx).await;
    assert_eq!(identity().status, CapStatus::Failed);
    assert!(!store.exists());
}

#[tokio::test]
async fn recovered_guest_trust_waits_for_reconnection_without_failed_operations() {
    let dir = tempfile::tempdir().expect("tmp");
    let app = AppContext::fake(&dir.path().join("app")).expect("fake");
    let ctx = app.ctx.clone();
    with_root(&app, dir.path());
    apply_ecdsa(&ctx).await;
    assert!(try_wire(&ctx, deps()).await);
    assert!(!ctx.setup.read().activated);
    assert!(!ctx.ports.guest.is_connected());
    let before = ctx.ops.list(100).expect("operations").len();
    for _ in 0..2 {
        ca::periodic(&ctx).await.expect("offline tick");
        assert_eq!(ctx.ops.list(100).expect("operations").len(), before);
        assert_eq!(
            ctx.areas.proxy_ca_cache.pending_trust_distribution(),
            Some((vec![1], Some(1)))
        );
    }

    let echo = TrustEcho::default();
    let server = guest(echo.clone()).await;
    Mock::given(method("PUT"))
        .and(path(gp::ENROLL_PAGE))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(vop_contracts::guest::GuestEnrollPageStatus::default()),
        )
        .mount(&server)
        .await;
    connect(&ctx, &server);
    ca::periodic(&ctx).await.expect("online tick");
    let retry = ctx
        .ops
        .list(100)
        .expect("operations")
        .into_iter()
        .find(|op| op.kind == "ca.trust.retry")
        .expect("distribution queued");
    let op = ctx.ops.wait(retry.id).await.expect("retry");
    assert_eq!(
        op.state,
        vop_domain::operation::OperationState::Succeeded,
        "{op:?}"
    );
    assert_eq!(ctx.areas.proxy_ca_cache.pending_trust_distribution(), None);
    assert_eq!(echo.seen.lock().expect("updates").len(), 1);
}

#[tokio::test]
async fn a_mismatching_guest_answer_keeps_the_distribution_pending() {
    let dir = tempfile::tempdir().expect("tmp");
    let app = AppContext::fake(&dir.path().join("app")).expect("fake");
    let ctx = app.ctx.clone();
    with_root(&app, dir.path());
    wire_runtime(&ctx, deps()).expect("wire");
    let echo = TrustEcho {
        mismatch: true,
        ..TrustEcho::default()
    };
    let server = guest(echo).await;
    connect(&ctx, &server);
    // Activation: the first generation follows the configuration being
    // activated (nothing applied yet).
    let e = ca::distribute_now(&ctx, Some(&ecdsa_config()))
        .await
        .expect_err("mismatch");
    assert!(e.0.contains("does not hold the requested"), "{}", e.0);
    assert_eq!(
        ctx.areas.proxy_ca_cache.pending_trust_distribution(),
        Some((vec![1], Some(1)))
    );
    assert!(
        ctx.areas
            .config_security
            .external_facts()
            .ca_refid
            .is_none()
    );
    // Without a guest link the port reports it.
    ctx.ports.guest.clear();
    assert!(ca::distribute_now(&ctx, None).await.is_err());
}

#[tokio::test]
async fn probe_key_is_delivered_once_per_connection() {
    let dir = tempfile::tempdir().expect("tmp");
    let app = AppContext::fake(&dir.path().join("app")).expect("fake");
    let ctx = app.ctx.clone();
    assert_eq!(deliver_probe_key(&ctx).await, None, "no key yet");
    with_root(&app, dir.path());
    wire_runtime(&ctx, deps()).expect("wire");
    assert_eq!(deliver_probe_key(&ctx).await, None, "no guest link");
    let server = guest(TrustEcho::default()).await;
    connect(&ctx, &server);
    assert_eq!(
        deliver_probe_key(&ctx).await.as_deref(),
        Some("probe key delivered to vop-icapd")
    );
    assert_eq!(deliver_probe_key(&ctx).await, None);
    let body: serde_json::Value = server.received_requests().await.expect("reqs")[0]
        .body_json()
        .expect("json");
    let content = body["files"][0]["content"].as_str().expect("content");
    let raw =
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, content).expect("b64");
    assert_eq!(String::from_utf8(raw).expect("utf8").trim().len(), 64);
    assert_eq!(body["files"][0]["target"], "probe_key");
    // A reconnect (new client) delivers again.
    connect(&ctx, &server);
    assert!(deliver_probe_key(&ctx).await.is_some());
    // A refused write is reported and retried.
    let bad = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(gp::FILES))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(GuestFileWriteResult {
                applied: false,
                ..files_ok()
            }),
        )
        .mount(&bad)
        .await;
    connect(&ctx, &bad);
    assert!(
        deliver_probe_key(&ctx)
            .await
            .expect("report")
            .contains("did not apply")
    );
    let gone = MockServer::start().await;
    connect(&ctx, &gone);
    assert!(
        deliver_probe_key(&ctx)
            .await
            .expect("report")
            .contains("not delivered")
    );
}

#[test]
fn storage_budgets_count_allocated_space() {
    let dir = tempfile::tempdir().expect("tmp");
    let probe = Arc::new(FakeFsProbe::ext4(dir.path(), u64::MAX / 4));
    let root = RuntimeRoot::initialize_new_with(
        dir.path().join("root"),
        probe,
        RootPolicy::new(None, None, 0),
    )
    .expect("root");
    let empty = storage_budgets(&root);
    assert_eq!(empty.images, Bytes(0));
    assert_eq!(empty.backups, DEFAULT_BACKUPS_BUDGET);
    assert_eq!(empty.fallback_evidence, DEFAULT_FALLBACK_EVIDENCE_BUDGET);
    let img = root.dir(Subdir::Images);
    std::fs::write(img.join("a.qcow2"), vec![1u8; 64 * 1024]).expect("a");
    std::fs::write(img.join("b.qcow2"), vec![1u8; 16 * 1024]).expect("b");
    let b = storage_budgets(&root);
    let a = allocated(&img.join("a.qcow2"));
    assert!(a >= 64 * 1024);
    assert_eq!(b.images, Bytes(allocated(&img) + a));
    assert_eq!(allocated(&dir.path().join("missing")), 0);
}

#[tokio::test]
async fn start_without_a_root_raises_the_alarm_and_ticks_publish_metrics() {
    let dir = tempfile::tempdir().expect("tmp");
    let app = AppContext::fake(&dir.path().join("app")).expect("fake");
    let ctx = app.ctx.clone();
    let make: DepsFn = Arc::new(|_| deps());
    start(ctx.clone(), make.clone()).await;
    assert!(ctx.state.alarms().iter().any(|a| a.code == WIRING_ALARM));
    // The loop publishes metrics even when unwired.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let page = ctx.bus.query(&vop_contracts::api::EventsQuery::default());
        if page.events.iter().any(|e| matches!(&e.event, vop_domain::events::DomainEvent::Metric(m) if m.name == vop_contracts::metrics::VM_CPU_UTIL)) {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "no metric published");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    ctx.shutdown.cancel();
    // The loop retries the wiring only when due.
    with_root(&app, dir.path());
    loop_step(&ctx, REWIRE_EVERY_TICKS + 1, &make).await;
    assert!(!ctx.wiring.is_wired());
    // Wired before any configuration is applied: the alarm clears, and
    // the start-up check provisions nothing (the first generation follows
    // the configuration being activated).
    loop_step(&ctx, REWIRE_EVERY_TICKS, &make).await;
    assert!(ctx.wiring.is_wired());
    assert!(!ctx.state.alarms().iter().any(|a| a.code == WIRING_ALARM));
    assert_eq!(ca::trust_from_store(&ctx), None);
    assert!(ctx.areas.proxy_ca_cache.ca.startup_pending());
    // A wired start after the first apply runs the start-up check.
    apply_ecdsa(&ctx).await;
    start(ctx.clone(), make).await;
    assert_eq!(ca::trust_from_store(&ctx), Some((vec![1], Some(1))));
    assert!(!ctx.areas.proxy_ca_cache.ca.startup_pending());
}

#[tokio::test]
async fn the_first_generation_follows_the_activated_configuration() {
    let dir = tempfile::tempdir().expect("tmp");
    let app = AppContext::fake(&dir.path().join("app")).expect("fake");
    let ctx = app.ctx.clone();
    with_root(&app, dir.path());
    // Daemon start before activation: nothing applied yet.
    assert!(try_wire(&ctx, deps()).await);
    assert_eq!(ca::trust_from_store(&ctx), None, "nothing provisioned");
    // The CA background check provisions nothing either.
    ca::periodic(&ctx).await.expect("periodic");
    assert_eq!(ca::trust_from_store(&ctx), None, "nothing provisioned");
    let echo = TrustEcho::default();
    let server = guest(echo.clone()).await;
    connect(&ctx, &server);
    let mut cfg = ecdsa_config();
    cfg.ca.algorithm = vop_domain::config::CaAlgorithm::EcdsaP384;
    let m = ca::distribute_now(&ctx, Some(&cfg))
        .await
        .expect("distribute")
        .expect("report");
    assert!(m.contains("generations [1]"), "{m}");
    let sent = echo.seen.lock().expect("seen")[0].clone();
    let der =
        vop_certs::keys::cert_der_from_bytes(sent.trusted[0].cert_pem.as_bytes()).expect("der");
    let key = vop_certs::keys::key_from_pem(&sent.signing.expect("signing").key_pem).expect("key");
    let report = vop_certs::ca::validate_pair(
        &der,
        Some(&key),
        &vop_certs::fingerprint::Fingerprint::of_der(&der).hex(),
        time::OffsetDateTime::now_utc(),
        30,
    )
    .expect("pair");
    assert_eq!(report.algorithm, vop_domain::config::CaAlgorithm::EcdsaP384);
}

#[tokio::test]
async fn storage_budgets_and_the_probe_key_are_refreshed() {
    let dir = tempfile::tempdir().expect("tmp");
    let app = AppContext::fake(&dir.path().join("app")).expect("fake");
    let ctx = app.ctx.clone();
    // Without a root nothing is recomputed.
    refresh_storage_budgets(&ctx).await;
    let root = with_root(&app, dir.path());
    wire_runtime(&ctx, deps()).expect("wire");
    let server = guest(TrustEcho::default()).await;
    connect(&ctx, &server);
    let writes = || async {
        server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|r| r.url.path() == gp::FILES)
            .count()
    };
    tick(&ctx, 1).await;
    assert_eq!(writes().await, 1, "first delivery");
    tick(&ctx, 2).await;
    assert_eq!(writes().await, 1, "same link");
    let img = root.dir(Subdir::Images);
    std::fs::write(img.join("a.qcow2"), vec![1u8; 64 * 1024]).expect("a");
    tick(&ctx, REFRESH_EVERY_TICKS).await;
    assert_eq!(writes().await, 2, "periodic re-delivery on the same link");
    assert_eq!(
        ctx.areas.proxy_ca_cache.cache.lock().budgets().images,
        storage_budgets(&root).images
    );
    assert!(ctx.areas.proxy_ca_cache.cache.lock().budgets().images > Bytes(0));
}

#[tokio::test]
async fn tick_reads_the_vm_the_guest_and_the_platform() {
    let dir = tempfile::tempdir().expect("tmp");
    let app = AppContext::fake(&dir.path().join("app")).expect("fake");
    let ctx = app.ctx.clone();
    let uuid = uuid::Uuid::new_v4();
    ctx.areas
        .lifecycle
        .store(&ctx)
        .update(|p| {
            p.vm = Some(crate::areas::lifecycle::store::VmRecord {
                uuid,
                install_id: uuid,
            });
        })
        .expect("store");
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(gp::HEALTH))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(crate::areas::lifecycle::fakes::healthy_guest()),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(gp::FILES))
        .respond_with(ResponseTemplate::new(200).set_body_json(files_ok()))
        .mount(&server)
        .await;
    connect(&ctx, &server);
    let out = tick(&ctx, 0).await;
    let v = |name: &str| out.iter().find(|s| s.name == name).and_then(|s| s.value);
    assert_eq!(
        v(vop_contracts::metrics::VM_MEM_ACTUAL),
        None,
        "domain not defined"
    );
    assert_eq!(v(vop_contracts::metrics::FW_STATES), Some(10.0));
    assert_eq!(
        v(vop_contracts::metrics::IDS_RULES_AGE),
        None,
        "versions unavailable"
    );
    assert_eq!(v(vop_contracts::metrics::CACHE_UTIL), None);
    // Second tick: no guest read (every GUEST_EVERY ticks).
    let out = tick(&ctx, 1).await;
    assert!(
        !out.iter()
            .any(|s| s.name == vop_contracts::metrics::FW_STATES)
    );

    // Platform: a tracked network's observation sets the delegated prefix.
    let mut cfg = vop_domain::config::DesiredConfig::default();
    let mut lan = cfg.lan.untagged.clone().expect("lan");
    lan.v6 = Some(vop_domain::config::V6NetCfg {
        addressing: vop_domain::config::V6Addressing::Track { pd_subnet_id: 0 },
        ra: vop_domain::config::RaMode::Slaac,
        dhcp6_range: None,
    });
    let name = lan.name.clone();
    cfg.lan.untagged = Some(lan);
    assert!(platform::refresh(&ctx, &cfg).await, "first facts are sent");
    assert!(!platform::refresh(&ctx, &cfg).await, "unchanged");
    ctx.wiring.observe_ndp(&[NdpObservation {
        network: name,
        address: "2001:db8:1:0::9".parse().expect("a"),
        mac: "02:00:00:00:00:09".parse().expect("mac"),
        seen_at: UtcTimestamp::from_millis(5),
    }]);
    assert!(platform::refresh(&ctx, &cfg).await);
    assert_eq!(
        ctx.areas
            .config_security
            .external_facts()
            .delegated_v6
            .map(|c| c.to_string())
            .as_deref(),
        Some("2001:db8:1::/64")
    );
}

#[test]
fn trust_contract_conversion_and_answers() {
    use crate::areas::proxy_ca_cache::ca::{SigningCa, TrustStoreUpdate, TrustedCa};
    let bad = TrustStoreUpdate {
        trusted: vec![TrustedCa {
            generation: 1,
            cert_pem: "not a pem".into(),
        }],
        signing: None,
    };
    assert!(
        trust::to_contract(&bad, true)
            .expect_err("bad")
            .contains("generation 1")
    );
    let unsigned = TrustStoreUpdate {
        trusted: Vec::new(),
        signing: Some(SigningCa {
            generation: 3,
            key_pem: Secret::new("x".into()),
        }),
    };
    assert!(trust::to_contract(&unsigned, true).is_err());
    let empty = trust::to_contract(
        &TrustStoreUpdate {
            trusted: Vec::new(),
            signing: None,
        },
        true,
    )
    .expect("empty");
    // Live 26.7: os-squid has no `proxy reconfigure`; a running proxy gets
    // its templates rendered and is restarted, a stopped one is left alone.
    let lines: Vec<String> = empty.reloads.iter().map(|a| a.command_line()).collect();
    assert_eq!(
        lines,
        vec![
            "configctl template reload OPNsense/Proxy",
            "configctl proxy restart"
        ]
    );
    let stopped = trust::to_contract(
        &TrustStoreUpdate {
            trusted: Vec::new(),
            signing: None,
        },
        false,
    )
    .expect("stopped");
    assert!(stopped.reloads.is_empty());
    let mut r = InspectionTrustResult {
        status: InspectionTrustStatus::default(),
        apply: applied(),
        backups_scrubbed: 0,
        key_files_removed: Vec::new(),
    };
    assert_eq!(trust::check_result(&empty, &r), Ok(()));
    r.status.entries.push(InspectionCaEntry {
        generation: 1,
        refid: "vopica1".into(),
        sha256: String::new(),
        has_key: true,
    });
    assert!(trust::check_result(&empty, &r).is_err());
    r.apply.applied = false;
    r.apply.rolled_back = true;
    assert!(
        trust::check_result(&empty, &r)
            .expect_err("rolled back")
            .contains("restored its backup")
    );
    let e = vop_opnsense::guest_client::GuestClientError::Http {
        status: 500,
        path: gp::INSPECTION_CA.into(),
        body: "x".into(),
    };
    assert!(trust::describe(&e, true).contains("retried"));
    assert!(trust::describe(&e, false).contains("HTTP 500"));
}
