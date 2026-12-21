//! Requirements: CERT-001, CERT-005, PRX-004, SEC-001, SEC-002, CFG-004, D09
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4234bf9f-9f65-4cd2-aaba-8cc090f71106
//!
//! Cross-area runtime wiring end to end (controller API, real privileged
//! helper, fake guest over mTLS):
//!
//! * activation with the runtime wired: the first inspection CA
//!   generation is provisioned under the activated configuration and
//!   pushed to the guest trust store (`PUT /v1/trust/inspection-ca`)
//!   before the configuration apply, `vop-icapd` receives the probe key
//!   and the CA fingerprint, the proxy model references the signing
//!   `refid`, and the IDS rule files are synced from `GET /v1/ids/rules`;
//! * a CA compromise while the guest refuses the trust-store push: the
//!   local safety actions run anyway (interception stopped, critical
//!   alarm, probe fingerprint withdrawn first), the removal stays pending
//!   and is completed by the background retry once the guest is back;
//! * protected configuration exports are downloadable exactly once;
//! * a daemon started (and wired) before activation provisions no CA
//!   from the defaults: the first generation follows the activated
//!   configuration.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use vop_certs::keys::{KeyGenerator, PrivateKeyDer, RsaKeySource};

use vop_contracts::guest::{GuestFileTarget, IdsRuleFile, IdsRuleFiles, paths as gp};
use vop_domain::UtcTimestamp;
use vop_domain::config::{CaAlgorithm, DesiredConfig};
use vop_domain::operation::OperationState;
use vop_itest::Itest;
use vopnsensed::areas::proxy_ca_cache::ca;
use vopnsensed::testkit::valid_config;
use vopnsensed::wiring::{self, WiringDeps};

fn ecdsa_config() -> DesiredConfig {
    let mut c = valid_config();
    c.ca.algorithm = CaAlgorithm::EcdsaP256;
    c
}

fn file_texts(h: &Itest, target: GuestFileTarget) -> Vec<String> {
    h.guest
        .files()
        .iter()
        .flat_map(|r| r.files.iter())
        .filter(|f| f.target == target)
        .map(|f| String::from_utf8_lossy(&f.content).into_owned())
        .collect()
}

async fn before_activation() -> Itest {
    let h = Itest::new().await.expect("harness");
    h.init_runtime_root().expect("root");
    h.ctx
        .secrets
        .set_master_key(vop_storage::secrets::MasterKey::from_bytes([0x42; 32]));
    wiring::wire_runtime(&h.ctx, WiringDeps::in_process()).expect("wire");
    h
}

/// A harness activated with the runtime wired (ECDSA CA, no RSA keys
/// generated in tests).
async fn wired() -> Itest {
    let h = before_activation().await;
    let op = h.activate(ecdsa_config()).await.expect("activate");
    assert_eq!(
        op.state,
        OperationState::Succeeded,
        "{op:?} failed={:?}",
        h.privileged.failed()
    );
    let step = op
        .steps
        .iter()
        .find(|s| s.name == "distribute inspection CA")
        .expect("CA step");
    assert_eq!(step.state, vop_domain::operation::StepState::Done, "{op:?}");
    h
}

async fn wait_until(secs: u64, mut f: impl FnMut() -> bool) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(secs);
    while std::time::Instant::now() < deadline {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    f()
}

fn guest_rules() -> IdsRuleFiles {
    let now = UtcTimestamp::now();
    IdsRuleFiles::new(
        now,
        Some("2026.12.1".into()),
        Some(now),
        vec![IdsRuleFile::new(
            "emerging-test.rules",
            "alert tcp any any -> any 80 (msg:\"vop itest\"; sid:2000001; rev:1;)\n",
        )],
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn activation_verifies_the_first_ids_policy_before_recovery() {
    let h = before_activation().await;
    let area = &h.ctx.areas.config_security;
    area.install_live_ports(&h.ctx);
    assert!(area.ids.inventory().is_none());
    h.guest.set_ids_rules(Some(guest_rules()));
    let mut cfg = ecdsa_config();
    cfg.av.approved_limits = Some(vop_domain::config::AvLimits::proposal(
        vop_domain::units::Bytes(64 << 20),
    ));
    let op = h.activate(cfg).await.expect("activate");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let sync = op
        .steps
        .windows(3)
        .find(|steps| {
            steps[0].name == "apply configuration"
                && steps[1].name == "synchronize IDS rules"
                && steps[2].name == "check recovery status"
        })
        .expect("IDS sync between apply and recovery");
    let pushes: Vec<_> = h
        .ctx
        .ops
        .list(100)
        .expect("operations")
        .into_iter()
        .filter(|o| o.kind == "ids.policy")
        .collect();
    assert_eq!(pushes.len(), 1, "{op:?}");
    let policy = &pushes[0];
    assert_eq!(policy.state, OperationState::Succeeded, "{policy:?}");
    assert_eq!(
        sync[1].message,
        Some(format!("IDS policy operation {} succeeded", policy.id))
    );
    let inventory = area.ids.inventory().expect("inventory");
    assert_eq!(inventory.rules.len(), 1);
    let applies = h.guest.config_applies();
    assert!(
        applies
            .iter()
            .flat_map(|a| &a.sections)
            .any(|s| s.xpath == "OPNsense/IDS")
    );
    assert!(
        applies
            .iter()
            .flat_map(|a| &a.reloads)
            .any(|r| r.command_line() == "configctl ids restart")
    );
    let yaml = file_texts(&h, GuestFileTarget::PayloadSuricataYaml);
    assert_eq!(yaml.len(), 1);
    assert!(yaml[0].contains("vop-payload.rules"));
    let rules = file_texts(&h, GuestFileTarget::PayloadSuricataRules);
    assert_eq!(rules.len(), 1);
    assert!(rules[0].contains(&inventory.version));
    assert!(rules[0].contains("sid:2000001;"));
    assert!(rules[0].contains("vop_action alert"));
    h.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn activation_distributes_the_ca_and_syncs_ids_rules() {
    let h = wired().await;
    // The CA reached the guest before the configuration apply.
    let ups = h.guest.trust_updates();
    assert_eq!(ups.len(), 1, "{ups:?}");
    assert_eq!(
        ups[0]
            .trusted
            .iter()
            .map(|c| c.generation)
            .collect::<Vec<_>>(),
        [1]
    );
    assert_eq!(ups[0].signing.as_ref().map(|k| k.generation), Some(1));
    assert!(
        ups[0]
            .signing
            .as_ref()
            .is_some_and(|k| k.key_pem.contains("PRIVATE KEY"))
    );
    // os-squid on 26.7 renders its templates first, then acts on the
    // service (live finding; vop_opnsense::compat::proxy_apply).
    assert_eq!(
        ups[0].reloads[0].command_line(),
        "configctl template reload OPNsense/Proxy"
    );
    let reqs = h.guest.requests();
    let push = reqs
        .iter()
        .position(|r| r == "PUT /v1/trust/inspection-ca")
        .expect("push");
    assert!(push > 0, "{reqs:?}");
    assert!(h.guest.trust().signing_refid() == Some("vopica1"));
    assert_eq!(
        h.ctx
            .areas
            .config_security
            .external_facts()
            .ca_refid
            .as_deref(),
        Some("vopica1")
    );
    // vop-icapd vouches for the active generation with the probe key.
    let fp = file_texts(&h, GuestFileTarget::CaFingerprint);
    assert_eq!(fp.len(), 1, "{fp:?}");
    assert_eq!(fp[0].trim(), ups[0].trusted[0].fingerprint().expect("fp"));
    let key = file_texts(&h, GuestFileTarget::ProbeKey);
    assert_eq!(key.len(), 1);
    assert_eq!(key[0].trim().len(), 64);
    // The background tick does not deliver the key again on the same link.
    wiring::tick(&h.ctx, 1).await;
    assert_eq!(file_texts(&h, GuestFileTarget::ProbeKey).len(), 1);

    // IDS rules from the guest (rule update path of the maintenance area).
    h.guest.set_ids_rules(Some(guest_rules()));
    h.ctx.areas.config_security.install_live_ports(&h.ctx);
    let report = vopnsensed::areas::config_security::sync_ids_rules(&h.ctx)
        .await
        .expect("sync")
        .expect("new inventory");
    assert_eq!(report.rules, 1);
    assert!(h.guest.requests().iter().any(|r| r == "GET /v1/ids/rules"));
    assert!(h.ctx.areas.config_security.ids.inventory().is_some());
    // The same files again: nothing new.
    assert!(
        vopnsensed::areas::config_security::sync_ids_rules(&h.ctx)
            .await
            .expect("again")
            .is_none()
    );
    h.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_compromise_with_a_failing_guest_still_stops_interception() {
    let h = wired().await;
    h.guest.fail(gp::INSPECTION_CA, 500, None);
    let (files_before, reqs_before) = (h.guest.files().len(), h.guest.requests().len());
    let (status, body) = h
        .json(
            "POST",
            "/ca/compromised",
            Some(serde_json::json!({"generation": 1, "confirmation": "COMPROMISED"})),
        )
        .await;
    assert_eq!(status, 202, "{body}");
    let op = h.wait_accepted(&body).await.expect("op");
    assert_ne!(op.state, OperationState::Running);
    let area = &h.ctx.areas.proxy_ca_cache;
    // Local safety actions despite the failed push.
    assert!(area.interception_stopped().is_some());
    let pending = area.pending_trust_distribution().expect("pending");
    assert!(
        !pending.0.contains(&1) && pending.1.is_none(),
        "{pending:?}"
    );
    let alarms = h.ctx.state.alarms();
    assert!(
        alarms.iter().any(|a| a.code == ca::KEY_ON_GUEST_ALARM),
        "{alarms:?}"
    );
    // icapd stopped vouching for the compromised CA before the push.
    let fp = file_texts(&h, GuestFileTarget::CaFingerprint);
    assert_eq!(fp.last().map(|s| s.trim()), Some(ca::NO_SIGNING_FP));
    let withdrawal = h.guest.files()[files_before..]
        .iter()
        .position(|r| {
            r.files.iter().any(|f| {
                f.target == GuestFileTarget::CaFingerprint
                    && String::from_utf8_lossy(&f.content).trim() == ca::NO_SIGNING_FP
            })
        })
        .expect("withdrawal written");
    let reqs = h.guest.requests()[reqs_before..].to_vec();
    let file_writes: Vec<usize> = reqs
        .iter()
        .enumerate()
        .filter(|(_, r)| r.as_str() == "POST /v1/files")
        .map(|(i, _)| i)
        .collect();
    let first_push = reqs
        .iter()
        .position(|r| r == "PUT /v1/trust/inspection-ca")
        .expect("push attempted");
    assert!(
        file_writes[withdrawal] < first_push,
        "the fingerprint withdrawal must precede the trust-store push: {reqs:?}"
    );
    // The guest still holds the compromised key until the retry.
    assert!(!h.guest.trust().key_absent());

    h.guest.clear_faults();
    let _ = ca::periodic(&h.ctx).await;
    assert!(
        wait_until(20, || area.pending_trust_distribution().is_none()).await,
        "removal not retried"
    );
    assert!(h.guest.trust().key_absent());
    let last = h.guest.trust_updates().last().cloned().expect("update");
    assert!(last.signing.is_none());
    assert!(!last.trusted.iter().any(|c| c.generation == 1));
    assert!(
        !h.ctx
            .state
            .alarms()
            .iter()
            .any(|a| a.code == ca::KEY_ON_GUEST_ALARM)
    );
    // A health poll cannot restore interception; only a commit does.
    assert!(area.interception_stopped().is_some());
    assert_eq!(h.ctx.areas.config_security.external_facts().ca_refid, None);
    h.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn protected_exports_are_downloaded_once() {
    let h = wired().await;
    let (status, _) = h
        .json(
            "GET",
            &format!("/config/exports/{}", uuid::Uuid::new_v4()),
            None,
        )
        .await;
    assert_eq!(status, 404);
    let (status, body) = h
        .json(
            "POST",
            "/config/export",
            Some(serde_json::json!({"passphrase": "correct horse battery", "format": "toml"})),
        )
        .await;
    assert_eq!(status, 202, "{body}");
    let op_id = body["operation_id"].as_str().expect("op").to_owned();
    let (_, approvals) = h.json("GET", "/approvals", None).await;
    let aid = approvals["approvals"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["kind"] == "protected_export"))
        .and_then(|x| x["id"].as_str())
        .unwrap_or_else(|| panic!("no export approval: {approvals}"))
        .to_owned();
    let (status, ok) = h
        .json(
            "POST",
            &format!("/approvals/{aid}/approve"),
            Some(serde_json::json!({"confirmation": null, "comment": null})),
        )
        .await;
    assert!(status < 300, "{ok}");
    let op = h.wait_accepted(&body).await.expect("op");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");

    let first = h
        .call("GET", &format!("/config/exports/{op_id}"), None)
        .await
        .expect("download");
    assert_eq!(first.status, 200);
    let sealed = first.body.clone();
    let bundle =
        vopnsensed::areas::config_security::export::unseal(&sealed, "correct horse battery")
            .expect("unseal");
    assert!(!bundle.config.is_empty());
    let (again, _) = h
        .json("GET", &format!("/config/exports/{op_id}"), None)
        .await;
    assert_eq!(again, 404, "a protected export is handed out once");
    h.stop();
}

/// An RSA key source that counts requests and generates nothing (the
/// activated configuration asks for ECDSA; a default RSA CA must never be
/// requested).
#[derive(Default)]
struct RsaSpy(AtomicU32);

impl RsaKeySource for RsaSpy {
    fn generate_rsa_pkcs8(&self, _bits: u32) -> Result<PrivateKeyDer, vop_certs::CertError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(vop_certs::CertError::KeyGeneration(
            "no RSA keys in tests".into(),
        ))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_daemon_started_before_activation_provisions_the_configured_ca() {
    let h = Itest::new().await.expect("harness");
    h.init_runtime_root().expect("root");
    h.ctx
        .secrets
        .set_master_key(vop_storage::secrets::MasterKey::from_bytes([0x42; 32]));
    let spy = Arc::new(RsaSpy::default());
    let source: Arc<dyn RsaKeySource> = spy.clone();
    // Normal-mode start: the wiring and the CA area start (and run their
    // start-up checks) before anything is applied.
    let deps: wiring::DepsFn = Arc::new(move |_| WiringDeps {
        keygen: KeyGenerator::new(source.clone()),
        scripts: None,
        host_sampler: None,
    });
    wiring::start(h.ctx.clone(), deps).await;
    vopnsensed::areas::proxy_ca_cache::start(h.ctx.clone()).await;
    assert!(h.ctx.wiring.is_wired());
    assert_eq!(ca::trust_from_store(&h.ctx), None, "nothing provisioned");
    let _ = ca::periodic(&h.ctx).await;
    assert_eq!(ca::trust_from_store(&h.ctx), None, "nothing provisioned");

    let mut cfg = ecdsa_config();
    cfg.ca.algorithm = CaAlgorithm::EcdsaP384;
    let op = h.activate(cfg).await.expect("activate");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert_eq!(
        spy.0.load(Ordering::SeqCst),
        0,
        "a default RSA CA was requested"
    );
    let ups = h.guest.trust_updates();
    let first = ups.first().expect("pushed");
    let der =
        vop_certs::keys::cert_der_from_bytes(first.trusted[0].cert_pem.as_bytes()).expect("der");
    let key = vop_certs::keys::key_from_pem(&first.signing.as_ref().expect("signing").key_pem)
        .expect("key");
    let report = vop_certs::ca::validate_pair(
        &der,
        Some(&key),
        &vop_certs::Fingerprint::of_der(&der).hex(),
        time::OffsetDateTime::now_utc(),
        30,
    )
    .expect("pair");
    assert_eq!(first.trusted[0].generation, 1);
    assert_eq!(report.algorithm, CaAlgorithm::EcdsaP384);
    h.stop();
}
