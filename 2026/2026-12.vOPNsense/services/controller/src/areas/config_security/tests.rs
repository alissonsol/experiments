//! Requirements: CFG-001, DAT-003, FLT-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42c3c2c1-86d5-4df1-bbf4-c048d0d92987
//!
//! Unit tests of the area state: port selection, external facts,
//! lifecycle hooks, client tables, render records, the unavailable ports
//! and the telemetry error mapping.

use super::*;
use crate::app::AppContext;
use async_trait::async_trait;
use ports::PortError;
use vop_domain::config::{DesiredConfig, VmResources};
use vop_domain::ids::{Actor, RevisionId};
use vop_domain::network::MacAddr;
use vop_network::HostNics;

struct Hooks;

#[async_trait]
impl LifecycleHooks for Hooks {
    fn host_nics(&self, _cfg: &DesiredConfig) -> Option<HostNics> {
        HostNics::new("eth0", "eth1").ok()
    }
    fn guest_macs(&self) -> Option<(MacAddr, MacAddr)> {
        None
    }
    async fn define_vm(&self, _actor: &Actor, _resources: &VmResources) -> Result<(), String> {
        Ok(())
    }
}

fn app() -> (tempfile::TempDir, crate::app::FakeApp) {
    let dir = tempfile::tempdir().expect("tmp");
    let app = AppContext::fake(dir.path()).expect("fake");
    (dir, app)
}

#[tokio::test]
async fn ports_selection_and_facts() {
    let (_d, app) = app();
    let area = &app.ctx.areas.config_security;
    assert!(format!("{area:?}").contains("ConfigSecurity"));
    assert!(
        area.ports().guest_version().await.is_none(),
        "unavailable ports before installation"
    );
    area.set_lifecycle_hooks(Arc::new(Hooks));
    area.install_live_ports(&app.ctx);
    area.install_live_ports(&app.ctx);
    area.set_lifecycle_hooks(Arc::new(Hooks));
    let live = area.ports();
    assert_eq!(
        live.host_nics(&crate::testkit::valid_config())
            .map(|n| n.wan),
        Ok("eth0".to_owned())
    );
    let rec = Arc::new(testing::RecordingPorts::default());
    area.set_ports(rec);
    assert_eq!(area.ports().guest_version().await.as_deref(), Some("26.7"));

    assert_eq!(area.external_facts(), ExternalFacts::default());
    area.set_ca_refid(Some("ca".into()));
    area.set_cache_dir_mb(Some(10));
    area.set_webgui_certref("cert");
    let f = area.external_facts();
    assert_eq!(
        (
            f.ca_refid.as_deref(),
            f.cache_dir_mb,
            f.webgui_certref.as_str()
        ),
        (Some("ca"), Some(10), "cert")
    );
    assert!(area.telemetry().is_none());
    assert!(
        area.query_store(&app.ctx).is_ok(),
        "falls back to the shared store"
    );
    assert_eq!(area.ingest_counters(), ingest::IngestCounters::default());
    assert!(area.stream_port().is_none() && area.forward().is_none());
}

#[tokio::test]
async fn unavailable_ports_refuse_every_effect() {
    let p = NoPorts;
    let cfg = crate::testkit::valid_config();
    let actor = crate::testkit::operator();
    assert!(p.guest_version().await.is_none());
    assert!(p.guest_health().await.is_err());
    assert!(p.leases().await.is_err());
    assert!(p.host_nics(&cfg).is_err());
    assert!(p.guest_macs().is_none());
    assert!(
        p.secret(&vop_domain::secret::SecretRef::new("x"))
            .await
            .is_none()
    );
    assert!(
        p.store_secrets(&crate::config_txn::SecretInputs::new())
            .await
            .is_err()
    );
    let spec: vop_contracts::privileged::HostTopologySpec = vop_network::HostTopology::from_config(
        &cfg,
        &HostNics::new("enp1s0", "enp2s0").expect("nics"),
    )
    .expect("topology")
    .to_spec(cfg.wan.mac);
    assert!(p.apply_host_topology(&actor, &spec).await.is_err());
    assert!(p.define_vm(&actor, &cfg.resources).await.is_err());
    let body = vop_contracts::guest::ConfigApply {
        sections: Vec::new(),
        reloads: Vec::new(),
    };
    assert!(p.guest_apply(&body).await.is_err());
    let files = vop_contracts::guest::GuestFileWriteRequest {
        files: Vec::new(),
        reloads: Vec::new(),
    };
    assert!(p.guest_files(&files).await.is_err());
    let alias = AliasUpdate {
        name: "vop_enrolled4".into(),
        entries: Vec::new(),
        persist: false,
        kill_removed_states: false,
    };
    let e = p.put_alias(&alias).await.expect_err("alias");
    assert_eq!(
        e.to_string(),
        "the controller ports is not available: not installed"
    );
    assert_eq!(
        PortError::from(crate::guest::GuestError::NotConnected),
        PortError::unavailable("the guest agent", "not connected")
    );
}

#[test]
fn client_tables_skip_undecodable_rows() {
    let (_d, app) = app();
    let db = &app.ctx.db;
    let good = vop_domain::ids::ClientId::new().to_string();
    db.with(|d| -> rusqlite::Result<()> {
        let c = d.conn();
        for (id, addr, fam) in [(good.as_str(), "192.168.1.5", "ipv4"), (good.as_str(), "fe80::1", "ipv6"), ("bad-id", "10.0.0.1", "ipv4")] {
            c.execute(
                "INSERT OR IGNORE INTO client (id, display_name, kind, status, created_at, updated_at) VALUES (?1, 'x', 'device', 'active', 0, 0)",
                rusqlite::params![id],
            )?;
            c.execute(
                "INSERT INTO client_address (client_id, address, family, source, first_seen, last_seen) VALUES (?1, ?2, ?3, 'static', 0, 0)",
                rusqlite::params![id, addr, fam],
            )?;
        }
        c.execute(
            "INSERT INTO client_address (client_id, address, family, source, first_seen, last_seen) VALUES (?1, 'garbage', 'ipv4', 'static', 0, 0)",
            rusqlite::params![good],
        )?;
        Ok(())
    })
    .expect("rows");
    let addrs = client_addrs(db).expect("addrs");
    assert_eq!(addrs.len(), 1);
    assert_eq!(addrs.values().next().map(Vec::len), Some(2));
    let aliases = enrolled_aliases(db).expect("aliases");
    assert_eq!(aliases[0].entries.len(), 2, "{aliases:?}");
    assert_eq!(aliases[1].entries.len(), 1);
}

#[test]
fn render_records_restore() {
    let (_d, app) = app();
    let db = &app.ctx.db;
    assert!(records::current(db).expect("db").is_none());
    let cfg = crate::testkit::valid_config();
    let map = vop_opnsense::InterfaceMap::assign(&cfg, None).expect("map");
    let rec = records::RenderRecord {
        revision: RevisionId(1),
        map,
        extra: Default::default(),
        sections_digest: "a".into(),
        files_digest: "b".into(),
        section_digests: [("vlans".to_owned(), "c".to_owned())].into_iter().collect(),
        file_digests: Default::default(),
        pf_labels: Default::default(),
    };
    // Records written before the per-key digests existed still load.
    let mut legacy = serde_json::to_value(&rec).expect("json");
    if let Some(o) = legacy.as_object_mut() {
        o.remove("section_digests");
        o.remove("file_digests");
    }
    let old: records::RenderRecord = serde_json::from_value(legacy).expect("legacy");
    assert!(old.section_digests.is_empty() && old.file_digests.is_empty());
    let labels = records::pf_labels(&vop_contracts::pfrules::RuleSet::default());
    assert!(labels.is_empty());
    let now = app.ctx.clock.now();
    // The revision row must exist for the foreign key.
    let draft = app
        .ctx
        .config_txn
        .create_draft(
            &crate::testkit::operator(),
            vop_contracts::api::CreateDraft {
                base: None,
                config: Some(cfg),
                secrets: Default::default(),
            },
        )
        .expect("draft");
    let rec = records::RenderRecord {
        revision: draft.id,
        ..rec
    };
    records::restore_current(db, Some(&rec), now).expect("restore");
    assert_eq!(records::current(db).expect("db"), Some(rec.clone()));
    records::restore_current(db, None, now).expect("clear");
    assert!(records::current(db).expect("db").is_none());
}

#[test]
fn telemetry_errors_map_to_api_errors() {
    use vop_contracts::errors::ApiErrorCode;
    use vop_telemetry::TelemetryError;
    assert_eq!(
        handlers::telemetry_error(&TelemetryError::InvalidCursor).code,
        ApiErrorCode::BadRequest
    );
    assert_eq!(
        handlers::telemetry_error(&TelemetryError::InvalidQuery("q".into())).code,
        ApiErrorCode::BadRequest
    );
    assert_eq!(
        handlers::telemetry_error(&TelemetryError::TimestampOutOfRange(1)).code,
        ApiErrorCode::BadRequest
    );
    assert_eq!(
        handlers::telemetry_error(&TelemetryError::IngestClosed).code,
        ApiErrorCode::Internal
    );
}

#[test]
fn export_bundles_seal_and_unseal() {
    let b = export::ExportBundle {
        version: 1,
        revision: Some(RevisionId(3)),
        format: vop_contracts::api::ConfigFormat::Toml,
        config: "x = 1".into(),
        secrets: [("pppoe".to_owned(), "pw".to_owned())]
            .into_iter()
            .collect(),
    };
    let kdf = vop_storage::secrets::KdfParams {
        m_cost_kib: vop_storage::secrets::KdfParams::MIN_PROTECT_M_COST_KIB,
        t_cost: 2,
        p_cost: 1,
    };
    let blob = export::seal(&b, "passphrase-long", kdf).expect("seal");
    assert_eq!(export::unseal(&blob, "passphrase-long").expect("unseal"), b);
    assert!(export::unseal(b"junk", "passphrase-long").is_err());
    assert!(
        export::seal(
            &b,
            "p",
            vop_storage::secrets::KdfParams {
                m_cost_kib: 8,
                t_cost: 1,
                p_cost: 1
            }
        )
        .is_err()
    );
}

#[test]
fn expired_exports_are_pruned() {
    let dir = tempfile::tempdir().expect("tmp");
    let id = vop_domain::ids::OperationId::new();
    let path = export::export_path(dir.path(), id);
    std::fs::write(&path, b"sealed").expect("write");
    std::fs::write(dir.path().join("note.txt"), b"x").expect("write");
    let now = std::time::SystemTime::now();
    assert_eq!(
        export::prune_exports(dir.path(), export::EXPORT_TTL, now),
        0,
        "fresh exports stay"
    );
    let later = now + export::EXPORT_TTL + std::time::Duration::from_secs(1);
    assert_eq!(
        export::prune_exports(dir.path(), export::EXPORT_TTL, later),
        1
    );
    assert!(!path.exists());
    assert!(dir.path().join("note.txt").exists(), "other files stay");
    assert_eq!(
        export::prune_exports(&dir.path().join("missing"), export::EXPORT_TTL, later),
        0
    );
}

#[test]
fn ids_platform_facts_and_attribution_signal() {
    let area = ConfigSecurity::default();
    area.set_ids_platform(Some(true), Some("2001:db8::/56".parse().expect("prefix")));
    let f = area.external_facts();
    assert_eq!(f.hyperscan, Some(true));
    assert!(f.delegated_v6.is_some());
    let n = area.context_notifier();
    area.attribution_changed();
    let fired = futures::FutureExt::now_or_never(n.notified());
    assert!(fired.is_some(), "a stored permit wakes the refresher");
}

/// REQ-005 / UPD-003: a guest series without a compatibility entry is a
/// conflict (critical alarm, apply refused); the default series is
/// assumed only while the guest version is unknown.
#[tokio::test]
async fn an_unsupported_guest_release_refuses_rendering() {
    use super::pipeline::{DEFAULT_SERIES, UNSUPPORTED_RELEASE_ALARM, gather_facts, release_caps};
    use crate::config_txn::SecretInputs;
    assert_eq!(release_caps(None).expect("unknown").series, DEFAULT_SERIES);
    assert_eq!(release_caps(Some("26.7.2")).expect("26.7").series, "26.7");
    let e = release_caps(Some("27.1")).expect_err("unsupported");
    assert_eq!(
        e.code,
        vop_contracts::errors::ApiErrorCode::ValidationFailed
    );
    assert!(e.issues[0].message.contains("OPNsense 27.1"), "{e:?}");
    assert!(e.issues[0].message.contains("26.7"), "{e:?}");
    assert_eq!(e.issues[0].req, "REQ-005");

    let (_d, app) = app();
    let area = &app.ctx.areas.config_security;
    let rec = Arc::new(testing::RecordingPorts::default());
    let mut h = testing::healthy(&[]);
    h.opnsense_version = "27.1".into();
    rec.set_health(Ok(h));
    area.set_ports(rec.clone());
    let cfg = crate::testkit::valid_config();
    let ports = area.ports();
    let Err(e) = gather_facts(&app.ctx, area, ports.as_ref(), &cfg, &SecretInputs::new()).await
    else {
        panic!("an unsupported release was rendered");
    };
    assert_eq!(
        e.code,
        vop_contracts::errors::ApiErrorCode::ValidationFailed
    );
    let alarm = app
        .ctx
        .state
        .alarms()
        .into_iter()
        .find(|a| a.code == UNSUPPORTED_RELEASE_ALARM)
        .expect("alarm");
    assert_eq!(alarm.severity, vop_domain::alarm::AlarmSeverity::Critical);
    assert!(alarm.message.contains("27.1"));
    // Back on a supported release: rendered, alarm cleared.
    rec.set_health(Ok(testing::healthy(&[])));
    assert!(
        gather_facts(&app.ctx, area, ports.as_ref(), &cfg, &SecretInputs::new())
            .await
            .is_ok()
    );
    assert!(
        app.ctx
            .state
            .alarms()
            .iter()
            .all(|a| a.code != UNSUPPORTED_RELEASE_ALARM)
    );
}

/// Waits for the single operation of `now` that is not in `before`.
async fn settle(
    ctx: &AppContext,
    before: &[vop_domain::ids::OperationId],
    now: &[vop_domain::ids::OperationId],
) -> vop_domain::operation::Operation {
    let new: Vec<_> = now.iter().filter(|id| !before.contains(id)).collect();
    assert_eq!(new.len(), 1, "one new operation: {new:?}");
    ctx.ops.wait(*new[0]).await.expect("operation")
}

/// A rule inventory whose policy push did not succeed (live OPNsense
/// 26.7: the push's render was refused; here the `ids.policy` operation
/// fails at guest-files) is pushed again by the next sync even though the
/// rule files did not change; once a push succeeded an unchanged sync is a
/// no-op. The pushed version is persisted, so a restart still knows
/// whether the current inventory was pushed.
#[tokio::test]
async fn an_unsucceeded_policy_push_is_retried_by_the_next_sync() {
    let dir = tempfile::tempdir().expect("tmp");
    let texts = tempfile::tempdir().expect("texts");
    let h = testing::Harness::new(dir.path());
    let ctx = h.ctx();
    let ids = &ctx.areas.config_security.ids;
    ids.set_rule_texts_dir(texts.path().to_owned())
        .expect("texts dir");
    let (_, op) = h.apply(crate::testkit::valid_config()).await;
    assert_eq!(op.state, vop_domain::operation::OperationState::Succeeded);
    h.ports.set_rule_files(Some(vec![ports::RuleFileText {
        name: "emerging-test.rules".into(),
        text: "alert tcp any any -> any 443 (msg:\"ET TEST\"; sid:2000002; rev:1;)\n".into(),
    }]));
    let policy_ops = |ctx: &AppContext| -> Vec<vop_domain::ids::OperationId> {
        ctx.ops
            .list(100)
            .expect("ops")
            .into_iter()
            .filter(|o| o.kind == "ids.policy")
            .map(|o| o.id)
            .collect()
    };
    // 1. The first push fails at guest-files: still pending.
    h.ports.fail_once("guest-files");
    assert!(sync_ids_rules(ctx).await.expect("sync").is_some());
    let first_ids = policy_ops(ctx);
    let first = settle(ctx, &[], &first_ids).await;
    assert_ne!(
        first.state,
        vop_domain::operation::OperationState::Succeeded
    );
    assert!(ids.push_pending(), "a failed push stays pending");
    assert!(!texts.path().join(ids::PUSHED_VERSION_FILE).exists());

    // 2. The next sync with unchanged files pushes again and succeeds.
    assert!(sync_ids_rules(ctx).await.expect("sync").is_none());
    assert_eq!(policy_ops(ctx).len(), 2, "the pending push is retried");
    let second = settle(ctx, &first_ids, &policy_ops(ctx)).await;
    assert_eq!(
        second.state,
        vop_domain::operation::OperationState::Succeeded
    );
    assert!(!ids.push_pending());
    let version = ids.inventory().expect("inventory").version;
    assert_eq!(
        std::fs::read_to_string(texts.path().join(ids::PUSHED_VERSION_FILE)).expect("marker"),
        version
    );

    // 3. Nothing pending: an unchanged sync is a no-op.
    assert!(sync_ids_rules(ctx).await.expect("sync").is_none());
    assert_eq!(policy_ops(ctx).len(), 2, "unchanged files, nothing pending");

    // 4. After a restart the persisted marker is read back.
    let fresh = ids::IdsState::default();
    fresh
        .set_rule_texts_dir(texts.path().to_owned())
        .expect("texts dir");
    assert_eq!(fresh.push_marker().version(), Some(version));
}

#[test]
fn a_failed_rule_sync_logs_its_validation_issues() {
    use vop_contracts::errors::ApiError;
    use vop_domain::validation::{IssueSeverity, ValidationIssue};
    let e = ApiError::validation(vec![ValidationIssue {
        path: "payload suricata".into(),
        severity: IssueSeverity::Error,
        message: "guest file payload_suricata_rules rejected".into(),
        req: "CFG-001".into(),
    }]);
    let t = sys::sync_error_text(&e);
    assert!(
        t.contains("payload suricata: guest file payload_suricata_rules rejected"),
        "{t}"
    );
    let plain = ApiError::new(vop_contracts::errors::ApiErrorCode::Internal, "boom");
    assert_eq!(sys::sync_error_text(&plain), "boom");
}
