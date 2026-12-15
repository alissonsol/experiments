//! Requirements: FLT-001, FLT-002, FLT-003, SEC-004, LOG-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4219dcc1-79e7-4e34-9260-3c66443c301e
//!
//! Filtering endpoints of the configuration & security area with fixture
//! data: the IDS inventory and review (new rules never drop by
//! themselves, drops only from an operator review, stale reviews are
//! conflicts), the IDS mode switch through a configuration apply, the
//! exceptions, and the security event search, statistics and coverage
//! over a telemetry store filled through stream ingestion.

use serde_json::json;
use std::sync::Arc;
use vop_contracts::guest::{StreamKind, StreamRecord, StreamSource};
use vop_domain::UtcTimestamp;
use vop_domain::config::IdsMode;
use vop_domain::operation::OperationState;
use vop_filtering::rules::parse_rules;
use vopnsensed::areas::config_security::ingest::Ingestor;
use vopnsensed::areas::config_security::testing::Harness;
use vopnsensed::testkit::valid_config;

const RULES: &str = "\
drop tcp any any -> any 80 (msg:\"ET TEST drop by default\"; sid:2000001; rev:1; classtype:trojan-activity;)
alert tcp any any -> any 443 (msg:\"ET TEST alert\"; sid:2000002; rev:3; classtype:policy-violation;)
";

fn load_rules(h: &Harness, text: &str) {
    let ctx = h.ctx();
    ctx.areas
        .config_security
        .ids
        .update_rules(
            &ctx.db,
            &[parse_rules(text, "emerging-test.rules")],
            ctx.clock.now(),
        )
        .expect("rules");
}

fn rfc3339(t: UtcTimestamp) -> String {
    let dt = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(t.as_millis()) * 1_000_000)
        .expect("ts");
    dt.format(&time::format_description::well_known::Rfc3339)
        .expect("fmt")
}

fn rec(source: StreamSource, offset: u64, payload: String) -> StreamRecord {
    StreamRecord {
        source,
        inode: 7,
        offset,
        kind: StreamKind::Data,
        payload,
    }
}

fn eve_alert(t: UtcTimestamp, sid: u32, action: &str, src: &str) -> String {
    json!({
        "timestamp": rfc3339(t),
        "flow_id": 1000 + u64::from(sid),
        "in_iface": "vtnet1",
        "event_type": "alert",
        "src_ip": src,
        "src_port": 51544,
        "dest_ip": "203.0.113.10",
        "dest_port": 80,
        "proto": "TCP",
        "alert": {"action": action, "gid": 1, "signature_id": sid, "rev": 1,
                  "signature": "ET TEST", "category": "Test", "severity": 1}
    })
    .to_string()
}

async fn fill_telemetry(h: &Harness) -> UtcTimestamp {
    let ctx = h.ctx();
    let store = Arc::new(
        vop_telemetry::Store::open(ctx.settings.db_path.with_file_name("telemetry-fixture"))
            .expect("store"),
    );
    let now = ctx.clock.now();
    let clock = Arc::new(vop_telemetry::ManualClock::new(now));
    let (handle, _join) = vop_telemetry::ingest::spawn(
        store.clone(),
        clock,
        None,
        vop_telemetry::IngestConfig::default(),
    )
    .expect("spawn");
    ctx.areas
        .config_security
        .install_telemetry(store, handle.clone());
    let ing = Ingestor::new(handle.clone(), ctx.bus.clone(), ctx.clock.clone());
    let t = UtcTimestamp::from_millis(now.as_millis() - 60_000);
    let records = [
        rec(
            StreamSource::EveNetwork,
            10,
            eve_alert(t, 2000002, "allowed", "192.168.20.15"),
        ),
        rec(
            StreamSource::EveNetwork,
            20,
            eve_alert(t, 2000001, "blocked", "192.168.20.16"),
        ),
        rec(
            StreamSource::Filterlog,
            30,
            format!(
                "<134>1 {} OPNsense.localdomain filterlog 61234 - [meta sequenceId=\"1\"] 82,,,fae559338f65e11c53669fc3642c93c2,vtnet0,match,block,in,4,0x0,,52,4321,0,DF,6,tcp,60,198.51.100.7,203.0.113.2,44321,22,0,S,1234567890,,64240,,mss",
                rfc3339(t)
            ),
        ),
    ];
    for r in &records {
        ing.process(r).await.expect("process");
    }
    handle.flush().await.expect("flush");
    now
}

#[tokio::test]
async fn ids_inventory_review_never_auto_drops() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    let empty = h.call("GET", "/ids/inventory", None).await;
    assert_eq!(empty.status, 200, "{}", empty.text);
    assert_eq!(empty.body["rules"].as_array().map(Vec::len), Some(0));
    let mut cfg = valid_config();
    cfg.ids.mode = IdsMode::Ips;
    load_rules(&h, RULES);
    let (_, op) = h.apply(cfg).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let inv = h.call("GET", "/ids/inventory", None).await;
    assert_eq!(inv.status, 200);
    assert_eq!(inv.body["mode"], "ips");
    assert_eq!(inv.body["pending_review"], 2, "{}", inv.text);
    let rules = inv.body["rules"].as_array().expect("rules");
    assert!(
        rules.iter().all(|r| r["action"] == "alert"),
        "a vendor drop is never applied unreviewed: {rules:?}"
    );
    let version = inv.body["version"].as_str().expect("version").to_owned();
    {
        let rec = h.ports.rec.lock();
        let ids = rec.applies[0]
            .sections
            .iter()
            .find(|s| s.xpath == "OPNsense/IDS")
            .expect("IDS section");
        // The unreviewed vendor drop rule is overridden to alert and no
        // rule element drops.
        let rule = ids
            .xml
            .lines()
            .find(|l| l.contains("<sid>2000001</sid>"))
            .expect("override for the vendor drop");
        assert!(rule.contains("<action>alert</action>"), "{rule}");
        assert!(!ids.xml.contains("<action>drop</action>"), "{}", ids.xml);
        assert!(
            ids.xml.contains("<mode>netmap</mode>"),
            "IPS mode with an inventory: {}",
            ids.xml
        );
        assert!(!rec.files.is_empty(), "IDS files written");
    }

    // A stale review is a conflict.
    let stale = h
        .call(
            "POST",
            "/ids/rules/review",
            Some(json!({"version": "old", "decisions": [{"sid": 2000001, "action": "drop"}]})),
        )
        .await;
    assert_eq!(stale.status, 409, "{}", stale.text);
    let unknown = h
        .call(
            "POST",
            "/ids/rules/review",
            Some(json!({"version": version, "decisions": [{"sid": 42, "action": "drop"}]})),
        )
        .await;
    assert_eq!(unknown.status, 422, "{}", unknown.text);

    h.ports.reset();
    let review = h
        .call(
            "POST",
            "/ids/rules/review",
            Some(json!({"version": version, "decisions": [
                {"sid": 2000001, "action": "drop"},
                {"sid": 2000002, "action": "disable"}
            ]})),
        )
        .await;
    let op = h.wait(&review).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(
        h.ports.calls().contains(&"guest-config".to_owned()),
        "{:?}",
        h.ports.calls()
    );
    let inv = h.call("GET", "/ids/inventory", None).await;
    let rules = inv.body["rules"].as_array().expect("rules");
    let r1 = rules.iter().find(|r| r["sid"] == 2000001).expect("r1");
    assert_eq!(r1["action"], "drop", "{}", inv.text);
    assert_eq!(r1["pending_review"], false);
    let r2 = rules.iter().find(|r| r["sid"] == 2000002).expect("r2");
    assert_eq!(r2["action"], "disable", "{}", inv.text);
    let ex = h.call("GET", "/exceptions", None).await;
    let list = ex.body["exceptions"].as_array().expect("list");
    assert_eq!(list.len(), 1, "{}", ex.text);
    assert_eq!(list[0]["value"], "disable:et_open:sid:2000002");

    assert_eq!(inv.body["pending_review"], 0, "{}", inv.text);
    // Reviewing the same disable again creates no second exception.
    let again = h
        .call(
            "POST",
            "/ids/rules/review",
            Some(json!({"version": version, "decisions": [{"sid": 2000002, "action": "disable"}]})),
        )
        .await;
    assert_eq!(h.wait(&again).await.state, OperationState::Succeeded);
    let ex = h.call("GET", "/exceptions", None).await;
    assert_eq!(ex.body["exceptions"].as_array().map(Vec::len), Some(1));

    // A rule update changing the identity of the approved drop reverts it
    // to alert.
    load_rules(
        &h,
        &RULES.replace(
            "drop by default\"; sid:2000001; rev:1",
            "renamed\"; sid:2000001; rev:2",
        ),
    );
    let inv = h.call("GET", "/ids/inventory", None).await;
    let r1 = inv.body["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .find(|r| r["sid"] == 2000001)
        .cloned()
        .expect("r1");
    assert_eq!(r1["action"], "alert", "{}", inv.text);
    assert_eq!(r1["pending_review"], true);

    // Mode switch through a configuration apply.
    let m = h
        .call("PUT", "/ids/mode", Some(json!({"mode": "ids"})))
        .await;
    let op = h.wait(&m).await;
    assert_eq!(op.kind, "config.apply");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let cfg = h.call("GET", "/config", None).await;
    assert_eq!(cfg.body["config"]["ids"]["mode"], "ids", "{}", cfg.text);
    let inv = h.call("GET", "/ids/inventory", None).await;
    assert_eq!(inv.body["mode"], "ids");
}

#[tokio::test]
async fn exceptions_are_validated_recorded_and_removed() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    load_rules(&h, RULES);
    // Without an applied configuration the change is recorded only.
    let bad = h
        .call(
            "POST",
            "/exceptions",
            Some(
                json!({"scope": {"kind": "ip", "addr": "192.168.20.15"}, "control": "ids_rule",
                        "value": "sid:999", "reason": "noise", "expires_at": null}),
            ),
        )
        .await;
    assert_eq!(bad.status, 422, "{}", bad.text);
    let no_reason = h
        .call(
            "POST",
            "/exceptions",
            Some(
                json!({"scope": {"kind": "ip", "addr": "192.168.20.15"}, "control": "ids_rule",
                        "value": "sid:2000002", "reason": "", "expires_at": null}),
            ),
        )
        .await;
    assert_eq!(no_reason.status, 422, "{}", no_reason.text);
    let ok = h
        .call(
            "POST",
            "/exceptions",
            Some(
                json!({"scope": {"kind": "ip", "addr": "192.168.20.15"}, "control": "ids_rule",
                        "value": "sid:2000002", "reason": "printer noise", "expires_at": null}),
            ),
        )
        .await;
    let op = h.wait(&ok).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert_eq!(op.kind, "ids.policy");
    assert!(
        h.ports.calls().is_empty(),
        "nothing applied yet: {:?}",
        h.ports.calls()
    );
    let list = h.call("GET", "/exceptions", None).await;
    let items = list.body["exceptions"].as_array().expect("list");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["author"], "operator");
    let id = items[0]["id"].as_str().expect("id").to_owned();

    // After an apply the exception reaches the guest threshold file.
    let (_, op) = h.apply(valid_config()).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let threshold = {
        let rec = h.ports.rec.lock();
        rec.files
            .iter()
            .flat_map(|f| f.files.iter())
            .map(|f| String::from_utf8_lossy(&f.content).into_owned())
            .find(|c| c.contains("2000002"))
    };
    assert!(threshold.is_some(), "suppression rendered");
    let list = h.call("GET", "/exceptions", None).await;
    assert!(
        list.body["exceptions"][0]["outcome"].is_string(),
        "{}",
        list.text
    );

    let del = h.call("DELETE", &format!("/exceptions/{id}"), None).await;
    let op = h.wait(&del).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let list = h.call("GET", "/exceptions", None).await;
    assert_eq!(list.body["exceptions"].as_array().map(Vec::len), Some(0));
    let again = h.call("DELETE", &format!("/exceptions/{id}"), None).await;
    assert_eq!(again.status, 404, "{}", again.text);
}

#[tokio::test]
async fn security_events_statistics_and_coverage() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    load_rules(&h, RULES);
    let now = fill_telemetry(&h).await;
    let all = h.call("GET", "/filtering/events", None).await;
    assert_eq!(all.status, 200, "{}", all.text);
    assert_eq!(
        all.body["events"].as_array().map(Vec::len),
        Some(3),
        "{}",
        all.text
    );
    let blocked = h
        .call("GET", "/filtering/events?action=blocked", None)
        .await;
    assert_eq!(
        blocked.body["events"].as_array().map(Vec::len),
        Some(2),
        "{}",
        blocked.text
    );
    let by_addr = h
        .call("GET", "/filtering/events?addr=192.168.20.15", None)
        .await;
    assert_eq!(
        by_addr.body["events"].as_array().map(Vec::len),
        Some(1),
        "{}",
        by_addr.text
    );
    let paged = h.call("GET", "/filtering/events?limit=1", None).await;
    let cursor = paged.body["next_cursor"]
        .as_str()
        .expect("cursor")
        .to_owned();
    let next = h
        .call(
            "GET",
            &format!("/filtering/events?limit=1&cursor={cursor}"),
            None,
        )
        .await;
    assert_eq!(next.status, 200, "{}", next.text);
    assert_ne!(next.body["events"][0]["id"], paged.body["events"][0]["id"]);
    let bad = h
        .call("GET", "/filtering/events?cursor=garbage", None)
        .await;
    assert_eq!(bad.status, 400, "{}", bad.text);

    let stats = h.call("GET", "/filtering/stats", None).await;
    assert_eq!(stats.status, 200, "{}", stats.text);
    assert_eq!(stats.body["alerts"], 1, "{}", stats.text);
    assert_eq!(stats.body["blocks"], 2, "{}", stats.text);
    assert_eq!(stats.body["to"], now.as_millis());
    let window = h
        .call(
            "GET",
            &format!(
                "/filtering/stats?from={}&to={}",
                now.as_millis() - 10,
                now.as_millis()
            ),
            None,
        )
        .await;
    assert_eq!(window.body["alerts"], 0, "{}", window.text);

    let cov = h.call("GET", "/filtering/coverage", None).await;
    assert_eq!(cov.status, 200, "{}", cov.text);
    assert!(
        cov.body["scope"].as_array().is_some_and(|s| !s.is_empty()),
        "{}",
        cov.text
    );
    h.ports.set_health(Err(
        vopnsensed::areas::config_security::ports::PortError::unavailable("guest", "down"),
    ));
    let cov = h.call("GET", "/filtering/coverage", None).await;
    assert!(cov.text.contains("guest service health"), "{}", cov.text);
}

#[tokio::test]
async fn queries_use_the_shared_store_without_ingestion() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    let all = h.call("GET", "/filtering/events", None).await;
    assert_eq!(all.status, 200, "{}", all.text);
    assert_eq!(all.body["events"].as_array().map(Vec::len), Some(0));
    let stats = h.call("GET", "/filtering/stats", None).await;
    assert_eq!(stats.status, 200, "{}", stats.text);
}
