//! Requirements: CFG-001, CFG-002, NET-010, UPD-004, SEC-001, SEC-002, SEC-004, DAT-003, FLT-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42af5160-7f77-48b1-9507-2cef635d769f
//!
//! Delivery details of the configuration & security area: the IDS rule
//! inventory from the guest rule files (deduplicated, pushed as an
//! IDS-only delivery), impact derived from the reloads that will run,
//! verification of absent services, actionable partial rollbacks,
//! refused unenforced exceptions, audit order of IDS reviews and the
//! one-time download of protected exports.

use serde_json::json;
use std::sync::Arc;
use vop_contracts::guest::GuestServiceName;
use vop_domain::config::{IdsMode, WanMode};
use vop_domain::operation::{OperationState, ResourceDomain, RollbackOutcome};
use vop_domain::secret::{SecretInput, SecretRef};
use vopnsensed::areas::config_security::export::{export_dir, export_path, unseal};
use vopnsensed::areas::config_security::ports::RuleFileText;
use vopnsensed::areas::config_security::testing::{Harness, healthy};
use vopnsensed::areas::config_security::{records, sync_ids_rules};
use vopnsensed::ops::{FnStep, OpSpec};
use vopnsensed::testkit::{operator, valid_config};

const RULES: &str = "\
drop tcp any any -> any 80 (msg:\"ET TEST drop by default\"; sid:2000001; rev:1; classtype:trojan-activity;)
alert tcp any any -> any 443 (msg:\"ET TEST alert\"; sid:2000002; rev:3; classtype:policy-violation;)
";

fn rule_files(text: &str) -> Vec<RuleFileText> {
    vec![RuleFileText {
        name: "emerging-test.rules".into(),
        text: text.into(),
    }]
}

async fn wait_pushes(h: &Harness) {
    for o in h.ctx().ops.list(100).expect("ops") {
        if o.kind == "ids.policy" {
            let done = h.ctx().ops.wait(o.id).await.expect("op");
            assert_eq!(done.state, OperationState::Succeeded, "{done:?}");
        }
    }
}

#[tokio::test]
async fn the_rule_inventory_comes_from_the_guest_rule_files() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    let ctx = h.ctx();
    // Without a source the sync reports the missing contract.
    let e = sync_ids_rules(ctx).await.expect_err("unavailable");
    assert_eq!(
        e.code,
        vop_contracts::errors::ApiErrorCode::ServiceUnavailable
    );
    assert!(ctx.areas.config_security.ids.inventory().is_none());

    // Before any apply the network IDS runs alert-only.
    let mut cfg = valid_config();
    cfg.ids.mode = IdsMode::Ips;
    let (_, op) = h.apply(cfg).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    {
        let rec = h.ports.rec.lock();
        let ids = rec.applies[0]
            .sections
            .iter()
            .find(|s| s.xpath == "OPNsense/IDS")
            .expect("IDS section");
        assert!(
            ids.xml.contains("<mode>pcap</mode>"),
            "no inventory: alert-only: {}",
            ids.xml
        );
    }
    let cov = h.call("GET", "/filtering/coverage", None).await;
    assert!(cov.text.contains("no IDS rule inventory"), "{}", cov.text);

    // A rule update builds the inventory and pushes only the IDS part.
    h.ports.reset();
    h.ports.set_rule_files(Some(rule_files(RULES)));
    let report = sync_ids_rules(ctx)
        .await
        .expect("sync")
        .expect("new inventory");
    assert_eq!(report.rules, 2);
    assert_eq!(report.review_queue.len(), 2);
    let ops = ctx.ops.list(50).expect("ops");
    let push = ops
        .iter()
        .find(|o| o.kind == "ids.policy")
        .expect("policy push");
    let push = ctx.ops.wait(push.id).await.expect("op");
    assert_eq!(push.state, OperationState::Succeeded, "{push:?}");
    {
        let rec = h.ports.rec.lock();
        let sections: Vec<&str> = rec.applies[0]
            .sections
            .iter()
            .map(|s| s.xpath.as_str())
            .collect();
        assert_eq!(
            sections,
            ["OPNsense/IDS"],
            "only the IDS section is re-delivered"
        );
        let ids = &rec.applies[0].sections[0].xml;
        assert!(
            ids.contains("<mode>netmap</mode>") && !ids.contains("<action>drop</action>"),
            "{ids}"
        );
        let reloads: Vec<String> = rec.applies[1]
            .reloads
            .iter()
            .map(|r| r.command_line().trim_start_matches("configctl ").to_owned())
            .collect();
        assert_eq!(reloads, ["template reload OPNsense/IDS", "ids restart"]);
    }
    // The record keeps the other sections' digests.
    let stored = records::current(&ctx.db).expect("db").expect("record");
    assert!(stored.section_digests.len() > 1, "{stored:?}");

    // The same files again change nothing (no new version, no push).
    let before = ctx.areas.config_security.ids.inventory().map(|i| i.version);
    assert!(sync_ids_rules(ctx).await.expect("sync").is_none());
    assert_eq!(
        ctx.areas.config_security.ids.inventory().map(|i| i.version),
        before
    );
    let inv = h.call("GET", "/ids/inventory", None).await;
    assert_eq!(inv.body["pending_review"], 2, "{}", inv.text);
}

#[tokio::test]
async fn interface_changes_need_confirmation_and_dns_changes_do_not() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    let (_, op) = h.apply(valid_config()).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let txn = &h.ctx().config_txn;
    let plan_of = |cfg: vop_domain::config::DesiredConfig| async move {
        let base = txn.applied().expect("applied").map(|(id, ..)| id);
        let d = txn
            .create_draft(
                &operator(),
                vop_contracts::api::CreateDraft {
                    base,
                    config: Some(cfg),
                    secrets: Default::default(),
                },
            )
            .expect("draft");
        let plan = txn.plan(d.id).await.expect("plan");
        txn.discard(d.id).expect("discard");
        plan
    };
    let mut dns = valid_config();
    dns.dns.local_domain = "other.example".into();
    let p = plan_of(dns).await;
    assert!(!p.is_disruptive(), "{p:?}");
    let r = p
        .steps
        .iter()
        .find(|s| s.name == "service-reloads")
        .expect("reloads");
    assert!(
        r.description.contains("unbound restart") && !r.description.contains("interface"),
        "{r:?}"
    );

    let mut lan = valid_config();
    lan.vlans[0].net.v4 = "192.168.21.0/24".parse().ok();
    lan.vlans[0].net.gw4 = "192.168.21.1".parse().ok();
    if let Some(d) = lan.vlans[0].net.dhcp4.as_mut() {
        d.pool_start = "192.168.21.100".parse().expect("ip");
        d.pool_end = "192.168.21.199".parse().expect("ip");
    }
    let p = plan_of(lan).await;
    let r = p
        .steps
        .iter()
        .find(|s| s.name == "service-reloads")
        .expect("reloads");
    assert!(r.description.contains("interface reconfigure"), "{r:?}");
}

#[tokio::test]
async fn a_required_service_missing_from_the_health_report_fails_verification() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    let (rev1, op) = h.apply(valid_config()).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    // Suricata failed to start and is not listed at all.
    h.ports.set_health(Ok(healthy(&[
        GuestServiceName::Unbound,
        GuestServiceName::Dhcp,
    ])));
    let mut cfg = valid_config();
    cfg.dns.local_domain = "x.example".into();
    let (_, op) = h.apply(cfg).await;
    assert_eq!(op.state, OperationState::RolledBack, "{op:?}");
    assert!(format!("{op:?}").contains("SuricataNetwork"), "{op:?}");
    assert_eq!(
        records::applied_revision(&h.ctx().db).expect("db"),
        Some(rev1)
    );
}

#[tokio::test]
async fn an_unrenderable_previous_revision_is_named_in_the_partial_rollback() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    let mut pppoe = valid_config();
    let secret = SecretRef::new("pppoe-wan");
    pppoe.wan.mode4 = WanMode::Pppoe {
        user: "u".into(),
        secret: secret.clone(),
        service: None,
    };
    let mut secrets = std::collections::BTreeMap::new();
    secrets.insert(secret, SecretInput::new("pw-123456".to_owned()));
    let (rev1, op) = h.apply_with(pppoe, secrets).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    // The stored password is gone: revision 1 can no longer be rendered.
    h.ports.rec.lock().secrets.clear();
    h.ports.fail_once("guest-files");
    let mut cfg = valid_config();
    cfg.cache.enabled = !cfg.cache.enabled;
    h.ctx().areas.config_security.set_cache_dir_mb(Some(2048));
    let (_, op) = h.apply(cfg).await;
    assert_eq!(op.state, OperationState::Failed, "{op:?}");
    match &op.rollback {
        Some(RollbackOutcome::Partial { details }) => {
            assert!(
                details.contains(&format!("previous revision {rev1} cannot be rendered")),
                "{details}"
            );
        }
        other => panic!("unexpected rollback {other:?}"),
    }
}

#[tokio::test]
async fn unenforced_exception_controls_are_refused() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    for control in ["fw", "av", "https_inspection", "allow", "block"] {
        let a = h
            .call(
                "POST",
                "/exceptions",
                Some(
                    json!({"scope": {"kind": "domain", "name": "example.com"}, "control": control,
                            "value": "x", "reason": "test", "expires_at": null}),
                ),
            )
            .await;
        assert_eq!(a.status, 422, "{control}: {}", a.text);
        assert!(a.text.contains("not enforced"), "{}", a.text);
    }
    let list = h.call("GET", "/exceptions", None).await;
    assert_eq!(list.body["exceptions"].as_array().map(Vec::len), Some(0));
}

#[tokio::test]
async fn a_rejected_review_leaves_no_approval_record() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    h.ports.set_rule_files(Some(rule_files(RULES)));
    sync_ids_rules(h.ctx())
        .await
        .expect("sync")
        .expect("inventory");
    wait_pushes(&h).await;
    let count = |h: &Harness| -> i64 {
        h.ctx()
            .db
            .with(|d| {
                d.conn()
                    .query_row("SELECT count(*) FROM approval", [], |r| r.get(0))
            })
            .expect("count")
    };
    let before = count(&h);
    let stale = h
        .call(
            "POST",
            "/ids/rules/review",
            Some(json!({"version": "old", "decisions": [{"sid": 2000001, "action": "drop"}]})),
        )
        .await;
    assert_eq!(stale.status, 409, "{}", stale.text);
    let version = h
        .ctx()
        .areas
        .config_security
        .ids
        .inventory()
        .expect("inv")
        .version;
    let unknown = h
        .call(
            "POST",
            "/ids/rules/review",
            Some(json!({"version": version, "decisions": [{"sid": 7, "action": "drop"}]})),
        )
        .await;
    assert_eq!(unknown.status, 422, "{}", unknown.text);
    assert_eq!(count(&h), before, "no approval for rejected reviews");
    let ok = h
        .call(
            "POST",
            "/ids/rules/review",
            Some(json!({"version": version, "decisions": [{"sid": 2000001, "action": "drop"}]})),
        )
        .await;
    assert_eq!(h.wait(&ok).await.state, OperationState::Succeeded);
    assert_eq!(count(&h), before + 1, "the accepted review is audited");
}

/// No revision is left as an editable or approved draft.
async fn assert_no_open_draft(h: &Harness) {
    let revs = h.call("GET", "/config/revisions", None).await;
    assert_eq!(revs.status, 200, "{}", revs.text);
    let open: Vec<&serde_json::Value> = revs.body["revisions"]
        .as_array()
        .expect("revisions")
        .iter()
        .filter(|r| {
            matches!(
                r["status"].as_str(),
                Some("draft" | "validated" | "planned" | "approved")
            )
        })
        .collect();
    assert!(open.is_empty(), "orphan drafts: {open:?}");
}

#[tokio::test]
async fn a_disruptive_ids_mode_switch_needs_apply_and_leaves_no_draft() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    // With an inventory the IDS section follows the mode.
    h.ports.set_rule_files(Some(rule_files(RULES)));
    sync_ids_rules(h.ctx())
        .await
        .expect("sync")
        .expect("inventory");
    wait_pushes(&h).await;
    let (_, op) = h.apply(valid_config()).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    // Without the record of what the guest has, every section counts as
    // changed: the delivery reconfigures WAN and LAN.
    records::restore_current(&h.ctx().db, None, h.ctx().clock.now()).expect("clear");
    let a = h
        .call("PUT", "/ids/mode", Some(json!({"mode": "ips"})))
        .await;
    assert_eq!(a.status, 409, "{}", a.text);
    assert_eq!(a.body["code"], "conflict", "{}", a.text);
    assert!(a.text.contains("typed confirmation"), "{}", a.text);
    // The refusal carries the plan's impact and the hash to confirm.
    let detail = &a.body["confirmation_required"];
    assert_eq!(detail["phrase"], "APPLY", "{}", a.text);
    let hash = detail["plan_hash"].as_str().expect("plan_hash").to_owned();
    let steps = detail["steps"].as_array().expect("steps");
    assert!(
        steps
            .iter()
            .any(|s| s["impact"] == "forwarding_interruption"
                && s["description"].as_str().is_some_and(|d| !d.is_empty())),
        "{}",
        a.text
    );
    let cfg = h.call("GET", "/config", None).await;
    assert_eq!(
        cfg.body["config"]["ids"]["mode"], "ids",
        "nothing applied: {}",
        cfg.text
    );
    assert_no_open_draft(&h).await;
    // The same request yields the same plan hash (it does not depend on
    // the draft created for each request).
    let again = h
        .call("PUT", "/ids/mode", Some(json!({"mode": "ips"})))
        .await;
    assert_eq!(
        again.body["confirmation_required"]["plan_hash"], hash,
        "{}",
        again.text
    );
    // A wrong phrase is refused the same way.
    let wrong = h
        .call(
            "PUT",
            "/ids/mode",
            Some(json!({"mode": "ips", "confirmation": "apply", "plan_hash": hash})),
        )
        .await;
    assert_eq!(wrong.status, 409, "{}", wrong.text);
    assert!(
        wrong.body["confirmation_required"].is_object(),
        "{}",
        wrong.text
    );
    assert_no_open_draft(&h).await;
    // A bare APPLY is not bound to a reviewed plan and approves nothing.
    let bare = h
        .call(
            "PUT",
            "/ids/mode",
            Some(json!({"mode": "ips", "confirmation": "APPLY"})),
        )
        .await;
    assert_eq!(bare.status, 409, "{}", bare.text);
    assert_no_open_draft(&h).await;
    // APPLY for another plan is refused with the current plan.
    let stale = h
        .call(
            "PUT",
            "/ids/mode",
            Some(json!({"mode": "ips", "confirmation": "APPLY", "plan_hash": "0000"})),
        )
        .await;
    assert_eq!(stale.status, 409, "{}", stale.text);
    assert!(stale.text.contains("plan changed"), "{}", stale.text);
    assert_eq!(
        stale.body["confirmation_required"]["plan_hash"], hash,
        "{}",
        stale.text
    );
    assert_no_open_draft(&h).await;
    // While another guest-config operation runs, the switch is refused as
    // busy (no confirmation detail, no draft), even with the confirmation.
    let release = Arc::new(tokio::sync::Notify::new());
    let r = release.clone();
    let blocker = h
        .ctx()
        .ops
        .submit(
            OpSpec::new("guest.other", ResourceDomain::GuestConfig).step(FnStep::new(
                "wait",
                Arc::new(move |_| {
                    let r = r.clone();
                    Box::pin(async move {
                        r.notified().await;
                        Ok(())
                    })
                }),
            )),
        )
        .expect("submit");
    for body in [
        json!({"mode": "ips"}),
        json!({"mode": "ips", "confirmation": "APPLY", "plan_hash": hash}),
    ] {
        let busy = h.call("PUT", "/ids/mode", Some(body)).await;
        assert_eq!(busy.status, 409, "{}", busy.text);
        assert!(busy.text.contains("guest configuration"), "{}", busy.text);
        assert!(
            busy.body.get("confirmation_required").is_none(),
            "{}",
            busy.text
        );
        assert_no_open_draft(&h).await;
    }
    release.notify_one();
    h.ctx().ops.wait(blocker).await.expect("blocker");
    // The typed confirmation APPLY with the shown plan hash approves the
    // disruptive plan.
    let ok = h
        .call(
            "PUT",
            "/ids/mode",
            Some(json!({"mode": "ips", "confirmation": "APPLY", "plan_hash": hash})),
        )
        .await;
    assert_eq!(h.wait(&ok).await.state, OperationState::Succeeded);
    let cfg = h.call("GET", "/config", None).await;
    assert_eq!(cfg.body["config"]["ids"]["mode"], "ips", "{}", cfg.text);
    assert_no_open_draft(&h).await;
    let back = h
        .call("PUT", "/ids/mode", Some(json!({"mode": "ids"})))
        .await;
    assert_eq!(h.wait(&back).await.state, OperationState::Succeeded);

    // With the record (written again by the next apply), the mode switch
    // restarts Suricata only and is applied directly.
    let mut again = valid_config();
    again.dns.local_domain = "r.example".into();
    let (_, op) = h.apply(again).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    h.ports.reset();
    let a = h
        .call("PUT", "/ids/mode", Some(json!({"mode": "ips"})))
        .await;
    assert_eq!(h.wait(&a).await.state, OperationState::Succeeded);
    let reloads: Vec<String> = h
        .ports
        .rec
        .lock()
        .applies
        .iter()
        .flat_map(|x| {
            x.reloads
                .iter()
                .map(|r| format!("{} {}", r.service, r.action))
        })
        .collect();
    assert_eq!(reloads, ["template reload", "ids restart"]);
}

#[tokio::test]
async fn protected_exports_are_downloaded_once() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    let (_, op) = h.apply(valid_config()).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let unknown = h
        .call(
            "GET",
            &format!("/config/exports/{}", uuid::Uuid::new_v4()),
            None,
        )
        .await;
    assert_eq!(unknown.status, 404, "{}", unknown.text);

    let a = h
        .call(
            "POST",
            "/config/export",
            Some(json!({"passphrase": "correct horse battery", "format": "toml"})),
        )
        .await;
    assert_eq!(a.status, 202, "{}", a.text);
    let op_id = a.body["operation_id"].as_str().expect("op").to_owned();
    let early = h
        .call("GET", &format!("/config/exports/{op_id}"), None)
        .await;
    assert_eq!(
        early.status, 409,
        "not ready while waiting for approval: {}",
        early.text
    );
    let pending = h.call("GET", "/approvals", None).await;
    let approval = pending.body["approvals"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["kind"] == "protected_export"))
        .cloned()
        .unwrap_or_else(|| panic!("no protected export approval: {}", pending.text));
    let aid = approval["id"].as_str().expect("approval id").to_owned();
    let ok = h
        .call(
            "POST",
            &format!("/approvals/{aid}/approve"),
            Some(json!({"confirmation": null, "comment": null})),
        )
        .await;
    assert!(ok.status < 300, "{}", ok.text);
    let op = h.wait(&a).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");

    let id: vop_domain::ids::OperationId = serde_json::from_value(json!(op_id)).expect("id");
    let path = export_path(&export_dir(h.ctx()), id);
    let sealed = std::fs::read(&path).expect("sealed export");
    let bundle = unseal(&sealed, "correct horse battery").expect("unseal");
    assert!(bundle.config.contains("local_domain") || !bundle.config.is_empty());

    let got = h
        .call("GET", &format!("/config/exports/{op_id}"), None)
        .await;
    assert_eq!(got.status, 200, "{}", got.text);
    assert!(!path.exists(), "deleted after the download");
    let again = h
        .call("GET", &format!("/config/exports/{op_id}"), None)
        .await;
    assert_eq!(again.status, 404, "{}", again.text);
}
