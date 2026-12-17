//! Requirements: CFG-001, CFG-002, NET-010, UPD-004, DAT-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 422f8b25-c2ed-4fdd-a06a-d3395a7ce00a
//!
//! Apply pipeline of the configuration & security area through the
//! configuration transactions and the API: step order, rollback to the
//! previous applied revision on failure, `409` on a stale base, secret
//! handling in drafts and exports (plain export secret-free, protected
//! export only after approval and encrypted).

use serde_json::json;
use std::collections::BTreeMap;
use vop_contracts::guest::GuestServiceName;
use vop_domain::config::WanMode;
use vop_domain::operation::OperationState;
use vop_domain::secret::{SecretInput, SecretRef};
use vopnsensed::areas::config_security::export::unseal;
use vopnsensed::areas::config_security::records;
use vopnsensed::areas::config_security::testing::{Harness, healthy};
use vopnsensed::testkit::valid_config;

fn names(op: &vop_domain::operation::Operation) -> Vec<String> {
    op.steps.iter().map(|s| s.name.clone()).collect()
}

/// The helper's topology result (bridge netfilter keys turned off, the
/// HW-05 NetworkManager and address warnings) is kept on the step.
#[tokio::test]
async fn host_topology_result_is_kept_on_its_step() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    let msg = "host topology applied (warnings: NetworkManager still manages enp1s0 (state 100 (connected)))";
    h.ports.rec.lock().topology_message = msg.to_owned();
    let (_, op) = h.apply(valid_config()).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let step = op
        .steps
        .iter()
        .find(|s| s.name == "host-topology")
        .expect("step");
    assert_eq!(step.message.as_deref(), Some(msg));
}

#[tokio::test]
async fn first_apply_runs_the_pipeline_in_dependency_order() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    let (rev, op) = h.apply(valid_config()).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert_eq!(
        names(&op),
        [
            "check-base",
            "rogue-dhcp-check",
            "host-topology",
            "guest-config",
            "guest-files",
            "service-reloads",
            "enrollment-aliases",
            "fallback-profile",
            "verify",
            "record"
        ]
    );
    assert_eq!(
        h.ports.calls(),
        [
            "rogue-dhcp-check",
            "capture-host-network",
            "host-topology",
            "guest-config",
            "guest-reload",
            "put-alias",
            "put-alias",
            "guest-health"
        ]
    );
    {
        let rec = h.ports.rec.lock();
        let sections = &rec.applies[0];
        assert!(
            sections.reloads.is_empty(),
            "sections are written without reloads"
        );
        assert!(
            sections
                .sections
                .iter()
                .any(|s| s.xpath.starts_with("interfaces")),
            "{:?}",
            sections
                .sections
                .iter()
                .map(|s| &s.xpath)
                .collect::<Vec<_>>()
        );
        assert!(!rec.applies[1].reloads.is_empty());
        assert!(rec.applies[1].sections.is_empty());
        assert_eq!(rec.aliases[0].name, "vop_enrolled4");
        assert!(
            rec.aliases
                .iter()
                .all(|a| a.entries.is_empty() && a.persist)
        );
    }
    let stored = records::current(&h.ctx().db).expect("db").expect("record");
    assert_eq!(stored.revision, rev);
    assert_eq!(
        records::applied_revision(&h.ctx().db).expect("db"),
        Some(rev)
    );
    assert!(
        records::of_revision(&h.ctx().db, rev)
            .expect("db")
            .is_some()
    );

    // A DNS-only change re-delivers the sections but reloads only the DNS
    // and DHCP services; the host topology, the interfaces and the filter
    // are left alone.
    h.ports.reset();
    let mut dns = valid_config();
    dns.dns.local_domain = "d9-9-9-9.example".into();
    let (_, op2) = h.apply(dns).await;
    assert_eq!(op2.state, OperationState::Succeeded, "{op2:?}");
    assert!(
        !h.ports.calls().contains(&"host-topology".to_owned()),
        "{:?}",
        h.ports.calls()
    );
    {
        let rec = h.ports.rec.lock();
        let reloads: Vec<String> = rec
            .applies
            .iter()
            .flat_map(|a| {
                a.reloads
                    .iter()
                    .map(|r| r.command_line().trim_start_matches("configctl ").to_owned())
            })
            .collect();
        assert!(
            reloads.iter().any(|r| r.starts_with("unbound")),
            "{reloads:?}"
        );
        assert!(
            !reloads
                .iter()
                .any(|r| r.starts_with("interface") || r.starts_with("filter")),
            "{reloads:?}"
        );
    }
    let skipped = |op: &vop_domain::operation::Operation, name: &str| {
        op.steps
            .iter()
            .find(|s| s.name == name)
            .is_some_and(|s| s.state == vop_domain::operation::StepState::Skipped)
    };
    assert!(skipped(&op2, "guest-files"), "{op2:?}");

    // Re-delivering the unchanged revision (an IDS policy push with no
    // policy change) writes nothing and reloads nothing.
    h.ports.reset();
    let id = vopnsensed::areas::config_security::handlers::submit_policy_push(
        h.ctx(),
        None,
        vopnsensed::ops::Origin::System,
        "unchanged",
    )
    .await
    .expect("push");
    let op3 = h.ctx().ops.wait(id).await.expect("op");
    assert_eq!(op3.state, OperationState::Succeeded, "{op3:?}");
    for step in ["guest-config", "guest-files", "service-reloads"] {
        assert!(skipped(&op3, step), "{step}: {op3:?}");
    }
    assert_eq!(
        h.ports.calls(),
        ["guest-health"],
        "only the verification reads the guest"
    );
}

#[tokio::test]
async fn a_failed_verification_rolls_back_to_the_previous_revision() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    let (rev1, op) = h.apply(valid_config()).await;
    assert_eq!(op.state, OperationState::Succeeded);
    let before = h.ports.rec.lock().applies[0].clone();
    h.ports.reset();
    let mut h2 = healthy(&[GuestServiceName::Unbound]);
    h2.pf_enabled = false;
    h.ports.set_health(Ok(h2));
    let mut cfg = valid_config();
    cfg.dns.local_domain = "d1-1-1-1.example".into();
    let (_, op) = h.apply(cfg).await;
    assert_eq!(op.state, OperationState::RolledBack, "{op:?}");
    let calls = h.ports.calls();
    let verify = calls
        .iter()
        .position(|c| c == "guest-health")
        .expect("verified");
    assert_eq!(
        &calls[..verify],
        ["guest-config", "guest-reload", "put-alias", "put-alias"]
    );
    assert_eq!(
        &calls[verify + 1..],
        ["guest-config"],
        "restore of the previous sections"
    );
    let restore = h.ports.rec.lock().applies.last().cloned().expect("restore");
    assert_eq!(
        restore.sections, before.sections,
        "the previous revision is re-delivered"
    );
    assert!(
        !restore.reloads.is_empty(),
        "the restore re-runs the reloads"
    );
    assert_eq!(
        records::applied_revision(&h.ctx().db).expect("db"),
        Some(rev1)
    );
    assert_eq!(
        records::current(&h.ctx().db)
            .expect("db")
            .map(|r| r.revision),
        Some(rev1)
    );
    let view = h.call("GET", "/config", None).await;
    assert_eq!(view.body["revision"].as_u64(), Some(rev1.0));
}

#[tokio::test]
async fn failed_backup_prevents_the_host_change() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    h.ports.fail_once("capture-host-network");
    let (_, op) = h.apply(valid_config()).await;
    assert_ne!(op.state, OperationState::Succeeded);
    assert_eq!(
        h.ports.calls(),
        ["rogue-dhcp-check", "capture-host-network"]
    );
}

#[tokio::test]
async fn a_failed_guest_write_undoes_the_host_topology() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    let (_, op) = h.apply(valid_config()).await;
    assert_eq!(op.state, OperationState::Succeeded);
    h.ports.reset();
    h.ports.fail_once("guest-config");
    let mut cfg = valid_config();
    cfg.vlans.clear();
    let (_, op) = h.apply(cfg).await;
    assert_eq!(op.state, OperationState::RolledBack, "{op:?}");
    let calls = h.ports.calls();
    assert_eq!(
        &calls[..2],
        ["capture-host-network", "host-topology"],
        "{calls:?}"
    );
    assert_eq!(
        calls.iter().filter(|c| *c == "host-topology").count(),
        2,
        "{calls:?}"
    );
}

#[tokio::test]
async fn a_rogue_dhcp_server_refuses_the_apply_before_any_change() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    // The first apply switches DHCP on: the gate runs first and refuses.
    h.ports.fail_once("rogue-dhcp-check");
    let (_, op) = h.apply(valid_config()).await;
    assert_ne!(op.state, OperationState::Succeeded, "{op:?}");
    assert_eq!(h.ports.calls(), ["rogue-dhcp-check"], "nothing else ran");
    assert!(h.ports.rec.lock().applies.is_empty());
    assert!(records::current(&h.ctx().db).expect("db").is_none());
    // Run again once the other server is gone: probed again, applied.
    h.ports.reset();
    let (_, op) = h.apply(valid_config()).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert_eq!(
        h.ports.calls().first().map(String::as_str),
        Some("rogue-dhcp-check")
    );
    // DHCP already on everywhere: a later change does not probe.
    h.ports.reset();
    let mut dns = valid_config();
    dns.dns.local_domain = "d9-9-9-9.example".into();
    let (_, op) = h.apply(dns).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(!h.ports.calls().contains(&"rogue-dhcp-check".to_owned()));
}

#[tokio::test]
async fn a_stale_base_is_a_conflict() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    let (rev1, _) = h.apply(valid_config()).await;
    let cfg = serde_json::to_value(valid_config()).expect("json");
    let stale = h
        .call(
            "POST",
            "/config/drafts",
            Some(json!({"base": rev1.0, "config": cfg})),
        )
        .await;
    assert_eq!(stale.status, 200, "{}", stale.text);
    let mut other = valid_config();
    other.dns.local_domain = "d8-8-8-8.example".into();
    let (rev2, op) = h.apply(other).await;
    assert_eq!(op.state, OperationState::Succeeded);
    assert_ne!(rev1, rev2);
    let again = h
        .call(
            "POST",
            "/config/drafts",
            Some(json!({"base": rev1.0, "config": cfg})),
        )
        .await;
    assert_eq!(again.status, 409, "{}", again.text);
    let id = stale.body["id"].as_u64().expect("id");
    let plan = h
        .call("POST", &format!("/config/drafts/{id}/plan"), None)
        .await;
    assert_eq!(plan.status, 409, "{}", plan.text);
}

#[tokio::test]
async fn secrets_are_stored_never_exported_in_clear_and_protected_exports_need_approval() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    let mut cfg = valid_config();
    cfg.wan.mode4 = WanMode::Pppoe {
        user: "customer".into(),
        secret: SecretRef::new("pppoe-wan"),
        service: None,
    };
    let mut secrets = BTreeMap::new();
    secrets.insert(
        SecretRef::new("pppoe-wan"),
        SecretInput::new("isp-password-123".to_owned()),
    );
    let (_, op) = h.apply_with(cfg, secrets).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert_eq!(
        h.ports.calls().get(..2),
        Some(&["rogue-dhcp-check".to_owned(), "store-secrets".to_owned()][..])
    );
    let pushed = h.ports.rec.lock().applies[0].clone();
    assert!(
        pushed
            .sections
            .iter()
            .any(|s| s.xml.contains("aXNwLXBhc3N3b3JkLTEyMw==")),
        "the guest receives the PPPoE password"
    );
    for format in ["toml", "json"] {
        let e = h
            .call(
                "GET",
                &format!("/config/export?secrets=false&format={format}"),
                None,
            )
            .await;
        assert_eq!(e.status, 200);
        assert!(
            !e.text.contains("isp-password-123"),
            "{format} export leaks the secret"
        );
        assert!(e.text.contains("pppoe-wan"), "the reference stays");
    }
    // Import of the plain export round-trips without the value.
    let e = h.call("GET", "/config/export?format=json", None).await;
    let imp = h
        .call(
            "POST",
            "/config/import",
            Some(json!({"content": e.text, "format": "json"})),
        )
        .await;
    assert_eq!(imp.status, 200, "{}", imp.text);
    assert!(!imp.text.contains("isp-password-123"));

    let weak = h
        .call(
            "POST",
            "/config/export",
            Some(json!({"passphrase": "short"})),
        )
        .await;
    assert_eq!(weak.status, 422, "{}", weak.text);

    let pe = h
        .call(
            "POST",
            "/config/export",
            Some(json!({"format": "json", "passphrase": "correct horse battery"})),
        )
        .await;
    assert_eq!(pe.status, 202, "{}", pe.text);
    let exports = dir.path().join("config-exports");
    assert!(!exports.exists() || std::fs::read_dir(&exports).expect("dir").next().is_none());
    let list = h.call("GET", "/approvals", None).await;
    let approval = list.body["approvals"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["kind"] == "protected_export"))
        .cloned()
        .unwrap_or_else(|| panic!("no protected export approval: {}", list.text));
    let id = approval["id"].as_str().expect("id");
    let ok = h
        .call(
            "POST",
            &format!("/approvals/{id}/approve"),
            Some(json!({"confirmation": null, "comment": null})),
        )
        .await;
    assert_eq!(ok.status, 200, "{}", ok.text);
    let op = h.wait(&pe).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let file = std::fs::read_dir(&exports)
        .expect("exports")
        .next()
        .expect("one file")
        .expect("entry")
        .path();
    let blob = std::fs::read(&file).expect("read");
    assert!(!String::from_utf8_lossy(&blob).contains("isp-password-123"));
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&file).expect("meta").permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(unseal(&blob, "wrong passphrase!").is_err());
    let bundle = unseal(&blob, "correct horse battery").expect("unseal");
    assert_eq!(
        bundle.secrets.get("pppoe-wan").map(String::as_str),
        Some("isp-password-123")
    );
    assert!(bundle.config.contains("pppoe-wan"));
}

#[tokio::test]
async fn a_denied_protected_export_writes_nothing() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    h.apply(valid_config()).await;
    let pe = h
        .call(
            "POST",
            "/config/export",
            Some(json!({"passphrase": "correct horse battery"})),
        )
        .await;
    assert_eq!(pe.status, 202, "{}", pe.text);
    let list = h.call("GET", "/approvals", None).await;
    let id = list.body["approvals"][0]["id"]
        .as_str()
        .expect("id")
        .to_owned();
    let deny = h
        .call(
            "POST",
            &format!("/approvals/{id}/deny"),
            Some(json!({"confirmation": null, "comment": "no"})),
        )
        .await;
    assert_eq!(deny.status, 200, "{}", deny.text);
    let op = h.wait(&pe).await;
    assert_eq!(op.state, OperationState::Failed, "{op:?}");
    assert!(!dir.path().join("config-exports").exists());
}
