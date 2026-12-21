//! Requirements: CFG-001, NET-010, FAIL-004, VM-004, PRX-005, SEC-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42715b52-831a-43fb-a238-e4a1b24adaaa
//!
//! Apply pipeline paths beyond the basic flow: proxy, cache and IDS
//! producers with their guest files, enrollment tables from the client
//! records, VM redefinition, the fail-open fallback profile, rejected
//! guest writes and unresolved host NICs, each with its rollback.

use std::sync::Arc;
use vop_contracts::guest::{GuestFileTarget, GuestServiceName};
use vop_domain::config::{ExclusionCategory, ExclusionEntry, ExclusionTarget};
use vop_domain::operation::OperationState;
use vop_domain::units::Bytes;
use vop_filtering::rules::parse_rules;
use vopnsensed::areas::config_security::testing::{Harness, healthy};
use vopnsensed::areas::config_security::{client_addrs, enrolled_aliases};
use vopnsensed::testkit::valid_config;

const RULES: &str = "\
alert tcp any any -> any 80 (msg:\"ET TEST one\"; sid:2000001; rev:1; classtype:trojan-activity;)
alert tcp any any -> any 443 (msg:\"ET TEST two\"; sid:2000002; rev:3; classtype:policy-violation;)
";

fn load_rules(h: &Harness) {
    let ctx = h.ctx();
    ctx.areas
        .config_security
        .ids
        .update_rules(
            &ctx.db,
            &[parse_rules(RULES, "emerging-test.rules")],
            ctx.clock.now(),
        )
        .expect("rules");
}

fn add_client(h: &Harness, status: &str, addrs: &[&str], conflict: Option<&str>) -> String {
    let id = uuid::Uuid::new_v4().to_string();
    h.ctx()
        .db
        .with(|d| -> rusqlite::Result<()> {
            let c = d.conn();
            c.execute(
                "INSERT INTO client (id, display_name, kind, status, created_at, updated_at) VALUES (?1, 'pc', 'device', ?2, 0, 0)",
                rusqlite::params![id, status],
            )?;
            for a in addrs {
                let fam = if a.contains(':') { "ipv6" } else { "ipv4" };
                c.execute(
                    "INSERT INTO client_address (client_id, address, family, source, first_seen, last_seen) VALUES (?1, ?2, ?3, 'static', 0, 0)",
                    rusqlite::params![id, a, fam],
                )?;
            }
            if let Some(x) = conflict {
                c.execute(
                    "INSERT INTO client_binding (client_id, conflict) VALUES (?1, ?2)",
                    rusqlite::params![id, x],
                )?;
            }
            Ok(())
        })
        .expect("client");
    id
}

fn approved_exclusions() -> vop_domain::config::ExclusionPolicy {
    vop_domain::config::ExclusionPolicy {
        version: "2026.12".into(),
        entries: vec![ExclusionEntry {
            category: ExclusionCategory::BankingFinance,
            target: ExclusionTarget::Domain {
                name: "bank.example.com".into(),
            },
            reason: "banking".into(),
        }],
        approved_at: Some(vop_domain::UtcTimestamp::from_millis(1)),
        approved_by: Some("operator".into()),
    }
}

/// Exercise Setup's recommendations together. A valid plan can configure
/// networking even when missing approvals omit the inspection daemons.
#[tokio::test]
async fn reviewed_ipv4_setup_delivers_the_scanner_and_proxy_chain() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    let txn = &h.ctx().config_txn;
    let mut cfg = txn.view().expect("fresh setup").config;
    let host = valid_config();
    cfg.interfaces = host.interfaces;
    cfg.storage = host.storage;
    cfg.resources.vcpus = 12;
    cfg.resources.memory = Bytes::from_mib(23_040);
    let draft = txn
        .create_draft(
            &vopnsensed::testkit::operator(),
            vop_contracts::api::CreateDraft {
                config: Some(cfg),
                ..Default::default()
            },
        )
        .expect("draft");
    let preview = h
        .call("GET", &format!("/av/limits?draft={}", draft.id.0), None)
        .await;
    let exclusions = h.call("GET", "/proxy/exclusions", None).await;
    let mut cfg = draft.config;
    cfg.exclusions = serde_json::from_value(exclusions.body["policy"].clone()).expect("catalogue");
    cfg.exclusions.approved_by = Some("operator".into());
    cfg.exclusions.approved_at = Some(h.ctx().clock.now());
    cfg.av.approved_limits =
        Some(serde_json::from_value(preview.body["configured"].clone()).expect("limits"));
    h.ctx()
        .areas
        .config_security
        .set_ca_refid(Some("5f0000000001".into()));
    h.ports.set_health(Ok(healthy(&[
        GuestServiceName::Unbound,
        GuestServiceName::Dhcp,
        GuestServiceName::SuricataNetwork,
        GuestServiceName::SuricataPayload,
        GuestServiceName::Clamd,
        GuestServiceName::CIcap,
        GuestServiceName::Icapd,
        GuestServiceName::Squid,
    ])));
    let (_, op) = h.apply(cfg).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let rec = h.ports.rec.lock();
    let services: Vec<_> = rec
        .applies
        .iter()
        .flat_map(|a| &a.reloads)
        .filter(|r| {
            r.action == "restart" && matches!(r.service.as_str(), "clamav" | "cicap" | "proxy")
        })
        .map(|r| r.service.as_str())
        .collect();
    assert_eq!(services, ["clamav", "cicap", "proxy"]);
    let file = rec
        .files
        .iter()
        .flat_map(|f| &f.files)
        .find(|f| f.target == GuestFileTarget::IcapdConfig)
        .expect("icapd.toml");
    let icapd = String::from_utf8_lossy(&file.content);
    assert!(icapd.contains("10.10.10.0/24"), "{icapd}");
    assert!(icapd.contains("stream_max_length = 993211187"), "{icapd}");
}

#[tokio::test]
async fn proxy_cache_and_ids_producers_write_their_files() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    let area = &h.ctx().areas.config_security;
    area.set_ca_refid(Some("5f0000000001".into()));
    area.set_cache_dir_mb(Some(4096));
    area.set_webgui_certref("vopwebgui0002");
    assert_eq!(area.external_facts().cache_dir_mb, Some(4096));
    load_rules(&h);
    let client = add_client(&h, "active", &["192.168.20.50", "2001:db8:20::50"], None);
    add_client(&h, "active", &["192.168.20.51"], Some("mac moved"));
    add_client(&h, "direct", &["192.168.20.52"], None);
    let mut cfg = valid_config();
    cfg.exclusions = approved_exclusions();
    cfg.av.approved_limits = Some(vop_domain::config::AvLimits::proposal(Bytes(1 << 30)));
    h.ports.set_health(Ok(healthy(&[
        GuestServiceName::Unbound,
        GuestServiceName::Dhcp,
        GuestServiceName::Squid,
        GuestServiceName::SuricataNetwork,
        GuestServiceName::SuricataPayload,
        GuestServiceName::Icapd,
        // Approved antivirus limits deliver the ClamAV / c-icap models.
        GuestServiceName::Clamd,
        GuestServiceName::CIcap,
    ])));
    // A client-scoped IDS exception (compiled with the client addresses).
    let ex = h
        .call(
            "POST",
            "/exceptions",
            Some(serde_json::json!({"scope": {"kind": "client", "client_id": client}, "control": "ids_rule",
                                    "value": "sid:2000001", "reason": "lab", "expires_at": null})),
        )
        .await;
    assert_eq!(h.wait(&ex).await.state, OperationState::Succeeded);
    let (_, op) = h.apply(cfg).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    {
        let rec = h.ports.rec.lock();
        let targets: Vec<GuestFileTarget> = rec
            .files
            .iter()
            .flat_map(|f| f.files.iter().map(|x| x.target))
            .collect();
        for t in [
            GuestFileTarget::SuricataThreshold,
            GuestFileTarget::IcapdDropPolicy,
        ] {
            assert!(targets.contains(&t), "{t:?} missing in {targets:?}");
        }
        assert!(targets.len() >= 6, "{targets:?}");
        let sections: Vec<&str> = rec.applies[0]
            .sections
            .iter()
            .map(|s| s.xpath.as_str())
            .collect();
        assert!(sections.contains(&"OPNsense/IDS"), "{sections:?}");
        assert!(sections.iter().any(|s| s.contains("proxy")), "{sections:?}");
        assert!(sections.contains(&"OPNsense/clamav"), "{sections:?}");
        let reloads: Vec<String> = rec.applies[1]
            .reloads
            .iter()
            .map(|r| format!("{} {}", r.service, r.action))
            .collect();
        assert!(reloads.contains(&"proxy restart".to_owned()), "{reloads:?}");
        assert!(reloads.contains(&"ids restart".to_owned()), "{reloads:?}");
        let v4 = rec
            .aliases
            .iter()
            .find(|a| a.name == "vop_enrolled4")
            .expect("v4");
        assert_eq!(
            v4.entries
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["192.168.20.50/32"]
        );
        let v6 = rec
            .aliases
            .iter()
            .find(|a| a.name == "vop_enrolled6")
            .expect("v6");
        assert_eq!(v6.entries.len(), 1);
    }
    let addrs = client_addrs(&h.ctx().db).expect("addrs");
    assert_eq!(addrs.len(), 2, "active clients only");
    assert_eq!(
        enrolled_aliases(&h.ctx().db).expect("aliases")[0]
            .entries
            .len(),
        1
    );
    let list = h.call("GET", "/exceptions", None).await;
    assert!(
        list.body["exceptions"][0]["outcome"]
            .as_str()
            .is_some_and(|o| !o.is_empty()),
        "{}",
        list.text
    );
    let cov = h.call("GET", "/filtering/coverage", None).await;
    assert_eq!(cov.status, 200, "{}", cov.text);

    // Squid not running after a change fails the verification.
    h.ports.reset();
    let mut down = healthy(&[
        GuestServiceName::Unbound,
        GuestServiceName::Dhcp,
        GuestServiceName::Squid,
    ]);
    down.services[2].running = false;
    h.ports.set_health(Ok(down));
    let mut cfg = valid_config();
    cfg.exclusions = approved_exclusions();
    cfg.dns.local_domain = "other.example".into();
    let (_, op) = h.apply(cfg).await;
    assert_eq!(op.state, OperationState::RolledBack, "{op:?}");
    assert!(
        op.message.as_deref().is_some_and(|m| m.contains("Squid")),
        "{op:?}"
    );
}

#[tokio::test]
async fn missing_scanners_still_roll_back_with_an_offline_remedy() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    let mut cfg = valid_config();
    // The recovered appliance has an applied revision to roll back to.
    let (_, initial) = h.apply(cfg.clone()).await;
    assert_eq!(initial.state, OperationState::Succeeded, "{initial:?}");
    h.ports.reset();
    cfg.av.approved_limits = Some(vop_domain::config::AvLimits::proposal(Bytes(1 << 30)));
    h.ports.set_health(Ok(healthy(&[
        GuestServiceName::Unbound,
        GuestServiceName::Dhcp,
        GuestServiceName::SuricataNetwork,
        GuestServiceName::SuricataPayload,
        GuestServiceName::Icapd,
    ])));
    let (_, op) = h.apply(cfg).await;
    assert_eq!(op.state, OperationState::RolledBack, "{op:?}");
    let message = op.message.expect("rollback reason");
    assert!(message.contains("Clamd, CIcap"), "{message}");
    assert!(message.contains("prepare-antivirus.sh"), "{message}");
}

#[tokio::test]
async fn vm_resources_and_fallback_profile() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    h.ports.set_macs(Some((
        "52:54:00:00:00:01".parse().expect("mac"),
        "52:54:00:00:00:02".parse().expect("mac"),
    )));
    h.ports.fail("leases");
    let (_, op) = h.apply(valid_config()).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert_eq!(
        h.ports.rec.lock().fallbacks.len(),
        1,
        "{:?}",
        h.ports.calls()
    );
    h.ports.clear_failures();
    h.ports.reset();
    let mut cfg = valid_config();
    cfg.resources.memory = Bytes(cfg.resources.memory.0 * 2);
    let (_, op) = h.apply(cfg.clone()).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(op.steps.iter().any(|s| s.name == "vm-definition"));
    assert_eq!(h.ports.rec.lock().vms.len(), 1);

    // A failing guest step after a VM change restores the VM definition.
    h.ports.reset();
    let mut cfg2 = cfg.clone();
    cfg2.resources.vcpus += 1;
    cfg2.dns.local_domain = "x.example".into();
    h.ports.reject_once("guest-reload");
    let (_, op) = h.apply(cfg2).await;
    assert_eq!(op.state, OperationState::RolledBack, "{op:?}");
    assert!(
        op.message
            .as_deref()
            .is_some_and(|m| m.contains("restored its backup")),
        "{op:?}"
    );
    let rec = h.ports.rec.lock();
    assert_eq!(rec.vms.len(), 2, "defined, then restored");
    assert_eq!(rec.vms[1], cfg.resources);
    assert_eq!(rec.fallbacks.len(), 0, "the fallback step never ran");
}

#[tokio::test]
async fn rejected_file_writes_restore_the_previous_files() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    load_rules(&h);
    let (_, op) = h.apply(valid_config()).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let first = h.ports.rec.lock().files.clone();
    assert!(!first.is_empty());
    h.ports.reset();
    // The cache store size becomes known: the cache files are added.
    h.ctx().areas.config_security.set_cache_dir_mb(Some(2048));
    h.ports.reject_once("guest-files");
    let mut cfg = valid_config();
    cfg.dns.local_domain = "y.example".into();
    let (_, op) = h.apply(cfg).await;
    assert_eq!(op.state, OperationState::RolledBack, "{op:?}");
    assert!(
        op.message.as_deref().is_some_and(
            |m| m.contains("guest file write failed") && m.contains("suricata reload: exit 1")
        ),
        "{op:?}"
    );
    let calls = h.ports.calls();
    assert_eq!(
        calls,
        ["guest-config", "guest-files", "guest-config"],
        "the guest restored the files itself: {calls:?}"
    );

    // A later failure restores the previous content of the files this
    // revision changed (the cache include); unchanged files are not
    // rewritten and files new in this revision stay.
    h.ports.reset();
    h.ports.reject_once("guest-reload");
    let mut cfg = valid_config();
    cfg.dns.local_domain = "z.example".into();
    cfg.cache.max_object = Bytes(cfg.cache.max_object.0 / 2);
    let (_, op) = h.apply(cfg).await;
    assert_eq!(op.state, OperationState::RolledBack, "{op:?}");
    let calls = h.ports.calls();
    assert_eq!(
        calls,
        [
            "guest-config",
            "guest-files",
            "guest-reload",
            "guest-files",
            "guest-config"
        ],
        "{calls:?}"
    );
    {
        let rec = h.ports.rec.lock();
        let restored: Vec<GuestFileTarget> = rec.files[1].files.iter().map(|f| f.target).collect();
        assert_eq!(
            restored,
            [GuestFileTarget::SquidCacheInclude],
            "only the changed file is restored"
        );
        assert!(
            rec.files[0]
                .files
                .iter()
                .any(|f| f.target == GuestFileTarget::SquidCacheInclude)
        );
    }
    assert_eq!(first.len(), 1);
}

#[tokio::test]
async fn changed_interface_roles_check_the_administration_path_first() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    let (_, op) = h.apply(valid_config()).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(
        !h.ports.calls().iter().any(|c| c == "host-admin-path"),
        "the first apply belongs to the activation, which has its own step: {:?}",
        h.ports.calls()
    );

    // WAN and LAN swapped after activation: checked before anything else.
    h.ports.reset();
    h.ports.set_admin_path_note(Some(
        "acknowledged: enp2s0: enp2s0 (WAN) carries the ssh session".to_owned(),
    ));
    let mut swapped = valid_config();
    std::mem::swap(&mut swapped.interfaces.wan, &mut swapped.interfaces.lan);
    let (_, op) = h.apply(swapped.clone()).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let calls = h.ports.calls();
    assert_eq!(calls[0], "host-admin-path", "{calls:?}");
    assert!(calls.iter().any(|c| c == "host-topology"), "{calls:?}");
    let step = op
        .steps
        .iter()
        .find(|s| s.name == "host-admin-path")
        .expect("step");
    assert_eq!(
        step.message.as_deref(),
        Some("acknowledged: enp2s0: enp2s0 (WAN) carries the ssh session")
    );
    assert_eq!(
        h.ports.rec.lock().admin_paths,
        vec![swapped.interfaces.clone()],
        "the roles being applied"
    );

    // Not acknowledged: the apply fails before the host changes.
    h.ports.reset();
    h.ports.fail_once("host-admin-path");
    let (_, op) = h.apply(valid_config()).await;
    assert_ne!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(
        op.message
            .as_deref()
            .is_some_and(|m| m.contains("host-admin-path failed")),
        "{op:?}"
    );
    assert_eq!(h.ports.calls(), ["host-admin-path"]);

    // Other changes, a renamed role NIC included, have no such step.
    h.ports.reset();
    let mut renamed = swapped;
    if let Some(w) = renamed.interfaces.wan.as_mut() {
        w.name = "eth7".into();
    }
    renamed.dns.local_domain = "r.example".into();
    let (_, op) = h.apply(renamed).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(
        !op.steps.iter().any(|s| s.name == "host-admin-path"),
        "{op:?}"
    );
}

#[tokio::test]
async fn unresolved_host_nics_fail_the_host_stage() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    h.ports.set_nics(None);
    let (_, op) = h.apply(valid_config()).await;
    assert_eq!(op.state, OperationState::RolledBack, "{op:?}");
    assert!(
        op.message
            .as_deref()
            .is_some_and(|m| m.contains("not resolved")),
        "{op:?}"
    );
    assert!(h.ports.calls().is_empty(), "{:?}", h.ports.calls());
}

#[tokio::test]
async fn a_rejected_section_write_is_reported_and_nothing_follows() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    h.ports.reject_once("guest-config");
    let (_, op) = h.apply(valid_config()).await;
    assert_eq!(op.state, OperationState::Failed, "{op:?}");
    assert!(
        op.message
            .as_deref()
            .is_some_and(|m| m.contains("config.xml apply failed")),
        "{op:?}"
    );
    assert_eq!(
        h.ports.calls(),
        [
            "rogue-dhcp-check",
            "capture-host-network",
            "host-topology",
            "guest-config"
        ],
        "no previous revision to restore"
    );
    let _ = Arc::clone(&h.ports);
}

#[tokio::test]
async fn a_signing_ca_change_redelivers_only_the_proxy_model() {
    use vopnsensed::areas::config_security::{handlers, records};
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    let area = &h.ctx().areas.config_security;
    // Before the first apply there is nothing to refresh.
    assert_eq!(
        handlers::submit_proxy_refresh(h.ctx())
            .await
            .expect("refresh"),
        None
    );
    area.set_ca_refid(Some("vopica1".into()));
    let mut cfg = valid_config();
    cfg.exclusions = approved_exclusions();
    h.ports.set_health(Ok(healthy(&[
        GuestServiceName::Unbound,
        GuestServiceName::Dhcp,
        GuestServiceName::Squid,
        GuestServiceName::SuricataNetwork,
    ])));
    let (rev, op) = h.apply(cfg).await;
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let before = records::current(&h.ctx().db).expect("db").expect("record");

    // A rotation commit changed the signing generation.
    h.ports.reset();
    area.set_ca_refid(Some("vopica2".into()));
    let id = handlers::submit_proxy_refresh(h.ctx())
        .await
        .expect("refresh")
        .expect("op");
    let op = h.ctx().ops.wait(id).await.expect("op");
    assert_eq!(op.kind, "proxy.ca");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    {
        let rec = h.ports.rec.lock();
        let sections: Vec<&str> = rec.applies[0]
            .sections
            .iter()
            .map(|s| s.xpath.as_str())
            .collect();
        assert_eq!(sections, ["OPNsense/proxy"]);
        assert!(rec.applies[0].sections[0].xml.contains("vopica2"));
        let reloads: Vec<String> = rec
            .applies
            .iter()
            .flat_map(|a| {
                a.reloads
                    .iter()
                    .map(|r| format!("{} {}", r.service, r.action))
            })
            .collect();
        assert_eq!(reloads, ["template reload", "proxy restart"]);
        assert!(rec.files.is_empty(), "no files in the proxy scope");
    }
    let after = records::current(&h.ctx().db).expect("db").expect("record");
    assert_eq!(after.revision, rev);
    assert_ne!(
        after.section_digests.get("OPNsense/proxy"),
        before.section_digests.get("OPNsense/proxy")
    );
    for (k, v) in &before.section_digests {
        if k != "OPNsense/proxy" {
            assert_eq!(after.section_digests.get(k), Some(v), "{k} kept");
        }
    }
    assert_eq!(after.extra, before.extra);
    assert_eq!(after.pf_labels, before.pf_labels);

    // Unchanged: the refresh writes nothing.
    h.ports.reset();
    let id = handlers::submit_proxy_refresh(h.ctx())
        .await
        .expect("refresh")
        .expect("op");
    let op = h.ctx().ops.wait(id).await.expect("op");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(h.ports.rec.lock().applies.is_empty());
}
