//! Requirements: APP-001, APP-005, VM-001, NET-001, NET-010, D09
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42cb994f-3a7d-46dc-817e-183c553436f9
//!
//! Activation through `POST /setup/activate` with the lifecycle fakes:
//! the happy path (capture → topology → boot guard → VM with links down →
//! bootstrap → configuration → links up once healthy) and the rollback of
//! a failed bootstrap (VM stopped, boot guard removed, host network
//! restored from the pre-activation capture). Also the host-side checks
//! around it: host advisories, the administration path acknowledgement
//! (HW-01; asked once, also on a re-activation after deactivate-and-restore
//! with other role NICs), the firewall hint on a bootstrap failure or a
//! silent guest agent (HW-03) and the host warnings of draft validation
//! (HW-01, HW-05; from the cached inventory when there is one).

use std::time::Duration;
use vop_contracts::api::{HostAdvisory, HostAdvisoryLevel};
use vop_contracts::guest::GuestServiceName;
use vop_domain::operation::OperationState;
use vop_domain::state::AppState as Shown;
use vopnsensed::app::Mode;
use vopnsensed::areas::lifecycle::fakes::Harness;
use vopnsensed::areas::lifecycle::startup;
use vopnsensed::testkit::valid_config;

fn advisory(id: &str, level: HostAdvisoryLevel, ack_required: bool) -> HostAdvisory {
    HostAdvisory {
        id: id.into(),
        level,
        req: "NET-010, PRE-001".into(),
        subject: Some("enp1s0".into()),
        message: format!("{id} on enp1s0"),
        remedy: Some("connect through another NIC".into()),
        ack_required,
    }
}

/// Decides every pending approval until `want` were decided; returns the
/// approvals seen (JSON of `GET /approvals`).
fn decider(
    h: &Harness,
    approve: bool,
    want: usize,
) -> tokio::task::JoinHandle<Vec<serde_json::Value>> {
    let h = h.clone();
    tokio::spawn(async move {
        let mut seen = Vec::new();
        for _ in 0..1000 {
            let (_, body) = h.call("GET", "/approvals", None).await;
            let pending: Vec<serde_json::Value> = body["approvals"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|a| a["decision"].is_null())
                .collect();
            if !pending.is_empty() {
                seen.extend(pending);
                h.decide_pending(approve).await;
            }
            if seen.len() >= want {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        seen
    })
}

fn pos(ops: &[String], name: &str) -> usize {
    ops.iter()
        .position(|o| o == name)
        .unwrap_or_else(|| panic!("{name} not requested: {ops:?}"))
}

#[tokio::test]
async fn activation_happy_path() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    startup::run(h.ctx().clone()).await;
    assert_eq!(h.ctx().state.snapshot().state, Shown::ConfigurationRequired);
    let (s, _) = h
        .call(
            "POST",
            "/setup/activate",
            Some(serde_json::json!({"draft": 1, "plan_hash": "x", "confirmation": "activate"})),
        )
        .await;
    assert_eq!(s, 422, "wrong phrase");
    let op = h
        .activate(&dir.path().join("root"), valid_config())
        .await
        .expect("activate");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert_eq!(op.message.as_deref(), Some("links up, boot guard released"));
    let ops = h.priv_ops();
    let capture = pos(&ops, "capture_host_network");
    let topo = pos(&ops, "apply_host_topology");
    let guard = pos(&ops, "nft_apply:vopnsense_boot_guard");
    let route_guard = pos(&ops, "nft_apply:vopnsense_failclosed");
    let release = pos(&ops, "nft_apply:vopnsense_boot_guard:remove");
    assert!(
        capture < topo && topo < guard && guard < route_guard && route_guard < release,
        "{ops:?}"
    );
    // HW-04: the route guard stays loaded after activation
    assert!(
        !ops.iter()
            .any(|o| o == "nft_apply:vopnsense_failclosed:remove"),
        "{ops:?}"
    );
    assert!(h.vm_running());
    assert!(h.links_up());
    // The start event can precede registration and the libvirt subscription.
    // The initial domain query must supply both observations on its own.
    for id in [
        vop_domain::capability::CapabilityId::Hypervisor,
        vop_domain::capability::CapabilityId::Vm,
    ] {
        let cap = h.ctx().state.capability(id).expect("registered");
        assert!(cap.is_fresh_verified(h.ctx().clock.now(), 0), "{cap:?}");
    }
    assert_eq!(
        h.fakes.provisioner.calls(),
        vec!["prepare_image", "prepare_disks", "bootstrap"]
    );
    let ctx = h.ctx();
    assert!(ctx.setup.read().activated);
    assert_ne!(ctx.state.snapshot().state, Shown::ConfigurationRequired);
    assert!(ctx.config_txn.applied().expect("applied").is_some());
    let (s, caps) = h.call("GET", "/network/host-captures", None).await;
    assert_eq!(s, 200);
    assert_eq!(caps["captures"].as_array().map(Vec::len), Some(1));
    let (s, vm) = h.call("GET", "/vm", None).await;
    assert_eq!(s, 200);
    assert_eq!(vm["state"], "running");
    assert!(
        h.until(10, |h| h.ctx().state.snapshot().state != Shown::Starting)
            .await
    );
    let (s, f) = h.call("GET", "/failure", None).await;
    assert_eq!(s, 200);
    assert_eq!(f["policy"], "fail_closed");
    assert!(f["active"].is_null());
    ctx.areas.lifecycle.stop();
}

#[tokio::test]
async fn activation_reports_a_squid_outage_without_rolling_back_the_failure_policy() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    h.fakes.guest.set_service(GuestServiceName::Squid, false);
    let op = h
        .activate(&dir.path().join("root"), valid_config())
        .await
        .expect("activate");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let note = op.message.as_deref().expect("activation warning");
    assert!(
        note.contains("inspection outage") && note.contains("fail-closed"),
        "{note}"
    );
    assert!(note.contains("proxy (Squid)"), "{note}");
    assert!(note.contains("no-inspection exclusions"), "{note}");
    assert!(note.contains("antivirus limits"), "{note}");
    assert!(!note.contains("links up") && !note.contains("boot guard released"));
    let step = op
        .steps
        .iter()
        .find(|s| s.name == "check recovery status")
        .expect("recovery step");
    assert_eq!(step.message.as_deref(), Some(note));
    assert!(h.ctx().setup.read().activated);
    assert!(
        h.ctx()
            .config_txn
            .applied()
            .expect("configuration")
            .is_some()
    );
    assert!(h.vm_running());
    assert!(!h.priv_ops().iter().any(|o| o == "restore_host_network"));
    assert!(
        h.until(3, |h| h.ctx().state.inputs().failure.is_some_and(|f| f
            .policy
            == vop_domain::policy::FailurePolicy::FailClosed))
            .await
    );
    h.ctx().areas.lifecycle.stop();
}

#[tokio::test]
async fn host_advisories_do_not_block_activation() {
    use vop_contracts::api::{HostAdvisory, HostAdvisoryLevel};
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    h.fakes.host.set_advisories(
        vec![
            HostAdvisory {
                id: "firewall.ufw".into(),
                level: HostAdvisoryLevel::Warning,
                req: "PRE-001, NET-009".into(),
                subject: Some("ufw.service".into()),
                message: "ufw drops input on the host".into(),
                remedy: Some("allow input on vop-mgmt".into()),
                ack_required: false,
            },
            HostAdvisory {
                id: "network.dual_managed".into(),
                level: HostAdvisoryLevel::Warning,
                req: "NET-002".into(),
                subject: Some("enp3s0".into()),
                message: "managed by both networkd and NetworkManager".into(),
                remedy: None,
                ack_required: false,
            },
            HostAdvisory {
                id: "storage.note".into(),
                level: HostAdvisoryLevel::Note,
                req: "PRE-001".into(),
                subject: None,
                message: "only a note".into(),
                remedy: None,
                ack_required: false,
            },
        ],
        vec!["live ruleset not readable".into()],
    );
    let op = h
        .activate(&dir.path().join("root"), valid_config())
        .await
        .expect("activate");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    // Both warnings stay on the "check prerequisites" step after the later
    // steps and the final message; notes are not repeated there.
    let step = op
        .steps
        .iter()
        .find(|s| s.name == "check prerequisites")
        .expect("step");
    assert_eq!(
        step.message.as_deref(),
        Some(
            "warnings: ufw.service: ufw drops input on the host; allow input on vop-mgmt \
             | enp3s0: managed by both networkd and NetworkManager"
        ),
        "{op:?}"
    );
    let (s, stored) = h.call("GET", &format!("/operations/{}", op.id), None).await;
    assert_eq!(s, 200);
    assert_eq!(stored["steps"][0]["name"], "check prerequisites");
    assert!(
        stored["steps"][0]["message"]
            .as_str()
            .is_some_and(|m| m.contains("ufw drops input") && m.contains("enp3s0")),
        "{stored}"
    );
    let (s, p) = h.call("GET", "/host/prerequisites", None).await;
    assert_eq!(s, 200);
    assert_eq!(p["advisories"][0]["id"], "firewall.ufw");
    assert_eq!(p["advisories"][0]["level"], "warning");
    assert_eq!(p["notes"][0], "live ruleset not readable");
    assert!(p["conditions"].as_array().is_some_and(Vec::is_empty));
    h.ctx().areas.lifecycle.stop();
}

#[tokio::test]
async fn plan_samples_access_for_its_own_roles_without_freezing_host_facts() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    let cfg = valid_config();
    let (id, hash) = h.planned_draft(cfg.clone()).await.expect("plan");
    let mut newer = cfg.clone();
    std::mem::swap(&mut newer.interfaces.wan, &mut newer.interfaces.lan);
    h.planned_draft(newer).await.expect("newer draft");
    h.fakes.host.set_advisories(
        vec![
            advisory("access.no_admin_path", HostAdvisoryLevel::Warning, true),
            advisory(
                "access.role_nic_default_route",
                HostAdvisoryLevel::Warning,
                false,
            ),
            advisory("access.oob_console", HostAdvisoryLevel::Note, false),
            advisory("firewall.ufw", HostAdvisoryLevel::Warning, false),
        ],
        vec![],
    );
    let path = format!("/config/drafts/{}/plan", id.0);
    let (status, plan) = h.call("POST", &path, None).await;
    assert_eq!(status, 200, "{plan}");
    assert_eq!(plan["plan_hash"], hash);
    assert_eq!(plan["host_access"].as_array().map(Vec::len), Some(2));
    assert_eq!(plan["host_access"][0]["ack_required"], true);
    assert_eq!(
        plan["host_access"][1]["id"],
        "access.role_nic_default_route"
    );
    assert_eq!(
        h.fakes.host.advisory_roles(),
        Some(vopnsensed::areas::lifecycle::support::roles(Some(&cfg)))
    );
    h.fakes.host.set_advisories(vec![], vec![]);
    let (_, refreshed) = h.call("POST", &path, None).await;
    assert_eq!(refreshed["host_access"], serde_json::json!([]));
    assert_eq!(refreshed["plan_hash"], hash);
    h.ctx().areas.lifecycle.stop();
}

#[tokio::test]
async fn dismissed_notice_leaves_the_exact_approval_pending_until_expiry_and_retry() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    h.runtime_root(&dir.path().join("root")).expect("root");
    let (draft, plan_hash) = h.planned_draft(valid_config()).await.expect("draft");
    // Conditions changed between review and activation.
    h.fakes.host.set_advisories(
        vec![advisory(
            "access.no_admin_path",
            HostAdvisoryLevel::Warning,
            true,
        )],
        vec![],
    );
    let (status, accepted) = h
        .call(
            "POST",
            "/setup/activate",
            Some(serde_json::json!({
                "draft": draft, "plan_hash": plan_hash, "confirmation": "ACTIVATE"
            })),
        )
        .await;
    assert_eq!(status, 202, "{accepted}");
    let id = h.ctx().setup.read().activation.expect("activation");
    assert!(
        h.until(3, |h| h
            .ctx()
            .ops
            .get(id)
            .expect("read")
            .is_some_and(|o| o.pending_approval_id.is_some()))
            .await
    );
    let approval = h.ctx().approvals.pending().pop().expect("decision");
    let notice = h
        .ctx()
        .attention
        .unacknowledged()
        .expect("notices")
        .pop()
        .expect("notice");
    let (status, _) = h
        .call("POST", &format!("/attention/{}/ack", notice.id), None)
        .await;
    assert_eq!(status, 200);
    let (_, running) = h.call("GET", &format!("/operations/{id}"), None).await;
    assert_eq!(running["pending_approval_id"], approval.id.to_string());
    assert!(
        running["message"]
            .as_str()
            .expect("message")
            .contains("Waiting for approval")
    );
    assert_eq!(h.ctx().approvals.pending().len(), 1);
    h.app.clock.advance_ms(301_000);
    let op = h.wait_op(&accepted).await.expect("expired");
    assert!(op.pending_approval_id.is_none());
    assert!(
        op.steps[1]
            .message
            .as_deref()
            .is_some_and(|m| m.contains("expired"))
    );
    assert!(!h.priv_ops().iter().any(|o| o == "capture_host_network"));
    assert!(!h.vm_running());
    assert!(
        h.until(2, |h| h.ctx().open_draft().expect("draft").is_some())
            .await
    );
    let retry = h.ctx().open_draft().expect("draft").expect("retry");
    assert_ne!(retry, draft);
    // Discard the volatile pointer just as a restart would.
    h.ctx().setup.write().activation = None;
    assert_eq!(
        h.ctx().setup_status().expect("reopened").activation,
        Some(id)
    );
    h.ctx().setup.write().activation = Some(id);
    let (status, _) = h
        .call("POST", &format!("/config/drafts/{}/discard", retry.0), None)
        .await;
    assert_eq!(status, 200);
    let fresh = h.ctx().setup_status().expect("reset");
    assert!(fresh.draft.is_none() && fresh.activation.is_none());
    assert!(vopnsensed::areas::lifecycle::support::host_check_config(h.ctx()).is_none());
    h.ctx().areas.lifecycle.stop();
}

#[tokio::test]
async fn host_administration_path_is_acknowledged_before_the_host_changes() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    h.fakes.host.set_advisories(
        vec![
            advisory("access.role_nic_session", HostAdvisoryLevel::Warning, true),
            advisory("access.oob_console", HostAdvisoryLevel::Note, false),
        ],
        vec![],
    );
    let d = decider(&h, true, 1);
    let op = h
        .activate(&dir.path().join("root"), valid_config())
        .await
        .expect("activate");
    let seen = d.await.expect("join");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(op.pending_approval_id.is_none());
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0]["kind"], "activation");
    assert_eq!(seen[0]["disruptive"], true, "typed APPROVE");
    assert!(
        seen[0]["summary"]
            .as_str()
            .is_some_and(|s| s.contains("administration access")),
        "{seen:?}"
    );
    let names: Vec<&str> = op.steps.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        &names[..3],
        [
            "check prerequisites",
            "host administration path",
            "hypervisor exclusivity"
        ]
    );
    assert_eq!(
        op.steps[1].message.as_deref(),
        Some(
            "acknowledged: enp1s0: access.role_nic_session on enp1s0; connect through another NIC"
        )
    );
    assert_eq!(
        h.fakes.host.advisory_roles().map(|r| r.len()),
        Some(2),
        "checked with the WAN and LAN roles being activated"
    );
    h.ctx().areas.lifecycle.stop();
}

#[tokio::test]
async fn denied_administration_path_aborts_with_nothing_changed() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    h.fakes.host.set_advisories(
        vec![advisory(
            "access.no_admin_path",
            HostAdvisoryLevel::Warning,
            true,
        )],
        vec![],
    );
    let d = decider(&h, false, 1);
    let op = h
        .activate(&dir.path().join("root"), valid_config())
        .await
        .expect("activate");
    assert_eq!(d.await.expect("join").len(), 1);
    assert_ne!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(
        op.message.as_deref().is_some_and(|m| m.contains("denied")),
        "{op:?}"
    );
    let ops = h.priv_ops();
    for untouched in [
        "capture_host_network",
        "shutdown_foreign_vm",
        "apply_host_topology",
    ] {
        assert!(!ops.iter().any(|o| o == untouched), "{untouched}: {ops:?}");
    }
    assert!(!h.vm_running());
    assert!(!h.ctx().setup.read().activated);
    h.ctx().areas.lifecycle.stop();
}

#[tokio::test]
async fn a_failed_bootstrap_names_the_host_firewall() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    let mut ufw = advisory("firewall.ufw", HostAdvisoryLevel::Warning, false);
    ufw.subject = Some("ufw".into());
    ufw.message = "ufw is enabled with default input policy DROP".into();
    ufw.remedy = Some("before activation: sudo ufw allow in on vopmgmt0".into());
    let mut forward = advisory("firewall.ufw_forward", HostAdvisoryLevel::Warning, false);
    forward.message = "ufw forward policy DROP".into();
    h.fakes.host.set_advisories(vec![forward, ufw], vec![]);
    h.fakes.provisioner.fail("bootstrap");
    let op = h
        .activate(&dir.path().join("root"), valid_config())
        .await
        .expect("activate");
    assert_ne!(op.state, OperationState::Succeeded, "{op:?}");
    let m = op.message.clone().unwrap_or_default();
    assert!(
        m.contains(
            "the host firewall may be dropping the guest's connections to the controller on \
             vopmgmt0: ufw: ufw is enabled with default input policy DROP; before activation: \
             sudo ufw allow in on vopmgmt0"
        ),
        "{m}"
    );
    assert!(!m.contains("forward policy"), "only the input path: {m}");
    h.ctx().areas.lifecycle.stop();
}

#[tokio::test]
async fn a_silent_guest_agent_after_the_bootstrap_names_the_host_firewall() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    h.ctx()
        .areas
        .lifecycle
        .set_tuning(vopnsensed::areas::lifecycle::Tuning {
            activation_health_timeout: Duration::from_millis(300),
            ..vopnsensed::areas::lifecycle::Tuning::fast()
        });
    let mut nft = advisory("firewall.nftables", HostAdvisoryLevel::Warning, false);
    nft.subject = Some("/etc/nftables.conf".into());
    nft.message = "the input chain drops by default".into();
    nft.remedy = Some("accept input on vopmgmt0".into());
    let mut flush = advisory("firewall.nftables_flush", HostAdvisoryLevel::Warning, false);
    flush.message = "nftables.service flushes the ruleset".into();
    h.fakes.host.set_advisories(vec![flush, nft], vec![]);
    // The bootstrap connects, but vop-guestd never answers.
    h.fakes.guest.set_health(None);
    let op = h
        .activate(&dir.path().join("root"), valid_config())
        .await
        .expect("activate");
    assert_ne!(op.state, OperationState::Succeeded, "{op:?}");
    let m = op.message.clone().unwrap_or_default();
    assert!(
        m.contains(
            "vop-guestd did not answer after the bootstrap; the host firewall may be dropping \
             the guest's connections to the controller on vopmgmt0: /etc/nftables.conf: the \
             input chain drops by default; accept input on vopmgmt0"
        ),
        "{m}"
    );
    assert!(!m.contains("flushes"), "only the input path: {m}");
    assert!(h.priv_ops().iter().any(|o| o == "restore_host_network"));
    h.ctx().areas.lifecycle.stop();
}

/// With a cached inventory, draft validation uses it (no NIC list, no new
/// inventory) and leaves out the error-severity issues of the host facts:
/// a LAN NIC missing from the inventory does not make the draft invalid.
#[tokio::test]
async fn draft_validation_uses_the_cached_inventory_and_leaves_errors_out() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    let cfg = valid_config();
    let mut nics = vopnsensed::areas::lifecycle::fakes::inventory_nics();
    nics[0].default_route = true;
    nics.truncate(1); // the LAN NIC is gone from the host
    h.fakes.host.set_nics(nics);
    let (s, _) = h.call("GET", "/host/inventory", None).await;
    assert_eq!(s, 200);
    assert_eq!(h.fakes.host.inventories(), 1);
    // The host changes afterwards; validation keeps to the cached facts.
    h.fakes
        .host
        .set_nics(vopnsensed::areas::lifecycle::fakes::inventory_nics());
    let draft = h
        .ctx()
        .config_txn
        .create_draft(
            &vopnsensed::testkit::operator(),
            vop_contracts::api::CreateDraft {
                config: Some(cfg.clone()),
                ..Default::default()
            },
        )
        .expect("draft");
    // The host facts alone give an error for the missing LAN NIC.
    let cached = vopnsensed::areas::lifecycle::fakes::inventory_nics()
        .into_iter()
        .take(1)
        .map(|mut n| {
            n.default_route = true;
            n
        })
        .collect::<Vec<_>>();
    assert!(
        vop_network::validate::validate_network(&cfg, &cached)
            .iter()
            .any(
                |i| i.severity == vop_domain::validation::IssueSeverity::Error
                    && i.path == "interfaces.lan"
            ),
        "the fixture must produce an error to filter"
    );
    let (s, r) = h
        .call(
            "POST",
            &format!("/config/drafts/{}/validate", draft.id.0),
            None,
        )
        .await;
    assert_eq!(s, 200, "{r}");
    assert_eq!(r["valid"], true, "{r}");
    let issues = r["issues"].as_array().cloned().unwrap_or_default();
    assert!(
        issues.iter().all(|i| i["severity"] == "warning"),
        "errors are left out: {r}"
    );
    assert!(
        issues.iter().any(|i| i["path"] == "interfaces.wan"
            && i["message"]
                .as_str()
                .is_some_and(|m| m.contains("default route"))),
        "the cached WAN facts: {r}"
    );
    assert!(!issues.iter().any(|i| i["path"] == "interfaces.lan"), "{r}");
    assert_eq!(h.fakes.host.nic_lists(), 0, "no NIC list with a cache");
    assert_eq!(h.fakes.host.inventories(), 1, "no new inventory");
    h.ctx().areas.lifecycle.stop();
}

#[tokio::test]
async fn draft_validation_adds_host_warnings_without_changing_validity() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    let cfg = valid_config();
    let mut nics = vopnsensed::areas::lifecycle::fakes::inventory_nics();
    nics[0].addresses = vec!["192.168.7.204/24".into()];
    nics[0].default_route = true;
    nics[0].nm_state = Some("connected".into());
    nics[0].nm_connection = Some("netplan-enp1s0".into());
    nics[1].networkd_file = Some("/etc/systemd/network/00-lan.network".into());
    h.fakes.host.set_nics(nics);
    let draft = h
        .ctx()
        .config_txn
        .create_draft(
            &vopnsensed::testkit::operator(),
            vop_contracts::api::CreateDraft {
                config: Some(cfg),
                ..Default::default()
            },
        )
        .expect("draft");
    let (s, r) = h
        .call(
            "POST",
            &format!("/config/drafts/{}/validate", draft.id.0),
            None,
        )
        .await;
    assert_eq!(s, 200, "{r}");
    assert_eq!(r["valid"], true, "warnings never change validity: {r}");
    let issues: Vec<(String, String, String)> = r["issues"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|i| {
            (
                i["path"].as_str().unwrap_or_default().to_owned(),
                i["req"].as_str().unwrap_or_default().to_owned(),
                i["message"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    let has = |path: &str, req: &str, text: &str| {
        issues
            .iter()
            .any(|(p, q, m)| p == path && q == req && m.contains(text))
    };
    assert!(
        has("interfaces.wan", "NET-010", "default route"),
        "{issues:#?}"
    );
    assert!(
        has("interfaces.wan", "NET-001", "netplan-enp1s0"),
        "{issues:#?}"
    );
    assert!(
        has("interfaces.lan", "NET-001", "00-lan.network"),
        "{issues:#?}"
    );
    assert!(
        r["issues"]
            .as_array()
            .is_some_and(|l| l.iter().all(|i| i["severity"] == "warning")),
        "{r}"
    );
    assert_eq!(h.fakes.host.nic_lists(), 1, "the cheap NIC list");
    assert_eq!(h.fakes.host.inventories(), 0, "no full inventory");
    // The draft keeps only its own issues.
    let stored = h.ctx().config_txn.draft(draft.id).expect("draft");
    assert!(stored.issues.is_empty(), "{:?}", stored.issues);
    h.ctx().areas.lifecycle.stop();
}

/// Deactivate-and-restore keeps the applied revision. A re-activation
/// whose draft moves WAN and LAN previews and records the host warnings
/// for the draft's roles, asks for the administration path once (its own
/// step), and its configuration apply, which has the kept revision as the
/// previous configuration, does not ask again after the topology step has
/// moved the NICs.
#[tokio::test]
async fn reactivation_with_new_roles_checks_the_administration_path_once() {
    use std::sync::Arc;
    use vopnsensed::areas::config_security::{apply_pipeline, testing::RecordingPorts};
    use vopnsensed::areas::lifecycle::support::roles;
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    let ports = Arc::new(RecordingPorts::default());
    h.ctx().areas.config_security.set_ports(ports.clone());
    h.ctx().config_txn.set_pipeline(apply_pipeline(h.ctx()));
    let root = dir.path().join("root");
    let first = valid_config();
    let op = h.activate(&root, first.clone()).await.expect("activate");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let (s, body) = h
        .call(
            "POST",
            "/network/deactivate-restore",
            Some(serde_json::json!({"confirmation": "DEACTIVATE"})),
        )
        .await;
    assert_eq!(s, 202, "{body}");
    let op = h.wait_op(&body).await.expect("deactivate");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(!h.ctx().setup.read().activated);
    assert!(h.ctx().state.inputs().operator_stopped.is_some());
    assert!(
        h.ctx().config_txn.applied().expect("applied").is_some(),
        "the revision stays applied"
    );

    // The wizard's new draft swaps the role NICs: the review step's host
    // warnings use its roles, not those of the kept revision.
    let mut moved = first.clone();
    std::mem::swap(&mut moved.interfaces.wan, &mut moved.interfaces.lan);
    assert_ne!(roles(Some(&moved)), roles(Some(&first)));
    let (draft, plan_hash) = h.planned_draft(moved.clone()).await.expect("draft");
    let (s, _) = h.call("GET", "/host/prerequisites", None).await;
    assert_eq!(s, 200);
    assert_eq!(h.fakes.host.advisory_roles(), Some(roles(Some(&moved))));

    h.fakes.host.set_advisories(
        vec![advisory(
            "access.no_admin_path",
            HostAdvisoryLevel::Warning,
            true,
        )],
        vec![],
    );
    ports.reset();
    let checked_before = h.fakes.host.advisory_role_calls().len();
    let d = decider(&h, true, 1);
    let (s, body) = h
        .call(
            "POST",
            "/setup/activate",
            Some(serde_json::json!({
                "draft": draft, "plan_hash": plan_hash, "confirmation": "ACTIVATE"
            })),
        )
        .await;
    assert_eq!(s, 202, "{body}");
    let op = h.wait_op(&body).await.expect("re-activation");
    let seen = d.await.expect("join");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(h.ctx().state.inputs().operator_stopped.is_none());
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0]["kind"], "activation");
    let (_, approvals) = h.call("GET", "/approvals", None).await;
    assert!(
        approvals["approvals"]
            .as_array()
            .is_some_and(|a| a.iter().all(|x| !x["decision"].is_null())),
        "no second acknowledgement pending: {approvals}"
    );
    let calls = ports.calls();
    assert!(
        calls.iter().any(|c| c == "host-topology"),
        "the configuration apply ran with the pipeline: {calls:?}"
    );
    assert!(
        !calls.iter().any(|c| c == "host-admin-path"),
        "the activation's apply asks no second time: {calls:?}"
    );
    let checked = h.fakes.host.advisory_role_calls().split_off(checked_before);
    assert!(!checked.is_empty());
    assert!(
        checked.iter().all(|r| *r == roles(Some(&moved))),
        "every host check of the re-activation uses the activated roles: {checked:?}"
    );
    let step = op
        .steps
        .iter()
        .find(|s| s.name == "check prerequisites")
        .expect("step");
    assert!(
        step.message
            .as_deref()
            .is_some_and(|m| m.contains("access.no_admin_path")),
        "{op:?}"
    );

    // Once activated, a configuration apply that moves the roles back has
    // its own acknowledgement step again.
    assert!(h.ctx().setup.read().activated);
    ports.reset();
    let (draft, plan_hash) = h.planned_draft(first).await.expect("draft");
    let txn = &h.ctx().config_txn;
    let actor = vopnsensed::testkit::operator();
    txn.approve(
        &actor,
        draft,
        &vop_contracts::api::ApproveDraft {
            plan_hash: plan_hash.clone(),
            confirmation: Some(vopnsensed::confirm::APPLY.to_owned()),
        },
    )
    .expect("approve");
    let id = txn
        .apply(
            &actor,
            vopnsensed::ops::Origin::Gui,
            draft,
            &vop_contracts::api::ApplyDraft { plan_hash },
        )
        .await
        .expect("apply");
    let op = h.ctx().ops.wait(id).await.expect("apply op");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert_eq!(
        ports.calls().first().map(String::as_str),
        Some("host-admin-path"),
        "{:?}",
        ports.calls()
    );
    h.ctx().areas.lifecycle.stop();
}

#[tokio::test]
async fn activation_rollback_on_bootstrap_failure() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    startup::run(h.ctx().clone()).await;
    h.fakes.provisioner.fail("bootstrap");
    let op = h
        .activate(&dir.path().join("root"), valid_config())
        .await
        .expect("activate");
    assert_ne!(op.state, OperationState::Succeeded);
    assert!(
        matches!(
            op.state,
            OperationState::RolledBack | OperationState::Failed
        ),
        "{op:?}"
    );
    let ops = h.priv_ops();
    let topo = pos(&ops, "apply_host_topology");
    let guard = pos(&ops, "nft_apply:vopnsense_boot_guard");
    let route_guard = pos(&ops, "nft_apply:vopnsense_failclosed");
    let route_guard_off = pos(&ops, "nft_apply:vopnsense_failclosed:remove");
    let guard_off = pos(&ops, "nft_apply:vopnsense_boot_guard:remove");
    assert!(
        ops.iter().any(|o| o == "restore_host_network"),
        "{op:?} {ops:?}"
    );
    let restore = pos(&ops, "restore_host_network");
    // undo in reverse order; the route guard goes with the topology's undo,
    // only after the host network is restored (HW-04)
    assert!(
        topo < guard
            && guard < route_guard
            && route_guard < guard_off
            && guard_off < restore
            && restore < route_guard_off,
        "undo in reverse order: {ops:?}"
    );
    assert!(!h.vm_running(), "VM stopped by the rollback");
    assert!(!h.links_up());
    assert!(!h.ctx().setup.read().activated);
    assert_eq!(h.ctx().state.snapshot().state, Shown::ConfigurationRequired);
    let ctx = h.ctx();
    let retry = ctx
        .setup_status()
        .expect("setup")
        .draft
        .expect("editable retry");
    let draft = ctx.config_txn.draft(retry).expect("retry");
    assert_eq!(draft.status, vop_contracts::api::RevisionStatus::Draft);
    assert_eq!(draft.config.interfaces, valid_config().interfaces);
    assert!(
        ctx.config_txn
            .validate(retry)
            .expect("validate retry")
            .valid
    );
    assert!(
        h.ctx().config_txn.applied().expect("applied").is_none(),
        "configuration not applied"
    );
    h.ctx().areas.lifecycle.stop();
}

/// A management network left by an earlier activation with other addresses
/// is replaced; it made every later activation fail at "define VM".
#[tokio::test]
async fn activation_replaces_a_stale_management_network() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    let mut old = valid_config();
    old.mgmt.v4 = "10.99.98.0/30".parse().expect("net");
    old.mgmt.host4 = "10.99.98.1".parse().expect("host");
    old.mgmt.guest4 = "10.99.98.2".parse().expect("guest");
    let spec = vop_virt::domain_xml::MgmtNetworkSpec::from_mgmt_cfg(&old.mgmt).expect("spec");
    vop_virt::hypervisor::ensure_mgmt_network(h.app.hypervisor.as_ref(), &spec)
        .await
        .expect("old network");
    let op = h
        .activate(&dir.path().join("root"), valid_config())
        .await
        .expect("activate");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let want =
        vop_virt::domain_xml::MgmtNetworkSpec::from_mgmt_cfg(&valid_config().mgmt).expect("spec");
    vop_virt::hypervisor::ensure_mgmt_network(h.app.hypervisor.as_ref(), &want)
        .await
        .expect("the approved addresses are in place");
    h.ctx().areas.lifecycle.stop();
}

#[tokio::test]
async fn activation_stops_if_helper_does_not_confirm_the_backup() {
    use vop_contracts::privileged::PrivOutput;
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    h.app.privileged.script(
        "capture_host_network",
        Ok(PrivOutput::Done {
            message: "ok".into(),
        }),
    );
    let op = h
        .activate(&dir.path().join("root"), valid_config())
        .await
        .expect("activate");
    assert_ne!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(
        op.message
            .as_deref()
            .is_some_and(|m| m.contains("did not confirm"))
    );
    assert!(!h.priv_ops().iter().any(|op| op == "apply_host_topology"));
    let (_, caps) = h.call("GET", "/network/host-captures", None).await;
    assert_eq!(caps["captures"], serde_json::json!([]));
    h.ctx().areas.lifecycle.stop();
}

/// HW-04: when the host network cannot be restored, the rollback keeps
/// the route guard (live and persisted): the bridges may still exist.
#[tokio::test]
async fn failed_restore_keeps_the_route_guard() {
    use vop_contracts::privileged::{PrivErrorCode, PrivOp};
    use vopnsensed::privileged_client::PrivError;
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    h.fakes.provisioner.fail("bootstrap");
    let restore = PrivOp::RestoreHostNetwork {
        capture_id: String::new(),
    }
    .name();
    h.app.privileged.script(
        restore,
        Err(PrivError::Refused {
            code: PrivErrorCode::ExecutionFailed,
            message: "netplan generate failed".into(),
        }),
    );
    let op = h
        .activate(&dir.path().join("root"), valid_config())
        .await
        .expect("activate");
    assert_ne!(op.state, OperationState::Succeeded, "{op:?}");
    let ops = h.priv_ops();
    assert!(ops.iter().any(|o| o == "restore_host_network"), "{ops:?}");
    assert!(
        ops.iter().any(|o| o == "nft_apply:vopnsense_failclosed")
            && !ops
                .iter()
                .any(|o| o == "nft_apply:vopnsense_failclosed:remove"),
        "the route guard stays when the restore failed: {ops:?}"
    );
    assert!(!h.vm_running());
    // The first apply never happened. A local operator can still retry
    // recovery after a restart, even with no role NICs in the inventory.
    assert!(h.ctx().config_txn.applied().expect("applied").is_none());
    h.forget_process_state();
    h.fakes.host.set_nics(Vec::new());
    let (s, body) = h
        .call(
            "POST",
            "/network/deactivate-restore",
            Some(serde_json::json!({"confirmation": "DEACTIVATE"})),
        )
        .await;
    assert_eq!(s, 202, "{body}");
    let retry = h.wait_op(&body).await.expect("manual restore");
    assert_eq!(retry.state, OperationState::Succeeded, "{retry:?}");
    let retry_ops = h.priv_ops().split_off(ops.len());
    assert!(!retry_ops.iter().any(|o| o == "fallback_deactivate"));
    assert!(pos(&retry_ops, "validate_host_capture") < pos(&retry_ops, "restore_host_network"));
    assert!(
        pos(&retry_ops, "restore_host_network")
            < pos(&retry_ops, "nft_apply:vopnsense_failclosed:remove")
    );
    h.ctx().areas.lifecycle.stop();
}

/// The helper's topology result (bridge netfilter keys turned off, the
/// HW-05 NetworkManager and address warnings) is kept on the activation's
/// topology step (`steps[].message`).
#[tokio::test]
async fn topology_warnings_are_kept_on_the_activation_step() {
    use vop_contracts::privileged::PrivOutput;
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    let msg = "host topology applied; bridge netfilter turned off (net.bridge.bridge-nf-call-iptables=0) (warnings: enp1s0 still carries 192.168.7.204/24 from before activation)";
    h.app.privileged.script(
        "apply_host_topology",
        Ok(PrivOutput::Done {
            message: msg.into(),
        }),
    );
    let op = h
        .activate(&dir.path().join("root"), valid_config())
        .await
        .expect("activate");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let step = op
        .steps
        .iter()
        .find(|s| s.name == "apply host bridge topology")
        .expect("topology step");
    assert_eq!(step.message.as_deref(), Some(msg), "{op:?}");
    h.ctx().areas.lifecycle.stop();
}

/// HW-04: a route guard that cannot be loaded fails the boot guard step;
/// the step takes its boot guard back (a failed step is not undone) and
/// the topology is restored.
#[tokio::test]
async fn activation_fails_when_the_route_guard_cannot_be_loaded() {
    use vop_contracts::privileged::{PrivErrorCode, PrivOp, PrivOutput};
    use vopnsensed::privileged_client::PrivError;
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    let nft = PrivOp::NftApply {
        table: String::new(),
        ruleset: String::new(),
    }
    .name();
    h.app.privileged.script(
        nft,
        Ok(PrivOutput::Done {
            message: "boot guard applied".into(),
        }),
    );
    h.app.privileged.script(
        nft,
        Err(PrivError::Refused {
            code: PrivErrorCode::ExecutionFailed,
            message: "nft: syntax error".into(),
        }),
    );
    let op = h
        .activate(&dir.path().join("root"), valid_config())
        .await
        .expect("activate");
    assert_ne!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(
        op.message
            .as_deref()
            .is_some_and(|m| m.contains("route guard")),
        "{op:?}"
    );
    let ops = h.priv_ops();
    let guard = pos(&ops, "nft_apply:vopnsense_boot_guard");
    let route_guard = pos(&ops, "nft_apply:vopnsense_failclosed");
    let guard_off = pos(&ops, "nft_apply:vopnsense_boot_guard:remove");
    let restore = pos(&ops, "restore_host_network");
    assert!(
        guard < route_guard && route_guard < guard_off && guard_off < restore,
        "{ops:?}"
    );
    // the failed step is not undone; the topology's undo removes the (never
    // loaded) route guard only after the restore, which is a no-op
    let route_guard_off = pos(&ops, "nft_apply:vopnsense_failclosed:remove");
    assert!(restore < route_guard_off, "{ops:?}");
    assert!(!h.vm_running());
    assert!(!h.ctx().setup.read().activated);
    h.ctx().areas.lifecycle.stop();
}

#[tokio::test]
async fn activation_refuses_another_dhcp_server_before_changing_the_host() {
    use vop_contracts::privileged::{DhcpFamily, DhcpOffer, DhcpProbeOutcome, PrivOutput};
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path(), Mode::Normal)
        .await
        .expect("harness");
    let cfg = valid_config();
    let targets = vop_network::rogue_dhcp::probe_targets(None, &cfg);
    let mut results: Vec<DhcpProbeOutcome> = targets
        .iter()
        .map(|t| DhcpProbeOutcome {
            vlan: t.vlan,
            families: t.families.clone(),
            completed: true,
            offers: Vec::new(),
            error: None,
        })
        .collect();
    results[0].offers.push(DhcpOffer {
        family: DhcpFamily::V4,
        server: "192.168.1.254".parse().expect("ip"),
        server_mac: Some("00:11:22:33:44:55".parse().expect("mac")),
    });
    h.app
        .privileged
        .script("dhcp_probe", Ok(PrivOutput::DhcpProbe { results }));
    let op = h
        .activate(&dir.path().join("root"), cfg)
        .await
        .expect("activate");
    assert_ne!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(
        op.message
            .as_deref()
            .is_some_and(|m| m.contains("another DHCP server answers")),
        "{op:?}"
    );
    let ops = h.priv_ops();
    assert_eq!(pos(&ops, "dhcp_probe"), 0, "{ops:?}");
    for untouched in ["capture_host_network", "apply_host_topology"] {
        assert!(!ops.iter().any(|o| o == untouched), "{untouched}: {ops:?}");
    }
    assert!(!h.vm_running());
    assert!(
        h.ctx()
            .state
            .alarms()
            .iter()
            .any(|a| a.is_active() && a.code == vop_network::rogue_dhcp::ROGUE_DHCP_ALARM)
    );
    h.ctx().areas.lifecycle.stop();
}
