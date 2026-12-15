//! Requirements: APP-003, CERT-004, QUAL-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 426c3a30-2dcc-4fb2-90fa-4034a63098e4
//!
//! Controller ↔ guest agent contract over real mTLS: the controller's
//! production `GuestLink` (client certificate from the provisioned
//! management material) talks to the real `vop-guestd` library server.
//! Health decodes into the shared contract type, an alias update reaches
//! pf through the agent's command runner, and the agent refuses clients
//! without a certificate or with a certificate from another CA.

use reqwest::Method;
use std::time::Duration;
use vop_contracts::guest::{AliasUpdate, GuestHealth};
use vop_guestd::sys::CmdOutput;
use vop_itest::guestd::MtlsMaterial;
use vop_itest::realguest::RealGuestd;
use vopnsensed::guest::GuestLink;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn controller_link_against_the_real_agent() {
    let material = MtlsMaterial::generate().expect("material");
    let agent = RealGuestd::start(&material).await.expect("agent");
    let link = GuestLink::new();
    material.connect(&link, agent.addr.port()).expect("connect");
    assert!(link.is_connected());

    // Health through the typed client and through the generic call path.
    let typed = link
        .client()
        .expect("client")
        .health()
        .await
        .expect("health");
    let raw = link
        .call_json(Method::GET, "v1/health", None)
        .await
        .expect("raw health");
    let decoded: GuestHealth = serde_json::from_value(raw).expect("contract type");
    assert_eq!(decoded.services.len(), typed.services.len());

    // An alias update is applied through pfctl (fake runner, scripted
    // like the guest's pf: an empty table that is then replaced).
    agent.runner.on(
        &["/sbin/pfctl", "-t", "vop_itest", "-T", "show"],
        CmdOutput::ok(""),
    );
    agent.runner.on(
        &["/sbin/pfctl", "-t", "vop_itest", "-T", "replace"],
        CmdOutput::ok(""),
    );
    let update = AliasUpdate {
        name: "vop_itest".into(),
        entries: vec!["192.168.20.7/32".parse().expect("net")],
        persist: false,
        kill_removed_states: false,
    };
    link.client()
        .expect("client")
        .put_alias(&update)
        .await
        .expect("alias");
    let lines = agent.runner.call_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("pfctl") && l.contains("vop_itest") && l.contains("replace")),
        "{lines:?}"
    );
    // Invalid names are refused by the agent (contract validation).
    let bad = serde_json::json!({"name": "lan", "entries": [], "persist": false, "kill_removed_states": false});
    let e = link
        .call_json(Method::PUT, "v1/aliases/lan", Some(&bad))
        .await
        .expect_err("refused");
    assert!(
        e.to_string().contains("400") || e.to_string().contains("422"),
        "{e}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_refuses_clients_without_the_management_certificate() {
    let material = MtlsMaterial::generate().expect("material");
    let agent = RealGuestd::start(&material).await.expect("agent");
    let url = format!("https://127.0.0.1:{}/v1/health", agent.addr.port());
    let ca = reqwest::Certificate::from_pem(material.ca_pem.as_bytes()).expect("ca");

    // No client certificate: the TLS handshake is refused.
    let anonymous = reqwest::Client::builder()
        .add_root_certificate(ca.clone())
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");
    assert!(
        anonymous.get(&url).send().await.is_err(),
        "anonymous client accepted"
    );

    // A certificate from another management CA is refused as well.
    let foreign = MtlsMaterial::generate().expect("other material");
    let other = GuestLink::new();
    other
        .connect_mtls(
            std::net::IpAddr::from([127, 0, 0, 1]),
            agent.addr.port(),
            &material.ca_pem,
            &foreign.client_cert_pem,
            &foreign.client_key_pem,
        )
        .expect("configure");
    assert!(
        other
            .call_json(Method::GET, "v1/health", None)
            .await
            .is_err()
    );

    // The right certificate is accepted.
    let link = GuestLink::new();
    material.connect(&link, agent.addr.port()).expect("connect");
    assert!(link.call_json(Method::GET, "v1/health", None).await.is_ok());
}
