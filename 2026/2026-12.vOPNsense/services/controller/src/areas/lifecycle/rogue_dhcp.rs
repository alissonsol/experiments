//! Requirements: NET-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 424eb2ee-739d-455e-85af-34b73be63af3
//!
//! Rogue DHCP gate of the controller (design 12.3): before a network's
//! DHCPv4 or DHCPv6 server goes from off to on, the privileged helper
//! probes that segment on the physical LAN NIC (`PrivOp::DhcpProbe`, see
//! `vop_network::rogue_dhcp`). A foreign DHCP server raises the critical
//! `rogue-dhcp-server` alarm and refuses the change; an incomplete probe
//! refuses it too (fail closed). Running the operation again (after the
//! other server was removed) probes again, which is the operator's
//! confirmation; a clean probe clears the alarm.
//!
//! Called by activation before the host network changes and by every
//! configuration apply before anything is written
//! (`ApplyPorts::rogue_dhcp_check`).

use super::support;
use crate::app::AppState;
use vop_contracts::privileged::{PrivOp, PrivOutput};
use vop_domain::alarm::AlarmSeverity;
use vop_domain::config::DesiredConfig;
use vop_domain::security::Component;
use vop_network::rogue_dhcp::{
    OwnServers, PROBE_LISTEN_MS, ROGUE_DHCP_ALARM, evaluate, probe_specs, probe_targets,
    results_from,
};

/// Runs the gate for the change `applied` → `next` on `lan_nic`. `Ok`
/// carries the operator message; `Err` the refusal.
pub async fn check(
    ctx: &AppState,
    applied: Option<&DesiredConfig>,
    next: &DesiredConfig,
    lan_nic: &str,
) -> Result<String, String> {
    let targets = probe_targets(applied, next);
    if targets.is_empty() {
        return Ok("no network switches its DHCP server on; no rogue DHCP probe needed".into());
    }
    let op = PrivOp::DhcpProbe {
        nic: lan_nic.to_owned(),
        probes: probe_specs(&targets),
        listen_ms: PROBE_LISTEN_MS,
    };
    let outcomes = match support::priv_call(ctx, op).await {
        Ok(PrivOutput::DhcpProbe { results }) => results,
        Ok(other) => {
            return Err(format!(
                "the rogue DHCP probe returned an unexpected answer ({other:?}); DHCP is not enabled"
            ));
        }
        Err(e) => {
            return Err(format!(
                "the rogue DHCP probe on {lan_nic} failed: {e}; DHCP is not enabled"
            ));
        }
    };
    let now = ctx.clock.now();
    let results = results_from(&targets, &outcomes, now);
    // The probe leaves through the physical NIC only: the appliance's own
    // guest never receives it, so every answer is foreign.
    let decision = evaluate(&targets, &results, &OwnServers::default());
    if !decision.blocked.is_empty() {
        let message = decision
            .blocked
            .iter()
            .map(|b| b.to_alarm(now).message)
            .collect::<Vec<_>>()
            .join("; ");
        ctx.state.raise_alarm(
            ROGUE_DHCP_ALARM,
            AlarmSeverity::Critical,
            Component::Controller,
            &message,
        );
    }
    if let Some(refusal) = decision.refusal() {
        let detail: Vec<String> = outcomes
            .iter()
            .filter_map(|o| o.error.as_ref())
            .cloned()
            .collect();
        return Err(if detail.is_empty() {
            refusal
        } else {
            format!("{refusal} (probe: {})", detail.join("; "))
        });
    }
    ctx.state.clear_alarm(ROGUE_DHCP_ALARM);
    Ok(format!(
        "no other DHCP server answers on {}",
        decision.allowed.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::AppContext;
    use crate::privileged_client::{FakePrivileged, PrivError};
    use std::sync::Arc;
    use vop_contracts::privileged::{DhcpFamily, DhcpOffer, DhcpProbeOutcome, PrivErrorCode};

    fn app(dir: &std::path::Path) -> (crate::app::FakeApp, Arc<FakePrivileged>) {
        let app = AppContext::fake(dir).expect("fake");
        let fake = app.privileged.clone();
        (app, fake)
    }

    fn outcome(vlan: Option<u16>, completed: bool, offers: Vec<DhcpOffer>) -> DhcpProbeOutcome {
        DhcpProbeOutcome {
            vlan,
            families: [DhcpFamily::V4, DhcpFamily::V6].into(),
            completed,
            offers,
            error: (!completed).then(|| "recvfrom: network is down".to_owned()),
        }
    }

    fn active(ctx: &AppState) -> bool {
        ctx.state
            .alarms()
            .iter()
            .any(|a| a.is_active() && a.code == ROGUE_DHCP_ALARM)
    }

    #[tokio::test]
    async fn gate_probes_only_networks_switching_dhcp_on() {
        let dir = tempfile::tempdir().expect("tmp");
        let (app, fake) = app(dir.path());
        let ctx = &app.ctx;
        let cfg = crate::testkit::valid_config();
        let targets = probe_targets(None, &cfg);
        assert!(!targets.is_empty());
        // unchanged DHCP: no probe at all
        let m = check(ctx, Some(&cfg), &cfg, "enp2s0").await.expect("ok");
        assert!(m.contains("no rogue DHCP probe needed"), "{m}");
        assert!(fake.requests().is_empty());
        // a quiet network (the fake's default answer)
        let m = check(ctx, None, &cfg, "enp2s0").await.expect("ok");
        assert!(m.contains("no other DHCP server answers on"), "{m}");
        let reqs = fake.requests();
        assert_eq!(reqs.len(), 1);
        let PrivOp::DhcpProbe {
            nic,
            probes,
            listen_ms,
        } = &reqs[0].op
        else {
            panic!("{:?}", reqs[0].op);
        };
        assert_eq!(nic, "enp2s0");
        assert_eq!(*listen_ms, PROBE_LISTEN_MS);
        assert_eq!(probes.len(), targets.len());
        assert!(reqs[0].approval.is_none(), "read-only, no approval");
        // the old router still answers on the first network
        let router = DhcpOffer {
            family: DhcpFamily::V4,
            server: "192.168.1.254".parse().expect("ip"),
            server_mac: Some("00:11:22:33:44:55".parse().expect("mac")),
        };
        let mut results: Vec<DhcpProbeOutcome> = probes
            .iter()
            .map(|p| outcome(p.vlan, true, Vec::new()))
            .collect();
        results[0].offers.push(router);
        fake.script("dhcp_probe", Ok(PrivOutput::DhcpProbe { results }));
        let e = check(ctx, None, &cfg, "enp2s0").await.expect_err("refused");
        assert!(e.contains("another DHCP server answers on"), "{e}");
        assert!(e.contains("192.168.1.254"), "{e}");
        assert!(active(ctx));
        let alarm = ctx
            .state
            .alarms()
            .into_iter()
            .find(|a| a.code == ROGUE_DHCP_ALARM)
            .expect("alarm");
        assert_eq!(alarm.severity, AlarmSeverity::Critical);
        assert!(
            alarm.message.contains("00:11:22:33:44:55"),
            "{}",
            alarm.message
        );
        // removed: the next run probes again and clears the alarm
        check(ctx, None, &cfg, "enp2s0").await.expect("ok");
        assert!(!active(ctx));
    }

    #[tokio::test]
    async fn incomplete_or_failed_probes_fail_closed() {
        let dir = tempfile::tempdir().expect("tmp");
        let (app, fake) = app(dir.path());
        let ctx = &app.ctx;
        let cfg = crate::testkit::valid_config();
        let targets = probe_targets(None, &cfg);
        let results: Vec<DhcpProbeOutcome> = targets
            .iter()
            .map(|t| outcome(t.vlan, false, Vec::new()))
            .collect();
        fake.script("dhcp_probe", Ok(PrivOutput::DhcpProbe { results }));
        let e = check(ctx, None, &cfg, "enp2s0").await.expect_err("refused");
        assert!(e.contains("did not complete"), "{e}");
        assert!(e.contains("network is down"), "{e}");
        assert!(!active(ctx), "no foreign server seen: no alarm");
        fake.script(
            "dhcp_probe",
            Err(PrivError::Refused {
                code: PrivErrorCode::InvalidArgument,
                message: "bad nic".into(),
            }),
        );
        let e = check(ctx, None, &cfg, "enp2s0").await.expect_err("refused");
        assert!(
            e.contains("failed") && e.contains("DHCP is not enabled"),
            "{e}"
        );
        fake.script(
            "dhcp_probe",
            Ok(PrivOutput::Done {
                message: "x".into(),
            }),
        );
        let e = check(ctx, None, &cfg, "enp2s0").await.expect_err("refused");
        assert!(e.contains("unexpected answer"), "{e}");
    }
}
