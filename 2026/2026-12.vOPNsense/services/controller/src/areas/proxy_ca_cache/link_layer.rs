//! Requirements: PRX-003, PRX-006, PRX-007
//!
//! Pushes the link-layer classification of enrolled clients to the guest
//! (design 15.3; `vop_proxy::classification::ether`, guest endpoint
//! `PUT /v1/pf/link-layer`) whenever enrollment, the applied configuration
//! or the failure state changes it. It runs with every refresh of the
//! enrolled tables ([`super::clients::refresh_tables`]):
//!
//! * a change that only removes enrolled MACs is pushed *before* the
//!   address tables, so a de-enrolled client's addresses are never
//!   rejected as "unlearned" in between; any other change is pushed
//!   *after* them, so a newly enrolled client's learned addresses are in
//!   `vop_enrolled4/6` before its MAC is tagged;
//! * nothing is tagged while interception is not active (exclusion policy
//!   not approved, interception stopped under fail-open): those clients
//!   are routed directly (PRX-007 "active FAIL policy");
//! * while recovery owns the enrolled tables, pushes are held back like
//!   the table pushes;
//! * a failed or ineffective push keeps the policy dirty (retried on the
//!   next refresh) and raises the [`ALARM`] warning, cleared by the next
//!   effective push.

use super::{applied_or_default, store};
use crate::app::AppState;
use crate::guest::GuestError;
use reqwest::Method;
use vop_contracts::errors::ApiError;
use vop_contracts::pfrules::ether::{LINK_LAYER_PATH, LinkLayerPolicy, LinkLayerStatus};
use vop_domain::alarm::AlarmSeverity;
use vop_domain::config::DesiredConfig;
use vop_domain::enrollment::{Client, ClientBinding};
use vop_domain::policy::FailurePolicy;
use vop_domain::security::Component;
use vop_proxy::classification::ether::{LinkLayerInputs, link_layer_policy};

/// Alarm raised while the link-layer classification is not effective.
pub const ALARM: &str = "link-layer-classification";

/// Push state of the link-layer policy.
#[derive(Debug, Default)]
pub struct LinkLayerSync {
    /// Last policy the guest applied effectively.
    pub pushed: Option<LinkLayerPolicy>,
    /// A push failed or was deferred; push again.
    pub dirty: bool,
}

/// When [`sync`] runs relative to the address-table push.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Before the tables: only changes that remove enrolled MACs.
    BeforeTables,
    /// After the tables: every change.
    AfterTables,
}

/// Inputs of the policy: interception is active once the exclusion
/// policy is approved (PRX-005), unless it is stopped under fail-open.
pub fn inputs(cfg: &DesiredConfig, stopped: Option<FailurePolicy>) -> LinkLayerInputs {
    LinkLayerInputs {
        interception_active: cfg.exclusions.is_approved()
            && stopped != Some(FailurePolicy::FailOpen),
        block_quic: cfg.proxy.block_quic,
    }
}

/// The policy the guest should hold now, or `None` while recovery owns the
/// enrolled tables.
pub fn desired(ctx: &AppState) -> Result<Option<LinkLayerPolicy>, ApiError> {
    if super::clients::recovery_owns_tables(ctx) {
        return Ok(None);
    }
    let cfg = applied_or_default(ctx).map_err(|f| f.0)?;
    let stopped = ctx.areas.proxy_ca_cache.ca.interception_stopped();
    let pairs: Vec<(Client, ClientBinding)> = store::list(&ctx.db)?
        .into_iter()
        .filter_map(|(c, b)| b.map(|b| (c, b)))
        .collect();
    let topo = super::ca::topology(&cfg)?;
    let policy =
        link_layer_policy(&pairs, &topo, inputs(&cfg, stopped)).map_err(crate::error::internal)?;
    Ok(Some(policy))
}

/// True when `next` only removes enrolled MACs from `prev` (or changes
/// nothing about them).
pub fn only_removes(prev: Option<&LinkLayerPolicy>, next: &LinkLayerPolicy) -> bool {
    prev.is_some_and(|p| next.enrolled_macs().is_subset(&p.enrolled_macs()))
}

fn fail(ctx: &AppState, why: &str) {
    ctx.state.raise_alarm(
        ALARM,
        AlarmSeverity::Warning,
        Component::Enrollment,
        &format!(
            "Link-layer classification of enrolled clients is not effective: {why}. New addresses of enrolled clients are routed directly until they are learned. Check the guest agent (vop-guestd) and the guest firewall."
        ),
    );
}

/// Pushes the link-layer policy when it changed (or a push is
/// outstanding) and `phase` allows it. Returns a status line; failures are
/// reported through the alarm, not as an error.
pub async fn sync(ctx: &AppState, phase: Phase) -> Result<String, ApiError> {
    let Some(next) = desired(ctx)? else {
        return Ok("link-layer classification held back: recovery owns the enrolled tables".into());
    };
    push(ctx, phase, next).await
}

/// Pushes `next` when it differs from the last effective push (or a push
/// is outstanding) and `phase` allows it.
pub async fn push(ctx: &AppState, phase: Phase, next: LinkLayerPolicy) -> Result<String, ApiError> {
    let area = &ctx.areas.proxy_ca_cache;
    {
        let st = area.enroll.lock();
        let ll = &st.link_layer;
        if !ll.dirty && ll.pushed.as_ref() == Some(&next) {
            return Ok("link-layer classification unchanged".into());
        }
        if phase == Phase::BeforeTables && !only_removes(ll.pushed.as_ref(), &next) {
            return Ok("link-layer classification pushed after the tables".into());
        }
    }
    let body = serde_json::to_value(&next).map_err(crate::error::internal)?;
    let result = ctx
        .ports
        .guest
        .call_json(
            Method::PUT,
            LINK_LAYER_PATH.trim_start_matches('/'),
            Some(&body),
        )
        .await;
    let status = match result {
        Ok(v) => serde_json::from_value::<LinkLayerStatus>(v).map_err(|e| e.to_string()),
        Err(GuestError::NotConnected) => {
            area.enroll.lock().link_layer.dirty = true;
            return Ok("link-layer classification deferred: the guest is not connected".into());
        }
        Err(GuestError::Http { status: 404, .. }) => {
            Err("the guest agent does not offer it (update the guest bundle)".to_owned())
        }
        Err(GuestError::Http { status: 503, .. }) => Err(
            "the guest could not load it (see the guest agent log and GET /v1/pf/link-layer)"
                .to_owned(),
        ),
        Err(e) => Err(e.to_string()),
    };
    match status {
        Ok(s) if s.effective => {
            {
                let mut st = area.enroll.lock();
                st.link_layer.pushed = Some(next.clone());
                st.link_layer.dirty = false;
            }
            ctx.state.clear_alarm(ALARM);
            Ok(format!(
                "link-layer classification pushed ({} enrolled MAC tag(s), {} fail-closed rule(s))",
                next.enrolled_macs().len(),
                next.tagged.len()
            ))
        }
        Ok(s) => {
            area.enroll.lock().link_layer.dirty = true;
            let why = s.detail.unwrap_or_else(|| "not effective".into());
            fail(ctx, &why);
            Ok(format!("link-layer classification not effective: {why}"))
        }
        Err(why) => {
            area.enroll.lock().link_layer.dirty = true;
            fail(ctx, &why);
            Ok(format!("link-layer classification not pushed: {why}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::areas::lifecycle::fakes::FakeGuest;
    use vop_domain::enrollment::{ClientKind, ClientStatus, ProbeResult};
    use vop_domain::ids::ClientId;

    fn pair(mac: &str, status: ClientStatus) -> (Client, ClientBinding) {
        let now = vop_domain::UtcTimestamp(0);
        let c = Client {
            id: ClientId::new(),
            display_name: "laptop".into(),
            kind: ClientKind::Device,
            status,
            reason: None,
            policy_id: None,
            ca_generation: Some(1),
            ca_fp_sha256: None,
            last_probe_at: Some(now),
            last_probe_result: Some(ProbeResult::Verified),
            trust_failed: false,
            created_at: now,
            updated_at: now,
        };
        let b = ClientBinding {
            client_id: c.id,
            mac: mac.parse().expect("mac"),
            dhcp4_reservation: Some("192.168.1.10".parse().expect("ip")),
            duid: None,
            ipv6_static: None,
            vlan_id: None,
            network_id: "LAN".into(),
            verified_at: Some(now),
            conflict: false,
        };
        (c, b)
    }

    /// The policy for `macs` on the default configuration's LAN with
    /// interception active.
    fn policy_for(macs: &[&str]) -> LinkLayerPolicy {
        let cfg = DesiredConfig::default();
        let pairs: Vec<_> = macs.iter().map(|m| pair(m, ClientStatus::Active)).collect();
        let topo = super::super::ca::topology(&cfg).expect("topology");
        let p = link_layer_policy(
            &pairs,
            &topo,
            LinkLayerInputs {
                interception_active: true,
                block_quic: true,
            },
        )
        .expect("policy");
        assert_eq!(p.enrolled_macs().len(), macs.len());
        p
    }

    fn alarm_active(ctx: &AppState) -> bool {
        ctx.state
            .alarms()
            .iter()
            .any(|a| a.code == ALARM && a.is_active())
    }

    #[test]
    fn inputs_and_removal_detection() {
        let mut cfg = DesiredConfig::default();
        assert!(!inputs(&cfg, None).interception_active);
        cfg.exclusions.approved_at = Some(vop_domain::UtcTimestamp(1));
        assert!(inputs(&cfg, None).interception_active);
        assert!(inputs(&cfg, Some(FailurePolicy::FailClosed)).interception_active);
        assert!(!inputs(&cfg, Some(FailurePolicy::FailOpen)).interception_active);
        assert_eq!(inputs(&cfg, None).block_quic, cfg.proxy.block_quic);
        let one = policy_for(&["02:00:00:00:00:01"]);
        let two = policy_for(&["02:00:00:00:00:01", "02:00:00:00:00:02"]);
        assert!(!only_removes(None, &one));
        assert!(only_removes(Some(&two), &one));
        assert!(only_removes(Some(&one), &one));
        assert!(!only_removes(Some(&one), &two));
    }

    #[tokio::test]
    async fn sync_follows_the_records_and_the_configuration() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = crate::app::AppContext::fake(dir.path()).expect("fake");
        let ctx = &app.ctx;
        // not connected: deferred and dirty
        let m = sync(ctx, Phase::AfterTables).await.expect("sync");
        assert!(m.contains("deferred"), "{m}");
        assert!(ctx.areas.proxy_ca_cache.enroll.lock().link_layer.dirty);
        let guest = FakeGuest::start().await.expect("guest");
        ctx.ports.guest.set(
            reqwest::Url::parse(&guest.url()).expect("url"),
            reqwest::Client::builder().no_proxy().build().expect("http"),
        );
        // an enrolled client, but the exclusion policy is not approved:
        // nothing is tagged (interception is not active)
        let (c, b) = pair("02:00:00:00:00:01", ClientStatus::Active);
        store::insert(&ctx.db, &c, &b).expect("insert");
        let m = sync(ctx, Phase::AfterTables).await.expect("sync");
        assert!(m.contains("pushed (0 enrolled"), "{m}");
        assert_eq!(guest.link_layer().len(), 1);
        assert!(guest.link_layer()[0].is_empty());
        let m = sync(ctx, Phase::AfterTables).await.expect("sync");
        assert!(m.contains("unchanged"), "{m}");
        assert_eq!(guest.link_layer().len(), 1);
    }

    #[tokio::test]
    async fn push_orders_changes_and_reports_failures() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = crate::app::AppContext::fake(dir.path()).expect("fake");
        let ctx = &app.ctx;
        let guest = FakeGuest::start().await.expect("guest");
        ctx.ports.guest.set(
            reqwest::Url::parse(&guest.url()).expect("url"),
            reqwest::Client::builder().no_proxy().build().expect("http"),
        );
        let one = policy_for(&["02:00:00:00:00:01"]);
        let two = policy_for(&["02:00:00:00:00:01", "02:00:00:00:00:02"]);
        // an addition waits for the tables
        let m = push(ctx, Phase::BeforeTables, one.clone())
            .await
            .expect("push");
        assert!(m.contains("after the tables"), "{m}");
        assert!(guest.link_layer().is_empty());
        let m = push(ctx, Phase::AfterTables, one.clone())
            .await
            .expect("push");
        assert!(
            m.contains("pushed (1 enrolled MAC tag(s), 8 fail-closed"),
            "{m}"
        );
        assert_eq!(guest.link_layer().last(), Some(&one));

        // the guest cannot load it: alarm, dirty, retried
        guest.set_link_layer_status(503);
        let m = push(ctx, Phase::AfterTables, two.clone())
            .await
            .expect("push");
        assert!(m.contains("could not load"), "{m}");
        assert!(alarm_active(ctx));
        assert!(ctx.areas.proxy_ca_cache.enroll.lock().link_layer.dirty);
        guest.set_link_layer_status(404);
        let m = push(ctx, Phase::AfterTables, two.clone())
            .await
            .expect("push");
        assert!(m.contains("update the guest bundle"), "{m}");
        guest.set_link_layer_status(500);
        let m = push(ctx, Phase::AfterTables, two.clone())
            .await
            .expect("push");
        assert!(m.contains("HTTP 500"), "{m}");
        guest.set_link_layer_ineffective(true);
        guest.set_link_layer_status(200);
        let m = push(ctx, Phase::AfterTables, two.clone())
            .await
            .expect("push");
        assert!(m.contains("not effective: hooks missing"), "{m}");
        guest.set_link_layer_ineffective(false);
        let m = push(ctx, Phase::AfterTables, two.clone())
            .await
            .expect("push");
        assert!(m.contains("pushed (2 enrolled"), "{m}");
        assert!(!alarm_active(ctx));
        assert!(!ctx.areas.proxy_ca_cache.enroll.lock().link_layer.dirty);

        // a removal goes before the tables
        let n = guest.link_layer().len();
        let m = push(ctx, Phase::BeforeTables, one.clone())
            .await
            .expect("push");
        assert!(m.contains("pushed (1 enrolled"), "{m}");
        assert_eq!(guest.link_layer().len(), n + 1);
        let m = push(ctx, Phase::AfterTables, one).await.expect("push");
        assert!(m.contains("unchanged"), "{m}");
    }
}
