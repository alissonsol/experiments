//! Requirements: PRX-003, PRX-006, PRX-007, FAIL-004, FAIL-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4205158b-0bcf-42de-b431-746beec1a12b
//!
//! Pushes the link-layer classification of enrolled clients to the guest
//! (design 15.3; `vop_proxy::classification::ether`, guest endpoint
//! `PUT /v1/pf/link-layer`) whenever enrollment, the applied configuration
//! or the failure state changes it. It runs with every refresh of the
//! enrolled tables ([`super::clients::refresh_tables`]):
//!
//! * MACs that leave the enrolled set are withdrawn *before* the address
//!   tables change (the previous policy restricted to the MACs that stay,
//!   [`LinkLayerPolicy::restricted_to`]), so a de-enrolled client's
//!   addresses are never rejected as "unlearned" in between; the full new
//!   policy goes *after* the tables, so a newly enrolled client's learned
//!   addresses are in `vop_enrolled4/6` before its MAC is tagged. When a
//!   required withdrawal does not reach the guest, the table push is held
//!   back (retried every refresh) for at most [`WITHDRAWAL_HOLD_LIMIT`]
//!   refreshes ([`hold_tables`]);
//! * nothing is tagged while interception is not active (exclusion policy
//!   not approved, interception stopped under fail-open): those clients
//!   are routed directly (PRX-007 "active FAIL policy");
//! * while recovery owns the enrolled tables ([`Desired`]): under
//!   fail-open nothing is tagged (an inspection outage empties
//!   `vop_enrolled4/6`, and a tagged MAC whose addresses are not in them
//!   would be refused instead of routed directly, FAIL-004); under
//!   fail-closed only withdrawals are pushed, additions wait until
//!   recovery releases the tables. Recovery's own table writes call
//!   [`before_recovery_tables`] first (the recovery guest port), so the
//!   fail-open withdrawal is on the guest before the tables are emptied;
//! * a failed or ineffective push keeps the policy dirty (retried on the
//!   next refresh) and raises the [`ALARM`] warning, cleared by the next
//!   effective push;
//! * [`verify`] (every [`VERIFY_EVERY_TICKS`] background ticks) reads the
//!   guest's state (`GET`, which also re-checks and repairs it): a guest
//!   that holds another policy (digest or rule counts differ: reinstalled,
//!   restored from a snapshot) or reports it not effective is pushed again
//!   and alarmed.

use super::{applied_or_default, store};
use crate::app::AppState;
use crate::guest::GuestError;
use reqwest::Method;
use std::collections::BTreeSet;
use vop_contracts::errors::ApiError;
use vop_contracts::names::{VOP_ENROLLED4, VOP_ENROLLED6};
use vop_contracts::pfrules::ether::{LINK_LAYER_PATH, LinkLayerPolicy, LinkLayerStatus};
use vop_domain::alarm::AlarmSeverity;
use vop_domain::config::DesiredConfig;
use vop_domain::enrollment::{Client, ClientBinding};
use vop_domain::policy::FailurePolicy;
use vop_domain::security::Component;
use vop_proxy::classification::ether::{LinkLayerInputs, link_layer_policy};

/// Alarm raised while the link-layer classification is not effective.
pub const ALARM: &str = "link-layer-classification";
/// [`verify`] runs every this many background ticks of the area.
pub const VERIFY_EVERY_TICKS: u32 = 2;
/// Most consecutive refreshes whose table push waits for a withdrawal
/// that does not reach the guest; afterwards the tables are pushed anyway
/// (the alarm says what that means for the withdrawn clients).
pub const WITHDRAWAL_HOLD_LIMIT: u32 = 4;

/// Push state of the link-layer policy.
#[derive(Debug, Default)]
pub struct LinkLayerSync {
    /// Last policy the guest applied effectively.
    pub pushed: Option<LinkLayerPolicy>,
    /// A push failed or was deferred; push again.
    pub dirty: bool,
    /// Consecutive refreshes whose table push waited for a withdrawal.
    pub holds: u32,
}

/// When [`sync`] runs relative to the address-table push.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Before the tables: only the withdrawal of removed enrolled MACs.
    BeforeTables,
    /// After the tables: every change.
    AfterTables,
}

/// What the guest should hold now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Desired {
    /// Normal operation: the policy of the enrolled clients, withdrawals
    /// before and additions after the tables.
    Full(LinkLayerPolicy),
    /// Recovery owns the enrolled tables under fail-closed: only the
    /// withdrawal of MACs no longer enrolled (towards this policy).
    WithdrawOnly(LinkLayerPolicy),
    /// Recovery owns the enrolled tables under fail-open: nothing tagged.
    Withdrawn,
}

/// Result of one [`push`]/[`sync`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pushed {
    /// Status line.
    pub line: String,
    /// A policy that withdraws MACs was due (sent or deferred).
    pub withdrawal: bool,
    /// The guest holds the sent policy in its anchor (applied, possibly
    /// not effective), or nothing had to be sent.
    pub reached: bool,
}

impl Pushed {
    fn idle(line: impl Into<String>) -> Pushed {
        Pushed {
            line: line.into(),
            withdrawal: false,
            reached: true,
        }
    }

    /// A required withdrawal did not reach the guest: the withdrawn MACs
    /// may still be tagged.
    pub fn withdrawal_pending(&self) -> bool {
        self.withdrawal && !self.reached
    }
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

/// The target while recovery owns the enrolled tables: `policy` is the
/// failure policy in force (the active one, else the selected one), `next`
/// the policy of the enrolled clients.
pub fn under_recovery(policy: FailurePolicy, next: LinkLayerPolicy) -> Desired {
    match policy {
        FailurePolicy::FailOpen => Desired::Withdrawn,
        FailurePolicy::FailClosed => Desired::WithdrawOnly(next),
    }
}

/// The failure policy recovery applies: the active failure's, else the
/// selected one of the applied configuration (the input recovery's own
/// configuration is built from).
fn recovery_policy(ctx: &AppState, cfg: &DesiredConfig) -> FailurePolicy {
    ctx.state
        .inputs()
        .failure
        .map_or(cfg.failure.policy, |f| f.policy)
}

/// The policy of the enrolled clients under `cfg`.
fn clients_policy(ctx: &AppState, cfg: &DesiredConfig) -> Result<LinkLayerPolicy, ApiError> {
    let stopped = ctx.areas.proxy_ca_cache.ca.interception_stopped();
    let pairs: Vec<(Client, ClientBinding)> = store::list(&ctx.db)?
        .into_iter()
        .filter_map(|(c, b)| b.map(|b| (c, b)))
        .collect();
    let topo = super::ca::topology(cfg)?;
    link_layer_policy(&pairs, &topo, inputs(cfg, stopped)).map_err(crate::error::internal)
}

/// What the guest should hold now ([`Desired`]).
pub fn desired(ctx: &AppState) -> Result<Desired, ApiError> {
    if super::clients::recovery_owns_tables(ctx) {
        return recovery_target(ctx);
    }
    let cfg = applied_or_default(ctx).map_err(|f| f.0)?;
    Ok(Desired::Full(clients_policy(ctx, &cfg)?))
}

fn fail(ctx: &AppState, why: &str, withdrawal: bool) {
    let effect = if withdrawal {
        "Clients being withdrawn (de-enrolled, or every enrolled client while interception is stopped or recovery routes them directly) stay tagged: their table update waits for the withdrawal, and once it proceeds their TCP/UDP 80/443 is refused until the guest applies the withdrawal."
    } else {
        "New addresses of enrolled clients are routed directly until they are learned."
    };
    ctx.state.raise_alarm(
        ALARM,
        AlarmSeverity::Warning,
        Component::Enrollment,
        &format!(
            "Link-layer classification of enrolled clients is not effective: {why}. {effect} Check the guest agent (vop-guestd) and the guest firewall."
        ),
    );
}

/// Pushes the link-layer policy when it changed (or a push is
/// outstanding) and `phase` allows it. Failures are reported through the
/// alarm and the returned [`Pushed`], not as an error.
pub async fn sync(ctx: &AppState, phase: Phase) -> Result<Pushed, ApiError> {
    match desired(ctx)? {
        Desired::Full(next) => push(ctx, phase, next).await,
        other => push_under_recovery(ctx, &other).await,
    }
}

/// Called by recovery's guest port before it writes an enrolled table
/// (`vop_enrolled4/6`; other tables are ignored): pushes the policy the
/// guest must hold while recovery owns the tables ([`under_recovery`]),
/// so under fail-open no MAC is tagged when the tables are emptied. A
/// withdrawal that does not reach the guest is retried once; recovery's
/// write then proceeds anyway (holding a fail-open entry back would not
/// restore connectivity), and the alarm reports it.
pub async fn before_recovery_tables(ctx: &AppState, table: &str) {
    if table != VOP_ENROLLED4 && table != VOP_ENROLLED6 {
        return;
    }
    let target = match recovery_target(ctx) {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, "link-layer policy under recovery not computed");
            return;
        }
    };
    let mut r = push_under_recovery(ctx, &target).await;
    if matches!(&r, Ok(p) if p.withdrawal_pending()) {
        r = push_under_recovery(ctx, &target).await;
    }
    match r {
        Ok(p) if p.withdrawal_pending() => {
            tracing::warn!(result = %p.line, table, "recovery writes the enrolled table before the link-layer withdrawal reached the guest");
        }
        Ok(p) => {
            tracing::debug!(result = %p.line, table, "link-layer policy before a recovery table write")
        }
        Err(e) => {
            tracing::warn!(error = %e, "link-layer withdrawal before a recovery table write failed")
        }
    }
}

/// The target while recovery owns the tables, whatever the state service
/// shows yet (recovery may write the tables before its status arrives).
fn recovery_target(ctx: &AppState) -> Result<Desired, ApiError> {
    let cfg = applied_or_default(ctx).map_err(|f| f.0)?;
    let next = clients_policy(ctx, &cfg)?;
    Ok(under_recovery(recovery_policy(ctx, &cfg), next))
}

/// Pushes `target` as recovery allows: the empty policy at once, other
/// policies only as withdrawals.
async fn push_under_recovery(ctx: &AppState, target: &Desired) -> Result<Pushed, ApiError> {
    match target {
        Desired::Withdrawn => push(ctx, Phase::AfterTables, LinkLayerPolicy::default()).await,
        Desired::WithdrawOnly(next) | Desired::Full(next) => {
            push(ctx, Phase::BeforeTables, next.clone()).await
        }
    }
}

/// Decides whether the refresh holds its table push back because a
/// required withdrawal did not reach the guest (`pending`): at most
/// [`WITHDRAWAL_HOLD_LIMIT`] consecutive refreshes. Resets when nothing is
/// pending.
pub fn hold_tables(ctx: &AppState, pending: bool) -> bool {
    let mut st = ctx.areas.proxy_ca_cache.enroll.lock();
    let ll = &mut st.link_layer;
    if !pending {
        ll.holds = 0;
        return false;
    }
    if ll.holds >= WITHDRAWAL_HOLD_LIMIT {
        return false;
    }
    ll.holds += 1;
    true
}

/// What `phase` pushes towards `next`: after the tables `next` itself
/// (unless it is already effective on the guest); before them the last
/// effective policy restricted to the MACs that stay, when some MAC is
/// withdrawn. `Err` carries the status line when nothing is pushed.
fn target(
    sync: &LinkLayerSync,
    phase: Phase,
    next: LinkLayerPolicy,
) -> Result<LinkLayerPolicy, String> {
    match phase {
        Phase::AfterTables => {
            if !sync.dirty && sync.pushed.as_ref() == Some(&next) {
                Err("link-layer classification unchanged".into())
            } else {
                Ok(next)
            }
        }
        Phase::BeforeTables => {
            let Some(prev) = sync.pushed.as_ref() else {
                return Err("link-layer classification pushed after the tables".into());
            };
            let prev_macs = prev.enrolled_macs();
            let keep: BTreeSet<_> = prev_macs
                .intersection(&next.enrolled_macs())
                .cloned()
                .collect();
            if keep == prev_macs {
                return Err("link-layer classification pushed after the tables".into());
            }
            let withdrawn = next.restricted_to(&keep);
            if !sync.dirty && sync.pushed.as_ref() == Some(&withdrawn) {
                Err("link-layer classification unchanged".into())
            } else {
                Ok(withdrawn)
            }
        }
    }
}

/// Pushes towards `next` when it differs from the last effective push (or
/// a push is outstanding), as `phase` allows (see [`target`]).
pub async fn push(ctx: &AppState, phase: Phase, next: LinkLayerPolicy) -> Result<Pushed, ApiError> {
    let area = &ctx.areas.proxy_ca_cache;
    let (next, withdrawal) = {
        let st = area.enroll.lock();
        let next = match target(&st.link_layer, phase, next) {
            Ok(t) => t,
            Err(line) => return Ok(Pushed::idle(line)),
        };
        // Withdraws MACs the guest may hold: those of the last effective
        // push, or any while that is unknown (outstanding, never pushed).
        let withdrawal = match &st.link_layer.pushed {
            Some(prev) => !prev.enrolled_macs().is_subset(&next.enrolled_macs()),
            None => next.is_empty(),
        };
        (next, withdrawal)
    };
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
    // `reached`: the guest's anchor holds `next`. guestd loads the anchor
    // before it checks the hooks, so 503 (loaded, not effective) reached
    // it; a guest without the endpoint (404) holds no policy at all.
    let (status, reached) = match result {
        Ok(v) => match serde_json::from_value::<LinkLayerStatus>(v) {
            Ok(s) => {
                let reached = s.effective || s.anchor_loaded;
                (Ok(s), reached)
            }
            Err(e) => (Err(e.to_string()), false),
        },
        Err(GuestError::NotConnected) => {
            area.enroll.lock().link_layer.dirty = true;
            return Ok(Pushed {
                line: "link-layer classification deferred: the guest is not connected".into(),
                withdrawal,
                reached: false,
            });
        }
        Err(GuestError::Http { status: 404, .. }) => (
            Err("the guest agent does not offer it (update the guest bundle)".to_owned()),
            true,
        ),
        Err(GuestError::Http { status: 503, .. }) => (
            Err(
                "the guest could not load it (see the guest agent log and GET /v1/pf/link-layer)"
                    .to_owned(),
            ),
            true,
        ),
        Err(e) => (Err(e.to_string()), false),
    };
    let line = match status {
        Ok(s) if s.effective => {
            {
                let mut st = area.enroll.lock();
                st.link_layer.pushed = Some(next.clone());
                st.link_layer.dirty = false;
            }
            ctx.state.clear_alarm(ALARM);
            format!(
                "link-layer classification pushed ({} enrolled MAC tag(s), {} fail-closed rule(s))",
                next.enrolled_macs().len(),
                next.tagged.len()
            )
        }
        Ok(s) => {
            area.enroll.lock().link_layer.dirty = true;
            let why = s.detail.unwrap_or_else(|| "not effective".into());
            fail(ctx, &why, withdrawal && !reached);
            format!("link-layer classification not effective: {why}")
        }
        Err(why) => {
            area.enroll.lock().link_layer.dirty = true;
            fail(ctx, &why, withdrawal && !reached);
            format!("link-layer classification not pushed: {why}")
        }
    };
    Ok(Pushed {
        line,
        withdrawal,
        reached,
    })
}

/// Why the guest's reported state differs from the last effective push
/// `pushed`: another policy (digest, or the rule counts of an agent that
/// reports no digest) or not effective.
fn divergence(status: &LinkLayerStatus, pushed: &LinkLayerPolicy) -> Option<String> {
    if status.ether_rules != pushed.ether.len() || status.tagged_rules != pushed.tagged.len() {
        return Some(format!(
            "the guest holds {} ether and {} filter rules instead of {} and {}",
            status.ether_rules,
            status.tagged_rules,
            pushed.ether.len(),
            pushed.tagged.len()
        ));
    }
    if let Some(d) = &status.policy_sha256
        && *d != pushed.digest()
    {
        return Some(
            "the guest holds another link-layer policy than the last one pushed (restored or replaced)"
                .into(),
        );
    }
    if !status.effective {
        return Some(
            status
                .detail
                .clone()
                .unwrap_or_else(|| "not effective".into()),
        );
    }
    None
}

/// Reads the guest's link-layer state (`GET`, which also re-checks and
/// repairs it on the guest) and compares it with the last effective push:
/// a guest holding another policy or reporting it not effective is marked
/// for a new push (the next refresh) and alarmed. Returns a status line.
pub async fn verify(ctx: &AppState) -> String {
    let area = &ctx.areas.proxy_ca_cache;
    let pushed = {
        let st = area.enroll.lock();
        if st.link_layer.dirty {
            return "link-layer classification push outstanding".into();
        }
        match &st.link_layer.pushed {
            Some(p) => p.clone(),
            None => return "link-layer classification not pushed yet".into(),
        }
    };
    let got = ctx
        .ports
        .guest
        .call_json(Method::GET, LINK_LAYER_PATH.trim_start_matches('/'), None)
        .await;
    let status = match got {
        Ok(v) => match serde_json::from_value::<LinkLayerStatus>(v) {
            Ok(s) => s,
            Err(e) => return format!("link-layer state unreadable: {e}"),
        },
        Err(GuestError::NotConnected) => {
            return "link-layer classification not verified: the guest is not connected".into();
        }
        Err(e) => return format!("link-layer classification not verified: {e}"),
    };
    match divergence(&status, &pushed) {
        Some(why) => {
            area.enroll.lock().link_layer.dirty = true;
            fail(ctx, &why, false);
            format!("link-layer classification to be pushed again: {why}")
        }
        None => {
            ctx.state.clear_alarm(ALARM);
            "link-layer classification verified".into()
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
        let other = policy_for(&["02:00:00:00:00:02", "02:00:00:00:00:03"]);
        let mut sync = LinkLayerSync::default();
        // nothing pushed yet: everything waits for the tables
        assert!(target(&sync, Phase::BeforeTables, one.clone()).is_err());
        assert_eq!(
            target(&sync, Phase::AfterTables, one.clone()),
            Ok(one.clone())
        );
        // a pure addition waits; a pure removal goes before the tables
        sync.pushed = Some(one.clone());
        assert!(target(&sync, Phase::BeforeTables, two.clone()).is_err());
        sync.pushed = Some(two.clone());
        assert_eq!(
            target(&sync, Phase::BeforeTables, one.clone()),
            Ok(one.clone())
        );
        // mixed: the withdrawal of 01 first (02 kept, 03 not yet tagged)
        let w = target(&sync, Phase::BeforeTables, other.clone()).expect("withdrawal");
        assert_eq!(
            w.enrolled_macs(),
            [(
                "vtnet1".to_owned(),
                "02:00:00:00:00:02".parse().expect("mac")
            )]
            .into()
        );
        assert_eq!(
            target(&sync, Phase::AfterTables, other.clone()),
            Ok(other.clone())
        );
        // already effective
        sync.pushed = Some(w.clone());
        assert!(target(&sync, Phase::BeforeTables, other.clone()).is_err());
        sync.pushed = Some(other.clone());
        assert!(target(&sync, Phase::AfterTables, other.clone()).is_err());
        // dirty: pushed again
        sync.dirty = true;
        assert!(target(&sync, Phase::AfterTables, other.clone()).is_ok());
    }

    #[tokio::test]
    async fn sync_follows_the_records_and_the_configuration() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = crate::app::AppContext::fake(dir.path()).expect("fake");
        let ctx = &app.ctx;
        // not connected: deferred and dirty
        let m = sync(ctx, Phase::AfterTables).await.expect("sync").line;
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
        let m = sync(ctx, Phase::AfterTables).await.expect("sync").line;
        assert!(m.contains("pushed (0 enrolled"), "{m}");
        assert_eq!(guest.link_layer().len(), 1);
        assert!(guest.link_layer()[0].is_empty());
        let m = sync(ctx, Phase::AfterTables).await.expect("sync").line;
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
            .expect("push")
            .line;
        assert!(m.contains("after the tables"), "{m}");
        assert!(guest.link_layer().is_empty());
        let m = push(ctx, Phase::AfterTables, one.clone())
            .await
            .expect("push")
            .line;
        assert!(
            m.contains("pushed (1 enrolled MAC tag(s), 8 fail-closed"),
            "{m}"
        );
        assert_eq!(guest.link_layer().last(), Some(&one));

        // the guest cannot load it: alarm, dirty, retried
        guest.set_link_layer_status(503);
        let m = push(ctx, Phase::AfterTables, two.clone())
            .await
            .expect("push")
            .line;
        assert!(m.contains("could not load"), "{m}");
        assert!(alarm_active(ctx));
        assert!(ctx.areas.proxy_ca_cache.enroll.lock().link_layer.dirty);
        guest.set_link_layer_status(404);
        let m = push(ctx, Phase::AfterTables, two.clone())
            .await
            .expect("push")
            .line;
        assert!(m.contains("update the guest bundle"), "{m}");
        guest.set_link_layer_status(500);
        let m = push(ctx, Phase::AfterTables, two.clone())
            .await
            .expect("push")
            .line;
        assert!(m.contains("HTTP 500"), "{m}");
        guest.set_link_layer_ineffective(true);
        guest.set_link_layer_status(200);
        let m = push(ctx, Phase::AfterTables, two.clone())
            .await
            .expect("push")
            .line;
        assert!(m.contains("not effective: hooks missing"), "{m}");
        guest.set_link_layer_ineffective(false);
        let m = push(ctx, Phase::AfterTables, two.clone())
            .await
            .expect("push")
            .line;
        assert!(m.contains("pushed (2 enrolled"), "{m}");
        assert!(!alarm_active(ctx));
        assert!(!ctx.areas.proxy_ca_cache.enroll.lock().link_layer.dirty);

        // a removal goes before the tables
        let n = guest.link_layer().len();
        let m = push(ctx, Phase::BeforeTables, one.clone())
            .await
            .expect("push")
            .line;
        assert!(m.contains("pushed (1 enrolled"), "{m}");
        assert_eq!(guest.link_layer().len(), n + 1);
        let m = push(ctx, Phase::AfterTables, one).await.expect("push").line;
        assert!(m.contains("unchanged"), "{m}");
    }

    /// A guest answering `GET` with the status in `st`.
    async fn status_guest(st: std::sync::Arc<std::sync::Mutex<Option<LinkLayerStatus>>>) -> String {
        async fn get_status(
            axum::extract::State(st): axum::extract::State<
                std::sync::Arc<std::sync::Mutex<Option<LinkLayerStatus>>>,
            >,
        ) -> axum::response::Response {
            use axum::response::IntoResponse;
            match st.lock().expect("lock").clone() {
                Some(s) => axum::Json(s).into_response(),
                None => reqwest::StatusCode::SERVICE_UNAVAILABLE.into_response(),
            }
        }
        let app = axum::Router::new()
            .route(LINK_LAYER_PATH, axum::routing::get(get_status))
            .with_state(st);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}/")
    }

    #[tokio::test]
    async fn verify_compares_the_guest_state_with_the_push() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = crate::app::AppContext::fake(dir.path()).expect("fake");
        let ctx = &app.ctx;
        let one = policy_for(&["02:00:00:00:00:01"]);
        // nothing pushed, then outstanding: nothing to verify
        assert!(verify(ctx).await.contains("not pushed yet"));
        ctx.areas.proxy_ca_cache.enroll.lock().link_layer = LinkLayerSync {
            pushed: Some(one.clone()),
            dirty: true,
            holds: 0,
        };
        assert!(verify(ctx).await.contains("outstanding"));
        ctx.areas.proxy_ca_cache.enroll.lock().link_layer.dirty = false;
        assert!(verify(ctx).await.contains("not connected"));

        let state = std::sync::Arc::new(std::sync::Mutex::new(None));
        let url = status_guest(state.clone()).await;
        ctx.ports.guest.set(
            reqwest::Url::parse(&url).expect("url"),
            reqwest::Client::builder().no_proxy().build().expect("http"),
        );
        // the guest fails the request
        let m = verify(ctx).await;
        assert!(m.contains("not verified"), "{m}");
        assert!(!ctx.areas.proxy_ca_cache.enroll.lock().link_layer.dirty);
        // effective and matching: verified, alarm cleared
        let good = LinkLayerStatus {
            ether_rules: one.ether.len(),
            tagged_rules: one.tagged.len(),
            anchor_loaded: true,
            hooks_loaded: true,
            hooks_restored: false,
            effective: true,
            detail: None,
            policy_sha256: Some(one.digest()),
        };
        fail(ctx, "earlier failure", false);
        *state.lock().expect("lock") = Some(good.clone());
        assert_eq!(verify(ctx).await, "link-layer classification verified");
        assert!(!alarm_active(ctx));
        // the guest lost the policy (reinstalled): pushed again, alarmed
        *state.lock().expect("lock") = Some(LinkLayerStatus::default());
        let m = verify(ctx).await;
        assert!(m.contains("holds 0 ether and 0 filter rules"), "{m}");
        assert!(ctx.areas.proxy_ca_cache.enroll.lock().link_layer.dirty);
        assert!(alarm_active(ctx));
        // matching but not effective (hooks missing)
        ctx.areas.proxy_ca_cache.enroll.lock().link_layer.dirty = false;
        *state.lock().expect("lock") = Some(LinkLayerStatus {
            effective: false,
            hooks_loaded: false,
            detail: Some("the main ruleset lacks the link-layer hooks".into()),
            ..good
        });
        let m = verify(ctx).await;
        assert!(m.contains("lacks the link-layer hooks"), "{m}");
        assert!(ctx.areas.proxy_ca_cache.enroll.lock().link_layer.dirty);
        // unreadable answer
        ctx.areas.proxy_ca_cache.enroll.lock().link_layer.dirty = false;
        let state2 = std::sync::Arc::new(std::sync::Mutex::new(None));
        let url = status_guest(state2).await;
        ctx.ports.guest.set(
            reqwest::Url::parse(&url).expect("url"),
            reqwest::Client::builder().no_proxy().build().expect("http"),
        );
        assert!(verify(ctx).await.contains("not verified"));
    }

    #[tokio::test]
    async fn verify_detects_another_policy_with_equal_counts() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = crate::app::AppContext::fake(dir.path()).expect("fake");
        let ctx = &app.ctx;
        let one = policy_for(&["02:00:00:00:00:01"]);
        let swapped = policy_for(&["02:00:00:00:00:02"]);
        assert_eq!(
            (one.ether.len(), one.tagged.len()),
            (swapped.ether.len(), swapped.tagged.len())
        );
        ctx.areas.proxy_ca_cache.enroll.lock().link_layer = LinkLayerSync {
            pushed: Some(one.clone()),
            ..LinkLayerSync::default()
        };
        let state = std::sync::Arc::new(std::sync::Mutex::new(None));
        let url = status_guest(state.clone()).await;
        ctx.ports.guest.set(
            reqwest::Url::parse(&url).expect("url"),
            reqwest::Client::builder().no_proxy().build().expect("http"),
        );
        let held = |p: &LinkLayerPolicy, digest: bool| LinkLayerStatus {
            ether_rules: p.ether.len(),
            tagged_rules: p.tagged.len(),
            anchor_loaded: true,
            hooks_loaded: true,
            hooks_restored: false,
            effective: true,
            detail: None,
            policy_sha256: digest.then(|| p.digest()),
        };
        // the guest restored an older policy: same counts, another MAC
        *state.lock().expect("lock") = Some(held(&swapped, true));
        let m = verify(ctx).await;
        assert!(m.contains("another link-layer policy"), "{m}");
        assert!(ctx.areas.proxy_ca_cache.enroll.lock().link_layer.dirty);
        assert!(alarm_active(ctx));
        // the pushed one: verified
        ctx.areas.proxy_ca_cache.enroll.lock().link_layer.dirty = false;
        *state.lock().expect("lock") = Some(held(&one, true));
        assert_eq!(verify(ctx).await, "link-layer classification verified");
        // an agent without the digest: the counts decide
        *state.lock().expect("lock") = Some(held(&swapped, false));
        assert_eq!(verify(ctx).await, "link-layer classification verified");
    }

    #[test]
    fn recovery_targets() {
        let one = policy_for(&["02:00:00:00:00:01"]);
        assert_eq!(
            under_recovery(FailurePolicy::FailOpen, one.clone()),
            Desired::Withdrawn
        );
        assert_eq!(
            under_recovery(FailurePolicy::FailClosed, one.clone()),
            Desired::WithdrawOnly(one)
        );
        let p = Pushed::idle("x");
        assert!(p.reached && !p.withdrawal && !p.withdrawal_pending());
    }

    fn connect(ctx: &AppState, guest: &FakeGuest) {
        ctx.ports.guest.set(
            reqwest::Url::parse(&guest.url()).expect("url"),
            reqwest::Client::builder().no_proxy().build().expect("http"),
        );
    }

    fn alarm_message(ctx: &AppState) -> String {
        ctx.state
            .alarms()
            .iter()
            .find(|a| a.code == ALARM && a.is_active())
            .map(|a| a.message.clone())
            .unwrap_or_default()
    }

    /// FAIL-004 under a fail-open inspection outage: recovery empties
    /// `vop_enrolled4/6`, so the tags are withdrawn first (by the recovery
    /// guest port before its table write, and by every refresh while
    /// recovery owns the tables); nothing is re-tagged until recovery
    /// releases the tables.
    #[tokio::test]
    async fn fail_open_recovery_withdraws_every_tag() {
        use vop_domain::state::ActiveFailure;
        let dir = tempfile::tempdir().expect("tmp");
        let app = crate::app::AppContext::fake(dir.path()).expect("fake");
        let ctx = &app.ctx;
        let guest = FakeGuest::start().await.expect("guest");
        connect(ctx, &guest);
        let one = policy_for(&["02:00:00:00:00:01"]);
        push(ctx, Phase::AfterTables, one.clone())
            .await
            .expect("push");
        assert_eq!(
            desired(ctx).expect("desired"),
            Desired::Full(LinkLayerPolicy::default())
        );
        // other tables than the enrolled ones are not affected
        before_recovery_tables(ctx, "vop_failopen").await;
        assert_eq!(guest.link_layer().last(), Some(&one));
        // recovery enters a fail-open outage: its table write comes first
        ctx.state.set_failure(Some(ActiveFailure {
            policy: FailurePolicy::FailOpen,
            reason: "service-wide inspection outage".into(),
        }));
        assert_eq!(desired(ctx).expect("desired"), Desired::Withdrawn);
        before_recovery_tables(ctx, VOP_ENROLLED4).await;
        assert_eq!(guest.link_layer().last(), Some(&LinkLayerPolicy::default()));
        let n = guest.link_layer().len();
        before_recovery_tables(ctx, VOP_ENROLLED6).await;
        assert_eq!(guest.link_layer().len(), n, "already withdrawn");
        // a refresh while recovery owns the tables keeps nothing tagged
        let m = super::super::clients::refresh_tables(ctx)
            .await
            .expect("refresh");
        assert!(m.contains("held back: recovery owns"), "{m}");
        assert!(m.contains("unchanged"), "{m}");
        assert_eq!(guest.link_layer().len(), n);
        // a guest that lost the withdrawal (fail-open entry while it held
        // the full policy): the refresh withdraws again at once
        ctx.areas.proxy_ca_cache.enroll.lock().link_layer = LinkLayerSync {
            pushed: Some(one.clone()),
            ..LinkLayerSync::default()
        };
        let p = sync(ctx, Phase::BeforeTables).await.expect("sync");
        assert!(p.withdrawal && p.reached, "{p:?}");
        assert_eq!(guest.link_layer().last(), Some(&LinkLayerPolicy::default()));
        // the withdrawal before recovery's write fails: retried, alarmed,
        // recovery's write is not held
        ctx.areas.proxy_ca_cache.enroll.lock().link_layer = LinkLayerSync {
            pushed: Some(one.clone()),
            ..LinkLayerSync::default()
        };
        guest.set_link_layer_status(500);
        before_recovery_tables(ctx, VOP_ENROLLED4).await;
        assert!(alarm_message(ctx).contains("Clients being withdrawn"));
        guest.set_link_layer_status(200);
        // fail-closed outage: withdrawals only (the clients of the store;
        // none here, so every tag is withdrawn), nothing added
        ctx.state.set_failure(Some(ActiveFailure {
            policy: FailurePolicy::FailClosed,
            reason: "service-wide inspection outage".into(),
        }));
        assert_eq!(
            desired(ctx).expect("desired"),
            Desired::WithdrawOnly(LinkLayerPolicy::default())
        );
        let p = sync(ctx, Phase::AfterTables).await.expect("sync");
        assert!(p.line.contains("pushed (0 enrolled"), "{}", p.line);
        ctx.areas.proxy_ca_cache.enroll.lock().link_layer = LinkLayerSync {
            pushed: Some(LinkLayerPolicy::default()),
            ..LinkLayerSync::default()
        };
        let p = sync(ctx, Phase::AfterTables).await.expect("sync");
        assert!(p.line.contains("after the tables"), "{}", p.line);
        // recovery released the tables: back to the full policy
        ctx.state.set_failure(None);
        assert!(matches!(desired(ctx).expect("desired"), Desired::Full(_)));
    }

    /// A withdrawal that does not reach the guest holds the table push
    /// back (a withdrawn client keeps its addresses while it may still be
    /// tagged), at most `WITHDRAWAL_HOLD_LIMIT` refreshes in a row.
    #[tokio::test]
    async fn tables_wait_for_an_unreached_withdrawal() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = crate::app::AppContext::fake(dir.path()).expect("fake");
        let ctx = &app.ctx;
        let guest = FakeGuest::start().await.expect("guest");
        connect(ctx, &guest);
        // the guest tags 01; no client is enrolled any more
        let one = policy_for(&["02:00:00:00:00:01"]);
        ctx.areas.proxy_ca_cache.enroll.lock().link_layer = LinkLayerSync {
            pushed: Some(one),
            ..LinkLayerSync::default()
        };
        guest.set_link_layer_status(500);
        for i in 0..WITHDRAWAL_HOLD_LIMIT {
            let m = super::super::clients::refresh_tables(ctx)
                .await
                .expect("refresh");
            assert!(m.starts_with("interception tables held back"), "{i}: {m}");
            assert!(m.contains("HTTP 500"), "{m}");
            assert!(guest.aliases().is_empty());
            assert!(ctx.areas.proxy_ca_cache.enroll.lock().tables_dirty);
        }
        assert!(alarm_message(ctx).contains("Clients being withdrawn"));
        // the limit: the tables go anyway
        let m = super::super::clients::refresh_tables(ctx)
            .await
            .expect("refresh");
        assert!(!m.starts_with("interception tables held back"), "{m}");
        assert_eq!(guest.aliases().len(), 2);
        // the guest applies it again: withdrawn, the hold count resets
        guest.set_link_layer_status(200);
        let m = super::super::clients::refresh_tables(ctx)
            .await
            .expect("refresh");
        assert!(m.contains("pushed (0 enrolled"), "{m}");
        assert_eq!(ctx.areas.proxy_ca_cache.enroll.lock().link_layer.holds, 0);
        assert!(!alarm_active(ctx));
        // 503 (loaded, not effective) and 404 (no link-layer support)
        // reached the guest: nothing is held
        for code in [503, 404] {
            ctx.areas.proxy_ca_cache.enroll.lock().link_layer = LinkLayerSync {
                pushed: Some(policy_for(&["02:00:00:00:00:01"])),
                ..LinkLayerSync::default()
            };
            guest.set_link_layer_status(code);
            let m = super::super::clients::refresh_tables(ctx)
                .await
                .expect("refresh");
            assert!(
                !m.starts_with("interception tables held back"),
                "{code}: {m}"
            );
        }
        // hold_tables resets when nothing is pending
        assert!(hold_tables(ctx, true));
        assert!(!hold_tables(ctx, false));
        assert_eq!(ctx.areas.proxy_ca_cache.enroll.lock().link_layer.holds, 0);
    }
}
