//! Requirements: NET-010, PRE-001, QUAL-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42cf634d-0dbd-403b-9211-4e2bce55205d
//!
//! The host administration path (HW-01) before the role NICs move into
//! `br-wan`/`br-lan`, where they carry no host address:
//!
//! * at activation, the "host administration path" step, after the
//!   prerequisites and before anything on the host changes;
//! * when an applied configuration changes which NIC is WAN or LAN, the
//!   apply pipeline's `host-admin-path` step (through
//!   `config_security::ports::ApplyPorts::acknowledge_host_access`). The
//!   configuration apply of a running activation skips it for the roles
//!   that activation's own step checked ([`checked_by_running_activation`]):
//!   a re-activation after deactivate-and-restore keeps the applied
//!   revision, so its apply has a previous configuration, and by then the
//!   activation has already moved the role NICs into the bridges.
//!
//! The host check ([`super::ports::HostPort::advisories`]) runs with the
//! roles of the configuration being applied, and its `access.*` warnings
//! are recorded on the step. Those marked `ack_required` (an
//! administration session over a role NIC; no wired NIC with carrier and
//! a global address left outside WAN and LAN) ask for one approval with
//! the typed `APPROVE`. A denial, an expiry or no decision within the
//! approval wait fails the operation before the host changes. Nothing is
//! refused outright, the qualification profile included: a host
//! administered only from its local console is a valid setup. An operator
//! who approves through the session that is about to drop is told so in
//! the approval's impact text.

use super::{exclusivity, support};
use crate::app::AppState;
use crate::approvals::ApprovalSubject;
use crate::ops::{StepCx, StepError};
use vop_contracts::api::{HostAdvisory, HostAdvisoryLevel};
use vop_domain::approval::ApprovalKind;
use vop_domain::config::DesiredConfig;
use vop_domain::ids::{Actor, OperationId};

/// Id prefix of the administration path advisories (`vop_host::access`).
pub const ACCESS_PREFIX: &str = "access.";

/// The `access.*` warnings of `list`, in its order.
pub fn access_warnings(list: &[HostAdvisory]) -> Vec<&HostAdvisory> {
    list.iter()
        .filter(|a| a.id.starts_with(ACCESS_PREFIX) && a.level == HostAdvisoryLevel::Warning)
        .collect()
}

fn joined(list: &[&HostAdvisory]) -> String {
    list.iter()
        .map(|a| vop_host::advisories::text(a))
        .collect::<Vec<_>>()
        .join(" | ")
}

/// The roles of `cfg` differ from those of `applied` (a NIC other than
/// before becomes WAN or LAN, or a role is added or removed). A renamed
/// NIC with the same stable identity is no change.
pub fn roles_changed(applied: &DesiredConfig, cfg: &DesiredConfig) -> bool {
    role_ids(applied) != role_ids(cfg)
}

/// The stable identities of the WAN and LAN NICs of `cfg`.
type RoleIds = (Option<String>, Option<String>);

fn role_ids(c: &DesiredConfig) -> RoleIds {
    (
        c.interfaces.wan.as_ref().map(|n| n.stable_id()),
        c.interfaces.lan.as_ref().map(|n| n.stable_id()),
    )
}

/// The activation operation whose "host administration path" step checked
/// the administration path, and the roles it checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    operation: OperationId,
    roles: RoleIds,
}

/// Records that activation operation `op` checked (and, where needed, had
/// acknowledged) the administration path for the roles of `cfg`.
pub fn record_checked(ctx: &AppState, op: OperationId, cfg: &DesiredConfig) {
    *ctx.areas.lifecycle.admin_path_checked.lock() = Some(Checked {
        operation: op,
        roles: role_ids(cfg),
    });
}

/// True while the activation that checked the administration path for the
/// roles of `cfg` still runs. Its own configuration apply then asks no
/// second time: a re-activation after deactivate-and-restore keeps the
/// applied revision, so that apply has a previous configuration, and when
/// it runs the activation has already moved the role NICs into the
/// bridges (a new host check would see no administration path left and
/// ask again in the middle of the activation).
pub fn checked_by_running_activation(ctx: &AppState, cfg: &DesiredConfig) -> bool {
    let Some(c) = ctx.areas.lifecycle.admin_path_checked.lock().clone() else {
        return false;
    };
    c.roles == role_ids(cfg)
        && ctx
            .ops
            .get(c.operation)
            .ok()
            .flatten()
            .is_some_and(|o| !o.state.is_terminal())
}

/// Checks the administration path for the roles of `cfg` and, when a
/// warning needs it, waits for the operator's acknowledgement (approval
/// of `kind`, typed `APPROVE`). `change` names what moves the NICs
/// ("activation", "this change of the interface roles"); `actor` requests
/// the approval. Returns the text to record on the step (`None`: no
/// warning).
pub async fn ensure_admin_path(
    ctx: &AppState,
    cx: &StepCx,
    actor: Option<&Actor>,
    cfg: &DesiredConfig,
    kind: ApprovalKind,
    change: &str,
) -> Result<Option<String>, StepError> {
    let ports = ctx.areas.lifecycle.ports(ctx);
    let checks = ports.host.advisories(&support::roles(Some(cfg))).await;
    let warnings = access_warnings(&checks.advisories);
    if warnings.is_empty() {
        return Ok(None);
    }
    let (ack, rest): (Vec<&HostAdvisory>, Vec<&HostAdvisory>) =
        warnings.into_iter().partition(|a| a.ack_required);
    if ack.is_empty() {
        return Ok(Some(format!("warnings: {}", joined(&rest))));
    }
    let actor = actor.ok_or_else(|| {
        StepError::new(format!(
            "the host administration path needs an operator's acknowledgement: {}",
            joined(&ack)
        ))
    })?;
    let subject = ApprovalSubject::Other {
        kind,
        value: serde_json::json!({
            "host_access": ack
                .iter()
                .map(|a| serde_json::json!({ "id": a.id, "subject": a.subject }))
                .collect::<Vec<_>>(),
        }),
    };
    let mut impact = format!(
        "{}. A session over a WAN or LAN NIC drops when {change} proceeds. \
         Before approving, verify separate wired access, Ubuntu recovery over Wi-Fi or the local console. \
         Wi-Fi traffic bypasses vOPNsense inspection.",
        ack.iter()
            .map(|a| a.message.trim_end_matches('.'))
            .collect::<Vec<_>>()
            .join("; ")
    );
    if !rest.is_empty() {
        impact.push(' ');
        impact.push_str(&joined(&rest));
    }
    let mut p = exclusivity::request(
        ctx,
        actor,
        kind,
        subject,
        format!("acknowledge that {change} may cut the host's administration access"),
        impact,
        true,
    )?;
    cx.waiting_for_approval(
        p.id,
        "Waiting for approval of the host administration path (type APPROVE)",
    );
    let tuning = ctx.areas.lifecycle.tuning();
    exclusivity::decided(ctx, &mut p, tuning.approval_wait, tuning.poll).await?;
    let mut note = format!("acknowledged: {}", joined(&ack));
    if !rest.is_empty() {
        note.push_str(&format!("; warnings: {}", joined(&rest)));
    }
    Ok(Some(note))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::AppContext;
    use crate::areas::lifecycle::fakes;
    use std::time::Duration;
    use vop_contracts::api::ApprovalDecisionRequest;
    use vop_domain::approval::ApprovalDecision;
    use vop_domain::ids::OperationId;

    fn adv(id: &str, level: HostAdvisoryLevel, ack: bool) -> HostAdvisory {
        HostAdvisory {
            id: id.into(),
            level,
            req: "NET-010, PRE-001".into(),
            subject: Some("enp4s0".into()),
            message: format!("{id} message"),
            remedy: Some("connect elsewhere".into()),
            ack_required: ack,
        }
    }

    async fn decide(ctx: &AppState, d: ApprovalDecision) -> Vec<vop_domain::approval::Approval> {
        for _ in 0..500 {
            let pend = ctx.approvals.pending();
            if !pend.is_empty() {
                for a in &pend {
                    let req = ApprovalDecisionRequest {
                        confirmation: Some(crate::confirm::APPROVE.into()),
                        comment: None,
                    };
                    ctx.approvals
                        .decide(a.id, d, &crate::testkit::operator(), &req)
                        .await
                        .expect("decide");
                }
                return pend;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        Vec::new()
    }

    #[test]
    fn only_role_identity_changes_count() {
        let a = crate::testkit::valid_config();
        let mut renamed = a.clone();
        if let Some(w) = renamed.interfaces.wan.as_mut() {
            w.name = "eth9".into();
        }
        assert!(!roles_changed(&a, &renamed), "a rename keeps the identity");
        let mut swapped = a.clone();
        std::mem::swap(&mut swapped.interfaces.wan, &mut swapped.interfaces.lan);
        assert!(roles_changed(&a, &swapped));
        let mut dropped = a.clone();
        dropped.interfaces.lan = None;
        assert!(roles_changed(&a, &dropped));
        let w = [
            adv("access.role_nic_session", HostAdvisoryLevel::Warning, true),
            adv("access.session", HostAdvisoryLevel::Note, false),
            adv("firewall.ufw", HostAdvisoryLevel::Warning, false),
        ];
        let ids: Vec<&str> = access_warnings(&w).iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, vec!["access.role_nic_session"]);
    }

    #[tokio::test]
    async fn only_the_running_activation_skips_its_own_roles() {
        use crate::ops::OpSpec;
        use vop_domain::operation::ResourceDomain;
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = app.ctx.clone();
        let cfg = crate::testkit::valid_config();
        let mut swapped = cfg.clone();
        std::mem::swap(&mut swapped.interfaces.wan, &mut swapped.interfaces.lan);
        assert!(
            !checked_by_running_activation(&ctx, &cfg),
            "nothing checked"
        );

        let gate = std::sync::Arc::new(tokio::sync::Notify::new());
        let g = gate.clone();
        let op = ctx
            .ops
            .submit(
                OpSpec::new("setup.activate", ResourceDomain::Network).step(support::step(
                    "wait",
                    move |_| {
                        let g = g.clone();
                        async move {
                            g.notified().await;
                            Ok(())
                        }
                    },
                )),
            )
            .expect("submit");
        record_checked(&ctx, op, &cfg);
        assert!(checked_by_running_activation(&ctx, &cfg));
        let mut renamed = cfg.clone();
        if let Some(w) = renamed.interfaces.wan.as_mut() {
            w.name = "eth9".into();
        }
        assert!(
            checked_by_running_activation(&ctx, &renamed),
            "the same stable identities"
        );
        assert!(
            !checked_by_running_activation(&ctx, &swapped),
            "other roles than the activation checked"
        );
        gate.notify_one();
        ctx.ops.wait(op).await.expect("finished");
        assert!(
            !checked_by_running_activation(&ctx, &cfg),
            "a finished (or failed) activation no longer counts"
        );
    }

    #[tokio::test]
    async fn acknowledgement_flow() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = app.ctx.clone();
        let f = fakes::install(&ctx).await.expect("fakes");
        let cx = StepCx::detached(OperationId::new());
        let actor = crate::testkit::operator();
        let cfg = crate::testkit::valid_config();
        let run = |actor: Option<Actor>| {
            let (ctx, cx, cfg) = (ctx.clone(), cx.clone(), cfg.clone());
            async move {
                ensure_admin_path(
                    &ctx,
                    &cx,
                    actor.as_ref(),
                    &cfg,
                    ApprovalKind::Activation,
                    "activation",
                )
                .await
            }
        };

        // No finding: nothing recorded, no approval.
        assert_eq!(run(Some(actor.clone())).await.expect("ok"), None);
        assert_eq!(
            f.host.advisory_roles(),
            Some(support::roles(Some(&cfg))),
            "the roles of the configuration being applied"
        );

        // A warning without acknowledgement is only recorded.
        f.host.set_advisories(
            vec![
                adv(
                    "access.role_nic_default_route",
                    HostAdvisoryLevel::Warning,
                    false,
                ),
                adv("access.oob_console", HostAdvisoryLevel::Note, false),
            ],
            vec![],
        );
        let m = run(Some(actor.clone())).await.expect("ok").expect("note");
        assert!(
            m.starts_with("warnings: enp4s0: access.role_nic_default_route message"),
            "{m}"
        );
        assert!(ctx.approvals.pending().is_empty());

        // An acknowledgement: denied fails, approved records it.
        f.host.set_advisories(
            vec![
                adv("access.role_nic_session", HostAdvisoryLevel::Warning, true),
                adv(
                    "access.role_nic_default_route",
                    HostAdvisoryLevel::Warning,
                    false,
                ),
            ],
            vec![],
        );
        let c = ctx.clone();
        let denier = tokio::spawn(async move { decide(&c, ApprovalDecision::Denied).await });
        let e = run(Some(actor.clone())).await.expect_err("denied");
        assert!(e.0.contains("was denied"), "{e:?}");
        let asked = denier.await.expect("join");
        assert_eq!(asked.len(), 1);
        assert!(asked[0].disruptive, "typed APPROVE");
        assert_eq!(asked[0].kind, ApprovalKind::Activation);
        assert!(
            asked[0].impact.as_deref().is_some_and(|i| i
                .contains("access.role_nic_session message")
                && i.contains("access.role_nic_default_route message")
                && i.contains("drops when activation proceeds")
                && i.contains("Ubuntu recovery over Wi-Fi")
                && i.contains("bypasses vOPNsense inspection")),
            "{:?}",
            asked[0].impact
        );
        let c = ctx.clone();
        let approver = tokio::spawn(async move { decide(&c, ApprovalDecision::Approved).await });
        let m = run(Some(actor.clone()))
            .await
            .expect("approved")
            .expect("note");
        approver.await.expect("join");
        assert_eq!(
            m,
            "acknowledged: enp4s0: access.role_nic_session message; connect elsewhere; \
             warnings: enp4s0: access.role_nic_default_route message; connect elsewhere"
        );

        // Without an operator nobody can acknowledge.
        let e = run(None).await.expect_err("no operator");
        assert!(e.0.contains("needs an operator's acknowledgement"), "{e:?}");
    }
}
