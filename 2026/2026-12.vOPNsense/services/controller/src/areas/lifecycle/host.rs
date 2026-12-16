//! Requirements: PRE-001, PRE-002, PRE-003, DEV-001, QUAL-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4236f845-e657-481d-ac92-c353cd8d69bf
//!
//! Host discovery and prerequisites (design 9): `GET /host/inventory`,
//! `POST /host/rediscover`, `GET /host/prerequisites` and
//! `POST /host/prerequisites/install`. Discovery only reads; package and
//! service remedies run through the privileged helper with an approval
//! authorized by the requesting operator.

use super::ports::PrereqSummary;
use super::support::{self, invalid_state, read_only};
use crate::api::{self, extract::Operator};
use crate::app::AppState;
use crate::error::ApiResult;
use crate::ops::{OpSpec, StepError};
use axum::Json;
use axum::extract::State;
use axum::response::Response;
use vop_contracts::api::{HostInventory, PrerequisiteReport};
use vop_domain::approval::ApprovalKind;
use vop_domain::config::DesiredConfig;
use vop_domain::operation::ResourceDomain;
use vop_domain::validation::{IssueSeverity, ValidationIssue};

/// Last discovery results.
#[derive(Debug, Default)]
pub struct HostCache {
    /// Last inventory.
    pub inventory: Option<HostInventory>,
    /// Last prerequisite evaluation.
    pub prerequisites: Option<PrereqSummary>,
}

/// Collects a fresh inventory and caches it.
pub async fn collect_inventory(ctx: &AppState) -> HostInventory {
    let ports = ctx.areas.lifecycle.ports(ctx);
    let root = ctx.runtime_root().map(|r| r.path().to_path_buf());
    let cfg = support::current_config(ctx);
    let inv = ports
        .host
        .inventory(
            root.as_deref(),
            support::vm_uuid(ctx),
            &support::roles(cfg.as_ref()),
        )
        .await;
    ctx.areas.lifecycle.host.lock().inventory = Some(inv.clone());
    inv
}

/// Host-dependent warnings for a draft (`POST /config/drafts/{id}/validate`;
/// HW-01, HW-05): the warning-severity issues of
/// [`vop_network::validate::validate_network`] (a role NIC that carries
/// host addresses or the default route, a networkd file that would outrank
/// vOPNsense's port file, a NIC enslaved to another bridge, an active
/// NetworkManager connection, the fail-open disclosures). The NICs come
/// from the cached inventory, or from the cheap NIC list
/// ([`super::ports::HostPort::nics`]) before one was collected; a
/// validation never collects a full inventory. Errors are left out: they
/// would change validity on volatile host facts, and the role checks that
/// matter run again at activation against a fresh inventory.
pub async fn draft_host_warnings(ctx: &AppState, cfg: &DesiredConfig) -> Vec<ValidationIssue> {
    let cached = ctx
        .areas
        .lifecycle
        .host
        .lock()
        .inventory
        .as_ref()
        .map(|i| i.nics.clone());
    let (nics, errors) = match cached {
        Some(n) => (n, Vec::new()),
        None => {
            let applied = support::applied(ctx).map(|(_, c)| c);
            let l = ctx
                .areas
                .lifecycle
                .ports(ctx)
                .host
                .nics(&support::roles(applied.as_ref()))
                .await;
            (l.nics, l.errors)
        }
    };
    let mut out: Vec<ValidationIssue> = vop_network::validate::validate_network(cfg, &nics)
        .into_iter()
        .filter(|i| i.severity == IssueSeverity::Warning)
        .collect();
    if !errors.is_empty() {
        // Without these facts the warnings below may be missing (no
        // dual-management warning when nmcli timed out): say so.
        tracing::warn!(errors = %errors.join("; "), "host NIC facts incomplete for draft validation");
        out.push(ValidationIssue {
            path: "interfaces".into(),
            severity: IssueSeverity::Warning,
            message: format!(
                "host NIC facts are incomplete ({}): warnings about role NICs that carry host addresses or that another network manager configures may be missing",
                errors.join("; ")
            ),
            req: "NET-001".into(),
        });
    }
    out
}

/// Evaluates the prerequisites, caches them and records the setup
/// progress. The host advisories and their notes are attached to the
/// report; they never block (only `report.conditions` does). The
/// advisories use the roles of [`support::host_check_config`]: the applied
/// configuration while activated, else the draft the wizard activates.
pub async fn evaluate_prerequisites(ctx: &AppState) -> PrereqSummary {
    let cfg = support::host_check_config(ctx);
    evaluate_prerequisites_for(ctx, cfg.as_ref()).await
}

/// [`evaluate_prerequisites`] with the advisories evaluated for the roles
/// of `cfg` (the activation passes the draft it activates).
pub async fn evaluate_prerequisites_for(
    ctx: &AppState,
    cfg: Option<&DesiredConfig>,
) -> PrereqSummary {
    let ports = ctx.areas.lifecycle.ports(ctx);
    let mut s = ports.prerequisites_and_gate().await;
    if s.blocking.is_empty() && !s.report.conditions.is_empty() {
        s.blocking.clone_from(&s.report.conditions);
    }
    let checks = ports.host.advisories(&support::roles(cfg)).await;
    s.report.advisories.extend(checks.advisories);
    s.report.notes.extend(checks.notes);
    if ctx.setup.read().activated {
        // Only the helper sees nftables tables: the route guard's state
        // comes from its forwarding status (read-only, approval-exempt).
        match super::recovery::forwarding_status(ctx).await {
            Ok(st) => {
                vop_host::forwarding::route_guard_advisories(&st, &mut s.report.advisories);
            }
            Err(e) => s.report.notes.push(format!(
                "whether the route guard (inet {}) is loaded is unknown: the privileged helper's forwarding status could not be read ({e})",
                vop_contracts::privileged::NFT_ROUTE_GUARD_TABLE
            )),
        }
    }
    vop_host::advisories::sort_advisories(&mut s.report.advisories);
    {
        let mut setup = ctx.setup.write();
        setup.prerequisites_ok = !s.blocks();
        setup.gate_ok = s.gate_passed;
    }
    ctx.areas.lifecycle.host.lock().prerequisites = Some(s.clone());
    s
}

impl super::ports::LifecyclePorts {
    /// Gate and prerequisites combined: a failed OS gate blocks like a
    /// missing package (DEV-001).
    pub async fn prerequisites_and_gate(&self) -> PrereqSummary {
        let gate = self.host.gate().await;
        let mut s = self.host.prerequisites().await;
        s.gate_passed = gate.passed;
        if !gate.passed {
            // DEV-001: an unsupported OS is rejected before any operational
            // modification, so nothing is offered for installation.
            s.install_plan = None;
            s.service_plan.clear();
            for r in gate.reasons {
                if !s.report.conditions.contains(&r) {
                    s.report.conditions.push(r.clone());
                }
                s.blocking.push(r);
            }
        }
        s
    }
}

/// What the operator does about missing prerequisites in setup mode.
pub fn setup_mode_prerequisites_hint(s: &PrereqSummary) -> String {
    let packages = match &s.install_plan {
        Some(vop_contracts::privileged::PrivOp::InstallPackages { names }) if !names.is_empty() => {
            format!(
                " To install them now instead, run in a terminal: sudo apt-get install {}",
                names.join(" ")
            )
        }
        _ => String::new(),
    };
    format!(
        "the setup-mode controller runs without privileges, so it installs nothing. \
         Continue with Activate: the polkit installer installs the system service, \
         and the installed controller then installs the missing prerequisites \
         through the privileged helper (after your approval).{packages}"
    )
}

/// `GET /host/inventory`.
pub async fn inventory(State(ctx): State<AppState>) -> ApiResult<Json<HostInventory>> {
    let cached = ctx.areas.lifecycle.host.lock().inventory.clone();
    match cached {
        Some(i) => Ok(Json(i)),
        None => Ok(Json(collect_inventory(&ctx).await)),
    }
}

/// `POST /host/rediscover`: inventory and prerequisites again.
pub async fn rediscover(State(ctx): State<AppState>, op: Operator) -> ApiResult<Response> {
    let c = ctx.clone();
    let spec = OpSpec::new("host.rediscover", ResourceDomain::Independent)
        .by(Some(op.actor), op.origin)
        .step(read_only("collect inventory", move |cx| {
            let c = c.clone();
            async move {
                let inv = collect_inventory(&c).await;
                cx.report(format!("{} NICs", inv.nics.len()));
                let p = evaluate_prerequisites(&c).await;
                if p.blocks() {
                    cx.report(p.blocking.join("; "));
                }
                Ok(())
            }
        }));
    Ok(api::accepted(ctx.ops.submit(spec)?))
}

/// `GET /host/prerequisites`.
pub async fn prerequisites(State(ctx): State<AppState>) -> ApiResult<Json<PrerequisiteReport>> {
    Ok(Json(evaluate_prerequisites(&ctx).await.report))
}

/// `POST /host/prerequisites/install`: installs the missing packages and
/// applies the service remedies (approved by the requesting operator).
pub async fn install_prerequisites(
    State(ctx): State<AppState>,
    op: Operator,
) -> ApiResult<Response> {
    let gate = ctx.areas.lifecycle.ports(&ctx).host.gate().await;
    if !gate.passed {
        // DEV-001 / design 9: no modification on an unsupported host.
        let _ = evaluate_prerequisites(&ctx).await;
        return Err(invalid_state(format!(
            "the host operating system is not supported; nothing is installed: {}",
            gate.reasons.join("; ")
        )));
    }
    let s = evaluate_prerequisites(&ctx).await;
    if ctx.is_setup() {
        // Setup mode has no privileged helper yet (it is installed with the
        // service): say what to do instead of failing on its socket.
        return Err(invalid_state(setup_mode_prerequisites_hint(&s)));
    }
    let mut ops: Vec<_> = s.install_plan.into_iter().collect();
    ops.extend(s.service_plan);
    if ops.is_empty() {
        return Err(invalid_state(if s.blocking.is_empty() {
            "every prerequisite is already satisfied".to_owned()
        } else {
            format!(
                "nothing can be installed automatically: {}",
                s.blocking.join("; ")
            )
        }));
    }
    let mut spec = OpSpec::new("host.prerequisites.install", ResourceDomain::Updates)
        .by(Some(op.actor), op.origin)
        .not_cancellable();
    for (i, pop) in ops.into_iter().enumerate() {
        let c = ctx.clone();
        let name = format!("{} ({})", pop.name(), i + 1);
        spec = spec.step(support::step(&name, move |cx| {
            let c = c.clone();
            let pop = pop.clone();
            async move {
                let actor = support::actor_of(&cx)?;
                let summary = format!("prerequisites: {}", pop.name());
                support::priv_approved(&c, &actor, ApprovalKind::Prerequisites, pop, &summary)
                    .await
                    .map(|_| ())
                    .map_err(StepError::new)
            }
        }));
    }
    let c = ctx.clone();
    spec = spec.step(support::step("verify prerequisites", move |_| {
        let c = c.clone();
        async move {
            let s = evaluate_prerequisites(&c).await;
            if s.blocks() {
                return Err(StepError::new(s.blocking.join("; ")));
            }
            Ok(())
        }
    }));
    Ok(api::accepted(ctx.ops.submit(spec)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::AppContext;
    use crate::areas::lifecycle::fakes;
    use vop_domain::operation::OperationState;

    #[tokio::test]
    async fn discovery_and_install() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = app.ctx.clone();
        let f = fakes::install(&ctx).await.expect("fakes");
        let Json(inv) = inventory(State(ctx.clone())).await.expect("inv");
        assert_eq!(inv.nics.len(), 2);
        let _ = inventory(State(ctx.clone())).await.expect("cached");
        assert_eq!(f.host.inventories(), 1, "served from the cache");
        let Json(p) = prerequisites(State(ctx.clone())).await.expect("prereq");
        assert!(p.satisfied());
        assert!(ctx.setup.read().prerequisites_ok);
        let op = || Operator {
            actor: crate::testkit::operator(),
            via: crate::auth::Via::Socket,
            origin: crate::ops::Origin::Gui,
        };
        assert!(
            install_prerequisites(State(ctx.clone()), op())
                .await
                .is_err()
        );
        f.host.missing_package("ovmf");
        f.host.fail_gate("Ubuntu 26.04 required");
        let Json(p) = prerequisites(State(ctx.clone())).await.expect("prereq");
        assert!(!p.satisfied());
        assert!(p.conditions.iter().any(|c| c.contains("Ubuntu")));
        assert!(!ctx.setup.read().prerequisites_ok);
        // DEV-001: no modification while the OS gate fails.
        let e = install_prerequisites(State(ctx.clone()), op())
            .await
            .expect_err("gate");
        assert!(e.0.message.contains("not supported"), "{e:?}");
        assert!(
            ctx.ops
                .list(10)
                .expect("ops")
                .iter()
                .all(|o| o.kind != "host.prerequisites.install")
        );
        assert!(
            app.privileged
                .requests()
                .iter()
                .all(|r| r.op.name() != "install_packages")
        );
        let s = ctx
            .areas
            .lifecycle
            .ports(&ctx)
            .prerequisites_and_gate()
            .await;
        assert!(s.install_plan.is_none() && s.service_plan.is_empty());
        // Supported OS: the missing package is installed (approved by the
        // requesting operator) and verified.
        f.host.pass_gate();
        let resp = install_prerequisites(State(ctx.clone()), op())
            .await
            .expect("install");
        assert_eq!(resp.status(), 202);
        let ops = ctx.ops.list(10).expect("ops");
        let id = ops
            .iter()
            .find(|o| o.kind == "host.prerequisites.install")
            .expect("op")
            .id;
        let done = ctx.ops.wait(id).await.expect("done");
        assert_ne!(
            done.state,
            OperationState::Succeeded,
            "the fake still reports ovmf missing"
        );
        assert!(
            app.privileged
                .requests()
                .iter()
                .any(|r| r.op.name() == "install_packages")
        );
        f.host.satisfy_packages();
        let resp = rediscover(State(ctx.clone()), op())
            .await
            .expect("rediscover");
        assert_eq!(resp.status(), 202);
    }

    #[tokio::test]
    async fn advisories_are_attached_and_never_block() {
        use vop_contracts::api::{HostAdvisory, HostAdvisoryLevel};
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = app.ctx.clone();
        let f = fakes::install(&ctx).await.expect("fakes");
        let adv = |id: &str, level| HostAdvisory {
            id: id.into(),
            level,
            req: "PRE-001".into(),
            subject: None,
            message: format!("{id} message"),
            remedy: None,
            ack_required: false,
        };
        f.host.set_advisories(
            vec![
                adv("service.example", HostAdvisoryLevel::Note),
                adv("firewall.ufw", HostAdvisoryLevel::Warning),
            ],
            vec!["live ruleset not readable".into()],
        );
        let Json(p) = prerequisites(State(ctx.clone())).await.expect("prereq");
        assert!(p.satisfied(), "advisories never block");
        assert!(ctx.setup.read().prerequisites_ok);
        let ids: Vec<_> = p.advisories.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["firewall.ufw", "service.example"],
            "warnings first"
        );
        assert_eq!(p.notes, vec!["live ruleset not readable".to_owned()]);
        let cached = ctx.areas.lifecycle.host.lock().prerequisites.clone();
        let cached = cached.expect("cached");
        assert!(cached.blocking.is_empty());
        assert_eq!(cached.report.advisories.len(), 2);
        assert!(f.host.advisory_roles().is_some(), "roles were passed");
    }

    #[tokio::test]
    async fn draft_warnings_say_when_the_nic_facts_are_incomplete() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = app.ctx.clone();
        let f = fakes::install(&ctx).await.expect("fakes");
        let cfg = crate::testkit::valid_config();
        let incomplete = |w: &[ValidationIssue]| {
            w.iter()
                .filter(|i| i.message.contains("facts are incomplete"))
                .cloned()
                .collect::<Vec<_>>()
        };
        assert!(incomplete(&draft_host_warnings(&ctx, &cfg).await).is_empty());
        // nmcli timed out: no dual-management warning can be derived, and
        // the validation says so instead of showing nothing.
        f.host.set_nic_errors(vec![
            "network_management: NetworkManager device state unknown: timed out".into(),
        ]);
        let w = incomplete(&draft_host_warnings(&ctx, &cfg).await);
        assert_eq!(w.len(), 1, "{w:?}");
        assert_eq!(w[0].severity, IssueSeverity::Warning);
        assert_eq!(w[0].path, "interfaces");
        assert!(w[0].message.contains("NetworkManager device state unknown"));
        assert_eq!(f.host.nic_lists(), 2);
    }

    #[tokio::test]
    async fn route_guard_state_comes_from_the_helper_while_activated() {
        use vop_contracts::api::HostAdvisoryLevel;
        use vop_contracts::privileged::{PrivOp, PrivOutput};
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = app.ctx.clone();
        let _f = fakes::install(&ctx).await.expect("fakes");
        let asked = || {
            app.privileged
                .requests()
                .iter()
                .filter(|r| r.op.name() == PrivOp::HostForwardingStatus.name())
                .count()
        };
        let route_guard = |p: &PrerequisiteReport| {
            p.advisories
                .iter()
                .find(|a| a.id == vop_host::forwarding::ROUTE_GUARD_ID)
                .cloned()
        };
        // Not activated: no route guard expected, the helper is not asked.
        let Json(p) = prerequisites(State(ctx.clone())).await.expect("prereq");
        assert!(route_guard(&p).is_none());
        assert_eq!(asked(), 0);
        ctx.setup.write().activated = true;
        let status = |boot, fallback, route| {
            app.privileged.script(
                PrivOp::HostForwardingStatus.name(),
                Ok(PrivOutput::ForwardingStatus {
                    status: fakes::forwarding(boot, fallback, route),
                }),
            );
        };
        status(false, false, false);
        let Json(p) = prerequisites(State(ctx.clone())).await.expect("prereq");
        let a = route_guard(&p).expect("missing route guard");
        assert_eq!(a.level, HostAdvisoryLevel::Warning);
        assert!(p.satisfied(), "an advisory never blocks");
        assert_eq!(p.advisories[0].id, a.id, "warnings first");
        status(false, false, true);
        let Json(p) = prerequisites(State(ctx.clone())).await.expect("prereq");
        assert!(route_guard(&p).is_none(), "loaded");
        status(false, true, false);
        let Json(p) = prerequisites(State(ctx.clone())).await.expect("prereq");
        assert!(route_guard(&p).is_none(), "fail-open removes it on purpose");
        // No status (the fake's default answer): a note, no guess.
        let Json(p) = prerequisites(State(ctx.clone())).await.expect("prereq");
        assert!(route_guard(&p).is_none());
        assert!(
            p.notes
                .iter()
                .any(|n| n.contains("route guard") && n.contains("unknown")),
            "{:?}",
            p.notes
        );
        assert_eq!(asked(), 4);
    }

    #[tokio::test]
    async fn setup_mode_explains_how_prerequisites_get_installed() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake_with(dir.path(), crate::app::Mode::Setup).expect("fake");
        let ctx = app.ctx.clone();
        let f = fakes::install(&ctx).await.expect("fakes");
        f.host.missing_package("ovmf");
        let op = Operator {
            actor: crate::testkit::operator(),
            via: crate::auth::Via::Socket,
            origin: crate::ops::Origin::Gui,
        };
        let e = install_prerequisites(State(ctx.clone()), op)
            .await
            .expect_err("setup mode");
        assert!(e.0.message.contains("Activate"), "{e:?}");
        assert!(app.privileged.requests().is_empty(), "no helper call");
        // Only the OS gate holds the setup wizard at the prerequisites step.
        assert!(ctx.setup.read().gate_ok);
        assert!(!ctx.setup.read().prerequisites_ok);
        let hint = setup_mode_prerequisites_hint(&PrereqSummary {
            report: PrerequisiteReport {
                items: vec![],
                conditions: vec![],
                advisories: vec![],
                notes: vec![],
            },
            blocking: vec![],
            install_plan: Some(vop_contracts::privileged::PrivOp::InstallPackages {
                names: vec!["ovmf".into(), "qemu-utils".into()],
            }),
            service_plan: vec![],
            gate_passed: true,
        });
        assert!(
            hint.contains("sudo apt-get install ovmf qemu-utils"),
            "{hint}"
        );
    }
}
