//! Requirements: APP-001, APP-005, PRE-003, IMG-001, IMG-002, VM-001, VM-002, NET-001, NET-010, DAT-001, D09
//!
//! Runtime root and activation (design 4.3, 5.1, 11, D09).
//!
//! `POST /setup/runtime-root` validates and initializes (or reopens) the
//! runtime root, as the controller user first and through the privileged
//! `CreateRuntimeRoot` when the directory needs root to be created.
//!
//! `POST /setup/activate` (typed `ACTIVATE`) approves the planned draft and
//! runs the activation plan as one operation with rollback:
//!
//! | step                         | undo                                   |
//! |------------------------------|----------------------------------------|
//! | prerequisites                | –                                      |
//! | hypervisor exclusivity       | –                                      |
//! | host network capture         | – (kept for deactivate-and-restore)    |
//! | image download and verify    | – (verified image kept)                |
//! | VM definition and disks      | – (identity and disks kept)            |
//! | host bridge topology         | restore the pre-activation capture     |
//! | boot guard                   | boot guard removed                     |
//! | VM start, links down         | VM stopped                             |
//! | unattended bootstrap         | guest link dropped                     |
//! | configuration apply          | – (revision stays applied)             |
//! | links up once healthy        | recovery stopped                       |
//!
//! In setup mode the controller runs unprivileged: activation checks the
//! prerequisites and runs the polkit installer, which installs and starts
//! the system service; the plan above runs there.

use super::ports::{BootstrapRequest, PreparedImage, Reporter};
use super::support::{self, invalid_state, read_only, step, step_fn};
use super::{capabilities, exclusivity, host, network, recovery, startup, vm};
use crate::api::{self, extract::Json as JsonBody, extract::Operator};
use crate::app::AppState;
use crate::confirm;
use crate::error::{ApiFailure, ApiResult};
use crate::ops::{FnStep, OpSpec, Origin, StepCx, StepError};
use axum::extract::State;
use axum::response::Response;
use parking_lot::Mutex;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use vop_contracts::api::{ActivateRequest, ApplyDraft, ApproveDraft, RuntimeRootRequest};
use vop_contracts::errors::ApiErrorCode;
use vop_contracts::privileged::PrivOp;
use vop_domain::approval::ApprovalKind;
use vop_domain::config::DesiredConfig;
use vop_domain::ids::RevisionId;
use vop_domain::operation::{OperationState, ResourceDomain};
use vop_recovery::policy::RecoveryPhase;
use vop_storage::{RootPolicy, RuntimeRoot, StorageError};
use vop_virt::domain_xml::{DomainIdentity, MgmtNetworkSpec};
use vop_virt::{ConfirmableAction, OperatorConfirmation, ShutdownOutcome, StopAuthorization};

fn reporter(cx: &StepCx) -> Reporter {
    let cx = cx.clone();
    Arc::new(move |m| cx.report(m))
}

fn root_policy(ctx: &AppState) -> RootPolicy {
    RootPolicy {
        forbidden_prefixes: ctx.areas.lifecycle.ports(ctx).forbidden_roots,
        min_free_bytes: 0,
    }
}

/// Opens the runtime root at `path` (existing marker) or initializes it.
pub fn open_or_init(ctx: &AppState, path: &Path) -> Result<RuntimeRoot, StorageError> {
    let probe = ctx.areas.lifecycle.ports(ctx).fs_probe;
    let policy = root_policy(ctx);
    match vop_storage::RootMarker::read(path) {
        Ok(m) => RuntimeRoot::open_with(path, m.uuid, probe, policy),
        Err(_) => RuntimeRoot::initialize_new_with(path, probe, policy),
    }
}

fn permission_denied(e: &StorageError) -> bool {
    e.to_string().to_lowercase().contains("permission denied")
}

/// `POST /setup/runtime-root`.
pub async fn runtime_root(
    State(ctx): State<AppState>,
    op: Operator,
    JsonBody(req): JsonBody<RuntimeRootRequest>,
) -> ApiResult<Response> {
    if ctx.setup.read().activated {
        return Err(invalid_state(
            "the runtime root cannot change after activation",
        ));
    }
    let path = PathBuf::from(req.path.trim());
    if !path.is_absolute() {
        return Err(ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            "the runtime root must be an absolute path",
        ));
    }
    vop_storage::runtime_root::validate_root_path(&path, &root_policy(&ctx))
        .map_err(|e| ApiFailure::new(ApiErrorCode::ValidationFailed, e.to_string()))?;
    let c = ctx.clone();
    let spec = OpSpec::new("setup.runtime-root", ResourceDomain::Independent)
        .by(Some(op.actor), op.origin)
        .step(step("initialize runtime root", move |cx| {
            let c = c.clone();
            let path = path.clone();
            async move {
                let root = match open_or_init(&c, &path) {
                    Ok(r) => r,
                    Err(e) if permission_denied(&e) => {
                        let actor = support::actor_of(&cx)?;
                        cx.report("creating the directory with the privileged helper");
                        support::priv_approved(
                            &c,
                            &actor,
                            ApprovalKind::RuntimeRoot,
                            PrivOp::CreateRuntimeRoot { path: path.clone() },
                            &format!("create runtime root {}", path.display()),
                        )
                        .await
                        .map_err(StepError::new)?;
                        open_or_init(&c, &path).map_err(|e| StepError::new(e.to_string()))?
                    }
                    Err(e) => return Err(StepError::new(e.to_string())),
                };
                cx.report(format!(
                    "runtime root {} ({})",
                    root.path().display(),
                    root.uuid()
                ));
                c.set_runtime_root(root);
                Ok(())
            }
        }));
    Ok(api::accepted(ctx.ops.submit(spec)?))
}

/// `POST /setup/activate`.
pub async fn activate(
    State(ctx): State<AppState>,
    op: Operator,
    JsonBody(req): JsonBody<ActivateRequest>,
) -> ApiResult<Response> {
    if !confirm::matches(Some(&req.confirmation), confirm::ACTIVATE) {
        return Err(ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            format!(
                "type {} to activate vOPNsense; forwarding moves to the VM",
                confirm::ACTIVATE
            ),
        ));
    }
    let root = ctx
        .runtime_root()
        .ok_or_else(|| invalid_state("choose the runtime root first"))?;
    if let Some(id) = ctx.ops.busy(ResourceDomain::Network) {
        return Err(ApiFailure::new(
            ApiErrorCode::OperationInProgress,
            format!("operation {id} is changing the host network"),
        ));
    }
    let pre = host::evaluate_prerequisites(&ctx).await;
    if pre.blocks() {
        return Err(invalid_state(format!(
            "prerequisites missing: {}",
            pre.blocking.join("; ")
        )));
    }
    if ctx.is_setup() {
        let id = submit_handover(&ctx, &op, root.path().to_path_buf())?;
        ctx.setup.write().activation = Some(id);
        return Ok(api::accepted(id));
    }
    let draft = ctx.config_txn.draft(req.draft)?;
    ctx.config_txn.approve(
        &op.actor,
        req.draft,
        &ApproveDraft {
            plan_hash: req.plan_hash.clone(),
            confirmation: Some(confirm::APPLY.to_owned()),
        },
    )?;
    let id = ctx
        .ops
        .submit(plan(&ctx, &op, draft.config, req.draft, req.plan_hash))?;
    ctx.setup.write().activation = Some(id);
    Ok(api::accepted(id))
}

fn submit_handover(
    ctx: &AppState,
    op: &Operator,
    root: PathBuf,
) -> Result<vop_domain::ids::OperationId, crate::error::ApiFailure> {
    let c = ctx.clone();
    let spec = OpSpec::new("setup.activate", ResourceDomain::Network)
        .by(Some(op.actor.clone()), op.origin)
        .not_cancellable()
        .step(step("install system service", move |cx| {
            let c = c.clone();
            let root = root.clone();
            async move {
                let ports = c.areas.lifecycle.ports(&c);
                ports
                    .installer
                    .install_service(&root)
                    .await
                    .map_err(StepError::new)?;
                cx.report("system service installed; activation continues in vopnsensed");
                Ok(())
            }
        }));
    Ok(ctx.ops.submit(spec)?)
}

/// Shared values between the activation steps.
#[derive(Default)]
struct Shared {
    image: Mutex<Option<PreparedImage>>,
    capture: Mutex<Option<String>>,
}

fn root_of(c: &AppState) -> Result<RuntimeRoot, StepError> {
    c.runtime_root()
        .ok_or_else(|| StepError::new("no runtime root"))
}

/// The managed domain identity (generated once, VM-001).
fn identity(c: &AppState, root: &RuntimeRoot) -> Result<DomainIdentity, StepError> {
    let store = c.areas.lifecycle.store(c);
    store
        .update(|p| {
            let rec = p.vm.get_or_insert_with(|| {
                let id = DomainIdentity::generate(root.uuid());
                super::store::VmRecord {
                    uuid: id.uuid,
                    install_id: id.install_id,
                }
            });
            DomainIdentity {
                uuid: rec.uuid,
                install_id: rec.install_id,
            }
        })
        .map_err(|e| StepError::new(e.message))
}

/// The activation plan (D09).
fn plan(
    ctx: &AppState,
    op: &Operator,
    cfg: DesiredConfig,
    draft: RevisionId,
    plan_hash: String,
) -> OpSpec {
    let sh = Arc::new(Shared::default());
    let cfg = Arc::new(cfg);
    let mut spec = OpSpec::new("setup.activate", ResourceDomain::Network)
        .by(Some(op.actor.clone()), op.origin)
        .not_cancellable();

    let c = ctx.clone();
    spec = spec.step(read_only("check prerequisites", move |_| {
        let c = c.clone();
        async move {
            let p = host::evaluate_prerequisites(&c).await;
            if p.blocks() {
                return Err(StepError::new(p.blocking.join("; ")));
            }
            Ok(())
        }
    }));

    let (c, cf) = (ctx.clone(), cfg.clone());
    spec = spec.step(read_only("hypervisor exclusivity", move |cx| {
        let (c, cf) = (c.clone(), cf.clone());
        async move {
            let actor = support::actor_of(&cx)?;
            let lim =
                exclusivity::ensure_exclusive(&c, &cx, &actor, cf.qualification_profile).await?;
            if !lim.is_empty() {
                cx.report(format!("limitations: {}", lim.join("; ")));
            }
            Ok(())
        }
    }));

    let (c, s) = (ctx.clone(), sh.clone());
    spec = spec.step(read_only("capture host network", move |cx| {
        let (c, s) = (c.clone(), s.clone());
        async move {
            let cap = network::capture(&c, "pre-activation", true)
                .await
                .map_err(StepError::new)?;
            cx.report(format!("capture {}", cap.id));
            *s.capture.lock() = Some(cap.id);
            Ok(())
        }
    }));

    let (c, s, cf) = (ctx.clone(), sh.clone(), cfg.clone());
    spec = spec.step(read_only("download and verify image", move |cx| {
        let (c, s, cf) = (c.clone(), s.clone(), cf.clone());
        async move {
            let root = root_of(&c)?;
            let ports = c.areas.lifecycle.ports(&c);
            let img = ports
                .provisioner
                .prepare_image(root.path(), &cf, reporter(&cx))
                .await
                .map_err(StepError::new)?;
            cx.report(format!("OPNsense {} verified", img.version));
            *s.image.lock() = Some(img);
            Ok(())
        }
    }));

    let (c, s, cf) = (ctx.clone(), sh.clone(), cfg.clone());
    spec = spec.step(read_only("define VM", move |cx| {
        let (c, s, cf) = (c.clone(), s.clone(), cf.clone());
        async move {
            let root = root_of(&c)?;
            let img = s
                .image
                .lock()
                .clone()
                .ok_or_else(|| StepError::new("no image"))?;
            let hv = c.ports.hypervisor.clone();
            let mgmt = MgmtNetworkSpec::from_mgmt_cfg(&cf.mgmt)
                .map_err(|e| StepError::new(e.to_string()))?;
            vop_virt::hypervisor::ensure_mgmt_network(hv.as_ref(), &mgmt)
                .await
                .map_err(|e| StepError::new(e.to_string()))?;
            let ports = c.areas.lifecycle.ports(&c);
            ports
                .provisioner
                .prepare_disks(root.path(), &img, &cf.resources, reporter(&cx))
                .await
                .map_err(StepError::new)?;
            let id = identity(&c, &root)?;
            let out = vm::define_domain(&c, root.path(), id, &cf.resources, cf.wan.mac)
                .await
                .map_err(StepError::new)?;
            cx.report(format!("domain {}: {out:?}", id.uuid));
            capabilities::mark(
                &c,
                vop_domain::capability::CapabilityId::Hypervisor,
                true,
                "domain defined",
            );
            Ok(())
        }
    }));

    // Undo steps run with the requesting operator's authority (the undo
    // context carries no actor).
    let undo_actor = op.actor.clone();
    let (c, cf, c2, s, ua) = (
        ctx.clone(),
        cfg.clone(),
        ctx.clone(),
        sh.clone(),
        undo_actor.clone(),
    );
    spec = spec.step(
        step("apply host bridge topology", move |cx| {
            let (c, cf) = (c.clone(), cf.clone());
            async move {
                let actor = support::actor_of(&cx)?;
                let nics = support::host_nics(&c, &cf).await.map_err(StepError::new)?;
                let topo = vop_network::HostTopology::from_config(&cf, &nics)
                    .map_err(|e| StepError::new(e.to_string()))?;
                support::priv_approved(
                    &c,
                    &actor,
                    ApprovalKind::Activation,
                    PrivOp::ApplyHostTopology {
                        spec: topo.to_spec(cf.wan.mac),
                    },
                    "activation: host bridge topology",
                )
                .await
                .map(|_| ())
                .map_err(StepError::new)
            }
        })
        .with_undo(step_fn(move |_| {
            let (c, s, actor) = (c2.clone(), s.clone(), ua.clone());
            async move {
                let Some(capture_id) = s.capture.lock().clone() else {
                    return Err(StepError::new("no capture to restore"));
                };
                support::priv_approved(
                    &c,
                    &actor,
                    ApprovalKind::Restore,
                    PrivOp::RestoreHostNetwork { capture_id },
                    "activation rollback: restore host network",
                )
                .await
                .map(|_| ())
                .map_err(StepError::new)
            }
        })),
    );

    let (c, cf, c2) = (ctx.clone(), cfg.clone(), ctx.clone());
    spec = spec.step(
        step("boot guard", move |_| {
            let (c, cf) = (c.clone(), cf.clone());
            async move {
                let nics = support::host_nics(&c, &cf).await.map_err(StepError::new)?;
                recovery::boot_guard_on(&c, &nics)
                    .await
                    .map_err(StepError::new)
            }
        })
        .with_undo(step_fn(move |_| {
            let c = c2.clone();
            async move { recovery::boot_guard_off(&c).await.map_err(StepError::new) }
        })),
    );

    let (c, c2, ua) = (ctx.clone(), ctx.clone(), undo_actor);
    spec = spec.step(
        step("start VM with links down", move |_| {
            let c = c.clone();
            async move {
                let uuid =
                    support::vm_uuid(&c).ok_or_else(|| StepError::new("the VM is not defined"))?;
                let st = c
                    .ports
                    .hypervisor
                    .domain_state(uuid)
                    .await
                    .map_err(|e| StepError::new(e.to_string()))?;
                if !st.is_active() {
                    c.ports
                        .hypervisor
                        .start(uuid)
                        .await
                        .map_err(|e| StepError::new(e.to_string()))?;
                }
                Ok(())
            }
        })
        .with_undo(step_fn(move |_| {
            let (c, actor) = (c2.clone(), ua.clone());
            async move { stop_for_rollback(&c, &actor).await }
        })),
    );

    let (c, cf, c2, s) = (ctx.clone(), cfg.clone(), ctx.clone(), sh.clone());
    spec = spec.step(
        step("unattended bootstrap", move |cx| {
            let (c, cf, s) = (c.clone(), cf.clone(), s.clone());
            async move {
                let root = root_of(&c)?;
                let uuid =
                    support::vm_uuid(&c).ok_or_else(|| StepError::new("the VM is not defined"))?;
                let image = s
                    .image
                    .lock()
                    .clone()
                    .ok_or_else(|| StepError::new("no image"))?;
                let ports = c.areas.lifecycle.ports(&c);
                let t = c.areas.lifecycle.tuning();
                let req = BootstrapRequest {
                    config: (*cf).clone(),
                    runtime_root: root.path().to_path_buf(),
                    vm_uuid: uuid,
                    image,
                    stage_timeout: t.activation_health_timeout,
                    poll: t.poll,
                };
                ports
                    .provisioner
                    .bootstrap(&req, &c.ports.guest, &c.ports.opn_api, reporter(&cx))
                    .await
                    .map_err(StepError::new)?;
                let link = c.ports.guest.clone();
                let ok = support::wait_until(t.activation_health_timeout, t.poll, || {
                    let link = link.clone();
                    async move {
                        match link.client() {
                            Ok(cl) => cl.health().await.is_ok(),
                            Err(_) => false,
                        }
                    }
                })
                .await;
                if !ok {
                    return Err(StepError::new(
                        "vop-guestd did not answer after the bootstrap",
                    ));
                }
                capabilities::heartbeat(&c, true);
                Ok(())
            }
        })
        .with_undo(step_fn(move |_| {
            let c = c2.clone();
            async move {
                c.ports.guest.clear();
                c.ports.opn_api.clear();
                Ok(())
            }
        })),
    );

    // The guest holds the inspection CA (and `vop-icapd` the probe key)
    // before the first apply renders a proxy model referencing it. Without
    // a CA backend (not wired yet) this reports and continues; the CA
    // area distributes later.
    let (c, cf) = (ctx.clone(), cfg.clone());
    spec = spec.step(read_only("distribute inspection CA", move |cx| {
        let (c, cf) = (c.clone(), cf.clone());
        async move {
            match crate::areas::proxy_ca_cache::ca::distribute_now(&c, Some(&cf)).await {
                Ok(Some(m)) => cx.report(m),
                Ok(None) => cx
                    .report("the inspection CA is not available yet; it is distributed once wired"),
                // Routing does not depend on it: the distribution stays
                // pending (alarm) and is retried by the CA area.
                Err(e) => cx.report(format!("inspection CA distribution pending: {}", e.0)),
            }
            if let Some(m) = crate::wiring::deliver_probe_key(&c).await {
                cx.report(m);
            }
            Ok(())
        }
    }));

    let c = ctx.clone();
    spec = spec.step(read_only("apply configuration", move |cx| {
        let c = c.clone();
        let plan_hash = plan_hash.clone();
        async move {
            let actor = support::actor_of(&cx)?;
            let id = c
                .config_txn
                .apply(&actor, Origin::System, draft, &ApplyDraft { plan_hash })
                .await
                .map_err(|e| StepError::new(e.message))?;
            match c.ops.wait(id).await {
                Some(o) if o.state == OperationState::Succeeded => Ok(()),
                Some(o) => Err(StepError::new(format!(
                    "configuration apply {:?}: {}",
                    o.state,
                    o.message.unwrap_or_default()
                ))),
                None => Err(StepError::new("configuration apply vanished")),
            }
        }
    }));

    let (c, cf, c2) = (ctx.clone(), cfg.clone(), ctx.clone());
    spec = spec.step(
        step("links up once healthy", move |cx| {
            let (c, cf) = (c.clone(), cf.clone());
            async move {
                capabilities::register(&c, &cf);
                startup::supervise(&c);
                recovery::start(&c, &cf, true)
                    .await
                    .map_err(StepError::new)?;
                let t = c.areas.lifecycle.tuning();
                let l = c.clone();
                let ok = support::wait_until(t.activation_health_timeout, t.poll, || {
                    let l = l.clone();
                    async move {
                        l.areas
                            .lifecycle
                            .recovery_status()
                            .is_some_and(|s| s.phase != RecoveryPhase::Boot)
                    }
                })
                .await;
                if !ok {
                    return Err(StepError::new(
                        "the guest was not verified healthy; links stay down",
                    ));
                }
                cx.report("links up, boot guard released");
                Ok(())
            }
        })
        .with_undo(step_fn(move |_| {
            let c = c2.clone();
            async move {
                recovery::stop(&c);
                Ok(())
            }
        })),
    );

    let c = ctx.clone();
    spec = spec.step(FnStep::new(
        "activated",
        step_fn(move |_| {
            let c = c.clone();
            async move {
                c.areas
                    .lifecycle
                    .store(&c)
                    .update(|p| p.activated = true)
                    .map_err(|e| StepError::new(e.message))?;
                let mut s = c.setup.write();
                s.activated = true;
                s.prerequisites_ok = true;
                Ok(())
            }
        }),
    ));
    spec
}

async fn stop_for_rollback(c: &AppState, actor: &vop_domain::ids::Actor) -> Result<(), StepError> {
    let Some(uuid) = support::vm_uuid(c) else {
        return Ok(());
    };
    recovery::stop(c);
    c.areas.lifecycle.expect_stop();
    let t = c.areas.lifecycle.tuning();
    let out = c
        .ports
        .hypervisor
        .shutdown_graceful(uuid, t.shutdown_timeout)
        .await
        .map_err(|e| StepError::new(e.to_string()))?;
    if out == ShutdownOutcome::TimedOut {
        let conf = OperatorConfirmation::verify(
            &actor.user,
            ConfirmableAction::ForceStop,
            ConfirmableAction::ForceStop.confirmation_phrase(),
        )
        .map_err(|e| StepError::new(e.to_string()))?;
        c.areas.lifecycle.expect_stop();
        c.ports
            .hypervisor
            .destroy(uuid, &StopAuthorization::Operator(conf))
            .await
            .map_err(|e| StepError::new(e.to_string()))?;
    }
    c.ports.guest.clear();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{AppContext, Mode};
    use crate::areas::lifecycle::fakes;

    fn op() -> Operator {
        Operator {
            actor: crate::testkit::operator(),
            via: crate::auth::Via::Socket,
            origin: Origin::Gui,
        }
    }

    #[tokio::test]
    async fn runtime_root_and_setup_handover() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake_with(dir.path(), Mode::Setup).expect("fake");
        let ctx = app.ctx.clone();
        let f = fakes::install(&ctx).await.expect("fakes");
        let req = |p: &str| JsonBody(RuntimeRootRequest { path: p.into() });
        assert!(
            runtime_root(State(ctx.clone()), op(), req("relative"))
                .await
                .is_err()
        );
        let bad = ActivateRequest {
            draft: RevisionId(1),
            plan_hash: "h".into(),
            confirmation: "ACTIVATE".into(),
        };
        assert!(
            activate(State(ctx.clone()), op(), JsonBody(bad.clone()))
                .await
                .is_err(),
            "no root"
        );
        let root = dir.path().join("root");
        let resp = runtime_root(State(ctx.clone()), op(), req(root.to_str().expect("utf8")))
            .await
            .expect("root");
        assert_eq!(resp.status(), 202);
        assert!(
            support::wait_until(
                std::time::Duration::from_secs(5),
                std::time::Duration::from_millis(10),
                || {
                    let c = ctx.clone();
                    async move { c.runtime_root().is_some() }
                }
            )
            .await
        );
        let uuid = ctx.runtime_root().expect("root").uuid();
        // Reopening keeps the identity.
        assert_eq!(open_or_init(&ctx, &root).expect("reopen").uuid(), uuid);
        let wrong = ActivateRequest {
            confirmation: "activate".into(),
            ..bad.clone()
        };
        assert!(
            activate(State(ctx.clone()), op(), JsonBody(wrong))
                .await
                .is_err()
        );
        f.host.missing_package("ovmf");
        assert!(
            activate(State(ctx.clone()), op(), JsonBody(bad.clone()))
                .await
                .is_err(),
            "prerequisites"
        );
        f.host.satisfy_packages();
        let resp = activate(State(ctx.clone()), op(), JsonBody(bad))
            .await
            .expect("handover");
        assert_eq!(resp.status(), 202);
        let id = ctx.setup.read().activation.expect("op");
        let done = ctx.ops.wait(id).await.expect("done");
        assert_eq!(done.state, OperationState::Succeeded);
        assert_eq!(f.installer.installs.lock().as_slice(), &[root]);
        assert!(!permission_denied(&StorageError::NotEmpty {
            path: "/x".into()
        }));
    }
}
