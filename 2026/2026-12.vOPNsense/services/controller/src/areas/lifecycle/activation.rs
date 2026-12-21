//! Requirements: APP-001, APP-005, PRE-003, IMG-001, IMG-002, VM-001, VM-002, NET-001, NET-010, DAT-001, D09
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42ac8b65-e3bb-4c3d-80a0-6db5c1a273eb
//!
//! Runtime root and activation (design 4.3, 5.1, 11, D09).
//!
//! `POST /setup/runtime-root` validates and initializes (or reopens) the
//! runtime root, as the controller user first and through the privileged
//! `CreateRuntimeRoot` when the directory needs root to be created. In
//! setup mode there is no privileged helper yet: a root the operator
//! cannot create is recorded as pending and the polkit installer creates
//! it at the handover.
//!
//! `POST /setup/activate` (typed `ACTIVATE`) approves the planned draft and
//! runs the activation plan as one operation with rollback:
//!
//! | step                         | undo                                   |
//! |------------------------------|----------------------------------------|
//! | prerequisites                | –                                      |
//! | host administration path     | –                                      |
//! | hypervisor exclusivity       | –                                      |
//! | host network capture         | – (kept for deactivate-and-restore)    |
//! | image download and verify    | – (verified image kept)                |
//! | VM definition and disks      | – (identity and disks kept)            |
//! | host bridge topology         | restore the capture, then route guard  |
//! |                              | removed                                |
//! | boot guard                   | boot guard removed                     |
//! | VM start, links down         | VM stopped                             |
//! | unattended bootstrap         | guest link dropped                     |
//! | configuration apply          | – (revision stays applied)             |
//! | synchronize IDS rules        | – (policy follows applied revision)    |
//! | check recovery status        | recovery stopped                       |
//!
//! The boot guard step also loads the route guard `inet
//! vopnsense_failclosed` (HW-04): with libvirt's `default` NAT network
//! active, `ip_forward` is 1 and every interface's IPv4 `forwarding` with
//! it, so the host would route between br-wan and br-lan; the route guard
//! drops that whatever the sysctls say, and stays loaded after activation.
//! A rollback removes it only after the capture is restored (the bridges
//! are gone), as deactivate-and-restore does, so a failed restore leaves
//! the host closed.
//!
//! The prerequisites step records the host's warning advisories on itself;
//! the host bridge topology step records the helper's result (bridge
//! netfilter keys turned off, the HW-05 NetworkManager and address
//! warnings).
//! The host administration path step (HW-01, [`super::admin_path`]) asks
//! for an acknowledgement (typed `APPROVE`) when an administration session
//! runs over a role NIC or no wired NIC stays outside the roles; a denial
//! fails activation before the host changes. When the unattended
//! bootstrap fails or the guest agent does not answer, the error names
//! the first host firewall warning about the guest's connections on
//! `vopmgmt0` (HW-03) from the prerequisites evaluated in the first step.
//!
//! In setup mode the controller runs unprivileged: activation checks only
//! the OS gate (DEV-001) and runs the polkit installer (`--handover`),
//! which installs the system service and queues its start. The setup-mode
//! controller then stops (it holds the instance socket and the HTTPS port
//! the service waits for, design 4.3). The installed controller continues
//! Initial Configuration: it installs the missing prerequisites through
//! the privileged helper and runs the plan above. Drafts and approvals of
//! the setup-mode controller live in its ephemeral state directory and are
//! not carried over; the operator is told so.

use super::ports::{BootstrapRequest, PreparedImage, Reporter};
use super::support::{self, invalid_state, read_only, step, step_fn};
use super::{admin_path, capabilities, exclusivity, host, network, recovery, startup, vm};
use crate::api::{self, extract::Json as JsonBody, extract::Operator};
use crate::app::AppState;
use crate::areas::config_security;
use crate::config_txn::{ActivationApproval, ActivationGrant};
use crate::confirm;
use crate::error::{ApiFailure, ApiResult};
use crate::ops::{FnStep, OpSpec, StepCx, StepError};
use axum::extract::State;
use axum::response::Response;
use parking_lot::Mutex;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use vop_contracts::api::{ActivateRequest, ApproveDraft, RuntimeRootRequest};
use vop_contracts::errors::ApiErrorCode;
use vop_contracts::privileged::{PrivOp, PrivOutput};
use vop_domain::approval::ApprovalKind;
use vop_domain::capability::{CapStatus, CapabilityId};
use vop_domain::config::DesiredConfig;
use vop_domain::ids::RevisionId;
use vop_domain::operation::{OperationState, ResourceDomain};
use vop_domain::policy::FailurePolicy;
use vop_domain::state::LifecyclePhase;
use vop_recovery::policy::{RecoveryPhase, RecoveryStatus};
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

/// The runtime root of the installed service (normal mode): the root
/// recorded in install.toml, else the one opened at startup. `None` in
/// setup mode, where the root is still being chosen. The installer writes
/// the QEMU search ACL, the `ReadWritePaths=` sandbox drop-ins and
/// install.toml (which the privileged helper and the next start read) for
/// this root only, so another root must not be adopted at run time.
fn installed_runtime_root(ctx: &AppState) -> Option<PathBuf> {
    if ctx.is_setup() {
        return None;
    }
    ctx.settings
        .install
        .as_ref()
        .map(|i| i.runtime_root.clone())
        .or_else(|| ctx.runtime_root().map(|r| r.path().to_path_buf()))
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
    if let Some(installed) = installed_runtime_root(&ctx)
        && installed != path
    {
        return Err(invalid_state(format!(
            "the installed service uses the runtime root {} (/etc/vopnsense/install.toml); the QEMU \
             access ACL (/etc/tmpfiles.d/vopnsense-runtime-root.conf), the service sandboxes and \
             the privileged helper are set up for that root only. To use {} instead, reinstall \
             the service with scripts/host/install-service.sh --runtime-root {} (the data in the \
             current root is not moved)",
            installed.display(),
            path.display(),
            path.display()
        )));
    }
    let c = ctx.clone();
    let spec = OpSpec::new("setup.runtime-root", ResourceDomain::Independent)
        .by(Some(op.actor), op.origin)
        .step(step("initialize runtime root", move |cx| {
            let c = c.clone();
            let path = path.clone();
            async move {
                let root = match open_or_init(&c, &path) {
                    Ok(r) => r,
                    Err(e) if permission_denied(&e) && c.is_setup() => {
                        pending_root(&path).map_err(StepError::new)?;
                        cx.report(format!(
                            "{} needs administrator rights to create; the polkit installer \
                             creates it when the system service is installed (Activate)",
                            path.display()
                        ));
                        c.setup.write().pending_runtime_root = Some(path.clone());
                        return Ok(());
                    }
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
                c.setup.write().pending_runtime_root = None;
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
    if ctx.is_setup() {
        let root = ctx
            .runtime_root()
            .map(|r| r.path().to_path_buf())
            .or_else(|| ctx.setup.read().pending_runtime_root.clone())
            .ok_or_else(|| invalid_state("choose the runtime root first"))?;
        // DEV-001: nothing is installed on an unsupported host. Packages are
        // installed later by the installed service (design 4.3).
        let pre = host::evaluate_prerequisites(&ctx).await;
        if !pre.gate_passed {
            return Err(invalid_state(format!(
                "the host operating system is not supported: {}",
                pre.blocking.join("; ")
            )));
        }
        let id = submit_handover(&ctx, &op, root)?;
        ctx.setup.write().activation = Some(id);
        return Ok(api::accepted(id));
    }
    if ctx.runtime_root().is_none() {
        return Err(invalid_state("choose the runtime root first"));
    }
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
    let draft = ctx.config_txn.draft(req.draft)?;
    let approval = ctx.config_txn.approve_activation(
        &op.actor,
        req.draft,
        &ApproveDraft {
            plan_hash: req.plan_hash,
            confirmation: Some(confirm::APPLY.to_owned()),
        },
    )?;
    let txn = ctx.config_txn.clone();
    let actor = op.actor.clone();
    let revision = req.draft;
    let on_failure = move |operation| {
        if let Err(e) = txn.activation_failed(&actor, revision, operation) {
            tracing::warn!(revision = %revision, error = %e, "could not preserve activation draft");
        }
    };
    let failed = on_failure.clone();
    let spec = plan(&ctx, &op, revision, draft.config, approval).on_finish(move |result| {
        if result.state != OperationState::Succeeded {
            failed(Some(result.id));
        }
    });
    let id = ctx.ops.submit(spec).inspect_err(|_| on_failure(None))?;
    ctx.setup.write().activation = Some(id);
    Ok(api::accepted(id))
}

/// Operator message at the end of the setup-mode handover.
pub const HANDOVER_DONE: &str = "system service installed and starting; this setup-mode controller \
     stops now. Reopen the GUI (./run.sh or vopnsensectl open-gui) to continue Initial \
     Configuration in the installed controller: it installs the missing prerequisites and runs \
     the activation. Settings entered in setup mode are not carried over; enter them there again.";

/// Checks that `path` can become a runtime root created by the installer:
/// absent, or an empty directory (the installer refuses anything else).
fn pending_root(path: &Path) -> Result<(), String> {
    match std::fs::read_dir(path) {
        Ok(mut entries) => {
            if entries.next().is_some() {
                Err(format!(
                    "{} is not empty and has no runtime-root marker",
                    path.display()
                ))
            } else {
                Ok(())
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        // Unreadable to the operator: the installer checks it as root.
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Ok(()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Operator-facing reason for a failed polkit installer run (`pkexec`
/// exit status and the installer's error output).
pub fn installer_failure(code: Option<i32>, stderr: &str, root: &Path) -> String {
    let last = stderr
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or_default();
    if stderr.contains("No authentication agent found") {
        return format!(
            "no polkit authentication agent runs in this session (for example an SSH login), so \
             no password prompt could be shown. Run in a terminal on this host: \
             scripts/host/install-service.sh --runtime-root {} --start (it asks for the \
             administrator password there); this setup-mode controller stops by itself once \
             the service is installed",
            root.display()
        );
    }
    match code {
        Some(126) => "authorization dismissed (polkit): nothing was installed".to_owned(),
        Some(127 | 77) => format!("authorization denied (polkit): nothing was installed. {last}")
            .trim_end()
            .to_owned(),
        code => format!("installer failed ({code:?}): {last}"),
    }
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
                cx.report(HANDOVER_DONE);
                // Release the instance socket and the HTTPS port the queued
                // service waits for (design 4.3), once this operation's
                // result has been published.
                let grace = c.areas.lifecycle.tuning().handover_grace;
                let stop = c.shutdown.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(grace).await;
                    stop.cancel();
                });
                Ok(())
            }
        }));
    Ok(ctx.ops.submit(spec)?)
}

/// Shared values between the activation steps.
#[derive(Default)]
struct Shared {
    grant: Mutex<Option<ActivationGrant>>,
    image: Mutex<Option<PreparedImage>>,
    capture: Mutex<Option<String>>,
}

fn root_of(c: &AppState) -> Result<RuntimeRoot, StepError> {
    c.runtime_root()
        .ok_or_else(|| StepError::new("no runtime root"))
}

/// The management network of the approved configuration. One left by an
/// earlier activation with other addresses is replaced while the VM is off:
/// the operator approved the new addresses with `ACTIVATE`.
async fn ensure_mgmt_network(
    c: &AppState,
    cx: &crate::ops::StepCx,
    spec: &MgmtNetworkSpec,
) -> Result<(), StepError> {
    use vop_virt::hypervisor::{ensure_mgmt_network, update_mgmt_network};
    let fail = |e: vop_virt::VirtError| StepError::new(e.to_string());
    let hv = c.ports.hypervisor.as_ref();
    let mismatch = match ensure_mgmt_network(hv, spec).await {
        Ok(_) => return Ok(()),
        Err(e @ vop_virt::VirtError::MgmtNetworkMismatch { .. }) => e,
        Err(e) => return Err(fail(e)),
    };
    if let Some(uuid) = support::vm_uuid(c) {
        match hv.domain_state(uuid).await {
            Ok(s) if s.is_active() => return Err(fail(mismatch)),
            Ok(_) | Err(vop_virt::VirtError::DomainNotFound(_)) => {}
            Err(e) => return Err(fail(e)),
        }
    }
    let action = ConfirmableAction::UpdateMgmtNetwork;
    let actor = support::actor_of(cx)?;
    let conf = OperatorConfirmation::verify(&actor.user, action, action.confirmation_phrase())
        .map_err(fail)?;
    update_mgmt_network(hv, spec, &conf).await.map_err(fail)?;
    cx.note_step("the management network was replaced with the approved addresses");
    Ok(())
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

/// Restores the pre-activation host network capture (undo of the
/// topology step, and its own clean-up when it fails).
async fn restore_capture(
    c: &AppState,
    s: &Shared,
    actor: &vop_domain::ids::Actor,
) -> Result<(), StepError> {
    let Some(capture_id) = s.capture.lock().clone() else {
        return Err(StepError::new("no capture to restore"));
    };
    support::priv_approved(
        c,
        actor,
        ApprovalKind::Restore,
        PrivOp::RestoreHostNetwork { capture_id },
        "activation rollback: restore host network",
    )
    .await
    .map(|_| ())
    .map_err(StepError::new)
}

/// `msg` plus the first host firewall warning about the guest's
/// connections to the controller on `vopmgmt0` (HW-03), from the
/// prerequisites evaluated at the start of the activation: a firewall that
/// drops them makes the unattended bootstrap wait until it times out.
fn with_firewall_hint(c: &AppState, msg: String) -> String {
    let hint = c
        .areas
        .lifecycle
        .host
        .lock()
        .prerequisites
        .as_ref()
        .and_then(|p| {
            p.report
                .advisories
                .iter()
                .find(|a| vop_host::firewall::drops_guest_connections(a))
                .map(vop_host::advisories::text)
        });
    match hint {
        Some(h) => format!(
            "{msg}; the host firewall may be dropping the guest's connections to the controller \
             on vopmgmt0: {h}"
        ),
        None => msg,
    }
}

/// Leaving Boot may mean recovery has just begun enforcing an outage
/// policy. The revision is already applied and recovery owns the links.
/// Keep the policy in force and record what it has actually verified.
fn recovery_outcome(
    ctx: &AppState,
    cfg: &DesiredConfig,
    status: &RecoveryStatus,
) -> Option<String> {
    let problem = match status.phase {
        RecoveryPhase::Boot => return None,
        RecoveryPhase::Normal => return Some("links up, boot guard released".into()),
        RecoveryPhase::InspectionOutage => "an inspection outage",
        RecoveryPhase::EnforcementLoss => "a VM, firewall or routing failure",
    };
    let policy = match status
        .active_failure
        .as_ref()
        .map_or(status.selected_policy, |f| f.policy)
    {
        FailurePolicy::FailClosed => "fail-closed",
        FailurePolicy::FailOpen => "fail-open",
    };
    let mut note = format!("Warning. Configuration applied with {problem}.");
    if status.phase == RecoveryPhase::InspectionOutage {
        let failed: Vec<_> = ctx
            .state
            .snapshot()
            .capabilities
            .into_iter()
            .filter(|c| {
                c.enabled
                    && c.status == CapStatus::Failed
                    && (c.id.is_inspection() || c.id == CapabilityId::IdsNetwork)
            })
            .map(|c| match c.id {
                CapabilityId::Proxy => "proxy (Squid)",
                id => id.as_str(),
            })
            .collect();
        if !failed.is_empty() {
            note.push_str(&format!(" Health checks failed for {}.", failed.join(", ")));
        }
    }
    if status.entered_at.is_some() {
        note.push_str(&format!(
            " Recovery confirmed the {policy} policy is in effect."
        ));
    } else {
        note.push_str(&format!(" Recovery is applying the {policy} policy."));
    }
    // The renderer skips these models until their approvals are present.
    // An applied revision alone therefore cannot confirm service startup.
    if !cfg.exclusions.is_approved() {
        note.push_str(" Squid configuration requires approval of the no-inspection exclusions.");
    }
    if cfg.av.approved_limits.is_none() {
        note.push_str(
            " ClamAV and c-icap configuration requires approval of the antivirus limits.",
        );
    }
    note.push_str(" Check Monitoring › Overview before relying on forwarding or inspection.");
    Some(note)
}

/// The first IDS restart makes the guest's rule files available. Without
/// them the initial apply cannot render payload Suricata's configuration.
async fn sync_activation_ids(
    ctx: &AppState,
    revision: RevisionId,
    cx: &StepCx,
) -> Result<String, String> {
    // The operation becomes terminal before the configuration finish hook
    // records the applied revision and releases its reservation. Refreshing
    // earlier could push the previous policy or record a no-op as success.
    let t = ctx.areas.lifecycle.tuning();
    if !support::wait_until(t.activation_health_timeout, t.poll, || {
        std::future::ready(ctx.config_txn.applying().is_none())
    })
    .await
    {
        return Err(format!(
            "timed out waiting for revision {revision} to be recorded"
        ));
    }
    let applied = ctx.config_txn.applied().map_err(|e| e.message)?;
    if applied.is_none_or(|(id, _, _)| id != revision) {
        return Err(format!("revision {revision} is not the applied revision"));
    }
    let (_, push) = config_security::sync_ids_rules_with_operation(ctx)
        .await
        .map_err(|e| config_security::sys::sync_error_text(&e))?;
    let Some(id) = push else {
        return Ok("IDS rule inventory and policy already current".into());
    };
    cx.report(format!("waiting for IDS policy operation {id}"));
    match ctx.ops.wait(id).await {
        Some(op) if op.state == OperationState::Succeeded => {
            Ok(format!("IDS policy operation {id} succeeded"))
        }
        Some(op) => Err(format!(
            "IDS policy operation {id} {:?}: {}",
            op.state,
            op.message.unwrap_or_default()
        )),
        None => Err(format!("IDS policy operation {id} vanished")),
    }
}

/// The activation plan (D09).
fn plan(
    ctx: &AppState,
    op: &Operator,
    revision: RevisionId,
    cfg: DesiredConfig,
    approval: ActivationApproval,
) -> OpSpec {
    let sh = Arc::new(Shared::default());
    let cfg = Arc::new(cfg);
    let mut spec = OpSpec::new("setup.activate", ResourceDomain::Network)
        .by(Some(op.actor.clone()), op.origin)
        .not_cancellable();

    let approval = Mutex::new(Some(approval));
    let (c, cf, s) = (ctx.clone(), cfg.clone(), sh.clone());
    spec = spec.step(read_only("check prerequisites", move |cx| {
        let (c, cf, s) = (c.clone(), cf.clone(), s.clone());
        let approval = approval.lock().take();
        async move {
            let approval = approval.ok_or_else(|| StepError::new("missing activation approval"))?;
            let grant = c
                .config_txn
                .begin_activation(cx.operation_id, approval)
                .map_err(|e| StepError::new(e.message))?;
            *s.grant.lock() = Some(grant);
            // The advisories for the roles being activated (also on a
            // re-activation after deactivate-and-restore, which keeps the
            // previously applied revision).
            let p = host::evaluate_prerequisites_for(&c, Some(&*cf)).await;
            if p.blocks() {
                return Err(StepError::new(p.blocking.join("; ")));
            }
            // Host advisories never block. The warnings are recorded on this
            // step (steps[].message), which later progress reports and the
            // operation's final message do not replace.
            let warnings: Vec<String> = p
                .report
                .advisories
                .iter()
                .filter(|a| a.level == vop_contracts::api::HostAdvisoryLevel::Warning)
                .map(vop_host::advisories::text)
                .collect();
            if !warnings.is_empty() {
                cx.note_step(format!("warnings: {}", warnings.join(" | ")));
            }
            Ok(())
        }
    }));

    // HW-01: before anything on the host changes, the administration path
    // for the roles being activated; a session over a role NIC or no wired
    // NIC left outside the roles needs an acknowledgement (APPROVE). The
    // configuration apply of this activation does not ask again for these
    // roles (it has a previous configuration on a re-activation after
    // deactivate-and-restore).
    let (c, cf) = (ctx.clone(), cfg.clone());
    spec = spec.step(read_only("host administration path", move |cx| {
        let (c, cf) = (c.clone(), cf.clone());
        async move {
            let note = admin_path::ensure_admin_path(
                &c,
                &cx,
                cx.actor.as_ref(),
                &cf,
                ApprovalKind::Activation,
                "activation",
            )
            .await?;
            admin_path::record_checked(&c, cx.operation_id, &cf);
            if let Some(m) = note {
                cx.note_step(m);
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

    // NET-004: probe for another DHCP server (typically the old router)
    // while the host network is still untouched; nothing has changed yet
    // when this refuses.
    let (c, cf) = (ctx.clone(), cfg.clone());
    spec = spec.step(read_only("rogue DHCP check", move |cx| {
        let (c, cf) = (c.clone(), cf.clone());
        async move {
            let nics = support::host_nics(&c, &cf).await.map_err(StepError::new)?;
            let m = super::rogue_dhcp::check(&c, None, &cf, &nics.lan)
                .await
                .map_err(StepError::new)?;
            cx.report(m);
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
            let mgmt = MgmtNetworkSpec::from_mgmt_cfg(&cf.mgmt)
                .map_err(|e| StepError::new(e.to_string()))?;
            crate::areas::proxy_ca_cache::cache::validate_cache_allocation(&c, &cf)
                .map_err(StepError::new)?;
            ensure_mgmt_network(&c, &cx, &mgmt).await?;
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
    let s_run = sh.clone();
    spec = spec.step(
        step("apply host bridge topology", move |cx| {
            let (c, cf, s) = (c.clone(), cf.clone(), s_run.clone());
            async move {
                let actor = support::actor_of(&cx)?;
                let nics = support::host_nics(&c, &cf).await.map_err(StepError::new)?;
                let topo = vop_network::HostTopology::from_config(&cf, &nics)
                    .map_err(|e| StepError::new(e.to_string()))?;
                let applied = support::priv_approved(
                    &c,
                    &actor,
                    ApprovalKind::Activation,
                    PrivOp::ApplyHostTopology {
                        spec: topo.to_spec(cf.wan.mac),
                    },
                    "activation: host bridge topology",
                )
                .await;
                let e = match applied {
                    Ok(out) => {
                        // The helper's result names the bridge netfilter
                        // keys it turned off and carries the HW-05
                        // warnings (NetworkManager still managing a role
                        // NIC, an address left on it): keep it on this
                        // step (steps[].message).
                        if let PrivOutput::Done { message } = out {
                            cx.note_step(message);
                        }
                        return Ok(());
                    }
                    Err(e) => e,
                };
                // The helper writes the networkd/NetworkManager files before
                // it reloads and verifies, and the engine never undoes a
                // failed step: restore the capture here so a failure leaves
                // no staged topology behind (design 4.3, D09).
                cx.report("host bridge topology failed; restoring the captured host network");
                match restore_capture(&c, &s, &actor).await {
                    Ok(()) => Err(StepError::new(format!(
                        "{e}; the host network was restored from the capture"
                    ))),
                    Err(r) => Err(StepError::new(format!(
                        "{e}; restoring the captured host network also failed: {}",
                        r.0
                    ))),
                }
            }
        })
        .with_undo(step_fn(move |_| {
            let (c, s, actor) = (c2.clone(), s.clone(), ua.clone());
            async move {
                restore_capture(&c, &s, &actor).await?;
                // The route guard (loaded by the boot guard step) goes only
                // once the restore has deleted the bridges, as in
                // deactivate-and-restore: a restore that fails leaves the
                // host closed, with the guard live and persisted. Removing
                // an absent guard is a no-op.
                recovery::route_guard_off(&c)
                    .await
                    .map_err(|e| StepError::new(format!("route guard: {e}")))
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
                    .map_err(StepError::new)?;
                if let Err(e) = recovery::route_guard_on(&c).await {
                    // a failed step is not undone: take the boot guard
                    // back here, like the undo would
                    let off = recovery::boot_guard_off(&c).await.err();
                    return Err(StepError::new(match off {
                        None => format!("route guard: {e}"),
                        Some(o) => {
                            format!("route guard: {e}; removing the boot guard also failed: {o}")
                        }
                    }));
                }
                Ok(())
            }
        })
        // The undo removes the boot guard only; the route guard goes with
        // the topology step's undo, after the host network is restored.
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
                    .map_err(|e| StepError::new(with_firewall_hint(&c, e)))?;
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
                    return Err(StepError::new(with_firewall_hint(
                        &c,
                        "vop-guestd did not answer after the bootstrap".to_owned(),
                    )));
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

    let (c, s) = (ctx.clone(), sh.clone());
    spec = spec.step(read_only("apply configuration", move |cx| {
        let c = c.clone();
        let grant = s.grant.lock().take();
        async move {
            let actor = support::actor_of(&cx)?;
            let grant = grant.ok_or_else(|| StepError::new("missing activation grant"))?;
            let id = c
                .config_txn
                .apply_activation(&actor, cx.operation_id, grant)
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

    let c = ctx.clone();
    spec = spec.step(read_only("synchronize IDS rules", move |cx| {
        let c = c.clone();
        async move {
            match sync_activation_ids(&c, revision, &cx).await {
                Ok(note) => cx.note_step(note),
                Err(error) => {
                    // The revision is applied. Recovery still has to verify
                    // guest health and enforce the selected outage policy.
                    tracing::warn!(%revision, %error, "activation IDS rule sync failed");
                    cx.note_step(format!("Warning. IDS rule sync failed. {error}"));
                }
            }
            Ok(())
        }
    }));

    let (c, cf, c2) = (ctx.clone(), cfg.clone(), ctx.clone());
    spec = spec.step(
        step("check recovery status", move |cx| {
            let (c, cf) = (c.clone(), cf.clone());
            async move {
                capabilities::register(&c, &cf);
                startup::supervise(&c);
                recovery::start(&c, &cf, true)
                    .await
                    .map_err(StepError::new)?;
                let t = c.areas.lifecycle.tuning();
                let ok = support::wait_until(t.activation_health_timeout, t.poll, || {
                    let outcome = c
                        .areas
                        .lifecycle
                        .recovery_status()
                        .and_then(|s| recovery_outcome(&c, &cf, &s));
                    if let Some(note) = outcome {
                        cx.note_step(note);
                        std::future::ready(true)
                    } else {
                        std::future::ready(false)
                    }
                })
                .await;
                if !ok {
                    return Err(StepError::new(
                        "timed out waiting for recovery to verify guest startup",
                    ));
                }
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
                {
                    let mut s = c.setup.write();
                    s.activated = true;
                    s.prerequisites_ok = true;
                }
                // A restored host may still carry the operator stop, or
                // the next controller startup may have required setup.
                // Retire these only after committing activation. Recovery
                // still owns any active failure or recovery state.
                c.state.set_operator_stopped(None);
                c.state
                    .set_phase(LifecyclePhase::ConfigurationRequired, None);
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
    recovery::stop_and_wait(c).await.map_err(StepError::new)?;
    let out = vm::shutdown(c, uuid, None).await.map_err(StepError::new)?;
    if out == ShutdownOutcome::TimedOut {
        let conf = OperatorConfirmation::verify(
            &actor.user,
            ConfirmableAction::ForceStop,
            ConfirmableAction::ForceStop.confirmation_phrase(),
        )
        .map_err(|e| StepError::new(e.to_string()))?;
        vm::shutdown(c, uuid, Some(&StopAuthorization::Operator(conf)))
            .await
            .map_err(StepError::new)?;
    }
    vm::disconnect_guest(c);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{AppContext, Mode};
    use crate::areas::lifecycle::fakes;
    use crate::ops::Origin;
    use vop_domain::ids::RevisionId;

    fn op() -> Operator {
        Operator {
            actor: crate::testkit::operator(),
            via: crate::auth::Via::Socket,
            origin: Origin::Gui,
        }
    }

    #[test]
    fn recovery_warning_distinguishes_pending_and_effective_policy() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let now = app.ctx.clock.now();
        let mut cfg = crate::testkit::valid_config();
        cfg.exclusions.approved_at = Some(now);
        cfg.av.approved_limits = Some(vop_domain::config::AvLimits::proposal(
            vop_domain::units::Bytes(64 << 20),
        ));
        let mut status = vop_recovery::RecoveryEngine::new(
            vop_recovery::RecoveryConfig::default(),
            vop_recovery::Stamp {
                mono_ms: 0,
                utc: now,
            },
        )
        .status();
        status.phase = RecoveryPhase::Boot;
        assert!(recovery_outcome(&app.ctx, &cfg, &status).is_none());
        status.phase = RecoveryPhase::InspectionOutage;
        status.selected_policy = FailurePolicy::FailOpen;
        let pending = recovery_outcome(&app.ctx, &cfg, &status).expect("warning");
        assert!(
            pending.contains("applying the fail-open policy"),
            "{pending}"
        );
        assert!(!pending.contains("boot guard released"));
        assert!(!pending.contains("requires approval"));
        // A failed fallback may leave the host fail-closed despite an
        // operator's fail-open selection. Report the effective policy.
        status.phase = RecoveryPhase::EnforcementLoss;
        status.entered_at = Some(now);
        status.active_failure = Some(vop_domain::state::ActiveFailure {
            policy: FailurePolicy::FailClosed,
            reason: "VM failure".into(),
        });
        let entered = recovery_outcome(&app.ctx, &cfg, &status).expect("warning");
        assert!(
            entered.contains("confirmed the fail-closed policy"),
            "{entered}"
        );
        assert!(!entered.contains("links up"));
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
        // DAT-001: the wizard's drafts carry the chosen root from now on.
        let draft = ctx
            .config_txn
            .create_draft(
                &crate::testkit::operator(),
                vop_contracts::api::CreateDraft {
                    base: None,
                    config: None,
                    secrets: std::collections::BTreeMap::new(),
                },
            )
            .expect("draft");
        assert_eq!(
            draft.config.storage.runtime_root.as_deref(),
            Some(root.as_path())
        );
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
        // DEV-001: an unsupported OS is refused before anything is installed.
        f.host.fail_gate("Ubuntu 26.04 required");
        let e = activate(State(ctx.clone()), op(), JsonBody(bad.clone()))
            .await
            .expect_err("gate");
        assert!(e.0.message.contains("not supported"), "{e:?}");
        assert!(f.installer.installs.lock().is_empty());
        f.host.pass_gate();
        // Missing packages do not hold setup mode: the installed service
        // installs them through the helper (design 4.3).
        f.host.missing_package("ovmf");
        let resp = activate(State(ctx.clone()), op(), JsonBody(bad))
            .await
            .expect("handover");
        assert_eq!(resp.status(), 202);
        let id = ctx.setup.read().activation.expect("op");
        let done = ctx.ops.wait(id).await.expect("done");
        assert_eq!(done.state, OperationState::Succeeded);
        assert_eq!(f.installer.installs.lock().as_slice(), &[root]);
        assert_eq!(done.message.as_deref(), Some(HANDOVER_DONE), "{done:?}");
        // The setup-mode controller stops after the handover so the service
        // can take its instance socket and HTTPS port.
        assert!(
            support::wait_until(
                std::time::Duration::from_secs(5),
                std::time::Duration::from_millis(10),
                || {
                    let c = ctx.clone();
                    async move { c.shutdown.is_cancelled() }
                }
            )
            .await
        );
        assert!(!permission_denied(&StorageError::NotEmpty {
            path: "/x".into()
        }));
    }

    #[tokio::test]
    async fn installed_service_keeps_its_runtime_root() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake_with(&dir.path().join("state"), Mode::Normal).expect("fake");
        let ctx = app.ctx.clone();
        let _f = fakes::install(&ctx).await.expect("fakes");
        let root = dir.path().join("root");
        ctx.set_runtime_root(open_or_init(&ctx, &root).expect("root"));
        let req = |p: &std::path::Path| {
            JsonBody(RuntimeRootRequest {
                path: p.display().to_string(),
            })
        };
        let other = dir.path().join("other");
        let e = runtime_root(State(ctx.clone()), op(), req(&other))
            .await
            .expect_err("another root");
        assert!(
            e.0.message.contains(&format!(
                "install-service.sh --runtime-root {}",
                other.display()
            )),
            "{e:?}"
        );
        assert!(!other.exists(), "nothing created");
        assert!(app.privileged.requests().is_empty(), "no CreateRuntimeRoot");
        // The installed root itself is accepted (reopened).
        let resp = runtime_root(State(ctx.clone()), op(), req(&root))
            .await
            .expect("same root");
        assert_eq!(resp.status(), 202);
        assert_eq!(installed_runtime_root(&ctx), Some(root));
    }

    /// Production normal mode always has install.toml (daemon.rs): its root
    /// decides, even where the root opened in this process differs.
    #[tokio::test]
    async fn install_toml_root_wins_over_the_opened_root() {
        let dir = tempfile::tempdir().expect("tmp");
        let installed = dir.path().join("installed");
        let mut settings = crate::app::Settings::in_dir(Mode::Normal, &dir.path().join("state"));
        settings.install = Some(vop_storage::bootstrap::InstallToml::new(
            installed.clone(),
            uuid::Uuid::new_v4(),
            dir.path().join("release"),
            time::OffsetDateTime::now_utc(),
        ));
        let app = AppContext::fake_with_settings(settings).expect("fake");
        let ctx = app.ctx.clone();
        let _f = fakes::install(&ctx).await.expect("fakes");
        let opened = dir.path().join("opened");
        ctx.set_runtime_root(open_or_init(&ctx, &opened).expect("root"));
        assert_eq!(installed_runtime_root(&ctx), Some(installed.clone()));
        let req = |p: &std::path::Path| {
            JsonBody(RuntimeRootRequest {
                path: p.display().to_string(),
            })
        };
        // The opened root is not the installed one: refused.
        let e = runtime_root(State(ctx.clone()), op(), req(&opened))
            .await
            .expect_err("not the installed root");
        assert_eq!(e.0.code, ApiErrorCode::InvalidState, "{e:?}");
        assert!(
            e.0.message
                .contains(&format!("uses the runtime root {}", installed.display())),
            "{e:?}"
        );
        assert!(app.privileged.requests().is_empty(), "no CreateRuntimeRoot");
        // install.toml's root is accepted.
        let resp = runtime_root(State(ctx.clone()), op(), req(&installed))
            .await
            .expect("installed root");
        assert_eq!(resp.status(), 202);
    }

    #[tokio::test]
    async fn setup_mode_defers_a_root_owned_runtime_root_to_the_installer() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake_with(&dir.path().join("state"), Mode::Setup).expect("fake");
        let ctx = app.ctx.clone();
        let f = fakes::install(&ctx).await.expect("fakes");
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).expect("mkdir");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o555)).expect("chmod");
        let path = locked.join("vopnsense");
        if std::fs::create_dir(&path).is_ok() {
            eprintln!("SKIP: running with privileges that ignore directory permissions");
            return;
        }
        let resp = runtime_root(
            State(ctx.clone()),
            op(),
            JsonBody(RuntimeRootRequest {
                path: path.display().to_string(),
            }),
        )
        .await
        .expect("accepted");
        assert_eq!(resp.status(), 202);
        let id = ctx.ops.list(1).expect("ops")[0].id;
        let done = ctx.ops.wait(id).await.expect("done");
        assert_eq!(done.state, OperationState::Succeeded, "{done:?}");
        assert!(ctx.runtime_root().is_none());
        assert_eq!(
            ctx.setup.read().pending_runtime_root.as_deref(),
            Some(path.as_path())
        );
        assert!(
            app.privileged.requests().is_empty(),
            "no helper call in setup mode"
        );
        let status = ctx.setup_status().expect("status");
        assert_eq!(
            status.runtime_root.as_deref(),
            Some(path.to_str().expect("utf8"))
        );
        // The installer receives the pending path.
        let req = ActivateRequest {
            draft: RevisionId(1),
            plan_hash: "h".into(),
            confirmation: "ACTIVATE".into(),
        };
        activate(State(ctx.clone()), op(), JsonBody(req))
            .await
            .expect("handover");
        let id = ctx.setup.read().activation.expect("op");
        assert_eq!(
            ctx.ops.wait(id).await.expect("done").state,
            OperationState::Succeeded
        );
        assert_eq!(f.installer.installs.lock().as_slice(), &[path]);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    #[test]
    fn pending_roots_must_be_absent_or_empty() {
        let dir = tempfile::tempdir().expect("tmp");
        assert!(pending_root(&dir.path().join("absent")).is_ok());
        assert!(pending_root(dir.path()).is_ok(), "empty");
        std::fs::write(dir.path().join("x"), b"x").expect("write");
        assert!(
            pending_root(dir.path())
                .expect_err("not empty")
                .contains("not empty")
        );
        assert!(pending_root(&dir.path().join("x")).is_err(), "a file");
    }

    #[test]
    fn installer_failures_are_explained() {
        let root = Path::new("/srv/vopnsense");
        let no_agent = installer_failure(
            Some(127),
            "Error executing command as another user: No authentication agent found.\n",
            root,
        );
        assert!(
            no_agent.contains("no polkit authentication agent"),
            "{no_agent}"
        );
        assert!(
            no_agent.contains("install-service.sh --runtime-root /srv/vopnsense --start"),
            "{no_agent}"
        );
        assert!(!no_agent.contains("denied"));
        assert!(installer_failure(Some(126), "", root).contains("dismissed"));
        assert!(
            installer_failure(Some(127), "Not authorized\n", root)
                .starts_with("authorization denied")
        );
        assert!(
            installer_failure(Some(77), "", root).starts_with("authorization denied"),
            "not root through pkexec"
        );
        let failed = installer_failure(Some(70), "[vopnsense-install] ERROR: boom\n\n", root);
        assert_eq!(
            failed,
            "installer failed (Some(70)): [vopnsense-install] ERROR: boom"
        );
        assert!(installer_failure(None, "", root).contains("None"));
    }
}
