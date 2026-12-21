//! Requirements: CFG-001, NET-010, NET-002, FAIL-004, UPD-004, SEC-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42465f78-77bb-4fc0-a425-461587f21322
//!
//! The apply pipeline (design 7.3 steps 2 and 4): it turns a configuration
//! diff into planned impact steps, and an approved plan into operation
//! steps in dependency order:
//!
//! 1. `host-admin-path`, only when an applied configuration changes which
//!    NIC is WAN or LAN: the host administration path for the new roles,
//!    with an acknowledgement (typed `APPROVE`) when a session runs over a
//!    new role NIC or no wired NIC stays outside the roles (HW-01). The
//!    activation has its own step: the apply of a running activation skips
//!    this one for the roles that step checked, which matters on a
//!    re-activation after deactivate-and-restore (the applied revision is
//!    kept, so that apply has a previous configuration);
//! 2. `rogue-dhcp-check` (NET-004), when a network switches DHCP on;
//! 3. `store-secrets` (secret values supplied with the draft);
//! 4. `host-topology` (privileged `ApplyHostTopology`);
//! 5. `vm-definition` (lifecycle hook);
//! 6. `guest-config`: the vOPNsense-owned `config.xml` sections, the
//!    merged firewall rule set, the IDS and proxy models;
//! 7. `guest-files`: Squid, cache, Suricata and icapd files (guestd runs
//!    the built-in reload of every changed file);
//! 8. `service-reloads`: the `configctl` reloads, in order;
//! 9. `enrollment-aliases`: `vop_enrolled4/6` pushed live again;
//! 10. `fallback-profile`: the fail-open profile re-rendered and stored;
//! 11. `verify`: guest health after the change;
//! 12. `record`: the interface map, fingerprint and digests of the
//!     revision are persisted.
//!
//! Every step with an external effect has an undo that re-delivers the
//! previous applied revision (rendered with its own interface map, with
//! tombstones for interfaces the new revision added), so a failure rolls
//! back to the previous revision (NET-010, UPD-004). Steps whose target
//! equals what is already applied are skipped (idempotency).
//!
//! The record of the applied revision keeps a digest per section and per
//! file: only changed files are written and only the reloads the changed
//! sections need run ([`render::select_reloads`]); the planned impact is
//! derived from those reloads ([`reload_impact`]): reconfiguring the WAN or
//! LAN interface interrupts forwarding and needs the typed confirmation,
//! a Suricata restart in IPS mode briefly interrupts it.

use super::ports::ApplyPorts;
use super::records::{self, RenderRecord};
use super::render::{self, RenderFacts, Rendered};
use super::{ConfigSecurity, enrolled_aliases};
use crate::app::AppContext;
use crate::config_txn::{ApplyInput, ApplyPipeline, PlanInput, SecretInputs};
use crate::db::Db;
use crate::ops::{OpStep, StepCx, StepError};
use async_trait::async_trait;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::sync::{Arc, Weak};
use vop_contracts::api::{ConfigDiff, ImpactKind, PlanStep};
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_contracts::guest::{
    ConfigApply, ConfigApplyResult, ConfigctlAction, GuestFileTarget, GuestFileWriteRequest,
    GuestServiceName,
};
use vop_domain::UtcTimestamp;
use vop_domain::config::IdsMode;
use vop_domain::config::{DesiredConfig, WanMode};
use vop_domain::ids::{Actor, RevisionId};
use vop_domain::validation::{IssueSeverity, ValidationIssue};
use vop_opnsense::InterfaceMap;

/// Release series assumed when the guest does not report its version.
pub const DEFAULT_SERIES: &str = "26.7";

/// Stages of an apply affected by a diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stages {
    /// Host bridge topology.
    pub host: bool,
    /// VM definition.
    pub vm: bool,
    /// Guest configuration (sections, files, reloads, aliases, fallback).
    pub guest: bool,
    /// Highest impact of the guest stage.
    pub guest_impact: Option<ImpactKind>,
}

fn top(path: &str) -> &str {
    path.split('.').next().unwrap_or(path)
}

fn max_impact(a: Option<ImpactKind>, b: ImpactKind) -> Option<ImpactKind> {
    Some(a.map_or(b, |x| x.max(b)))
}

/// Classifies a diff into stages (design 7.3: host topology → VM →
/// guest).
pub fn stages(diff: &[ConfigDiff]) -> Stages {
    let mut s = Stages::default();
    for d in diff {
        match top(&d.path) {
            "interfaces" => {
                s.host = true;
                s.guest = true;
                s.guest_impact = max_impact(s.guest_impact, ImpactKind::ForwardingInterruption);
            }
            "vlans" => {
                s.host = true;
                s.guest = true;
                s.guest_impact = max_impact(s.guest_impact, ImpactKind::BriefInterruption);
            }
            "lan" => {
                let presence = d.path == "lan.untagged"
                    && (d.before.as_deref() == Some("null")
                        || d.after.as_deref() == Some("null")
                        || d.before.is_none()
                        || d.after.is_none());
                s.host |= presence || d.path == "lan.host_ipv4";
                s.guest = true;
                s.guest_impact = max_impact(s.guest_impact, ImpactKind::BriefInterruption);
            }
            "wan" | "mgmt" => {
                // The libvirt NIC carries the WAN MAC as well.
                s.vm |= d.path == "wan.mac";
                s.guest = true;
                s.guest_impact = max_impact(s.guest_impact, ImpactKind::BriefInterruption);
            }
            "resources" => {
                s.vm = true;
                // Squid's store moves to another disk with the next VM
                // start: its size must fit that disk by then.
                if d.path == "resources.cache_disk" {
                    s.guest = true;
                    s.guest_impact = max_impact(s.guest_impact, ImpactKind::Reload);
                }
            }
            // Switching between IDS and IPS restarts Suricata inline on
            // the forwarding path (design 14.1).
            "ids" if d.path == "ids.mode" => {
                s.guest = true;
                s.guest_impact = max_impact(s.guest_impact, ImpactKind::BriefInterruption);
            }
            "dns" | "firewall" | "ids" | "proxy" | "exclusions" | "enrollment" | "enroll_page"
            | "cache" | "av" => {
                s.guest = true;
                s.guest_impact = max_impact(s.guest_impact, ImpactKind::Reload);
            }
            _ => {}
        }
    }
    s
}

/// The runtime client shares the LAN prefix and gateway. Changes to
/// these fields leave host networking alone when the client is disabled.
fn stages_for_target(diff: &[ConfigDiff], target: &DesiredConfig) -> Stages {
    let mut s = stages(diff);
    s.host |= target.lan.host_ipv4.is_some()
        && diff
            .iter()
            .any(|d| matches!(d.path.as_str(), "lan.untagged.gw4" | "lan.untagged.v4"));
    s
}

fn plan_step(
    name: &str,
    description: String,
    impact: ImpactKind,
    ms: Option<u32>,
    privileged: bool,
) -> PlanStep {
    PlanStep {
        name: name.to_owned(),
        description,
        impact,
        expected_interruption_ms: ms,
        privileged,
    }
}

/// Traffic impact of running `reloads` (`map`: interface keys of the
/// rendering; `mode`: IDS mode of the target).
pub fn reload_impact(reloads: &[ConfigctlAction], map: &InterfaceMap, mode: IdsMode) -> ImpactKind {
    reloads
        .iter()
        .map(|a| match (a.service.as_str(), a.action.as_str()) {
            ("interface", "reconfigure") => {
                if a.args
                    .first()
                    .is_some_and(|k| *k == map.wan.key || *k == map.lan.key)
                {
                    ImpactKind::ForwardingInterruption
                } else {
                    ImpactKind::BriefInterruption
                }
            }
            ("interface", _) => ImpactKind::BriefInterruption,
            ("ids", _) if mode == IdsMode::Ips => ImpactKind::BriefInterruption,
            _ => ImpactKind::Reload,
        })
        .max()
        .unwrap_or(ImpactKind::None)
}

fn interruption_ms(impact: ImpactKind) -> Option<u32> {
    match impact {
        ImpactKind::None | ImpactKind::Reload => None,
        ImpactKind::BriefInterruption => Some(3_000),
        _ => Some(10_000),
    }
}

/// The reloads of a delivery, rendered for the plan.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PlannedReloads {
    /// `configctl` command lines, in order.
    pub commands: Vec<String>,
    /// Their impact.
    pub impact: Option<ImpactKind>,
}

impl PlannedReloads {
    /// Plan facts of `reloads`.
    pub fn of(reloads: &[ConfigctlAction], map: &InterfaceMap, mode: IdsMode) -> Self {
        PlannedReloads {
            commands: reloads.iter().map(ConfigctlAction::command_line).collect(),
            impact: Some(reload_impact(reloads, map, mode)),
        }
    }
}

/// Planned steps for `stages` (CFG-001: impact shown before apply).
pub fn plan_steps(
    s: Stages,
    diff_len: usize,
    notes: &[String],
    reloads: &PlannedReloads,
) -> Vec<PlanStep> {
    let mut out = Vec::new();
    if s.host {
        out.push(plan_step(
            "host-topology",
            "back up Ubuntu networking and reconfigure the host bridges br-wan/br-lan and their VLANs".into(),
            ImpactKind::HostNetwork,
            Some(5_000),
            true,
        ));
    }
    if s.vm {
        out.push(plan_step(
            "vm-definition",
            "redefine the VM with the approved resources (takes effect with a VM restart)".into(),
            ImpactKind::ForwardingInterruption,
            Some(90_000),
            false,
        ));
    }
    if s.guest {
        let reload_impact = reloads.impact.unwrap_or(ImpactKind::Reload);
        let impact = s
            .guest_impact
            .map_or(reload_impact, |g| g.max(reload_impact));
        let ms = interruption_ms(impact);
        let mut desc =
            "write the vOPNsense-owned config.xml sections and firewall rules".to_owned();
        for n in notes {
            desc.push_str("; ");
            desc.push_str(n);
        }
        out.push(plan_step("guest-config", desc, impact, ms, false));
        out.push(plan_step(
            "guest-files",
            "write the Squid, cache, Suricata and icapd files".into(),
            ImpactKind::Reload,
            None,
            false,
        ));
        let (desc, r_impact) = if reloads.impact.is_some() && reloads.commands.is_empty() {
            (
                "no guest service needs a reload".to_owned(),
                ImpactKind::None,
            )
        } else if reloads.commands.is_empty() {
            ("reload the changed guest services".to_owned(), impact)
        } else {
            (
                format!("run {}", reloads.commands.join(", ")),
                reload_impact,
            )
        };
        out.push(plan_step(
            "service-reloads",
            desc,
            r_impact,
            interruption_ms(r_impact),
            false,
        ));
        out.push(plan_step(
            "enrollment-aliases",
            "refresh the enrolled-client tables".into(),
            ImpactKind::None,
            None,
            false,
        ));
        out.push(plan_step(
            "fallback-profile",
            "re-render the fail-open fallback profile".into(),
            ImpactKind::None,
            None,
            false,
        ));
        out.push(plan_step(
            "verify",
            "verify guest health".into(),
            ImpactKind::None,
            None,
            false,
        ));
    }
    if out.is_empty() && diff_len > 0 {
        out.push(plan_step(
            "record",
            "record the configuration revision (no traffic effect)".into(),
            ImpactKind::None,
            None,
            false,
        ));
    }
    out
}

/// The pipeline installed into the configuration transactions.
pub struct VopPipeline {
    ctx: Weak<AppContext>,
}

impl VopPipeline {
    /// Pipeline over `ctx` (held weakly).
    pub fn new(ctx: Weak<AppContext>) -> Self {
        VopPipeline { ctx }
    }

    fn ctx(&self) -> Result<Arc<AppContext>, ApiError> {
        self.ctx.upgrade().ok_or_else(|| {
            ApiError::new(
                ApiErrorCode::ServiceUnavailable,
                "the controller is shutting down",
            )
        })
    }
}

/// Largest Squid store (MiB) on the guest disks of `cfg`.
fn store_limit_mb(cfg: &DesiredConfig, dedicated: Option<vop_domain::Bytes>) -> u64 {
    let r = &cfg.resources;
    vop_cache::capacity::mounted_store_limit(&cfg.cache, r.cache_disk, r.system_disk, dedicated)
        .get()
        >> 20
}

/// The controller reaches the guest over the management link, whose host
/// side (the libvirt network) only activation sets up. Moving the guest side
/// of a running appliance would cut it off, and the rollback with it.
fn refuse_active_mgmt_change(activated: bool, diff: &[ConfigDiff]) -> Result<(), ApiError> {
    if !activated || !diff.iter().any(|d| top(&d.path) == "mgmt") {
        return Ok(());
    }
    Err(ApiError::validation(vec![ValidationIssue {
        path: "mgmt".to_owned(),
        severity: IssueSeverity::Error,
        message: "the management network cannot change while vOPNsense is active: deactivate and \
                  restore Ubuntu networking, then activate with the new management network"
            .to_owned(),
        req: "NET-009".to_owned(),
    }]))
}

fn render_error(e: &render::RenderFailure) -> ApiError {
    ApiError::validation(vec![ValidationIssue {
        path: e.producer.to_owned(),
        severity: IssueSeverity::Error,
        message: e.reason.clone(),
        req: "CFG-001".to_owned(),
    }])
}

/// Alarm raised while the guest runs an OPNsense series without a
/// compatibility entry (REQ-005).
pub const UNSUPPORTED_RELEASE_ALARM: &str = "unsupported-guest-release";

/// Release capabilities for the guest's reported OPNsense `version`.
/// [`DEFAULT_SERIES`] is assumed only when the version is unknown (guest
/// unreachable). A reported version without a compatibility entry is a
/// conflict (REQ-005, UPD-003): rendering with another release's field
/// names would silently drop settings, so the apply is refused.
pub fn release_caps(
    version: Option<&str>,
) -> Result<&'static vop_opnsense::compat::ReleaseCapabilities, ApiError> {
    let unknown = || ApiError::new(ApiErrorCode::Internal, "no release capabilities");
    match version {
        None => vop_opnsense::compat::lookup(DEFAULT_SERIES).ok_or_else(unknown),
        Some(v) => vop_opnsense::compat::lookup(v).ok_or_else(|| {
            let supported: Vec<&str> = vop_opnsense::compat::RELEASES
                .iter()
                .map(|r| r.series)
                .collect();
            ApiError::validation(vec![ValidationIssue {
                path: "guest.opnsense_version".to_owned(),
                severity: IssueSeverity::Error,
                message: format!(
                    "the guest runs OPNsense {v}, which this vOPNsense release does not support \
                     (supported series: {}); the configuration is not applied so no setting is \
                     silently weakened",
                    supported.join(", ")
                ),
                req: "REQ-005".to_owned(),
            }])
        }),
    }
}

/// Gathers the facts of a render.
pub async fn gather_facts(
    ctx: &AppContext,
    area: &ConfigSecurity,
    ports: &dyn ApplyPorts,
    cfg: &DesiredConfig,
    secrets: &SecretInputs,
) -> Result<RenderFacts, ApiError> {
    // The live version and mount measurements come from the same health
    // call. A requested disk can still be absent until the next boot.
    let (version, dedicated) = if cfg.resources.cache_disk == vop_domain::Bytes::ZERO {
        (ports.guest_version().await, None)
    } else {
        let health = ports.guest_health().await.ok();
        let measured = health
            .as_ref()
            .and_then(|h| vop_cache::capacity::dedicated_filesystem(&h.disks));
        (
            health.map(|h| h.opnsense_version).filter(|v| !v.is_empty()),
            measured,
        )
    };
    let caps = match release_caps(version.as_deref()) {
        Ok(c) => {
            if version.is_some() {
                ctx.state.clear_alarm(UNSUPPORTED_RELEASE_ALARM);
            }
            c
        }
        Err(e) => {
            ctx.state.raise_alarm(
                UNSUPPORTED_RELEASE_ALARM,
                vop_domain::alarm::AlarmSeverity::Critical,
                vop_domain::security::Component::Controller,
                e.issues
                    .first()
                    .map_or(e.message.as_str(), |i| i.message.as_str()),
            );
            return Err(e);
        }
    };
    let pppoe_password = match &cfg.wan.mode4 {
        WanMode::Pppoe { secret, .. } => match secrets.get(secret) {
            Some(s) => Some(vop_domain::secret::Secret::new(s.expose().clone())),
            None => ports.secret(secret).await,
        },
        _ => None,
    };
    let ext = area.external_facts();
    // When the first post-restart render precedes the periodic monitor,
    // the old store size can still be the system-disk fallback. Reapply
    // the host grant to the new measurement instead.
    let grant_mb = dedicated
        .and_then(|_| {
            let report = ctx.areas.proxy_ca_cache.cache.lock().last_capacity()?;
            let disk = cfg
                .cache
                .ceiling
                .map_or(report.host_available, |b| b.min(report.host_available));
            Some(
                vop_cache::capacity::guest_store_sizing(disk, None, cfg.cache.quarantine_quota_pct)
                    .cache_dir_mb,
            )
        })
        .or(ext.cache_dir_mb);
    Ok(RenderFacts {
        caps,
        webgui_certref: ext.webgui_certref,
        ca_refid: ext.ca_refid,
        pppoe_password,
        host_nics: ports.host_nics(cfg).ok(),
        // The granted size fits the applied disks, if there are any; the
        // store must also fit those of the configuration being rendered.
        cache_dir_mb: grant_mb
            .map(|mb| mb.min(store_limit_mb(cfg, dedicated)))
            .filter(|mb| *mb > 0),
        ids: area.ids_snapshot(&ctx.db)?,
        hyperscan: ext.hyperscan,
        delegated_v6: ext.delegated_v6,
        now: ctx.clock.now(),
    })
}

#[async_trait]
impl ApplyPipeline for VopPipeline {
    async fn plan(&self, input: PlanInput<'_>) -> Result<Vec<PlanStep>, ApiError> {
        let ctx = self.ctx()?;
        let s = stages_for_target(input.diff, input.proposed);
        refuse_active_mgmt_change(ctx.setup.read().activated, input.diff)?;
        let mut notes = Vec::new();
        let mut reloads = PlannedReloads::default();
        if s.guest {
            let area = &ctx.areas.config_security;
            let ports = area.ports();
            let facts = gather_facts(
                &ctx,
                area,
                ports.as_ref(),
                input.proposed,
                &SecretInputs::new(),
            )
            .await?;
            let current = records::current(&ctx.db)?;
            let map_base = current.as_ref().map(|r| &r.map);
            // A PPPoE password supplied only at apply time is not needed
            // to plan: render without it.
            let mut facts = facts;
            if facts.pppoe_password.is_none()
                && matches!(input.proposed.wan.mode4, WanMode::Pppoe { .. })
            {
                facts.pppoe_password = Some(vop_domain::secret::Secret::new("planning".to_owned()));
            }
            let r = render::render(input.draft, input.proposed, &facts, map_base, map_base)
                .map_err(|e| render_error(&e))?;
            if let Some(rec) = &current {
                r.sections_apply(Some(&rec.extra))
                    .map_err(|e| render_error(&e))?;
            }
            let run = r.reloads_since(current.as_ref().map(|c| &c.section_digests));
            reloads = PlannedReloads::of(&run, &r.map, input.proposed.ids.mode);
            notes = r.notes;
        }
        Ok(plan_steps(s, input.diff.len(), &notes, &reloads))
    }

    async fn steps(&self, input: &ApplyInput) -> Result<Vec<Box<dyn OpStep>>, ApiError> {
        let ctx = self.ctx()?;
        let area = &ctx.areas.config_security;
        let ports = area.ports();
        let s = stages_for_target(&input.plan.diff, &input.target);
        refuse_active_mgmt_change(ctx.setup.read().activated, &input.plan.diff)?;
        let mut steps: Vec<Box<dyn OpStep>> = Vec::new();
        let applied_record = records::current(&ctx.db)?;
        let facts = gather_facts(&ctx, area, ports.as_ref(), &input.target, &input.secrets).await?;
        let target = if s.guest || s.host {
            let base = applied_record.as_ref().map(|r| &r.map);
            Some(
                render::render(input.draft, &input.target, &facts, base, base)
                    .map_err(|e| render_error(&e))?,
            )
        } else {
            None
        };
        let (previous, previous_error) = match (&input.previous, &target) {
            (Some((rev, cfg)), Some(t)) => {
                let prev_record =
                    records::of_revision(&ctx.db, *rev)?.or_else(|| applied_record.clone());
                let pfacts =
                    gather_facts(&ctx, area, ports.as_ref(), cfg, &SecretInputs::new()).await?;
                match render::render(
                    *rev,
                    cfg,
                    &pfacts,
                    prev_record.as_ref().map(|r| &r.map),
                    Some(&t.map),
                ) {
                    Ok(p) => (Some(p), None),
                    Err(e) => (
                        None,
                        Some(format!("previous revision {rev} cannot be rendered: {e}")),
                    ),
                }
            }
            _ => (None, None),
        };
        let run = Arc::new(Run::new(
            RunInput {
                ports,
                db: ctx.db.clone(),
                clock: ctx.clock.clone(),
                actor: Some(input.actor.clone()),
                target_cfg: input.target.clone(),
                previous_cfg: input.previous.as_ref().map(|(_, c)| c.clone()),
                applied_record,
                target,
                previous,
                previous_error,
            },
            Scope::All,
        ));
        // HW-01: a change of the interface roles after activation moves
        // other NICs into the bridges; before anything changes, the
        // operator acknowledges a session or the only administration NIC
        // on a new role NIC. Not inside a running activation that checked
        // these roles itself (a re-activation after deactivate-and-restore
        // applies with the kept revision as the previous configuration).
        let in_activation =
            crate::areas::lifecycle::admin_path::checked_by_running_activation(&ctx, &input.target);
        if s.host
            && input.previous.as_ref().is_some_and(|(_, prev)| {
                crate::areas::lifecycle::admin_path::roles_changed(prev, &input.target)
            })
            && !in_activation
        {
            steps.push(Box::new(HostAdminPath { run: run.clone() }));
        }
        // NET-004: before anything changes, no network may switch its DHCP
        // server on while another DHCP server answers there.
        if s.guest
            && !vop_network::rogue_dhcp::probe_targets(
                input.previous.as_ref().map(|(_, c)| c),
                &input.target,
            )
            .is_empty()
        {
            steps.push(Box::new(RogueDhcpGate { run: run.clone() }));
        }
        if !input.secrets.is_empty() {
            steps.push(Box::new(StoreSecrets {
                run: run.clone(),
                secrets: input.secrets.clone(),
            }));
        }
        if s.host {
            steps.push(Box::new(HostTopology {
                run: run.clone(),
                capture: !in_activation,
            }));
        }
        if s.vm {
            steps.push(Box::new(VmDefinition { run: run.clone() }));
        }
        if s.guest {
            steps.push(Box::new(GuestConfig { run: run.clone() }));
            steps.push(Box::new(GuestFiles { run: run.clone() }));
            steps.push(Box::new(ServiceReloads { run: run.clone() }));
        }
        // A reused disk can have identical section digests, even for an
        // empty diff. They say nothing about this boot's antivirus engine.
        if in_activation
            && input.target.av.approved_limits.is_some()
            && !run
                .reloads
                .contains(&vop_malware::cicap_conf::cicap_reload())
        {
            steps.push(Box::new(ActivationCicap {
                ports: run.ports.clone(),
                poll: std::time::Duration::from_secs(2),
            }));
        }
        if s.guest {
            steps.push(Box::new(EnrollmentAliases { run: run.clone() }));
            steps.push(Box::new(FallbackProfile { run: run.clone() }));
            steps.push(Box::new(Verify { run: run.clone() }));
        }
        if s.guest || s.host {
            steps.push(Box::new(Record { run }));
        }
        Ok(steps)
    }
}

/// Steps that re-deliver the IDS part of the applied revision (the
/// `OPNsense/IDS` section and the IDS files) with the current inventory,
/// policy and exceptions (after a rule update, an IDS review or an
/// exception change), followed by `ids restart` only when the section
/// changed. Empty when no revision was applied yet: the next apply
/// carries the policy.
pub async fn refresh_steps(
    ctx: &AppContext,
    actor: Option<&Actor>,
) -> Result<Vec<Box<dyn OpStep>>, ApiError> {
    scoped_refresh_steps(ctx, actor, Scope::Ids).await
}

/// Steps re-delivering the `scope` part of the applied revision rendered
/// with the current facts (empty before the first apply).
pub async fn scoped_refresh_steps(
    ctx: &AppContext,
    actor: Option<&Actor>,
    scope: Scope,
) -> Result<Vec<Box<dyn OpStep>>, ApiError> {
    let Some((rev, cfg, _)) = ctx.config_txn.applied()? else {
        return Ok(Vec::new());
    };
    let area = &ctx.areas.config_security;
    let ports = area.ports();
    let applied_record = records::current(&ctx.db)?;
    let facts = gather_facts(ctx, area, ports.as_ref(), &cfg, &SecretInputs::new()).await?;
    let base = applied_record.as_ref().map(|r| &r.map);
    let target = render::render(rev, &cfg, &facts, base, base).map_err(|e| render_error(&e))?;
    let run = Arc::new(Run::new(
        RunInput {
            ports,
            db: ctx.db.clone(),
            clock: ctx.clock.clone(),
            actor: actor.cloned(),
            target_cfg: cfg,
            previous_cfg: None,
            applied_record,
            target: Some(target),
            previous: None,
            previous_error: Some(match scope {
                Scope::Proxy => {
                    "a proxy refresh has no previous proxy section to restore".to_owned()
                }
                _ => "an IDS policy push has no previous IDS policy to restore".to_owned(),
            }),
        },
        scope,
    ));
    Ok(vec![
        Box::new(GuestConfig { run: run.clone() }),
        Box::new(GuestFiles { run: run.clone() }),
        Box::new(ServiceReloads { run: run.clone() }),
        Box::new(Verify { run: run.clone() }),
        Box::new(Record { run }),
    ])
}

/// What a run delivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Every section and file of the revision.
    All,
    /// The `OPNsense/IDS` section and the IDS files only.
    Ids,
    /// The `OPNsense/proxy` section only (the signing CA `refid` changed).
    Proxy,
}

impl Scope {
    fn section(self, xpath: &str) -> bool {
        match self {
            Scope::All => true,
            Scope::Ids => xpath == render::IDS_XPATH,
            Scope::Proxy => xpath == render::PROXY_XPATH,
        }
    }

    fn file(self, target: &str) -> bool {
        match self {
            Scope::All => true,
            Scope::Ids => render::IDS_FILE_TARGETS
                .iter()
                .any(|t| t.as_str() == target),
            Scope::Proxy => false,
        }
    }
}

fn scoped(m: &BTreeMap<String, String>, keep: impl Fn(&str) -> bool) -> BTreeMap<String, String> {
    m.iter()
        .filter(|(k, _)| keep(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// Inputs of a [`Run`].
struct RunInput {
    ports: Arc<dyn ApplyPorts>,
    db: Db,
    clock: Arc<dyn crate::clock::Clock>,
    actor: Option<Actor>,
    target_cfg: DesiredConfig,
    previous_cfg: Option<DesiredConfig>,
    applied_record: Option<RenderRecord>,
    target: Option<Rendered>,
    previous: Option<Rendered>,
    previous_error: Option<String>,
}

/// Shared state of one apply operation.
struct Run {
    ports: Arc<dyn ApplyPorts>,
    db: Db,
    clock: Arc<dyn crate::clock::Clock>,
    actor: Option<Actor>,
    target_cfg: DesiredConfig,
    previous_cfg: Option<DesiredConfig>,
    applied_record: Option<RenderRecord>,
    target: Option<Rendered>,
    previous: Option<Rendered>,
    /// Why the previous revision cannot be re-delivered (rollback detail).
    previous_error: Option<String>,
    scope: Scope,
    /// Delivered sections that differ from the applied record.
    sections_changed: BTreeSet<String>,
    /// Delivered files that differ from the applied record.
    files_changed: BTreeSet<String>,
    /// Reloads the changed sections need.
    reloads: Vec<ConfigctlAction>,
}

impl Run {
    fn new(i: RunInput, scope: Scope) -> Self {
        let (sections_changed, files_changed, reloads) = match &i.target {
            Some(t) => {
                let rec = i.applied_record.as_ref();
                let base_s = rec.map(|r| scoped(&r.section_digests, |k| scope.section(k)));
                let target_s = scoped(&t.section_digests(), |k| scope.section(k));
                let sections_changed = render::changed_keys(&target_s, base_s.as_ref());
                let base_f = rec.map(|r| scoped(&r.file_digests, |k| scope.file(k)));
                let target_f = scoped(&t.file_digests(), |k| scope.file(k));
                let files_changed: BTreeSet<String> =
                    render::changed_keys(&target_f, base_f.as_ref())
                        .into_iter()
                        .filter(|k| target_f.contains_key(k))
                        .collect();
                let reloads =
                    render::select_reloads(&t.sections.reloads, &t.map, &sections_changed);
                (sections_changed, files_changed, reloads)
            }
            None => Default::default(),
        };
        Run {
            ports: i.ports,
            db: i.db,
            clock: i.clock,
            actor: i.actor,
            target_cfg: i.target_cfg,
            previous_cfg: i.previous_cfg,
            applied_record: i.applied_record,
            target: i.target,
            previous: i.previous,
            previous_error: i.previous_error,
            scope,
            sections_changed,
            files_changed,
            reloads,
        }
    }

    fn target(&self) -> Result<&Rendered, StepError> {
        self.target
            .as_ref()
            .ok_or_else(|| StepError::new("internal: no rendering for this revision"))
    }

    fn actor(&self) -> Result<&Actor, StepError> {
        self.actor
            .as_ref()
            .ok_or_else(|| StepError::new("this change needs an operator"))
    }

    fn previous(&self) -> Result<&Rendered, StepError> {
        self.previous.as_ref().ok_or_else(|| {
            StepError::new(
                self.previous_error
                    .clone()
                    .unwrap_or_else(|| "no previous revision to restore".to_owned()),
            )
        })
    }

    /// True when an undo can restore the previous revision or explain
    /// why it cannot.
    fn restorable(&self) -> bool {
        self.previous.is_some() || self.previous_error.is_some()
    }

    fn now(&self) -> UtcTimestamp {
        self.clock.now()
    }

    /// The record after this run: the target digests in scope, the
    /// applied record's outside it.
    fn record(&self) -> Result<RenderRecord, StepError> {
        let t = self.target()?;
        let rec = self.applied_record.as_ref();
        let merge = |base: Option<&BTreeMap<String, String>>,
                     target: BTreeMap<String, String>,
                     keep: &dyn Fn(&str) -> bool| {
            let mut out: BTreeMap<String, String> = match self.scope {
                Scope::All => BTreeMap::new(),
                Scope::Ids | Scope::Proxy => {
                    base.map(|b| scoped(b, |k| !keep(k))).unwrap_or_default()
                }
            };
            out.extend(scoped(&target, keep));
            out
        };
        let sections = merge(rec.map(|r| &r.section_digests), t.section_digests(), &|k| {
            self.scope.section(k)
        });
        let files = merge(rec.map(|r| &r.file_digests), t.file_digests(), &|k| {
            self.scope.file(k)
        });
        let extra = match (self.scope, rec) {
            (Scope::Ids | Scope::Proxy, Some(r)) => r.extra.clone(),
            _ => t.sections.extra_fingerprint(),
        };
        Ok(RenderRecord {
            revision: t.revision,
            map: t.map.clone(),
            extra,
            sections_digest: render::digest_of_map(&sections),
            files_digest: render::digest_of_map(&files),
            section_digests: sections,
            file_digests: files,
            pf_labels: match (self.scope, rec) {
                (Scope::Ids | Scope::Proxy, Some(r)) => r.pf_labels.clone(),
                _ => records::pf_labels(&t.rules),
            },
        })
    }
}

fn check_apply(what: &str, r: &ConfigApplyResult) -> Result<(), StepError> {
    if r.applied {
        return Ok(());
    }
    let failed: Vec<String> = r
        .reloads
        .iter()
        .filter(|x| !x.ok)
        .map(|x| format!("{} ({})", x.action, x.detail))
        .collect();
    Err(StepError::new(format!(
        "{what} failed{}{}",
        if failed.is_empty() {
            String::new()
        } else {
            format!(": {}", failed.join(", "))
        },
        if r.rolled_back {
            "; the guest restored its backup"
        } else {
            ""
        }
    )))
}

fn port_err(e: super::ports::PortError) -> StepError {
    StepError::new(e.to_string())
}

struct StoreSecrets {
    run: Arc<Run>,
    secrets: SecretInputs,
}

#[async_trait]
impl OpStep for StoreSecrets {
    fn name(&self) -> String {
        "store-secrets".into()
    }
    async fn run(&self, cx: &StepCx) -> Result<(), StepError> {
        cx.report(format!("storing {} secret value(s)", self.secrets.len()));
        self.run
            .ports
            .store_secrets(&self.secrets)
            .await
            .map_err(port_err)
    }
    // Storing a secret value has no traffic effect; keeping it after a
    // rollback is harmless.
    fn undoable(&self) -> bool {
        true
    }
    async fn undo(&self, _cx: &StepCx) -> Result<(), StepError> {
        Ok(())
    }
}

/// The rogue DHCP gate (NET-004, design 12.3): probes every network whose
/// DHCPv4/v6 goes from off to on; a foreign server or an incomplete probe
/// fails the apply before any change, so DHCP stays off.
struct RogueDhcpGate {
    run: Arc<Run>,
}

#[async_trait]
impl OpStep for RogueDhcpGate {
    fn name(&self) -> String {
        "rogue-dhcp-check".into()
    }
    async fn run(&self, cx: &StepCx) -> Result<(), StepError> {
        cx.report("probing for other DHCP servers on the networks that switch DHCP on");
        let m = self
            .run
            .ports
            .rogue_dhcp_check(self.run.previous_cfg.as_ref(), &self.run.target_cfg)
            .await
            .map_err(port_err)?;
        cx.report(m);
        Ok(())
    }
    // Read-only: nothing to restore.
    fn undoable(&self) -> bool {
        true
    }
    async fn undo(&self, _cx: &StepCx) -> Result<(), StepError> {
        Ok(())
    }
}

/// The host administration path for changed interface roles (HW-01,
/// `lifecycle::admin_path`): read-only, but may wait for the operator's
/// acknowledgement; a denial fails the apply before the host changes.
struct HostAdminPath {
    run: Arc<Run>,
}

#[async_trait]
impl OpStep for HostAdminPath {
    fn name(&self) -> String {
        "host-admin-path".into()
    }
    async fn run(&self, cx: &StepCx) -> Result<(), StepError> {
        cx.report("checking the host administration path for the new interface roles");
        let note = self
            .run
            .ports
            .acknowledge_host_access(cx, self.run.actor.as_ref(), &self.run.target_cfg)
            .await
            .map_err(port_err)?;
        if let Some(m) = note {
            cx.note_step(m);
        }
        Ok(())
    }
    // Read-only: nothing to restore.
    fn undoable(&self) -> bool {
        true
    }
    async fn undo(&self, _cx: &StepCx) -> Result<(), StepError> {
        Ok(())
    }
}

struct HostTopology {
    run: Arc<Run>,
    capture: bool,
}

#[async_trait]
impl OpStep for HostTopology {
    fn name(&self) -> String {
        "host-topology".into()
    }
    async fn satisfied(&self, _cx: &StepCx) -> Result<bool, StepError> {
        let t = self.run.target()?.host_spec.as_ref();
        Ok(t.is_some()
            && t == self
                .run
                .previous
                .as_ref()
                .and_then(|p| p.host_spec.as_ref()))
    }
    async fn run(&self, cx: &StepCx) -> Result<(), StepError> {
        let spec = self.run.target()?.host_spec.as_ref().ok_or_else(|| {
            StepError::new(
                "the host NIC roles are not resolved; the host topology cannot be applied",
            )
        })?;
        // Activation has already saved the pre-bridge state. A standalone
        // apply must obtain its own backup before touching either NIC.
        if self.capture {
            cx.report("backing up Ubuntu networking");
            self.run
                .ports
                .capture_host_network()
                .await
                .map_err(port_err)?;
        }
        cx.report("applying the host bridge topology");
        let message = match self
            .run
            .ports
            .apply_host_topology(self.run.actor()?, spec)
            .await
        {
            Ok(message) => message,
            // The helper may have disconnected the previous client before
            // reporting a failure. A failed step is never undone by the
            // engine. Activation owns its own pre-bridge capture, whereas
            // a standalone change must put the previous client back here.
            Err(e)
                if self.capture
                    && self
                        .run
                        .previous
                        .as_ref()
                        .and_then(|p| p.host_spec.as_ref())
                        .is_some_and(|prev| prev.host_client != spec.host_client) =>
            {
                return Err(match self.undo(cx).await {
                    Ok(()) => StepError::new(format!("{e}. Restored the previous host topology.")),
                    Err(restore) => StepError::new(format!(
                        "{e}. Restoring the previous host topology also failed. {}",
                        restore.0
                    )),
                });
            }
            Err(e) => return Err(port_err(e)),
        };
        // the helper's result: bridge netfilter keys turned off and the
        // HW-05 warnings (NetworkManager still managing a role NIC, an
        // address left on it), kept on this step
        if !message.is_empty() {
            cx.note_step(message);
        }
        Ok(())
    }
    fn undoable(&self) -> bool {
        self.run
            .previous
            .as_ref()
            .is_some_and(|p| p.host_spec.is_some())
    }
    async fn undo(&self, cx: &StepCx) -> Result<(), StepError> {
        let spec = self
            .run
            .previous
            .as_ref()
            .and_then(|p| p.host_spec.as_ref())
            .ok_or_else(|| StepError::new("no previous host topology"))?;
        cx.report("restoring the previous host bridge topology");
        self.run
            .ports
            .apply_host_topology(self.run.actor()?, spec)
            .await
            .map(|_| ())
            .map_err(port_err)
    }
}

struct VmDefinition {
    run: Arc<Run>,
}

#[async_trait]
impl OpStep for VmDefinition {
    fn name(&self) -> String {
        "vm-definition".into()
    }
    async fn run(&self, cx: &StepCx) -> Result<(), StepError> {
        cx.report("redefining the VM");
        self.run
            .ports
            .define_vm(self.run.actor()?, &self.run.target_cfg)
            .await
            .map_err(port_err)
    }
    fn undoable(&self) -> bool {
        self.run.previous_cfg.is_some()
    }
    async fn undo(&self, _cx: &StepCx) -> Result<(), StepError> {
        let prev = self
            .run
            .previous_cfg
            .as_ref()
            .ok_or_else(|| StepError::new("no previous VM definition"))?;
        self.run
            .ports
            .define_vm(self.run.actor()?, prev)
            .await
            .map_err(port_err)
    }
}

struct GuestConfig {
    run: Arc<Run>,
}

impl GuestConfig {
    fn body(
        &self,
        rendered: &Rendered,
        applied: Option<&vop_opnsense::config_xml::ExtraFingerprint>,
    ) -> Result<ConfigApply, StepError> {
        let mut body = rendered
            .sections_apply(applied)
            .map_err(|e| StepError::new(e.to_string()))?;
        let scope = self.run.scope;
        body.sections.retain(|s| scope.section(&s.xpath));
        Ok(body)
    }
}

#[async_trait]
impl OpStep for GuestConfig {
    fn name(&self) -> String {
        "guest-config".into()
    }
    async fn satisfied(&self, _cx: &StepCx) -> Result<bool, StepError> {
        self.run.target()?;
        Ok(self.run.applied_record.is_some() && self.run.sections_changed.is_empty())
    }
    async fn run(&self, cx: &StepCx) -> Result<(), StepError> {
        let t = self.run.target()?;
        let body = self.body(t, self.run.applied_record.as_ref().map(|r| &r.extra))?;
        cx.report(format!(
            "writing {} config.xml section(s), {} changed",
            body.sections.len(),
            self.run.sections_changed.len()
        ));
        let r = self.run.ports.guest_apply(&body).await.map_err(port_err)?;
        check_apply("config.xml apply", &r)
    }
    fn undoable(&self) -> bool {
        self.run.restorable()
    }
    async fn undo(&self, cx: &StepCx) -> Result<(), StepError> {
        let p = self.run.previous()?;
        let mut body = p
            .restore_apply(self.run.target.as_ref())
            .map_err(|e| StepError::new(e.to_string()))?;
        let scope = self.run.scope;
        body.sections.retain(|s| scope.section(&s.xpath));
        cx.report(format!(
            "restoring the config.xml sections of revision {} ({} reload(s))",
            p.revision,
            body.reloads.len()
        ));
        let r = self.run.ports.guest_apply(&body).await.map_err(port_err)?;
        check_apply("config.xml restore", &r)
    }
}

struct GuestFiles {
    run: Arc<Run>,
}

impl GuestFiles {
    async fn write(
        &self,
        files: Vec<vop_contracts::guest::GuestFileWrite>,
    ) -> Result<(), StepError> {
        if files.is_empty() {
            return Ok(());
        }
        let body = GuestFileWriteRequest {
            files,
            reloads: Vec::new(),
        };
        body.validate().map_err(|e| StepError::new(e.to_string()))?;
        let r = self.run.ports.guest_files(&body).await.map_err(port_err)?;
        if r.applied {
            Ok(())
        } else {
            // With the guest's detail (live 26.7: the action alone does not
            // say why `squid -k reconfigure` failed).
            let failed: Vec<String> = r
                .reloads
                .iter()
                .filter(|x| !x.ok)
                .map(|x| format!("{}: {}", x.action, x.detail))
                .collect();
            Err(StepError::new(format!(
                "guest file write failed (reloads: {}){}",
                failed.join(", "),
                if r.rolled_back {
                    "; the guest restored the previous files"
                } else {
                    ""
                }
            )))
        }
    }
}

#[async_trait]
impl OpStep for GuestFiles {
    fn name(&self) -> String {
        "guest-files".into()
    }
    async fn satisfied(&self, _cx: &StepCx) -> Result<bool, StepError> {
        self.run.target()?;
        Ok(self.run.files_changed.is_empty())
    }
    async fn run(&self, cx: &StepCx) -> Result<(), StepError> {
        let t = self.run.target()?;
        let changed = &self.run.files_changed;
        let files: Vec<_> = t
            .files
            .iter()
            .filter(|f| changed.contains(f.target.as_str()))
            .cloned()
            .collect();
        cx.report(format!(
            "writing {} changed guest file(s) of {}",
            files.len(),
            t.files.len()
        ));
        self.write(files).await
    }
    fn undoable(&self) -> bool {
        self.run.restorable()
    }
    async fn undo(&self, cx: &StepCx) -> Result<(), StepError> {
        let p = self.run.previous()?;
        let t = self.run.target()?;
        let added: BTreeSet<GuestFileTarget> = t
            .file_targets()
            .difference(&p.file_targets())
            .copied()
            .collect();
        if !added.is_empty() {
            cx.report(format!(
                "files new in this revision stay in place: {added:?}"
            ));
        }
        let changed = render::changed_keys(&p.file_digests(), Some(&t.file_digests()));
        let scope = self.run.scope;
        let files: Vec<_> = p
            .files
            .iter()
            .filter(|f| changed.contains(f.target.as_str()) && scope.file(f.target.as_str()))
            .cloned()
            .collect();
        cx.report(format!(
            "restoring {} guest file(s) of revision {}",
            files.len(),
            p.revision
        ));
        self.write(files).await
    }
}

struct ServiceReloads {
    run: Arc<Run>,
}

#[async_trait]
impl OpStep for ServiceReloads {
    fn name(&self) -> String {
        "service-reloads".into()
    }
    async fn satisfied(&self, _cx: &StepCx) -> Result<bool, StepError> {
        Ok(self.run.reloads.is_empty())
    }
    async fn run(&self, cx: &StepCx) -> Result<(), StepError> {
        let body = ConfigApply {
            sections: Vec::new(),
            reloads: self.run.reloads.clone(),
        };
        let lines: Vec<String> = body
            .reloads
            .iter()
            .map(ConfigctlAction::command_line)
            .collect();
        cx.report(format!("running {}", lines.join(", ")));
        let r = self.run.ports.guest_apply(&body).await.map_err(port_err)?;
        check_apply("service reload", &r)
    }
    // The restore of the sections re-runs the reloads it needs.
    fn undoable(&self) -> bool {
        true
    }
    async fn undo(&self, _cx: &StepCx) -> Result<(), StepError> {
        Ok(())
    }
}

/// c-icap can start before clamd opens its socket and keep an unusable
/// scanner. The guest reports it down until that process passes its AV
/// self-check. Give the guest a chance to finish, then use the existing
/// overlay-aware restart once with clamd up. Never accept a restart result
/// in place of a fresh health report.
struct ActivationCicap {
    ports: Arc<dyn ApplyPorts>,
    poll: std::time::Duration,
}

#[async_trait]
impl OpStep for ActivationCicap {
    fn name(&self) -> String {
        "activation-cicap".into()
    }

    async fn run(&self, cx: &StepCx) -> Result<(), StepError> {
        use GuestServiceName::{CIcap, Clamd};
        const POLLS: u8 = 15;
        let mut restarted = false;
        let mut remaining = POLLS;
        loop {
            if cx.is_cancelled() {
                return Err(StepError::new("c-icap readiness check cancelled"));
            }
            let health = self.ports.guest_health().await.map_err(port_err)?;
            if !health.pf_enabled {
                return Err(StepError::new("pf is not enabled in the guest"));
            }
            let clamd = health.is_running(Clamd);
            if clamd && health.is_running(CIcap) {
                cx.note_step(if restarted {
                    "c-icap passed its antivirus self-check after a restart"
                } else {
                    "clamd and c-icap ready"
                });
                return Ok(());
            }
            if remaining == 0 {
                let missing = if clamd { CIcap } else { Clamd };
                let detail = health
                    .services
                    .iter()
                    .find(|s| s.name == missing)
                    .map(|s| s.detail.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("not reported ready");
                let detail: String = detail
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(240)
                    .collect();
                return Err(StepError::new(format!(
                    "activation antivirus check failed for {missing:?}: {detail}"
                )));
            }
            if !restarted && remaining < POLLS && clamd {
                cx.report("restarting c-icap to verify its antivirus engine after guest boot");
                let body = ConfigApply {
                    sections: Vec::new(),
                    reloads: vec![vop_malware::cicap_conf::cicap_reload()],
                };
                let result = self.ports.guest_apply(&body).await.map_err(port_err)?;
                check_apply("activation c-icap restart", &result)?;
                restarted = true;
                remaining = POLLS;
            } else if !restarted {
                cx.report("waiting for clamd and the c-icap antivirus self-check");
            }
            remaining -= 1;
            tokio::time::sleep(self.poll).await;
        }
    }

    // No configuration was changed. Activation shuts the VM down on rollback.
    fn undoable(&self) -> bool {
        true
    }

    async fn undo(&self, _cx: &StepCx) -> Result<(), StepError> {
        Ok(())
    }
}

struct EnrollmentAliases {
    run: Arc<Run>,
}

#[async_trait]
impl OpStep for EnrollmentAliases {
    fn name(&self) -> String {
        "enrollment-aliases".into()
    }
    async fn run(&self, cx: &StepCx) -> Result<(), StepError> {
        let updates = enrolled_aliases(&self.run.db).map_err(StepError::from)?;
        for u in &updates {
            cx.report(format!(
                "refreshing {} ({} entries)",
                u.name,
                u.entries.len()
            ));
            self.run.ports.put_alias(u).await.map_err(port_err)?;
        }
        Ok(())
    }
    // The tables follow the enrollment state, not the revision.
    fn undoable(&self) -> bool {
        true
    }
    async fn undo(&self, _cx: &StepCx) -> Result<(), StepError> {
        Ok(())
    }
}

struct FallbackProfile {
    run: Arc<Run>,
}

impl FallbackProfile {
    async fn store(
        &self,
        cx: &StepCx,
        revision: RevisionId,
        cfg: &DesiredConfig,
    ) -> Result<(), StepError> {
        let Some((wan_mac, lan_mac)) = self.run.ports.guest_macs() else {
            cx.report("fallback profile not refreshed: the guest NIC MACs are not known");
            return Ok(());
        };
        let nics = self.run.ports.host_nics(cfg).map_err(port_err)?;
        let leases = match self.run.ports.leases().await {
            Ok(l) => l,
            Err(e) => {
                cx.report(format!(
                    "leases unavailable ({e}); the profile carries the static maps only"
                ));
                vop_contracts::guest::Leases::default()
            }
        };
        let mut c = cfg.clone();
        c.revision = revision;
        let profile = vop_network::render_fallback_profile(
            &c,
            &leases,
            &vop_network::FallbackContext {
                nics,
                guest_wan_mac: wan_mac,
                guest_lan_mac: lan_mac,
                probe_port: None,
                now: self.run.now(),
            },
        )
        .map_err(|e| StepError::new(format!("fallback profile: {e}")))?;
        cx.report(format!("storing fallback profile {}", profile.profile_id));
        self.run
            .ports
            .save_fallback(&profile)
            .await
            .map_err(port_err)
    }
}

#[async_trait]
impl OpStep for FallbackProfile {
    fn name(&self) -> String {
        "fallback-profile".into()
    }
    async fn run(&self, cx: &StepCx) -> Result<(), StepError> {
        let rev = self.run.target()?.revision;
        self.store(cx, rev, &self.run.target_cfg).await
    }
    fn undoable(&self) -> bool {
        true
    }
    async fn undo(&self, cx: &StepCx) -> Result<(), StepError> {
        match (&self.run.previous, &self.run.previous_cfg) {
            (Some(p), Some(cfg)) => self.store(cx, p.revision, cfg).await,
            _ => Ok(()),
        }
    }
}

/// Guest services that must run after delivering `t` in `scope`.
fn required_services(t: &Rendered, scope: Scope) -> Vec<GuestServiceName> {
    let mut required = Vec::new();
    if scope == Scope::All {
        required.extend([GuestServiceName::Unbound, GuestServiceName::Dhcp]);
    }
    if scope != Scope::Ids && t.sections.get(render::PROXY_XPATH).is_some() {
        required.push(GuestServiceName::Squid);
    }
    if scope == Scope::Proxy {
        return required;
    }
    if scope == Scope::All {
        if t.sections.get(render::CLAMAV_XPATH).is_some() {
            required.push(GuestServiceName::Clamd);
        }
        if t.sections.get(render::CICAP_XPATH).is_some() {
            required.push(GuestServiceName::CIcap);
        }
    }
    if t.sections.get(render::IDS_XPATH).is_some() {
        required.push(GuestServiceName::SuricataNetwork);
    }
    if t.file_targets()
        .contains(&GuestFileTarget::PayloadSuricataYaml)
    {
        required.push(GuestServiceName::SuricataPayload);
    }
    if t.file_targets().contains(&GuestFileTarget::IcapdDropPolicy) {
        required.push(GuestServiceName::Icapd);
    }
    required
}

struct Verify {
    run: Arc<Run>,
}

#[async_trait]
impl OpStep for Verify {
    fn name(&self) -> String {
        "verify".into()
    }
    async fn run(&self, cx: &StepCx) -> Result<(), StepError> {
        cx.report("checking guest health");
        Ok(())
    }
    async fn verify(&self, _cx: &StepCx) -> Result<(), StepError> {
        let h = self.run.ports.guest_health().await.map_err(port_err)?;
        if !h.pf_enabled {
            return Err(StepError::new(
                "verification failed: pf is not enabled in the guest",
            ));
        }
        let required = required_services(self.run.target()?, self.run.scope);
        // A required service missing from the report counts as down: a
        // service that failed to start may not be listed at all.
        let down: Vec<_> = required.into_iter().filter(|s| !h.is_running(*s)).collect();
        if down.is_empty() {
            Ok(())
        } else {
            let names = down.iter().map(|s| format!("{s:?}")).collect::<Vec<_>>();
            let mut reason = format!(
                "verification failed: guest services not running after the change: {}",
                names.join(", ")
            );
            if down.contains(&GuestServiceName::Clamd) {
                reason.push_str(
                    ". Check the ClamAV log and signature databases. For offline activation, run scripts/host/prepare-antivirus.sh on Ubuntu before retrying",
                );
            }
            Err(StepError::new(reason))
        }
    }
    fn undoable(&self) -> bool {
        true
    }
    async fn undo(&self, _cx: &StepCx) -> Result<(), StepError> {
        Ok(())
    }
}

struct Record {
    run: Arc<Run>,
}

#[async_trait]
impl OpStep for Record {
    fn name(&self) -> String {
        "record".into()
    }
    async fn run(&self, _cx: &StepCx) -> Result<(), StepError> {
        let t = self.run.target()?;
        let rec = self.run.record()?;
        records::store(&self.run.db, &rec, self.run.now()).map_err(StepError::from)?;
        for (id, outcome) in &t.exception_outcomes {
            super::exceptions::set_outcome(&self.run.db, id, outcome).map_err(StepError::from)?;
        }
        Ok(())
    }
    fn undoable(&self) -> bool {
        true
    }
    async fn undo(&self, _cx: &StepCx) -> Result<(), StepError> {
        records::restore_current(
            &self.run.db,
            self.run.applied_record.as_ref(),
            self.run.now(),
        )
        .map_err(StepError::from)
    }
}

#[cfg(test)]
mod tests;
