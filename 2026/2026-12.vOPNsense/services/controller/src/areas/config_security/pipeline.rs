//! Requirements: CFG-001, NET-010, NET-002, FAIL-004, UPD-004, SEC-002
//!
//! The apply pipeline (design 7.3 steps 2 and 4): it turns a configuration
//! diff into planned impact steps, and an approved plan into operation
//! steps in dependency order:
//!
//! 1. `store-secrets` (secret values supplied with the draft);
//! 2. `host-topology` (privileged `ApplyHostTopology`);
//! 3. `vm-definition` (lifecycle hook);
//! 4. `guest-config`: the vOPNsense-owned `config.xml` sections, the
//!    merged firewall rule set, the IDS and proxy models;
//! 5. `guest-files`: Squid, cache, Suricata and icapd files (guestd runs
//!    the built-in reload of every changed file);
//! 6. `service-reloads`: the `configctl` reloads, in order;
//! 7. `enrollment-aliases`: `vop_enrolled4/6` pushed live again;
//! 8. `fallback-profile`: the fail-open profile re-rendered and stored;
//! 9. `verify`: guest health after the change;
//! 10. `record`: the interface map, fingerprint and digests of the
//!     revision are persisted.
//!
//! Every step with an external effect has an undo that re-delivers the
//! previous applied revision (rendered with its own interface map, with
//! tombstones for interfaces the new revision added), so a failure rolls
//! back to the previous revision (NET-010, UPD-004). Steps whose target
//! equals what is already applied are skipped (idempotency).

use super::ports::ApplyPorts;
use super::records::{self, RenderRecord};
use super::render::{self, RenderFacts, Rendered};
use super::{ConfigSecurity, enrolled_aliases};
use crate::app::AppContext;
use crate::config_txn::{ApplyInput, ApplyPipeline, PlanInput, SecretInputs};
use crate::db::Db;
use crate::ops::{OpStep, StepCx, StepError};
use async_trait::async_trait;
use std::collections::BTreeSet;
use std::sync::{Arc, Weak};
use vop_contracts::api::{ConfigDiff, ImpactKind, PlanStep};
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_contracts::guest::{ConfigApplyResult, GuestFileWriteRequest, GuestServiceName};
use vop_domain::UtcTimestamp;
use vop_domain::config::{DesiredConfig, WanMode};
use vop_domain::ids::{Actor, RevisionId};
use vop_domain::validation::{IssueSeverity, ValidationIssue};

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
                let presence = d.path == "lan.untagged" && (d.before.as_deref() == Some("null") || d.after.as_deref() == Some("null") || d.before.is_none() || d.after.is_none());
                s.host |= presence;
                s.guest = true;
                s.guest_impact = max_impact(s.guest_impact, ImpactKind::BriefInterruption);
            }
            "wan" | "mgmt" => {
                s.guest = true;
                s.guest_impact = max_impact(s.guest_impact, ImpactKind::BriefInterruption);
            }
            "resources" => s.vm = true,
            "dns" | "firewall" | "ids" | "proxy" | "exclusions" | "enrollment" | "enroll_page" | "cache" | "av" => {
                s.guest = true;
                s.guest_impact = max_impact(s.guest_impact, ImpactKind::Reload);
            }
            _ => {}
        }
    }
    s
}

fn plan_step(name: &str, description: String, impact: ImpactKind, ms: Option<u32>, privileged: bool) -> PlanStep {
    PlanStep {
        name: name.to_owned(),
        description,
        impact,
        expected_interruption_ms: ms,
        privileged,
    }
}

/// Planned steps for `stages` (CFG-001: impact shown before apply).
pub fn plan_steps(s: Stages, diff_len: usize, notes: &[String]) -> Vec<PlanStep> {
    let mut out = Vec::new();
    if s.host {
        out.push(plan_step(
            "host-topology",
            "reconfigure the host bridges br-wan/br-lan and their VLANs".into(),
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
        let impact = s.guest_impact.unwrap_or(ImpactKind::Reload);
        let ms = match impact {
            ImpactKind::None | ImpactKind::Reload => None,
            ImpactKind::BriefInterruption => Some(3_000),
            _ => Some(10_000),
        };
        let mut desc = "write the vOPNsense-owned config.xml sections and firewall rules".to_owned();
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
        out.push(plan_step("service-reloads", "reload the changed guest services".into(), impact, ms, false));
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
        out.push(plan_step("verify", "verify guest health".into(), ImpactKind::None, None, false));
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
        self.ctx
            .upgrade()
            .ok_or_else(|| ApiError::new(ApiErrorCode::ServiceUnavailable, "the controller is shutting down"))
    }
}

fn render_error(e: &render::RenderFailure) -> ApiError {
    ApiError::validation(vec![ValidationIssue {
        path: e.producer.to_owned(),
        severity: IssueSeverity::Error,
        message: e.reason.clone(),
        req: "CFG-001".to_owned(),
    }])
}

/// Gathers the facts of a render.
pub async fn gather_facts(
    ctx: &AppContext,
    area: &ConfigSecurity,
    ports: &dyn ApplyPorts,
    cfg: &DesiredConfig,
    secrets: &SecretInputs,
) -> Result<RenderFacts, ApiError> {
    let version = ports.guest_version().await.unwrap_or_else(|| DEFAULT_SERIES.to_owned());
    let caps = vop_opnsense::compat::lookup(&version)
        .or_else(|| vop_opnsense::compat::lookup(DEFAULT_SERIES))
        .ok_or_else(|| ApiError::new(ApiErrorCode::Internal, "no release capabilities"))?;
    let pppoe_password = match &cfg.wan.mode4 {
        WanMode::Pppoe { secret, .. } => match secrets.get(secret) {
            Some(s) => Some(vop_domain::secret::Secret::new(s.expose().clone())),
            None => ports.secret(secret).await,
        },
        _ => None,
    };
    let ext = area.external_facts();
    Ok(RenderFacts {
        caps,
        webgui_certref: ext.webgui_certref,
        ca_refid: ext.ca_refid,
        pppoe_password,
        host_nics: ports.host_nics(cfg).ok(),
        cache_dir_mb: ext.cache_dir_mb,
        ids: area.ids_snapshot(&ctx.db)?,
        now: ctx.clock.now(),
    })
}

#[async_trait]
impl ApplyPipeline for VopPipeline {
    async fn plan(&self, input: PlanInput<'_>) -> Result<Vec<PlanStep>, ApiError> {
        let ctx = self.ctx()?;
        let s = stages(input.diff);
        let mut notes = Vec::new();
        if s.guest {
            let area = &ctx.areas.config_security;
            let ports = area.ports();
            let facts = gather_facts(&ctx, area, ports.as_ref(), input.proposed, &SecretInputs::new()).await?;
            let current = records::current(&ctx.db)?;
            let map_base = current.as_ref().map(|r| &r.map);
            // A PPPoE password supplied only at apply time is not needed
            // to plan: render without it.
            let mut facts = facts;
            if facts.pppoe_password.is_none() && matches!(input.proposed.wan.mode4, WanMode::Pppoe { .. }) {
                facts.pppoe_password = Some(vop_domain::secret::Secret::new("planning".to_owned()));
            }
            let r = render::render(input.draft, input.proposed, &facts, map_base, map_base).map_err(|e| render_error(&e))?;
            if let Some(rec) = &current {
                r.sections_apply(Some(&rec.extra)).map_err(|e| render_error(&e))?;
            }
            notes = r.notes;
        }
        Ok(plan_steps(s, input.diff.len(), &notes))
    }

    async fn steps(&self, input: &ApplyInput) -> Result<Vec<Box<dyn OpStep>>, ApiError> {
        let ctx = self.ctx()?;
        let area = &ctx.areas.config_security;
        let ports = area.ports();
        let s = stages(&input.plan.diff);
        let mut steps: Vec<Box<dyn OpStep>> = Vec::new();
        let applied_record = records::current(&ctx.db)?;
        let facts = gather_facts(&ctx, area, ports.as_ref(), &input.target, &input.secrets).await?;
        let target = if s.guest || s.host {
            let base = applied_record.as_ref().map(|r| &r.map);
            Some(render::render(input.draft, &input.target, &facts, base, base).map_err(|e| render_error(&e))?)
        } else {
            None
        };
        let previous = match (&input.previous, &target) {
            (Some((rev, cfg)), Some(t)) => {
                let prev_record = records::of_revision(&ctx.db, *rev)?.or_else(|| applied_record.clone());
                let pfacts = gather_facts(&ctx, area, ports.as_ref(), cfg, &SecretInputs::new()).await?;
                render::render(*rev, cfg, &pfacts, prev_record.as_ref().map(|r| &r.map), Some(&t.map)).ok()
            }
            _ => None,
        };
        let run = Arc::new(Run {
            ports,
            db: ctx.db.clone(),
            clock: ctx.clock.clone(),
            actor: input.actor.clone(),
            target_cfg: input.target.clone(),
            previous_cfg: input.previous.as_ref().map(|(_, c)| c.clone()),
            applied_record,
            target,
            previous,
        });
        if !input.secrets.is_empty() {
            steps.push(Box::new(StoreSecrets {
                run: run.clone(),
                secrets: input.secrets.clone(),
            }));
        }
        if s.host {
            steps.push(Box::new(HostTopology { run: run.clone() }));
        }
        if s.vm {
            steps.push(Box::new(VmDefinition { run: run.clone() }));
        }
        if s.guest {
            steps.push(Box::new(GuestConfig { run: run.clone() }));
            steps.push(Box::new(GuestFiles { run: run.clone() }));
            steps.push(Box::new(ServiceReloads { run: run.clone() }));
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

/// Steps that re-deliver the applied revision with the current IDS
/// policy, exceptions and external facts (after an IDS review, a mode
/// independent policy change or an exception change). Empty when no
/// revision was applied yet: the next apply carries the policy.
pub async fn refresh_steps(ctx: &AppContext, actor: &Actor) -> Result<Vec<Box<dyn OpStep>>, ApiError> {
    let Some((rev, cfg, _)) = ctx.config_txn.applied()? else {
        return Ok(Vec::new());
    };
    let area = &ctx.areas.config_security;
    let ports = area.ports();
    let applied_record = records::current(&ctx.db)?;
    let facts = gather_facts(ctx, area, ports.as_ref(), &cfg, &SecretInputs::new()).await?;
    let base = applied_record.as_ref().map(|r| &r.map);
    let target = render::render(rev, &cfg, &facts, base, base).map_err(|e| render_error(&e))?;
    let run = Arc::new(Run {
        ports,
        db: ctx.db.clone(),
        clock: ctx.clock.clone(),
        actor: actor.clone(),
        target_cfg: cfg,
        previous_cfg: None,
        applied_record,
        target: Some(target),
        previous: None,
    });
    Ok(vec![
        Box::new(GuestConfig { run: run.clone() }),
        Box::new(GuestFiles { run: run.clone() }),
        Box::new(ServiceReloads { run: run.clone() }),
        Box::new(Verify { run: run.clone() }),
        Box::new(Record { run }),
    ])
}

/// Shared state of one apply operation.
struct Run {
    ports: Arc<dyn ApplyPorts>,
    db: Db,
    clock: Arc<dyn crate::clock::Clock>,
    actor: Actor,
    target_cfg: DesiredConfig,
    previous_cfg: Option<DesiredConfig>,
    applied_record: Option<RenderRecord>,
    target: Option<Rendered>,
    previous: Option<Rendered>,
}

impl Run {
    fn target(&self) -> Result<&Rendered, StepError> {
        self.target
            .as_ref()
            .ok_or_else(|| StepError::new("internal: no rendering for this revision"))
    }

    fn now(&self) -> UtcTimestamp {
        self.clock.now()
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
        if failed.is_empty() { String::new() } else { format!(": {}", failed.join(", ")) },
        if r.rolled_back { "; the guest restored its backup" } else { "" }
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
        self.run.ports.store_secrets(&self.secrets).await.map_err(port_err)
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

struct HostTopology {
    run: Arc<Run>,
}

#[async_trait]
impl OpStep for HostTopology {
    fn name(&self) -> String {
        "host-topology".into()
    }
    async fn satisfied(&self, _cx: &StepCx) -> Result<bool, StepError> {
        let t = self.run.target()?.host_spec.as_ref();
        Ok(t.is_some() && t == self.run.previous.as_ref().and_then(|p| p.host_spec.as_ref()))
    }
    async fn run(&self, cx: &StepCx) -> Result<(), StepError> {
        let spec = self
            .run
            .target()?
            .host_spec
            .as_ref()
            .ok_or_else(|| StepError::new("the host NIC roles are not resolved; the host topology cannot be applied"))?;
        cx.report("applying the host bridge topology");
        self.run.ports.apply_host_topology(&self.run.actor, spec).await.map_err(port_err)
    }
    fn undoable(&self) -> bool {
        self.run.previous.as_ref().is_some_and(|p| p.host_spec.is_some())
    }
    async fn undo(&self, cx: &StepCx) -> Result<(), StepError> {
        let spec = self
            .run
            .previous
            .as_ref()
            .and_then(|p| p.host_spec.as_ref())
            .ok_or_else(|| StepError::new("no previous host topology"))?;
        cx.report("restoring the previous host bridge topology");
        self.run.ports.apply_host_topology(&self.run.actor, spec).await.map_err(port_err)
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
            .define_vm(&self.run.actor, &self.run.target_cfg.resources)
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
        self.run.ports.define_vm(&self.run.actor, &prev.resources).await.map_err(port_err)
    }
}

struct GuestConfig {
    run: Arc<Run>,
}

#[async_trait]
impl OpStep for GuestConfig {
    fn name(&self) -> String {
        "guest-config".into()
    }
    async fn satisfied(&self, _cx: &StepCx) -> Result<bool, StepError> {
        let t = self.run.target()?;
        Ok(self
            .run
            .applied_record
            .as_ref()
            .is_some_and(|r| r.sections_digest == t.sections_digest()))
    }
    async fn run(&self, cx: &StepCx) -> Result<(), StepError> {
        let t = self.run.target()?;
        let body = t
            .sections_apply(self.run.applied_record.as_ref().map(|r| &r.extra))
            .map_err(|e| StepError::new(e.to_string()))?;
        cx.report(format!("writing {} config.xml section(s)", body.sections.len()));
        let r = self.run.ports.guest_apply(&body).await.map_err(port_err)?;
        check_apply("config.xml apply", &r)
    }
    fn undoable(&self) -> bool {
        self.run.previous.is_some()
    }
    async fn undo(&self, cx: &StepCx) -> Result<(), StepError> {
        let p = self
            .run
            .previous
            .as_ref()
            .ok_or_else(|| StepError::new("no previous revision to restore"))?;
        let body = p.restore_apply().map_err(|e| StepError::new(e.to_string()))?;
        cx.report(format!("restoring the config.xml sections of revision {}", p.revision));
        let r = self.run.ports.guest_apply(&body).await.map_err(port_err)?;
        check_apply("config.xml restore", &r)
    }
}

struct GuestFiles {
    run: Arc<Run>,
}

impl GuestFiles {
    async fn write(&self, rendered: &Rendered) -> Result<(), StepError> {
        if rendered.files.is_empty() {
            return Ok(());
        }
        let body = GuestFileWriteRequest {
            files: rendered.files.clone(),
            reloads: Vec::new(),
        };
        body.validate().map_err(|e| StepError::new(e.to_string()))?;
        let r = self.run.ports.guest_files(&body).await.map_err(port_err)?;
        if r.applied {
            Ok(())
        } else {
            let failed: Vec<String> = r.reloads.iter().filter(|x| !x.ok).map(|x| x.action.clone()).collect();
            Err(StepError::new(format!(
                "guest file write failed (reloads: {}){}",
                failed.join(", "),
                if r.rolled_back { "; the guest restored the previous files" } else { "" }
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
        let t = self.run.target()?;
        Ok(t.files.is_empty()
            || self
                .run
                .applied_record
                .as_ref()
                .is_some_and(|r| r.files_digest == t.files_digest()))
    }
    async fn run(&self, cx: &StepCx) -> Result<(), StepError> {
        let t = self.run.target()?;
        cx.report(format!("writing {} guest file(s)", t.files.len()));
        self.write(t).await
    }
    fn undoable(&self) -> bool {
        self.run.previous.is_some()
    }
    async fn undo(&self, cx: &StepCx) -> Result<(), StepError> {
        let p = self
            .run
            .previous
            .as_ref()
            .ok_or_else(|| StepError::new("no previous revision to restore"))?;
        let added: BTreeSet<_> = self
            .run
            .target()?
            .file_targets()
            .difference(&p.file_targets())
            .copied()
            .collect();
        if !added.is_empty() {
            cx.report(format!("files new in this revision stay in place: {added:?}"));
        }
        self.write(p).await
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
    async fn run(&self, cx: &StepCx) -> Result<(), StepError> {
        let body = self.run.target()?.reload_apply();
        cx.report(format!("running {} configctl reload(s)", body.reloads.len()));
        let r = self.run.ports.guest_apply(&body).await.map_err(port_err)?;
        check_apply("service reload", &r)
    }
    // The restore of the sections re-runs the previous reloads.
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
            cx.report(format!("refreshing {} ({} entries)", u.name, u.entries.len()));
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
    async fn store(&self, cx: &StepCx, revision: RevisionId, cfg: &DesiredConfig) -> Result<(), StepError> {
        let Some((wan_mac, lan_mac)) = self.run.ports.guest_macs() else {
            cx.report("fallback profile not refreshed: the guest NIC MACs are not known");
            return Ok(());
        };
        let nics = self.run.ports.host_nics(cfg).map_err(port_err)?;
        let leases = match self.run.ports.leases().await {
            Ok(l) => l,
            Err(e) => {
                cx.report(format!("leases unavailable ({e}); the profile carries the static maps only"));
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
        self.run.ports.save_fallback(&profile).await.map_err(port_err)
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
            return Err(StepError::new("verification failed: pf is not enabled in the guest"));
        }
        let t = self.run.target()?;
        let mut required = vec![GuestServiceName::Unbound, GuestServiceName::Dhcp];
        if t.sections.get("OPNsense/IDS").is_some() {
            required.push(GuestServiceName::SuricataNetwork);
        }
        if t.sections.get("OPNsense/proxy").is_some() {
            required.push(GuestServiceName::Squid);
        }
        let down: Vec<String> = required
            .into_iter()
            .filter(|s| h.services.iter().any(|x| x.name == *s) && !h.is_running(*s))
            .map(|s| format!("{s:?}"))
            .collect();
        if down.is_empty() {
            Ok(())
        } else {
            Err(StepError::new(format!(
                "verification failed: guest services not running after the change: {}",
                down.join(", ")
            )))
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
        let rec = RenderRecord {
            revision: t.revision,
            map: t.map.clone(),
            extra: t.sections.extra_fingerprint(),
            sections_digest: t.sections_digest(),
            files_digest: t.files_digest(),
        };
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
        records::restore_current(&self.run.db, self.run.applied_record.as_ref(), self.run.now()).map_err(StepError::from)
    }
}

#[cfg(test)]
mod tests;
