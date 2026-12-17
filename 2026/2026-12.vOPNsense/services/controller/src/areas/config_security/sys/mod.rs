//! Requirements: CFG-001, NET-010, FAIL-004, DAT-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42212801-f73c-4732-be91-ac19c68255e4
//!
//! Production adapter of [`super::ports::ApplyPorts`] (excluded from unit
//! coverage like every `sys/` module): the privileged helper, the
//! `vop-guestd` link, the secret store (master key from the systemd
//! credential) and the fallback profile store under the runtime root.

use super::ingest::{
    CONTEXT_REFRESH, Forward, Ingestor, RECONNECT_DELAY, RecordSource, StreamPort, event_context,
    refresh_loop, run_stream, watch_clients,
};
use super::ports::{ApplyPorts, LifecycleHooks, PortError, SECRET_STORE_FILE};
use crate::app::AppContext;
use crate::app::AppState;
use crate::config_txn::SecretInputs;
use crate::ops::StepCx;
use crate::privileged_client::run_approved;
use async_trait::async_trait;
use parking_lot::RwLock;
use reqwest::Method;
use std::sync::{Arc, Weak};
use tokio::sync::broadcast;
use vop_contracts::guest::{
    AliasUpdate, ConfigApply, ConfigApplyResult, GuestFileWriteRequest, GuestFileWriteResult,
    GuestHealth, Leases, paths as guest_paths,
};
use vop_contracts::guest::{Checkpoint, NdpObservation, StreamRecord};
use vop_contracts::privileged::{HostTopologySpec, PrivOp, PrivOutput};
use vop_contracts::probe::IcapdEvent;
use vop_domain::approval::ApprovalKind;
use vop_domain::config::{DesiredConfig, VmResources};
use vop_domain::events::DomainEvent;
use vop_domain::ids::Actor;
use vop_domain::network::MacAddr;
use vop_domain::secret::{Secret, SecretRef};
use vop_filtering::sys::FsInventoryStore;
use vop_network::sys::{FsProfileStore, ProfileStore};
use vop_network::{FallbackProfile, HostNics};
use vop_storage::runtime_root::Subdir;
use vop_telemetry::{CheckpointStore, IngestConfig, IngestHandle};

/// Production ports over the application context.
pub struct LivePorts {
    ctx: Weak<AppContext>,
    hooks: RwLock<Option<Arc<dyn LifecycleHooks>>>,
}

impl std::fmt::Debug for LivePorts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LivePorts")
            .field("hooks", &self.hooks.read().is_some())
            .finish_non_exhaustive()
    }
}

impl LivePorts {
    /// Ports over `ctx` (held weakly).
    pub fn new(ctx: Weak<AppContext>) -> Self {
        LivePorts {
            ctx,
            hooks: RwLock::new(None),
        }
    }

    /// Installs the lifecycle hooks.
    pub fn set_hooks(&self, hooks: Arc<dyn LifecycleHooks>) {
        *self.hooks.write() = Some(hooks);
    }

    fn hooks(&self) -> Option<Arc<dyn LifecycleHooks>> {
        self.hooks.read().clone()
    }

    fn ctx(&self) -> Result<Arc<AppContext>, PortError> {
        self.ctx
            .upgrade()
            .ok_or_else(|| PortError::unavailable("the controller", "shutting down"))
    }

    fn secret_store_path(ctx: &AppContext) -> Option<std::path::PathBuf> {
        ctx.runtime_root()
            .map(|r| r.dir(Subdir::Secrets).join(SECRET_STORE_FILE))
    }

    async fn call<T: serde::de::DeserializeOwned, B: serde::Serialize + Sync>(
        &self,
        method: Method,
        path: &str,
        body: &B,
    ) -> Result<T, PortError> {
        let ctx = self.ctx()?;
        let value = serde_json::to_value(body).map_err(|e| PortError::Failed(e.to_string()))?;
        let rel = path.trim_start_matches('/');
        let out = ctx.ports.guest.call_json(method, rel, Some(&value)).await?;
        serde_json::from_value(out)
            .map_err(|e| PortError::Failed(format!("guest answer for {path} undecodable: {e}")))
    }
}

#[async_trait]
impl ApplyPorts for LivePorts {
    async fn ids_rule_files(&self) -> Result<Vec<super::ports::RuleFileText>, PortError> {
        let ctx = self.ctx()?;
        let client = ctx.ports.guest.client()?;
        let files = client
            .ids_rules()
            .await
            .map_err(|e| PortError::Failed(format!("guest IDS rule files: {e}")))?;
        super::ports::rule_files_of(files)
    }

    async fn guest_version(&self) -> Option<String> {
        self.guest_health()
            .await
            .ok()
            .map(|h| h.opnsense_version)
            .filter(|v| !v.is_empty())
    }

    async fn guest_health(&self) -> Result<GuestHealth, PortError> {
        let ctx = self.ctx()?;
        let client = ctx.ports.guest.client()?;
        client
            .health()
            .await
            .map_err(|e| PortError::Failed(e.to_string()))
    }

    async fn leases(&self) -> Result<Leases, PortError> {
        let ctx = self.ctx()?;
        let client = ctx.ports.guest.client()?;
        client
            .leases()
            .await
            .map_err(|e| PortError::Failed(e.to_string()))
    }

    fn host_nics(&self, cfg: &DesiredConfig) -> Result<HostNics, PortError> {
        if let Some(n) = self.hooks().and_then(|h| h.host_nics(cfg)) {
            return Ok(n);
        }
        HostNics::from_config(cfg)
            .map_err(|e| PortError::unavailable("the host NIC roles", e.to_string()))
    }

    fn guest_macs(&self) -> Option<(MacAddr, MacAddr)> {
        self.hooks().and_then(|h| h.guest_macs())
    }

    async fn secret(&self, r: &SecretRef) -> Option<Secret<String>> {
        let ctx = self.ctx().ok()?;
        let path = Self::secret_store_path(&ctx)?;
        let id = r.as_str().to_owned();
        let svc = ctx.secrets.clone();
        tokio::task::spawn_blocking(move || svc.get_string(&path, &id).ok().flatten())
            .await
            .ok()
            .flatten()
    }

    async fn store_secrets(&self, secrets: &SecretInputs) -> Result<(), PortError> {
        if secrets.is_empty() {
            return Ok(());
        }
        let ctx = self.ctx()?;
        let path = Self::secret_store_path(&ctx)
            .ok_or_else(|| PortError::unavailable("the secret store", "no runtime root"))?;
        let items: Vec<(String, Vec<u8>)> = secrets
            .iter()
            .map(|(k, v)| (k.as_str().to_owned(), v.expose().as_bytes().to_vec()))
            .collect();
        let svc = ctx.secrets.clone();
        tokio::task::spawn_blocking(move || {
            svc.put_all(&path, items).map_err(|e| match e {
                crate::secrets::SecretError::MasterKey(m) => {
                    PortError::unavailable("the master key", m)
                }
                other => PortError::Failed(other.to_string()),
            })
        })
        .await
        .map_err(|e| PortError::Failed(e.to_string()))?
    }

    async fn capture_host_network(&self) -> Result<(), PortError> {
        crate::areas::lifecycle::network::capture(&self.ctx()?, "pre-change", false)
            .await
            .map(|_| ())
            .map_err(PortError::Failed)
    }
    async fn apply_host_topology(
        &self,
        actor: &Actor,
        spec: &HostTopologySpec,
    ) -> Result<String, PortError> {
        let ctx = self.ctx()?;
        run_approved(
            ctx.ports.privileged.as_ref(),
            &ctx.approvals,
            actor,
            ApprovalKind::ConfigApply,
            PrivOp::ApplyHostTopology { spec: spec.clone() },
            "apply the host bridge topology",
        )
        .await
        .map(|out| match out {
            PrivOutput::Done { message } => message,
            _ => String::new(),
        })
        .map_err(|e| PortError::Failed(e.message))
    }

    async fn define_vm(&self, actor: &Actor, resources: &VmResources) -> Result<(), PortError> {
        match self.hooks() {
            Some(h) => h
                .define_vm(actor, resources)
                .await
                .map_err(PortError::Failed),
            None => Err(PortError::unavailable(
                "VM redefinition",
                "the lifecycle area has not registered its VM hook",
            )),
        }
    }

    async fn guest_apply(&self, body: &ConfigApply) -> Result<ConfigApplyResult, PortError> {
        let ctx = self.ctx()?;
        let client = ctx.ports.guest.client()?;
        client
            .apply_config(body)
            .await
            .map_err(|e| PortError::Failed(e.to_string()))
    }

    async fn guest_files(
        &self,
        body: &GuestFileWriteRequest,
    ) -> Result<GuestFileWriteResult, PortError> {
        self.call(Method::POST, guest_paths::FILES, body).await
    }

    async fn put_alias(&self, update: &AliasUpdate) -> Result<(), PortError> {
        let ctx = self.ctx()?;
        let client = ctx.ports.guest.client()?;
        client
            .put_alias(update)
            .await
            .map_err(|e| PortError::Failed(e.to_string()))
    }

    async fn acknowledge_host_access(
        &self,
        cx: &StepCx,
        actor: Option<&Actor>,
        next: &DesiredConfig,
    ) -> Result<Option<String>, PortError> {
        let ctx = self.ctx()?;
        crate::areas::lifecycle::admin_path::ensure_admin_path(
            &ctx,
            cx,
            actor,
            next,
            ApprovalKind::ConfigApply,
            "this change of the interface roles",
        )
        .await
        .map_err(|e| PortError::Failed(e.0))
    }

    async fn rogue_dhcp_check(
        &self,
        applied: Option<&DesiredConfig>,
        next: &DesiredConfig,
    ) -> Result<String, PortError> {
        let ctx = self.ctx()?;
        let nics = self.host_nics(next)?;
        crate::areas::lifecycle::rogue_dhcp::check(&ctx, applied, next, &nics.lan)
            .await
            .map_err(PortError::Failed)
    }

    async fn save_fallback(&self, profile: &FallbackProfile) -> Result<(), PortError> {
        let ctx = self.ctx()?;
        let root = ctx
            .runtime_root()
            .ok_or_else(|| PortError::unavailable("the runtime root", "not configured"))?;
        let profile = profile.clone();
        let path = root.path().to_owned();
        tokio::task::spawn_blocking(move || {
            FsProfileStore::new(&path)
                .save(&profile)
                .map(|_| ())
                .map_err(|e| PortError::Failed(format!("fallback profile: {e}")))
        })
        .await
        .map_err(|e| PortError::Failed(e.to_string()))?
    }
}

/// `GET /v1/stream` over the guest link.
pub struct GuestStreamPort {
    ctx: Weak<AppContext>,
}

impl GuestStreamPort {
    /// Port over `ctx` (held weakly).
    pub fn new(ctx: Weak<AppContext>) -> Self {
        GuestStreamPort { ctx }
    }
}

struct GuestRecords(vop_opnsense::guest_client::RecordStream);

#[async_trait]
impl RecordSource for GuestRecords {
    async fn next_record(&mut self) -> Option<Result<StreamRecord, String>> {
        self.0
            .next_record()
            .await
            .map(|r| r.map_err(|e| e.to_string()))
    }
}

#[async_trait]
impl StreamPort for GuestStreamPort {
    async fn open(&self, checkpoint: Checkpoint) -> Result<Box<dyn RecordSource>, PortError> {
        let ctx = self
            .ctx
            .upgrade()
            .ok_or_else(|| PortError::unavailable("the controller", "shutting down"))?;
        let client = ctx.ports.guest.client()?;
        let s = client
            .stream(checkpoint)
            .await
            .map_err(|e| PortError::Failed(format!("guest stream: {e}")))?;
        Ok(Box::new(GuestRecords(s)))
    }
}

/// Forwards records to the proxy & CA area.
pub struct AreaForward {
    ctx: Weak<AppContext>,
}

impl AreaForward {
    /// Forwarder over `ctx` (held weakly).
    pub fn new(ctx: Weak<AppContext>) -> Self {
        AreaForward { ctx }
    }
}

impl Forward for AreaForward {
    fn icapd(&self, event: &IcapdEvent) {
        if let Some(ctx) = self.ctx.upgrade() {
            ctx.areas.proxy_ca_cache.ingest_icapd(event);
        }
    }
    fn ndp(&self, entries: &[NdpObservation]) {
        if let Some(ctx) = self.ctx.upgrade() {
            ctx.areas.proxy_ca_cache.ingest_ndp(entries);
            ctx.wiring.observe_ndp(entries);
        }
    }
    fn enroll_download(&self) {
        if let Some(ctx) = self.ctx.upgrade() {
            ctx.areas.proxy_ca_cache.record_page_download();
        }
    }
    fn squid_line(
        &self,
        source: vop_contracts::guest::StreamSource,
        line: &str,
        at: vop_domain::UtcTimestamp,
    ) {
        if let Some(ctx) = self.ctx.upgrade() {
            ctx.areas.proxy_ca_cache.ingest_squid_line(source, line, at);
        }
    }
}

/// The controller clock as a telemetry clock.
struct TelemetryClock(Arc<dyn crate::clock::Clock>);

impl std::fmt::Debug for TelemetryClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TelemetryClock")
    }
}

impl vop_telemetry::Clock for TelemetryClock {
    fn now(&self) -> vop_domain::UtcTimestamp {
        self.0.now()
    }
}

/// Directory of the versioned IDS inventories.
pub fn ids_dir(ctx: &AppContext) -> std::path::PathBuf {
    ctx.runtime_root().map_or_else(
        || crate::areas::maintenance::state_dir(ctx).join("ids-inventory"),
        |r| r.dir(Subdir::State).join("ids-inventory"),
    )
}

/// Period of the guest rule file check (rule inventory).
pub const RULE_SYNC_PERIOD: std::time::Duration = std::time::Duration::from_secs(3600);

/// The logged text of a failed rule sync: the message plus the
/// validation issues (a refused render names its producer and reason;
/// the message alone only counts them).
pub fn sync_error_text(e: &vop_contracts::errors::ApiError) -> String {
    if e.issues.is_empty() {
        return e.message.clone();
    }
    let issues: Vec<String> = e
        .issues
        .iter()
        .map(|i| format!("{}: {}", i.path, i.message))
        .collect();
    format!("{} ({})", e.message, issues.join("; "))
}

/// Checks the guest rule files at start and every [`RULE_SYNC_PERIOD`]
/// (the maintenance area also triggers [`super::sync_ids_rules`] after a
/// rule update). An unavailable source is logged once per state change.
async fn rule_sync(ctx: AppState) {
    let mut last_error: Option<String> = None;
    loop {
        match super::sync_ids_rules(&ctx).await {
            Ok(Some(r)) => {
                last_error = None;
                tracing::info!(version = %r.version, rules = r.rules, review = r.review_queue.len(), "IDS rule inventory updated");
            }
            Ok(None) => last_error = None,
            Err(e) => {
                let message = sync_error_text(&e);
                if last_error.as_deref() != Some(message.as_str()) {
                    tracing::warn!(error = %message, "IDS rule inventory not refreshed; the network IDS stays alert-only until one is received");
                }
                last_error = Some(message);
            }
        }
        tokio::select! {
            () = ctx.shutdown.cancelled() => return,
            () = tokio::time::sleep(RULE_SYNC_PERIOD) => {}
        }
    }
}

/// Background work of the area (normal mode): IDS inventory store and
/// rule texts, rule file check, export expiry, telemetry writer, bus
/// consumer, guest stream ingestion and attribution refresh.
pub async fn start(ctx: AppState) {
    let area = &ctx.areas.config_security;
    area.install_live_ports(&ctx);
    if let Err(e) = area
        .ids
        .set_store(Arc::new(FsInventoryStore::new(ids_dir(&ctx))))
    {
        tracing::warn!(error = %e.message, "IDS inventory store not loaded");
    }
    match area.ids.set_rule_texts_dir(ids_dir(&ctx)) {
        Ok(n) => tracing::debug!(rules = n, "IDS rule texts loaded"),
        Err(e) => {
            tracing::warn!(error = %e.message, "IDS rule texts not loaded; payload rules wait for the next rule update")
        }
    }
    let dir = super::export::export_dir(&ctx);
    let _ = tokio::task::spawn_blocking(move || {
        super::export::prune_exports(
            &dir,
            super::export::EXPORT_TTL,
            std::time::SystemTime::now(),
        )
    })
    .await;
    tokio::spawn(rule_sync(ctx.clone()));
    let store = match ctx.areas.maintenance.telemetry_store(&ctx) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "telemetry store unavailable; guest stream ingestion disabled");
            return;
        }
    };
    let checkpoints = CheckpointStore::in_root(store.root());
    let (handle, _join) = match vop_telemetry::ingest::spawn(
        store.clone(),
        Arc::new(TelemetryClock(ctx.clock.clone())),
        Some(checkpoints),
        IngestConfig::default(),
    ) {
        Ok(h) => h,
        Err(e) => {
            tracing::warn!(error = %e, "telemetry writer not started");
            return;
        }
    };
    area.install_telemetry(store, handle.clone());
    tokio::spawn(bus_consumer(ctx.clone(), handle.clone()));
    let weak = Arc::downgrade(&ctx);
    let port = area
        .stream_port()
        .unwrap_or_else(|| Arc::new(GuestStreamPort::new(weak.clone())));
    let forward = area
        .forward()
        .unwrap_or_else(|| Arc::new(AreaForward::new(weak.clone())));
    let ing = Arc::new(
        Ingestor::new(handle.clone(), ctx.bus.clone(), ctx.clock.clone())
            .with_forward(Some(forward))
            .with_fanout(area.stream_sender())
            .with_counters(area.counters_handle()),
    );
    let cancel = ctx.shutdown.clone();
    let changed = area.context_notifier();
    tokio::spawn(watch_clients(
        ctx.bus.subscribe(),
        changed.clone(),
        cancel.clone(),
    ));
    {
        let weak = weak.clone();
        let ing = ing.clone();
        tokio::spawn(refresh_loop(
            cancel.clone(),
            CONTEXT_REFRESH,
            changed,
            move || {
                if let Some(ctx) = weak.upgrade() {
                    refresh_context(&ctx, &ing);
                }
            },
        ));
    }
    tokio::spawn(async move {
        run_stream(ing, port, cancel, RECONNECT_DELAY, move |i| {
            if let Some(ctx) = weak.upgrade() {
                refresh_context(&ctx, i);
            }
        })
        .await;
        if let Err(e) = handle.shutdown().await {
            tracing::debug!(error = %e, "telemetry writer already stopped");
        }
    });
}

/// Rebuilds the attribution context from the inventory and the clients.
pub fn refresh_context(ctx: &AppContext, ing: &Ingestor) {
    let area = &ctx.areas.config_security;
    match super::client_addrs(&ctx.db) {
        Ok(clients) => {
            let labels = super::records::current(&ctx.db)
                .ok()
                .flatten()
                .map(|r| r.pf_labels)
                .unwrap_or_default();
            let c = event_context(area.ids.inventory().as_ref(), &clients);
            ing.set_context(super::ingest::with_pf_labels(c, &labels));
        }
        Err(e) => tracing::warn!(error = %e.message, "client attribution not refreshed"),
    }
}

/// Stores bus events in telemetry (operations, alarms, metrics). Security
/// events and proxy transactions are submitted by the stream ingestion
/// with their stream position and are skipped here.
async fn bus_consumer(ctx: AppState, handle: IngestHandle) {
    let mut rx = ctx.bus.subscribe();
    loop {
        let ev = tokio::select! {
            () = ctx.shutdown.cancelled() => return,
            r = rx.recv() => r,
        };
        match ev {
            Ok(e) => {
                if matches!(
                    e.event,
                    DomainEvent::SecurityEvent(_) | DomainEvent::ProxyTx(_)
                ) {
                    continue;
                }
                if handle.submit_event(&e.event).await.is_err() {
                    return;
                }
            }
            Err(broadcast::error::RecvError::Lagged(n)) => {
                tracing::warn!(skipped = n, "telemetry bus consumer lagged");
            }
            Err(broadcast::error::RecvError::Closed) => return,
        }
    }
}
