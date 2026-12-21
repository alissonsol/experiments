//! Requirements: CFG-001, CFG-002, FLT-001, FLT-002, FLT-003, LOG-001, DAT-003, SEC-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 427aac0c-86da-4f1d-b136-7c356b89ae8a
//!
//! Configuration & security area (design 4.2, 7.3, 9, 10, 12, 14, 19):
//!
//! * the apply pipeline behind configuration transactions
//!   ([`pipeline::VopPipeline`]): host topology, VM definition, guest
//!   `config.xml` sections with the merged firewall rule set, guest files,
//!   `configctl` reloads, enrollment aliases, fallback profile and
//!   verification, with rollback to the previous applied revision;
//! * the IDS rule inventory, review queue and mode switch ([`ids`]) and
//!   the exceptions ([`exceptions`]);
//! * guest stream ingestion ([`ingest`]): filtering, proxy and icapd
//!   records normalized into telemetry and published on the bus;
//! * the security event queries, statistics and coverage statement and
//!   the protected configuration export ([`handlers`], [`export`]).
//!
//! Facts owned by other areas reach the pipeline through setters:
//! [`ConfigSecurity::set_lifecycle_hooks`] (NIC names, guest MACs, VM
//! redefinition), [`ConfigSecurity::set_ca_refid`],
//! [`ConfigSecurity::set_cache_dir_mb`] and
//! [`ConfigSecurity::set_ids_platform`] (Hyperscan, delegated prefix).
//!
//! The IDS rule inventory comes from the guest's rule files
//! ([`sync_ids_rules`]): after a rule update the inventory is rebuilt,
//! the policy reconciled (new rules alert only) and the IDS part of the
//! applied revision pushed again. The maintenance area calls it after a
//! rule update; the area also checks periodically.

pub mod exceptions;
pub mod export;
pub mod handlers;
pub mod ids;
pub mod ingest;
pub mod pipeline;
pub mod ports;
pub mod records;
pub mod render;
pub mod sys;
pub mod testing;

use crate::app::{AppContext, AppState};
use crate::config_txn::ApplyPipeline;
use crate::db::Db;
use crate::error::internal;
use axum::Router;
use axum::routing::{delete, get, post, put};
use ipnet::IpNet;
use parking_lot::{Mutex, RwLock};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::Notify;
use tokio::sync::broadcast;
use vop_contracts::api::paths;
use vop_contracts::errors::ApiError;
use vop_contracts::guest::{AliasUpdate, StreamRecord};
use vop_contracts::names::{VOP_ENROLLED4, VOP_ENROLLED6};
use vop_domain::ids::{ClientId, OperationId};
use vop_filtering::net::Cidr;
use vop_storage::secrets::KdfParams;
use vop_telemetry::{IngestHandle, Store};

use ports::{ApplyPorts, LifecycleHooks, NoPorts};
use render::{DEFAULT_WEBGUI_CERTREF, IdsSnapshot};

/// Capacity of the raw stream record fan-out.
pub const STREAM_FANOUT_CAPACITY: usize = 1024;

/// Facts the pipeline needs from other areas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalFacts {
    /// `refid` of the OPNsense web GUI certificate.
    pub webgui_certref: String,
    /// `refid` of the inspection CA in the guest trust store (enables the
    /// proxy model section).
    pub ca_refid: Option<String>,
    /// Cache directory size (MB) granted by the capacity check (enables
    /// the cache configuration).
    pub cache_dir_mb: Option<u64>,
    /// Whether the guest CPU supports Hyperscan (`None`: not reported).
    pub hyperscan: Option<bool>,
    /// DHCPv6-PD prefix of tracked networks (`None`: not known).
    pub delegated_v6: Option<Cidr>,
}

impl Default for ExternalFacts {
    fn default() -> Self {
        ExternalFacts {
            webgui_certref: DEFAULT_WEBGUI_CERTREF.to_owned(),
            ca_refid: None,
            cache_dir_mb: None,
            hyperscan: None,
            delegated_v6: None,
        }
    }
}

/// The telemetry store and writer used by ingestion.
#[derive(Clone)]
pub struct TelemetryHandles {
    /// Store (queries).
    pub store: Arc<Store>,
    /// Writer (ingest).
    pub ingest: IngestHandle,
}

/// Configuration & security area state.
pub struct ConfigSecurity {
    ports: RwLock<Option<Arc<dyn ApplyPorts>>>,
    live: RwLock<Option<Arc<sys::LivePorts>>>,
    hooks: RwLock<Option<Arc<dyn LifecycleHooks>>>,
    facts: RwLock<ExternalFacts>,
    /// IDS inventory and parsed rules.
    pub ids: ids::IdsState,
    telemetry: RwLock<Option<TelemetryHandles>>,
    stream_tx: broadcast::Sender<Arc<StreamRecord>>,
    stream_port: RwLock<Option<Arc<dyn ingest::StreamPort>>>,
    forward: RwLock<Option<Arc<dyn ingest::Forward>>>,
    stats: Arc<Mutex<ingest::IngestCounters>>,
    kdf: Mutex<Option<KdfParams>>,
    context_changed: Arc<Notify>,
}

impl std::fmt::Debug for ConfigSecurity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigSecurity")
            .field("facts", &*self.facts.read())
            .field("ids", &self.ids)
            .field("telemetry", &self.telemetry.read().is_some())
            .finish_non_exhaustive()
    }
}

impl Default for ConfigSecurity {
    fn default() -> Self {
        let (stream_tx, _) = broadcast::channel(STREAM_FANOUT_CAPACITY);
        ConfigSecurity {
            ports: RwLock::new(None),
            live: RwLock::new(None),
            hooks: RwLock::new(None),
            facts: RwLock::new(ExternalFacts::default()),
            ids: ids::IdsState::default(),
            telemetry: RwLock::new(None),
            stream_tx,
            stream_port: RwLock::new(None),
            forward: RwLock::new(None),
            stats: Arc::new(Mutex::new(ingest::IngestCounters::default())),
            kdf: Mutex::new(None),
            context_changed: Arc::new(Notify::new()),
        }
    }
}

impl ConfigSecurity {
    /// Overrides the side-effect ports (tests, integration).
    pub fn set_ports(&self, ports: Arc<dyn ApplyPorts>) {
        *self.ports.write() = Some(ports);
    }

    /// The ports of the pipeline: explicit ones, else the production
    /// ports once installed, else ports that report every effect as
    /// unavailable.
    pub fn ports(&self) -> Arc<dyn ApplyPorts> {
        if let Some(p) = self.ports.read().clone() {
            return p;
        }
        if let Some(l) = self.live.read().clone() {
            return l;
        }
        Arc::new(NoPorts)
    }

    /// Installs the production ports over `ctx` (once).
    pub fn install_live_ports(&self, ctx: &AppState) {
        let mut g = self.live.write();
        if g.is_none() {
            let live = Arc::new(sys::LivePorts::new(Arc::downgrade(ctx)));
            if let Some(h) = self.hooks.read().clone() {
                live.set_hooks(h);
            }
            *g = Some(live);
        }
    }

    /// Installs the lifecycle hooks (NIC names, guest MACs, VM
    /// redefinition).
    pub fn set_lifecycle_hooks(&self, hooks: Arc<dyn LifecycleHooks>) {
        if let Some(l) = self.live.read().as_ref() {
            l.set_hooks(hooks.clone());
        }
        *self.hooks.write() = Some(hooks);
    }

    /// Current external facts.
    pub fn external_facts(&self) -> ExternalFacts {
        self.facts.read().clone()
    }

    /// Sets the inspection CA `refid` (proxy & CA area).
    pub fn set_ca_refid(&self, refid: Option<String>) {
        self.facts.write().ca_refid = refid;
    }

    /// Sets the granted cache directory size (proxy & CA area).
    pub fn set_cache_dir_mb(&self, mb: Option<u64>) {
        self.facts.write().cache_dir_mb = mb;
    }

    /// Sets the IDS platform facts (lifecycle area): Hyperscan support of
    /// the guest CPU and the delegated IPv6 prefix of tracked networks.
    pub fn set_ids_platform(&self, hyperscan: Option<bool>, delegated_v6: Option<Cidr>) {
        let mut f = self.facts.write();
        f.hyperscan = hyperscan;
        f.delegated_v6 = delegated_v6;
    }

    /// Signals that the event attribution context (clients, SID sources)
    /// changed; ingestion rebuilds it.
    pub fn attribution_changed(&self) {
        self.context_changed.notify_one();
    }

    pub(crate) fn context_notifier(&self) -> Arc<Notify> {
        self.context_changed.clone()
    }

    /// Sets the web GUI certificate `refid` (lifecycle area).
    pub fn set_webgui_certref(&self, refid: impl Into<String>) {
        self.facts.write().webgui_certref = refid.into();
    }

    /// The IDS facts of a render: inventory, policy, exceptions, parsed
    /// rules and the addresses of active clients.
    pub fn ids_snapshot(&self, db: &Db) -> Result<IdsSnapshot, ApiError> {
        Ok(IdsSnapshot {
            inventory: self.ids.inventory(),
            policy: ids::load_policy(db)?,
            exceptions: exceptions::list(db)?,
            rules: self.ids.parsed_rules(),
            client_addrs: client_addrs(db)?,
        })
    }

    /// Installs the telemetry store and writer used by ingestion and the
    /// filtering queries.
    pub fn install_telemetry(&self, store: Arc<Store>, ingest: IngestHandle) {
        *self.telemetry.write() = Some(TelemetryHandles { store, ingest });
    }

    /// The installed telemetry handles.
    pub fn telemetry(&self) -> Option<TelemetryHandles> {
        self.telemetry.read().clone()
    }

    /// The telemetry store for queries: the installed one, else the
    /// controller's shared store (maintenance area).
    pub fn query_store(&self, ctx: &AppContext) -> Result<Arc<Store>, ApiError> {
        if let Some(t) = self.telemetry() {
            return Ok(t.store);
        }
        ctx.areas.maintenance.telemetry_store(ctx).map_err(|e| {
            ApiError::new(
                vop_contracts::errors::ApiErrorCode::ServiceUnavailable,
                format!("telemetry store: {e}"),
            )
        })
    }

    /// Raw guest stream records, for consumers of sources this area does
    /// not interpret (store.log, cache.log, clamd, DHCP leases).
    pub fn subscribe_stream(&self) -> broadcast::Receiver<Arc<StreamRecord>> {
        self.stream_tx.subscribe()
    }

    pub(crate) fn stream_sender(&self) -> broadcast::Sender<Arc<StreamRecord>> {
        self.stream_tx.clone()
    }

    /// Overrides the guest stream port (tests).
    pub fn set_stream_port(&self, port: Arc<dyn ingest::StreamPort>) {
        *self.stream_port.write() = Some(port);
    }

    pub(crate) fn stream_port(&self) -> Option<Arc<dyn ingest::StreamPort>> {
        self.stream_port.read().clone()
    }

    /// Overrides where icapd, NDP and enrollment page records go (tests).
    pub fn set_forward(&self, f: Arc<dyn ingest::Forward>) {
        *self.forward.write() = Some(f);
    }

    pub(crate) fn forward(&self) -> Option<Arc<dyn ingest::Forward>> {
        self.forward.read().clone()
    }

    /// Ingestion counters.
    pub fn ingest_counters(&self) -> ingest::IngestCounters {
        self.stats.lock().clone()
    }

    pub(crate) fn counters_handle(&self) -> Arc<Mutex<ingest::IngestCounters>> {
        self.stats.clone()
    }

    /// Overrides the Argon2id parameters of protected exports (tests use
    /// the floor values).
    pub fn set_kdf_params(&self, p: KdfParams) {
        *self.kdf.lock() = Some(p);
    }

    /// Argon2id parameters of protected exports.
    pub fn kdf_params(&self) -> KdfParams {
        self.kdf.lock().unwrap_or_default()
    }
}

/// Addresses of active clients (attribution and exception compilation).
pub fn client_addrs(db: &Db) -> Result<BTreeMap<ClientId, Vec<IpAddr>>, ApiError> {
    let rows: Vec<(String, String)> = db
        .with(|d| -> rusqlite::Result<Vec<(String, String)>> {
            let mut st = d.conn().prepare(
                "SELECT a.client_id, a.address FROM client_address a JOIN client c ON c.id = a.client_id \
                 WHERE c.status = 'active' ORDER BY a.client_id, a.address",
            )?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
        })
        .map_err(internal)?;
    let mut out: BTreeMap<ClientId, Vec<IpAddr>> = BTreeMap::new();
    for (id, addr) in rows {
        let (Ok(id), Ok(addr)) = (id.parse::<ClientId>(), addr.parse::<IpAddr>()) else {
            tracing::warn!("undecodable client address row skipped");
            continue;
        };
        out.entry(id).or_default().push(addr);
    }
    Ok(out)
}

/// The `vop_enrolled4/6` tables: addresses of active clients whose
/// binding has no conflict (design 15.2), pushed live and persisted.
pub fn enrolled_aliases(db: &Db) -> Result<Vec<AliasUpdate>, ApiError> {
    let rows: Vec<String> = db
        .with(|d| -> rusqlite::Result<Vec<String>> {
            let mut st = d.conn().prepare(
                "SELECT a.address FROM client_address a JOIN client c ON c.id = a.client_id \
                 LEFT JOIN client_binding b ON b.client_id = c.id \
                 WHERE c.status = 'active' AND b.conflict IS NULL ORDER BY a.address",
            )?;
            st.query_map([], |r| r.get(0))?.collect()
        })
        .map_err(internal)?;
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for a in rows {
        match a.parse::<IpAddr>() {
            Ok(ip @ IpAddr::V4(_)) => v4.push(IpNet::from(ip)),
            Ok(ip @ IpAddr::V6(_)) => v6.push(IpNet::from(ip)),
            Err(_) => tracing::warn!("undecodable client address skipped"),
        }
    }
    v4.dedup();
    v6.dedup();
    Ok([(VOP_ENROLLED4, v4), (VOP_ENROLLED6, v6)]
        .into_iter()
        .map(|(name, entries)| AliasUpdate {
            name: name.to_owned(),
            entries,
            persist: true,
            kill_removed_states: true,
        })
        .collect())
}

/// Reads the guest's rule files and, when their content changed, rebuilds
/// the inventory (new rules alert only), refreshes the attribution
/// context and pushes the IDS part of the applied revision. `Ok(None)`:
/// no inventory change, even if a pending push was retried.
pub async fn sync_ids_rules(ctx: &AppContext) -> Result<Option<ids::RuleUpdateReport>, ApiError> {
    Ok(sync_ids_rules_with_operation(ctx).await?.0)
}

/// Activation must wait for the exact policy push, including a retry
/// with no inventory change, before recovery checks guest health.
pub(crate) async fn sync_ids_rules_with_operation(
    ctx: &AppContext,
) -> Result<(Option<ids::RuleUpdateReport>, Option<OperationId>), ApiError> {
    let area = &ctx.areas.config_security;
    let texts = area.ports().ids_rule_files().await.map_err(|e| {
        ApiError::new(
            vop_contracts::errors::ApiErrorCode::ServiceUnavailable,
            e.to_string(),
        )
    })?;
    let report = area
        .ids
        .update_rule_texts(&ctx.db, &texts, ctx.clock.now())?;
    let what = match &report {
        Some(r) => {
            area.attribution_changed();
            format!(
                "IDS rule inventory {}: {} rule(s), {} to review, {} approved drop(s) reverted to alert",
                r.version,
                r.rules,
                r.review_queue.len(),
                r.reverted_drops
            )
        }
        // The inventory was committed by an earlier sync whose push never
        // succeeded (live OPNsense 26.7: a refused render; also a failed
        // operation or a restart in between): unchanged files must not
        // leave the payload layer unrendered until the next rule change.
        // The pushed version is persisted (`ids::PushMarker`).
        None if area.ids.push_pending() => {
            "IDS policy push retried: the push of the current rule inventory has not succeeded"
                .to_owned()
        }
        None => return Ok((None, None)),
    };
    let id = handlers::submit_policy_push(ctx, None, crate::ops::Origin::System, &what).await?;
    Ok((report, Some(id)))
}

/// Configuration & security endpoints.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(paths::CONFIG_EXPORT, post(export::protected_export))
        .route(paths::CONFIG_EXPORT_ITEM, get(export::download))
        .route(paths::FILTERING_EVENTS, get(handlers::events))
        .route(paths::FILTERING_STATS, get(handlers::stats))
        .route(paths::FILTERING_COVERAGE, get(handlers::coverage))
        .route(paths::IDS_INVENTORY, get(handlers::ids_inventory))
        .route(paths::IDS_RULES_REVIEW, post(handlers::ids_review))
        .route(paths::IDS_MODE, put(handlers::ids_mode))
        .route(
            paths::EXCEPTIONS,
            get(handlers::list_exceptions).post(handlers::create_exception),
        )
        .route(paths::EXCEPTION, delete(handlers::delete_exception))
}

/// The apply pipeline installed into [`crate::config_txn::ConfigTxn`]
/// (holds the context weakly). Also installs the production ports.
pub fn apply_pipeline(ctx: &AppState) -> Arc<dyn ApplyPipeline> {
    ctx.areas.config_security.install_live_ports(ctx);
    Arc::new(pipeline::VopPipeline::new(Arc::downgrade(ctx)))
}

/// Starts the IDS inventory store, the telemetry writer and guest stream
/// ingestion (until shutdown).
pub async fn start(ctx: AppState) {
    sys::start(ctx).await;
}

#[cfg(test)]
mod tests;
