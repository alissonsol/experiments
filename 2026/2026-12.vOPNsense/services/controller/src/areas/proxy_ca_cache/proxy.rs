//! Requirements: PXY-001, PXY-003, PRX-007, PRX-008, LOG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42fbde3f-da6b-4ec8-95fc-60ca0b86ebed
//!
//! Proxy views (design 15, 18.5): the recent transaction window fed by
//! `vop-icapd` transaction records (already LOG-002-redacted), the cache
//! metrics with their denominators, direct and tunnelled traffic labelled
//! separately, and the privacy exclusions. A changed exclusion policy is
//! approved by the operator and recorded as a configuration draft (it is
//! applied through the configuration flow like any other change).

use super::{step, unavailable};
use crate::api::accepted;
use crate::api::extract::{Json, Operator, Query};
use crate::app::AppState;
use crate::approvals::ApprovalSubject;
use crate::error::{ApiFailure, ApiResult};
use crate::ops::OpSpec;
use axum::extract::State;
use axum::response::Response;
use std::collections::{BTreeMap, VecDeque};
use vop_contracts::api::{
    CreateDraft, ExclusionsView, ProxyMetrics, ProxyTransactionPage, ProxyTransactionQuery,
    TrafficCounters,
};
use vop_contracts::errors::ApiErrorCode;
use vop_domain::approval::ApprovalKind;
use vop_domain::cache::CacheMetrics;
use vop_domain::enrollment::FlowTreatment;
use vop_domain::events::{ProxyResult, ProxyTransaction};
use vop_domain::operation::ResourceDomain;
use vop_proxy::exclusions::{ExclusionArtifacts, ExclusionCatalogue};

/// Transactions kept in memory for the live view.
pub const WINDOW: usize = 10_000;
/// Default page size.
pub const DEFAULT_PAGE: u32 = 100;
/// Largest page.
pub const MAX_PAGE: u32 = 1000;

/// Proxy state of the area: the most recent transactions.
#[derive(Debug, Default)]
pub struct ProxyState {
    recent: VecDeque<ProxyTransaction>,
}

impl ProxyState {
    /// Records a transaction (oldest dropped beyond [`WINDOW`]).
    pub fn record(&mut self, t: ProxyTransaction) {
        if self.recent.len() >= WINDOW {
            self.recent.pop_front();
        }
        self.recent.push_back(t);
    }

    /// Number of transactions kept.
    pub fn len(&self) -> usize {
        self.recent.len()
    }

    /// True when no transaction is kept.
    pub fn is_empty(&self) -> bool {
        self.recent.is_empty()
    }
}

/// Applies a transaction query (newest first).
pub fn query(st: &ProxyState, q: &ProxyTransactionQuery) -> ApiResult<ProxyTransactionPage> {
    let offset: usize = match &q.cursor {
        Some(c) => c
            .parse()
            .map_err(|_| ApiFailure::new(ApiErrorCode::BadRequest, "invalid cursor"))?,
        None => 0,
    };
    let limit = q.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE) as usize;
    let host = q
        .host
        .as_deref()
        .map(str::to_lowercase)
        .filter(|h| !h.is_empty());
    let matching: Vec<&ProxyTransaction> = st
        .recent
        .iter()
        .rev()
        .filter(|t| q.from.is_none_or(|f| t.ts >= f))
        .filter(|t| q.to.is_none_or(|to| t.ts <= to))
        .filter(|t| q.result.is_none_or(|r| t.result == r))
        .filter(|t| q.client.is_none_or(|c| t.client_addr == Some(c)))
        .filter(|t| {
            host.as_deref()
                .is_none_or(|h| t.origin_host.to_lowercase().contains(h))
        })
        .collect();
    let total = matching.len();
    let next = offset.saturating_add(limit);
    Ok(ProxyTransactionPage {
        transactions: matching
            .into_iter()
            .skip(offset)
            .take(limit)
            .cloned()
            .collect(),
        next_cursor: (next < total).then(|| next.to_string()),
    })
}

/// `GET /proxy/transactions`.
pub async fn transactions(
    State(ctx): State<AppState>,
    Query(q): Query<ProxyTransactionQuery>,
) -> ApiResult<axum::Json<ProxyTransactionPage>> {
    let st = ctx.areas.proxy_ca_cache.proxy.lock();
    Ok(axum::Json(query(&st, &q)?))
}

fn add(c: &mut TrafficCounters, t: &ProxyTransaction) {
    c.bytes = c.bytes.saturating_add(t.bytes_to_client);
    c.requests += 1;
    c.flows += 1;
}

/// Cache counters and the separately labelled traffic of the window.
pub fn window_metrics(
    st: &ProxyState,
    now: vop_domain::UtcTimestamp,
) -> (CacheMetrics, TrafficCounters, TrafficCounters) {
    let mut m = CacheMetrics {
        window_start: st.recent.front().map_or(now, |t| t.ts),
        window_end: now,
        ..CacheMetrics::default()
    };
    let mut direct = TrafficCounters::default();
    let mut tunnelled = TrafficCounters::default();
    for t in &st.recent {
        match t.result {
            ProxyResult::Tunnel => {
                m.tunnel_requests += 1;
                add(&mut tunnelled, t);
                continue;
            }
            ProxyResult::Excluded if t.treatment == FlowTreatment::ApprovedTunnel => {
                add(&mut tunnelled, t);
                continue;
            }
            _ => {}
        }
        if matches!(
            t.treatment,
            FlowTreatment::DirectRoute | FlowTreatment::FailureFallback
        ) {
            add(&mut direct, t);
            continue;
        }
        if matches!(
            t.result,
            ProxyResult::RevalidatedHit | ProxyResult::RevalidatedMiss
        ) {
            m.revalidations += 1;
        }
        let eligible = matches!(
            t.result,
            ProxyResult::Hit
                | ProxyResult::Miss
                | ProxyResult::RevalidatedHit
                | ProxyResult::RevalidatedMiss
        ) && vop_cache::metrics::status_counts_as_eligible(t.status);
        if eligible {
            m.eligible_completed += 1;
            m.eligible_bytes = m.eligible_bytes.saturating_add(t.bytes_to_client);
            if matches!(t.result, ProxyResult::Hit | ProxyResult::RevalidatedHit) {
                m.hits_completed += 1;
                m.hit_bytes = m.hit_bytes.saturating_add(t.bytes_to_client);
            }
        }
    }
    (m, direct, tunnelled)
}

/// `GET /proxy/metrics`.
pub async fn metrics(State(ctx): State<AppState>) -> ApiResult<axum::Json<ProxyMetrics>> {
    let now = ctx.clock.now();
    let capacity = match super::cache::capacity_now(&ctx) {
        Ok(r) => r,
        Err(e) => ctx
            .areas
            .proxy_ca_cache
            .cache
            .lock()
            .last_capacity()
            .ok_or(e)?,
    };
    let (objects, bytes) = ctx.areas.proxy_ca_cache.cache.lock().resident();
    let (mut m, direct, tunnelled) = window_metrics(&ctx.areas.proxy_ca_cache.proxy.lock(), now);
    m.resident_objects = objects;
    m.resident_bytes = bytes;
    Ok(axum::Json(ProxyMetrics {
        resident_objects: objects,
        evictions: m.evictions,
        reclaimed: m.reclaimed_bytes,
        cache: m.report(),
        capacity,
        direct,
        tunnelled,
        collected_at: now,
    }))
}

/// `GET /proxy/exclusions`: the applied policy, or the shipped default
/// proposal (not yet approved) before the first apply.
pub async fn get_exclusions(State(ctx): State<AppState>) -> ApiResult<axum::Json<ExclusionsView>> {
    let applied = ctx.config_txn.applied()?.map(|(_, c, _)| c.exclusions);
    let policy = match applied {
        Some(p) if !p.entries.is_empty() || p.is_approved() => p,
        _ => ExclusionCatalogue::default_catalogue()
            .map_err(|e| unavailable(e.to_string()))?
            .proposal(),
    };
    Ok(axum::Json(ExclusionsView { policy }))
}

/// `PUT /proxy/exclusions` (202): validates the policy, records the
/// operator approval and a configuration draft carrying it.
pub async fn put_exclusions(
    State(ctx): State<AppState>,
    op: Operator,
    Json(req): Json<ExclusionsView>,
) -> ApiResult<Response> {
    let (base, mut cfg, _) = ctx
        .config_txn
        .applied()?
        .ok_or_else(|| super::invalid_state("no configuration has been applied yet"))?;
    let now = ctx.clock.now();
    let approved = vop_proxy::exclusions::approve(&req.policy, &op.actor.user, now)
        .map_err(|e| ApiFailure::new(ApiErrorCode::ValidationFailed, e.to_string()))?;
    ExclusionArtifacts::from_policy(&approved)
        .map_err(|e| ApiFailure::new(ApiErrorCode::ValidationFailed, e.to_string()))?;
    let subject = ApprovalSubject::Other {
        kind: ApprovalKind::Exclusions,
        value: serde_json::to_value(&req.policy).map_err(crate::error::internal)?,
    };
    ctx.approvals.authorize_action(
        &op.actor,
        ApprovalKind::Exclusions,
        &subject,
        &format!("privacy exclusions ({} entries)", approved.entries.len()),
    )?;
    cfg.exclusions = approved;
    let c2 = ctx.clone();
    let actor = op.actor.clone();
    let spec = OpSpec::new("proxy.exclusions", ResourceDomain::Independent)
        .step(step(
            "Record the exclusion policy as a configuration draft",
            move |cx| {
                let ctx = c2.clone();
                let cfg = cfg.clone();
                let actor = actor.clone();
                async move {
                    let d = ctx.config_txn.create_draft(
                        &actor,
                        CreateDraft {
                            base: Some(base),
                            config: Some(cfg),
                            secrets: BTreeMap::new(),
                        },
                    )?;
                    cx.report(format!(
                        "draft {} created; plan, approve and apply it in Configuration",
                        d.id
                    ));
                    Ok(())
                }
            },
        ))
        .by(Some(op.actor), op.origin);
    Ok(accepted(ctx.ops.submit(spec)?))
}
