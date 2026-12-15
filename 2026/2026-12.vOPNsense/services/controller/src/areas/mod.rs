//! Requirements: APP-001, APP-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425b7b43-d81a-4849-a1b1-4513b92da967
//!
//! The four functional areas of the controller (design 4.2). Each area is
//! a module with:
//!
//! * `pub struct <Area>`: the area's own state, created by
//!   [`crate::app::AppContext`] and reachable as `ctx.areas.<area>`;
//! * `pub fn routes() -> axum::Router<AppState>`: its design-20.2
//!   endpoints, merged under `/api/v1` by [`crate::api::router`] behind the
//!   shared authentication, CSRF, setup-mode and audit middleware;
//! * `pub async fn start(ctx: AppState)`: its background work, spawned
//!   once the core is up (normal mode only);
//! * area-specific hooks used by the core (for example
//!   [`config_security::apply_pipeline`]).
//!
//! Endpoints not implemented yet answer `501` with the contract error
//! body ([`not_implemented`]).

pub mod config_security;
pub mod lifecycle;
pub mod maintenance;
pub mod proxy_ca_cache;

use crate::app::AppState;

// Service crates the areas build on; referenced here until the areas use
// them directly (keeps the dependency set of the crate stable).
use crate::error::ApiFailure;
use tokio_stream as _;
use vop_cache as _;
use vop_contracts::errors::ApiErrorCode;
use vop_filtering as _;
use vop_maintenance as _;
use vop_malware as _;
use vop_network as _;
use vop_proxy as _;
use vop_recovery as _;
use vop_telemetry as _;

/// Placeholder handler: `501 Unsupported` with the contract error body.
pub async fn not_implemented() -> ApiFailure {
    ApiFailure::new(ApiErrorCode::Unsupported, "not implemented in this build")
}

/// State of all areas.
#[derive(Debug, Default)]
pub struct Areas {
    /// Setup, startup, host, VM, network, failure handling, recovery.
    pub lifecycle: lifecycle::Lifecycle,
    /// Configuration apply pipeline, filtering, IDS, exceptions, events.
    pub config_security: config_security::ConfigSecurity,
    /// Clients, proxy, CA, cache, quarantine, AV limits.
    pub proxy_ca_cache: proxy_ca_cache::ProxyCaCache,
    /// Updates, versions, advisories, backups, diagnostics, telemetry.
    pub maintenance: maintenance::Maintenance,
}

/// Routes of every area.
pub fn routes() -> axum::Router<AppState> {
    axum::Router::new()
        .merge(lifecycle::routes())
        .merge(config_security::routes())
        .merge(proxy_ca_cache::routes())
        .merge(maintenance::routes())
}

/// Starts the background work of every area and installs the core hooks
/// (normal mode).
pub async fn start_all(ctx: AppState) {
    ctx.config_txn
        .set_pipeline(config_security::apply_pipeline(&ctx));
    lifecycle::start(ctx.clone()).await;
    config_security::start(ctx.clone()).await;
    crate::wiring::start(
        ctx.clone(),
        std::sync::Arc::new(crate::sys::wiring::production_deps),
    )
    .await;
    proxy_ca_cache::start(ctx.clone()).await;
    maintenance::start(ctx).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse;

    #[tokio::test]
    async fn stub_answers_501_with_contract_body() {
        let r = not_implemented().await.into_response();
        assert_eq!(r.status().as_u16(), 501);
    }
}
