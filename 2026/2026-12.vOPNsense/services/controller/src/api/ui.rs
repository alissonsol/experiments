//! Requirements: GUI-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42606fc5-a4b5-45ab-9e27-07a66703ea82
//!
//! The built web UI (design 7.2) served from the release's UI directory:
//! static assets, and `index.html` for every other non-API path (the
//! single-page application handles `/login#ott=...` and its own routes).
//! Assets load without a session (the login page must render); all data
//! comes from the authenticated API.

use crate::app::AppState;
use axum::Router;
use axum::http::StatusCode;
use tower_http::services::{ServeDir, ServeFile};

/// Non-API routes.
pub fn routes(ctx: &AppState) -> Router<AppState> {
    match &ctx.settings.ui_dir {
        Some(dir) => {
            let index = ServeFile::new(dir.join("index.html"));
            Router::new().fallback_service(ServeDir::new(dir).fallback(index))
        }
        None => Router::new()
            .fallback(|| async { (StatusCode::NOT_FOUND, "the web UI is not installed") }),
    }
}
