//! The RP operator dashboard — the `/dashboard/*` surface.
//!
//! 2b's operator console: a third-party RP operator signs in by email
//! magic link and manages their OIDC clients. This module roots the
//! dashboard router and its shared state; the request handlers live in the
//! submodules.

mod auth;
mod clients;

use std::sync::Arc;

use axum::extract::FromRef;
use axum::routing::{get, patch, post};
use axum::Router;
use sqlx::SqlitePool;

use crate::config::Config;
use crate::email::EmailSender;

/// Shared state for the dashboard endpoints.
#[derive(Clone)]
pub struct DashboardState {
    /// SQLite pool — operators, magic links, sessions, relying parties.
    pub db: SqlitePool,
    /// Server configuration (issuer URL, admin emails).
    pub config: Arc<Config>,
    /// Magic-link email delivery.
    pub email: Arc<dyn EmailSender>,
}

impl FromRef<DashboardState> for SqlitePool {
    fn from_ref(state: &DashboardState) -> SqlitePool {
        state.db.clone()
    }
}

/// Router for the operator dashboard API — magic-link auth, the `whoami`
/// probe, and operator-scoped client CRUD. Served same-origin under
/// `/dashboard`, so no CORS layer.
pub fn dashboard_router(state: DashboardState) -> Router {
    Router::new()
        .route("/dashboard/auth/request", post(auth::request))
        .route("/dashboard/auth/callback", get(auth::callback))
        .route("/dashboard/auth/logout", post(auth::logout))
        .route("/dashboard/api/whoami", get(auth::whoami))
        .route(
            "/dashboard/api/clients",
            post(clients::create).get(clients::list),
        )
        .route("/dashboard/api/clients/{id}", patch(clients::patch))
        .route(
            "/dashboard/api/clients/{id}/rotate-secret",
            post(clients::rotate_secret),
        )
        .with_state(state)
}
