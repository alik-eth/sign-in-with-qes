//! The RP operator dashboard — the `/dashboard/*` surface.
//!
//! 2b's operator console: a third-party RP operator signs in by email
//! magic link and manages their OIDC clients. This module roots the
//! dashboard router and its shared state; the request handlers live in the
//! submodules.

mod admin;
mod auth;
mod clients;

use std::sync::Arc;

use axum::extract::FromRef;
use axum::routing::{get, patch, post};
use axum::Router;
use sqlx::SqlitePool;

use crate::committee::CommitteeClient;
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
    /// FHE ciphernode committee client — backs the admin
    /// committee-status panel (`/admin/committee/status`).
    pub committee: Arc<dyn CommitteeClient>,
    /// Hex-encoded BFV committee public key, when known. Hashed by the
    /// committee-status handler into the dashboard fingerprint. `None`
    /// in mock/timeout modes pre-fhe-ops-Task-5.
    pub committee_pubkey_hex: Option<String>,
}

impl FromRef<DashboardState> for SqlitePool {
    fn from_ref(state: &DashboardState) -> SqlitePool {
        state.db.clone()
    }
}

impl FromRef<DashboardState> for Arc<Config> {
    fn from_ref(state: &DashboardState) -> Arc<Config> {
        Arc::clone(&state.config)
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
        .route("/dashboard/api/admin/pending", get(admin::pending))
        .route(
            "/dashboard/api/admin/clients/{id}/approve",
            post(admin::approve),
        )
        .route(
            "/dashboard/api/admin/clients/{id}/reject",
            post(admin::reject),
        )
        .route(
            "/dashboard/api/admin/accounts/lookup-by-pairwise",
            get(admin::lookup_by_pairwise),
        )
        .route(
            "/dashboard/api/admin/committee/status",
            get(admin::committee_status),
        )
        .with_state(state)
}
