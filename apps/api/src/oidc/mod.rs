//! OpenID Connect provider.
//!
//! Turns `apps/api` into a standards-compliant OIDC IdP: a relying party
//! logs a user in via a QES proof and receives a pairwise pseudonym plus a
//! QES assurance claim — never identity. This module roots the OIDC surface
//! — discovery, JWKS, ES256 ID-token signing, `/authorize`, and the
//! authorization-code machinery; `/token` and `/userinfo` arrive in Task 7.

pub mod authorize;
pub mod codes;
pub mod discovery;
pub mod jwt;
pub mod token;

use std::sync::Arc;

use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use axum::Router;

use crate::state::AppState;

/// Maximum `/authorize/verify` request body — a p7s proof is ~1 MiB raw,
/// ~1.4 MiB base64.
const PROOF_BODY_LIMIT: usize = 8 * 1024 * 1024;

/// Shared state for the OIDC endpoints.
#[derive(Clone)]
pub struct OidcState {
    /// Base application state — verifier, trusted list, db, config.
    pub app: AppState,
    /// The loaded ES256 ID-token signing key and derived JWKS material.
    pub keys: Arc<jwt::OidcKeys>,
}

/// Router for the OIDC endpoints: discovery, JWKS, `/authorize`, and the
/// proof-submission handler.
///
/// Kept standalone for now; the application router mounts it in Task 9
/// alongside `/token` and `/userinfo`.
pub fn router(state: OidcState) -> Router {
    Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(discovery::openid_configuration),
        )
        .route("/.well-known/jwks.json", get(discovery::jwks))
        .route("/authorize", get(authorize::authorize))
        .route(
            "/authorize/verify",
            post(authorize::verify).layer(DefaultBodyLimit::max(PROOF_BODY_LIMIT)),
        )
        .route("/token", post(token::token))
        .route("/userinfo", get(token::userinfo))
        .with_state(state)
}
