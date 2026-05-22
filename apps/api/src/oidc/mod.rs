//! OpenID Connect provider.
//!
//! Turns `apps/api` into a standards-compliant OIDC IdP: a relying party
//! logs a user in via a QES proof and receives a pairwise pseudonym plus a
//! QES assurance claim — never identity. This module roots the OIDC surface.
//! Task 4 lands discovery, JWKS, and ES256 ID-token signing; `/authorize`,
//! `/token`, and `/userinfo` arrive in later tasks.

pub mod codes;
pub mod discovery;
pub mod jwt;

use std::sync::Arc;

use axum::routing::get;
use axum::Router;

/// Shared state for the OIDC endpoints.
#[derive(Clone)]
pub struct OidcState {
    /// The loaded ES256 signing key and derived JWKS material.
    pub keys: Arc<jwt::OidcKeys>,
    /// The issuer URL — the `iss` claim and discovery-document base.
    pub issuer: String,
}

/// Router for the OIDC discovery endpoints (`openid-configuration` + JWKS).
///
/// Kept standalone for now; the application router mounts it in Task 9
/// alongside `/authorize`, `/token`, and `/userinfo`.
pub fn router(state: OidcState) -> Router {
    Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(discovery::openid_configuration),
        )
        .route("/.well-known/jwks.json", get(discovery::jwks))
        .with_state(state)
}
