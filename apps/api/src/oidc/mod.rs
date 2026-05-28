//! OpenID Connect provider.
//!
//! Turns `apps/api` into a standards-compliant OIDC IdP: a relying party
//! logs a user in via a QES proof and receives a pairwise pseudonym plus a
//! QES assurance claim — never identity. This module roots the OIDC surface
//! — discovery, JWKS, ES256 ID-token signing, `/authorize`, and the
//! authorization-code machinery; `/token` and `/userinfo` arrive in Task 7.

pub mod authorize;
pub mod codes;
pub mod consent;
pub mod discovery;
pub mod jwt;
pub mod token;

use std::sync::Arc;

use axum::extract::DefaultBodyLimit;
use axum::http::HeaderValue;
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use tower_http::services::ServeDir;

use crate::committee::CommitteeClient;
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
    /// FHE ciphernode committee client — v2 hot-path dependency of
    /// `/authorize/verify`. Owned as `Arc<dyn>` so tests can drop in a
    /// `MockCommitteeClient` and production can wire the live RPC.
    pub committee: Arc<dyn CommitteeClient>,
    /// The committee's threshold BFV public key, hex-encoded. Surfaced
    /// on the `#siwq-oidc-context` island so the browser-side BFV
    /// encryption (CRISP-canonical, spec amendment 92e0a99) has a key
    /// to encrypt under. `None` until `fhe-ops` ships the real
    /// pubkey accessor — `apps/web` parses it presence-tolerantly per
    /// their commit `ade6dac`.
    pub committee_pubkey_hex: Option<String>,
}

impl OidcState {
    /// The committee's threshold BFV public key for the `/authorize`
    /// island — hex of the raw pubkey bytes, or `None` if no committee
    /// is wired up.
    pub fn committee_pubkey_hex(&self) -> Option<String> {
        self.committee_pubkey_hex.clone()
    }
}

/// Router for the OIDC endpoints: discovery, JWKS, `/authorize`, and the
/// proof-submission handler.
///
/// Kept standalone for now; the application router mounts it in Task 9
/// alongside `/token` and `/userinfo`.
pub fn router(state: OidcState) -> Router {
    // The built apps/web bundle's static assets (`<web_dist>/assets`).
    let assets = ServeDir::new(format!("{}/assets", state.app.config.web_dist));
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
        .route("/authorize/consent", post(authorize::consent_decision))
        .route("/token", post(token::token))
        .route("/userinfo", get(token::userinfo))
        .nest_service("/assets", assets)
        .with_state(state)
        .layer(axum::middleware::map_response(cross_origin_isolation))
}

/// Stamp the cross-origin-isolation headers onto every OIDC response.
///
/// `COOP` + `COEP` cross-origin-isolate the `/authorize` document — the
/// WASM prover needs `SharedArrayBuffer`; `CORP` lets the same-origin
/// `/assets` subresources satisfy that document's `COEP`.
async fn cross_origin_isolation(mut response: Response) -> Response {
    let h = response.headers_mut();
    h.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        "cross-origin-embedder-policy",
        HeaderValue::from_static("require-corp"),
    );
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    response
}
