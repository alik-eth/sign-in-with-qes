//! HTTP routing and request handlers.
//!
//! ## API contract
//!
//! - `POST /auth/challenge` → `{ challenge_id, nonce, context, expires_at }`
//! - `GET  /session` → current session (Bearer token or cookie)
//! - `POST /auth/logout` → end session
//! - `GET  /healthz` → liveness
//!
//! The pre-2a `POST /auth/verify` is superseded by the OIDC `/authorize`
//! proof-submission flow — see [`crate::oidc`]. The session routes here are
//! residual and retire when the OIDC router is mounted (2a Task 9).

use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, Method};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;
use serde_json::json;
use tower_http::cors::CorsLayer;

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::{challenges, registry, util};

/// Build the application router.
pub fn build_router(state: AppState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(
            HeaderValue::from_str(&state.config.web_origin)
                .unwrap_or_else(|_| HeaderValue::from_static("http://localhost:5173")),
        )
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION])
        .allow_credentials(true);

    Router::new()
        .route("/healthz", get(healthz))
        .route("/auth/challenge", post(post_challenge))
        .route("/session", get(get_session))
        .route("/auth/logout", post(post_logout))
        .layer(cors)
        .with_state(state)
}

// ---------------------------------------------------------------------------
// GET /healthz
// ---------------------------------------------------------------------------

async fn healthz() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok", "service": "siwq-api" }))
}

// ---------------------------------------------------------------------------
// POST /auth/challenge
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct ChallengeResponse {
    /// Opaque id the client echoes back when submitting a proof.
    challenge_id: String,
    /// 32-byte freshness nonce, base64. The browser binds this verbatim.
    nonce: String,
    /// Context string the browser binds (preimage of the circuit's
    /// `context_hash`).
    context: String,
    /// Expiry, Unix seconds.
    expires_at: i64,
}

async fn post_challenge(State(st): State<AppState>) -> ApiResult<Json<ChallengeResponse>> {
    let c = match (
        st.config.dev_mode,
        &st.config.dev_nonce,
        &st.config.dev_context,
    ) {
        // SIWQ_DEV: every challenge carries the fixed fixture nonce + context
        // (with a fresh, single-use challenge_id each call) so a pre-signed
        // test `.p7s` clears the freshness check. The server refuses a
        // non-loopback bind while dev mode is on (guarded at startup).
        (true, Some(nonce), Some(context)) => {
            let id = format!("chal_{}", util::random_hex(16));
            let context_hash = util::sha256(context.as_bytes());
            challenges::insert_challenge(
                &st.db,
                &id,
                nonce,
                context,
                &context_hash,
                st.config.challenge_ttl_secs,
            )
            .await?
        }
        _ => challenges::create_challenge(&st.db, st.config.challenge_ttl_secs).await?,
    };
    tracing::info!(
        "POST /auth/challenge issued challenge_id={} (dev_mode={})",
        c.id,
        st.config.dev_mode
    );
    Ok(Json(ChallengeResponse {
        challenge_id: c.id,
        nonce: util::b64_encode(&c.nonce),
        context: c.context,
        expires_at: c.expires_at,
    }))
}

// ---------------------------------------------------------------------------
// GET /session
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct SessionResponse {
    account_id: String,
    created_at: i64,
    expires_at: i64,
}

async fn get_session(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<SessionResponse>> {
    let token = extract_token(&headers)
        .ok_or_else(|| ApiError::Unauthorized("missing session token".into()))?;
    let s = registry::lookup_session(&st.db, &token)
        .await?
        .ok_or_else(|| ApiError::Unauthorized("invalid or expired session".into()))?;
    Ok(Json(SessionResponse {
        account_id: s.account_id,
        created_at: s.created_at,
        expires_at: s.expires_at,
    }))
}

// ---------------------------------------------------------------------------
// POST /auth/logout
// ---------------------------------------------------------------------------

async fn post_logout(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    if let Some(token) = extract_token(&headers) {
        registry::delete_session(&st.db, &token).await?;
    }
    Ok(Json(json!({ "status": "ok" })))
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/// Extract a session token from an `Authorization: Bearer` header, falling
/// back to the `siwq_session` cookie.
fn extract_token(headers: &HeaderMap) -> Option<String> {
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(rest) = auth.strip_prefix("Bearer ") {
            let token = rest.trim();
            if !token.is_empty() {
                return Some(token.to_string());
            }
        }
    }
    if let Some(cookie) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
        for part in cookie.split(';') {
            if let Some(value) = part.trim().strip_prefix("siwq_session=") {
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
    }
    None
}
