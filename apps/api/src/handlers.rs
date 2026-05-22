//! HTTP routing and request handlers.
//!
//! ## API contract (locked for `@siwq/web`)
//!
//! - `POST /auth/challenge` → `{ challenge_id, nonce, context, expires_at }`
//! - `POST /auth/verify` `{ challenge_id, proof, public_blob }` → session
//! - `GET  /session` → current session (Bearer token or cookie)
//! - `POST /auth/logout` → end session
//! - `GET  /healthz` → liveness
//!
//! `proof` and `public_blob` travel as **base64 strings** in JSON.

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, HeaderValue, Method};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tower_http::cors::CorsLayer;

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::{public_blob, registry, util};

/// Maximum `/auth/verify` request body (proofs are ~1 MiB raw / ~1.4 MiB b64).
const VERIFY_BODY_LIMIT: usize = 8 * 1024 * 1024;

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
        .route(
            "/auth/verify",
            post(post_verify).layer(DefaultBodyLimit::max(VERIFY_BODY_LIMIT)),
        )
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
    /// Opaque id the client echoes back on `/auth/verify`.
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
            registry::insert_challenge(
                &st.db,
                &id,
                nonce,
                context,
                &context_hash,
                st.config.challenge_ttl_secs,
            )
            .await?
        }
        _ => registry::create_challenge(&st.db, st.config.challenge_ttl_secs).await?,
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
// POST /auth/verify
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct VerifyRequest {
    challenge_id: String,
    /// Serialized p7s proof, base64.
    proof: String,
    /// Serialized p7s public blob, base64.
    public_blob: String,
}

#[derive(Serialize)]
struct VerifyResponse {
    /// Opaque session bearer token.
    session_token: String,
    /// The account this human resolved to.
    account_id: String,
    /// `true` if the verification created a new account.
    is_new_account: bool,
    /// Session expiry, Unix seconds.
    expires_at: i64,
    /// The pseudonymous enrollment identifier (hex) — informational.
    enroll_nullifier: String,
}

async fn post_verify(
    State(st): State<AppState>,
    Json(req): Json<VerifyRequest>,
) -> ApiResult<Response> {
    tracing::info!(
        "POST /auth/verify challenge_id={} proof_b64_len={} blob_b64_len={}",
        req.challenge_id,
        req.proof.len(),
        req.public_blob.len()
    );
    let proof_bytes = util::b64_decode(&req.proof)?;
    let public_blob_bytes = util::b64_decode(&req.public_blob)?;

    // Extract public inputs via the single-source-of-truth module.
    let public = public_blob::parse(&public_blob_bytes)?;

    // Atomically load + single-use-consume the challenge.
    let challenge = registry::consume_challenge(&st.db, &req.challenge_id).await?;

    // Freshness / binding: the proof must commit to THIS challenge.
    if challenge.nonce.as_slice() != public.nonce {
        return Err(ApiError::BadRequest(
            "nonce in proof does not match the issued challenge".into(),
        ));
    }
    if challenge.context_hash.as_slice() != public.context_hash {
        return Err(ApiError::BadRequest(
            "context_hash in proof does not match the issued challenge".into(),
        ));
    }

    // Cryptographic verification — CPU-heavy, kept off the async runtime.
    let verifier = st.verifier.clone();
    let outputs =
        tokio::task::spawn_blocking(move || verifier.verify(&public_blob_bytes, &proof_bytes))
            .await
            .map_err(|e| ApiError::Internal(format!("verification task failed: {e}")))?
            .map_err(|e| ApiError::Unauthorized(format!("proof rejected: {e:#}")))?;

    // ─── Trusted-issuer validation (off-circuit anchor design) ───────────
    // The ZK proof only attests that the signer cert's chain verifies under
    // `issuer_pk` — it does NOT attest `issuer_pk` is a trusted EU QTSP CA.
    // A self-signed cert yields a perfectly valid proof, so this check is
    // load-bearing. It runs after the proof verifies and before any account
    // is touched. A valid proof with an untrusted issuer is `403` — a
    // distinct verdict from the `401` cryptographic rejection above.
    if let Err(reason) = st
        .trusted_list
        .validate_issuer(&outputs.issuer_pk, util::now_unix())
    {
        tracing::warn!(
            "issuer rejected for challenge {}: {reason}",
            req.challenge_id
        );
        return Err(ApiError::Forbidden("issuer not trusted".into()));
    }

    // Enrollment registry — UNIQUE enroll_nullifier ⇒ 1 human = 1 account.
    let login =
        registry::register_or_login(&st.db, &outputs.enroll_nullifier, &outputs.issuer_pk).await?;

    // Issue a session.
    let session =
        registry::create_session(&st.db, &login.account_id, st.config.session_ttl_secs).await?;

    tracing::info!(
        "POST /auth/verify accepted: account_id={} is_new_account={} enroll_nullifier={}",
        login.account_id,
        login.is_new_account,
        hex::encode(outputs.enroll_nullifier)
    );

    let body = VerifyResponse {
        session_token: session.token.clone(),
        account_id: login.account_id,
        is_new_account: login.is_new_account,
        expires_at: session.expires_at,
        enroll_nullifier: hex::encode(outputs.enroll_nullifier),
    };

    let cookie = format!(
        "siwq_session={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}",
        session.token, st.config.session_ttl_secs
    );
    let mut response = Json(body).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie)
            .map_err(|e| ApiError::Internal(format!("cookie encoding: {e}")))?,
    );
    Ok(response)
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
