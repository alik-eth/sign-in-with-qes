//! The OIDC `/token` and `/userinfo` endpoints.
//!
//! `/token` is the back-channel exchange: a relying party redeems an
//! authorization code (with its PKCE verifier) for an ES256 ID token and an
//! opaque access token. `/userinfo` resolves that access token back to the
//! pairwise subject — and nothing else: this IdP shares a pseudonym and a
//! QES assurance claim, never identity.
//!
//! Token-endpoint errors follow RFC 6749 §5.2 — a JSON `{ "error": ... }`
//! body with a `400` status.

use axum::extract::{Form, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::Deserialize;
use serde_json::json;
use sqlx::SqlitePool;

use super::OidcState;
use crate::clients;
use crate::error::ApiError;
use crate::oidc::codes;
use crate::util;

/// Access-token lifetime, in seconds (1 hour).
const ACCESS_TOKEN_TTL_SECS: i64 = 3600;

// ---------------------------------------------------------------------------
// POST /token
// ---------------------------------------------------------------------------

/// `POST /token` request body (`application/x-www-form-urlencoded`). Unknown
/// fields — e.g. a spec-compliant client's `redirect_uri` — are ignored.
#[derive(Deserialize)]
pub struct TokenRequest {
    /// Must be `authorization_code` — the only grant this IdP supports.
    grant_type: String,
    /// The authorization code issued by `/authorize`.
    code: String,
    /// The relying party's `client_id`.
    client_id: String,
    /// The PKCE code verifier for the code's stored `S256` challenge.
    code_verifier: String,
}

/// `POST /token` — exchange an authorization code for an ID token and an
/// opaque access token.
pub async fn token(
    State(state): State<OidcState>,
    Form(req): Form<TokenRequest>,
) -> Result<Response, ApiError> {
    if req.grant_type != "authorization_code" {
        return Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
        ));
    }
    let db = &state.app.db;

    // The relying party must be known and admin-approved — a client that is
    // pending, rejected, or unknown cannot redeem a code (RFC 6749 §5.2).
    let client = match clients::get_client(db, &req.client_id).await? {
        Some(c) if c.is_approved() => c,
        _ => return Ok(oauth_error(StatusCode::BAD_REQUEST, "invalid_client")),
    };

    // Consume the code — single-use, unexpired, client-bound, PKCE-checked.
    // Every failure mode collapses to RFC 6749 `invalid_grant`.
    let consumed =
        match codes::consume_code(db, &req.code, &req.client_id, &req.code_verifier).await {
            Ok(c) => c,
            Err(_) => return Ok(oauth_error(StatusCode::BAD_REQUEST, "invalid_grant")),
        };

    // Mint the ES256 ID token and the opaque access token. The `acr`
    // reflects the client's verification mode — privacy mode asserts
    // personhood, regular mode asserts uniqueness. 3b: an adulthood client
    // additionally emits the `age_over_18: true` claim.
    let acr = if client.is_privacy() {
        "eidas-qes-personhood"
    } else {
        "eidas-qes"
    };
    let age_over_18 = client.requires_adulthood().then_some(true);
    let id_token = state.keys.mint_id_token(
        &req.client_id,
        &consumed.pairwise_sub,
        consumed.nonce.as_deref(),
        acr,
        age_over_18,
    )?;
    let access_token = URL_SAFE_NO_PAD.encode(util::random_bytes(32));
    store_access_token(db, &access_token, &consumed.pairwise_sub).await?;

    Ok(Json(json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": ACCESS_TOKEN_TTL_SECS,
        "id_token": id_token,
    }))
    .into_response())
}

/// Store a freshly-minted access token with a [`ACCESS_TOKEN_TTL_SECS`] TTL.
async fn store_access_token(
    db: &SqlitePool,
    token: &str,
    pairwise_sub: &str,
) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO access_tokens (token, pairwise_sub, expires_at)
         VALUES (?, ?, datetime('now', ?))",
    )
    .bind(token)
    .bind(pairwise_sub)
    .bind(format!("+{ACCESS_TOKEN_TTL_SECS} seconds"))
    .execute(db)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// GET /userinfo
// ---------------------------------------------------------------------------

/// `GET /userinfo` — resolve a bearer access token to its pairwise subject.
///
/// Returns `{ "sub": <pairwise_sub> }`; a missing, unknown, or expired token
/// is `401`.
pub async fn userinfo(
    State(state): State<OidcState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let Some(token) = bearer_token(&headers) else {
        return Ok(unauthorized("missing bearer access token"));
    };
    let sub: Option<String> = sqlx::query_scalar(
        "SELECT pairwise_sub FROM access_tokens
         WHERE token = ? AND expires_at > datetime('now')",
    )
    .bind(&token)
    .fetch_optional(&state.app.db)
    .await?;

    Ok(match sub {
        Some(sub) => Json(json!({ "sub": sub })).into_response(),
        None => unauthorized("invalid or expired access token"),
    })
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/// An RFC 6749 §5.2 token-endpoint error: a JSON `{ "error": ... }` body.
fn oauth_error(status: StatusCode, error: &str) -> Response {
    (status, Json(json!({ "error": error }))).into_response()
}

/// A `401` with a JSON error body.
fn unauthorized(message: &str) -> Response {
    (StatusCode::UNAUTHORIZED, Json(json!({ "error": message }))).into_response()
}

/// Extract the token from an `Authorization: Bearer <token>` header.
fn bearer_token(headers: &HeaderMap) -> Option<String> {
    let auth = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = auth.strip_prefix("Bearer ")?.trim();
    (!token.is_empty()).then(|| token.to_string())
}
