//! Operator authentication — magic-link issuance, single-use consumption,
//! operator sessions, and the [`Operator`] request extractor.
//!
//! An RP operator signs in to the dashboard by email magic link: a
//! single-use token is mailed (in 2b, dev-logged via [`crate::email`]), and
//! following it mints a long-lived operator session. This mechanism is
//! deliberately distinct from the end-user OIDC flow — a different table,
//! cookie, and audience.

use axum::extract::{FromRef, FromRequestParts};
use axum::http::request::Parts;
use axum_extra::extract::cookie::CookieJar;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sqlx::SqlitePool;

use crate::email::EmailSender;
use crate::error::ApiError;
use crate::util;

/// Magic-link token lifetime — 15 minutes.
const MAGIC_LINK_TTL_SECS: i64 = 15 * 60;

/// Operator session lifetime — 30 days.
const OPERATOR_SESSION_TTL_SECS: i64 = 30 * 24 * 60 * 60;

/// Name of the cookie carrying the operator session id.
pub const OPERATOR_SESSION_COOKIE: &str = "siwq_operator_session";

/// Upsert the operator, mint a single-use magic-link token, store it, and
/// send the sign-in link via `sender`.
///
/// Open sign-up: any email may request a link — it is client *approval*,
/// not operator sign-up, that is gated.
pub async fn request_magic_link(
    db: &SqlitePool,
    email: &str,
    sender: &dyn EmailSender,
    base_url: &str,
) -> Result<(), ApiError> {
    let email = email.trim();

    // Upsert the operator record — idempotent across repeat sign-ins.
    sqlx::query(
        "INSERT INTO rp_operators (email, created_at)
         VALUES (?, datetime('now'))
         ON CONFLICT(email) DO NOTHING",
    )
    .bind(email)
    .execute(db)
    .await?;

    // Mint + store a single-use token (256-bit, base64url).
    let token = URL_SAFE_NO_PAD.encode(util::random_bytes(32));
    sqlx::query(
        "INSERT INTO magic_links (token, email, expires_at, consumed)
         VALUES (?, ?, datetime('now', ?), 0)",
    )
    .bind(&token)
    .bind(email)
    .bind(format!("+{MAGIC_LINK_TTL_SECS} seconds"))
    .execute(db)
    .await?;

    let link = format!("{base_url}/dashboard/auth/callback?token={token}");
    sender.send_magic_link(email, &link).await
}

/// Atomically consume a magic-link token, returning the operator email.
///
/// Single-use: a transaction flips `consumed 0 → 1` with
/// `UPDATE ... WHERE consumed = 0`, so a replayed token claims zero rows
/// and is rejected. After the claim the token must also be unexpired.
pub async fn consume_magic_link(db: &SqlitePool, token: &str) -> Result<String, ApiError> {
    let mut tx = db.begin().await?;

    let claim = sqlx::query("UPDATE magic_links SET consumed = 1 WHERE token = ? AND consumed = 0")
        .bind(token)
        .execute(&mut *tx)
        .await?;
    let claimed = claim.rows_affected() == 1;

    let row: Option<(String, bool)> = sqlx::query_as(
        "SELECT email, expires_at <= datetime('now') AS expired
         FROM magic_links WHERE token = ?",
    )
    .bind(token)
    .fetch_optional(&mut *tx)
    .await?;

    tx.commit().await?;

    let Some((email, expired)) = row else {
        return Err(ApiError::BadRequest("unknown magic-link token".into()));
    };
    if !claimed {
        return Err(ApiError::Conflict(
            "this sign-in link has already been used".into(),
        ));
    }
    if expired {
        return Err(ApiError::Gone("this sign-in link has expired".into()));
    }
    Ok(email)
}

/// Create an operator session, returning its random 256-bit base64url id.
pub async fn create_operator_session(db: &SqlitePool, email: &str) -> Result<String, ApiError> {
    let session_id = URL_SAFE_NO_PAD.encode(util::random_bytes(32));
    sqlx::query(
        "INSERT INTO operator_sessions (session_id, email, expires_at)
         VALUES (?, ?, datetime('now', ?))",
    )
    .bind(&session_id)
    .bind(email)
    .bind(format!("+{OPERATOR_SESSION_TTL_SECS} seconds"))
    .execute(db)
    .await?;
    Ok(session_id)
}

/// Validate an operator session id, returning the operator email.
///
/// A missing or expired session is rejected as `401`.
pub async fn validate_operator_session(
    db: &SqlitePool,
    session_id: &str,
) -> Result<String, ApiError> {
    let email: Option<String> = sqlx::query_scalar(
        "SELECT email FROM operator_sessions
         WHERE session_id = ? AND expires_at > datetime('now')",
    )
    .bind(session_id)
    .fetch_optional(db)
    .await?;
    email.ok_or_else(|| ApiError::Unauthorized("operator session is invalid or expired".into()))
}

/// Delete an operator session (logout). Idempotent.
pub async fn delete_operator_session(db: &SqlitePool, session_id: &str) -> Result<(), ApiError> {
    sqlx::query("DELETE FROM operator_sessions WHERE session_id = ?")
        .bind(session_id)
        .execute(db)
        .await?;
    Ok(())
}

/// Axum extractor for an authenticated operator — the email behind a valid
/// `siwq_operator_session` cookie. A missing or invalid session rejects
/// with `401` before the handler runs.
#[derive(Debug, Clone)]
pub struct Operator(pub String);

impl<S> FromRequestParts<S> for Operator
where
    S: Send + Sync,
    SqlitePool: FromRef<S>,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        let jar = CookieJar::from_headers(&parts.headers);
        let session_id = jar
            .get(OPERATOR_SESSION_COOKIE)
            .map(|c| c.value().to_string())
            .ok_or_else(|| ApiError::Unauthorized("no operator session".into()))?;
        let db = SqlitePool::from_ref(state);
        let email = validate_operator_session(&db, &session_id).await?;
        Ok(Operator(email))
    }
}
