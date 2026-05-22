//! Session registry — opaque bearer tokens for authenticated accounts.
//!
//! A residual module from the pre-2a auth model, retired piecemeal so the
//! crate compiles after every task: the challenge functions moved to
//! [`crate::challenges`] and account resolution to [`crate::accounts`]. Only
//! the session functions remain — they are removed, and this file deleted,
//! when the standalone session routes retire (2a Task 9).

use sqlx::{Row, SqlitePool};

use crate::error::ApiError;
use crate::util;

/// A freshly-issued session.
pub struct Session {
    /// Opaque bearer token.
    pub token: String,
    /// Expiry, Unix seconds.
    pub expires_at: i64,
}

/// Issue a new session for `account_id`.
pub async fn create_session(
    db: &SqlitePool,
    account_id: &str,
    ttl_secs: i64,
) -> Result<Session, ApiError> {
    let token = format!("sess_{}", util::random_hex(32));
    let now = util::now_unix();
    let expires_at = now + ttl_secs;
    sqlx::query(
        "INSERT INTO sessions (token, account_id, created_at, expires_at)
         VALUES (?, ?, ?, ?)",
    )
    .bind(&token)
    .bind(account_id)
    .bind(now)
    .bind(expires_at)
    .execute(db)
    .await?;
    Ok(Session { token, expires_at })
}

/// A live session resolved from a token.
pub struct SessionInfo {
    /// Owning account.
    pub account_id: String,
    /// Issued-at, Unix seconds.
    pub created_at: i64,
    /// Expiry, Unix seconds.
    pub expires_at: i64,
}

/// Look up a session token. Expired sessions are deleted and reported as
/// absent.
pub async fn lookup_session(db: &SqlitePool, token: &str) -> Result<Option<SessionInfo>, ApiError> {
    let row =
        sqlx::query("SELECT account_id, created_at, expires_at FROM sessions WHERE token = ?")
            .bind(token)
            .fetch_optional(db)
            .await?;

    let Some(row) = row else {
        return Ok(None);
    };
    let expires_at: i64 = row.try_get("expires_at")?;
    if expires_at < util::now_unix() {
        let _ = sqlx::query("DELETE FROM sessions WHERE token = ?")
            .bind(token)
            .execute(db)
            .await;
        return Ok(None);
    }
    Ok(Some(SessionInfo {
        account_id: row.try_get("account_id")?,
        created_at: row.try_get("created_at")?,
        expires_at,
    }))
}

/// Delete a session token (logout). Missing tokens are a no-op.
pub async fn delete_session(db: &SqlitePool, token: &str) -> Result<(), ApiError> {
    sqlx::query("DELETE FROM sessions WHERE token = ?")
        .bind(token)
        .execute(db)
        .await?;
    Ok(())
}
