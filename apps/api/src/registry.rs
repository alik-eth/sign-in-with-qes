//! Enrollment registry — challenges, accounts, enrollments, sessions.
//!
//! This is where "1 human = 1 account" Sybil resistance is enforced: the
//! `enrollments` table keys on `enroll_nullifier`, so the first valid proof
//! for a given human creates the account, and every later proof for the
//! same human resolves to that same account.

use sqlx::{Row, SqlitePool};

use crate::error::ApiError;
use crate::util;

/// A row from the `challenges` table.
pub struct Challenge {
    /// Opaque challenge identifier.
    pub id: String,
    /// 32-byte freshness nonce the browser binds into the signed payload.
    pub nonce: Vec<u8>,
    /// Context string the browser binds (preimage of `context_hash`).
    pub context: String,
    /// `SHA-256(context)`.
    pub context_hash: Vec<u8>,
    /// Expiry, Unix seconds.
    pub expires_at: i64,
}

/// Insert a challenge with explicit field values. Used by [`create_challenge`]
/// and by tests that need a challenge bound to a specific nonce/context_hash.
pub async fn insert_challenge(
    db: &SqlitePool,
    id: &str,
    nonce: &[u8],
    context: &str,
    context_hash: &[u8],
    ttl_secs: i64,
) -> Result<Challenge, ApiError> {
    let now = util::now_unix();
    let expires_at = now + ttl_secs;
    sqlx::query(
        "INSERT INTO challenges
            (id, nonce, context, context_hash, created_at, expires_at, consumed)
         VALUES (?, ?, ?, ?, ?, ?, 0)",
    )
    .bind(id)
    .bind(nonce)
    .bind(context)
    .bind(context_hash)
    .bind(now)
    .bind(expires_at)
    .execute(db)
    .await?;
    Ok(Challenge {
        id: id.to_string(),
        nonce: nonce.to_vec(),
        context: context.to_string(),
        context_hash: context_hash.to_vec(),
        expires_at,
    })
}

/// Issue a fresh, single-use authentication challenge.
pub async fn create_challenge(db: &SqlitePool, ttl_secs: i64) -> Result<Challenge, ApiError> {
    let id = format!("chal_{}", util::random_hex(16));
    let nonce = util::random_bytes(32);
    let context = format!("siwq-auth:v1:{id}");
    let context_hash = util::sha256(context.as_bytes());
    insert_challenge(db, &id, &nonce, &context, &context_hash, ttl_secs).await
}

/// Atomically load and consume a challenge.
///
/// The `UPDATE ... WHERE consumed = 0` is the single-use guard: a replayed
/// or concurrent second use sees `rows_affected == 0` and is rejected.
pub async fn consume_challenge(db: &SqlitePool, id: &str) -> Result<Challenge, ApiError> {
    let row = sqlx::query(
        "SELECT id, nonce, context, context_hash, expires_at, consumed
         FROM challenges WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(db)
    .await?
    .ok_or_else(|| ApiError::NotFound("unknown challenge_id".into()))?;

    let expires_at: i64 = row.try_get("expires_at")?;
    let consumed: bool = row.try_get("consumed")?;
    if consumed {
        return Err(ApiError::Conflict("challenge already used".into()));
    }
    if expires_at < util::now_unix() {
        return Err(ApiError::Gone("challenge expired".into()));
    }

    let res = sqlx::query("UPDATE challenges SET consumed = 1 WHERE id = ? AND consumed = 0")
        .bind(id)
        .execute(db)
        .await?;
    if res.rows_affected() != 1 {
        return Err(ApiError::Conflict("challenge already used".into()));
    }

    Ok(Challenge {
        id: row.try_get("id")?,
        nonce: row.try_get("nonce")?,
        context: row.try_get("context")?,
        context_hash: row.try_get("context_hash")?,
        expires_at,
    })
}

/// Outcome of [`register_or_login`].
pub struct LoginResult {
    /// The account the proof resolved to.
    pub account_id: String,
    /// `true` if this proof created a brand-new account.
    pub is_new_account: bool,
}

/// Resolve a verified `enroll_nullifier` to an account, creating one on
/// first sight. This is the "1 human = 1 account" enforcement point.
///
/// A returning human (the QES cert may have been renewed — `enroll_nullifier`
/// is stable across renewals) logs into their existing account; only the
/// `last_login_at` timestamp is refreshed.
///
/// `issuer_pk` is the SEC1 issuer/root key emitted by the v15 circuit,
/// recorded on the enrollment as an audit trail. (Validating it against
/// the QTSP trusted list happens earlier, in the verify handler — Task #6.)
pub async fn register_or_login(
    db: &SqlitePool,
    enroll_nullifier: &[u8],
    issuer_pk: &[u8],
) -> Result<LoginResult, ApiError> {
    let now = util::now_unix();
    let mut tx = db.begin().await?;

    let existing: Option<String> =
        sqlx::query_scalar("SELECT account_id FROM enrollments WHERE enroll_nullifier = ?")
            .bind(enroll_nullifier)
            .fetch_optional(&mut *tx)
            .await?;

    let result = match existing {
        Some(account_id) => {
            sqlx::query("UPDATE accounts SET last_login_at = ? WHERE id = ?")
                .bind(now)
                .bind(&account_id)
                .execute(&mut *tx)
                .await?;
            LoginResult {
                account_id,
                is_new_account: false,
            }
        }
        None => {
            let account_id = format!("acct_{}", util::random_hex(16));
            sqlx::query(
                "INSERT INTO accounts (id, created_at, last_login_at)
                 VALUES (?, ?, ?)",
            )
            .bind(&account_id)
            .bind(now)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            // PRIMARY KEY on enroll_nullifier is the durable Sybil guard.
            sqlx::query(
                "INSERT INTO enrollments
                    (enroll_nullifier, account_id, issuer_pk, enrolled_at)
                 VALUES (?, ?, ?, ?)",
            )
            .bind(enroll_nullifier)
            .bind(&account_id)
            .bind(issuer_pk)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            LoginResult {
                account_id,
                is_new_account: true,
            }
        }
    };

    tx.commit().await?;
    Ok(result)
}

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
