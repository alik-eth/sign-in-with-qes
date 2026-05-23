//! Authentication challenges — issuance and single-use consumption.
//!
//! A challenge carries the freshness `nonce` and the `context` the browser
//! binds into the QES-signed payload. The QES proof inside the OIDC
//! `/authorize` flow commits to a challenge's `nonce` + `context_hash`, and
//! [`consume_challenge`] enforces that each challenge is spent exactly once.
//!
//! 3b extends the row with an optional `reference_date` — the per-login
//! `YYYYMMDD u32` pin for a Proof-of-Adulthood (`require_adulthood`) client,
//! `None` for every other challenge. `POST /authorize/verify` re-checks
//! the proof's blob `reference_date` against the stashed value (mismatch →
//! `access_denied`), the literal mirror of the nonce / context_hash pin.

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
    /// 3b — the per-login Proof-of-Adulthood `reference_date` pin
    /// (`YYYYMMDD u32`). `None` for a non-adulthood challenge.
    pub reference_date: Option<u32>,
}

/// Insert a challenge with explicit field values. Used by [`create_challenge`]
/// and by tests that need a challenge bound to a specific nonce/context_hash.
///
/// `reference_date` is the 3b Proof-of-Adulthood pin — pass `Some(YYYYMMDD)`
/// for a `require_adulthood` client, `None` otherwise.
pub async fn insert_challenge(
    db: &SqlitePool,
    id: &str,
    nonce: &[u8],
    context: &str,
    context_hash: &[u8],
    ttl_secs: i64,
    reference_date: Option<u32>,
) -> Result<Challenge, ApiError> {
    let now = util::now_unix();
    let expires_at = now + ttl_secs;
    sqlx::query(
        "INSERT INTO challenges
            (id, nonce, context, context_hash, created_at, expires_at, consumed,
             reference_date)
         VALUES (?, ?, ?, ?, ?, ?, 0, ?)",
    )
    .bind(id)
    .bind(nonce)
    .bind(context)
    .bind(context_hash)
    .bind(now)
    .bind(expires_at)
    .bind(reference_date.map(|v| v as i64))
    .execute(db)
    .await?;
    Ok(Challenge {
        id: id.to_string(),
        nonce: nonce.to_vec(),
        context: context.to_string(),
        context_hash: context_hash.to_vec(),
        expires_at,
        reference_date,
    })
}

/// Issue a fresh, single-use authentication challenge.
///
/// `reference_date` is the optional Proof-of-Adulthood pin — `Some(YYYYMMDD)`
/// when the calling adulthood client requires it, `None` otherwise.
pub async fn create_challenge(
    db: &SqlitePool,
    ttl_secs: i64,
    reference_date: Option<u32>,
) -> Result<Challenge, ApiError> {
    let id = format!("chal_{}", util::random_hex(16));
    let nonce = util::random_bytes(32);
    let context = format!("siwq-auth:v1:{id}");
    let context_hash = util::sha256(context.as_bytes());
    insert_challenge(
        db,
        &id,
        &nonce,
        &context,
        &context_hash,
        ttl_secs,
        reference_date,
    )
    .await
}

/// Atomically load and consume a challenge.
///
/// The `UPDATE ... WHERE consumed = 0` is the single-use guard: a replayed
/// or concurrent second use sees `rows_affected == 0` and is rejected.
pub async fn consume_challenge(db: &SqlitePool, id: &str) -> Result<Challenge, ApiError> {
    let row = sqlx::query(
        "SELECT id, nonce, context, context_hash, expires_at, consumed, reference_date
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

    let reference_date: Option<i64> = row.try_get("reference_date")?;
    Ok(Challenge {
        id: row.try_get("id")?,
        nonce: row.try_get("nonce")?,
        context: row.try_get("context")?,
        context_hash: row.try_get("context_hash")?,
        expires_at,
        reference_date: reference_date.map(|v| v as u32),
    })
}
