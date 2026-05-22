//! User consent — the first-time-then-remembered consent gate.
//!
//! After a proof verifies and the account resolves, `/authorize/verify`
//! checks whether the user has already consented to the relying party. The
//! first time, the verified authorization context is stashed under a
//! single-use [`consent ticket`](mint_consent_ticket) and the consent
//! screen is shown; `/authorize/consent` then redeems the ticket. Every
//! later login to that RP skips the screen — the proof is verified exactly
//! once, the consent step is post-proof and first-time-only.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sqlx::SqlitePool;

use crate::error::ApiError;
use crate::util;

/// Consent-ticket lifetime — 5 minutes.
const CONSENT_TICKET_TTL_SECS: i64 = 5 * 60;

/// A verified authorization context, stashed across the consent screen.
///
/// `/authorize/verify` builds this once the proof is verified and the
/// account resolved; it is held server-side under a single-use ticket so
/// `/authorize/consent` can mint the code without re-verifying the proof.
#[derive(Debug, Clone)]
pub struct AuthorizationContext {
    /// The 32 bytes that subject the eventual authorization code. In a
    /// regular-mode flow this is the resolved account key (HMAC-peppered
    /// enrollment nullifier); in a 3a privacy-mode flow it is the
    /// per-login random subject (privacy mode has no account).
    pub account_key: Vec<u8>,
    /// The relying party's `client_id`.
    pub client_id: String,
    /// The validated redirect target.
    pub redirect_uri: String,
    /// Opaque relying-party `state`, echoed back on the redirect.
    pub state: Option<String>,
    /// OIDC `nonce`, bound into the eventual ID token.
    pub nonce: Option<String>,
    /// PKCE `S256` challenge from the `/authorize` request.
    pub code_challenge: String,
}

/// Whether the user has already consented to this relying party.
pub async fn has_consent(
    db: &SqlitePool,
    account_key: &[u8],
    client_id: &str,
) -> Result<bool, ApiError> {
    let exists: i64 = sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1 FROM consents WHERE account_key = ? AND client_id = ?
         )",
    )
    .bind(account_key)
    .bind(client_id)
    .fetch_one(db)
    .await?;
    Ok(exists != 0)
}

/// Stash a verified authorization context, returning a single-use ticket
/// (256-bit base64url, 5-minute TTL).
pub async fn mint_consent_ticket(
    db: &SqlitePool,
    ctx: &AuthorizationContext,
) -> Result<String, ApiError> {
    let ticket = URL_SAFE_NO_PAD.encode(util::random_bytes(32));
    sqlx::query(
        "INSERT INTO consent_tickets
            (ticket, account_key, client_id, redirect_uri, state, nonce,
             code_challenge, expires_at, consumed)
         VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now', ?), 0)",
    )
    .bind(&ticket)
    .bind(&ctx.account_key)
    .bind(&ctx.client_id)
    .bind(&ctx.redirect_uri)
    .bind(&ctx.state)
    .bind(&ctx.nonce)
    .bind(&ctx.code_challenge)
    .bind(format!("+{CONSENT_TICKET_TTL_SECS} seconds"))
    .execute(db)
    .await?;
    Ok(ticket)
}

/// Atomically consume a consent ticket, returning the stashed context.
///
/// Single-use: a transaction flips `consumed 0 → 1` with
/// `UPDATE ... WHERE consumed = 0`, so a replayed ticket claims zero rows
/// and is rejected. After the claim the ticket must also be unexpired.
pub async fn consume_consent_ticket(
    db: &SqlitePool,
    ticket: &str,
) -> Result<AuthorizationContext, ApiError> {
    let mut tx = db.begin().await?;

    let claim =
        sqlx::query("UPDATE consent_tickets SET consumed = 1 WHERE ticket = ? AND consumed = 0")
            .bind(ticket)
            .execute(&mut *tx)
            .await?;
    let claimed = claim.rows_affected() == 1;

    let row: Option<(
        Vec<u8>,
        String,
        String,
        Option<String>,
        Option<String>,
        String,
        bool,
    )> = sqlx::query_as(
        "SELECT account_key, client_id, redirect_uri, state, nonce,
                code_challenge, expires_at <= datetime('now') AS expired
         FROM consent_tickets WHERE ticket = ?",
    )
    .bind(ticket)
    .fetch_optional(&mut *tx)
    .await?;

    tx.commit().await?;

    let Some((account_key, client_id, redirect_uri, state, nonce, code_challenge, expired)) = row
    else {
        return Err(ApiError::BadRequest("unknown consent ticket".into()));
    };
    if !claimed {
        return Err(ApiError::Conflict(
            "this consent ticket has already been used".into(),
        ));
    }
    if expired {
        return Err(ApiError::Gone("this consent ticket has expired".into()));
    }
    Ok(AuthorizationContext {
        account_key,
        client_id,
        redirect_uri,
        state,
        nonce,
        code_challenge,
    })
}

/// Record consent for `(account_key, client_id)`. Idempotent — a repeat
/// grant is a silent no-op.
pub async fn record_consent(
    db: &SqlitePool,
    account_key: &[u8],
    client_id: &str,
) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO consents (account_key, client_id, granted_at)
         VALUES (?, ?, datetime('now'))
         ON CONFLICT(account_key, client_id) DO NOTHING",
    )
    .bind(account_key)
    .bind(client_id)
    .execute(db)
    .await?;
    Ok(())
}
