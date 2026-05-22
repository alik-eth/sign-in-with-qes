//! OIDC authorization codes with PKCE (RFC 7636, `S256`).
//!
//! An authorization code is a single-use, short-lived bearer of one
//! completed `/authorize` decision; the relying party exchanges it at
//! `/token` for an ID token. PKCE binds the code to the client instance
//! that began the flow: `/authorize` stores
//! `code_challenge = base64url(SHA-256(code_verifier))`, and `/token` must
//! present the matching `code_verifier` — so a stolen code is worthless
//! without the verifier, which never leaves the client.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sqlx::SqlitePool;

use crate::error::ApiError;
use crate::util;

/// Authorization-code lifetime, in seconds — deliberately short: a code is
/// redeemed immediately by the relying party's `/token` back-channel call.
const CODE_TTL_SECS: i64 = 60;

/// The authorization details bound to a successfully consumed code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumedCode {
    /// The relying-party-specific pairwise pseudonym that subjects the token.
    pub pairwise_sub: String,
    /// The relying party's `/authorize` `nonce`, echoed into the ID token.
    pub nonce: Option<String>,
}

/// Mint a single-use authorization code bound to one `/authorize` decision.
///
/// The code is a fresh 256-bit CSPRNG value, base64url-encoded, and expires
/// in [`CODE_TTL_SECS`] seconds.
pub async fn mint_code(
    db: &SqlitePool,
    client_id: &str,
    pairwise_sub: &str,
    nonce: Option<&str>,
    code_challenge: &str,
) -> Result<String, ApiError> {
    let code = URL_SAFE_NO_PAD.encode(util::random_bytes(32));
    sqlx::query(
        "INSERT INTO authorization_codes
             (code, client_id, pairwise_sub, nonce, code_challenge, expires_at, consumed)
         VALUES (?, ?, ?, ?, ?, datetime('now', ?), 0)",
    )
    .bind(&code)
    .bind(client_id)
    .bind(pairwise_sub)
    .bind(nonce)
    .bind(code_challenge)
    .bind(format!("+{CODE_TTL_SECS} seconds"))
    .execute(db)
    .await?;
    Ok(code)
}

/// Consume an authorization code, exchanging it for the bound authorization
/// details.
///
/// Atomic and single-use: one transaction flips `consumed 0 → 1` with
/// `UPDATE ... WHERE consumed = 0`, so a replayed code — or a race between
/// two redemptions — claims zero rows and is rejected. After the claim the
/// binding is checked: the code must be unexpired, issued to `client_id`,
/// and satisfy the PKCE `S256` challenge for `code_verifier`. A redemption
/// attempt always spends the code, even when a later check fails.
pub async fn consume_code(
    db: &SqlitePool,
    code: &str,
    client_id: &str,
    code_verifier: &str,
) -> Result<ConsumedCode, ApiError> {
    let mut tx = db.begin().await?;

    // Atomic single-use claim.
    let claim =
        sqlx::query("UPDATE authorization_codes SET consumed = 1 WHERE code = ? AND consumed = 0")
            .bind(code)
            .execute(&mut *tx)
            .await?;
    let claimed = claim.rows_affected() == 1;

    // The bound details — fetched whatever the consumed state, so a replay
    // is told apart from an unknown code.
    let row: Option<(String, String, Option<String>, String, bool)> = sqlx::query_as(
        "SELECT client_id, pairwise_sub, nonce, code_challenge,
                expires_at <= datetime('now') AS expired
         FROM authorization_codes WHERE code = ?",
    )
    .bind(code)
    .fetch_optional(&mut *tx)
    .await?;

    tx.commit().await?;

    let Some((bound_client, pairwise_sub, nonce, code_challenge, expired)) = row else {
        return Err(ApiError::BadRequest("unknown authorization code".into()));
    };
    if !claimed {
        return Err(ApiError::BadRequest(
            "authorization code has already been used".into(),
        ));
    }
    if expired {
        return Err(ApiError::BadRequest(
            "authorization code has expired".into(),
        ));
    }
    if bound_client != client_id {
        return Err(ApiError::BadRequest(
            "authorization code was issued to a different client".into(),
        ));
    }
    if pkce_s256_challenge(code_verifier) != code_challenge {
        return Err(ApiError::BadRequest("PKCE verification failed".into()));
    }

    Ok(ConsumedCode {
        pairwise_sub,
        nonce,
    })
}

/// The PKCE `S256` challenge for a verifier: `base64url(SHA-256(verifier))`,
/// unpadded (RFC 7636 §4.2).
fn pkce_s256_challenge(code_verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(util::sha256(code_verifier.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    /// RFC 7636 Appendix B known-answer PKCE pair.
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    /// A fresh on-disk SQLite database in a temp file, returned with its
    /// path so the test can delete it afterwards.
    async fn temp_db() -> (SqlitePool, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!("siwq-codes-{}.db", util::random_hex(8)));
        let url = format!("sqlite://{}", path.display());
        let db = db::connect(&url).await.expect("open temp db");
        (db, path)
    }

    /// The `S256` derivation matches the RFC 7636 Appendix B vector — an
    /// independent published known-answer for `base64url(SHA-256(verifier))`.
    #[test]
    fn pkce_s256_matches_rfc7636_vector() {
        assert_eq!(pkce_s256_challenge(VERIFIER), CHALLENGE);
    }

    /// A minted code is consumed once with the correct verifier, returning
    /// the exact bound authorization details.
    #[tokio::test]
    async fn mint_then_consume_returns_the_bound_details() {
        let (db, path) = temp_db().await;
        let code = mint_code(&db, "client-A", "sub-xyz", Some("nonce-123"), CHALLENGE)
            .await
            .expect("mint a code");

        let consumed = consume_code(&db, &code, "client-A", VERIFIER)
            .await
            .expect("consume with the correct verifier");
        assert_eq!(consumed.pairwise_sub, "sub-xyz");
        assert_eq!(consumed.nonce.as_deref(), Some("nonce-123"));

        drop(db);
        let _ = std::fs::remove_file(&path);
    }

    /// A code is single-use — the second redemption fails.
    #[tokio::test]
    async fn a_code_cannot_be_consumed_twice() {
        let (db, path) = temp_db().await;
        let code = mint_code(&db, "client-A", "sub-xyz", None, CHALLENGE)
            .await
            .unwrap();

        assert!(consume_code(&db, &code, "client-A", VERIFIER).await.is_ok());
        assert!(
            consume_code(&db, &code, "client-A", VERIFIER)
                .await
                .is_err(),
            "a consumed code must not be redeemable again"
        );

        drop(db);
        let _ = std::fs::remove_file(&path);
    }

    /// A code past its `expires_at` is rejected.
    #[tokio::test]
    async fn an_expired_code_is_rejected() {
        let (db, path) = temp_db().await;
        // Seed a code that expired 10 seconds ago.
        sqlx::query(
            "INSERT INTO authorization_codes
                 (code, client_id, pairwise_sub, nonce, code_challenge, expires_at, consumed)
             VALUES (?, ?, ?, NULL, ?, datetime('now', '-10 seconds'), 0)",
        )
        .bind("stale-code")
        .bind("client-A")
        .bind("sub-xyz")
        .bind(CHALLENGE)
        .execute(&db)
        .await
        .unwrap();

        assert!(
            consume_code(&db, "stale-code", "client-A", VERIFIER)
                .await
                .is_err(),
            "an expired code must be rejected"
        );

        drop(db);
        let _ = std::fs::remove_file(&path);
    }

    /// A verifier that does not hash to the stored challenge is rejected.
    #[tokio::test]
    async fn a_wrong_pkce_verifier_is_rejected() {
        let (db, path) = temp_db().await;
        let code = mint_code(&db, "client-A", "sub-xyz", None, CHALLENGE)
            .await
            .unwrap();

        assert!(
            consume_code(
                &db,
                &code,
                "client-A",
                "an-entirely-different-code-verifier-value-00"
            )
            .await
            .is_err(),
            "a verifier that does not satisfy the PKCE challenge must be rejected"
        );

        drop(db);
        let _ = std::fs::remove_file(&path);
    }

    /// A code redeemed under a different `client_id` is rejected.
    #[tokio::test]
    async fn a_code_for_another_client_is_rejected() {
        let (db, path) = temp_db().await;
        let code = mint_code(&db, "client-A", "sub-xyz", None, CHALLENGE)
            .await
            .unwrap();

        assert!(
            consume_code(&db, &code, "client-B", VERIFIER)
                .await
                .is_err(),
            "a code issued to client-A must not redeem for client-B"
        );

        drop(db);
        let _ = std::fs::remove_file(&path);
    }
}
