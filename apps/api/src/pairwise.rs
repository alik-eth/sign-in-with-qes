//! Pairwise pseudonymous subject identifiers.
//!
//! Each `(account, relying party)` pair gets a stable, distinct `sub`, so
//! the same human is a different — and uncorrelatable — subject at every
//! relying party.
//!
//! Post-v2, the value is **minted by the FHE ciphernode committee** via
//! deterministic per-(account_id, client_id) re-blinding, not by the IdP
//! (which never sees tax-id-derived material). The IdP's role is purely
//! storage: [`store_committee_pairwise`] is the upsert called from
//! `/authorize/verify` once the committee returns; later
//! `consents`-bound logins re-receive the same value from the committee
//! on every call (v2 stable-pairwise default).

use sqlx::SqlitePool;

use crate::error::ApiError;

/// Persist the committee-minted `pairwise_sub` for `(account_id,
/// client_id)`. Idempotent — a repeat call is a silent no-op so two
/// concurrent `/authorize/verify` requests for the same human-and-RP
/// converge on the same stored value.
///
/// The committee is the source of truth: the IdP does **not** overwrite
/// an existing row, on the strict assumption that the committee derives
/// `pairwise_sub` deterministically from `(account_id, client_id)` (v2
/// stable-pairwise default). Per-login fresh re-blinding (v2.5) will
/// move to a per-(account, RP, session) cache and bypass this table.
pub async fn store_committee_pairwise(
    db: &SqlitePool,
    account_id: &[u8],
    client_id: &str,
    pairwise_sub: &str,
) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO pairwise (account_id, client_id, pairwise_sub, created_at)
         VALUES (?, ?, ?, datetime('now'))
         ON CONFLICT(account_id, client_id) DO NOTHING",
    )
    .bind(account_id)
    .bind(client_id)
    .bind(pairwise_sub)
    .execute(db)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{db, util};

    async fn temp_db() -> (SqlitePool, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!("siwq-pw-{}.db", util::random_hex(8)));
        let url = format!("sqlite://{}", path.display());
        let db = db::connect(&url).await.expect("open temp db");
        (db, path)
    }

    /// First call inserts; a repeat call is a no-op and leaves the
    /// originally-stored value unchanged.
    #[tokio::test]
    async fn store_is_idempotent_per_account_and_rp() {
        let (db, path) = temp_db().await;
        let account = [0x11u8; 32];
        store_committee_pairwise(&db, &account, "client-A", "abc")
            .await
            .unwrap();
        store_committee_pairwise(&db, &account, "client-A", "different")
            .await
            .unwrap();
        let stored: String = sqlx::query_scalar(
            "SELECT pairwise_sub FROM pairwise WHERE account_id = ? AND client_id = ?",
        )
        .bind(&account[..])
        .bind("client-A")
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(stored, "abc", "the committee-minted value wins (insert)");

        drop(db);
        let _ = std::fs::remove_file(&path);
    }

    /// Distinct RPs hold distinct rows.
    #[tokio::test]
    async fn store_keeps_distinct_rps_separate() {
        let (db, path) = temp_db().await;
        let account = [0x11u8; 32];

        store_committee_pairwise(&db, &account, "client-A", "alpha")
            .await
            .unwrap();
        store_committee_pairwise(&db, &account, "client-B", "beta")
            .await
            .unwrap();

        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pairwise")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(n, 2);

        drop(db);
        let _ = std::fs::remove_file(&path);
    }
}
