//! Pairwise pseudonymous subject identifiers.
//!
//! Each `(account, relying party)` pair gets a stable, random `sub`, so the
//! same human is a different — and uncorrelatable — subject at every
//! relying party. The value is minted once, on first login to an RP, and
//! reused thereafter. It is **never derived** from the account key, so two
//! relying parties cannot collude to re-identify a shared user.

use sqlx::SqlitePool;

use crate::error::ApiError;
use crate::util;

/// Look up — or, on first sight, mint — the stable pairwise pseudonym for
/// `(account, relying party)`.
///
/// The minted value is a fresh 256-bit CSPRNG value as lowercase hex (64
/// chars). Atomic: `INSERT ... ON CONFLICT DO NOTHING` then `SELECT`, in one
/// transaction — concurrent first calls converge on the single stored
/// value rather than racing to two.
pub async fn pairwise_sub(
    db: &SqlitePool,
    account_key: &[u8],
    client_id: &str,
) -> Result<String, ApiError> {
    let candidate = util::random_hex(32);
    let mut tx = db.begin().await?;

    sqlx::query(
        "INSERT INTO pairwise (account_key, client_id, pairwise_sub, created_at)
         VALUES (?, ?, ?, datetime('now'))
         ON CONFLICT(account_key, client_id) DO NOTHING",
    )
    .bind(account_key)
    .bind(client_id)
    .bind(&candidate)
    .execute(&mut *tx)
    .await?;

    let sub: String = sqlx::query_scalar(
        "SELECT pairwise_sub FROM pairwise WHERE account_key = ? AND client_id = ?",
    )
    .bind(account_key)
    .bind(client_id)
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(sub)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    /// A fresh on-disk SQLite database in a temp file, returned with its
    /// path so the test can delete it afterwards.
    async fn temp_db() -> (SqlitePool, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!("siwq-pw-{}.db", util::random_hex(8)));
        let url = format!("sqlite://{}", path.display());
        let db = db::connect(&url).await.expect("open temp db");
        (db, path)
    }

    /// First call mints + stores a value; a second call for the same
    /// `(account, RP)` returns exactly the same value.
    #[tokio::test]
    async fn pairwise_sub_is_stable_per_account_and_rp() {
        let (db, path) = temp_db().await;
        let account = [0x11u8; 32];

        let first = pairwise_sub(&db, &account, "client-A").await.unwrap();
        let again = pairwise_sub(&db, &account, "client-A").await.unwrap();
        assert_eq!(
            first, again,
            "the pairwise sub must be stable per (account, RP)"
        );

        drop(db);
        let _ = std::fs::remove_file(&path);
    }

    /// The same account at a different relying party gets a different sub —
    /// relying parties cannot correlate the same human.
    #[tokio::test]
    async fn pairwise_sub_differs_across_relying_parties() {
        let (db, path) = temp_db().await;
        let account = [0x11u8; 32];

        let at_a = pairwise_sub(&db, &account, "client-A").await.unwrap();
        let at_b = pairwise_sub(&db, &account, "client-B").await.unwrap();
        assert_ne!(at_a, at_b, "distinct RPs must see distinct subjects");

        drop(db);
        let _ = std::fs::remove_file(&path);
    }

    /// The minted value is 64 lowercase-hex characters — a 256-bit id.
    #[tokio::test]
    async fn pairwise_sub_is_256_bit_lowercase_hex() {
        let (db, path) = temp_db().await;
        let sub = pairwise_sub(&db, &[0x22u8; 32], "client-A").await.unwrap();

        assert_eq!(sub.len(), 64, "256 bits = 64 hex chars");
        assert!(
            sub.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "lowercase hex only"
        );

        drop(db);
        let _ = std::fs::remove_file(&path);
    }
}
