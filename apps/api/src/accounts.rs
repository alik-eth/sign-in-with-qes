//! Account resolution.
//!
//! Post-v2, the IdP no longer derives an account key from tax-id-bearing
//! material — the FHE ciphernode committee emits `account_id` as a
//! 256-bit identifier opaque to the IdP. This module is the thin storage
//! layer that records the committee's verdict: idempotent insert on first
//! sight (the committee says "new"), `last_login_at` bump on every later
//! login (the committee says "existing").

use sqlx::SqlitePool;

use crate::error::ApiError;

/// Length of an `account_id`, in bytes — committee-emitted 256-bit id.
pub const ACCOUNT_ID_LEN: usize = 32;

/// A row in the `accounts` table — the IdP-side mirror of one row of the
/// committee's FHE enrollment registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// 32-byte committee-emitted identifier.
    pub account_id: [u8; ACCOUNT_ID_LEN],
}

/// Idempotently record an `account_id` the committee just emitted.
///
/// Returns `(account, is_new)` — `is_new = true` on the first INSERT for
/// this id, `false` on every later login. Every call refreshes
/// `last_login_at`. The single-connection SQLite pool serializes writes,
/// so the `INSERT ... ON CONFLICT DO NOTHING` plus subsequent
/// timestamp-bump is sufficient — no explicit transaction is needed.
pub async fn upsert_account_by_id(
    db: &SqlitePool,
    account_id: &[u8; ACCOUNT_ID_LEN],
) -> Result<(Account, bool), ApiError> {
    let mut tx = db.begin().await?;

    let claim = sqlx::query(
        "INSERT INTO accounts (account_id, created_at, last_login_at)
         VALUES (?, datetime('now'), datetime('now'))
         ON CONFLICT(account_id) DO NOTHING",
    )
    .bind(&account_id[..])
    .execute(&mut *tx)
    .await?;

    let is_new = claim.rows_affected() == 1;
    if !is_new {
        sqlx::query("UPDATE accounts SET last_login_at = datetime('now') WHERE account_id = ?")
            .bind(&account_id[..])
            .execute(&mut *tx)
            .await?;
    }

    tx.commit().await?;
    Ok((
        Account {
            account_id: *account_id,
        },
        is_new,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;
    use crate::util;

    async fn temp_db() -> (SqlitePool, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!("siwq-acct-{}.db", util::random_hex(8)));
        let url = format!("sqlite://{}", path.display());
        let db = db::connect(&url).await.expect("open temp db");
        (db, path)
    }

    async fn count(db: &SqlitePool, sql: &str) -> i64 {
        sqlx::query_scalar(sql).fetch_one(db).await.unwrap()
    }

    /// First sight creates the row (`is_new = true`); a second resolves to
    /// the same `account_id` as a login (`is_new = false`); the table
    /// holds exactly one row.
    #[tokio::test]
    async fn upsert_is_idempotent_per_account_id() {
        let (db, path) = temp_db().await;
        let id = [0x42u8; ACCOUNT_ID_LEN];

        let (acct1, new1) = upsert_account_by_id(&db, &id).await.unwrap();
        assert!(new1, "first sight → a new account");

        let (acct2, new2) = upsert_account_by_id(&db, &id).await.unwrap();
        assert!(!new2, "second call for the same id → a login");
        assert_eq!(acct1, acct2);

        assert_eq!(count(&db, "SELECT COUNT(*) FROM accounts").await, 1);

        drop(db);
        let _ = std::fs::remove_file(&path);
    }

    /// Concurrent first-sight calls for the SAME `account_id` must yield
    /// exactly one `accounts` row and exactly one `is_new = true`.
    #[tokio::test]
    async fn concurrent_first_sight_creates_exactly_one_account() {
        let (db, path) = temp_db().await;
        let id = [0x99u8; ACCOUNT_ID_LEN];

        let task_a = {
            let db = db.clone();
            tokio::spawn(async move { upsert_account_by_id(&db, &id).await })
        };
        let task_b = {
            let db = db.clone();
            tokio::spawn(async move { upsert_account_by_id(&db, &id).await })
        };
        let ra = task_a.await.unwrap().unwrap();
        let rb = task_b.await.unwrap().unwrap();

        assert_eq!(ra.0, rb.0);
        assert_eq!(count(&db, "SELECT COUNT(*) FROM accounts").await, 1);
        assert!(ra.1 ^ rb.1, "exactly one of the two calls is the creator");

        drop(db);
        let _ = std::fs::remove_file(&path);
    }

    /// Distinct ids get distinct rows.
    #[tokio::test]
    async fn distinct_account_ids_get_distinct_rows() {
        let (db, path) = temp_db().await;

        upsert_account_by_id(&db, &[1u8; ACCOUNT_ID_LEN])
            .await
            .unwrap();
        upsert_account_by_id(&db, &[2u8; ACCOUNT_ID_LEN])
            .await
            .unwrap();

        assert_eq!(count(&db, "SELECT COUNT(*) FROM accounts").await, 2);

        drop(db);
        let _ = std::fs::remove_file(&path);
    }
}
