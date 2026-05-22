//! Account keying and resolution.
//!
//! An account is identified by
//! `account_key = HMAC-SHA256(pepper, enroll_nullifier)`. The raw
//! `enroll_nullifier` is **never stored** — only the peppered key — so a
//! database breach cannot be correlated back to a QES holder without the
//! server-side pepper. The derivation is deterministic, which is also what
//! makes `account_key` the "1 human = 1 account" Sybil-resistance anchor:
//! the same human always derives the same key.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use sqlx::SqlitePool;

use crate::error::ApiError;

type HmacSha256 = Hmac<Sha256>;

/// Length of an `account_key`, in bytes (the HMAC-SHA256 output size).
pub const ACCOUNT_KEY_LEN: usize = 32;

/// Derive the account primary key for an `enroll_nullifier`.
///
/// `account_key = HMAC-SHA256(pepper, enroll_nullifier)`. Deterministic —
/// the same `(pepper, enroll_nullifier)` always yields the same key — so it
/// doubles as the Sybil-resistance anchor. The raw `enroll_nullifier` is
/// never persisted; only this peppered key is.
pub fn account_key(pepper: &[u8], enroll_nullifier: &[u8]) -> [u8; ACCOUNT_KEY_LEN] {
    let mut mac =
        HmacSha256::new_from_slice(pepper).expect("HMAC-SHA256 accepts a key of any length");
    mac.update(enroll_nullifier);
    let out = mac.finalize().into_bytes();
    let mut key = [0u8; ACCOUNT_KEY_LEN];
    key.copy_from_slice(&out);
    key
}

/// Resolve the account for a verified `enroll_nullifier`, creating it on
/// first sight. Returns `(account_key, is_new)`.
///
/// Atomic: a single transaction with `INSERT ... ON CONFLICT DO NOTHING`.
/// Because `account_key` is deterministic, two concurrent first-time logins
/// for the same human derive the *same* key — one INSERT wins
/// (`is_new = true`), the other is a no-op (`is_new = false`), and the table
/// can never hold two rows for one human. Every call refreshes
/// `last_login_at`.
pub async fn resolve_account(
    db: &SqlitePool,
    pepper: &[u8],
    enroll_nullifier: &[u8],
) -> Result<([u8; ACCOUNT_KEY_LEN], bool), ApiError> {
    let key = account_key(pepper, enroll_nullifier);
    let mut tx = db.begin().await?;

    let claim = sqlx::query(
        "INSERT INTO accounts (account_key, created_at, last_login_at)
         VALUES (?, datetime('now'), datetime('now'))
         ON CONFLICT(account_key) DO NOTHING",
    )
    .bind(&key[..])
    .execute(&mut *tx)
    .await?;

    let is_new = claim.rows_affected() == 1;
    if !is_new {
        // Returning human — refresh the last-login timestamp.
        sqlx::query("UPDATE accounts SET last_login_at = datetime('now') WHERE account_key = ?")
            .bind(&key[..])
            .execute(&mut *tx)
            .await?;
    }

    tx.commit().await?;
    Ok((key, is_new))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    /// A fresh on-disk SQLite database in a temp file, returned with its
    /// path so the test can delete it afterwards.
    async fn temp_db() -> (SqlitePool, std::path::PathBuf) {
        let path =
            std::env::temp_dir().join(format!("siwq-acct-{}.db", crate::util::random_hex(8)));
        let url = format!("sqlite://{}", path.display());
        let db = db::connect(&url).await.expect("open temp db");
        (db, path)
    }

    async fn count(db: &SqlitePool, sql: &str) -> i64 {
        sqlx::query_scalar(sql).fetch_one(db).await.unwrap()
    }

    /// `account_key` is HMAC-SHA256 — pinned against RFC 4231 Test Case 1
    /// (key = 20 × 0x0b, data = "Hi There"), an independent published
    /// known-answer vector for HMAC-SHA-256.
    #[test]
    fn account_key_matches_rfc4231_hmac_sha256() {
        let key = account_key(&[0x0b; 20], b"Hi There");
        let expected =
            hex::decode("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
                .unwrap();
        assert_eq!(key.as_slice(), expected.as_slice());
    }

    /// The derivation is deterministic, and a different `enroll_nullifier`
    /// yields a different key.
    #[test]
    fn account_key_is_deterministic_and_separating() {
        let pepper = [0x2a; 32];
        assert_eq!(
            account_key(&pepper, &[1u8; 32]),
            account_key(&pepper, &[1u8; 32])
        );
        assert_ne!(
            account_key(&pepper, &[1u8; 32]),
            account_key(&pepper, &[2u8; 32])
        );
    }

    /// First `resolve_account` for an `enroll_nullifier` creates the row
    /// (`is_new = true`); a second resolves to the same key as a login
    /// (`is_new = false`); the table holds exactly one row.
    #[tokio::test]
    async fn resolve_account_is_idempotent_per_human() {
        let (db, path) = temp_db().await;
        let pepper = [0x2a; 32];
        let enroll = [0x42u8; 32];

        let (k1, new1) = resolve_account(&db, &pepper, &enroll).await.unwrap();
        assert!(new1, "first sight → a new account");

        let (k2, new2) = resolve_account(&db, &pepper, &enroll).await.unwrap();
        assert!(!new2, "second proof for the same human → a login");
        assert_eq!(k1, k2, "the same human resolves to the same account_key");

        assert_eq!(count(&db, "SELECT COUNT(*) FROM accounts").await, 1);

        drop(db);
        let _ = std::fs::remove_file(&path);
    }

    /// #20 — the concurrent first-enroll race. Two `resolve_account` calls
    /// for the SAME `enroll_nullifier`, fired concurrently, must yield
    /// exactly one `accounts` row, the same `account_key` from both, and
    /// exactly one `is_new = true`.
    #[tokio::test]
    async fn concurrent_first_enroll_creates_exactly_one_account() {
        let (db, path) = temp_db().await;
        let pepper = [0x2a; 32];
        let enroll = [0x99u8; 32];

        let task_a = {
            let db = db.clone();
            tokio::spawn(async move { resolve_account(&db, &pepper, &enroll).await })
        };
        let task_b = {
            let db = db.clone();
            tokio::spawn(async move { resolve_account(&db, &pepper, &enroll).await })
        };
        let ra = task_a.await.unwrap().unwrap();
        let rb = task_b.await.unwrap().unwrap();

        assert_eq!(ra.0, rb.0, "both calls resolve to the same account_key");
        assert_eq!(
            count(&db, "SELECT COUNT(*) FROM accounts").await,
            1,
            "a concurrent first-enroll race must create exactly one account"
        );
        assert!(
            ra.1 ^ rb.1,
            "exactly one of the two concurrent calls is the creator"
        );

        drop(db);
        let _ = std::fs::remove_file(&path);
    }

    /// Distinct humans (distinct `enroll_nullifier`s) get distinct accounts.
    #[tokio::test]
    async fn distinct_humans_get_distinct_accounts() {
        let (db, path) = temp_db().await;
        let pepper = [0x2a; 32];

        let (k1, _) = resolve_account(&db, &pepper, &[1u8; 32]).await.unwrap();
        let (k2, _) = resolve_account(&db, &pepper, &[2u8; 32]).await.unwrap();

        assert_ne!(k1, k2, "distinct humans → distinct account_keys");
        assert_eq!(count(&db, "SELECT COUNT(*) FROM accounts").await, 2);

        drop(db);
        let _ = std::fs::remove_file(&path);
    }
}
