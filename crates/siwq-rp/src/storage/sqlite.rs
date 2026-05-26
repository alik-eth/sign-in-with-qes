//! SQLite-backed Storage.

use super::*;
use crate::platform::Platform;
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteRow};
use sqlx::{Row, SqlitePool};

const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS bot_installs (
        install_id              INTEGER PRIMARY KEY AUTOINCREMENT,
        platform                TEXT NOT NULL,
        server_group_id         TEXT NOT NULL,
        oidc_client_id          TEXT NOT NULL,
        oidc_client_secret_json TEXT NOT NULL,
        redirect_uri            TEXT NOT NULL,
        action_config           TEXT NOT NULL,
        created_by_email        TEXT NOT NULL,
        created_at              INTEGER NOT NULL,
        UNIQUE (platform, server_group_id)
    )",
    "CREATE TABLE IF NOT EXISTS pending_verifications (
        state_token    TEXT PRIMARY KEY,
        install_id     INTEGER NOT NULL REFERENCES bot_installs(install_id),
        chat_user_id   TEXT NOT NULL,
        pkce_verifier  TEXT NOT NULL,
        oidc_nonce     TEXT NOT NULL,
        expires_at     INTEGER NOT NULL,
        consumed       INTEGER NOT NULL DEFAULT 0
    )",
    "CREATE TABLE IF NOT EXISTS verifications (
        install_id   INTEGER NOT NULL,
        chat_user_id TEXT NOT NULL,
        oidc_sub     TEXT NOT NULL,
        acr          TEXT NOT NULL,
        age_over_18  INTEGER,
        verified_at  INTEGER NOT NULL,
        PRIMARY KEY (install_id, chat_user_id)
    )",
];

pub struct SqliteStorage {
    pool: SqlitePool,
}

impl SqliteStorage {
    /// Open (creating if missing) a SQLite database at `path`.
    pub async fn open(path: &std::path::Path) -> Result<Self, StorageError> {
        let url = format!("sqlite://{}", path.display());
        let options = SqliteConnectOptions::from_str(&url)
            .map_err(|e| StorageError::Backend(e.to_string()))?
            .create_if_missing(true)
            .foreign_keys(true)
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(Duration::from_secs(5));
        // Mirrors apps/api/src/db.rs:159 — a single connection keeps the
        // SQLite writer serialized.
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let this = Self { pool };
        this.migrate().await?;
        Ok(this)
    }

    /// Open an in-memory SQLite database (single shared connection for the
    /// pool's lifetime).
    /// In-memory mode pins the pool to a single connection because each SQLite in-memory connection owns a private DB.
    pub async fn open_in_memory() -> Result<Self, StorageError> {
        let options = SqliteConnectOptions::new()
            .in_memory(true)
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let this = Self { pool };
        this.migrate().await?;
        Ok(this)
    }

    async fn migrate(&self) -> Result<(), StorageError> {
        for stmt in SCHEMA {
            sqlx::query(stmt)
                .execute(&self.pool)
                .await
                .map_err(|e| StorageError::Backend(e.to_string()))?;
        }
        Ok(())
    }
}

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn platform_from_str(s: &str) -> Result<Platform, StorageError> {
    match s {
        "telegram" => Ok(Platform::Telegram),
        "discord" => Ok(Platform::Discord),
        other => Err(StorageError::Backend(format!("unknown platform: {other}"))),
    }
}

fn row_to_install(row: SqliteRow) -> Result<Install, StorageError> {
    let install_id: i64 = row
        .try_get("install_id")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let platform: String = row
        .try_get("platform")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let server_group_id: String = row
        .try_get("server_group_id")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let oidc_client_id: String = row
        .try_get("oidc_client_id")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let secret_json: String = row
        .try_get("oidc_client_secret_json")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let redirect_uri: String = row
        .try_get("redirect_uri")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let action_config_json: String = row
        .try_get("action_config")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let created_by_email: String = row
        .try_get("created_by_email")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let created_at: i64 = row
        .try_get("created_at")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let oidc_client_secret: OidcClientSecret = serde_json::from_str(&secret_json)
        .map_err(|e| StorageError::Backend(format!("bad secret json: {e}")))?;
    Ok(Install {
        install_id: InstallId(install_id),
        platform: platform_from_str(&platform)?,
        server_group_id,
        oidc_client_id,
        oidc_client_secret,
        redirect_uri,
        action_config_json,
        created_by_email,
        created_at,
    })
}

fn row_to_pending(row: SqliteRow) -> Result<PendingVerification, StorageError> {
    let state_token: String = row
        .try_get("state_token")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let install_id: i64 = row
        .try_get("install_id")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let chat_user_id: String = row
        .try_get("chat_user_id")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let pkce_verifier: String = row
        .try_get("pkce_verifier")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let oidc_nonce: String = row
        .try_get("oidc_nonce")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let expires_at: i64 = row
        .try_get("expires_at")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let consumed: i64 = row
        .try_get("consumed")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    Ok(PendingVerification {
        state_token,
        install_id: InstallId(install_id),
        chat_user_id,
        pkce_verifier,
        oidc_nonce,
        expires_at,
        consumed: consumed != 0,
    })
}

fn row_to_verification(row: SqliteRow) -> Result<Verification, StorageError> {
    let install_id: i64 = row
        .try_get("install_id")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let chat_user_id: String = row
        .try_get("chat_user_id")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let oidc_sub: String = row
        .try_get("oidc_sub")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let acr: String = row
        .try_get("acr")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let age_over_18: Option<i64> = row
        .try_get("age_over_18")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let verified_at: i64 = row
        .try_get("verified_at")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    Ok(Verification {
        install_id: InstallId(install_id),
        chat_user_id,
        oidc_sub,
        acr,
        age_over_18: age_over_18.map(|n| n != 0),
        verified_at,
    })
}

#[async_trait::async_trait]
impl Storage for SqliteStorage {
    async fn upsert_install(&self, spec: InstallSpec) -> Result<InstallId, StorageError> {
        let secret_json = serde_json::to_string(&spec.oidc_client_secret)
            .map_err(|e| StorageError::Backend(format!("encode secret: {e}")))?;
        let now = now_epoch();
        let row = sqlx::query(
            "INSERT INTO bot_installs (
                platform, server_group_id, oidc_client_id, oidc_client_secret_json,
                redirect_uri, action_config, created_by_email, created_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(platform, server_group_id) DO UPDATE SET
                oidc_client_id          = excluded.oidc_client_id,
                oidc_client_secret_json = excluded.oidc_client_secret_json,
                redirect_uri            = excluded.redirect_uri,
                action_config           = excluded.action_config,
                created_by_email        = excluded.created_by_email
             RETURNING install_id",
        )
        .bind(spec.platform.as_str())
        .bind(&spec.server_group_id)
        .bind(&spec.oidc_client_id)
        .bind(&secret_json)
        .bind(&spec.redirect_uri)
        .bind(&spec.action_config_json)
        .bind(&spec.created_by_email)
        .bind(now)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| StorageError::Backend(e.to_string()))?;
        let id: i64 = row
            .try_get("install_id")
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        Ok(InstallId(id))
    }

    async fn get_install_by_id(&self, id: InstallId) -> Result<Option<Install>, StorageError> {
        let row = sqlx::query("SELECT * FROM bot_installs WHERE install_id = ?")
            .bind(id.0)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        row.map(row_to_install).transpose()
    }

    async fn get_install(
        &self,
        p: Platform,
        g: &str,
    ) -> Result<Option<Install>, StorageError> {
        let row = sqlx::query(
            "SELECT * FROM bot_installs WHERE platform = ? AND server_group_id = ?",
        )
        .bind(p.as_str())
        .bind(g)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| StorageError::Backend(e.to_string()))?;
        row.map(row_to_install).transpose()
    }

    async fn insert_pending(&self, p: PendingVerification) -> Result<(), StorageError> {
        let res = sqlx::query(
            "INSERT INTO pending_verifications (
                state_token, install_id, chat_user_id, pkce_verifier,
                oidc_nonce, expires_at, consumed
             ) VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&p.state_token)
        .bind(p.install_id.0)
        .bind(&p.chat_user_id)
        .bind(&p.pkce_verifier)
        .bind(&p.oidc_nonce)
        .bind(p.expires_at)
        .bind(if p.consumed { 1i64 } else { 0i64 })
        .execute(&self.pool)
        .await;
        match res {
            Ok(_) => Ok(()),
            Err(sqlx::Error::Database(db_err)) => {
                // SQLITE_CONSTRAINT_PRIMARYKEY = 1555, SQLITE_CONSTRAINT_UNIQUE = 2067.
                // Either may surface depending on sqlx/sqlite version; both mean
                // "duplicate key" semantically for the state_token PK.
                match db_err.code().as_deref() {
                    Some("1555") | Some("2067") => {
                        Err(StorageError::Conflict("state_token already exists".to_string()))
                    }
                    _ => Err(StorageError::Backend(db_err.to_string())),
                }
            }
            Err(e) => Err(StorageError::Backend(e.to_string())),
        }
    }

    async fn consume_pending(
        &self,
        t: &str,
    ) -> Result<Option<PendingVerification>, StorageError> {
        let now = now_epoch();
        // Atomic single-statement consume: only flips and returns the row if
        // it is currently unconsumed *and* not expired.
        let row = sqlx::query(
            "UPDATE pending_verifications
             SET consumed = 1
             WHERE state_token = ?
               AND consumed = 0
               AND expires_at > ?
             RETURNING *",
        )
        .bind(t)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| StorageError::Backend(e.to_string()))?;
        row.map(row_to_pending).transpose()
    }

    async fn upsert_verification(&self, v: Verification) -> Result<(), StorageError> {
        let age_bind: Option<i64> = v.age_over_18.map(|b| if b { 1 } else { 0 });
        sqlx::query(
            "INSERT INTO verifications (
                install_id, chat_user_id, oidc_sub, acr, age_over_18, verified_at
             ) VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT(install_id, chat_user_id) DO UPDATE SET
                oidc_sub    = excluded.oidc_sub,
                acr         = excluded.acr,
                age_over_18 = excluded.age_over_18,
                verified_at = excluded.verified_at",
        )
        .bind(v.install_id.0)
        .bind(&v.chat_user_id)
        .bind(&v.oidc_sub)
        .bind(&v.acr)
        .bind(age_bind)
        .bind(v.verified_at)
        .execute(&self.pool)
        .await
        .map_err(|e| StorageError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn get_verification(
        &self,
        i: InstallId,
        u: &str,
    ) -> Result<Option<Verification>, StorageError> {
        let row = sqlx::query(
            "SELECT * FROM verifications WHERE install_id = ? AND chat_user_id = ?",
        )
        .bind(i.0)
        .bind(u)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| StorageError::Backend(e.to_string()))?;
        row.map(row_to_verification).transpose()
    }

    async fn delete_verification(&self, i: InstallId, u: &str) -> Result<(), StorageError> {
        sqlx::query("DELETE FROM verifications WHERE install_id = ? AND chat_user_id = ?")
            .bind(i.0)
            .bind(u)
            .execute(&self.pool)
            .await
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_spec() -> InstallSpec {
        InstallSpec {
            platform: Platform::Telegram,
            server_group_id: "-1001234".into(),
            oidc_client_id: "client-1".into(),
            oidc_client_secret: OidcClientSecret {
                nonce_b64: "AAAAAAAAAAAAAAAA".into(),
                ciphertext_b64: "BBBB".into(),
            },
            redirect_uri: "https://bots.example/telegram/1/callback".into(),
            action_config_json: r#"{"action":"unrestrict"}"#.into(),
            created_by_email: "ops@example".into(),
        }
    }

    #[tokio::test]
    async fn install_round_trip_keyed_by_platform_and_group() {
        let s = SqliteStorage::open_in_memory().await.unwrap();
        let id = s.upsert_install(fixture_spec()).await.unwrap();
        let by_id = s.get_install_by_id(id).await.unwrap().unwrap();
        let by_key = s
            .get_install(Platform::Telegram, "-1001234")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(by_id.install_id, by_key.install_id);
        assert_eq!(by_key.oidc_client_id, "client-1");
    }

    #[tokio::test]
    async fn upsert_install_replaces_on_conflict() {
        let s = SqliteStorage::open_in_memory().await.unwrap();
        let id1 = s.upsert_install(fixture_spec()).await.unwrap();
        let mut spec2 = fixture_spec();
        spec2.oidc_client_id = "client-2".into();
        let id2 = s.upsert_install(spec2).await.unwrap();
        assert_eq!(id1, id2);
        assert_eq!(
            s.get_install_by_id(id1).await.unwrap().unwrap().oidc_client_id,
            "client-2"
        );
    }

    #[tokio::test]
    async fn pending_consume_is_single_use() {
        let s = SqliteStorage::open_in_memory().await.unwrap();
        let install_id = s.upsert_install(fixture_spec()).await.unwrap();
        let p = PendingVerification {
            state_token: "tok-1".into(),
            install_id,
            chat_user_id: "user-1".into(),
            pkce_verifier: "v".into(),
            oidc_nonce: "n".into(),
            expires_at: i64::MAX,
            consumed: false,
        };
        s.insert_pending(p).await.unwrap();
        let first = s.consume_pending("tok-1").await.unwrap();
        let second = s.consume_pending("tok-1").await.unwrap();
        assert!(first.is_some());
        assert!(second.is_none(), "second consume must return None");
    }

    #[tokio::test]
    async fn consume_pending_returns_none_when_expired() {
        let s = SqliteStorage::open_in_memory().await.unwrap();
        let install_id = s.upsert_install(fixture_spec()).await.unwrap();
        let p = PendingVerification {
            state_token: "tok-exp".into(),
            install_id,
            chat_user_id: "user-1".into(),
            pkce_verifier: "v".into(),
            oidc_nonce: "n".into(),
            expires_at: 0,
            consumed: false,
        };
        s.insert_pending(p).await.unwrap();
        assert!(s.consume_pending("tok-exp").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn insert_pending_duplicate_state_token_returns_conflict() {
        let s = SqliteStorage::open_in_memory().await.unwrap();
        let install_id = s.upsert_install(fixture_spec()).await.unwrap();
        let p = PendingVerification {
            state_token: "dup".into(),
            install_id,
            chat_user_id: "u".into(),
            pkce_verifier: "v".into(),
            oidc_nonce: "n".into(),
            expires_at: i64::MAX,
            consumed: false,
        };
        s.insert_pending(p.clone()).await.unwrap();
        let result = s.insert_pending(p).await;
        assert!(
            matches!(result, Err(StorageError::Conflict(_))),
            "expected Conflict, got {result:?}"
        );
    }

    #[tokio::test]
    async fn verification_upsert_and_delete() {
        let s = SqliteStorage::open_in_memory().await.unwrap();
        let install_id = s.upsert_install(fixture_spec()).await.unwrap();
        let v = Verification {
            install_id,
            chat_user_id: "user-1".into(),
            oidc_sub: "sub-abc".into(),
            acr: "eidas-qes".into(),
            age_over_18: Some(true),
            verified_at: 1_700_000_000,
        };
        s.upsert_verification(v).await.unwrap();
        let got = s
            .get_verification(install_id, "user-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.oidc_sub, "sub-abc");
        assert_eq!(got.age_over_18, Some(true));
        s.delete_verification(install_id, "user-1").await.unwrap();
        assert!(s.get_verification(install_id, "user-1").await.unwrap().is_none());
    }
}
