//! SQLite connection pool and schema migration.
//!
//! The schema is the **enrollment registry**. Its keystone is the
//! `enrollments` table: `enroll_nullifier` is the PRIMARY KEY, which is
//! what enforces "1 human = 1 account" — a second distinct account can
//! never claim a nullifier that already exists.

use std::str::FromStr;
use std::time::Duration;

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::SqlitePool;

/// Schema statements, applied in order at startup (idempotent).
const MIGRATIONS: &[&str] = &[
    // Issued, single-use authentication challenges.
    "CREATE TABLE IF NOT EXISTS challenges (
        id           TEXT    PRIMARY KEY,
        nonce        BLOB    NOT NULL,
        context      TEXT    NOT NULL,
        context_hash BLOB    NOT NULL,
        created_at   INTEGER NOT NULL,
        expires_at   INTEGER NOT NULL,
        consumed     INTEGER NOT NULL DEFAULT 0
    )",
    // One row per human account.
    "CREATE TABLE IF NOT EXISTS accounts (
        id            TEXT    PRIMARY KEY,
        created_at    INTEGER NOT NULL,
        last_login_at INTEGER NOT NULL
    )",
    // The Sybil-resistance ledger: enroll_nullifier (PRIMARY KEY) -> account.
    // `issuer_pk` is the SEC1 issuer/root key emitted by the v15 circuit
    // (an audit record of which QTSP issued this human's signer cert).
    "CREATE TABLE IF NOT EXISTS enrollments (
        enroll_nullifier BLOB PRIMARY KEY,
        account_id       TEXT NOT NULL REFERENCES accounts(id),
        issuer_pk        BLOB NOT NULL,
        enrolled_at      INTEGER NOT NULL
    )",
    // Opaque session tokens issued on a successful verification.
    "CREATE TABLE IF NOT EXISTS sessions (
        token      TEXT    PRIMARY KEY,
        account_id TEXT    NOT NULL REFERENCES accounts(id),
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_sessions_account ON sessions(account_id)",
];

/// Open (creating if missing) the SQLite database and apply migrations.
pub async fn connect(database_url: &str) -> anyhow::Result<SqlitePool> {
    let options = SqliteConnectOptions::from_str(database_url)?
        .create_if_missing(true)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));

    // A single connection keeps the SQLite writer serialized (and keeps an
    // in-memory test database alive for the pool's lifetime).
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await?;

    migrate(&pool).await?;
    Ok(pool)
}

async fn migrate(pool: &SqlitePool) -> anyhow::Result<()> {
    for stmt in MIGRATIONS {
        sqlx::query(stmt).execute(pool).await?;
    }
    Ok(())
}
