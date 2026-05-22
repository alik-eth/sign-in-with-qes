//! SQLite connection pool and schema migration.
//!
//! The schema backs the OpenID Connect provider. `accounts` is keyed on
//! `account_key = HMAC-SHA256(pepper, enroll_nullifier)` — the raw
//! `enroll_nullifier` is never stored — and that key still enforces
//! "1 human = 1 account". `relying_parties`, per-RP `pairwise` subjects,
//! single-use `authorization_codes`, and `access_tokens` complete the
//! OIDC data model.

use std::str::FromStr;
use std::time::Duration;

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::SqlitePool;

/// Schema statements, applied in order at startup (idempotent).
///
/// 2a replaced the v16 `enrollments` / id-keyed `accounts` / `sessions`
/// tables with the OIDC data model below. v16→2a is a hard fork — there is
/// no production data, so a stale pre-2a database file must be **deleted**,
/// not migrated.
const MIGRATIONS: &[&str] = &[
    // Issued, single-use authentication challenges. The QES proof inside
    // the OIDC `/authorize` flow still binds a fresh nonce + context.
    "CREATE TABLE IF NOT EXISTS challenges (
        id           TEXT    PRIMARY KEY,
        nonce        BLOB    NOT NULL,
        context      TEXT    NOT NULL,
        context_hash BLOB    NOT NULL,
        created_at   INTEGER NOT NULL,
        expires_at   INTEGER NOT NULL,
        consumed     INTEGER NOT NULL DEFAULT 0
    )",
    // Registered OIDC relying parties. `redirect_uris` is a JSON array of
    // exact-match URIs; `client_secret` NULL ⇒ a public (PKCE-only) client.
    "CREATE TABLE IF NOT EXISTS relying_parties (
        client_id     TEXT PRIMARY KEY,
        client_name   TEXT NOT NULL,
        redirect_uris TEXT NOT NULL,
        client_secret TEXT,
        created_at    TEXT NOT NULL
    )",
    // One row per human. `account_key` = HMAC-SHA256(pepper, enroll_nullifier)
    // — the raw enroll_nullifier is never stored. The "1 human = 1 account"
    // Sybil-resistance keystone.
    "CREATE TABLE IF NOT EXISTS accounts (
        account_key   BLOB PRIMARY KEY,
        created_at    TEXT NOT NULL,
        last_login_at TEXT NOT NULL
    )",
    // The pairwise pseudonym: a stable, random `sub` per (account, RP), so
    // no two relying parties can correlate the same human.
    "CREATE TABLE IF NOT EXISTS pairwise (
        account_key  BLOB NOT NULL,
        client_id    TEXT NOT NULL,
        pairwise_sub TEXT NOT NULL,
        created_at   TEXT NOT NULL,
        PRIMARY KEY (account_key, client_id)
    )",
    // Single-use OIDC authorization codes, bound to the PKCE S256 challenge.
    "CREATE TABLE IF NOT EXISTS authorization_codes (
        code           TEXT PRIMARY KEY,
        client_id      TEXT NOT NULL,
        pairwise_sub   TEXT NOT NULL,
        nonce          TEXT,
        code_challenge TEXT NOT NULL,
        expires_at     TEXT NOT NULL,
        consumed       INTEGER NOT NULL DEFAULT 0
    )",
    // Opaque OIDC access tokens — the `/userinfo` bearer credential.
    "CREATE TABLE IF NOT EXISTS access_tokens (
        token        TEXT PRIMARY KEY,
        pairwise_sub TEXT NOT NULL,
        expires_at   TEXT NOT NULL
    )",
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
