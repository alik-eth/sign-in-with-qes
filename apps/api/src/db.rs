//! SQLite connection pool and schema migration.
//!
//! The schema backs the OpenID Connect provider. `accounts` is keyed on
//! `account_id` — a 256-bit random identifier emitted by the FHE
//! ciphernode committee — which enforces "1 human = 1 account" without
//! the IdP ever seeing tax-ID-derived material at rest. `relying_parties`,
//! per-RP `pairwise` subjects, single-use `authorization_codes`, and
//! `access_tokens` complete the OIDC data model.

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
///
/// 2b extends the model — five new tables plus four `relying_parties`
/// columns. Because `CREATE TABLE IF NOT EXISTS` cannot add columns to an
/// already-existing table, 2a→2b is likewise a hard fork: a stale 2a
/// database file must be **deleted**, not migrated.
///
/// 3a adds the `relying_parties.mode` column — for the same reason, 2b→3a
/// is a hard fork too: a stale 2b database file must be **deleted**.
///
/// 3b adds the `relying_parties.require_adulthood` column (the Proof of
/// Adulthood per-client toggle) and the `challenges.reference_date` column
/// (the per-login pinned date, NULL for a non-adulthood challenge). For the
/// same reason, 3a→3b is a hard fork too: a stale 3a database file must be
/// **deleted**, not migrated.
///
/// v2 drops the `relying_parties.mode` column (3a deletion) and
/// `relying_parties.require_adulthood` column (3b deletion — adulthood
/// re-enters on top of v2 in a later spec). The `accounts` table is
/// re-keyed from `account_key BLOB` (peppered HMAC) onto `account_id BLOB`
/// (committee-emitted, 256-bit random); `pairwise` and `consents` follow.
/// `challenges.reference_date` is dropped (adult deletion). For the same
/// reason as every prior schema change, 3b→v2 is a hard fork: a stale 3b
/// database file must be **deleted**, not migrated.
const MIGRATIONS: &[&str] = &[
    // Issued, single-use authentication challenges. The QES proof inside
    // the OIDC `/authorize` flow still binds a fresh nonce + context.
    "CREATE TABLE IF NOT EXISTS challenges (
        id              TEXT    PRIMARY KEY,
        nonce           BLOB    NOT NULL,
        context         TEXT    NOT NULL,
        context_hash    BLOB    NOT NULL,
        created_at      INTEGER NOT NULL,
        expires_at      INTEGER NOT NULL,
        consumed        INTEGER NOT NULL DEFAULT 0
    )",
    // Registered OIDC relying parties. `redirect_uris` is a JSON array of
    // exact-match URIs; `client_secret` NULL ⇒ a public (PKCE-only) client.
    // 2b: an RP is self-registered by an operator and starts `pending` —
    // only an `approved` RP may run the `/authorize` flow. v2 collapsed
    // the per-RP `mode` enum and the Proof-of-Adulthood toggle — every RP
    // runs the single v17 verification path.
    "CREATE TABLE IF NOT EXISTS relying_parties (
        client_id         TEXT    PRIMARY KEY,
        client_name       TEXT    NOT NULL,
        redirect_uris     TEXT    NOT NULL,
        client_secret     TEXT,
        created_at        TEXT    NOT NULL,
        status            TEXT    NOT NULL DEFAULT 'pending',   -- pending | approved | rejected
        operator_email    TEXT,
        logo_uri          TEXT,
        rejection_reason  TEXT
    )",
    // One row per human. `account_id` is a 256-bit identifier emitted by
    // the FHE ciphernode committee — the IdP never derives it and never
    // sees tax-ID-derived material. The "1 human = 1 account"
    // Sybil-resistance keystone now lives in the committee's FHE-domain
    // uniqueness check; the IdP simply stores whatever id the committee
    // returns.
    "CREATE TABLE IF NOT EXISTS accounts (
        account_id    BLOB PRIMARY KEY,
        created_at    TEXT NOT NULL,
        last_login_at TEXT NOT NULL
    )",
    // The pairwise pseudonym: a stable, committee-re-blinded `sub` per
    // (account, RP), so no two relying parties can correlate the same
    // human.
    "CREATE TABLE IF NOT EXISTS pairwise (
        account_id   BLOB NOT NULL,
        client_id    TEXT NOT NULL,
        pairwise_sub TEXT NOT NULL,
        created_at   TEXT NOT NULL,
        PRIMARY KEY (account_id, client_id)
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
    // 2b — RP onboarding + consent.
    //
    // Dashboard operators. Open sign-up — any email may register; it is
    // client *approval*, not operator sign-up, that is gated.
    "CREATE TABLE IF NOT EXISTS rp_operators (
        email      TEXT PRIMARY KEY,
        created_at TEXT NOT NULL
    )",
    // Single-use operator sign-in magic links (random 256-bit base64url).
    "CREATE TABLE IF NOT EXISTS magic_links (
        token      TEXT PRIMARY KEY,
        email      TEXT    NOT NULL,
        expires_at TEXT    NOT NULL,
        consumed   INTEGER NOT NULL DEFAULT 0
    )",
    // Operator dashboard sessions (random 256-bit base64url id).
    "CREATE TABLE IF NOT EXISTS operator_sessions (
        session_id TEXT PRIMARY KEY,
        email      TEXT NOT NULL,
        expires_at TEXT NOT NULL
    )",
    // Short-lived single-use tickets stashing a verified authorization
    // context across the first-time consent screen (random 256-bit
    // base64url ticket).
    "CREATE TABLE IF NOT EXISTS consent_tickets (
        ticket         TEXT PRIMARY KEY,
        account_id     BLOB    NOT NULL,
        client_id      TEXT    NOT NULL,
        redirect_uri   TEXT    NOT NULL,
        state          TEXT,
        nonce          TEXT,
        code_challenge TEXT    NOT NULL,
        expires_at     TEXT    NOT NULL,
        consumed       INTEGER NOT NULL DEFAULT 0
    )",
    // Remembered user consent — one row per (human, RP) once granted, so a
    // returning user skips the consent screen.
    "CREATE TABLE IF NOT EXISTS consents (
        account_id BLOB NOT NULL,
        client_id  TEXT NOT NULL,
        granted_at TEXT NOT NULL,
        PRIMARY KEY (account_id, client_id)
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
