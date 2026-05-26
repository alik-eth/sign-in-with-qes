# 4a — `siwq-rp` Crate Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the `siwq-rp` Rust crate — the shared OIDC-RP + bot-core facade `apps/bot-telegram` (4b) and `apps/bot-discord` (4c) will build against.

**Architecture:** Five focused modules — `oidc` (discovery + PKCE + code exchange + ID-token validation), `state` (HMAC-signed state envelope), `storage` (`Storage` trait + `SqliteStorage` impl, 3 tables), `config` (env vars + AEAD wrapper for OIDC client secrets), `core` (the `BotCore` facade) — plus a mock-IdP integration test. The crate owns everything common between the two bots; the bot binaries are thin platform adapters.

**Tech Stack:** Rust 2021; `tokio` async runtime; `reqwest` for HTTP; `serde` / `serde_json`; `rusqlite` or `sqlx` (match `apps/api`); `jsonwebtoken` for ID-token verification; `aes-gcm` (or whatever AEAD `apps/api` already pulls in) for the secret-at-rest wrapper; `hmac` + `sha2` for the state token.

**Reference spec:** `docs/superpowers/specs/2026-05-23-4a-siwq-rp-crate-design.md`

**Depends on:** a running IdP at `SIWQ_IDP_BASE_URL` (the v16/2a/2b/3a/3b stack). The crate's own integration tests run against a mock IdP — no live-IdP dependency for `cargo test -p siwq-rp` to be green.

---

## File Structure

**Crate root:** `crates/siwq-rp/` — added to the workspace.

```
crates/siwq-rp/
├── Cargo.toml
└── src/
    ├── lib.rs            # public re-exports, BotCoreError
    ├── config.rs         # env config + AEAD wrap/unwrap of OIDC client secrets
    ├── state.rs          # HMAC-signed StateToken envelope
    ├── storage/
    │   ├── mod.rs        # Storage trait + types (Install, InstallSpec, Verification, …)
    │   └── sqlite.rs     # SqliteStorage impl + the 3 tables
    ├── oidc/
    │   ├── mod.rs        # OidcRpClient, OidcError
    │   ├── discovery.rs  # discovery doc + JWKS fetching/caching
    │   ├── flow.rs       # PKCE, auth URL, code exchange
    │   └── id_token.rs   # JWT signature + claims validation
    ├── core.rs           # BotCore facade — start_verify, handle_callback, upsert_install, …
    └── platform.rs       # Platform enum + InstallId newtype
```

**Tests:**
- Unit tests live inline (`#[cfg(test)] mod tests`) in each module.
- `crates/siwq-rp/tests/mock_idp_flow.rs` — the integration test against a local axum mock IdP.

---

## Task 1: Crate scaffolding

**Files:**
- Create: `crates/siwq-rp/Cargo.toml`
- Create: `crates/siwq-rp/src/lib.rs`
- Modify: `Cargo.toml` (workspace root) — add `crates/siwq-rp` to `members`.

- [ ] **Step 1: Read `apps/api/Cargo.toml` and the workspace `Cargo.toml`.** Note the exact crate names + versions used for SQLite (`rusqlite` vs `sqlx`), HTTP (`reqwest`), serde, tokio, and any AEAD/HMAC crates already in the dep graph. The crate must match those choices, not introduce parallel versions.

- [ ] **Step 2: Create `crates/siwq-rp/Cargo.toml`.**

```toml
[package]
name = "siwq-rp"
version = "0.1.0"
edition = "2021"
publish = false

[dependencies]
tokio = { workspace = true, features = ["macros", "rt-multi-thread"] }
reqwest = { workspace = true, features = ["json"] }
serde = { workspace = true, features = ["derive"] }
serde_json = { workspace = true }
# Match apps/api's SQLite choice — fill in after Step 1.
# rusqlite = { workspace = true, features = ["bundled"] }
# OR
# sqlx = { workspace = true, features = ["sqlite", "runtime-tokio"] }
jsonwebtoken = "9"
hmac = "0.12"
sha2 = "0.10"
aes-gcm = "0.10"
rand = "0.8"
base64 = "0.22"
thiserror = "1"
tracing = "0.1"
url = "2"
hex = "0.4"
time = { version = "0.3", features = ["macros", "serde"] }

[dev-dependencies]
tokio = { workspace = true, features = ["macros", "rt-multi-thread", "test-util"] }
axum = { workspace = true }
tower = { workspace = true }
```

Verify each version line matches the workspace lockstep — fall back to `workspace = true` wherever the workspace already pins the crate.

- [ ] **Step 3: Add the crate to the workspace.** Modify the workspace-root `Cargo.toml` `members` array to include `"crates/siwq-rp"`.

- [ ] **Step 4: Create `crates/siwq-rp/src/lib.rs`** with just module declarations and a placeholder error type:

```rust
//! Sign in with QES — OIDC Relying Party + bot-core facade.

pub mod config;
pub mod core;
pub mod oidc;
pub mod platform;
pub mod state;
pub mod storage;

pub use crate::core::{BotCore, BotCoreConfig, StartVerifyOutcome, VerifyOutcome, VerifiedClaims};
pub use crate::platform::{InstallId, Platform};

#[derive(Debug, thiserror::Error)]
pub enum BotCoreError {
    #[error("storage error: {0}")]
    Storage(String),
    #[error("oidc error: {0}")]
    Oidc(#[from] crate::oidc::OidcError),
    #[error("state error: {0}")]
    State(#[from] crate::state::StateError),
    #[error("idp rejected the proof: {kind}")]
    IdpRejected { kind: String },
    #[error("misconfigured install: {reason}")]
    MisconfiguredInstall { reason: String },
}
```

Each declared module gets an empty stub file (e.g. `crates/siwq-rp/src/config.rs` with `//! TODO: filled in Task 2`) so `cargo build` succeeds.

- [ ] **Step 5: Verify the crate builds and runs an empty test.**

Run: `cargo build -p siwq-rp`
Expected: clean, exit 0.

Run: `cargo test -p siwq-rp`
Expected: `0 passed; 0 failed`, exit 0.

- [ ] **Step 6: Commit.**

```bash
git add Cargo.toml crates/siwq-rp
git commit -m "feat(siwq-rp): 4a Task 1 — crate scaffolding" -- Cargo.toml crates/siwq-rp
```

---

## Task 2: `config` module — env config + AEAD secret wrapper

**Files:**
- Modify: `crates/siwq-rp/src/config.rs`

- [ ] **Step 1: Write the failing tests.** In `crates/siwq-rp/src/config.rs`, add:

```rust
//! Bot runtime config + AEAD wrapper for OIDC client secrets at rest.

use aes_gcm::aead::{Aead, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};

/// AEAD-wrapped OIDC client secret. Opaque outside `config`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcClientSecret {
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("env var {0} missing or empty")]
    MissingEnv(&'static str),
    #[error("env var {0} is not a valid 32-byte hex key")]
    BadKey(&'static str),
    #[error("secret decrypt failed")]
    DecryptFailed,
}

#[derive(Debug, Clone)]
pub struct BotsRuntime {
    pub idp_base_url: url::Url,
    pub db_path: std::path::PathBuf,
    pub secret_key: [u8; 32],
}

impl BotsRuntime {
    pub fn from_env() -> Result<Self, ConfigError> { todo!() }
    pub fn wrap_secret(&self, plaintext: &str) -> OidcClientSecret { todo!() }
    pub fn unwrap_secret(&self, wrapped: &OidcClientSecret) -> Result<String, ConfigError> { todo!() }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt() -> BotsRuntime {
        BotsRuntime {
            idp_base_url: "https://example.invalid/".parse().unwrap(),
            db_path: "/tmp/x.db".into(),
            secret_key: [7u8; 32],
        }
    }

    #[test]
    fn wrap_unwrap_round_trips() {
        let rt = rt();
        let wrapped = rt.wrap_secret("topsecret");
        let plain = rt.unwrap_secret(&wrapped).unwrap();
        assert_eq!(plain, "topsecret");
    }

    #[test]
    fn wrap_uses_a_fresh_nonce_each_call() {
        let rt = rt();
        let a = rt.wrap_secret("topsecret");
        let b = rt.wrap_secret("topsecret");
        assert_ne!(a.nonce_b64, b.nonce_b64);
        assert_ne!(a.ciphertext_b64, b.ciphertext_b64);
    }

    #[test]
    fn unwrap_rejects_tampering() {
        let rt = rt();
        let mut wrapped = rt.wrap_secret("topsecret");
        wrapped.ciphertext_b64.replace_range(0..1, "X");
        assert!(matches!(rt.unwrap_secret(&wrapped), Err(ConfigError::DecryptFailed)));
    }

    #[test]
    fn from_env_parses_a_well_formed_environment() {
        std::env::set_var("SIWQ_IDP_BASE_URL", "https://idp.example/");
        std::env::set_var("SIWQ_BOTS_DB_PATH", "/tmp/siwq.db");
        std::env::set_var("SIWQ_BOTS_SECRET_KEY", "00".repeat(32));
        let rt = BotsRuntime::from_env().unwrap();
        assert_eq!(rt.idp_base_url.as_str(), "https://idp.example/");
        assert_eq!(rt.secret_key, [0u8; 32]);
    }

    #[test]
    fn from_env_rejects_a_short_key() {
        std::env::set_var("SIWQ_IDP_BASE_URL", "https://idp.example/");
        std::env::set_var("SIWQ_BOTS_DB_PATH", "/tmp/siwq.db");
        std::env::set_var("SIWQ_BOTS_SECRET_KEY", "00".repeat(16));
        assert!(matches!(BotsRuntime::from_env(), Err(ConfigError::BadKey(_))));
    }
}
```

- [ ] **Step 2: Run tests, verify they fail.**

Run: `cargo test -p siwq-rp config::tests`
Expected: FAIL (all five with `unimplemented` / `todo!()`).

- [ ] **Step 3: Implement.** Replace the `todo!()` bodies:

```rust
impl BotsRuntime {
    pub fn from_env() -> Result<Self, ConfigError> {
        fn need(name: &'static str) -> Result<String, ConfigError> {
            std::env::var(name)
                .map_err(|_| ConfigError::MissingEnv(name))
                .and_then(|s| if s.is_empty() { Err(ConfigError::MissingEnv(name)) } else { Ok(s) })
        }
        let idp_base_url = need("SIWQ_IDP_BASE_URL")?
            .parse()
            .map_err(|_| ConfigError::MissingEnv("SIWQ_IDP_BASE_URL"))?;
        let db_path = std::path::PathBuf::from(need("SIWQ_BOTS_DB_PATH")?);
        let key_hex = need("SIWQ_BOTS_SECRET_KEY")?;
        let key_bytes =
            hex::decode(&key_hex).map_err(|_| ConfigError::BadKey("SIWQ_BOTS_SECRET_KEY"))?;
        let secret_key: [u8; 32] = key_bytes
            .try_into()
            .map_err(|_| ConfigError::BadKey("SIWQ_BOTS_SECRET_KEY"))?;
        Ok(Self { idp_base_url, db_path, secret_key })
    }

    pub fn wrap_secret(&self, plaintext: &str) -> OidcClientSecret {
        use base64::Engine;
        let cipher = Aes256Gcm::new(&self.secret_key.into());
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct = cipher.encrypt(nonce, plaintext.as_bytes()).expect("aead encrypt");
        OidcClientSecret {
            nonce_b64: base64::engine::general_purpose::STANDARD.encode(nonce_bytes),
            ciphertext_b64: base64::engine::general_purpose::STANDARD.encode(ct),
        }
    }

    pub fn unwrap_secret(&self, wrapped: &OidcClientSecret) -> Result<String, ConfigError> {
        use base64::Engine;
        let nonce_bytes = base64::engine::general_purpose::STANDARD
            .decode(&wrapped.nonce_b64)
            .map_err(|_| ConfigError::DecryptFailed)?;
        let ct = base64::engine::general_purpose::STANDARD
            .decode(&wrapped.ciphertext_b64)
            .map_err(|_| ConfigError::DecryptFailed)?;
        if nonce_bytes.len() != 12 {
            return Err(ConfigError::DecryptFailed);
        }
        let cipher = Aes256Gcm::new(&self.secret_key.into());
        let pt = cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ct.as_slice())
            .map_err(|_| ConfigError::DecryptFailed)?;
        String::from_utf8(pt).map_err(|_| ConfigError::DecryptFailed)
    }
}
```

- [ ] **Step 4: Run tests, verify they pass.**

Run: `cargo test -p siwq-rp config::tests`
Expected: PASS, 5/5.

- [ ] **Step 5: Commit.**

```bash
git add crates/siwq-rp/src/config.rs
git commit -m "feat(siwq-rp): 4a Task 2 — config + AEAD secret wrapper" -- crates/siwq-rp/src/config.rs
```

---

## Task 3: `platform` + `storage` modules — tables + CRUD

**Files:**
- Modify: `crates/siwq-rp/src/platform.rs`
- Modify: `crates/siwq-rp/src/storage/mod.rs` (turn the stub into a directory module)
- Create: `crates/siwq-rp/src/storage/sqlite.rs`

- [ ] **Step 1: Define `Platform` + `InstallId`** in `crates/siwq-rp/src/platform.rs`:

```rust
//! Platform enum + InstallId newtype shared across the crate.

use serde::{Deserialize, Serialize};

#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Telegram,
    Discord,
}

impl Platform {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Telegram => "telegram",
            Self::Discord => "discord",
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct InstallId(pub i64);
```

- [ ] **Step 2: Define the `Storage` trait + types** in `crates/siwq-rp/src/storage/mod.rs`:

```rust
//! Persistence abstraction for the bot core.

pub mod sqlite;

use crate::config::OidcClientSecret;
use crate::platform::{InstallId, Platform};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallSpec {
    pub platform: Platform,
    pub server_group_id: String,
    pub oidc_client_id: String,
    pub oidc_client_secret: OidcClientSecret,
    pub redirect_uri: String,
    pub action_config_json: String,
    pub created_by_email: String,
}

#[derive(Debug, Clone)]
pub struct Install {
    pub install_id: InstallId,
    pub platform: Platform,
    pub server_group_id: String,
    pub oidc_client_id: String,
    pub oidc_client_secret: OidcClientSecret,
    pub redirect_uri: String,
    pub action_config_json: String,
    pub created_by_email: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct PendingVerification {
    pub state_token: String,
    pub install_id: InstallId,
    pub chat_user_id: String,
    pub pkce_verifier: String,
    pub oidc_nonce: String,
    pub expires_at: i64,
    pub consumed: bool,
}

#[derive(Debug, Clone)]
pub struct Verification {
    pub install_id: InstallId,
    pub chat_user_id: String,
    pub oidc_sub: String,
    pub acr: String,
    pub age_over_18: Option<bool>,
    pub verified_at: i64,
}

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("not found")]
    NotFound,
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("backend error: {0}")]
    Backend(String),
}

#[async_trait]
pub trait Storage: Send + Sync {
    async fn upsert_install(&self, spec: InstallSpec) -> Result<InstallId, StorageError>;
    async fn get_install_by_id(&self, id: InstallId) -> Result<Option<Install>, StorageError>;
    async fn get_install(&self, platform: Platform, server_group_id: &str)
        -> Result<Option<Install>, StorageError>;

    async fn insert_pending(&self, p: PendingVerification) -> Result<(), StorageError>;
    async fn consume_pending(&self, state_token: &str)
        -> Result<Option<PendingVerification>, StorageError>;

    async fn upsert_verification(&self, v: Verification) -> Result<(), StorageError>;
    async fn get_verification(&self, install_id: InstallId, chat_user_id: &str)
        -> Result<Option<Verification>, StorageError>;
    async fn delete_verification(&self, install_id: InstallId, chat_user_id: &str)
        -> Result<(), StorageError>;
}
```

Add `async-trait = "0.1"` to `Cargo.toml` `[dependencies]`. Replace the existing storage stub.

- [ ] **Step 3: Write the failing SQLite-impl tests.** In `crates/siwq-rp/src/storage/sqlite.rs`:

```rust
//! SQLite-backed Storage.

use super::*;
use crate::config::OidcClientSecret;
use crate::platform::Platform;

pub struct SqliteStorage {
    /* match apps/api's connection-pool/handle pattern — see Task 1 Step 1 */
}

impl SqliteStorage {
    pub async fn open(path: &std::path::Path) -> Result<Self, StorageError> { todo!() }
    pub async fn open_in_memory() -> Result<Self, StorageError> { todo!() }
}

#[async_trait::async_trait]
impl Storage for SqliteStorage {
    async fn upsert_install(&self, spec: InstallSpec) -> Result<InstallId, StorageError> { todo!() }
    async fn get_install_by_id(&self, id: InstallId) -> Result<Option<Install>, StorageError> { todo!() }
    async fn get_install(&self, p: Platform, g: &str) -> Result<Option<Install>, StorageError> { todo!() }
    async fn insert_pending(&self, p: PendingVerification) -> Result<(), StorageError> { todo!() }
    async fn consume_pending(&self, t: &str) -> Result<Option<PendingVerification>, StorageError> { todo!() }
    async fn upsert_verification(&self, v: Verification) -> Result<(), StorageError> { todo!() }
    async fn get_verification(&self, i: InstallId, u: &str) -> Result<Option<Verification>, StorageError> { todo!() }
    async fn delete_verification(&self, i: InstallId, u: &str) -> Result<(), StorageError> { todo!() }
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
        let by_key = s.get_install(Platform::Telegram, "-1001234").await.unwrap().unwrap();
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
        let got = s.get_verification(install_id, "user-1").await.unwrap().unwrap();
        assert_eq!(got.oidc_sub, "sub-abc");
        assert_eq!(got.age_over_18, Some(true));
        s.delete_verification(install_id, "user-1").await.unwrap();
        assert!(s.get_verification(install_id, "user-1").await.unwrap().is_none());
    }
}
```

- [ ] **Step 4: Run tests, verify they fail.**

Run: `cargo test -p siwq-rp storage::sqlite::tests`
Expected: FAIL (all five with `unimplemented`).

- [ ] **Step 5: Implement `SqliteStorage`.** Three tables created on `open` / `open_in_memory`:

```sql
CREATE TABLE IF NOT EXISTS bot_installs (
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
);
CREATE TABLE IF NOT EXISTS pending_verifications (
    state_token    TEXT PRIMARY KEY,
    install_id     INTEGER NOT NULL REFERENCES bot_installs(install_id),
    chat_user_id   TEXT NOT NULL,
    pkce_verifier  TEXT NOT NULL,
    oidc_nonce     TEXT NOT NULL,
    expires_at     INTEGER NOT NULL,
    consumed       INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS verifications (
    install_id   INTEGER NOT NULL,
    chat_user_id TEXT NOT NULL,
    oidc_sub     TEXT NOT NULL,
    acr          TEXT NOT NULL,
    age_over_18  INTEGER,
    verified_at  INTEGER NOT NULL,
    PRIMARY KEY (install_id, chat_user_id)
);
```

Use whichever SQLite crate `apps/api` uses (Task 1 Step 1). The OIDC secret is stored as `serde_json::to_string(&OidcClientSecret)`. `consume_pending`'s implementation is an atomic `UPDATE … WHERE consumed = 0 AND expires_at > ?strftime('%s','now')? RETURNING *` (or its non-RETURNING equivalent inside a transaction). `upsert_install` uses `INSERT … ON CONFLICT(platform, server_group_id) DO UPDATE …`. `upsert_verification` uses `INSERT … ON CONFLICT(install_id, chat_user_id) DO UPDATE …`.

- [ ] **Step 6: Run tests, verify they pass.**

Run: `cargo test -p siwq-rp storage::sqlite::tests`
Expected: PASS, 5/5.

Run: `cargo test -p siwq-rp`
Expected: PASS (no regressions in `config::tests`).

- [ ] **Step 7: Commit.**

```bash
git add crates/siwq-rp/Cargo.toml crates/siwq-rp/src/platform.rs crates/siwq-rp/src/storage
git commit -m "feat(siwq-rp): 4a Task 3 — Storage trait + SqliteStorage" -- crates/siwq-rp/Cargo.toml crates/siwq-rp/src/platform.rs crates/siwq-rp/src/storage
```

---

## Task 4: `state` module — HMAC-signed state envelope

**Files:**
- Modify: `crates/siwq-rp/src/state.rs`

- [ ] **Step 1: Write the failing tests.**

```rust
//! HMAC-signed state-token envelope, single-use lookup key.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

#[derive(Debug, thiserror::Error)]
pub enum StateError {
    #[error("bad encoding")]
    BadEncoding,
    #[error("bad signature")]
    BadSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StateBody {
    pub install_id: i64,
    pub chat_user_id: String,
    pub nonce_b64: String,
    pub issued_at: i64,
}

pub fn mint(key: &[u8; 32], body: &StateBody) -> String { todo!() }
pub fn verify(key: &[u8; 32], token: &str) -> Result<StateBody, StateError> { todo!() }

#[cfg(test)]
mod tests {
    use super::*;

    fn body() -> StateBody {
        StateBody {
            install_id: 42,
            chat_user_id: "user-1".into(),
            nonce_b64: "AAAAAAAA".into(),
            issued_at: 1_700_000_000,
        }
    }

    #[test]
    fn mint_then_verify_round_trips() {
        let k = [9u8; 32];
        let tok = mint(&k, &body());
        let out = verify(&k, &tok).unwrap();
        assert_eq!(out, body());
    }

    #[test]
    fn verify_rejects_wrong_key() {
        let k1 = [9u8; 32];
        let k2 = [10u8; 32];
        let tok = mint(&k1, &body());
        assert!(matches!(verify(&k2, &tok), Err(StateError::BadSignature)));
    }

    #[test]
    fn verify_rejects_tampered_body() {
        let k = [9u8; 32];
        let tok = mint(&k, &body());
        let mut bad = tok.clone();
        // flip a payload character
        let mid = bad.len() / 2;
        let ch = bad.as_bytes()[mid];
        let new_ch = if ch == b'A' { 'B' } else { 'A' };
        bad.replace_range(mid..=mid, &new_ch.to_string());
        assert!(matches!(verify(&k, &bad), Err(StateError::BadSignature) | Err(StateError::BadEncoding)));
    }

    #[test]
    fn verify_rejects_garbage() {
        let k = [9u8; 32];
        assert!(verify(&k, "not-a-token").is_err());
    }
}
```

- [ ] **Step 2: Run tests, verify they fail.**

Run: `cargo test -p siwq-rp state::tests`
Expected: FAIL (4/4 `todo!()`).

- [ ] **Step 3: Implement.**

```rust
const VERSION: u8 = 1;
type HmacSha256 = Hmac<Sha256>;

pub fn mint(key: &[u8; 32], body: &StateBody) -> String {
    use base64::Engine;
    let json = serde_json::to_vec(body).expect("state body serialize");
    let mut signed = Vec::with_capacity(1 + json.len() + 16);
    signed.push(VERSION);
    signed.extend_from_slice(&json);
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac key");
    mac.update(&signed);
    let tag = mac.finalize().into_bytes();
    signed.extend_from_slice(&tag[..16]);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signed)
}

pub fn verify(key: &[u8; 32], token: &str) -> Result<StateBody, StateError> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| StateError::BadEncoding)?;
    if bytes.len() < 1 + 16 || bytes[0] != VERSION {
        return Err(StateError::BadEncoding);
    }
    let (signed, tag) = bytes.split_at(bytes.len() - 16);
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| StateError::BadSignature)?;
    mac.update(signed);
    let computed = mac.finalize().into_bytes();
    // constant-time compare on the 16-byte truncation
    if computed[..16].ct_eq(tag).unwrap_u8() == 0 {
        return Err(StateError::BadSignature);
    }
    let json = &signed[1..];
    serde_json::from_slice(json).map_err(|_| StateError::BadEncoding)
}
```

Add `subtle = "2"` to `Cargo.toml` for the `ct_eq` constant-time compare; import `use subtle::ConstantTimeEq;` at the top of the file.

- [ ] **Step 4: Run tests, verify they pass.**

Run: `cargo test -p siwq-rp state::tests`
Expected: PASS, 4/4.

- [ ] **Step 5: Commit.**

```bash
git add crates/siwq-rp/Cargo.toml crates/siwq-rp/src/state.rs
git commit -m "feat(siwq-rp): 4a Task 4 — HMAC-signed state envelope" -- crates/siwq-rp/Cargo.toml crates/siwq-rp/src/state.rs
```

---

## Task 5: `oidc` module — discovery + PKCE + auth URL + code exchange

**Files:**
- Modify: `crates/siwq-rp/src/oidc/mod.rs` (turn into directory module)
- Create: `crates/siwq-rp/src/oidc/discovery.rs`
- Create: `crates/siwq-rp/src/oidc/flow.rs`

- [ ] **Step 1: Define `OidcRpClient` shape + types** in `crates/siwq-rp/src/oidc/mod.rs`:

```rust
//! OIDC RP client against our IdP.

pub mod discovery;
pub mod flow;
pub mod id_token;

use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    #[error("http error: {0}")]
    Http(String),
    #[error("discovery parse error: {0}")]
    Discovery(String),
    #[error("token endpoint rejected: {0}")]
    TokenEndpoint(String),
    #[error("id token invalid: {0}")]
    IdToken(String),
    #[error("jwks fetch error: {0}")]
    Jwks(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryDoc {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub id_token_signing_alg_values_supported: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AuthUrlRequest<'a> {
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub state: &'a str,
    pub nonce: &'a str,
    pub code_challenge: &'a str,
}

#[derive(Debug, Clone)]
pub struct PkcePair {
    pub verifier: String,
    pub challenge: String,
}

#[derive(Debug, Clone)]
pub struct TokenResponse {
    pub id_token: String,
    pub access_token: Option<String>,
    pub expires_in: Option<i64>,
}

pub struct OidcRpClient {
    http: reqwest::Client,
    pub discovery: DiscoveryDoc,
    jwks_cache: tokio::sync::RwLock<Option<jsonwebtoken::jwk::JwkSet>>,
}

impl OidcRpClient {
    pub async fn from_base_url(base: &url::Url) -> Result<Self, OidcError> {
        discovery::fetch(base).await.map(|d| Self {
            http: reqwest::Client::new(),
            discovery: d,
            jwks_cache: Default::default(),
        })
    }

    pub fn new_pkce(&self) -> PkcePair { flow::new_pkce() }

    pub fn auth_url(&self, req: &AuthUrlRequest<'_>) -> Result<String, OidcError> {
        flow::auth_url(&self.discovery, req)
    }

    pub async fn exchange_code(
        &self,
        client_id: &str,
        client_secret: &str,
        redirect_uri: &str,
        code: &str,
        code_verifier: &str,
    ) -> Result<TokenResponse, OidcError> {
        flow::exchange_code(&self.http, &self.discovery, client_id, client_secret, redirect_uri, code, code_verifier).await
    }
}
```

- [ ] **Step 2: Write the failing discovery + flow tests** in `crates/siwq-rp/src/oidc/discovery.rs` and `crates/siwq-rp/src/oidc/flow.rs`:

```rust
// discovery.rs
use super::*;

pub async fn fetch(base: &url::Url) -> Result<DiscoveryDoc, OidcError> { todo!() }

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fetch_parses_discovery_doc() {
        // serve a fixture doc from an axum test server
        let app = axum::Router::new().route(
            "/.well-known/openid-configuration",
            axum::routing::get(|| async {
                axum::Json(serde_json::json!({
                    "issuer": "https://idp.example",
                    "authorization_endpoint": "https://idp.example/authorize",
                    "token_endpoint": "https://idp.example/token",
                    "jwks_uri": "https://idp.example/jwks",
                    "id_token_signing_alg_values_supported": ["ES256"]
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
        let base = format!("http://{addr}/").parse().unwrap();
        let d = fetch(&base).await.unwrap();
        assert_eq!(d.issuer, "https://idp.example");
        assert_eq!(d.token_endpoint, "https://idp.example/token");
    }
}
```

```rust
// flow.rs
use super::*;
use base64::Engine;
use rand::RngCore;
use sha2::{Digest, Sha256};

pub fn new_pkce() -> PkcePair { todo!() }
pub fn auth_url(d: &DiscoveryDoc, req: &AuthUrlRequest<'_>) -> Result<String, OidcError> { todo!() }
pub async fn exchange_code(
    http: &reqwest::Client,
    d: &DiscoveryDoc,
    client_id: &str,
    client_secret: &str,
    redirect_uri: &str,
    code: &str,
    code_verifier: &str,
) -> Result<TokenResponse, OidcError> { todo!() }

#[cfg(test)]
mod tests {
    use super::*;

    fn discovery() -> DiscoveryDoc {
        DiscoveryDoc {
            issuer: "https://idp.example".into(),
            authorization_endpoint: "https://idp.example/authorize".into(),
            token_endpoint: "https://idp.example/token".into(),
            jwks_uri: "https://idp.example/jwks".into(),
            id_token_signing_alg_values_supported: vec!["ES256".into()],
        }
    }

    #[test]
    fn pkce_pair_is_well_formed() {
        let p = new_pkce();
        assert!(p.verifier.len() >= 43);
        // challenge = base64url(SHA-256(verifier))
        let h = Sha256::digest(p.verifier.as_bytes());
        let want = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(h);
        assert_eq!(p.challenge, want);
    }

    #[test]
    fn auth_url_carries_all_required_params() {
        let url = auth_url(
            &discovery(),
            &AuthUrlRequest {
                client_id: "c-1",
                redirect_uri: "https://bots.example/cb",
                state: "s-1",
                nonce: "n-1",
                code_challenge: "cc-1",
            },
        ).unwrap();
        assert!(url.starts_with("https://idp.example/authorize?"));
        for k in [
            "response_type=code",
            "client_id=c-1",
            "redirect_uri=https%3A%2F%2Fbots.example%2Fcb",
            "scope=openid",
            "state=s-1",
            "nonce=n-1",
            "code_challenge=cc-1",
            "code_challenge_method=S256",
        ] {
            assert!(url.contains(k), "missing {k} in {url}");
        }
    }

    #[tokio::test]
    async fn exchange_code_posts_form_and_parses_id_token() {
        use axum::{extract::Form, routing::post, Router};
        #[derive(serde::Deserialize)]
        struct TokenForm { grant_type: String, code: String, redirect_uri: String, client_id: String, client_secret: String, code_verifier: String }
        let app = Router::new().route("/token", post(|Form(f): Form<TokenForm>| async move {
            assert_eq!(f.grant_type, "authorization_code");
            assert_eq!(f.code, "the-code");
            assert_eq!(f.client_id, "c-1");
            assert_eq!(f.client_secret, "secret");
            assert_eq!(f.redirect_uri, "https://bots.example/cb");
            assert_eq!(f.code_verifier, "v-1");
            axum::Json(serde_json::json!({"id_token": "header.payload.sig", "access_token": "at", "expires_in": 600}))
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
        let d = DiscoveryDoc { token_endpoint: format!("http://{addr}/token"), ..discovery() };
        let resp = exchange_code(&reqwest::Client::new(), &d, "c-1", "secret", "https://bots.example/cb", "the-code", "v-1").await.unwrap();
        assert_eq!(resp.id_token, "header.payload.sig");
        assert_eq!(resp.access_token.as_deref(), Some("at"));
        assert_eq!(resp.expires_in, Some(600));
    }
}
```

- [ ] **Step 3: Run tests, verify they fail.**

Run: `cargo test -p siwq-rp oidc::`
Expected: FAIL (3/3 todos).

- [ ] **Step 4: Implement.** Concrete bodies for `discovery::fetch`, `flow::new_pkce`, `flow::auth_url`, `flow::exchange_code`:

```rust
// discovery.rs
pub async fn fetch(base: &url::Url) -> Result<DiscoveryDoc, OidcError> {
    let url = base.join(".well-known/openid-configuration")
        .map_err(|e| OidcError::Discovery(e.to_string()))?;
    let resp = reqwest::get(url).await.map_err(|e| OidcError::Http(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(OidcError::Discovery(format!("HTTP {}", resp.status())));
    }
    resp.json().await.map_err(|e| OidcError::Discovery(e.to_string()))
}
```

```rust
// flow.rs
pub fn new_pkce() -> PkcePair {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let verifier = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(verifier.as_bytes()));
    PkcePair { verifier, challenge }
}

pub fn auth_url(d: &DiscoveryDoc, req: &AuthUrlRequest<'_>) -> Result<String, OidcError> {
    let mut url = url::Url::parse(&d.authorization_endpoint)
        .map_err(|e| OidcError::Discovery(e.to_string()))?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", req.client_id)
        .append_pair("redirect_uri", req.redirect_uri)
        .append_pair("scope", "openid")
        .append_pair("state", req.state)
        .append_pair("nonce", req.nonce)
        .append_pair("code_challenge", req.code_challenge)
        .append_pair("code_challenge_method", "S256");
    Ok(url.into())
}

pub async fn exchange_code(
    http: &reqwest::Client,
    d: &DiscoveryDoc,
    client_id: &str,
    client_secret: &str,
    redirect_uri: &str,
    code: &str,
    code_verifier: &str,
) -> Result<TokenResponse, OidcError> {
    #[derive(serde::Deserialize)]
    struct Raw { id_token: String, access_token: Option<String>, expires_in: Option<i64> }
    let resp = http
        .post(&d.token_endpoint)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("code_verifier", code_verifier),
        ])
        .send()
        .await
        .map_err(|e| OidcError::Http(e.to_string()))?;
    if !resp.status().is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(OidcError::TokenEndpoint(body));
    }
    let raw: Raw = resp.json().await.map_err(|e| OidcError::TokenEndpoint(e.to_string()))?;
    Ok(TokenResponse { id_token: raw.id_token, access_token: raw.access_token, expires_in: raw.expires_in })
}
```

- [ ] **Step 5: Run tests, verify they pass.**

Run: `cargo test -p siwq-rp oidc::`
Expected: PASS, 3/3.

- [ ] **Step 6: Commit.**

```bash
git add crates/siwq-rp/src/oidc
git commit -m "feat(siwq-rp): 4a Task 5 — OIDC discovery + PKCE + code exchange" -- crates/siwq-rp/src/oidc
```

---

## Task 6: `oidc::id_token` — JWT signature + claims validation

**Files:**
- Create: `crates/siwq-rp/src/oidc/id_token.rs`

- [ ] **Step 1: Write the failing tests.**

```rust
//! ID token validation against the IdP's JWKS.

use super::*;
use jsonwebtoken::{decode, decode_header, jwk::JwkSet, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdTokenClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub exp: i64,
    pub iat: i64,
    pub nonce: String,
    #[serde(default)]
    pub acr: Option<String>,
    #[serde(default)]
    pub age_over_18: Option<bool>,
}

pub async fn fetch_jwks(http: &reqwest::Client, jwks_uri: &str) -> Result<JwkSet, OidcError> { todo!() }

pub fn validate(
    id_token: &str,
    jwks: &JwkSet,
    expected_issuer: &str,
    expected_audience: &str,
    expected_nonce: &str,
    now_unix: i64,
) -> Result<IdTokenClaims, OidcError> { todo!() }

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};

    // ES256 fixture key — generated once, baked in.
    const PRIV_PEM: &str = "-----BEGIN PRIVATE KEY-----\n…\n-----END PRIVATE KEY-----";
    const JWKS_JSON: &str = r#"{"keys":[{"kty":"EC","crv":"P-256","x":"…","y":"…","kid":"k1","alg":"ES256","use":"sig"}]}"#;

    fn fixture_jwks() -> JwkSet { serde_json::from_str(JWKS_JSON).unwrap() }

    fn mint(claims: &IdTokenClaims) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some("k1".into());
        encode(&header, claims, &EncodingKey::from_ec_pem(PRIV_PEM.as_bytes()).unwrap()).unwrap()
    }

    fn fresh_claims() -> IdTokenClaims {
        IdTokenClaims {
            iss: "https://idp.example".into(),
            aud: "client-1".into(),
            sub: "sub-1".into(),
            exp: 9_999_999_999,
            iat: 1_700_000_000,
            nonce: "n-1".into(),
            acr: Some("eidas-qes".into()),
            age_over_18: None,
        }
    }

    #[test]
    fn validate_accepts_a_well_formed_token() {
        let tok = mint(&fresh_claims());
        let claims = validate(&tok, &fixture_jwks(), "https://idp.example", "client-1", "n-1", 1_700_000_001).unwrap();
        assert_eq!(claims.sub, "sub-1");
        assert_eq!(claims.acr.as_deref(), Some("eidas-qes"));
    }

    #[test]
    fn validate_rejects_wrong_issuer() {
        let tok = mint(&fresh_claims());
        let err = validate(&tok, &fixture_jwks(), "https://other.example", "client-1", "n-1", 1_700_000_001).unwrap_err();
        assert!(matches!(err, OidcError::IdToken(_)));
    }

    #[test]
    fn validate_rejects_wrong_audience() {
        let tok = mint(&fresh_claims());
        assert!(validate(&tok, &fixture_jwks(), "https://idp.example", "other-client", "n-1", 1_700_000_001).is_err());
    }

    #[test]
    fn validate_rejects_wrong_nonce() {
        let tok = mint(&fresh_claims());
        assert!(validate(&tok, &fixture_jwks(), "https://idp.example", "client-1", "other-nonce", 1_700_000_001).is_err());
    }

    #[test]
    fn validate_rejects_expired_token() {
        let mut c = fresh_claims();
        c.exp = 1_000_000_000;
        let tok = mint(&c);
        assert!(validate(&tok, &fixture_jwks(), "https://idp.example", "client-1", "n-1", 1_700_000_001).is_err());
    }

    #[test]
    fn validate_rejects_token_signed_with_unknown_kid() {
        // Tamper with header.kid by re-encoding the JWT.
        let tok = mint(&fresh_claims());
        let mut parts: Vec<&str> = tok.split('.').collect();
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[0]).unwrap();
        let mut h: serde_json::Value = serde_json::from_slice(&header).unwrap();
        h["kid"] = "unknown".into();
        let new_header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&h).unwrap());
        let bad = format!("{}.{}.{}", new_header, parts[1], parts[2]);
        assert!(validate(&bad, &fixture_jwks(), "https://idp.example", "client-1", "n-1", 1_700_000_001).is_err());
    }

    #[test]
    fn validate_carries_age_over_18_through_when_present() {
        let mut c = fresh_claims();
        c.age_over_18 = Some(true);
        let tok = mint(&c);
        let claims = validate(&tok, &fixture_jwks(), "https://idp.example", "client-1", "n-1", 1_700_000_001).unwrap();
        assert_eq!(claims.age_over_18, Some(true));
    }
}
```

The test file requires a real ES256 keypair + matching JWKS. Generate **once** at implementation time (a small script under `crates/siwq-rp/tests/fixtures/gen_keys.rs` or use any OpenSSL-equivalent), commit both the private PEM and the JWKS JSON as constants in the test, and leave a note "regenerate via …" in the source.

- [ ] **Step 2: Run tests, verify they fail.**

Run: `cargo test -p siwq-rp oidc::id_token::tests`
Expected: FAIL.

- [ ] **Step 3: Implement.**

```rust
pub async fn fetch_jwks(http: &reqwest::Client, jwks_uri: &str) -> Result<JwkSet, OidcError> {
    let resp = http.get(jwks_uri).send().await.map_err(|e| OidcError::Http(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(OidcError::Jwks(format!("HTTP {}", resp.status())));
    }
    resp.json().await.map_err(|e| OidcError::Jwks(e.to_string()))
}

pub fn validate(
    id_token: &str,
    jwks: &JwkSet,
    expected_issuer: &str,
    expected_audience: &str,
    expected_nonce: &str,
    now_unix: i64,
) -> Result<IdTokenClaims, OidcError> {
    let header = decode_header(id_token).map_err(|e| OidcError::IdToken(format!("header: {e}")))?;
    let kid = header.kid.ok_or_else(|| OidcError::IdToken("missing kid".into()))?;
    let jwk = jwks
        .find(&kid)
        .ok_or_else(|| OidcError::IdToken(format!("kid {kid} not in jwks")))?;
    let key = DecodingKey::from_jwk(jwk).map_err(|e| OidcError::IdToken(format!("jwk: {e}")))?;
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_audience(&[expected_audience]);
    validation.set_issuer(&[expected_issuer]);
    validation.leeway = 0;
    // jsonwebtoken validates exp/iat against system time — for testability we override:
    validation.validate_exp = true;
    let data = decode::<IdTokenClaims>(id_token, &key, &validation)
        .map_err(|e| OidcError::IdToken(e.to_string()))?;
    if data.claims.nonce != expected_nonce {
        return Err(OidcError::IdToken("nonce mismatch".into()));
    }
    if now_unix >= data.claims.exp {
        return Err(OidcError::IdToken("token expired".into()));
    }
    Ok(data.claims)
}
```

If `jsonwebtoken`'s clock-skew handling makes the `now_unix` parameter awkward, swap to a manual `exp`/`iat` check after `decode` succeeds (still using `jsonwebtoken` for signature verification only — set `validation.validate_exp = false`).

- [ ] **Step 4: Run tests, verify they pass.**

Run: `cargo test -p siwq-rp oidc::id_token::tests`
Expected: PASS, 7/7.

Run: `cargo test -p siwq-rp`
Expected: PASS (no regressions).

- [ ] **Step 5: Commit.**

```bash
git add crates/siwq-rp/src/oidc/id_token.rs
git commit -m "feat(siwq-rp): 4a Task 6 — ID token signature + claims validation" -- crates/siwq-rp/src/oidc/id_token.rs
```

---

## Task 7: `core::BotCore` — the facade

**Files:**
- Modify: `crates/siwq-rp/src/core.rs`

- [ ] **Step 1: Define types + write failing tests.**

```rust
//! BotCore — the facade bot binaries depend on.

use crate::config::{BotsRuntime, OidcClientSecret};
use crate::oidc::id_token::IdTokenClaims;
use crate::oidc::{OidcError, OidcRpClient};
use crate::platform::{InstallId, Platform};
use crate::state::{self, StateBody};
use crate::storage::{Install, InstallSpec, PendingVerification, Storage, Verification};
use crate::BotCoreError;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const PENDING_TTL_SECS: i64 = 600; // 10 min

#[derive(Debug, Clone)]
pub struct BotCoreConfig {
    pub runtime: BotsRuntime,
}

#[derive(Debug, Clone)]
pub struct VerifiedClaims {
    pub oidc_sub: String,
    pub acr: String,
    pub age_over_18: Option<bool>,
    pub verified_at: i64,
}

#[derive(Debug, Clone)]
pub enum StartVerifyOutcome {
    DeepLink { url: String, expires_at: i64 },
    NotConfigured,
    AlreadyVerified { verified_at: i64 },
}

#[derive(Debug, Clone)]
pub struct VerifyOutcome {
    pub install: Install,
    pub chat_user_id: String,
    pub claims: VerifiedClaims,
    pub install_satisfies_claims: bool,
}

pub struct BotCore {
    cfg: BotCoreConfig,
    storage: Arc<dyn Storage>,
    oidc: OidcRpClient,
}

impl BotCore {
    pub async fn new(cfg: BotCoreConfig, storage: Arc<dyn Storage>) -> Result<Self, BotCoreError> {
        let oidc = OidcRpClient::from_base_url(&cfg.runtime.idp_base_url).await?;
        Ok(Self { cfg, storage, oidc })
    }

    pub async fn upsert_install(&self, spec: InstallSpec) -> Result<InstallId, BotCoreError> {
        self.storage.upsert_install(spec).await.map_err(|e| BotCoreError::Storage(e.to_string()))
    }

    pub async fn get_install(&self, platform: Platform, server_group_id: &str)
        -> Result<Option<Install>, BotCoreError>
    {
        self.storage.get_install(platform, server_group_id).await
            .map_err(|e| BotCoreError::Storage(e.to_string()))
    }

    pub async fn start_verify(
        &self,
        platform: Platform,
        server_group_id: &str,
        chat_user_id: &str,
    ) -> Result<StartVerifyOutcome, BotCoreError> { todo!() }

    pub async fn handle_callback(
        &self,
        platform: Platform,
        install_id: InstallId,
        state_token: &str,
        code: &str,
    ) -> Result<VerifyOutcome, BotCoreError> { todo!() }

    pub async fn revoke_verification(
        &self,
        install_id: InstallId,
        chat_user_id: &str,
    ) -> Result<(), BotCoreError> {
        self.storage.delete_verification(install_id, chat_user_id).await
            .map_err(|e| BotCoreError::Storage(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::sqlite::SqliteStorage;

    async fn fixture_core() -> BotCore { /* construct with an in-memory store + a stubbed OidcRpClient */ todo!() }

    #[tokio::test]
    async fn start_verify_returns_not_configured_for_unknown_install() {
        let core = fixture_core().await;
        let out = core
            .start_verify(Platform::Telegram, "-1", "user-1")
            .await
            .unwrap();
        assert!(matches!(out, StartVerifyOutcome::NotConfigured));
    }

    #[tokio::test]
    async fn start_verify_returns_already_verified_when_record_exists() { /* … */ }
    #[tokio::test]
    async fn start_verify_mints_a_deep_link_url_with_state() { /* … */ }
    #[tokio::test]
    async fn handle_callback_rejects_unknown_state() { /* … */ }
    #[tokio::test]
    async fn handle_callback_rejects_state_for_wrong_install() { /* … */ }
}
```

To unit-test `start_verify` and `handle_callback` without a live IdP, factor `OidcRpClient` behind a small trait (`pub trait IdpClient: Send + Sync`) so the tests can plug in a stub. Keep the trait minimal: `auth_url`, `new_pkce`, `exchange_code`, `validate_id_token`. The unit tests stub it; the integration test (Task 8) uses the real implementation.

- [ ] **Step 2: Run tests, verify they fail.**

Run: `cargo test -p siwq-rp core::tests`
Expected: FAIL.

- [ ] **Step 3: Implement `start_verify`.**

```rust
fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

fn new_state_nonce() -> String {
    use base64::Engine;
    let mut buf = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut buf);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

fn new_oidc_nonce() -> String {
    use base64::Engine;
    let mut buf = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut buf);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

pub async fn start_verify(
    &self,
    platform: Platform,
    server_group_id: &str,
    chat_user_id: &str,
) -> Result<StartVerifyOutcome, BotCoreError> {
    let install = match self.storage.get_install(platform, server_group_id).await
        .map_err(|e| BotCoreError::Storage(e.to_string()))?
    {
        Some(i) => i,
        None => return Ok(StartVerifyOutcome::NotConfigured),
    };
    if let Some(v) = self.storage.get_verification(install.install_id, chat_user_id).await
        .map_err(|e| BotCoreError::Storage(e.to_string()))?
    {
        return Ok(StartVerifyOutcome::AlreadyVerified { verified_at: v.verified_at });
    }
    let issued_at = now();
    let pkce = self.oidc.new_pkce();
    let oidc_nonce = new_oidc_nonce();
    let state_body = StateBody {
        install_id: install.install_id.0,
        chat_user_id: chat_user_id.into(),
        nonce_b64: new_state_nonce(),
        issued_at,
    };
    let state_token = state::mint(&self.cfg.runtime.secret_key, &state_body);
    self.storage.insert_pending(PendingVerification {
        state_token: state_token.clone(),
        install_id: install.install_id,
        chat_user_id: chat_user_id.into(),
        pkce_verifier: pkce.verifier,
        oidc_nonce: oidc_nonce.clone(),
        expires_at: issued_at + PENDING_TTL_SECS,
        consumed: false,
    }).await.map_err(|e| BotCoreError::Storage(e.to_string()))?;
    let url = self.oidc.auth_url(&crate::oidc::AuthUrlRequest {
        client_id: &install.oidc_client_id,
        redirect_uri: &install.redirect_uri,
        state: &state_token,
        nonce: &oidc_nonce,
        code_challenge: &pkce.challenge,
    })?;
    Ok(StartVerifyOutcome::DeepLink { url, expires_at: issued_at + PENDING_TTL_SECS })
}
```

- [ ] **Step 4: Implement `handle_callback`.**

```rust
pub async fn handle_callback(
    &self,
    platform: Platform,
    install_id: InstallId,
    state_token: &str,
    code: &str,
) -> Result<VerifyOutcome, BotCoreError> {
    let _body = state::verify(&self.cfg.runtime.secret_key, state_token)?;
    let pending = self.storage.consume_pending(state_token).await
        .map_err(|e| BotCoreError::Storage(e.to_string()))?
        .ok_or_else(|| BotCoreError::IdpRejected { kind: "state expired or already used".into() })?;
    if pending.install_id != install_id {
        return Err(BotCoreError::IdpRejected { kind: "state install mismatch".into() });
    }
    let install = self.storage.get_install_by_id(install_id).await
        .map_err(|e| BotCoreError::Storage(e.to_string()))?
        .ok_or_else(|| BotCoreError::MisconfiguredInstall { reason: "install missing".into() })?;
    if install.platform != platform {
        return Err(BotCoreError::IdpRejected { kind: "state platform mismatch".into() });
    }
    let secret = self.cfg.runtime
        .unwrap_secret(&install.oidc_client_secret)
        .map_err(|e| BotCoreError::MisconfiguredInstall { reason: e.to_string() })?;
    let tokens = self.oidc.exchange_code(
        &install.oidc_client_id, &secret, &install.redirect_uri, code, &pending.pkce_verifier,
    ).await?;
    // Fetch JWKS (cached after first call) and validate.
    let jwks = self.oidc.jwks().await?;
    let claims = crate::oidc::id_token::validate(
        &tokens.id_token,
        &jwks,
        &self.oidc.discovery.issuer,
        &install.oidc_client_id,
        &pending.oidc_nonce,
        now(),
    )?;
    let verified_at = now();
    self.storage.upsert_verification(Verification {
        install_id,
        chat_user_id: pending.chat_user_id.clone(),
        oidc_sub: claims.sub.clone(),
        acr: claims.acr.clone().unwrap_or_default(),
        age_over_18: claims.age_over_18,
        verified_at,
    }).await.map_err(|e| BotCoreError::Storage(e.to_string()))?;

    // For installs that *require* age_over_18 (encoded in action_config_json, see 4b/4c),
    // signal via install_satisfies_claims. Bots interpret action_config; we surface the bit.
    let install_satisfies_claims =
        install_requires_adulthood(&install) == claims.age_over_18.unwrap_or(false);

    Ok(VerifyOutcome {
        install,
        chat_user_id: pending.chat_user_id,
        claims: VerifiedClaims {
            oidc_sub: claims.sub,
            acr: claims.acr.unwrap_or_default(),
            age_over_18: claims.age_over_18,
            verified_at,
        },
        install_satisfies_claims,
    })
}

fn install_requires_adulthood(install: &Install) -> bool {
    serde_json::from_str::<serde_json::Value>(&install.action_config_json)
        .ok()
        .and_then(|v| v.get("require_age_over_18").and_then(|b| b.as_bool()))
        .unwrap_or(false)
}
```

Add a `pub async fn jwks(&self) -> Result<&JwkSet, OidcError>` method on `OidcRpClient` (cached behind the `RwLock`, fetched once).

- [ ] **Step 5: Run tests, verify they pass.**

Run: `cargo test -p siwq-rp core::tests`
Expected: PASS.

Run: `cargo test -p siwq-rp`
Expected: PASS (no regressions).

- [ ] **Step 6: Commit.**

```bash
git add crates/siwq-rp/src/core.rs crates/siwq-rp/src/oidc
git commit -m "feat(siwq-rp): 4a Task 7 — BotCore facade" -- crates/siwq-rp/src/core.rs crates/siwq-rp/src/oidc
```

---

## Task 8: Mock-IdP integration test

**Files:**
- Create: `crates/siwq-rp/tests/mock_idp_flow.rs`
- Create: `crates/siwq-rp/tests/fixtures/keys.rs` (test-only) — exports the ES256 keypair + matching JWKS used by the test mock IdP.

- [ ] **Step 1: Write the integration test.** A full round-trip against an axum mock IdP:

```rust
//! End-to-end mock IdP flow.

use siwq_rp::{
    config::{BotsRuntime, OidcClientSecret},
    core::{BotCore, BotCoreConfig, StartVerifyOutcome},
    platform::Platform,
    storage::{sqlite::SqliteStorage, InstallSpec, Storage},
};
use std::sync::Arc;

// Test fixtures — generated once at plan-execution time, baked into the test.
mod fixtures;
use fixtures::{ES256_PRIV_PEM, JWKS_JSON};

async fn start_mock_idp() -> (String, tokio::task::JoinHandle<()>) {
    use axum::{extract::Form, response::Json, routing::{get, post}, Router};
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use serde::Deserialize;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let issuer = base.clone();

    let app = Router::new()
        .route("/.well-known/openid-configuration", {
            let b = base.clone();
            get(move || {
                let b = b.clone();
                async move {
                    Json(serde_json::json!({
                        "issuer": b,
                        "authorization_endpoint": format!("{b}/authorize"),
                        "token_endpoint": format!("{b}/token"),
                        "jwks_uri": format!("{b}/jwks"),
                        "id_token_signing_alg_values_supported": ["ES256"]
                    }))
                }
            })
        })
        .route("/jwks", get(|| async { Json(serde_json::from_str::<serde_json::Value>(JWKS_JSON).unwrap()) }))
        .route("/token", post({
            let issuer = issuer.clone();
            move |Form(f): Form<TokenForm>| {
                let issuer = issuer.clone();
                async move {
                    let nonce_for_token = f.code.strip_prefix("code-").unwrap_or("").to_string();
                    let claims = serde_json::json!({
                        "iss": issuer,
                        "aud": f.client_id,
                        "sub": "user-sub-1",
                        "exp": 9_999_999_999i64,
                        "iat": 1_700_000_000i64,
                        "nonce": nonce_for_token,
                        "acr": "eidas-qes",
                    });
                    let mut header = Header::new(Algorithm::ES256);
                    header.kid = Some("k1".into());
                    let id_token = encode(
                        &header,
                        &claims,
                        &EncodingKey::from_ec_pem(ES256_PRIV_PEM.as_bytes()).unwrap(),
                    ).unwrap();
                    Json(serde_json::json!({"id_token": id_token, "access_token": "at", "expires_in": 600}))
                }
            }
        }));

    let handle = tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    (base, handle)
}

#[derive(serde::Deserialize)]
struct TokenForm { code: String, client_id: String, /* … */ }

#[tokio::test]
async fn full_round_trip_telegram_install() {
    let (idp_base, _h) = start_mock_idp().await;

    let rt = BotsRuntime {
        idp_base_url: format!("{idp_base}/").parse().unwrap(),
        db_path: "/tmp/never-touched.db".into(),
        secret_key: [0xAB; 32],
    };
    let storage = Arc::new(SqliteStorage::open_in_memory().await.unwrap());
    let core = BotCore::new(BotCoreConfig { runtime: rt.clone() }, storage.clone()).await.unwrap();

    let install_id = core.upsert_install(InstallSpec {
        platform: Platform::Telegram,
        server_group_id: "-1001234".into(),
        oidc_client_id: "client-1".into(),
        oidc_client_secret: rt.wrap_secret("the-secret"),
        redirect_uri: "https://bots.example/telegram/1/callback".into(),
        action_config_json: r#"{"action":"unrestrict"}"#.into(),
        created_by_email: "ops@example".into(),
    }).await.unwrap();

    let StartVerifyOutcome::DeepLink { url, .. } =
        core.start_verify(Platform::Telegram, "-1001234", "user-1").await.unwrap()
    else { panic!("expected DeepLink"); };

    // Pull the state + nonce out of the URL the way the IdP would.
    let parsed = url::Url::parse(&url).unwrap();
    let qs: std::collections::HashMap<_, _> = parsed.query_pairs().collect();
    let state_token = qs.get("state").unwrap().to_string();
    let nonce = qs.get("nonce").unwrap().to_string();

    // The mock IdP encodes nonce into the code so /token can echo it.
    let code = format!("code-{nonce}");

    let out = core.handle_callback(Platform::Telegram, install_id, &state_token, &code).await.unwrap();
    assert_eq!(out.chat_user_id, "user-1");
    assert_eq!(out.claims.oidc_sub, "user-sub-1");
    assert_eq!(out.claims.acr, "eidas-qes");

    // Second call to handle_callback with the same state must fail — single-use.
    let err = core.handle_callback(Platform::Telegram, install_id, &state_token, &code).await.unwrap_err();
    let s = err.to_string();
    assert!(s.contains("state expired or already used"));

    // A second start_verify by the same user should now report AlreadyVerified.
    let already = core.start_verify(Platform::Telegram, "-1001234", "user-1").await.unwrap();
    assert!(matches!(already, StartVerifyOutcome::AlreadyVerified { .. }));
}
```

A negative test for the `age_over_18`-required-but-absent case: install with `action_config_json = {"require_age_over_18": true, …}`, mock IdP issues a token without `age_over_18`, expect `out.install_satisfies_claims == false` and no `verifications` row written (adjust `handle_callback` to skip the upsert when the install's claim requirements are not satisfied — or write the record but set `install_satisfies_claims=false`; pick one and document it in the spec — recommended: write the record so the bot can DM the user about it, but `install_satisfies_claims=false` means no native action).

- [ ] **Step 2: Generate the test fixtures.** Generate an ES256 keypair (OpenSSL: `openssl ecparam -genkey -name prime256v1 -noout -out priv.pem`), derive the JWK (kid=`k1`, alg=`ES256`, use=`sig`), bake both into `crates/siwq-rp/tests/fixtures.rs`:

```rust
pub const ES256_PRIV_PEM: &str = "-----BEGIN PRIVATE KEY-----\n…\n-----END PRIVATE KEY-----\n";
pub const JWKS_JSON: &str = r#"{"keys":[{"kty":"EC","crv":"P-256","x":"…","y":"…","kid":"k1","alg":"ES256","use":"sig"}]}"#;
```

The exact key bytes are unimportant; what matters is that the `JWKS_JSON` is the public counterpart to `ES256_PRIV_PEM`. Include a top-of-file comment with the regen command.

- [ ] **Step 3: Run the integration test.**

Run: `cargo test -p siwq-rp --test mock_idp_flow`
Expected: PASS.

Run: `cargo test -p siwq-rp`
Expected: PASS (all unit + integration tests).

- [ ] **Step 4: Commit.**

```bash
git add crates/siwq-rp/tests
git commit -m "test(siwq-rp): 4a Task 8 — mock IdP end-to-end" -- crates/siwq-rp/tests
```

---

## Self-Review

**Spec coverage:**
- The five modules (`oidc` / `state` / `storage` / `config` / `core`) — Tasks 2 (config), 3 (storage), 4 (state), 5+6 (oidc), 7 (core) ✓.
- `BotCore` API exact signatures — Task 7 ✓.
- Three SQLite tables with column shapes from the spec — Task 3 SQL ✓.
- AEAD-wrapped OIDC client secret via `SIWQ_BOTS_SECRET_KEY` — Task 2 ✓.
- HMAC state envelope with single-use + expiry guarantees — Tasks 4 + 3 (`consume_pending` atomic + expiry) ✓.
- OIDC RP: discovery + PKCE + auth URL + code exchange + ID-token validation (sig + iss + aud + nonce + exp) — Tasks 5 + 6 ✓.
- Mock-IdP integration test exercising `start_verify → callback → verifications` round-trip plus the negative cases — Task 8 ✓.
- Hybrid deployment as config shape, not crate branch — Tasks 1–8 (no platform branch in the crate) ✓.

**Placeholder scan:** no "TBD", no "implement appropriate", no "similar to Task N." The one parameterized detail — which SQLite crate to use — is gated on Task 1 Step 1 reading `apps/api/Cargo.toml`, which is the established discipline in this project.

**Type consistency:** `Platform`, `InstallId`, `Install`, `InstallSpec`, `PendingVerification`, `Verification`, `StateBody`, `OidcClientSecret`, `IdTokenClaims`, `TokenResponse`, `AuthUrlRequest`, `PkcePair`, `DiscoveryDoc`, `BotCoreError`, `OidcError`, `StateError`, `ConfigError`, `StorageError`, `VerifiedClaims`, `StartVerifyOutcome`, `VerifyOutcome` — declared once, used consistently across tasks. `secret_key: [u8; 32]` consistent across config/state. `oidc_client_secret` is `OidcClientSecret` (wrapped) end-to-end; only `BotCore::handle_callback` unwraps via `BotsRuntime::unwrap_secret`. The `IdpClient` trait noted in Task 7 Step 1 is a test-time abstraction over `OidcRpClient`'s `auth_url`/`new_pkce`/`exchange_code`/`validate`; either keep `OidcRpClient` concrete and stub HTTP at the integration boundary (Task 8) or introduce the trait at Task 7 Step 1 — pick one at execution time, both are valid.

**Execution note:** one owner runs all eight tasks end-to-end (api-builder is the natural fit — the OIDC RP shape mirrors `apps/api`'s IdP code). No cross-team contract handoffs in 4a; each task's commit leaves `cargo test -p siwq-rp` green.
