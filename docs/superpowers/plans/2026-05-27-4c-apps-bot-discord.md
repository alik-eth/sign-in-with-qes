# 4c — `apps/bot-discord` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the `apps/bot-discord` binary on top of `siwq-rp` — a deployable fly.io interactions-webhook bot that runs Sign-in-with-QES verification in Discord guilds and grants a configured role on success.

**Architecture:** Single Rust binary with one `axum::Router` and three route groups (`/discord/interactions`, `/callback/<install_id>`, `/healthz`). twilight-model + twilight-http + twilight-util (signature verify) handle Discord; every auth/storage/OIDC concern is delegated to `siwq-rp::BotCore`. Interactions are request/response with a 3-second deadline — no background dispatcher. SQLite on a fly volume. Lib/bin split from Task 1 so integration tests can import internals.

**Tech Stack:** Rust 2021, `twilight-{model,http,util}` 0.16, `axum` 0.8, `siwq-rp` (workspace), `tokio`, `tracing`, `ed25519-dalek`, `serde`/`serde_json`, `hex`, `anyhow` (top-level only).

**Spec:** `docs/superpowers/specs/2026-05-27-4c-apps-bot-discord-design.md`

**Reuse from 4b:** `errors.rs` and `view.rs` are near-verbatim ports (string substitutions only). `action_config.rs` follows the same Wire/typed-struct pattern. Lib/bin layout follows 4b's Task-10 shape from the start. Mock-IdP test fixture pattern is identical (different keypair).

---

## File Structure

```
apps/bot-discord/
  Cargo.toml
  Dockerfile
  fly.toml
  README.md
  src/
    lib.rs               — pub mod re-exports
    main.rs              — startup: env → BotCore → register commands → axum::serve
    http.rs              — axum::Router builder
    handlers/
      mod.rs
      interactions.rs    — POST /discord/interactions
      callback.rs        — GET /callback/{install_id}
      health.rs          — GET /healthz
    signature.rs         — Ed25519 verify
    commands.rs          — slash command definitions
    dispatch.rs          — interaction routing
    modal.rs             — /configure modal + MODAL_SUBMIT parser
    action.rs            — role grant + role-hierarchy validation
    action_config.rs     — DiscordAction JSON shape
    registrar.rs         — startup command registration
    dm.rs                — best-effort DM helper
    errors.rs            — BotCoreError → strings (ported from 4b)
    view.rs              — HTML renderer (ported from 4b)
  tests/
    integration.rs       — end-to-end test against mock IdP + stub Discord
```

**Workspace:** add `"apps/bot-discord"` to `members` in the root `Cargo.toml`.

---

## Task 1: Crate scaffolding (with lib/bin split)

**Files:**
- Create: `apps/bot-discord/Cargo.toml`
- Create: `apps/bot-discord/src/lib.rs`
- Create: `apps/bot-discord/src/main.rs`
- Create: `apps/bot-discord/src/{http,signature,commands,dispatch,modal,action,action_config,registrar,dm,errors,view}.rs`
- Create: `apps/bot-discord/src/handlers/{mod,interactions,callback,health}.rs`
- Modify: `Cargo.toml` (workspace root) — add `apps/bot-discord` to `members`.

- [ ] **Step 1: Read existing workspace conventions.** Inspect `apps/api/Cargo.toml`, `apps/bot-telegram/Cargo.toml`, and `crates/siwq-rp/Cargo.toml` for version pins. Use the same versions for `axum`, `tokio`, `tracing`, `tracing-subscriber`, `reqwest`, `serde`, `serde_json`, `url`, `anyhow`, `thiserror`.

- [ ] **Step 2: Create `apps/bot-discord/Cargo.toml`:**

```toml
[package]
name = "bot-discord"
version = "0.1.0"
edition = "2021"
publish = false

[lib]
name = "bot_discord"
path = "src/lib.rs"

[[bin]]
name = "bot-discord"
path = "src/main.rs"

[dependencies]
siwq-rp = { path = "../../crates/siwq-rp" }

twilight-model = "0.16"
twilight-http = { version = "0.16", default-features = false, features = ["rustls-native-roots", "decompression"] }
twilight-util = { version = "0.16", features = ["builder"] }
ed25519-dalek = "2"

axum = "0.8"
tokio = { version = "1", features = ["macros", "rt-multi-thread", "signal"] }
reqwest = { version = "0.12", default-features = false, features = ["json", "rustls-tls"] }

serde = { version = "1", features = ["derive"] }
serde_json = "1"
url = "2"
hex = "0.4"

tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["json", "env-filter"] }

anyhow = "1"
thiserror = "2"

[dev-dependencies]
tokio = { version = "1", features = ["macros", "rt-multi-thread", "signal", "test-util"] }
tower = { version = "0.5", features = ["util"] }
axum = { version = "0.8", features = ["macros"] }
jsonwebtoken = "9"
```

Adjust pins to match `apps/api`/`apps/bot-telegram` if you find drift. If `twilight-model 0.16` resolution fails (transitive conflict), pin a version that builds cleanly and flag in the report. Adjust `twilight-http` feature set if the listed names have shifted in 0.16.

- [ ] **Step 3: Add to workspace.** Edit root `Cargo.toml` `members` to include `"apps/bot-discord"`.

- [ ] **Step 4: Create `apps/bot-discord/src/lib.rs`:**

```rust
//! Sign in with QES — Discord bot library.

pub mod action;
pub mod action_config;
pub mod commands;
pub mod dispatch;
pub mod dm;
pub mod errors;
pub mod handlers;
pub mod http;
pub mod modal;
pub mod registrar;
pub mod signature;
pub mod view;
```

- [ ] **Step 5: Create `apps/bot-discord/src/main.rs`:**

```rust
//! apps/bot-discord — Sign in with QES for Discord guilds.

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "bot_discord=info,siwq_rp=info".into()),
        )
        .init();

    tracing::info!("bot-discord scaffold up");
    Ok(())
}
```

- [ ] **Step 6: Create module stubs.** Each is `//! TODO: filled in Task N`:

- `action.rs` → Task 6
- `action_config.rs` → Task 2
- `commands.rs` → Task 8
- `dispatch.rs` → Task 9
- `dm.rs` → Task 6
- `errors.rs` → Task 3
- `http.rs` → Task 4
- `modal.rs` → Task 9
- `registrar.rs` → Task 8
- `signature.rs` → Task 5
- `view.rs` → Task 3

`handlers/mod.rs`:
```rust
//! HTTP route handlers.

pub mod callback;
pub mod health;
pub mod interactions;
```

- `handlers/callback.rs` → Task 7
- `handlers/health.rs` → Task 4
- `handlers/interactions.rs` → Task 9

- [ ] **Step 7: Verify the crate builds.**

Run: `cargo build -p bot-discord` → exit 0, clean.
Run: `cargo test -p bot-discord` → `0 passed; 0 failed`, exit 0.
Run: `cargo build --workspace` → exit 0 (no regressions in siwq-rp or bot-telegram).

- [ ] **Step 8: Commit.**

```bash
git add Cargo.toml Cargo.lock apps/bot-discord
git commit -m "feat(bot-discord): 4c Task 1 — crate scaffolding" -- Cargo.toml Cargo.lock apps/bot-discord
```

---

## Task 2: `action_config` module — DiscordAction JSON shape

**Files:**
- Modify: `apps/bot-discord/src/action_config.rs`

- [ ] **Step 1: Write the failing tests.** Replace the stub with:

```rust
//! Typed wrapper for `Install.action_config_json` (Discord variant).

#![allow(dead_code)] // Consumed by Tasks 7 (callback) and 9 (modal).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    GrantRole,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscordAction {
    pub action: Action,
    pub role_id: u64,
    pub welcome_message: Option<String>,
    pub require_age_over_18: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ActionConfigError {
    #[error("malformed action_config json: {0}")]
    Json(String),
    #[error("role_id is not a valid u64: {0}")]
    BadRoleId(String),
}

impl DiscordAction {
    pub fn from_json(s: &str) -> Result<Self, ActionConfigError> { todo!() }
    pub fn to_json(&self) -> String { todo!() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_payload() {
        let s = r#"{
          "action": "grant_role",
          "role_id": "1234567890123456789",
          "welcome_message": "hi",
          "require_age_over_18": true
        }"#;
        let a = DiscordAction::from_json(s).unwrap();
        assert_eq!(a.action, Action::GrantRole);
        assert_eq!(a.role_id, 1234567890123456789);
        assert_eq!(a.welcome_message.as_deref(), Some("hi"));
        assert!(a.require_age_over_18);
    }

    #[test]
    fn defaults_apply_when_optional_fields_missing() {
        let s = r#"{"action":"grant_role","role_id":"123"}"#;
        let a = DiscordAction::from_json(s).unwrap();
        assert_eq!(a.role_id, 123);
        assert_eq!(a.welcome_message, None);
        assert!(!a.require_age_over_18);
    }

    #[test]
    fn rejects_missing_required_field() {
        let s = r#"{"action":"grant_role"}"#;
        assert!(matches!(
            DiscordAction::from_json(s),
            Err(ActionConfigError::Json(_))
        ));
    }

    #[test]
    fn rejects_non_string_role_id() {
        let s = r#"{"action":"grant_role","role_id":1234567890123456789}"#;
        assert!(matches!(
            DiscordAction::from_json(s),
            Err(ActionConfigError::Json(_))
        ));
    }

    #[test]
    fn rejects_bad_role_id_string() {
        let s = r#"{"action":"grant_role","role_id":"abc"}"#;
        assert!(matches!(
            DiscordAction::from_json(s),
            Err(ActionConfigError::BadRoleId(_))
        ));
    }

    #[test]
    fn round_trips_via_to_json_from_json() {
        let a = DiscordAction {
            action: Action::GrantRole,
            role_id: 7,
            welcome_message: Some("hi".into()),
            require_age_over_18: false,
        };
        let s = a.to_json();
        let b = DiscordAction::from_json(&s).unwrap();
        assert_eq!(a, b);
    }
}
```

- [ ] **Step 2: Run, verify they fail.** `cargo test -p bot-discord action_config::tests` — 6 todos.

- [ ] **Step 3: Implement.**

```rust
#[derive(Serialize, Deserialize)]
struct Wire {
    action: Action,
    role_id: String,
    #[serde(default)]
    welcome_message: Option<String>,
    #[serde(default)]
    require_age_over_18: bool,
}

impl DiscordAction {
    pub fn from_json(s: &str) -> Result<Self, ActionConfigError> {
        let w: Wire = serde_json::from_str(s).map_err(|e| ActionConfigError::Json(e.to_string()))?;
        let role_id = w.role_id.parse::<u64>().map_err(|e| ActionConfigError::BadRoleId(e.to_string()))?;
        Ok(Self {
            action: w.action,
            role_id,
            welcome_message: w.welcome_message,
            require_age_over_18: w.require_age_over_18,
        })
    }

    pub fn to_json(&self) -> String {
        let w = Wire {
            action: self.action,
            role_id: self.role_id.to_string(),
            welcome_message: self.welcome_message.clone(),
            require_age_over_18: self.require_age_over_18,
        };
        serde_json::to_string(&w).expect("DiscordAction wire is always serializable")
    }
}
```

- [ ] **Step 4: Run tests, verify pass.** `cargo test -p bot-discord action_config::tests` — 6/6.

- [ ] **Step 5: Commit.**

```bash
git add apps/bot-discord/src/action_config.rs
git commit -m "feat(bot-discord): 4c Task 2 — action_config JSON wrapper" -- apps/bot-discord/src/action_config.rs
```

---

## Task 3: `errors` + `view` modules (ported from 4b)

**Files:**
- Modify: `apps/bot-discord/src/errors.rs`
- Modify: `apps/bot-discord/src/view.rs`

Substitutions from 4b: "group" → "server", "invite link" → "role grant" / "access".

- [ ] **Step 1: Write `errors.rs` with tests** (green-from-start — body is a pure `match`):

```rust
//! BotCoreError → user-facing strings. Two formatters.

#![allow(dead_code)] // Consumed by Task 7 (callback).

use siwq_rp::BotCoreError;

pub fn telegram_message(err: &BotCoreError) -> String {
    // Function name retained for cross-bot symmetry; semantically "user-facing
    // short sentence" — Discord uses it for ephemeral interaction replies.
    match err {
        BotCoreError::IdpRejected { kind } => format!("Verification failed: {kind}."),
        BotCoreError::State(_) | BotCoreError::Oidc(_) =>
            "Verification failed; the link may have expired or already been used. Run /verify again.".to_string(),
        BotCoreError::Storage(_) | BotCoreError::MisconfiguredInstall { .. } =>
            "Internal error. Contact your server admin.".to_string(),
    }
}

pub fn html_message(err: &BotCoreError) -> String {
    telegram_message(err)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn variants() -> Vec<BotCoreError> {
        vec![
            BotCoreError::IdpRejected { kind: "state install mismatch".into() },
            BotCoreError::IdpRejected { kind: "state expired or already used".into() },
            BotCoreError::MisconfiguredInstall { reason: "install missing".into() },
            BotCoreError::Storage("sqlx panic".into()),
        ]
    }

    #[test]
    fn every_variant_renders_a_non_empty_string() {
        for v in variants() {
            assert!(!telegram_message(&v).is_empty(), "telegram_message empty for {v:?}");
            assert!(!html_message(&v).is_empty(), "html_message empty for {v:?}");
        }
    }

    #[test]
    fn formatters_never_leak_storage_internals() {
        let err = BotCoreError::Storage("sqlite at /data/siwq-bots.db: file is locked".into());
        let msg = telegram_message(&err);
        assert!(!msg.contains("/data/"));
        assert!(!msg.contains("sqlite"));
        assert!(!msg.contains("locked"));
    }

    #[test]
    fn formatters_never_leak_misconfigured_install_reason() {
        let err = BotCoreError::MisconfiguredInstall { reason: "aead decrypt failed: tag mismatch".into() };
        let msg = telegram_message(&err);
        assert!(!msg.contains("aead"));
        assert!(!msg.contains("tag mismatch"));
    }

    #[test]
    fn idp_rejected_kind_is_surfaced_directly() {
        let err = BotCoreError::IdpRejected { kind: "state platform mismatch".into() };
        let msg = telegram_message(&err);
        assert!(msg.contains("state platform mismatch"));
    }
}
```

- [ ] **Step 2: Run errors tests.** `cargo test -p bot-discord errors::tests` — 4/4.

- [ ] **Step 3: Write `view.rs` failing tests.**

```rust
//! HTML renderer for the three browser-side response variants.

#![allow(dead_code)] // Consumed by Task 7 (callback).

use crate::errors;
use siwq_rp::BotCoreError;

pub struct Success {
    pub server_name: String,
    pub welcome_message: Option<String>,
}

pub struct ClaimsUnsatisfied {
    pub require_age_over_18: bool,
}

pub fn render_success(s: &Success) -> String { todo!() }
pub fn render_claims_unsatisfied(s: &ClaimsUnsatisfied) -> String { todo!() }
pub fn render_failure(err: &BotCoreError) -> String { todo!() }
pub fn render_internal_error(reason: &str) -> String { todo!() }

fn html_escape(s: &str) -> String { todo!() }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escape_handles_the_five_xml_special_chars() {
        assert_eq!(html_escape("<>&'\""), "&lt;&gt;&amp;&#x27;&quot;");
    }

    #[test]
    fn success_page_mentions_server_and_access() {
        let h = render_success(&Success {
            server_name: "Acme Holders".into(),
            welcome_message: None,
        });
        assert!(h.contains("Acme Holders"));
        assert!(h.to_lowercase().contains("access") || h.to_lowercase().contains("verified"));
    }

    #[test]
    fn success_page_escapes_hostile_welcome_and_server_name() {
        let h = render_success(&Success {
            server_name: "<server>".into(),
            welcome_message: Some("<script>alert(1)</script>".into()),
        });
        assert!(!h.contains("<script>"));
        assert!(h.contains("&lt;script&gt;"));
        assert!(!h.contains("<server>"));
        assert!(h.contains("&lt;server&gt;"));
    }

    #[test]
    fn claims_unsatisfied_page_explains_age_requirement() {
        let h = render_claims_unsatisfied(&ClaimsUnsatisfied { require_age_over_18: true });
        assert!(h.to_lowercase().contains("age"));
    }

    #[test]
    fn failure_page_carries_the_error_text() {
        let err = BotCoreError::IdpRejected { kind: "state install mismatch".into() };
        let h = render_failure(&err);
        assert!(h.contains("state install mismatch"));
    }

    #[test]
    fn internal_error_page_escapes_hostile_reason() {
        let h = render_internal_error("<img src=x onerror=alert(1)>");
        assert!(!h.contains("<img"));
        assert!(h.contains("&lt;img"));
        assert!(h.contains("Internal error"));
    }
}
```

- [ ] **Step 4: Run view tests, verify they fail.** `cargo test -p bot-discord view::tests` — 5 todos.

- [ ] **Step 5: Implement `view.rs`.**

```rust
fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '\'' => out.push_str("&#x27;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
    out
}

fn shell(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>{}</title></head><body>{}</body></html>",
        html_escape(title),
        body,
    )
}

pub fn render_success(s: &Success) -> String {
    let server = html_escape(&s.server_name);
    let welcome = s
        .welcome_message
        .as_deref()
        .map(|w| format!("<p>{}</p>", html_escape(w)))
        .unwrap_or_default();
    let body = format!(
        "<h1>Verified</h1>\
         <p>You now have access in {server}.</p>\
         {welcome}",
    );
    shell("Verified", &body)
}

pub fn render_claims_unsatisfied(s: &ClaimsUnsatisfied) -> String {
    let reason = if s.require_age_over_18 {
        "the server's policy requires age over 18, which your verification did not assert"
    } else {
        "the server's policy was not satisfied by your verification"
    };
    let body = format!(
        "<h1>Verification recorded</h1>\
         <p>Your verification was recorded, but {}. No role was granted.</p>",
        html_escape(reason),
    );
    shell("Verification recorded", &body)
}

pub fn render_failure(err: &BotCoreError) -> String {
    let msg = html_escape(&errors::html_message(err));
    let body = format!("<h1>Verification failed</h1><p>{msg}</p>");
    shell("Verification failed", &body)
}

pub fn render_internal_error(reason: &str) -> String {
    let body = format!(
        "<h1>Internal error</h1>\
         <p>{}</p>\
         <p>Ask your server admin to retry, or contact support.</p>",
        html_escape(reason),
    );
    shell("Internal error", &body)
}
```

- [ ] **Step 6: Run view tests, verify they pass.** `cargo test -p bot-discord view::tests` — 6/6.

- [ ] **Step 7: Full gate.** `cargo test -p bot-discord` — 6 (action_config) + 4 (errors) + 6 (view) = 16.

- [ ] **Step 8: Commit.**

```bash
git add apps/bot-discord/src/errors.rs apps/bot-discord/src/view.rs
git commit -m "feat(bot-discord): 4c Task 3 — errors + view (user-facing strings)" -- apps/bot-discord/src/errors.rs apps/bot-discord/src/view.rs
```

---

## Task 4: `http` + `/healthz` — axum router skeleton

**Files:**
- Modify: `apps/bot-discord/src/handlers/health.rs`
- Modify: `apps/bot-discord/src/http.rs`
- Modify: `apps/bot-discord/src/main.rs`

- [ ] **Step 1: Write health handler.**

```rust
//! GET /healthz.

use axum::http::StatusCode;
use axum::response::IntoResponse;

pub async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[tokio::test]
    async fn healthz_returns_200_with_body_ok() {
        let resp = healthz().await.into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), 64).await.unwrap();
        assert_eq!(&body[..], b"ok");
    }
}
```

- [ ] **Step 2: Run.** `cargo test -p bot-discord handlers::health::tests` — 1/1.

- [ ] **Step 3: Implement `http.rs`.**

```rust
//! axum::Router builder.

use axum::{routing::get, Router};
use crate::handlers::health;

pub fn router() -> Router {
    Router::new().route("/healthz", get(health::healthz))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[tokio::test]
    async fn healthz_route_wired() {
        let app = router();
        let resp = app
            .oneshot(Request::builder().uri("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }
}
```

- [ ] **Step 4: Wire `axum::serve` into main.rs.**

```rust
//! apps/bot-discord — Sign in with QES for Discord guilds.

use bot_discord::http;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "bot_discord=info,siwq_rp=info".into()),
        )
        .init();

    let app = http::router();

    let bind = std::env::var("BOT_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".into());
    tracing::info!(bind = %bind, "bot-discord listening");

    let listener = tokio::net::TcpListener::bind(&bind).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

- [ ] **Step 5: Full gate.** `cargo test -p bot-discord` — 16 + 2 = 18.

- [ ] **Step 6: Commit.**

```bash
git add apps/bot-discord/src/http.rs apps/bot-discord/src/handlers/health.rs apps/bot-discord/src/main.rs
git commit -m "feat(bot-discord): 4c Task 4 — axum router + /healthz" -- apps/bot-discord/src/http.rs apps/bot-discord/src/handlers/health.rs apps/bot-discord/src/main.rs
```

---

## Task 5: `signature` module — Ed25519 verify

**Files:**
- Modify: `apps/bot-discord/src/signature.rs`

- [ ] **Step 1: Write failing tests.**

```rust
//! Ed25519 signature verification for Discord interaction webhooks.
//!
//! Discord signs every interaction POST with the application's private key.
//! The signed message is `timestamp || raw_body`. Headers carry the hex-encoded
//! signature and the unix-seconds timestamp. We verify against the application's
//! public key (DISCORD_PUBLIC_KEY env var).

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

#[derive(Debug, thiserror::Error)]
pub enum SigError {
    #[error("malformed public key hex")]
    BadKeyHex,
    #[error("invalid public key bytes")]
    BadKeyBytes,
    #[error("malformed signature hex")]
    BadSigHex,
    #[error("invalid signature bytes")]
    BadSigBytes,
    #[error("signature verification failed")]
    VerifyFailed,
}

/// Parse `DISCORD_PUBLIC_KEY` (hex-encoded 32 bytes) into a `VerifyingKey`.
pub fn parse_public_key(hex_key: &str) -> Result<VerifyingKey, SigError> { todo!() }

/// Verify a Discord interaction signature. `sig_hex` is the X-Signature-Ed25519
/// header value (128 hex chars = 64 bytes). `timestamp` is X-Signature-Timestamp
/// (unix seconds, as the raw string from the header). `body` is the raw POST body bytes.
pub fn verify(
    key: &VerifyingKey,
    sig_hex: &str,
    timestamp: &str,
    body: &[u8],
) -> Result<(), SigError> { todo!() }

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand_core::OsRng;

    fn fixture_keys() -> (SigningKey, VerifyingKey) {
        let mut csprng = OsRng;
        let sk = SigningKey::generate(&mut csprng);
        let vk = sk.verifying_key();
        (sk, vk)
    }

    fn sign(sk: &SigningKey, timestamp: &str, body: &[u8]) -> String {
        let mut msg = timestamp.as_bytes().to_vec();
        msg.extend_from_slice(body);
        hex::encode(sk.sign(&msg).to_bytes())
    }

    #[test]
    fn parse_public_key_roundtrips_hex_encoded_key() {
        let (_, vk) = fixture_keys();
        let hex_key = hex::encode(vk.to_bytes());
        let parsed = parse_public_key(&hex_key).unwrap();
        assert_eq!(parsed.to_bytes(), vk.to_bytes());
    }

    #[test]
    fn parse_public_key_rejects_malformed_hex() {
        assert!(matches!(parse_public_key("not-hex"), Err(SigError::BadKeyHex)));
    }

    #[test]
    fn parse_public_key_rejects_wrong_length() {
        let too_short = hex::encode([0u8; 16]);
        assert!(matches!(parse_public_key(&too_short), Err(SigError::BadKeyBytes)));
    }

    #[test]
    fn verify_accepts_valid_signature() {
        let (sk, vk) = fixture_keys();
        let ts = "1700000000";
        let body = b"{\"type\":1}";
        let sig = sign(&sk, ts, body);
        verify(&vk, &sig, ts, body).unwrap();
    }

    #[test]
    fn verify_rejects_wrong_signature() {
        let (sk, vk) = fixture_keys();
        let ts = "1700000000";
        let body = b"{\"type\":1}";
        let sig = sign(&sk, ts, body);
        let mut bad = sig.clone();
        // Flip one nibble.
        let mid = bad.len() / 2;
        let ch = bad.as_bytes()[mid];
        let new_ch = if ch == b'0' { '1' } else { '0' };
        bad.replace_range(mid..=mid, &new_ch.to_string());
        assert!(matches!(verify(&vk, &bad, ts, body), Err(SigError::VerifyFailed)));
    }

    #[test]
    fn verify_rejects_tampered_body() {
        let (sk, vk) = fixture_keys();
        let ts = "1700000000";
        let body = b"{\"type\":1}";
        let sig = sign(&sk, ts, body);
        let tampered = b"{\"type\":2}";
        assert!(matches!(verify(&vk, &sig, ts, tampered), Err(SigError::VerifyFailed)));
    }

    #[test]
    fn verify_rejects_tampered_timestamp() {
        let (sk, vk) = fixture_keys();
        let ts = "1700000000";
        let body = b"{\"type\":1}";
        let sig = sign(&sk, ts, body);
        assert!(matches!(verify(&vk, &sig, "1700000001", body), Err(SigError::VerifyFailed)));
    }

    #[test]
    fn verify_rejects_malformed_sig_hex() {
        let (_, vk) = fixture_keys();
        assert!(matches!(verify(&vk, "not-hex", "1700000000", b""), Err(SigError::BadSigHex)));
    }
}
```

- [ ] **Step 2: Run tests, verify they fail.** `cargo test -p bot-discord signature::tests` — 7 todos.

- [ ] **Step 3: Add `rand_core` dev-dependency** if not transitively available. `ed25519-dalek 2` requires `rand_core` for keygen in tests:

```toml
[dev-dependencies]
# ... existing ...
rand_core = { version = "0.6", features = ["getrandom"] }
```

(The actual version may need to match what ed25519-dalek 2 uses — check `cargo tree`. Use whatever resolves cleanly.)

- [ ] **Step 4: Implement.**

```rust
pub fn parse_public_key(hex_key: &str) -> Result<VerifyingKey, SigError> {
    let bytes = hex::decode(hex_key).map_err(|_| SigError::BadKeyHex)?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| SigError::BadKeyBytes)?;
    VerifyingKey::from_bytes(&arr).map_err(|_| SigError::BadKeyBytes)
}

pub fn verify(
    key: &VerifyingKey,
    sig_hex: &str,
    timestamp: &str,
    body: &[u8],
) -> Result<(), SigError> {
    let sig_bytes = hex::decode(sig_hex).map_err(|_| SigError::BadSigHex)?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| SigError::BadSigBytes)?;
    let signature = Signature::from_bytes(&sig_arr);

    let mut msg = Vec::with_capacity(timestamp.len() + body.len());
    msg.extend_from_slice(timestamp.as_bytes());
    msg.extend_from_slice(body);

    key.verify(&msg, &signature).map_err(|_| SigError::VerifyFailed)
}
```

- [ ] **Step 5: Run tests, verify pass.** `cargo test -p bot-discord signature::tests` — 7/7.

- [ ] **Step 6: Full gate.** `cargo test -p bot-discord` — 18 + 7 = 25.

- [ ] **Step 7: Commit.**

```bash
git add apps/bot-discord/src/signature.rs apps/bot-discord/Cargo.toml Cargo.lock
git commit -m "feat(bot-discord): 4c Task 5 — Ed25519 signature verify" -- apps/bot-discord/src/signature.rs apps/bot-discord/Cargo.toml Cargo.lock
```

---

## Task 6: `action` + `dm` modules — twilight-http outbound

**Files:**
- Modify: `apps/bot-discord/src/action.rs`
- Modify: `apps/bot-discord/src/dm.rs`

- [ ] **Step 1: Read twilight-http 0.16 API.** Look at `twilight_http::Client::builder()`, the `proxy(...)` method (or equivalent for redirecting to a stub), and the request methods:
  - `client.add_guild_member_role(guild_id, user_id, role_id).await?` for role grant.
  - `client.create_private_channel(user_id).await?` for opening a DM channel.
  - `client.create_message(channel_id).content("...").await?` for sending a DM.
  
  The exact method names and request builder shapes may have shifted across twilight versions. **Verify against `cargo doc -p twilight-http` or the source tree** before writing the code below — adapt if signatures differ.

- [ ] **Step 2: Write `action.rs` with failing tests.**

```rust
//! Discord role-grant + role-hierarchy validation via twilight-http.

#![allow(dead_code)] // Consumed by Tasks 7 (callback) and 9 (modal validation).

use crate::action_config::DiscordAction;
use std::sync::Arc;
use twilight_http::Client;
use twilight_model::id::{marker::{GuildMarker, RoleMarker, UserMarker}, Id};

pub struct ActionContext {
    pub http: Arc<Client>,
    pub guild_id: Id<GuildMarker>,
    pub user_id: Id<UserMarker>,
    pub action: DiscordAction,
}

#[derive(Debug, thiserror::Error)]
pub enum ActionError {
    #[error("discord api: {0}")]
    Api(String),
    #[error("bot lacks manage_roles or role hierarchy is wrong")]
    InsufficientPermissions,
    #[error("user is not a member of the guild")]
    UserNotMember,
}

/// Grant the configured role to `user_id` in `guild_id`.
pub async fn grant_role(ctx: &ActionContext) -> Result<(), ActionError> { todo!() }

/// Validate that the bot's top role is positioned above `role_id` in the guild.
/// Used by /configure to fail fast on misconfiguration.
pub async fn validate_role_hierarchy(
    http: &Client,
    guild_id: Id<GuildMarker>,
    role_id: Id<RoleMarker>,
    bot_user_id: Id<UserMarker>,
) -> Result<(), ActionError> { todo!() }

#[cfg(test)]
mod tests {
    use super::*;
    use crate::action_config::Action;
    use axum::{routing::{get, put}, Json, Router};
    use serde_json::{json, Value};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;
    use twilight_http::Client;

    type Captured = Arc<Mutex<Vec<(String, String, Value)>>>; // (method, path, body)

    async fn stub_discord() -> (Arc<Client>, Captured) {
        let captured: Captured = Arc::new(Mutex::new(Vec::new()));
        let cap_put = captured.clone();
        let cap_get = captured.clone();
        let app = Router::new()
            .route(
                "/api/v10/guilds/{guild_id}/members/{user_id}/roles/{role_id}",
                put(move |axum::extract::Path((g, u, r)): axum::extract::Path<(String, String, String)>| {
                    let cap = cap_put.clone();
                    async move {
                        cap.lock().unwrap().push(("PUT".into(), format!("/{g}/{u}/{r}"), json!({})));
                        (axum::http::StatusCode::NO_CONTENT, "")
                    }
                }),
            )
            .route(
                "/api/v10/guilds/{guild_id}/roles",
                get(move |axum::extract::Path(g): axum::extract::Path<String>| {
                    let cap = cap_get.clone();
                    async move {
                        cap.lock().unwrap().push(("GET".into(), format!("/{g}/roles"), json!({})));
                        Json(json!([
                            {"id": "100", "name": "everyone", "position": 0, "managed": false, "mentionable": false, "hoist": false, "color": 0, "permissions": "0"},
                            {"id": "200", "name": "bot-top",  "position": 5, "managed": true,  "mentionable": false, "hoist": false, "color": 0, "permissions": "0"},
                            {"id": "300", "name": "members",  "position": 3, "managed": false, "mentionable": false, "hoist": false, "color": 0, "permissions": "0"}
                        ]))
                    }
                }),
            )
            .route(
                "/api/v10/guilds/{guild_id}/members/{user_id}",
                get(move |_path: axum::extract::Path<(String, String)>| async move {
                    Json(json!({
                        "user": {"id": "999", "username": "bot", "discriminator": "0", "global_name": null, "avatar": null},
                        "roles": ["200"],
                        "joined_at": "2026-01-01T00:00:00+00:00",
                        "deaf": false,
                        "mute": false,
                        "flags": 0
                    }))
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });

        let http = Client::builder()
            .token("Bot test-token".into())
            .proxy(format!("127.0.0.1:{}", addr.port()), true)
            .build();
        (Arc::new(http), captured)
    }

    #[tokio::test]
    async fn grant_role_issues_put_against_correct_path() {
        let (http, captured) = stub_discord().await;
        let ctx = ActionContext {
            http: http.clone(),
            guild_id: Id::new(7777),
            user_id: Id::new(42),
            action: DiscordAction {
                action: Action::GrantRole,
                role_id: 300,
                welcome_message: None,
                require_age_over_18: false,
            },
        };
        grant_role(&ctx).await.unwrap();

        let calls = captured.lock().unwrap();
        let put_calls: Vec<_> = calls.iter().filter(|(m, _, _)| m == "PUT").collect();
        assert_eq!(put_calls.len(), 1);
        assert_eq!(put_calls[0].1, "/7777/42/300");
    }

    #[tokio::test]
    async fn validate_role_hierarchy_accepts_bot_above_target() {
        let (http, _) = stub_discord().await;
        // Bot top role (200) at position 5, target (300) at position 3 → OK.
        validate_role_hierarchy(&http, Id::new(7777), Id::new(300), Id::new(999)).await.unwrap();
    }

    #[tokio::test]
    async fn validate_role_hierarchy_rejects_bot_below_target() {
        // Add a stub variant that swaps positions. For simplicity, reuse stub_discord
        // but assert against a target role with higher position. Position 6 > bot's 5.
        // — In this fixture there's no role at position 6. Instead, target the
        // bot's own role (200, pos=5) which is NOT strictly above itself.
        let (http, _) = stub_discord().await;
        let result = validate_role_hierarchy(&http, Id::new(7777), Id::new(200), Id::new(999)).await;
        assert!(matches!(result, Err(ActionError::InsufficientPermissions)));
    }
}
```

- [ ] **Step 3: Run, verify they fail.** `cargo test -p bot-discord action::tests` — 3 todos.

- [ ] **Step 4: Implement `action.rs`.**

```rust
pub async fn grant_role(ctx: &ActionContext) -> Result<(), ActionError> {
    let role_id = Id::<RoleMarker>::new(ctx.action.role_id);
    ctx.http
        .add_guild_member_role(ctx.guild_id, ctx.user_id, role_id)
        .await
        .map(|_| ())
        .map_err(|e| {
            let s = e.to_string();
            tracing::warn!(error = %s, "grant_role failed");
            if s.contains("403") { ActionError::InsufficientPermissions }
            else if s.contains("404") { ActionError::UserNotMember }
            else { ActionError::Api(s) }
        })
}

pub async fn validate_role_hierarchy(
    http: &Client,
    guild_id: Id<GuildMarker>,
    role_id: Id<RoleMarker>,
    bot_user_id: Id<UserMarker>,
) -> Result<(), ActionError> {
    let roles = http
        .roles(guild_id)
        .await
        .map_err(|e| ActionError::Api(e.to_string()))?
        .model()
        .await
        .map_err(|e| ActionError::Api(e.to_string()))?;

    let bot_member = http
        .guild_member(guild_id, bot_user_id)
        .await
        .map_err(|e| ActionError::Api(e.to_string()))?
        .model()
        .await
        .map_err(|e| ActionError::Api(e.to_string()))?;

    let bot_role_ids: std::collections::HashSet<_> = bot_member.roles.iter().copied().collect();
    let bot_top_position = roles
        .iter()
        .filter(|r| bot_role_ids.contains(&r.id))
        .map(|r| r.position)
        .max()
        .unwrap_or(0);

    let target_position = roles
        .iter()
        .find(|r| r.id == role_id)
        .map(|r| r.position)
        .ok_or_else(|| ActionError::Api(format!("role {role_id} not found in guild")))?;

    if bot_top_position > target_position {
        Ok(())
    } else {
        Err(ActionError::InsufficientPermissions)
    }
}
```

- [ ] **Step 5: Run, verify they pass.** `cargo test -p bot-discord action::tests` — 3/3.

- [ ] **Step 6: Write `dm.rs`.**

```rust
//! Best-effort DM helper. Open a DM channel via REST, then send a message.
//! Returns Ok(false) on 403/blocked.

#![allow(dead_code)] // Consumed by Task 7 (callback).

use std::sync::Arc;
use twilight_http::Client;
use twilight_model::id::{marker::UserMarker, Id};

#[derive(Debug, thiserror::Error)]
pub enum DmError {
    #[error("discord api: {0}")]
    Api(String),
}

pub async fn dm_user(http: &Arc<Client>, user_id: Id<UserMarker>, text: &str) -> Result<bool, DmError> {
    let channel = match http.create_private_channel(user_id).await {
        Ok(c) => c,
        Err(e) => {
            let s = e.to_string();
            if s.contains("403") || s.to_lowercase().contains("cannot send messages") {
                tracing::warn!(error = %s, "create_private_channel blocked");
                return Ok(false);
            }
            return Err(DmError::Api(s));
        }
    };

    let channel = channel.model().await.map_err(|e| DmError::Api(e.to_string()))?;

    match http.create_message(channel.id).content(text).await {
        Ok(_) => Ok(true),
        Err(e) => {
            let s = e.to_string();
            if s.contains("403") || s.to_lowercase().contains("blocked") {
                tracing::warn!(error = %s, "create_message blocked");
                Ok(false)
            } else {
                Err(DmError::Api(s))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{response::Json, routing::post, Router};
    use serde_json::{json, Value};
    use std::sync::{Arc, Mutex};

    #[tokio::test]
    async fn dm_user_happy_path_opens_channel_then_sends() {
        let calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let c1 = calls.clone();
        let c2 = calls.clone();
        let app = Router::new()
            .route(
                "/api/v10/users/@me/channels",
                post(move |_: axum::Json<Value>| {
                    let c = c1.clone();
                    async move {
                        c.lock().unwrap().push("create_private_channel".into());
                        Json(json!({"id": "999", "type": 1}))
                    }
                }),
            )
            .route(
                "/api/v10/channels/{channel_id}/messages",
                post(move |_path: axum::extract::Path<String>, _: axum::Json<Value>| {
                    let c = c2.clone();
                    async move {
                        c.lock().unwrap().push("create_message".into());
                        Json(json!({"id": "1", "channel_id": "999", "content": "ok"}))
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
        let http = Arc::new(
            Client::builder()
                .token("Bot test-token".into())
                .proxy(format!("127.0.0.1:{}", addr.port()), true)
                .build()
        );

        let ok = dm_user(&http, Id::new(42), "hi").await.unwrap();
        assert!(ok);
        let got = calls.lock().unwrap().clone();
        assert_eq!(got, vec!["create_private_channel", "create_message"]);
    }
}
```

- [ ] **Step 7: Run dm tests.** `cargo test -p bot-discord dm::tests` — 1/1.

- [ ] **Step 8: Full gate.** `cargo test -p bot-discord` — 25 + 3 + 1 = 29.

- [ ] **Step 9: Commit.**

```bash
git add apps/bot-discord/src/action.rs apps/bot-discord/src/dm.rs
git commit -m "feat(bot-discord): 4c Task 6 — action (role grant + hierarchy) + dm helper" -- apps/bot-discord/src/action.rs apps/bot-discord/src/dm.rs
```

---

## Task 7: `handlers/callback.rs` — OIDC callback handler

**Files:**
- Modify: `apps/bot-discord/src/handlers/callback.rs`
- Modify: `apps/bot-discord/src/http.rs`

- [ ] **Step 1: Implement `callback.rs`.**

```rust
//! GET /callback/{install_id}?state=...&code=...

use crate::action::{self, ActionContext};
use crate::action_config::DiscordAction;
use crate::dm;
use crate::view::{self, ClaimsUnsatisfied, Success};
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use siwq_rp::{platform::Platform, BotCore, InstallId};
use std::sync::Arc;
use twilight_http::Client;
use twilight_model::id::{marker::{GuildMarker, UserMarker}, Id};

#[derive(Clone)]
pub struct CallbackState {
    pub core: Arc<BotCore>,
    pub http: Arc<Client>,
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    pub state: String,
    pub code: String,
}

pub async fn callback(
    State(s): State<CallbackState>,
    Path(install_id): Path<i64>,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let install_id = InstallId(install_id);
    match s.core.handle_callback(Platform::Discord, install_id, &q.state, &q.code).await {
        Ok(out) => {
            let action = match DiscordAction::from_json(&out.install.action_config_json) {
                Ok(a) => a,
                Err(e) => {
                    tracing::error!(error = %e, "malformed action_config_json");
                    return html(StatusCode::INTERNAL_SERVER_ERROR,
                        view::render_internal_error("Install configuration is malformed."));
                }
            };

            // Parse guild_id from the install row's server_group_id.
            let guild_id = match out.install.server_group_id.parse::<u64>() {
                Ok(n) => Id::<GuildMarker>::new(n),
                Err(_) => {
                    tracing::error!(server_group_id = %out.install.server_group_id, "non-numeric guild_id");
                    return html(StatusCode::INTERNAL_SERVER_ERROR,
                        view::render_internal_error("Install configuration is malformed."));
                }
            };
            let user_id = match out.chat_user_id.parse::<u64>() {
                Ok(n) => Id::<UserMarker>::new(n),
                Err(_) => {
                    tracing::error!(chat_user_id = %out.chat_user_id, "non-numeric user_id");
                    return html(StatusCode::INTERNAL_SERVER_ERROR,
                        view::render_internal_error("Internal error."));
                }
            };

            if !out.install_satisfies_claims {
                let html_body = view::render_claims_unsatisfied(&ClaimsUnsatisfied {
                    require_age_over_18: action.require_age_over_18,
                });
                let _ = dm::dm_user(&s.http, user_id, "Your verification was recorded but the server's policy was not satisfied. No role was granted.").await;
                return html(StatusCode::OK, html_body);
            }

            // Grant role.
            let ctx = ActionContext {
                http: s.http.clone(),
                guild_id,
                user_id,
                action: action.clone(),
            };
            if let Err(e) = action::grant_role(&ctx).await {
                tracing::error!(error = %e, "grant_role failed");
                return html(StatusCode::INTERNAL_SERVER_ERROR,
                    view::render_internal_error("Verified, but role grant failed."));
            }

            // Best-effort DM.
            let dm_text = format!(
                "Verified. You now have access in this server.{}",
                action.welcome_message.as_deref().map(|w| format!("\n\n{w}")).unwrap_or_default(),
            );
            let _ = dm::dm_user(&s.http, user_id, &dm_text).await;

            // Best-effort: fetch the guild name for the success page. If it fails, fall back to "the server".
            let server_name = s.http
                .guild(guild_id)
                .await
                .ok()
                .map(|r| async move { r.model().await.ok().map(|g| g.name) })
                .map(|fut| async { fut.await })
                .unwrap_or_else(|| Box::pin(async { None }))
                .await
                .unwrap_or_else(|| "the server".to_string());

            html(StatusCode::OK, view::render_success(&Success {
                server_name,
                welcome_message: action.welcome_message,
            }))
        }
        Err(e) => {
            tracing::warn!(error = %e, "handle_callback failed");
            html(StatusCode::BAD_REQUEST, view::render_failure(&e))
        }
    }
}

fn html(status: StatusCode, body: String) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store, no-cache, must-revalidate"),
            (header::PRAGMA, "no-cache"),
        ],
        body,
    )
        .into_response()
}
```

Note: the `s.http.guild(guild_id).await` chain to fetch guild name is awkward in async (can't easily borrow inside a `.map(|r| async ...)`). Replace with a clean blocking-style `match` if the closure dance doesn't compile:

```rust
let server_name = match s.http.guild(guild_id).await {
    Ok(req) => match req.model().await {
        Ok(g) => g.name,
        Err(_) => "the server".to_string(),
    },
    Err(_) => "the server".to_string(),
};
```

Use the cleaner match form. (The earlier closure form is for reference; don't ship it.)

- [ ] **Step 2: Mount the route in `http.rs`.**

```rust
//! axum::Router builder.

use axum::{routing::get, Router};
use crate::handlers::{callback, health};

pub fn router(callback_state: callback::CallbackState) -> Router {
    Router::new()
        .route("/healthz", get(health::healthz))
        .route("/callback/{install_id}", get(callback::callback).with_state(callback_state))
}
```

Drop the existing `http::tests` module (no point unit-testing the route wiring with a constructed `CallbackState`; integration test covers it).

- [ ] **Step 3: Adjust `main.rs`** to early-return + keep types alive:

```rust
//! apps/bot-discord — Sign in with QES for Discord guilds.

use bot_discord::http;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "bot_discord=info,siwq_rp=info".into()),
        )
        .init();

    tracing::info!("scaffold-only — Task 10 wires real state");
    return Ok(());

    #[allow(unreachable_code)]
    {
        let _app = http::router(unimplemented!("Task 10 wires CallbackState"));
    }
}
```

(Lib/bin split helps here: items used by handlers::callback are re-exported via lib.rs, so dead_code analysis sees them through the test path even without the unreachable block. But keep the block as belt-and-suspenders.)

- [ ] **Step 4: Run tests.** `cargo test -p bot-discord` — 29 (no new tests in this task; the integration test in Task 10 covers the callback).

- [ ] **Step 5: Commit.**

```bash
git add apps/bot-discord/src/handlers/callback.rs apps/bot-discord/src/http.rs apps/bot-discord/src/main.rs
git commit -m "feat(bot-discord): 4c Task 7 — OIDC callback handler" -- apps/bot-discord/src/handlers/callback.rs apps/bot-discord/src/http.rs apps/bot-discord/src/main.rs
```

---

## Task 8: `commands` + `registrar` modules

**Files:**
- Modify: `apps/bot-discord/src/commands.rs`
- Modify: `apps/bot-discord/src/registrar.rs`

- [ ] **Step 1: Implement `commands.rs`** with command definitions as Rust constants.

```rust
//! Slash command definitions for /verify, /status, /configure, /revoke.

#![allow(dead_code)] // Consumed by Task 9 (dispatch) and registrar.

use serde::Serialize;

/// MANAGE_GUILD permission bitmask, as a stringified u64 per Discord's API.
pub const PERM_MANAGE_GUILD: &str = "32";

/// Command name constants — single source of truth for the names.
pub const CMD_VERIFY: &str = "verify";
pub const CMD_STATUS: &str = "status";
pub const CMD_CONFIGURE: &str = "configure";
pub const CMD_REVOKE: &str = "revoke";

/// One slash command definition, ready to POST to Discord.
#[derive(Debug, Serialize)]
pub struct CommandDef {
    pub name: &'static str,
    pub description: &'static str,
    #[serde(rename = "type")]
    pub kind: u8,                          // 1 = CHAT_INPUT
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_member_permissions: Option<&'static str>,
    pub dm_permission: bool,
}

pub fn all_commands() -> Vec<CommandDef> {
    vec![
        CommandDef {
            name: CMD_VERIFY,
            description: "Verify your identity with Sign in with QES",
            kind: 1,
            default_member_permissions: None,
            dm_permission: false,
        },
        CommandDef {
            name: CMD_STATUS,
            description: "Show this server's bot configuration (admins only)",
            kind: 1,
            default_member_permissions: Some(PERM_MANAGE_GUILD),
            dm_permission: false,
        },
        CommandDef {
            name: CMD_CONFIGURE,
            description: "Configure Sign in with QES for this server (admins only)",
            kind: 1,
            default_member_permissions: Some(PERM_MANAGE_GUILD),
            dm_permission: false,
        },
        CommandDef {
            name: CMD_REVOKE,
            description: "Revoke a member's verification (admins only)",
            kind: 1,
            default_member_permissions: Some(PERM_MANAGE_GUILD),
            dm_permission: false,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_commands_returns_four() {
        assert_eq!(all_commands().len(), 4);
    }

    #[test]
    fn verify_is_open_to_everyone() {
        let cmds = all_commands();
        let verify = cmds.iter().find(|c| c.name == CMD_VERIFY).unwrap();
        assert!(verify.default_member_permissions.is_none());
    }

    #[test]
    fn admin_commands_are_manage_guild_gated() {
        let cmds = all_commands();
        for name in &[CMD_STATUS, CMD_CONFIGURE, CMD_REVOKE] {
            let c = cmds.iter().find(|c| c.name == *name).unwrap();
            assert_eq!(c.default_member_permissions, Some(PERM_MANAGE_GUILD));
        }
    }

    #[test]
    fn command_def_serializes_to_expected_shape() {
        let v = serde_json::to_value(&all_commands()[0]).unwrap();
        assert_eq!(v["name"], "verify");
        assert_eq!(v["type"], 1);
        assert_eq!(v["dm_permission"], false);
        assert!(v.get("default_member_permissions").is_none(), "verify should NOT have the field set");
    }
}
```

- [ ] **Step 2: Run command tests.** `cargo test -p bot-discord commands::tests` — 4/4.

- [ ] **Step 3: Implement `registrar.rs`** with the startup registration call.

```rust
//! Register slash commands at startup.
//!
//! Discord upserts commands by name within `PUT /applications/{app_id}/commands`.
//! Safe to call every boot.

#![allow(dead_code)] // Called from main.rs in Task 10.

use crate::commands;
use serde::Deserialize;
use std::sync::Arc;
use twilight_http::Client;
use twilight_model::id::{marker::ApplicationMarker, Id};

#[derive(Debug, thiserror::Error)]
pub enum RegistrarError {
    #[error("discord api: {0}")]
    Api(String),
}

#[derive(Deserialize)]
struct RegisteredCommand {
    id: String,
    name: String,
}

pub async fn register_all(
    http: &Arc<Client>,
    application_id: Id<ApplicationMarker>,
) -> Result<(), RegistrarError> {
    let cmds = commands::all_commands();
    let body = serde_json::to_value(&cmds).expect("CommandDef always serializes");

    // twilight-http exposes `interaction(app_id).set_global_commands(&[...])` but it
    // takes its own `Command` type which is heavier than we need. Use the raw client
    // path: POST /applications/{app_id}/commands via the request method.
    //
    // If `Client::request` is not directly available, fall back to building a request
    // via Discord's REST URL. The implementer should verify against twilight-http 0.16
    // docs and adapt if needed.
    let _ = (http, application_id, body);
    todo!("call PUT /applications/{app_id}/commands with the serialized array")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{response::Json, routing::put, Router};
    use serde_json::{json, Value};
    use std::sync::{Arc, Mutex};

    #[tokio::test]
    async fn register_all_puts_to_applications_commands() {
        let captured: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
        let cap = captured.clone();
        let app = Router::new().route(
            "/api/v10/applications/{app_id}/commands",
            put(move |_path: axum::extract::Path<String>, Json(body): Json<Value>| {
                let cap = cap.clone();
                async move {
                    *cap.lock().unwrap() = Some(body);
                    Json(json!([]))
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
        let http = Arc::new(
            Client::builder()
                .token("Bot test-token".into())
                .proxy(format!("127.0.0.1:{}", addr.port()), true)
                .build()
        );

        register_all(&http, Id::new(123)).await.unwrap();
        let body = captured.lock().unwrap().clone().expect("PUT was called");
        let arr = body.as_array().expect("body is an array");
        assert_eq!(arr.len(), 4);
        let names: Vec<&str> = arr.iter().map(|v| v["name"].as_str().unwrap()).collect();
        assert!(names.contains(&"verify"));
        assert!(names.contains(&"configure"));
    }
}
```

The implementer must look up the exact twilight-http 0.16 method for `PUT /applications/{app_id}/commands`. Possible paths:
- `client.interaction(application_id).set_global_commands(&[...])` — takes twilight's `Command` struct.
- A lower-level builder via `client.request(...)` or similar.

If neither matches the expected request shape (our `CommandDef` serialization), the cleanest path is to manually issue the HTTP call via `reqwest` directly with the bot token in the Authorization header. The stub test above validates the URL path and body shape — adapt the implementation to make the test pass.

- [ ] **Step 4: Run registrar tests.** `cargo test -p bot-discord registrar::tests` — 1/1.

- [ ] **Step 5: Full gate.** `cargo test -p bot-discord` — 29 + 4 + 1 = 34.

- [ ] **Step 6: Commit.**

```bash
git add apps/bot-discord/src/commands.rs apps/bot-discord/src/registrar.rs
git commit -m "feat(bot-discord): 4c Task 8 — slash commands + startup registrar" -- apps/bot-discord/src/commands.rs apps/bot-discord/src/registrar.rs
```

---

## Task 9: `interactions` + `dispatch` + `modal` — the dynamic side

**Files:**
- Modify: `apps/bot-discord/src/handlers/interactions.rs`
- Modify: `apps/bot-discord/src/dispatch.rs`
- Modify: `apps/bot-discord/src/modal.rs`
- Modify: `apps/bot-discord/src/http.rs` (mount the route)

- [ ] **Step 1: Implement `modal.rs`.**

```rust
//! /configure modal definitions + MODAL_SUBMIT parser.

#![allow(dead_code)] // Consumed by dispatch.rs in this task.

use serde::Serialize;

pub const CONFIGURE_MODAL_CUSTOM_ID: &str = "configure-submit";
pub const FIELD_CLIENT_ID: &str = "client_id";
pub const FIELD_CLIENT_SECRET: &str = "client_secret";
pub const FIELD_ROLE_ID: &str = "role_id";
pub const FIELD_WELCOME: &str = "welcome_message";
pub const FIELD_REQUIRE_AGE: &str = "require_age_over_18";

/// JSON shape we return from APPLICATION_COMMAND /configure to open the modal.
/// Discord's interaction response shape, type=9 = MODAL.
pub fn configure_modal_response() -> serde_json::Value {
    serde_json::json!({
        "type": 9,
        "data": {
            "custom_id": CONFIGURE_MODAL_CUSTOM_ID,
            "title": "Configure Sign in with QES",
            "components": [
                row(text_input(FIELD_CLIENT_ID, "OIDC client_id", 1, true)),
                row(text_input(FIELD_CLIENT_SECRET, "OIDC client_secret", 1, true)),
                row(text_input(FIELD_ROLE_ID, "Role ID (snowflake)", 1, true)),
                row(text_input(FIELD_WELCOME, "Welcome message (optional)", 2, false)),
                row(text_input(FIELD_REQUIRE_AGE, "Require age over 18? yes/no", 1, true)),
            ]
        }
    })
}

fn row(component: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "type": 1,  // ACTION_ROW
        "components": [component]
    })
}

fn text_input(custom_id: &str, label: &str, style: u8, required: bool) -> serde_json::Value {
    serde_json::json!({
        "type": 4,  // TEXT_INPUT
        "custom_id": custom_id,
        "label": label,
        "style": style,  // 1 = Short, 2 = Paragraph
        "required": required,
    })
}

/// Parsed modal submission payload.
#[derive(Debug, Clone)]
pub struct ConfigureForm {
    pub client_id: String,
    pub client_secret: String,
    pub role_id: String,           // raw string; caller parses to u64
    pub welcome_message: Option<String>,
    pub require_age_over_18: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ModalParseError {
    #[error("modal field missing: {0}")]
    MissingField(&'static str),
    #[error("malformed modal payload")]
    Malformed,
}

/// Parse a MODAL_SUBMIT `interaction.data.components` array into a typed form.
/// The shape is Discord's: top-level array of action rows, each with a single
/// text-input component whose `custom_id` matches a field constant.
pub fn parse_modal_submit(data: &serde_json::Value) -> Result<ConfigureForm, ModalParseError> {
    let components = data
        .get("components")
        .and_then(|c| c.as_array())
        .ok_or(ModalParseError::Malformed)?;

    let mut client_id: Option<String> = None;
    let mut client_secret: Option<String> = None;
    let mut role_id: Option<String> = None;
    let mut welcome: Option<String> = None;
    let mut require_age_raw: Option<String> = None;

    for row in components {
        let inner = row
            .get("components")
            .and_then(|c| c.as_array())
            .and_then(|a| a.first())
            .ok_or(ModalParseError::Malformed)?;
        let cid = inner.get("custom_id").and_then(|v| v.as_str()).ok_or(ModalParseError::Malformed)?;
        let value = inner.get("value").and_then(|v| v.as_str()).unwrap_or("").to_string();
        match cid {
            FIELD_CLIENT_ID => client_id = Some(value),
            FIELD_CLIENT_SECRET => client_secret = Some(value),
            FIELD_ROLE_ID => role_id = Some(value),
            FIELD_WELCOME => {
                if !value.is_empty() {
                    welcome = Some(value);
                }
            }
            FIELD_REQUIRE_AGE => require_age_raw = Some(value),
            _ => {}
        }
    }

    let require_age_over_18 = require_age_raw
        .as_deref()
        .map(|s| matches!(s.trim().to_lowercase().as_str(), "yes" | "y" | "true"))
        .unwrap_or(false);

    Ok(ConfigureForm {
        client_id: client_id.ok_or(ModalParseError::MissingField("client_id"))?,
        client_secret: client_secret.ok_or(ModalParseError::MissingField("client_secret"))?,
        role_id: role_id.ok_or(ModalParseError::MissingField("role_id"))?,
        welcome_message: welcome,
        require_age_over_18,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn good_payload() -> serde_json::Value {
        json!({
            "components": [
                {"type": 1, "components": [{"type": 4, "custom_id": "client_id", "value": "abc"}]},
                {"type": 1, "components": [{"type": 4, "custom_id": "client_secret", "value": "xyz"}]},
                {"type": 1, "components": [{"type": 4, "custom_id": "role_id", "value": "12345"}]},
                {"type": 1, "components": [{"type": 4, "custom_id": "welcome_message", "value": "welcome!"}]},
                {"type": 1, "components": [{"type": 4, "custom_id": "require_age_over_18", "value": "yes"}]},
            ]
        })
    }

    #[test]
    fn parses_full_modal_submit() {
        let form = parse_modal_submit(&good_payload()).unwrap();
        assert_eq!(form.client_id, "abc");
        assert_eq!(form.client_secret, "xyz");
        assert_eq!(form.role_id, "12345");
        assert_eq!(form.welcome_message.as_deref(), Some("welcome!"));
        assert!(form.require_age_over_18);
    }

    #[test]
    fn welcome_blank_becomes_none() {
        let mut p = good_payload();
        p["components"][3]["components"][0]["value"] = json!("");
        let form = parse_modal_submit(&p).unwrap();
        assert!(form.welcome_message.is_none());
    }

    #[test]
    fn yes_no_parsing_is_case_insensitive() {
        let mut p = good_payload();
        for raw in ["No", "no", "NO", "false", "0", "anything-else"] {
            p["components"][4]["components"][0]["value"] = json!(raw);
            let f = parse_modal_submit(&p).unwrap();
            assert!(!f.require_age_over_18, "{raw} should be false");
        }
        for raw in ["Yes", "y", "YES", "true"] {
            p["components"][4]["components"][0]["value"] = json!(raw);
            let f = parse_modal_submit(&p).unwrap();
            assert!(f.require_age_over_18, "{raw} should be true");
        }
    }

    #[test]
    fn rejects_missing_client_id() {
        let mut p = good_payload();
        p["components"][0]["components"][0]["custom_id"] = json!("other");
        assert!(matches!(parse_modal_submit(&p), Err(ModalParseError::MissingField("client_id"))));
    }

    #[test]
    fn modal_response_shape_matches_discord_contract() {
        let v = configure_modal_response();
        assert_eq!(v["type"], 9);
        assert_eq!(v["data"]["custom_id"], "configure-submit");
        assert_eq!(v["data"]["components"].as_array().unwrap().len(), 5);
    }
}
```

- [ ] **Step 2: Run modal tests.** `cargo test -p bot-discord modal::tests` — 5/5.

- [ ] **Step 3: Implement `dispatch.rs`.**

```rust
//! Interaction routing. Pattern-match on type + name; delegate to per-command handlers.

#![allow(dead_code)] // Consumed by handlers::interactions.

use crate::action::validate_role_hierarchy;
use crate::action_config::{Action, DiscordAction};
use crate::commands::{CMD_CONFIGURE, CMD_REVOKE, CMD_STATUS, CMD_VERIFY};
use crate::modal::{self, ConfigureForm, CONFIGURE_MODAL_CUSTOM_ID};
use serde_json::{json, Value};
use siwq_rp::storage::InstallSpec;
use siwq_rp::{config::BotsRuntime, platform::Platform, BotCore, StartVerifyOutcome};
use std::sync::Arc;
use twilight_http::Client;
use twilight_model::id::{marker::{GuildMarker, RoleMarker, UserMarker}, Id};

#[derive(Clone)]
pub struct AppDeps {
    pub core: Arc<BotCore>,
    pub runtime: BotsRuntime,
    pub http: Arc<Client>,
    pub public_base_url: String,
}

/// Discord permissions bitfield bit for MANAGE_GUILD.
const PERM_MANAGE_GUILD_BIT: u64 = 0x20;

/// Build an ephemeral CHANNEL_MESSAGE_WITH_SOURCE response (type=4, flags=64).
pub fn ephemeral(content: &str) -> Value {
    json!({
        "type": 4,
        "data": { "content": content, "flags": 64 }
    })
}

/// Build a non-ephemeral CHANNEL_MESSAGE_WITH_SOURCE.
pub fn message(content: &str) -> Value {
    json!({ "type": 4, "data": { "content": content } })
}

/// Build a CHANNEL_MESSAGE_WITH_SOURCE with an inline button component (link style).
pub fn ephemeral_with_link(content: &str, button_label: &str, url: &str) -> Value {
    json!({
        "type": 4,
        "data": {
            "content": content,
            "flags": 64,
            "components": [
                {"type": 1, "components": [
                    {"type": 2, "style": 5, "label": button_label, "url": url}
                ]}
            ]
        }
    })
}

/// Pong (type=1) — response to a PING.
pub fn pong() -> Value {
    json!({ "type": 1 })
}

/// Top-level dispatcher: takes the parsed interaction JSON and returns the response JSON.
pub async fn dispatch(deps: &AppDeps, interaction: &Value) -> Value {
    match interaction.get("type").and_then(|v| v.as_u64()) {
        Some(1) => pong(),
        Some(2) => dispatch_application_command(deps, interaction).await,
        Some(5) => dispatch_modal_submit(deps, interaction).await,
        _ => ephemeral("Unsupported interaction type."),
    }
}

async fn dispatch_application_command(deps: &AppDeps, interaction: &Value) -> Value {
    let name = interaction
        .get("data")
        .and_then(|d| d.get("name"))
        .and_then(|n| n.as_str())
        .unwrap_or("");
    match name {
        n if n == CMD_VERIFY => handle_verify(deps, interaction).await,
        n if n == CMD_STATUS => handle_status(deps, interaction).await,
        n if n == CMD_CONFIGURE => handle_configure_open(deps, interaction).await,
        n if n == CMD_REVOKE => ephemeral("Revoke is not implemented in MVP. Manual sqlite deletion is the workaround."),
        _ => ephemeral("Unknown command."),
    }
}

fn caller_is_admin(interaction: &Value) -> bool {
    interaction
        .get("member")
        .and_then(|m| m.get("permissions"))
        .and_then(|p| p.as_str())
        .and_then(|s| s.parse::<u64>().ok())
        .map(|bits| bits & PERM_MANAGE_GUILD_BIT != 0)
        .unwrap_or(false)
}

fn guild_id_of(interaction: &Value) -> Option<u64> {
    interaction.get("guild_id").and_then(|v| v.as_str()).and_then(|s| s.parse::<u64>().ok())
}

fn caller_user_id(interaction: &Value) -> Option<u64> {
    interaction
        .get("member")
        .and_then(|m| m.get("user"))
        .or_else(|| interaction.get("user"))
        .and_then(|u| u.get("id"))
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<u64>().ok())
}

async fn handle_verify(deps: &AppDeps, interaction: &Value) -> Value {
    let Some(guild_id) = guild_id_of(interaction) else {
        return ephemeral("This command must be run in a server.");
    };
    let Some(user_id) = caller_user_id(interaction) else {
        return ephemeral("Internal error: could not identify caller.");
    };

    match deps.core.start_verify(Platform::Discord, &guild_id.to_string(), &user_id.to_string()).await {
        Ok(StartVerifyOutcome::NotConfigured) =>
            ephemeral("This server isn't set up. Ask an admin to run /configure."),
        Ok(StartVerifyOutcome::AlreadyVerified { .. }) =>
            ephemeral("You're already verified."),
        Ok(StartVerifyOutcome::DeepLink { url, .. }) =>
            ephemeral_with_link("Tap below to verify. Link expires in 10 min.", "Verify your identity", &url),
        Err(e) => {
            tracing::warn!(error = %e, "start_verify failed");
            ephemeral("Internal error. Contact your server admin.")
        }
    }
}

async fn handle_status(deps: &AppDeps, interaction: &Value) -> Value {
    if !caller_is_admin(interaction) {
        return ephemeral("Only server admins can run /status.");
    }
    let Some(guild_id) = guild_id_of(interaction) else {
        return ephemeral("This command must be run in a server.");
    };
    match deps.core.get_install(Platform::Discord, &guild_id.to_string()).await {
        Ok(None) => ephemeral("Not configured. Run /configure."),
        Ok(Some(i)) => {
            let line = format!(
                "Configured.\nclient_id: {}\nredirect_uri: {}",
                i.oidc_client_id, i.redirect_uri,
            );
            ephemeral(&line)
        }
        Err(e) => {
            tracing::warn!(error = %e, "get_install failed");
            ephemeral("Internal error. Contact your server admin.")
        }
    }
}

async fn handle_configure_open(_deps: &AppDeps, interaction: &Value) -> Value {
    if !caller_is_admin(interaction) {
        return ephemeral("Only server admins can run /configure.");
    }
    // Open the modal. Submission is handled by dispatch_modal_submit.
    modal::configure_modal_response()
}

async fn dispatch_modal_submit(deps: &AppDeps, interaction: &Value) -> Value {
    let custom_id = interaction
        .get("data")
        .and_then(|d| d.get("custom_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    match custom_id {
        s if s == CONFIGURE_MODAL_CUSTOM_ID => handle_configure_submit(deps, interaction).await,
        _ => ephemeral("Unknown modal submission."),
    }
}

async fn handle_configure_submit(deps: &AppDeps, interaction: &Value) -> Value {
    if !caller_is_admin(interaction) {
        return ephemeral("Only server admins can submit /configure.");
    }
    let Some(guild_id_num) = guild_id_of(interaction) else {
        return ephemeral("This must be run in a server.");
    };
    let Some(admin_user_id) = caller_user_id(interaction) else {
        return ephemeral("Internal error.");
    };
    let data = interaction.get("data").cloned().unwrap_or(json!({}));
    let form: ConfigureForm = match modal::parse_modal_submit(&data) {
        Ok(f) => f,
        Err(e) => return ephemeral(&format!("Modal parse error: {e}.")),
    };

    let role_id: u64 = match form.role_id.parse() {
        Ok(n) => n,
        Err(_) => return ephemeral("role_id is not a valid snowflake number."),
    };

    // Validate role hierarchy. Bot's own user_id is in interaction.application_id.
    let bot_user_id: u64 = interaction
        .get("application_id")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if let Err(e) = validate_role_hierarchy(
        &deps.http,
        Id::<GuildMarker>::new(guild_id_num),
        Id::<RoleMarker>::new(role_id),
        Id::<UserMarker>::new(bot_user_id),
    ).await {
        return ephemeral(&format!("Role validation failed: {e}. Make sure my top role is above the target role and I have Manage Roles."));
    }

    // Wrap secret, build action_config.
    let wrapped = deps.runtime.wrap_secret(&form.client_secret);
    let action = DiscordAction {
        action: Action::GrantRole,
        role_id,
        welcome_message: form.welcome_message.clone(),
        require_age_over_18: form.require_age_over_18,
    };

    // First upsert — get install_id.
    let spec = InstallSpec {
        platform: Platform::Discord,
        server_group_id: guild_id_num.to_string(),
        oidc_client_id: form.client_id.clone(),
        oidc_client_secret: wrapped.clone(),
        redirect_uri: String::new(),
        action_config_json: action.to_json(),
        created_by_email: format!("discord:{admin_user_id}"),
    };
    let install_id = match deps.core.upsert_install(spec).await {
        Ok(id) => id,
        Err(e) => {
            tracing::error!(error = %e, "upsert_install failed");
            return ephemeral("Internal error during configuration.");
        }
    };

    let redirect_uri = format!("{}/callback/{}", deps.public_base_url, install_id.0);
    let spec2 = InstallSpec {
        platform: Platform::Discord,
        server_group_id: guild_id_num.to_string(),
        oidc_client_id: form.client_id,
        oidc_client_secret: wrapped,
        redirect_uri: redirect_uri.clone(),
        action_config_json: action.to_json(),
        created_by_email: format!("discord:{admin_user_id}"),
    };
    if let Err(e) = deps.core.upsert_install(spec2).await {
        tracing::error!(error = %e, "upsert_install (redirect_uri) failed");
        return ephemeral("Internal error during configuration.");
    }

    ephemeral(&format!(
        "Configured. Your redirect_uri is:\n{redirect_uri}\nRegister this URL with your IdP's OIDC client, then members can run /verify."
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn caller_is_admin_reads_manage_guild_bit() {
        let i = json!({"member": {"permissions": "32"}});
        assert!(caller_is_admin(&i));
        let i = json!({"member": {"permissions": "0"}});
        assert!(!caller_is_admin(&i));
    }

    #[test]
    fn guild_id_of_parses_string_snowflake() {
        let i = json!({"guild_id": "1234567890123456789"});
        assert_eq!(guild_id_of(&i), Some(1234567890123456789));
    }

    #[test]
    fn pong_returns_type_1() {
        let v = pong();
        assert_eq!(v["type"], 1);
    }
}
```

- [ ] **Step 4: Run dispatch tests.** `cargo test -p bot-discord dispatch::tests` — 3/3.

- [ ] **Step 5: Implement `handlers/interactions.rs`** (the axum POST handler).

```rust
//! POST /discord/interactions

use crate::dispatch::{self, AppDeps};
use crate::signature;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use ed25519_dalek::VerifyingKey;

#[derive(Clone)]
pub struct InteractionState {
    pub deps: AppDeps,
    pub public_key: VerifyingKey,
}

pub async fn interactions(
    State(s): State<InteractionState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let sig = headers.get("x-signature-ed25519").and_then(|v| v.to_str().ok()).unwrap_or("");
    let ts = headers.get("x-signature-timestamp").and_then(|v| v.to_str().ok()).unwrap_or("");

    if let Err(e) = signature::verify(&s.public_key, sig, ts, &body) {
        tracing::warn!(error = %e, "invalid Discord signature");
        return (StatusCode::UNAUTHORIZED, "invalid signature").into_response();
    }

    let interaction: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "malformed interaction body");
            return (StatusCode::BAD_REQUEST, "malformed interaction").into_response();
        }
    };

    let response = dispatch::dispatch(&s.deps, &interaction).await;
    (StatusCode::OK, [(axum::http::header::CONTENT_TYPE, "application/json")], serde_json::to_string(&response).expect("response always serializable")).into_response()
}

#[cfg(test)]
mod tests {
    // Integration tests live in tests/integration.rs.
    // Unit-testing this handler requires building a full InteractionState (AppDeps +
    // a real BotCore against a mock IdP) — that scaffold belongs in the integration
    // test. Skip per-module tests here.
}
```

- [ ] **Step 6: Mount the route in `http.rs`.**

```rust
//! axum::Router builder.

use axum::{routing::{get, post}, Router};
use crate::handlers::{callback, health, interactions};

pub fn router(callback_state: callback::CallbackState, interaction_state: interactions::InteractionState) -> Router {
    Router::new()
        .route("/healthz", get(health::healthz))
        .route("/callback/{install_id}", get(callback::callback).with_state(callback_state))
        .route("/discord/interactions", post(interactions::interactions).with_state(interaction_state))
}
```

Update `main.rs` to thread the new state arg (still under the early-return scaffold):

```rust
#[allow(unreachable_code)]
{
    let _app = http::router(
        unimplemented!("Task 10 wires CallbackState"),
        unimplemented!("Task 10 wires InteractionState"),
    );
}
```

- [ ] **Step 7: Full gate.** `cargo test -p bot-discord` — 34 + 5 (modal) + 3 (dispatch) = 42.

- [ ] **Step 8: Commit.**

```bash
git add apps/bot-discord/src/dispatch.rs apps/bot-discord/src/modal.rs apps/bot-discord/src/handlers/interactions.rs apps/bot-discord/src/http.rs apps/bot-discord/src/main.rs
git commit -m "feat(bot-discord): 4c Task 9 — interactions handler + dispatch + modal" -- apps/bot-discord/src/dispatch.rs apps/bot-discord/src/modal.rs apps/bot-discord/src/handlers/interactions.rs apps/bot-discord/src/http.rs apps/bot-discord/src/main.rs
```

---

## Task 10: Integration test + main wiring + deploy artifacts

**Files:**
- Create: `apps/bot-discord/tests/integration.rs`
- Create: `apps/bot-discord/Dockerfile`
- Create: `apps/bot-discord/fly.toml`
- Create: `apps/bot-discord/README.md`
- Create: `apps/bot-discord/.dockerignore`
- Modify: `apps/bot-discord/src/main.rs`

- [ ] **Step 1: Generate ES256 fixture keys** (same recipe as 4a Task 8 / 4b Task 10):

```bash
openssl ecparam -name prime256v1 -genkey -noout -out /tmp/discord_priv_sec1.pem
openssl pkcs8 -topk8 -nocrypt -in /tmp/discord_priv_sec1.pem -out /tmp/discord_priv_pkcs8.pem
cat /tmp/discord_priv_pkcs8.pem      # → ES256_PRIV_PEM
openssl ec -in /tmp/discord_priv_sec1.pem -pubout -text -noout
# Drop leading 04 from pub hex, split X || Y, base64url-no-pad each → JWKS_JSON
```

Bake as `const ES256_PRIV_PEM` + `const JWKS_JSON` at the top of `tests/integration.rs`.

- [ ] **Step 2: Generate Ed25519 fixture keys** for the signed-interaction tests. In test code use `SigningKey::generate(&mut OsRng)`; capture the `VerifyingKey` for the InteractionState. Tests bridge by signing each test request with the fixture private key matching the bot's configured public key.

- [ ] **Step 3: Write the integration test rig.**

```rust
//! End-to-end bot-discord tests against mock IdP + stub Discord REST.

use axum::body::Body;
use axum::http::Request;
use axum::routing::{get, post, put};
use axum::{response::Json, Router};
use bot_discord::dispatch::AppDeps;
use bot_discord::handlers::callback::{callback, CallbackState};
use bot_discord::handlers::interactions::{interactions, InteractionState};
use bot_discord::http as bot_http;
use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;
use serde_json::{json, Value};
use siwq_rp::config::BotsRuntime;
use siwq_rp::core::{BotCore, BotCoreConfig, StartVerifyOutcome};
use siwq_rp::platform::Platform;
use siwq_rp::storage::{sqlite::SqliteStorage, InstallSpec, Storage};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tower::ServiceExt;
use twilight_http::Client;

const ES256_PRIV_PEM: &str = /* PASTE REAL PEM */ "";
const JWKS_JSON: &str = /* PASTE REAL JWKS */ "";

#[derive(Default)]
struct Captures {
    calls: Vec<(String, String, Value)>, // (method, path, body)
    grant_role_should_403: bool,
    dm_should_403: bool,
}

async fn spawn_mock_idp(include_age_over_18: bool) -> String {
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct TokenForm {
        grant_type: String,
        code: String,
        redirect_uri: String,
        client_id: String,
        client_secret: String,
        code_verifier: String,
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let issuer = base.clone();

    let app = Router::new()
        .route("/.well-known/openid-configuration", {
            let b = base.clone();
            get(move || {
                let b = b.clone();
                async move {
                    Json(json!({
                        "issuer": b,
                        "authorization_endpoint": format!("{b}/authorize"),
                        "token_endpoint": format!("{b}/token"),
                        "jwks_uri": format!("{b}/jwks"),
                        "id_token_signing_alg_values_supported": ["ES256"]
                    }))
                }
            })
        })
        .route("/jwks", get(|| async {
            Json(serde_json::from_str::<Value>(JWKS_JSON).unwrap())
        }))
        .route("/token", post({
            let issuer = issuer.clone();
            move |axum::extract::Form(f): axum::extract::Form<TokenForm>| {
                let issuer = issuer.clone();
                async move {
                    let _ = (f.grant_type, f.redirect_uri, f.client_secret);
                    let nonce = f.code.strip_prefix("code-").unwrap_or("").to_string();
                    let mut claims = json!({
                        "iss": issuer,
                        "aud": f.client_id,
                        "sub": "user-sub-1",
                        "exp": 9_999_999_999i64,
                        "iat": 1_700_000_000i64,
                        "nonce": nonce,
                        "acr": "eidas-qes",
                    });
                    if include_age_over_18 {
                        claims["age_over_18"] = json!(true);
                    }
                    let mut header = Header::new(Algorithm::ES256);
                    header.kid = Some("k1".into());
                    let id_token = encode(
                        &header, &claims,
                        &EncodingKey::from_ec_pem(ES256_PRIV_PEM.as_bytes()).unwrap(),
                    ).unwrap();
                    Json(json!({"id_token": id_token, "access_token": "at", "expires_in": 600, "token_type": "Bearer"}))
                }
            }
        }));

    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    base
}

async fn spawn_stub_discord(captures: Arc<Mutex<Captures>>) -> Arc<Client> {
    let cap1 = captures.clone();
    let cap2 = captures.clone();
    let cap3 = captures.clone();
    let cap4 = captures.clone();
    let app = Router::new()
        .route(
            "/api/v10/guilds/{guild_id}/members/{user_id}/roles/{role_id}",
            put(move |axum::extract::Path((g, u, r)): axum::extract::Path<(String, String, String)>| {
                let cap = cap1.clone();
                async move {
                    let should_403 = cap.lock().unwrap().grant_role_should_403;
                    cap.lock().unwrap().calls.push(("PUT".into(), format!("/guilds/{g}/members/{u}/roles/{r}"), json!({})));
                    if should_403 {
                        (axum::http::StatusCode::FORBIDDEN, axum::Json(json!({"code": 50013, "message": "Missing Permissions"})))
                    } else {
                        (axum::http::StatusCode::NO_CONTENT, axum::Json(json!(null)))
                    }
                }
            }),
        )
        .route(
            "/api/v10/guilds/{guild_id}",
            get(move |_: axum::extract::Path<String>| async move {
                Json(json!({"id": "1111", "name": "Test Server", "owner_id": "999", "afk_timeout": 300, "verification_level": 0, "default_message_notifications": 0, "explicit_content_filter": 0, "roles": [], "emojis": [], "features": [], "mfa_level": 0, "system_channel_flags": 0, "premium_tier": 0, "preferred_locale": "en-US", "nsfw_level": 0, "premium_progress_bar_enabled": false, "safety_alerts_channel_id": null}))
            }),
        )
        .route(
            "/api/v10/users/@me/channels",
            post(move |_: axum::Json<Value>| {
                let cap = cap2.clone();
                async move {
                    let should_403 = cap.lock().unwrap().dm_should_403;
                    cap.lock().unwrap().calls.push(("POST".into(), "/users/@me/channels".into(), json!({})));
                    if should_403 {
                        (axum::http::StatusCode::FORBIDDEN, axum::Json(json!({"code": 50007, "message": "Cannot send messages to this user"})))
                    } else {
                        (axum::http::StatusCode::OK, axum::Json(json!({"id": "5555", "type": 1})))
                    }
                }
            }),
        )
        .route(
            "/api/v10/channels/{channel_id}/messages",
            post(move |_path: axum::extract::Path<String>, _body: axum::Json<Value>| {
                let cap = cap3.clone();
                async move {
                    cap.lock().unwrap().calls.push(("POST".into(), "/channels/messages".into(), json!({})));
                    Json(json!({"id": "1", "channel_id": "5555", "content": "ok"}))
                }
            }),
        )
        .route(
            "/api/v10/applications/{app_id}/commands",
            put(move |_: axum::extract::Path<String>, axum::Json(body): axum::Json<Value>| {
                let cap = cap4.clone();
                async move {
                    cap.lock().unwrap().calls.push(("PUT".into(), "/applications/commands".into(), body));
                    Json(json!([]))
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });

    Arc::new(Client::builder()
        .token("Bot test-token".into())
        .proxy(format!("127.0.0.1:{}", addr.port()), true)
        .build())
}

async fn build_core(idp_base: &str, rt: BotsRuntime) -> Arc<BotCore> {
    let storage: Arc<dyn Storage> = Arc::new(SqliteStorage::open_in_memory().await.unwrap());
    let core = BotCore::new(BotCoreConfig { runtime: rt }, storage).await.unwrap();
    Arc::new(core)
}

fn fixture_runtime(idp_base: &str) -> BotsRuntime {
    BotsRuntime {
        idp_base_url: format!("{idp_base}/").parse().unwrap(),
        db_path: "/tmp/never.db".into(),
        secret_key: [0xAB; 32],
    }
}

async fn drive_callback(
    install_id: i64, state: &str, code: &str,
    cb_state: CallbackState,
) -> (u16, String) {
    let app = axum::Router::new()
        .route("/callback/{install_id}", axum::routing::get(callback))
        .with_state(cb_state);
    let resp = app.oneshot(
        Request::builder().uri(format!("/callback/{install_id}?state={state}&code={code}"))
            .body(Body::empty()).unwrap()
    ).await.unwrap();
    let status = resp.status().as_u16();
    let body = String::from_utf8(
        axum::body::to_bytes(resp.into_body(), 65536).await.unwrap().to_vec()
    ).unwrap();
    (status, body)
}

#[tokio::test]
async fn callback_happy_path_grants_role() {
    let idp_base = spawn_mock_idp(false).await;
    let captures = Arc::new(Mutex::new(Captures::default()));
    let http = spawn_stub_discord(captures.clone()).await;

    let rt = fixture_runtime(&idp_base);
    let core = build_core(&idp_base, rt.clone()).await;
    let install_id = core.upsert_install(InstallSpec {
        platform: Platform::Discord,
        server_group_id: "1111".into(),
        oidc_client_id: "client-1".into(),
        oidc_client_secret: rt.wrap_secret("the-secret"),
        redirect_uri: "http://placeholder".into(),
        action_config_json: r#"{"action":"grant_role","role_id":"300","require_age_over_18":false}"#.into(),
        created_by_email: "discord:1".into(),
    }).await.unwrap();

    let outcome = core.start_verify(Platform::Discord, "1111", "42").await.unwrap();
    let url = match outcome { StartVerifyOutcome::DeepLink { url, .. } => url, _ => panic!() };
    let parsed = url::Url::parse(&url).unwrap();
    let qs: HashMap<_, _> = parsed.query_pairs().collect();
    let state = qs.get("state").unwrap().to_string();
    let nonce = qs.get("nonce").unwrap().to_string();
    let code = format!("code-{nonce}");

    let cb_state = CallbackState { core: core.clone(), http: http.clone() };
    let (status, body) = drive_callback(install_id.0, &state, &code, cb_state).await;
    assert_eq!(status, 200);
    assert!(body.to_lowercase().contains("verified"));

    let calls = captures.lock().unwrap().calls.clone();
    assert!(calls.iter().any(|(m, p, _)| m == "PUT" && p.starts_with("/guilds/1111/members/42/roles/300")));
}

#[tokio::test]
async fn callback_age_required_but_absent_does_not_grant_role() {
    let idp_base = spawn_mock_idp(false).await;
    let captures = Arc::new(Mutex::new(Captures::default()));
    let http = spawn_stub_discord(captures.clone()).await;

    let rt = fixture_runtime(&idp_base);
    let core = build_core(&idp_base, rt.clone()).await;
    let install_id = core.upsert_install(InstallSpec {
        platform: Platform::Discord,
        server_group_id: "1111".into(),
        oidc_client_id: "client-1".into(),
        oidc_client_secret: rt.wrap_secret("the-secret"),
        redirect_uri: "http://placeholder".into(),
        action_config_json: r#"{"action":"grant_role","role_id":"300","require_age_over_18":true}"#.into(),
        created_by_email: "discord:1".into(),
    }).await.unwrap();

    let outcome = core.start_verify(Platform::Discord, "1111", "42").await.unwrap();
    let url = match outcome { StartVerifyOutcome::DeepLink { url, .. } => url, _ => panic!() };
    let parsed = url::Url::parse(&url).unwrap();
    let qs: HashMap<_, _> = parsed.query_pairs().collect();
    let state = qs.get("state").unwrap().to_string();
    let nonce = qs.get("nonce").unwrap().to_string();
    let code = format!("code-{nonce}");

    let cb_state = CallbackState { core: core.clone(), http: http.clone() };
    let (status, _body) = drive_callback(install_id.0, &state, &code, cb_state).await;
    assert_eq!(status, 200);
    let calls = captures.lock().unwrap().calls.clone();
    let grant_calls: Vec<_> = calls.iter().filter(|(m, p, _)| m == "PUT" && p.starts_with("/guilds/")).collect();
    assert!(grant_calls.is_empty(), "no role grant should be made when claims unsatisfied");
}

#[tokio::test]
async fn dm_blocked_still_returns_200_and_grants_role() {
    let idp_base = spawn_mock_idp(false).await;
    let captures = Arc::new(Mutex::new(Captures::default()));
    captures.lock().unwrap().dm_should_403 = true;
    let http = spawn_stub_discord(captures.clone()).await;

    let rt = fixture_runtime(&idp_base);
    let core = build_core(&idp_base, rt.clone()).await;
    let install_id = core.upsert_install(InstallSpec {
        platform: Platform::Discord,
        server_group_id: "1111".into(),
        oidc_client_id: "client-1".into(),
        oidc_client_secret: rt.wrap_secret("the-secret"),
        redirect_uri: "http://placeholder".into(),
        action_config_json: r#"{"action":"grant_role","role_id":"300"}"#.into(),
        created_by_email: "discord:1".into(),
    }).await.unwrap();

    let outcome = core.start_verify(Platform::Discord, "1111", "42").await.unwrap();
    let url = match outcome { StartVerifyOutcome::DeepLink { url, .. } => url, _ => panic!() };
    let parsed = url::Url::parse(&url).unwrap();
    let qs: HashMap<_, _> = parsed.query_pairs().collect();
    let state = qs.get("state").unwrap().to_string();
    let nonce = qs.get("nonce").unwrap().to_string();
    let code = format!("code-{nonce}");

    let cb_state = CallbackState { core: core.clone(), http: http.clone() };
    let (status, body) = drive_callback(install_id.0, &state, &code, cb_state).await;
    assert_eq!(status, 200);
    assert!(body.to_lowercase().contains("verified"));

    let calls = captures.lock().unwrap().calls.clone();
    assert!(calls.iter().any(|(m, p, _)| m == "PUT" && p.starts_with("/guilds/1111/members/42/roles/300")));
}

#[tokio::test]
async fn signature_verify_rejects_tampered_body() {
    use ed25519_dalek::SigningKey;

    let mut csprng = OsRng;
    let sk = SigningKey::generate(&mut csprng);
    let vk = sk.verifying_key();

    // Spawn the IdP + Discord stub.
    let idp_base = spawn_mock_idp(false).await;
    let captures = Arc::new(Mutex::new(Captures::default()));
    let http = spawn_stub_discord(captures.clone()).await;
    let rt = fixture_runtime(&idp_base);
    let core = build_core(&idp_base, rt.clone()).await;

    let deps = AppDeps {
        core, runtime: rt, http: http.clone(),
        public_base_url: "http://example".into(),
    };
    let int_state = InteractionState { deps, public_key: vk };

    let app = axum::Router::new()
        .route("/discord/interactions", axum::routing::post(interactions))
        .with_state(int_state);

    let ts = "1700000000";
    let body = b"{\"type\":1}";
    let mut msg = ts.as_bytes().to_vec();
    msg.extend_from_slice(b"{\"type\":2}"); // sign a DIFFERENT body
    let sig = hex::encode(sk.sign(&msg).to_bytes());

    let resp = app.oneshot(
        Request::builder()
            .method("POST").uri("/discord/interactions")
            .header("x-signature-ed25519", sig)
            .header("x-signature-timestamp", ts)
            .header("content-type", "application/json")
            .body(Body::from(&body[..])).unwrap()
    ).await.unwrap();
    assert_eq!(resp.status(), 401);
}
```

- [ ] **Step 4: Wire `main.rs` for real.**

```rust
//! apps/bot-discord — Sign in with QES for Discord guilds.

use anyhow::Context;
use bot_discord::dispatch::AppDeps;
use bot_discord::handlers::callback::CallbackState;
use bot_discord::handlers::interactions::InteractionState;
use bot_discord::{http, registrar, signature};
use siwq_rp::config::BotsRuntime;
use siwq_rp::core::{BotCore, BotCoreConfig};
use siwq_rp::storage::sqlite::SqliteStorage;
use std::sync::Arc;
use twilight_http::Client;
use twilight_model::id::Id;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "bot_discord=info,siwq_rp=info".into()),
        )
        .init();

    let bot_token = std::env::var("DISCORD_BOT_TOKEN").context("DISCORD_BOT_TOKEN missing")?;
    let app_id_str = std::env::var("DISCORD_APPLICATION_ID").context("DISCORD_APPLICATION_ID missing")?;
    let public_key_hex = std::env::var("DISCORD_PUBLIC_KEY").context("DISCORD_PUBLIC_KEY missing")?;
    let public_base_url = std::env::var("BOT_PUBLIC_BASE_URL").context("BOT_PUBLIC_BASE_URL missing")?;
    let bind = std::env::var("BOT_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".into());

    let app_id: u64 = app_id_str.parse().context("DISCORD_APPLICATION_ID is not a u64")?;
    let public_key = signature::parse_public_key(&public_key_hex).context("DISCORD_PUBLIC_KEY parse")?;

    let rt = BotsRuntime::from_env().context("BotsRuntime::from_env")?;
    let storage: Arc<dyn siwq_rp::storage::Storage> = Arc::new(
        SqliteStorage::open(&rt.db_path).await.context("SqliteStorage::open")?
    );
    let core = Arc::new(
        BotCore::new(BotCoreConfig { runtime: rt.clone() }, storage)
            .await
            .context("BotCore::new")?
    );

    let http_client = Arc::new(Client::new(bot_token));

    // Register slash commands (idempotent).
    registrar::register_all(&http_client, Id::new(app_id))
        .await
        .context("register_all")?;

    let deps = AppDeps {
        core: core.clone(),
        runtime: rt,
        http: http_client.clone(),
        public_base_url,
    };
    let cb_state = CallbackState { core, http: http_client };
    let int_state = InteractionState { deps, public_key };

    let app = http::router(cb_state, int_state);
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    tracing::info!(bind = %bind, "bot-discord listening");
    axum::serve(listener, app).await?;
    Ok(())
}
```

- [ ] **Step 5: Write deployment artifacts.**

`apps/bot-discord/Dockerfile`:

```dockerfile
# syntax=docker/dockerfile:1.6
FROM rust:1.81-slim AS builder
WORKDIR /work
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config libssl-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY . .
RUN --mount=type=cache,target=/work/target \
    --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build -p bot-discord --release && \
    cp target/release/bot-discord /usr/local/bin/bot-discord

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /usr/local/bin/bot-discord /usr/local/bin/bot-discord
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/bot-discord"]
```

`apps/bot-discord/.dockerignore`:

```
target/
.git/
*.db
*.env*
```

`apps/bot-discord/fly.toml`:

```toml
app = "siwq-discord-bot"
primary_region = "fra"

[build]
  dockerfile = "apps/bot-discord/Dockerfile"

[[mounts]]
  source = "siwq_bots_data"
  destination = "/data"

[env]
  SIWQ_BOTS_DB_PATH = "/data/siwq-bots.db"
  BOT_BIND_ADDR = "0.0.0.0:8080"

[[services]]
  internal_port = 8080
  protocol = "tcp"
  auto_stop_machines = "off"
  min_machines_running = 1
  [[services.ports]]
    port = 443
    handlers = ["tls", "http"]
  [[services.tcp_checks]]
    interval = "10s"
    timeout = "2s"
    grace_period = "5s"
```

`apps/bot-discord/README.md`:

```markdown
# bot-discord

Sign in with QES — Discord bot.

## Local dev

Set env vars:
- `DISCORD_BOT_TOKEN` — bot token from the Developer Portal
- `DISCORD_APPLICATION_ID` — application ID from the Developer Portal
- `DISCORD_PUBLIC_KEY` — Ed25519 public key, hex (from Developer Portal)
- `SIWQ_IDP_BASE_URL` — running apps/api
- `SIWQ_BOTS_DB_PATH` — path to SQLite file (e.g. `./bot.db`)
- `SIWQ_BOTS_SECRET_KEY` — 64-hex chars (32 bytes)
- `BOT_PUBLIC_BASE_URL` — your reachable URL (ngrok for local dev)

Run: `cargo run -p bot-discord`

## Deploy to fly.io

```sh
fly secrets set \
  DISCORD_BOT_TOKEN=... \
  DISCORD_APPLICATION_ID=... \
  DISCORD_PUBLIC_KEY=... \
  SIWQ_IDP_BASE_URL=https://your-idp.example \
  SIWQ_BOTS_SECRET_KEY=... \
  BOT_PUBLIC_BASE_URL=https://siwq-discord-bot.fly.dev
fly volumes create siwq_bots_data --size 1
fly deploy
```

## One-time post-deploy step

In the Discord Developer Portal:
1. Navigate to your application → General Information.
2. Set "Interactions Endpoint URL" to `https://siwq-discord-bot.fly.dev/discord/interactions`.
3. Click Save. Discord sends a PING immediately and expects PONG within ~2s. If the endpoint is live, save succeeds. If it fails, your bot probably isn't responding to the webhook — check fly logs.

## Smoke test runbook (manual, before shipping)

1. Create a test Discord application via the Developer Portal; copy App ID, Public Key, Bot Token.
2. Build an OAuth2 invite URL with scopes `bot + applications.commands` and `Manage Roles` permission.
3. Invite the bot to a test guild.
4. Move the bot's auto-created role ABOVE the role you intend to grant (Server Settings → Roles).
5. Deploy to fly (or local + ngrok with `BOT_PUBLIC_BASE_URL=https://your-tunnel.ngrok.io`).
6. Set the "Interactions Endpoint URL" as above.
7. Run `/configure` in the guild. Submit the modal with real OIDC client credentials and a test role ID.
8. Bot replies with the redirect_uri. Register it with your IdP's OIDC client.
9. From a second test account, run `/verify`. Click the inline button. Complete OIDC.
10. Confirm the role is granted on the second account.

## Known limitations

- No verification expiry: rows persist; admin must manually delete to force re-verify.
- No JWKS rotation refresh: bot must be restarted if IdP rotates signing keys.
- `/revoke` not implemented in MVP; manual sqlite deletion is the workaround.
- No graceful SIGTERM shutdown; fly's SIGTERM hard-kills in-flight callbacks.

## Architecture

Single binary, axum router:
- `POST /discord/interactions` — Ed25519-verified interaction receiver.
- `GET /callback/{install_id}` — OIDC redirect handler.
- `GET /healthz` — fly health check.

Interactions are request/response (3-second Discord deadline); no background dispatcher. Per-route axum state. SQLite via `siwq-rp::storage::sqlite::SqliteStorage` on `/data` fly volume.

See `docs/superpowers/specs/2026-05-27-4c-apps-bot-discord-design.md` for full design.
```

- [ ] **Step 6: Final gate.**

Run: `cargo test -p bot-discord --test integration` → 4/4 pass.
Run: `cargo test -p bot-discord` → 42 + 4 = 46.
Run: `cargo clippy -p bot-discord --all-targets -- -D warnings` → clean.
Run: `cargo build --workspace` → clean.
Run: `cargo test -p siwq-rp` → 35/35 (no regression).
Run: `cargo test -p bot-telegram` → 33/33 (no regression).

- [ ] **Step 7: Commit.**

```bash
git add apps/bot-discord/tests apps/bot-discord/Dockerfile apps/bot-discord/fly.toml apps/bot-discord/.dockerignore apps/bot-discord/README.md apps/bot-discord/src/main.rs
git commit -m "feat(bot-discord): 4c Task 10 — integration tests + main wiring + fly artifacts" -- apps/bot-discord/tests apps/bot-discord/Dockerfile apps/bot-discord/fly.toml apps/bot-discord/.dockerignore apps/bot-discord/README.md apps/bot-discord/src/main.rs
```

---

## Self-review (writer's checklist)

**Spec coverage:**
- Architecture (single binary, axum + 3 routes, fly volume) → Tasks 1, 4, 10 ✓.
- Ed25519 signature verify → Task 5 ✓.
- /configure single modal → Tasks 9 (modal definitions + dispatch handler) ✓.
- /verify outcomes (NotConfigured / AlreadyVerified / DeepLink) → Task 9 ✓.
- OIDC callback (success, claims-unsatisfied, internal-error) → Task 7 ✓.
- /status admin-gated → Task 9 ✓.
- /revoke MVP-unimplemented → Task 9 ✓ (replies with "not implemented").
- action_config_json schema (string role_id, no guild_id) → Task 2 ✓.
- Role-grant + hierarchy validation → Task 6 ✓.
- Best-effort DM with 403 → success-with-no-DM → Task 6 (dm.rs) + Task 7 (callback wires it) ✓.
- Slash command registration at startup → Task 8 ✓.
- Cache-Control on callback responses → Task 7 (html helper) ✓.
- Deployment (Dockerfile, fly.toml, .dockerignore, README) → Task 10 ✓.
- Test coverage (action_config, view, errors, signature, commands, modal, dispatch, integration) → Tasks 2, 3, 5, 6, 8, 9, 10 ✓.

**Placeholder scan:**
- Step 1 of Task 8 (`registrar.rs`) leaves the actual PUT call as `todo!` with a note to verify against twilight-http 0.16. This is intentional: the exact twilight method signature varies by version. The unit test pins the contract (PUT to /applications/{id}/commands with the right body). Implementer must pick the right method. Acceptable per the plan's "Adapt as needed" pattern.
- Task 6's `validate_role_hierarchy_rejects_bot_below_target` test uses an unusual fixture: it targets the bot's OWN role (the `>` strict inequality fails). This is a deliberate compact way to exercise the failure path without needing a second stub. Implementer can use a different fixture if it's clearer.

**Type consistency:**
- `CallbackState { core, http }` — used in Tasks 7 + 10.
- `InteractionState { deps, public_key }` — used in Tasks 9 + 10.
- `AppDeps { core, runtime, http, public_base_url }` — defined in Task 9, used in Task 10.
- `ActionContext { http, guild_id, user_id, action }` — Task 6, used in Task 7.
- `DiscordAction { action, role_id, welcome_message, require_age_over_18 }` — Task 2, used in Tasks 6, 7, 9.
- `ConfigureForm` — Task 9.

**Known limitations carried over:**
- JWKS rotation (inherited from siwq-rp).
- `BotCoreError::Storage(String)` cleanup (siwq-rp).
- Graceful SIGTERM (inherited from 4b).
- /revoke not implemented.

**Risks:**
- twilight-http 0.16 API shape may have shifted; tasks 6 + 8 + 9 + 10 may need adaptations. Plan instructs the implementer to verify against the actual crate.
- `Client::builder().proxy(...)` exact signature may differ from the snippet — verify and adapt.
- `validate_role_hierarchy` returning `>` strict — if Discord considers `==` as "okay because the bot has the role", adjust the comparison and the failing test.
