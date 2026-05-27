# 4b — `apps/bot-telegram` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the `apps/bot-telegram` binary on top of `siwq-rp` — a deployable fly.io webhook bot that runs Sign-in-with-QES verification in Telegram groups and issues one-time invite links on success.

**Architecture:** Single Rust binary with one `axum::Router` and three route groups (`/telegram/webhook/<secret>`, `/callback/<install_id>`, `/healthz`). teloxide handles Telegram updates and outbound Bot API; every auth/storage/OIDC concern is delegated to `siwq-rp::BotCore`. SQLite on a fly volume; in-memory dialogue FSM. No background workers.

**Tech Stack:** Rust 2021, `teloxide` 0.13, `axum` 0.8, `siwq-rp` (workspace), `tokio`, `tracing` + `tracing-subscriber`, `serde`/`serde_json`, `url`, `anyhow` (top-level only).

**Spec:** `docs/superpowers/specs/2026-05-27-4b-apps-bot-telegram-design.md`

---

## File Structure

```
apps/bot-telegram/
  Cargo.toml
  Dockerfile
  fly.toml
  README.md
  src/
    main.rs              — startup: env → BotCore → setWebhook → axum::serve
    http.rs              — axum::Router builder
    handlers/
      mod.rs
      webhook.rs         — POST /telegram/webhook/{secret}
      callback.rs        — GET /callback/{install_id}
      health.rs          — GET /healthz
    dispatch.rs          — teloxide Dispatcher wiring
    commands.rs          — /verify, /status, /revoke (simple commands)
    dialogue.rs          — ConfigureState FSM + /configure + /here
    action.rs            — invite_link issuer (createChatInviteLink + DM)
    action_config.rs     — TelegramAction JSON shape (parse + serialize)
    errors.rs            — BotCoreError → user-facing string (two formatters)
    view.rs              — HTML renderer for the three browser variants
  tests/
    integration.rs       — end-to-end test against mock IdP + stub Telegram
```

**Workspace:** add `"apps/bot-telegram"` to `members` in the root `Cargo.toml`.

---

## Task 1: Crate scaffolding

**Files:**
- Create: `apps/bot-telegram/Cargo.toml`
- Create: `apps/bot-telegram/src/main.rs`
- Create: `apps/bot-telegram/src/http.rs`
- Create: `apps/bot-telegram/src/handlers/mod.rs`
- Create: `apps/bot-telegram/src/handlers/webhook.rs`
- Create: `apps/bot-telegram/src/handlers/callback.rs`
- Create: `apps/bot-telegram/src/handlers/health.rs`
- Create: `apps/bot-telegram/src/dispatch.rs`
- Create: `apps/bot-telegram/src/commands.rs`
- Create: `apps/bot-telegram/src/dialogue.rs`
- Create: `apps/bot-telegram/src/action.rs`
- Create: `apps/bot-telegram/src/action_config.rs`
- Create: `apps/bot-telegram/src/errors.rs`
- Create: `apps/bot-telegram/src/view.rs`
- Modify: `Cargo.toml` (workspace root) — add `apps/bot-telegram` to `members`.

- [ ] **Step 1: Read existing workspace conventions.** Inspect `apps/api/Cargo.toml` for the dep versions of `axum`, `tokio`, `tracing`, `reqwest`, `serde`, `serde_json`, `url`, `anyhow`. Use those exact versions in the new manifest to keep the workspace lockstep.

- [ ] **Step 2: Create `apps/bot-telegram/Cargo.toml`:**

```toml
[package]
name = "bot-telegram"
version = "0.1.0"
edition = "2021"
publish = false

[dependencies]
siwq-rp = { path = "../../crates/siwq-rp" }

teloxide = { version = "0.13", default-features = false, features = [
    "ctrlc_handler",
    "rustls",
    "macros",
] }

axum = "0.8"
tokio = { version = "1", features = ["macros", "rt-multi-thread", "signal"] }
reqwest = { version = "0.12", default-features = false, features = ["json", "rustls-tls"] }

serde = { version = "1", features = ["derive"] }
serde_json = "1"
url = "2"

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

Adjust version pins to match what `apps/api/Cargo.toml` actually uses (Step 1). If `teloxide 0.13` is incompatible with the project's `reqwest`/`tokio` versions, pin a version of teloxide that builds cleanly and flag in the report.

- [ ] **Step 3: Add the crate to the workspace.** Edit `Cargo.toml` (workspace root) `members`:

```toml
[workspace]
members = ["crates/*", "apps/api", "apps/bot-telegram"]
```

- [ ] **Step 4: Create `apps/bot-telegram/src/main.rs`:**

```rust
//! apps/bot-telegram — Sign in with QES for Telegram groups.

mod action;
mod action_config;
mod commands;
mod dialogue;
mod dispatch;
mod errors;
mod handlers;
mod http;
mod view;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "bot_telegram=info,siwq_rp=info".into()),
        )
        .init();

    tracing::info!("bot-telegram scaffold up");
    Ok(())
}
```

- [ ] **Step 5: Create stubs for every module.** Each one is a single-line `//!` doc:

```rust
//! TODO: filled in Task N
```

Use the same task-target wording so future implementers can see the carry-over:

- `apps/bot-telegram/src/action.rs` → `//! TODO: filled in Task 5`
- `apps/bot-telegram/src/action_config.rs` → `//! TODO: filled in Task 2`
- `apps/bot-telegram/src/commands.rs` → `//! TODO: filled in Task 8`
- `apps/bot-telegram/src/dialogue.rs` → `//! TODO: filled in Task 9`
- `apps/bot-telegram/src/dispatch.rs` → `//! TODO: filled in Task 7`
- `apps/bot-telegram/src/errors.rs` → `//! TODO: filled in Task 3`
- `apps/bot-telegram/src/http.rs` → `//! TODO: filled in Task 4`
- `apps/bot-telegram/src/view.rs` → `//! TODO: filled in Task 3`
- `apps/bot-telegram/src/handlers/mod.rs`:

```rust
//! HTTP route handlers.

pub mod callback;
pub mod health;
pub mod webhook;
```

- `apps/bot-telegram/src/handlers/webhook.rs` → `//! TODO: filled in Task 7`
- `apps/bot-telegram/src/handlers/callback.rs` → `//! TODO: filled in Task 6`
- `apps/bot-telegram/src/handlers/health.rs` → `//! TODO: filled in Task 4`

- [ ] **Step 6: Verify the crate builds.**

Run: `cargo build -p bot-telegram`
Expected: clean, exit 0.

Run: `cargo test -p bot-telegram`
Expected: `0 passed; 0 failed`, exit 0.

- [ ] **Step 7: Commit.**

```bash
git add Cargo.toml Cargo.lock apps/bot-telegram
git commit -m "feat(bot-telegram): 4b Task 1 — crate scaffolding" -- Cargo.toml Cargo.lock apps/bot-telegram
```

---

## Task 2: `action_config` module — Telegram JSON shape

**Files:**
- Modify: `apps/bot-telegram/src/action_config.rs`

- [ ] **Step 1: Write the failing tests.** Replace the stub with:

```rust
//! Typed wrapper for `Install.action_config_json` (Telegram variant).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    InviteLink,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelegramAction {
    pub action: Action,
    pub target_chat_id: i64,
    pub welcome_message: Option<String>,
    pub require_age_over_18: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ActionConfigError {
    #[error("malformed action_config json: {0}")]
    Json(String),
    #[error("target_chat_id is not a valid i64: {0}")]
    BadChatId(String),
}

impl TelegramAction {
    pub fn from_json(s: &str) -> Result<Self, ActionConfigError> { todo!() }
    pub fn to_json(&self) -> String { todo!() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_payload() {
        let s = r#"{
          "action": "invite_link",
          "target_chat_id": "-1001234567890",
          "welcome_message": "hi",
          "require_age_over_18": true
        }"#;
        let a = TelegramAction::from_json(s).unwrap();
        assert_eq!(a.action, Action::InviteLink);
        assert_eq!(a.target_chat_id, -1001234567890);
        assert_eq!(a.welcome_message.as_deref(), Some("hi"));
        assert!(a.require_age_over_18);
    }

    #[test]
    fn defaults_apply_when_optional_fields_missing() {
        let s = r#"{"action":"invite_link","target_chat_id":"123"}"#;
        let a = TelegramAction::from_json(s).unwrap();
        assert_eq!(a.target_chat_id, 123);
        assert_eq!(a.welcome_message, None);
        assert!(!a.require_age_over_18);
    }

    #[test]
    fn rejects_missing_required_field() {
        let s = r#"{"action":"invite_link"}"#;
        assert!(matches!(
            TelegramAction::from_json(s),
            Err(ActionConfigError::Json(_))
        ));
    }

    #[test]
    fn rejects_non_string_chat_id() {
        // Numeric chat IDs are rejected because we explicitly chose strings
        // to avoid f64-precision drift in downstream tooling.
        let s = r#"{"action":"invite_link","target_chat_id":-1001234567890}"#;
        assert!(matches!(
            TelegramAction::from_json(s),
            Err(ActionConfigError::Json(_))
        ));
    }

    #[test]
    fn rejects_bad_chat_id_string() {
        let s = r#"{"action":"invite_link","target_chat_id":"abc"}"#;
        assert!(matches!(
            TelegramAction::from_json(s),
            Err(ActionConfigError::BadChatId(_))
        ));
    }

    #[test]
    fn round_trips_via_to_json_from_json() {
        let a = TelegramAction {
            action: Action::InviteLink,
            target_chat_id: -1001,
            welcome_message: Some("hi".into()),
            require_age_over_18: false,
        };
        let s = a.to_json();
        let b = TelegramAction::from_json(&s).unwrap();
        assert_eq!(a, b);
    }
}
```

- [ ] **Step 2: Run tests, verify they fail.**

Run: `cargo test -p bot-telegram action_config::tests`
Expected: FAIL (6 todos).

- [ ] **Step 3: Implement `from_json` and `to_json`.** Add a private wire-format struct to decouple the JSON shape from the public Rust shape:

```rust
#[derive(Serialize, Deserialize)]
struct Wire {
    action: Action,
    target_chat_id: String,
    #[serde(default)]
    welcome_message: Option<String>,
    #[serde(default)]
    require_age_over_18: bool,
}

impl TelegramAction {
    pub fn from_json(s: &str) -> Result<Self, ActionConfigError> {
        let w: Wire = serde_json::from_str(s).map_err(|e| ActionConfigError::Json(e.to_string()))?;
        let target_chat_id = w
            .target_chat_id
            .parse::<i64>()
            .map_err(|e| ActionConfigError::BadChatId(e.to_string()))?;
        Ok(Self {
            action: w.action,
            target_chat_id,
            welcome_message: w.welcome_message,
            require_age_over_18: w.require_age_over_18,
        })
    }

    pub fn to_json(&self) -> String {
        let w = Wire {
            action: self.action,
            target_chat_id: self.target_chat_id.to_string(),
            welcome_message: self.welcome_message.clone(),
            require_age_over_18: self.require_age_over_18,
        };
        serde_json::to_string(&w).expect("TelegramAction wire is always serializable")
    }
}
```

- [ ] **Step 4: Run tests, verify they pass.**

Run: `cargo test -p bot-telegram action_config::tests`
Expected: PASS, 6/6.

- [ ] **Step 5: Commit.**

```bash
git add apps/bot-telegram/src/action_config.rs
git commit -m "feat(bot-telegram): 4b Task 2 — action_config JSON wrapper" -- apps/bot-telegram/src/action_config.rs
```

---

## Task 3: `errors` + `view` modules — user-facing strings

**Files:**
- Modify: `apps/bot-telegram/src/errors.rs`
- Modify: `apps/bot-telegram/src/view.rs`

- [ ] **Step 1: Write failing tests in `errors.rs`.**

```rust
//! BotCoreError → user-facing strings. Two formatters.

use siwq_rp::BotCoreError;

/// Short sentence safe to send as a Telegram message.
pub fn telegram_message(err: &BotCoreError) -> String {
    match err {
        BotCoreError::IdpRejected { kind } => format!("Verification failed: {kind}."),
        BotCoreError::State(_) | BotCoreError::Oidc(_) =>
            "Verification failed; the link may have expired or already been used. Run /verify again.".to_string(),
        BotCoreError::Storage(_) | BotCoreError::MisconfiguredInstall { .. } =>
            "Internal error. Contact your group admin.".to_string(),
    }
}

/// Same content as `telegram_message`, intended for the HTML callback page.
pub fn html_message(err: &BotCoreError) -> String {
    telegram_message(err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use siwq_rp::BotCoreError;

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
        // Storage error text often contains DB driver detail (file paths, SQL).
        let err = BotCoreError::Storage("sqlite at /data/siwq-bots.db: file is locked".into());
        let msg = telegram_message(&err);
        assert!(!msg.contains("/data/"));
        assert!(!msg.contains("sqlite"));
        assert!(!msg.contains("locked"));
    }

    #[test]
    fn formatters_never_leak_misconfigured_install_reason() {
        let err = BotCoreError::MisconfiguredInstall {
            reason: "aead decrypt failed: tag mismatch".into(),
        };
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

- [ ] **Step 2: Run the `errors` tests, confirm they pass** (the implementation is included above, so this is a green-from-the-start file — but mark in the report that the TDD red phase was skipped because there is no body to write).

Run: `cargo test -p bot-telegram errors::tests`
Expected: PASS, 4/4.

- [ ] **Step 3: Write failing tests in `view.rs`.**

```rust
//! HTML renderer for the three browser-side response variants.

use crate::errors;
use siwq_rp::BotCoreError;

pub struct Success {
    pub invite_link: String,
    pub welcome_message: Option<String>,
}

pub struct ClaimsUnsatisfied {
    pub require_age_over_18: bool,
}

pub fn render_success(s: &Success) -> String { todo!() }
pub fn render_claims_unsatisfied(s: &ClaimsUnsatisfied) -> String { todo!() }
pub fn render_failure(err: &BotCoreError) -> String { todo!() }

fn html_escape(s: &str) -> String { todo!() }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escape_handles_the_five_xml_special_chars() {
        assert_eq!(html_escape("<>&'\""), "&lt;&gt;&amp;&#x27;&quot;");
    }

    #[test]
    fn success_page_contains_a_selectable_invite_link() {
        let h = render_success(&Success {
            invite_link: "https://t.me/+abcDEF".into(),
            welcome_message: None,
        });
        assert!(h.contains("https://t.me/+abcDEF"));
        assert!(h.to_lowercase().contains("verified"));
    }

    #[test]
    fn success_page_escapes_a_hostile_welcome_message() {
        let h = render_success(&Success {
            invite_link: "https://t.me/+abc".into(),
            welcome_message: Some("<script>alert(1)</script>".into()),
        });
        assert!(!h.contains("<script>"));
        assert!(h.contains("&lt;script&gt;"));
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
}
```

- [ ] **Step 4: Run view tests, verify they fail.**

Run: `cargo test -p bot-telegram view::tests`
Expected: FAIL (5 todos).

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
    let link = html_escape(&s.invite_link);
    let welcome = s
        .welcome_message
        .as_deref()
        .map(|w| format!("<p>{}</p>", html_escape(w)))
        .unwrap_or_default();
    let body = format!(
        "<h1>Verified ✅</h1>\
         <p>Your invite link (one-time, expires in 1 hour):</p>\
         <p><a href=\"{link}\">{link}</a></p>\
         {welcome}",
    );
    shell("Verified", &body)
}

pub fn render_claims_unsatisfied(s: &ClaimsUnsatisfied) -> String {
    let reason = if s.require_age_over_18 {
        "the group's policy requires age over 18, which your verification did not assert"
    } else {
        "the group's policy was not satisfied by your verification"
    };
    let body = format!(
        "<h1>Verification recorded</h1>\
         <p>Your verification was recorded, but {}. No invite was issued.</p>",
        html_escape(reason),
    );
    shell("Verification recorded", &body)
}

pub fn render_failure(err: &BotCoreError) -> String {
    let msg = html_escape(&errors::html_message(err));
    let body = format!("<h1>Verification failed</h1><p>{msg}</p>");
    shell("Verification failed", &body)
}
```

- [ ] **Step 6: Run view tests, verify they pass.**

Run: `cargo test -p bot-telegram view::tests`
Expected: PASS, 5/5.

- [ ] **Step 7: Run full crate gate.**

Run: `cargo test -p bot-telegram`
Expected: PASS (action_config 6 + errors 4 + view 5 = 15 total).

- [ ] **Step 8: Commit.**

```bash
git add apps/bot-telegram/src/errors.rs apps/bot-telegram/src/view.rs
git commit -m "feat(bot-telegram): 4b Task 3 — errors + view (user-facing strings)" -- apps/bot-telegram/src/errors.rs apps/bot-telegram/src/view.rs
```

---

## Task 4: `http` + `healthz` — axum router skeleton

**Files:**
- Modify: `apps/bot-telegram/src/http.rs`
- Modify: `apps/bot-telegram/src/handlers/health.rs`
- Modify: `apps/bot-telegram/src/main.rs`

- [ ] **Step 1: Write the failing test in `handlers/health.rs`.**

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
    use axum::response::IntoResponse;

    #[tokio::test]
    async fn healthz_returns_200_with_body_ok() {
        let resp = healthz().await.into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), 64).await.unwrap();
        assert_eq!(&body[..], b"ok");
    }
}
```

- [ ] **Step 2: Run, confirm passes.**

Run: `cargo test -p bot-telegram handlers::health::tests`
Expected: PASS, 1/1.

- [ ] **Step 3: Implement `http.rs`:**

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

- [ ] **Step 4: Run http tests.**

Run: `cargo test -p bot-telegram http::tests`
Expected: PASS, 1/1.

- [ ] **Step 5: Wire `axum::serve` into `main.rs`:**

```rust
//! apps/bot-telegram — Sign in with QES for Telegram groups.

mod action;
mod action_config;
mod commands;
mod dialogue;
mod dispatch;
mod errors;
mod handlers;
mod http;
mod view;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "bot_telegram=info,siwq_rp=info".into()),
        )
        .init();

    let app = http::router();

    let bind = std::env::var("BOT_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".into());
    tracing::info!(bind = %bind, "bot-telegram listening");

    let listener = tokio::net::TcpListener::bind(&bind).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

- [ ] **Step 6: Manual smoke verify.**

Run: `cargo run -p bot-telegram &` (background)
Run: `curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8080/healthz`
Expected: `200`.
Run: `kill %1` to stop.

(Don't bake the manual smoke into automated tests; the http::tests handles automated coverage.)

- [ ] **Step 7: Full crate gate.**

Run: `cargo test -p bot-telegram`
Expected: PASS (15 + 2 = 17 total).

- [ ] **Step 8: Commit.**

```bash
git add apps/bot-telegram/src/http.rs apps/bot-telegram/src/handlers/health.rs apps/bot-telegram/src/main.rs
git commit -m "feat(bot-telegram): 4b Task 4 — axum router + /healthz" -- apps/bot-telegram/src/http.rs apps/bot-telegram/src/handlers/health.rs apps/bot-telegram/src/main.rs
```

---

## Task 5: `action` module — invite-link issuer + DM helper

**Files:**
- Modify: `apps/bot-telegram/src/action.rs`

- [ ] **Step 1: Write failing tests** with a stub axum server simulating Telegram Bot API. The stub matches the URL shape `/bot<token>/<method>`.

```rust
//! Telegram Bot API outbound calls. Pure glue, no policy.

use crate::action_config::TelegramAction;
use teloxide::prelude::*;
use teloxide::types::{ChatId, ChatInviteLink, UserId};

pub struct ActionContext<'a> {
    pub bot: &'a Bot,
    pub user_id: UserId,
    pub action: &'a TelegramAction,
    pub oidc_sub: &'a str,
}

#[derive(Debug, thiserror::Error)]
pub enum ActionError {
    #[error("telegram api: {0}")]
    Telegram(String),
}

/// Issue a single-use, 1-hour invite link to `action.target_chat_id`.
pub async fn issue_invite_link(ctx: &ActionContext<'_>) -> Result<ChatInviteLink, ActionError> {
    todo!()
}

/// Best-effort DM. Returns Ok(false) when Telegram returns 403 (user blocked the bot).
pub async fn dm_user(bot: &Bot, user_id: UserId, text: &str) -> Result<bool, ActionError> {
    todo!()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::action_config::Action;
    use axum::{routing::post, Json, Router};
    use serde_json::{json, Value};
    use std::sync::{Arc, Mutex};
    use teloxide::Bot;

    type Captured = Arc<Mutex<Vec<(String, Value)>>>;

    async fn stub_telegram() -> (String, Captured) {
        let captured: Captured = Arc::new(Mutex::new(Vec::new()));
        let cap = captured.clone();
        let app = Router::new()
            .route(
                "/bot:token/createChatInviteLink",
                post(move |Json(body): Json<Value>| {
                    let cap = cap.clone();
                    async move {
                        cap.lock().unwrap().push(("createChatInviteLink".into(), body));
                        Json(json!({
                            "ok": true,
                            "result": {
                                "invite_link": "https://t.me/+abcdef",
                                "creator": {
                                    "id": 1, "is_bot": true, "first_name": "Bot",
                                },
                                "creates_join_request": false,
                                "is_primary": false,
                                "is_revoked": false,
                                "member_limit": 1,
                            }
                        }))
                    }
                }),
            )
            .route(
                "/bot:token/sendMessage",
                {
                    let cap = captured.clone();
                    post(move |Json(body): Json<Value>| {
                        let cap = cap.clone();
                        async move {
                            cap.lock().unwrap().push(("sendMessage".into(), body));
                            Json(json!({ "ok": true, "result": { "message_id": 1, "chat": {"id": 1, "type": "private"}, "date": 0 } }))
                        }
                    })
                },
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
        (format!("http://{addr}"), captured)
    }

    fn bot_pointed_at(api_url: &str) -> Bot {
        let mut bot = Bot::new(":token");
        // teloxide 0.13 — pass parsed Url
        bot = bot.set_api_url(api_url.parse().unwrap());
        bot
    }

    #[tokio::test]
    async fn issue_invite_link_calls_create_chat_invite_link_with_correct_params() {
        let (url, captured) = stub_telegram().await;
        let bot = bot_pointed_at(&url);
        let action = TelegramAction {
            action: Action::InviteLink,
            target_chat_id: -1001,
            welcome_message: None,
            require_age_over_18: false,
        };
        let ctx = ActionContext {
            bot: &bot,
            user_id: UserId(42),
            action: &action,
            oidc_sub: "sub-abcdef12345",
        };
        let link = issue_invite_link(&ctx).await.unwrap();
        assert_eq!(link.invite_link, "https://t.me/+abcdef");

        let calls = captured.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "createChatInviteLink");
        let body = &calls[0].1;
        assert_eq!(body["chat_id"], -1001);
        assert_eq!(body["member_limit"], 1);
        assert!(body["expire_date"].is_number());
        assert!(body["name"].as_str().unwrap().starts_with("siwq:"));
    }

    #[tokio::test]
    async fn dm_user_sends_message_to_correct_user_id() {
        let (url, captured) = stub_telegram().await;
        let bot = bot_pointed_at(&url);
        let ok = dm_user(&bot, UserId(99), "hi there").await.unwrap();
        assert!(ok);
        let calls = captured.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "sendMessage");
        assert_eq!(calls[0].1["chat_id"], 99);
        assert_eq!(calls[0].1["text"], "hi there");
    }
}
```

- [ ] **Step 2: Run, verify failures.**

Run: `cargo test -p bot-telegram action::tests`
Expected: FAIL (2 todos).

- [ ] **Step 3: Implement `issue_invite_link` and `dm_user`:**

```rust
pub async fn issue_invite_link(ctx: &ActionContext<'_>) -> Result<ChatInviteLink, ActionError> {
    use teloxide::payloads::CreateChatInviteLinkSetters;
    use std::time::{SystemTime, UNIX_EPOCH};

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let expire = now + 3600;
    let name = format!(
        "siwq:{}",
        ctx.oidc_sub.chars().take(8).collect::<String>(),
    );

    let link = ctx
        .bot
        .create_chat_invite_link(ChatId(ctx.action.target_chat_id))
        .name(name)
        .expire_date(
            chrono::DateTime::from_timestamp(expire, 0)
                .ok_or_else(|| ActionError::Telegram("invalid expire timestamp".into()))?,
        )
        .member_limit(1)
        .creates_join_request(false)
        .await
        .map_err(|e| ActionError::Telegram(e.to_string()))?;
    Ok(link)
}

pub async fn dm_user(bot: &Bot, user_id: UserId, text: &str) -> Result<bool, ActionError> {
    match bot.send_message(user_id, text).await {
        Ok(_) => Ok(true),
        Err(e) => {
            // 403: user has blocked the bot or never started a conversation.
            // We treat as success-with-no-dm; caller falls back to browser response.
            let s = e.to_string();
            if s.contains("403") || s.to_lowercase().contains("blocked") {
                tracing::warn!(error = %s, "dm blocked, falling back to browser-only delivery");
                return Ok(false);
            }
            Err(ActionError::Telegram(s))
        }
    }
}
```

Adjust imports as needed for the actual teloxide version. The `chrono` dep may need to be added to `Cargo.toml` (it's typically a transitive dep of teloxide). If `chrono::DateTime::from_timestamp` isn't available, use `chrono::Utc.timestamp_opt(...).single().unwrap()` or whatever the version exposes.

- [ ] **Step 4: Run tests, verify they pass.**

Run: `cargo test -p bot-telegram action::tests`
Expected: PASS, 2/2.

- [ ] **Step 5: Full crate gate.**

Run: `cargo test -p bot-telegram`
Expected: PASS (17 + 2 = 19 total).

- [ ] **Step 6: Commit.**

```bash
git add apps/bot-telegram/src/action.rs apps/bot-telegram/Cargo.toml Cargo.lock
git commit -m "feat(bot-telegram): 4b Task 5 — invite-link issuer + DM helper" -- apps/bot-telegram/src/action.rs apps/bot-telegram/Cargo.toml Cargo.lock
```

---

## Task 6: `handlers/callback.rs` — OIDC callback handler

**Files:**
- Modify: `apps/bot-telegram/src/handlers/callback.rs`
- Modify: `apps/bot-telegram/src/http.rs` (mount the route)

- [ ] **Step 1: Write the failing tests.**

```rust
//! GET /callback/{install_id}?state=...&code=...

use crate::action;
use crate::action_config::TelegramAction;
use crate::errors;
use crate::view::{self, ClaimsUnsatisfied, Success};
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use siwq_rp::{platform::Platform, BotCore, InstallId};
use std::sync::Arc;
use teloxide::types::UserId;
use teloxide::Bot;

#[derive(Clone)]
pub struct CallbackState {
    pub core: Arc<BotCore>,
    pub bot: Bot,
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
    match s.core.handle_callback(Platform::Telegram, install_id, &q.state, &q.code).await {
        Ok(out) => {
            // Parse the Telegram action config carried on the Install row.
            let action = match TelegramAction::from_json(&out.install.action_config_json) {
                Ok(a) => a,
                Err(e) => {
                    tracing::error!(error = %e, "malformed action_config_json");
                    return html(StatusCode::INTERNAL_SERVER_ERROR, view::render_claims_unsatisfied(
                        &ClaimsUnsatisfied { require_age_over_18: false },
                    ));
                }
            };

            if !out.install_satisfies_claims {
                let html_body = view::render_claims_unsatisfied(&ClaimsUnsatisfied {
                    require_age_over_18: action.require_age_over_18,
                });
                // Best-effort DM the same message.
                let user_id = parse_user_id(&out.chat_user_id);
                let _ = action::dm_user(&s.bot, user_id, "Your verification was recorded but the group's policy was not satisfied. No invite was issued.").await;
                return html(StatusCode::OK, html_body);
            }

            // Issue invite link.
            let ctx = action::ActionContext {
                bot: &s.bot,
                user_id: parse_user_id(&out.chat_user_id),
                action: &action,
                oidc_sub: &out.claims.oidc_sub,
            };
            let link = match action::issue_invite_link(&ctx).await {
                Ok(l) => l,
                Err(e) => {
                    tracing::error!(error = %e, "createChatInviteLink failed");
                    return html(StatusCode::INTERNAL_SERVER_ERROR, format!(
                        "<h1>Verified, but invite link creation failed.</h1><p>Ask the group admin to retry.</p>"
                    ));
                }
            };

            // Best-effort DM the link.
            let dm = format!(
                "Verified. Your one-time invite (1h): {}{}",
                link.invite_link,
                action.welcome_message.as_deref().map(|w| format!("\n\n{w}")).unwrap_or_default(),
            );
            let _ = action::dm_user(&s.bot, ctx.user_id, &dm).await;

            html(StatusCode::OK, view::render_success(&Success {
                invite_link: link.invite_link,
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
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        body,
    )
        .into_response()
}

fn parse_user_id(s: &str) -> UserId {
    UserId(s.parse::<u64>().unwrap_or(0))
}

#[cfg(test)]
mod tests {
    // Wired in Task 10's integration suite; module-level test coverage is
    // limited to parse_user_id parsing edge cases.
    use super::*;

    #[test]
    fn parse_user_id_recovers_a_valid_u64() {
        assert_eq!(parse_user_id("123").0, 123);
    }

    #[test]
    fn parse_user_id_falls_back_to_zero_on_garbage() {
        // Defensive: callback path will simply fail to DM the user.
        // The browser response still works.
        assert_eq!(parse_user_id("nope").0, 0);
    }
}
```

- [ ] **Step 2: Mount the route in `http.rs`.**

```rust
//! axum::Router builder.

use axum::{routing::get, Router};
use crate::handlers::{callback, health};

pub fn router(state: callback::CallbackState) -> Router {
    Router::new()
        .route("/healthz", get(health::healthz))
        .route("/callback/{install_id}", get(callback::callback))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    fn dummy_state() -> callback::CallbackState {
        // We don't actually exercise BotCore in this unit test; the route
        // just needs to wire. Integration is in Task 10.
        // Use a never-used Bot + an Arc<BotCore> stub via siwq-rp's test surface.
        todo!("test wired in Task 10 — keep this stub failing until then")
    }

    #[tokio::test]
    #[ignore = "wired in Task 10 integration test"]
    async fn callback_route_mounted() {
        let app = router(dummy_state());
        let resp = app
            .oneshot(Request::builder().uri("/callback/1?state=x&code=y").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert!(resp.status().is_client_error() || resp.status().is_server_error());
    }

    #[tokio::test]
    async fn healthz_still_works() {
        // Build router with a placeholder; never reach the callback handler.
        let app = router(dummy_state_safe());
        let resp = app
            .oneshot(Request::builder().uri("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }

    fn dummy_state_safe() -> callback::CallbackState {
        todo!("see above — keep in lockstep with dummy_state until Task 10");
    }
}
```

The `#[ignore]` test marker pins the work to Task 10; this avoids the chicken-and-egg of needing a `BotCore` for unit tests without a mock IdP plumbing in this task.

- [ ] **Step 3: Adjust `main.rs` so it compiles** (the router builder now requires state). Replace the `let app = http::router();` line with:

```rust
// Task 10 will wire real state. For now, exit before serving so the binary builds.
tracing::info!("scaffold-only — real wiring lands in Task 10");
let _ = http::router;  // suppress unused warning
return Ok(());
```

This temporary early-return keeps `cargo build -p bot-telegram` clean. Task 10 replaces this with the real startup sequence.

- [ ] **Step 4: Run tests, verify the non-ignored tests pass and the ignored ones are explicit.**

Run: `cargo test -p bot-telegram handlers::callback::tests`
Expected: PASS, 2/2 (the two `parse_user_id` tests).

Run: `cargo test -p bot-telegram http::tests`
Expected: 1 ignored, 1 failing-by-todo (`healthz_still_works` calls `dummy_state_safe()` which `todo!()`s). This is intentional — Task 10 lands the fixture.

**Adjust if the `todo!()` cascade is unacceptable to CI:** mark BOTH tests with `#[ignore = "Task 10"]` so the suite stays green. Use `#[ignore]` rather than deleting — they pin the intended assertions.

- [ ] **Step 5: Full crate gate (skipping ignored).**

Run: `cargo test -p bot-telegram`
Expected: PASS for all non-ignored tests (19 + 2 = 21 passing; 2 ignored awaiting Task 10).

- [ ] **Step 6: Commit.**

```bash
git add apps/bot-telegram/src/handlers/callback.rs apps/bot-telegram/src/http.rs apps/bot-telegram/src/main.rs
git commit -m "feat(bot-telegram): 4b Task 6 — OIDC callback handler" -- apps/bot-telegram/src/handlers/callback.rs apps/bot-telegram/src/http.rs apps/bot-telegram/src/main.rs
```

---

## Task 7: `dispatch` + `handlers/webhook` — teloxide integration

**Files:**
- Modify: `apps/bot-telegram/src/dispatch.rs`
- Modify: `apps/bot-telegram/src/handlers/webhook.rs`
- Modify: `apps/bot-telegram/src/http.rs`

- [ ] **Step 1: Define the dispatcher in `dispatch.rs`.**

```rust
//! teloxide Dispatcher wiring.
//!
//! The dispatcher is built once at startup. The handler tree is split into
//! - command branch (every command kind)
//! - dm-conversation branch (the /configure FSM, lands in Task 9)
//!
//! Tasks 8 and 9 attach their handlers; this task lays the skeleton.

use crate::dialogue::ConfigureState;
use siwq_rp::BotCore;
use std::sync::Arc;
use teloxide::dispatching::dialogue::InMemStorage;
use teloxide::dispatching::{Dispatcher, UpdateFilterExt, UpdateHandler};
use teloxide::prelude::*;

#[derive(Clone)]
pub struct AppDeps {
    pub core: Arc<BotCore>,
}

pub fn build_dispatcher(bot: Bot, deps: AppDeps) -> Dispatcher<Bot, anyhow::Error, teloxide::dispatching::DefaultKey> {
    Dispatcher::builder(bot, handler())
        .dependencies(dptree::deps![
            deps,
            InMemStorage::<ConfigureState>::new(),
        ])
        .enable_ctrlc_handler()
        .build()
}

fn handler() -> UpdateHandler<anyhow::Error> {
    // Task 8 attaches command handlers; Task 9 attaches the dialogue branch.
    // For now: a placeholder that logs every message.
    Update::filter_message().branch(dptree::endpoint(
        |msg: Message| async move {
            tracing::debug!(chat_id = %msg.chat.id, "received message");
            Ok(())
        },
    ))
}
```

- [ ] **Step 2: Define the axum webhook handler in `handlers/webhook.rs`.**

```rust
//! POST /telegram/webhook/{secret}

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde_json::Value;
use std::sync::Arc;
use teloxide::types::Update;
use tokio::sync::Mutex;

#[derive(Clone)]
pub struct WebhookState {
    pub expected_secret: Arc<str>,
    pub expected_header_secret: Arc<str>,
    pub tx: Arc<Mutex<tokio::sync::mpsc::Sender<Update>>>,
}

pub async fn webhook(
    State(s): State<WebhookState>,
    Path(url_secret): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    if url_secret.as_str() != s.expected_secret.as_ref() {
        return (StatusCode::FORBIDDEN, "forbidden");
    }
    let hdr = headers.get("x-telegram-bot-api-secret-token").and_then(|v| v.to_str().ok()).unwrap_or("");
    if hdr != s.expected_header_secret.as_ref() {
        return (StatusCode::FORBIDDEN, "forbidden");
    }

    match serde_json::from_value::<Update>(body) {
        Ok(update) => {
            let tx = s.tx.lock().await;
            let _ = tx.send(update).await;
            (StatusCode::OK, "ok")
        }
        Err(e) => {
            tracing::warn!(error = %e, "failed to parse Update");
            (StatusCode::BAD_REQUEST, "bad update")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use axum::routing::post;
    use axum::Router;
    use serde_json::json;
    use tower::ServiceExt;

    fn build_router(url_secret: &str, header_secret: &str) -> (Router, tokio::sync::mpsc::Receiver<Update>) {
        let (tx, rx) = tokio::sync::mpsc::channel::<Update>(8);
        let state = WebhookState {
            expected_secret: url_secret.into(),
            expected_header_secret: header_secret.into(),
            tx: Arc::new(Mutex::new(tx)),
        };
        let app = Router::new()
            .route("/telegram/webhook/{secret}", post(webhook))
            .with_state(state);
        (app, rx)
    }

    #[tokio::test]
    async fn rejects_wrong_url_secret() {
        let (app, _rx) = build_router("right", "header");
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/telegram/webhook/WRONG")
                    .header("x-telegram-bot-api-secret-token", "header")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn rejects_wrong_header_secret() {
        let (app, _rx) = build_router("right", "header");
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/telegram/webhook/right")
                    .header("x-telegram-bot-api-secret-token", "WRONG")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn accepts_valid_secrets_and_forwards_update() {
        let (app, mut rx) = build_router("right", "header");

        // Minimal Update payload teloxide can parse: a message in a private chat.
        let body = json!({
            "update_id": 1,
            "message": {
                "message_id": 1,
                "date": 0,
                "chat": {"id": 1, "type": "private"},
                "from": {"id": 1, "is_bot": false, "first_name": "u"},
                "text": "hi"
            }
        });

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/telegram/webhook/right")
                    .header("x-telegram-bot-api-secret-token", "header")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let upd = rx.try_recv().expect("update should be forwarded");
        assert_eq!(upd.id.0, 1);
    }
}
```

- [ ] **Step 3: Run webhook tests, verify they pass.**

Run: `cargo test -p bot-telegram handlers::webhook::tests`
Expected: PASS, 3/3.

- [ ] **Step 4: Wire `dispatch.rs` and `webhook.rs` into `http.rs`.**

```rust
//! axum::Router builder.

use axum::{routing::{get, post}, Router};
use crate::handlers::{callback, health, webhook};

pub fn router(callback_state: callback::CallbackState, webhook_state: webhook::WebhookState) -> Router {
    Router::new()
        .route("/healthz", get(health::healthz))
        .route("/callback/{install_id}", get(callback::callback).with_state(callback_state))
        .route("/telegram/webhook/{secret}", post(webhook::webhook).with_state(webhook_state))
}
```

(With axum 0.8's per-route `.with_state(...)` API, route-level state composes cleanly. If 0.8 requires a single state type, refactor to a unified `AppState` struct with both fields.)

Adjust `http::tests` to construct both states (still `todo!()`-stubbed; Task 10 will fill them) and keep them `#[ignore]`.

- [ ] **Step 5: Full crate gate.**

Run: `cargo test -p bot-telegram`
Expected: PASS for non-ignored (21 + 3 = 24); ignored count unchanged.

- [ ] **Step 6: Commit.**

```bash
git add apps/bot-telegram/src/dispatch.rs apps/bot-telegram/src/handlers/webhook.rs apps/bot-telegram/src/http.rs
git commit -m "feat(bot-telegram): 4b Task 7 — teloxide dispatcher + webhook handler" -- apps/bot-telegram/src/dispatch.rs apps/bot-telegram/src/handlers/webhook.rs apps/bot-telegram/src/http.rs
```

---

## Task 8: `commands` module — /verify, /status, /revoke

**Files:**
- Modify: `apps/bot-telegram/src/commands.rs`
- Modify: `apps/bot-telegram/src/dispatch.rs` (attach the command branch)

- [ ] **Step 1: Define the commands enum and handlers.**

```rust
//! Simple (non-FSM) command handlers: /verify, /status, /revoke.

use crate::action;
use crate::dispatch::AppDeps;
use anyhow::Context;
use siwq_rp::{platform::Platform, StartVerifyOutcome};
use teloxide::macros::BotCommands;
use teloxide::prelude::*;
use teloxide::types::{InlineKeyboardButton, InlineKeyboardMarkup};

#[derive(BotCommands, Clone, Debug)]
#[command(rename_rule = "lowercase", description = "Sign in with QES")]
pub enum Cmd {
    #[command(description = "start verification in this group")]
    Verify,
    #[command(description = "show this group's bot config")]
    Status,
    #[command(description = "revoke a member's verification (admin DM only): /revoke <user_id>")]
    Revoke(String),
}

pub async fn handle(bot: Bot, msg: Message, cmd: Cmd, deps: AppDeps) -> anyhow::Result<()> {
    match cmd {
        Cmd::Verify => verify(bot, msg, deps).await,
        Cmd::Status => status(bot, msg, deps).await,
        Cmd::Revoke(arg) => revoke(bot, msg, deps, arg).await,
    }
}

async fn verify(bot: Bot, msg: Message, deps: AppDeps) -> anyhow::Result<()> {
    let Some(from) = msg.from.as_ref() else { return Ok(()); };
    let chat_id = msg.chat.id.0.to_string();
    let user_id = from.id.0.to_string();

    let outcome = deps
        .core
        .start_verify(Platform::Telegram, &chat_id, &user_id)
        .await
        .context("start_verify")?;

    match outcome {
        StartVerifyOutcome::NotConfigured => {
            bot.send_message(msg.chat.id, "This group isn't configured. Ask a chat admin to run /configure.").await?;
        }
        StartVerifyOutcome::AlreadyVerified { .. } => {
            bot.send_message(msg.chat.id, "✅ You're already verified.").await?;
        }
        StartVerifyOutcome::DeepLink { url, .. } => {
            let kb = InlineKeyboardMarkup::new([[InlineKeyboardButton::url("Verify your identity", url.parse()?)]]);
            bot.send_message(msg.chat.id, "Tap below to verify. Link expires in 10 min.").reply_markup(kb).await?;
        }
    }
    Ok(())
}

async fn status(bot: Bot, msg: Message, deps: AppDeps) -> anyhow::Result<()> {
    let chat_id = msg.chat.id.0.to_string();
    let install = deps
        .core
        .get_install(Platform::Telegram, &chat_id)
        .await
        .context("get_install")?;
    match install {
        None => {
            bot.send_message(msg.chat.id, "Not configured. Run /configure.").await?;
        }
        Some(i) => {
            // Note: secrets are never read out. We display only non-sensitive metadata.
            let line = format!(
                "Configured.\nclient_id: {}\nredirect_uri: {}\naction_config: {}",
                i.oidc_client_id, i.redirect_uri, i.action_config_json,
            );
            bot.send_message(msg.chat.id, line).await?;
        }
    }
    Ok(())
}

async fn revoke(bot: Bot, msg: Message, deps: AppDeps, arg: String) -> anyhow::Result<()> {
    if !msg.chat.is_private() {
        bot.send_message(msg.chat.id, "Use /revoke in a DM with me, not in the group.").await?;
        return Ok(());
    }
    // We need an install_id to revoke. The DM has no group context — admin must
    // include the user_id; we infer the group from the most recently configured
    // install owned by this admin. For MVP: not implemented; reply with usage.
    let _ = arg;
    bot.send_message(msg.chat.id, "Revoke is not implemented in MVP. Manual sqlite deletion is the workaround.").await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use teloxide::utils::command::BotCommands;

    #[test]
    fn parses_known_commands() {
        assert!(matches!(Cmd::parse("/verify", "bot").unwrap(), Cmd::Verify));
        assert!(matches!(Cmd::parse("/status", "bot").unwrap(), Cmd::Status));
        assert!(matches!(Cmd::parse("/revoke 123", "bot").unwrap(), Cmd::Revoke(s) if s == "123"));
    }

    #[test]
    fn rejects_unknown_command() {
        assert!(Cmd::parse("/banana", "bot").is_err());
    }
}
```

- [ ] **Step 2: Attach the command branch in `dispatch.rs`.**

Update the `handler()` function:

```rust
fn handler() -> UpdateHandler<anyhow::Error> {
    use teloxide::dispatching::HandlerExt;

    Update::filter_message()
        .branch(
            dptree::entry()
                .filter_command::<crate::commands::Cmd>()
                .endpoint(crate::commands::handle),
        )
}
```

- [ ] **Step 3: Run command tests.**

Run: `cargo test -p bot-telegram commands::tests`
Expected: PASS, 2/2.

- [ ] **Step 4: Full crate gate.**

Run: `cargo test -p bot-telegram`
Expected: PASS (24 + 2 = 26).

- [ ] **Step 5: Commit.**

```bash
git add apps/bot-telegram/src/commands.rs apps/bot-telegram/src/dispatch.rs
git commit -m "feat(bot-telegram): 4b Task 8 — /verify, /status, /revoke" -- apps/bot-telegram/src/commands.rs apps/bot-telegram/src/dispatch.rs
```

---

## Task 9: `dialogue` module — /configure + /here FSM

**Files:**
- Modify: `apps/bot-telegram/src/dialogue.rs`
- Modify: `apps/bot-telegram/src/dispatch.rs` (attach dialogue branch)

- [ ] **Step 1: Define the FSM states and handlers.**

```rust
//! /configure dialogue FSM. In-memory, per-user keyed.

use crate::action_config::{Action, TelegramAction};
use crate::dispatch::AppDeps;
use anyhow::Context;
use serde::{Deserialize, Serialize};
use siwq_rp::storage::InstallSpec;
use siwq_rp::{config::OidcClientSecret, platform::Platform};
use teloxide::dispatching::dialogue::{Dialogue, InMemStorage};
use teloxide::prelude::*;
use teloxide::types::ChatKind;

pub type ConfigureDialogue = Dialogue<ConfigureState, InMemStorage<ConfigureState>>;

#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub enum ConfigureState {
    #[default]
    Idle,
    /// We DM'd "send me client_id." Awaiting next DM.
    AwaitingClientId { lobby_chat_id: i64, admin_user_id: u64 },
    AwaitingClientSecret {
        lobby_chat_id: i64,
        admin_user_id: u64,
        oidc_client_id: String,
    },
    AwaitingHereInTargetChat {
        lobby_chat_id: i64,
        admin_user_id: u64,
        oidc_client_id: String,
        oidc_client_secret_wrapped: OidcClientSecret,
    },
    AwaitingWelcomeMessage {
        lobby_chat_id: i64,
        admin_user_id: u64,
        oidc_client_id: String,
        oidc_client_secret_wrapped: OidcClientSecret,
        target_chat_id: i64,
    },
    AwaitingAdulthoodChoice {
        lobby_chat_id: i64,
        admin_user_id: u64,
        oidc_client_id: String,
        oidc_client_secret_wrapped: OidcClientSecret,
        target_chat_id: i64,
        welcome_message: Option<String>,
    },
}

/// Entry point: /configure issued in a group.
pub async fn start_configure(
    bot: Bot,
    msg: Message,
    deps: AppDeps,
    dialogue: ConfigureDialogue,
) -> anyhow::Result<()> {
    // Must be a group/supergroup.
    if msg.chat.is_private() {
        bot.send_message(msg.chat.id, "Run /configure in the group you want to configure.").await?;
        return Ok(());
    }
    let Some(from) = msg.from.as_ref() else { return Ok(()); };

    // Check admin status.
    let me = bot.get_chat_member(msg.chat.id, from.id).await?;
    if !me.is_administrator() && !me.is_owner() {
        bot.send_message(msg.chat.id, "Only chat admins can run /configure.").await?;
        return Ok(());
    }

    bot.send_message(msg.chat.id, "I sent you a DM. Continue there.").await?;
    // DM step 1/5.
    bot.send_message(from.id, "Step 1/5: paste your OIDC client_id.").await?;
    dialogue
        .update(ConfigureState::AwaitingClientId {
            lobby_chat_id: msg.chat.id.0,
            admin_user_id: from.id.0,
        })
        .await?;
    let _ = deps;
    Ok(())
}

/// DM message handler. Routes on dialogue state.
pub async fn on_dm(
    bot: Bot,
    msg: Message,
    deps: AppDeps,
    dialogue: ConfigureDialogue,
    state: ConfigureState,
) -> anyhow::Result<()> {
    if !msg.chat.is_private() { return Ok(()); }
    let Some(from) = msg.from.as_ref() else { return Ok(()); };
    let text = msg.text().unwrap_or("").trim().to_string();

    match state {
        ConfigureState::Idle => Ok(()),
        ConfigureState::AwaitingClientId { lobby_chat_id, admin_user_id }
            if from.id.0 == admin_user_id =>
        {
            bot.send_message(msg.chat.id, "Step 2/5: paste your OIDC client_secret. I'll wrap it with AEAD before storing.").await?;
            dialogue.update(ConfigureState::AwaitingClientSecret {
                lobby_chat_id, admin_user_id,
                oidc_client_id: text,
            }).await?;
            Ok(())
        }
        ConfigureState::AwaitingClientSecret { lobby_chat_id, admin_user_id, oidc_client_id }
            if from.id.0 == admin_user_id =>
        {
            // Wrap the secret immediately. Plaintext leaves scope here.
            let wrapped = deps.runtime.wrap_secret(&text);
            // Best effort: tell Telegram to delete the user's message containing the secret.
            // (Bot can delete messages only when admin in the chat — DM is between bot and user; bots can't delete user DMs. Note this in the runbook.)
            bot.send_message(msg.chat.id, "Step 3/5: add me to the private target group with `Invite Users via Link`, then run /here there.").await?;
            dialogue.update(ConfigureState::AwaitingHereInTargetChat {
                lobby_chat_id, admin_user_id, oidc_client_id,
                oidc_client_secret_wrapped: wrapped,
            }).await?;
            Ok(())
        }
        ConfigureState::AwaitingWelcomeMessage {
            lobby_chat_id, admin_user_id, oidc_client_id,
            oidc_client_secret_wrapped, target_chat_id,
        } if from.id.0 == admin_user_id => {
            let welcome = if text.eq_ignore_ascii_case("skip") { None } else { Some(text) };
            bot.send_message(msg.chat.id, "Step 5/5: require age over 18? Reply yes or no.").await?;
            dialogue.update(ConfigureState::AwaitingAdulthoodChoice {
                lobby_chat_id, admin_user_id, oidc_client_id,
                oidc_client_secret_wrapped, target_chat_id,
                welcome_message: welcome,
            }).await?;
            Ok(())
        }
        ConfigureState::AwaitingAdulthoodChoice {
            lobby_chat_id, admin_user_id, oidc_client_id,
            oidc_client_secret_wrapped, target_chat_id, welcome_message,
        } if from.id.0 == admin_user_id => {
            let require = matches!(text.to_lowercase().as_str(), "yes" | "y" | "true");
            // Finalize: build InstallSpec + upsert.
            let action = TelegramAction {
                action: Action::InviteLink,
                target_chat_id,
                welcome_message: welcome_message.clone(),
                require_age_over_18: require,
            };
            let spec = InstallSpec {
                platform: Platform::Telegram,
                server_group_id: lobby_chat_id.to_string(),
                oidc_client_id,
                oidc_client_secret: oidc_client_secret_wrapped,
                // Placeholder; we'll update redirect_uri after we get install_id.
                redirect_uri: String::new(),
                action_config_json: action.to_json(),
                created_by_email: format!("tg:{admin_user_id}"),
            };
            let install_id = deps.core.upsert_install(spec).await.context("upsert_install")?;

            // Build the redirect_uri now that we have install_id; update the install row.
            let redirect_uri = format!("{}/callback/{}", deps.public_base_url, install_id.0);
            let mut second = InstallSpec {
                platform: Platform::Telegram,
                server_group_id: lobby_chat_id.to_string(),
                oidc_client_id: deps.core.get_install(Platform::Telegram, &lobby_chat_id.to_string()).await?
                    .map(|i| i.oidc_client_id).unwrap_or_default(),
                oidc_client_secret: deps.core.get_install(Platform::Telegram, &lobby_chat_id.to_string()).await?
                    .map(|i| i.oidc_client_secret).expect("install just upserted"),
                redirect_uri,
                action_config_json: action.to_json(),
                created_by_email: format!("tg:{admin_user_id}"),
            };
            let _ = deps.core.upsert_install(second.clone()).await?;
            second.redirect_uri.clone_into(&mut second.redirect_uri); // no-op; placate borrow checker

            bot.send_message(
                msg.chat.id,
                format!(
                    "Done. Your redirect_uri is:\n{}\nRegister this URL with your IdP's OIDC client, then members can run /verify.",
                    second.redirect_uri,
                ),
            ).await?;
            bot.send_message(ChatId(lobby_chat_id), "✅ Bot configured. Members can run /verify.").await?;
            dialogue.update(ConfigureState::Idle).await?;
            Ok(())
        }
        // Other states or wrong admin: ignore.
        _ => Ok(()),
    }
}

/// /here handler — captures `target_chat_id`.
pub async fn here(
    bot: Bot,
    msg: Message,
    deps: AppDeps,
    dialogue: ConfigureDialogue,
    state: ConfigureState,
) -> anyhow::Result<()> {
    let Some(from) = msg.from.as_ref() else { return Ok(()); };

    let (lobby_chat_id, admin_user_id, oidc_client_id, oidc_client_secret_wrapped) = match state {
        ConfigureState::AwaitingHereInTargetChat {
            lobby_chat_id, admin_user_id, oidc_client_id, oidc_client_secret_wrapped,
        } if from.id.0 == admin_user_id => {
            (lobby_chat_id, admin_user_id, oidc_client_id, oidc_client_secret_wrapped)
        }
        _ => {
            return Ok(()); // ignore — not in this state.
        }
    };

    // Validate bot's permissions in this chat.
    let me = bot.get_me().await?;
    let mem = bot.get_chat_member(msg.chat.id, me.id).await?;
    if !mem.can_invite_users() {
        bot.send_message(from.id, "I don't have `Invite Users via Link` here. Grant it and run /here again.").await?;
        return Ok(());
    }

    let target_chat_id = msg.chat.id.0;
    let chat = bot.get_chat(msg.chat.id).await?;
    let title = chat.title().unwrap_or("(no title)");
    bot.send_message(from.id, format!("Got it: {title}. Step 4/5: optional welcome message — send text or `skip`.")).await?;
    dialogue.update(ConfigureState::AwaitingWelcomeMessage {
        lobby_chat_id, admin_user_id, oidc_client_id,
        oidc_client_secret_wrapped, target_chat_id,
    }).await?;
    let _ = deps;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fsm_default_is_idle() {
        let s = ConfigureState::default();
        assert!(matches!(s, ConfigureState::Idle));
    }

    #[test]
    fn fsm_serializes_for_dialogue_storage() {
        // InMemStorage requires Serialize+Deserialize+Clone+Send+Sync+'static.
        let s = ConfigureState::AwaitingClientId { lobby_chat_id: -1, admin_user_id: 1 };
        let json = serde_json::to_string(&s).unwrap();
        let back: ConfigureState = serde_json::from_str(&json).unwrap();
        assert!(matches!(back, ConfigureState::AwaitingClientId { lobby_chat_id: -1, admin_user_id: 1 }));
    }
}
```

**Note:** the `OidcClientSecret` field in the FSM state requires serde Serialize+Deserialize. siwq-rp's `OidcClientSecret` derives both per Task 2 of 4a — confirm by re-reading the source. If field visibility (`pub(crate)`) blocks deserialization, expand `lib.rs` to re-export the constructor pieces, OR keep the wrapped secret out of FSM state and re-derive it from the `text` only at finalization (less ideal because it means re-prompting the secret on FSM mid-restart, but acceptable for MVP where in-memory FSM resets on restart anyway).

- [ ] **Step 2: Extend `AppDeps` in `dispatch.rs`** with the fields the dialogue references:

```rust
#[derive(Clone)]
pub struct AppDeps {
    pub core: Arc<BotCore>,
    pub runtime: siwq_rp::config::BotsRuntime,
    pub public_base_url: String,
}
```

- [ ] **Step 3: Attach the dialogue branch in `dispatch.rs::handler`.**

```rust
fn handler() -> UpdateHandler<anyhow::Error> {
    use teloxide::dispatching::dialogue::enter;
    use teloxide::dispatching::HandlerExt;

    let configure_branch = dptree::entry()
        .filter_command::<crate::commands::Cmd>()
        .endpoint(crate::commands::handle);

    let dialogue_branch = enter::<Update, InMemStorage<crate::dialogue::ConfigureState>, crate::dialogue::ConfigureState, _>()
        .branch(
            Update::filter_message()
                .filter_command::<ConfigureCmd>()
                .endpoint(|bot: Bot, msg: Message, deps: AppDeps, dialogue: crate::dialogue::ConfigureDialogue, state: crate::dialogue::ConfigureState, cmd: ConfigureCmd| async move {
                    match cmd {
                        ConfigureCmd::Configure => crate::dialogue::start_configure(bot, msg, deps, dialogue).await,
                        ConfigureCmd::Here => crate::dialogue::here(bot, msg, deps, dialogue, state).await,
                    }
                }),
        )
        .branch(Update::filter_message().endpoint(crate::dialogue::on_dm));

    dialogue_branch
}

#[derive(teloxide::macros::BotCommands, Clone)]
#[command(rename_rule = "lowercase")]
enum ConfigureCmd {
    Configure,
    Here,
}
```

Adjust the dispatcher wiring to actually merge `configure_branch` with `dialogue_branch` (use `.branch(configure_branch)`). The exact shape will depend on teloxide 0.13's API — the implementer must read the teloxide docs for `enter` and adjust. Document the final shape in the report.

- [ ] **Step 4: Run dialogue tests.**

Run: `cargo test -p bot-telegram dialogue::tests`
Expected: PASS, 2/2.

- [ ] **Step 5: Full crate gate.**

Run: `cargo test -p bot-telegram`
Expected: PASS (26 + 2 = 28; ignored count unchanged).

- [ ] **Step 6: Commit.**

```bash
git add apps/bot-telegram/src/dialogue.rs apps/bot-telegram/src/dispatch.rs
git commit -m "feat(bot-telegram): 4b Task 9 — /configure dialogue + /here" -- apps/bot-telegram/src/dialogue.rs apps/bot-telegram/src/dispatch.rs
```

---

## Task 10: End-to-end integration test + deployment artifacts + main.rs wiring

**Files:**
- Create: `apps/bot-telegram/tests/integration.rs`
- Create: `apps/bot-telegram/Dockerfile`
- Create: `apps/bot-telegram/fly.toml`
- Create: `apps/bot-telegram/README.md`
- Modify: `apps/bot-telegram/src/main.rs`
- Modify: `apps/bot-telegram/src/http.rs` (un-ignore the previously stubbed tests)

- [ ] **Step 1: Build the integration test fixture.**

Re-use the 4a ES256 keypair pattern. Generate a separate keypair for this test (don't share with 4a):

```bash
openssl ecparam -name prime256v1 -genkey -noout -out /tmp/bot_priv_sec1.pem
openssl pkcs8 -topk8 -nocrypt -in /tmp/bot_priv_sec1.pem -out /tmp/bot_priv_pkcs8.pem
cat /tmp/bot_priv_pkcs8.pem  # paste into the const below
openssl ec -in /tmp/bot_priv_sec1.pem -pubout -text -noout
# Take pub block X || Y, base64url-no-pad each.
```

Bake constants at the top of `apps/bot-telegram/tests/integration.rs` (paste real values):

```rust
const ES256_PRIV_PEM: &str = "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n";
const JWKS_JSON: &str = r#"{"keys":[{"kty":"EC","crv":"P-256","x":"...","y":"...","kid":"k1","alg":"ES256","use":"sig"}]}"#;
```

- [ ] **Step 2: Write the integration test scaffolding.**

```rust
//! End-to-end bot-telegram tests against mock IdP + stub Telegram.

use axum::{extract::Form, response::Json, routing::{get, post}, Router};
use bot_telegram::handlers::callback::{callback, CallbackState, CallbackQuery};
use serde_json::{json, Value};
use siwq_rp::config::BotsRuntime;
use siwq_rp::core::{BotCore, BotCoreConfig};
use siwq_rp::platform::Platform;
use siwq_rp::storage::{sqlite::SqliteStorage, InstallSpec, Storage};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use teloxide::Bot;
use tokio::net::TcpListener;

const ES256_PRIV_PEM: &str = /* ... */ "";
const JWKS_JSON: &str = /* ... */ "";

#[derive(Default)]
struct Captures {
    calls: Vec<(String, Value)>,
    send_message_should_403_for_user: Option<u64>,
}

async fn spawn_mock_idp() -> String {
    // Same shape as 4a's mock IdP: discovery + /jwks + /token (signs id_tokens with PRIV_PEM).
    // Implementation matches 4a/tests/mock_idp_flow.rs verbatim, with the option to omit
    // age_over_18 from claims based on a captured bool param.
    todo!("paste 4a's start_mock_idp here, parameterized by include_age_over_18: bool")
}

async fn spawn_stub_telegram(captures: Arc<Mutex<Captures>>) -> String {
    let cap = captures.clone();
    let app = Router::new()
        .route("/bot:token/createChatInviteLink", post({
            let cap = cap.clone();
            move |Json(body): Json<Value>| {
                let cap = cap.clone();
                async move {
                    cap.lock().unwrap().calls.push(("createChatInviteLink".into(), body));
                    Json(json!({
                        "ok": true,
                        "result": {
                            "invite_link": "https://t.me/+abcdef",
                            "creator": { "id": 1, "is_bot": true, "first_name": "Bot" },
                            "creates_join_request": false,
                            "is_primary": false,
                            "is_revoked": false,
                            "member_limit": 1,
                        }
                    }))
                }
            }
        }))
        .route("/bot:token/sendMessage", post({
            let cap = captures.clone();
            move |Json(body): Json<Value>| {
                let cap = cap.clone();
                async move {
                    let force_403 = {
                        let c = cap.lock().unwrap();
                        c.send_message_should_403_for_user
                            .map_or(false, |u| body["chat_id"].as_i64() == Some(u as i64))
                    };
                    if force_403 {
                        cap.lock().unwrap().calls.push(("sendMessage:403".into(), body));
                        return Json(json!({
                            "ok": false,
                            "error_code": 403,
                            "description": "Forbidden: bot was blocked by the user",
                        }));
                    }
                    cap.lock().unwrap().calls.push(("sendMessage".into(), body));
                    Json(json!({
                        "ok": true,
                        "result": {
                            "message_id": 1,
                            "chat": { "id": 1, "type": "private" },
                            "date": 0,
                        }
                    }))
                }
            }
        }))
        .route("/bot:token/setWebhook", post(|_body: String| async move {
            Json(json!({ "ok": true, "result": true }))
        }))
        .route("/bot:token/getMe", get(|| async move {
            Json(json!({ "ok": true, "result": { "id": 1, "is_bot": true, "first_name": "TestBot" } }))
        }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    format!("http://{addr}")
}

async fn build_core(idp_base: &str) -> Arc<BotCore> {
    let rt = BotsRuntime {
        idp_base_url: format!("{idp_base}/").parse().unwrap(),
        db_path: "/tmp/never.db".into(),
        secret_key: [0xAB; 32],
    };
    let storage = Arc::new(SqliteStorage::open_in_memory().await.unwrap());
    let core = BotCore::new(BotCoreConfig { runtime: rt.clone() }, storage).await.unwrap();
    Arc::new(core)
}

async fn upsert_install_helper(core: &BotCore, rt: &BotsRuntime, action_config_json: &str) -> i64 {
    let id = core
        .upsert_install(InstallSpec {
            platform: Platform::Telegram,
            server_group_id: "-1001234".into(),
            oidc_client_id: "client-1".into(),
            oidc_client_secret: rt.wrap_secret("the-secret"),
            redirect_uri: "http://127.0.0.1/callback/will-be-rewritten".into(),
            action_config_json: action_config_json.into(),
            created_by_email: "tg:1".into(),
        })
        .await
        .unwrap();
    id.0
}

#[tokio::test]
async fn callback_happy_path_issues_invite_link_and_dms_user() {
    let idp_base = spawn_mock_idp().await;
    let captures = Arc::new(Mutex::new(Captures::default()));
    let tg_base = spawn_stub_telegram(captures.clone()).await;

    let core = build_core(&idp_base).await;
    let install_id = upsert_install_helper(
        &core,
        &core.runtime(), // require a getter or recompute — simplest: stash rt above
        r#"{"action":"invite_link","target_chat_id":"-1001234","require_age_over_18":false}"#,
    ).await;

    // Drive the IdP to get a state token; the mock IdP encodes nonce into the code.
    let outcome = core.start_verify(Platform::Telegram, "-1001234", "42").await.unwrap();
    let url = match outcome {
        siwq_rp::core::StartVerifyOutcome::DeepLink { url, .. } => url,
        _ => panic!("expected DeepLink"),
    };
    let parsed = url::Url::parse(&url).unwrap();
    let qs: HashMap<_, _> = parsed.query_pairs().collect();
    let state = qs.get("state").unwrap().to_string();
    let nonce = qs.get("nonce").unwrap().to_string();
    let code = format!("code-{nonce}");

    // Build the axum service for the callback handler.
    let mut bot = Bot::new(":token");
    bot = bot.set_api_url(tg_base.parse().unwrap());
    let cb_state = CallbackState { core: core.clone(), bot: bot.clone() };

    let app = axum::Router::new()
        .route("/callback/{install_id}", axum::routing::get(callback))
        .with_state(cb_state);

    // Hit the callback handler.
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;
    let resp = app.oneshot(
        Request::builder()
            .uri(format!("/callback/{install_id}?state={state}&code={code}"))
            .body(Body::empty()).unwrap()
    ).await.unwrap();
    assert_eq!(resp.status(), 200);
    let body = String::from_utf8(axum::body::to_bytes(resp.into_body(), 65536).await.unwrap().to_vec()).unwrap();
    assert!(body.contains("https://t.me/+abcdef"));

    let calls = captures.lock().unwrap().calls.clone();
    let create_calls: Vec<_> = calls.iter().filter(|(m, _)| m == "createChatInviteLink").collect();
    let send_calls: Vec<_> = calls.iter().filter(|(m, _)| m == "sendMessage").collect();
    assert_eq!(create_calls.len(), 1);
    assert!(!send_calls.is_empty());
}

#[tokio::test]
async fn callback_age_required_but_absent_does_not_issue_invite() {
    let idp_base = spawn_mock_idp_without_age().await;  // separate helper omits age_over_18
    let captures = Arc::new(Mutex::new(Captures::default()));
    let tg_base = spawn_stub_telegram(captures.clone()).await;

    let core = build_core(&idp_base).await;
    let install_id = upsert_install_helper(
        &core,
        &core.runtime(),
        r#"{"action":"invite_link","target_chat_id":"-1001234","require_age_over_18":true}"#,
    ).await;

    let outcome = core.start_verify(Platform::Telegram, "-1001234", "42").await.unwrap();
    let url = match outcome {
        siwq_rp::core::StartVerifyOutcome::DeepLink { url, .. } => url,
        _ => panic!("expected DeepLink"),
    };
    let parsed = url::Url::parse(&url).unwrap();
    let qs: HashMap<_, _> = parsed.query_pairs().collect();
    let state = qs.get("state").unwrap().to_string();
    let nonce = qs.get("nonce").unwrap().to_string();
    let code = format!("code-{nonce}");

    let mut bot = Bot::new(":token");
    bot = bot.set_api_url(tg_base.parse().unwrap());
    let cb_state = CallbackState { core: core.clone(), bot: bot.clone() };
    let app = axum::Router::new()
        .route("/callback/{install_id}", axum::routing::get(callback))
        .with_state(cb_state);

    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;
    let resp = app.oneshot(
        Request::builder()
            .uri(format!("/callback/{install_id}?state={state}&code={code}"))
            .body(Body::empty()).unwrap()
    ).await.unwrap();
    assert_eq!(resp.status(), 200);

    let calls = captures.lock().unwrap().calls.clone();
    let create_calls: Vec<_> = calls.iter().filter(|(m, _)| m == "createChatInviteLink").collect();
    assert!(create_calls.is_empty(), "no invite link should be issued when claims unsatisfied");
}

#[tokio::test]
async fn dm_blocked_still_returns_200_and_invite_link_in_body() {
    let idp_base = spawn_mock_idp().await;
    let captures = Arc::new(Mutex::new(Captures::default()));
    captures.lock().unwrap().send_message_should_403_for_user = Some(42);
    let tg_base = spawn_stub_telegram(captures.clone()).await;

    let core = build_core(&idp_base).await;
    let install_id = upsert_install_helper(
        &core,
        &core.runtime(),
        r#"{"action":"invite_link","target_chat_id":"-1001234"}"#,
    ).await;

    let outcome = core.start_verify(Platform::Telegram, "-1001234", "42").await.unwrap();
    let url = match outcome { siwq_rp::core::StartVerifyOutcome::DeepLink { url, .. } => url, _ => panic!() };
    let parsed = url::Url::parse(&url).unwrap();
    let qs: HashMap<_, _> = parsed.query_pairs().collect();
    let state = qs.get("state").unwrap().to_string();
    let nonce = qs.get("nonce").unwrap().to_string();
    let code = format!("code-{nonce}");

    let mut bot = Bot::new(":token");
    bot = bot.set_api_url(tg_base.parse().unwrap());
    let cb_state = CallbackState { core: core.clone(), bot: bot.clone() };
    let app = axum::Router::new()
        .route("/callback/{install_id}", axum::routing::get(callback))
        .with_state(cb_state);

    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;
    let resp = app.oneshot(
        Request::builder()
            .uri(format!("/callback/{install_id}?state={state}&code={code}"))
            .body(Body::empty()).unwrap()
    ).await.unwrap();
    assert_eq!(resp.status(), 200);
    let body = String::from_utf8(axum::body::to_bytes(resp.into_body(), 65536).await.unwrap().to_vec()).unwrap();
    assert!(body.contains("https://t.me/+abcdef"));
}
```

Notes for the implementer:
- The integration test references `core.runtime()` — `siwq-rp::BotCore` does not currently expose a `runtime()` getter. The cleanest fix is to refactor the helper: stash `rt: BotsRuntime` separately and use it for `wrap_secret`. Don't add a getter to `siwq-rp` from this task (stay in scope); the test can hold the runtime locally.
- `spawn_mock_idp` and `spawn_mock_idp_without_age` are two variants on the same pattern as 4a's `start_mock_idp`. Copy that function verbatim from `crates/siwq-rp/tests/mock_idp_flow.rs` and add a `bool include_age_over_18` parameter.
- The `configure_flow_step_by_step` test and the `verify_in_unconfigured_group` test from the spec are valuable but require driving the teloxide Dispatcher with synthetic `Update`s — significantly more setup. **Defer those two** to a follow-up; document the deferral in the README. The three tests above cover the callback handler and the storage integration end-to-end.

- [ ] **Step 3: Run the integration tests, verify they pass.**

Run: `cargo test -p bot-telegram --test integration`
Expected: PASS, 3/3.

- [ ] **Step 4: Wire `main.rs` fully.**

```rust
//! apps/bot-telegram — Sign in with QES for Telegram groups.

mod action;
mod action_config;
mod commands;
mod dialogue;
mod dispatch;
mod errors;
mod handlers;
mod http;
mod view;

use anyhow::Context;
use siwq_rp::config::BotsRuntime;
use siwq_rp::core::{BotCore, BotCoreConfig};
use siwq_rp::storage::sqlite::SqliteStorage;
use std::sync::Arc;
use teloxide::Bot;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "bot_telegram=info,siwq_rp=info".into()),
        )
        .init();

    // Read the bot-only env vars; siwq-rp reads its own.
    let webhook_url_secret = std::env::var("TELEGRAM_WEBHOOK_SECRET")
        .context("TELEGRAM_WEBHOOK_SECRET missing")?;
    let public_base_url = std::env::var("BOT_PUBLIC_BASE_URL")
        .context("BOT_PUBLIC_BASE_URL missing")?;
    let bind = std::env::var("BOT_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".into());

    let rt = BotsRuntime::from_env().context("BotsRuntime::from_env")?;
    let storage = Arc::new(SqliteStorage::open(&rt.db_path).await.context("SqliteStorage::open")?);
    let core = Arc::new(
        BotCore::new(BotCoreConfig { runtime: rt.clone() }, storage)
            .await
            .context("BotCore::new")?
    );

    let bot = Bot::from_env(); // reads TELOXIDE_TOKEN
    // Idempotent setWebhook.
    bot.set_webhook(format!("{public_base_url}/telegram/webhook/{webhook_url_secret}").parse()?)
        .secret_token(webhook_url_secret.clone())
        .allowed_updates(vec![
            teloxide::types::AllowedUpdate::Message,
            teloxide::types::AllowedUpdate::CallbackQuery,
        ])
        .await
        .context("setWebhook")?;

    let deps = dispatch::AppDeps { core: core.clone(), runtime: rt, public_base_url };
    let mut dispatcher = dispatch::build_dispatcher(bot.clone(), deps);

    // Spawn the dispatcher in the background; feed it Updates from the webhook handler.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<teloxide::types::Update>(64);
    let dispatcher_handle = tokio::spawn(async move {
        // teloxide 0.13: dispatcher.dispatch_with_listener(...) accepts a custom listener.
        // For MVP, drive updates manually via the mpsc channel:
        while let Some(update) = rx.recv().await {
            // teloxide internal API for feeding a single Update.
            // See https://docs.rs/teloxide for the exact call.
            // PLACEHOLDER — implementer fills in the correct dispatch invocation.
            tracing::debug!(update_id = %update.id.0, "received");
        }
    });

    let cb_state = handlers::callback::CallbackState { core: core.clone(), bot: bot.clone() };
    let wh_state = handlers::webhook::WebhookState {
        expected_secret: webhook_url_secret.clone().into(),
        expected_header_secret: webhook_url_secret.into(),
        tx: Arc::new(tokio::sync::Mutex::new(tx)),
    };
    let app = http::router(cb_state, wh_state);

    let listener = tokio::net::TcpListener::bind(&bind).await?;
    tracing::info!(bind = %bind, "bot-telegram listening");
    axum::serve(listener, app).await?;
    let _ = dispatcher_handle.await;
    Ok(())
}
```

The dispatcher-driving block is the trickiest piece — teloxide's "update_listener" abstraction expects a stream, and bridging an `mpsc::Receiver` requires implementing `AsUpdateStream`. Easiest path: use teloxide's built-in `update_listeners::webhooks::axum_to_router` helper (which exposes the same shape as our `webhook.rs` and returns the listener teloxide expects). Replace the custom `webhook.rs` route with `axum_to_router`'s output if compatible; otherwise keep `webhook.rs` and implement `AsUpdateStream` for the `mpsc::Receiver`.

**If teloxide's `axum_to_router` does the right thing**: prefer it. Drop the custom `webhook.rs` and update the router builder. Document this choice in the report.

- [ ] **Step 5: Write the deployment artifacts.**

`apps/bot-telegram/Dockerfile`:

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
    cargo build -p bot-telegram --release && \
    cp target/release/bot-telegram /usr/local/bin/bot-telegram

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /usr/local/bin/bot-telegram /usr/local/bin/bot-telegram
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/bot-telegram"]
```

`apps/bot-telegram/fly.toml`:

```toml
app = "siwq-tg-bot"
primary_region = "fra"

[build]
  dockerfile = "apps/bot-telegram/Dockerfile"

[[mounts]]
  source = "siwq_bots_data"
  destination = "/data"

[env]
  SIWQ_BOTS_DB_PATH = "/data/siwq-bots.db"
  BOT_BIND_ADDR = "0.0.0.0:8080"

[[services]]
  internal_port = 8080
  protocol = "tcp"
  [[services.ports]]
    port = 443
    handlers = ["tls", "http"]
  [[services.tcp_checks]]
    interval = "10s"
    timeout = "2s"
    grace_period = "5s"
```

`apps/bot-telegram/README.md`:

```markdown
# bot-telegram

Sign in with QES — Telegram bot.

## Local dev

Set env vars:
- `TELOXIDE_TOKEN` — bot token from @BotFather
- `SIWQ_IDP_BASE_URL` — running apps/api
- `SIWQ_BOTS_DB_PATH` — path to SQLite file (e.g. `./bot.db`)
- `SIWQ_BOTS_SECRET_KEY` — 64-hex chars (32 bytes)
- `TELEGRAM_WEBHOOK_SECRET` — random URL-safe string
- `BOT_PUBLIC_BASE_URL` — your reachable URL (ngrok for local dev)

Run: `cargo run -p bot-telegram`

## Deploy to fly.io

```sh
fly secrets set \
  TELOXIDE_TOKEN=... \
  SIWQ_IDP_BASE_URL=https://your-idp.example \
  SIWQ_BOTS_SECRET_KEY=... \
  TELEGRAM_WEBHOOK_SECRET=... \
  BOT_PUBLIC_BASE_URL=https://siwq-tg-bot.fly.dev
fly volumes create siwq_bots_data --size 1
fly deploy
```

## Smoke test runbook (manual, before shipping)

1. Create a test Telegram bot via @BotFather; copy `TELOXIDE_TOKEN`.
2. Create two empty test groups: a "lobby" and a "members" target.
3. Add bot to both. In the target, grant `Invite Users via Link`.
4. From a Telegram client, run `/configure` in the lobby.
5. Follow DMs through the 5-step dialogue, including `/here` in the target.
6. The bot DMs you the `redirect_uri`. Register it with your IdP's OIDC client.
7. From a second Telegram account, run `/verify` in the lobby.
8. Click the inline button → complete OIDC → check the callback page shows the invite link.
9. Use the invite link to join the target group. ✓

## Known limitations

- No verification expiry: `verifications` rows persist; admin must manually clean up.
- No JWKS rotation refresh: bot must be restarted if IdP rotates signing keys (siwq-rp follow-up).
- `/revoke` is not implemented in MVP; manual sqlite deletion is the workaround.
```

- [ ] **Step 6: Un-ignore the http::tests stubs and wire real fixtures.**

The `dummy_state` / `dummy_state_safe` todo!()s from Task 6 are now resolvable via a tiny test helper. Replace the `#[ignore]` markers and the `todo!()`s with a function that builds a minimal `CallbackState` and `WebhookState` using in-memory SqliteStorage and a fake `Bot`. If the unit-level test is hard to make meaningful without spawning servers, **prefer to delete the `#[ignore]`-d tests** rather than keep them on life support — the integration test in `tests/integration.rs` covers the contract.

- [ ] **Step 7: Full crate gate.**

Run: `cargo test -p bot-telegram`
Expected: PASS, all tests including the 3 integration tests (total ~28-31 depending on stub-cleanup).

Run: `cargo clippy -p bot-telegram --all-targets -- -D warnings`
Expected: clean.

Run: `cargo build --workspace`
Expected: clean.

- [ ] **Step 8: Commit.**

```bash
git add apps/bot-telegram/tests apps/bot-telegram/Dockerfile apps/bot-telegram/fly.toml apps/bot-telegram/README.md apps/bot-telegram/src/main.rs apps/bot-telegram/src/http.rs
git commit -m "feat(bot-telegram): 4b Task 10 — integration tests + main wiring + fly artifacts" -- apps/bot-telegram/tests apps/bot-telegram/Dockerfile apps/bot-telegram/fly.toml apps/bot-telegram/README.md apps/bot-telegram/src/main.rs apps/bot-telegram/src/http.rs
```

---

## Self-review (writer's checklist, not for the implementer)

**Spec coverage:**
- Architecture (single binary, axum + 3 routes, fly volume) → Tasks 1, 4, 10 ✓.
- `/configure` 5-step flow → Task 9 ✓.
- `/verify` outcomes (NotConfigured / AlreadyVerified / DeepLink) → Task 8 ✓.
- OIDC callback (success, claims-unsatisfied, failure) → Task 6 ✓.
- `/status` / `/revoke` (MVP-scope) → Task 8 ✓.
- Module decomposition → File Structure section + Tasks 1–9 ✓.
- `action_config_json` schema (string `target_chat_id`) → Task 2 ✓.
- Telegram permissions + setWebhook → Tasks 9 + 10 ✓.
- One-time invite-link parameters (member_limit=1, expire_date=now+3600, name="siwq:...") → Task 5 ✓.
- DM-blocked → success-with-no-DM → Task 5 + integration test ✓.
- Error handling: 2 formatters, no secret leakage → Task 3 ✓.
- Configuration env vars → Task 10 main.rs + README ✓.
- Deployment (Dockerfile + fly.toml) → Task 10 ✓.
- Unit tests (action_config, view, errors, dialogue) → Tasks 2, 3, 9 ✓.
- Integration tests (mock IdP + stub Telegram) → Task 10 ✓.

**Placeholder scan:**
- Several `todo!()` and `#[ignore = "Task 10"]` markers in Tasks 6 and 7 are deliberate scaffolding that Task 10 resolves. They are NOT "implement later" placeholders — each one has a paired explicit instruction in Task 10 to un-ignore or delete.
- Task 10's dispatcher-driving block contains "PLACEHOLDER — implementer fills in the correct dispatch invocation" with guidance to use teloxide's `axum_to_router` helper. This IS a placeholder; it's required because teloxide's exact API at the version we pin may have shifted and the implementer must verify against docs. Cannot be eliminated without running the actual code.

**Type consistency:**
- `AppDeps` defined in Task 7 (`core`, ); extended in Task 9 (`runtime`, `public_base_url`). Task 9 explicitly notes the extension.
- `ConfigureState`, `ConfigureDialogue` introduced in Task 9.
- `CallbackState`, `WebhookState` introduced in Tasks 6, 7; consumed in Task 10.
- `TelegramAction` / `Action` introduced in Task 2; consumed in Tasks 6 and 9.

**Known risks:**
- teloxide 0.13's exact API shape (dispatcher, dialogue, webhook listener) may require small adaptations; the plan tells the implementer where to deviate and why.
- The Task 9 dialogue's re-`upsert_install` to update `redirect_uri` after `install_id` assignment is awkward. A cleaner siwq-rp API would be to expose `update_redirect_uri(install_id, &str)` — flag as a 4b-execution-time observation if it becomes painful.
