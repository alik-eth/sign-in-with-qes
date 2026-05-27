# 4b — `apps/bot-telegram` Design

- **Status:** approved design, ready for implementation planning
- **Date:** 2026-05-27
- **Project:** Project 4 (Sign in with QES for chat platforms) — sub-project **4b of 3**
  - 4a — `siwq-rp` shared crate (shipped)
  - 4b — `apps/bot-telegram` (this spec)
  - 4c — `apps/bot-discord`
- **Depends on:** `siwq-rp` (4a), `apps/api` (the IdP) reachable, an `apps/dashboard` OIDC self-service flow for RPs to register a client (already shipped in 2b).

## Background

The IdP is complete. The `siwq-rp` shared crate (4a) wraps the OIDC RP machinery — discovery, PKCE, code exchange, ID-token validation, AEAD secret storage, HMAC state envelope, atomic single-use pending records — behind a tight `BotCore` facade. 4b builds the Telegram bot on top: a single binary that receives webhook updates from Telegram, drives users through Sign in with QES, and on success issues a one-time invite link to a private group ("members" tier). Every cross-cutting concern lives in `siwq-rp`; this binary is a thin Telegram-shaped adapter.

## Goal

A deployable `apps/bot-telegram` binary on fly.io that:
- Receives Telegram updates via webhook.
- Lets a group admin run `/configure` (DM dialogue) to register the bot for their lobby group, with a target private group as the membership tier.
- Lets any member run `/verify` in the lobby to get an inline-keyboard button to the IdP.
- On OIDC success, issues a one-time Telegram invite link to the target group, DMs it to the verified user (best-effort), and renders it on the browser callback page.

After 4b, a Telegram community can deploy Sign in with QES end-to-end with no code we haven't already shipped.

## Non-goals

- **`unrestrict` action.** Dropped from 4b MVP per PO. Only `invite_link`. Future enhancement.
- **Restrict-on-join listener.** Not in scope (follows from `unrestrict` being out).
- **Dashboard pane for SaaS install management.** Future sub-project (call it 4d). MVP uses in-bot admin commands only.
- **Multi-machine HA.** Single fly machine + single fly volume. SQLite is the explicit storage choice from 4a.
- **Multi-region.** One region (matching the IdP).
- **Long-polling fallback.** Webhook only.
- **In-bot OIDC client registration.** RPs use the existing `apps/dashboard` self-service flow to create an OIDC client, then paste `client_id` / `client_secret` into the bot during `/configure`. The bot never talks to the IdP's admin API.
- **i18n.** English only for MVP. `view.rs` and `errors.rs` are the only files that emit user-facing strings, so future i18n is a localized change.

## Design

### Architecture

A single `apps/bot-telegram` binary on fly.io. One `tokio` runtime, one `axum::Router` with three route groups:

```
POST  /telegram/webhook/<webhook_secret>  → teloxide dispatcher
GET   /callback/<install_id>              → OIDC redirect handler
GET   /healthz                            → fly health check
```

Layered:

```
Telegram (webhook + outbound Bot API)
        │ teloxide
apps/bot-telegram
        ├ webhook handler (axum → teloxide Dispatcher)
        ├ command handlers (/configure, /verify, /here, /status, /revoke)
        ├ callback handler (axum GET /callback/<install_id>)
        ├ invite_link issuer (createChatInviteLink + DM)
        └ admin dialogue FSM (in-memory)
        │ siwq-rp::BotCore
siwq-rp (4a — config/state/storage/oidc/id_token/core)
        │ HTTPS
apps/api (IdP)
```

Persistence: `siwq-bots.db` on a fly volume at `/data`. All schema lives in `siwq-rp::storage::sqlite::SqliteStorage`; the bot binary owns no tables of its own. Conversation FSM state is in-memory via `teloxide::dialogue::InMemStorage` — restart loses in-flight `/configure` sessions (acceptable; admin re-runs).

Process model: single `axum::serve` call. No background workers in MVP. teloxide's dispatcher is wired into axum as a route, not run as its own loop.

### User flows

#### `/configure` (one-time, per group)

1. RP adds bot to the lobby group (no admin rights required there).
2. RP runs `/configure` in the lobby. Bot verifies caller is a chat admin via `getChatMember`. Otherwise: "Only chat admins can configure this bot."
3. Bot replies in the lobby ("I sent you a DM. Continue there.") and DMs the admin: "Step 1/5: paste your OIDC `client_id`."
4. Admin DMs `client_id`.
5. Bot DMs: "Step 2/5: paste your `client_secret`. I'll wrap it with AEAD before storing."
6. Admin DMs the secret. Bot calls `BotsRuntime::wrap_secret` and holds the ciphertext in dialogue state. The plaintext is never logged, never persisted.
7. Bot DMs: "Step 3/5: target chat. Add me to the private 'members' group with `Invite Users via Link` permission, then run `/here` inside it."
8. RP adds bot to the target group, grants `can_invite_users`, runs `/here` there. teloxide's filter only accepts `/here` from the same admin user_id that started this `/configure`. Bot captures `update.message.chat.id`, validates `getChatMember(target, self).can_invite_users == true`, returns to DM: "Got it: `<target chat title>`. Step 4/5: optional welcome message — text or `skip`."
9. Admin DMs text or `skip`.
10. Bot DMs: "Step 5/5: require age over 18? `yes`/`no`."
11. Admin replies.
12. Bot calls `BotCore::upsert_install(InstallSpec { … })`. Captures `install_id`.
13. Bot DMs the redirect_uri: `https://siwq-tg-bot.fly.dev/callback/<install_id>` — admin registers this with the IdP's OIDC client. Bot also posts in the lobby: "✅ Configured. Members can run `/verify`."

Dialogue timeout: 10 minutes of inactivity clears the in-memory FSM state. Bot DMs "Setup expired. Run `/configure` to restart."

#### `/verify` (per user, per session)

1. User runs `/verify` in the lobby.
2. Bot calls `BotCore::start_verify(Platform::Telegram, lobby_chat_id, user_id)`.
3. Routing on `StartVerifyOutcome`:
   - `NotConfigured` → reply: "This group isn't set up. Ask an admin to run `/configure`."
   - `AlreadyVerified { verified_at }` → reply: "✅ You're already verified." Best-effort DM the user a freshly minted one-time invite link.
   - `DeepLink { url, expires_at }` → reply with `InlineKeyboardButton::url("Verify your identity", url)`. Append: "Link expires in 10 min." The URL is hidden behind the button; not plaintext.

#### OIDC callback (per verification)

1. Browser hits `GET /callback/<install_id>?state=…&code=…`.
2. Handler calls `BotCore::handle_callback(Platform::Telegram, install_id, state, code).await`.
3. On `Err(BotCoreError)`:
   - Browser response: an HTML page "Verification failed: `<error.kind>`." No DM (the bot may not know the user_id if state failed).
4. On `Ok(VerifyOutcome { install, chat_user_id, claims, install_satisfies_claims })`:
   - If `install_satisfies_claims == false`:
     - Browser: "Verification was recorded but the group's policy requires age over 18. No invite issued."
     - Best-effort DM to `chat_user_id`: same message.
     - No `createChatInviteLink` call.
   - Else (claims satisfied):
     - Parse `install.action_config_json` → `TelegramAction`.
     - `createChatInviteLink(action.target_chat_id, member_limit=1, expire_date=now+3600, name=format!("siwq:{}", &claims.oidc_sub[..8]))`.
     - Browser: "✅ Verified. Open Telegram for your invite link." Plus the link as a selectable plaintext fallback.
     - Best-effort DM to `chat_user_id`: "✅ Verified. Here's your one-time invite: `<link>`" plus optional `welcome_message`.
     - Best-effort post in lobby: "✅ @user verified."

DM-blocked is not an error path. `sendMessage` returning 403 is treated as success; the browser response is the canonical channel. The HTML must therefore always include the invite link in selectable form, never just "we DM'd you."

#### `/status` and `/revoke`

- `/status` (lobby, admin only): bot calls `BotCore::get_install` and replies with non-sensitive summary — action, target chat title (resolved live via `getChat(target_chat_id)`), welcome message presence, `require_age_over_18`. No verification count for MVP (would need a new `Storage` trait method — YAGNI).
- `/revoke <user_id>` (DM, admin only): bot calls `BotCore::revoke_verification(install_id, user_id)`. Used when a verified user misbehaves.

### Module decomposition

`apps/bot-telegram/src/`:

```
main.rs           startup: env → BotCore → setWebhook → axum::serve.
http.rs           axum::Router builder.
handlers/
  webhook.rs      POST /telegram/webhook/<secret>. Validates path + X-Telegram-Bot-Api-Secret-Token. Deserializes Update; hands to dispatcher.
  callback.rs     GET /callback/<install_id>. Calls BotCore::handle_callback, issues invite link, renders HTML.
  health.rs       GET /healthz.
dispatch.rs       teloxide Dispatcher wiring: command parser + dialogue store + handler tree.
commands.rs       /configure, /verify, /here, /status, /revoke. Split per-command if it grows past ~400 LoC.
dialogue.rs       ConfigureState FSM (5 steps). InMemStorage. Per-user keying.
action.rs         invite_link issuer: pure Telegram-API glue.
action_config.rs  typed wrapper over Install.action_config_json. Single source of truth for the JSON schema.
errors.rs         BotCoreError → user-facing string. Two formatters (Telegram message; HTML). Asserts no secret leakage.
view.rs           HTML renderer for the three browser response variants. String literals + escape helper.
```

Rules:
- `siwq-rp` is the only gateway to auth/storage/OIDC. The bot never reaches into `sqlx`, `jsonwebtoken`, `state::*`, etc.
- `commands.rs` and `dialogue.rs` are the only files that import teloxide's `Dispatcher` / `Update` types. Everything else uses plain Rust args.
- `action_config.rs` is the contract; when 4c ships, Discord gets its own.
- All user-facing strings flow through `errors.rs` or `view.rs`.

File-size targets: 80–200 LoC per handler/file. `dispatch.rs` may reach ~250 LoC for the FSM transition table.

### `action_config_json` schema (Telegram)

```json
{
  "action": "invite_link",
  "target_chat_id": "-1001234567890",
  "welcome_message": "Welcome to the members group!",
  "require_age_over_18": false
}
```

- `action`: only `"invite_link"` in 4b MVP. `siwq-rp` doesn't interpret it; the bot routes on it.
- `target_chat_id`: Telegram chat_id as a **JSON string** (not a number). Telegram supergroup IDs are `i64`; serializing as a string avoids any chance of JSON number-precision loss in tooling that defaults to `f64`. `action_config.rs` parses the string to `i64` on load.
- `welcome_message`: optional, appended to the DM with the invite link.
- `require_age_over_18`: optional bool. Read by `siwq-rp::core::install_requires_adulthood` (top-level key, by convention).

`action_config.rs` exposes:
```rust
pub enum Action { InviteLink }

pub struct TelegramAction {
    pub action: Action,
    pub target_chat_id: i64,
    pub welcome_message: Option<String>,
    pub require_age_over_18: bool,
}

impl TelegramAction {
    pub fn from_json(s: &str) -> Result<Self, ActionConfigError>;
    pub fn to_json(&self) -> String;
}
```

### Telegram permissions

- **Lobby group**: bot is a regular member. Telegram's Privacy Mode is on by default, so the bot only sees commands and direct mentions. Sufficient for `/configure` and `/verify`.
- **Target group**: bot is an admin with `can_invite_users`. `/here` validates this via `getChatMember(target, self)` and refuses the dialogue step if the permission is missing.

### Webhook setup

On boot:
```
setWebhook(
    url = format!("{BOT_PUBLIC_BASE_URL}/telegram/webhook/{TELEGRAM_WEBHOOK_SECRET}"),
    secret_token = TELEGRAM_WEBHOOK_SECRET,
    allowed_updates = ["message", "callback_query"],
)
```

Two layers of defense:
- Secret in the URL path: an attacker can't hit the webhook without knowing the secret.
- `X-Telegram-Bot-Api-Secret-Token` header: teloxide checks every incoming request against `secret_token`.

`setWebhook` is idempotent; safe to call every boot.

### One-time invite-link parameters

```
createChatInviteLink(
    chat_id      = action.target_chat_id,
    member_limit = 1,
    expire_date  = now + 3600,             // 1 hour
    name         = format!("siwq:{}", &oidc_sub[..8]),  // audit trail
    creates_join_request = false,           // direct join, no admin approval
)
```

The `name` parameter shows up in the group's invite-link admin log, giving the operator a trail without leaking the full `oidc_sub`.

### Error handling

- `BotCoreError` variants map to user-facing strings via `errors.rs`. Two formatters:
  - Telegram message: a short sentence, safe to send in a DM or group.
  - HTML callback page: same content wrapped in a minimal page.
- `BotCoreError::Storage(_)` and `MisconfiguredInstall { reason }` are operator-actionable; the user-facing text says "Internal error — contact your group admin," and the operator finds the detail in fly's log stream.
- `BotCoreError::IdpRejected { kind }`: surface `kind` directly to the user (it's a short controlled string from `siwq-rp`).
- `BotCoreError::State` and `Oidc`: user sees "Verification failed; the link may have expired or been used. Try `/verify` again."
- **Security guarantee**: no formatter touches `oidc_client_secret`, `state_token`, `pkce_verifier`, or any raw OIDC error from the IdP. Audited by unit tests in `errors.rs`.

### Configuration (env vars)

| Var                       | Purpose                                                  |
|---------------------------|----------------------------------------------------------|
| `TELOXIDE_TOKEN`          | Telegram bot token (BotFather).                          |
| `SIWQ_IDP_BASE_URL`       | IdP base (`siwq-rp` discovery target).                   |
| `SIWQ_BOTS_DB_PATH`       | `/data/siwq-bots.db` on fly.                             |
| `SIWQ_BOTS_SECRET_KEY`    | 32-byte hex; AEAD + state HMAC key.                      |
| `TELEGRAM_WEBHOOK_SECRET` | Random URL-path component + header secret.               |
| `BOT_PUBLIC_BASE_URL`     | e.g. `https://siwq-tg-bot.fly.dev`.                      |

### Deployment (fly.io)

- One fly app: `siwq-tg-bot`.
- One machine: 1 CPU / 256 MB.
- One volume: `siwq_bots_data` at `/data`, 1 GB.
- Region: matches `apps/api`.
- Dockerfile: two-stage (`rust:1.81-slim` → `debian:bookworm-slim` + `ca-certificates`).
- Health check: `/healthz` (sqlite SELECT 1 + IdP discovery cached).
- Restart policy: fly default (exponential backoff on crash).
- Self-host: identical binary, identical `fly.toml`; the RP deploys to their own fly account. No code-path divergence.

### Verification / testing

**Unit tests** (per-file `#[cfg(test)] mod tests`):
- `action_config.rs`: JSON round-trip, malformed input rejection, defaults.
- `view.rs`: HTML escape correctness; three response variants emit expected substrings; invite link is selectable.
- `errors.rs`: every `BotCoreError` variant maps to a non-empty string; no variant leaks a secret token, ciphertext, or state token. Audited.
- `dialogue.rs`: FSM transitions; out-of-order messages stay in-state; timeout clears state.

**Integration tests** (`apps/bot-telegram/tests/`):
- Spawn TWO mock servers per test: 4a-style mock IdP + a stub Telegram Bot API (axum on `127.0.0.1:0` serving `/bot<token>/sendMessage`, `/createChatInviteLink`, `/getChatMember`, `/setWebhook`). teloxide's `Bot::set_api_url(...)` redirects the client to the stub.
- Tests:
  - `verify_flow_happy_path` — full `/verify` → IdP → callback → invite link issued; stub Telegram asserts `member_limit=1, expire_date=now+3600`; DM was sent; HTML contains the link.
  - `verify_flow_age_required_but_absent` — install requires age, IdP omits the claim → claims-unsatisfied page → NO `createChatInviteLink` call (asserted on stub).
  - `configure_flow_step_by_step` — `/configure` Update → stepped DMs → `BotCore::get_install` returns the expected `InstallSpec`.
  - `verify_in_unconfigured_group` — `/verify` in a group with no install → reply text matches; no IdP call.
  - `dm_blocked_falls_back_to_browser` — stub returns 403 on sendMessage → callback handler still returns 200 with the link visible in HTML.

**Manual smoke test (runbook, not CI)**: before shipping, the operator runs a real `/configure` against a real bot in a private Telegram test group. Documented in `apps/bot-telegram/README.md`.

**Test gate before shipping:**
- `cargo test -p bot-telegram` all pass.
- `cargo test -p siwq-rp` still 35/35.
- `cargo clippy -p bot-telegram --all-targets -- -D warnings` clean.
- Manual smoke test passes end-to-end.

## Execution / work breakdown

4b is a backend-Rust binary with no circuit work, no apps/api change, and no frontend change. The natural owner is `api-builder` (the OIDC RP shape and webhook handling mirror `apps/api`'s patterns).

- **api-builder** — the entire binary: scaffold, http, handlers, dispatch, commands, dialogue, action, action_config, errors, view. Plus the stub-Telegram integration test rig.
- **crypto-dev / prover-dev** — no work. Available for review of the secret-handling code (env loading, `wrap_secret` integration, log scrubbing).
- **web-builder** — no work in 4b. (Future 4d dashboard pane is web-builder territory.)

## Open follow-ups (carried into 4b execution)

From the 4a final review and Section 6 of this design:

- The `Storage(String)` variant of `BotCoreError` (kept verbatim per 4a Task 7 plan) means every storage call site repeats `.map_err(|e| BotCoreError::Storage(e.to_string()))`. The bot's callback handler shouldn't have to do this — it works against `BotCoreError` directly. No action in 4b unless it bites.
- JWKS rotation/kid-miss refresh (siwq-rp follow-up). 4b inherits this. If the IdP rotates keys, the bot needs a restart. Operator runbook should document this.
- `url` crate not re-exported from `siwq-rp`. The bot adds `url = "2"` to its own `Cargo.toml` rather than reaching through `siwq-rp::config::BotsRuntime::idp_base_url`'s type. Minor.

## Out of scope (4b)

- `unrestrict` action (and the `new_chat_members` listener it would require).
- SaaS dashboard pane.
- Multi-platform fan-out (Discord = 4c).
- Long-polling.
- i18n.
- Per-RP custom domains (everyone uses `siwq-tg-bot.fly.dev` for SaaS; self-host uses whatever).
- Verification expiry / continuous attestation.
- Postgres/non-SQLite backends.
