# 4c — `apps/bot-discord` Design

- **Status:** approved design, ready for implementation planning
- **Date:** 2026-05-27
- **Project:** Project 4 (Sign in with QES for chat platforms) — sub-project **4c of 3**
  - 4a — `siwq-rp` shared crate (shipped)
  - 4b — `apps/bot-telegram` (shipped)
  - 4c — `apps/bot-discord` (this spec)
- **Depends on:** `siwq-rp` (4a), `apps/api` (the IdP) reachable, `apps/dashboard` OIDC self-service flow for RPs (shipped in 2b).

## Background

4a and 4b are live. The `siwq-rp` crate is the shared OIDC RP toolkit; 4b shipped `apps/bot-telegram` as a fly.io webhook bot. 4c brings the same product to Discord: an interactions-webhook bot that admin-onboards a guild, runs `/verify` as a slash command, and grants a configured role to verified members. Architecturally the bot mirrors 4b — single binary, axum router, fly.io deploy — but the Discord platform replaces every Telegram-specific piece (webhook auth, transport, action primitive, onboarding UX).

## Goal

A deployable `apps/bot-discord` binary on fly.io that:
- Receives Discord interactions via HTTPS webhook with Ed25519 signature verification.
- Lets a guild admin run `/configure` (slash command opens a modal) to register the bot for their guild, pointing at a target role.
- Lets any guild member run `/verify` to receive an ephemeral message with a link button to the IdP.
- On OIDC success, grants the configured role to the verified user.

After 4c, a Discord community can deploy Sign in with QES end-to-end. Together with 4b, Project 4 ships full chat-platform coverage.

## Non-goals

- **Gateway WebSocket transport.** Webhook-only. Gateway adds always-on connection, sharding, voice/presence machinery we don't need.
- **`/revoke` implementation.** Same MVP scope as 4b — the slash command exists but replies "not implemented".
- **Cross-guild verification sharing.** Each guild is its own install. The IdP's pairwise `sub` is per-OIDC-client.
- **Multi-machine HA, multi-region.** Single fly machine, one region.
- **i18n.** English only.
- **Auto-revoke on un-verification.** A future enhancement; the role stays granted until manually removed.
- **DM-based onboarding.** 4b's 5-step DM FSM is replaced by a single Discord modal — strictly better UX, no FSM to maintain.
- **In-bot OIDC client registration.** RPs use the existing `apps/dashboard` self-service flow to create an OIDC client.

## Design

### Architecture

A single `apps/bot-discord` binary on fly.io. One axum router with three routes:

```
POST  /discord/interactions     Ed25519-verified interaction receiver
GET   /callback/{install_id}    OIDC redirect handler
GET   /healthz                  fly health check
```

Layered:

```
Discord (interactions webhook + outbound REST)
        │ twilight-http, twilight-model, twilight-util (signature verify)
apps/bot-discord
        ├ POST /discord/interactions
        │   ├ Ed25519 verify → 401 on failure
        │   ├ PING → PONG
        │   ├ APPLICATION_COMMAND → /verify, /status, /configure, /revoke
        │   └ MODAL_SUBMIT → configure-submit handler
        ├ GET /callback/{install_id} (OIDC redirect handler)
        ├ action.rs — role-grant via twilight-http
        ├ command registration (startup)
        └ errors + view (ported from 4b)
        │ siwq-rp::BotCore
siwq-rp (4a)
        │ HTTPS
apps/api (IdP)
```

Critical difference vs 4b: no dispatcher. Discord interactions are request/response with a 3-second deadline; the axum handler returns the response inline. No `mpsc bridge`, no `StatefulListener`, no teloxide equivalent. Just pattern-match on `interaction.type` and respond.

Persistence: `siwq-bots.db` on a fly volume at `/data`. Same SQLite via `siwq-rp::storage::sqlite::SqliteStorage`. `Platform::Discord` differentiates rows from `Platform::Telegram`.

### User flows

#### `/configure` (one-time, per guild)

1. RP adds bot to the guild with `bot + applications.commands` scopes and `Manage Roles` permission.
2. RP runs `/configure`. Discord renders it only to members with `MANAGE_GUILD` (via `default_member_permissions` at registration time).
3. Bot belt-and-suspenders re-checks the caller's `member.permissions`. Non-admins get an ephemeral "Only server admins" reply.
4. Bot responds with a `MODAL` interaction containing 5 text inputs:
   - `client_id` (Short, required)
   - `client_secret` (Short, required)
   - `role_id` (Short, required) — admin pastes the snowflake (Developer Mode → Copy ID)
   - `welcome_message` (Paragraph, optional)
   - `require_age_over_18` (Short, required) — `yes` or `no`, case-insensitive
5. Admin submits → `MODAL_SUBMIT` interaction with `custom_id = "configure-submit"`.
6. Bot validates:
   - `role_id` parses as `u64`.
   - The role exists in the guild (`GET /guilds/{id}/roles`).
   - Bot has `Manage Roles`.
   - Bot's top role position is **above** the target role's position.
   On any failure: ephemeral error with the specific reason.
7. Bot wraps the client_secret via `BotsRuntime::wrap_secret`. Plaintext leaves scope.
8. Two-upsert pattern (same as 4b): first upsert to get `install_id`, then build `redirect_uri = format!("{public_base_url}/callback/{install_id}")`, then upsert again with the populated redirect_uri.
9. Bot responds (ephemeral): "Configured. Your redirect_uri is `<url>` — register this URL with your IdP's OIDC client, then members can run /verify."

#### `/verify` (per user, per session)

1. User runs `/verify` (no permission gate — open to all members).
2. Bot calls `BotCore::start_verify(Platform::Discord, guild_id, user_id)`.
3. Routing on `StartVerifyOutcome`:
   - `NotConfigured` → ephemeral: "This server isn't set up. Ask an admin to run /configure."
   - `AlreadyVerified` → ephemeral: "You're already verified."
   - `DeepLink { url, expires_at }` → ephemeral with a `Button` component (style `Link`, `url = oidc_url`, label "Verify your identity"). Text body: "Link expires in 10 min."

Discord's `Link` button is the canonical "open URL in browser" UX. No URL appears in the message body.

#### OIDC callback (per verification)

1. User clicks the button → browser opens IdP → user proves QES → IdP redirects to `https://siwq-discord-bot.fly.dev/callback/{install_id}?state=...&code=...`.
2. Handler calls `BotCore::handle_callback(Platform::Discord, install_id, state, code).await`.
3. On `Err(BotCoreError)`:
   - Browser response: HTML page via `view::render_failure(&e)`.
4. On `Ok(VerifyOutcome)`:
   - If `install_satisfies_claims == false`:
     - Browser: `view::render_claims_unsatisfied(...)`.
     - No role-grant call.
   - Else (claims satisfied):
     - Parse `install.action_config_json` → `DiscordAction`.
     - Call Discord REST: `PUT /guilds/{guild_id}/members/{user_id}/roles/{role_id}` via `twilight-http`. 204 expected.
     - On Discord-API failure (403 missing perms, 404 user-not-member, 5xx) → 500 page via `view::render_internal_error("Verified, but role grant failed.")`.
     - Browser on success: `view::render_success` with no invite link — "You now have access in <server>" instead.
     - Best-effort DM to the verified user: open DM channel + send message including `welcome_message` if present. 403/blocked → log warn, ignore (role grant succeeded).

#### `/status` (admin housekeeping)

- `default_member_permissions = MANAGE_GUILD` at registration time.
- Replies ephemeral with non-sensitive summary: `client_id`, `redirect_uri`, role name resolved live via `GET /guilds/{id}/roles`, `require_age_over_18`, presence of welcome_message. Does NOT echo the raw `role_id` snowflake (role names are already public to all guild members, but echoing the ID adds nothing useful and avoids habit-forming "snowflake leaks are fine").

#### `/revoke` (admin housekeeping, MVP not implemented)

- Registered with `MANAGE_GUILD` gate.
- Replies ephemeral: "Not implemented in MVP. Manual sqlite deletion is the workaround."

### Module decomposition

`apps/bot-discord/src/`:

```
lib.rs                 — pub mod re-exports (so tests/integration.rs can import)
main.rs                — env → BotCore → register commands → axum::serve
http.rs                — axum::Router builder

handlers/
  mod.rs
  interactions.rs      — POST /discord/interactions: signature verify + dispatch
  callback.rs          — GET /callback/{install_id}
  health.rs            — GET /healthz

signature.rs           — Ed25519 verify helper (wraps twilight-util or ed25519-dalek)
commands.rs            — slash command DEFINITIONS for registrar
dispatch.rs            — interaction kind/name → handler routing
modal.rs               — /configure modal definitions + MODAL_SUBMIT parser

action.rs              — role-grant via twilight-http + role-hierarchy validation
action_config.rs       — DiscordAction JSON shape (parse + serialize)
registrar.rs           — startup PUT /applications/{app_id}/commands

dm.rs                  — best-effort DM helper (open channel, send message; 403 → Ok(false))

errors.rs              — BotCoreError → user-facing string. Two formatters.
                         Ported from 4b verbatim with "group" → "server" substitution.
view.rs                — HTML renderer. Ported from 4b. render_success
                         replaces invite link with "access granted" text.
```

**Rules of decomposition:**
- `siwq-rp` is the single dep gateway for auth/storage/OIDC.
- `interactions.rs`, `dispatch.rs`, `modal.rs` are the only files that import `twilight-model::application::interaction::*`.
- `action.rs`, `dm.rs`, `registrar.rs` are the only files that hold a `twilight_http::Client`.
- `action_config.rs` is the platform-specific JSON contract; mirrors 4b's structure.
- `errors.rs` and `view.rs` are duplicated from 4b — small leaf modules, copy is cheaper than abstracting.

File-size targets: 80–250 LoC per file. `interactions.rs` and `dispatch.rs` may approach the upper bound (interaction fan-out).

**External deps** (new in `apps/bot-discord/Cargo.toml`):
- `twilight-model = "0.16"`
- `twilight-http = "0.16"`
- `twilight-util = { version = "0.16", features = ["builder"] }` (and the `signature` feature if it exists; otherwise direct `ed25519-dalek`)
- `ed25519-dalek = "2"` (if not provided by twilight-util's signature feature)
- `siwq-rp` (workspace path)
- `axum`, `tokio`, `tracing`, `tracing-subscriber`, `serde`, `serde_json`, `url`, `anyhow`, `thiserror`, `hex` — workspace-pinned versions

No teloxide. No `chrono` unless twilight-http brings it transitively.

### Action_config_json schema (Discord)

```json
{
  "action": "grant_role",
  "role_id": "1234567890",
  "welcome_message": "Welcome!",
  "require_age_over_18": false
}
```

- `action`: only `"grant_role"` in 4c MVP.
- `role_id`: **string** (not number) — same `f64`-precision dodge as 4b's `target_chat_id`. Parsed to `u64` in `action_config.rs`.
- The guild_id lives on `Install.server_group_id` already (the guild the bot was configured in). Not duplicated here.
- `welcome_message`: optional.
- `require_age_over_18`: read by `siwq-rp::core::install_requires_adulthood` (top-level key, convention).

`action_config.rs` exposes:
```rust
pub enum Action { GrantRole }

pub struct DiscordAction {
    pub action: Action,
    pub role_id: u64,
    pub welcome_message: Option<String>,
    pub require_age_over_18: bool,
}

impl DiscordAction {
    pub fn from_json(s: &str) -> Result<Self, ActionConfigError>;
    pub fn to_json(&self) -> String;
}
```

The `callback.rs` handler reads `guild_id` from `out.install.server_group_id` (parses the string to `u64`) and `role_id` from the parsed `DiscordAction`. Both go into the role-grant API call.

### Discord-specific concerns

**Ed25519 signature verification:**
- Discord signs every interaction with the app's public key. Headers: `X-Signature-Ed25519` (hex sig) and `X-Signature-Timestamp` (unix seconds).
- Signed message = `timestamp_bytes || raw_body_bytes`. Verify via `twilight-util` or `ed25519-dalek` directly.
- On failure → respond `401 Unauthorized`. Constant-time via `ed25519-dalek`.

**Interaction-kind dispatch:**
- `PING (1)` → `{"type": 1}` PONG.
- `APPLICATION_COMMAND (2)` → name dispatch: `verify`, `status`, `configure`, `revoke`.
- `MODAL_SUBMIT (5)` → custom_id dispatch: `configure-submit`.
- Other kinds (MESSAGE_COMPONENT, AUTOCOMPLETE) ignored in MVP.

**3-second response deadline:**
- All slash commands respond inline; no deferred responses needed (siwq-rp ops are fast).
- The OIDC callback is a plain HTTPS GET, not subject to this deadline.

**Role-grant API call:**
```
PUT https://discord.com/api/v10/guilds/{guild_id}/members/{user_id}/roles/{role_id}
Authorization: Bot <DISCORD_BOT_TOKEN>
```
204 on success. 403/404 surface as `BotCoreError::MisconfiguredInstall { reason }` (admin should re-check perms / role hierarchy) and render the `view::render_internal_error` page. twilight-http handles 429 retries internally.

**Slash command registration:**
- One-shot at boot via `PUT /applications/{app_id}/commands` with the 4 definitions.
- Global scope (registers once, propagates within ~1 hour) — acceptable for MVP. Self-host RPs run their own bot; global = their guild gets it.
- Idempotent: re-run every boot, safe.

**`default_member_permissions`:**
- `/configure`, `/status`, `/revoke` → `MANAGE_GUILD = 0x20`. Discord hides them from non-admins.
- `/verify` → no restriction.

**Bot permission/scope checklist (operator runbook):**
- OAuth2 scopes: `bot`, `applications.commands`.
- Bot permissions: `MANAGE_ROLES` (0x10000000).
- Privileged intents: none.

**Role hierarchy validation at `/configure`:**
- Fetch the bot's roles in the guild + the target role's position.
- Reject if `bot_top.position <= target.position` with: "My top role must be positioned ABOVE the role I'm assigning. Move me up in the role list."
- Without this check, role-grant fails with 403 at verification time — worse UX.

**Error handling (same pattern as 4b):**
- `errors.rs::telegram_message` becomes `errors.rs::discord_message` (or stays the function name without renaming — string copy is bot-specific anyway).
- HTML page via `errors.rs::html_message` + `view::render_failure`.
- Storage / MisconfiguredInstall → "Internal error. Contact your server admin."
- IdpRejected → "Verification failed: <kind>."
- State / Oidc → "Verification failed; the link may have expired or already been used. Run /verify again."

### Configuration (env vars)

| Var                       | Purpose                                                  |
|---------------------------|----------------------------------------------------------|
| `DISCORD_BOT_TOKEN`       | Bot token from the Developer Portal.                     |
| `DISCORD_APPLICATION_ID`  | Application ID from the Developer Portal.                |
| `DISCORD_PUBLIC_KEY`      | Ed25519 public key, hex-encoded 32 bytes.                |
| `SIWQ_IDP_BASE_URL`       | IdP base.                                                |
| `SIWQ_BOTS_DB_PATH`       | `/data/siwq-bots.db` on fly.                             |
| `SIWQ_BOTS_SECRET_KEY`    | 32-byte hex; AEAD + state HMAC key.                      |
| `BOT_PUBLIC_BASE_URL`     | `https://siwq-discord-bot.fly.dev`.                      |

### Deployment (fly.io)

- One fly app: `siwq-discord-bot`.
- One machine: 1 CPU / 256 MB, `min_machines_running = 1`, `auto_stop_machines = "off"`.
- One volume: `siwq_bots_data` at `/data`, 1 GB.
- Region: matches `apps/api` and 4b.
- Dockerfile: two-stage (`rust:1.81-slim` → `debian:bookworm-slim` + `ca-certificates`). Non-root `USER 1000:1000`.
- `.dockerignore` excludes `target/`, `.git/`, `*.db`, `*.env*`.
- Health check: `/healthz` returns 200 (liveness only for MVP).

**Operator runbook gotchas:**
- The Discord Developer Portal "Interactions Endpoint URL" is set manually, once per deployment. fly.io can't do this for you. Bot must be live before clicking Save in the portal.
- Discord validates the endpoint on save: PING/PONG within ~2s.
- `applications.commands` scope must be in the OAuth invite URL alongside `bot`. Otherwise commands won't appear.

### Verification / testing

**Unit tests** (per-file `#[cfg(test)] mod tests`):
- `action_config.rs`: JSON round-trip, defaults, malformed input rejection, non-string snowflake rejection, `require_age_over_18` wiring.
- `view.rs`: HTML escape, render variants, hostile welcome_message escape.
- `errors.rs`: variant mapping, no-leak security tests.
- `signature.rs`: Ed25519 sign/verify roundtrip, rejection of wrong sig, tampered body, tampered timestamp, malformed hex.
- `commands.rs`: command definitions serialize to expected Discord shape (name, description, default_member_permissions).
- `modal.rs`: MODAL_SUBMIT parser yields the typed form; missing required fields rejected; case-insensitive yes/no parsing.

**Integration tests** (`apps/bot-discord/tests/integration.rs`):
Spawn TWO mock servers per test: 4a-style mock IdP + stub Discord REST (axum on `127.0.0.1:0` serving `PUT /api/v10/guilds/.../roles/...`, `POST /api/v10/users/@me/channels`, `POST /api/v10/channels/.../messages`). twilight-http pointed at the stub via `Client::builder().proxy(...)` (verify the exact pattern with twilight 0.16).

Tests:
- `verify_flow_happy_path_grants_role` — full `/verify` → IdP → callback → role grant; stub asserts the PUT happened with the right path.
- `verify_flow_age_required_but_absent` — install requires age, IdP omits the claim → claims-unsatisfied page → NO role-grant call.
- `dm_blocked_still_grants_role` — stub returns 403 on DM open/send → callback returns 200 with success HTML; role grant already happened.
- `signature_verify_rejects_tampered_body` — POST to `/discord/interactions` with valid sig for a different body → 401.

**Manual smoke test (runbook, not CI):**
- Create test Discord application; copy App ID, Public Key, Bot Token.
- Invite bot to a test guild with `bot + applications.commands + Manage Roles`.
- Deploy to fly (or local + ngrok).
- Set "Interactions Endpoint URL" in Developer Portal; expect PING/PONG.
- Run `/configure`; submit modal with real OIDC client credentials.
- Run `/verify` from a second test account; complete OIDC; verify role granted.

**Test gate before shipping:**
- `cargo test -p bot-discord` all pass.
- `cargo test -p siwq-rp` still 35/35.
- `cargo test -p bot-telegram` still 33/33 (siwq-rp surface stable).
- `cargo clippy -p bot-discord --all-targets -- -D warnings` clean.
- `cargo build --workspace` clean.
- Manual smoke test passes end-to-end.

## Execution / work breakdown

4c is a backend-Rust binary with no circuit work, no apps/api change, no frontend change. The natural owner is `api-builder` (mirrors 4b's owner).

- **api-builder** — the entire binary: scaffold, signature verify, interactions handler, dispatch, commands+modal+registrar, action_config, action, dm, callback, errors, view. Plus the stub-Discord integration test rig.
- **crypto-dev** — no work. Available for review of the Ed25519 signature-verify code.
- **web-builder** — no work in 4c.

## Open follow-ups (carried into 4c execution)

Inherited from earlier sub-projects:
- JWKS rotation / kid-miss refresh (siwq-rp follow-up). 4c inherits; restart on rotation.
- `BotCoreError::Storage(String)` cleanup (siwq-rp follow-up).

4c-specific follow-ups:
- `/revoke` not implemented (4b parity).
- Auto-revoke of the role when admin runs `/revoke`. Add to Discord-specific roadmap.
- Healthz liveness-only (4b parity).
- Graceful SIGTERM shutdown (4b parity).
- Role-grant retry on transient 5xx. twilight-http handles 429 but not 5xx body. Worth a follow-up.

## Out of scope (4c)

- Gateway transport.
- Multi-action support (e.g., assign multiple roles, set nickname, kick on un-verify).
- Per-channel access control beyond what roles do natively.
- Slack / Matrix bots (would be 4d/4e).
- Verification expiry / continuous attestation.
- Postgres backend.
