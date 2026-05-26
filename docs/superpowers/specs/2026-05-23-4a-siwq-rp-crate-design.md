# 4a — `siwq-rp` Crate Design

- **Status:** approved design, ready for implementation planning
- **Date:** 2026-05-23
- **Project:** Project 4 (Sign in with QES for chat platforms) — sub-project **4a of 3**
  - 4a — `siwq-rp` shared crate (this spec)
  - 4b — `apps/bot-telegram`
  - 4c — `apps/bot-discord`
- **Depends on:** nothing in the project beyond a running IdP (the v16/2a/2b/3a/3b stack). The crate is engineering infrastructure for 4b/4c.

## Background

The IdP is complete. Project 4 brings Sign in with QES to Telegram and Discord — products RPs deploy in their own communities to verify members in-platform, with native effects (Discord roles, Telegram group access). Each bot is an OIDC client of our existing IdP; bots never see the `.p7s` or the proof bytes, only the resulting ID token. The two bots share substantial machinery — OIDC RP state, code exchange, ID-token validation, per-install configuration, verification persistence — which lives in one Rust crate so neither bot copy-pastes that code and so the second bot is a thin platform adapter.

## Goal

A `siwq-rp` crate that gives a bot everything it needs to drive a Sign-in-with-QES OIDC flow against our IdP and persist the result, exposing a tight `BotCore` facade. After 4a, building a bot means: handle platform events, call `BotCore::start_verify` to mint a deep link, host the OIDC callback that calls `BotCore::handle_callback`, dispatch the platform-native action with the returned claims. No OIDC, state, or storage code in the bot binaries.

## Non-goals

- **The bots themselves** — 4b (Telegram) and 4c (Discord) are separate sub-projects.
- **A web/admin UI for installs** — install rows are created either by `apps/dashboard` (SaaS, in 4b/4c) or by in-bot admin commands (self-host, in 4b/4c). The crate exposes a storage API; UIs are bot-level.
- **Cross-RP identity correlation** — the IdP's pairwise `sub` is per-OIDC-client; the crate stores `sub` as opaque, never tries to link across installs.
- **Verification expiry / continuous attestation** — `verifications` rows persist; revocation is an admin command in the bots, not a crate concern.
- **Encryption at rest of OIDC client secrets** beyond a single `SIWQ_BOTS_SECRET_KEY` AEAD wrapper — KMS / per-RP key separation is out of scope.
- **A non-SQLite storage backend** — Postgres / DynamoDB / etc. can come later behind the storage trait.

## Design

### What the crate contains

Five focused modules:

- **`oidc`** — `OidcRpClient`: reads our IdP's `.well-known/openid-configuration` once at startup (cached), generates auth URLs with PKCE + state, exchanges authorization codes at the token endpoint, validates ID tokens against the IdP's JWKS (signature, `iss`, `aud`, `exp`, `nonce`, `iat`-not-future), returns parsed claims (`sub`, `acr`, `age_over_18` if present, `iat`).
- **`state`** — `StateToken` = HMAC-signed envelope carrying `(install_id, chat_user_id, nonce, issued_at)`. Single-use (matched against the `pending_verifications` row and consumed) and short-lived (~10 min). The PKCE verifier and OIDC `nonce` live in `pending_verifications`, not in the state token itself — the state is just a tamper-evident lookup key.
- **`storage`** — `Storage` trait + `SqliteStorage` impl. Three tables (schema below). The trait keeps the bot binaries unaware of SQLite specifics and makes the in-process test harness trivial.
- **`config`** — `OidcClientSecret` opaque wrapper with AEAD-at-rest (`SIWQ_BOTS_SECRET_KEY` keyed); helpers to read the bot's runtime config (`SIWQ_IDP_BASE_URL`, the secret key, the storage path).
- **`core`** — the `BotCore` facade tying the four above together; the only surface the bots depend on directly.

### `BotCore` API (the surface the bots use)

```rust
pub struct BotCore { /* … */ }

impl BotCore {
    pub async fn new(cfg: BotCoreConfig, storage: Arc<dyn Storage>) -> Result<Self, BotCoreError>;

    /// User ran /verify. Mint a deep link to the IdP. Caller passes the platform's stable IDs.
    pub async fn start_verify(
        &self,
        platform: Platform,            // Telegram | Discord
        server_group_id: &str,         // Telegram chat_id, Discord guild_id
        chat_user_id: &str,            // Telegram user_id, Discord user_id
    ) -> Result<StartVerifyOutcome, BotCoreError>;

    /// OIDC callback. Returns the verified install + claims, plus the action_config so the bot
    /// can dispatch the native effect.
    pub async fn handle_callback(
        &self,
        platform: Platform,
        install_id: InstallId,
        state: &str,
        code: &str,
    ) -> Result<VerifyOutcome, BotCoreError>;

    /// RP admin commands / dashboard API.
    pub async fn upsert_install(&self, install: InstallSpec) -> Result<InstallId, BotCoreError>;
    pub async fn get_install(&self, platform: Platform, server_group_id: &str)
        -> Result<Option<Install>, BotCoreError>;
    pub async fn revoke_verification(&self, install_id: InstallId, chat_user_id: &str)
        -> Result<(), BotCoreError>;
}

pub enum StartVerifyOutcome {
    DeepLink { url: String, expires_at: i64 },
    NotConfigured,        // no install for this (platform, server_group_id)
    AlreadyVerified { verified_at: i64 },
}

pub struct VerifyOutcome {
    pub install: Install,
    pub chat_user_id: String,
    pub claims: VerifiedClaims,   // sub, acr, age_over_18, verified_at
    pub install_satisfies_claims: bool, // false if the install requires age_over_18 but token has none
}
```

`Platform` is a small enum so additional platforms (Slack, Matrix) can be added without changing the API. `InstallId` is an opaque newtype around the row's primary key. The bots build platform-specific actions from `VerifyOutcome.install.action_config`.

### Data model (`siwq-bots.db`, SQLite)

Separate database from `apps/api`'s — the bot processes are distinct binaries, often on different hosts (especially in self-host).

- **`bot_installs`** — the durable configured installations.
  - `install_id` INTEGER PK
  - `platform` TEXT NOT NULL (`telegram` / `discord`)
  - `server_group_id` TEXT NOT NULL (Telegram chat_id as text, Discord guild_id as text)
  - `oidc_client_id` TEXT NOT NULL
  - `oidc_client_secret_aead` BLOB NOT NULL (AEAD-wrapped under `SIWQ_BOTS_SECRET_KEY`)
  - `redirect_uri` TEXT NOT NULL
  - `action_config` TEXT NOT NULL (JSON; shape per platform — see below)
  - `created_by_email` TEXT NOT NULL
  - `created_at` INTEGER NOT NULL
  - UNIQUE (`platform`, `server_group_id`)

- **`pending_verifications`** — short-lived flow state.
  - `state_token` TEXT PK (HMAC-signed envelope as text)
  - `install_id` INTEGER NOT NULL REFERENCES `bot_installs`
  - `chat_user_id` TEXT NOT NULL
  - `pkce_verifier` TEXT NOT NULL
  - `oidc_nonce` TEXT NOT NULL
  - `expires_at` INTEGER NOT NULL (~10 min)
  - `consumed` INTEGER NOT NULL DEFAULT 0

- **`verifications`** — durable verification records.
  - (`install_id`, `chat_user_id`) PRIMARY KEY
  - `oidc_sub` TEXT NOT NULL
  - `acr` TEXT NOT NULL
  - `age_over_18` INTEGER NULLABLE (0/1, NULL when not asserted by the install's OIDC client)
  - `verified_at` INTEGER NOT NULL

`action_config` shape:
- Discord: `{"role_id": "123…", "welcome_message": "optional string"}` — bot assigns this role to the verified user; needs Manage Roles + role-position above its own.
- Telegram: `{"action": "unrestrict" | "invite_link", "target_group_id": "optional", "welcome_message": "optional"}`. `unrestrict` lifts permission restrictions on the user in the same group; `invite_link` issues a one-time invite to `target_group_id`.

### Hybrid deployment (SaaS + self-host)

Same crate, two configuration sources:

- **SaaS** — the bot process runs against the production `siwq-bots.db`. RPs onboard via a new **Bot Integrations** pane in `apps/dashboard` (built in 4b/4c, not here); the dashboard calls into a small HTTP admin surface the bot exposes that ultimately invokes `BotCore::upsert_install`. The crate exposes that surface as a Rust API; the bot binaries decide whether to expose it over HTTP.
- **Self-host** — the bot process runs against a local `siwq-bots.db` the RP owns. Installs are configured via in-bot admin commands, which also call `BotCore::upsert_install`. Same code, different invocation.

The crate is agnostic to how `upsert_install` is invoked. The hybrid model is a deployment shape, not a crate-level branch.

### State token construction

`StateToken` is a URL-safe base64 of `(version_byte ‖ json_body ‖ hmac_sha256(key, version_byte ‖ json_body))[:16]`. The body carries `{install_id, chat_user_id, nonce_8bytes_b64, issued_at_unix}`. `nonce` ensures distinct tokens for replays of the same `(install_id, chat_user_id)`. Verification: parse, recompute HMAC, constant-time compare, then look up the matching `pending_verifications` row and verify `consumed=0` AND `expires_at > now`; mark consumed atomically.

### Error handling

`BotCoreError` is a thin enum: `Storage`, `Oidc(OidcError)`, `State(StateError)`, `IdpRejected{kind: …}`, `MisconfiguredInstall{reason: …}`. Bots translate to user-facing strings; the crate stays domain-agnostic.

### Testing strategy

- **Unit tests** — per-module: state-token round-trip, PKCE construction, ID-token validation against fixture JWKS + fixture JWTs, storage CRUD against an in-memory SQLite.
- **Integration test** — a mock IdP fixture (axum test server serving discovery + JWKS + token endpoint with deterministic ES256 keys) wired to a `BotCore` instance. Exercises `start_verify` → mock IdP issues a code → `handle_callback` → `verifications` row written. Includes the `age_over_18`-required-but-absent rejection case and the schema/state mismatch cases.
- No `apps/api` dependency in the crate's tests — the mock IdP is enough for the crate's contract.

## Configuration

- `SIWQ_IDP_BASE_URL` — the IdP's base URL (the crate appends `/.well-known/openid-configuration`).
- `SIWQ_BOTS_DB_PATH` — SQLite path.
- `SIWQ_BOTS_SECRET_KEY` — 32-byte hex; AEAD key for `oidc_client_secret_aead` and HMAC key for state tokens.

## Verification / testing

- All unit tests green.
- The mock-IdP integration test exercises a full `start_verify → callback → verifications` round-trip for both platforms (the crate is platform-agnostic; the platform tag is just a string in storage).
- A negative test for each `BotCoreError` variant.
- `cargo test -p siwq-rp` green (no name filter).

## Execution / work breakdown

4a is engineering scaffolding for 4b/4c. The crate is purely backend Rust — no circuits, no apps/api change, no frontend. One owner runs the whole sub-project end-to-end (api-builder is the natural fit given the OIDC RP shape mirrors apps/api's IdP code).

- **api-builder** — the whole crate: `oidc`, `state`, `storage`, `config`, `core`; the mock-IdP integration test; the AEAD wrapper; `BotCore` API.
- **crypto-dev / prover-dev** — no work. Available for review of the OIDC-RP JWT/JWKS validation if api-builder wants a second pair of eyes on signature verification details.
- **web-builder** — no work in 4a. (4b/4c will need the dashboard pane.)
