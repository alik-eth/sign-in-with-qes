# 2b — RP Onboarding + User Consent Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let third-party RPs self-register through a gated operator dashboard, and show users a first-time-then-remembered consent screen before an RP can sign them in.

**Architecture:** A new React app `apps/dashboard` (operator console, email magic-link auth) served by `apps/api` at `/dashboard`. New clients are created `pending` and gated behind admin approval before they can run `/authorize`. The `/authorize/verify` flow gains a post-proof consent check; first-time logins route through a new `/authorize/consent` endpoint backed by a short-lived consent ticket.

**Tech Stack:** Rust + Axum + SQLx/SQLite (`apps/api`); `axum-extra` (cookies); React + TypeScript + Vite (`apps/dashboard` new, `apps/web`).

**Reference spec:** `docs/superpowers/specs/2026-05-22-2b-rp-onboarding-consent-design.md`

**Depends on:** 2a (OIDC core) — landed. 2b builds on it; the v16 circuit/schema is unchanged.

---

## File Structure

**`apps/api` — new modules:**
- `src/email.rs` — the `EmailSender` trait + `DevLogSender`.
- `src/operators.rs` — `rp_operators`, magic-link mint/consume, operator sessions, the `Operator` extractor.
- `src/dashboard/mod.rs` — the `/dashboard` router (auth + API + static).
- `src/dashboard/auth.rs` — `/dashboard/auth/*` endpoints.
- `src/dashboard/clients.rs` — operator client-CRUD API.
- `src/dashboard/admin.rs` — admin approval API.
- `src/oidc/consent.rs` — consent check, `consent_tickets`, `POST /authorize/consent`.

**`apps/api` — modified:**
- `src/config.rs` — `admin_emails`, `dashboard_dist`.
- `src/db.rs` — 5 new tables + `relying_parties` columns.
- `src/clients.rs` — the `status` field + `RelyingParty::is_approved`.
- `src/oidc/authorize.rs` — consent integration into `/authorize/verify`.
- `src/lib.rs` — mount the dashboard router + `ServeDir`.

**`apps/dashboard` — new React app** (mirrors `apps/web`'s Vite setup): `package.json`, `vite.config.ts`, `tsconfig.json`, `index.html`, `src/{main.tsx,App.tsx,api.ts}` + components.

**`apps/web` — modified:** `src/{App.tsx,useProver.ts,api.ts}` — the consent screen.

**New tests:** `apps/api/tests/{dashboard_auth.rs,dashboard_clients.rs,consent_flow.rs}`; `apps/dashboard/e2e/`.

---

## Task 1: Data model + config

**Files:**
- Modify: `apps/api/src/config.rs`, `apps/api/src/db.rs`

- [ ] **Step 1: Add config.** In `config.rs` add two fields, read from env:
  - `SIWQ_ADMIN_EMAILS` — comma-separated admin emails → `admin_emails: Vec<String>` (empty if unset; trim each).
  - `SIWQ_DASHBOARD_DIST` — path to the built `apps/dashboard` bundle → `dashboard_dist: String` (default `apps/dashboard/dist`).
  `Config::for_test` sets `admin_emails` to `vec!["admin@test".into()]` and `dashboard_dist` to the default.

- [ ] **Step 2: Add the 5 new tables to `db.rs` MIGRATIONS** (`CREATE TABLE IF NOT EXISTS`):

```sql
CREATE TABLE IF NOT EXISTS rp_operators (
  email      TEXT PRIMARY KEY,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS magic_links (
  token      TEXT PRIMARY KEY,        -- random 256-bit base64url
  email      TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed   INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS operator_sessions (
  session_id TEXT PRIMARY KEY,        -- random 256-bit base64url
  email      TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS consent_tickets (
  ticket         TEXT PRIMARY KEY,    -- random 256-bit base64url
  account_key    BLOB NOT NULL,
  client_id      TEXT NOT NULL,
  redirect_uri   TEXT NOT NULL,
  state          TEXT,
  nonce          TEXT,
  code_challenge TEXT NOT NULL,
  expires_at     TEXT NOT NULL,
  consumed       INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS consents (
  account_key BLOB NOT NULL,
  client_id   TEXT NOT NULL,
  granted_at  TEXT NOT NULL,
  PRIMARY KEY (account_key, client_id)
);
```

- [ ] **Step 3: Extend the `relying_parties` CREATE statement** in `db.rs` with four columns:

```sql
  status           TEXT NOT NULL DEFAULT 'pending',  -- pending | approved | rejected
  operator_email   TEXT,
  logo_uri         TEXT,
  rejection_reason TEXT
```

  2b is a hard-fork DB change like 2a — dev DBs are wiped. Note in the README that 2a→2b requires a fresh DB.

- [ ] **Step 4: Build.** Run: `cargo build -p siwq-api`. Expected: clean.

- [ ] **Step 5: Commit.**

```bash
git add apps/api/src/config.rs apps/api/src/db.rs
git commit -m "feat(api): 2b — data model + config"
```

---

## Task 2: EmailSender trait + dev-mode logger

**Files:**
- Create: `apps/api/src/email.rs`
- Modify: `apps/api/src/lib.rs` (module decl)
- Test: in `apps/api/src/email.rs` (`#[cfg(test)]`)

- [ ] **Step 1: Write the failing test.** `DevLogSender::send_magic_link` returns `Ok(())` and records the link when given a capturing sink:

```rust
#[tokio::test]
async fn dev_sender_records_the_link() {
    let sender = DevLogSender::capturing();
    sender.send_magic_link("op@example.com", "https://idp/dashboard/auth/callback?token=abc").await.unwrap();
    assert_eq!(sender.captured(), vec!["op@example.com|https://idp/dashboard/auth/callback?token=abc".to_string()]);
}
```

- [ ] **Step 2: Run the test, verify it fails.** Run: `cargo test -p siwq-api email`. Expected: FAIL (module absent).

- [ ] **Step 3: Implement.** Contract:

```rust
#[async_trait::async_trait]
pub trait EmailSender: Send + Sync {
    /// Deliver a magic-link sign-in email.
    async fn send_magic_link(&self, email: &str, link: &str) -> Result<(), ApiError>;
}

/// Dev-mode sender: logs the link to stdout (tracing::info!). `capturing()`
/// builds a variant that also stores `"{email}|{link}"` for tests.
pub struct DevLogSender { /* Option<Mutex<Vec<String>>> sink */ }
```

  `DevLogSender::new()` logs only; `DevLogSender::capturing()` logs and stores. A real SMTP `EmailSender` is out of scope for 2b.

- [ ] **Step 4: Run the test, verify it passes.** Run: `cargo test -p siwq-api email`. Expected: PASS.

- [ ] **Step 5: Commit.**

```bash
git add apps/api/src/email.rs apps/api/src/lib.rs
git commit -m "feat(api): 2b — EmailSender trait + dev-mode logger"
```

---

## Task 3: Operator magic-link auth

**Files:**
- Create: `apps/api/src/operators.rs`, `apps/api/src/dashboard/mod.rs`, `apps/api/src/dashboard/auth.rs`
- Modify: `apps/api/src/lib.rs`, `apps/api/Cargo.toml` (add `axum-extra` with the `cookie` feature if not present)
- Test: `apps/api/tests/dashboard_auth.rs`

- [ ] **Step 1: Write failing tests** (integration, real router):
  - `POST /dashboard/auth/request {email}` → `200`; a `magic_links` row exists for that email; the dev sender captured exactly one link.
  - `GET /dashboard/auth/callback?token=<the captured token>` → `302` to `/dashboard`, sets a `siwq_operator_session` cookie; an `operator_sessions` row exists.
  - A second `GET …/callback` with the same token → error (single-use).
  - `GET …/callback` with an expired token → error.
  - An authenticated `GET /dashboard/api/whoami` (a tiny probe route) returns the operator email; with no cookie → `401`.

- [ ] **Step 2: Run tests, verify they fail.** Run: `cargo test -p siwq-api --test dashboard_auth`. Expected: FAIL.

- [ ] **Step 3: Implement `operators.rs`.** Contracts:

```rust
/// Upsert the operator, mint a single-use token (256-bit base64url, 15 min
/// TTL), store it, send the link via `sender`. Open sign-up — any email may
/// request a link; client approval (not operator sign-up) is what is gated.
pub async fn request_magic_link(db: &SqlitePool, email: &str,
    sender: &dyn EmailSender, base_url: &str) -> Result<(), ApiError>;

/// Consume a magic-link token atomically (UPDATE ... WHERE consumed=0, check
/// rows-affected) + expiry check. Returns the operator email.
pub async fn consume_magic_link(db: &SqlitePool, token: &str) -> Result<String, ApiError>;

/// Create an operator session (256-bit base64url id, 30-day TTL).
pub async fn create_operator_session(db: &SqlitePool, email: &str) -> Result<String, ApiError>;

/// Validate a session id (exists + unexpired). Returns the operator email.
pub async fn validate_operator_session(db: &SqlitePool, session_id: &str) -> Result<String, ApiError>;
```

  Also an Axum extractor `Operator(pub String /* email */)` that reads the `siwq_operator_session` cookie, calls `validate_operator_session`, and rejects with `401` on a missing/invalid session.

- [ ] **Step 4: Implement `dashboard/auth.rs`.** Routes:
  - `POST /dashboard/auth/request` — body `{email}` → `request_magic_link` → `200 {}`.
  - `GET /dashboard/auth/callback?token=…` — `consume_magic_link` → `create_operator_session` → set the `siwq_operator_session` cookie (`HttpOnly`, `SameSite=Lax`, 30-day `Max-Age`) → `302 /dashboard`. Invalid/expired/consumed token → a plain error page, no cookie.
  - `POST /dashboard/auth/logout` — delete the `operator_sessions` row, clear the cookie → `200`.
  - `GET /dashboard/api/whoami` — `Operator` extractor → `200 {email}`.
  `dashboard/mod.rs` exposes `dashboard_router()` wiring these.

- [ ] **Step 5: Run tests, verify they pass.** Run: `cargo test -p siwq-api --test dashboard_auth`. Then full: `cargo test -p siwq-api`. Expected: PASS.

- [ ] **Step 6: Commit.**

```bash
git add apps/api/src/operators.rs apps/api/src/dashboard apps/api/src/lib.rs apps/api/Cargo.toml apps/api/Cargo.lock
git commit -m "feat(api): 2b — operator magic-link auth"
```

---

## Task 4: Dashboard client-CRUD API

**Files:**
- Create: `apps/api/src/dashboard/clients.rs`
- Modify: `apps/api/src/dashboard/mod.rs`, `apps/api/src/clients.rs`
- Test: `apps/api/tests/dashboard_clients.rs`

- [ ] **Step 1: Write failing tests** (integration, authenticated as an operator via a helper that seeds a session):
  - `POST /dashboard/api/clients {client_name, redirect_uris, confidential}` → `201`; returns `{client_id, client_secret?}` (secret present only when `confidential`); the `relying_parties` row has `status='pending'`, `operator_email` = the operator.
  - `GET /dashboard/api/clients` → only the calling operator's clients.
  - `PATCH /dashboard/api/clients/:id {client_name?, logo_uri?, redirect_uris?}` updates the row; editing another operator's client → `404`.
  - **Re-review rule:** `PATCH` of `client_name`/`logo_uri`/`redirect_uris` on an `approved` client sets `status` back to `pending`.
  - `POST /dashboard/api/clients/:id/rotate-secret` → new secret; does **not** change `status`.

- [ ] **Step 2: Run tests, verify they fail.** Run: `cargo test -p siwq-api --test dashboard_clients`. Expected: FAIL.

- [ ] **Step 3: Extend `clients.rs`.** Add `status: ClientStatus` (`Pending`/`Approved`/`Rejected`), `operator_email`, `logo_uri`, `rejection_reason` to `RelyingParty`; add `RelyingParty::is_approved(&self) -> bool`. `get_client` selects the new columns.

- [ ] **Step 4: Implement `dashboard/clients.rs`.** All routes require the `Operator` extractor. `redirect_uris` is stored as the 2a JSON-array text. `client_id` is a generated random id; `client_secret` (confidential only) is random, returned once at create/rotate, stored hashed-or-plain consistent with 2a's existing `client_secret` handling. The re-review rule lives in the `PATCH` handler: if the row is `approved` and any of the three sensitive fields changes, set `status='pending'`.

- [ ] **Step 5: Run tests, verify they pass.** Run: `cargo test -p siwq-api --test dashboard_clients` then `cargo test -p siwq-api`. Expected: PASS.

- [ ] **Step 6: Commit.**

```bash
git add apps/api/src/dashboard/clients.rs apps/api/src/dashboard/mod.rs apps/api/src/clients.rs apps/api/tests/dashboard_clients.rs
git commit -m "feat(api): 2b — dashboard client-CRUD API"
```

---

## Task 5: Admin approval API

**Files:**
- Create: `apps/api/src/dashboard/admin.rs`
- Modify: `apps/api/src/dashboard/mod.rs`
- Test: in `apps/api/tests/dashboard_clients.rs`

- [ ] **Step 1: Write failing tests:**
  - `GET /dashboard/api/admin/pending` as an admin (email in `admin_emails`) → all `pending` clients across operators; as a non-admin operator → `403`.
  - `POST /dashboard/api/admin/clients/:id/approve` → `status='approved'`.
  - `POST /dashboard/api/admin/clients/:id/reject {reason}` → `status='rejected'`, `rejection_reason` set.

- [ ] **Step 2: Run tests, verify they fail.** Run: `cargo test -p siwq-api --test dashboard_clients`. Expected: FAIL.

- [ ] **Step 3: Implement `dashboard/admin.rs`.** Add an `AdminOperator` extractor: the `Operator` extractor plus an assertion that the email is in `config.admin_emails`, else `403`. The three routes use it. Approve/reject are simple `UPDATE`s.

- [ ] **Step 4: Run tests, verify they pass.** Run: `cargo test -p siwq-api --test dashboard_clients` then `cargo test -p siwq-api`. Expected: PASS.

- [ ] **Step 5: Commit.**

```bash
git add apps/api/src/dashboard/admin.rs apps/api/src/dashboard/mod.rs apps/api/tests/dashboard_clients.rs
git commit -m "feat(api): 2b — admin approval API"
```

---

## Task 6: Client-status gating in the OIDC flow

**Files:**
- Modify: `apps/api/src/oidc/authorize.rs`, `apps/api/src/oidc/token.rs`
- Test: in `apps/api/tests/oidc_authorize.rs`

- [ ] **Step 1: Write failing tests:**
  - `GET /authorize` with a `pending` client → the hard error page, **no redirect** (as for an unknown client).
  - Same for a `rejected` client.
  - `GET /authorize` with an `approved` client → `200` (unchanged).
  - `POST /token` for a non-approved client → `invalid_client` JSON.

- [ ] **Step 2: Run tests, verify they fail.** Run: `cargo test -p siwq-api --test oidc_authorize`. Expected: FAIL.

- [ ] **Step 3: Implement.** In `authorize.rs` and `token.rs`, after `get_client`, treat `!client.is_approved()` exactly as an unknown client — `GET /authorize` shows the hard error page; `/token` returns `invalid_client`. One guard per entry point.

- [ ] **Step 4: Run tests, verify they pass.** Run: `cargo test -p siwq-api --test oidc_authorize` then `cargo test -p siwq-api`. Expected: PASS.

- [ ] **Step 5: Update the `SIWQ_DEV` dev RP seed.** In the `#46` dev-RP seed, set `status='approved'` (and `operator_email` to a dev value) so the 2a browser e2e still works. Re-run `cargo test -p siwq-api` — green.

- [ ] **Step 6: Commit.**

```bash
git add apps/api/src/oidc/authorize.rs apps/api/src/oidc/token.rs apps/api/src/clients.rs apps/api/tests/oidc_authorize.rs
git commit -m "feat(api): 2b — gate the OIDC flow on client approval"
```

---

## Task 7: `apps/dashboard` React app + static serving

**Files:**
- Create: `apps/dashboard/` — `package.json` (`@siwq/dashboard`), `vite.config.ts`, `tsconfig.json`, `index.html`, `src/{main.tsx,App.tsx,api.ts}` + components
- Modify: `apps/api/src/lib.rs` (serve the bundle), `pnpm-workspace.yaml` if members are listed there

- [ ] **Step 1: Scaffold the app.** Mirror `apps/web`'s Vite + React + TS setup. `apps/api` serves it: `lib.rs` mounts a `ServeDir` for `config.dashboard_dist` at `/dashboard` (the SPA fallback returns `index.html`), exactly as `apps/web` is served at `/authorize`.

- [ ] **Step 2: Build the UI.** `api.ts` wraps the dashboard endpoints (`/dashboard/auth/request`, `/dashboard/api/clients` CRUD, `/dashboard/api/admin/*`), same-origin. `App.tsx`:
  - Not signed in → an email-entry screen → `POST /dashboard/auth/request` → "check your email" (dev: a note that the link is in the server log).
  - Signed in (`whoami` succeeds) → the client list, a create-client form, per-client edit / rotate-secret, and each client's status badge.
  - Admin (`whoami` indicates admin, or the admin endpoint is reachable) → an extra "Pending approval" view with approve/reject.

- [ ] **Step 3: Typecheck + build.** Run: `pnpm --filter @siwq/dashboard build`. Expected: `tsc` + `vite` clean, exit 0.

- [ ] **Step 4: Commit.**

```bash
git add apps/dashboard apps/api/src/lib.rs pnpm-workspace.yaml pnpm-lock.yaml
git commit -m "feat(dashboard): 2b — RP operator console + static serving"
```

---

## Task 8: Consent backend

**Files:**
- Create: `apps/api/src/oidc/consent.rs`
- Modify: `apps/api/src/oidc/authorize.rs`, `apps/api/src/oidc/mod.rs`
- Test: `apps/api/tests/consent_flow.rs`

- [ ] **Step 1: Write failing tests** (integration):
  - First proof submission for a `(user, RP)` with no `consents` row → `POST /authorize/verify` returns `200 {consent_required: true, client_name, logo_uri, ticket}`; a `consent_tickets` row exists; **no** authorization code minted yet.
  - `POST /authorize/consent {ticket, decision:"allow"}` → `200 {redirect_to}` with a `code`; a `consents` row now exists; the ticket is consumed.
  - A second proof submission for the same `(user, RP)` → `200 {redirect_to}` directly, no `consent_required`.
  - `POST /authorize/consent {ticket, decision:"deny"}` → `200 {redirect_to}` with `error=access_denied`, no code.
  - A replayed or expired ticket → error.

- [ ] **Step 2: Run tests, verify they fail.** Run: `cargo test -p siwq-api --test consent_flow`. Expected: FAIL.

- [ ] **Step 3: Implement `consent.rs`.** Contracts:

```rust
/// True if the user has an existing consent row for this RP.
pub async fn has_consent(db: &SqlitePool, account_key: &[u8], client_id: &str) -> Result<bool, ApiError>;

/// Stash a verified authorization context; returns a single-use ticket
/// (256-bit base64url, 5 min TTL).
pub async fn mint_consent_ticket(db: &SqlitePool, ctx: &AuthorizationContext) -> Result<String, ApiError>;

/// Atomically consume a ticket (UPDATE ... WHERE consumed=0) + expiry check.
pub async fn consume_consent_ticket(db: &SqlitePool, ticket: &str) -> Result<AuthorizationContext, ApiError>;

/// Record consent for (account_key, client_id). Idempotent.
pub async fn record_consent(db: &SqlitePool, account_key: &[u8], client_id: &str) -> Result<(), ApiError>;
```

  `AuthorizationContext { account_key, client_id, redirect_uri, state, nonce, code_challenge }`.

- [ ] **Step 4: Wire `authorize.rs`.** In `run_authentication`, after `resolve_account`: if `has_consent` → mint the code as today. Else → `mint_consent_ticket` and return `200 {consent_required:true, client_name, logo_uri, ticket}`. Add `POST /authorize/consent`: `consume_consent_ticket` → on `allow` `record_consent` + mint the code → `200 {redirect_to}`; on `deny` → `200 {redirect_to: …?error=access_denied}`.

- [ ] **Step 5: Run tests, verify they pass.** Run: `cargo test -p siwq-api --test consent_flow` then `cargo test -p siwq-api`. Expected: PASS.

- [ ] **Step 6: Commit.**

```bash
git add apps/api/src/oidc/consent.rs apps/api/src/oidc/authorize.rs apps/api/src/oidc/mod.rs apps/api/tests/consent_flow.rs
git commit -m "feat(api): 2b — user consent backend"
```

---

## Task 9: Consent screen in `apps/web`

**Files:**
- Modify: `apps/web/src/{App.tsx,useProver.ts,api.ts}`

- [ ] **Step 1: Handle the `consent_required` response.** `api.ts`'s proof-submission call now returns either `{redirectTo}` or `{consentRequired, clientName, logoUri, ticket}`. Add `submitConsent(ticket, decision)` → `POST /authorize/consent` → `{redirectTo}`.

- [ ] **Step 2: Add the consent screen.** `useProver.ts` gains a `consent` state carrying `{clientName, logoUri, ticket}`. `App.tsx` renders a `ConsentPanel` — the logo, "Allow **‹clientName›** to sign you in?", a line that the RP receives an unlinkable pseudonym and the QES-assurance signal but never the user's identity, and **Allow** / **Deny** buttons. Allow/Deny → `submitConsent` → `window.location.assign(redirectTo)`.

- [ ] **Step 3: Typecheck + build.** Run: `pnpm --filter @siwq/web build`. Expected: `tsc` + `vite` clean, exit 0.

- [ ] **Step 4: Commit.**

```bash
git add apps/web/src/App.tsx apps/web/src/useProver.ts apps/web/src/api.ts
git commit -m "feat(web): 2b — first-time consent screen"
```

---

## Task 10: End-to-end coverage

**Files:**
- Create: `apps/dashboard/e2e/` (Playwright harness + spec), `apps/dashboard/playwright.config.ts`
- Modify: `apps/web/e2e/authorize-flow.spec.ts`

- [ ] **Step 1: Dashboard browser e2e.** Self-contained harness (owns its `siwq-api` + wiped DB, builds `apps/dashboard/dist`, `SIWQ_DEV` + an admin email in `SIWQ_ADMIN_EMAILS`). Test: operator requests a magic link → the harness reads the dev-logged link from the server output → follows it → creates a client (asserts `pending`) → as the admin, approves it (asserts `approved`).

- [ ] **Step 2: Consent in the `apps/web` e2e.** Extend `authorize-flow.spec.ts`: the first login through the dev RP now hits the consent screen → click **Allow** → lands at `redirect_uri?code=`. Add a second-login case asserting the consent screen is skipped. The dev RP is seeded `approved` (Task 6) so the trusted/untrusted cases still hold.

- [ ] **Step 3: Run both.** Run: `pnpm --filter @siwq/dashboard test:e2e` and `pnpm --filter @siwq/web test:e2e`. Expected: all green. Then `cargo test -p siwq-api` — green.

- [ ] **Step 4: Commit.**

```bash
git add apps/dashboard/e2e apps/dashboard/playwright.config.ts apps/dashboard/package.json apps/web/e2e/authorize-flow.spec.ts pnpm-lock.yaml
git commit -m "test: 2b — dashboard + consent end-to-end"
```

---

## Self-Review

**Spec coverage:** operator magic-link auth (Task 3) ✓ · operator dashboard / client CRUD (Tasks 4, 7) ✓ · gated approval — admin API + re-review-on-edit (Tasks 4, 5) ✓ · client-status gating of the OIDC flow (Task 6) ✓ · `relying_parties` additions + 5 new tables (Task 1) ✓ · user consent — table, ticket, `/authorize/consent`, first-time-then-remembered (Task 8) ✓ · consent screen (Task 9) ✓ · `EmailSender` trait + dev logger (Task 2) ✓ · `apps/dashboard` new app + serving (Task 7) ✓ · dev RP seeded `approved` so 2a e2e holds (Task 6) ✓ · e2e (Task 10) ✓.

**Placeholder scan:** SQL DDL, the config fields, function signatures, route shapes, and test assertions are given concretely. Implementation bodies are left to the executing team (the `apps/api` / `apps/web` authors) per the pattern established by the 2a plan — every task names exact files, the exact contract, the exact test assertions, and the exact verification command.

**Type consistency:** `account_key: &[u8]` consistent (Tasks 1, 8) with 2a. `status` / `ClientStatus` (`Pending`/`Approved`/`Rejected`) consistent across Tasks 1, 4, 5, 6. `Operator(email)` / `AdminOperator` extractors consistent across Tasks 3, 4, 5. `AuthorizationContext` fields match the `consent_tickets` columns (Tasks 1, 8). `consent_required` / `ticket` response shape consistent across Tasks 8, 9.

**Execution note:** Part 1 onboarding = Tasks 1–7, Part 2 consent = Tasks 8–9, e2e = Task 10. Tasks 1–6, 8 are `api-builder`; Tasks 7, 9 are `web-builder`; Task 10 is split (dashboard e2e + the `apps/web` e2e extension). No circuit work — `crypto-dev`/`prover-dev` are free for review. Every task's commit must leave `cargo test -p siwq-api` green.
