# 2b — RP Self-Service Onboarding + User Consent Design

- **Status:** approved design, ready for implementation planning
- **Date:** 2026-05-22
- **Project:** Project 2 (multi-relying-party IdP) — sub-project **2b of 3**
  - 2a — OIDC core (done)
  - 2b — RP self-service onboarding + user consent (this spec)
  - 2c — IdP SSO sessions
- **Depends on:** 2a (OIDC core). The v16 circuit/schema is unchanged.

## Background

2a turned `apps/api` into a standards-compliant OpenID Connect provider, but
`relying_parties` is admin-populated — a third-party RP has no way to register
itself — and the user is never shown an explicit consent step. 2b closes both
gaps: RPs onboard through an operator dashboard, and users give first-time
consent before an RP can sign them in.

Five product-owner decisions fix the shape:

- **Onboarding** is a human **operator dashboard** — not OIDC Dynamic Client
  Registration.
- **Registration is gated** — a new client is reviewed by an admin before it
  can run logins.
- **Operators authenticate by email magic-link.**
- **Consent** is shown on a user's **first login to a given RP, then
  remembered**.
- The dashboard is a **new app, `apps/dashboard`**.

## Goal

A third-party RP operator can self-register, create an OIDC client, and — once
an admin approves it — run real logins. On a user's first login to that RP an
explicit consent screen appears; subsequent logins to the same RP skip it.

## Non-goals

- **User-facing consent-revocation UI** — deferred. The `consents` row is
  revocable at the data layer; a user-facing revoke surface is revisited with
  2c, which introduces a logged-in end-user surface.
- **A production email backend** — 2b ships dev-mode logging plus an
  `EmailSender` trait seam; an SMTP implementation is a later additive change.
- **OIDC Dynamic Client Registration** — decided against; the dashboard is the
  only onboarding path.
- **An organization/client hierarchy** — one operator owns a flat list of
  clients.
- **IdP SSO sessions** — 2c.
- **Any circuit or ZK change** — 2b is backend + frontend only; the circuit
  stays at v16.

## Design

### Components

- **`apps/dashboard`** — new React app, the RP operator console. Built to a
  static bundle and served by `apps/api` at `/dashboard` (`ServeDir`, mirroring
  how `apps/web` is served at `/authorize`).
- **`apps/api`** — operator magic-link auth, operator sessions, the dashboard
  API, admin approval, `/authorize` consent integration, client-status gating,
  the `EmailSender` seam.
- **`apps/web`** — gains the consent screen in the `/authorize` flow.

### Operator authentication — email magic-link

- `POST /dashboard/auth/request { email }` — `apps/api` upserts an
  `rp_operators` row, mints a single-use random token (256-bit, base64url,
  ~15 min TTL), stores it, and sends the magic link
  `…/dashboard/auth/callback?token=…`. Under `SIWQ_DEV` the link is written to
  stdout instead of emailed.
- `GET /dashboard/auth/callback?token=…` — validates the token (unconsumed,
  unexpired), marks it consumed, creates an `operator_sessions` row, sets an
  operator session cookie (`HttpOnly`, `SameSite=Lax`, ~30-day TTL), and
  redirects into the dashboard.
- Every `/dashboard` API route requires a valid operator session.
- This operator-session mechanism is **distinct** from the end-user
  `session_token` model 2a retired — different audience, table, and cookie.

### The dashboard (`apps/dashboard`)

A signed-in operator can:

- **Create a client** — produces a `relying_parties` row with `status =
  pending`, `operator_email` set to the operator, a generated `client_id`, and
  (for confidential clients) a `client_secret` shown once at creation.
- **Edit a client** — `client_name`, `logo_uri`, `redirect_uris`.
- **Rotate** the `client_secret`.
- **See each client's status** — pending / approved / rejected, with the
  rejection reason when rejected.

Operators see only their own clients.

### Admin approval (gated)

- An **admin** is an operator whose email is listed in the `SIWQ_ADMIN_EMAILS`
  config value (comma-separated). There is no separate admin app or auth.
- An admin sees an additional **pending-clients view** spanning all operators,
  and can **approve** (`status = approved`) or **reject** (`status =
  rejected` + `rejection_reason`).
- **Re-review on sensitive edits:** editing `client_name`, `logo_uri`, or
  `redirect_uris` on an *approved* client reverts it to `pending`. These three
  fields are either security-relevant (`redirect_uris`) or shown to users on
  the consent screen (`client_name`, `logo_uri`), so a change must be
  re-reviewed. Rotating the `client_secret` does not trigger re-review (it is
  neither user-visible nor a redirect target).

### Client-status gating

`GET /authorize`, `POST /authorize/verify`, and `POST /token` treat a client
whose `status` is not `approved` as unusable. `GET /authorize` with a
pending / rejected / unknown client shows the hard IdP error page and does
**not** redirect — identical to the unknown-`client_id` handling in 2a. This is
a `status` check added to the `clients.rs` lookup.

### RP data model — `relying_parties` additions

`relying_parties` gains `status` (`pending`/`approved`/`rejected`, default
`pending`), `operator_email`, `logo_uri` (nullable — a URI the RP hosts, not an
uploaded file), and `rejection_reason` (nullable). The 2a columns are
unchanged. The `SIWQ_DEV` dev RP (seeded in #46) is seeded with `status =
approved` so the existing 2a browser e2e is unaffected.

### User consent

- New `consents` table: `(account_key, client_id)` primary key, `granted_at`.
- The `/authorize` proof-submission flow changes. After the proof verifies and
  `resolve_account` returns the `account_key`, before minting the code:
  - **A `consents` row exists** for `(account_key, client_id)` → mint the code
    as in 2a → `200 {redirect_to}`.
  - **No row** → the verified authorization context (`account_key`,
    `client_id`, `redirect_uri`, `state`, `nonce`, `code_challenge`) is stashed
    server-side as a `consent_tickets` row — single-use, short-TTL (~5 min) —
    and `POST /authorize/verify` returns `200 {consent_required: true,
    client_name, logo_uri, ticket}`.
- `apps/web`, on `consent_required`, renders the consent screen: **"Allow
  ‹client_name› to sign you in?"** — the logo, a line stating the RP will
  receive an unlinkable pseudonym and the QES-assurance signal (never the
  user's identity), and **Allow / Deny**.
- `POST /authorize/consent { ticket, decision }`:
  - **Allow** → validate the ticket (unconsumed, unexpired), mark it consumed,
    insert the `consents` row, mint the authorization code, return
    `200 {redirect_to: redirect_uri?code=…&state=…}`.
  - **Deny** → mark the ticket consumed, return `200 {redirect_to:
    redirect_uri?error=access_denied&state=…}`.
- The proof is verified **exactly once**; the consent screen is post-proof and
  first-time-only.

### Email sending

An `EmailSender` trait with a single method (send the magic link). 2b ships one
implementation — a dev-mode logger that writes the link to stdout, used under
`SIWQ_DEV`. A real SMTP implementation is a later additive change behind the
same trait.

### Reuse and structure

- `apps/dashboard` is built and served exactly like `apps/web` — a static
  bundle, `ServeDir`, a config'd dist path (`SIWQ_DASHBOARD_DIST`).
- The 2a OIDC verifier, trusted-list, and account / pairwise / code machinery
  is untouched.
- The consent step is inserted into the existing `/authorize/verify` handler;
  `/authorize/consent` is a new sibling endpoint.

### Error handling

- Dashboard API — JSON errors; an unauthenticated request → `401`.
- Magic-link — an invalid / expired / consumed token → a clear error page, no
  session created.
- `/authorize` with a non-approved client → the hard IdP error page, no
  redirect (as 2a does for an unknown client).
- `/authorize/consent` with an invalid / expired / consumed ticket → an error;
  the user restarts the login.

## Data model summary (new / changed, `apps/api` SQLite)

- `rp_operators` — `email` (PK), `created_at`.
- `magic_links` — `token` (PK), `email`, `expires_at`, `consumed`.
- `operator_sessions` — `session_id` (PK), `email`, `expires_at`.
- `consent_tickets` — `ticket` (PK), `account_key`, `client_id`,
  `redirect_uri`, `state`, `nonce`, `code_challenge`, `expires_at`,
  `consumed`.
- `consents` — `(account_key, client_id)` PK, `granted_at`.
- `relying_parties` — `+= status, operator_email, logo_uri, rejection_reason`.

## Verification / testing

- An operator can request a magic link, follow it (dev-mode), and reach an
  authenticated dashboard.
- A created client is `pending` and cannot run `/authorize`; after admin
  approval it can; a rejected one cannot.
- Editing `client_name` / `logo_uri` / `redirect_uris` on an approved client
  reverts it to `pending`.
- Operators see only their own clients; an admin sees the pending queue.
- First login to an RP shows the consent screen; Allow records consent and
  completes the flow; Deny redirects with `access_denied`.
- Second login to the same RP skips the consent screen.
- A browser e2e covering the consent screen on the `/authorize` flow.
- All 2a tests stay green; the `SIWQ_DEV` dev RP is seeded `approved` so the 2a
  browser e2e is unaffected.

## Execution / work breakdown

2b is backend + frontend; no circuit work.

- **api-builder** — magic-link auth, operator sessions, the dashboard API,
  admin approval, client-status gating, the consent endpoints + tables, the
  `EmailSender` seam.
- **web-builder** — `apps/dashboard` (the new operator console) and the consent
  screen in `apps/web`.
- **crypto-dev / prover-dev** — no circuit work; available for review.
- **Plan sequencing** — Part 1 **onboarding** (dashboard, magic-link, CRUD,
  gating) then Part 2 **consent** (screen, table, `/authorize` integration).
