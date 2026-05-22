# 2a — OIDC Core Design

- **Status:** approved design, ready for implementation planning
- **Date:** 2026-05-22
- **Project:** Project 2 (multi-relying-party IdP) — sub-project **2a of 3**
  - 2a — OIDC core (this spec)
  - 2b — RP self-service onboarding + user consent
  - 2c — IdP SSO sessions (skip the re-prove across RPs)
- **Depends on:** v16 (passkey removal). Builds on the v16 circuit **unchanged**.

## Background

After v16, "Sign in with QES" is a single, passkey-free login service: the user
authenticates with an eIDAS QES, a zero-knowledge proof is generated
client-side, and the backend verifies it. Project 2 turns that service into a
standards-compliant **identity provider** that third-party relying parties
(RPs) plug into.

Two product-owner decisions fix the shape:

- **Trust model.** The IdP may know user identities; privacy is enforced toward
  the RPs, which receive only unlinkable pseudonyms.
- **RPs are third-party** — other organisations. Integration must therefore be
  standards-based: **OpenID Connect**, so RPs integrate with off-the-shelf
  client libraries and no custom code.

Sub-project 2a delivers the OIDC core: an admin-configured RP can run a full
OpenID Connect authorization-code login backed by a QES proof.

## Goal

`apps/api` becomes a standards-compliant **OpenID Connect Provider**. A
registered third-party RP integrates using off-the-shelf OIDC client libraries.
The authentication method is the existing QES ZK proof. The RP receives an ID
token carrying a pairwise pseudonym and a QES assurance claim — never user
identity.

## Non-goals

- RP self-service onboarding and the user consent screen → **2b**.
- IdP SSO sessions (reusing a recent proof across RPs) → **2c**. In 2a every
  `/authorize` triggers a fresh proof.
- Dynamic client registration, refresh tokens, implicit/hybrid flows — not
  planned.
- Selected verified attributes (age-over-18, residency, …) in the token — a
  separate future project; it needs ZK-circuit work.

## Design

### Account model

The circuit is unchanged from v16: the public blob carries `enroll_nullifier`
(an enumerable hash of the tax-ID), `context_hash`, `nonce`, `issuer_pk`.

- The IdP holds a server-side secret **pepper** (in a secrets manager, stored
  separately from the database).
- The account primary key is `account_key = HMAC(pepper, enroll_nullifier)`.
- The database never stores raw `enroll_nullifier` or any identity — only the
  peppered `account_key`. A database breach without the pepper yields nothing
  enumerable.
- Identity is **not retained.** It remains brute-force-recoverable from a
  *transient* `enroll_nullifier` only if the service is ever legally compelled.
- **Caveat:** pepper rotation requires a re-key migration of `accounts` and
  `pairwise`. The pepper is a durable master secret — losing it orphans every
  account.

### OIDC endpoints

| Endpoint | Purpose |
|---|---|
| `GET /.well-known/openid-configuration` | OIDC discovery document |
| `GET /.well-known/jwks.json` | IdP token-signing public keys |
| `GET /authorize` | Authorization endpoint — validates the RP request, serves the QES login UI |
| `POST /token` | Token endpoint — exchanges an auth code (+ PKCE verifier) for an ID token |
| `GET /userinfo` | Minimal — returns `{ sub }` (OIDC conformance; the ID token already carries everything) |

### Authorization flow (authorization-code + PKCE)

1. RP redirects the user to `/authorize` with `client_id`, `redirect_uri`,
   `response_type=code`, `scope=openid`, `state`, `nonce`,
   `code_challenge`, `code_challenge_method=S256`.
2. The IdP validates the request against the registered RP (known `client_id`,
   `redirect_uri` exact-match, well-formed PKCE). On a bad `client_id` or
   `redirect_uri` it shows a hard error and does **not** redirect.
3. The IdP serves `apps/web` — the QES login UI — showing "Sign in to
   **‹RP name›**".
4. The user selects their `.p7s`; the browser generates the v16 ZK proof
   (~16 s) and posts proof + public blob to the IdP.
5. The IdP verifies the proof (existing verifier + trusted-list check), reads
   `enroll_nullifier`, computes `account_key = HMAC(pepper, enroll_nullifier)`,
   and resolves or creates the account.
6. The IdP looks up or mints the random `pairwise_sub` for `(account_key,
   client_id)`.
7. The IdP issues a single-use, short-TTL **authorization code** bound to
   `(pairwise_sub, client_id, nonce, code_challenge)` and redirects to
   `redirect_uri?code=…&state=…`.
8. The RP backend calls `POST /token` with the code and the PKCE
   `code_verifier`. The IdP validates (code unconsumed, unexpired, PKCE match,
   `client_id` match), marks the code consumed, and returns a signed JWT ID
   token.
9. The RP validates the ID token (signature via JWKS, `iss`/`aud`/`exp`/`nonce`)
   — the user is logged in.

### ID token

A signed JWT with claims: `iss`, `sub` = `pairwise_sub`, `aud` = `client_id`,
`exp`, `iat`, `nonce`, `acr` = `eidas-qes` (the assurance signal), `amr`.
Nothing identifying.

### Data model (`apps/api`, SQLite)

- `relying_parties` — `client_id` (PK), `client_name`, `redirect_uris`,
  `client_secret` (for confidential clients; public clients rely on PKCE),
  `created_at`. Admin-populated in 2a.
- `accounts` — `account_key` (PK, = `HMAC(pepper, enroll_nullifier)`),
  `created_at`, `last_login_at`.
- `pairwise` — `(account_key, client_id)` (PK) → `pairwise_sub` (random
  256-bit), `created_at`.
- `authorization_codes` — `code` (PK), `client_id`, `pairwise_sub`, `nonce`,
  `code_challenge`, `expires_at` (~60 s), `consumed` (boolean, single-use).

### Token signing

The IdP holds an asymmetric signing keypair. The public half is published at
`/.well-known/jwks.json` with a `kid`. ID tokens are signed with the private
half. Rotation is supported by publishing multiple keys in the JWKS and
selecting by `kid`.

### Standard-practice decisions

- **PKCE required** for all clients (`S256`).
- **Authorization-code flow only** — no implicit or hybrid.
- **No refresh tokens** in 2a — the RP re-runs `/authorize` when it needs a
  fresh login.
- `apps/web` becomes the IdP's hosted login UI.

### Reuse and removal

- The existing proof verifier, trusted-list, and X.509 path-validation logic is
  reused inside the `/authorize` prove step — unchanged.
- The standalone `session_token` / `GET /session` / `POST /auth/logout` model
  is **retired**. `apps/web` is now the IdP login surface, not a standalone
  app. The existing `/auth/challenge` + `/auth/verify` become internal steps of
  the `/authorize` flow rather than a public standalone API.

### Error handling

OIDC-standard errors. Recoverable errors (`access_denied` on a rejected or
untrusted proof, `invalid_request`, `unsupported_response_type`) are redirected
to the RP's `redirect_uri` as `error=…&state=…`. Non-redirectable errors
(unknown `client_id`, `redirect_uri` mismatch) are shown as a hard IdP-side
error page and never redirected. `/token` errors are JSON per RFC 6749.

## Verification / testing

- The OIDC discovery document and JWKS validate against the spec.
- Full authorization-code flow against a test RP: `/authorize` → QES prove →
  code → `/token` → ID token.
- PKCE is enforced (a missing or mismatched verifier is rejected).
- ID token signature verifies against JWKS; all claims are present and correct.
- Pairwise `sub` properties: same `(user, RP)` → same `sub` across logins;
  different RPs → different, uncorrelated `sub`s.
- Authorization codes are single-use and expire; a replayed or stale code is
  rejected.
- `account_key` resolution: two logins by the same user → the same account;
  the database contains no raw `enroll_nullifier` or identity.
- Untrusted issuer → `access_denied`, redirected correctly.

## Execution / work breakdown

Unlike v15/v16, 2a is **not circuit work** — the circuit stays at v16. It is
predominantly an `apps/api` backend build plus an `apps/web` reshape.

- **api-builder** — the OIDC provider: the four endpoints, discovery + JWKS,
  the authorization-code + PKCE machinery, JWT ID-token signing, the
  `relying_parties` / `accounts` / `pairwise` / `authorization_codes` data
  model, the `HMAC(pepper, …)` account keying.
- **web-builder** — reshape `apps/web` into the IdP login UI: driven by the
  `/authorize` redirect, shows the requesting RP, posts the proof, hands off
  via the code redirect. Retire the standalone session UI.
- **crypto-dev / prover-dev** — no circuit work; available for review of the
  proof-verification integration inside `/authorize`.
- A test RP (a minimal OIDC client) for the end-to-end verification.
