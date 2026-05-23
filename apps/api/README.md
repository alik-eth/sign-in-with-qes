# @siwq/api — Sign in with QES verification backend

A native **Rust** service (Axum + Tokio + SQLite) — a standards-compliant
**OpenID Connect provider**. A relying party logs a user in via a QES: the
service verifies the client-side Longfellow ZK proof, validates the issuer
against an EU QTSP trusted list, resolves the human to a pairwise
pseudonym, and issues an ES256 ID token.

It never receives the raw QES — only the proof and its public outputs
(`nonce`, `enroll_nullifier`, `issuer_pk`, …); the relying party receives a
pairwise `sub` and a QES assurance claim, never identity.

## Why native Rust

The Longfellow verifier is called **in-process**: `apps/api` links the
`longfellow` crate verifier-only (`features = ["verifier", "std"]`, no
`prover`). The committed circuit asset
(`crates/longfellow/circuits/p7s_circuit.bin.zst`) is decompressed and
decoded **once** at startup; each request is a cheap `&self` verify call
run on a blocking thread pool. No WASM bridge, no subprocess, no FFI.

## API

The OpenID Connect surface — the OAuth 2.0 authorization-code flow with
mandatory PKCE `S256`. `proof` and `public_blob` travel as **base64
strings** in JSON; error responses are JSON `{ "error": "<message>" }`.

| Method & path | Body | Success response |
|---|---|---|
| `GET /.well-known/openid-configuration` | — | OIDC discovery document |
| `GET /.well-known/jwks.json` | — | JWK Set — the ES256 ID-token signing key |
| `GET /authorize` | query: `client_id`, `redirect_uri`, `response_type=code`, `scope=openid`, `state`, `nonce`, `code_challenge`, `code_challenge_method=S256` | `200` — the QES login UI |
| `POST /authorize/verify` | `{ client_id, redirect_uri, state, nonce, code_challenge, challenge_id, proof, public_blob }` | `200 { redirect_to }` — the relying-party navigation target |
| `POST /token` | form: `grant_type=authorization_code`, `code`, `client_id`, `code_verifier` | `{ access_token, token_type, expires_in, id_token }` |
| `GET /userinfo` | — (Bearer access token) | `{ sub }` |
| `POST /auth/challenge` | — | `{ challenge_id, nonce, context, expires_at }` |
| `GET /healthz` | — | `{ status: "ok" }` |

`GET /authorize` rejects an unknown `client_id` or an unregistered
`redirect_uri` with a `400` hard-error page — **never** a redirect (the
open-redirect guard); any other invalid parameter redirects to
`redirect_uri` with an OAuth `error`. `POST /token` errors are RFC 6749
JSON (`invalid_grant`, `unsupported_grant_type`).

`POST /authorize/verify` returns the relying-party navigation target as
`200 { "redirect_to": "<url>" }` — for both the success `code` and an
`access_denied` outcome — rather than a `302`: the `@siwq/web` app submits
the proof with `fetch`, which cannot act on a redirect, so it reads
`redirect_to` and navigates. An unknown `client_id` / unregistered
`redirect_uri` is still a hard JSON `400`.

`GET /authorize` serves the built `@siwq/web` bundle (`SIWQ_WEB_DIST`) with
the authorization context injected as a `#siwq-oidc-context` JSON island;
the bundle's static assets are served at `/assets/`. The `/authorize`
document and its assets carry the cross-origin-isolation headers
(`COOP` / `COEP` / `CORP`) the WASM prover needs.

> The pre-2a `POST /auth/verify`, `GET /session`, and `POST /auth/logout`
> routes are **retired** — the standalone-session model is replaced by the
> OIDC authorization-code flow. `POST /auth/challenge` remains: it issues
> the QES freshness challenge the `/authorize` login page binds into a
> proof.

### The proof-submission flow (`POST /authorize/verify`)

1. Re-validate `client_id` + `redirect_uri` against the relying-party
   registry — exact-match (an unverified URI is never a redirect target).
2. Decode `proof` / `public_blob` from base64; parse the public blob —
   v16 schema, 165 bytes (`context_hash`, `nonce`, `enroll_nullifier`,
   `issuer_pk`) — via the single-source-of-truth `public_blob` module.
3. Atomically load + single-use-consume the referenced QES challenge.
4. Assert the proof's `nonce` and `context_hash` match the challenge
   (freshness / replay defense).
5. Verify the ZK proof with the Longfellow verifier.
6. **Validate `issuer_pk` against the EU QTSP trusted list** (see below).
7. Resolve `enroll_nullifier` → `account_key`; mint the per-relying-party
   pairwise `sub`.
8. Mint a single-use authorization `code` and return
   `200 { redirect_to }` pointing at `redirect_uri?code&state`. Any
   failure after step 1 instead returns a `redirect_to` carrying
   `error=access_denied`.

## Trusted list + X.509 path validation

The v14 off-circuit anchor design removed trusted-issuer checking from the
ZK circuit — the circuit only proves the signer cert chains under
`issuer_pk`, **not** that `issuer_pk` is a trusted CA. A self-signed cert
yields a perfectly valid proof, so this check (`src/trust.rs`) is
load-bearing: it is the only thing between a self-signed cert and an
OIDC login.

`TrustedList::validate_issuer` looks up the store certificate whose public
key is `issuer_pk`, then path-builds up to a designated trust anchor. At
each hop it checks validity dates, CA basic-constraints (`cA` +
`pathLenConstraint`) and the KeyUsage `keyCertSign` bit, and verifies the
child's ECDSA signature under its parent. It rejects unknown issuers,
expired certs, self-signed non-anchors, broken chains, `pathLenConstraint`
violations, and certification-path loops. Certificates are additionally
hardened at parse time — anything that is not a P-256 / `ecdsa-with-SHA256`
certificate, or whose outer `signatureAlgorithm` disagrees with
`tbsCertificate.signature`, is refused before it can enter the store. A
cryptographically valid proof with an untrusted issuer is refused — the
`/authorize` flow redirects to the relying party with
`error=access_denied`.

The store is hand-curated today (the embedded TestAnchorA QTSP root in
`trusted/`); the `DER`-in / `TrustedList`-out shape is source-agnostic so
an EUTL/LOTL importer can replace the curated set without touching the
validation engine.

## Account model (Sybil resistance)

SQLite. `accounts` is keyed on
`account_key = HMAC-SHA256(pepper, enroll_nullifier)` — the raw
`enroll_nullifier` is **never stored**. That key enforces
**"1 human = 1 account"**: the first valid proof for a human creates the
account; every later proof (even after a QES certificate renewal —
`enroll_nullifier` is stable across renewals) resolves to the same
`account_key`.

Tables: `challenges`, `relying_parties`, `accounts`, `pairwise` (the
per-relying-party pseudonymous `sub`), `authorization_codes`,
`access_tokens`; and the 2b additions — `rp_operators`, `magic_links`,
`operator_sessions` (the RP operator console) and `consent_tickets`,
`consents` (first-time-then-remembered user consent).

> **v16 → 2a is a hard fork.** The 2a schema replaces the v16
> `enrollments` / id-keyed `accounts` / `sessions` tables; there is no
> production data, so a stale pre-2a database file must be **deleted**, not
> migrated.
>
> **2a → 2b is likewise a hard fork.** 2b adds five tables and four
> `relying_parties` columns; `CREATE TABLE IF NOT EXISTS` cannot add
> columns to an existing table, so a stale 2a database file must also be
> **deleted**, not migrated.
>
> **2b → 3a is a hard fork too.** 3a adds the `relying_parties.mode`
> column (`regular` / `privacy` verification mode) — for the same reason,
> a stale 2b database file must be **deleted**.
>
> **3a → 3b is a hard fork too.** 3b adds two new columns —
> `relying_parties.require_adulthood` (the per-client Proof-of-Adulthood
> toggle) and `challenges.reference_date` (the per-login IdP-pinned
> `YYYYMMDD u32`, `NULL` for a non-adulthood challenge) — and `CREATE TABLE
> IF NOT EXISTS` cannot add columns to an existing table, so a stale 3a
> database file must be **deleted**, not migrated.

## Run

```sh
cargo run -p siwq-api          # or: pnpm --filter @siwq/api dev
cargo test -p siwq-api         # unit + integration tests (real verifier + fixtures)
```

### Configuration (environment)

| Var | Default | Meaning |
|---|---|---|
| `SIWQ_BIND` | `127.0.0.1:8787` | HTTP listen address. A loopback value binds **both** IPv4 and IPv6 loopback, so a browser's `http://localhost` reaches it whichever family `localhost` resolves to. |
| `SIWQ_DATABASE_URL` | `sqlite://siwq.db` | SQLx SQLite URL |
| `SIWQ_CHALLENGE_TTL_SECS` | `300` | Challenge validity |
| `SIWQ_WEB_ORIGIN` | `http://localhost:5173` | CORS origin for `@siwq/web` |
| `SIWQ_WEB_DIST` | `apps/web/dist` | Filesystem path to the built `@siwq/web` bundle — served at `/authorize` (`index.html`) and `/assets/`. A missing bundle falls back to a minimal built-in login page. |
| `SIWQ_DASHBOARD_DIST` | `apps/dashboard/dist` | Filesystem path to the built `@siwq/dashboard` bundle — the RP operator console, served at `/dashboard`. |
| `SIWQ_ADMIN_EMAILS` | — | Comma-separated operator emails granted admin rights (approve/reject relying parties). Empty if unset. |
| `SIWQ_ADULTHOOD_COUNTRIES` | `UA` | Comma-separated ISO-3166 alpha-2 country codes for which this deployment has a Proof-of-Adulthood DOB extraction implementation. Entries are trimmed, uppercased and deduplicated. A `require_adulthood` client only accepts certificates whose issuer country is in this set. |
| `SIWQ_OIDC_ISSUER` | `http://localhost:8787` | OIDC issuer URL — `iss` claim / discovery base |
| `SIWQ_OIDC_PEPPER` | — | **Required.** base64 of the 32-byte HMAC pepper for `account_key` derivation. Startup fails if unset. |
| `SIWQ_OIDC_SIGNING_KEY` | — | **Required.** Filesystem path to a PKCS#8 PEM EC P-256 private key that signs ES256 ID tokens. Startup fails if unset or unreadable. |

Both OIDC variables are mandatory — the server is an OIDC provider on
every route and refuses to start without them. Generate the signing key
and pepper:

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 > oidc-signing-key.pem
openssl rand -base64 32                                         # → SIWQ_OIDC_PEPPER
```

### Dev mode (integration testing only)

| Var | Meaning |
|---|---|
| `SIWQ_DEV` | `1` ⇒ `/auth/challenge` issues a fixed, fixture-bound challenge |
| `SIWQ_DEV_NONCE` | base64 of the fixture's 32-byte nonce |
| `SIWQ_DEV_CONTEXT` | the fixture's context **preimage** (not its hash) |

`SIWQ_DEV` lets a pre-signed test `.p7s` clear the freshness check (the
challenge carries the fixture's nonce, with a fresh single-use
`challenge_id` per call). **Both** `SIWQ_DEV_NONCE` and `SIWQ_DEV_CONTEXT`
must be set — with either missing the handler falls back to random
challenges and the fixture can never verify.

The values are *not* free: they must match the committed fixture. The
server inserts the challenge with `context_hash = SHA-256(SIWQ_DEV_CONTEXT)`
and `/authorize/verify` requires both the nonce and that hash to equal the
proof's public-blob fields. For the committed **TestAnchorA** fixture:

```sh
SIWQ_DEV=1
SIWQ_DEV_NONCE=qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=   # 32 × 0xAA
SIWQ_DEV_CONTEXT=0x                                            # SHA-256("0x") == blob context_hash
```

`SIWQ_DEV` also auto-seeds a deterministic **dev relying party** at startup
— `client_id=siwq-dev-rp`, `redirect_uri=http://localhost:8787/dev-rp/callback`,
a public PKCE client — and mounts a `GET /dev-rp/callback` → `200` stub as
its landing page. This lets a browser e2e harness drive the whole
`/authorize` flow with no admin endpoint and no direct database writes. The
seed is idempotent; both the RP and the callback route are dev-mode-only
and never exist in production.

`SIWQ_DEV` **disables anti-replay freshness** — the server refuses to bind
to a non-loopback address while it is on, and logs a loud warning. Never
enable it in production.
