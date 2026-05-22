# @siwq/api — Sign in with QES verification backend

A native **Rust** service (Axum + Tokio + SQLite) that verifies the
client-side Longfellow ZK proof, validates the issuer against an EU QTSP
trusted list, and runs the enrollment registry.

It never receives the raw QES — only the proof and its public outputs
(`nonce`, `enroll_nullifier`, `issuer_pk`, …).

## Why native Rust

The Longfellow verifier is called **in-process**: `apps/api` links the
`longfellow` crate verifier-only (`features = ["verifier", "std"]`, no
`prover`). The committed circuit asset
(`crates/longfellow/circuits/p7s_circuit_v12.bin.zst`) is decompressed and
decoded **once** at startup; each request is a cheap `&self` verify call
run on a blocking thread pool. No WASM bridge, no subprocess, no FFI.

## API

`proof` and `public_blob` travel as **base64 strings** in JSON. Error
responses are JSON `{ "error": "<message>" }`.

| Method & path | Body | Success response |
|---|---|---|
| `POST /auth/challenge` | — | `{ challenge_id, nonce, context, expires_at }` |
| `POST /auth/verify` | `{ challenge_id, proof, public_blob }` | `{ session_token, account_id, is_new_account, expires_at, enroll_nullifier }` |
| `GET /session` | — (Bearer token / `siwq_session` cookie) | `{ account_id, created_at, expires_at }` |
| `POST /auth/logout` | — (Bearer token / cookie) | `{ status: "ok" }` |
| `GET /healthz` | — | `{ status: "ok" }` |

`POST /auth/verify` status codes: `200` accepted · `400` malformed input
or freshness mismatch · `401` proof cryptographically rejected · **`403`
proof valid but issuer not trusted** · `404/409/410` challenge unknown /
used / expired.

### Verification flow (`POST /auth/verify`)

1. Decode `proof` / `public_blob` from base64.
2. Parse the public blob — v16 schema, 165 bytes (`context_hash`, `nonce`,
   `enroll_nullifier`, `issuer_pk`) — via the single-source-of-truth
   `public_blob` module; no raw offsets anywhere else.
3. Atomically load + single-use-consume the referenced challenge.
4. Assert the proof's `nonce` and `context_hash` match the issued
   challenge (freshness / replay defense).
5. Verify the ZK proof with the Longfellow verifier.
6. **Validate `issuer_pk` against the EU QTSP trusted list** (see below).
7. Resolve `enroll_nullifier` → account (create on first sight).
8. Issue a session.

## Trusted list + X.509 path validation

The v14 off-circuit anchor design removed trusted-issuer checking from the
ZK circuit — the circuit only proves the signer cert chains under
`issuer_pk`, **not** that `issuer_pk` is a trusted CA. A self-signed cert
yields a perfectly valid proof, so this check (`src/trust.rs`) is
load-bearing: it is the only thing between a self-signed cert and a
session.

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
valid proof with an untrusted issuer is
**`403 { "error": "issuer not trusted" }`**.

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
`access_tokens`.

> **v16 → 2a is a hard fork.** The 2a schema replaces the v16
> `enrollments` / id-keyed `accounts` / `sessions` tables; there is no
> production data, so a stale pre-2a database file must be **deleted**, not
> migrated.

## Run

```sh
cargo run -p siwq-api          # or: pnpm --filter @siwq/api dev
cargo test -p siwq-api         # end-to-end tests (real verifier + fixtures)
```

### Configuration (environment)

| Var | Default | Meaning |
|---|---|---|
| `SIWQ_BIND` | `127.0.0.1:8787` | HTTP listen address. A loopback value binds **both** IPv4 and IPv6 loopback, so a browser's `http://localhost` reaches it whichever family `localhost` resolves to. |
| `SIWQ_DATABASE_URL` | `sqlite://siwq.db` | SQLx SQLite URL |
| `SIWQ_CHALLENGE_TTL_SECS` | `300` | Challenge validity |
| `SIWQ_SESSION_TTL_SECS` | `86400` | Session validity |
| `SIWQ_WEB_ORIGIN` | `http://localhost:5173` | CORS origin for `@siwq/web` |
| `SIWQ_OIDC_ISSUER` | `http://localhost:8787` | OIDC issuer URL — `iss` claim / discovery base |
| `SIWQ_OIDC_PEPPER` | — | base64 of the 32-byte HMAC pepper for `account_key` derivation (required for OIDC) |
| `SIWQ_OIDC_SIGNING_KEY` | — | filesystem path to the PEM EC P-256 key that signs ES256 ID tokens (required for OIDC) |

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
and `/auth/verify` requires both the nonce and that hash to equal the
proof's public-blob fields. For the committed **TestAnchorA** fixture:

```sh
SIWQ_DEV=1
SIWQ_DEV_NONCE=qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=   # 32 × 0xAA
SIWQ_DEV_CONTEXT=0x                                            # SHA-256("0x") == blob context_hash
```

`SIWQ_DEV` **disables anti-replay freshness** — the server refuses to bind
to a non-loopback address while it is on, and logs a loud warning. Never
enable it in production.
