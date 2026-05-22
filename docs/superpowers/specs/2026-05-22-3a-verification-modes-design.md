# 3a — Verification Modes Design

- **Status:** approved design, ready for implementation planning
- **Date:** 2026-05-22
- **Project:** Project 3 (verification modes) — sub-project **3a of 2**
  - 3a — verification modes: privacy / regular (this spec)
  - 3b — Proof of Adulthood
- **Depends on:** 2b (the RP client model — `mode` is added to dashboard client
  registration). The privacy circuit variant is independent and can be built
  in parallel with 2b.

## Background

After 2a/2b every login produces the same proof: the v16 circuit always emits
`enroll_nullifier` — a tax-ID-derived uniqueness key — so every RP gets a
Sybil-resistant, identity-recoverable account. Some RPs neither want nor need
that; an anonymous-access or anti-bot use case only needs to know its visitor
is a real human, not *which* human.

3a adds a per-client **verification mode**:

- **regular** — today's behavior: `enroll_nullifier`, uniqueness, an account.
- **privacy** — personhood only: the proof attests "a valid QES from a trusted
  issuer, held by a natural person" and nothing else — no `enroll_nullifier`,
  no account, no identity.

The constraint behind the split (the v16 `holder_seed` trilemma): renewal-stable
uniqueness can only come from the low-entropy, tax-ID-derived nullifier, which
is therefore always identity-recoverable. Privacy mode buys true zero-identity
by giving up uniqueness — a real human, but the same human may hold many
accounts at one RP.

## Goal

An RP operator picks `regular` or `privacy` when registering a client; the admin
approves it; the mode is then fixed. A regular-mode login is unchanged from
2a/2b. A privacy-mode login produces a proof that carries no `enroll_nullifier`,
creates no account, and yields a per-login random `sub`.

## Non-goals

- **Proof of Adulthood** — 3b.
- **Per-request mode** — mode is fixed per client.
- **Mode editing** — `mode` is immutable after client creation; an operator who
  wants a different mode creates a new client.
- Any change to regular mode's behavior, the v16 circuit, or the 2a/2b
  regular-mode flow.
- Migrating existing clients — they default to `regular`.

## Design

### The `mode` field

`relying_parties` gains `mode TEXT NOT NULL DEFAULT 'regular'`
(`regular` | `privacy`). The 2b create-client form gains a mode selector; the
value is shown in the admin approval queue and reviewed with the client. Mode
is set at creation and is **not editable** — it is a fundamental property of the
client, not a setting. Pre-3a clients and the `SIWQ_DEV` dev RP default to
`regular`, so their behavior is unchanged.

### The privacy circuit

- **regular** mode uses the existing v16 p7s circuit, unchanged.
- **privacy** mode uses a new **privacy circuit** — a copy of the v16 circuit
  with the `enroll_nullifier` **public output** and its derivation removed, and
  v16 invariant 12 **split**: v16 invariant 12 both (a) asserted the holder is a
  natural person — the ETSI `[A-Z]{5}-` prefix on the certificate's X.520
  `serialNumber` — and (b) derived `enroll_nullifier` from that identifier. The
  privacy circuit **keeps (a)** as a standalone **natural-person invariant** and
  **drops (b)**: it constrains the `[A-Z]{5}-` prefix internally over the
  `serialNumber` witness but never extracts, derives from, or outputs the
  identifier. Every other invariant — CMS, certificate chain, `issuer_pk`,
  declaration, freshness — is unchanged. The privacy circuit thus still proves
  **natural-personhood** (an organisational seal is rejected), it just proves
  nothing that identifies *which* person. The `serialNumber` bytes remain a
  **private witness** input; only the public `enroll_nullifier` output is gone.
- The privacy public blob is `4 schema | 32 context_hash | 32 nonce |
  65 issuer_pk` = **133 bytes** (v16's 165 B minus the 32 B `enroll_nullifier`).
  It carries its **own schema version**, distinct from v16's `16`, so the
  verifier dispatches on it. The exact value is pinned in the plan.
- Both circuit assets ship — the existing regular asset and a new privacy asset.
  The `crates/p7s` + `crates/longfellow` Rust host gains a privacy prove/verify
  path alongside the v16 one; `apps/web` loads the asset matching the client's
  mode.
- The binding JSON is **unchanged** — `enroll_nullifier` is a circuit output
  derived from the certificate, never a binding-JSON field — so privacy and
  regular share identical binding-JSON construction; only the circuit asset and
  the absence of the nullifier output differ.

### The `/authorize` flow

- `GET /authorize` — the IdP reads the client's `mode` and includes it in the
  `#siwq-oidc-context` island.
- `apps/web` — reads `mode` from the island; loads the privacy circuit + prover
  for `privacy`, the v16 one for `regular`. The user-facing prove flow is
  unchanged.
- `POST /authorize/verify` — the IdP verifies the submitted proof against the
  circuit for the client's mode (parse the blob, confirm its schema matches the
  client's mode, verify, trusted-list check). Then:
  - **regular** → read `enroll_nullifier` → `resolve_account` → `pairwise_sub`
    → consent check → `mint_code` (the 2a/2b path).
  - **privacy** → no `enroll_nullifier`, no account; generate a fresh random
    `sub` (256-bit); the consent screen is shown → `mint_code` bound to that
    random `sub`.
- A proof whose schema does not match the client's declared mode — a regular
  proof to a privacy client, or vice versa — is rejected as `access_denied`.

### Consent in privacy mode

2b's consent record is keyed `(account_key, client_id)`. Privacy mode has no
`account_key`, so consent cannot be remembered — a privacy-mode client shows the
consent screen on **every** login. The 2b consent-ticket flow is otherwise
unchanged; on Allow it mints the code without writing a `consents` row. This is
a deliberate consequence of "no uniqueness," not an oversight.

### ID token

- **regular** — `sub` = the stable pairwise pseudonym, `acr = eidas-qes`,
  `amr = ["qes","zkp"]` (2a, unchanged).
- **privacy** — `sub` = the per-login random value, `acr =
  eidas-qes-personhood`, `amr = ["qes","zkp"]`. There is no `enroll_nullifier`
  and no stable identifier — the RP cannot recognise a returning user. The
  discovery document's `acr_values_supported` gains `eidas-qes-personhood`.

### Account model

- **regular** — `accounts` / `pairwise` as in 2a.
- **privacy** — nothing is persisted: no `accounts` row, no `pairwise` row, no
  `consents` row. A privacy login is stateless beyond the short-lived
  authorization code.

### Reuse and structure

- The verifier, trusted-list, X.509 path validation, PKCE, authorization codes,
  and token machinery are mode-agnostic and unchanged — only the blob parse and
  the post-verify account/`sub` branch differ.
- `apps/web` gains a mode branch in the prover wiring (which circuit asset to
  load); binding-JSON construction is identical across modes.

### Error handling

- A proof for the wrong mode (blob schema vs the client's `mode`) →
  `access_denied`, redirected.
- Everything else as 2a/2b.

## Data model (changed, `apps/api` SQLite)

- `relying_parties` — `+= mode TEXT NOT NULL DEFAULT 'regular'`.
- No new tables. Privacy logins persist nothing.

## Verification / testing

- A client created `privacy` carries `mode='privacy'`; the dashboard shows it;
  the admin approves it.
- A privacy-mode `/authorize` login: the proof verifies against the privacy
  circuit; no `accounts` / `pairwise` / `consents` rows are written; the ID
  token has a random `sub` and `acr=eidas-qes-personhood`.
- Two privacy logins by the same person → two different `sub`s (no uniqueness).
- A regular-mode login is byte-for-byte the 2a/2b behavior; all 2a/2b tests
  stay green.
- A regular proof submitted to a privacy client, and vice versa → rejected.
- A QES from an **organisational seal** certificate (no ETSI `[A-Z]{5}-`
  natural-person `serialNumber` prefix) → rejected by the privacy circuit's
  natural-person invariant.
- The privacy circuit's joint smoke gate (reload + prove + verify) is green;
  `cargo test` is green for `p7s`, `longfellow`, `siwq-api`.
- A browser e2e for a privacy-mode login.

## Execution / work breakdown

- **crypto-dev** — the privacy circuit: copy the v16 circuit, remove the
  `enroll_nullifier` public output + its derivation, **retain the natural-person
  invariant** (the ETSI `[A-Z]{5}-` `serialNumber` prefix check, with no
  identifier extraction or output), assign the new schema version, regenerate
  the asset. Can start immediately, in parallel with 2b.
- **prover-dev** — the `crates/p7s` + `crates/longfellow` privacy prove/verify
  path: the 133-byte blob, the privacy layout, the privacy `js_api` entry,
  fixtures + KATs.
- **api-builder** — the `mode` field, mode-aware `/authorize` +
  `/authorize/verify`, the privacy no-account / random-`sub` branch, the
  `eidas-qes-personhood` acr + discovery entry, the create-client mode selector
  backend.
- **web-builder** — the dashboard mode selector, the `apps/web` mode branch
  (load the matching circuit), the privacy-login browser e2e.
- Depends on 2b for the client model; the circuit work (crypto-dev,
  prover-dev) is parallelizable with 2b and should start now.
