# 5a — Private-by-default mode design

- **Status:** design-approved (pending implementation planning)
- **Date:** 2026-05-28
- **Project:** Project 5 (private-by-default) — sub-project **5a of 1**
- **Supersedes:** [3a verification modes](2026-05-22-3a-verification-modes-design.md).
  Project 3a's `regular` vs `privacy` mode split is dropped; this spec replaces
  both with a single mode that has the privacy property structurally, not as an
  opt-in.
- **Depends on:** 2a (OIDC core), 2b (RP client model). Independent of 3b
  (proof-of-adulthood) — 3b's circuit changes are orthogonal and compose.

## Background

After 2a/2b every login produces the v16 proof: the circuit emits
`enroll_nullifier = hash(tax_id)` — a *global*, deterministic, tax-ID-derived
key. The IdP stores `account_key = HMAC(pepper, enroll_nullifier)` per human
and mints a fresh random `pairwise_sub` per `(account_key, client_id)`. The
random pairwise prevents *RP-to-RP collusion* (RP-A and RP-B see different
opaque `sub`s for the same human), but it does **not** prevent the IdP itself
from correlating: the IdP holds the pepper and the `accounts ↔ pairwise` join,
so it can answer "is `pairwise_sub_A` at client-A the same human as
`pairwise_sub_B` at client-B?" trivially.

3a addressed this by adding a `privacy` mode that emitted no nullifier at all —
buying true zero-identity at the cost of all uniqueness. RPs either took
identity-recoverable uniqueness (`regular`) or zero of both (`privacy`); there
was no shape that gave per-RP uniqueness *without* IdP-level cross-RP
correlation power.

5a closes that gap by moving the per-RP scoping **into the circuit**: the
nullifier becomes per-(citizen, RP) instead of global. The IdP stops being able
to cross-correlate because it never sees a global tax-ID-derived value in the
first place — different RP, structurally different nullifier, structurally
different account_key. Uniqueness is preserved per-RP. The 3a `privacy` mode is
deleted: its use case is absorbed (every RP gets the privacy property by
default; the only thing lost is "every login is a fresh stranger within the
same RP" semantics, which we accept as out-of-scope).

## Goal

Every login produces a circuit-derived nullifier scoped to the requesting RP.
The IdP cannot correlate the same human across RPs even with full database +
pepper access. The `mode` configuration disappears — there is only one mode.
2a/2b RP-facing semantics (consent, pairwise `sub`, ID token shape) are
preserved as far as possible; the change is a privacy *strengthening*, not an
interface break for RPs.

## Non-goals

- **Proof of Adulthood** — 3b. Independent and composable.
- **Cross-RP SSO at the IdP layer.** This becomes structurally impossible by
  design. Operators wanting SSO across their own RPs do it client-side (shared
  cookie domain) or by registering one client covering multiple origins.
- **Per-login fresh-stranger semantics** (today's `privacy` mode property). RPs
  wanting this are not served by 5a. If real demand emerges, a separate
  "personhood-only" deliverable can be added later — but the current decision
  is to drop the use case entirely.
- **Backward compatibility for pre-5a accounts.** Existing `accounts` /
  `pairwise` / `consents` rows are invalidated by cut-over (see Migration).
- **Changing the `pairwise_sub` layer.** It stays as defense-in-depth (rationale
  in §Design / Account model).

## Design

### The circuit — v17 ("private-by-default")

A new circuit asset replaces v16 outright. There is no second asset; v16 itself
is deprecated.

Changes vs v16:

- **New public input** `client_context` (32 bytes) — `SHA-256("siwq-client-v1"
  || client_id)`, computed off-circuit by the host and bound as a public input.
  Domain-separated to prevent cross-protocol reuse.
- **Modified invariant 12.b** — `enroll_nullifier` derivation changes from
  `hash(tax_id_bytes)` to `hash(tax_id_bytes || client_context)`. The
  domain-separation constant inside the hash also gets a v17 tag so v16 and v17
  nullifiers for the same human at the same RP are *not* equal.
- **Invariant 12.a (natural-person check) unchanged.** The ETSI `[A-Z]{5}-`
  prefix on the X.520 `serialNumber` is still asserted; the `serialNumber`
  bytes remain a private witness.
- **Every other invariant unchanged.** CMS, certificate chain, `issuer_pk`,
  declaration, freshness — identical to v16.

Public blob layout (197 B, v17): `4 schema | 32 context_hash | 32 nonce |
65 issuer_pk | 32 client_context | 32 enroll_nullifier`. Schema version `17`,
distinct from v16's `16` and from 3a's never-shipped privacy blob version.

`context_hash` and `client_context` serve different roles and are both required:
`context_hash` binds the QES signature to the live session (server nonce in the
signed `signedAttrs.messageDigest`); `client_context` binds the *nullifier
derivation* to the RP. The IdP enforces both bindings at verify time.

### The `/authorize` flow

- `GET /authorize` — unchanged, except the `#siwq-oidc-context` island no
  longer carries a `mode`. The IdP emits `client_context = SHA-256(
  "siwq-client-v1" || client_id)` alongside the existing context payload so the
  prover can use it as a public input.
- `apps/web` — loads the v17 circuit asset (the only one shipped); the prover
  takes `client_context` as a public input and threads it through. The user-
  facing prove flow is unchanged.
- `POST /authorize/verify` — IdP:
  1. Parses the v17 blob; rejects schema mismatch (`access_denied`).
  2. Recomputes `expected_client_context = SHA-256("siwq-client-v1" ||
     <client_id of this authorize request>)` and asserts equality with the
     blob's `client_context`. Mismatch → `access_denied`. **This is the
     anti-grinding gate** — a proof generated for client-A cannot be replayed
     against client-B.
  3. Verifies the proof, trusted-list check.
  4. Reads `enroll_nullifier` → `resolve_account(pepper, enroll_nullifier)`
     → `pairwise_sub(account_key, client_id)` → consent check → `mint_code`.

The verify path is structurally the 2a path, with the added `client_context`
binding check.

### Account model

`accounts` and `pairwise` tables stay as in 2a. The semantics shift but the
schema and code paths are unchanged:

- `account_key = HMAC(pepper, enroll_nullifier)` — same derivation, but the
  *value* is now per-(citizen, RP) because the input `enroll_nullifier` is
  per-(citizen, RP). The same human at two different RPs produces two distinct
  `account_key`s and therefore two distinct `accounts` rows.
- `pairwise_sub` stays. **Rationale:** without it, the `sub` the RP receives
  *is* the `account_key`, which is recoverable from `(pepper, tax_id,
  client_id)` if all three leak (pepper from IdP, DB from RP, tax-ID dictionary
  is public). Keeping `pairwise_sub` as a fresh-random 256-bit per-
  (account_key, client_id) value means RP DB compromise leaks nothing
  tax-derived even under later pepper leak. The cost is one table and one mint;
  the breach-resistance is real.
- **Consent.** 2b consent records are keyed `(account_key, client_id)`. Because
  `account_key` is now per-RP, the `account_key, client_id` pair is even more
  specific than before — no behavior change at the table level, but consent is
  cleanly per-RP just by the keying.

### Authorize-time client_context binding (security analysis)

The proof's `client_context` is an unforgeable commitment to which RP this
proof was minted for. The IdP enforces equality against the live
`/authorize`'s `client_id`. Replay across clients fails: a proof with
`client_context = SHA-256("siwq-client-v1" || client-A)` submitted to a
`/authorize` for client-B is rejected before reaching `resolve_account`.

Replay within the same client is blocked by the existing freshness `nonce`
mechanism in `context_hash` — unchanged from 2a.

A proof for a non-existent `client_id` cannot be redeemed because the IdP
rejects `/authorize` requests for unknown clients before proof verification.

### ID token

Unchanged from 2a:

- `sub = pairwise_sub` (per-(account, RP) fresh-random)
- `acr = eidas-qes`
- `amr = ["qes", "zkp"]`

The `eidas-qes-personhood` ACR value from 3a is removed from the discovery
document.

### Reuse and structure

- Verifier, trusted-list, X.509 path validation, PKCE, authorization codes,
  token machinery — mode-agnostic and unchanged.
- `apps/web` ships exactly one circuit asset (v17). The mode branch from 3a is
  deleted.
- Binding JSON construction is unchanged — `enroll_nullifier` is a circuit
  output, never a binding-JSON field.

### Error handling

- v16 blob submitted post-cutover → `access_denied`, redirected.
- v17 blob with `client_context` not matching the live `client_id` →
  `access_denied`, redirected.
- Everything else as 2a/2b.

## Data model (changed, `apps/api` SQLite)

- `relying_parties.mode` — **dropped**. The column added by 3a is removed.
- `accounts` — schema unchanged. **All existing rows invalidated by cut-over**
  (see Migration).
- `pairwise` — schema unchanged. **All existing rows invalidated by cut-over**.
- `consents` — schema unchanged. **All existing rows invalidated by cut-over**.

No new tables.

### Migration

Cut-over. Pre-5a `accounts`, `pairwise`, `consents` rows are derived from v16
global `enroll_nullifier`s; v17 produces different (per-RP) values and they
cannot be reconciled without re-deriving from raw tax IDs, which the IdP does
not have. The chosen path is to **truncate** these three tables at the cut-over
migration and accept that returning users re-enroll on first post-cutover
login.

This is acceptable because the cut-over happens **pre-launch** (no production
accounts exist yet). If 5a is ever shipped post-launch, the migration plan must
be revisited (likely: support both v16 and v17 in parallel during a grace
window, then truncate v16-derived rows).

## Verification / testing

- A single circuit asset (v17) ships; no mode selector anywhere.
- A v17 `/authorize` login: proof verifies; `accounts` row is created;
  `pairwise` row is minted; `consents` flow as 2b; ID token has `acr =
  eidas-qes` and a stable pairwise `sub`.
- The **same human at two different RPs** produces two distinct `accounts`
  rows. Verified by an integration test that prove-and-logs-in the same QES
  twice against two different `client_id`s and asserts the resulting
  `account_key`s differ.
- The **same human at the same RP twice** produces one `accounts` row and the
  same `pairwise_sub` both times. Verified by the existing 2a returning-user
  test, ported to v17.
- A proof with `client_context` that doesn't match the live `client_id` →
  `access_denied`. Negative test.
- A v16 blob submitted post-cutover → `access_denied`. Negative test.
- An organisational-seal cert (no ETSI `[A-Z]{5}-` `serialNumber` prefix) →
  rejected by the v17 circuit's invariant 12.a. (Unchanged from v16; verified
  for v17.)
- The v17 circuit's joint smoke gate (reload + prove + verify) is green.
- `cargo test` is green for `p7s`, `longfellow`, `siwq-api`.
- A browser e2e for v17 login at two different RPs verifying distinct
  account_keys.
- 3a's privacy-mode tests are deleted alongside the privacy circuit and
  privacy-blob code.

## Honest privacy claim

After 5a:

> The IdP cannot correlate the same human across RPs. Per-RP Sybil resistance
> is preserved — the same QES holder at the same RP always resolves to the same
> account. The same QES holder at different RPs resolves to structurally
> distinct accounts that the IdP cannot link without recovering the raw tax ID
> via per-RP dictionary attack on the peppered nullifier — which still requires
> compromising both the IdP pepper and *each* target RP's accounts table
> independently, and yields per-RP scope only.
>
> What is **not** claimed:
> - Per-login unlinkability within the same RP. Returning to the same RP is
>   observable as the same `pairwise_sub`.
> - Coercion resistance. A coercer with access to the citizen's QES can re-run
>   the prove flow and match the resulting `enroll_nullifier` against the RP's
>   storage to confirm participation. CRISP-style FHE enrollment
>   (post-v1 amendment) addresses this.
> - Cross-cert-renewal Sybil resistance across RPs that admit multiple QTSPs.
>   The current invariant (12.a) restricts to natural-person QES, which in
>   practice (UA / Diia today, EU eIDAS broadly) renews-not-stacks per QTSP.

## Execution / work breakdown

- **crypto-dev** — the v17 circuit: add the `client_context` public input,
  modify invariant 12.b nullifier derivation to fold it in with a v17 domain tag,
  retain everything else, regenerate the asset, write KATs. Can start
  immediately.
- **prover-dev** — `crates/p7s` + `crates/longfellow` v17 prove/verify path:
  the 197-byte blob layout, the v17 `js_api` entry, fixtures + KATs. Delete the
  3a privacy-blob code (never shipped).
- **api-builder** — wire `client_context` into the `/authorize` GET payload;
  add the equality-check gate in `/authorize/verify`; drop the `mode` column
  and the 3a privacy branch; write the migration (truncate `accounts`,
  `pairwise`, `consents`).
- **web-builder** — `apps/web` loads only the v17 asset; remove the 3a mode
  branch; the dashboard `mode` selector (added in 3a) is removed. Add the
  two-RPs-distinct-account browser e2e.
- **docs** — mark 3a as superseded in its header (status line); add a pointer
  to this spec.

## Follow-ups (out of scope, tracked)

- **3a hygiene.** The 3a spec file stays in tree as historical record; update
  its status line to `superseded by 5a (2026-05-28)`. The 3a plan + privacy
  circuit code are deleted (never shipped).
- **CRISP v2 alignment.** This design composes with the CRISP/FHE direction:
  ciphernodes can FHE-check tax-ID uniqueness at enrollment, then derive per-RP
  nullifiers from a citizen-side enrollment secret instead of from the raw
  tax_id. Same circuit interface (still takes `client_context`), different
  witness derivation. Coercion resistance and true cross-cert-renewal Sybil
  resistance fall out in v2 from the FHE layer, not from this spec.
- **Personhood-only revival.** If a real RP appears that needs fresh-stranger
  semantics (per-login unlinkable, no account), this can be re-introduced as a
  separate non-default mode in a future spec — not as a `mode` enum on
  `relying_parties` (that pattern was wrong), but as a distinct circuit asset
  loaded only by RPs that explicitly request it.
