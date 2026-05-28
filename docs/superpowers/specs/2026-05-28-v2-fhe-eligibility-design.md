# v2 — FHE-Eligibility Identity Layer (CRISP-based, Longfellow-as-QES-gate)

- **Status:** approved (PO 2026-05-28); amended 2026-05-28 post-implementer-feedback to CRISP-canonical encryption boundary
- **Date:** 2026-05-28
- **Project:** Project 5 (private-by-default) — v2
- **Supersedes:** [5a private-by-default](2026-05-28-5a-private-by-default-design.md). 5a's per-RP nullifier approach is replaced; v2 closes the same IdP-correlation gap *and* adds cross-cert-renewal Sybil resistance + IdP-never-sees-tax_id by moving the per-RP isolation and the uniqueness check into a threshold-FHE ciphernode committee. **The browser is the FHE-encryption point** — the IdP receives only ciphertexts and acts as a relay.
- **Depends on:** 2a (OIDC core), 2b (RP client model). Independent of 3b (proof-of-adulthood — its circuit changes compose, but the adult circuit branches are deleted alongside 3a in v2 because the `mode` enum on `relying_parties` is dropped).
- **Composes with:** [Enclave / Interfold](https://github.com/gnosisguild/enclave) — vendored as a pinned fork; rebased quarterly. CRISP itself lives only as a reference example inside Enclave; the actual fork target is `templates/default/`, not `examples/CRISP/`.

## Background

5a's spec closed the IdP-correlation gap by moving per-RP scoping into the Longfellow circuit: `enroll_nullifier = hash("siwq-v17" || tax_id_bytes || client_context)`. It left three privacy gaps open by design: per-login linkability within the same RP, coercion resistance, and cross-cert-renewal Sybil resistance. The 5a spec's §"CRISP v2 composition" sketched a future v2 that closes those three via FHE enrollment + JCJ fake credentials, framed as a witness-derivation swap — citizens would retain an `enrolled_secret` instead of using `tax_id` as the nullifier preimage.

This spec is that v2, with two scope cuts based on PO direction:

1. **JCJ coercion resistance is deferred to v3.** v2 ships per-RP unlinkability + FHE-checked uniqueness, but no fake-credentials path. The "coercion resistance" line in the honest-privacy-claim §stays "not claimed" for v2 — same caveat as 5a today.
2. **`enrolled_secret` is omitted.** v2 has zero citizen-side state beyond the QES the citizen already holds. The ciphernode committee is on the hot path for every login (not just enrollment). This is the simpler UX path: no secret to lose, no recovery story, no backup ceremony. The trade-off is committee uptime as an auth-flow dependency, which is acceptable for R&D and managed via redundancy in production.

## Goal

Every login authenticates a unique human (per-RP) without the IdP ever seeing the raw `tax_id`, without the citizen retaining cryptographic state beyond their QES, and structurally without enabling IdP-level cross-RP correlation. Cross-cert-renewal Sybil resistance is achieved by anchoring uniqueness in the FHE registry rather than in citizen-stored secrets.

## Non-goals

- **JCJ coercion resistance.** Deferred to v3. A coercer with the citizen's QES + a captured ciphernode response could still confirm participation by replaying the protocol; this is not closed in v2.
- **On-chain consumers.** Deferred to v2.5. RISC Zero stays in `risc0_dev_mode: 1` (fake-prove the FHE tally, real FHE). No EVM-verifiable proofs from the committee. If a v2 RP needs on-chain consumption, the v2.5 follow-up adds Boundless integration.
- **SSO across RPs at the IdP layer.** Structurally impossible by design — same as 5a's non-goal. Operators wanting SSO across their RPs do it client-side (shared cookie domain).
- **Per-login fresh-stranger semantics within the same RP.** v2 ships **stable `pairwise_sub` per-(account, RP)** by default — same behavior as 2a/5a from the RP's perspective. The committee re-blinds deterministically using a per-(account_id, client_id) salt. Per-login fresh re-blinding is deferred to v2.5 (RP opt-in via config). Rationale: drop-in OIDC parity with existing RPs, hot-path latency budget, and the fresh-re-blind property is RP-cookie-defeated for most consumers anyway.
- **Backward compatibility for pre-v2 accounts.** Hard fork at cut-over (pre-launch — no production accounts exist). The pre-v2 `accounts` / `pairwise` / `consents` rows are derived from 2a/3a/5a global or per-RP nullifiers; v2's account_id space is committee-emitted and not reconcilable without re-enrolling each user via the FHE registry. We accept the truncate.
- **5a's `enrolled_secret` model.** Omitted; see §Goal.
- **Standalone deployment of the FHE substrate.** v2 vendors a pinned fork of `gnosisguild/enclave`; the FHE primitives are not re-implemented.

## Design

### Architecture overview

Three components:

1. **Longfellow QES gate** (`crates/longfellow`, `crates/p7s`, `apps/api`) — Rust verifier. Validates the QES `.p7s`: chain to trusted EU QTSP, ECDSA P-256 signature, ETSI natural-person prefix on the X.520 `serialNumber`, freshness binding to the live session. Emits a public-input commitment to `H(tax_id)` rather than to a peppered nullifier. **Unchanged from 5a except for the output field.**
2. **Enclave/Interfold ciphernode committee** (vendored from `gnosisguild/enclave/templates/default/`, pinned commit, quarterly rebase) — Rust ciphernodes running threshold FHE (BFV per Enclave's choice). Performs FHE-domain uniqueness checks against an enrollment registry of FHE-encrypted `H(tax_id)` ciphertexts; performs per-RP threshold re-blinding to mint `pairwise_sub` values; never decrypts individual ciphertexts.
3. **`siwq-api` OIDC IdP** (`apps/api`) — Rust axum service. Verifies the Longfellow proof, forwards the **BFV ciphertext** of `H(tax_id)` (produced by the browser, encrypted under the committee pubkey) + `client_context` (plaintext) to the committee, receives the per-RP `pairwise_sub`, mints the OIDC ID token. The IdP holds no tax-ID-derived material at rest **and cannot recover `H(tax_id)` from the ciphertext** — only the threshold committee can.

**Encryption boundary (PO decision 2026-05-28, post-CRISP-fork reading):** The browser encrypts `H(tax_id)` under the committee's BFV public key before the ciphertext is placed in the public blob. The IdP is a pure relay for the ciphertext — it cannot decrypt, it cannot fingerprint the same human across logins by the ciphertext bytes (BFV semantic security guarantees fresh randomness per encryption), and it cannot correlate users at any layer below the per-RP `pairwise_sub` it receives back from the committee. This is the CRISP-canonical architecture; without it, the IdP would see a deterministic `H(tax_id)` plaintext on every login and could fingerprint users, undermining the "IdP never sees tax_id"-derived correlation property.

### The Longfellow circuit — v17 (revised from 5a)

The v17 circuit assets and Rust wrappers from 5a stay almost identical. The only output change:

- **5a v17 emitted:** `enroll_nullifier = hash("siwq-nullifier-v17" || tax_id_bytes || client_context)` as a public output.
- **v2 v17 emits:** `tax_id_ciphertext` — a **BFV ciphertext of `H(tax_id)`** under the committee public key, computed browser-side outside the circuit and committed-to via a hash inside the circuit. The ciphernode committee operates on this ciphertext under FHE against the enrollment registry; the IdP cannot decrypt.

The internal QES validation (chain, signature, freshness, ETSI prefix, declaration) is **unchanged** from v16/v18/5a-v17. The `client_context` public input is **unchanged** from 5a — it's still threaded through and used as the anti-grinding gate at `/authorize/verify`.

**Public blob layout (v17, variable size):**

```
4 bytes  schema = 17
32 bytes context_hash      (binds client_context — anti-grinding)
32 bytes nonce             (freshness)
65 bytes issuer_pk         (QES issuer SPKI, unchanged)
32 bytes tax_id_ct_digest  (SHA-256(tax_id_ciphertext), in-circuit commitment)
N bytes  tax_id_ciphertext (BFV ciphertext appended to blob, out-of-circuit)
```

**Pinned by `fhe-ops` Task 3 (`1fef804`):** `N = 362_526 bytes` (~354 KiB) for Enclave's `SecureThreshold8192` parameter set (poly degree 8192, plaintext modulus `t = 2^17`, 6-moduli ciphertext modulus). Measured, not estimated — the size is deterministic in BFV params. Total blob = `165 + 362_526 = 362_691 bytes` (~354 KiB per login). The 32-byte slot that 5a allocated for `enroll_nullifier` is repurposed as `tax_id_ct_digest` — a SHA-256 commitment to the appended ciphertext, computed inside the circuit so it binds via the proof. The ciphertext itself rides in a tail region after the 165 B header so the IdP can forward it without parsing FHE structure.

**Why the digest-and-tail split:** the Longfellow circuit cannot fit a multi-hundred-kilobyte BFV ciphertext as a public output cheaply. The circuit commits to a 32 B digest of the ciphertext; the ciphertext rides alongside the blob in a tail. The IdP verifies `SHA-256(tail) == digest` after the proof verifies, then forwards the tail to the committee. This preserves the proof-binds-the-ciphertext property without putting BFV size in-circuit.

**Open watchpoint (circuits Task 2):** in-circuit SHA-256 over 362,526 bytes = ~5,666 SHA-256 compression blocks. If this pushes the citizen-side prove time past ~5s (current v17 plaintext-commitment baseline: 2-3s), the design falls back to **Merkleized binding**: chunk the ciphertext into 88 × 4 KiB blocks, build a 7-deep Merkle tree (~3 KB), commit to the Merkle root in-circuit (~50 SHA-256 invocations), and move the full ciphertext-hash work to the IdP-side verifier where it's microseconds in Rust. `circuits` measures prove-time with the naïve full-hash variant first; if it lands within budget, ship it as-is; if not, the Merkleized variant is the documented fallback.

**Pubkey transport:** the committee BFV public key is `181_299 bytes` (~177 KiB), served in `#siwq-oidc-context` on `/authorize` GET. Gzip-compressible; browser caches once per committee-key generation. The browser uses this pubkey to compute the BFV encryption.

**WASM module:** `vendor/enclave/crates/wasm/` already ships the browser-side BFV encryption API used by v2 (`bfv_encrypt_vector`, `get_bfv_params`, `compute_pk_commitment`). `apps/web` builds it via `wasm-pack build --target web --release` and lazy-loads it on the "Sign in with QES" click (not eagerly on `/authorize` GET) — bundle size 1-3 MB. The `bfv_verifiable_encrypt_*` variants are NOT enabled for v2 (Greco proofs deferred to v2.5).

**Schema version:** 17, distinct from v16's 16. The 3a never-shipped privacy blob (also schema 17) is deleted; no version collision concern.

**`tax_id_ciphertext` construction (browser-side):**

```
plaintext_slot = H_to_curve("siwq-tax-id-v2" || tax_id_bytes) into the BFV plaintext ring
tax_id_ciphertext = BFV.Encrypt(committee_pubkey, plaintext_slot)
tax_id_ct_digest = SHA-256(tax_id_ciphertext)
```

where `H_to_curve` is a hash-to-curve operation onto the FHE plaintext ring (per Enclave's BFV parameter choice; the exact construction comes from the Enclave/CRISP fork, owned by `fhe-ops` Task 3). The plaintext slot is deterministic in `tax_id_bytes` — the same human always produces the same plaintext — but the ciphertext is BFV-randomized per encryption, so the IdP never sees a stable identifier across logins.

**Browser cost:** BFV encryption inside the WASM bundle adds ~500 KB-1 MB to bundle size and ~few-hundred-ms latency to the prove step. The `apps/web` progress UX accounts for this (the existing "verifying with privacy committee" step now covers both the browser-side BFV encryption AND the committee round-trip).

### The ciphernode committee

**Topology (POC, self-hosted):** 3-of-5 on fly.io machines in distinct regions (e.g., ams, fra, lhr, iad, sin). Per `fhe-ops` recon — final params pending its report. Three-of-five tolerates two outages without blocking auth; five regions reduce correlated-failure risk.

**FHE library:** BFV (per Enclave's choice). Pinned at the rebase commit. No siwq-side library decision.

**DKG ceremony:** one-time, runs at committee bootstrap. Operators run the DKG protocol together; output is a single committee public key + threshold-shared secret key. Re-runnable if committee membership changes (planned ceremony, not auto-recovered).

**Enrollment registry:** a key-value store *owned by the committee*, not by the IdP. Keys are opaque committee-internal IDs. Values are BFV ciphertexts of `H(tax_id)`. The IdP queries the committee via a typed RPC; it never reads the registry directly. The committee's responses to the IdP are: "registered, new account_id = X" (enrollment), or "matched, account_id = X, pairwise_sub for client Y = Z" (login).

**FHE operations performed by the committee:**

- **Uniqueness check (enrollment):** given a fresh ciphertext `c_new`, compute `is_dup = OR over all registry rows c_i: c_new == c_i` under FHE. Threshold-decrypt `is_dup` (single bit). If 0, insert `c_new` and mint a fresh `account_id`. If 1, return "already enrolled, account_id = (the matching row's id)".
- **Account lookup (login):** given a fresh ciphertext `c_login`, locate the matching registry row under FHE. Threshold-decrypt the `account_id`. Threshold-re-blind a `pairwise_sub` keyed on `(account_id, client_id, session_nonce)`. Return both.
- **Per-RP re-blinding (v2 default):** the committee holds a per-(account_id, client_id) **deterministic** salt. Threshold-applies the salt to produce a **stable** `pairwise_sub` returned to the IdP — same `pairwise_sub` for the same (account, RP) on every login. (Per-login fresh re-blinding is a v2.5 follow-up; the salt-generation step is in place to allow swapping in a random salt without protocol changes.)

**Latency budget:** **p50 ~ 2-3s per login round-trip** on the POC topology (3-of-5 self-hosted, EU-only regions, `performance-2x` Fly machines), dominated by the `bb prove` step in the threshold-BFV proof generation. p99 acceptably under 5s. This is a UX cliff relative to 2a/5a's sub-second login; the citizen-side flow adds a "verifying with privacy committee..." progress indicator to set expectation. **Source:** `fhe-ops`'s Phase 0 recon §1 (desk estimate; production-stage probe runs in Phase 2 Task 1).

**Availability target (POC):** 99.5% — allows ~3.5 hours/month downtime, acceptable for R&D. Production target is a separate spec.

### The enrollment flow (first-time citizen)

1. Citizen visits an RP, hits the RP's "log in with QES" button, lands at IdP `/authorize?client_id=...`.
2. `/authorize` GET serves the citizen-side page, including a `#siwq-oidc-context` island carrying `client_context = SHA-256("siwq-client-v1" || client_id)` (anti-grinding binding, same as 5a) + the committee's BFV public key.
3. Citizen uploads their QES `.p7s`. Browser-side WASM prover (Longfellow + `H_to_curve` + BFV encryption under committee pubkey) produces the v17 proof + variable-size public blob (165 B header + N B BFV ciphertext tail).
4. Browser POSTs `(proof, blob)` to `/authorize/verify`.
5. IdP parses the blob header, asserts `client_context` matches the live `client_id`. (Anti-grinding gate — same as 5a.)
6. IdP verifies the Longfellow proof. Additionally verifies `SHA-256(ciphertext_tail) == tax_id_ct_digest` to bind the appended ciphertext to the proven public input.
7. IdP forwards `tax_id_ciphertext` (the BFV bytes from the blob tail) to the committee via the enrollment-or-lookup RPC. The IdP never sees the plaintext `H(tax_id)`.
8. Committee runs FHE uniqueness check. Two outcomes:
   - **Unique:** inserts the ciphertext, mints a fresh `account_id`, threshold-re-blinds the first `pairwise_sub` for this `(account_id, client_id)`, returns both to IdP. IdP creates an `accounts` row + a `pairwise` row.
   - **Duplicate:** returns the existing `account_id` + a threshold-re-blinded `pairwise_sub` for this `(account_id, client_id)`. IdP looks up the existing `accounts` row or creates a fresh `pairwise` row if this client is new.
9. IdP runs the existing 2b consent check.
10. On consent grant, IdP issues the OIDC authorization code; citizen redirects to RP with `code`; RP exchanges for ID token at `/token`.

### The login flow (returning citizen)

Identical to enrollment from the IdP's perspective — step 8's "Duplicate" branch fires. The citizen experience is one extra page-load relative to a 2a/5a login (the FHE round-trip), no additional UI surface.

### Account model

| Table | 5a | v2 |
|---|---|---|
| `accounts` | `(account_key BLOB, ...)` where `account_key = HMAC(pepper, enroll_nullifier)` | `(account_id BLOB PRIMARY KEY, created_at INT, ...)` — `account_id` is committee-emitted, 256-bit random. **`pepper` is deleted from `BotsRuntime`** — no HMAC step. |
| `pairwise` | unchanged from 2a | unchanged from 2a; `pairwise_sub` is now committee-derived (threshold-re-blinded) rather than IdP-derived (fresh-random). Still per-(account_id, client_id). |
| `consents` | unchanged from 2b | unchanged. |
| `relying_parties` | `.mode` enum (3a) — to be dropped | dropped along with 3a/v18/v19 in this cut-over. |
| **(new)** `enrollment_registry` | n/a | **NOT in `apps/api`** — owned by the committee, stored in the ciphernode-side state. The IdP has no access except via the typed RPC. |

The `pepper` removal is a real privacy gain: the IdP holds no tax-ID-derived material at rest. The previous "pepper leak + tax-ID dictionary + RP DB compromise → identify user" attack chain is broken at the first step — no pepper exists to leak.

### Authorize-time `client_context` binding (anti-grinding)

Unchanged from 5a's §"Authorize-time client_context binding (security analysis)". The IdP recomputes `expected_client_context = SHA-256("siwq-client-v1" || current_authorize.client_id)` at `/authorize/verify`, asserts equality with the blob's value. Mismatch → `access_denied`.

The `client_context` is not folded into the FHE step (the committee receives it as a plaintext argument to the RPC and uses it in the threshold-re-blinding salt computation). The anti-grinding property comes from the IdP-side equality check; the committee's role is per-RP isolation of the resulting `pairwise_sub`.

### ID token

Unchanged from 5a:

- `sub = pairwise_sub` (per-(account, RP), now committee-derived)
- `acr = eidas-qes`
- `amr = ["qes", "zkp", "fhe"]` — adds `"fhe"` to signal that an FHE substrate participated in the auth flow. (RFC 8176-style label; not yet IANA-registered as an `amr` value but accurate to the protocol.)

The `eidas-qes-personhood` ACR from 3a is removed (already noted in 5a; same here).

### Reuse and structure

- **Longfellow QES validation:** 100% reused from 5a. The internal invariants 1-12 are unchanged; only the output emitted by the circuit changes from `enroll_nullifier` to `tax_id_ct_digest` (and the BFV ciphertext rides in a tail outside the proven public output, bound by digest equality).
- **Enclave/Interfold ciphernode infra:** vendored fork at pinned commit. Lives in `vendor/enclave/` in the workspace. Quarterly rebase ceremony.
- **`apps/web`:** loads the v17 circuit asset (single asset; v16, v18, v19, 3a-privacy assets all deleted). **Loads the Enclave BFV WASM module** for browser-side encryption of `H(tax_id)` under the committee pubkey. Adds a "verifying with privacy committee..." progress indicator with explicit time-to-completion messaging covering BFV encryption (~few-hundred ms) + committee round-trip (~2-3s); the UX must set expectation rather than show a generic spinner. The `#siwq-oidc-context` island gains a `committee_pubkey` field alongside `client_context`.
- **`apps/dashboard`:** 3a `mode` selector removed. New "committee status" panel showing per-node health, committee public key fingerprint, last successful FHE round.
- **`apps/api/src/oidc/`:** `/authorize/verify` gains the committee RPC step between proof-verify and account-resolution. The four-way `(mode × require_adulthood)` switch collapses to a single path (no `mode`, no `adulthood` for v2 — the v18/v19 adult circuits are deleted; 3b is deferred and re-introduced as a separate v3 spec).

### Error handling

- **Proof verify fails** (Longfellow) → `access_denied`, reason logged as "QES validation failed".
- **`client_context` mismatch** → `access_denied`, reason "client_context binding failed".
- **Committee unreachable** (network timeout, all nodes down) → **`503 Service Unavailable`** to the citizen with body "Verification service temporarily unavailable, please try again." The IdP does NOT proceed to consent or token mint. This is the cost of putting the committee on the hot path; the cost is bounded by the availability target.
- **Committee disagreement** (threshold-violation — fewer than 3-of-5 nodes agree on the uniqueness check result) → `503` + ops alert. This is a security event; the committee's expected behavior is unanimous agreement on FHE results (since the computation is deterministic). Disagreement implies a compromised node or a protocol bug.
- **FHE-uniqueness check returns "duplicate" but no matching `account_id`** (registry-corruption case) → `500`, ops alert. Should never happen.
- **All other paths** as 2a/2b.

## Data model (`apps/api` SQLite)

Per `rust-core`'s Phase 0 recon: the codebase uses an inline `MIGRATIONS: &[&str]` array in `db.rs` with the "hard-fork = delete the DB" convention. v2 continues this pattern.

Changes to the inline migration array:

- Drop `relying_parties.mode` (no `ALTER TABLE` needed under hard-fork; just remove the column from the `CREATE TABLE`).
- Drop `accounts.account_key`, add `accounts.account_id`.
- Drop the global `pepper` config / `BotsRuntime` field.
- Add (no new table) — the `enrollment_registry` is committee-side.

**Migration strategy:** hard fork. Pre-launch — no production accounts exist. Acceptable per the spec's stance and matching the codebase's documented pattern. The cut-over docs (`apps/api/MIGRATING.md` or similar — to be created) note the breaking nature for any dev running an older DB locally.

## Verification / testing

- A single circuit asset (v17) ships; v16, v18 (3b regular+adult), v19 (3b privacy+adult), and the 3a privacy asset are all deleted.
- A v17 `/authorize` login: proof verifies; committee returns unique=true on first run; `accounts` row created with committee-emitted `account_id`; `pairwise` row minted with committee-derived `pairwise_sub`; consent flow as 2b; ID token has `acr = eidas-qes`, `amr = ["qes", "zkp", "fhe"]`, and a `sub` matching the `pairwise_sub`.
- The **same human at two different RPs** produces two distinct `pairwise_sub`s (committee threshold-re-blinds per (account_id, client_id)) but the same underlying `account_id` (committee FHE-recognizes the duplicate tax_id_commitment). Verified by an integration test.
- The **same human at the same RP twice** produces stable `pairwise_sub` (committee uses a per-(account_id, client_id) deterministic salt). RP opt-in for per-login fresh `pairwise_sub` is deferred to v2.5.
- **Cross-cert-renewal Sybil resistance:** the same `tax_id` under a freshly issued QES cert (e.g., the citizen renews their Diia cert mid-year) resolves to the same `account_id`. Verified by a new integration test using two distinct QES certs with the same underlying `tax_id`.
- A proof with `client_context` mismatching the live `client_id` → `access_denied`. Negative test.
- A pre-v2 blob (v16/v18/v19/3a-privacy) submitted post-cutover → `access_denied`. Negative test.
- An organisational-seal cert (no ETSI `[A-Z]{5}-` `serialNumber` prefix) → rejected by the v17 circuit's invariant 12.a. (Unchanged from v16; verified for v17.)
- **Committee unreachable** during a login attempt → 503 returned, no `accounts` or `pairwise` row written. New integration test.
- The v17 circuit's joint smoke gate (reload + prove + verify) is green.
- `cargo test` is green for `p7s`, `longfellow`, `siwq-api`.
- A browser e2e for v17 login at two different RPs verifying distinct `pairwise_sub`s with the same `account_id` via committee introspection.
- Existing 2a returning-user test ported to v2 (the assertion that "same QES at same RP → same `sub`" survives).
- 3a/3b/5a-only tests are deleted alongside their code.

## Honest privacy claim

After v2:

> The IdP cannot correlate the same human across RPs and **does not see the raw `tax_id` at any point**. Per-RP Sybil resistance is preserved — the same QES holder at the same RP always resolves to the same `pairwise_sub` (stable, same as 2a). Per-login unlinkability within the same RP is *not* claimed in v2 — that's a v2.5 follow-up. The same QES holder at different RPs resolves to the same `account_id` (committee-side) but to distinct `pairwise_sub`s (IdP-side, threshold-re-blinded). The IdP cannot link `pairwise_sub_A` at RP-A to `pairwise_sub_B` at RP-B without coordinating with the committee, which it cannot do unilaterally — the committee returns `pairwise_sub`s but never `account_id`s when serving login requests from a specific RP. Cross-cert-renewal is invisible: the same `tax_id` under a new cert resolves to the same `account_id`.
>
> What is **not** claimed:
> - **Coercion resistance.** A coercer with the citizen's QES can re-run the prove flow + replay the committee RPC and observe whether the result is "enrolled" or "fresh". This is JCJ territory and is the explicit scope of v3.
> - **Committee compromise resilience.** If the threshold of committee nodes (3-of-5 in POC) collude or are compromised, they can decrypt the registry under their threshold-share, recovering the `tax_id` ↔ `account_id` mapping. Threshold-of-committee compromise IS a compromise. The trust model is "at least one of the committee operators is honest."
> - **Per-login unlinkability across QES renewals when crossing RP boundaries.** A coercer who observes "user X enrolled at RP-A in January with cert C1, and user X attempted to log in at RP-B in June with cert C2" sees two `pairwise_sub`s, not a linkable identifier — but if the coercer ALSO controls the committee at threshold, they can recover the linking via registry decryption. v3 (or a separate spec) would address this via a different protocol; not in scope for v2.

## Trust posture

- **POC (v2 launch):** single-org self-host on fly.io. The PO operates all 5 ciphernodes. Threshold-of-committee compromise is "compromise of the PO's infrastructure," which is the same threat model as the IdP itself.
- **Path to production trust diversity:** multi-org committee. Options: (a) join Interfold's sortition pool when available; (b) recruit independent operators (universities, NGOs, infrastructure-grant projects); (c) hardware-attested operator pools. Each is a separate operational project; none gates v2 launch in R&D mode.
- **README evidence:** the deployed v2 must clearly state the trust posture to users. The current honest-claim language above is the starting point for that user-facing copy.

## Execution / work breakdown

Six streams under the orchestrator:

- **`fhe-ops`** — vendors the `gnosisguild/enclave` fork at pinned commit (under `vendor/enclave/`); stands up the 3-of-5 ciphernode committee on fly.io; runs the one-time DKG ceremony; produces the committee public key. Owns the operational story end-to-end.
- **`circuits`** — revises the v17 Longfellow circuit to emit `tax_id_ct_digest` (32 B SHA-256 of the BFV ciphertext computed browser-side) instead of `enroll_nullifier`; the BFV ciphertext rides in a blob tail bound by digest equality; deletes the 3a privacy circuit; deletes the v18/v19 adult circuits; regenerates the v17 asset; produces KAT fixtures.
- **`rust-core`** — wires `apps/api/src/oidc/authorize.rs` to the committee RPC, forwarding the BFV ciphertext tail (not a plaintext commitment); replaces `account_key` derivation with `account_id` storage; drops `pepper` from `BotsRuntime`; hard-fork migration on the inline `MIGRATIONS` array; deletes 3a/3b/5a-privacy code; verifies `SHA-256(ciphertext_tail) == tax_id_ct_digest` after proof verify.
- **`web`** — `apps/web` loads only the v17 asset + the Enclave BFV WASM module; threads `client_context` + `committee_pubkey` through the prover; performs browser-side BFV encryption of `H(tax_id)`; adds the committee-talking loading state covering encryption + RPC; new browser e2e for two-RPs-distinct-pairwise-same-account. `apps/dashboard` drops the `mode` selector; adds the committee-status panel.
- **`integrate`** — verification matrix per §"Verification / testing"; Project 4 regression watch (siwq-rp, bot-telegram, bot-discord — pivot-safe, but verified); committee-down failure-mode test; cross-cert-renewal Sybil test.
- **orchestrator (me)** — vendors the Enclave fork (one-time pull-and-pin into `vendor/enclave/`); coordinates cross-stream questions; final whole-project review; spec maintenance; PO communication.

## Follow-ups (out of scope, tracked)

- **5a hygiene.** The 5a spec file stays in tree as historical record; update its status line to `superseded by v2 (2026-05-28)`. The 5a plan + per-worker plans are kept (the recon findings are still useful inputs to v2 work) but marked superseded; new per-worker v2 plans are written.
- **3a / 3b / 5a code deletion.** Items 9 (3a hygiene) from the existing 5a follow-ups doc carries forward; v2 deletes more (v18/v19 adult), so the deletion scope is wider.
- **JCJ coercion resistance (v3).** Future spec. Adds fake-credentials prover branch + committee-side filtering. The v2 architecture is designed not to preclude JCJ — adding it is a witness-derivation change (the citizen-side prover can emit a fake-credential flag) plus committee-side logic. Same composability promise as 5a's §"CRISP v2 composition" made; v3 inherits it.
- **On-chain consumers (v2.5).** Future spec. Adds RISC Zero out of dev-mode + Boundless integration. Required only when a real on-chain RP appears.
- **Per-login re-blinding (v2.5 follow-up).** Adds RP-opt-in fresh `pairwise_sub` per login via a per-session committee-side random salt. Requires extra committee FHE work per login; defer until POC committee cost is measured in production. The committee-side salt-generation pathway is already in place in v2 (it just always returns the deterministic salt); v2.5 makes it a config branch.
- **Multi-org committee (production trust).** Operational project; not a spec deliverable. Tracked under §Trust posture.
- **Quarterly Enclave rebase cadence.** First rebase ~3 months after v2 ships. Process doc to be written (`docs/superpowers/runbooks/enclave-rebase.md`).
- **SMTP-backed magic-link email** (carry-over from 4c follow-ups item 12). Independent of v2 design; tracked separately.
- **Real EU LOTL trust anchors** (carry-over from 4c follow-ups). Independent of v2; v2 inherits whatever trust list `apps/api/src/trust.rs` provides at runtime. Currently DIIA QTSP intermediates (2311 + 2503) + TestAnchorA fixture.
- **Discord/Telegram bot integration impact.** Project 4 bots are pivot-safe — proof bytes are opaque to bots; `BotCore::handle_callback` doesn't inspect blob layout. Verified by `integrate`'s recon. The bot side stays unchanged. `siwq-rp` (the shared bot crate) doesn't see any v2 surface.
