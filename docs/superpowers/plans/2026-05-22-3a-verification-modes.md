# 3a — Verification Modes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a per-client verification mode — `regular` (today's `enroll_nullifier` / uniqueness / account) or `privacy` (personhood-only: no `enroll_nullifier`, no account, a per-login random `sub`) — backed by a subtractive privacy circuit variant.

**Architecture:** Privacy mode is a copy of the v16 circuit with the `enroll_nullifier` invariant + public output removed — a 133-byte blob under a distinct schema version (17). Two circuit assets ship; `/authorize` is mode-aware. The circuit work (Tasks 1–3) parallelizes with 2b; the backend/frontend (Tasks 4–8) lands after 2b.

**Tech Stack:** C++ (`vendor/longfellow-zk` circuit); Rust (`crates/p7s`, `crates/longfellow`, `apps/api`); React + TypeScript (`apps/web`, `apps/dashboard`).

**Reference spec:** `docs/superpowers/specs/2026-05-22-3a-verification-modes-design.md`

**Depends on:** 2b for the RP client model (Tasks 4–8). The circuit tasks (1–3) are independent and start immediately, in parallel with 2b.

---

## File Structure

**Circuit + host:**
- `vendor/longfellow-zk/lib/circuits/p7s/` — the privacy circuit C++ (a variant of the v16 circuit).
- `crates/longfellow/circuits/p7s_circuit_privacy.bin.zst` — the new privacy circuit asset.
- `crates/p7s` — privacy blob / outputs / prove / verify, alongside the v16 path.
- `crates/longfellow` — privacy layout, the privacy `js_api` export, `circuit_data.rs` privacy asset.

**`apps/api` — modified:**
- `src/db.rs` — `relying_parties += mode`.
- `src/clients.rs` — `RelyingParty.mode` + `is_privacy()`.
- `src/dashboard/clients.rs` — accept `mode` on client creation.
- `src/verifier.rs` — a privacy verifier alongside the v16 one.
- `src/oidc/authorize.rs` — the mode-aware verify branch.
- `src/oidc/discovery.rs` + `src/oidc/jwt.rs` — `eidas-qes-personhood` acr.

**`apps/web` — modified:** `src/{App.tsx,useProver.ts,prover.worker.ts,api.ts}` — the mode branch.

**`apps/dashboard` — modified:** the create-client form — a mode selector.

**New tests:** `apps/api/tests/privacy_flow.rs`; `apps/web` e2e.

---

## Task 1: Privacy circuit (C++)

**Files:**
- Create: the privacy circuit under `vendor/longfellow-zk/lib/circuits/p7s/` (crypto-dev's call on exact layout — a variant of the v16 `p7s_zk.cc`).
- Create: `crates/longfellow/circuits/p7s_circuit_privacy.bin.zst` (the regenerated asset).

- [ ] **Step 1: Copy the v16 circuit and remove the nullifier.** Starting from the v16 p7s circuit, **split invariant 12**: v16 invariant 12 both (a) asserts natural-personhood — the ETSI `[A-Z]{5}-` prefix on the X.520 `serialNumber` — and (b) derives `enroll_nullifier` from that identifier. **Keep (a)** as a standalone natural-person invariant: constrain the `[A-Z]{5}-` prefix internally over the `serialNumber` witness, with **no** identifier extraction, derivation, or public output. **Drop (b)**: remove the `enroll_nullifier` derivation and drop `enroll_nullifier` (256 wires) from the public outputs. The `serialNumber` bytes remain a **private witness** input. Every other invariant — CMS, certificate chain, `issuer_pk`, declaration, freshness — is unchanged. Set `kBlobSchemaVersion` to **17** for this circuit; bump the transcript seed (e.g. `p7s-17-hash`). An organisational seal (no natural-person `serialNumber` prefix) must be rejected.

- [ ] **Step 2: Recompute and regenerate.** Recompute the hash-circuit public-input count; regenerate the asset via `circuit-tool` to `crates/longfellow/circuits/p7s_circuit_privacy.bin.zst`.

- [ ] **Step 3: Verify the build.** Build `circuit-tool` and confirm the privacy circuit loads. Run: `cargo build -p circuit-tool`. Expected: clean.

- [ ] **Step 4: Report the contract.** Report to prover-dev: schema 17, the privacy transcript seed, the privacy public-input counts (HASH/SIG), the witness blob size. These are the numbers Task 2 reconciles against.

- [ ] **Step 5: Commit.**

```bash
git add vendor/longfellow-zk/lib/circuits/p7s crates/longfellow/circuits/p7s_circuit_privacy.bin.zst
git commit -m "feat(circuit): 3a — privacy circuit (v16 minus enroll_nullifier), schema 17"
```

---

## Task 2: Privacy Rust host

**Files:**
- Modify: `crates/p7s/src/{blob.rs,outputs.rs,witness.rs,verify.rs,lib.rs}`, `crates/longfellow/src/{js_api.rs,p7s_zk/layout.rs}`, `crates/longfellow/src/p7s_zk/circuit_data.rs`
- Test: `crates/longfellow/tests/p7s_privacy_blob_kat.rs`, `crates/p7s` fixtures

- [ ] **Step 1: Write the failing KAT.** A privacy prove+verify KAT: prove a fixture `.p7s` against the privacy circuit, assert the public blob is exactly **133 bytes** laid out `4 schema(=17) | 32 context_hash | 32 nonce | 65 issuer_pk`, and that verify accepts it.

- [ ] **Step 2: Run it, verify it fails.** Run: `cargo test -p longfellow --test p7s_privacy_blob_kat`. Expected: FAIL (privacy path absent).

- [ ] **Step 3: Implement the privacy path.** Add a privacy variant alongside the v16 one:
  - `circuit_data.rs` — load `p7s_circuit_privacy.bin.zst` (`p7s_circuit_privacy_decompressed()`).
  - `layout.rs` — the privacy witness/IO layout (no `enroll_nullifier` wires).
  - `p7s/blob.rs` — parse/emit the 133-byte privacy blob (schema 17); reject a v16 blob here and vice versa.
  - `p7s/outputs.rs` — the privacy outputs struct: `context_hash`, `nonce`, `issuer_pk`; **no** `enroll_nullifier`.
  - `p7s/verify.rs` — `verify_privacy(...)` dispatching on schema 17.
  - `longfellow/src/js_api.rs` — a `p7s_prove_privacy(p7s_bytes, challenge)` export; its result exposes `context_hash`/`nonce`/`issuer_pk`/`proof`/`public_blob`, no nullifier getter.
  - The v16 path is untouched.

- [ ] **Step 4: Regenerate fixtures + run.** Regenerate the privacy fixtures; run `cargo test -p longfellow --test p7s_privacy_blob_kat` and `cargo test -p p7s`. Expected: PASS.

- [ ] **Step 5: Commit.**

```bash
git add crates/p7s crates/longfellow
git commit -m "feat(host): 3a — privacy prove/verify path, 133-byte blob"
```

---

## Task 3: Joint privacy smoke gate

**Files:**
- Modify: `crates/circuit-tool/src/smoke.rs` (a privacy smoke path); privacy fixtures as needed

- [ ] **Step 1: Add the privacy smoke path.** Extend `circuit-tool`'s smoke gate to reload the privacy circuit, prove, and verify a privacy fixture — the privacy analogue of the v16 gate.

- [ ] **Step 2: Run the gate.** Run `circuit-tool` privacy smoke (reload + prove + verify on the privacy circuit). Expected: PASS.

- [ ] **Step 3: Full crate gates.** Run (capture real exit codes, no pipe-masking): `cargo test -p p7s`, `cargo test -p longfellow`, `cargo build -p circuit-tool`. Expected: all green.

- [ ] **Step 4: Commit.**

```bash
git add crates/circuit-tool crates/longfellow/tests crates/p7s/fixtures
git commit -m "test(circuit): 3a — joint privacy smoke gate + fixtures"
```

---

## Task 4: The `mode` field

**Files:**
- Modify: `apps/api/src/db.rs`, `apps/api/src/clients.rs`, `apps/api/src/dashboard/clients.rs`
- Test: `apps/api/tests/dashboard_clients.rs`

- [ ] **Step 1: Write failing tests.**
  - `POST /dashboard/api/clients {client_name, redirect_uris, mode:"privacy"}` → the `relying_parties` row has `mode='privacy'`.
  - Omitting `mode` defaults to `regular`.
  - An invalid `mode` value → `400`.
  - `RelyingParty::is_privacy()` is `true` only for `mode='privacy'`.

- [ ] **Step 2: Run tests, verify they fail.** Run: `cargo test -p siwq-api --test dashboard_clients`. Expected: FAIL.

- [ ] **Step 3: Implement.** `db.rs` — `relying_parties += mode TEXT NOT NULL DEFAULT 'regular'` (another fresh-DB hard fork — note in the README). `clients.rs` — add `mode: ClientMode` (`Regular`/`Privacy`) to `RelyingParty` + `is_privacy()`; `get_client` selects it. `dashboard/clients.rs` — the create handler accepts and validates `mode` (default `regular`); `mode` is **not** accepted by the edit handler (immutable).

- [ ] **Step 4: Run tests, verify they pass.** Run: `cargo test -p siwq-api --test dashboard_clients` then `cargo test -p siwq-api`. Expected: PASS.

- [ ] **Step 5: Commit.**

```bash
git add apps/api/src/db.rs apps/api/src/clients.rs apps/api/src/dashboard/clients.rs apps/api/tests/dashboard_clients.rs apps/api/README.md
git commit -m "feat(api): 3a — per-client verification mode field"
```

---

## Task 5: Mode-aware `/authorize`

**Files:**
- Modify: `apps/api/src/verifier.rs`, `apps/api/src/oidc/authorize.rs`, `apps/api/src/oidc/discovery.rs`, `apps/api/src/oidc/jwt.rs`
- Test: `apps/api/tests/privacy_flow.rs`

- [ ] **Step 1: Write failing tests** (integration):
  - A privacy-mode `/authorize` login with a verified privacy proof → a code; **no** `accounts` / `pairwise` row written; the ID token has a random `sub` and `acr=eidas-qes-personhood`.
  - Two privacy logins (same fixture identity) → two different `sub`s.
  - A v16 (regular) proof submitted to a privacy client → `access_denied`; a privacy proof to a regular client → `access_denied`.
  - A regular-mode login is unchanged (`acr=eidas-qes`, pairwise `sub`, account written).
  - `GET /.well-known/openid-configuration` lists both `eidas-qes` and `eidas-qes-personhood` in `acr_values_supported`.

- [ ] **Step 2: Run tests, verify they fail.** Run: `cargo test -p siwq-api --test privacy_flow`. Expected: FAIL.

- [ ] **Step 3: Implement.** `verifier.rs` — a privacy verifier (embeds `p7s_circuit_privacy.bin.zst`, `verify_privacy`) alongside the v16 one. `authorize.rs` — `run_authentication` branches on `client.is_privacy()`: parse the blob, assert its schema matches the client mode (mismatch → `access_denied`), verify against the matching circuit, trusted-list check; then **regular** → the 2a/2b path; **privacy** → no account, a fresh 256-bit random `sub`, the consent screen (every login — no `consents` write), `mint_code`. `jwt.rs` — `acr` = `eidas-qes-personhood` for privacy. `discovery.rs` — add `eidas-qes-personhood` to `acr_values_supported`.

- [ ] **Step 4: Run tests, verify they pass.** Run: `cargo test -p siwq-api --test privacy_flow` then `cargo test -p siwq-api`. Expected: PASS.

- [ ] **Step 5: Commit.**

```bash
git add apps/api/src/verifier.rs apps/api/src/oidc/authorize.rs apps/api/src/oidc/discovery.rs apps/api/src/oidc/jwt.rs apps/api/tests/privacy_flow.rs
git commit -m "feat(api): 3a — mode-aware /authorize + privacy login path"
```

---

## Task 6: `apps/web` mode branch

**Files:**
- Modify: `apps/web/src/{App.tsx,useProver.ts,prover.worker.ts,api.ts}`

- [ ] **Step 1: Read the mode.** `apps/web` reads `mode` from the `#siwq-oidc-context` island (api-builder adds `mode` to the island in Task 5's `GET /authorize` — confirm the field is present).

- [ ] **Step 2: Branch the prover.** `useProver.ts` / `prover.worker.ts` — for `mode==='privacy'`, use the `p7s_prove_privacy` export + the privacy circuit asset; for `regular`, the v16 path. The prove UX (pick `.p7s`, worker, progress) is identical. The proof + 133-byte blob post to `/authorize/verify` exactly as today.

- [ ] **Step 3: Typecheck + build.** Run: `pnpm --filter @siwq/web build`. Expected: `tsc` + `vite` clean, exit 0.

- [ ] **Step 4: Commit.**

```bash
git add apps/web/src
git commit -m "feat(web): 3a — privacy-mode prover branch"
```

---

## Task 7: `apps/dashboard` mode selector

**Files:**
- Modify: the `apps/dashboard` create-client form + `api.ts`

- [ ] **Step 1: Add the selector.** The create-client form gains a `mode` selector — `regular` (default) / `privacy` — with a one-line explanation of each. `api.ts` sends `mode` in the create-client request. Each client's `mode` is shown in the client list and in the admin pending-approval view.

- [ ] **Step 2: Typecheck + build.** Run: `pnpm --filter @siwq/dashboard build`. Expected: clean, exit 0.

- [ ] **Step 3: Commit.**

```bash
git add apps/dashboard/src
git commit -m "feat(dashboard): 3a — client mode selector"
```

---

## Task 8: Privacy-mode end-to-end

**Files:**
- Modify: `apps/web/e2e/authorize-flow.spec.ts`

- [ ] **Step 1: Add the privacy e2e.** Extend the `apps/web` e2e: seed a privacy-mode dev RP (a `SIWQ_DEV` privacy client alongside the regular dev RP), drive a full browser login through it — `GET /authorize` → privacy prover → `/authorize/verify` → consent → lands at `redirect_uri?code=`. Assert (via `/token` in the harness, or a follow-up check) the ID token's `acr=eidas-qes-personhood`. Run a second privacy login and assert the `sub` differs. The existing regular-mode cases stay green.

- [ ] **Step 2: Run.** Run: `pnpm --filter @siwq/web test:e2e` then `cargo test -p siwq-api`. Expected: all green.

- [ ] **Step 3: Commit.**

```bash
git add apps/web/e2e apps/api/src
git commit -m "test: 3a — privacy-mode end-to-end"
```

---

## Self-Review

**Spec coverage:** the `mode` field — per-client, immutable, dashboard + admin (Tasks 4, 7) ✓ · the privacy circuit — v16 minus `enroll_nullifier` derivation/output, natural-person invariant retained, schema 17, 133-byte blob (Tasks 1, 2) ✓ · joint smoke gate (Task 3) ✓ · mode-aware `/authorize` — privacy verify, no account, random `sub`, schema-mode match (Task 5) ✓ · `eidas-qes-personhood` acr + discovery (Task 5) ✓ · `apps/web` mode branch (Task 6) ✓ · consent shown every login in privacy mode (Task 5) ✓ · regular mode unchanged + 2a/2b tests green (Tasks 5, 8) ✓ · e2e (Task 8) ✓.

**Placeholder scan:** schema 17, the 133-byte layout, `RelyingParty.mode` / `is_privacy()`, the `p7s_prove_privacy` export, and the test assertions are given concretely. Circuit-internal details (exact C++ file layout, transcript seed, public-input counts) are crypto-dev's to determine and report at Task 1 Step 4 — the same division of labor as the v16 plan.

**Type consistency:** `mode` / `ClientMode` (`Regular`/`Privacy`) consistent across Tasks 4, 5, 7. Schema `17` and the 133-byte blob consistent across Tasks 1, 2, 5. `acr=eidas-qes-personhood` consistent across Task 5 and Task 8. `p7s_prove_privacy` consistent across Tasks 2, 6.

**Execution note:** Tasks 1–3 (circuit) — crypto-dev + prover-dev — start **now**, in parallel with 2b. Tasks 4, 5 — api-builder; Tasks 6, 7, 8 — web-builder — start after 2b lands. Task 5 is blockedBy Task 3 (the privacy verify path) and Task 4. Every `apps/api` task's commit leaves `cargo test -p siwq-api` green.
