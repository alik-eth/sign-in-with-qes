# v16 — Remove the Passkey (`holder_seed`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Remove `holder_seed` and the passkey end to end, so the QES is the user's sole credential, landing as schema v16.

**Architecture:** A subtractive schema migration across four layers — circuit (C++ + Rust mirror), Rust host (`crates/longfellow` + `crates/p7s`), `apps/api`, `apps/web`. The two removed public outputs (`nullifier`, `enroll_commit`) and the `holder_seed` witness are deleted; `enroll_nullifier` is untouched. v15→v16 lands as one coherent "never half" transition, gated by the `circuit-tool` smoke test, exactly like the v15 change.

**Tech Stack:** C++ (vendored longfellow-zk circuits), Rust (longfellow / p7s / siwq-api / circuit-tool), TypeScript + Vite + React (apps/web), Playwright (e2e).

**Reference spec:** `docs/superpowers/specs/2026-05-22-v16-remove-passkey-design.md`

---

## File Structure

Files created/modified, grouped by responsibility:

**Circuit (C++):**
- `vendor/longfellow-zk/lib/circuits/p7s/p7s_zk.cc` — delete invariants 7/13/14/15 + the `holder_seed` witness; schema 16; transcript seed; public-input layout.
- `vendor/longfellow-zk/lib/circuits/p7s/p7s_zk.h` — FFI doc / public-output struct.
- `crates/longfellow/circuits/p7s_circuit_v12.bin.zst` — regenerated asset (filename frozen; see #23).

**Rust host:**
- `crates/longfellow/src/p7s_zk/layout.rs` — v16 layout constants, blob sizes, schema 16.
- `crates/longfellow/src/p7s_zk/parser.rs`, `public_inputs.rs`, `witness.rs`, `witness_fill.rs`, `invariants.rs` — drop `holder_seed` / `nullifier` / `enroll_commit`.
- `crates/longfellow/src/js_api.rs` — `p7s_prove` 2-arg; `P7sProveResult` drops `nullifier`.
- `crates/p7s/src/outputs.rs` — delete `nullifier_v12`, `enroll_commit_v12`.
- `crates/p7s/src/blob.rs`, `witness.rs`, `verify.rs`, `lib.rs`, `parser.rs` — drop holder_seed / holder_seed_commit.
- `crates/p7s/src/bin/gen_v12_fixture.rs`, `gen_variable_sn_fixtures.rs`, `gen_second_issuer_fixture.rs` — drop `holder_seed_commit` from emitted JSON.
- `crates/longfellow/tests/p7s_v15_blob_kat.rs` → rename `p7s_v16_blob_kat.rs`.
- `crates/circuit-tool/src/smoke.rs` — `include_bytes!` the v16 golden blobs.

**apps/api:**
- `apps/api/src/public_blob.rs` — drop `nullifier` + `enroll_commit` fields; v16 165-byte layout.
- `apps/api/README.md` — blob-layout doc.

**apps/web:**
- `apps/web/src/holderSeed.ts` — **deleted**.
- `apps/web/src/bindingJson.ts`, `prover.worker.ts`, `useProver.ts`, `types.ts`, `App.tsx` — drop holder_seed wiring.
- `apps/web/e2e/integration.spec.ts` — v16 fixture + 4-field JSON assertion.

**Fixtures:** every committed `.p7s` and `*_public.bin` / `*_witness.bin` / `*_proof.bin` blob regenerated to v16.

---

## Task 1: Circuit C++ — delete holder_seed invariants, schema 16

**Owner:** crypto-dev

**Files:**
- Modify: `vendor/longfellow-zk/lib/circuits/p7s/p7s_zk.cc`
- Modify: `vendor/longfellow-zk/lib/circuits/p7s/p7s_zk.h`
- Regenerate: `crates/longfellow/circuits/p7s_circuit_v12.bin.zst`

- [ ] **Step 1: Delete the `holder_seed` witness input.** Remove the `holder_seed[32]` witness declaration and every push/parse/struct site. Search the file for `holder_seed` — all references go.

- [ ] **Step 2: Delete invariant 7** (per-app nullifier preimage `SHA-256(0x01 ‖ holder_seed ‖ context_hash)`) — the constraint, its `NullifierHash` sub-circuit (`kNullifierShaBlocks`, `NullifierShaBw`), and the `nullifier` public output (256 wires).

- [ ] **Step 3: Delete invariant 14** (`enroll_commit = SHA-256(0x03 ‖ holder_seed)`) — the constraint, its hash sub-circuit, and the `enroll_commit` public output (256 wires).

- [ ] **Step 4: Delete invariant 13** (holder_seed_commit binding — asserts `enroll_commit` equals the JSON `holder_seed_commit` window) and **invariant 15** (holder_seed wire-equality across 7+14). The JSON `holder_seed_commit` window logic goes with them.

- [ ] **Step 5: Keep invariant 12** (`enroll_nullifier`) and all CMS / certificate-chain / declaration / freshness invariants byte-for-byte unchanged. Confirm `enroll_nullifier` is still the `SHA-256(0x02 ‖ stable_id ‖ ENROLL_DOMAIN_SEP)` preimage.

- [ ] **Step 6: Recompute the public-input layout.** The hash-circuit public block loses `kHashPubNullifier` (256) + `kHashPubEnrollCommit` (256) = 512 wires. Update `kHashPubTotal` / pre-MAC count and the `static_assert`s. Expected: `kHashPubTotal` 1290 → 778, pre-MAC 1281 → 769 — but treat as derived: the `c_hash.ninputs` fatal guard and the binary-header decode (Step 9) are ground truth.

- [ ] **Step 7: Bump schema + transcript seed.** `kBlobSchemaVersion` 15 → 16; transcript seed `"p7s-15-hash"` → `"p7s-16-hash"`. Update the `p7s_zk.h` FFI doc with the v16 deltas (blob sizes, removed outputs).

- [ ] **Step 8: Compile the C++.** Run: `cd vendor/longfellow-zk && <existing build>` (the `static_assert`s verify the layout math). Expected: clean compile.

- [ ] **Step 9: Regenerate the circuit asset and verify the public-input count.**

Run: `cargo run -p circuit-tool --release -- --in-place` (regenerates `p7s_circuit_v12.bin.zst`).
Then decode the regenerated binary header to confirm the HASH public-input count matches Step 6 (the v15 verification method: total minus the MAC wires). Expected: the count equals the computed v16 value; no `static_assert` or `c_hash.ninputs` failure.

- [ ] **Step 10: Commit.**

```bash
git add vendor/longfellow-zk/lib/circuits/p7s/p7s_zk.cc \
        vendor/longfellow-zk/lib/circuits/p7s/p7s_zk.h \
        crates/longfellow/circuits/p7s_circuit_v12.bin.zst
git commit -m "feat(circuit): v16 — delete holder_seed invariants 7/13/14/15"
```

**Coordination:** hand prover-dev the verified v16 numbers (HASH public-input count, witness-blob size, public-blob size 165 B, schema 16, transcript seed). Do NOT run the smoke test yet — it needs the v16 Rust host (Task 4).

---

## Task 2: Rust host — longfellow + p7s, v16 schema

**Owner:** prover-dev. May be developed in parallel with Task 1; keep `crates/longfellow` and `crates/p7s` GREEN at every saved state (api-builder/web-builder build against them). Land synchronized with Task 1.

**Files:**
- Modify: `crates/longfellow/src/p7s_zk/layout.rs`, `parser.rs`, `public_inputs.rs`, `witness.rs`, `witness_fill.rs`, `invariants.rs`
- Modify: `crates/longfellow/src/js_api.rs`
- Modify: `crates/p7s/src/outputs.rs`, `blob.rs`, `witness.rs`, `verify.rs`, `lib.rs`, `parser.rs`
- Modify: `crates/p7s/src/bin/gen_v12_fixture.rs`, `gen_variable_sn_fixtures.rs`, `gen_second_issuer_fixture.rs`
- Rename: `crates/longfellow/tests/p7s_v15_blob_kat.rs` → `p7s_v16_blob_kat.rs`

- [ ] **Step 1: `crates/p7s/src/outputs.rs`.** Delete `nullifier_v12`, `enroll_commit_v12`, and the now-unused tags `DS_TAG_PER_APP_NULLIFIER` (0x01) and `DS_TAG_ENROLL_COMMIT` (0x03). Keep `DS_TAG_ENROLL_NULLIFIER` (0x02), `ENROLL_DOMAIN_SEP`, `enroll_nullifier_v13`. In `compute_outputs`, delete the per-app `nullifier` and `enroll_commit` derivations from `P7sPublicOutputs`.

- [ ] **Step 2: `crates/p7s/src/witness.rs`.** Delete the `holder_seed` field from the witness struct and the `json_holder_seed_commit_start` / `json_holder_seed_commit_len` offset fields from `P7sOffsets`.

- [ ] **Step 3: `crates/p7s/src/verify.rs` + `lib.rs`.** Delete `verify_holder_seed_binding` and its call site. Delete the `HolderSeedMismatch` error variant from `lib.rs`.

- [ ] **Step 4: `crates/p7s/src/blob.rs`.** Remove the `holder_seed_commit` parsing block, and remove `nullifier` + `enroll_commit` from the public-blob writer. New v16 public blob: `4 schema | 32 context_hash | 32 nonce | 32 enroll_nullifier | 65 issuer_pk` = 165 B. Bump `BLOB_SCHEMA_VERSION` 15 → 16. Update the layout doc-comment.

- [ ] **Step 5: `crates/p7s/src/parser.rs`.** Drop `holder_seed`-related parsing; the binding JSON is now 4 fields (`nonce`, `context`, `declaration`, `timestamp`) — adjust the JSON field-window extraction accordingly.

- [ ] **Step 6: The 3 generators.** In `gen_v12_fixture.rs`, `gen_variable_sn_fixtures.rs`, `gen_second_issuer_fixture.rs`, delete the `"holder_seed_commit":"0x{hsc}",` line from the binding-JSON template and the `hsc` computation.

- [ ] **Step 7: `crates/longfellow/src/p7s_zk/layout.rs`.** Apply the v16 numbers from Task 1: schema 16, public blob 165 B, witness-blob size (recomputed — `holder_seed[32]` + the two removed hash sub-circuits' witness wires gone), `kExpectedHashWitnessTotal` (recomputed; the smoke gate is the final check), `DECLARATION_LEN` unchanged.

- [ ] **Step 8: `parser.rs` / `public_inputs.rs` / `invariants.rs` / `witness_fill.rs` (longfellow).** Drop `nullifier`, `enroll_commit`, `holder_seed` from `ParsedPublic` / the public-input layout / the witness fill. Keep `enroll_nullifier`, `issuer_pk`, `context_hash`, `nonce`.

- [ ] **Step 9: `crates/longfellow/src/js_api.rs`.** Change the export to `p7s_prove(p7s_bytes, challenge)` — drop the 3rd (`holder_seed`) argument. Remove the `nullifier` getter from `P7sProveResult`. Keep `proof`, `public_blob`, `nonce`, `enroll_nullifier`, `issuer_pk`.

- [ ] **Step 10: Rename + update the blob KAT.** `git mv crates/longfellow/tests/p7s_v15_blob_kat.rs crates/longfellow/tests/p7s_v16_blob_kat.rs`; update its expected blob bytes/length to the v16 165-byte layout after fixtures are regenerated (Task 4).

- [ ] **Step 11: Build green.** Run: `cargo build -p p7s && cargo build -p longfellow`. Expected: clean. Run: `cargo test -p p7s`. Expected: green (KAT/fixture-dependent tests may be red until Task 4 regenerates fixtures — note which).

- [ ] **Step 12: Commit.**

```bash
git add crates/longfellow/src crates/longfellow/tests crates/p7s/src
git commit -m "feat: v16 Rust host — remove holder_seed from longfellow + p7s"
```

**Coordination:** when `crates/longfellow` + `crates/p7s` compile green and stable, signal crypto-dev (smoke gate), api-builder (Task 5), and web-builder (Task 6) — exactly as in v15.

---

## Task 3: Joint landing — smoke gate + fixture regeneration

**Owner:** prover-dev (generators) + crypto-dev (smoke gate). Runs after Tasks 1 + 2 are both code-complete.

- [ ] **Step 1: Regenerate fixtures.** prover-dev runs the 3 generators (`gen_v12_fixture`, `gen_variable_sn_fixtures`, `gen_second_issuer_fixture`) to emit v16 `.p7s` fixtures (4-field binding JSON) + regenerated golden blobs (`*_witness.bin`, `*_public.bin` at 165 B, `*_proof.bin`).

- [ ] **Step 2: Update KATs.** Fill in the v16 expected values in `p7s_v16_blob_kat.rs` and any subject-serial / declaration KATs that embed blob bytes.

- [ ] **Step 3: Smoke gate.** crypto-dev rebuilds `circuit-tool` (point `smoke.rs` `include_bytes!` at the v16 golden blobs) and runs `cargo run -p circuit-tool --release -- --in-place` — the joint reload + prove + verify against the v16 circuit + v16 blobs. Expected: PASS.

- [ ] **Step 4: Full suites.** Run: `cargo test -p p7s` and `cargo test -p longfellow` (incl. the lib-test target). Expected: all green. The v16 `kExpectedHashWitnessTotal` is now confirmed by the smoke prove, not provisional.

- [ ] **Step 5: Commit (the synchronized v15→v16 landing).**

```bash
git add crates/p7s/fixtures crates/longfellow/tests crates/circuit-tool/src
git commit -m "test: v16 — regenerate fixtures, smoke gate green"
```

**Coordination:** this is the "never half" landing — Task 1's asset + Task 2's Rust + the v16 fixtures are coherent together. Signal api-builder + web-builder that the v16 tree is green.

---

## Task 4: apps/api — public-blob ripple

**Owner:** api-builder. Starts when Task 2's `crates/longfellow` is green + stable.

**Files:**
- Modify: `apps/api/src/public_blob.rs`
- Modify: `apps/api/README.md`

- [ ] **Step 1: `public_blob.rs`.** Delete the `nullifier` and `enroll_commit` struct fields and the `NULLIFIER_LEN` / `ENROLL_COMMIT_LEN` consts. Delete the `nullifier: p.nullifier` and `enroll_commit: ...` mappings. Update the layout doc-comment to the v16 165-byte layout: `4 schema | 32 context_hash | 32 nonce | 32 enroll_nullifier | 65 issuer_pk`.

- [ ] **Step 2: Confirm no logic change.** Grep `apps/api/src` for `nullifier` (excluding `enroll`): expect zero remaining non-`enroll` references after Step 1. `register_or_login` and `handlers.rs` are unchanged — the account is keyed on `enroll_nullifier`.

- [ ] **Step 3: `README.md`.** Update the public-blob layout description and any `pk`/`nullifier`-era wording.

- [ ] **Step 4: Build + test.** Run: `cargo build -p siwq-api && cargo test -p siwq-api`. Expected: green (needs the v16 fixtures from Task 3 in the tree — the integration suite posts the committed v16 blob fixture).

- [ ] **Step 5: Rebuild + restart the server.** Rebuild the release binary from the v16 tree; restart on `127.0.0.1:8787`, `SIWQ_DEV`, a fresh DB. Ping web-builder with the new pid.

- [ ] **Step 6: Commit.**

```bash
git add apps/api/src/public_blob.rs apps/api/README.md
git commit -m "feat(api): v16 public-blob ripple — drop nullifier + enroll_commit"
```

---

## Task 5: apps/web — delete the passkey

**Owner:** web-builder. Starts when Task 2's `crates/longfellow` is green + stable (needs the v16 `@siwq/prover` pkg).

**Files:**
- Delete: `apps/web/src/holderSeed.ts`
- Modify: `apps/web/src/bindingJson.ts`, `prover.worker.ts`, `useProver.ts`, `types.ts`, `App.tsx`

- [ ] **Step 1: Rebuild the prover pkg.** `pnpm build:prover`; clear the Vite cache (`rm -rf apps/web/node_modules/.vite`); restart dev with `--force`. The v16 pkg exposes the 2-arg `p7s_prove`.

- [ ] **Step 2: Delete `holderSeed.ts`.** `git rm apps/web/src/holderSeed.ts` — both the `PasskeyPrfSeedProvider` and `IndexedDbHolderSeedProvider` go.

- [ ] **Step 3: `bindingJson.ts`.** Emit the 4-field JSON `{ nonce, context, declaration, timestamp }`. Delete the `holderSeedCommit` helper and the `holder_seed_commit` field. Keep the `declaration` constant and its SHA-256/length guard.

- [ ] **Step 4: `prover.worker.ts`.** Call `p7s_prove(p7sBytes, challenge)` — drop the `holder_seed` argument. Delete the `holder_seed_commit` log line. The `public_blob` size+schema diagnostic now expects 165 B / schema 16.

- [ ] **Step 5: `useProver.ts` + `types.ts`.** Drop all `holder_seed` sourcing and the `HolderSeedProvider` import. Remove `nullifier` from `ProveResult` and the worker protocol; remove `holder_seed` from the worker message types.

- [ ] **Step 6: `App.tsx`.** Remove passkey UI, prompts, and any holder-seed messaging.

- [ ] **Step 7: Typecheck + build.** Run: `pnpm --filter @siwq/web build`. Expected: `tsc` + `vite` clean, exit 0.

- [ ] **Step 8: Commit.**

```bash
git add apps/web/src
git commit -m "feat(web): v16 — delete the passkey / holder_seed"
```

---

## Task 6: End-to-end verification on v16

**Owner:** web-builder, with api-builder support. Starts after Tasks 4 + 5.

**Files:**
- Modify: `apps/web/e2e/integration.spec.ts`

- [ ] **Step 1: Point the harness at v16.** In `integration.spec.ts`, update the `FIXTURE` block to the regenerated v16 `.p7s` fixtures. Update the binding-JSON assertion to expect 4 fields (`nonce`, `context`, `declaration`, `timestamp`) — no `holder_seed_commit`.

- [ ] **Step 2: Run the e2e self-contained.** Run: `pnpm --filter @siwq/web test:e2e` (the harness owns its own siwq-api + a wiped DB, per the v15-era #8 setup). Expected: `2 passed`.

- [ ] **Step 3: Confirm the acceptance set.** Test 1: challenge → 2-arg `p7s_prove` → POST verify → 200 → two-run "1 human = 1 account" (run-2 `is_new_account:false`, same `account_id` — still holds, `enroll_nullifier`-based). Test 2: untrusted issuer → 403. Confirm registry forensics: `accounts:1 / enrollments:1` after the two-run.

- [ ] **Step 4: Commit.**

```bash
git add apps/web/e2e/integration.spec.ts
git commit -m "test(web): v16 e2e — passkey-free flow green"
```

---

## Task 7: Final checkpoint commit

**Owner:** team lead.

- [ ] **Step 1: Verify the whole tree.** `cargo test -p p7s -p longfellow -p siwq-api` green; `pnpm --filter @siwq/web build` green; e2e `2 passed`; `circuit-tool` smoke gate green.

- [ ] **Step 2: Checkpoint commit** of any remaining staged work, mirroring the v15 checkpoint (`a4de4cf`).

---

## Self-Review

**Spec coverage:** circuit invariants 7/13/14/15 + witness (Task 1) ✓ · binding JSON 5→4 (Tasks 2, 5) ✓ · public blob 229→165 (Tasks 1, 2, 4) ✓ · Rust host outputs/blob/witness/verify/lib/js_api (Task 2) ✓ · generators + fixtures (Tasks 2, 3) ✓ · apps/web holderSeed.ts + wiring (Task 5) ✓ · apps/api public_blob (Task 4) ✓ · schema/migration — `enroll_nullifier` unchanged, dev DB wiped (Tasks 1, 4) ✓ · verification — smoke gate + suites + e2e (Tasks 3, 6) ✓ · Project-2 seam — circuit emits no per-RP value, account on `enroll_nullifier` (Tasks 1, 4) ✓.

**Placeholder scan:** derived constants (`kHashPubTotal`, `kExpectedHashWitnessTotal`, witness-blob size) are intentionally computed-during-build and verified by the binary-header decode + the smoke gate's `c_hash.ninputs` guard — the v15-proven method, not placeholders.

**Type consistency:** `p7s_prove(p7s_bytes, challenge)` 2-arg and `P7sProveResult` without `nullifier` are consistent across Task 2 (definition), Task 5 (worker call), Task 6 (e2e). `BLOB_SCHEMA_VERSION`/`kBlobSchemaVersion` = 16 consistent across Tasks 1 and 2. v16 public blob `165 B` consistent across Tasks 1, 2, 4.
