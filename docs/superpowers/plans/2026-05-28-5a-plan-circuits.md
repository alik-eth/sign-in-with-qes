# `circuits` Plan — v17 Longfellow Circuit + Asset Regeneration

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the v17 ("private-by-default") Longfellow circuit per the 5a spec — adds `client_context` as a 32-byte public input, modifies invariant 12.b to fold `client_context` into the `enroll_nullifier` derivation under a v17 domain tag, regenerates the committed circuit asset, and provides Known-Answer-Tests (KATs).

**Architecture:** Edit the existing v16 circuit definition in `crates/longfellow/src/p7s_zk/` to introduce v17 alongside it (NOT replacing — v16 stays for backward-compat tests). v17 is a strict superset adding one public input and a domain-tag prefix on the nullifier hash. Regenerate the zstd-compressed circuit asset committed under `apps/api/` (path confirmed in Phase 0). Generate KAT fixtures under `crates/p7s/fixtures/` parallel to existing v16 fixtures.

**Tech Stack:** Rust, Noir-style circuit DSL embedded in Longfellow, existing fixture-generation binaries in `crates/p7s/src/bin/`.

---

## Spec references

- 5a spec §"The circuit — v17 ("private-by-default")" (lines 75-93)
- 5a spec §"CRISP v2 composition" / "Why 5a is the right eligibility layer for v2" (lines 312-346) — the v17 circuit interface must allow swapping `tax_id_bytes` → `enrolled_secret` as a witness-only change in v2
- Existing v16 entry points: `crates/longfellow/src/p7s_zk/parser.rs`, `crates/p7s/src/witness.rs`, `crates/p7s/src/bin/gen_anchor_a_fixture.rs`

---

## Phase 0 deliverable (pivot-safe recon)

Before any code changes, produce:

`docs/superpowers/recon/2026-05-28-circuits-recon.md` — inventory of every file/function in `crates/longfellow/src/p7s_zk/` and `crates/p7s/src/` that references the v16 blob layout, the v16 public-input list, or the v16 nullifier derivation. For each, name the file, the line range, and what would change for v17. Include:

- The complete v16 public-input list (cite each from source).
- The complete v16 private-witness list.
- The exact location of the nullifier-hash derivation (file:line).
- The exact location of the public-blob layout constant (4+32+32+65+32 = 165 B — confirm the actual byte count, the spec says 169 in one place and 197 for v17; reconcile).
- The committed-asset path (where the zstd circuit binary lives) and the regeneration command.
- The KAT fixture format and the binary that generates them.

This recon is committed and reviewed by the orchestrator before Phase 2 begins.

---

## Phase 2 tasks (assume Phase 0 recon is in hand and the pivot decision is Path A — stay on 5a)

### Task 1: Add the v17 schema constant + blob layout

**Files:**
- Modify: `crates/p7s/src/witness.rs` (find the v16 schema constant; add a v17 sibling)
- Modify: `crates/longfellow/src/p7s_zk/parser.rs` (extend the blob-parse switch)

- [ ] **Step 1: Read the v16 schema constant and find its consumers.** Cite the exact bytes. The v17 schema number is `17` per the spec.

- [ ] **Step 2: Write a failing test asserting v17 schema parses.** Add to the existing test module:

```rust
#[test]
fn v17_blob_parses_with_client_context_field() {
    let mut blob = vec![0u8; 197];
    blob[0..4].copy_from_slice(&17u32.to_le_bytes());
    // ... fill the rest with zeros; the parser must accept the schema and shape
    let parsed = parse_public_blob(&blob).expect("v17 should parse");
    assert_eq!(parsed.schema, 17);
    assert_eq!(parsed.client_context.len(), 32);
}
```

- [ ] **Step 3: Run.** `cargo test -p longfellow v17_blob_parses_with_client_context_field`. Expect FAIL.

- [ ] **Step 4: Implement the v17 branch in the parser.** Add a variant for schema 17 that reads the extra 32-byte `client_context` field after `issuer_pk`. Use the spec's layout: `4 schema | 32 context_hash | 32 nonce | 65 issuer_pk | 32 client_context | 32 enroll_nullifier`.

- [ ] **Step 5: Run again.** Expect PASS.

- [ ] **Step 6: Commit.**

```bash
git add crates/p7s/src/witness.rs crates/longfellow/src/p7s_zk/parser.rs
git commit -m "feat(circuits): 5a Task 1 — v17 schema + 197-B blob layout"
```

### Task 2: Add the v17 domain tag for the nullifier hash

**Files:**
- Modify: the file where the v16 nullifier-hash constants are defined (located in Phase 0 recon)

- [ ] **Step 1: Locate the v16 domain tag.** It's a byte string fed into the hash alongside `tax_id_bytes`. Cite the exact bytes.

- [ ] **Step 2: Open the question with the orchestrator.** The 5a spec says "the domain-separation constant inside the hash also gets a v17 tag so v16 and v17 nullifiers for the same human at the same RP are not equal" — but does NOT specify the v17 tag's byte string. **`SendMessage` the orchestrator with:**

> "v17 nullifier domain tag — spec §'The circuit' calls for a v17 tag distinct from v16's, but doesn't pin the bytes. Suggesting `b"siwq-nullifier-v17"`. PO must confirm. Blocking on this; will resume Task 2 after confirmation."

- [ ] **Step 3: Once the orchestrator returns with the confirmed bytes, write the v17 tag constant.**

```rust
/// v17 domain-separation tag for the per-RP nullifier hash.
/// Distinct from v16's tag so v16 and v17 nullifiers for the same
/// (tax_id, client_context) pair are structurally not equal.
pub const V17_NULLIFIER_DOMAIN_TAG: &[u8] = b"<bytes-from-PO>";
```

- [ ] **Step 4: Add a test that asserts v16 and v17 tags differ.**

```rust
#[test]
fn v16_and_v17_nullifier_tags_are_distinct() {
    assert_ne!(V16_NULLIFIER_DOMAIN_TAG, V17_NULLIFIER_DOMAIN_TAG);
}
```

- [ ] **Step 5: Commit.**

### Task 3: Modify invariant 12.b — fold `client_context` into the nullifier hash (off-circuit driver first)

**Files:**
- Modify: `crates/p7s/src/witness.rs` (or wherever the host-side nullifier derivation lives — confirm in Phase 0 recon)

- [ ] **Step 1: Write a failing host-side test.** The hash should be `hash(V17_NULLIFIER_DOMAIN_TAG || tax_id_bytes || client_context)`.

```rust
#[test]
fn v17_nullifier_folds_client_context() {
    let tax_id = [0x01; 14];
    let client_a = [0xAA; 32];
    let client_b = [0xBB; 32];
    let n_a = host_derive_v17_nullifier(&tax_id, &client_a);
    let n_b = host_derive_v17_nullifier(&tax_id, &client_b);
    assert_ne!(n_a, n_b, "same tax_id at different RPs must yield different nullifiers");
    let n_a_again = host_derive_v17_nullifier(&tax_id, &client_a);
    assert_eq!(n_a, n_a_again, "same tax_id at same RP must be deterministic");
}
```

- [ ] **Step 2: Run.** Expect FAIL (function doesn't exist).

- [ ] **Step 3: Implement `host_derive_v17_nullifier`.** The exact hash algorithm matches v16's choice (SHA-256, Poseidon, Pedersen — confirm in Phase 0 recon).

- [ ] **Step 4: Run.** Expect PASS.

- [ ] **Step 5: Commit.**

### Task 4: Generate v17 KAT fixtures

**Files:**
- Create: `crates/p7s/src/bin/gen_v17_fixture.rs` (sibling to `gen_anchor_a_fixture.rs`)
- Create: `crates/p7s/fixtures/v17/testanchor-a-binding.qkb.p7s` (and parallel UNZR fixtures)

- [ ] **Step 1: Read `gen_anchor_a_fixture.rs` for the v16 generation pattern.**

- [ ] **Step 2: Implement `gen_v17_fixture.rs` as a near-copy with v17 hooks: emit the 197-B blob, hash the v17 nullifier with the domain tag, write to `crates/p7s/fixtures/v17/`.**

- [ ] **Step 3: Run the generator.**

```bash
cargo run -p p7s --bin gen_v17_fixture
```

- [ ] **Step 4: Add a KAT test that re-derives the fixture's nullifier from `(tax_id, client_context)` and asserts equality with the fixture-stored value.**

- [ ] **Step 5: Run KAT.** Expect PASS.

- [ ] **Step 6: Commit (include fixtures).**

```bash
git add crates/p7s/src/bin/gen_v17_fixture.rs crates/p7s/fixtures/v17/
git commit -m "feat(circuits): 5a Task 4 — v17 KAT fixtures + generator"
```

### Task 5: Build the v17 in-circuit proof (Longfellow circuit DSL)

**Files:**
- Modify: `crates/longfellow/src/p7s_zk/` (the Noir-style circuit modules)

This is the load-bearing task. Phase 0 recon must surface the exact file structure; the worker will write granular sub-tasks themselves when they reach this point. The outline is:

- [ ] **Step 1: Duplicate the v16 circuit definition as `v17.rs` (or extend the existing module with a v17 variant).**

- [ ] **Step 2: Add `client_context` as a public input.**

- [ ] **Step 3: Modify the `enroll_nullifier` derivation gate to take `(tag, tax_id_bytes, client_context)` instead of `(tag, tax_id_bytes)`.**

- [ ] **Step 4: Regenerate the circuit asset (zstd-compressed binary). The command lives in Phase 0 recon.**

- [ ] **Step 5: Update the asset path constants in `apps/api/src/verifier.rs` to load the v17 asset (or add a sibling v17 path, depending on how `rust-core` wants it).** Coordinate with `rust-core` via the orchestrator.

- [ ] **Step 6: Run the v17 circuit's smoke gate: prove the v17 KAT fixture against the v17 circuit, verify, assert success.**

- [ ] **Step 7: Run the full longfellow test suite. Expect no v16 regressions.**

```bash
cargo test -p longfellow
```

- [ ] **Step 8: Commit.**

### Task 6: Delete the 3a privacy circuit + privacy blob code

**Files:**
- Identify in Phase 0 recon — likely under `crates/longfellow/src/p7s_zk/` with `privacy` in the name

- [ ] **Step 1: Locate all 3a privacy-mode-only code.**

- [ ] **Step 2: Delete it.**

- [ ] **Step 3: Run the full longfellow test suite. Expect any privacy-only tests to be gone (and acknowledged via deletion, not skip).**

- [ ] **Step 4: Commit.**

```bash
git add <paths>
git commit -m "refactor(circuits): 5a Task 6 — delete 3a privacy circuit (never shipped)"
```

---

## Test gates before claiming `DONE` to orchestrator

- `cargo test -p longfellow` — green
- `cargo test -p p7s` — green
- `cargo test --workspace` — green (no cross-crate regression)
- The v17 KAT fixture proves and verifies end-to-end via the regenerated asset
- v16 KAT fixtures still prove and verify (until `rust-core` removes v16 in its own stream)

---

## Coordination points (orchestrator hands these off)

- **Task 2 step 2:** asks PO via orchestrator for the v17 domain tag bytes.
- **Task 5 step 5:** coordinates with `rust-core` on the v17 asset path constants — orchestrator decides whether v17 replaces v16's path immediately or sits alongside until cut-over.

---

## Out of scope

- Anything in `apps/api/` outside the `verifier.rs` asset-path constant (that's `rust-core`'s).
- Anything in `apps/web/` (that's `web`'s).
- Database migration (that's `rust-core`'s).
- Browser e2e (that's `integrate`'s).
- 3a spec status-line update (that's the orchestrator's).
