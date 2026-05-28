# `circuits` v2 Plan — Longfellow v17 (tax_id_commitment output) + Deletions

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development.

**Goal:** Revise the existing v16 Longfellow circuit to emit `tax_id_commitment` (the FHE-compatible commitment to `H(tax_id)`) as a public output instead of the per-RP `enroll_nullifier` that 5a proposed. Keep `client_context` as a public input (anti-grinding). Delete the 3a privacy circuit and the v18/v19 adult circuits in the same cut-over.

**Architecture:** v17 reuses every QES-validation invariant from v16 (chain, ECDSA-P-256-SHA-256 signature, ETSI prefix on serialNumber, CMS structure, freshness binding). The only output change is the final public-output assertion: instead of computing `enroll_nullifier = H(tag || tax_id || client_context)`, the circuit asserts `tax_id_commitment = hash_to_curve("siwq-tax-id-v2" || tax_id_bytes)` against a public input. Total blob shrinks from 5a's planned 197 B to 165 B — same as v16.

**Tech Stack:** C++ (the actual circuit lives in `vendor/longfellow-zk/lib/circuits/p7s/p7s_zk.cc` per Phase 0 recon — NOT Rust), `crates/circuit-tool` (needs cmake + C++17), Rust wrappers in `crates/longfellow/src/p7s_zk/` and `crates/p7s/`.

---

## Spec + recon references

- v2 spec §"The Longfellow circuit — v17 (revised from 5a)"
- `docs/superpowers/recon/2026-05-28-circuits-recon.md` — Phase 0 output. Particularly §3 (Rust wrappers), §7 (file-by-file edit map), §12 (deletion scope).

---

## Open questions still in flight (orchestrator must answer before Task 2)

From circuits' Phase 0 recon §1-§4:

- **Q1: `tax_id_commitment` construction.** The v2 spec says `hash_to_curve("siwq-tax-id-v2" || tax_id_bytes)` onto the FHE plaintext ring. The exact hash-to-curve construction depends on Enclave/`e3-trbfv`'s BFV parameter choice. **`fhe-ops` Phase 0 recon §3** identifies the FHE library; the exact construction comes from cross-referencing Enclave's "encoding a commitment for FHE input" example. **Block on:** orchestrator confirms construction with `fhe-ops` before Task 2 begins.
- **Q2: 165 B blob field order.** v2 spec §"Public blob layout" says `4 schema | 32 context_hash | 32 nonce | 65 issuer_pk | 32 tax_id_commitment`. Confirm.
- **Q3: v17 asset in place vs sibling path.** v2 says "single asset; v16, v18, v19, 3a-privacy all deleted." So overwrite `crates/longfellow/circuits/p7s_circuit.bin.zst` with the v17 asset. Confirm with `rust-core` that the verifier-side loader expects this path.
- **Q4: 2-SHA-block preimage acceptable?** v2 no longer fold `client_context` into the nullifier (no nullifier exists). The 2-block concern from Phase 0 recon §3 dissolves. Confirmed.

---

## Tasks

### Task 1: Delete 3a privacy + v18/v19 adult circuit code

**Files (locations per Phase 0 recon §9 + §12):**
- `crates/longfellow/src/p7s_zk/privacy.rs` (delete)
- `crates/longfellow/src/p7s_zk/adult.rs` (delete — 3b regular+adult)
- `crates/longfellow/src/p7s_zk/privacy_adult.rs` (delete — 3b privacy+adult)
- `vendor/longfellow-zk/lib/circuits/p7s/`: corresponding C++ source files (delete)
- All KAT fixture files for privacy / adult / privacy+adult (delete)

- [ ] **Step 1: List every file containing the substring `privacy` or `adult` under `crates/longfellow/`, `crates/p7s/`, and `vendor/longfellow-zk/lib/circuits/p7s/`.** Cross-check against Phase 0 recon §12.

- [ ] **Step 2: Delete each file via `git rm`. Don't move, don't archive — delete.**

- [ ] **Step 3: Update module declarations (`crates/longfellow/src/p7s_zk/mod.rs`, `crates/p7s/src/lib.rs`) to remove `pub mod privacy`, `pub mod adult`, etc.**

- [ ] **Step 4: Run `cargo build --workspace`.** Expect compile errors in any consumer of the deleted modules — these consumers are the privacy/adult tests and the `(mode, adulthood)` dispatcher, which `rust-core` will collapse separately. For now, the circuit-side build should be clean.

- [ ] **Step 5: Commit.**

```bash
git add -A crates/longfellow crates/p7s vendor/longfellow-zk
git status   # verify only deletions + the module declaration edits — no -A surprises
git commit -m "refactor(circuits): v2 Task 1 — delete 3a privacy + v18/v19 adult circuits"
```

(`-A` is acceptable here because the entire purpose is bulk deletion of a known file set; verify via `git status` before committing.)

### Task 2: Modify the C++ circuit — replace enroll_nullifier with tax_id_commitment

**Files:**
- Modify: `vendor/longfellow-zk/lib/circuits/p7s/p7s_zk.cc` (the actual circuit DSL)
- Possibly: `vendor/longfellow-zk/lib/circuits/p7s/p7s_witness.cc` (witness assembly)

- [ ] **Step 1: Locate the v16 nullifier-derivation gate** in `p7s_zk.cc` (Phase 0 recon cites it but the exact line will have shifted after Task 1 deletions; re-find).

- [ ] **Step 2: Replace the nullifier-emit assertion with a `tax_id_commitment`-emit assertion.** The new gate computes `H_to_curve("siwq-tax-id-v2" || tax_id_bytes)` and asserts equality with a public-output field.

- [ ] **Step 3: Remove the v17-domain-tag work from the spec — there's no nullifier to tag.** The `client_context` public input stays (binds via the IdP-side equality check at `/authorize/verify`, unchanged from 5a).

- [ ] **Step 4: Regenerate the circuit asset:**

```bash
cd vendor/longfellow-zk
mkdir -p build && cd build && cmake .. && make p7s_dump
./p7s_dump > ../../../crates/longfellow/circuits/p7s_circuit.bin
zstd -19 ../../../crates/longfellow/circuits/p7s_circuit.bin -o ../../../crates/longfellow/circuits/p7s_circuit.bin.zst
```

(Exact command depends on circuit-tool's CLI; adjust per the existing build pattern.)

- [ ] **Step 5: Commit the C++ source + the new asset.**

### Task 3: Rust verifier wrapper — accept tax_id_commitment

**Files:**
- Modify: `crates/longfellow/src/p7s_zk/parser.rs` (blob layout parsing)
- Modify: `crates/longfellow/src/p7s_zk/verifier.rs` (or equivalent — Phase 0 recon will have the exact file)
- Modify: `crates/p7s/src/blob.rs` (the `PublicBlob` type)

- [ ] **Step 1: Update `PublicBlob` to swap the `enroll_nullifier: [u8; 32]` field for `tax_id_commitment: [u8; 32]`.**

- [ ] **Step 2: Update the layout constants — total 165 B (4+32+32+65+32).**

- [ ] **Step 3: Update the schema version to 17. Make sure the parser explicitly rejects schema != 17 (Phase 0 recon noted 3a's never-shipped privacy blob also used 17; that code path is deleted in Task 1).**

- [ ] **Step 4: Write a failing test for the new layout.**

```rust
#[test]
fn v17_blob_carries_tax_id_commitment() {
    let mut blob = vec![0u8; 165];
    blob[0..4].copy_from_slice(&17u32.to_le_bytes());
    blob[101..133].copy_from_slice(&[0xCC; 32]);  // tax_id_commitment slot
    let parsed = PublicBlob::from_bytes(&blob).expect("parses");
    assert_eq!(parsed.schema, 17);
    assert_eq!(parsed.tax_id_commitment, [0xCC; 32]);
}
```

- [ ] **Step 5: Implement; run; expect pass.**

- [ ] **Step 6: Commit.**

### Task 4: Witness assembly — emit tax_id_commitment on the host side

**Files:**
- Modify: `crates/p7s/src/witness.rs` — host-side witness assembly

- [ ] **Step 1: Find the v16 host-side nullifier-emit code (the part that hands the witness to the circuit).**

- [ ] **Step 2: Replace with `tax_id_commitment` assembly.** The construction matches the in-circuit assertion: `hash_to_curve("siwq-tax-id-v2" || tax_id_bytes)`. Off-circuit Rust impl uses whatever hash-to-curve crate Enclave provides (cross-reference `fhe-ops` recon for the exact crate).

- [ ] **Step 3: Add a host-side test:** same `tax_id`, run twice → same commitment. Different `tax_id` → different commitment.

- [ ] **Step 4: Commit.**

### Task 5: Regenerate v17 KAT fixtures

**Files:**
- Create: `crates/p7s/src/bin/gen_v17_fixture.rs` (sibling to existing `gen_anchor_a_fixture.rs`)
- Modify: `crates/p7s/fixtures/` — replace existing fixtures with v17 versions

- [ ] **Step 1: Adapt the existing fixture generator to produce v17 blobs (tax_id_commitment instead of enroll_nullifier).**

- [ ] **Step 2: Regenerate fixtures.**

- [ ] **Step 3: Update KAT tests to load v17 fixtures and verify the tax_id_commitment field.**

- [ ] **Step 4: Commit.**

### Task 6: Full circuit smoke gate

- [ ] **Step 1: Run `cargo test --workspace` — expect all v16/v18/v19/3a-privacy tests gone (deleted in Task 1), all v17 tests green.**

- [ ] **Step 2: Run the joint smoke gate:** prove a v17 KAT against the regenerated asset; verify. Expect success.

- [ ] **Step 3: Run `cargo clippy --workspace --all-targets -- -D warnings`.** Expect green.

- [ ] **Step 4: Commit.**

---

## Test gates before reporting `DONE`

- `cargo test --workspace` — green (no 3a/3b/v18/v19 regressions because those are deleted)
- `cargo clippy --workspace --all-targets -- -D warnings` — green
- v17 KAT fixture proves and verifies against the regenerated asset
- `rust-core` confirms the new `PublicBlob` type compiles in their crate (Task 3 coordination)
- `web` confirms the WASM-bindgen surface compiles with the new field (Task 4 coordination)

---

## Coordination

- **`fhe-ops`:** confirms the `hash_to_curve` construction (which curve, which library) before Task 2 starts. Block until confirmed.
- **`rust-core`:** consumes the new `PublicBlob` type; coordinate field name + type to avoid churn.
- **`web`:** consumes the v17 asset + the wasm-bindgen-exported witness function; coordinate the JS-side signature.

---

## Out of scope

- 3a/3b/v18/v19 deletions in the OIDC layer (that's `rust-core`).
- 3a/3b mode UI (that's `web` + `rust-core`).
- The committee-side FHE program (that's `fhe-ops`).
- Anything outside `crates/longfellow/`, `crates/p7s/`, and `vendor/longfellow-zk/lib/circuits/p7s/`.
