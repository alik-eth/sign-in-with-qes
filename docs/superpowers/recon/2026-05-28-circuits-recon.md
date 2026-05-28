# `circuits` Phase 0 Recon — v16 → v17 ("private-by-default")

- **Date:** 2026-05-28
- **Agent:** `circuits`
- **Branch:** `main` @ `8b913b12` (clean)
- **Scope:** read-only inventory of `crates/longfellow/src/p7s_zk/`,
  `crates/p7s/src/`, `crates/circuit-tool/`, and the API-side consumers
  needed for the v17 wire change.
- **Output type:** recon doc only. No production code touched.

## 1. v16 public-input list (the public blob — 165 B)

Authoritative parser:
`crates/longfellow/src/p7s_zk/parser.rs:470-517` — `parse_public_blob`.
Authoritative struct:
`crates/longfellow/src/p7s_zk/public_inputs.rs:11-28` — `ParsedPublic`.
Length constant: `crates/p7s/src/blob.rs:56` — `PUBLIC_BLOB_LEN = 165`.

Byte layout — `4 schema | 32 context_hash | 32 nonce | 32 enroll_nullifier
| 65 issuer_pk` = **165 B confirmed**, NOT 169. The spec's
recon-checklist line (`4+32+32+65+32 = 165`) is correct in total but its
field order is wrong: nonce precedes enroll_nullifier which precedes
issuer_pk (the spec text in `2026-05-28-5a-plan-circuits.md:30` lists
`+65+32` in the wrong order; the parser at `parser.rs:485-499` and the
serializer at `blob.rs:396-407` both confirm
`schema | context_hash | nonce | enroll_nullifier | issuer_pk`). The 169 B
number that appears in the spec's `4+32+32+65+32` mnemonic and shows up
in plan §"Phase 0 deliverable" is **not** the v16 blob length — it is the
v18 (regular+adult) blob length (`crates/longfellow/src/p7s_zk/adult.rs:115`,
`const _: () = assert!(PUBLIC_BLOB_LEN_ADULT == 169)`). No discrepancy
inside the v16 code; only the plan text needs a note.

In-circuit public-input wire region:
`crates/longfellow/src/p7s_zk/layout.rs:209-256` — `SplitHashStatement`
and `split_hash_statement`. Wire layout (778 wires total):
```
[0]               = const 1                       (1 wire)
[1     .. 257)    = context_hash                 (256 wires, push_target BE)
[257   .. 513)    = nonce_bytes                  (256 wires, 32 × v8 LSB-first)
[513   .. 769)    = enroll_nullifier             (256 wires, push_target BE)
[769   .. 778)    = MAC region (8 macs + av)     (9 wires)
```
Pre-MAC = 769 (`HASH_PUB_PRE_MAC`, `layout.rs:147-150`); total = 778
(`HASH_PUB_TOTAL`, `layout.rs:165`; `static_assert(kHashPubTotal == 778)`
at `layout.rs:500`).

Sig-circuit public inputs (1155 wires):
`layout.rs:257-272` — const 1 + `root_pk_x` + `root_pk_y` + 1152 MAC bits.
`SIG_PUB_TOTAL == 1155`, `layout.rs:185` + assert at `layout.rs:510`.
**Unchanged by v17.**

## 2. v16 private-witness list (the witness blob — 4912 B)

Authoritative parser: `parser.rs:136-466` — `parse_witness_blob` /
`parse_witness_blob_with_version`.
Authoritative struct: `crates/longfellow/src/p7s_zk/witness.rs:11-85` —
`ParsedWitness`.
Length constant: `crates/p7s/src/blob.rs:52` — `WITNESS_BLOB_LEN = 4912`.
Sum-check at `crates/p7s/src/blob.rs:556-575`.

Fields, in wire order:
| Field | Bytes | Source |
|---|---|---|
| `version` (schema=16) | 4 | parser.rs:155 |
| `context_len` | 4 | parser.rs:164 |
| `context` (zero-pad to 32) | 32 | parser.rs:172, layout.rs:38 |
| `signed_content_len` | 4 | parser.rs:174 |
| `signed_content` (pad 1024) | 1024 | parser.rs:184, layout.rs:34 |
| `json_nonce_offset` | 4 | parser.rs:191 |
| `nonce_hex` | 64 | parser.rs:195, layout.rs:50 |
| `json_context_offset` | 4 | parser.rs:197 |
| `json_declaration_offset` | 4 | parser.rs:202 |
| `message_digest` | 32 | parser.rs:213, layout.rs:55 |
| `cert_tbs_len` | 4 | parser.rs:218 |
| `cert_tbs_spki_offset` | 4 | parser.rs:231 |
| `cert_tbs` (pad 2048) | 2048 | parser.rs:237, layout.rs:63 |
| `cert_sig_r` | 32 | parser.rs:253 |
| `cert_sig_s` | 32 | parser.rs:254 |
| `signed_attrs_len` | 4 | parser.rs:257 |
| `signed_attrs_md_offset` | 4 | parser.rs:266 |
| `signed_attrs` (pad 1536) | 1536 | parser.rs:276, layout.rs:71 |
| `content_sig_r` | 32 | parser.rs:298 |
| `content_sig_s` | 32 | parser.rs:300 |
| `subject_sn_offset_in_tbs` | 4 | parser.rs:305 |
| `subject_dn_start_offset_in_tbs` | 4 | parser.rs:316 |

Total: `4+4+32+4+1024+4+64+4+4+32+4+4+2048+32+32+4+4+1536+32+32+4+4 = 4912 ✓`

The hash-circuit private region appended after the public inputs is
constructed by `append_hash_private_region` at
`crates/longfellow/src/p7s_zk/witness_fill.rs:96-226`. The sig-circuit
private region is built by `append_sig_private_region` at
`witness_fill.rs:246-299`.

## 3. Nullifier-hash derivation — exact location

### Host side (Rust)

`crates/p7s/src/outputs.rs:13-30` — `enroll_nullifier_v13`. Constants at
`outputs.rs:13-14`:

```rust
const DS_TAG_ENROLL_NULLIFIER: u8 = 0x02;
const ENROLL_DOMAIN_SEP: &[u8; 16] = b"zk-eidas-enroll!";

pub fn enroll_nullifier_v13(stable_id: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([DS_TAG_ENROLL_NULLIFIER]);
    h.update(stable_id);
    h.update(ENROLL_DOMAIN_SEP);
    h.finalize().into()
}
```

Called from the blob serializer at `crates/p7s/src/blob.rs:395`:
`let enroll_nullifier = outputs::enroll_nullifier_v13(stable_id);`

### Prover SHA-witness builder (Rust, mirrors C++ in-circuit gate)

`crates/longfellow/src/p7s_zk/preimages.rs:21-75` — constants and
`build_enroll_nullifier_sha_witness`. Same `0x02` tag, same
`zk-eidas-enroll!` separator, same one-SHA-block preimage. Called from
`witness_fill.rs:204-214` inside `append_hash_private_region` (gated on
`derive_enroll_nullifier: bool` — `true` for v16/v18, `false` for v17
3a-privacy/v19).

### In-circuit gate (C++, the actual ZK constraint)

`vendor/longfellow-zk/lib/circuits/p7s/p7s_zk.cc:718` — `auto
enroll_nullifier_target = lc.template vinput<256>();` (invariant 12
public-output declaration). The SHA preimage assembly + assertion runs at
`p7s_zk.cc:879-895` and `p7s_zk.cc:1186-1200`. C++ constants pinned at
`p7s_hash.h:160-167` (`kDsTagEnrollNullifier = 0x02`, `kEnrollDomainSep =
"zk-eidas-enroll!"`). **The v17 in-circuit change must be made here in
C++ and re-dumped via `circuit-tool` — the Rust side only mirrors.**

## 4. v16 public blob byte count

**165 bytes**, confirmed three ways:
1. `crates/p7s/src/blob.rs:56` — `pub const PUBLIC_BLOB_LEN: usize = 165;`
2. Length compute in test at `blob.rs:573` —
   `4 + 32 + NONCE_BYTES + 32 + 65 = 165`.
3. Disk size of golden fixture
   `crates/longfellow/tests/fixtures/p7s/blobs/testanchor_a_public.bin` =
   **165 B** (file system size, verified).

The spec's v17 target is 197 B = 165 + 32 (the new `client_context`
field). Spec layout:
`4 schema | 32 context_hash | 32 nonce | 65 issuer_pk | 32 client_context
| 32 enroll_nullifier` (spec line 95).

**Issue for orchestrator:** the spec moves `issuer_pk` ahead of
`enroll_nullifier` in v17 (it was after in v16). Two readings are
possible: (a) the spec is normative and the v17 parser must use the
new field order, requiring the host serializer in `crates/p7s/src/blob.rs`
to be rewritten — not just append `client_context`; or (b) the spec text
is illustrative and we keep v16 order, just inserting `client_context`
between `enroll_nullifier` and `issuer_pk` (least-churn). **Recommend (a)
— do exactly what the spec says** so the v17 wire is the canonical CRISP
v2 interface (5a spec §"CRISP v2 composition" treats the 197-byte blob
as the durable contract). Flag this for PO.

## 5. Committed circuit-asset path + regeneration command

**Asset (regular, v16):** `crates/longfellow/circuits/p7s_circuit.bin.zst`
(393920 B compressed; see `crates/longfellow/src/circuit_data.rs:40`,
`include_bytes!("../circuits/p7s_circuit.bin.zst")`).

Sibling assets that exist today:
- `crates/longfellow/circuits/p7s_circuit_privacy.bin.zst` (3a)
- `crates/longfellow/circuits/p7s_circuit_adult.bin.zst` (3b regular+adult)
- `crates/longfellow/circuits/p7s_circuit_privacy_adult.bin.zst` (3b privacy+adult)

**Regeneration command** (from `crates/circuit-tool/src/main.rs:1-130`):
```bash
cargo run -p circuit-tool --features smoke-test -- --in-place
# add --privacy / --adult / both for other variants
# add --no-verify to skip the prove+verify smoke gate (faster, unsafe)
```
The crate is excluded from the workspace `default-members`
(`crates/circuit-tool/src/main.rs:13-16`) because it builds C++ via
cmake. It calls extern-`C` `p7s_dump_circuits` in
`vendor/longfellow-zk/` over FFI (`crates/circuit-tool/src/dump.rs`),
runs an optional smoke-test (`crates/circuit-tool/src/smoke.rs`), and
zstd-encodes the output at level 19. The C++ side at
`vendor/longfellow-zk/lib/circuits/p7s/p7s_zk.cc` is where the v17
invariant-12 change physically lives — circuit-tool only ships the
result. **There is no Rust-side circuit DSL — the spec's
"Noir-style circuit DSL embedded in Longfellow" wording in plan §Tech
stack is inaccurate; the circuit IS C++.**

For v17 the plan would be either:
- (a) replace `p7s_circuit.bin.zst` in place (then v16 is gone — matches
  spec §"The circuit — v17": "A new circuit asset replaces v16 outright.
  There is no second asset; v16 itself is deprecated."), or
- (b) add `p7s_circuit_v17.bin.zst` alongside v16 for a grace window
  (more code, but allows side-by-side testing).

Spec is explicit: **(a) replace in place**, so the existing path
`p7s_circuit.bin.zst` is reused and the consumer `apps/api/src/verifier.rs:32-35`
needs no path edit — only the schema-version constant changes from 16→17.

## 6. KAT fixture format + generator

**Fixtures:**
- `crates/p7s/fixtures/testanchor-a-binding.qkb.p7s` — synthetic source
  CMS (CAdES-BES) document; produces a 2-cert chain (signer + root)
  under the `TestAnchorA` synthetic issuer.
- `crates/longfellow/tests/fixtures/p7s/blobs/testanchor_a_witness.bin`
  — 4912 B v16 golden witness blob.
- `crates/longfellow/tests/fixtures/p7s/blobs/testanchor_a_public.bin` —
  165 B v16 golden public blob.
- `crates/longfellow/tests/fixtures/p7s/blobs/testanchor_a_proof.bin` —
  ~1 MB sample proof (NOT byte-deterministic — Ligero blinding; carried
  for downstream verifier tests only).

**Generator** of the source `.qkb.p7s`:
`crates/p7s/src/bin/gen_anchor_a_fixture.rs:1-100+`. Deterministic CMS
build from seeds; emits the source p7s + the root DER + the two adult
variants (`testanchor-unzr-adult.qkb.p7s`, `testanchor-unzr-minor.qkb.p7s`).
Run with: `cargo run -p p7s --bin gen_anchor_a_fixture`.

**Generator** of the golden `.bin` blob files:
`crates/longfellow/tests/p7s_v16_blob_kat.rs:56-76` —
`#[ignore] fn regenerate_golden_blobs()` test. Drives
`p7s::build_witness(SOURCE_P7S, CONTEXT)` → `p7s::to_v16_blobs(witness)`
→ writes `testanchor_a_{witness,public,proof}.bin`. Pinned input:
`CONTEXT = b"0x"`. Run with:
```bash
cargo test -p longfellow --release --test p7s_v16_blob_kat \
    -- --ignored regenerate_golden_blobs
```

**Privacy counterpart** (the v17-of-3a, NOT 5a): same pattern at
`crates/longfellow/tests/p7s_privacy_blob_kat.rs:56-73` →
`p7s::to_v17_privacy_blobs` → 133 B public blob. This file is in the
delete list (§9).

**Subject-serial KAT generator:**
`crates/p7s/src/bin/gen_subject_serial_kat.rs` — sweeps fixtures and
writes `crates/p7s/fixtures/kat-subject-serial.json`.

## 7. v16 → v17 diff inventory (file:line edit map)

> **Convention:** *modify* = file already exists, needs surgical changes;
> *add* = new file; *delete* = removed entirely (covered separately in §9).

### A. Schema constants

- **modify** `crates/longfellow/src/p7s_zk/layout.rs:18` —
  `BLOB_SCHEMA_VERSION: u32 = 16` → `17`. (Replaces v16; per spec
  there is no parallel constant.)
- **modify** `crates/longfellow/src/p7s_zk/prover.rs:52` —
  `TRANSCRIPT_SEED = b"p7s-16-hash"` → `b"p7s-17-hash"`. Also update the
  assertion at `prover.rs:422-423`. **Collision risk** with 3a's
  existing `b"p7s-17-hash"` at `crates/longfellow/src/p7s_zk/privacy.rs:62`
  — but `privacy.rs` is being deleted (§9), so no live collision.
- **modify** `crates/longfellow/src/p7s_zk/verifier.rs:28-34` —
  same `TRANSCRIPT_SEED` bump (line 34 holds a duplicate copy of the
  constant for verifier-only builds; both sites must change to the same
  byte string).
- **modify** `crates/p7s/src/blob.rs:33` — `BLOB_SCHEMA_VERSION: u32 = 16`
  → `17`.

### B. Public-blob byte layout (165 → 197 B)

- **modify** `crates/longfellow/src/p7s_zk/public_inputs.rs:13-28` —
  add `pub client_context: [u8; 32]` to `ParsedPublic`. Field order to
  match spec: insert between `nonce` and `enroll_nullifier`, OR after
  `issuer_pk` depending on the order question (§4, flagged for PO).
- **modify** `crates/longfellow/src/p7s_zk/parser.rs:470-517` —
  `parse_public_blob` reads one additional 32-byte field; total length
  165 → 197; reorder reads to match the chosen layout.
- **modify** `crates/p7s/src/blob.rs:53-56` — `PUBLIC_BLOB_LEN = 165` →
  `197`. Sum-check test at `blob.rs:556-575` adjusts to include
  client_context.
- **modify** `crates/p7s/src/blob.rs:321-416` — `to_v16_blobs`. Rename
  to `to_v17_blobs` (the function still exists as the only blob
  serializer; v16 is gone). Add a `client_context: [u8; 32]` parameter
  (sourced by the host from `SHA-256("siwq-client-v1" || client_id)`,
  which is the api-side `rust-core` stream's responsibility — circuit
  needs the parameter pass-through). Emit the new field into the public
  blob.

### C. Public-input wire count (778 → 786)

- **modify** `crates/longfellow/src/p7s_zk/layout.rs:147-150` — bump
  `HASH_PUB_PRE_MAC` from 769 to **1025** (`1 + 256 + 256 + 256 + 256`)
  to add a 256-wire `client_context` region.
- **modify** `crates/longfellow/src/p7s_zk/layout.rs:165` —
  `HASH_PUB_TOTAL = 778` → `1034` (1025 + 9 mac wires).
- **modify** `crates/longfellow/src/p7s_zk/layout.rs:188-189` —
  `HASH_MAC_INDEX = HASH_PUB_PRE_MAC` (automatic, but the
  `static_assert(kHashPubTotal == 778)` test at `layout.rs:500` must be
  updated to the new constant).
- **modify** `crates/longfellow/src/p7s_zk/layout.rs:221-228` —
  `SplitHashStatement` adds `pub client_context: &'a mut [Field2_128; 256]`
  field; insertion point depends on the spec's wire order. Recommended
  order following the spec's blob order
  `context_hash | nonce | issuer_pk-in-circuit? | client_context |
  enroll_nullifier`: actually `issuer_pk` lives on the SIG circuit, not
  the hash circuit, so in the HASH circuit the natural order is
  `const | context_hash | nonce | client_context | enroll_nullifier |
  MAC`. Confirm with crypto-dev.
- **modify** `crates/longfellow/src/p7s_zk/layout.rs:234-255` —
  `split_hash_statement` segments the slice; add the `client_context`
  slice.
- **modify** `crates/longfellow/src/p7s_zk/layout.rs:307-312` —
  `fill_hash_public_pre_mac` writes `client_context` via
  `push_target_be` (32-byte SHA-output shape, big-endian per existing
  `context_hash` style).

### D. Nullifier derivation — invariant 12.b host driver

- **modify** `crates/p7s/src/outputs.rs:13-30` — rename
  `enroll_nullifier_v13` (keep as compat shim if needed) and add a
  v17 derivation:
  ```rust
  pub const V17_NULLIFIER_DOMAIN_TAG: &[u8] = b"<bytes-from-PO>";

  pub fn enroll_nullifier_v17(
      stable_id: &[u8],
      client_context: &[u8; 32],
  ) -> [u8; 32] {
      let mut h = Sha256::new();
      h.update(V17_NULLIFIER_DOMAIN_TAG);
      h.update(stable_id);
      h.update(client_context);
      h.finalize().into()
  }
  ```
  Spec leaves the exact preimage byte order open ("hash(tax_id_bytes ||
  client_context)" in §"Modified invariant 12.b"; the v17 tag prefix is
  also unspecified). Defer to PO via orchestrator. Note: the
  existing v16 derivation uses *suffix* domain sep (`0x02 || stable_id
  || ENROLL_DOMAIN_SEP`), not prefix. Recommend the v17 keeps prefix
  domain-sep for clean linearity:
  `SHA-256(V17_TAG || stable_id || client_context)`.

- **modify** `crates/p7s/src/blob.rs:395` — call site of
  `enroll_nullifier_v13` — switch to `enroll_nullifier_v17(stable_id,
  &client_context)`.

### E. Nullifier derivation — invariant 12.b SHA-witness builder

- **modify** `crates/longfellow/src/p7s_zk/preimages.rs:21-75` —
  rename `DS_TAG_ENROLL_NULLIFIER` / `ENROLL_DOMAIN_SEP` to v17 names
  (or add v17 siblings), update `build_enroll_nullifier_sha_witness`
  signature to take `client_context: &[u8; 32]` and reshape the
  preimage. Block-count changes: today's preimage is `1 + L + 16` =
  ≤ 54 bytes → 1 SHA block. Adding 32 bytes → `T + L + 32` (where T is
  v17 tag length). If T ≤ 13 and L ≤ 37 (current STABLE_ID_MAX_LEN)
  then total ≤ 82, still one block (SHA-256 blocks are 64 B raw, padded
  to 64+9, so 82 raw pushes us to 2 blocks). **This is a real wire-count
  impact** — `ENROLL_NULLIFIER_SHA_BLOCKS` at `preimages.rs:46` likely
  goes from 1 to 2. Confirm with crypto-dev once tag bytes are pinned.

- **modify** `crates/longfellow/src/p7s_zk/witness_fill.rs:204-214` —
  the `derive_enroll_nullifier` branch inside `append_hash_private_region`
  must now accept and bind the `client_context` bytes; signature change
  (the bool becomes either-or-context). Simplification opportunity:
  with 3a deleted (§9), the bool parameter at
  `witness_fill.rs:100` (`derive_enroll_nullifier: bool`) is always
  `true` and can be dropped.

### F. In-circuit C++ (out of Rust scope, but required for asset regen)

- **modify** `vendor/longfellow-zk/lib/circuits/p7s/p7s_zk.cc`
  (~line 470-562 ABI section, ~line 718 `enroll_nullifier_target`
  vinput, ~line 879-895 enroll_nullifier_input declarations, and the
  invariant-12 hash-gate at ~line 1186-1200). Add the `client_context`
  v256 public input; rebuild the invariant-12 preimage to include the
  v17 tag and the `client_context` bytes; bump
  `kBlobSchemaVersion` from 16 to 17. This is the **load-bearing
  change** — the Rust mirror does not work without it.
- After C++ edit: `cargo run -p circuit-tool --features smoke-test --
  --in-place` to regenerate `crates/longfellow/circuits/p7s_circuit.bin.zst`.

### G. API/web consumers (boundary; coordinated with `rust-core` + `web`)

- **modify** `apps/api/src/verifier.rs:32-35` — keep the path
  `crates/longfellow/circuits/p7s_circuit.bin.zst` (spec keeps the
  name). No edit unless we choose path-rename.
- **modify** `apps/api/src/public_blob.rs:66-95` — the v16 parser
  (`parse`) needs the `client_context` field added; signature changes.
  `rust-core`'s area but `circuits` calls out the shape change.
- **modify** `crates/longfellow/src/js_api.rs` — `p7s_prove`'s JS entry
  needs to accept the new public input or compute it on the JS side
  (`SHA-256("siwq-client-v1" || client_id)`). `web` stream territory but
  flagged.

### H. Tests / KATs

- **modify** `crates/longfellow/tests/p7s_v16_blob_kat.rs` — golden
  blob lengths change (165 → 197). The fixture regen path runs to
  refresh the byte-pinned KATs.
- **regenerate** `crates/longfellow/tests/fixtures/p7s/blobs/testanchor_a_witness.bin`
  and `..._public.bin` (197 B now) via the existing
  `#[ignore] regenerate_golden_blobs` test.
- **add** a v17-specific KAT (per plan §Task 4) — `tests/p7s_v17_blob_kat.rs`
  binding `(stable_id, client_context) → enroll_nullifier`.
- **modify** `crates/longfellow/tests/p7s_zk_round_trip.rs`,
  `p7s_zk_parser.rs`, `p7s_zk_circuit_decode.rs` — pre-MAC / total wire
  counts shift; assertion lines need updating.

## 8. v17 ABI summary (proposed, for orchestrator confirmation)

| Constant | v16 | v17 |
|---|---|---|
| `BLOB_SCHEMA_VERSION` | 16 | 17 |
| `TRANSCRIPT_SEED` | `b"p7s-16-hash"` | `b"p7s-17-hash"` (clash with 3a delete-target — fine after deletion) |
| Public blob bytes | 165 | 197 |
| Witness blob bytes | 4912 | 4912 (unchanged — `client_context` is a public input only, not in the private witness; spec confirms this in §"The circuit — v17") |
| `HASH_PUB_PRE_MAC` | 769 | 1025 |
| `HASH_PUB_TOTAL` | 778 | 1034 |
| `HASH_MAC_INDEX` | 769 | 1025 |
| `SIG_PUB_TOTAL` | 1155 | 1155 (sig circuit untouched) |
| Nullifier preimage | `0x02 \|\| stable_id \|\| "zk-eidas-enroll!"` | `V17_TAG \|\| stable_id \|\| client_context` (exact bytes TBD by PO) |
| `ENROLL_NULLIFIER_SHA_BLOCKS` | 1 | 1 or 2 (depends on T) — confirm |

## 9. 3a privacy code to delete in Phase 2

Per spec §"Reuse and structure": "the mode branch from 3a is deleted",
and §"Follow-ups": "the 3a plan + privacy circuit code are deleted (never
shipped)". All four 3a privacy files plus all 3b *privacy+adult* files
(spec drops the privacy-mode column entirely, so the privacy+adult
variant — schema 19 — is no longer reachable) and their KATs.

### Hard delete (file-level)

- `crates/longfellow/src/p7s_zk/privacy.rs` (668 lines) — the entire 3a
  privacy module.
- `crates/longfellow/circuits/p7s_circuit_privacy.bin.zst` — committed
  3a asset.
- `crates/longfellow/circuits/p7s_circuit_privacy_adult.bin.zst` —
  committed 3b privacy+adult asset.
- `crates/longfellow/tests/p7s_privacy_blob_kat.rs` — 3a KAT.
- `crates/longfellow/tests/fixtures/p7s/blobs/testanchor_a_privacy_public.bin`
  (133 B golden).
- `crates/longfellow/tests/fixtures/p7s/blobs/testanchor_a_privacy_witness.bin`
  (4912 B golden).
- `apps/api/tests/privacy_flow.rs` — 3a integration test.

### Partial removal (surgical edits in shared files)

- `crates/longfellow/src/p7s_zk/mod.rs:42-43` — `pub mod privacy;` line
  goes.
- `crates/longfellow/src/p7s_zk/parser.rs:146-148, 395-396, 410-433` —
  the `BLOB_SCHEMA_VERSION_PRIVACY_ADULT` branches in
  `parse_witness_blob_with_version` and the unzr-routing block. Schema
  17 is now v17 itself, so the version arg matching `17` MUST be
  preserved (now means v17, not privacy).
- `crates/longfellow/src/p7s_zk/layout.rs:27-29` —
  `BLOB_SCHEMA_VERSION_PRIVACY_ADULT` constant (schema 19) deleted.
- `crates/longfellow/src/p7s_zk/witness_fill.rs:100, 196-214` — the
  `derive_enroll_nullifier: bool` parameter that v17 always derives
  (always-true) can be removed.
- `crates/longfellow/src/circuit_data.rs:60-82` — privacy asset embed
  block (`P7S_CIRCUIT_PRIVACY_ZST` + `p7s_circuit_privacy_decompressed`)
  goes. Also lines 114-133 — privacy+adult equivalent.
- `crates/longfellow/src/p7s_zk/adult.rs` — keep the v18 (regular+adult)
  path (3b is "Independent and composable" per spec §Non-goals); but
  delete every v19 (privacy+adult) routine: `parse_public_blob_privacy_adult`,
  `verify_privacy_adult_with_verifier`,
  `verify_privacy_adult_with_circuit`, `derive_privacy_adult_params`,
  `BLOB_SCHEMA_VERSION_PRIVACY_ADULT` (already in layout.rs), the
  v19 prover, all v19 constants and the schema-19 branch in
  `prove_dual_circuit`. About 40-50% of the file.
- `crates/longfellow/src/js_api.rs` — `p7s_prove_privacy`,
  `p7s_prove_privacy_adult` and their result types.
- `crates/p7s/src/blob.rs:67-78, 95, 103, 111, 162-200, 215-300` —
  `BLOB_SCHEMA_VERSION_PRIVACY`, `WITNESS_BLOB_LEN_PRIVACY`,
  `PUBLIC_BLOB_LEN_PRIVACY`, `BLOB_SCHEMA_VERSION_PRIVACY_ADULT`,
  `WITNESS_BLOB_LEN_PRIVACY_ADULT`, `PUBLIC_BLOB_LEN_PRIVACY_ADULT`,
  `to_v17_privacy_blobs`, `to_v19_privacy_adult_blobs`. Re-purpose the
  number 17 as the new v17 schema; numbers 19 and `_PRIVACY*` constants
  are gone.
- `crates/p7s/src/lib.rs:19` — public re-exports trimmed.
- `apps/api/src/verifier.rs:20-22, 38-41, 50-53, 154-168, 174-247,
  262-268` — `PrivacyVerifier`, `PrivacyAdultVerifier`,
  `embedded_privacy_verifier`, `embedded_privacy_adult_verifier`, the
  privacy / privacy+adult circuit embeds.
- `apps/api/src/public_blob.rs:64-99, 148-175` —
  `parse_privacy`, `parse_privacy_adult`, `PrivacyPublicInputs`,
  `PrivacyAdultPublicInputs`.
- `apps/api/src/clients.rs:49-77, 100-128, 245-264` — `ClientMode`
  enum, `is_privacy`, the `mode` column, `DEV_RP_PRIVACY_CLIENT_ID`
  + display name. (Goes hand-in-hand with `rust-core`'s migration that
  drops the `relying_parties.mode` column.)
- `crates/circuit-tool/src/main.rs:32-101, 268-305` — `Variant::Privacy`,
  `Variant::PrivacyAdult` arms (label, dump_entry, asset_file_name,
  committed_asset_path, run() dispatch).
- `crates/circuit-tool/src/dump.rs:20-22, 44-46, 113-114, 130-134` —
  the `p7s_dump_privacy_circuits` and
  `p7s_dump_privacy_adult_circuits` extern decls + dispatchers.
- `crates/circuit-tool/src/smoke.rs` — `privacy_smoke_test` and
  `privacy_adult_smoke_test`.
- `crates/circuit-tool/Cargo.toml` — any features tied to privacy.

### Coordination note

The 3a `BLOB_SCHEMA_VERSION_PRIVACY = 17` collision with the
new v17 (= "private-by-default") schema number is **intentional and
clean** because 3a never shipped (per spec §Follow-ups). After
deletion, `17` means v17 unambiguously. No data migration is needed —
the spec's pre-launch posture (§Migration: truncate `accounts`,
`pairwise`, `consents`) handles user-side cut-over.

## 10. v17 domain-tag question for the orchestrator

The 5a spec §"The circuit — v17" line 88 says:

> "The domain-separation constant inside the hash also gets a v17 tag
> so v16 and v17 nullifiers for the same human at the same RP are *not*
> equal."

…but does **not** specify the byte string. v16 uses
`b"zk-eidas-enroll!"` (16 ASCII bytes; suffix-position;
`crates/p7s/src/outputs.rs:14`) plus the byte `0x02` prefix
domain-tag.

**Recommended v17 tag:** `b"zk-eidas-enroll-v17!"` (20 ASCII bytes),
suffix position kept the same so the preimage stays SHA-friendly
(`stable_id || client_context || TAG`). This stays under 64 raw bytes
preserving the 1-block SHA witness (16 + 32 + 20 = 68; **2 blocks** if
we keep `stable_id` at 16 bytes — borderline). Alternative: **prefix**
the tag for natural growth — `b"siwq-nullifier-v17"` (18 bytes,
matches the prover's TRANSCRIPT_SEED naming style).

**Block-count sensitivity:** the SHA preimage is `TAG || stable_id ||
client_context`; with `STABLE_ID_MAX_LEN = 37` and `client_context = 32`,
the preimage is `|TAG| + 37 + 32 = |TAG| + 69`. SHA-256 fits 64 - 9 = 55
raw bytes per block (block size 64, mandatory padding 9). 1-block max is
55 raw bytes; we exceed 55 *whenever the tag is non-empty*. So v17
preimage is always **2 SHA blocks**. This is a real cost (extra MAC plumbing,
extra witness wires) but unavoidable given the spec's
`hash(tax_id_bytes || client_context)` constraint.

**Blocking on PO answer:** circuit-tool C++ edit needs the exact bytes
to bake into `kEnrollDomainSep` (or a new `kV17NullifierTag`); the Rust
mirror at `crates/p7s/src/outputs.rs` + `preimages.rs` follows. Plan
§Task 2 step 2 explicitly defers this; Phase 0 confirms the deferral.

## 11. v16 layout invariants that must survive v17 unchanged

For PO confidence: spec §"The circuit — v17" promises invariant 12.a
(natural-person ETSI prefix), and "every other invariant unchanged".
Verifying from source these are touched only via the wire-count shifts
above:

- ETSI `[A-Z]{5}-` serialNumber prefix gate: `parser.rs:374-382` and
  in-circuit at the C++ side — **unchanged**.
- CMS / cert-chain ECDSA invariants: `ecdsa_witness.rs`,
  `witness_fill.rs:280-298` and the sig circuit — **unchanged**.
- Declaration phrase pin: `crates/p7s/src/lib.rs` `DECLARATION_PHRASE` +
  `invariants.rs:80-82` — **unchanged**.
- Freshness `nonce` mechanism: `parser.rs:489` (public input),
  `layout.rs:243` (256-wire region) — **unchanged**.
- Issuer pubkey carry: `public_inputs.rs:27`, parser.rs:499,
  `layout.rs:268-271` — **unchanged**.

## 12. Files-to-edit count for Phase 2

| Category | Count | Notes |
|---|---|---|
| modify (rust circuits + p7s) | 11 | layout.rs, parser.rs, public_inputs.rs, prover.rs, verifier.rs, witness_fill.rs, preimages.rs, mod.rs (delete `pub mod privacy`), p7s/blob.rs, p7s/outputs.rs, p7s/lib.rs |
| modify (api/web glue — coord with `rust-core`/`web`) | 4 | apps/api/src/verifier.rs, public_blob.rs, clients.rs, longfellow/js_api.rs |
| modify (C++) | 1 | vendor/longfellow-zk/lib/circuits/p7s/p7s_zk.cc |
| modify (tooling) | 3 | circuit-tool/{main.rs,dump.rs,smoke.rs} |
| modify (tests/KATs) | 4 | p7s_v16_blob_kat.rs (rename to v17), p7s_zk_round_trip.rs, p7s_zk_parser.rs, p7s_zk_circuit_decode.rs |
| add | 2-3 | tests/p7s_v17_blob_kat.rs (new); optionally crates/p7s/src/bin/gen_v17_fixture.rs per plan §Task 4 (or fold into existing regen) |
| delete (whole-file) | 7 | privacy.rs, p7s_privacy_blob_kat.rs, 2 privacy `.bin.zst` assets, 2 privacy `.bin` golden blobs, apps/api/tests/privacy_flow.rs |
| **Total touched** | **~32 files** | of which 7 are deletions |

(Excludes ripple-modify in 3b adult.rs to drop privacy+adult — that's
counted under "delete privacy+adult" subset of adult.rs but it's
inside an existing file so it's a `modify`, not a `delete`. Add 1 to
modify-count if you reckon strictly.)

## 13. Stay-continuable handoff state

- No production code changed.
- Branch is `main`, working tree clean before this commit.
- Recon written to
  `docs/superpowers/recon/2026-05-28-circuits-recon.md` (this file).
- Commit will be scoped to that single path.
- Ready to wait for orchestrator on: (a) the v17 domain-tag bytes,
  (b) whether the v17 blob field order matches the spec literally
  (issuer_pk before client_context before enroll_nullifier), and
  (c) green light to start Phase 2 Task 1.
