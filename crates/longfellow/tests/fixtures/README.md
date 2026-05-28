# `crates/longfellow/tests/fixtures/`

Static byte fixtures co-located with the longfellow crate's integration
tests. Used by:

* `tests/fixtures.rs` — smoke-load tests (this task, #74).
* `tests/p7s_zk_parser.rs` — synthetic v12 blob parser tests (#71).
* `xtask/parity-longfellow/` (#75) — Rust↔C++ parity driver.

## Layout

```
fixtures/
├── README.md                              ← this file
└── p7s/
    ├── testanchor-a-binding.qkb.p7s   ← v16 anchor-A synthetic source (2-cert)
    ├── blobs/                             ← v16 witness/public/proof blob bytes
    │   ├── testanchor_a_witness.bin   ← 4912 B; parses via p7s_zk
    │   ├── testanchor_a_public.bin    ← v17: 362_691 B (165 B header + 362_526 B BFV ciphertext tail); parses via p7s_zk
    │   └── testanchor_a_proof.bin     ← sample v17 proof (non-golden)
    └── reference/
        ├── czo-test-testsigner.p7s        ← CZO QTSP reference signer
        └── hu-microsec-mic-1.p7s          ← Hungarian Microsec reference
```

The v11 mirror fixtures (`testanchor-b-binding`, `testanchor-b-admin-binding`,
`binding`, `admin-binding`, `kat-subject-serial.json`) were retired with
the v11 surface — the off-circuit trusted-list redesign (v14) dropped the
compile-time `kTrustAnchors[]` table the multi-anchor fixtures exercised.

mdoc circuit-binary + proof fixtures are NOT duplicated under
`fixtures/`; they're already at `crates/longfellow/test-vectors/mdoc_zk/`
(ISRG's original release layout). `tests/fixtures.rs` references them
directly to exercise the real `Circuit::decode` path against all 8 V6/V7
circuit binaries (zstd-compressed → decompress → decode signature
circuit (FieldP256) → decode hash circuit (Field2_128)).

```
crates/longfellow/test-vectors/mdoc_zk/      (referenced in-place — not duplicated)
├── 6_1_137e5a75…                            ← V6, 1 attribute
├── 6_2_b4bb6f01…                            ← V6, 2 attributes
├── 6_3_b2211223…                            ← V6, 3 attributes
├── 6_4_c70b5f44…                            ← V6, 4 attributes
├── 7_1_8d079211…                            ← V7, 1 attribute
├── 7_2_6a581068…                            ← V7, 2 attributes
├── 7_3_8ee4849a…                            ← V7, 3 attributes
├── 7_4_5aebdaaa…                            ← V7, 4 attributes
├── v6_1attr_issue_date.proof                ← V6 1-attr proof bytes
├── v7_1attr_issue_date.proof                ← V7 1-attr proof bytes
└── v6_v7_1attr_issue_date.json              ← witness + public-input metadata
```

## What's NOT here (and why)

### mdoc workspace `v11/v12` fixtures

The workspace's `crates/zk-eidas-mdoc/` has no `fixtures/` directory and
no static on-disk byte fixtures. mdoc test data used by host-side code
is constructed in-memory from the V6/V7 circuit-binary fixtures above
plus runtime-built witnesses. "v11/v12" in this workspace's vocabulary
refer to the *p7s blob schema versions*, not mdoc — orthogonal axis.

### v17 *blob-byte* fixtures (the format `parse_witness_blob` / `parse_public_blob` consume)

**Shipped under `p7s/blobs/`** — one canonical TestAnchorA
witness/public/proof triplet. The `.qkb.p7s` file in this directory is
the upstream raw CAdES-BES CMS source; the blobs are what falls out of
`p7s::build_witness(qkb_bytes, context)` + `p7s::to_v17_blobs()`. The
committed bytes are still v16 byte order pending Task 5 of the v2
circuits plan, which regenerates them under the v17 schema.

**Single-source coverage.** The workspace currently has only ONE
v16-shape `.qkb.p7s` source (`testanchor-a-binding.qkb.p7s`) whose
binding JSON carries a hardcoded `context` ("0x"). So the (witness,
public) blob pair under `blobs/` is uniquely determined by that source.

#### Regenerating

```sh
cargo test -p longfellow --release --test p7s_v17_blob_kat -- \
    --ignored --exact regenerate_golden_blobs
```

The witness/public blobs are byte-deterministic — same `(.qkb.p7s,
context)` always produces identical bytes, so a no-op re-run yields no
`git diff`. The proof blob is a non-golden sample (Ligero ZK blinding
makes proof bytes non-deterministic).

### Pre-compiled p7s circuit bytes

The C++ p7s circuit is built in-process at proof-generation time and
never serialized to disk. So there's no `.bin` / `.circuit.zst` to
bundle here. Phase 4's SP1 wrap will require capturing these bytes via
the C++ build-time tool; that's out of scope for #74.

## Per-fixture provenance

### `testanchor-a-binding.qkb.p7s` (1889 B)

**v16 synthetic fixture under the TestAnchorA root.** Produced by
`cargo run -p p7s --bin gen_anchor_a_fixture`. Deterministic — running the
generator twice produces byte-identical output. The `certificates` SET
carries both the signer (leaf) cert and its issuer/root cert; under the
off-circuit trusted-list design the host parser selects the signer via
the SignerInfo and reads `issuer_pk` off the issuer cert's SPKI.

Pinned values:
* `stable_id = b"TINUA-1234567890"` — DIIA RNOKPP shape.
* `context = b"0x"` — matches existing demo-api `b"0x"` tests.
* Root key derived from seed `b"zk-eidas-test-anchor-A-root-v1"`.

### `reference/czo-test-testsigner.p7s` (8152 B)

**Czech QTSP reference signer** for cross-QTSP testing. Pre-v12.

### `reference/hu-microsec-mic-1.p7s` (13,494 B)

**Hungarian Microsec QTSP reference signer** for cross-QTSP testing.
Pre-v12.

## Update protocol

If you regenerate `testanchor-a-binding.qkb.p7s` from
`gen_anchor_a_fixture.rs`, copy the output here AND update the
`crates/p7s/fixtures/` source-of-truth — the two must stay in sync.
The `gen_anchor_a_fixture` generator is deterministic, so the only valid
trigger for an update is a schema-version bump or a pinned-seed
change, both of which are spec-level events.

The reference QTSP signers are external artifacts; they get updated
only when the QTSPs themselves re-issue.
