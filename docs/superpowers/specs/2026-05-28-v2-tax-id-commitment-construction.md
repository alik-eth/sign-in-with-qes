# v2 — `tax_id_commitment` Construction (cross-stream contract)

- **Status:** **draft / "best current"** — to be iterated as Task 3 (`fhe-ops`) and Task 2 (`circuits`) bring it to life. Pinned today so circuits can unblock its Task 2.
- **Date:** 2026-05-28
- **Author:** `fhe-ops` (with team-lead's forward-to-circuits sign-off pending)
- **Supersedes:** the loose "`H_to_curve("siwq-tax-id-v2" || tax_id_bytes)`" phrasing in v2 spec §"`tax_id_commitment` construction". The spec said *"hash-to-curve onto the FHE plaintext ring (per Enclave's BFV parameter choice; the exact construction comes from the Enclave/CRISP fork)"* — this doc IS that exact construction.
- **Binds:**
  - `circuits` Task 2 — the v17 Longfellow circuit's `tax_id_commitment` output MUST match Step 1 below, byte-for-byte.
  - `fhe-ops` Task 3 — the Enclave FHE program's "lift commitment into BFV plaintext" MUST match Steps 2-3 below, coefficient-for-coefficient.
  - `rust-core` Tasks 8/9/10 — KAT fixtures MUST exercise both the circuit-side digest and the committee-side encoding.
  - `integrate` Task 4 — the cross-stream integration test asserts circuit-emitted `tax_id_commitment` round-trips through the committee to the same `account_id`.

## Why this isn't actually "hash-to-curve"

The v2 spec text inherited "hash-to-curve" from generic cryptographic vocabulary, but `gnosisguild/enclave`'s BFV plaintext is **not** an elliptic curve point. From `vendor/enclave/crates/fhe-params/src/constants.rs` for the production preset `SecureThreshold8192`:

| Parameter | Value | Symbol |
|---|---|---|
| Polynomial degree | `8192` | `N` |
| Plaintext modulus | `131072 = 2^17` | `t` |
| Plaintext ring | `Z_131072[X] / (X^8192 + 1)` | `R_t` |

A "plaintext element" is a polynomial with 8192 coefficients, each in `[0, 131072)`. The deterministic mapping `tax_id_bytes → R_t` is therefore "hash-to-polynomial-coefficients" (call it `H_to_plain` or `hash_to_bfv_plain`). No curve, no point.

## The construction

### Step 1 — 32 B digest (circuit + committee both compute this)

```
H_PREIMAGE = DOMAIN_TAG || 0x00 || tax_id_bytes

where
  DOMAIN_TAG   = "siwq-tax-id-v2" (UTF-8 / ASCII, 14 bytes, no NUL terminator)
  0x00         = single NUL byte separator (rigid domain separation; without it,
                 ("siwq-tax-id-v2", "xyz") would collide with ("siwq-tax-id-v2x", "yz"))
  tax_id_bytes = the ETSI natural-person prefix-stripped X.520 serialNumber value
                 (after Longfellow invariant 12.a verifies the [A-Z]{5}- prefix shape and
                  strips the country/QTSP prefix; the remaining bytes are the per-human
                  unique identifier — for Diia this is the 10-ASCII-digit UNZR).

tax_id_commitment = SHA-256(H_PREIMAGE)     // exactly 32 bytes
```

This is the value the v17 circuit emits into the 165 B public blob's 32-byte
`tax_id_commitment` slot. It is ALSO the value the IdP forwards via the RPC's
`TaxIdCommitment([u8; 32])` argument (per fhe-ops's RPC sign-off to rust-core).

#### Test vector (canonical)

```
tax_id_bytes = "1234567890"                                 // 10 ASCII digits
DOMAIN_TAG   = "siwq-tax-id-v2"                             // 14 bytes
H_PREIMAGE   = 73 69 77 71 2d 74 61 78 2d 69 64 2d 76 32   // "siwq-tax-id-v2"
               00                                            // separator
               31 32 33 34 35 36 37 38 39 30                // "1234567890"

tax_id_commitment = SHA-256(H_PREIMAGE)
                  = <to be computed and pinned by circuits in their KAT fixture; both
                     sides assert byte-equality against this fixture>
```

`circuits` produces the canonical pinned digest; `fhe-ops` consumes it in the
committee-side KAT. Three more test vectors (different lengths, edge cases) are
added in circuits's Task 4 KAT generation.

### Step 2 — 32 B digest → 16 slot values (committee-only; NOT in the circuit)

The committee receives the 32 B `tax_id_commitment` over the RPC. It then
canonically lifts those 32 bytes into 16 polynomial coefficients:

```
let d = tax_id_commitment;   // [u8; 32]
let mut slots = [0u64; 16];
for i in 0..16 {
    // Little-endian u16 from the (2i, 2i+1) byte pair.
    slots[i] = (d[2*i] as u64) | ((d[2*i + 1] as u64) << 8);
}
// Every slot value is in [0, 2^16) = [0, 65536), strictly < t = 2^17 = 131072.
// One bit of headroom against any future signed-domain arithmetic.
```

**Why 16 slots × 16 bits:** 16 × 16 = 256 bits, exactly the SHA-256 output. Every
bit of the digest lands in a coefficient with no overlap, no loss, no padding
ambiguity. Easy to invert symbolically for debug. Critically, 16-bit values are
strictly less than the 17-bit plaintext modulus, so no modular reduction occurs
during the lift — the encoding is injective from 32 B to plaintext-coefficient
space.

**Why little-endian:** matches `fhe.rs`'s polynomial-coefficient internal layout
(little-endian limb order in the underlying `num-bigint` representation). Same
ordering as most Rust serialization conventions; no surprise.

### Step 3 — 16 slot values → BFV plaintext polynomial (committee-only)

```rust
use fhe::bfv::{BfvParameters, Encoding, Plaintext};
use std::sync::Arc;

fn hash_to_bfv_plain(
    tax_id_commitment: &[u8; 32],
    params: &Arc<BfvParameters>,    // built from BfvPreset::SecureThreshold8192
) -> Plaintext {
    let mut coeffs = vec![0u64; params.degree()];   // params.degree() == 8192
    for i in 0..16 {
        let lo = tax_id_commitment[2*i] as u64;
        let hi = tax_id_commitment[2*i + 1] as u64;
        coeffs[i] = lo | (hi << 8);                  // < 2^16 < t = 2^17
    }
    // Coefficients [16..8192] stay 0. Polynomial-encoding (NOT Simd-encoding):
    // we need coefficient-wise comparison semantics for the FHE-equality op,
    // which is exactly what `Encoding::poly()` gives us.
    Plaintext::try_encode(&coeffs, Encoding::poly(), params)
        .expect("16 sub-modulus coefficients always encode")
}
```

**Polynomial encoding (not SIMD):** the FHE-equality check the committee runs
in v2 is "two ciphertexts encode the same plaintext element ⟺ their difference
decrypts to the zero polynomial." That predicate is coefficient-wise zero,
which is the natural semantic of `Encoding::poly()`. Switching to
`Encoding::simd()` would also work (SIMD gives slot-wise zero, also coefficient-
local) but adds an NTT step on every encode for no benefit at this committee's
operation rate.

### Step 4 — FHE-equality check (the actual committee op, included for context)

Not part of the construction's circuit-side contract, but documented here so
circuits / rust-core / integrate know what the committee actually does with
the encoded plaintext:

```
For each existing registry row ct_i = Enc(threshold_pk, hash_to_bfv_plain(d_i)):
  diff_i = ct_new - ct_i                                 // FHE subtraction
  is_zero_i = (random_mask * diff_i) decrypts to zero    // see Note A
agg_is_dup = OR_i (is_zero_i)
threshold_decrypt(agg_is_dup) → single bit
```

**Note A — why random-mask:** straight subtraction-and-threshold-decrypt would
leak the *value* of the difference, not just zero/non-zero. Multiplying by a
fresh random `Z_t` scalar before threshold-decrypting collapses any non-zero
difference to a uniformly-random non-zero element, which is then trivially
distinguishable from "all coefficients are zero" by the threshold-decryption
output. This is the standard FHE-equality-check trick; see Enclave's BFV
client patterns in `vendor/enclave/crates/bfv-client/`.

## Cross-stream contract summary

| Stream | What they implement | Test |
|---|---|---|
| `circuits` (Task 2) | `tax_id_commitment = SHA-256("siwq-tax-id-v2" \|\| 0x00 \|\| tax_id_bytes)` as a 32 B public-input slot in the v17 blob | KAT against the pinned digest for `tax_id_bytes = "1234567890"` (and 3 more vectors in Task 4) |
| `fhe-ops` (Task 3) | The Enclave guest program's "decode 32 B commitment → BFV plaintext" path implements Steps 2-3 | Cross-validate against `circuits`'s KAT inputs; assert FHE-equality on same `tax_id_bytes` yields "duplicate" deterministically |
| `rust-core` (Tasks 8-10) | `apps/api/src/oidc/authorize.rs` extracts the 32 B `tax_id_commitment` from the verified blob, passes it to `CommitteeClient::enroll_or_lookup(TaxIdCommitment(d), ClientContext(c))` | MockCommitteeClient round-trips fixed digests; live integration test in Task 10 |
| `integrate` (Task 4) | End-to-end: same QES at two RPs → same `account_id`, distinct `pairwise_sub`s | Browser e2e; asserts via committee-introspection helper |

## What can change (and what can't)

**Iteratable without circuit recompile:**
- Steps 2-3 (committee-side encoding). The 32 B digest is the *interface*; how
  the committee lifts it to a polynomial is internal. If we later discover that
  e.g. SIMD encoding is meaningfully faster on the hot path, we swap Step 3
  without touching the circuit.
- The FHE-equality check internals (Step 4, masking strategy, batching).

**Cannot change without v17 re-compile + KAT bump:**
- Step 1's hash construction. The DOMAIN_TAG string `"siwq-tax-id-v2"`, the
  `0x00` separator, the choice of SHA-256, the byte ordering of `H_PREIMAGE`.
  Any change here breaks the v17 circuit's KAT and forces all downstream
  fixtures to regenerate.

**Spec freeze for circuits Task 2:** treat Step 1 as **frozen**. If real
implementation discovers a blocker, escalate to team-lead for a coordinated
re-freeze.

## Open items (non-blocking)

- **Pinned canonical digest for `tax_id_bytes = "1234567890"`:** `circuits`
  computes and pins in their KAT; `fhe-ops` mirrors. To be added to this doc
  as a hex line once circuits emits it.
- **Multi-vector KAT:** four total test vectors (1 canonical + 3 edge cases:
  shortest plausible `tax_id_bytes`, longest plausible, an all-zeros pathological
  input). `circuits` Task 4 owns this set.
- **Endianness verification under `fhe.rs`:** the LE assumption in Step 2 is
  consistent with `fhe.rs`'s `Plaintext::try_encode` semantics from a code read,
  but Task 3 will assert it with a runtime test on the laptop dev-mode committee.

## Why this is "best current" rather than "final"

Three things may force a Step-2-or-3 revision once dev-mode is up:

1. **Real `fhe.rs` `Plaintext::try_encode` quirks.** If the API requires
   a specific `Vec<i64>` (signed) rather than `Vec<u64>`, slot values will be
   cast accordingly — purely a code shape change, no semantic shift.
2. **The DKG ceremony output may pin a different preset.** Recon currently
   recommends `SecureThreshold8192`; if Task 4 (deployment) discovers a
   smaller preset is workable, `t` and `N` change and the slot-packing rate
   needs a small re-tune (still injective, same construction shape).
3. **Hot-path latency.** If the FHE-equality op is meaningfully faster under
   a different encoding (SIMD instead of Poly), Step 3 swaps. The circuit side
   (Step 1) stays frozen regardless.

All three are committee-internal — none of them touch the circuit's emitted
`tax_id_commitment`. **circuits can build against Step 1 today with confidence.**
