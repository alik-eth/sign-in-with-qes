# v2 — `tax_id_ciphertext` Pipeline Construction (cross-stream contract)

- **Status:** **draft / "best current"** — amended 2026-05-28 to match v2 spec commit `92e0a99` (CRISP-canonical encryption boundary). To be iterated as Task 3a (`fhe-ops` construction) and Task 3b (`fhe-ops` WASM build + `web` integration) come up.
- **Date:** 2026-05-28 (initial); amended 2026-05-28 (browser-encrypts amendment)
- **Author:** `fhe-ops`
- **Supersedes:** the v2 spec's loose "`H_to_curve("siwq-tax-id-v2" || tax_id_bytes)`" + this doc's earlier "plaintext-only" form. The v2 spec amendment moves the FHE encryption boundary into the browser; this doc tracks the full pipeline from `tax_id_bytes` (citizen-side input) to `tax_id_ct_digest` (in-circuit 32 B commitment) + `tax_id_ciphertext` (BFV-encrypted bytes appended to blob tail).
- **Binds:**
  - `circuits` Task 2 — circuit emits `tax_id_ct_digest = SHA-256(tax_id_ciphertext)` (32 B in the blob's in-circuit slot). The ciphertext rides in a tail region after the 165 B header.
  - `fhe-ops` Task 3a — the `H_to_plain` encoding (Steps 1-2 below). Must produce byte-identical output to whatever the browser WASM computes.
  - `fhe-ops` Task 3b — the WASM module that browser-side code calls. **The good news: `vendor/enclave/crates/wasm/` already ships exactly this interface.**
  - `web` — loads the WASM module from `fhe-ops` Task 3b, threads `committee_pubkey` from the `#siwq-oidc-context` island into the encrypt call, appends the resulting ciphertext bytes to the blob.
  - `rust-core` — receives `(proof, blob)` where `blob = 165 B header || N B ciphertext_tail`. Verifies Longfellow proof, then asserts `SHA-256(ciphertext_tail) == header.tax_id_ct_digest`, then forwards `ciphertext_tail` opaquely to the committee via the RPC.
  - `integrate` Task 4 — round-trip the full pipeline browser → IdP → committee in an integration test.

## Why "hash-to-curve" was the wrong primitive

`gnosisguild/enclave`'s BFV plaintext is `Z_131072[X]/(X^8192 + 1)` — a polynomial ring, not an elliptic curve. The actual mapping `tax_id_bytes → BFV-plaintext-element` is "hash-to-poly-coefficients" (call it `H_to_plain`). No curve, no point. Confirmed against `vendor/enclave/crates/fhe-params/src/constants.rs`:

| Param (`SecureThreshold8192`) | Value | Symbol |
|---|---|---|
| Polynomial degree | `8192` | `N` |
| Plaintext modulus | `131072 = 2^17` | `t` |
| Ciphertext-modulus CRT primes | `[0x0400000001460001, 0x0400000000ea0001, 0x0400000000920001]` (3 primes, each ~58 bits) | `q_i`, `L = 3` |
| Plaintext ring | `Z_131072[X] / (X^8192 + 1)` | `R_t` |
| Ciphertext ring | `R_q × R_q` (two polynomials per ciphertext) | `R_q²` |

## The full pipeline

### Step 1 — `tax_id_bytes → 32 B digest` (browser & committee both compute this)

```
H_PREIMAGE = DOMAIN_TAG || 0x00 || tax_id_bytes
where:
  DOMAIN_TAG   = "siwq-tax-id-v2" (UTF-8 / ASCII, 14 bytes, no NUL terminator)
  0x00         = single NUL byte separator (rigid domain separation; without it,
                 ("siwq-tax-id-v2", "xyz") would collide with ("siwq-tax-id-v2x", "yz"))
  tax_id_bytes = ETSI natural-person prefix-stripped X.520 serialNumber value
                 (for Diia: the 10-ASCII-digit UNZR; for general EU eIDAS QES,
                  whatever bytes remain after invariant 12.a's [A-Z]{5}- prefix strip)

digest = SHA-256(H_PREIMAGE)     // 32 bytes
```

**Test vector (canonical):**

```
tax_id_bytes = "1234567890"                                // 10 ASCII digits
DOMAIN_TAG   = "siwq-tax-id-v2"                            // 14 bytes
H_PREIMAGE   = 73 69 77 71 2d 74 61 78 2d 69 64 2d 76 32  // "siwq-tax-id-v2"
               00                                           // separator
               31 32 33 34 35 36 37 38 39 30               // "1234567890"
digest       = <circuits pins this in their KAT; fhe-ops mirrors>
```

### Step 2 — `digest → BFV plaintext element` (browser & committee both compute this)

```
let mut coeffs = vec![0u64; 8192];   // N polynomial coefficients, all start zero
for i in 0..16 {
    // Little-endian u16 from the (2i, 2i+1) byte pair of the digest.
    let lo = digest[2*i] as u64;
    let hi = digest[2*i + 1] as u64;
    coeffs[i] = lo | (hi << 8);      // < 2^16 < t = 2^17 → no modular reduction
}
// coeffs[16..8192] stay 0.
// Use fhe::bfv::Plaintext::try_encode(&coeffs, Encoding::poly(), &params).
// Polynomial encoding (NOT Simd) — coefficient-wise compare semantics.
```

**Why 16 slots × 16 bits:** 16 × 16 = 256 bits == SHA-256 output. Every digest bit
lands in a coefficient; no padding ambiguity, no loss. 16-bit values fit in `Z_t`
with 1 bit of headroom (`t = 2^17 = 131072` ⊃ `[0, 2^16) = [0, 65536)`).
**Why little-endian:** matches `fhe.rs`'s internal u64 limb order; matches
JS `DataView.setUint16(_, _, /* littleEndian */ true)` for the browser-side
implementation.
**Why polynomial encoding:** the FHE-equality op the committee runs in v2 decrypts
the difference of two ciphertexts; "equal ⟺ all coefficients of the difference are
zero" is the natural `Encoding::poly()` semantic. SIMD encoding would also work
but adds an unnecessary NTT step per encode.

### Step 3 — `BFV.Encrypt(committee_pubkey, plaintext) → ciphertext bytes` (browser only)

```javascript
import {
    get_bfv_params,
    bfv_encrypt_vector,
} from "@siwq/enclave-wasm";   // Task 3b: built from vendor/enclave/crates/wasm/

const { degree, plaintext_modulus, moduli } = get_bfv_params("SECURE_THRESHOLD_8192");

// `coeffs` from Step 2, packed into a Uint32Array or BigUint64Array per WASM API.
const ciphertext_bytes = bfv_encrypt_vector(
    coeffs,                  // Vec<u64>
    committee_pubkey_bytes,  // from #siwq-oidc-context island
    degree,                  // 8192
    plaintext_modulus,       // 131072
    moduli,                  // [0x0400000001460001, ...] as BigInt[]
);
// Returns Uint8Array — the serialized BFV ciphertext.
```

**Critically: BFV encryption is randomized.** Even when the same `coeffs` is encrypted
twice under the same `committee_pubkey`, the output `ciphertext_bytes` is different each
time (the randomness comes from the noise polynomials sampled per-encryption). This is
**the security property that closes the IdP-correlation gap**: the IdP sees a fresh-
looking blob of bytes on every login, with no way to tell whether it's the same human
twice or two different humans, even though the committee can FHE-recover the equality
predicate.

Underneath, the WASM module calls `vendor/enclave/crates/bfv-client/src/client.rs`'s
`bfv_encrypt`, which calls `fhe.rs`'s `PublicKey::try_encrypt(&plaintext, rng)` and
then `Ciphertext::to_bytes()` (proto-encoded via `prost`).

### Step 4 — `ciphertext bytes → in-circuit commitment` (circuit + IdP both compute)

```
tax_id_ct_digest = SHA-256(ciphertext_bytes)   // exactly 32 bytes
```

**The circuit (Longfellow v17) hashes the ciphertext byte-by-byte and emits the 32 B
digest as a public output.** This is the same SHA-256 primitive the v16 circuit already
has; only the input changes from `tax_id_bytes`-based to `ciphertext_bytes`-based, and
the input length is now multi-kilobyte instead of a few bytes.

**The IdP (Rust)** re-computes `SHA-256(ciphertext_tail)` over the blob tail and asserts
equality with `header.tax_id_ct_digest`. This binds the ciphertext bytes to the proven
public input — without this check, a malicious browser could submit a valid proof and a
substituted ciphertext for a different human.

### Step 5 — Blob layout (v17 amended)

```
Offset  Bytes  Field
------  -----  ------------------------------------
0       4      schema = 17  (u32 LE)
4       32     context_hash  (= SHA-256("siwq-client-v1" || client_id))
36      32     nonce  (freshness; per-session random)
68      65     issuer_pk  (QES issuer SPKI in compressed-form; unchanged from v16)
133     32     tax_id_ct_digest  (= SHA-256(tax_id_ciphertext_tail); IN-CIRCUIT)
------  -----  -- end of 165 B header --
165     N      tax_id_ciphertext_tail  (BFV ciphertext bytes; OUT-OF-CIRCUIT)
```

Total blob length: `165 + N` bytes where `N` is the BFV ciphertext byte size for
`SecureThreshold8192` — see §"Pinned ciphertext byte size" below.

## Pinned ciphertext byte size (the critical cross-stream number)

### Measured values

Measured via a one-off scratch probe (path-deps `vendor/enclave/crates/bfv-client`,
NOT vendored or committed — discarded post-capture). 10 fresh encryptions per preset
with `(N, L, t)` per `vendor/enclave/crates/fhe-params/src/constants.rs`. Payload: 16
slots of identical u64 (the v2 layout), value chosen to fit each preset's plaintext
modulus.

| Preset | `ct_bytes` (avg / min / max — **zero variance**) | `pk_bytes` |
|---|---|---|
| **`SecureThreshold8192` (POC)** | **`362_526` bytes (≈ 354 KiB)** | `181_299` bytes (≈ 177 KiB) |
| `InsecureThreshold512` (dev/CI only) | `9_242` bytes (≈ 9 KiB) | `4_656` bytes (≈ 5 KiB) |

**Pinned cross-stream `N` for v2 POC: `N = 362_526` bytes (≈ 354 KiB).**

Zero variance across encryptions means `fhe.rs`'s `Ciphertext::to_bytes()` uses a
fixed-width encoding for coefficients (not varint as my analytical estimate
feared) — total size is purely a function of `(N_poly, L)` and is byte-stable
across all encrypted contents.

### Plaintext-modulus implication for KAT design

`InsecureThreshold512` has **`t = 100`** — far too small for 16-bit slot values. The
canonical Step 2 packing (16 × 16-bit) **only works for `SecureThreshold8192`** (`t = 2^17`).
For dev-mode round-trip tests (Task 2 laptop bring-up), I'll use either:
- A bit-per-coefficient layout (256 coefficients each in `{0, 1}` — fits any `t ≥ 2`), OR
- Just-skip the InsecureThreshold512 KAT entirely (dev mode is for connectivity/
  process tests, not byte-exact KATs).

Either way, the **production-shape KAT (the one circuits + integrate validate
against) is generated only under `SecureThreshold8192`**.

### Budget implications by stream (measured numbers)

| Stream | Impact at measured `N = 362_526 bytes (≈ 354 KiB)` |
|---|---|
| `web` | +1-3 MB WASM bundle (BFV crypto code; fhe.rs is sizeable). `committee_pubkey` bytes served in `#siwq-oidc-context` is **~177 KiB** — non-trivial extra HTML, but ≪ a typical hero image and gzip-compressible. Encryption time ~few-hundred ms on modern desktop browsers (per `fhe.rs` benchmarks at N=8192). UX needs the "encrypting…" indicator the spec amendment already specifies. |
| `circuits` | The v17 Longfellow circuit must hash ~354 KiB inside the proof to compute `tax_id_ct_digest = SHA-256(tax_id_ciphertext)`. **This is ~5,666 SHA-256 compression blocks** (354 KiB / 64 B/block). Longfellow's `SumCheck`-based proof system has different per-SHA-256-block cost characteristics than groth16/PLONK, so the constraint-count framing doesn't directly apply, but the prover-time cost is non-trivial. **Action for `circuits`:** measure prove-time for v17 with the new full-ciphertext hash *first*; if prove-time pushes the citizen-side wait past ~5s, escalate for the Merkle-tree variant: chunk the ciphertext in 4 KiB blocks, Merkleize with SHA-256 (88 chunk roots → ~3 KB tree → ~50 internal hashes), commit only to the root in the circuit, and the IdP-side verifier re-runs the full Merkle hash to bind tail to root. The cost shifts from circuit-prove (slow) to IdP-side verify (fast Rust SHA-256). |
| `rust-core` | `apps/api/src/oidc/authorize.rs` receives blobs that are `165 B header + 362_526 B tail = 362_691 B total ≈ 354 KiB`. The default axum `extract::Bytes` body limit is 2 MiB so no bump needed for v2; for v2.5+ if we add additional payload, revisit. The SHA-256-of-tail check is fast (Rust SHA-256 ≈ GB/s, so ~0.4 ms for 354 KiB). Forwarding to the committee is `Vec<u8>` opaque — no parsing. |
| `fhe-ops` (committee) | Committee receives ~354 KiB per request; libp2p over QUIC handles this without strain. Per-login FHE work is unchanged from prior analytical estimate (2-3s p50 dominated by `bb prove`, recon §1.7). |
| `integrate` | Round-trip a ~354 KiB blob through the full pipeline. Comfortable for axum test clients; no special config. |

**Net assessment:** size is **smaller than I feared** (354 KiB measured vs 430 KiB
worst-case analytical). The big cross-stream watchpoint is now circuits's
in-circuit hash cost — surfacing for early measurement is the right move.

## Task 3b — the WASM module (great news)

**`vendor/enclave/crates/wasm/` already exports exactly what `web` needs.** From `vendor/enclave/crates/wasm/src/lib.rs`:

| `wasm-bindgen` export | Signature | Use in `apps/web` |
|---|---|---|
| `get_bfv_params(name: &str) → JsValue` | Returns `{ degree, plaintext_modulus, moduli, error1_variance }` | One-time at module init; pass `"SECURE_THRESHOLD_8192"` |
| `bfv_encrypt_vector(data: Vec<u64>, public_key: Vec<u8>, degree, plaintext_modulus, moduli) → Vec<u8>` | Returns serialized ciphertext bytes | The hot-path call — invoked per login with the Step-2-encoded `coeffs` |
| `compute_pk_commitment(public_key, degree, plaintext_modulus, moduli) → Vec<u8>` | Returns 32 B commitment to the committee pubkey | Optional sanity check: assert committee pubkey served in `#siwq-oidc-context` matches an expected commitment |
| `generate_public_key`, `bfv_verifiable_encrypt_*` | Key-gen and zero-knowledge-of-encryption-validity variants | NOT needed in v2 — committee owns keygen; we don't ship Greco proofs from the browser in v2 |

### Build path (Task 3b deliverable)

```bash
cd vendor/enclave/crates/wasm
wasm-pack build --target web --release --out-dir ../../../../crates/siwq-enclave-wasm/pkg
```

Output is a TypeScript/JS package (ES module + `.d.ts` + `.wasm`) under `crates/siwq-enclave-wasm/pkg/` (or wherever — `web` chooses). `apps/web` imports it like any other JS module. **PO directive ("fetch shim is fine") is satisfied with something better: native WASM, no shim.**

Caveats (to flag with `web`):
- **WASM bundle size:** preliminary estimate 1-3 MB (the BFV math + fhe.rs is sizeable). `web` should lazy-load the WASM only when the user actually clicks "Sign in with QES" — not eagerly on `/authorize` GET.
- **WASM init time:** ~100-300 ms on modern desktop. Folded into the "loading committee crypto…" progress indicator the spec amendment already specifies.
- **Browser compatibility:** wasm-bindgen targets are 99%+ of modern browsers. No special polyfill needed.

### Verifiable-encryption (Greco) is NOT enabled for v2

The WASM crate also exports `bfv_verifiable_encrypt_*` which produces Greco circuit inputs alongside the ciphertext. Greco proves "this ciphertext is a well-formed encryption of *some* plaintext under the committee pubkey," giving the committee an extra security property (rejects malformed ciphertexts that could trigger FHE-side decryption failures).

**v2 does NOT use Greco.** Reasons:
- Greco proof generation adds significant browser-side cost (`bb prove` on top of the v17 Longfellow proof).
- The v17 Longfellow proof already commits to `tax_id_ct_digest = SHA-256(ciphertext)`; a malformed ciphertext is detectable by the committee (decrypt-noise budget exceeded, malformed proto bytes) without needing the validity ZK.
- Greco is recon-flagged as v2.5 work; PO has not authorized it for v2 first cut.

Documented here so `fhe-ops` and `web` don't accidentally wire Greco in by reading the exports list.

## Cross-stream contract summary

| Stream | What they implement | Test |
|---|---|---|
| `circuits` (Task 2) | v17 circuit emits `tax_id_ct_digest = SHA-256(tax_id_ciphertext_bytes)` (32 B in the blob's in-circuit slot) | KAT against a pinned ciphertext fixture; circuit reload + prove + verify smoke green |
| `fhe-ops` (Task 3a) | Cross-validate that the WASM-encrypted ciphertext, when committee-side decrypted, recovers Step 2's `coeffs` byte-identically | Live dev-mode committee test in Task 2-3 chain |
| `fhe-ops` (Task 3b) | Build `vendor/enclave/crates/wasm/` via `wasm-pack`; emit the JS package; document the API contract | The Step 3 code snippet above compiles + runs in `apps/web` |
| `web` | Loads the WASM module from Task 3b; calls `bfv_encrypt_vector(coeffs, committee_pubkey, ...)`; appends ciphertext bytes to the v17 blob tail | New browser e2e: full Step 1-5 + Longfellow proof + POST → IdP |
| `rust-core` | Parses 165 B header + N B tail; verifies SHA-256 of tail matches `header.tax_id_ct_digest`; forwards tail opaquely via `CommitteeClient::enroll_or_lookup(TaxIdCommitment(?), ClientContext(...))` | _NOTE: the `TaxIdCommitment` newtype signature needs to change — see §"RPC signature impact" below_ |
| `integrate` (Task 4) | End-to-end: same QES at two RPs → same `account_id`, distinct `pairwise_sub`s, distinct ciphertext bytes per login | Browser e2e; asserts via committee-introspection helper |

## RPC signature impact (heads-up for rust-core)

The RPC types I pinned earlier (`TaxIdCommitment([u8; 32])`) assumed the IdP forwards a 32 B commitment. **Under the spec amendment, the IdP forwards N B of ciphertext bytes** — so the type changes:

```rust
// OLD (superseded by spec amendment 92e0a99):
pub struct TaxIdCommitment(pub [u8; 32]);

// NEW (matches v2 spec post-amendment):
/// BFV ciphertext bytes, browser-produced, opaque to the IdP. Length is the
/// pinned `N` for SecureThreshold8192 (~430 KiB — see this doc §"Pinned
/// ciphertext byte size"). The committee deserializes via
/// fhe::bfv::Ciphertext::from_bytes.
pub struct TaxIdCiphertext(pub Vec<u8>);

#[async_trait]
pub trait CommitteeClient: Send + Sync {
    async fn enroll_or_lookup(
        &self,
        tax_id_ciphertext: TaxIdCiphertext,   // <- WAS TaxIdCommitment
        client_context: ClientContext,         // <- unchanged
    ) -> Result<EnrollOutcome, CommitteeError>;
    async fn ping(&self) -> Result<(), CommitteeError>;
}
```

Everything else (`ClientContext`, `AccountId`, `PairwiseSub`, `EnrollOutcome`,
`CommitteeError`) is unchanged. I'll SendMessage `rust-core` with this delta
under separate cover so they don't have to re-read this doc.

## What can change (and what can't)

**Iteratable without circuit recompile:**
- Step 2 internals (which coefficients carry which bits; SIMD vs Poly encoding) — committee-internal as long as the browser + committee agree on the encoding (they share Step-2 code via the same WASM).
- The WASM build flags / packaging path / lazy-load strategy.

**Cannot change without v17 re-compile + KAT bump:**
- Step 1's `DOMAIN_TAG` / separator / SHA-256.
- Step 4's "circuit hashes the ENTIRE ciphertext bytes" — if circuit cost forces a Merkle-tree variant, that IS a circuit-side change and forces a v17 bump.
- The blob header layout in Step 5 (offsets, schema=17, slot meanings).

**Spec freeze for circuits Task 2:** treat Steps 1, 4, 5 as **frozen for v17**. If the circuit cost from Step 4 is prohibitive (>10M constraints) we coordinate a Merkle-tree variant and bump to v17.1; do not silently switch.

## Open items (non-blocking)

- **Pinned canonical digest** for `tax_id_bytes = "1234567890"` — `circuits` computes once and pins; `fhe-ops` mirrors.
- **Pinned canonical ciphertext fixture** for the canonical digest under a fixed committee keypair (for circuits's KAT — they need deterministic ciphertext bytes to commit to). Strategy: `fhe-ops` Task 3 produces a fixed committee key + deterministic-rng-seeded encryption to emit one canonical ciphertext, hex-pin in this doc.
- **Precise measured `N`** — pending `/tmp/ct-size-probe` background build (kicked off; reports on next message).

## Why this is "best current" rather than "final"

Remaining open items:

1. **Circuit cost of in-circuit SHA-256 over `N = 362_526` bytes** — `circuits` will measure during their Task 2. If prove-time is prohibitive (>5s for the citizen-side wait), Merkleize per §"Budget implications" → `circuits`.
2. **Canonical pinned ciphertext** for the canonical Step-1 digest under a fixed committee keypair — `fhe-ops` Task 3 produces it via deterministic-RNG-seeded encryption; KAT pins it for cross-stream byte-equality validation.

Neither blocks the cross-stream contract being valid for development today — the construction shape (Steps 1-5) is firm; the wire-format byte counts in §"Pinned ciphertext byte size" are measured and final.
