//! Pre-compiled circuit-bytes asset surface.
//!
//! Single source of truth for the p7s circuit binary across all
//! consumers. The bytes were captured by the C++ vendor's
//! `p7s_dump_circuits` extern-C entry (Task #95 work-item 0); the
//! committed file is `crates/longfellow/circuits/p7s_circuit.bin.zst`.
//! As of v16 (the passkey / `holder_seed` removal) it holds the v16
//! p7s circuit; its filename and symbols carry no version suffix —
//! the schema version is tracked in-band, not in the asset name.
//!
//! Phase 2 redirects (#78-#82) consume this asset instead of relying on
//! `longfellow-sys`'s C++ static-data lookup. Phase 3 deletes the FFI
//! crate entirely; this module then becomes the only path for circuit
//! bytes.

use alloc::vec::Vec;

/// Decompress a zstd blob via the pure-Rust `ruzstd` decoder.
///
/// `ruzstd` replaces the C-backed `zstd` crate so the `prover` feature
/// compiles for `wasm32-unknown-unknown` (and other targets without a C
/// toolchain). Decode-only — the prover never compresses.
#[cfg(feature = "prover")]
fn zstd_decode(compressed: &[u8]) -> Vec<u8> {
    use std::io::Read;
    let mut decoder = ruzstd::streaming_decoder::StreamingDecoder::new(compressed)
        .expect("circuit fixture is a valid zstd stream");
    let mut decompressed = Vec::new();
    decoder
        .read_to_end(&mut decompressed)
        .expect("circuit fixture decompresses");
    decompressed
}

/// Raw zstd-compressed bytes of the p7s circuit binary.
///
/// Layout: `Circuit::<Field2_128>` + `Circuit::<FieldP256>` back-to-back,
/// per `crates/longfellow/src/p7s_zk/prover.rs::P7sZkProver::new`.
pub static P7S_CIRCUIT_ZST: &[u8] =
    include_bytes!("../circuits/p7s_circuit.bin.zst");

/// Decompress and cache the p7s circuit bytes.
///
/// First call pays the zstd decode (~1-5 ms typical); subsequent calls
/// return the cached `Vec<u8>` reference. Cached for the process
/// lifetime via `OnceLock`.
///
/// Gated to `feature = "prover"` because `zstd` itself is prover-only.
/// Verifier-only consumers carry their own decompression path or
/// receive raw bytes from the host.
#[cfg(feature = "prover")]
pub fn p7s_circuit_decompressed() -> &'static [u8] {
    use std::sync::OnceLock;
    static CACHE: OnceLock<Vec<u8>> = OnceLock::new();
    CACHE
        .get_or_init(|| zstd_decode(P7S_CIRCUIT_ZST))
        .as_slice()
}

/// Raw zstd-compressed bytes of the **privacy** p7s circuit binary
/// (3a verification modes, schema 17).
///
/// Same back-to-back layout as [`P7S_CIRCUIT_ZST`] —
/// `Circuit::<Field2_128>` (hash) + `Circuit::<FieldP256>` (sig) — but
/// the hash circuit is the privacy variant: invariant 12
/// (`enroll_nullifier`) and its 256-wire public output are removed
/// (`kHashPubTotal` 778 → 522). The sig circuit is byte-identical to
/// v16. Built offline by the C++ `p7s_dump_privacy_circuits` entry in
/// `vendor/longfellow-zk/lib/circuits/p7s/p7s_zk_privacy.cc`.
pub static P7S_CIRCUIT_PRIVACY_ZST: &[u8] =
    include_bytes!("../circuits/p7s_circuit_privacy.bin.zst");

/// Decompress and cache the privacy p7s circuit bytes.
///
/// Privacy analogue of [`p7s_circuit_decompressed`]; see that function
/// for the caching and `prover`-feature-gating rationale.
#[cfg(feature = "prover")]
pub fn p7s_circuit_privacy_decompressed() -> &'static [u8] {
    use std::sync::OnceLock;
    static CACHE: OnceLock<Vec<u8>> = OnceLock::new();
    CACHE
        .get_or_init(|| zstd_decode(P7S_CIRCUIT_PRIVACY_ZST))
        .as_slice()
}

/// Raw zstd-compressed bytes of the **adult** p7s circuit binary
/// (3b regular+adult, schema 18).
///
/// Same back-to-back layout as [`P7S_CIRCUIT_ZST`] —
/// `Circuit::<Field2_128>` (hash) + `Circuit::<FieldP256>` (sig) — built
/// by the C++ `p7s_dump_adult_circuits` entry in
/// `vendor/longfellow-zk/lib/circuits/p7s/p7s_zk_adult.cc`. The hash
/// circuit layers an adulthood-invariant module on top of v16:
/// `kHashPubTotal` 778 → 810 (the 32-wire `reference_date` public input
/// is added before the MAC region), `num_inputs` 258428 → 258471
/// (+32 public + +11 private `unzr_offset_in_tbs`). The sig circuit is
/// byte-identical to v16.
pub static P7S_CIRCUIT_ADULT_ZST: &[u8] =
    include_bytes!("../circuits/p7s_circuit_adult.bin.zst");

/// Decompress and cache the adult p7s circuit bytes.
///
/// Adult analogue of [`p7s_circuit_decompressed`]; see that function for
/// the caching and `prover`-feature-gating rationale.
#[cfg(feature = "prover")]
pub fn p7s_circuit_adult_decompressed() -> &'static [u8] {
    use std::sync::OnceLock;
    static CACHE: OnceLock<Vec<u8>> = OnceLock::new();
    CACHE
        .get_or_init(|| zstd_decode(P7S_CIRCUIT_ADULT_ZST))
        .as_slice()
}

/// Raw zstd-compressed bytes of the **privacy+adult** p7s circuit binary
/// (3b privacy+adult, schema 19).
///
/// Same back-to-back layout as the other p7s circuits. Built by the C++
/// `p7s_dump_privacy_adult_circuits` entry in
/// `vendor/longfellow-zk/lib/circuits/p7s/p7s_zk_privacy_adult.cc`. The
/// hash circuit layers the adulthood-invariant module on top of the 3a
/// privacy base: `kHashPubTotal` 522 → 554 (+32 `reference_date`),
/// `num_inputs` 254716 → 254759 (+32 +11). The sig circuit is
/// byte-identical to v16/v17.
pub static P7S_CIRCUIT_PRIVACY_ADULT_ZST: &[u8] =
    include_bytes!("../circuits/p7s_circuit_privacy_adult.bin.zst");

/// Decompress and cache the privacy+adult p7s circuit bytes.
#[cfg(feature = "prover")]
pub fn p7s_circuit_privacy_adult_decompressed() -> &'static [u8] {
    use std::sync::OnceLock;
    static CACHE: OnceLock<Vec<u8>> = OnceLock::new();
    CACHE
        .get_or_init(|| zstd_decode(P7S_CIRCUIT_PRIVACY_ADULT_ZST))
        .as_slice()
}

/// Raw zstd-compressed bytes of the mdoc circuit binary.
///
/// Layout: `Circuit::<FieldP256>` (signature) + `Circuit::<Field2_128>`
/// (hash) back-to-back, as serialized by the C++ vendor's
/// `generate_circuit` and decoded by
/// [`crate::mdoc_zk::common_initialization`] (Task #3 item 2). The
/// committed file is `crates/longfellow/circuits/mdoc_circuit.bin.zst`
/// (349 KB compressed, 118 MB raw, raw sha256 `568cf594...6dd4`); the v12
/// hash circuit has `npub = 2296` (696 ISRG baseline + 1600 v12 wires).
pub static MDOC_CIRCUIT_ZST: &[u8] =
    include_bytes!("../circuits/mdoc_circuit.bin.zst");

/// Decompress and cache the mdoc circuit bytes.
///
/// First call pays the zstd decode; subsequent calls return the cached
/// `Vec<u8>` reference. Cached for the process lifetime via `OnceLock`.
///
/// Gated to `feature = "prover"` because `zstd` itself is prover-only.
/// Verifier-only (`--features verifier --no-default-features`) consumers
/// receive the raw decompressed bytes from the host (the SP1 wrapper) and
/// pass them straight to [`crate::mdoc_zk::verify_v12_with_circuit`].
#[cfg(feature = "prover")]
pub fn mdoc_circuit_decompressed() -> &'static [u8] {
    use std::sync::OnceLock;
    static CACHE: OnceLock<Vec<u8>> = OnceLock::new();
    CACHE
        .get_or_init(|| zstd_decode(MDOC_CIRCUIT_ZST))
        .as_slice()
}
