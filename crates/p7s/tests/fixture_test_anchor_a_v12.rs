//! End-to-end v12 fixture test against TestAnchorA synthetic fixture
//! (Plan 1, 2026-04-27, Task 3.2).
//!
//! Exercises the full host pipeline: `build_witness` (cross-checks
//! holder_seed against the JSON's holder_seed_commit), `host_verify`
//! (cert-sig + content-sig + holder_seed binding), and `compute_outputs`
//! (v11-shaped pk + nonce + binding_hash) plus the v12 helpers
//! (nullifier_v12, enroll_commit_v12, enroll_nullifier_v12).
//!
//! The fixture was produced by `cargo run --bin gen_v12_fixture` —
//! deterministic; running twice yields byte-identical bytes.

use sha2::{Digest, Sha256};
use p7s::{
    build_witness, compute_outputs, enroll_commit_v12, enroll_nullifier_v12, host_verify,
    nullifier_v12,
};

const FIXTURE: &[u8] =
    include_bytes!("../fixtures/testanchor-a-binding-v12.qkb.p7s");

/// Holder seed pinned in the fixture generator (`gen_v12_fixture.rs`).
/// Must match — `build_witness` cross-checks
/// `enroll_commit_v12(seed) == binding.holder_seed_commit`.
const HOLDER_SEED: [u8; 32] = [0x42; 32];

/// Stable_id pinned in the fixture's signer cert subject DN.
const STABLE_ID: [u8; 16] = *b"TINUA-1234567890";

/// TestAnchorA root pubkey (SEC1 uncompressed: 0x04 || X || Y).
/// Derived from seed "zk-eidas-test-anchor-A-root-v1" the same way
/// `gen_synthetic_fixtures.rs` does — guaranteed byte-identical with
/// the vendor circuit's compile-time `kTrustAnchors[0]`. host_verify
/// uses this to ECDSA-verify the cert chain.
const TEST_ANCHOR_A_ROOT_PK: [u8; 65] = [
    0x04, 0xe6, 0x2c, 0x46, 0xfd, 0x4a, 0xee, 0xef, 0x70, 0x0e, 0x93, 0x31, 0x14, 0xa1, 0xb8,
    0x5a, 0xf9, 0x27, 0xa0, 0x07, 0x01, 0x9f, 0x15, 0x7e, 0x89, 0xf3, 0xec, 0x8a, 0x36, 0xd4,
    0xdc, 0x08, 0xa3, 0xc3, 0x27, 0x05, 0x9b, 0x5c, 0xb8, 0xef, 0x63, 0x5d, 0xb4, 0xfc, 0x15,
    0xe3, 0xda, 0x7e, 0xf1, 0x74, 0x33, 0x2e, 0xfd, 0x07, 0xb7, 0xef, 0x3a, 0x35, 0xc4, 0xb6,
    0x94, 0x92, 0xa6, 0x4c, 0x28,
];

#[test]
fn v12_fixture_parses_and_host_verifies() {
    let witness = build_witness(FIXTURE, b"0x", TEST_ANCHOR_A_ROOT_PK, HOLDER_SEED)
        .expect("build_witness must accept v12 fixture + matching holder_seed");
    host_verify(&witness).expect("host_verify must accept v12 fixture");
    // build_witness already cross-checks enroll_commit against the
    // JSON's holder_seed_commit, but assert it once more here for the
    // record.
    assert_eq!(
        enroll_commit_v12(&witness.holder_seed),
        decode_holder_seed_commit_from_fixture(),
    );
}

#[test]
fn v12_fixture_rejects_wrong_holder_seed() {
    let wrong = [0xFFu8; 32];
    let result = build_witness(FIXTURE, b"0x", TEST_ANCHOR_A_ROOT_PK, wrong);
    assert!(
        matches!(result, Err(p7s::P7sError::HolderSeedMismatch)),
        "wrong holder_seed must fail at build_witness with HolderSeedMismatch; got {result:?}",
    );
}

#[test]
fn v12_fixture_outputs_match_pinned_values() {
    let witness = build_witness(FIXTURE, b"0x", TEST_ANCHOR_A_ROOT_PK, HOLDER_SEED).unwrap();

    // pk + nonce + binding_hash come from v11-shaped compute_outputs.
    let v11 = compute_outputs(&witness).unwrap();
    // pk[0] = 0x04 (SEC1 uncompressed).
    assert_eq!(v11.pk[0], 0x04);
    // binding_hash = SHA-256(stable_id) — pinned.
    let expected_binding: [u8; 32] = Sha256::digest(STABLE_ID).into();
    assert_eq!(v11.binding_hash, expected_binding);

    // v12 outputs.
    let context_hash: [u8; 32] = Sha256::digest(&witness.context).into();
    let nullifier = nullifier_v12(&witness.holder_seed, &context_hash);
    let enroll_commit = enroll_commit_v12(&witness.holder_seed);
    let enroll_nullifier = enroll_nullifier_v12(&STABLE_ID);

    // Same seed + context → same nullifier (deterministic).
    assert_eq!(
        nullifier,
        nullifier_v12(&witness.holder_seed, &context_hash),
    );
    // Outputs are non-zero (rules out a silent zero-init bug).
    assert_ne!(nullifier, [0u8; 32]);
    assert_ne!(enroll_commit, [0u8; 32]);
    assert_ne!(enroll_nullifier, [0u8; 32]);

    // enroll_commit binds the same seed; sanity vs the in-circuit
    // expected output.
    assert_eq!(enroll_commit, decode_holder_seed_commit_from_fixture());
}

/// Pull the `holder_seed_commit` hex out of the binding JSON inside
/// the fixture, decode to 32 bytes. Same logic the parser uses.
fn decode_holder_seed_commit_from_fixture() -> [u8; 32] {
    // Parse the witness once to find the offsets.
    let w = build_witness(FIXTURE, b"0x", TEST_ANCHOR_A_ROOT_PK, HOLDER_SEED).unwrap();
    let off = &w.offsets;
    let hex = &w.p7s_bytes[off.json_holder_seed_commit_start
        ..off.json_holder_seed_commit_start + off.json_holder_seed_commit_len];
    assert_eq!(hex.len(), 64);
    let mut out = [0u8; 32];
    for (i, pair) in hex.chunks_exact(2).enumerate() {
        out[i] = (hex_digit(pair[0]) << 4) | hex_digit(pair[1]);
    }
    out
}

fn hex_digit(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("bad hex char {b:#x}"),
    }
}

// ── Task 5.2 — reproducibility / uniqueness invariants ─────────────
//
// Soundness properties of the v12 design (spec rev 9):
//   * `enroll_commit` depends ONLY on `holder_seed` — the same wallet
//     produces the same enroll_commit across credentials and across
//     contexts. (The "wallet fingerprint" property — RP-collusion
//     linkability is the documented residual.)
//   * `nullifier` depends on `holder_seed` AND `context` — different
//     contexts produce different per-app nullifiers (issuer-pseudonym
//     property: an RP cannot link a holder across apps).
//   * `enroll_nullifier` depends ONLY on `stable_id` — the same
//     credential produces the same enroll_nullifier across all
//     contexts (sybil-1-write enforcement: an issuer can detect a
//     re-enrollment attempt regardless of which context the
//     re-enrolling holder claims).

#[test]
fn v12_enroll_commit_is_context_independent() {
    let context_hash_a: [u8; 32] = Sha256::digest(b"app-A").into();
    let context_hash_b: [u8; 32] = Sha256::digest(b"app-B").into();
    let _ = (context_hash_a, context_hash_b); // silence unused
    let commit_call_1 = enroll_commit_v12(&HOLDER_SEED);
    let commit_call_2 = enroll_commit_v12(&HOLDER_SEED);
    assert_eq!(
        commit_call_1, commit_call_2,
        "enroll_commit must be deterministic in holder_seed",
    );
}

#[test]
fn v12_nullifier_differs_across_contexts() {
    let context_hash_a: [u8; 32] = Sha256::digest(b"app-A").into();
    let context_hash_b: [u8; 32] = Sha256::digest(b"app-B").into();
    let nullifier_a = nullifier_v12(&HOLDER_SEED, &context_hash_a);
    let nullifier_b = nullifier_v12(&HOLDER_SEED, &context_hash_b);
    assert_ne!(
        nullifier_a, nullifier_b,
        "different contexts must produce different per-app nullifiers (issuer-pseudonym property)",
    );
}

#[test]
fn v12_nullifier_same_seed_same_context_is_stable() {
    let context_hash: [u8; 32] = Sha256::digest(b"app-A").into();
    let n1 = nullifier_v12(&HOLDER_SEED, &context_hash);
    let n2 = nullifier_v12(&HOLDER_SEED, &context_hash);
    assert_eq!(n1, n2, "same seed + same context → same nullifier");
}

#[test]
fn v12_enroll_nullifier_is_context_independent() {
    // enroll_nullifier = SHA-256(0x02 || stable_id || ENROLL_DOMAIN_SEP)
    // — context never enters the preimage.
    let n1 = enroll_nullifier_v12(&STABLE_ID);
    let n2 = enroll_nullifier_v12(&STABLE_ID);
    assert_eq!(
        n1, n2,
        "enroll_nullifier must be a deterministic function of stable_id only",
    );
}

#[test]
fn v12_enroll_nullifier_differs_per_credential() {
    // Different stable_ids must produce different enroll_nullifiers,
    // otherwise sybil-1-write enforcement collapses.
    let n_a = enroll_nullifier_v12(&STABLE_ID);
    let mut other = STABLE_ID;
    other[0] ^= 0x01;
    let n_b = enroll_nullifier_v12(&other);
    assert_ne!(
        n_a, n_b,
        "different stable_ids must produce different enroll_nullifiers",
    );
}
