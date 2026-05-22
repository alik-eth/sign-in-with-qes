//! End-to-end fixture test against the TestAnchorA synthetic fixture.
//!
//! Exercises the host pipeline: `build_witness`, `host_verify`
//! (cert-sig + content-sig), `compute_outputs` (binding_hash + nonce),
//! and the `enroll_nullifier_v12` helper.
//!
//! v16 (remove the passkey) dropped `holder_seed`, the per-app
//! `nullifier`, and the `enroll_commit` output; this test no longer
//! exercises any of them.
//!
//! The fixture was produced by `cargo run --bin gen_anchor_a_fixture` —
//! deterministic; running twice yields byte-identical bytes.

use p7s::{build_witness, compute_outputs, enroll_nullifier_v12, host_verify};
use sha2::{Digest, Sha256};

const FIXTURE: &[u8] = include_bytes!("../fixtures/testanchor-a-binding.qkb.p7s");

/// Stable_id pinned in the fixture's signer cert subject DN.
const STABLE_ID: [u8; 16] = *b"TINUA-1234567890";

// Note: under the v14 off-circuit trusted-list redesign `host_verify`
// extracts the issuer pubkey from the CMS `certificates` SET — there is
// no externally-supplied root-pk constant.

#[test]
fn fixture_parses_and_host_verifies() {
    let witness = build_witness(FIXTURE, b"0x").expect("build_witness must accept the fixture");
    host_verify(&witness).expect("host_verify must accept the fixture");
}

#[test]
fn fixture_outputs_match_pinned_values() {
    let witness = build_witness(FIXTURE, b"0x").unwrap();

    // nonce + binding_hash come from compute_outputs.
    let outputs = compute_outputs(&witness).unwrap();
    // binding_hash = SHA-256(stable_id) — pinned.
    let expected_binding: [u8; 32] = Sha256::digest(STABLE_ID).into();
    assert_eq!(outputs.binding_hash, expected_binding);

    // enroll_nullifier is non-zero (rules out a silent zero-init bug).
    let enroll_nullifier = enroll_nullifier_v12(&STABLE_ID);
    assert_ne!(enroll_nullifier, [0u8; 32]);
}

// ── Reproducibility / uniqueness invariants ────────────────────────
//
// Soundness properties of the design:
//   * `enroll_nullifier` depends ONLY on `stable_id` — the same
//     credential produces the same enroll_nullifier across all
//     contexts (sybil-1-write enforcement: an issuer can detect a
//     re-enrollment attempt regardless of which context the
//     re-enrolling holder claims).

#[test]
fn enroll_nullifier_is_deterministic() {
    // enroll_nullifier = SHA-256(0x02 || stable_id || ENROLL_DOMAIN_SEP).
    // It takes no context argument, so the same stable_id always
    // produces the same nullifier — re-deriving it for one credential
    // must yield identical bytes every time.
    let n1 = enroll_nullifier_v12(&STABLE_ID);
    let n2 = enroll_nullifier_v12(&STABLE_ID);
    assert_eq!(
        n1, n2,
        "enroll_nullifier must be a deterministic function of stable_id only",
    );
}

#[test]
fn enroll_nullifier_differs_per_credential() {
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
