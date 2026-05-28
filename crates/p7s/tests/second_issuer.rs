//! v14 second-issuer fixture test.
//!
//! The v14 off-circuit trusted-list redesign moved trust validation out
//! of the ZK circuit: the proof no longer constrains issuer membership
//! in a baked `kTrustAnchors[]` table — it merely *emits* the issuer
//! public key as a public output. `apps/api` must then check that key
//! against the EU trusted list in plaintext (Task #6). That check is
//! load-bearing: if it is weak, a self-signed cert sails through the ZK
//! layer.
//!
//! Testing the accept-trusted / reject-untrusted split needs a binding
//! whose emitted `issuer_pk` differs from the canonical TestAnchorA
//! fixture's. `gen_second_issuer_fixture` produces exactly that — a
//! CAdES-BES binding anchored under a DISTINCT issuer ("TestIssuerB").
//!
//! This test pins the properties Task #6 (and Task #8's untrusted-
//! issuer path) rely on:
//!   * the second-issuer fixture parses and is internally
//!     self-consistent (`host_verify` — its own chain is valid; it is
//!     "untrusted", not "malformed");
//!   * its host-extracted `issuer_pk` is a well-formed SEC1 point;
//!   * that `issuer_pk` is genuinely DISTINCT from TestAnchorA's — so a
//!     trusted-list that accepts one and rejects the other is testable;
//!   * the v15 public blob carries the emitted `issuer_pk` verbatim
//!     (the bytes `apps/api` reads back from a verified proof).
//!
//! Both fixtures are produced by deterministic generators
//! (`gen_anchor_a_fixture`, `gen_second_issuer_fixture`) — running either
//! twice yields byte-identical output.

use p7s::{
    build_witness, host_verify, to_v17_blobs, PUBLIC_BLOB_HEADER_LEN, PUBLIC_BLOB_LEN,
    TAX_ID_CIPHERTEXT_LEN,
};

/// Canonical TestAnchorA v12 fixture (`gen_anchor_a_fixture`).
const FIXTURE_ANCHOR_A: &[u8] =
    include_bytes!("../fixtures/testanchor-a-binding.qkb.p7s");

/// Second, distinct issuer — TestIssuerB (`gen_second_issuer_fixture`).
const FIXTURE_ISSUER_B: &[u8] =
    include_bytes!("../fixtures/testissuer-b-binding.qkb.p7s");

/// Dummy BFV ciphertext shape — zero bytes of the pinned length. v17
/// blob serialization doesn't constrain ciphertext contents (only
/// length); the digest is `SHA-256` of whatever bytes we pass. Real
/// BFV bytes arrive via the Enclave wasm shim in production; this is
/// the off-circuit-byte-shape regression here.
const DUMMY_CIPHERTEXT: &[u8] = &[0u8; TAX_ID_CIPHERTEXT_LEN];

#[test]
fn second_issuer_fixture_parses_and_host_verifies() {
    let witness = build_witness(FIXTURE_ISSUER_B, b"0x")
        .expect("build_witness must accept the second-issuer fixture");
    // host_verify checks the cert-sig chain under the extracted
    // issuer_pk: the fixture is "untrusted" (not on any trusted list),
    // but its OWN chain is internally valid and must verify.
    host_verify(&witness)
        .expect("host_verify must accept the second-issuer fixture (chain is self-consistent)");
}

#[test]
fn second_issuer_pk_is_well_formed_sec1() {
    let witness = build_witness(FIXTURE_ISSUER_B, b"0x").unwrap();
    assert_eq!(
        witness.issuer_pk[0], 0x04,
        "issuer_pk must be an uncompressed SEC1 point (0x04 tag)"
    );
    assert_eq!(witness.issuer_pk.len(), 65, "SEC1 uncompressed P-256 is 65 bytes");
}

#[test]
fn second_issuer_pk_differs_from_test_anchor_a() {
    let witness_a = build_witness(FIXTURE_ANCHOR_A, b"0x").unwrap();
    let witness_b = build_witness(FIXTURE_ISSUER_B, b"0x").unwrap();

    // The whole point of this fixture: a DISTINCT issuer. If these were
    // equal, the trusted-list accept/reject split (Task #6) and the
    // untrusted-issuer path (Task #8) would be untestable.
    assert_ne!(
        witness_a.issuer_pk, witness_b.issuer_pk,
        "the second-issuer fixture must anchor under a different issuer_pk than TestAnchorA",
    );
}

#[test]
fn second_issuer_pk_round_trips_through_v17_public_blob() {
    let witness = build_witness(FIXTURE_ISSUER_B, b"0x").unwrap();
    let (_witness_blob, public_blob) = to_v17_blobs(&witness, DUMMY_CIPHERTEXT)
        .expect("to_v17_blobs must serialize the second-issuer witness");
    assert_eq!(
        public_blob.len(),
        PUBLIC_BLOB_LEN,
        "v17 public blob is exactly {PUBLIC_BLOB_LEN} bytes (165 B header + 362_526 B BFV tail)",
    );
    assert_eq!(
        PUBLIC_BLOB_HEADER_LEN, 165,
        "v17 header length is the in-circuit 165 B prefix",
    );

    // v17 layout: issuer_pk occupies bytes 68..133 (after schema +
    // context_hash + nonce; before the 32-byte tax_id_ct_digest and
    // the 362_526-byte ciphertext tail). The exact bytes `apps/api`
    // reads back from a verified proof and checks against the EU
    // trusted list.
    let issuer_pk_off = 4 + 32 + 32;
    let emitted = &public_blob[issuer_pk_off..issuer_pk_off + 65];
    assert_eq!(
        emitted,
        witness.issuer_pk.as_slice(),
        "the v17 public blob must carry the host-extracted issuer_pk verbatim",
    );
}
