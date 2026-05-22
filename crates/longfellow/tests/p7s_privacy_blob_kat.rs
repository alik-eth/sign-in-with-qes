//! Privacy (schema 17) prove/verify KAT — 3a verification modes.
//!
//! Exercises the privacy host path that runs alongside v16:
//! `p7s::build_witness` → `p7s::to_v17_privacy_blobs` →
//! `p7s_zk::privacy::prove_privacy` → `verify_privacy`.
//!
//! The privacy public blob is **133 bytes** — `4 schema(=17) |
//! 32 context_hash | 32 nonce | 65 issuer_pk` — v16's 165 minus the
//! 32-byte `enroll_nullifier`. The witness blob is **4912 bytes**,
//! byte-identical to v16's (the privacy circuit retains the
//! natural-person serialNumber validation, so it keeps the two
//! `subject_*_offset` u32s). The schema-17 / schema-16 version gates
//! mutually reject each other's blobs.
//!
//! The source `.qkb.p7s` fixture is mode-agnostic (the binding JSON is
//! identical across modes) so the v16 fixture drives the privacy KAT.

use longfellow::circuit_data::p7s_circuit_privacy_decompressed;
use longfellow::p7s_zk::privacy::{
    BLOB_SCHEMA_VERSION_PRIVACY, PUBLIC_BLOB_LEN_PRIVACY, WITNESS_BLOB_LEN_PRIVACY,
    derive_privacy_params, parse_public_blob_privacy, parse_witness_blob_privacy, prove_privacy,
    prove_privacy_with_circuit, verify_privacy, verify_privacy_with_circuit,
    verify_privacy_with_verifier,
};
use longfellow::p7s_zk::{P7sZkVerifier, parse_public_blob};

/// TestAnchorA synthetic source — the same 2-cert fixture the v16 blob
/// KAT uses; the binding JSON is mode-agnostic.
const SOURCE_P7S: &[u8] = include_bytes!("fixtures/p7s/testanchor-a-binding.qkb.p7s");

/// Pinned `gen_anchor_a_fixture.rs` generator input.
const CONTEXT: &[u8] = b"0x";

/// Build the witness + serialize the privacy blob pair; shared setup.
fn serialize_privacy() -> (Vec<u8>, Vec<u8>) {
    let witness = p7s::build_witness(SOURCE_P7S, CONTEXT)
        .expect("build_witness on the TestAnchorA fixture");
    p7s::to_v17_privacy_blobs(&witness).expect("to_v17_privacy_blobs")
}

/// Golden privacy witness blob — 4912 B (`circuit-tool`'s privacy
/// smoke gate `include_bytes!`s this).
const GOLDEN_PRIVACY_WITNESS: &[u8] =
    include_bytes!("fixtures/p7s/blobs/testanchor_a_privacy_witness.bin");
/// Golden privacy public blob — 133 B.
const GOLDEN_PRIVACY_PUBLIC: &[u8] =
    include_bytes!("fixtures/p7s/blobs/testanchor_a_privacy_public.bin");

/// Regeneration tool — overwrites the committed golden privacy
/// fixtures from the current `to_v17_privacy_blobs` output. Run
/// explicitly after a deliberate schema change:
/// `cargo test -p longfellow --release --test p7s_privacy_blob_kat -- --ignored regenerate`.
///
/// The witness/public blobs are deterministic — the `(fixture,
/// context)` pair fully determines the bytes, so a no-op re-run yields
/// no `git diff`. No proof fixture is written: Ligero's ZK blinding
/// makes proof bytes non-deterministic, and the `circuit-tool` privacy
/// smoke gate proves freshly anyway.
#[test]
#[ignore = "regen tool — run explicitly with --release --ignored regenerate"]
fn regenerate_privacy_golden_blobs() {
    let (witness_blob, public_blob) = serialize_privacy();
    std::fs::write(
        "tests/fixtures/p7s/blobs/testanchor_a_privacy_witness.bin",
        &witness_blob,
    )
    .expect("write golden privacy witness blob");
    std::fs::write(
        "tests/fixtures/p7s/blobs/testanchor_a_privacy_public.bin",
        &public_blob,
    )
    .expect("write golden privacy public blob");
}

#[test]
fn witness_blob_matches_golden_byte_for_byte() {
    let (witness_blob, _) = serialize_privacy();
    assert_eq!(
        witness_blob, GOLDEN_PRIVACY_WITNESS,
        "privacy witness blob drifted from the golden fixture",
    );
}

#[test]
fn public_blob_matches_golden_byte_for_byte() {
    let (_, public_blob) = serialize_privacy();
    assert_eq!(
        public_blob, GOLDEN_PRIVACY_PUBLIC,
        "privacy public blob drifted from the golden fixture",
    );
}

#[test]
fn public_blob_is_133_bytes_with_privacy_layout() {
    let (_, public_blob) = serialize_privacy();
    assert_eq!(public_blob.len(), 133, "privacy public blob is 133 bytes");
    assert_eq!(public_blob.len(), PUBLIC_BLOB_LEN_PRIVACY);

    // 4 schema | 32 context_hash | 32 nonce | 65 issuer_pk.
    let schema = u32::from_le_bytes(public_blob[0..4].try_into().unwrap());
    assert_eq!(schema, 17, "privacy public blob schema version is 17");
    assert_eq!(schema, BLOB_SCHEMA_VERSION_PRIVACY);
    assert_eq!(
        public_blob[68], 0x04,
        "issuer_pk at offset 68 is a SEC1 uncompressed point",
    );
}

#[test]
fn witness_blob_is_4912_bytes() {
    let (witness_blob, _) = serialize_privacy();
    // Byte-identical layout to v16 (the privacy circuit retains the
    // natural-person serialNumber gate) — only the schema version (17)
    // and the public blob differ.
    assert_eq!(witness_blob.len(), 4912, "privacy witness blob is 4912 bytes");
    assert_eq!(witness_blob.len(), WITNESS_BLOB_LEN_PRIVACY);
    let schema = u32::from_le_bytes(witness_blob[0..4].try_into().unwrap());
    assert_eq!(schema, 17, "privacy witness blob schema version is 17");
}

#[test]
fn privacy_blob_is_v16_blob_minus_enroll_nullifier() {
    // The privacy blob is structurally v16 minus the 32-byte
    // `enroll_nullifier`: context_hash + nonce are byte-identical, and
    // the trailing 65-byte issuer_pk is identical — only the nullifier
    // region (v16 [68..100]) is absent.
    let witness = p7s::build_witness(SOURCE_P7S, CONTEXT).expect("build_witness");
    let (_, v16_public) = p7s::to_v16_blobs(&witness).expect("to_v16_blobs");
    let (_, privacy_public) = p7s::to_v17_privacy_blobs(&witness).expect("to_v17_privacy_blobs");

    assert_eq!(v16_public.len(), 165);
    assert_eq!(privacy_public.len(), 133);
    // context_hash + nonce — v16 [4..68], privacy [4..68].
    assert_eq!(privacy_public[4..68], v16_public[4..68], "context_hash + nonce match v16");
    // issuer_pk — v16 [100..165] (after the 32-byte enroll_nullifier),
    // privacy [68..133].
    assert_eq!(privacy_public[68..133], v16_public[100..165], "issuer_pk matches v16");
}

#[test]
fn serialized_blobs_round_trip_through_privacy_parsers() {
    // Exercises the full privacy host path (build_witness → blob
    // serialization → the privacy blob parsers) without a circuit.
    let (witness_blob, public_blob) = serialize_privacy();

    let _parsed_witness = parse_witness_blob_privacy(&witness_blob)
        .expect("parse_witness_blob_privacy accepts to_v17_privacy_blobs output");

    let parsed_public = parse_public_blob_privacy(&public_blob)
        .expect("parse_public_blob_privacy accepts to_v17_privacy_blobs output");
    assert_eq!(parsed_public.issuer_pk[0], 0x04, "issuer_pk SEC1 tag");
}

#[test]
fn schema_16_and_17_blobs_are_mutually_rejected() {
    let witness = p7s::build_witness(SOURCE_P7S, CONTEXT).expect("build_witness");
    let (_, v16_public) = p7s::to_v16_blobs(&witness).expect("to_v16_blobs");
    let (_, privacy_public) = p7s::to_v17_privacy_blobs(&witness).expect("to_v17_privacy_blobs");

    // A v16 blob through the privacy parser — rejected at the v17 gate.
    assert!(
        parse_public_blob_privacy(&v16_public).is_err(),
        "privacy parser rejects a v16 (schema 16) public blob",
    );
    // A privacy blob through the v16 parser — rejected at the v16 gate.
    assert!(
        parse_public_blob(&privacy_public).is_err(),
        "v16 parser rejects a privacy (schema 17) public blob",
    );
}

/// Full end-to-end privacy prove → verify over a real `.p7s`. Mirrors
/// what `js_api::p7s_prove_privacy` does on the host (everything but
/// the wasm-bindgen wrapper).
#[test]
#[ignore = "long-running ECDSA proving (~5 s release / ~30 s debug) — \
            run with --release --ignored --test-threads=1"]
fn privacy_prove_chain_proves_and_verifies_a_real_p7s() {
    let (witness_blob, public_blob) = serialize_privacy();

    let proof = prove_privacy(&witness_blob, &public_blob).expect("prove_privacy");
    assert!(!proof.is_empty(), "privacy proof bytes are non-empty");
    assert_eq!(proof[0], 17, "privacy proof schema-version prefix is 17");

    let outputs = verify_privacy(&public_blob, &proof).expect("verify_privacy accepts the proof");

    // The verified public outputs must round-trip against the blob.
    let parsed = parse_public_blob_privacy(&public_blob).expect("parse privacy public blob");
    assert_eq!(outputs.context_hash, parsed.context_hash);
    assert_eq!(outputs.nonce, parsed.nonce);
    assert_eq!(outputs.issuer_pk, parsed.issuer_pk);
    assert_eq!(outputs.issuer_pk[0], 0x04, "issuer_pk is a SEC1 uncompressed point");
}

/// Prove + verify against an **explicit decompressed circuit blob** via
/// [`prove_privacy_with_circuit`] / [`verify_privacy_with_circuit`] —
/// the entry points the `circuit-tool` privacy smoke gate (#59) uses to
/// exercise a freshly-dumped circuit rather than the embedded asset.
#[test]
#[ignore = "long-running ECDSA proving (~5 s release / ~30 s debug) — \
            run with --release --ignored --test-threads=1"]
fn prove_and_verify_against_explicit_circuit_bytes() {
    let circuit = p7s_circuit_privacy_decompressed();
    let (witness_blob, public_blob) = serialize_privacy();

    let proof = prove_privacy_with_circuit(circuit, &witness_blob, &public_blob)
        .expect("prove_privacy_with_circuit");
    assert_eq!(proof[0], 17, "privacy proof schema-version prefix is 17");

    let outputs = verify_privacy_with_circuit(circuit, &public_blob, &proof)
        .expect("verify_privacy_with_circuit accepts the proof");
    assert_eq!(outputs.issuer_pk[0], 0x04, "issuer_pk is a SEC1 uncompressed point");
}

/// Build-once / verify-many: construct a `P7sZkVerifier` from the
/// privacy circuit ONCE (`derive_privacy_params` + `P7sZkVerifier::new`)
/// and verify repeatedly via `verify_privacy_with_verifier` with no
/// per-call circuit decode — the pattern `apps/api`'s `PrivacyVerifier`
/// uses, mirroring the v16 `ProofVerifier`.
#[test]
#[ignore = "long-running ECDSA proving (~5 s release / ~30 s debug) — \
            run with --release --ignored --test-threads=1"]
fn verify_privacy_with_a_prebuilt_verifier() {
    let circuit = p7s_circuit_privacy_decompressed();
    let (witness_blob, public_blob) = serialize_privacy();
    let proof = prove_privacy(&witness_blob, &public_blob).expect("prove_privacy");

    // Build the verifier once.
    let (hash_params, sig_params) =
        derive_privacy_params(circuit).expect("derive_privacy_params");
    let verifier = P7sZkVerifier::new(circuit, hash_params, sig_params)
        .expect("P7sZkVerifier::new on the privacy circuit");

    // Verify repeatedly against the SAME pre-built verifier.
    for _ in 0..2 {
        let outputs = verify_privacy_with_verifier(&verifier, &public_blob, &proof)
            .expect("verify_privacy_with_verifier accepts the proof");
        assert_eq!(outputs.issuer_pk[0], 0x04, "issuer_pk is a SEC1 uncompressed point");
    }
}
