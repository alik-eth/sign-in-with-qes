//! Adult (schemas 18 / 19) prove/verify KAT — 3b Proof of Adulthood.
//!
//! Exercises both adult host paths that run alongside v16 / privacy:
//!
//!   * **v18 regular+adult**:
//!     `p7s::build_witness` → `p7s::to_v18_adult_blobs` →
//!     `p7s_zk::adult::prove_adult` → `verify_adult`.
//!     Public blob: **169 bytes** (`4 schema(=18) | 32 ctx_hash |
//!     32 nonce | 32 enroll_nullifier | 65 issuer_pk | 4 reference_date`).
//!   * **v19 privacy+adult**:
//!     `p7s::build_witness` → `p7s::to_v19_privacy_adult_blobs` →
//!     `p7s_zk::adult::prove_privacy_adult` → `verify_privacy_adult`.
//!     Public blob: **137 bytes** (no `enroll_nullifier`).
//!   * Witness blob: **4916 bytes** (v16/v17 base + trailing
//!     `unzr_offset_in_tbs` u32 LE).
//!   * Under-18 negative case: proving the minor fixture must fail —
//!     the in-circuit `dob_int + 180000 <= reference_date` constraint
//!     is unsatisfiable.

use longfellow::circuit_data::{
    p7s_circuit_adult_decompressed, p7s_circuit_privacy_adult_decompressed,
};
use longfellow::p7s_zk::adult::{
    PUBLIC_BLOB_LEN_ADULT, PUBLIC_BLOB_LEN_PRIVACY_ADULT, WITNESS_BLOB_LEN_ADULT,
    WITNESS_BLOB_LEN_PRIVACY_ADULT, derive_adult_params, derive_privacy_adult_params,
    parse_public_blob_adult, parse_public_blob_privacy_adult, parse_witness_blob_adult,
    parse_witness_blob_privacy_adult, prove_adult, prove_adult_with_circuit, prove_privacy_adult,
    prove_privacy_adult_with_circuit, verify_adult, verify_adult_with_circuit,
    verify_adult_with_verifier, verify_privacy_adult, verify_privacy_adult_with_circuit,
    verify_privacy_adult_with_verifier,
};
use longfellow::p7s_zk::layout::{BLOB_SCHEMA_VERSION_ADULT, BLOB_SCHEMA_VERSION_PRIVACY_ADULT};
use longfellow::p7s_zk::{P7sZkVerifier, parse_public_blob};

/// 3b adult fixture (DOB 19900115).
const ADULT_P7S: &[u8] =
    include_bytes!("../../p7s/fixtures/testanchor-unzr-adult.qkb.p7s");
/// 3b under-18 fixture (DOB 20160523 — exactly 10 years before today).
const MINOR_P7S: &[u8] =
    include_bytes!("../../p7s/fixtures/testanchor-unzr-minor.qkb.p7s");

/// Pinned `gen_anchor_a_fixture.rs` generator input.
const CONTEXT: &[u8] = b"0x";

/// Pinned reference_date — `2026-05-23` as `YYYYMMDD`.
/// `dob_int + 180000 <= reference_date` ⇒ adult fixture passes,
/// minor fixture fails (`20160523 + 180000 = 20340523 > 20260523`).
const REFERENCE_DATE: u32 = 20260523;

/// Serialize the v18 adult blob pair against the adult fixture.
fn serialize_adult() -> (Vec<u8>, Vec<u8>) {
    let witness = p7s::build_witness(ADULT_P7S, CONTEXT).expect("build_witness adult fixture");
    p7s::to_v18_adult_blobs(&witness, REFERENCE_DATE).expect("to_v18_adult_blobs")
}

/// Serialize the v19 privacy+adult blob pair against the adult fixture.
fn serialize_privacy_adult() -> (Vec<u8>, Vec<u8>) {
    let witness = p7s::build_witness(ADULT_P7S, CONTEXT).expect("build_witness adult fixture");
    p7s::to_v19_privacy_adult_blobs(&witness, REFERENCE_DATE).expect("to_v19_privacy_adult_blobs")
}

// ───── Blob layout / parser pinning (no proving — fast) ────────────────

#[test]
fn v18_public_blob_is_169_bytes_with_adult_layout() {
    let (_, public_blob) = serialize_adult();
    assert_eq!(public_blob.len(), 169, "v18 public blob is 169 bytes");
    assert_eq!(public_blob.len(), PUBLIC_BLOB_LEN_ADULT);

    let schema = u32::from_le_bytes(public_blob[0..4].try_into().unwrap());
    assert_eq!(schema, 18, "v18 public blob schema version is 18");
    assert_eq!(schema, BLOB_SCHEMA_VERSION_ADULT);
    assert_eq!(
        public_blob[100], 0x04,
        "issuer_pk at offset 100 is a SEC1 uncompressed point",
    );
    let reference_date = u32::from_le_bytes(public_blob[165..169].try_into().unwrap());
    assert_eq!(
        reference_date, REFERENCE_DATE,
        "trailing reference_date is the value we pinned",
    );
}

#[test]
fn v19_public_blob_is_137_bytes_with_privacy_adult_layout() {
    let (_, public_blob) = serialize_privacy_adult();
    assert_eq!(public_blob.len(), 137, "v19 public blob is 137 bytes");
    assert_eq!(public_blob.len(), PUBLIC_BLOB_LEN_PRIVACY_ADULT);

    let schema = u32::from_le_bytes(public_blob[0..4].try_into().unwrap());
    assert_eq!(schema, 19, "v19 public blob schema version is 19");
    assert_eq!(schema, BLOB_SCHEMA_VERSION_PRIVACY_ADULT);
    assert_eq!(
        public_blob[68], 0x04,
        "issuer_pk at offset 68 is a SEC1 uncompressed point (privacy layout)",
    );
    let reference_date = u32::from_le_bytes(public_blob[133..137].try_into().unwrap());
    assert_eq!(reference_date, REFERENCE_DATE);
}

#[test]
fn adult_witness_blobs_are_4916_bytes_with_trailing_unzr_offset() {
    let (w18, _) = serialize_adult();
    let (w19, _) = serialize_privacy_adult();
    assert_eq!(w18.len(), 4916, "v18 witness blob is 4916 bytes");
    assert_eq!(w19.len(), 4916, "v19 witness blob is 4916 bytes");
    assert_eq!(w18.len(), WITNESS_BLOB_LEN_ADULT);
    assert_eq!(w19.len(), WITNESS_BLOB_LEN_PRIVACY_ADULT);

    let s18 = u32::from_le_bytes(w18[0..4].try_into().unwrap());
    let s19 = u32::from_le_bytes(w19[0..4].try_into().unwrap());
    assert_eq!(s18, 18, "v18 witness schema version");
    assert_eq!(s19, 19, "v19 witness schema version");

    // The trailing u32 LE is the `unzr_offset_in_tbs`. The fixture's
    // cert_tbs has the UA UNZR OID at a known offset; both v18 and v19
    // share the same cert (same DN, same UNZR extension shape).
    let off18 = u32::from_le_bytes(w18[4912..4916].try_into().unwrap());
    let off19 = u32::from_le_bytes(w19[4912..4916].try_into().unwrap());
    assert_eq!(off18, off19, "v18 and v19 unzr_offset_in_tbs match");
    assert!(off18 > 0, "unzr_offset_in_tbs is non-zero");
}

#[test]
fn serialized_blobs_round_trip_through_adult_parsers() {
    let (w18, p18) = serialize_adult();
    let parsed_w18 = parse_witness_blob_adult(&w18).expect("parse_witness_blob_adult");
    assert!(
        parsed_w18.unzr_offset_in_tbs.is_some(),
        "adult parser must surface unzr_offset_in_tbs",
    );
    let parsed_p18 = parse_public_blob_adult(&p18).expect("parse_public_blob_adult");
    assert_eq!(parsed_p18.reference_date, REFERENCE_DATE);
    assert_eq!(parsed_p18.issuer_pk[0], 0x04);

    let (w19, p19) = serialize_privacy_adult();
    let parsed_w19 =
        parse_witness_blob_privacy_adult(&w19).expect("parse_witness_blob_privacy_adult");
    assert!(parsed_w19.unzr_offset_in_tbs.is_some());
    let parsed_p19 =
        parse_public_blob_privacy_adult(&p19).expect("parse_public_blob_privacy_adult");
    assert_eq!(parsed_p19.reference_date, REFERENCE_DATE);
}

#[test]
fn schema_gates_reject_mutual_blobs() {
    let (w18, p18) = serialize_adult();
    let (w19, p19) = serialize_privacy_adult();

    // v16 / privacy parsers reject the adult blobs.
    assert!(
        parse_public_blob(&p18).is_err(),
        "v16 parser must reject a v18 public blob (length 169 ≠ 165)",
    );
    assert!(
        longfellow::p7s_zk::privacy::parse_public_blob_privacy(&p19).is_err(),
        "privacy parser must reject a v19 public blob (length 137 ≠ 133)",
    );
    // Cross-rejection: v18 vs v19.
    assert!(
        parse_public_blob_adult(&p19).is_err(),
        "adult parser must reject a v19 public blob",
    );
    assert!(
        parse_public_blob_privacy_adult(&p18).is_err(),
        "privacy+adult parser must reject a v18 public blob",
    );
    // v16 witness parser rejects an adult witness (extra trailing bytes,
    // different schema version).
    assert!(
        longfellow::p7s_zk::parse_witness_blob(&w18).is_err(),
        "v16 witness parser must reject a v18 witness blob",
    );
    assert!(
        longfellow::p7s_zk::privacy::parse_witness_blob_privacy(&w19).is_err(),
        "privacy witness parser must reject a v19 witness blob",
    );
}

// ───── Full prove/verify chain (long-running, gated by --ignored) ─────

/// End-to-end v18 (regular+adult) prove → verify against the embedded
/// adult circuit asset.
#[test]
#[ignore = "long-running ECDSA proving (~5 s release / ~30 s debug) — \
            run with --release --ignored --test-threads=1"]
fn adult_prove_chain_proves_and_verifies_a_real_p7s() {
    let (witness_blob, public_blob) = serialize_adult();

    let proof = prove_adult(&witness_blob, &public_blob).expect("prove_adult");
    assert!(!proof.is_empty(), "adult proof bytes are non-empty");
    assert_eq!(proof[0], 18, "adult proof schema-version prefix is 18");

    let outputs = verify_adult(&public_blob, &proof).expect("verify_adult accepts the proof");
    let parsed = parse_public_blob_adult(&public_blob).expect("parse adult public blob");
    assert_eq!(outputs.context_hash, parsed.context_hash);
    assert_eq!(outputs.nonce, parsed.nonce);
    assert_eq!(outputs.enroll_nullifier, parsed.enroll_nullifier);
    assert_eq!(outputs.issuer_pk, parsed.issuer_pk);
    assert_eq!(outputs.reference_date, REFERENCE_DATE);
}

/// End-to-end v19 (privacy+adult) prove → verify against the embedded
/// privacy+adult circuit asset.
#[test]
#[ignore = "long-running ECDSA proving (~5 s release / ~30 s debug) — \
            run with --release --ignored --test-threads=1"]
fn privacy_adult_prove_chain_proves_and_verifies_a_real_p7s() {
    let (witness_blob, public_blob) = serialize_privacy_adult();

    let proof = prove_privacy_adult(&witness_blob, &public_blob).expect("prove_privacy_adult");
    assert_eq!(proof[0], 19, "privacy+adult proof schema-version prefix is 19");

    let outputs = verify_privacy_adult(&public_blob, &proof)
        .expect("verify_privacy_adult accepts the proof");
    let parsed =
        parse_public_blob_privacy_adult(&public_blob).expect("parse privacy+adult public blob");
    assert_eq!(outputs.context_hash, parsed.context_hash);
    assert_eq!(outputs.nonce, parsed.nonce);
    assert_eq!(outputs.issuer_pk, parsed.issuer_pk);
    assert_eq!(outputs.reference_date, REFERENCE_DATE);
}

/// Under-18 negative — proving the minor fixture against either adult
/// circuit must fail (the in-circuit `dob_int + 180000 <= reference_date`
/// constraint is unsatisfiable when `dob_int = 20160523` and
/// `reference_date = 20260523`). The underlying sumcheck currently
/// `assert!`s on an unsatisfiable circuit, so the prover panics rather
/// than returning `Err` — `catch_unwind` accepts either as a pass.
#[test]
#[ignore = "long-running ECDSA proving — run with --release --ignored --test-threads=1"]
fn proving_an_under_18_fixture_against_v18_fails() {
    let witness = p7s::build_witness(MINOR_P7S, CONTEXT).expect("build_witness minor fixture");
    let (w, p) = p7s::to_v18_adult_blobs(&witness, REFERENCE_DATE).expect("to_v18_adult_blobs");
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prove_adult(&w, &p)));
    match panicked {
        Err(_) => { /* sumcheck panicked — expected for an unsatisfiable circuit */ }
        Ok(Err(_)) => { /* clean Err from prover — also fine */ }
        Ok(Ok(_)) => panic!(
            "proving the under-18 fixture against the v18 circuit must fail \
             (`dob_int + 180000 <= reference_date` should be unsatisfiable)",
        ),
    }
}

#[test]
#[ignore = "long-running ECDSA proving — run with --release --ignored --test-threads=1"]
fn proving_an_under_18_fixture_against_v19_fails() {
    let witness = p7s::build_witness(MINOR_P7S, CONTEXT).expect("build_witness minor fixture");
    let (w, p) = p7s::to_v19_privacy_adult_blobs(&witness, REFERENCE_DATE)
        .expect("to_v19_privacy_adult_blobs");
    let panicked =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prove_privacy_adult(&w, &p)));
    match panicked {
        Err(_) | Ok(Err(_)) => { /* fail as expected */ }
        Ok(Ok(_)) => panic!(
            "proving the under-18 fixture against the v19 circuit must fail",
        ),
    }
}

/// Build-once / verify-many for v18 — mirrors the 3a privacy path used
/// by `apps/api`'s `PrivacyVerifier`. `apps/api`'s adult verifiers
/// (Task #70) will use this shape.
#[test]
#[ignore = "long-running ECDSA proving — run with --release --ignored --test-threads=1"]
fn verify_adult_with_a_prebuilt_verifier() {
    let circuit = p7s_circuit_adult_decompressed();
    let (witness_blob, public_blob) = serialize_adult();
    let proof = prove_adult(&witness_blob, &public_blob).expect("prove_adult");

    let (hash_params, sig_params) =
        derive_adult_params(circuit).expect("derive_adult_params");
    let verifier = P7sZkVerifier::new(circuit, hash_params, sig_params)
        .expect("P7sZkVerifier::new on the adult circuit");

    for _ in 0..2 {
        let outputs = verify_adult_with_verifier(&verifier, &public_blob, &proof)
            .expect("verify_adult_with_verifier accepts the proof");
        assert_eq!(outputs.reference_date, REFERENCE_DATE);
    }
}

#[test]
#[ignore = "long-running ECDSA proving — run with --release --ignored --test-threads=1"]
fn verify_privacy_adult_with_a_prebuilt_verifier() {
    let circuit = p7s_circuit_privacy_adult_decompressed();
    let (witness_blob, public_blob) = serialize_privacy_adult();
    let proof = prove_privacy_adult(&witness_blob, &public_blob).expect("prove_privacy_adult");

    let (hash_params, sig_params) =
        derive_privacy_adult_params(circuit).expect("derive_privacy_adult_params");
    let verifier = P7sZkVerifier::new(circuit, hash_params, sig_params)
        .expect("P7sZkVerifier::new on the privacy+adult circuit");

    for _ in 0..2 {
        let outputs = verify_privacy_adult_with_verifier(&verifier, &public_blob, &proof)
            .expect("verify_privacy_adult_with_verifier accepts the proof");
        assert_eq!(outputs.reference_date, REFERENCE_DATE);
    }
}

/// Prove + verify against an **explicit decompressed circuit blob** —
/// the entry point `circuit-tool`'s 4-circuit smoke gate (#68) will use.
#[test]
#[ignore = "long-running ECDSA proving — run with --release --ignored --test-threads=1"]
fn prove_and_verify_v18_against_explicit_circuit_bytes() {
    let circuit = p7s_circuit_adult_decompressed();
    let (witness_blob, public_blob) = serialize_adult();
    let proof = prove_adult_with_circuit(circuit, &witness_blob, &public_blob)
        .expect("prove_adult_with_circuit");
    let outputs = verify_adult_with_circuit(circuit, &public_blob, &proof)
        .expect("verify_adult_with_circuit accepts the proof");
    assert_eq!(outputs.reference_date, REFERENCE_DATE);
}

#[test]
#[ignore = "long-running ECDSA proving — run with --release --ignored --test-threads=1"]
fn prove_and_verify_v19_against_explicit_circuit_bytes() {
    let circuit = p7s_circuit_privacy_adult_decompressed();
    let (witness_blob, public_blob) = serialize_privacy_adult();
    let proof = prove_privacy_adult_with_circuit(circuit, &witness_blob, &public_blob)
        .expect("prove_privacy_adult_with_circuit");
    let outputs = verify_privacy_adult_with_circuit(circuit, &public_blob, &proof)
        .expect("verify_privacy_adult_with_circuit accepts the proof");
    assert_eq!(outputs.reference_date, REFERENCE_DATE);
}
