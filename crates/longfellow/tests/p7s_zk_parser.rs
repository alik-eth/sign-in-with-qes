//! Integration tests for the v12 p7s blob parsers.
//!
//! Lives outside `src/` so it doesn't pull in the (currently broken
//! at baseline) `mdoc_zk` test module — `cargo test -p longfellow --lib`
//! errors-out on pre-existing `Eq` derive issues in `mdoc_zk/layout.rs`,
//! unrelated to this work. Integration tests compile against the lib's
//! public API and don't trigger lib-internal `#[cfg(test)] mod tests`.

use longfellow::{
    ligero::LigeroParameters,
    p7s_zk::{P7sZkProver, P7sZkVerifier, layout::*, parse_public_blob, parse_witness_blob},
};

const SPKI_P256_PREFIX: [u8; SPKI_PREFIX_LEN] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
    0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
const SUBJECT_SN_ANCHOR: [u8; SUBJECT_SN_ANCHOR_LEN] =
    [0x30, 0x17, 0x06, 0x03, 0x55, 0x04, 0x05, 0x13, 0x10];
const SIGNED_ATTRS_MD_PREFIX: [u8; SIGNED_ATTRS_MD_PREFIX_LEN] = [
    0x30, 0x2f, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04, 0x31, 0x22,
    0x04, 0x20,
];

/// Build a minimal valid v16 witness blob. SPKI placed at cert_tbs[0],
/// SUBJECT_SN at cert_tbs[100..109]; messageDigest prefix at
/// signed_attrs[17..34] (offset 17 because the first byte of
/// signed_attrs MUST be the CAdES `[0] IMPLICIT` tag 0xA0).
fn build_valid_witness_blob() -> Vec<u8> {
    let mut blob = Vec::with_capacity(8192);
    blob.extend_from_slice(&BLOB_SCHEMA_VERSION.to_le_bytes());

    // context.
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&[0u8; CONTEXT_MAX_BYTES]);

    // signed_content.
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&[0u8; MAX_SIGNED_CONTENT]);

    // v15 (combined schema migration): no `json_pk_offset` / `pk_hex`.

    // nonce.
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&[b'0'; NONCE_HEX_LEN]);

    // context offset / declaration offset.
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&0u32.to_le_bytes());

    // v16 (remove the passkey): no `json_holder_seed_commit_offset` /
    // `holder_seed_commit_hex`.

    // message_digest.
    blob.extend_from_slice(&[0u8; MESSAGE_DIGEST_LEN]);

    // cert_tbs.
    let cert_tbs_len: u32 = 1024;
    blob.extend_from_slice(&cert_tbs_len.to_le_bytes());
    blob.extend_from_slice(&0u32.to_le_bytes()); // spki offset

    let mut cert_tbs = [0u8; CERT_TBS_MAX_BYTES];
    cert_tbs[..SPKI_PREFIX_LEN].copy_from_slice(&SPKI_P256_PREFIX);
    cert_tbs[SPKI_PREFIX_LEN] = 0x04; // SEC1 uncompressed-point tag
    cert_tbs[100..100 + SUBJECT_SN_ANCHOR_LEN].copy_from_slice(&SUBJECT_SN_ANCHOR);
    // v13 (Task #37): the serialNumber value (L = anchor[8] = 16 bytes,
    // at cert_tbs[109..125]) must be a valid ETSI EN 319 412-1
    // natural-person identifier — an `[A-Z]{5}-` prefix.
    cert_tbs[109..109 + 16].copy_from_slice(b"TINUA-1234567890");
    blob.extend_from_slice(&cert_tbs);

    // cert_sig (r, s).
    blob.extend_from_slice(&[0u8; ECDSA_SCALAR_LEN]);
    blob.extend_from_slice(&[0u8; ECDSA_SCALAR_LEN]);

    // signed_attrs.
    let signed_attrs_len: u32 = 512;
    blob.extend_from_slice(&signed_attrs_len.to_le_bytes());
    blob.extend_from_slice(&17u32.to_le_bytes()); // md_offset = 17

    let mut signed_attrs = [0u8; SIGNED_ATTRS_MAX_BYTES];
    signed_attrs[0] = 0xA0;
    signed_attrs[17..17 + SIGNED_ATTRS_MD_PREFIX_LEN]
        .copy_from_slice(&SIGNED_ATTRS_MD_PREFIX);
    blob.extend_from_slice(&signed_attrs);

    // content_sig (r, s).
    blob.extend_from_slice(&[0u8; ECDSA_SCALAR_LEN]);
    blob.extend_from_slice(&[0u8; ECDSA_SCALAR_LEN]);

    // invariant 7 offsets (the issuer pubkey lives in the public blob).
    blob.extend_from_slice(&100u32.to_le_bytes()); // subject_sn_offset
    blob.extend_from_slice(&0u32.to_le_bytes()); // subject_dn_start_offset

    // v16 (remove the passkey): no trailing `holder_seed`.

    blob
}

fn build_valid_public_blob() -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut blob = Vec::with_capacity(PUBLIC_BLOB_LEN);
    blob.extend_from_slice(&BLOB_SCHEMA_VERSION.to_le_bytes());
    blob.extend_from_slice(&[0u8; 32]);
    blob.extend_from_slice(&[0u8; NONCE_BYTES]);
    // v17 layout: issuer_pk before tax_id_ct_digest. The 65-byte
    // SEC1 issuer_pk's first byte must be the 0x04 uncompressed-point
    // tag.
    let mut issuer_pk = [0u8; PK_BYTES];
    issuer_pk[0] = 0x04;
    blob.extend_from_slice(&issuer_pk);
    // v17 BFV ciphertext tail + matching digest.
    let ciphertext = vec![0u8; TAX_ID_CIPHERTEXT_LEN];
    let digest: [u8; 32] = Sha256::digest(&ciphertext).into();
    blob.extend_from_slice(&digest);
    blob.extend_from_slice(&ciphertext);
    blob
}

#[test]
fn witness_round_trip_minimal() {
    let blob = build_valid_witness_blob();
    let parsed = parse_witness_blob(&blob).expect("minimal valid witness must parse");
    assert_eq!(parsed.context_len, 0);
    assert_eq!(parsed.signed_content_len, 0);
    assert_eq!(parsed.cert_tbs_len, 1024);
    assert_eq!(parsed.signed_attrs_len, 512);
    assert_eq!(parsed.subject_sn_offset_in_tbs, 100);
    assert_eq!(parsed.subject_dn_start_offset_in_tbs, 0);
}

#[test]
fn witness_rejects_wrong_schema() {
    let mut blob = build_valid_witness_blob();
    blob[0..4].copy_from_slice(&11u32.to_le_bytes());
    let err = parse_witness_blob(&blob).expect_err("wrong schema must reject");
    assert!(
        err.to_string().contains("schema version mismatch"),
        "unexpected error: {err}"
    );
}

#[test]
fn witness_rejects_bad_spki_prefix() {
    let mut blob = build_valid_witness_blob();
    // cert_tbs lives at byte offset 1184 within the blob (v16: −68
    // after the `json_holder_seed_commit_offset` + `holder_seed_commit_hex`
    // removal); corrupt its first byte.
    let cert_tbs_pos = 1184;
    blob[cert_tbs_pos] ^= 0xff;
    let err = parse_witness_blob(&blob).expect_err("bad SPKI must reject");
    assert!(
        err.to_string().contains("SPKI prefix mismatch"),
        "unexpected error: {err}"
    );
}

#[test]
fn witness_rejects_trailing_bytes() {
    let mut blob = build_valid_witness_blob();
    blob.push(0xff);
    let err = parse_witness_blob(&blob).expect_err("trailing bytes must reject");
    assert!(
        err.to_string().contains("trailing bytes after parse"),
        "unexpected error: {err}"
    );
}

#[test]
fn witness_rejects_dn_start_after_sn() {
    let mut blob = build_valid_witness_blob();
    let len = blob.len();
    // Tail layout (v16, offsets back from end): subject_sn_offset[4]
    // | subject_dn_start_offset[4]. So dn_start sits at len-4.
    let dn_start_pos = len - 4;
    blob[dn_start_pos..dn_start_pos + 4].copy_from_slice(&200u32.to_le_bytes());
    let err = parse_witness_blob(&blob).expect_err("dn_start >= sn must reject");
    assert!(
        err.to_string()
            .contains("subject_dn_start_offset must precede subject_sn_offset"),
        "unexpected error: {err}"
    );
}

#[test]
fn witness_rejects_first_byte_not_a0() {
    let mut blob = build_valid_witness_blob();
    // signed_attrs sits after cert_tbs (1386+4+4+2048+32+32+4+4 = 3514 from start
    // through cert_tbs+sigs+signed_attrs_len+md_offset = body of signed_attrs).
    // Easier: search for the 0xA0 byte and corrupt it.
    // Reverse find: signed_attrs body sits between byte (4+4+32+4+1024+4+130+4+64+4+4
    //                                                  +4+64+32+4+4+2048+32+32+4+4)
    //                                              = 1386 + 32 + 32 + 4 + 4 + 2048 + 32 + 32
    //                                              = 1386 + 2186 = ... messy.
    // The signed_attrs body is the only place we wrote 0xA0; flip it.
    let pos = blob.iter().position(|&b| b == 0xA0).expect("0xA0 must be present");
    blob[pos] = 0x00;
    let err = parse_witness_blob(&blob).expect_err("missing CAdES tag must reject");
    assert!(
        err.to_string()
            .contains("CAdES [0] IMPLICIT tag 0xA0"),
        "unexpected error: {err}"
    );
}

#[test]
fn public_round_trip() {
    use sha2::{Digest, Sha256};
    let blob = build_valid_public_blob();
    let parsed = parse_public_blob(&blob).expect("minimal valid public must parse");
    assert_eq!(parsed.issuer_pk[0], 0x04, "issuer_pk SEC1 tag");
    assert_eq!(parsed.context_hash, [0u8; 32]);
    // Digest matches SHA-256 of the all-zero ciphertext tail.
    let expected: [u8; 32] = Sha256::digest([0u8; TAX_ID_CIPHERTEXT_LEN]).into();
    assert_eq!(parsed.tax_id_ct_digest, expected);
    assert_eq!(parsed.tax_id_ciphertext.len(), TAX_ID_CIPHERTEXT_LEN);
}

#[test]
fn public_rejects_wrong_schema() {
    let mut blob = build_valid_public_blob();
    blob[0..4].copy_from_slice(&11u32.to_le_bytes());
    let err = parse_public_blob(&blob).expect_err("wrong schema must reject");
    assert!(
        err.to_string().contains("schema version mismatch"),
        "unexpected error: {err}"
    );
}

#[test]
fn public_rejects_bad_issuer_pk_tag() {
    let mut blob = build_valid_public_blob();
    // v17 layout: issuer_pk starts at byte 4 + 32 + NONCE_BYTES = 68;
    // its first byte is the SEC1 tag and must be 0x04.
    blob[4 + 32 + NONCE_BYTES] = 0x02;
    let err = parse_public_blob(&blob).expect_err("bad issuer_pk tag must reject");
    assert!(
        err.to_string().contains("SEC1 uncompressed point"),
        "unexpected error: {err}"
    );
}

#[test]
fn public_rejects_trailing_bytes() {
    let mut blob = build_valid_public_blob();
    blob.push(0x00);
    let err = parse_public_blob(&blob).expect_err("trailing bytes must reject");
    assert!(
        err.to_string().contains("trailing bytes after parse"),
        "unexpected error: {err}"
    );
}

#[test]
fn public_blob_length_is_362691() {
    // v17 public blob is 362_691 bytes: a 165 B header (4 schema +
    // 32 ctx_hash + 32 nonce + 65 issuer_pk + 32 tax_id_ct_digest)
    // followed by a 362_526 B BFV ciphertext tail. The 32-byte slot
    // v16 allocated to `enroll_nullifier` is repurposed and moves to
    // the in-header trailing position; the BFV ciphertext appended
    // after it is bound by digest equality.
    assert_eq!(build_valid_public_blob().len(), PUBLIC_BLOB_LEN);
    assert_eq!(PUBLIC_BLOB_LEN, 362_691);
    assert_eq!(PUBLIC_BLOB_HEADER_LEN, 165);
}

/// Stub Ligero parameters good enough to exercise the constructor's
/// type-system surface; not the canonical p7s values. Real parameters
/// arrive in #74 or #95.
fn stub_ligero_params() -> LigeroParameters {
    LigeroParameters {
        nreq: 189,
        witnesses_per_row: 64,
        quadratic_constraints_per_row: 64,
        block_size: 256,
        num_columns: 1024,
    }
}

#[test]
fn prover_rejects_empty_circuit_bytes() {
    let params = stub_ligero_params();
    match P7sZkProver::new(&[], params.clone(), params) {
        Ok(_) => panic!("empty circuit bytes must reject"),
        Err(e) => {
            let s = e.to_string();
            assert!(
                s.contains("p7s: failed to decode hash circuit") || s.contains("hash"),
                "unexpected error: {s}"
            );
        }
    }
}

#[test]
fn verifier_rejects_empty_circuit_bytes() {
    let params = stub_ligero_params();
    match P7sZkVerifier::new(&[], params.clone(), params) {
        Ok(_) => panic!("empty circuit bytes must reject"),
        Err(e) => {
            let s = e.to_string();
            assert!(
                s.contains("p7s: failed to decode hash circuit") || s.contains("hash"),
                "unexpected error: {s}"
            );
        }
    }
}
