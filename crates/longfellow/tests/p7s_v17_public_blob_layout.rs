//! v17 public-blob layout regression — parser round-trip against a
//! synthetic 362_691-byte buffer + ciphertext-digest gate.
//!
//! Pin-point for `docs/superpowers/plans/2026-05-28-v2-plan-circuits.md`
//! §Task 3 Step 4: a v17 public blob carries the schema, byte order,
//! and field semantics the v2 spec (CRISP-canonical) defines:
//!
//!   `4 schema | 32 context_hash | 32 nonce | 65 issuer_pk |
//!    32 tax_id_ct_digest | 362_526 tax_id_ciphertext` = 362_691 B.
//!
//! The `enroll_nullifier` slot is repurposed as `tax_id_ct_digest`
//! (SHA-256 of the BFV ciphertext tail); the parser explicitly rejects
//! v16 blobs at the version gate and length-mismatched ciphertext
//! tails.

use longfellow::p7s_zk::{
    parse_public_blob, verify_ciphertext_digest, ParsedPublic,
};
use sha2::{Digest, Sha256};

const PUBLIC_BLOB_HEADER_LEN: usize = 165;
const TAX_ID_CIPHERTEXT_LEN: usize = 362_526;
const PUBLIC_BLOB_LEN: usize = PUBLIC_BLOB_HEADER_LEN + TAX_ID_CIPHERTEXT_LEN;

/// Build a synthetic v17 blob whose header slots are painted with
/// recognizable bytes and whose ciphertext tail + in-header digest
/// are mutually consistent.
fn v17_blob_with(
    context_hash: u8,
    nonce: u8,
    issuer_pk_tail: u8,
    ciphertext_fill: u8,
) -> Vec<u8> {
    let mut blob = vec![0u8; PUBLIC_BLOB_LEN];
    blob[0..4].copy_from_slice(&17u32.to_le_bytes());
    blob[4..36].copy_from_slice(&[context_hash; 32]);
    blob[36..68].copy_from_slice(&[nonce; 32]);
    // issuer_pk: SEC1 uncompressed-point tag at byte 0 of the slot
    // (parser asserts this), tail filled with `issuer_pk_tail`.
    blob[68] = 0x04;
    blob[69..133].copy_from_slice(&[issuer_pk_tail; 64]);
    // Ciphertext tail starts at offset 165; the digest is its SHA-256.
    let tail = vec![ciphertext_fill; TAX_ID_CIPHERTEXT_LEN];
    let digest: [u8; 32] = Sha256::digest(&tail).into();
    blob[133..165].copy_from_slice(&digest);
    blob[165..PUBLIC_BLOB_LEN].copy_from_slice(&tail);
    blob
}

#[test]
fn v17_blob_round_trips_through_parser() {
    let blob = v17_blob_with(0xAA, 0xBB, 0xDD, 0xCC);
    let parsed: ParsedPublic = parse_public_blob(&blob).expect("v17 blob parses");
    assert_eq!(parsed.context_hash, [0xAA; 32]);
    assert_eq!(parsed.nonce, [0xBB; 32]);
    assert_eq!(parsed.issuer_pk[0], 0x04);
    assert_eq!(&parsed.issuer_pk[1..], &[0xDD; 64]);
    let expected_digest: [u8; 32] = Sha256::digest([0xCC; TAX_ID_CIPHERTEXT_LEN]).into();
    assert_eq!(parsed.tax_id_ct_digest, expected_digest);
    assert_eq!(parsed.tax_id_ciphertext.len(), TAX_ID_CIPHERTEXT_LEN);
    assert!(parsed.tax_id_ciphertext.iter().all(|&b| b == 0xCC));
}

#[test]
fn v17_blob_passes_verify_ciphertext_digest() {
    let blob = v17_blob_with(0xAA, 0xBB, 0xDD, 0xCC);
    verify_ciphertext_digest(&blob).expect("digest must match SHA-256 of tail");
}

#[test]
fn v17_blob_with_mismatched_tail_rejected() {
    let mut blob = v17_blob_with(0xAA, 0xBB, 0xDD, 0xCC);
    // Flip one byte deep in the tail — digest no longer matches.
    blob[200_000] ^= 0xFF;
    let err = verify_ciphertext_digest(&blob)
        .expect_err("tail mutation must break digest equality");
    assert!(
        format!("{err:#}").contains("tail mismatch"),
        "unexpected error: {err:#}"
    );
}

#[test]
fn v16_schema_blob_rejected_by_v17_parser() {
    let mut blob = v17_blob_with(0xAA, 0xBB, 0xDD, 0xCC);
    blob[0..4].copy_from_slice(&16u32.to_le_bytes());
    let err = parse_public_blob(&blob).expect_err("v16 schema must be rejected");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("public schema version mismatch"),
        "unexpected error: {msg}"
    );
}

#[test]
fn malformed_issuer_pk_tag_rejected() {
    let mut blob = v17_blob_with(0xAA, 0xBB, 0xDD, 0xCC);
    // Flip the SEC1 0x04 uncompressed-point tag to a malformed value.
    blob[68] = 0x05;
    assert!(parse_public_blob(&blob).is_err());
}

#[test]
fn trailing_byte_rejected() {
    let mut blob = v17_blob_with(0xAA, 0xBB, 0xDD, 0xCC);
    blob.push(0x00);
    assert!(parse_public_blob(&blob).is_err());
}

#[test]
fn short_blob_rejected() {
    // A 165 B v16-sized blob (header only) MUST fail at the
    // tail-length check.
    let mut blob = v17_blob_with(0xAA, 0xBB, 0xDD, 0xCC);
    blob.truncate(165);
    assert!(parse_public_blob(&blob).is_err());
    assert!(verify_ciphertext_digest(&blob).is_err());
}

#[test]
fn v17_blob_is_exactly_362691_bytes() {
    assert_eq!(PUBLIC_BLOB_LEN, 362_691);
    assert_eq!(
        4 + 32 + 32 + 65 + 32 + TAX_ID_CIPHERTEXT_LEN,
        PUBLIC_BLOB_LEN,
        "v17 spec layout sum (165 B header + BFV ciphertext tail)"
    );
}
