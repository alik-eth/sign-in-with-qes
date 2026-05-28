//! v17 public-blob layout regression — parser round-trip against a
//! synthetic 165-byte buffer.
//!
//! Pin-point for `docs/superpowers/plans/2026-05-28-v2-plan-circuits.md`
//! §Task 3 Step 4: a v17 public blob carries the schema, byte order,
//! and field semantics the v2 spec defines:
//!
//!   `4 schema | 32 context_hash | 32 nonce | 65 issuer_pk |
//!    32 tax_id_commitment` = 165 B.
//!
//! The `enroll_nullifier` slot is repurposed and moves to the trailing
//! position; the parser explicitly rejects v16 blobs at the version
//! gate.

use longfellow::p7s_zk::{parse_public_blob, ParsedPublic};

const PUBLIC_BLOB_LEN: usize = 165;

/// Build a synthetic v17 blob with the four field slots painted with
/// recognizable bytes.
fn v17_blob_with(
    context_hash: u8,
    nonce: u8,
    issuer_pk_tail: u8,
    tax_id_commitment: u8,
) -> Vec<u8> {
    let mut blob = vec![0u8; PUBLIC_BLOB_LEN];
    blob[0..4].copy_from_slice(&17u32.to_le_bytes());
    blob[4..36].copy_from_slice(&[context_hash; 32]);
    blob[36..68].copy_from_slice(&[nonce; 32]);
    // issuer_pk: SEC1 uncompressed-point tag at byte 0 of the slot
    // (parser asserts this), tail filled with `issuer_pk_tail`.
    blob[68] = 0x04;
    blob[69..133].copy_from_slice(&[issuer_pk_tail; 64]);
    blob[133..165].copy_from_slice(&[tax_id_commitment; 32]);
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
    assert_eq!(parsed.tax_id_commitment, [0xCC; 32]);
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
fn v17_blob_is_exactly_165_bytes() {
    assert_eq!(PUBLIC_BLOB_LEN, 165);
    assert_eq!(
        4 + 32 + 32 + 65 + 32,
        PUBLIC_BLOB_LEN,
        "v17 spec layout sum"
    );
}
