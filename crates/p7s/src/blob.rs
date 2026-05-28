//! v17 witness / public blob serializer.
//!
//! Inverse of the Longfellow prover's
//! `p7s_zk::parser::{parse_witness_blob, parse_public_blob}`. Converts
//! the offsets-based [`P7sWitness`] produced by [`crate::build_witness`]
//! plus a caller-supplied BFV `tax_id_ciphertext` into the two flat,
//! schema-versioned byte buffers the Longfellow p7s prover consumes:
//!
//!   * the **witness blob** — the private input (raw `signed_content`,
//!     `cert_tbs`, `signedAttrs`, the two ECDSA `(r, s)` pairs, and
//!     every byte offset the circuit's structural parser walks). v17
//!     is byte-identical to v16: only public outputs flipped.
//!   * the **public blob** — the statement the verifier checks the
//!     proof against. v17 (CRISP-canonical) layout:
//!     `4 schema | 32 context_hash | 32 nonce | 65 issuer_pk |
//!      32 tax_id_ct_digest | 362_526 tax_id_ciphertext` = 362_691 B.
//!
//! v17 (CRISP-canonical FHE eligibility — supersedes v16): the 32-byte
//! `enroll_nullifier` public-output slot is repurposed as
//! `tax_id_ct_digest` — `SHA-256(tax_id_ciphertext)` where the
//! ciphertext is the browser-produced BFV encryption of `H(tax_id)`
//! under the ciphernode committee's public key. The ciphertext itself
//! is appended out-of-circuit as a tail; the proof binds it by digest
//! equality (Task 2 bakes the in-circuit SHA-256 over the tail).
//!
//! The 165 B header layout is a **frozen ABI** baked into the
//! pre-compiled p7s circuit. Every constant below mirrors
//! `longfellow`'s `p7s_zk::layout`.

use sha2::{Digest, Sha256};

use crate::{P7sError, P7sWitness};

// ── Frozen v17 blob ABI (mirror of longfellow `p7s_zk::layout`) ──────
// Any change here MUST be matched in longfellow's `layout.rs` and the
// pre-compiled circuit.

/// Wire-format schema version baked into both blobs (v17 —
/// CRISP-canonical FHE-eligibility: `enroll_nullifier` slot is
/// repurposed as `tax_id_ct_digest`; BFV ciphertext rides in a
/// 362_526-byte tail after the 165 B header).
const BLOB_SCHEMA_VERSION: u32 = 17;
/// Padded `context_bytes` length.
const CONTEXT_MAX_BYTES: usize = 32;
/// Padded `signed_content` length.
const MAX_SIGNED_CONTENT: usize = 1024;
/// `nonce` JSON field, lowercase hex (32 bytes × 2).
const NONCE_HEX_LEN: usize = 64;
/// Padded `cert_tbs` length (32 SHA blocks × 64).
const CERT_TBS_MAX_BYTES: usize = 2048;
/// Padded `signedAttrs` length (24 SHA blocks × 64).
const SIGNED_ATTRS_MAX_BYTES: usize = 1536;
/// Decoded freshness nonce length.
const NONCE_BYTES: usize = 32;

/// Serialized witness-blob length (v17). Byte-identical to v16: the v17
/// cut-over only repurposes a public-output slot — no witness-side
/// fields change.
pub const WITNESS_BLOB_LEN: usize = 4912;

/// v17 public-blob **header** length: the in-circuit prefix the
/// Longfellow circuit consumes. `4 schema | 32 context_hash |
/// 32 nonce | 65 issuer_pk | 32 tax_id_ct_digest` = 165 B.
pub const PUBLIC_BLOB_HEADER_LEN: usize = 165;

/// v17 BFV-`tax_id_ciphertext` tail length, in bytes. Pinned by
/// `fhe-ops` Task 3 (`1fef804`) for Enclave's `SecureThreshold8192`
/// parameter set (poly degree 8192, plaintext modulus `t = 2^17`,
/// 6-moduli ciphertext modulus). Verified against the vendored
/// Enclave wasm shim; deterministic in BFV params.
pub const TAX_ID_CIPHERTEXT_LEN: usize = 362_526;

/// Serialized public-blob length (v17 total): 165 B header +
/// 362_526 B BFV ciphertext tail = 362,691 B (~354 KiB). Hard-fork
/// jump from v16's 165 B total.
pub const PUBLIC_BLOB_LEN: usize = PUBLIC_BLOB_HEADER_LEN + TAX_ID_CIPHERTEXT_LEN;

/// Serialize a parsed [`P7sWitness`] + browser-produced BFV
/// `tax_id_ciphertext` into the `(witness_blob, public_blob)` byte
/// pair the Longfellow p7s v17 prover consumes.
///
/// `to_v17_blobs` is purely a re-layout: it slices witnessed byte
/// ranges out of `witness.p7s_bytes`, translates the absolute offsets
/// into the circuit's relative form, DER-decodes the two ECDSA
/// signatures into raw `(r, s)` scalars, hashes `signed_content` /
/// `context` for the digests the public statement carries, and
/// derives the in-circuit `tax_id_ct_digest = SHA-256(tax_id_ciphertext)`
/// for the v17 commitment slot. The public blob carries the
/// host-extracted `issuer_pk` (v14 off-circuit anchor redesign), the
/// 32-byte digest, and the BFV ciphertext tail (362_526 B) the IdP
/// forwards verbatim to the ciphernode committee.
///
/// It performs **no** cryptographic verification — `build_witness`
/// already validated the credential — and **no** sanity-checks the
/// ciphertext bytes themselves: the caller is responsible for the
/// BFV-encryption step (browser-side Enclave wasm).
///
/// # Errors
/// Returns [`P7sError::Blob`] if any witnessed range falls outside the
/// p7s bytes, a fixed-size field overflows its frozen circuit bound,
/// or `tax_id_ciphertext.len() != TAX_ID_CIPHERTEXT_LEN`; and
/// [`P7sError::BadSignature`] if either ECDSA signature fails to
/// DER-decode.
pub fn to_v17_blobs(
    witness: &P7sWitness,
    tax_id_ciphertext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), P7sError> {
    // v17 BFV ciphertext is exactly TAX_ID_CIPHERTEXT_LEN bytes
    // (`SecureThreshold8192`). Reject any drift here rather than
    // assemble a blob the longfellow parser will refuse.
    if tax_id_ciphertext.len() != TAX_ID_CIPHERTEXT_LEN {
        return Err(blob_err(format!(
            "tax_id_ciphertext length {} != expected v17 length {}",
            tax_id_ciphertext.len(),
            TAX_ID_CIPHERTEXT_LEN
        )));
    }

    let p7s = &witness.p7s_bytes;
    let o = &witness.offsets;

    // ── derive raw byte ranges from the absolute offsets ─────────────
    let signed_content = slice(p7s, o.signed_content_start, o.signed_content_len, "signed_content")?;
    let cert_tbs = slice(p7s, o.cert_tbs_start, o.cert_tbs_len, "cert_tbs")?;
    let signed_attrs = slice(p7s, o.signed_attrs_start, o.signed_attrs_len, "signed_attrs")?;
    let nonce_hex = slice(p7s, o.json_nonce_start, o.json_nonce_len, "json_nonce")?;
    let cert_sig_der = slice(p7s, o.cert_sig_start, o.cert_sig_len, "cert_sig")?;
    let content_sig_der = slice(p7s, o.content_sig_start, o.content_sig_len, "content_sig")?;
    // v17 dropped the in-circuit placeholder derivation from the
    // serialNumber; the digest now comes from SHA-256(tax_id_ciphertext).
    // The serialNumber is still witnessed (invariant 7) but isn't
    // consumed at the blob-serializer layer any more.
    let _stable_id = slice(p7s, o.subject_sn_start, o.subject_sn_len, "subject_sn")?;

    // Exact-length JSON hex fields the circuit hard-codes.
    expect_len(nonce_hex.len(), NONCE_HEX_LEN, "json_nonce hex")?;

    // Absolute → circuit-relative offsets (all relative to signed_content).
    let json_nonce_offset = rel(o.json_nonce_start, o.signed_content_start, "json_nonce")?;
    let json_context_offset = rel(o.json_context_start, o.signed_content_start, "json_context")?;
    let json_declaration_offset =
        rel(o.json_declaration_start, o.signed_content_start, "json_declaration")?;

    // ECDSA DER signatures → raw 32-byte big-endian (r, s) scalars.
    let (cert_sig_r, cert_sig_s) = ecdsa_rs(cert_sig_der, "cert signature DER decode failed")?;
    let (content_sig_r, content_sig_s) =
        ecdsa_rs(content_sig_der, "content signature DER decode failed")?;

    // Prover-claimed message digest = SHA-256(signed_content).
    let message_digest: [u8; 32] = Sha256::digest(signed_content).into();

    // ── witness blob ─────────────────────────────────────────────────
    let mut w = Vec::with_capacity(WITNESS_BLOB_LEN);
    w.extend_from_slice(&BLOB_SCHEMA_VERSION.to_le_bytes());
    w.extend_from_slice(&u32_of(witness.context.len(), "context_len")?.to_le_bytes());
    w.extend_from_slice(&padded(&witness.context, CONTEXT_MAX_BYTES, "context")?);
    w.extend_from_slice(&u32_of(signed_content.len(), "signed_content_len")?.to_le_bytes());
    w.extend_from_slice(&padded(signed_content, MAX_SIGNED_CONTENT, "signed_content")?);
    // v15 (combined schema migration): no `json_pk_offset` / `pk_hex` —
    // the holder `pk` field was removed from the schema. v16 (remove
    // the passkey): no `json_holder_seed_commit_offset` / hex either.
    w.extend_from_slice(&json_nonce_offset.to_le_bytes());
    w.extend_from_slice(nonce_hex);
    w.extend_from_slice(&json_context_offset.to_le_bytes());
    w.extend_from_slice(&json_declaration_offset.to_le_bytes());
    w.extend_from_slice(&message_digest);
    w.extend_from_slice(&u32_of(cert_tbs.len(), "cert_tbs_len")?.to_le_bytes());
    w.extend_from_slice(&u32_of(o.cert_tbs_spki_offset, "cert_tbs_spki_offset")?.to_le_bytes());
    w.extend_from_slice(&padded(cert_tbs, CERT_TBS_MAX_BYTES, "cert_tbs")?);
    w.extend_from_slice(&cert_sig_r);
    w.extend_from_slice(&cert_sig_s);
    w.extend_from_slice(&u32_of(signed_attrs.len(), "signed_attrs_len")?.to_le_bytes());
    w.extend_from_slice(&u32_of(o.signed_attrs_md_offset, "signed_attrs_md_offset")?.to_le_bytes());
    w.extend_from_slice(&padded(signed_attrs, SIGNED_ATTRS_MAX_BYTES, "signed_attrs")?);
    w.extend_from_slice(&content_sig_r);
    w.extend_from_slice(&content_sig_s);
    w.extend_from_slice(
        &u32_of(o.subject_sn_offset_in_tbs, "subject_sn_offset_in_tbs")?.to_le_bytes(),
    );
    w.extend_from_slice(
        &u32_of(o.subject_dn_start_offset_in_tbs, "subject_dn_start_offset_in_tbs")?.to_le_bytes(),
    );
    // v14 (off-circuit anchor redesign): no `trust_anchor_index` — the
    // prover reads the issuer pubkey from the public blob. v16 (remove
    // the passkey): no trailing `holder_seed` either.
    if w.len() != WITNESS_BLOB_LEN {
        return Err(blob_err(format!(
            "witness blob length {} != {WITNESS_BLOB_LEN}",
            w.len()
        )));
    }

    // ── public blob ──────────────────────────────────────────────────
    let context_hash: [u8; 32] = Sha256::digest(&witness.context).into();
    let nonce = decode_hex::<NONCE_BYTES>(nonce_hex, "json_nonce")?;
    // v17 (CRISP-canonical): the digest is SHA-256 of the BFV
    // ciphertext the browser computed under the committee pubkey. The
    // in-circuit SHA-256 binding lives in the C++ circuit (Task 2);
    // here we just emit the bytes the proof commits to.
    let tax_id_ct_digest: [u8; 32] = Sha256::digest(tax_id_ciphertext).into();

    let mut p = Vec::with_capacity(PUBLIC_BLOB_LEN);
    p.extend_from_slice(&BLOB_SCHEMA_VERSION.to_le_bytes());
    p.extend_from_slice(&context_hash);
    p.extend_from_slice(&nonce);
    // v17 layout: issuer_pk precedes tax_id_ct_digest, which precedes
    // the BFV ciphertext tail.
    p.extend_from_slice(&witness.issuer_pk);
    p.extend_from_slice(&tax_id_ct_digest);
    // 165 B header sanity check before the tail is appended.
    debug_assert_eq!(p.len(), PUBLIC_BLOB_HEADER_LEN);
    p.extend_from_slice(tax_id_ciphertext);
    if p.len() != PUBLIC_BLOB_LEN {
        return Err(blob_err(format!(
            "public blob length {} != {PUBLIC_BLOB_LEN}",
            p.len()
        )));
    }

    Ok((w, p))
}

/// Wrap a message in [`P7sError::Blob`].
fn blob_err(msg: String) -> P7sError {
    P7sError::Blob(msg)
}

/// Borrow `bytes[start..start + len]`, with overflow- and bounds-safe
/// errors keyed by the field name.
fn slice<'a>(
    bytes: &'a [u8],
    start: usize,
    len: usize,
    what: &str,
) -> Result<&'a [u8], P7sError> {
    let end = start
        .checked_add(len)
        .ok_or_else(|| blob_err(format!("{what} range start+len overflows usize")))?;
    bytes
        .get(start..end)
        .ok_or_else(|| blob_err(format!(
            "{what} range [{start}..{end}] out of p7s bounds (p7s len {})",
            bytes.len()
        )))
}

/// Translate an absolute `p7s_bytes` offset into one relative to
/// `signed_content_start`, as a `u32`.
fn rel(abs: usize, base: usize, what: &str) -> Result<u32, P7sError> {
    let delta = abs
        .checked_sub(base)
        .ok_or_else(|| blob_err(format!("{what} offset {abs} precedes signed_content_start {base}")))?;
    u32_of(delta, what)
}

/// Narrow a `usize` to `u32`, erroring on overflow.
fn u32_of(v: usize, what: &str) -> Result<u32, P7sError> {
    u32::try_from(v).map_err(|_| blob_err(format!("{what} value {v} overflows u32")))
}

/// Assert an observed length equals the circuit-frozen expected length.
fn expect_len(got: usize, want: usize, what: &str) -> Result<(), P7sError> {
    if got != want {
        return Err(blob_err(format!("{what} length {got} != expected {want}")));
    }
    Ok(())
}

/// Zero-pad `src` to exactly `n` bytes; error if it overflows `n`.
fn padded(src: &[u8], n: usize, what: &str) -> Result<Vec<u8>, P7sError> {
    if src.len() > n {
        return Err(blob_err(format!(
            "{what} length {} exceeds circuit bound {n}",
            src.len()
        )));
    }
    let mut out = Vec::with_capacity(n);
    out.extend_from_slice(src);
    out.resize(n, 0);
    Ok(out)
}

/// DER-decode an ECDSA signature into raw 32-byte big-endian `(r, s)`.
fn ecdsa_rs(der: &[u8], what: &'static str) -> Result<([u8; 32], [u8; 32]), P7sError> {
    let sig = p256::ecdsa::Signature::from_der(der)
        .map_err(|_| P7sError::BadSignature(what))?;
    // `to_bytes()` yields the 64-byte fixed encoding: `r || s`, both
    // big-endian.
    let bytes = sig.to_bytes();
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&bytes[..32]);
    s.copy_from_slice(&bytes[32..]);
    Ok((r, s))
}

/// Decode `2 * N` lowercase/uppercase hex chars into an `N`-byte array.
fn decode_hex<const N: usize>(hex: &[u8], what: &str) -> Result<[u8; N], P7sError> {
    if hex.len() != 2 * N {
        return Err(blob_err(format!(
            "{what} hex length {} != expected {}",
            hex.len(),
            2 * N
        )));
    }
    let mut out = [0u8; N];
    for (i, pair) in hex.chunks_exact(2).enumerate() {
        out[i] = (hex_nibble(pair[0], what)? << 4) | hex_nibble(pair[1], what)?;
    }
    Ok(out)
}

/// Decode a single hex digit.
fn hex_nibble(b: u8, what: &str) -> Result<u8, P7sError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(blob_err(format!("{what}: bad hex char {b:#x}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padded_zero_extends_and_rejects_overflow() {
        assert_eq!(padded(&[1, 2, 3], 5, "x").unwrap(), vec![1, 2, 3, 0, 0]);
        assert_eq!(padded(&[], 2, "x").unwrap(), vec![0, 0]);
        assert!(padded(&[1, 2, 3], 2, "x").is_err());
    }

    #[test]
    fn decode_hex_round_trips() {
        let got: [u8; 3] = decode_hex(b"00ff10", "x").unwrap();
        assert_eq!(got, [0x00, 0xff, 0x10]);
        // Uppercase is accepted.
        let upper: [u8; 2] = decode_hex(b"DEAD", "x").unwrap();
        assert_eq!(upper, [0xde, 0xad]);
        // Wrong length and bad chars are rejected.
        assert!(decode_hex::<3>(b"00ff", "x").is_err());
        assert!(decode_hex::<2>(b"00zz", "x").is_err());
    }

    #[test]
    fn rel_subtracts_base_and_guards_underflow() {
        assert_eq!(rel(100, 40, "x").unwrap(), 60);
        assert!(rel(10, 40, "x").is_err());
    }

    #[test]
    fn slice_is_bounds_checked() {
        let buf = [0u8; 8];
        assert_eq!(slice(&buf, 2, 3, "x").unwrap().len(), 3);
        assert!(slice(&buf, 6, 4, "x").is_err());
        assert!(slice(&buf, usize::MAX, 1, "x").is_err());
    }

    #[test]
    fn blob_length_constants_match_field_sums() {
        // Witness blob: every field the Longfellow `parse_witness_blob`
        // reads (v17 — byte-identical to v16; only public outputs flip).
        let witness = 4 + 4 + CONTEXT_MAX_BYTES
            + 4 + MAX_SIGNED_CONTENT
            + 4 + NONCE_HEX_LEN
            + 4 + 4 // context / declaration offsets
            + 32 // message_digest
            + 4 + 4 + CERT_TBS_MAX_BYTES
            + 32 + 32 // cert (r, s)
            + 4 + 4 + SIGNED_ATTRS_MAX_BYTES
            + 32 + 32 // content (r, s)
            + 4 + 4; // sn / dn offsets
        assert_eq!(witness, WITNESS_BLOB_LEN);
        // Public blob (v17 header): `4 schema | 32 context_hash |
        // 32 nonce | 65 issuer_pk | 32 tax_id_ct_digest` = 165 B.
        let header = 4 + 32 + NONCE_BYTES + 65 /* issuer_pk */ + 32 /* tax_id_ct_digest */;
        assert_eq!(header, PUBLIC_BLOB_HEADER_LEN);
        assert_eq!(PUBLIC_BLOB_HEADER_LEN, 165);
        // v17 total: header + BFV ciphertext tail.
        assert_eq!(PUBLIC_BLOB_LEN, 165 + 362_526);
        assert_eq!(PUBLIC_BLOB_LEN, 362_691);
    }

    /// v17 layout regression — the schema/header byte offsets match
    /// the spec layout; the digest slot sits at offset 133 and the
    /// ciphertext tail starts at offset 165.
    /// Parser-roundtrip is exercised in
    /// `crates/longfellow/tests/p7s_v17_public_blob_layout.rs`
    /// (kept on the longfellow side to avoid a p7s → longfellow
    /// circular dep).
    #[test]
    fn v17_public_blob_field_offsets_match_spec_layout() {
        // `4 schema | 32 context_hash | 32 nonce | 65 issuer_pk |
        //  32 tax_id_ct_digest | 362_526 tax_id_ciphertext` = 362_691 B.
        let schema_off = 0;
        let context_hash_off = schema_off + 4;
        let nonce_off = context_hash_off + 32;
        let issuer_pk_off = nonce_off + NONCE_BYTES;
        let digest_off = issuer_pk_off + 65;
        let tail_off = digest_off + 32;
        assert_eq!(digest_off, 133);
        assert_eq!(tail_off, PUBLIC_BLOB_HEADER_LEN);
        assert_eq!(tail_off + TAX_ID_CIPHERTEXT_LEN, PUBLIC_BLOB_LEN);
    }
}
