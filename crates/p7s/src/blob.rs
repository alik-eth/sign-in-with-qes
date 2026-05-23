//! v13 witness / public blob serializer.
//!
//! Inverse of the Longfellow prover's
//! `p7s_zk::parser::{parse_witness_blob, parse_public_blob}`. Converts
//! the offsets-based [`P7sWitness`] produced by [`crate::build_witness`]
//! into the two flat, schema-versioned byte buffers the Longfellow p7s
//! prover consumes:
//!
//!   * the **witness blob** — the private input (raw `signed_content`,
//!     `cert_tbs`, `signedAttrs`, the two ECDSA `(r, s)` pairs, and
//!     every byte offset the circuit's structural parser walks);
//!   * the **public blob** — the statement the verifier checks the
//!     proof against (`context_hash`, `nonce`, `enroll_nullifier`,
//!     `issuer_pk`).
//!
//! The wire layout is a **frozen ABI** baked into the pre-compiled p7s
//! circuit. Every constant below mirrors `longfellow`'s
//! `p7s_zk::layout`; any drift is regression-pinned byte-for-byte by
//! the golden-blob KAT in
//! `crates/longfellow/tests/p7s_v16_blob_kat.rs`.

use sha2::{Digest, Sha256};

use crate::{outputs, witness::extract_unzr_offset_in_tbs, P7sError, P7sWitness};

// ── Frozen v16 blob ABI (mirror of longfellow `p7s_zk::layout`) ──────
// Any change here MUST be matched in longfellow's `layout.rs` and the
// pre-compiled circuit; the golden-blob KAT fails on drift.

/// Wire-format schema version baked into both blobs (v16 — remove the
/// passkey: `holder_seed`, the per-app `nullifier`, the `enroll_commit`
/// output, and the `holder_seed_commit` binding-JSON field are gone).
const BLOB_SCHEMA_VERSION: u32 = 16;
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

/// Serialized witness-blob length (v16). Equal to the sum of every
/// field the Longfellow `parse_witness_blob` reads. v16 dropped the
/// 4-byte `json_holder_seed_commit_offset`, the 64-byte
/// `holder_seed_commit_hex`, and the 32-byte `holder_seed`
/// (5012 → 4912).
pub const WITNESS_BLOB_LEN: usize = 4912;
/// Serialized public-blob length (v16): `4 schema | 32 context_hash |
/// 32 nonce | 32 enroll_nullifier | 65 issuer_pk`. v16 dropped the
/// 32-byte `nullifier` and the 32-byte `enroll_commit` (229 → 165).
pub const PUBLIC_BLOB_LEN: usize = 165;

// ── Privacy (v17) blob ABI — 3a verification modes ──────────────────
// The privacy variant drops invariant 12's `enroll_nullifier` output:
// the public blob loses the 32-byte `enroll_nullifier`. The witness
// blob is byte-identical to v16's — the privacy circuit retains the
// natural-person serialNumber validation (commit 17acc8c), so it still
// witnesses the two `subject_*_offset` u32s. Schema 17 — mutually
// rejected against v16 at the parser version gate.

/// Wire-format schema version of the privacy blobs (v17, 3a).
const BLOB_SCHEMA_VERSION_PRIVACY: u32 = 17;

/// Serialized privacy witness-blob length — byte-identical to v16's
/// [`WITNESS_BLOB_LEN`]. The privacy circuit retains the natural-person
/// serialNumber gate, so the witness blob keeps both `subject_*_offset`
/// u32s; only the schema version (17) and the public blob differ.
pub const WITNESS_BLOB_LEN_PRIVACY: usize = WITNESS_BLOB_LEN;

/// Serialized privacy public-blob length: `4 schema | 32 context_hash |
/// 32 nonce | 65 issuer_pk`. v16's [`PUBLIC_BLOB_LEN`] minus the
/// 32-byte `enroll_nullifier`.
pub const PUBLIC_BLOB_LEN_PRIVACY: usize = PUBLIC_BLOB_LEN - 32;

// ── Adult (v18 / v19) blob ABI — 3b Proof of Adulthood ──────────────
// The two adult variants layer a Proof of Adulthood invariant on their
// respective bases:
//   * v18 = v16 base + adulthood → public blob = v16 + 4 trailing
//     `reference_date` (LE u32), witness blob = v16 + 4 trailing
//     `unzr_offset_in_tbs` (LE u32).
//   * v19 = v17 privacy base + adulthood → public blob = v17 + 4
//     trailing `reference_date`, witness blob = v17 + 4 trailing
//     `unzr_offset_in_tbs`.
// Both witness blobs are 4916 bytes (v17 base is byte-identical to v16).

/// Wire-format schema version of the **regular+adult** blobs (v18, 3b).
const BLOB_SCHEMA_VERSION_ADULT: u32 = 18;

/// Wire-format schema version of the **privacy+adult** blobs (v19, 3b).
const BLOB_SCHEMA_VERSION_PRIVACY_ADULT: u32 = 19;

/// Serialized adult witness-blob length — v16/v17 witness + trailing
/// 4-byte `unzr_offset_in_tbs` u32 LE.
pub const WITNESS_BLOB_LEN_ADULT: usize = WITNESS_BLOB_LEN + 4;

/// Serialized privacy+adult witness-blob length — byte-identical to
/// [`WITNESS_BLOB_LEN_ADULT`] (the witness body is v16-shaped for both).
pub const WITNESS_BLOB_LEN_PRIVACY_ADULT: usize = WITNESS_BLOB_LEN_PRIVACY + 4;

/// Serialized adult public-blob length: v16 (165 B) + trailing 4-byte
/// `reference_date` LE u32 = 169 B.
pub const PUBLIC_BLOB_LEN_ADULT: usize = PUBLIC_BLOB_LEN + 4;

/// Serialized privacy+adult public-blob length: v17 privacy (133 B) +
/// trailing 4-byte `reference_date` = 137 B.
pub const PUBLIC_BLOB_LEN_PRIVACY_ADULT: usize = PUBLIC_BLOB_LEN_PRIVACY + 4;

/// Serialize a parsed [`P7sWitness`] into the v18 **regular+adult**
/// `(witness_blob, public_blob)` pair the Longfellow adult prover
/// consumes (`longfellow::p7s_zk::adult::prove_adult`).
///
/// Identical to [`to_v16_blobs`] except:
///   * schema version `18`;
///   * the public blob carries a trailing `reference_date` u32 LE
///     (`YYYYMMDD` integer, e.g. `2026-05-23` → `20260523`);
///   * the witness blob carries a trailing `unzr_offset_in_tbs` u32 LE
///     locating the UA UNZR OID DER inside `cert_tbs`. The offset is
///     found via [`crate::witness::extract_unzr_offset_in_tbs`], which
///     belt-and-suspenders the OID + post-OID header + ASCII DOB
///     pinning the in-circuit adulthood module re-checks.
///
/// # Errors
/// As [`to_v16_blobs`], plus [`P7sError::OffsetNotFound`] if the UA UNZR
/// attribute is absent from the holder cert.
pub fn to_v18_adult_blobs(
    witness: &P7sWitness,
    reference_date: u32,
) -> Result<(Vec<u8>, Vec<u8>), P7sError> {
    let (mut w, p) = to_v16_blobs(witness)?;

    // Stamp schema 18 over the leading 4 bytes (v16 used 16).
    w[..4].copy_from_slice(&BLOB_SCHEMA_VERSION_ADULT.to_le_bytes());

    // Append the trailing `unzr_offset_in_tbs` u32 LE.
    let unzr_off = extract_unzr_offset_in_tbs(witness)?;
    w.extend_from_slice(&unzr_off.to_le_bytes());
    if w.len() != WITNESS_BLOB_LEN_ADULT {
        return Err(blob_err(format!(
            "adult witness blob length {} != {WITNESS_BLOB_LEN_ADULT}",
            w.len()
        )));
    }

    // Public blob: same as v16 but schema 18 + trailing reference_date.
    let mut p = p;
    p[..4].copy_from_slice(&BLOB_SCHEMA_VERSION_ADULT.to_le_bytes());
    p.extend_from_slice(&reference_date.to_le_bytes());
    if p.len() != PUBLIC_BLOB_LEN_ADULT {
        return Err(blob_err(format!(
            "adult public blob length {} != {PUBLIC_BLOB_LEN_ADULT}",
            p.len()
        )));
    }
    Ok((w, p))
}

/// Serialize a parsed [`P7sWitness`] into the v19 **privacy+adult**
/// `(witness_blob, public_blob)` pair the Longfellow privacy+adult
/// prover consumes (`longfellow::p7s_zk::adult::prove_privacy_adult`).
///
/// Identical to [`to_v17_privacy_blobs`] except: schema version `19`;
/// trailing `reference_date` u32 LE in the public blob; trailing
/// `unzr_offset_in_tbs` u32 LE in the witness blob.
///
/// # Errors
/// As [`to_v17_privacy_blobs`], plus [`P7sError::OffsetNotFound`] if
/// the UA UNZR attribute is absent from the holder cert.
pub fn to_v19_privacy_adult_blobs(
    witness: &P7sWitness,
    reference_date: u32,
) -> Result<(Vec<u8>, Vec<u8>), P7sError> {
    let (mut w, p) = to_v17_privacy_blobs(witness)?;

    w[..4].copy_from_slice(&BLOB_SCHEMA_VERSION_PRIVACY_ADULT.to_le_bytes());
    let unzr_off = extract_unzr_offset_in_tbs(witness)?;
    w.extend_from_slice(&unzr_off.to_le_bytes());
    if w.len() != WITNESS_BLOB_LEN_PRIVACY_ADULT {
        return Err(blob_err(format!(
            "privacy+adult witness blob length {} != {WITNESS_BLOB_LEN_PRIVACY_ADULT}",
            w.len()
        )));
    }

    let mut p = p;
    p[..4].copy_from_slice(&BLOB_SCHEMA_VERSION_PRIVACY_ADULT.to_le_bytes());
    p.extend_from_slice(&reference_date.to_le_bytes());
    if p.len() != PUBLIC_BLOB_LEN_PRIVACY_ADULT {
        return Err(blob_err(format!(
            "privacy+adult public blob length {} != {PUBLIC_BLOB_LEN_PRIVACY_ADULT}",
            p.len()
        )));
    }
    Ok((w, p))
}

/// Serialize a parsed [`P7sWitness`] into the privacy `(witness_blob,
/// public_blob)` pair the Longfellow p7s **privacy** prover consumes
/// (`longfellow::p7s_zk::privacy::prove_privacy`).
///
/// Identical to [`to_v16_blobs`] except: schema version 17; the public
/// blob omits `enroll_nullifier` (`4 schema | 32 context_hash |
/// 32 nonce | 65 issuer_pk` = 133 bytes). The witness blob is
/// byte-identical to v16's — the privacy circuit retains the
/// natural-person serialNumber validation (commit 17acc8c). The binding
/// JSON is unchanged across modes; only the absence of the
/// `enroll_nullifier` public output differs.
///
/// # Errors
/// As [`to_v16_blobs`].
pub fn to_v17_privacy_blobs(witness: &P7sWitness) -> Result<(Vec<u8>, Vec<u8>), P7sError> {
    let p7s = &witness.p7s_bytes;
    let o = &witness.offsets;

    let signed_content =
        slice(p7s, o.signed_content_start, o.signed_content_len, "signed_content")?;
    let cert_tbs = slice(p7s, o.cert_tbs_start, o.cert_tbs_len, "cert_tbs")?;
    let signed_attrs = slice(p7s, o.signed_attrs_start, o.signed_attrs_len, "signed_attrs")?;
    let nonce_hex = slice(p7s, o.json_nonce_start, o.json_nonce_len, "json_nonce")?;
    let cert_sig_der = slice(p7s, o.cert_sig_start, o.cert_sig_len, "cert_sig")?;
    let content_sig_der = slice(p7s, o.content_sig_start, o.content_sig_len, "content_sig")?;
    // v17 (privacy): no `subject_sn` slice — no stable-ID extraction.

    expect_len(nonce_hex.len(), NONCE_HEX_LEN, "json_nonce hex")?;

    let json_nonce_offset = rel(o.json_nonce_start, o.signed_content_start, "json_nonce")?;
    let json_context_offset = rel(o.json_context_start, o.signed_content_start, "json_context")?;
    let json_declaration_offset =
        rel(o.json_declaration_start, o.signed_content_start, "json_declaration")?;

    let (cert_sig_r, cert_sig_s) = ecdsa_rs(cert_sig_der, "cert signature DER decode failed")?;
    let (content_sig_r, content_sig_s) =
        ecdsa_rs(content_sig_der, "content signature DER decode failed")?;

    let message_digest: [u8; 32] = Sha256::digest(signed_content).into();

    // ── witness blob ─────────────────────────────────────────────────
    let mut w = Vec::with_capacity(WITNESS_BLOB_LEN_PRIVACY);
    w.extend_from_slice(&BLOB_SCHEMA_VERSION_PRIVACY.to_le_bytes());
    w.extend_from_slice(&u32_of(witness.context.len(), "context_len")?.to_le_bytes());
    w.extend_from_slice(&padded(&witness.context, CONTEXT_MAX_BYTES, "context")?);
    w.extend_from_slice(&u32_of(signed_content.len(), "signed_content_len")?.to_le_bytes());
    w.extend_from_slice(&padded(signed_content, MAX_SIGNED_CONTENT, "signed_content")?);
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
    // v17 (privacy) retains the natural-person serialNumber gate
    // (commit 17acc8c), so the witness blob keeps both cert-offset
    // u32s — byte-identical to v16; only the `enroll_nullifier` public
    // output is dropped (a public-blob change, not a witness-blob one).
    w.extend_from_slice(
        &u32_of(o.subject_sn_offset_in_tbs, "subject_sn_offset_in_tbs")?.to_le_bytes(),
    );
    w.extend_from_slice(
        &u32_of(o.subject_dn_start_offset_in_tbs, "subject_dn_start_offset_in_tbs")?
            .to_le_bytes(),
    );
    if w.len() != WITNESS_BLOB_LEN_PRIVACY {
        return Err(blob_err(format!(
            "privacy witness blob length {} != {WITNESS_BLOB_LEN_PRIVACY}",
            w.len()
        )));
    }

    // ── public blob ──────────────────────────────────────────────────
    let context_hash: [u8; 32] = Sha256::digest(&witness.context).into();
    let nonce = decode_hex::<NONCE_BYTES>(nonce_hex, "json_nonce")?;

    let mut p = Vec::with_capacity(PUBLIC_BLOB_LEN_PRIVACY);
    p.extend_from_slice(&BLOB_SCHEMA_VERSION_PRIVACY.to_le_bytes());
    p.extend_from_slice(&context_hash);
    p.extend_from_slice(&nonce);
    // v17 (privacy): no `enroll_nullifier` — privacy mode emits no
    // Sybil-linkable identity output.
    p.extend_from_slice(&witness.issuer_pk);
    if p.len() != PUBLIC_BLOB_LEN_PRIVACY {
        return Err(blob_err(format!(
            "privacy public blob length {} != {PUBLIC_BLOB_LEN_PRIVACY}",
            p.len()
        )));
    }

    Ok((w, p))
}

/// Serialize a parsed [`P7sWitness`] into the `(witness_blob,
/// public_blob)` byte pair the Longfellow p7s v16 prover consumes.
///
/// `to_v16_blobs` is purely a re-layout: it slices witnessed byte
/// ranges out of `witness.p7s_bytes`, translates the absolute offsets
/// into the circuit's relative form, DER-decodes the two ECDSA
/// signatures into raw `(r, s)` scalars, and hashes `signed_content` /
/// `context` for the digests the public statement carries. The public
/// blob also carries the host-extracted `issuer_pk` (v14 off-circuit
/// anchor redesign). v16 (remove the passkey) drops the `holder_seed`
/// witness and the per-app `nullifier` / `enroll_commit` public
/// outputs. It performs **no** cryptographic verification —
/// `build_witness` already validated the credential.
///
/// # Errors
/// Returns [`P7sError::Blob`] if any witnessed range falls outside the
/// p7s bytes or a fixed-size field overflows its frozen circuit bound,
/// and [`P7sError::BadSignature`] if either ECDSA signature fails to
/// DER-decode.
pub fn to_v16_blobs(witness: &P7sWitness) -> Result<(Vec<u8>, Vec<u8>), P7sError> {
    let p7s = &witness.p7s_bytes;
    let o = &witness.offsets;

    // ── derive raw byte ranges from the absolute offsets ─────────────
    let signed_content = slice(p7s, o.signed_content_start, o.signed_content_len, "signed_content")?;
    let cert_tbs = slice(p7s, o.cert_tbs_start, o.cert_tbs_len, "cert_tbs")?;
    let signed_attrs = slice(p7s, o.signed_attrs_start, o.signed_attrs_len, "signed_attrs")?;
    let nonce_hex = slice(p7s, o.json_nonce_start, o.json_nonce_len, "json_nonce")?;
    let cert_sig_der = slice(p7s, o.cert_sig_start, o.cert_sig_len, "cert_sig")?;
    let content_sig_der = slice(p7s, o.content_sig_start, o.content_sig_len, "content_sig")?;
    let stable_id = slice(p7s, o.subject_sn_start, o.subject_sn_len, "subject_sn")?;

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
    let enroll_nullifier = outputs::enroll_nullifier_v13(stable_id);

    let mut p = Vec::with_capacity(PUBLIC_BLOB_LEN);
    p.extend_from_slice(&BLOB_SCHEMA_VERSION.to_le_bytes());
    p.extend_from_slice(&context_hash);
    // v15 (combined schema migration): no holder `pk` — removed from
    // the public blob schema. v16 (remove the passkey): no per-app
    // `nullifier` and no `enroll_commit` either.
    p.extend_from_slice(&nonce);
    p.extend_from_slice(&enroll_nullifier);
    // v14 (off-circuit anchor redesign): the host-extracted issuer
    // public key (65-byte SEC1) replaces v13's `trust_anchor_index`.
    p.extend_from_slice(&witness.issuer_pk);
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
        // reads (v16 — no `json_pk_offset` / `pk_hex`, no
        // `json_holder_seed_commit_offset` / hex, no `holder_seed`).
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
        // Public blob (v16 — no holder `pk`, no per-app `nullifier`, no
        // `enroll_commit`; the trailing 65-byte issuer_pk stays).
        let public = 4 + 32 + NONCE_BYTES + 32 /* enroll_nullifier */ + 65 /* issuer_pk */;
        assert_eq!(public, PUBLIC_BLOB_LEN);
    }
}
