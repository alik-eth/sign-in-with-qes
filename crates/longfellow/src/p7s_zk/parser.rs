//! Witness / public blob byte-format parsers, mirroring `parse_witness_blob`
//! and `parse_public_blob` in `vendor/longfellow-zk/lib/circuits/p7s/p7s_zk.cc`.
//!
//! The C++ parsers use a `skip_host_anchors` flag for a test-only
//! bypass FFI entry. The Rust port always enforces the host-side
//! anchors (production posture); a future task can add a skip flag if
//! the test-bypass parity is needed in Rust too.
//!
//! All field offsets and bound checks mirror the C++ source line-for-
//! line; commentary preserved on novel structural points.

use super::{
    layout::*,
    public_inputs::ParsedPublic,
    witness::ParsedWitness,
};
use alloc::vec::Vec;
use anyhow::{Context, anyhow};

/// 26-byte fixed P-256 SubjectPublicKeyInfo DER prefix asserted in-circuit
/// via `cert_tbs[spki_offset..+26]`. Mirrored in the Rust host parser
/// (`crates/zk-eidas-p7s/src/parser.rs`'s `SPKI_P256_PREFIX`) and the
/// C++ vendor's `kSpkiP256Prefix` (`p7s_zk.cc:337`). Any change requires
/// updating all three sites.
const SPKI_P256_PREFIX: [u8; SPKI_PREFIX_LEN] = [
    0x30, 0x59, // SPKI SEQUENCE hdr (l=89)
    0x30, 0x13, // AlgId SEQUENCE hdr (l=19)
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // OID id-ecPublicKey
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, // OID prime256v1
    0x03, 0x42, 0x00, // BIT STRING hdr (l=66, unused=0)
];

/// 9-byte X.520 serialNumber DER anchor asserted in-circuit at
/// `cert_tbs[subject_sn_offset..+9]`. v13 (Task #37): bytes 1 (outer
/// SEQUENCE length `S`) and 8 (PrintableString length `L`) are
/// variable — placeholders here, validated via the `S == L + 7`
/// linkage. The 7 length-independent bytes are asserted by index
/// against `SUBJECT_SN_ANCHOR_CONST_IDX`. Mirrors C++ `kSubjectSnAnchor`
/// + `kSubjectSnAnchorConstIdx` (`p7s_zk.cc`).
const SUBJECT_SN_ANCHOR: [u8; SUBJECT_SN_ANCHOR_LEN] = [
    0x30, 0x00, // ATV SEQUENCE; [1] = S (variable)
    0x06, 0x03, 0x55, 0x04, 0x05, // OID 2.5.4.5 (serialNumber)
    0x13, 0x00, // PrintableString; [8] = L (variable)
];

/// Indices into `SUBJECT_SN_ANCHOR` whose bytes are length-independent
/// (everything except [1] = `S` and [8] = `L`).
const SUBJECT_SN_ANCHOR_CONST_IDX: [usize; 7] = [0, 2, 3, 4, 5, 6, 7];

/// 17-byte CMS messageDigest attribute DER prefix asserted in-circuit at
/// `signed_attrs[md_offset..+17]`. Mirrored from C++ vendor's
/// `kSignedAttrsMdPrefix` (`p7s_zk.cc:368`).
const SIGNED_ATTRS_MD_PREFIX: [u8; SIGNED_ATTRS_MD_PREFIX_LEN] = [
    0x30, 0x2f, // Attribute SEQUENCE (l=47)
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04, // OID messageDigest
    0x31, 0x22, // SET OF AttributeValue (l=34)
    0x04, 0x20, // OCTET STRING hdr (l=32)
];

/// 3b — Plan Task 3. 14-byte DER encoding of the UA UNZR attribute OID
/// `1.2.804.2.1.1.1.11.1.4.5.1`. Asserted in-circuit by the adulthood
/// module at `cert_tbs[unzr_offset_in_tbs..+14]`; mirrored here as a
/// host-side belt-and-suspenders for the 3b adult variants (schemas
/// 18 / 19). See `crates/p7s/src/bin/gen_anchor_a_fixture.rs` for the
/// **synthetic-fixture pin** caveat: the real-world UNZR OID must be
/// verified against a genuine UA QES sample before production.
const UA_UNZR_OID_DER: [u8; 14] = [
    0x06, 0x0c, 0x2a, 0x86, 0x24, 0x02, 0x01, 0x01, 0x01, 0x0b, 0x01, 0x04, 0x05, 0x01,
];

/// 4-byte DER header that immediately follows the UA UNZR OID inside the
/// `subjectDirectoryAttributes` Attribute:
///   * `0x31 0x10` — SET (16 bytes content),
///   * `0x13 0x0E` — PrintableString (14 bytes value).
/// The 14 bytes after this header are the ASCII UNZR; the first 8 are
/// the holder's `YYYYMMDD` DOB.
const UA_UNZR_POST_OID_HEADER: [u8; 4] = [0x31, 0x10, 0x13, 0x0e];

/// 14-byte ASCII UNZR value length (`YYYYMMDD-XXXXC`).
const UA_UNZR_VALUE_LEN: usize = 14;

/// Cursor-based reader over a byte slice. Tracks position; bounds
/// checks return `anyhow!`-typed errors so the caller surfaces a
/// `P7S_INVALID_INPUT`-equivalent classification.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn read_u32_le(&mut self) -> Result<u32, anyhow::Error> {
        if self.remaining() < 4 {
            return Err(anyhow!("truncated blob: need 4 bytes for u32"));
        }
        let v = u32::from_le_bytes(
            self.bytes[self.pos..self.pos + 4]
                .try_into()
                .expect("slice of 4 bytes fits u32"),
        );
        self.pos += 4;
        Ok(v)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], anyhow::Error> {
        if self.remaining() < N {
            return Err(anyhow!("truncated blob: need {N} bytes for fixed array"));
        }
        let mut out = [0u8; N];
        out.copy_from_slice(&self.bytes[self.pos..self.pos + N]);
        self.pos += N;
        Ok(out)
    }

    fn read_vec(&mut self, n: usize) -> Result<Vec<u8>, anyhow::Error> {
        if self.remaining() < n {
            return Err(anyhow!("truncated blob: need {n} bytes for vec"));
        }
        let out = self.bytes[self.pos..self.pos + n].to_vec();
        self.pos += n;
        Ok(out)
    }
}

/// Parse a v12 witness blob. Returns `Err` for any malformed input
/// (wrong schema version, out-of-range length, missing host-side
/// anchor, trailing bytes); the C++ side surfaces these as
/// `P7S_INVALID_INPUT`.
pub fn parse_witness_blob(blob: &[u8]) -> Result<ParsedWitness, anyhow::Error> {
    parse_witness_blob_with_version(blob, BLOB_SCHEMA_VERSION)
}

/// Parse a witness blob against a caller-specified schema version.
/// Backs both [`parse_witness_blob`] (v16) and the privacy variant
/// (`crate::p7s_zk::privacy`, schema 17): the witness-blob byte layout
/// is identical across the two modes — the privacy circuit retains the
/// natural-person serialNumber validation, so only the version gate
/// differs.
pub(crate) fn parse_witness_blob_with_version(
    blob: &[u8],
    expected_version: u32,
) -> Result<ParsedWitness, anyhow::Error> {
    if blob.is_empty() {
        return Err(anyhow!("empty witness blob"));
    }
    let mut r = Reader::new(blob);

    let version = r.read_u32_le().context("witness: schema version")?;
    if version != expected_version {
        return Err(anyhow!(
            "witness schema version mismatch: got {}, want {}",
            version,
            expected_version
        ));
    }

    let context_len = r.read_u32_le().context("witness: context_len")?;
    if (context_len as usize) > CONTEXT_MAX_BYTES {
        return Err(anyhow!(
            "witness: context_len {} exceeds CONTEXT_MAX_BYTES {}",
            context_len,
            CONTEXT_MAX_BYTES
        ));
    }
    let context = r.read_array::<CONTEXT_MAX_BYTES>().context("witness: context")?;

    let signed_content_len = r
        .read_u32_le()
        .context("witness: signed_content_len")?;
    if (signed_content_len as usize) > MAX_SIGNED_CONTENT {
        return Err(anyhow!(
            "witness: signed_content_len {} exceeds MAX_SIGNED_CONTENT {}",
            signed_content_len,
            MAX_SIGNED_CONTENT
        ));
    }
    let signed_content = r
        .read_vec(MAX_SIGNED_CONTENT)
        .context("witness: signed_content")?;

    // v15 (combined schema migration): the witness blob no longer
    // carries `json_pk_offset` / `pk_hex` — the holder `pk` field was
    // removed from the schema.
    let json_nonce_offset = r.read_u32_le().context("witness: json_nonce_offset")?;
    if (json_nonce_offset as usize) > MAX_SIGNED_CONTENT - NONCE_HEX_LEN {
        return Err(anyhow!("witness: json_nonce_offset out of range"));
    }
    let nonce_hex = r.read_array::<NONCE_HEX_LEN>().context("witness: nonce_hex")?;

    let json_context_offset = r.read_u32_le().context("witness: json_context_offset")?;
    if (json_context_offset as usize) > MAX_SIGNED_CONTENT - CONTEXT_MAX_BYTES {
        return Err(anyhow!("witness: json_context_offset out of range"));
    }

    let json_declaration_offset = r
        .read_u32_le()
        .context("witness: json_declaration_offset")?;
    if (json_declaration_offset as usize) > MAX_SIGNED_CONTENT - DECLARATION_LEN {
        return Err(anyhow!("witness: json_declaration_offset out of range"));
    }

    // v16 (remove the passkey): the witness blob no longer carries
    // `json_holder_seed_commit_offset` / `holder_seed_commit_hex` — the
    // `holder_seed_commit` JSON field was removed from the schema.

    let message_digest = r
        .read_array::<MESSAGE_DIGEST_LEN>()
        .context("witness: message_digest")?;

    // v8 cert_tbs.
    let cert_tbs_len = r.read_u32_le().context("witness: cert_tbs_len")?;
    if (cert_tbs_len as usize) > CERT_TBS_MAX_BYTES {
        return Err(anyhow!("witness: cert_tbs_len exceeds CERT_TBS_MAX_BYTES"));
    }
    // Minimum SHA padding is 9 bytes, so the raw cert_tbs can be at most
    // CERT_TBS_MAX_BYTES - 9 = 2039 bytes.
    if (cert_tbs_len as usize) > CERT_TBS_MAX_BYTES - 9 {
        return Err(anyhow!(
            "witness: cert_tbs_len {} exceeds raw bound {}",
            cert_tbs_len,
            CERT_TBS_MAX_BYTES - 9
        ));
    }
    let cert_tbs_spki_offset = r.read_u32_le().context("witness: cert_tbs_spki_offset")?;
    if (cert_tbs_spki_offset as usize) + SPKI_WINDOW_LEN > (cert_tbs_len as usize) {
        return Err(anyhow!(
            "witness: cert_tbs_spki_offset + SPKI window exceeds cert_tbs_len"
        ));
    }
    let cert_tbs = r.read_vec(CERT_TBS_MAX_BYTES).context("witness: cert_tbs")?;

    // Belt-and-suspenders: 26-byte SPKI prefix at the witnessed offset,
    // then the 0x04 SEC1 uncompressed-point tag.
    if cert_tbs[cert_tbs_spki_offset as usize..(cert_tbs_spki_offset as usize) + SPKI_PREFIX_LEN]
        != SPKI_P256_PREFIX
    {
        return Err(anyhow!("witness: SPKI prefix mismatch at cert_tbs_spki_offset"));
    }
    if cert_tbs[(cert_tbs_spki_offset as usize) + SPKI_PREFIX_LEN] != 0x04 {
        return Err(anyhow!(
            "witness: SEC1 uncompressed-point tag (0x04) missing after SPKI prefix"
        ));
    }

    // v8 raw (r, s).
    let cert_sig_r = r.read_array::<ECDSA_SCALAR_LEN>().context("witness: cert_sig_r")?;
    let cert_sig_s = r.read_array::<ECDSA_SCALAR_LEN>().context("witness: cert_sig_s")?;

    // v9 signedAttrs + content sig.
    let signed_attrs_len = r.read_u32_le().context("witness: signed_attrs_len")?;
    if (signed_attrs_len as usize) > SIGNED_ATTRS_MAX_BYTES {
        return Err(anyhow!(
            "witness: signed_attrs_len exceeds SIGNED_ATTRS_MAX_BYTES"
        ));
    }
    if (signed_attrs_len as usize) > SIGNED_ATTRS_MAX_BYTES - 9 {
        return Err(anyhow!("witness: signed_attrs_len exceeds raw bound"));
    }
    let signed_attrs_md_offset = r
        .read_u32_le()
        .context("witness: signed_attrs_md_offset")?;
    if (signed_attrs_md_offset as usize) + SIGNED_ATTRS_MD_WINDOW_LEN
        > (signed_attrs_len as usize)
    {
        return Err(anyhow!(
            "witness: signed_attrs_md_offset + MD window exceeds signed_attrs_len"
        ));
    }
    let signed_attrs = r
        .read_vec(SIGNED_ATTRS_MAX_BYTES)
        .context("witness: signed_attrs")?;

    // First raw byte must be the CAdES `[0] IMPLICIT` tag 0xA0.
    if signed_attrs_len == 0 || signed_attrs[0] != 0xA0 {
        return Err(anyhow!(
            "witness: signed_attrs first byte must be CAdES [0] IMPLICIT tag 0xA0"
        ));
    }

    // Belt-and-suspenders: 17-byte CMS messageDigest DER prefix.
    if signed_attrs[signed_attrs_md_offset as usize
        ..(signed_attrs_md_offset as usize) + SIGNED_ATTRS_MD_PREFIX_LEN]
        != SIGNED_ATTRS_MD_PREFIX
    {
        return Err(anyhow!(
            "witness: messageDigest DER prefix mismatch at signed_attrs_md_offset"
        ));
    }

    let content_sig_r = r
        .read_array::<ECDSA_SCALAR_LEN>()
        .context("witness: content_sig_r")?;
    let content_sig_s = r
        .read_array::<ECDSA_SCALAR_LEN>()
        .context("witness: content_sig_s")?;

    // v11 invariant 7 host-witnessed offsets + trust-anchor index.
    let subject_sn_offset_in_tbs = r
        .read_u32_le()
        .context("witness: subject_sn_offset_in_tbs")?;
    // The 9-byte serialNumber DER anchor must fit; the value-length
    // bound (`9 + L`) is checked below once `L` is read from the
    // anchor (v13, Task #37 — variable-length serialNumber).
    if (subject_sn_offset_in_tbs as usize) + SUBJECT_SN_ANCHOR_LEN > (cert_tbs_len as usize) {
        return Err(anyhow!(
            "witness: subject_sn_offset + anchor exceeds cert_tbs_len"
        ));
    }
    let subject_dn_start_offset_in_tbs = r
        .read_u32_le()
        .context("witness: subject_dn_start_offset_in_tbs")?;
    // Range sanity: subject_dn_start MUST precede subject_sn (the
    // in-circuit `vlt` check enforces strict inequality).
    if subject_dn_start_offset_in_tbs >= subject_sn_offset_in_tbs {
        return Err(anyhow!(
            "witness: subject_dn_start_offset must precede subject_sn_offset"
        ));
    }
    if (subject_dn_start_offset_in_tbs as usize) >= (cert_tbs_len as usize) {
        return Err(anyhow!(
            "witness: subject_dn_start_offset out of cert_tbs range"
        ));
    }
    // v14 (off-circuit anchor redesign): the witness blob no longer
    // carries `trust_anchor_index` — the issuer pubkey travels in the
    // public blob, and the prover reads it from there.

    // v13 (Task #37) — variable-length X.520 serialNumber validation.
    // Belt-and-suspenders host mirror of the in-circuit gadget:
    //   * the 7 length-independent anchor bytes (idx 0, 2..=7),
    //   * the DER length linkage S == L + 7 (S = anchor[1], L = anchor[8]),
    //   * the value length L within [STABLE_ID_MIN_LEN, STABLE_ID_MAX_LEN],
    //   * the value (9 + L) fits within cert_tbs,
    //   * the ETSI EN 319 412-1 `[A-Z]{5}-` natural-person prefix.
    {
        let off = subject_sn_offset_in_tbs as usize;
        let anchor = &cert_tbs[off..off + SUBJECT_SN_ANCHOR_LEN];
        for &idx in &SUBJECT_SN_ANCHOR_CONST_IDX {
            if anchor[idx] != SUBJECT_SN_ANCHOR[idx] {
                return Err(anyhow!(
                    "witness: X.520 serialNumber DER anchor mismatch at subject_sn_offset"
                ));
            }
        }
        let s = anchor[1] as usize;
        let l = anchor[8] as usize;
        if !(STABLE_ID_MIN_LEN..=STABLE_ID_MAX_LEN).contains(&l) {
            return Err(anyhow!(
                "witness: serialNumber length {} out of v13 range [{}, {}]",
                l,
                STABLE_ID_MIN_LEN,
                STABLE_ID_MAX_LEN
            ));
        }
        if s != l + 7 {
            return Err(anyhow!(
                "witness: serialNumber DER length linkage broken (S={}, L={}, expected S==L+7)",
                s,
                l
            ));
        }
        if off + SUBJECT_SN_ANCHOR_LEN + l > cert_tbs_len as usize {
            return Err(anyhow!(
                "witness: serialNumber value (9 + L) exceeds cert_tbs_len"
            ));
        }
        let value = &cert_tbs[off + SUBJECT_SN_ANCHOR_LEN..off + SUBJECT_SN_ANCHOR_LEN + l];
        let etsi_ok =
            value[..5].iter().all(u8::is_ascii_uppercase) && value[5] == b'-';
        if !etsi_ok {
            return Err(anyhow!(
                "witness: serialNumber is not an ETSI EN 319 412-1 \
                 natural-person identifier (expected an [A-Z]{{5}}- prefix)"
            ));
        }
    }

    // v16 (remove the passkey): no trailing `holder_seed` — the
    // passkey-derived secret was removed from the witness blob.

    // 3b — Plan Task 3. The two adult variants (schemas 18 / 19) carry a
    // trailing `unzr_offset_in_tbs` u32 LE locating the UA UNZR OID DER
    // inside `cert_tbs`. Host-side belt-and-suspenders mirror of the
    // in-circuit pinning the adulthood module performs at that offset:
    // 14-byte OID + 4-byte SET + PrintableString header + 8 ASCII DOB
    // digits. v16 / v17 carry no such field — they end at the subject
    // offsets above.
    let unzr_offset_in_tbs = if expected_version == BLOB_SCHEMA_VERSION_ADULT
        || expected_version == BLOB_SCHEMA_VERSION_PRIVACY_ADULT
    {
        let off = r.read_u32_le().context("witness: unzr_offset_in_tbs")?;
        let off_usize = off as usize;
        let value_end = off_usize
            .checked_add(UA_UNZR_OID_DER.len() + UA_UNZR_POST_OID_HEADER.len() + UA_UNZR_VALUE_LEN)
            .ok_or_else(|| anyhow!("witness: unzr_offset_in_tbs + window overflows usize"))?;
        if value_end > cert_tbs_len as usize {
            return Err(anyhow!(
                "witness: unzr_offset_in_tbs + 14 (OID) + 4 (hdr) + 14 (value) = {} exceeds cert_tbs_len {}",
                value_end,
                cert_tbs_len
            ));
        }
        if cert_tbs[off_usize..off_usize + UA_UNZR_OID_DER.len()] != UA_UNZR_OID_DER {
            return Err(anyhow!(
                "witness: UA UNZR OID DER mismatch at unzr_offset_in_tbs"
            ));
        }
        let hdr_start = off_usize + UA_UNZR_OID_DER.len();
        if cert_tbs[hdr_start..hdr_start + UA_UNZR_POST_OID_HEADER.len()]
            != UA_UNZR_POST_OID_HEADER
        {
            return Err(anyhow!(
                "witness: SET + PrintableString header mismatch after UA UNZR OID"
            ));
        }
        let dob_start = hdr_start + UA_UNZR_POST_OID_HEADER.len();
        let dob = &cert_tbs[dob_start..dob_start + 8];
        if !dob.iter().all(|b| b.is_ascii_digit()) {
            return Err(anyhow!(
                "witness: UNZR DOB prefix is not 8 ASCII digits"
            ));
        }
        Some(off)
    } else {
        None
    };

    if r.remaining() != 0 {
        return Err(anyhow!(
            "witness: {} trailing bytes after parse",
            r.remaining()
        ));
    }

    Ok(ParsedWitness {
        context_len,
        context,
        signed_content_len,
        signed_content,
        json_nonce_offset,
        nonce_hex,
        json_context_offset,
        json_declaration_offset,
        message_digest,
        cert_tbs_len,
        cert_tbs_spki_offset,
        cert_tbs,
        cert_sig_r,
        cert_sig_s,
        signed_attrs_len,
        signed_attrs_md_offset,
        signed_attrs,
        content_sig_r,
        content_sig_s,
        subject_sn_offset_in_tbs,
        subject_dn_start_offset_in_tbs,
        unzr_offset_in_tbs,
    })
}

/// Parse a v12 public blob. Returns `Err` for any malformed input —
/// schema version, length, or out-of-range trust-anchor index.
pub fn parse_public_blob(blob: &[u8]) -> Result<ParsedPublic, anyhow::Error> {
    if blob.is_empty() {
        return Err(anyhow!("empty public blob"));
    }
    let mut r = Reader::new(blob);

    let version = r.read_u32_le().context("public: schema version")?;
    if version != BLOB_SCHEMA_VERSION {
        return Err(anyhow!(
            "public schema version mismatch: got {}, want {}",
            version,
            BLOB_SCHEMA_VERSION
        ));
    }

    let context_hash = r.read_array::<32>().context("public: context_hash")?;
    // v15 (combined schema migration): no holder `pk` — removed from
    // the public blob schema. v16 (remove the passkey): no per-app
    // `nullifier` and no `enroll_commit` either.
    let nonce = r.read_array::<NONCE_BYTES>().context("public: nonce")?;
    let enroll_nullifier = r
        .read_array::<ENROLL_NULLIFIER_LEN>()
        .context("public: enroll_nullifier")?;

    // v14 (off-circuit anchor redesign): the trailing 4-byte
    // `trust_anchor_index` is replaced by the 65-byte SEC1 issuer
    // public key. Belt-and-suspenders: assert the uncompressed-point
    // tag so a malformed blob fails here rather than at the sig-circuit
    // field decode.
    let issuer_pk = r.read_array::<PK_BYTES>().context("public: issuer_pk")?;
    if issuer_pk[0] != 0x04 {
        return Err(anyhow!(
            "public: issuer_pk is not a SEC1 uncompressed point (tag {:#x} != 0x04)",
            issuer_pk[0]
        ));
    }

    if r.remaining() != 0 {
        return Err(anyhow!("public: {} trailing bytes after parse", r.remaining()));
    }

    Ok(ParsedPublic {
        context_hash,
        nonce,
        enroll_nullifier,
        issuer_pk,
    })
}
