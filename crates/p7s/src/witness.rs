//! Witness and public output types.

use serde::{Deserialize, Serialize};

use crate::{parser, P7sError};

/// The full witness the circuit needs. Owns the raw p7s bytes plus every
/// byte range the circuit must locate.
#[derive(Debug, Clone)]
pub struct P7sWitness {
    /// Full p7s DER bytes (private input to circuit).
    pub p7s_bytes: Vec<u8>,

    /// Offsets into `p7s_bytes` for the circuit's byte-range locator.
    pub offsets: P7sOffsets,

    /// Public context (verifier-chosen scope, binds the nullifier).
    pub context: Vec<u8>,

    /// v14 (off-circuit anchor redesign) — the issuer/root public key
    /// that signed the signer cert. Extracted by the host parser from
    /// the issuer cert in the p7s `certificates` SET (the cert whose
    /// subject DN equals the signer cert's issuer DN). SEC1
    /// uncompressed P-256 point (`0x04 || X[32] || Y[32]`). Carried
    /// into the public blob as a circuit public output; the verifier
    /// checks it against its QTSP trusted list off-circuit.
    pub issuer_pk: [u8; 65],
}

/// Byte offsets into the p7s DER bytes that the circuit must locate.
/// All offsets are absolute into `P7sWitness::p7s_bytes`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct P7sOffsets {
    // --- SignedData envelope ---
    /// The signed content (JSON body) that the signer cert signs over.
    pub signed_content_start: usize,
    pub signed_content_len: usize,

    // --- Signer certificate (the user's qualified cert) ---
    /// Full DER cert bytes.
    pub cert_start: usize,
    pub cert_len: usize,
    /// TBSCertificate portion — what the issuer signed over.
    pub cert_tbs_start: usize,
    pub cert_tbs_len: usize,
    /// Offset of the SPKI SEQUENCE's outer `0x30` tag WITHIN
    /// `cert_tbs`. Equal to `user_signing_pk_start - cert_tbs_start - 26`
    /// (SEC1 0x04 tag sits 26 bytes past the SPKI SEQ header). Host-
    /// witnessed because the subject-DN byte length varies across
    /// DIIA holders; the p7s circuit anchors it via a 26-byte DIIA
    /// P-256 SPKI prefix assertion.
    pub cert_tbs_spki_offset: usize,
    /// Raw (r, s) ECDSA signature bytes over the TBS.
    pub cert_sig_start: usize,
    pub cert_sig_len: usize,

    // --- Inside the signer cert ---
    /// serialNumber attribute value bytes (OID 2.5.4.5) — the stable ID.
    pub subject_sn_start: usize,
    pub subject_sn_len: usize,
    /// Offset WITHIN `cert_tbs` of the 9-byte X.520 serialNumber
    /// attribute DER prefix that immediately precedes the stable-ID
    /// value. Equal to `subject_sn_start - cert_tbs_start - 9`.
    /// Anchor bytes: `30 17 06 03 55 04 05 13 10` (Attribute SEQUENCE
    /// hdr + OID 2.5.4.5 + PrintableString hdr). Invariant 7 routes
    /// a 9+16-byte window from `cert_tbs` at this offset and asserts
    /// the anchor on-wire. Host-witnessed because the subject-DN
    /// layout varies across holders.
    pub subject_sn_offset_in_tbs: usize,
    /// Offset WITHIN `cert_tbs` of the outer Subject DN SEQUENCE
    /// (the `0x30` tag that wraps all RDNs of the subject). Used by
    /// invariant 7's dual-match range check
    /// `subject_sn_offset_in_tbs > subject_dn_start_offset_in_tbs`
    /// — prevents the prover from pointing the stable-ID window at
    /// the ISSUER DN's serialNumber attribute (same 9-byte anchor
    /// matches both the subject and the issuer QTSP's registration
    /// code, which would re-anchor the nullifier under a DIFFERENT
    /// stable-ID).
    pub subject_dn_start_offset_in_tbs: usize,
    /// Uncompressed P-256 point of the user's signing key
    /// (0x04 || X[32] || Y[32]). 65 bytes.
    pub user_signing_pk_start: usize,

    // --- Signature on signed_content ---
    pub content_sig_start: usize,
    pub content_sig_len: usize,

    // --- CMS signedAttrs (CAdES-BES style) ---
    /// Full DER bytes of signedAttrs as they appear in the p7s (with [0] IMPLICIT tag 0xA0).
    /// For signature verification, rewrite byte 0 from 0xA0 to 0x31 (SET tag) before hashing.
    pub signed_attrs_start: usize,
    pub signed_attrs_len: usize,
    /// Offset of the messageDigest Attribute SEQUENCE's outer `0x30` tag
    /// WITHIN `signed_attrs`. Equal to
    /// `message_digest_start - signed_attrs_start - 17` (the 17-byte
    /// CMS messageDigest DER prefix sits immediately before the 32-byte
    /// digest value). Host-witnessed because DIIA's signedAttrs uses
    /// non-canonical BER ordering; the p7s circuit anchors this via a
    /// 17-byte CMS messageDigest DER prefix assertion (invariant 2c,
    /// Task 31).
    pub signed_attrs_md_offset: usize,
    /// The 32-byte digest inside the messageDigest attribute (OID 1.2.840.113549.1.9.4).
    /// Must equal SHA-256(signed_content) — asserted by verify_content_signature.
    pub message_digest_start: usize,
    pub message_digest_len: usize,

    // --- JSON fields inside signed_content ---
    /// Raw hex body of `"nonce"` field, 64 hex chars (32 bytes).
    pub json_nonce_start: usize,
    pub json_nonce_len: usize,
    /// Text body of `"context"` field.
    pub json_context_start: usize,
    pub json_context_len: usize,
    /// Text body of `"declaration"` field (raw JSON string contents).
    /// Consumed by the Phase 2 DeclarationWhitelist invariant.
    pub json_declaration_start: usize,
    pub json_declaration_len: usize,
    /// ASCII digits of the `"timestamp"` integer field (no quotes).
    /// Exposed as a public output for frontend-policy anti-replay.
    pub json_timestamp_start: usize,
    pub json_timestamp_len: usize,
}

/// Public outputs the verifier sees after the ZK proof passes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P7sPublicOutputs {
    /// SHA-256(stable_id).
    pub binding_hash: [u8; 32],
    /// Freshness nonce from the JSON (32 raw bytes).
    pub nonce: [u8; 32],
}

/// Parse a p7s and build the witness (offsets + context + issuer pk).
/// v14 (off-circuit anchor redesign) — the issuer/root public key is
/// extracted from the issuer cert in the p7s `certificates` SET, not
/// supplied by the caller. v16 (remove the passkey) dropped the
/// `holder_seed` argument and its `holder_seed_commit` cross-check: the
/// schema no longer carries a passkey-derived secret.
pub fn build_witness(p7s_bytes: &[u8], context: &[u8]) -> Result<P7sWitness, P7sError> {
    let (offsets, issuer_pk) = parser::locate_offsets(p7s_bytes)?;

    Ok(P7sWitness {
        p7s_bytes: p7s_bytes.to_vec(),
        offsets,
        context: context.to_vec(),
        issuer_pk,
    })
}

// ── 3b — UA UNZR routing ─────────────────────────────────────────────
//
// The two adult variants (schemas 18 / 19) need the offset of the UA UNZR
// OID DER within `cert_tbs` written into the adult witness blob's trailing
// `unzr_offset_in_tbs` field. The host scans for it here; the in-circuit
// adulthood module re-pins the OID + post-OID header + ASCII DOB at the
// witnessed offset (see #66 step-5 contract).

/// 14-byte DER encoding of the UA UNZR attribute OID
/// `1.2.804.2.1.1.1.11.1.4.5.1`. The synthetic-fixture pin — see
/// `crates/p7s/src/bin/gen_anchor_a_fixture.rs` for the
/// "verify against real UA QES samples before production" caveat.
pub const UA_UNZR_OID_DER: [u8; 14] = [
    0x06, 0x0c, 0x2a, 0x86, 0x24, 0x02, 0x01, 0x01, 0x01, 0x0b, 0x01, 0x04, 0x05, 0x01,
];

/// 4-byte DER header following the UA UNZR OID inside the
/// `subjectDirectoryAttributes` Attribute: `SET(0x31) len(0x10) +
/// PrintableString(0x13) len(0x0E)`.
pub const UA_UNZR_POST_OID_HEADER: [u8; 4] = [0x31, 0x10, 0x13, 0x0e];

/// 14-byte ASCII UNZR value length (`YYYYMMDD-XXXXC`).
pub const UA_UNZR_VALUE_LEN: usize = 14;

/// Locate the **start of the 14-byte UA UNZR OID DER** within
/// `cert_tbs`. Returns the offset relative to `cert_tbs_start` (i.e.
/// the value the adult witness blob's trailing `unzr_offset_in_tbs`
/// field carries).
///
/// Belt-and-suspenders validation mirrors the in-circuit pinning:
///   * the OID bytes appear,
///   * followed by the 4-byte `31 10 13 0E` SET + PrintableString
///     header,
///   * followed by 14 ASCII value bytes whose first 8 are decimal
///     digits (the `YYYYMMDD` DOB).
///
/// # Errors
/// [`P7sError::OffsetNotFound`] if any of the above is absent.
pub fn extract_unzr_offset_in_tbs(witness: &P7sWitness) -> Result<u32, P7sError> {
    let cert_tbs_start = witness.offsets.cert_tbs_start;
    let cert_tbs_end = cert_tbs_start
        .checked_add(witness.offsets.cert_tbs_len)
        .ok_or(P7sError::OffsetNotFound(
            "cert_tbs_start + cert_tbs_len overflows usize",
        ))?;
    let tbs = witness
        .p7s_bytes
        .get(cert_tbs_start..cert_tbs_end)
        .ok_or(P7sError::OffsetNotFound(
            "cert_tbs range out of p7s_bytes",
        ))?;

    // Scan for the OID DER. The OID is locally unique within a cert
    // (synthetic test fixture's 7th test pins this), so the first match
    // is the only match.
    let window = UA_UNZR_OID_DER.len() + UA_UNZR_POST_OID_HEADER.len() + UA_UNZR_VALUE_LEN;
    if tbs.len() < window {
        return Err(P7sError::OffsetNotFound(
            "cert_tbs too short to contain a UA UNZR attribute",
        ));
    }
    for off in 0..=(tbs.len() - UA_UNZR_OID_DER.len()) {
        if tbs[off..off + UA_UNZR_OID_DER.len()] != UA_UNZR_OID_DER {
            continue;
        }
        // OID match — verify the post-OID header is the pinned shape.
        let hdr_start = off + UA_UNZR_OID_DER.len();
        if hdr_start + UA_UNZR_POST_OID_HEADER.len() + UA_UNZR_VALUE_LEN > tbs.len() {
            return Err(P7sError::OffsetNotFound(
                "UA UNZR OID at offset has no room for post-OID header + value",
            ));
        }
        if tbs[hdr_start..hdr_start + UA_UNZR_POST_OID_HEADER.len()] != UA_UNZR_POST_OID_HEADER {
            return Err(P7sError::OffsetNotFound(
                "UA UNZR OID found, but post-OID header is not '31 10 13 0E'",
            ));
        }
        // Validate the 8 ASCII DOB digits.
        let dob_start = hdr_start + UA_UNZR_POST_OID_HEADER.len();
        let dob = &tbs[dob_start..dob_start + 8];
        if !dob.iter().all(|b| b.is_ascii_digit()) {
            return Err(P7sError::OffsetNotFound(
                "UA UNZR value first 8 bytes are not ASCII digits",
            ));
        }
        return u32::try_from(off).map_err(|_| {
            P7sError::OffsetNotFound("unzr_offset_in_tbs does not fit in u32")
        });
    }
    Err(P7sError::OffsetNotFound(
        "UA UNZR OID DER not present in cert_tbs",
    ))
}

/// Lightweight inspection result — used by `apps/web`'s adulthood
/// fail-fast pre-check (no proving). Reported by [`p7s_inspect`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P7sInspect {
    /// 2-char ISO-3166 country code extracted from the ETSI natural-
    /// person `serialNumber` prefix (positions 3–4 of the value).
    /// Always uppercase ASCII; empty if extraction fails.
    pub country: String,
    /// Whether the holder cert carries the UA UNZR attribute in
    /// `subjectDirectoryAttributes` (with the pinned OID + DER shape).
    pub has_unzr: bool,
}

/// Parse a p7s and report the holder cert's country code + UNZR
/// presence — no context, no proving, no host-side ECDSA verify. Cheap
/// pre-check for `apps/web`'s adulthood fail-fast branch (3b — Plan
/// Task 7).
///
/// The `country` field is the 2-char ISO code at byte indices [3..5] of
/// the natural-person `serialNumber` value (the ETSI EN 319 412-1
/// `[A-Z]{5}-` prefix). The `has_unzr` flag is true iff
/// [`extract_unzr_offset_in_tbs`] succeeds on the witness.
///
/// # Errors
/// Returns the same errors as `build_witness` if the p7s itself is
/// malformed. UNZR absence is a clean `has_unzr = false`, not an error.
pub fn p7s_inspect(p7s_bytes: &[u8]) -> Result<P7sInspect, P7sError> {
    // build_witness reads no context bytes during parsing — pass `&[]`.
    let witness = build_witness(p7s_bytes, &[])?;
    let sn_start = witness.offsets.subject_sn_start;
    let sn_len = witness.offsets.subject_sn_len;
    let country = if sn_len >= 5 {
        let bytes = &witness.p7s_bytes[sn_start + 3..sn_start + 5];
        match (bytes[0].is_ascii_uppercase(), bytes[1].is_ascii_uppercase()) {
            (true, true) => String::from_utf8(bytes.to_vec()).unwrap_or_default(),
            _ => String::new(),
        }
    } else {
        String::new()
    };
    let has_unzr = extract_unzr_offset_in_tbs(&witness).is_ok();
    Ok(P7sInspect { country, has_unzr })
}
