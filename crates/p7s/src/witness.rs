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

    /// Trust anchor — the QTSP root public key that issued the signer cert.
    /// Uncompressed P-256 point: `0x04 || X[32] || Y[32]`.
    pub trust_anchor_pk: [u8; 65],

    /// v12 (Plan 1, 2026-04-27) — 32-byte holder secret. Path A
    /// derives it from a wallet EIP-712 signature; Path B from a
    /// TEE-ECDH session. Opaque to the circuit and to this crate;
    /// fed to the v12 nullifier preimage and the enroll_commit
    /// preimage as a private witness. Until parser wiring lands
    /// (Task 2.2), callers pass `[0u8; 32]` — a clearly-unset
    /// sentinel.
    pub holder_seed: [u8; 32],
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
    /// Raw hex body of `"pk"` field, 130 hex chars (65 bytes uncompressed SEC1 secp256k1 point: 0x04 || X[32] || Y[32]).
    pub json_pk_start: usize,
    pub json_pk_len: usize,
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

    /// v12 (Plan 1, 2026-04-27) — raw lowercase hex body of the
    /// `"holder_seed_commit"` field, 64 hex chars (32 bytes). The
    /// circuit's invariant 13 routes a 64-byte window from
    /// `signed_content` at `json_holder_seed_commit_start` and
    /// hex-decodes it; the decoded 32 bytes are then constrained to
    /// equal `enroll_commit_target = SHA-256(0x03 || holder_seed)`.
    /// Set to (0, 0) for v11 fixtures that lack the field — the host
    /// then treats them as v12-incompatible and refuses to build a
    /// witness.
    pub json_holder_seed_commit_start: usize,
    pub json_holder_seed_commit_len: usize,

    /// Index into the compile-time `kTrustAnchors[]` table (in the p7s
    /// circuit submodule) identifying which QTSP's root public key
    /// the cert-sig ECDSA verifies against. Task #36 activates real
    /// selection; Phase 2b ships with a single TestAnchorA entry at index 0,
    /// so the parser currently only returns 0 (for TestAnchorA-issued certs)
    /// or fails with `P7sError::UnknownTrustAnchor`. When Task #37
    /// adds fixtures for other QTSPs the parser's probe set extends.
    pub trust_anchor_index: u32,
}

/// Public outputs the verifier sees after the ZK proof passes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P7sPublicOutputs {
    /// secp256k1 pubkey declared in the JSON, uncompressed (0x04 || X || Y).
    pub pk: [u8; 65],
    /// SHA-256(stable_id ‖ context).
    pub nullifier: [u8; 32],
    /// SHA-256(stable_id).
    pub binding_hash: [u8; 32],
    /// Freshness nonce from the JSON (32 raw bytes).
    pub nonce: [u8; 32],
}

/// Parse a p7s and build the witness (offsets + context + trust
/// anchor + holder_seed). v12 (Plan 1, 2026-04-27) requires the
/// caller to supply the 32-byte `holder_seed` (Path A: derived from
/// a wallet EIP-712 signature; Path B: from TEE-ECDH). The host
/// cross-checks `SHA-256(0x03 || holder_seed) == holder_seed_commit`
/// where `holder_seed_commit` is the 32-byte hex value embedded in
/// the QTSP-signed binding JSON. This catches "wrong seed for this
/// credential" at parse time with a clean
/// `P7sError::HolderSeedMismatch` rather than letting the in-circuit
/// invariant 13 surface as an opaque `P7S_PROVER_FAILURE`.
pub fn build_witness(
    p7s_bytes: &[u8],
    context: &[u8],
    trust_anchor_pk: [u8; 65],
    holder_seed: [u8; 32],
) -> Result<P7sWitness, P7sError> {
    let offsets = parser::locate_offsets(p7s_bytes)?;

    // v12 cross-check: enroll_commit_v12(holder_seed) must equal the
    // QTSP-signed holder_seed_commit hex inside the binding JSON.
    let hsc_hex = &p7s_bytes[offsets.json_holder_seed_commit_start
        ..offsets.json_holder_seed_commit_start + offsets.json_holder_seed_commit_len];
    let mut hsc_bytes = [0u8; 32];
    decode_hex_into(hsc_hex, &mut hsc_bytes)?;
    let expected = crate::outputs::enroll_commit_v12(&holder_seed);
    if expected != hsc_bytes {
        return Err(P7sError::HolderSeedMismatch);
    }

    Ok(P7sWitness {
        p7s_bytes: p7s_bytes.to_vec(),
        offsets,
        context: context.to_vec(),
        trust_anchor_pk,
        holder_seed,
    })
}

fn decode_hex_into(hex: &[u8], out: &mut [u8; 32]) -> Result<(), P7sError> {
    if hex.len() != 64 {
        return Err(P7sError::Der(format!(
            "holder_seed_commit hex len {} != 64",
            hex.len()
        )));
    }
    for (i, pair) in hex.chunks_exact(2).enumerate() {
        let hi = hex_digit(pair[0])?;
        let lo = hex_digit(pair[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(())
}

fn hex_digit(b: u8) -> Result<u8, P7sError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(P7sError::Der(format!("bad hex char: {b:#x}"))),
    }
}
