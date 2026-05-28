//! Single source of truth for p7s public-blob field extraction.
//!
//! **All** public-blob parsing in `siwq-api` goes through this module. No
//! handler touches raw byte offsets or the magic total length directly —
//! if you find yourself writing an offset anywhere else, it belongs here.
//!
//! ## Layout (v17, 362_691 bytes = 165 B header + 362_526 B ciphertext tail)
//!
//! `4 schema | 32 context_hash | 32 nonce | 65 issuer_pk |
//!  32 tax_id_ct_digest | 362_526 tax_id_ciphertext`
//!
//! v2 (CRISP-canonical) repurposes the 32-byte slot that 5a allocated
//! for `enroll_nullifier`: it now carries `tax_id_ct_digest =
//! SHA-256(tax_id_ciphertext)`, a commitment proven in-circuit. The
//! 362,526-byte BFV `tax_id_ciphertext` tail — produced browser-side
//! under the ciphernode committee's public key — rides after the
//! 165 B header and is forwarded opaquely to the committee. The IdP
//! never sees the plaintext `H(tax_id)`; only the ciphertext, only as
//! relay bytes bound by the digest.
//!
//! The actual byte parsing is delegated to
//! [`longfellow::p7s_zk::parse_public_blob`], so this module never
//! hard-codes offsets. If the layout changes again, it flows through
//! `longfellow`'s parser and `ParsedPublic` struct — update the
//! [`PublicInputs`] struct and the [`parse`] mapping below, nothing else.

use longfellow::p7s_zk::parse_public_blob;

use crate::error::ApiError;

/// Length of the SHA-256 `context_hash` field, in bytes.
pub const CONTEXT_HASH_LEN: usize = 32;
/// Length of the freshness `nonce` field, in bytes.
pub const NONCE_LEN: usize = 32;
/// Length of the `tax_id_ct_digest` field, in bytes.
pub const TAX_ID_CT_DIGEST_LEN: usize = 32;
/// Length of the `issuer_pk` field (SEC1-uncompressed P-256), in bytes.
pub const ISSUER_PK_LEN: usize = 65;

/// The public outputs of a v17 p7s proof, as needed by `siwq-api`
/// handlers.
///
/// Owned copy of `longfellow`'s `ParsedPublic` — handlers depend on this
/// struct, never on the wire format.
#[derive(Debug, Clone)]
pub struct PublicInputs {
    /// `SHA-256(context_bytes)` — server-issued application binding.
    pub context_hash: [u8; CONTEXT_HASH_LEN],
    /// Server-issued freshness nonce, bound into the signed payload.
    pub nonce: [u8; NONCE_LEN],
    /// 32-byte in-circuit commitment to the BFV `tax_id_ciphertext`
    /// tail: `tax_id_ct_digest = SHA-256(tax_id_ciphertext)`. The
    /// Longfellow proof binds this slot via the public-input region;
    /// the IdP separately re-checks the binding against the appended
    /// tail (via [`longfellow::p7s_zk::parser::verify_ciphertext_digest`])
    /// before forwarding the ciphertext to the FHE committee.
    pub tax_id_ct_digest: [u8; TAX_ID_CT_DIGEST_LEN],
    /// Issuer/root public key the signer cert's chain verifies under
    /// (SEC1-uncompressed P-256). A circuit public output — the server
    /// validates it against its QTSP trusted list off-circuit.
    pub issuer_pk: [u8; ISSUER_PK_LEN],
    /// v17 out-of-circuit BFV ciphertext tail (362_526 B) — the
    /// browser-encrypted `H(tax_id)` under the ciphernode committee's
    /// public key. Bound to the proof by `tax_id_ct_digest`; opaque to
    /// the IdP, forwarded verbatim to the committee.
    pub tax_id_ciphertext: Vec<u8>,
}

/// Parse a serialized v17 p7s public blob into [`PublicInputs`].
///
/// Returns `400 Bad Request` for any malformed input — including a v16,
/// v18, or 5a-v17 blob whose schema gate fails here. That rejection *is*
/// the schema-version match check.
pub fn parse(public_blob: &[u8]) -> Result<PublicInputs, ApiError> {
    let p = parse_public_blob(public_blob)
        .map_err(|e| ApiError::BadRequest(format!("malformed public blob: {e:#}")))?;
    Ok(PublicInputs {
        context_hash: p.context_hash,
        nonce: p.nonce,
        tax_id_ct_digest: p.tax_id_ct_digest,
        issuer_pk: p.issuer_pk,
        tax_id_ciphertext: p.tax_id_ciphertext,
    })
}
