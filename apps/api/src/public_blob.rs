//! Single source of truth for p7s public-blob field extraction.
//!
//! **All** public-blob parsing in `siwq-api` goes through this module. No
//! handler touches raw byte offsets or the magic total length directly —
//! if you find yourself writing an offset anywhere else, it belongs here.
//!
//! ## Layout (v17, 165 bytes)
//!
//! `4 schema | 32 context_hash | 32 nonce | 65 issuer_pk |
//!  32 tax_id_commitment`
//!
//! v2 repurposes the 32-byte trailing slot that 5a allocated for
//! `enroll_nullifier`: it now carries the `tax_id_commitment` the FHE
//! ciphernode committee decrypts under threshold-BFV against its
//! enrollment registry. The 5a per-RP nullifier is gone — per-RP isolation
//! lives entirely in the committee's threshold re-blinding step. Total
//! byte length is unchanged from v16/5a; only the field semantics moved.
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
/// Length of the `tax_id_commitment` field, in bytes.
pub const TAX_ID_COMMITMENT_LEN: usize = 32;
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
    /// 32-byte v17 commitment to `H(tax_id)`. The FHE ciphernode committee
    /// decrypts this under threshold-BFV against its enrollment registry to
    /// mint or look up the `account_id`. The IdP never sees it as a
    /// plaintext tax_id — only as a commitment.
    pub tax_id_commitment: [u8; TAX_ID_COMMITMENT_LEN],
    /// Issuer/root public key the signer cert's chain verifies under
    /// (SEC1-uncompressed P-256). A circuit public output — the server
    /// validates it against its QTSP trusted list off-circuit.
    pub issuer_pk: [u8; ISSUER_PK_LEN],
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
        tax_id_commitment: p.tax_id_commitment,
        issuer_pk: p.issuer_pk,
    })
}
