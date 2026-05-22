//! Single source of truth for p7s public-blob field extraction.
//!
//! **All** public-blob parsing in `siwq-api` goes through this module. No
//! handler touches raw byte offsets or the magic total length directly —
//! if you find yourself writing an offset anywhere else, it belongs here.
//!
//! ## Layout (v15, 229 bytes)
//!
//! `4 schema | 32 context_hash | 32 nonce | 32 nullifier |
//!  32 enroll_commit | 32 enroll_nullifier | 65 issuer_pk`
//!
//! The off-circuit anchor redesign (v14) replaced v13's trailing 4-byte
//! `trust_anchor_index` with the 65-byte SEC1 `issuer_pk`: trust is no
//! longer asserted *inside* the circuit, so the circuit emits the issuer
//! key and the **server** must validate it against its QTSP trusted list
//! (Task #6 — trusted-list + X.509 path validation).
//!
//! v15 dropped the 65-byte holder `pk` from the blob — the holder public
//! key is no longer a circuit output. The verified identity surface is now
//! `enroll_nullifier` (the Sybil key) plus `issuer_pk` (the trust anchor).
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
/// Length of the `nullifier` field, in bytes.
pub const NULLIFIER_LEN: usize = 32;
/// Length of the `enroll_commit` field, in bytes.
pub const ENROLL_COMMIT_LEN: usize = 32;
/// Length of the `enroll_nullifier` field, in bytes.
pub const ENROLL_NULLIFIER_LEN: usize = 32;
/// Length of the `issuer_pk` field (SEC1-uncompressed P-256), in bytes.
pub const ISSUER_PK_LEN: usize = 65;

/// The public outputs of a p7s proof, as needed by `siwq-api` handlers.
///
/// Owned copy of `longfellow`'s `ParsedPublic` — handlers depend on this
/// struct, never on the wire format.
#[derive(Debug, Clone)]
pub struct PublicInputs {
    /// `SHA-256(context_bytes)` — server-issued application binding.
    pub context_hash: [u8; CONTEXT_HASH_LEN],
    /// Server-issued freshness nonce, bound into the signed payload.
    pub nonce: [u8; NONCE_LEN],
    /// Per-signature nullifier public output.
    pub nullifier: [u8; NULLIFIER_LEN],
    /// `enroll_commit` public output.
    pub enroll_commit: [u8; ENROLL_COMMIT_LEN],
    /// Deterministic pseudonym for "1 human = 1 account" Sybil resistance.
    pub enroll_nullifier: [u8; ENROLL_NULLIFIER_LEN],
    /// Issuer/root public key the signer cert's chain verifies under
    /// (SEC1-uncompressed P-256). A circuit public output — the server
    /// validates it against its QTSP trusted list off-circuit (Task #6).
    pub issuer_pk: [u8; ISSUER_PK_LEN],
}

/// Parse a serialized p7s public blob into [`PublicInputs`].
///
/// Returns `400 Bad Request` for any malformed input.
pub fn parse(public_blob: &[u8]) -> Result<PublicInputs, ApiError> {
    let p = parse_public_blob(public_blob)
        .map_err(|e| ApiError::BadRequest(format!("malformed public blob: {e:#}")))?;
    Ok(PublicInputs {
        context_hash: p.context_hash,
        nonce: p.nonce,
        nullifier: p.nullifier,
        enroll_commit: p.enroll_commit,
        enroll_nullifier: p.enroll_nullifier,
        issuer_pk: p.issuer_pk,
    })
}
