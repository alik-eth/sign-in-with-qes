//! Single source of truth for p7s public-blob field extraction.
//!
//! **All** public-blob parsing in `siwq-api` goes through this module. No
//! handler touches raw byte offsets or the magic total length directly —
//! if you find yourself writing an offset anywhere else, it belongs here.
//!
//! ## Layout (v16, 165 bytes)
//!
//! `4 schema | 32 context_hash | 32 nonce | 32 enroll_nullifier |
//!  65 issuer_pk`
//!
//! The off-circuit anchor redesign (v14) replaced v13's trailing 4-byte
//! `trust_anchor_index` with the 65-byte SEC1 `issuer_pk`: trust is no
//! longer asserted *inside* the circuit, so the circuit emits the issuer
//! key and the **server** must validate it against its QTSP trusted list
//! (Task #6 — trusted-list + X.509 path validation).
//!
//! v15 dropped the 65-byte holder `pk` from the blob; v16 additionally
//! dropped the per-app `nullifier` and `enroll_commit` outputs (the passkey
//! / `holder_seed` removal) — both were parsed but unused server-side. The
//! verified identity surface is `enroll_nullifier` (the Sybil key, byte-
//! identical across v15→v16) plus `issuer_pk` (the trust anchor).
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
    /// Deterministic pseudonym for "1 human = 1 account" Sybil resistance.
    pub enroll_nullifier: [u8; ENROLL_NULLIFIER_LEN],
    /// Issuer/root public key the signer cert's chain verifies under
    /// (SEC1-uncompressed P-256). A circuit public output — the server
    /// validates it against its QTSP trusted list off-circuit (Task #6).
    pub issuer_pk: [u8; ISSUER_PK_LEN],
}

/// Parse a serialized p7s public blob into [`PublicInputs`].
///
/// Returns `400 Bad Request` for any malformed input — including a
/// privacy-mode (schema 17) blob, whose schema gate fails here. That
/// rejection *is* the schema-mode match check for a regular client.
pub fn parse(public_blob: &[u8]) -> Result<PublicInputs, ApiError> {
    let p = parse_public_blob(public_blob)
        .map_err(|e| ApiError::BadRequest(format!("malformed public blob: {e:#}")))?;
    Ok(PublicInputs {
        context_hash: p.context_hash,
        nonce: p.nonce,
        enroll_nullifier: p.enroll_nullifier,
        issuer_pk: p.issuer_pk,
    })
}

/// The public outputs of a **privacy-mode** (schema 17, 3a) p7s proof.
///
/// Privacy layout, 133 bytes: `4 schema | 32 context_hash | 32 nonce |
/// 65 issuer_pk`. There is **no** `enroll_nullifier` — privacy mode proves
/// personhood without a Sybil-linkable identity.
#[derive(Debug, Clone)]
pub struct PrivacyPublicInputs {
    /// `SHA-256(context_bytes)` — server-issued application binding.
    pub context_hash: [u8; CONTEXT_HASH_LEN],
    /// Server-issued freshness nonce, bound into the signed payload.
    pub nonce: [u8; NONCE_LEN],
    /// Issuer/root public key, validated off-circuit against the QTSP
    /// trusted list (SEC1-uncompressed P-256).
    pub issuer_pk: [u8; ISSUER_PK_LEN],
}

/// Parse a serialized **privacy** (schema 17) p7s public blob.
///
/// Returns `400 Bad Request` for any malformed input — including a v16
/// (schema 16) blob, whose schema gate fails here. That rejection *is* the
/// schema-mode match check for a privacy client.
pub fn parse_privacy(public_blob: &[u8]) -> Result<PrivacyPublicInputs, ApiError> {
    let p = longfellow::p7s_zk::privacy::parse_public_blob_privacy(public_blob)
        .map_err(|e| ApiError::BadRequest(format!("malformed privacy public blob: {e:#}")))?;
    Ok(PrivacyPublicInputs {
        context_hash: p.context_hash,
        nonce: p.nonce,
        issuer_pk: p.issuer_pk,
    })
}

/// The public outputs of a **regular+adult** (schema 18, 3b) p7s proof.
///
/// Adult layout, 169 bytes: `4 schema | 32 context_hash | 32 nonce |
/// 32 enroll_nullifier | 65 issuer_pk | 4 reference_date`. Identical to v16
/// plus a trailing 4-byte `reference_date` (`YYYYMMDD u32`, little-endian).
#[derive(Debug, Clone)]
pub struct AdultPublicInputs {
    /// `SHA-256(context_bytes)` — server-issued application binding.
    pub context_hash: [u8; CONTEXT_HASH_LEN],
    /// Server-issued freshness nonce, bound into the signed payload.
    pub nonce: [u8; NONCE_LEN],
    /// Deterministic pseudonym for "1 human = 1 account" Sybil resistance.
    pub enroll_nullifier: [u8; ENROLL_NULLIFIER_LEN],
    /// Issuer/root public key, validated off-circuit (SEC1-uncompressed
    /// P-256).
    pub issuer_pk: [u8; ISSUER_PK_LEN],
    /// IdP-pinned Proof-of-Adulthood reference date (`YYYYMMDD u32`). The
    /// in-circuit age test asserts `dob_int + 180000 <= reference_date`;
    /// the server additionally requires this to equal the value the
    /// challenge row stashed (the freshness pin for the date).
    pub reference_date: u32,
}

/// Parse a serialized **regular+adult** (schema 18) p7s public blob.
///
/// Returns `400 Bad Request` for any malformed input — including a v16, v17
/// or v19 blob whose schema gate fails here. That rejection *is* the
/// schema-mode match check for a regular+adult client.
pub fn parse_adult(public_blob: &[u8]) -> Result<AdultPublicInputs, ApiError> {
    let p = longfellow::p7s_zk::adult::parse_public_blob_adult(public_blob)
        .map_err(|e| ApiError::BadRequest(format!("malformed adult public blob: {e:#}")))?;
    Ok(AdultPublicInputs {
        context_hash: p.context_hash,
        nonce: p.nonce,
        enroll_nullifier: p.enroll_nullifier,
        issuer_pk: p.issuer_pk,
        reference_date: p.reference_date,
    })
}

/// The public outputs of a **privacy+adult** (schema 19, 3b) p7s proof.
///
/// Privacy+adult layout, 137 bytes: `4 schema | 32 context_hash | 32 nonce |
/// 65 issuer_pk | 4 reference_date`. Identical to v17 privacy plus a
/// trailing 4-byte `reference_date`. **No** `enroll_nullifier`.
#[derive(Debug, Clone)]
pub struct PrivacyAdultPublicInputs {
    pub context_hash: [u8; CONTEXT_HASH_LEN],
    pub nonce: [u8; NONCE_LEN],
    pub issuer_pk: [u8; ISSUER_PK_LEN],
    pub reference_date: u32,
}

/// Parse a serialized **privacy+adult** (schema 19) p7s public blob.
///
/// Returns `400 Bad Request` for any malformed input — including a v16, v17
/// or v18 blob whose schema gate fails here. That rejection *is* the
/// schema-mode match check for a privacy+adult client.
pub fn parse_privacy_adult(public_blob: &[u8]) -> Result<PrivacyAdultPublicInputs, ApiError> {
    let p = longfellow::p7s_zk::adult::parse_public_blob_privacy_adult(public_blob).map_err(
        |e| ApiError::BadRequest(format!("malformed privacy+adult public blob: {e:#}")),
    )?;
    Ok(PrivacyAdultPublicInputs {
        context_hash: p.context_hash,
        nonce: p.nonce,
        issuer_pk: p.issuer_pk,
        reference_date: p.reference_date,
    })
}
