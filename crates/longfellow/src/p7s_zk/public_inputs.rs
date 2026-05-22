//! Parsed public blob — owned, host-side mirror of the C++
//! `ParsedPublic` struct in `vendor/longfellow-zk/lib/circuits/p7s/p7s_zk.cc`.
//!
//! Field order mirrors the on-the-wire blob layout exactly. v15 length
//! is 229 bytes (4 schema + 32 context_hash + 32 nonce + 32 nullifier
//! + 32 enroll_commit + 32 enroll_nullifier + 65 issuer_pk). v15
//! (combined schema migration) removed the 65-byte holder `pk` field.

use super::layout::*;

/// A parsed v15 public blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPublic {
    /// `SHA-256(context_bytes)` from invariant 9.
    pub context_hash: [u8; 32],
    /// Decoded freshness nonce.
    pub nonce: [u8; NONCE_BYTES],
    /// v11 invariant 7 public output. v12 keeps the field shape; only
    /// the SHA preimage shape changed (now `0x01 || holder_seed ||
    /// context_hash`).
    pub nullifier: [u8; NULLIFIER_LEN],
    /// v12 invariant 14 public output: `SHA-256(0x03 || holder_seed)`.
    pub enroll_commit: [u8; ENROLL_COMMIT_LEN],
    /// v12 invariant 12 public output:
    /// `SHA-256(0x02 || stable_id || ENROLL_DOMAIN_SEP)`.
    pub enroll_nullifier: [u8; ENROLL_NULLIFIER_LEN],
    /// v14 (off-circuit anchor redesign) — the issuer/root public key
    /// the signer cert's ECDSA chain verifies under, as a 65-byte SEC1
    /// uncompressed point (`0x04 || X || Y`). A circuit public output:
    /// the server checks it against its QTSP trusted list off-circuit.
    /// Replaces v13's compile-time `trust_anchor_index: u32`.
    pub issuer_pk: [u8; PK_BYTES],
}
