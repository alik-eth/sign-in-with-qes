//! Parsed public blob — owned, host-side mirror of the C++
//! `ParsedPublic` struct in `vendor/longfellow-zk/lib/circuits/p7s/p7s_zk.cc`.
//!
//! Field order mirrors the on-the-wire blob layout exactly. v16 length
//! is 165 bytes (4 schema + 32 context_hash + 32 nonce +
//! 32 enroll_nullifier + 65 issuer_pk). v16 (remove the passkey)
//! removed the 32-byte `nullifier` and the 32-byte `enroll_commit`.

use super::layout::*;

/// A parsed v16 public blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPublic {
    /// `SHA-256(context_bytes)` from invariant 9.
    pub context_hash: [u8; 32],
    /// Decoded freshness nonce.
    pub nonce: [u8; NONCE_BYTES],
    /// invariant 12 public output:
    /// `SHA-256(0x02 || stable_id || ENROLL_DOMAIN_SEP)` — the account
    /// anchor. v16 (remove the passkey) kept this byte-identical to v15.
    pub enroll_nullifier: [u8; ENROLL_NULLIFIER_LEN],
    /// v14 (off-circuit anchor redesign) — the issuer/root public key
    /// the signer cert's ECDSA chain verifies under, as a 65-byte SEC1
    /// uncompressed point (`0x04 || X || Y`). A circuit public output:
    /// the server checks it against its QTSP trusted list off-circuit.
    /// Replaces v13's compile-time `trust_anchor_index: u32`.
    pub issuer_pk: [u8; PK_BYTES],
}
