//! Parsed public blob — owned, host-side mirror of the C++
//! `ParsedPublic` struct in `vendor/longfellow-zk/lib/circuits/p7s/p7s_zk.cc`.
//!
//! v17 (CRISP-canonical, supersedes v16) layout is `165 B header +
//! 362_526 B BFV ciphertext tail = 362_691 B`:
//! `4 schema | 32 context_hash | 32 nonce | 65 issuer_pk |
//!  32 tax_id_ct_digest | 362_526 tax_id_ciphertext`.
//!
//! v17 reuses v16's wire region for the 32-byte slot but flips its
//! semantics — the bytes now carry a SHA-256 commitment to the BFV
//! `tax_id_ciphertext` produced browser-side under the ciphernode
//! committee's public key. The ciphertext itself rides in a tail
//! after the 165 B header; the proof binds it by digest equality. See
//! `docs/superpowers/specs/2026-05-28-v2-fhe-eligibility-design.md`
//! §"Public blob layout (165 B header + N B BFV ciphertext tail, v17)".

use super::layout::*;
use alloc::vec::Vec;

/// A parsed v17 public blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPublic {
    /// `SHA-256(context_bytes)` from invariant 9.
    pub context_hash: [u8; 32],
    /// Decoded freshness nonce.
    pub nonce: [u8; NONCE_BYTES],
    /// v14 (off-circuit anchor redesign) — the issuer/root public key
    /// the signer cert's ECDSA chain verifies under, as a 65-byte SEC1
    /// uncompressed point (`0x04 || X || Y`). A circuit public output:
    /// the server checks it against its QTSP trusted list off-circuit.
    /// Replaces v13's compile-time `trust_anchor_index: u32`.
    pub issuer_pk: [u8; PK_BYTES],
    /// v17 invariant 12 public output: `SHA-256(tax_id_ciphertext)` —
    /// a 32-byte commitment to the BFV ciphertext the browser produced
    /// under the ciphernode committee's public key. Bound inside the
    /// circuit (Task 2 bakes the in-circuit SHA-256 over the
    /// `tax_id_ciphertext` tail). The IdP forwards the ciphertext tail
    /// to the committee; the IdP never sees the plaintext `H(tax_id)`.
    /// Same 32-byte slot v16's `enroll_nullifier` occupied.
    pub tax_id_ct_digest: [u8; TAX_ID_CT_DIGEST_LEN],
    /// v17 out-of-circuit tail: the 362,526-byte BFV ciphertext of
    /// `H(tax_id)` under the committee public key. Bound to the proof
    /// by `tax_id_ct_digest = SHA-256(tax_id_ciphertext)`. The IdP
    /// forwards these bytes to the committee verbatim; cf.
    /// [`crate::p7s_zk::parser::verify_ciphertext_digest`].
    pub tax_id_ciphertext: Vec<u8>,
}
