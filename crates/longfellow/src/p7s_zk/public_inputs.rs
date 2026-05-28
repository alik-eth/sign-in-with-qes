//! Parsed public blob — owned, host-side mirror of the C++
//! `ParsedPublic` struct in `vendor/longfellow-zk/lib/circuits/p7s/p7s_zk.cc`.
//!
//! v17 length is 165 bytes:
//! `4 schema | 32 context_hash | 32 nonce | 65 issuer_pk |
//!  32 tax_id_commitment`.
//!
//! v17 (CRISP/FHE eligibility — supersedes v16): the 32-byte
//! `enroll_nullifier` slot is repurposed as `tax_id_commitment`, and
//! `issuer_pk` moves ahead of the commitment to match the v2 spec's
//! durable layout (see `docs/superpowers/specs/2026-05-28-v2-fhe-eligibility-design.md`
//! §"Public blob layout (165 B, v17)").

use super::layout::*;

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
    /// v17 invariant 12 public output: the FHE-eligibility commitment
    /// to `H(tax_id)`, deterministic in the holder's tax-ID bytes. The
    /// ciphernode committee re-checks this in the FHE domain against
    /// its enrollment registry; the IdP never sees the raw tax-ID.
    /// Same 32-byte slot v16's `enroll_nullifier` occupied; the
    /// construction is `H_to_curve("siwq-tax-id-v2" || tax_id_bytes)`
    /// (final shape pending `fhe-ops`' BFV-encoding answer, Task 2/4).
    pub tax_id_commitment: [u8; TAX_ID_COMMITMENT_LEN],
}
