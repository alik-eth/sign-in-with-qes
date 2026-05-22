//! Per-invariant witness fillers for the p7s hash circuit.
//!
//! Mirrors C++ `push_invariant{5,6,10}_witness` at
//! `vendor/longfellow-zk/lib/circuits/p7s/p7s_zk.cc:1667-1729`.
//!
//! Each invariant covers a JSON-binding equality check inside the in-circuit
//! signed-content scan. The fill order mirrors the C++ helpers byte-for-byte.
//! v16 (remove the passkey) dropped invariant 13 (the `holder_seed_commit`
//! JSON anchor) along with `holder_seed`.

use crate::{
    fields::field2_128::Field2_128,
    p7s_zk::sha256_witness::{push_uint, push_v8},
};
use alloc::vec::Vec;

/// log2(kMaxSignedContent = 1024) — used for every `json_*_offset` width.
///
/// C++: `vendor/longfellow-zk/lib/circuits/p7s/p7s_zk.cc:431`.
pub(crate) const SIGNED_CONTENT_LOG_N: usize = 10;

/// Hex-encoded 32-byte nonce length (32 → 64 chars).
///
/// C++: `vendor/longfellow-zk/lib/circuits/p7s/p7s_circuit.h:33`.
pub(crate) const NONCE_HEX_LEN: usize = 64;

/// Convert a single ASCII hex character to its 4-bit nibble value.
///
/// Mirrors C++ `nibble_of` at `p7s_zk.cc:1660`. Non-hex inputs map to 0
/// (consistent with the C++ which has identical fall-through; the in-circuit
/// hex_decode gadget recomputes nibbles, so a host-side typo would fail the
/// in-circuit byte-equality check downstream rather than corrupting silently).
fn nibble_of(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0,
    }
}

// v15 (combined schema migration): invariant 4 — the JSON holder-`pk`
// hex anchor — was removed along with the `pk` field. The hash circuit
// no longer binds a holder public key.

/// Invariant 5 — JSON nonce hex anchor.
///
/// Push order: `json_nonce_offset` as a SIGNED_CONTENT_LOG_N-bit
/// unsigned integer, then the 64-char nonce_hex as raw chars + nibbles.
///
/// C++: `push_invariant5_witness` at `p7s_zk.cc:1678-1689`.
pub(crate) fn push_invariant5_witness(
    out: &mut Vec<Field2_128>,
    json_nonce_offset: u32,
    nonce_hex: &[u8; NONCE_HEX_LEN],
) {
    push_uint(out, u64::from(json_nonce_offset), SIGNED_CONTENT_LOG_N);
    for &c in nonce_hex.iter() {
        push_v8(out, c);
    }
    for &c in nonce_hex.iter() {
        push_v8(out, nibble_of(c));
    }
}

/// Invariant 6 — JSON context offset.
///
/// Push order: `json_context_offset` as a SIGNED_CONTENT_LOG_N-bit unsigned int.
///
/// C++: `push_invariant6_witness` at `p7s_zk.cc:1691-1694`.
pub(crate) fn push_invariant6_witness(out: &mut Vec<Field2_128>, json_context_offset: u32) {
    push_uint(out, u64::from(json_context_offset), SIGNED_CONTENT_LOG_N);
}

/// Invariant 10 — JSON declaration offset.
///
/// Push order: `json_declaration_offset` as a SIGNED_CONTENT_LOG_N-bit unsigned int.
///
/// C++: `push_invariant10_witness` at `p7s_zk.cc:1696-1699`.
pub(crate) fn push_invariant10_witness(out: &mut Vec<Field2_128>, json_declaration_offset: u32) {
    push_uint(out, u64::from(json_declaration_offset), SIGNED_CONTENT_LOG_N);
}

// v16 (remove the passkey): invariant 13 — the JSON `holder_seed_commit`
// hex anchor — was removed along with `holder_seed`. The hash circuit no
// longer derives an enroll-commit target.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fields::FieldElement;

    #[test]
    fn invariant6_pushes_only_offset_bits() {
        let mut out = Vec::new();
        push_invariant6_witness(&mut out, 42);
        assert_eq!(out.len(), SIGNED_CONTENT_LOG_N);
        // 42 = 0b0000101010 → LSB-first 10 bits = [0,1,0,1,0,1,0,0,0,0]
        let expected: [u8; 10] = [0, 1, 0, 1, 0, 1, 0, 0, 0, 0];
        for (i, &bit) in expected.iter().enumerate() {
            let want = if bit == 1 { Field2_128::ONE } else { Field2_128::ZERO };
            assert_eq!(out[i], want, "bit {i}");
        }
    }

    #[test]
    fn invariant10_pushes_only_offset_bits() {
        let mut out = Vec::new();
        push_invariant10_witness(&mut out, 1023);
        assert_eq!(out.len(), SIGNED_CONTENT_LOG_N);
        // 1023 = 0b1111111111 — all 10 wires must be ONE
        for f in out {
            assert_eq!(f, Field2_128::ONE);
        }
    }

    #[test]
    fn invariant5_lengths_total_correct() {
        let mut out = Vec::new();
        let nonce_hex = [b'a'; NONCE_HEX_LEN];
        push_invariant5_witness(&mut out, 0, &nonce_hex);
        let expected = SIGNED_CONTENT_LOG_N + NONCE_HEX_LEN * 8 + NONCE_HEX_LEN * 8;
        assert_eq!(out.len(), expected);
    }

    #[test]
    fn nibble_of_handles_all_hex_classes() {
        assert_eq!(nibble_of(b'0'), 0);
        assert_eq!(nibble_of(b'9'), 9);
        assert_eq!(nibble_of(b'a'), 10);
        assert_eq!(nibble_of(b'f'), 15);
        assert_eq!(nibble_of(b'A'), 10);
        assert_eq!(nibble_of(b'F'), 15);
        assert_eq!(nibble_of(b'g'), 0); // out-of-range → 0 (matches C++)
        assert_eq!(nibble_of(b'!'), 0);
    }
}
