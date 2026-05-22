//! Derivation of the public outputs (binding_hash, nonce) from a parsed witness.

use sha2::{Digest, Sha256};

use crate::{P7sError, P7sPublicOutputs, P7sWitness};

// v12 (Plan 1, 2026-04-27) — domain-separation tags and ASCII enroll
// separator. Mirror of the constants in `p7s-circuit::witness`;
// duplicated here so this crate doesn't depend on its consumer. Any
// drift trips the circuit-side KAT once vendor v12 lands. v16 (remove
// the passkey) dropped the per-app-nullifier and enroll-commit tags
// along with `holder_seed`; only the enroll-nullifier tag remains.
const DS_TAG_ENROLL_NULLIFIER: u8 = 0x02;
const ENROLL_DOMAIN_SEP: &[u8; 16] = b"zk-eidas-enroll!";

/// v13 enrollment nullifier (Task #37) — variable-length stable-ID:
///   `SHA-256(0x02 || stable_id[0..L] || ENROLL_DOMAIN_SEP[16])`
/// Public output of invariant 12; issuer-computable from the QTSP-
/// signed stable_id, used by the enrollment registry for sybil 1-write
/// enforcement. The preimage carries NO length-prefix byte, so for
/// `L == 16` it is byte-identical to the v12 construction — existing UA
/// RNOKPP enrollments carry forward with an unchanged `enroll_nullifier`.
/// Mirrors the in-circuit §5.4 preimage in `p7s_zk.cc`.
pub fn enroll_nullifier_v13(stable_id: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([DS_TAG_ENROLL_NULLIFIER]);
    h.update(stable_id);
    h.update(ENROLL_DOMAIN_SEP);
    h.finalize().into()
}

/// v12 enrollment nullifier — the fixed 16-byte DIIA RNOKPP case.
/// Delegates to [`enroll_nullifier_v13`]; retained as a typed
/// convenience wrapper. The delegation makes the v12/v13 byte-identity
/// at `L == 16` structural rather than coincidental.
pub fn enroll_nullifier_v12(stable_id: &[u8; 16]) -> [u8; 32] {
    enroll_nullifier_v13(stable_id)
}

/// Compute the public outputs from a parsed witness.
///
/// This derivation must match what the ZK circuit will produce. Any
/// divergence here means the circuit implementation is wrong.
pub fn compute_outputs(witness: &P7sWitness) -> Result<P7sPublicOutputs, P7sError> {
    let off = &witness.offsets;
    let bytes = &witness.p7s_bytes;

    // Extract stable ID (serialNumber attribute value)
    let stable_id = &bytes[off.subject_sn_start..off.subject_sn_start + off.subject_sn_len];

    // Extract nonce: 32 bytes
    let nonce_hex = &bytes[off.json_nonce_start..off.json_nonce_start + off.json_nonce_len];
    let nonce = decode_hex_fixed::<32>(nonce_hex)?;

    // Sanity: the context field in the JSON must match the witness's context input
    let json_context =
        &bytes[off.json_context_start..off.json_context_start + off.json_context_len];
    if json_context != witness.context.as_slice() {
        return Err(P7sError::ContextMismatch {
            witness: witness.context.clone(),
            input: json_context.to_vec(),
        });
    }

    // binding_hash = SHA-256(stable_id)
    let binding_hash: [u8; 32] = Sha256::digest(stable_id).into();

    Ok(P7sPublicOutputs {
        binding_hash,
        nonce,
    })
}

fn decode_hex_fixed<const N: usize>(hex: &[u8]) -> Result<[u8; N], P7sError> {
    if hex.len() != 2 * N {
        return Err(P7sError::Der(format!(
            "hex length {} != expected {}",
            hex.len(),
            2 * N
        )));
    }
    let mut out = [0u8; N];
    for (i, pair) in hex.chunks_exact(2).enumerate() {
        let hi = hex_digit(pair[0])?;
        let lo = hex_digit(pair[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_digit(b: u8) -> Result<u8, P7sError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(P7sError::Der(format!("bad hex char: {b:#x}"))),
    }
}

#[cfg(test)]
mod v12_outputs_tests {
    use super::*;

    #[test]
    fn enroll_nullifier_v12_kat() {
        let stable_id: [u8; 16] = *b"TINUA-1234567890";
        let mut h = Sha256::new();
        h.update([0x02]);
        h.update(stable_id);
        h.update(b"zk-eidas-enroll!");
        let expected: [u8; 32] = h.finalize().into();
        assert_eq!(enroll_nullifier_v12(&stable_id), expected);
    }
}
