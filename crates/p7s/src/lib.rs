//! PKCS#7/CMS credential parser and witness builder for zk-eidas.
//!
//! Parses a QTSP-signed PKCS#7 document (e.g. a DIIA QKB binding document),
//! locates the byte ranges the ZK circuit must re-check, and derives the
//! public outputs (nullifier, binding hash, embedded secp256k1 pubkey).
//!
//! The circuit later re-parses the same p7s bytes using these offsets as
//! a guide. Rust parses with semantic awareness; the circuit parses
//! structurally using the same offsets.

mod locator;
mod outputs;
mod parser;
mod verify;
mod witness;

pub use outputs::{
    compute_outputs, enroll_commit_v12, enroll_nullifier_v12, enroll_nullifier_v13,
    nullifier_v12,
};
pub use verify::host_verify;
pub use witness::{build_witness, P7sOffsets, P7sPublicOutputs, P7sWitness};

/// 510-byte declaration phrase enforced by vendor invariant 10. Mirror
/// of `kDeclarationPhrase` in
/// `vendor/longfellow-zk/lib/circuits/p7s/sub/declaration_whitelist.cc` —
/// any change MUST be made on both sides. The unit test
/// `declaration_phrase_first_32_hex_pinned` (in this module) and the
/// KAT `crates/p7s/tests/v12_declaration_kat.rs` pin the
/// canonical first-32-byte hex prefix out-of-band so a silent paired
/// edit fails review.
pub const DECLARATION_PHRASE: &[u8; 510] = b"I, the Holder of the qualified electronic signature applied to this statement, declare that I have generated the public key pk specified in this statement, that I retain sole control of the corresponding private key, and that I accept legal responsibility for all actions cryptographically attributable to that private key, subject to the conditions specified in this statement and in any referenced escrow configuration, until such time as I publish a revocation signed by this qualified electronic signature.";
const _: () = assert!(DECLARATION_PHRASE.len() == 510);

#[cfg(test)]
mod declaration_phrase_tests {
    use super::DECLARATION_PHRASE;

    #[test]
    fn declaration_phrase_first_32_hex_pinned() {
        let actual: String = DECLARATION_PHRASE[..32]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            actual, "492c2074686520486f6c646572206f6620746865207175616c69666965642065",
            "DECLARATION_PHRASE first-32 hex drifted; re-sync against vendor kDeclarationPhrase",
        );
    }
}

#[derive(Debug, thiserror::Error)]
pub enum P7sError {
    #[error("DER decode: {0}")]
    Der(String),
    #[error("CMS structure: {0}")]
    Cms(String),
    #[error("no signer certificate in SignedData")]
    NoCerts,
    #[error("serialNumber attribute not found in subject DN")]
    NoSerialNumber,
    #[error("SubjectPublicKeyInfo not a P-256 uncompressed point")]
    NotP256,
    #[error("byte offset could not be located: {0}")]
    OffsetNotFound(&'static str),
    #[error("JSON field not found: {0}")]
    JsonFieldMissing(&'static str),
    #[error("ECDSA verification failed: {0}")]
    BadSignature(&'static str),
    #[error("signer cert issuer DN does not match any known trust anchor: {0}")]
    UnknownTrustAnchor(String),
    #[error("context mismatch: witness says {witness:?}, input says {input:?}")]
    ContextMismatch {
        witness: Vec<u8>,
        input: Vec<u8>,
    },
    /// v12 (Plan 1, 2026-04-27) — supplied `holder_seed` does not match
    /// the QTSP-signed `holder_seed_commit` hex value embedded in the
    /// binding JSON. Surfaced by `build_witness` before prove.
    #[error("holder_seed does not match credential's holder_seed_commit")]
    HolderSeedMismatch,
}

impl From<der::Error> for P7sError {
    fn from(e: der::Error) -> Self {
        P7sError::Der(e.to_string())
    }
}
