//! PKCS#7/CMS credential parser and witness builder for zk-eidas.
//!
//! Parses a QTSP-signed PKCS#7 document (e.g. a DIIA QKB binding document),
//! locates the byte ranges the ZK circuit must re-check, and derives the
//! public outputs (nullifier, binding hash, embedded secp256k1 pubkey).
//!
//! The circuit later re-parses the same p7s bytes using these offsets as
//! a guide. Rust parses with semantic awareness; the circuit parses
//! structurally using the same offsets.

mod blob;
mod locator;
mod outputs;
mod parser;
mod verify;
mod witness;

pub use blob::{to_v15_blobs, PUBLIC_BLOB_LEN, WITNESS_BLOB_LEN};
pub use outputs::{
    compute_outputs, enroll_commit_v12, enroll_nullifier_v12, enroll_nullifier_v13,
    nullifier_v12,
};
pub use verify::host_verify;
pub use witness::{build_witness, P7sOffsets, P7sPublicOutputs, P7sWitness};

/// 473-byte declaration phrase enforced by vendor invariant 10. Mirror
/// of `kDeclarationPhrase` in
/// `vendor/longfellow-zk/lib/circuits/p7s/sub/declaration_whitelist.cc` —
/// any change MUST be made on both sides. v15 (combined schema migration)
/// repurposes the phrase: the old pk-control wording is replaced with a
/// Terms-of-Service / Privacy-Policy acceptance statement, in lockstep
/// with the v15 removal of the holder `pk` field from the schema. The
/// unit test `declaration_phrase_sha256_pinned` (in this module) and the
/// KAT `crates/p7s/tests/v12_declaration_kat.rs` pin the canonical
/// SHA-256 out-of-band so a silent paired edit fails review.
pub const DECLARATION_PHRASE: &[u8; 473] = b"I, the Holder of the qualified electronic signature applied to this statement, confirm that I have read, understood, and accept the Sign in with QES Terms of Service and Privacy Policy in force at the time of this statement; that I consent to the processing of my personal data solely as described in that Privacy Policy, for the sole purposes of authenticating me and preventing duplicate enrolment; and that this acceptance is given freely and is legally binding upon me.";
const _: () = assert!(DECLARATION_PHRASE.len() == 473);

#[cfg(test)]
mod declaration_phrase_tests {
    use super::DECLARATION_PHRASE;
    use sha2::{Digest, Sha256};

    #[test]
    fn declaration_phrase_sha256_pinned() {
        let digest: [u8; 32] = Sha256::digest(DECLARATION_PHRASE).into();
        let actual: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            actual,
            "ec12e6778a1345ac6d71a6eaedd8bf3c870a582ee02a737c770ecdfdd3f1c485",
            "DECLARATION_PHRASE SHA-256 drifted; re-sync against vendor kDeclarationPhrase",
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
    /// Blob serialization (`to_v15_blobs`) — a witnessed byte range
    /// fell outside the p7s bytes, or a fixed-size field overflowed its
    /// frozen circuit bound.
    #[error("blob serialization: {0}")]
    Blob(String),
}

impl From<der::Error> for P7sError {
    fn from(e: der::Error) -> Self {
        P7sError::Der(e.to_string())
    }
}
