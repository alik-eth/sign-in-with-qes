//! In-process Longfellow proof verifier.
//!
//! Links the `longfellow` crate with the **verifier-only** feature. The
//! committed circuit asset is decompressed and decoded **once** at startup;
//! [`ProofVerifier::verify`] is then a cheap `&self` call reused across
//! requests.

use std::sync::OnceLock;

use anyhow::Context;
use longfellow::circuit::Circuit;
use longfellow::fields::field2_128::Field2_128;
use longfellow::fields::fieldp256::FieldP256;
use longfellow::fields::CodecFieldElement;
use longfellow::io::Cursor;
use longfellow::p7s_zk::adult::{
    derive_adult_params, derive_privacy_adult_params, verify_adult_with_verifier,
    verify_privacy_adult_with_verifier, P7sAdultPublicOutputs, P7sPrivacyAdultPublicOutputs,
};
use longfellow::p7s_zk::privacy::{
    derive_privacy_params, verify_privacy_with_verifier, P7sPrivacyPublicOutputs,
};
use longfellow::p7s_zk::{
    default_ligero_params_for_circuit, P7sV12PublicOutputs, P7sZkVerifier, P7S_NREQ, P7S_RATE_INV,
};
use longfellow::Codec;

/// The committed, zstd-compressed p7s circuit, embedded at build time.
///
/// `circuit-tool` regenerates this asset in place at the same path, so
/// no change is needed here when the circuit is rebuilt.
static P7S_CIRCUIT_ZST: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/longfellow/circuits/p7s_circuit.bin.zst"
));

/// The committed, zstd-compressed **privacy** p7s circuit (schema 17, 3a).
static P7S_CIRCUIT_PRIVACY_ZST: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/longfellow/circuits/p7s_circuit_privacy.bin.zst"
));

/// The committed, zstd-compressed **regular+adult** p7s circuit (schema 18, 3b).
static P7S_CIRCUIT_ADULT_ZST: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/longfellow/circuits/p7s_circuit_adult.bin.zst"
));

/// The committed, zstd-compressed **privacy+adult** p7s circuit (schema 19, 3b).
static P7S_CIRCUIT_PRIVACY_ADULT_ZST: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/longfellow/circuits/p7s_circuit_privacy_adult.bin.zst"
));

/// A ready-to-use Longfellow verifier for p7s proofs.
pub struct ProofVerifier {
    inner: P7sZkVerifier,
}

impl ProofVerifier {
    /// Build the verifier from the circuit asset embedded in the binary.
    pub fn from_embedded_circuit() -> anyhow::Result<Self> {
        let circuit =
            decompress_zstd(P7S_CIRCUIT_ZST).context("decompress embedded p7s circuit")?;
        Self::from_circuit_bytes(&circuit)
    }

    /// Build the verifier from already-decompressed `[hash || sig]` circuit
    /// bytes. Mirrors `longfellow::p7s_zk::verify_v12_with_circuit`'s setup,
    /// but keeps the constructed verifier so it can be reused per request.
    pub fn from_circuit_bytes(circuit_bytes: &[u8]) -> anyhow::Result<Self> {
        let mut cursor = Cursor::new(circuit_bytes);
        let hash_circuit =
            Circuit::<Field2_128>::decode(&mut cursor).context("decode p7s hash circuit")?;
        let signature_circuit =
            Circuit::<FieldP256>::decode(&mut cursor).context("decode p7s signature circuit")?;

        let hash_params = default_ligero_params_for_circuit(
            &hash_circuit,
            P7S_RATE_INV,
            P7S_NREQ,
            Field2_128::num_bytes() as u64,
            2,
        );
        let signature_params = default_ligero_params_for_circuit(
            &signature_circuit,
            P7S_RATE_INV,
            P7S_NREQ,
            FieldP256::num_bytes() as u64,
            FieldP256::num_bytes() as u64,
        );

        let inner = P7sZkVerifier::new(circuit_bytes, hash_params, signature_params)
            .context("construct P7sZkVerifier")?;
        Ok(Self { inner })
    }

    /// Verify a serialized p7s proof against its public blob.
    ///
    /// Returns the extracted public outputs (`enroll_nullifier`,
    /// `issuer_pk`, ...) on success. CPU-heavy — callers should run this
    /// off the async runtime (`tokio::task::spawn_blocking`).
    pub fn verify(&self, public_blob: &[u8], proof: &[u8]) -> anyhow::Result<P7sV12PublicOutputs> {
        self.inner
            .verify(public_blob, proof)
            .context("p7s proof verification")
    }
}

/// A ready-to-use Longfellow verifier for **privacy-mode** (schema 17)
/// p7s proofs.
///
/// Holds a `P7sZkVerifier` built from the privacy circuit — decoded once
/// at construction — so each [`PrivacyVerifier::verify`] is a cheap
/// `&self` call. Structurally identical to the v16 [`ProofVerifier`].
pub struct PrivacyVerifier {
    inner: P7sZkVerifier,
}

impl PrivacyVerifier {
    /// Build the privacy verifier from the circuit asset embedded in the
    /// binary — the dual circuits are decoded **once** here, then reused.
    pub fn from_embedded_circuit() -> anyhow::Result<Self> {
        let circuit = decompress_zstd(P7S_CIRCUIT_PRIVACY_ZST)
            .context("decompress embedded privacy p7s circuit")?;
        Self::from_circuit_bytes(&circuit)
    }

    /// Build the privacy verifier from already-decompressed `[hash || sig]`
    /// privacy-circuit bytes. The dual circuits are decoded and their
    /// Ligero parameters derived once; the constructed `P7sZkVerifier` is
    /// kept so each request is a cheap `&self` verify — mirrors v16's
    /// [`ProofVerifier::from_circuit_bytes`].
    pub fn from_circuit_bytes(circuit_bytes: &[u8]) -> anyhow::Result<Self> {
        let (hash_params, sig_params) = derive_privacy_params(circuit_bytes)
            .context("derive privacy Ligero parameters")?;
        let inner = P7sZkVerifier::new(circuit_bytes, hash_params, sig_params)
            .context("construct privacy P7sZkVerifier")?;
        Ok(Self { inner })
    }

    /// Verify a serialized privacy p7s proof against its 133-byte public
    /// blob. Returns the privacy public outputs (`context_hash`, `nonce`,
    /// `issuer_pk` — no `enroll_nullifier`). CPU-heavy — callers should run
    /// this off the async runtime (`tokio::task::spawn_blocking`).
    pub fn verify(
        &self,
        public_blob: &[u8],
        proof: &[u8],
    ) -> anyhow::Result<P7sPrivacyPublicOutputs> {
        verify_privacy_with_verifier(&self.inner, public_blob, proof)
            .context("privacy p7s proof verification")
    }
}

/// The process-wide privacy verifier, built once on first use.
///
/// Unlike the v16 [`ProofVerifier`] (threaded through `AppState` so tests
/// can share one), the privacy verifier needs no per-test injection —
/// every caller wants the real embedded privacy circuit — so it is a
/// lazily-built global.
pub fn embedded_privacy_verifier() -> anyhow::Result<&'static PrivacyVerifier> {
    static CACHE: OnceLock<PrivacyVerifier> = OnceLock::new();
    if let Some(v) = CACHE.get() {
        return Ok(v);
    }
    let verifier = PrivacyVerifier::from_embedded_circuit()?;
    Ok(CACHE.get_or_init(|| verifier))
}

/// A ready-to-use Longfellow verifier for **regular+adult** (schema 18, 3b)
/// p7s proofs.
///
/// Built once from the embedded `p7s_circuit_adult` circuit; each
/// [`AdultVerifier::verify`] is a cheap `&self` call — the per-request hot
/// path never re-decodes the circuit. Structurally identical to the v16
/// [`ProofVerifier`] and the 3a [`PrivacyVerifier`].
pub struct AdultVerifier {
    inner: P7sZkVerifier,
}

impl AdultVerifier {
    /// Build the adult verifier from the embedded `p7s_circuit_adult` asset.
    pub fn from_embedded_circuit() -> anyhow::Result<Self> {
        let circuit = decompress_zstd(P7S_CIRCUIT_ADULT_ZST)
            .context("decompress embedded adult p7s circuit")?;
        Self::from_circuit_bytes(&circuit)
    }

    /// Build the adult verifier from already-decompressed circuit bytes.
    pub fn from_circuit_bytes(circuit_bytes: &[u8]) -> anyhow::Result<Self> {
        let (hash_params, sig_params) =
            derive_adult_params(circuit_bytes).context("derive adult Ligero parameters")?;
        let inner = P7sZkVerifier::new(circuit_bytes, hash_params, sig_params)
            .context("construct adult P7sZkVerifier")?;
        Ok(Self { inner })
    }

    /// Verify a serialized v18 adult p7s proof against its 169-byte public
    /// blob. Returns the adult public outputs (`enroll_nullifier`,
    /// `issuer_pk`, `reference_date`, ...). CPU-heavy — callers should run
    /// this off the async runtime (`tokio::task::spawn_blocking`).
    pub fn verify(
        &self,
        public_blob: &[u8],
        proof: &[u8],
    ) -> anyhow::Result<P7sAdultPublicOutputs> {
        verify_adult_with_verifier(&self.inner, public_blob, proof)
            .context("adult p7s proof verification")
    }
}

/// A ready-to-use Longfellow verifier for **privacy+adult** (schema 19, 3b)
/// p7s proofs. Mirrors [`AdultVerifier`] against the privacy-adult circuit.
pub struct PrivacyAdultVerifier {
    inner: P7sZkVerifier,
}

impl PrivacyAdultVerifier {
    /// Build the privacy+adult verifier from the embedded circuit asset.
    pub fn from_embedded_circuit() -> anyhow::Result<Self> {
        let circuit = decompress_zstd(P7S_CIRCUIT_PRIVACY_ADULT_ZST)
            .context("decompress embedded privacy+adult p7s circuit")?;
        Self::from_circuit_bytes(&circuit)
    }

    /// Build the privacy+adult verifier from already-decompressed circuit
    /// bytes.
    pub fn from_circuit_bytes(circuit_bytes: &[u8]) -> anyhow::Result<Self> {
        let (hash_params, sig_params) = derive_privacy_adult_params(circuit_bytes)
            .context("derive privacy+adult Ligero parameters")?;
        let inner = P7sZkVerifier::new(circuit_bytes, hash_params, sig_params)
            .context("construct privacy+adult P7sZkVerifier")?;
        Ok(Self { inner })
    }

    /// Verify a serialized v19 privacy+adult p7s proof against its 137-byte
    /// public blob. Returns the privacy+adult public outputs
    /// (`context_hash`, `nonce`, `issuer_pk`, `reference_date` — no
    /// `enroll_nullifier`).
    pub fn verify(
        &self,
        public_blob: &[u8],
        proof: &[u8],
    ) -> anyhow::Result<P7sPrivacyAdultPublicOutputs> {
        verify_privacy_adult_with_verifier(&self.inner, public_blob, proof)
            .context("privacy+adult p7s proof verification")
    }
}

/// The process-wide regular+adult verifier — built once on first use.
pub fn embedded_adult_verifier() -> anyhow::Result<&'static AdultVerifier> {
    static CACHE: OnceLock<AdultVerifier> = OnceLock::new();
    if let Some(v) = CACHE.get() {
        return Ok(v);
    }
    let verifier = AdultVerifier::from_embedded_circuit()?;
    Ok(CACHE.get_or_init(|| verifier))
}

/// The process-wide privacy+adult verifier — built once on first use.
pub fn embedded_privacy_adult_verifier() -> anyhow::Result<&'static PrivacyAdultVerifier> {
    static CACHE: OnceLock<PrivacyAdultVerifier> = OnceLock::new();
    if let Some(v) = CACHE.get() {
        return Ok(v);
    }
    let verifier = PrivacyAdultVerifier::from_embedded_circuit()?;
    Ok(CACHE.get_or_init(|| verifier))
}

/// Decompress a zstd stream using the pure-Rust `ruzstd` decoder.
fn decompress_zstd(compressed: &[u8]) -> anyhow::Result<Vec<u8>> {
    use std::io::Read;
    let mut decoder = ruzstd::streaming_decoder::StreamingDecoder::new(compressed)
        .map_err(|e| anyhow::anyhow!("zstd decoder init: {e:?}"))?;
    let mut out = Vec::new();
    decoder.read_to_end(&mut out).context("zstd decompress")?;
    Ok(out)
}
