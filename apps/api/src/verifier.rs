//! In-process Longfellow proof verifier.
//!
//! Links the `longfellow` crate with the **verifier-only** feature. The
//! committed circuit asset is decompressed and decoded **once** at startup;
//! [`ProofVerifier::verify`] is then a cheap `&self` call reused across
//! requests.

use anyhow::Context;
use longfellow::circuit::Circuit;
use longfellow::fields::field2_128::Field2_128;
use longfellow::fields::fieldp256::FieldP256;
use longfellow::fields::CodecFieldElement;
use longfellow::io::Cursor;
use longfellow::p7s_zk::{
    default_ligero_params_for_circuit, P7sV12PublicOutputs, P7sZkVerifier, P7S_NREQ, P7S_RATE_INV,
};
use longfellow::Codec;

/// The committed, zstd-compressed p7s v12 circuit, embedded at build time.
///
/// Same asset crypto-dev's `circuit-tool` may regenerate later — the path
/// is stable, so no action is needed here when that happens.
static P7S_CIRCUIT_V12_ZST: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/longfellow/circuits/p7s_circuit_v12.bin.zst"
));

/// A ready-to-use Longfellow verifier for p7s v12 proofs.
pub struct ProofVerifier {
    inner: P7sZkVerifier,
}

impl ProofVerifier {
    /// Build the verifier from the circuit asset embedded in the binary.
    pub fn from_embedded_circuit() -> anyhow::Result<Self> {
        let circuit =
            decompress_zstd(P7S_CIRCUIT_V12_ZST).context("decompress embedded p7s circuit")?;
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
    pub fn verify(
        &self,
        public_blob: &[u8],
        proof: &[u8],
    ) -> anyhow::Result<P7sV12PublicOutputs> {
        self.inner
            .verify(public_blob, proof)
            .context("p7s proof verification")
    }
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
