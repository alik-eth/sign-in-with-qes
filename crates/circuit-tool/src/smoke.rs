//! Reload + prove/verify smoke test for a freshly regenerated circuit.
//!
//! A regenerated circuit that does not round-trip is worse than none, so
//! `circuit-tool` runs this before writing the asset (unless
//! `--no-verify`). It mirrors `crates/longfellow/tests/p7s_zk_round_trip.rs`:
//! decode both circuits, stand up a prover + verifier, prove the canonical
//! TestAnchorA v12 blobs, verify, and cross-check the public outputs.

use anyhow::{Context, Result, anyhow};
use longfellow::{
    Codec,
    circuit::Circuit,
    fields::{CodecFieldElement, field2_128::Field2_128, fieldp256::FieldP256},
    io::Cursor,
    p7s_zk::{
        P7S_NREQ, P7S_RATE_INV, P7sZkProver, P7sZkVerifier,
        default_ligero_params_for_circuit, parse_public_blob,
    },
};

// Canonical TestAnchorA v12 witness/public blobs — the same fixtures the
// longfellow round-trip test uses. Baked in at compile time.
const WITNESS_BLOB: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../longfellow/tests/fixtures/p7s/blobs/testanchor_a_v12_witness.bin"
));
const PUBLIC_BLOB: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../longfellow/tests/fixtures/p7s/blobs/testanchor_a_v12_public.bin"
));

/// Reload the regenerated circuit and run a full prove → verify cycle.
///
/// `raw_circuit` is the decompressed `hash ‖ sig` byte buffer from
/// [`crate::dump::dump_raw_circuit`].
pub fn smoke_test(raw_circuit: &[u8]) -> Result<()> {
    // 1. Reload: both circuits must decode, with no trailing bytes.
    let mut cursor = Cursor::new(raw_circuit);
    let hash_circuit = Circuit::<Field2_128>::decode(&mut cursor)
        .context("decode regenerated hash circuit")?;
    let sig_circuit = Circuit::<FieldP256>::decode(&mut cursor)
        .context("decode regenerated signature circuit")?;
    if cursor.position() as usize != raw_circuit.len() {
        return Err(anyhow!(
            "regenerated circuit has trailing bytes after both circuits decoded"
        ));
    }

    // Both sides must use identical Ligero parameters for the
    // Fiat-Shamir interleave to align.
    let hash_params = default_ligero_params_for_circuit(
        &hash_circuit,
        P7S_RATE_INV,
        P7S_NREQ,
        Field2_128::num_bytes() as u64,
        2,
    );
    let sig_params = default_ligero_params_for_circuit(
        &sig_circuit,
        P7S_RATE_INV,
        P7S_NREQ,
        FieldP256::num_bytes() as u64,
        FieldP256::num_bytes() as u64,
    );

    let prover = P7sZkProver::new(raw_circuit, hash_params.clone(), sig_params.clone())
        .context("P7sZkProver::new on regenerated circuit")?;
    let verifier = P7sZkVerifier::new(raw_circuit, hash_params, sig_params)
        .context("P7sZkVerifier::new on regenerated circuit")?;

    // 2. Prove the canonical blobs.
    let proof = prover
        .prove(WITNESS_BLOB, PUBLIC_BLOB)
        .context("prove with canonical TestAnchorA v12 blobs")?;
    if proof.is_empty() {
        return Err(anyhow!("prover produced an empty proof"));
    }

    // 3. Verify and cross-check the extracted public outputs.
    let extracted = verifier
        .verify(PUBLIC_BLOB, &proof)
        .context("verify proof against regenerated circuit")?;
    let parsed = parse_public_blob(PUBLIC_BLOB).context("parse public blob")?;
    if extracted.nullifier != parsed.nullifier
        || extracted.enroll_commit != parsed.enroll_commit
        || extracted.enroll_nullifier != parsed.enroll_nullifier
        || extracted.issuer_pk != parsed.issuer_pk
    {
        return Err(anyhow!(
            "verified public outputs disagree with the parsed public blob"
        ));
    }
    Ok(())
}
