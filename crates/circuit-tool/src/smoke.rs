//! Reload + prove/verify smoke test for a freshly regenerated circuit.
//!
//! A regenerated circuit that does not round-trip is worse than none, so
//! `circuit-tool` runs this before writing the asset (unless
//! `--no-verify`). It mirrors `crates/longfellow/tests/p7s_zk_round_trip.rs`:
//! decode both circuits, stand up a prover + verifier, prove the canonical
//! TestAnchorA blobs, verify, and cross-check the public outputs.
//!
//! [`privacy_smoke_test`] is the schema-17 analogue for the 3a privacy
//! circuit: it `include_bytes!`s the golden privacy blob pair and proves
//! + verifies against the freshly regenerated privacy circuit via the
//! `*_with_circuit` privacy entry points.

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
    "/../longfellow/tests/fixtures/p7s/blobs/testanchor_a_witness.bin"
));
const PUBLIC_BLOB: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../longfellow/tests/fixtures/p7s/blobs/testanchor_a_public.bin"
));

/// Golden TestAnchorA privacy (schema-17) witness/public blob pair —
/// `to_v17_privacy_blobs` output, committed alongside the v16 golden
/// pair. The privacy analogue of WITNESS_BLOB / PUBLIC_BLOB above.
const PRIVACY_WITNESS_BLOB: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../longfellow/tests/fixtures/p7s/blobs/testanchor_a_privacy_witness.bin"
));
const PRIVACY_PUBLIC_BLOB: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../longfellow/tests/fixtures/p7s/blobs/testanchor_a_privacy_public.bin"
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
    if extracted.enroll_nullifier != parsed.enroll_nullifier
        || extracted.issuer_pk != parsed.issuer_pk
    {
        return Err(anyhow!(
            "verified public outputs disagree with the parsed public blob"
        ));
    }
    Ok(())
}

/// Reload the regenerated **privacy** circuit (3a, schema 17) and run a
/// full prove → verify cycle — the privacy analogue of [`smoke_test`].
///
/// `raw_circuit` is the decompressed `hash ‖ sig` byte buffer from
/// [`crate::dump::dump_raw_privacy_circuit`]. Prove + verify run against
/// `raw_circuit` itself (the freshly regenerated circuit), not the
/// embedded asset — so a broken regeneration is caught here.
pub fn privacy_smoke_test(raw_circuit: &[u8]) -> Result<()> {
    use longfellow::p7s_zk::privacy;

    // 1. Reload: both privacy circuits must decode, with no trailing bytes.
    let mut cursor = Cursor::new(raw_circuit);
    Circuit::<Field2_128>::decode(&mut cursor)
        .context("decode regenerated privacy hash circuit")?;
    Circuit::<FieldP256>::decode(&mut cursor)
        .context("decode regenerated privacy signature circuit")?;
    if cursor.position() as usize != raw_circuit.len() {
        return Err(anyhow!(
            "regenerated privacy circuit has trailing bytes after both circuits decoded"
        ));
    }

    // 2. Prove the canonical schema-17 privacy blobs against the freshly
    //    regenerated circuit (not the embedded asset).
    let proof =
        privacy::prove_privacy_with_circuit(raw_circuit, PRIVACY_WITNESS_BLOB, PRIVACY_PUBLIC_BLOB)
            .context("prove the privacy blobs against the regenerated circuit")?;
    if proof.is_empty() {
        return Err(anyhow!("privacy prover produced an empty proof"));
    }

    // 3. Verify against the same regenerated circuit + cross-check outputs.
    let extracted =
        privacy::verify_privacy_with_circuit(raw_circuit, PRIVACY_PUBLIC_BLOB, &proof)
            .context("verify the privacy proof against the regenerated circuit")?;
    let parsed = privacy::parse_public_blob_privacy(PRIVACY_PUBLIC_BLOB)
        .context("parse privacy public blob")?;
    if extracted.context_hash != parsed.context_hash
        || extracted.nonce != parsed.nonce
        || extracted.issuer_pk != parsed.issuer_pk
    {
        return Err(anyhow!(
            "verified privacy outputs disagree with the parsed public blob"
        ));
    }
    Ok(())
}
