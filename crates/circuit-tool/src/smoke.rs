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
//!
//! [`adult_smoke_test`] and [`privacy_adult_smoke_test`] are the
//! schema-18 / schema-19 analogues (3b — Proof of Adulthood). Unlike
//! the v16 and privacy paths, the adult goldens aren't committed —
//! the adult witness blob's trailing `unzr_offset_in_tbs` + the
//! `reference_date` public input change the bytes that need pinning,
//! so the smoke gate builds the blobs at runtime from the UA UNZR
//! p7s fixtures via `p7s::build_witness` + `p7s::to_v1{8,9}_*_blobs`
//! at a fixed `REFERENCE_DATE = 20260523` (matches the adult-fixture
//! DOB `19900115` with the `dob + 180000 <= reference_date` gate).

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

/// UA UNZR adult fixture (DOB `19900115`) — input to the adult smoke
/// paths. Same fixture `p7s_adult_blob_kat.rs` exercises end-to-end.
const ADULT_P7S: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../p7s/fixtures/testanchor-unzr-adult.qkb.p7s"
));

/// `gen_anchor_a_fixture.rs`'s pinned binding-JSON context input.
const ADULT_CONTEXT: &[u8] = b"0x";

/// Pinned `reference_date` for the adult smoke gate. `2026-05-23` as a
/// `YYYYMMDD` integer. The adult fixture's DOB `19900115` satisfies
/// `dob_int + 180000 = 20080115 <= 20260523 = reference_date`, so the
/// adulthood gate passes.
const ADULT_REFERENCE_DATE: u32 = 20260523;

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

/// Reload the regenerated **regular+adult** circuit (3b, schema 18)
/// and run a full prove → verify cycle.
///
/// `raw_circuit` is the decompressed `hash ‖ sig` byte buffer from
/// [`crate::dump::dump_raw_adult_circuit`]. The witness + public blob
/// pair is built at runtime from the UA UNZR adult fixture via
/// `p7s::build_witness` + `p7s::to_v18_adult_blobs` at
/// [`ADULT_REFERENCE_DATE`]. Prove + verify run against `raw_circuit`
/// itself (the freshly regenerated circuit), not the embedded asset.
pub fn adult_smoke_test(raw_circuit: &[u8]) -> Result<()> {
    use longfellow::p7s_zk::adult::{
        parse_public_blob_adult, prove_adult_with_circuit, verify_adult_with_circuit,
    };

    // 1. Reload: both adult circuits must decode, with no trailing bytes.
    let mut cursor = Cursor::new(raw_circuit);
    Circuit::<Field2_128>::decode(&mut cursor)
        .context("decode regenerated adult hash circuit")?;
    Circuit::<FieldP256>::decode(&mut cursor)
        .context("decode regenerated adult signature circuit")?;
    if cursor.position() as usize != raw_circuit.len() {
        return Err(anyhow!(
            "regenerated adult circuit has trailing bytes after both circuits decoded"
        ));
    }

    // 2. Build the adult witness + serialize the v18 blob pair against
    //    the UA UNZR adult fixture at the pinned reference_date.
    let witness = p7s::build_witness(ADULT_P7S, ADULT_CONTEXT)
        .context("build witness from UA UNZR adult fixture")?;
    let (witness_blob, public_blob) = p7s::to_v18_adult_blobs(&witness, ADULT_REFERENCE_DATE)
        .context("to_v18_adult_blobs on the UA UNZR adult fixture")?;

    // 3. Prove against the freshly regenerated circuit (not the
    //    embedded asset).
    let proof = prove_adult_with_circuit(raw_circuit, &witness_blob, &public_blob)
        .context("prove the v18 blobs against the regenerated adult circuit")?;
    if proof.is_empty() {
        return Err(anyhow!("adult prover produced an empty proof"));
    }

    // 4. Verify against the same regenerated circuit + cross-check
    //    outputs against the parsed public blob.
    let extracted = verify_adult_with_circuit(raw_circuit, &public_blob, &proof)
        .context("verify the v18 proof against the regenerated adult circuit")?;
    let parsed = parse_public_blob_adult(&public_blob).context("parse v18 public blob")?;
    if extracted.context_hash != parsed.context_hash
        || extracted.nonce != parsed.nonce
        || extracted.issuer_pk != parsed.issuer_pk
        || extracted.enroll_nullifier != parsed.enroll_nullifier
        || extracted.reference_date != parsed.reference_date
    {
        return Err(anyhow!(
            "verified v18 outputs disagree with the parsed public blob"
        ));
    }
    if extracted.reference_date != ADULT_REFERENCE_DATE {
        return Err(anyhow!(
            "v18 reference_date round-trip mismatch: got {}, want {}",
            extracted.reference_date,
            ADULT_REFERENCE_DATE
        ));
    }
    Ok(())
}

/// Reload the regenerated **privacy+adult** circuit (3b, schema 19)
/// and run a full prove → verify cycle.
///
/// `raw_circuit` is the decompressed `hash ‖ sig` byte buffer from
/// [`crate::dump::dump_raw_privacy_adult_circuit`]. The witness +
/// public blob pair is built at runtime from the UA UNZR adult
/// fixture via `p7s::build_witness` + `p7s::to_v19_privacy_adult_blobs`
/// at [`ADULT_REFERENCE_DATE`].
pub fn privacy_adult_smoke_test(raw_circuit: &[u8]) -> Result<()> {
    use longfellow::p7s_zk::adult::{
        parse_public_blob_privacy_adult, prove_privacy_adult_with_circuit,
        verify_privacy_adult_with_circuit,
    };

    // 1. Reload.
    let mut cursor = Cursor::new(raw_circuit);
    Circuit::<Field2_128>::decode(&mut cursor)
        .context("decode regenerated privacy+adult hash circuit")?;
    Circuit::<FieldP256>::decode(&mut cursor)
        .context("decode regenerated privacy+adult signature circuit")?;
    if cursor.position() as usize != raw_circuit.len() {
        return Err(anyhow!(
            "regenerated privacy+adult circuit has trailing bytes after both circuits decoded"
        ));
    }

    // 2. Build the privacy+adult witness + serialize the v19 blob pair.
    let witness = p7s::build_witness(ADULT_P7S, ADULT_CONTEXT)
        .context("build witness from UA UNZR adult fixture")?;
    let (witness_blob, public_blob) =
        p7s::to_v19_privacy_adult_blobs(&witness, ADULT_REFERENCE_DATE)
            .context("to_v19_privacy_adult_blobs on the UA UNZR adult fixture")?;

    // 3. Prove + 4. Verify against the freshly regenerated circuit.
    let proof = prove_privacy_adult_with_circuit(raw_circuit, &witness_blob, &public_blob)
        .context("prove the v19 blobs against the regenerated privacy+adult circuit")?;
    if proof.is_empty() {
        return Err(anyhow!("privacy+adult prover produced an empty proof"));
    }
    let extracted = verify_privacy_adult_with_circuit(raw_circuit, &public_blob, &proof)
        .context("verify the v19 proof against the regenerated privacy+adult circuit")?;
    let parsed = parse_public_blob_privacy_adult(&public_blob)
        .context("parse v19 public blob")?;
    if extracted.context_hash != parsed.context_hash
        || extracted.nonce != parsed.nonce
        || extracted.issuer_pk != parsed.issuer_pk
        || extracted.reference_date != parsed.reference_date
    {
        return Err(anyhow!(
            "verified v19 outputs disagree with the parsed public blob"
        ));
    }
    if extracted.reference_date != ADULT_REFERENCE_DATE {
        return Err(anyhow!(
            "v19 reference_date round-trip mismatch: got {}, want {}",
            extracted.reference_date,
            ADULT_REFERENCE_DATE
        ));
    }
    Ok(())
}
