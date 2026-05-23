//! p7s **adult** verification-mode variants — schemas 18 / 19 (3b).
//!
//! Prove/verify paths that run **alongside** v16 (`p7s_zk`) and the
//! privacy variant (`p7s_zk::privacy`, 3a). Two variants share this
//! module:
//!
//!   * **regular+adult** (`v18`) — v16 base + adulthood-invariant
//!     module. Hash circuit: `vendor/longfellow-zk/lib/circuits/p7s/p7s_zk_adult.cc`.
//!   * **privacy+adult** (`v19`) — 3a privacy base + same adulthood
//!     module. Hash circuit: `…/p7s_zk_privacy_adult.cc`.
//!
//! Deltas vs. their respective bases (per crypto-dev's #66 Step-5
//! contract):
//!   * **public blob** —
//!     - v18: **169 bytes** = `4 schema(=18) | 32 context_hash |
//!       32 nonce | 32 enroll_nullifier | 65 issuer_pk | 4 reference_date (LE u32)`
//!     - v19: **137 bytes** = `4 schema(=19) | 32 context_hash |
//!       32 nonce | 65 issuer_pk | 4 reference_date (LE u32)`
//!   * **hash circuit public inputs** —
//!     - v18: 810 wires (v16's 778 + 32 reference_date),
//!       MAC region at `[801..810)`.
//!     - v19: 554 wires (v17's 522 + 32 reference_date),
//!       MAC region at `[545..554)`.
//!   * **hash circuit num_inputs** — base + 43 (32 public ref_date + 11
//!     private `unzr_offset_in_tbs`).
//!   * **sig circuit** — byte-identical to v16/v17 (`SIG_PUB_TOTAL = 1155`,
//!     `num_inputs = 4251`).
//!   * **transcript seeds** — `p7s-18-hash` (v18), `p7s-19-hash` (v19).
//!
//! The **adult witness blob** is the base witness blob (v16 layout for
//! v18, v17 for v19 — byte-identical) plus a trailing `unzr_offset_in_tbs`
//! `u32 LE` locating the **start of the 14-byte UA UNZR OID DER** within
//! `cert_tbs`. The host parser belt-and-suspenders the in-circuit
//! pinning at that offset (14-byte OID + 4-byte `31 10 13 0E` SET +
//! PrintableString header + 8 ASCII DOB digits).
//!
//! The adulthood module enforces in-circuit (3b — Plan Task 2):
//!   1. Country gate — assert the ETSI prefix country code at
//!      `serialNumber[3..5]` is `"UA"`.
//!   2. UA UNZR OID + post-OID header pinned at `unzr_offset_in_tbs`.
//!   3. The 8 DOB bytes are ASCII digits.
//!   4. `dob_int + 180000 <= reference_date` (`YYYYMMDD` integers),
//!      computed via Horner reduction in ASCII-shifted space (no `vsub`).

use crate::{
    Codec, ParameterizedCodec,
    circuit::Circuit,
    fields::{CodecFieldElement, FieldElement, field2_128::Field2_128, fieldp256::FieldP256},
    io::Cursor,
    p7s_zk::{
        P7sZkVerifier,
        layout::{
            BLOB_SCHEMA_VERSION_ADULT, BLOB_SCHEMA_VERSION_PRIVACY_ADULT, ENROLL_NULLIFIER_LEN,
            HASH_MAC_INPUT_WIRES, HASH_PUB_TOTAL, NONCE_BYTES, NONCE_PUB_BITS, PK_BYTES,
            build_sig_public_region, fill_sig_mac_region, issuer_pk_to_fields,
            push_bytes_lsb_first, push_target_be, split_sig_statement,
        },
        mac::TOTAL_MAC_VALUES,
        params::{P7S_NREQ, P7S_RATE_INV, default_ligero_params_for_circuit},
        parser::parse_witness_blob_with_version,
        privacy::HASH_PUB_TOTAL_PRIVACY,
        proof::P7sZkProof,
        witness::ParsedWitness,
    },
    sumcheck::{SumcheckProtocol, initialize_transcript},
    transcript::{Transcript, TranscriptMode},
};
use alloc::vec::Vec;
use anyhow::{Context, anyhow};

// ---------------------------------------------------------------------------
// Adult ABI constants (schemas 18 / 19).
// ---------------------------------------------------------------------------

/// Fiat-Shamir transcript seed for the **regular+adult** dual-circuit
/// prover / verifier. Mirrors C++ `kHashTranscriptSeed = "p7s-18-hash"`.
const TRANSCRIPT_SEED_ADULT: &[u8] = b"p7s-18-hash";

/// Fiat-Shamir transcript seed for the **privacy+adult** dual-circuit
/// prover / verifier. Mirrors C++ `kHashTranscriptSeed = "p7s-19-hash"`.
const TRANSCRIPT_SEED_PRIVACY_ADULT: &[u8] = b"p7s-19-hash";

/// 3b reference_date public-input wire count (32 bit-wires LSB-first,
/// representing a `YYYYMMDD` integer as a `u32`). Mirror of C++
/// `kHashPubReferenceDate = 32`.
const HASH_PUB_REFERENCE_DATE: usize = 32;

/// Pre-MAC public-input wire count for the v18 HASH circuit (801):
/// v16's 769 + 32 reference_date. Reference_date is inserted between
/// the `enroll_nullifier` (256 wires) and the MAC region.
pub const HASH_PUB_PRE_MAC_ADULT: usize =
    1 + 256 + NONCE_PUB_BITS + 256 + HASH_PUB_REFERENCE_DATE;

/// Pre-MAC public-input wire count for the v19 HASH circuit (545):
/// v17 privacy's 513 + 32 reference_date.
pub const HASH_PUB_PRE_MAC_PRIVACY_ADULT: usize =
    1 + 256 + NONCE_PUB_BITS + HASH_PUB_REFERENCE_DATE;

/// Wire index where the v18 HASH MAC region begins (801).
pub const HASH_MAC_INDEX_ADULT: usize = HASH_PUB_PRE_MAC_ADULT;

/// Wire index where the v19 HASH MAC region begins (545).
pub const HASH_MAC_INDEX_PRIVACY_ADULT: usize = HASH_PUB_PRE_MAC_PRIVACY_ADULT;

/// Total v18 HASH-circuit public inputs (810). Mirrors crypto-dev's
/// #66 ground-truth header decode.
pub const HASH_PUB_TOTAL_ADULT: usize = HASH_PUB_PRE_MAC_ADULT + HASH_MAC_INPUT_WIRES;

/// Total v19 HASH-circuit public inputs (554).
pub const HASH_PUB_TOTAL_PRIVACY_ADULT: usize =
    HASH_PUB_PRE_MAC_PRIVACY_ADULT + HASH_MAC_INPUT_WIRES;

/// v18 public-blob length: `4 schema | 32 context_hash | 32 nonce |
/// 32 enroll_nullifier | 65 issuer_pk | 4 reference_date`.
pub const PUBLIC_BLOB_LEN_ADULT: usize = 4 + 32 + NONCE_BYTES + ENROLL_NULLIFIER_LEN + PK_BYTES + 4;

/// v19 public-blob length: `4 schema | 32 context_hash | 32 nonce |
/// 65 issuer_pk | 4 reference_date`.
pub const PUBLIC_BLOB_LEN_PRIVACY_ADULT: usize = 4 + 32 + NONCE_BYTES + PK_BYTES + 4;

/// v18 witness-blob length — v16 witness + 4 trailing bytes
/// (`unzr_offset_in_tbs` u32 LE).
pub const WITNESS_BLOB_LEN_ADULT: usize = 4912 + 4;

/// v19 witness-blob length — byte-identical to v18 (the witness blob
/// body is v17 = v16 in bytes; the trailing 4 bytes are the same).
pub const WITNESS_BLOB_LEN_PRIVACY_ADULT: usize = 4912 + 4;

// Frozen-ABI cross-checks against crypto-dev's #66 Step-5 contract.
const _: () = assert!(HASH_PUB_TOTAL_ADULT == 810);
const _: () = assert!(HASH_PUB_TOTAL_PRIVACY_ADULT == 554);
const _: () = assert!(PUBLIC_BLOB_LEN_ADULT == 169);
const _: () = assert!(PUBLIC_BLOB_LEN_PRIVACY_ADULT == 137);
const _: () = assert!(WITNESS_BLOB_LEN_ADULT == 4916);
const _: () = assert!(WITNESS_BLOB_LEN_PRIVACY_ADULT == 4916);
const _: () = assert!(HASH_PUB_TOTAL_ADULT == HASH_PUB_TOTAL + 32);
const _: () = assert!(HASH_PUB_TOTAL_PRIVACY_ADULT == HASH_PUB_TOTAL_PRIVACY + 32);

// ---------------------------------------------------------------------------
// Parsed blob structs.
// ---------------------------------------------------------------------------

/// A parsed v18 (regular+adult) public blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPublicAdult {
    pub context_hash: [u8; 32],
    pub nonce: [u8; NONCE_BYTES],
    pub enroll_nullifier: [u8; ENROLL_NULLIFIER_LEN],
    pub issuer_pk: [u8; PK_BYTES],
    /// `YYYYMMDD` calendar date as a `u32` integer (e.g. `2026-05-23`
    /// → `20260523`). Public input the IdP pins.
    pub reference_date: u32,
}

/// A parsed v19 (privacy+adult) public blob — same as
/// [`ParsedPublicAdult`] minus `enroll_nullifier`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPublicPrivacyAdult {
    pub context_hash: [u8; 32],
    pub nonce: [u8; NONCE_BYTES],
    pub issuer_pk: [u8; PK_BYTES],
    pub reference_date: u32,
}

/// Public outputs extracted from a verified **regular+adult** proof.
/// Same shape as the v16 `P7sV12PublicOutputs` plus `reference_date`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P7sAdultPublicOutputs {
    pub context_hash: [u8; 32],
    pub nonce: [u8; NONCE_BYTES],
    pub enroll_nullifier: [u8; ENROLL_NULLIFIER_LEN],
    pub issuer_pk: [u8; PK_BYTES],
    pub reference_date: u32,
}

/// Public outputs extracted from a verified **privacy+adult** proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P7sPrivacyAdultPublicOutputs {
    pub context_hash: [u8; 32],
    pub nonce: [u8; NONCE_BYTES],
    pub issuer_pk: [u8; PK_BYTES],
    pub reference_date: u32,
}

impl From<&ParsedPublicAdult> for P7sAdultPublicOutputs {
    fn from(p: &ParsedPublicAdult) -> Self {
        Self {
            context_hash: p.context_hash,
            nonce: p.nonce,
            enroll_nullifier: p.enroll_nullifier,
            issuer_pk: p.issuer_pk,
            reference_date: p.reference_date,
        }
    }
}

impl From<&ParsedPublicPrivacyAdult> for P7sPrivacyAdultPublicOutputs {
    fn from(p: &ParsedPublicPrivacyAdult) -> Self {
        Self {
            context_hash: p.context_hash,
            nonce: p.nonce,
            issuer_pk: p.issuer_pk,
            reference_date: p.reference_date,
        }
    }
}

// ---------------------------------------------------------------------------
// Blob parsers.
// ---------------------------------------------------------------------------

/// Parse a v18 (regular+adult) public blob (169 bytes). Rejects any
/// non-v18 schema at the version gate.
pub fn parse_public_blob_adult(blob: &[u8]) -> Result<ParsedPublicAdult, anyhow::Error> {
    if blob.len() != PUBLIC_BLOB_LEN_ADULT {
        return Err(anyhow!(
            "adult public blob length {} != {PUBLIC_BLOB_LEN_ADULT}",
            blob.len()
        ));
    }
    let version = u32::from_le_bytes(blob[0..4].try_into().unwrap());
    if version != BLOB_SCHEMA_VERSION_ADULT {
        return Err(anyhow!(
            "adult public schema mismatch: got {version}, want {BLOB_SCHEMA_VERSION_ADULT}"
        ));
    }
    let context_hash: [u8; 32] = blob[4..36].try_into().unwrap();
    let nonce: [u8; 32] = blob[36..68].try_into().unwrap();
    let enroll_nullifier: [u8; ENROLL_NULLIFIER_LEN] = blob[68..100].try_into().unwrap();
    let issuer_pk: [u8; PK_BYTES] = blob[100..165].try_into().unwrap();
    if issuer_pk[0] != 0x04 {
        return Err(anyhow!(
            "adult public: issuer_pk is not a SEC1 uncompressed point (tag {:#x} != 0x04)",
            issuer_pk[0]
        ));
    }
    let reference_date = u32::from_le_bytes(blob[165..169].try_into().unwrap());
    Ok(ParsedPublicAdult {
        context_hash,
        nonce,
        enroll_nullifier,
        issuer_pk,
        reference_date,
    })
}

/// Parse a v19 (privacy+adult) public blob (137 bytes).
pub fn parse_public_blob_privacy_adult(
    blob: &[u8],
) -> Result<ParsedPublicPrivacyAdult, anyhow::Error> {
    if blob.len() != PUBLIC_BLOB_LEN_PRIVACY_ADULT {
        return Err(anyhow!(
            "privacy+adult public blob length {} != {PUBLIC_BLOB_LEN_PRIVACY_ADULT}",
            blob.len()
        ));
    }
    let version = u32::from_le_bytes(blob[0..4].try_into().unwrap());
    if version != BLOB_SCHEMA_VERSION_PRIVACY_ADULT {
        return Err(anyhow!(
            "privacy+adult public schema mismatch: got {version}, want {BLOB_SCHEMA_VERSION_PRIVACY_ADULT}"
        ));
    }
    let context_hash: [u8; 32] = blob[4..36].try_into().unwrap();
    let nonce: [u8; 32] = blob[36..68].try_into().unwrap();
    let issuer_pk: [u8; PK_BYTES] = blob[68..133].try_into().unwrap();
    if issuer_pk[0] != 0x04 {
        return Err(anyhow!(
            "privacy+adult public: issuer_pk is not a SEC1 uncompressed point (tag {:#x} != 0x04)",
            issuer_pk[0]
        ));
    }
    let reference_date = u32::from_le_bytes(blob[133..137].try_into().unwrap());
    Ok(ParsedPublicPrivacyAdult {
        context_hash,
        nonce,
        issuer_pk,
        reference_date,
    })
}

/// Parse a v18 (regular+adult) witness blob (4916 bytes). Delegates to
/// the shared parser with the schema-18 gate; the trailing
/// `unzr_offset_in_tbs` u32 is read and the UA UNZR OID + header is
/// belt-and-suspenders validated against `cert_tbs`.
pub fn parse_witness_blob_adult(blob: &[u8]) -> Result<ParsedWitness, anyhow::Error> {
    parse_witness_blob_with_version(blob, BLOB_SCHEMA_VERSION_ADULT)
}

/// Parse a v19 (privacy+adult) witness blob (4916 bytes).
pub fn parse_witness_blob_privacy_adult(blob: &[u8]) -> Result<ParsedWitness, anyhow::Error> {
    parse_witness_blob_with_version(blob, BLOB_SCHEMA_VERSION_PRIVACY_ADULT)
}

// ---------------------------------------------------------------------------
// HASH-circuit public-input regions.
// ---------------------------------------------------------------------------

/// Build the v18 HASH-circuit public-input dense vector (810 wires):
///
///   `[0]`            = const 1
///   `[1 .. 257)`     = context_hash (push_target order)
///   `[257 .. 513)`   = nonce_bytes (32 × v8, LSB-first per byte)
///   `[513 .. 769)`   = enroll_nullifier (push_target order)
///   `[769 .. 801)`   = reference_date (32 bit-wires LSB-first)
///   `[801 .. 810)`   = MAC region (placeholder zeros)
fn build_hash_public_region_adult(pub_: &ParsedPublicAdult) -> Vec<Field2_128> {
    let mut buf = alloc::vec![Field2_128::ZERO; HASH_PUB_TOTAL_ADULT];
    buf[0] = Field2_128::ONE;
    {
        let ctx: &mut [Field2_128; 256] = (&mut buf[1..257]).try_into().unwrap();
        push_target_be(ctx, &pub_.context_hash);
    }
    {
        let nonce: &mut [Field2_128; 256] = (&mut buf[257..513]).try_into().unwrap();
        push_bytes_lsb_first(nonce, &pub_.nonce);
    }
    {
        let en: &mut [Field2_128; 256] = (&mut buf[513..769]).try_into().unwrap();
        push_target_be(en, &pub_.enroll_nullifier);
    }
    {
        let rd: &mut [Field2_128; 32] = (&mut buf[769..801]).try_into().unwrap();
        push_bytes_lsb_first(rd, &pub_.reference_date.to_le_bytes());
    }
    buf
}

/// Build the v19 HASH-circuit public-input dense vector (554 wires):
///
///   `[0]`            = const 1
///   `[1 .. 257)`     = context_hash
///   `[257 .. 513)`   = nonce_bytes
///   `[513 .. 545)`   = reference_date
///   `[545 .. 554)`   = MAC region (placeholder zeros)
fn build_hash_public_region_privacy_adult(
    pub_: &ParsedPublicPrivacyAdult,
) -> Vec<Field2_128> {
    let mut buf = alloc::vec![Field2_128::ZERO; HASH_PUB_TOTAL_PRIVACY_ADULT];
    buf[0] = Field2_128::ONE;
    {
        let ctx: &mut [Field2_128; 256] = (&mut buf[1..257]).try_into().unwrap();
        push_target_be(ctx, &pub_.context_hash);
    }
    {
        let nonce: &mut [Field2_128; 256] = (&mut buf[257..513]).try_into().unwrap();
        push_bytes_lsb_first(nonce, &pub_.nonce);
    }
    {
        let rd: &mut [Field2_128; 32] = (&mut buf[513..545]).try_into().unwrap();
        push_bytes_lsb_first(rd, &pub_.reference_date.to_le_bytes());
    }
    buf
}

/// Overwrite the v18 HASH MAC region (`[801 .. 810)`).
fn fill_hash_mac_region_adult(
    buf: &mut [Field2_128],
    macs: &[Field2_128; TOTAL_MAC_VALUES],
    av: &Field2_128,
) {
    for (i, m) in macs.iter().enumerate() {
        buf[HASH_MAC_INDEX_ADULT + i] = *m;
    }
    buf[HASH_MAC_INDEX_ADULT + TOTAL_MAC_VALUES] = *av;
}

/// Overwrite the v19 HASH MAC region (`[545 .. 554)`).
fn fill_hash_mac_region_privacy_adult(
    buf: &mut [Field2_128],
    macs: &[Field2_128; TOTAL_MAC_VALUES],
    av: &Field2_128,
) {
    for (i, m) in macs.iter().enumerate() {
        buf[HASH_MAC_INDEX_PRIVACY_ADULT + i] = *m;
    }
    buf[HASH_MAC_INDEX_PRIVACY_ADULT + TOTAL_MAC_VALUES] = *av;
}

// ---------------------------------------------------------------------------
// Verifier-construction params (mirror privacy::derive_privacy_params).
// ---------------------------------------------------------------------------

/// Decode the back-to-back v18 (regular+adult) circuits and derive their
/// default Ligero parameters — the verifier/prover-construction half of
/// the build-once API. Pair with `P7sZkVerifier::new` (or
/// `P7sZkProver::new`) for the build-once / verify-many shape.
pub fn derive_adult_params(
    circuit_bytes: &[u8],
) -> Result<(crate::ligero::LigeroParameters, crate::ligero::LigeroParameters), anyhow::Error> {
    derive_p7s_params(circuit_bytes, "adult")
}

/// Decode the back-to-back v19 (privacy+adult) circuits and derive
/// their default Ligero parameters.
pub fn derive_privacy_adult_params(
    circuit_bytes: &[u8],
) -> Result<(crate::ligero::LigeroParameters, crate::ligero::LigeroParameters), anyhow::Error> {
    derive_p7s_params(circuit_bytes, "privacy+adult")
}

/// Shared body — the Ligero parameter derivation is identical to v16 /
/// v17 (it derives from `Circuit::num_inputs()` and field sizes, both of
/// which are encoded in the circuit's binary header). The variant name
/// only affects error context.
fn derive_p7s_params(
    circuit_bytes: &[u8],
    variant: &str,
) -> Result<(crate::ligero::LigeroParameters, crate::ligero::LigeroParameters), anyhow::Error> {
    let mut cursor = Cursor::new(circuit_bytes);
    let hash_circuit = Circuit::<Field2_128>::decode(&mut cursor)
        .with_context(|| alloc::format!("{variant}: hash circuit decode"))?;
    let sig_circuit = Circuit::<FieldP256>::decode(&mut cursor)
        .with_context(|| alloc::format!("{variant}: sig circuit decode"))?;
    if cursor.position() as usize != circuit_bytes.len() {
        return Err(anyhow!("{variant}: trailing bytes after both circuits decode"));
    }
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
    Ok((hash_params, sig_params))
}

// ---------------------------------------------------------------------------
// Verifiers (ungated — reachable under `--features verifier`).
// ---------------------------------------------------------------------------

/// Verify a v18 (regular+adult) p7s proof against a pre-built
/// `P7sZkVerifier` (loaded with the adult circuit). Returns the
/// extracted public outputs. **Build-once / verify-many** entry point;
/// see [`crate::p7s_zk::privacy::verify_privacy_with_verifier`] for the
/// same shape on the 3a privacy path.
pub fn verify_adult_with_verifier(
    verifier: &P7sZkVerifier,
    public_blob: &[u8],
    proof_bytes: &[u8],
) -> Result<P7sAdultPublicOutputs, anyhow::Error> {
    let pub_ = parse_public_blob_adult(public_blob).context("parse adult public blob")?;
    let proof_schema_expect = BLOB_SCHEMA_VERSION_ADULT;
    let context = verifier.proof_context();
    let proof = decode_p7s_proof(proof_bytes, proof_schema_expect, &context, "adult")?;

    let mut transcript = Transcript::new(TRANSCRIPT_SEED_ADULT, TranscriptMode::Normal)?;
    transcript.write_byte_array(proof.hash_commitment.as_bytes())?;
    transcript.write_byte_array(proof.signature_commitment.as_bytes())?;
    let av = transcript.generate_challenge(1)?[0];

    let (root_pk_x, root_pk_y) = issuer_pk_to_fields(&pub_.issuer_pk)
        .ok_or_else(|| anyhow!("adult public blob issuer_pk is not a valid P-256 point"))?;
    let mut pub_hash = build_hash_public_region_adult(&pub_);
    let mut pub_sig = build_sig_public_region(root_pk_x, root_pk_y);
    fill_hash_mac_region_adult(&mut pub_hash, &proof.mac_values, &av);
    {
        let mut sv = split_sig_statement(&mut pub_sig);
        fill_sig_mac_region(&mut sv, &proof.mac_values, &av);
    }

    sanity_check_public_lengths(verifier, &pub_hash, &pub_sig, "adult")?;
    run_dual_verify(verifier, &mut transcript, &proof, &pub_hash, &pub_sig)?;

    Ok(P7sAdultPublicOutputs::from(&pub_))
}

/// Verify a v19 (privacy+adult) p7s proof against a pre-built verifier.
pub fn verify_privacy_adult_with_verifier(
    verifier: &P7sZkVerifier,
    public_blob: &[u8],
    proof_bytes: &[u8],
) -> Result<P7sPrivacyAdultPublicOutputs, anyhow::Error> {
    let pub_ = parse_public_blob_privacy_adult(public_blob)
        .context("parse privacy+adult public blob")?;
    let context = verifier.proof_context();
    let proof = decode_p7s_proof(
        proof_bytes,
        BLOB_SCHEMA_VERSION_PRIVACY_ADULT,
        &context,
        "privacy+adult",
    )?;

    let mut transcript =
        Transcript::new(TRANSCRIPT_SEED_PRIVACY_ADULT, TranscriptMode::Normal)?;
    transcript.write_byte_array(proof.hash_commitment.as_bytes())?;
    transcript.write_byte_array(proof.signature_commitment.as_bytes())?;
    let av = transcript.generate_challenge(1)?[0];

    let (root_pk_x, root_pk_y) = issuer_pk_to_fields(&pub_.issuer_pk).ok_or_else(|| {
        anyhow!("privacy+adult public blob issuer_pk is not a valid P-256 point")
    })?;
    let mut pub_hash = build_hash_public_region_privacy_adult(&pub_);
    let mut pub_sig = build_sig_public_region(root_pk_x, root_pk_y);
    fill_hash_mac_region_privacy_adult(&mut pub_hash, &proof.mac_values, &av);
    {
        let mut sv = split_sig_statement(&mut pub_sig);
        fill_sig_mac_region(&mut sv, &proof.mac_values, &av);
    }

    sanity_check_public_lengths(verifier, &pub_hash, &pub_sig, "privacy+adult")?;
    run_dual_verify(verifier, &mut transcript, &proof, &pub_hash, &pub_sig)?;

    Ok(P7sPrivacyAdultPublicOutputs::from(&pub_))
}

/// Stateless adult verify against caller-supplied **decompressed**
/// `[hash || sig]` adult-circuit bytes. Verifier-only entry point —
/// builds under `--features verifier --no-default-features`.
pub fn verify_adult_with_circuit(
    circuit_bytes: &[u8],
    public_blob: &[u8],
    proof: &[u8],
) -> Result<P7sAdultPublicOutputs, anyhow::Error> {
    let (hash_params, sig_params) = derive_adult_params(circuit_bytes)?;
    let verifier = P7sZkVerifier::new(circuit_bytes, hash_params, sig_params)
        .context("adult verify: P7sZkVerifier::new failed")?;
    verify_adult_with_verifier(&verifier, public_blob, proof)
}

/// Stateless privacy+adult verify against caller-supplied
/// **decompressed** `[hash || sig]` privacy-adult-circuit bytes.
pub fn verify_privacy_adult_with_circuit(
    circuit_bytes: &[u8],
    public_blob: &[u8],
    proof: &[u8],
) -> Result<P7sPrivacyAdultPublicOutputs, anyhow::Error> {
    let (hash_params, sig_params) = derive_privacy_adult_params(circuit_bytes)?;
    let verifier = P7sZkVerifier::new(circuit_bytes, hash_params, sig_params)
        .context("privacy+adult verify: P7sZkVerifier::new failed")?;
    verify_privacy_adult_with_verifier(&verifier, public_blob, proof)
}

// ---------------------------------------------------------------------------
// Shared verifier helpers.
// ---------------------------------------------------------------------------

fn decode_p7s_proof(
    proof_bytes: &[u8],
    expected_schema: u32,
    context: &crate::p7s_zk::proof::P7sProofContext<'_>,
    variant: &str,
) -> Result<P7sZkProof, anyhow::Error> {
    if proof_bytes.len() < 4 {
        return Err(anyhow!("{variant} proof bytes too short for schema version"));
    }
    let schema = u32::from_le_bytes(proof_bytes[..4].try_into().unwrap());
    if schema != expected_schema {
        return Err(anyhow!(
            "{variant} proof schema mismatch: got {schema} expected {expected_schema}"
        ));
    }
    let mut cursor = Cursor::new(&proof_bytes[4..]);
    let proof = P7sZkProof::decode_with_param(context, &mut cursor)
        .with_context(|| alloc::format!("decode {variant} p7s proof"))?;
    if cursor.position() as usize != proof_bytes.len() - 4 {
        return Err(anyhow!("trailing bytes after {variant} proof decode"));
    }
    Ok(proof)
}

fn sanity_check_public_lengths(
    verifier: &P7sZkVerifier,
    pub_hash: &[Field2_128],
    pub_sig: &[FieldP256],
    variant: &str,
) -> Result<(), anyhow::Error> {
    if pub_hash.len() != verifier.hash_circuit.num_public_inputs() {
        return Err(anyhow!(
            "{variant} hash public input length {} != hash_circuit.num_public_inputs() {}",
            pub_hash.len(),
            verifier.hash_circuit.num_public_inputs()
        ));
    }
    if pub_sig.len() != verifier.signature_circuit.num_public_inputs() {
        return Err(anyhow!(
            "{variant} sig public input length {} != signature_circuit.num_public_inputs() {}",
            pub_sig.len(),
            verifier.signature_circuit.num_public_inputs()
        ));
    }
    Ok(())
}

fn run_dual_verify(
    verifier: &P7sZkVerifier,
    transcript: &mut Transcript,
    proof: &P7sZkProof,
    pub_hash: &[Field2_128],
    pub_sig: &[FieldP256],
) -> Result<(), anyhow::Error> {
    initialize_transcript(transcript, &verifier.hash_circuit, pub_hash)?;
    let hash_lc = SumcheckProtocol::new(&verifier.hash_circuit).linear_constraints(
        pub_hash,
        transcript,
        &proof.hash_sumcheck_proof,
    )?;
    verifier.hash_ligero_verifier.verify(
        proof.hash_commitment,
        &proof.hash_ligero_proof,
        transcript,
        &hash_lc,
    )?;

    initialize_transcript(transcript, &verifier.signature_circuit, pub_sig)?;
    let sig_lc = SumcheckProtocol::new(&verifier.signature_circuit).linear_constraints(
        pub_sig,
        transcript,
        &proof.signature_sumcheck_proof,
    )?;
    verifier.signature_ligero_verifier.verify(
        proof.signature_commitment,
        &proof.signature_ligero_proof,
        transcript,
        &sig_lc,
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Prover (gated — needs the witness machinery + embedded-asset zstd).
// ---------------------------------------------------------------------------

#[cfg(feature = "prover")]
mod prove_impl {
    use super::*;
    use crate::{
        circuit_data::{p7s_circuit_adult_decompressed, p7s_circuit_privacy_adult_decompressed},
        p7s_zk::{
            P7sZkProver,
            ecdsa_witness::compute_ecdsa_witness_wires,
            layout::{SIG_PUB_TOTAL, SPKI_PREFIX_LEN},
            mac::{compute_all_macs, sample_ap},
            proof::P7sProofContext,
            witness_fill::{
                HashSideShaWitnesses, SPKI_XY_LEN, append_hash_private_region,
                append_sig_private_region,
            },
        },
        sumcheck::ProverResult,
        witness::Witness,
    };
    use rand::RngCore;
    use std::sync::OnceLock;

    fn reverse_to_le(be: &[u8; 32]) -> [u8; 32] {
        let mut le = [0u8; 32];
        for i in 0..32 {
            le[i] = be[31 - i];
        }
        le
    }

    fn field_p256_from_be_bytes(be: &[u8; 32]) -> Option<FieldP256> {
        FieldP256::try_from(&reverse_to_le(be)).ok()
    }

    /// Generate a v18 (regular+adult) p7s proof.
    fn prove_adult_with(
        prover: &P7sZkProver,
        witness_blob: &[u8],
        public_blob: &[u8],
    ) -> Result<Vec<u8>, anyhow::Error> {
        let wit = parse_witness_blob_with_version(witness_blob, BLOB_SCHEMA_VERSION_ADULT)
            .context("parse adult witness blob")?;
        let pub_ =
            parse_public_blob_adult(public_blob).context("parse adult public blob")?;
        let unzr_off = wit.unzr_offset_in_tbs.ok_or_else(|| {
            anyhow!("adult witness blob missing unzr_offset_in_tbs (parser should have set it)")
        })?;
        prove_dual_circuit(
            prover,
            &wit,
            Some(unzr_off),
            &build_hash_public_region_adult(&pub_),
            &pub_.issuer_pk,
            HASH_PUB_TOTAL_ADULT,
            HASH_MAC_INDEX_ADULT,
            TRANSCRIPT_SEED_ADULT,
            BLOB_SCHEMA_VERSION_ADULT,
        )
    }

    /// Generate a v19 (privacy+adult) p7s proof.
    fn prove_privacy_adult_with(
        prover: &P7sZkProver,
        witness_blob: &[u8],
        public_blob: &[u8],
    ) -> Result<Vec<u8>, anyhow::Error> {
        let wit = parse_witness_blob_with_version(witness_blob, BLOB_SCHEMA_VERSION_PRIVACY_ADULT)
            .context("parse privacy+adult witness blob")?;
        let pub_ = parse_public_blob_privacy_adult(public_blob)
            .context("parse privacy+adult public blob")?;
        let unzr_off = wit.unzr_offset_in_tbs.ok_or_else(|| {
            anyhow!(
                "privacy+adult witness blob missing unzr_offset_in_tbs (parser should have set it)"
            )
        })?;
        prove_dual_circuit(
            prover,
            &wit,
            Some(unzr_off),
            &build_hash_public_region_privacy_adult(&pub_),
            &pub_.issuer_pk,
            HASH_PUB_TOTAL_PRIVACY_ADULT,
            HASH_MAC_INDEX_PRIVACY_ADULT,
            TRANSCRIPT_SEED_PRIVACY_ADULT,
            BLOB_SCHEMA_VERSION_PRIVACY_ADULT,
        )
    }

    /// Body shared between v18 and v19. The variant-specific bits are
    /// passed in as parameters: the seeded public region, whether the
    /// hash circuit derives `enroll_nullifier` (true for v18, false for
    /// v19), the MAC-fill helper (via the wire counts), the transcript
    /// seed, and the schema version stamped into the proof prefix.
    ///
    /// Mirrors `crate::p7s_zk::privacy::prove_privacy_with` and v16's
    /// `P7sZkProver::prove`, with the wire counts taken from the
    /// adult/privacy-adult HASH layout.
    #[allow(clippy::too_many_arguments)]
    fn prove_dual_circuit(
        prover: &P7sZkProver,
        wit: &ParsedWitness,
        unzr_offset_in_tbs: Option<u32>,
        w_hash_seed: &[Field2_128],
        issuer_pk: &[u8; PK_BYTES],
        hash_pub_total: usize,
        hash_mac_index: usize,
        transcript_seed: &[u8],
        schema_version: u32,
    ) -> Result<Vec<u8>, anyhow::Error> {
        let (root_pk_x, root_pk_y) = issuer_pk_to_fields(issuer_pk)
            .ok_or_else(|| anyhow!("adult: issuer_pk is not a valid P-256 point"))?;

        if prover.hash_circuit.num_public_inputs() != hash_pub_total {
            return Err(anyhow!(
                "adult hash circuit num_public_inputs={} expected {}",
                prover.hash_circuit.num_public_inputs(),
                hash_pub_total
            ));
        }

        let ap_vec = sample_ap(TOTAL_MAC_VALUES);
        let ap: [Field2_128; TOTAL_MAC_VALUES] = ap_vec
            .try_into()
            .map_err(|_| anyhow!("sample_ap returned wrong length"))?;

        let mut w_hash = w_hash_seed.to_vec();
        let mut w_sig = build_sig_public_region(root_pk_x, root_pk_y);

        // v18 derives `enroll_nullifier` (its base is v16). v19 does not
        // (its base is v17). The shared `append_hash_private_region`
        // gates the SHA preimage push on the bool; `unzr_offset_in_tbs`
        // is `Some` for both, pushed between subject_dn_start and the
        // (v18-only) enroll_nullifier preimage block — per crypto-dev's
        // wire-declaration-order contract.
        let derive_enroll_nullifier = schema_version == BLOB_SCHEMA_VERSION_ADULT;
        let HashSideShaWitnesses {
            cert_sw: _cert_sw,
            e_digest_be,
            e2_digest_be,
        } = append_hash_private_region(
            &mut w_hash,
            wit,
            &ap,
            derive_enroll_nullifier,
            unzr_offset_in_tbs,
        );

        if w_hash.len() != prover.hash_circuit.num_inputs() {
            return Err(anyhow!(
                "adult hash dense vector length {} != hash_circuit.num_inputs() {}",
                w_hash.len(),
                prover.hash_circuit.num_inputs()
            ));
        }

        let spki_x_abs = wit.cert_tbs_spki_offset as usize + SPKI_PREFIX_LEN + 1;
        let spki_y_abs = spki_x_abs + SPKI_XY_LEN;
        if spki_y_abs + SPKI_XY_LEN > wit.cert_tbs.len() {
            return Err(anyhow!("adult: SPKI window past cert_tbs end"));
        }
        let mut spki_x_be = [0u8; SPKI_XY_LEN];
        let mut spki_y_be = [0u8; SPKI_XY_LEN];
        spki_x_be.copy_from_slice(&wit.cert_tbs[spki_x_abs..spki_x_abs + SPKI_XY_LEN]);
        spki_y_be.copy_from_slice(&wit.cert_tbs[spki_y_abs..spki_y_abs + SPKI_XY_LEN]);

        let cert_ecdsa_wires = compute_ecdsa_witness_wires(
            root_pk_x,
            root_pk_y,
            &e_digest_be,
            &wit.cert_sig_r,
            &wit.cert_sig_s,
        )
        .context("adult cert ECDSA witness")?;

        let holder_pk_x_field = field_p256_from_be_bytes(&spki_x_be)
            .ok_or_else(|| anyhow!("adult: holder pk X parse failed"))?;
        let holder_pk_y_field = field_p256_from_be_bytes(&spki_y_be)
            .ok_or_else(|| anyhow!("adult: holder pk Y parse failed"))?;
        let content_ecdsa_wires = compute_ecdsa_witness_wires(
            holder_pk_x_field,
            holder_pk_y_field,
            &e2_digest_be,
            &wit.content_sig_r,
            &wit.content_sig_s,
        )
        .context("adult content ECDSA witness")?;

        append_sig_private_region(
            &mut w_sig,
            &spki_x_be,
            &spki_y_be,
            &e_digest_be,
            &e2_digest_be,
            &spki_x_be,
            &spki_y_be,
            &ap,
            &cert_ecdsa_wires,
            &content_ecdsa_wires,
        );

        if w_sig.len() != prover.signature_circuit.num_inputs() {
            return Err(anyhow!(
                "adult sig dense vector length {} != signature_circuit.num_inputs() {}",
                w_sig.len(),
                prover.signature_circuit.num_inputs()
            ));
        }

        let mut transcript = Transcript::new(transcript_seed, TranscriptMode::Normal)?;

        let mut rng = rand::rng();
        let mut buffer_h = alloc::vec![0u8; Field2_128::num_bytes()];
        let hash_witness = Witness::fill_witness(
            prover.hash_ligero_prover.witness_layout().clone(),
            &w_hash[prover.hash_circuit.num_public_inputs()..],
            || Field2_128::sample_from_source(&mut buffer_h, |bytes| rng.fill_bytes(bytes)),
        );
        let mut buffer_s = alloc::vec![0u8; FieldP256::num_bytes()];
        let signature_witness = Witness::fill_witness(
            prover.signature_ligero_prover.witness_layout().clone(),
            &w_sig[prover.signature_circuit.num_public_inputs()..],
            || FieldP256::sample_from_source(&mut buffer_s, |bytes| rng.fill_bytes(bytes)),
        );

        let hash_commitment_state = prover.hash_ligero_prover.commit(&hash_witness)?;
        transcript.write_byte_array(hash_commitment_state.commitment().as_bytes())?;
        let signature_commitment_state =
            prover.signature_ligero_prover.commit(&signature_witness)?;
        transcript.write_byte_array(signature_commitment_state.commitment().as_bytes())?;

        let av = transcript.generate_challenge(1)?[0];

        let e_le = reverse_to_le(&e_digest_be);
        let e2_le = reverse_to_le(&e2_digest_be);
        let spki_x_le = reverse_to_le(&spki_x_be);
        let spki_y_le = reverse_to_le(&spki_y_be);
        let macs = compute_all_macs(&av, &ap, &e_le, &e2_le, &spki_x_le, &spki_y_le);

        // Fill HASH MAC region (variant-specific index).
        for (i, m) in macs.iter().enumerate() {
            w_hash[hash_mac_index + i] = *m;
        }
        w_hash[hash_mac_index + TOTAL_MAC_VALUES] = av;
        {
            let mut sig_view = split_sig_statement(&mut w_sig[..SIG_PUB_TOTAL]);
            fill_sig_mac_region(&mut sig_view, &macs, &av);
        }

        let hash_evaluation = prover.hash_circuit.evaluate(&w_hash)?;
        let signature_evaluation = prover.signature_circuit.evaluate(&w_sig)?;

        initialize_transcript(
            &mut transcript,
            &prover.hash_circuit,
            hash_evaluation.public_inputs(prover.hash_circuit.num_public_inputs()),
        )?;
        let ProverResult {
            proof: hash_sumcheck_proof,
            linear_constraints: hash_lc,
        } = SumcheckProtocol::new(&prover.hash_circuit).prove(
            &hash_evaluation,
            &mut transcript,
            &hash_witness,
        )?;
        let hash_ligero_proof =
            prover
                .hash_ligero_prover
                .prove(&mut transcript, &hash_commitment_state, &hash_lc)?;

        initialize_transcript(
            &mut transcript,
            &prover.signature_circuit,
            signature_evaluation.public_inputs(prover.signature_circuit.num_public_inputs()),
        )?;
        let ProverResult {
            proof: signature_sumcheck_proof,
            linear_constraints: signature_lc,
        } = SumcheckProtocol::new(&prover.signature_circuit).prove(
            &signature_evaluation,
            &mut transcript,
            &signature_witness,
        )?;
        let signature_ligero_proof = prover.signature_ligero_prover.prove(
            &mut transcript,
            &signature_commitment_state,
            &signature_lc,
        )?;

        let proof = P7sZkProof {
            mac_values: macs,
            hash_commitment: *hash_commitment_state.commitment(),
            hash_sumcheck_proof,
            hash_ligero_proof,
            signature_commitment: *signature_commitment_state.commitment(),
            signature_sumcheck_proof,
            signature_ligero_proof,
        };
        let context = P7sProofContext {
            hash_circuit: &prover.hash_circuit,
            signature_circuit: &prover.signature_circuit,
            hash_layout: hash_commitment_state.tableau().layout(),
            signature_layout: signature_commitment_state.tableau().layout(),
        };
        let mut out = Vec::with_capacity(1 << 19);
        out.extend_from_slice(&schema_version.to_le_bytes());
        proof.encode_with_param(&context, &mut out)?;
        Ok(out)
    }

    fn adult_prover() -> Result<&'static P7sZkProver, anyhow::Error> {
        static CACHE: OnceLock<P7sZkProver> = OnceLock::new();
        if let Some(p) = CACHE.get() {
            return Ok(p);
        }
        let circuit_bytes = p7s_circuit_adult_decompressed();
        let (hash_params, sig_params) = derive_adult_params(circuit_bytes)?;
        let prover = P7sZkProver::new(circuit_bytes, hash_params, sig_params)
            .context("adult prove: P7sZkProver::new failed")?;
        Ok(CACHE.get_or_init(|| prover))
    }

    fn privacy_adult_prover() -> Result<&'static P7sZkProver, anyhow::Error> {
        static CACHE: OnceLock<P7sZkProver> = OnceLock::new();
        if let Some(p) = CACHE.get() {
            return Ok(p);
        }
        let circuit_bytes = p7s_circuit_privacy_adult_decompressed();
        let (hash_params, sig_params) = derive_privacy_adult_params(circuit_bytes)?;
        let prover = P7sZkProver::new(circuit_bytes, hash_params, sig_params)
            .context("privacy+adult prove: P7sZkProver::new failed")?;
        Ok(CACHE.get_or_init(|| prover))
    }

    fn adult_verifier() -> Result<&'static P7sZkVerifier, anyhow::Error> {
        static CACHE: OnceLock<P7sZkVerifier> = OnceLock::new();
        if let Some(v) = CACHE.get() {
            return Ok(v);
        }
        let circuit_bytes = p7s_circuit_adult_decompressed();
        let (hash_params, sig_params) = derive_adult_params(circuit_bytes)?;
        let verifier = P7sZkVerifier::new(circuit_bytes, hash_params, sig_params)
            .context("adult verify: P7sZkVerifier::new failed")?;
        Ok(CACHE.get_or_init(|| verifier))
    }

    fn privacy_adult_verifier() -> Result<&'static P7sZkVerifier, anyhow::Error> {
        static CACHE: OnceLock<P7sZkVerifier> = OnceLock::new();
        if let Some(v) = CACHE.get() {
            return Ok(v);
        }
        let circuit_bytes = p7s_circuit_privacy_adult_decompressed();
        let (hash_params, sig_params) = derive_privacy_adult_params(circuit_bytes)?;
        let verifier = P7sZkVerifier::new(circuit_bytes, hash_params, sig_params)
            .context("privacy+adult verify: P7sZkVerifier::new failed")?;
        Ok(CACHE.get_or_init(|| verifier))
    }

    /// Stateless v18 (regular+adult) prove against the embedded adult
    /// circuit asset. The adult analogue of `p7s_zk::prove_v12`.
    pub fn prove_adult(
        witness_blob: &[u8],
        public_blob: &[u8],
    ) -> Result<Vec<u8>, anyhow::Error> {
        prove_adult_with(adult_prover()?, witness_blob, public_blob)
    }

    /// Stateless v19 (privacy+adult) prove against the embedded asset.
    pub fn prove_privacy_adult(
        witness_blob: &[u8],
        public_blob: &[u8],
    ) -> Result<Vec<u8>, anyhow::Error> {
        prove_privacy_adult_with(privacy_adult_prover()?, witness_blob, public_blob)
    }

    /// Stateless v18 verify against the embedded asset.
    pub fn verify_adult(
        public_blob: &[u8],
        proof: &[u8],
    ) -> Result<P7sAdultPublicOutputs, anyhow::Error> {
        verify_adult_with_verifier(adult_verifier()?, public_blob, proof)
    }

    /// Stateless v19 verify against the embedded asset.
    pub fn verify_privacy_adult(
        public_blob: &[u8],
        proof: &[u8],
    ) -> Result<P7sPrivacyAdultPublicOutputs, anyhow::Error> {
        verify_privacy_adult_with_verifier(privacy_adult_verifier()?, public_blob, proof)
    }

    /// Stateless v18 prove against caller-supplied **decompressed**
    /// `[hash || sig]` adult-circuit bytes. The `circuit-tool` adult
    /// smoke gate (#68) will use this against a freshly-dumped circuit.
    pub fn prove_adult_with_circuit(
        circuit_bytes: &[u8],
        witness_blob: &[u8],
        public_blob: &[u8],
    ) -> Result<Vec<u8>, anyhow::Error> {
        let (hash_params, sig_params) = derive_adult_params(circuit_bytes)?;
        let prover = P7sZkProver::new(circuit_bytes, hash_params, sig_params)
            .context("adult prove: P7sZkProver::new failed")?;
        prove_adult_with(&prover, witness_blob, public_blob)
    }

    /// Stateless v19 prove against caller-supplied **decompressed**
    /// `[hash || sig]` privacy-adult-circuit bytes.
    pub fn prove_privacy_adult_with_circuit(
        circuit_bytes: &[u8],
        witness_blob: &[u8],
        public_blob: &[u8],
    ) -> Result<Vec<u8>, anyhow::Error> {
        let (hash_params, sig_params) = derive_privacy_adult_params(circuit_bytes)?;
        let prover = P7sZkProver::new(circuit_bytes, hash_params, sig_params)
            .context("privacy+adult prove: P7sZkProver::new failed")?;
        prove_privacy_adult_with(&prover, witness_blob, public_blob)
    }
}

#[cfg(feature = "prover")]
pub use prove_impl::{
    prove_adult, prove_adult_with_circuit, prove_privacy_adult, prove_privacy_adult_with_circuit,
    verify_adult, verify_privacy_adult,
};
