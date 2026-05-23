//! p7s **privacy** verification-mode variant — schema 17 (3a).
//!
//! A prove/verify path that runs **alongside** the v16 (`p7s_zk`) path.
//! It targets the privacy circuit — a build-time copy of v16's circuit
//! (`vendor/longfellow-zk/lib/circuits/p7s/p7s_zk_privacy.cc`) with
//! invariant 12's `enroll_nullifier` **derivation** and its 256-wire
//! public output removed. The natural-person serialNumber validation
//! (the X.520 anchor + ETSI `[A-Z]{5}-` prefix) is **retained** (commit
//! 17acc8c) — `eidas-qes-personhood` must still mean a real human.
//!
//! Deltas vs. v16:
//!   * **public blob** — 133 bytes: `4 schema(=17) | 32 context_hash |
//!     32 nonce | 65 issuer_pk`. No `enroll_nullifier`.
//!   * **hash circuit** — `kHashPubTotal` 778 → 522 (the
//!     `enroll_nullifier` v256 public output is gone); pre-MAC region
//!     513, MAC index 513. The sig circuit is byte-identical to v16.
//!   * **transcript seed** — `p7s-17-hash`.
//!
//! The **witness blob is byte-identical to v16's** (4912 bytes — the
//! privacy circuit keeps the serialNumber witnesses) and differs only
//! in its schema version, so the privacy path reuses the v16 witness
//! parser ([`parse_witness_blob_with_version`]) and the v16 hash
//! private-region builder (`append_hash_private_region`, with
//! `derive_enroll_nullifier = false`). The sig circuit, MAC plumbing,
//! ECDSA witness, and Sumcheck/Ligero machinery are all shared verbatim
//! with the v16 path.

use crate::{
    Codec, ParameterizedCodec,
    circuit::Circuit,
    fields::{CodecFieldElement, FieldElement, field2_128::Field2_128, fieldp256::FieldP256},
    io::Cursor,
    p7s_zk::{
        P7sZkVerifier,
        layout::{
            NONCE_BYTES, PK_BYTES, build_sig_public_region, fill_sig_mac_region,
            issuer_pk_to_fields, push_bytes_lsb_first, push_target_be, split_sig_statement,
        },
        mac::TOTAL_MAC_VALUES,
        params::{P7S_NREQ, P7S_RATE_INV, default_ligero_params_for_circuit},
        parser::parse_witness_blob_with_version,
        proof::P7sZkProof,
        witness::ParsedWitness,
    },
    sumcheck::{SumcheckProtocol, initialize_transcript},
    transcript::{Transcript, TranscriptMode},
};
use alloc::vec::Vec;
use anyhow::{Context, anyhow};

// ---------------------------------------------------------------------------
// Privacy ABI constants (schema 17).
// ---------------------------------------------------------------------------

/// Wire-format schema version of the privacy blobs / proof. Distinct
/// from v16's `16` so a regular proof submitted to the privacy verifier
/// (or vice versa) is rejected at the version gate.
pub const BLOB_SCHEMA_VERSION_PRIVACY: u32 = 17;

/// Fiat-Shamir transcript seed for the privacy dual-circuit prover /
/// verifier. Mirrors C++ `kHashTranscriptSeed = "p7s-17-hash"`.
const TRANSCRIPT_SEED_PRIVACY: &[u8] = b"p7s-17-hash";

/// HASH-side MAC public-input wires: 8 mac values + 1 `av` challenge.
/// Identical to v16 — the MAC region is unchanged.
const HASH_MAC_INPUT_WIRES: usize = TOTAL_MAC_VALUES + 1;

/// Pre-MAC public-input wire count for the privacy HASH circuit (513):
/// `1 (const) + 256 (context_hash) + 256 (nonce)`. v17 dropped the
/// 256-wire `enroll_nullifier` region v16 placed here.
pub const HASH_PUB_PRE_MAC_PRIVACY: usize = 1 + 256 + 256;

/// Wire index where the privacy HASH MAC region begins (513).
pub const HASH_MAC_INDEX_PRIVACY: usize = HASH_PUB_PRE_MAC_PRIVACY;

/// Total privacy HASH-circuit public inputs (522). Mirrors C++
/// `static_assert(kHashPubTotal == 522)`.
pub const HASH_PUB_TOTAL_PRIVACY: usize = HASH_PUB_PRE_MAC_PRIVACY + HASH_MAC_INPUT_WIRES;

/// Privacy public-blob length: `4 schema | 32 context_hash | 32 nonce |
/// 65 issuer_pk`.
pub const PUBLIC_BLOB_LEN_PRIVACY: usize = 4 + 32 + 32 + PK_BYTES;

/// Privacy witness-blob length — byte-identical to v16's: the privacy
/// circuit retains the natural-person serialNumber witnesses.
pub const WITNESS_BLOB_LEN_PRIVACY: usize = 4912;

const _: () = assert!(HASH_PUB_TOTAL_PRIVACY == 522);
const _: () = assert!(PUBLIC_BLOB_LEN_PRIVACY == 133);

// ---------------------------------------------------------------------------
// Parsed blob structs.
// ---------------------------------------------------------------------------

/// A parsed privacy public blob (133 bytes). Mirror of v16's
/// [`crate::p7s_zk::ParsedPublic`] with `enroll_nullifier` removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPublicPrivacy {
    /// `SHA-256(context_bytes)` — invariant 9.
    pub context_hash: [u8; 32],
    /// Decoded freshness nonce — invariant 5.
    pub nonce: [u8; NONCE_BYTES],
    /// Issuer/root public key, 65-byte SEC1 uncompressed point. The
    /// server checks it against its QTSP trusted list off-circuit.
    pub issuer_pk: [u8; PK_BYTES],
}

/// Public outputs extracted from a verified privacy proof. There is no
/// `enroll_nullifier` — privacy mode carries no Sybil-linkable identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P7sPrivacyPublicOutputs {
    pub context_hash: [u8; 32],
    pub nonce: [u8; NONCE_BYTES],
    pub issuer_pk: [u8; PK_BYTES],
}

impl From<&ParsedPublicPrivacy> for P7sPrivacyPublicOutputs {
    fn from(p: &ParsedPublicPrivacy) -> Self {
        Self {
            context_hash: p.context_hash,
            nonce: p.nonce,
            issuer_pk: p.issuer_pk,
        }
    }
}

// ---------------------------------------------------------------------------
// Blob parsers.
// ---------------------------------------------------------------------------

/// Parse a privacy public blob (schema 17, 133 bytes). Rejects a v16
/// blob at the version gate.
pub fn parse_public_blob_privacy(blob: &[u8]) -> Result<ParsedPublicPrivacy, anyhow::Error> {
    if blob.len() != PUBLIC_BLOB_LEN_PRIVACY {
        return Err(anyhow!(
            "privacy public blob length {} != {PUBLIC_BLOB_LEN_PRIVACY}",
            blob.len()
        ));
    }
    let version = u32::from_le_bytes(blob[0..4].try_into().unwrap());
    if version != BLOB_SCHEMA_VERSION_PRIVACY {
        return Err(anyhow!(
            "privacy public schema mismatch: got {version}, want {BLOB_SCHEMA_VERSION_PRIVACY}"
        ));
    }
    let context_hash: [u8; 32] = blob[4..36].try_into().unwrap();
    let nonce: [u8; 32] = blob[36..68].try_into().unwrap();
    let issuer_pk: [u8; PK_BYTES] = blob[68..133].try_into().unwrap();
    if issuer_pk[0] != 0x04 {
        return Err(anyhow!(
            "privacy public: issuer_pk is not a SEC1 uncompressed point (tag {:#x} != 0x04)",
            issuer_pk[0]
        ));
    }
    Ok(ParsedPublicPrivacy {
        context_hash,
        nonce,
        issuer_pk,
    })
}

/// Parse a privacy witness blob (schema 17, 4912 bytes). The witness
/// blob is byte-identical to a v16 witness blob save its schema
/// version, so this delegates to the shared v16 parser with the
/// schema-17 gate. Rejects a v16 blob at the version gate.
pub fn parse_witness_blob_privacy(blob: &[u8]) -> Result<ParsedWitness, anyhow::Error> {
    parse_witness_blob_with_version(blob, BLOB_SCHEMA_VERSION_PRIVACY)
}

// ---------------------------------------------------------------------------
// HASH-circuit public-input region (privacy layout, 522 wires).
// ---------------------------------------------------------------------------

/// Build the privacy HASH-circuit public-input dense vector (522 wires):
///
///   `[0]`            = const 1
///   `[1 .. 257)`     = context_hash (push_target order)
///   `[257 .. 513)`   = nonce_bytes (32 × v8, LSB-first per byte)
///   `[513 .. 522)`   = MAC region (placeholder zeros, filled post-commit)
fn build_hash_public_region_privacy(pub_: &ParsedPublicPrivacy) -> Vec<Field2_128> {
    let mut buf = alloc::vec![Field2_128::ZERO; HASH_PUB_TOTAL_PRIVACY];
    buf[0] = Field2_128::ONE;
    {
        let ctx: &mut [Field2_128; 256] = (&mut buf[1..257]).try_into().unwrap();
        push_target_be(ctx, &pub_.context_hash);
    }
    {
        let nonce: &mut [Field2_128; 256] = (&mut buf[257..513]).try_into().unwrap();
        push_bytes_lsb_first(nonce, &pub_.nonce);
    }
    buf
}

/// Overwrite the privacy HASH MAC region (`[513 .. 522)`) with the 8 MAC
/// values + the `av` challenge.
fn fill_hash_mac_region_privacy(
    buf: &mut [Field2_128],
    macs: &[Field2_128; TOTAL_MAC_VALUES],
    av: &Field2_128,
) {
    for (i, m) in macs.iter().enumerate() {
        buf[HASH_MAC_INDEX_PRIVACY + i] = *m;
    }
    buf[HASH_MAC_INDEX_PRIVACY + TOTAL_MAC_VALUES] = *av;
}

// ---------------------------------------------------------------------------
// Verifier (ungated — reachable under `--features verifier`).
// ---------------------------------------------------------------------------

/// Verify a privacy p7s proof against a pre-built `P7sZkVerifier`
/// (loaded with the privacy circuit). Returns the extracted public
/// outputs — the privacy analogue of `P7sZkVerifier::verify`.
///
/// This is the **build-once / verify-many** entry point: construct the
/// `P7sZkVerifier` once at startup ([`derive_privacy_params`] +
/// `P7sZkVerifier::new`) and call this per request — verification is
/// then a cheap call with no per-request circuit decode or Ligero-
/// parameter derivation. The in-process `apps/api` privacy verifier
/// uses this, mirroring the v16 `ProofVerifier`.
/// [`verify_privacy_with_circuit`] is the stateless one-shot wrapper
/// (it rebuilds the verifier each call — fine for tools, not a server).
pub fn verify_privacy_with_verifier(
    verifier: &P7sZkVerifier,
    public_blob: &[u8],
    proof_bytes: &[u8],
) -> Result<P7sPrivacyPublicOutputs, anyhow::Error> {
    let pub_ = parse_public_blob_privacy(public_blob).context("parse privacy public blob")?;

    if proof_bytes.len() < 4 {
        return Err(anyhow!("privacy proof bytes too short for schema version"));
    }
    let schema = u32::from_le_bytes(proof_bytes[..4].try_into().unwrap());
    if schema != BLOB_SCHEMA_VERSION_PRIVACY {
        return Err(anyhow!(
            "privacy proof schema mismatch: got {schema} expected {BLOB_SCHEMA_VERSION_PRIVACY}"
        ));
    }

    let context = verifier.proof_context();
    let mut cursor = Cursor::new(&proof_bytes[4..]);
    let proof =
        P7sZkProof::decode_with_param(&context, &mut cursor).context("decode privacy p7s proof")?;
    if cursor.position() as usize != proof_bytes.len() - 4 {
        return Err(anyhow!("trailing bytes after privacy proof decode"));
    }

    let mut transcript = Transcript::new(TRANSCRIPT_SEED_PRIVACY, TranscriptMode::Normal)?;
    transcript.write_byte_array(proof.hash_commitment.as_bytes())?;
    transcript.write_byte_array(proof.signature_commitment.as_bytes())?;
    let av = transcript.generate_challenge(1)?[0];

    let (root_pk_x, root_pk_y) = issuer_pk_to_fields(&pub_.issuer_pk)
        .ok_or_else(|| anyhow!("privacy public blob issuer_pk is not a valid P-256 point"))?;
    let mut pub_hash = build_hash_public_region_privacy(&pub_);
    let mut pub_sig = build_sig_public_region(root_pk_x, root_pk_y);
    fill_hash_mac_region_privacy(&mut pub_hash, &proof.mac_values, &av);
    {
        let mut sv = split_sig_statement(&mut pub_sig);
        fill_sig_mac_region(&mut sv, &proof.mac_values, &av);
    }

    if pub_hash.len() != verifier.hash_circuit.num_public_inputs() {
        return Err(anyhow!(
            "privacy hash public input length {} != hash_circuit.num_public_inputs() {}",
            pub_hash.len(),
            verifier.hash_circuit.num_public_inputs()
        ));
    }
    if pub_sig.len() != verifier.signature_circuit.num_public_inputs() {
        return Err(anyhow!(
            "privacy sig public input length {} != signature_circuit.num_public_inputs() {}",
            pub_sig.len(),
            verifier.signature_circuit.num_public_inputs()
        ));
    }

    initialize_transcript(&mut transcript, &verifier.hash_circuit, &pub_hash)?;
    let hash_lc = SumcheckProtocol::new(&verifier.hash_circuit).linear_constraints(
        &pub_hash,
        &mut transcript,
        &proof.hash_sumcheck_proof,
    )?;
    verifier.hash_ligero_verifier.verify(
        proof.hash_commitment,
        &proof.hash_ligero_proof,
        &mut transcript,
        &hash_lc,
    )?;

    initialize_transcript(&mut transcript, &verifier.signature_circuit, &pub_sig)?;
    let sig_lc = SumcheckProtocol::new(&verifier.signature_circuit).linear_constraints(
        &pub_sig,
        &mut transcript,
        &proof.signature_sumcheck_proof,
    )?;
    verifier.signature_ligero_verifier.verify(
        proof.signature_commitment,
        &proof.signature_ligero_proof,
        &mut transcript,
        &sig_lc,
    )?;

    Ok(P7sPrivacyPublicOutputs::from(&pub_))
}

/// Stateless privacy verify against caller-supplied **decompressed**
/// `[hash || sig]` privacy-circuit bytes. The verifier-only entry point
/// (builds under `--features verifier --no-default-features`); the
/// in-process `apps/api` privacy verifier uses this.
pub fn verify_privacy_with_circuit(
    circuit_bytes: &[u8],
    public_blob: &[u8],
    proof: &[u8],
) -> Result<P7sPrivacyPublicOutputs, anyhow::Error> {
    let (hash_params, sig_params) = derive_privacy_params(circuit_bytes)?;
    let verifier = P7sZkVerifier::new(circuit_bytes, hash_params, sig_params)
        .context("privacy verify: P7sZkVerifier::new failed")?;
    verify_privacy_with_verifier(&verifier, public_blob, proof)
}

/// Decode the back-to-back privacy circuits and derive their default
/// Ligero parameters — the verifier/prover-construction half of the
/// build-once API. Pair it with `P7sZkVerifier::new` (or
/// `P7sZkProver::new`) to build a reusable instance once at startup,
/// then call [`verify_privacy_with_verifier`] per request.
pub fn derive_privacy_params(
    circuit_bytes: &[u8],
) -> Result<(crate::ligero::LigeroParameters, crate::ligero::LigeroParameters), anyhow::Error> {
    let mut cursor = Cursor::new(circuit_bytes);
    let hash_circuit =
        Circuit::<Field2_128>::decode(&mut cursor).context("privacy: hash circuit decode")?;
    let sig_circuit =
        Circuit::<FieldP256>::decode(&mut cursor).context("privacy: sig circuit decode")?;
    if cursor.position() as usize != circuit_bytes.len() {
        return Err(anyhow!("privacy: trailing bytes after both circuits decode"));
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
// Prover (gated — needs the witness machinery + embedded-asset zstd).
// ---------------------------------------------------------------------------

#[cfg(feature = "prover")]
mod prove_impl {
    use super::*;
    use crate::{
        circuit_data::p7s_circuit_privacy_decompressed,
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

    /// Reverse a 32-byte BE buffer into LE.
    fn reverse_to_le(be: &[u8; 32]) -> [u8; 32] {
        let mut le = [0u8; 32];
        for i in 0..32 {
            le[i] = be[31 - i];
        }
        le
    }

    /// Decode a 32-byte BE buffer to a `FieldP256` element.
    fn field_p256_from_be_bytes(be: &[u8; 32]) -> Option<FieldP256> {
        FieldP256::try_from(&reverse_to_le(be)).ok()
    }

    /// Generate a privacy p7s proof from a privacy witness/public blob
    /// pair, against a `P7sZkProver` loaded with the privacy circuit.
    /// Privacy analogue of `P7sZkProver::prove`; the witness blob is
    /// parsed by the shared v16 parser, the hash private region by the
    /// shared `append_hash_private_region` (with no `enroll_nullifier`
    /// derivation), and the entire sig side is shared verbatim.
    fn prove_privacy_with(
        prover: &P7sZkProver,
        witness_blob: &[u8],
        public_blob: &[u8],
    ) -> Result<Vec<u8>, anyhow::Error> {
        let wit = parse_witness_blob_with_version(witness_blob, BLOB_SCHEMA_VERSION_PRIVACY)
            .context("parse privacy witness blob")?;
        let pub_ = parse_public_blob_privacy(public_blob).context("parse privacy public blob")?;

        let (root_pk_x, root_pk_y) = issuer_pk_to_fields(&pub_.issuer_pk)
            .ok_or_else(|| anyhow!("privacy public blob issuer_pk is not a valid P-256 point"))?;

        if prover.hash_circuit.num_public_inputs() != HASH_PUB_TOTAL_PRIVACY {
            return Err(anyhow!(
                "privacy hash circuit num_public_inputs={} expected {HASH_PUB_TOTAL_PRIVACY}",
                prover.hash_circuit.num_public_inputs()
            ));
        }

        let ap_vec = sample_ap(TOTAL_MAC_VALUES);
        let ap: [Field2_128; TOTAL_MAC_VALUES] = ap_vec
            .try_into()
            .map_err(|_| anyhow!("sample_ap returned wrong length"))?;

        let mut w_hash = build_hash_public_region_privacy(&pub_);
        let mut w_sig = build_sig_public_region(root_pk_x, root_pk_y);

        // Privacy: `derive_enroll_nullifier = false` — the hash circuit
        // retains the natural-person serialNumber gate but no longer
        // hashes a stable-ID-derived nullifier.
        let HashSideShaWitnesses {
            cert_sw: _cert_sw,
            e_digest_be,
            e2_digest_be,
        } = append_hash_private_region(
            &mut w_hash,
            &wit,
            &ap,
            /*derive_enroll_nullifier=*/ false,
            /*unzr_offset_in_tbs=*/ None, // v17: no UNZR routing.
        );

        if w_hash.len() != prover.hash_circuit.num_inputs() {
            return Err(anyhow!(
                "privacy hash dense vector length {} != hash_circuit.num_inputs() {}",
                w_hash.len(),
                prover.hash_circuit.num_inputs()
            ));
        }

        // Holder pk X/Y from the cert_tbs SPKI window (+1 skips the
        // SEC1 0x04 tag).
        let spki_x_abs = wit.cert_tbs_spki_offset as usize + SPKI_PREFIX_LEN + 1;
        let spki_y_abs = spki_x_abs + SPKI_XY_LEN;
        if spki_y_abs + SPKI_XY_LEN > wit.cert_tbs.len() {
            return Err(anyhow!("privacy: SPKI window past cert_tbs end"));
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
        .context("privacy cert ECDSA witness")?;

        let holder_pk_x_field = field_p256_from_be_bytes(&spki_x_be)
            .ok_or_else(|| anyhow!("privacy: holder pk X parse failed"))?;
        let holder_pk_y_field = field_p256_from_be_bytes(&spki_y_be)
            .ok_or_else(|| anyhow!("privacy: holder pk Y parse failed"))?;
        let content_ecdsa_wires = compute_ecdsa_witness_wires(
            holder_pk_x_field,
            holder_pk_y_field,
            &e2_digest_be,
            &wit.content_sig_r,
            &wit.content_sig_s,
        )
        .context("privacy content ECDSA witness")?;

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
                "privacy sig dense vector length {} != signature_circuit.num_inputs() {}",
                w_sig.len(),
                prover.signature_circuit.num_inputs()
            ));
        }

        let mut transcript = Transcript::new(TRANSCRIPT_SEED_PRIVACY, TranscriptMode::Normal)?;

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

        fill_hash_mac_region_privacy(&mut w_hash[..HASH_PUB_TOTAL_PRIVACY], &macs, &av);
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
        out.extend_from_slice(&BLOB_SCHEMA_VERSION_PRIVACY.to_le_bytes());
        proof.encode_with_param(&context, &mut out)?;
        Ok(out)
    }

    /// Construct or return the cached privacy `P7sZkProver`.
    fn privacy_prover() -> Result<&'static P7sZkProver, anyhow::Error> {
        static CACHE: OnceLock<P7sZkProver> = OnceLock::new();
        if let Some(p) = CACHE.get() {
            return Ok(p);
        }
        let circuit_bytes = p7s_circuit_privacy_decompressed();
        let (hash_params, sig_params) = derive_privacy_params(circuit_bytes)?;
        let prover = P7sZkProver::new(circuit_bytes, hash_params, sig_params)
            .context("privacy prove: P7sZkProver::new failed")?;
        Ok(CACHE.get_or_init(|| prover))
    }

    /// Construct or return the cached privacy `P7sZkVerifier`.
    fn privacy_verifier() -> Result<&'static P7sZkVerifier, anyhow::Error> {
        static CACHE: OnceLock<P7sZkVerifier> = OnceLock::new();
        if let Some(v) = CACHE.get() {
            return Ok(v);
        }
        let circuit_bytes = p7s_circuit_privacy_decompressed();
        let (hash_params, sig_params) = derive_privacy_params(circuit_bytes)?;
        let verifier = P7sZkVerifier::new(circuit_bytes, hash_params, sig_params)
            .context("privacy verify: P7sZkVerifier::new failed")?;
        Ok(CACHE.get_or_init(|| verifier))
    }

    /// Stateless privacy prove against the embedded privacy circuit
    /// asset. Privacy analogue of `p7s_zk::prove_v12`.
    pub fn prove_privacy(
        witness_blob: &[u8],
        public_blob: &[u8],
    ) -> Result<Vec<u8>, anyhow::Error> {
        prove_privacy_with(privacy_prover()?, witness_blob, public_blob)
    }

    /// Stateless privacy verify against the embedded privacy circuit
    /// asset. Privacy analogue of `p7s_zk::verify_v12`.
    pub fn verify_privacy(
        public_blob: &[u8],
        proof: &[u8],
    ) -> Result<P7sPrivacyPublicOutputs, anyhow::Error> {
        verify_privacy_with_verifier(privacy_verifier()?, public_blob, proof)
    }

    /// Stateless privacy prove against caller-supplied **decompressed**
    /// `[hash || sig]` privacy-circuit bytes. The prover twin of
    /// [`verify_privacy_with_circuit`]. Unlike [`prove_privacy`] — which
    /// proves against the embedded, cached asset — this proves against
    /// an explicit circuit blob, so the `circuit-tool` smoke gate can
    /// prove against a **freshly-dumped** circuit (validating the
    /// regeneration end-to-end, not just the committed asset).
    pub fn prove_privacy_with_circuit(
        circuit_bytes: &[u8],
        witness_blob: &[u8],
        public_blob: &[u8],
    ) -> Result<Vec<u8>, anyhow::Error> {
        let (hash_params, sig_params) = derive_privacy_params(circuit_bytes)?;
        let prover = P7sZkProver::new(circuit_bytes, hash_params, sig_params)
            .context("privacy prove: P7sZkProver::new failed")?;
        prove_privacy_with(&prover, witness_blob, public_blob)
    }
}

#[cfg(feature = "prover")]
pub use prove_impl::{prove_privacy, prove_privacy_with_circuit, verify_privacy};
