use crate::mdoc_zk::{CircuitVersion, prover::MdocZkProver};
use wasm_bindgen::JsError;
use wasm_bindgen::prelude::wasm_bindgen;

/// Initialize the prover by loading a decompressed circuit file.
///
/// @param {Uint8Array} circuit - The decompressed circuit file.
/// @param {CircuitVersion} circuit_version - The version of the mdoc_zk circuit interface.
/// @param {number} num_attributes - The number of attributes to be disclosed in the presentation.
/// @returns {MdocZkProver}
#[wasm_bindgen(skip_jsdoc)]
pub fn initialize_prover(
    circuit: &[u8],
    circuit_version: CircuitVersion,
    num_attributes: usize,
) -> Result<MdocZkProver, MdocZkError> {
    MdocZkProver::new(circuit, circuit_version, num_attributes).map_err(convert_error)
}

/// Create a proof for a credential presentation.
///
/// @param {MdocZkProver} prover - The prover returned from `initialize()`.
/// @param {Uint8Array} device_response - The mdoc's DeviceResponse, as CBOR data.
/// @param {string} namespace -  The namespace of the claims.
/// @param {string[]} requested_claims - The identifiers of the claims to be disclosed.
/// @param {Uint8Array} session_transcript - The `SessionTranscript`, as CBOR data.
/// @param {string} time - The current time. This must be in RFC 3339 format, in UTC, with no time zone offset.
/// @returns {Uint8Array} The serialized proof.
#[wasm_bindgen(skip_jsdoc)]
// We have to use `Box<[String]>` because wasm-bindgen does not support `&[String]` arguments.
#[allow(clippy::boxed_local)]
pub fn prove(
    prover: &MdocZkProver,
    device_response: &[u8],
    namespace: &str,
    requested_claims: Box<[String]>,
    session_transcript: &[u8],
    time: &str,
) -> Result<Vec<u8>, MdocZkError> {
    let requested_claims = requested_claims
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    prover
        .prove(
            device_response,
            namespace,
            &requested_claims,
            session_transcript,
            time,
        )
        .map_err(convert_error)
}

#[wasm_bindgen(module = "/js/error.js")]
extern "C" {
    pub type MdocZkError;

    #[wasm_bindgen(constructor)]
    fn new(message: String) -> MdocZkError;
}

fn convert_error(error: anyhow::Error) -> MdocZkError {
    let message = format!("{error:#}");
    MdocZkError::new(message)
}

/// Run one full p7s v12 prove over the embedded TestAnchorA fixture.
///
/// Returns the serialized proof bytes. Browser measurement harness: the
/// circuit is embedded in the wasm module; only the small witness/public
/// fixtures need bundling here.
#[wasm_bindgen]
pub fn p7s_prove_v12_fixture() -> Result<Vec<u8>, JsError> {
    const WITNESS: &[u8] =
        include_bytes!("../tests/fixtures/p7s/blobs/testanchor_a_witness.bin");
    const PUBLIC: &[u8] =
        include_bytes!("../tests/fixtures/p7s/blobs/testanchor_a_public.bin");
    crate::p7s_zk::prove_v12(WITNESS, PUBLIC).map_err(|e| JsError::new(&format!("{e:#}")))
}

/// Verify a p7s v12 proof against the embedded TestAnchorA public blob.
///
/// Returns `Ok` iff the proof is cryptographically accepted. Pairs with
/// [`p7s_prove_v12_fixture`] for an end-to-end in-browser round trip.
#[wasm_bindgen]
pub fn p7s_verify_v12_fixture(proof: &[u8]) -> Result<(), JsError> {
    const PUBLIC: &[u8] =
        include_bytes!("../tests/fixtures/p7s/blobs/testanchor_a_public.bin");
    crate::p7s_zk::verify_v12(PUBLIC, proof)
        .map(|_| ())
        .map_err(|e| JsError::new(&format!("{e:#}")))
}

/// Outcome of a real [`p7s_prove`] run: the proof plus the public
/// statement it attests to.
///
/// `public_blob` is the canonical, schema-versioned input the server
/// re-verifies the proof against; `nonce` / `enroll_nullifier` are the
/// individual public outputs already decoded out of it for the UI. All
/// getters return owned `Uint8Array`-backed buffers.
#[wasm_bindgen]
pub struct P7sProveResult {
    proof: Vec<u8>,
    public_blob: Vec<u8>,
    nonce: Vec<u8>,
    enroll_nullifier: Vec<u8>,
    issuer_pk: Vec<u8>,
}

#[wasm_bindgen]
impl P7sProveResult {
    /// Serialized Longfellow proof bytes (schema-version-prefixed).
    #[wasm_bindgen(getter)]
    pub fn proof(&self) -> Vec<u8> {
        self.proof.clone()
    }

    /// Canonical v16 public blob — the statement the server verifies
    /// the proof against (`crate::p7s_zk::verify_v12`).
    #[wasm_bindgen(getter)]
    pub fn public_blob(&self) -> Vec<u8> {
        self.public_blob.clone()
    }

    /// Freshness nonce from the binding JSON (32 bytes).
    #[wasm_bindgen(getter)]
    pub fn nonce(&self) -> Vec<u8> {
        self.nonce.clone()
    }

    /// Enrollment nullifier (32 bytes) — the pseudonymous
    /// "1 human = 1 account" sybil-resistance tag.
    #[wasm_bindgen(getter)]
    pub fn enroll_nullifier(&self) -> Vec<u8> {
        self.enroll_nullifier.clone()
    }

    /// Issuer/root public key (65-byte SEC1 `04 || X || Y`) — a v14
    /// circuit public output. The server checks it against its QTSP
    /// trusted list off-circuit.
    #[wasm_bindgen(getter)]
    pub fn issuer_pk(&self) -> Vec<u8> {
        self.issuer_pk.clone()
    }
}

/// Prove a real user `.p7s` (a CAdES QES document) with the Longfellow
/// p7s v16 prover.
///
/// Unlike [`p7s_prove_v12_fixture`] — which proves an embedded fixture
/// — this builds the witness from caller-supplied bytes: it parses the
/// `.p7s` via the `p7s` crate, serializes the v16 witness/public blob
/// pair, runs the prover, and returns the proof alongside the public
/// statement.
///
/// v16 (remove the passkey) dropped the `holder_seed` argument — the
/// schema no longer carries a passkey-derived secret.
///
/// @param {Uint8Array} p7s_bytes - Raw PKCS#7/CMS `.p7s` DER bytes.
/// @param {Uint8Array} challenge - The verifier-chosen context. Must
///   equal the `context` field of the QES-signed binding JSON.
/// @returns {P7sProveResult}
#[wasm_bindgen(skip_jsdoc)]
pub fn p7s_prove(p7s_bytes: &[u8], challenge: &[u8]) -> Result<P7sProveResult, JsError> {
    // 1. Parse the `.p7s` and build the offsets-based witness. v14
    //    (off-circuit anchor redesign): the host parser extracts the
    //    issuer/root pubkey from the issuer cert in the p7s itself.
    let witness = p7s::build_witness(p7s_bytes, challenge)
        .map_err(|e| JsError::new(&format!("build_witness: {e}")))?;

    // 2. Serialize the witness into the v16 witness/public blob pair.
    let (witness_blob, public_blob) = p7s::to_v16_blobs(&witness)
        .map_err(|e| JsError::new(&format!("blob serialization: {e}")))?;

    // 3. Run the Longfellow prover over the blob pair.
    let proof = crate::p7s_zk::prove_v12(&witness_blob, &public_blob)
        .map_err(|e| JsError::new(&format!("prove: {e:#}")))?;

    // 4. Decode the public outputs back out of the public blob.
    let parsed = crate::p7s_zk::parse_public_blob(&public_blob)
        .map_err(|e| JsError::new(&format!("parse public blob: {e:#}")))?;

    Ok(P7sProveResult {
        proof,
        public_blob,
        nonce: parsed.nonce.to_vec(),
        enroll_nullifier: parsed.enroll_nullifier.to_vec(),
        issuer_pk: parsed.issuer_pk.to_vec(),
    })
}

/// Outcome of a real [`p7s_prove_privacy`] run — the privacy-mode (3a)
/// analogue of [`P7sProveResult`].
///
/// There is **no** `enroll_nullifier` getter: privacy mode emits no
/// Sybil-linkable identity. `public_blob` is the canonical 133-byte
/// schema-17 privacy blob the server re-verifies against.
#[wasm_bindgen]
pub struct P7sPrivacyProveResult {
    proof: Vec<u8>,
    public_blob: Vec<u8>,
    context_hash: Vec<u8>,
    nonce: Vec<u8>,
    issuer_pk: Vec<u8>,
}

#[wasm_bindgen]
impl P7sPrivacyProveResult {
    /// Serialized Longfellow privacy proof bytes (schema-17-prefixed).
    #[wasm_bindgen(getter)]
    pub fn proof(&self) -> Vec<u8> {
        self.proof.clone()
    }

    /// Canonical 133-byte privacy public blob — the statement the
    /// server verifies the proof against
    /// (`longfellow::p7s_zk::privacy::verify_privacy`).
    #[wasm_bindgen(getter)]
    pub fn public_blob(&self) -> Vec<u8> {
        self.public_blob.clone()
    }

    /// `SHA-256(context_bytes)` — invariant 9 (32 bytes).
    #[wasm_bindgen(getter)]
    pub fn context_hash(&self) -> Vec<u8> {
        self.context_hash.clone()
    }

    /// Freshness nonce from the binding JSON (32 bytes).
    #[wasm_bindgen(getter)]
    pub fn nonce(&self) -> Vec<u8> {
        self.nonce.clone()
    }

    /// Issuer/root public key (65-byte SEC1 `04 || X || Y`) — a privacy
    /// circuit public output. The server checks it against its QTSP
    /// trusted list off-circuit.
    #[wasm_bindgen(getter)]
    pub fn issuer_pk(&self) -> Vec<u8> {
        self.issuer_pk.clone()
    }
}

/// Prove a real user `.p7s` in **privacy** mode (3a verification
/// modes) with the Longfellow p7s privacy prover.
///
/// The privacy-mode analogue of [`p7s_prove`]: identical `.p7s`
/// parsing and witness construction, but it serializes the schema-17
/// privacy blob pair (133-byte public blob, no `enroll_nullifier`) and
/// proves against the privacy circuit. The result carries no
/// nullifier — a privacy login yields no Sybil-linkable identity.
///
/// @param {Uint8Array} p7s_bytes - Raw PKCS#7/CMS `.p7s` DER bytes.
/// @param {Uint8Array} challenge - The verifier-chosen context. Must
///   equal the `context` field of the QES-signed binding JSON.
/// @returns {P7sPrivacyProveResult}
#[wasm_bindgen(skip_jsdoc)]
pub fn p7s_prove_privacy(
    p7s_bytes: &[u8],
    challenge: &[u8],
) -> Result<P7sPrivacyProveResult, JsError> {
    // 1. Parse the `.p7s` and build the offsets-based witness — the
    //    binding JSON is mode-agnostic, identical to `p7s_prove`.
    let witness = p7s::build_witness(p7s_bytes, challenge)
        .map_err(|e| JsError::new(&format!("build_witness: {e}")))?;

    // 2. Serialize the schema-17 privacy witness/public blob pair.
    let (witness_blob, public_blob) = p7s::to_v17_privacy_blobs(&witness)
        .map_err(|e| JsError::new(&format!("privacy blob serialization: {e}")))?;

    // 3. Run the Longfellow privacy prover over the blob pair.
    let proof = crate::p7s_zk::privacy::prove_privacy(&witness_blob, &public_blob)
        .map_err(|e| JsError::new(&format!("privacy prove: {e:#}")))?;

    // 4. Decode the public outputs back out of the privacy public blob.
    let parsed = crate::p7s_zk::privacy::parse_public_blob_privacy(&public_blob)
        .map_err(|e| JsError::new(&format!("parse privacy public blob: {e:#}")))?;

    Ok(P7sPrivacyProveResult {
        proof,
        public_blob,
        context_hash: parsed.context_hash.to_vec(),
        nonce: parsed.nonce.to_vec(),
        issuer_pk: parsed.issuer_pk.to_vec(),
    })
}

/// Current wasm linear-memory size in bytes. wasm memory only ever grows,
/// so reading this immediately after a prove yields that run's peak.
#[wasm_bindgen]
pub fn wasm_memory_bytes() -> f64 {
    (core::arch::wasm32::memory_size(0) as u64 * 65536) as f64
}
