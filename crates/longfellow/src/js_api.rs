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
/// re-verifies the proof against; it is now 362_691 bytes (165 B
/// header + 362_526 B BFV ciphertext tail). The `nonce` /
/// `tax_id_ct_digest` / `issuer_pk` getters surface the individual
/// public outputs the UI displays without parsing the blob. All
/// getters return owned `Uint8Array`-backed buffers.
#[wasm_bindgen]
pub struct P7sProveResult {
    proof: Vec<u8>,
    public_blob: Vec<u8>,
    nonce: Vec<u8>,
    tax_id_ct_digest: Vec<u8>,
    issuer_pk: Vec<u8>,
}

#[wasm_bindgen]
impl P7sProveResult {
    /// Serialized Longfellow proof bytes (schema-version-prefixed).
    #[wasm_bindgen(getter)]
    pub fn proof(&self) -> Vec<u8> {
        self.proof.clone()
    }

    /// Canonical v17 public blob — the statement the server verifies
    /// the proof against (`crate::p7s_zk::verify_v12`). 362_691 bytes
    /// (165 B header + 362_526 B BFV ciphertext tail). The ciphertext
    /// tail lives at bytes `[165..]` for callers that want to slice it
    /// without re-parsing.
    #[wasm_bindgen(getter)]
    pub fn public_blob(&self) -> Vec<u8> {
        self.public_blob.clone()
    }

    /// Freshness nonce from the binding JSON (32 bytes).
    #[wasm_bindgen(getter)]
    pub fn nonce(&self) -> Vec<u8> {
        self.nonce.clone()
    }

    /// v17 `tax_id_ct_digest` (32 bytes) — `SHA-256(tax_id_ciphertext)`,
    /// the in-circuit commitment to the BFV ciphertext the browser
    /// produced under the ciphernode committee's public key. Replaces
    /// v16's `enroll_nullifier` getter.
    #[wasm_bindgen(getter)]
    pub fn tax_id_ct_digest(&self) -> Vec<u8> {
        self.tax_id_ct_digest.clone()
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
/// p7s v17 prover.
///
/// Unlike [`p7s_prove_v12_fixture`] — which proves an embedded fixture
/// — this builds the witness from caller-supplied bytes: it parses the
/// `.p7s` via the `p7s` crate, takes the BFV `tax_id_ciphertext` the
/// browser produced under the ciphernode committee's public key,
/// serializes the v17 witness/public blob pair (header + ciphertext
/// tail), runs the prover, and returns the proof alongside the public
/// statement.
///
/// @param {Uint8Array} p7s_bytes - Raw PKCS#7/CMS `.p7s` DER bytes.
/// @param {Uint8Array} challenge - The verifier-chosen context. Must
///   equal the `context` field of the QES-signed binding JSON.
/// @param {Uint8Array} tax_id_ciphertext - The BFV ciphertext of
///   `H(tax_id)` under the ciphernode committee's public key,
///   produced browser-side. Exactly 362_526 bytes for the pinned
///   Enclave `SecureThreshold8192` parameter set.
/// @returns {P7sProveResult}
#[wasm_bindgen(skip_jsdoc)]
pub fn p7s_prove(
    p7s_bytes: &[u8],
    challenge: &[u8],
    tax_id_ciphertext: &[u8],
) -> Result<P7sProveResult, JsError> {
    // 1. Parse the `.p7s` and build the offsets-based witness. v14
    //    (off-circuit anchor redesign): the host parser extracts the
    //    issuer/root pubkey from the issuer cert in the p7s itself.
    let witness = p7s::build_witness(p7s_bytes, challenge)
        .map_err(|e| JsError::new(&format!("build_witness: {e}")))?;

    // 2. Serialize witness + ciphertext into the v17 blob pair.
    let (witness_blob, public_blob) = p7s::to_v17_blobs(&witness, tax_id_ciphertext)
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
        tax_id_ct_digest: parsed.tax_id_ct_digest.to_vec(),
        issuer_pk: parsed.issuer_pk.to_vec(),
    })
}

// v2 — 3a privacy and 3b adult wasm surfaces (`p7s_prove_privacy`,
// `p7s_prove_adult`, `p7s_prove_privacy_adult` + their result types)
// were removed in the v17 cut-over alongside the deletion of
// `crates/longfellow/src/p7s_zk/{privacy,adult}.rs`. A v17
// (CRISP/FHE-compatible) wasm surface is added by Task 2/3 of the
// circuits plan once `fhe-ops` pins the `hash_to_curve` construction.

/// Lightweight inspection result — what [`p7s_inspect`] returns to
/// `apps/web`'s adulthood fail-fast pre-check. No proving.
#[wasm_bindgen]
pub struct P7sInspectResult {
    country: String,
    has_unzr: bool,
}

#[wasm_bindgen]
impl P7sInspectResult {
    /// 2-char ISO-3166 country code from the holder cert's ETSI
    /// natural-person `serialNumber` prefix (e.g. `"UA"`). Empty if
    /// the cert's serialNumber lacks the expected `[A-Z]{5}-` shape.
    #[wasm_bindgen(getter)]
    pub fn country(&self) -> String {
        self.country.clone()
    }
    /// `true` iff the holder cert carries the UA UNZR attribute in
    /// `subjectDirectoryAttributes` (pinned OID + DER shape).
    #[wasm_bindgen(getter)]
    pub fn has_unzr(&self) -> bool {
        self.has_unzr
    }
}

/// Inspect a `.p7s` without proving — used by `apps/web`'s adulthood
/// fail-fast pre-check (3b — Plan Task 7). Reports the holder cert's
/// country code (from the ETSI serialNumber prefix) and whether the
/// cert carries the UA UNZR attribute.
///
/// @param {Uint8Array} p7s_bytes - Raw PKCS#7/CMS `.p7s` DER bytes.
/// @returns {P7sInspectResult}
#[wasm_bindgen(skip_jsdoc)]
pub fn p7s_inspect(p7s_bytes: &[u8]) -> Result<P7sInspectResult, JsError> {
    let info = p7s::p7s_inspect(p7s_bytes)
        .map_err(|e| JsError::new(&format!("p7s_inspect: {e}")))?;
    Ok(P7sInspectResult {
        country: info.country,
        has_unzr: info.has_unzr,
    })
}

/// Current wasm linear-memory size in bytes. wasm memory only ever grows,
/// so reading this immediately after a prove yields that run's peak.
#[wasm_bindgen]
pub fn wasm_memory_bytes() -> f64 {
    (core::arch::wasm32::memory_size(0) as u64 * 65536) as f64
}
