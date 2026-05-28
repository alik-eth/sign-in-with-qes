//! Trusted-list + X.509 path validation — the v14 off-circuit anchor check.
//!
//! ## Why this exists (load-bearing security)
//!
//! The v14 redesign moved trusted-issuer validation OUT of the ZK circuit.
//! The circuit now only proves "the signer cert's ECDSA chain verifies
//! under `issuer_pk`" — it does NOT prove `issuer_pk` is a *trusted* EU
//! QTSP CA. A self-signed cert produces a perfectly valid ZK proof. The
//! ONLY thing standing between a self-signed cert and a session is this
//! module. If it is weak, the entire ZK layer is bypassed.
//!
//! ## Model
//!
//! The server holds a **trusted list**: a local store of EU QTSP CA
//! certificates, some designated trust *anchors* (roots). The proof
//! carries a single `issuer_pk` (the SEC1 key of the cert that directly
//! issued the signer). [`TrustedList::validate_issuer`]:
//!
//! 1. Finds the store cert whose public key == `issuer_pk`. None ⇒ reject.
//! 2. Path-builds from that cert up to a designated anchor — at each hop
//!    checking validity dates, CA basic-constraints, the KeyUsage
//!    `keyCertSign` bit and `pathLenConstraint`, and verifying the child's
//!    ECDSA signature under the parent's key.
//! 3. Rejects self-signed certs that are not designated anchors, expired
//!    certs, broken/incomplete chains, and unknown issuers.
//!
//! Certificates are also hardened at **parse time** — anything that is not
//! a P-256 / `ecdsa-with-SHA256` certificate, or whose outer
//! `signatureAlgorithm` disagrees with `tbsCertificate.signature`, is
//! refused before it can ever enter the store.
//!
//! Today the store is hand-curated (the embedded TestAnchorA root). The
//! `[u8] DER`-in / `TrustedList`-out shape is deliberately source-agnostic
//! so an EUTL/LOTL importer can replace the hand-curated set later without
//! touching the validation engine.

use anyhow::{anyhow, bail, Context};
use der::asn1::ObjectIdentifier;
use der::{Decode, Encode};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{DerSignature, VerifyingKey};
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};
use x509_cert::Certificate;

/// `id-ce-basicConstraints` (RFC 5280 §4.2.1.9).
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
/// `id-ce-keyUsage` (RFC 5280 §4.2.1.3).
const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
/// `id-ecPublicKey` — the only SubjectPublicKeyInfo algorithm accepted.
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
/// `prime256v1` / `secp256r1` — the only named curve accepted.
const OID_PRIME256V1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
/// `ecdsa-with-SHA256` — the only certificate signature algorithm accepted.
const OID_ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");

/// Maximum certificates in a path before we declare a loop.
const MAX_PATH_DEPTH: usize = 8;

/// The embedded, hand-curated dev trust anchor (TestAnchorA QTSP root).
static TESTANCHOR_A_ROOT_DER: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/trusted/testanchor-a-root.der"
));

/// UA QTSP "DIIA" intermediate (serial UA-43395033-2311), 2022-2027.
/// Issues end-user Diia QES on P-256 / ECDSA-SHA256. Anchored directly:
/// path validation terminates here rather than at the Ukrainian CCA root,
/// pending a separate CCA-root import.
static DIIA_QTSP_2311_DER: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/trusted/diia-qtsp-2311.der"
));

/// UA QTSP "DIIA" intermediate (serial UA-43395033-2503), 2025-2030.
/// Forward-compat anchor for Diia QES issued under the 2503 rotation.
static DIIA_QTSP_2503_DER: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/trusted/diia-qtsp-2503.der"
));

/// Why an `issuer_pk` failed validation. Logged server-side; the client
/// only ever sees a generic "issuer not trusted".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustError {
    /// No certificate in the trusted list has this public key.
    UnknownIssuer,
    /// A certificate on the path is outside its validity window.
    Expired(String),
    /// A certificate on the path is not a CA — basic-constraints `cA` is
    /// false, or a KeyUsage extension withholds `keyCertSign`.
    NotaCa(String),
    /// A CA's `pathLenConstraint` is shorter than the path beneath it.
    PathLenExceeded(String),
    /// The chain to an anchor is incomplete (no issuer cert in the store).
    BrokenChain(String),
    /// A child certificate's signature does not verify under its parent.
    BadSignature(String),
    /// A self-signed certificate that is not a designated trust anchor.
    SelfSignedNotAnchor(String),
    /// The path exceeded [`MAX_PATH_DEPTH`] (loop).
    DepthExceeded,
}

impl core::fmt::Display for TrustError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            TrustError::UnknownIssuer => write!(f, "issuer_pk not in trusted list"),
            TrustError::Expired(c) => write!(f, "certificate outside validity window: {c}"),
            TrustError::NotaCa(c) => write!(f, "certificate may not sign certificates: {c}"),
            TrustError::PathLenExceeded(c) => {
                write!(f, "pathLenConstraint exceeded at: {c}")
            }
            TrustError::BrokenChain(c) => write!(f, "incomplete chain above: {c}"),
            TrustError::BadSignature(c) => write!(f, "signature does not verify: {c}"),
            TrustError::SelfSignedNotAnchor(c) => {
                write!(f, "self-signed certificate is not a trust anchor: {c}")
            }
            TrustError::DepthExceeded => write!(f, "certification path too long (loop)"),
        }
    }
}

/// One parsed CA certificate in the trusted store.
struct TrustedCert {
    /// Human-readable label, for logs.
    label: String,
    /// DER of the `subject` Name — chain linkage / self-signed detection.
    subject_der: Vec<u8>,
    /// DER of the `issuer` Name.
    issuer_der: Vec<u8>,
    /// SEC1-uncompressed P-256 public key (`0x04 || X || Y`).
    public_key: [u8; 65],
    /// DER of the TBSCertificate — the message a parent's signature covers.
    tbs_der: Vec<u8>,
    /// The certificate's own signature (DER ECDSA-Sig).
    signature: Vec<u8>,
    /// `notBefore`, Unix seconds.
    not_before: i64,
    /// `notAfter`, Unix seconds.
    not_after: i64,
    /// basic-constraints `cA` boolean.
    is_ca: bool,
    /// basic-constraints `pathLenConstraint` — `Some(k)` permits at most
    /// `k` intermediate CA certs below this one; `None` is unconstrained.
    path_len_constraint: Option<u32>,
    /// KeyUsage `keyCertSign`: `None` ⇒ no KeyUsage extension (usage
    /// unrestricted); `Some(false)` ⇒ extension present, cert-signing
    /// forbidden; `Some(true)` ⇒ explicitly permitted.
    key_cert_sign: Option<bool>,
    /// `subject == issuer` (structurally self-issued).
    is_self_signed: bool,
    /// Operator-designated trust anchor — a path terminates here.
    is_anchor: bool,
}

/// A trusted list of EU QTSP CA certificates.
pub struct TrustedList {
    certs: Vec<TrustedCert>,
}

impl TrustedList {
    /// Build the default trusted list from the embedded, hand-curated set.
    ///
    /// Today: TestAnchorA (fixtures) + DIIA QTSP intermediates (real UA Diia
    /// end-user certs). An EUTL/LOTL importer would replace these with the
    /// full EU trusted list and anchor at the Ukrainian CCA root upstream.
    pub fn embedded_default() -> anyhow::Result<Self> {
        Self::from_ders(
            &[
                ("TestAnchorA QTSP Root", TESTANCHOR_A_ROOT_DER),
                ("DIIA QTSP (UA-43395033-2311)", DIIA_QTSP_2311_DER),
                ("DIIA QTSP (UA-43395033-2503)", DIIA_QTSP_2503_DER),
            ],
            &[],
        )
    }

    /// Build a trusted list from DER certificates.
    ///
    /// `anchors` are designated trust roots (a path terminates at one);
    /// `intermediates` are non-anchor CAs that a path may traverse.
    pub fn from_ders(
        anchors: &[(&str, &[u8])],
        intermediates: &[(&str, &[u8])],
    ) -> anyhow::Result<Self> {
        let mut certs = Vec::with_capacity(anchors.len() + intermediates.len());
        for (label, der) in anchors {
            certs.push(parse_cert(label, der, true).with_context(|| format!("anchor {label}"))?);
        }
        for (label, der) in intermediates {
            certs.push(
                parse_cert(label, der, false).with_context(|| format!("intermediate {label}"))?,
            );
        }
        if !certs.iter().any(|c| c.is_anchor) {
            bail!("trusted list has no trust anchors");
        }
        Ok(Self { certs })
    }

    /// Number of certificates in the store.
    pub fn len(&self) -> usize {
        self.certs.len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.certs.is_empty()
    }

    /// Validate that `issuer_pk` chains to a trusted EU QTSP anchor.
    ///
    /// `now` is the validation time (Unix seconds) — injected so expiry is
    /// testable. Returns `Ok(())` iff a valid path to a designated anchor
    /// exists; otherwise the specific [`TrustError`].
    pub fn validate_issuer(&self, issuer_pk: &[u8; 65], now: i64) -> Result<(), TrustError> {
        let mut current = self
            .find_by_key(issuer_pk)
            .ok_or(TrustError::UnknownIssuer)?;

        // `certs_below` is how many certificates have already been
        // traversed *below* `current` on the leaf→anchor walk — it is
        // exactly the loop index, since every non-terminating iteration
        // climbs exactly one hop. The end-entity (signer) cert sits one
        // step below the `issuer_pk` cert and is not in the store.
        for certs_below in 0u32..=MAX_PATH_DEPTH as u32 {
            // Validity window — applies to anchors too (reject expired roots).
            if now < current.not_before || now > current.not_after {
                return Err(TrustError::Expired(current.label.clone()));
            }
            // Every certificate on the path must be a CA permitted to sign
            // certificates: basic-constraints `cA` = TRUE, and — when a
            // KeyUsage extension is present — the `keyCertSign` bit asserted
            // (RFC 5280 §4.2.1.3).
            if !current.is_ca {
                return Err(TrustError::NotaCa(current.label.clone()));
            }
            if current.key_cert_sign == Some(false) {
                return Err(TrustError::NotaCa(format!(
                    "{} (KeyUsage present without keyCertSign)",
                    current.label
                )));
            }
            // basic-constraints `pathLenConstraint`: this CA permits at most
            // `k` intermediate CA certificates beneath it. We have already
            // traversed `certs_below` of them (RFC 5280 §4.2.1.9).
            if let Some(k) = current.path_len_constraint {
                if certs_below > k {
                    return Err(TrustError::PathLenExceeded(current.label.clone()));
                }
            }
            // A designated anchor terminates the path successfully.
            if current.is_anchor {
                return Ok(());
            }
            // A self-signed certificate that is NOT an anchor is a dead end:
            // an attacker's own root can never be its own trust anchor.
            if current.is_self_signed {
                return Err(TrustError::SelfSignedNotAnchor(current.label.clone()));
            }
            // Climb: find the parent whose subject == this cert's issuer.
            let parent = self
                .find_by_subject(&current.issuer_der)
                .ok_or_else(|| TrustError::BrokenChain(current.label.clone()))?;
            // The parent must actually have signed this certificate.
            verify_signature(&current.tbs_der, &current.signature, &parent.public_key)
                .map_err(|e| TrustError::BadSignature(format!("{}: {e}", current.label)))?;
            current = parent;
        }
        Err(TrustError::DepthExceeded)
    }

    fn find_by_key(&self, key: &[u8; 65]) -> Option<&TrustedCert> {
        self.certs.iter().find(|c| &c.public_key == key)
    }

    fn find_by_subject(&self, subject_der: &[u8]) -> Option<&TrustedCert> {
        self.certs
            .iter()
            .find(|c| c.subject_der.as_slice() == subject_der)
    }
}

/// Parse one DER certificate into a [`TrustedCert`].
fn parse_cert(label: &str, der: &[u8], is_anchor: bool) -> anyhow::Result<TrustedCert> {
    let cert = Certificate::from_der(der).context("decode X.509 certificate")?;

    // Parse-time hardening — a certificate that fails either check never
    // enters the store, so the path walker can assume P-256 / ECDSA-SHA256
    // throughout.
    check_ec_p256_spki(&cert).context("SubjectPublicKeyInfo")?;
    check_signature_algorithm(&cert).context("certificate signature algorithm")?;

    let tbs = &cert.tbs_certificate;

    let subject_der = tbs.subject.to_der().context("encode subject")?;
    let issuer_der = tbs.issuer.to_der().context("encode issuer")?;

    let spki = tbs.subject_public_key_info.subject_public_key.raw_bytes();
    let public_key: [u8; 65] = spki.try_into().map_err(|_| {
        anyhow!(
            "EC public key is not a 65-byte SEC1 point ({} bytes)",
            spki.len()
        )
    })?;
    if public_key[0] != 0x04 {
        bail!("EC public key is not an uncompressed SEC1 point");
    }

    let (is_ca, path_len_constraint) = basic_constraints(&cert);

    Ok(TrustedCert {
        label: label.to_string(),
        is_self_signed: subject_der == issuer_der,
        is_ca,
        path_len_constraint,
        key_cert_sign: key_usage_cert_sign(&cert),
        subject_der,
        issuer_der,
        public_key,
        tbs_der: tbs.to_der().context("encode TBSCertificate")?,
        signature: cert.signature.raw_bytes().to_vec(),
        not_before: time_to_unix(&tbs.validity.not_before),
        not_after: time_to_unix(&tbs.validity.not_after),
        is_anchor,
    })
}

/// Refuse a SubjectPublicKeyInfo that is not an uncompressed P-256 EC key.
///
/// The path walker's [`verify_signature`] pins ECDSA-P256 unconditionally,
/// but a non-EC key reaching the store at all is a sign of a malformed or
/// substituted certificate — fail closed.
fn check_ec_p256_spki(cert: &Certificate) -> anyhow::Result<()> {
    let alg = &cert.tbs_certificate.subject_public_key_info.algorithm;
    if alg.oid != OID_EC_PUBLIC_KEY {
        bail!(
            "SubjectPublicKeyInfo algorithm is {} — expected id-ecPublicKey",
            alg.oid
        );
    }
    let params = alg
        .parameters
        .as_ref()
        .ok_or_else(|| anyhow!("EC SubjectPublicKeyInfo carries no named-curve parameter"))?;
    let curve: ObjectIdentifier = params
        .decode_as()
        .map_err(|e| anyhow!("EC curve parameter is not an OID: {e}"))?;
    if curve != OID_PRIME256V1 {
        bail!("EC key uses curve {curve} — expected prime256v1 (P-256)");
    }
    Ok(())
}

/// Refuse a certificate whose signature algorithm is not `ecdsa-with-SHA256`,
/// or whose outer `signatureAlgorithm` disagrees with the inner
/// `tbsCertificate.signature` (RFC 5280 §4.1.1.2 — an algorithm-substitution
/// guard: the value covered by the signature must equal the value relied on).
fn check_signature_algorithm(cert: &Certificate) -> anyhow::Result<()> {
    let outer = &cert.signature_algorithm;
    let inner = &cert.tbs_certificate.signature;
    if outer != inner {
        bail!(
            "outer signatureAlgorithm ({}) disagrees with tbsCertificate.signature ({})",
            outer.oid,
            inner.oid
        );
    }
    if outer.oid != OID_ECDSA_WITH_SHA256 {
        bail!(
            "certificate signature algorithm is {} — expected ecdsa-with-SHA256",
            outer.oid
        );
    }
    Ok(())
}

/// Read basic-constraints `(cA, pathLenConstraint)`. An absent extension is
/// `(false, None)` — RFC 5280 treats it as "not a CA".
fn basic_constraints(cert: &Certificate) -> (bool, Option<u32>) {
    let Some(extensions) = &cert.tbs_certificate.extensions else {
        return (false, None);
    };
    for ext in extensions {
        if ext.extn_id == OID_BASIC_CONSTRAINTS {
            if let Ok(bc) = BasicConstraints::from_der(ext.extn_value.as_bytes()) {
                return (bc.ca, bc.path_len_constraint.map(u32::from));
            }
        }
    }
    (false, None)
}

/// Read the KeyUsage `keyCertSign` bit. `None` ⇒ no KeyUsage extension
/// (RFC 5280 leaves usage unrestricted); `Some(false)` ⇒ extension present
/// but the certificate is NOT permitted to sign certificates.
fn key_usage_cert_sign(cert: &Certificate) -> Option<bool> {
    let extensions = cert.tbs_certificate.extensions.as_ref()?;
    for ext in extensions {
        if ext.extn_id == OID_KEY_USAGE {
            if let Ok(ku) = KeyUsage::from_der(ext.extn_value.as_bytes()) {
                return Some(ku.0.contains(KeyUsages::KeyCertSign));
            }
        }
    }
    None
}

/// Convert an X.509 `Time` to Unix seconds.
fn time_to_unix(time: &x509_cert::time::Time) -> i64 {
    use x509_cert::time::Time;
    let duration = match time {
        Time::UtcTime(t) => t.to_unix_duration(),
        Time::GeneralTime(t) => t.to_unix_duration(),
    };
    duration.as_secs() as i64
}

/// Verify an ECDSA-P256 signature (`signature` is a DER ECDSA-Sig) over
/// `message` under the SEC1 `public_key`.
fn verify_signature(message: &[u8], signature: &[u8], public_key: &[u8; 65]) -> anyhow::Result<()> {
    let vk = VerifyingKey::from_sec1_bytes(public_key)
        .map_err(|e| anyhow!("bad SEC1 public key: {e}"))?;
    let sig =
        DerSignature::try_from(signature).map_err(|e| anyhow!("bad DER ECDSA signature: {e}"))?;
    vk.verify(message, &sig)
        .map_err(|_| anyhow!("ECDSA signature verification failed"))
}

/// Extract the SEC1-uncompressed P-256 public key from a DER X.509
/// certificate. Useful for inspecting certs and for tests.
pub fn cert_public_key(der: &[u8]) -> anyhow::Result<[u8; 65]> {
    Ok(parse_cert("(cert)", der, false)?.public_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The embedded TestAnchorA QTSP root.
    const A_ROOT: &[u8] = TESTANCHOR_A_ROOT_DER;
    /// The TestIssuerB QTSP root — a distinct, untrusted issuer.
    const B_ROOT: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/testissuer-b-root.der"
    ));
    /// Synthetic 2-level EC hierarchy (root → intermediate) for exercising
    /// the multi-hop path walker — the real QES fixtures are all depth-1.
    const SYNTH_ROOT: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/synth-root.der"
    ));
    const SYNTH_INTERMEDIATE: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/synth-intermediate.der"
    ));
    /// A self-signed RSA certificate — must never enter an EC-only store.
    const RSA_CERT: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/rsa-cert.der"
    ));

    /// 2030-01-01 — inside both fixtures' 2026..2046 validity window.
    const NOW_VALID: i64 = 1_893_456_000;
    /// 2050-01-01 — after both fixtures' `notAfter`.
    const NOW_EXPIRED: i64 = 2_524_608_000;

    /// Parse a fixture certificate into a [`TrustedCert`]. The rejection
    /// tests below take a real cert and mutate a single field, which both
    /// keeps the inputs realistic and isolates the branch under test.
    fn parsed(label: &str, der: &[u8], is_anchor: bool) -> TrustedCert {
        parse_cert(label, der, is_anchor).expect("parse fixture cert")
    }

    #[test]
    fn embedded_default_has_expected_anchors() {
        let list = TrustedList::embedded_default().unwrap();
        // TestAnchorA + DIIA QTSP 2311 + DIIA QTSP 2503 (per b93ef84).
        assert_eq!(list.len(), 3);
    }

    #[test]
    fn trusted_anchor_key_validates() {
        let list = TrustedList::embedded_default().unwrap();
        let a_key = cert_public_key(A_ROOT).unwrap();
        assert_eq!(list.validate_issuer(&a_key, NOW_VALID), Ok(()));
    }

    #[test]
    fn untrusted_issuer_is_rejected() {
        // Default list trusts TestAnchorA only — TestIssuerB's key is unknown.
        let list = TrustedList::embedded_default().unwrap();
        let b_key = cert_public_key(B_ROOT).unwrap();
        assert_eq!(
            list.validate_issuer(&b_key, NOW_VALID),
            Err(TrustError::UnknownIssuer)
        );
    }

    #[test]
    fn bogus_key_is_rejected() {
        let list = TrustedList::embedded_default().unwrap();
        assert_eq!(
            list.validate_issuer(&[0x04u8; 65], NOW_VALID),
            Err(TrustError::UnknownIssuer)
        );
    }

    #[test]
    fn expired_anchor_is_rejected() {
        let list = TrustedList::embedded_default().unwrap();
        let a_key = cert_public_key(A_ROOT).unwrap();
        assert!(matches!(
            list.validate_issuer(&a_key, NOW_EXPIRED),
            Err(TrustError::Expired(_))
        ));
    }

    #[test]
    fn from_ders_anchors_a_different_root() {
        // A list that trusts TestIssuerB instead flips the verdicts.
        let list = TrustedList::from_ders(&[("TestIssuerB Root", B_ROOT)], &[]).unwrap();
        let b_key = cert_public_key(B_ROOT).unwrap();
        let a_key = cert_public_key(A_ROOT).unwrap();
        assert_eq!(list.validate_issuer(&b_key, NOW_VALID), Ok(()));
        assert_eq!(
            list.validate_issuer(&a_key, NOW_VALID),
            Err(TrustError::UnknownIssuer)
        );
    }

    #[test]
    fn the_two_test_roots_have_distinct_keys() {
        assert_ne!(
            cert_public_key(A_ROOT).unwrap(),
            cert_public_key(B_ROOT).unwrap()
        );
    }

    #[test]
    fn from_ders_requires_an_anchor() {
        assert!(TrustedList::from_ders(&[], &[]).is_err());
    }

    #[test]
    fn two_level_path_validates_via_signature() {
        // The intermediate is NOT an anchor — validation must walk up to the
        // root and verify the intermediate's ECDSA signature under it.
        let list = TrustedList::from_ders(
            &[("Synth Root", SYNTH_ROOT)],
            &[("Synth Intermediate", SYNTH_INTERMEDIATE)],
        )
        .unwrap();
        let intermediate_key = cert_public_key(SYNTH_INTERMEDIATE).unwrap();
        assert_eq!(list.validate_issuer(&intermediate_key, NOW_VALID), Ok(()));
    }

    #[test]
    fn intermediate_without_its_root_is_broken_chain() {
        // The intermediate is present but its issuing root is absent — the
        // path cannot reach a trust anchor.
        let list = TrustedList::from_ders(
            &[("TestAnchorA Root", A_ROOT)],
            &[("Synth Intermediate", SYNTH_INTERMEDIATE)],
        )
        .unwrap();
        let intermediate_key = cert_public_key(SYNTH_INTERMEDIATE).unwrap();
        assert!(matches!(
            list.validate_issuer(&intermediate_key, NOW_VALID),
            Err(TrustError::BrokenChain(_))
        ));
    }

    // ─── R1: coverage for the remaining TrustError branches ──────────────

    #[test]
    fn bad_signature_is_rejected() {
        // A real intermediate whose TBS bytes have been tampered — its real
        // signature no longer verifies under the (real) parent root. This
        // is the branch that catches a forged or substituted certificate.
        let mut tampered = parsed("Synth Intermediate", SYNTH_INTERMEDIATE, false);
        tampered.tbs_der[24] ^= 0xFF;
        let key = tampered.public_key;
        let list = TrustedList {
            certs: vec![tampered, parsed("Synth Root", SYNTH_ROOT, true)],
        };
        assert!(matches!(
            list.validate_issuer(&key, NOW_VALID),
            Err(TrustError::BadSignature(_))
        ));
    }

    #[test]
    fn non_ca_certificate_is_rejected() {
        // A cert on the path with basic-constraints `cA` = FALSE must never
        // be accepted as an issuer — that is what basic-constraints is for.
        let mut leaf = parsed("Synth Intermediate", SYNTH_INTERMEDIATE, false);
        leaf.is_ca = false;
        let key = leaf.public_key;
        let list = TrustedList {
            certs: vec![leaf, parsed("Synth Root", SYNTH_ROOT, true)],
        };
        assert!(matches!(
            list.validate_issuer(&key, NOW_VALID),
            Err(TrustError::NotaCa(_))
        ));
    }

    #[test]
    fn self_signed_non_anchor_is_rejected() {
        // The synthetic root is self-signed. Placed in the store as a
        // NON-anchor intermediate, it must be rejected — an attacker's own
        // self-signed root can never bootstrap itself into trust.
        let list = TrustedList::from_ders(
            &[("TestAnchorA Root", A_ROOT)],
            &[("Synth Root (as non-anchor)", SYNTH_ROOT)],
        )
        .unwrap();
        let synth_root_key = cert_public_key(SYNTH_ROOT).unwrap();
        assert!(matches!(
            list.validate_issuer(&synth_root_key, NOW_VALID),
            Err(TrustError::SelfSignedNotAnchor(_))
        ));
    }

    #[test]
    fn certification_path_loop_is_rejected() {
        // Two non-self-signed certs that name each other as issuer form a
        // loop. Both reuse a real self-signed cert's (tbs, signature, key)
        // triple, so every hop's signature genuinely verifies — the ONLY
        // thing stopping an infinite climb is the depth guard.
        let real = parsed("Synth Root", SYNTH_ROOT, false);
        let link = |label: &str, subject: u8, issuer: u8| TrustedCert {
            label: label.to_string(),
            subject_der: vec![subject],
            issuer_der: vec![issuer],
            public_key: real.public_key,
            tbs_der: real.tbs_der.clone(),
            signature: real.signature.clone(),
            not_before: 0,
            not_after: i64::MAX,
            is_ca: true,
            path_len_constraint: None,
            key_cert_sign: None,
            is_self_signed: false,
            is_anchor: false,
        };
        let list = TrustedList {
            certs: vec![link("Loop A", 1, 2), link("Loop B", 2, 1)],
        };
        assert_eq!(
            list.validate_issuer(&real.public_key, NOW_VALID),
            Err(TrustError::DepthExceeded)
        );
    }

    // ─── R3: X.509 hardening ─────────────────────────────────────────────

    #[test]
    fn path_length_constraint_is_enforced() {
        // The root asserts pathLenConstraint = 0 — no intermediate CA may
        // sit between it and the end-entity. The synthetic intermediate
        // does, so the path must be rejected.
        let mut root = parsed("Synth Root", SYNTH_ROOT, true);
        root.path_len_constraint = Some(0);
        let intermediate = parsed("Synth Intermediate", SYNTH_INTERMEDIATE, false);
        let key = intermediate.public_key;
        let list = TrustedList {
            certs: vec![intermediate, root],
        };
        assert!(matches!(
            list.validate_issuer(&key, NOW_VALID),
            Err(TrustError::PathLenExceeded(_))
        ));
    }

    #[test]
    fn key_usage_without_cert_sign_is_rejected() {
        // A KeyUsage extension that does NOT assert keyCertSign forbids the
        // certificate from signing certificates — even with cA = TRUE.
        let mut root = parsed("Synth Root", SYNTH_ROOT, true);
        root.key_cert_sign = Some(false);
        let key = root.public_key;
        let list = TrustedList { certs: vec![root] };
        assert!(matches!(
            list.validate_issuer(&key, NOW_VALID),
            Err(TrustError::NotaCa(_))
        ));
    }

    #[test]
    fn key_usage_with_cert_sign_is_accepted() {
        // The QTSP roots carry KeyUsage WITH keyCertSign — `Some(true)` must
        // not be confused with the `Some(false)` rejection branch.
        let a = parsed("TestAnchorA Root", A_ROOT, true);
        assert_eq!(a.key_cert_sign, Some(true));
        // The synthetic fixtures carry no KeyUsage extension at all.
        assert_eq!(parsed("Synth Root", SYNTH_ROOT, true).key_cert_sign, None);
    }

    #[test]
    fn non_p256_certificate_is_refused_at_parse() {
        // An RSA certificate must never enter the trusted store — the path
        // walker assumes every certificate is ECDSA-P256.
        assert!(parse_cert("RSA Cert", RSA_CERT, true).is_err());
        assert!(TrustedList::from_ders(&[("RSA Cert", RSA_CERT)], &[]).is_err());
    }
}
