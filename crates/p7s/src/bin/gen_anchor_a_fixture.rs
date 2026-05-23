//! Deterministic v12 (Plan 1, 2026-04-27) TestAnchorA fixture builder.
//!
//! Builds a CAdES-BES-flavoured CMS SignedData document from scratch
//! using the `cms` and `x509-cert` crates. The cert chain is anchored
//! under the synthetic `TestAnchorA` root. Under the v14 off-circuit
//! trusted-list design there is no in-circuit anchor table: the host
//! parser extracts the issuer pubkey from the CMS `certificates` SET
//! and the circuit emits it as a public output.
//!
//! Outputs (all written in one invocation, byte-deterministic):
//!   - `crates/p7s/fixtures/testanchor-a-binding.qkb.p7s` — v16/v17 base
//!   - `crates/p7s/fixtures/testanchor-a-root.der`        — root cert DER
//!   - `crates/p7s/fixtures/testanchor-unzr-adult.qkb.p7s` — 3b adult variant
//!   - `crates/p7s/fixtures/testanchor-unzr-minor.qkb.p7s` — 3b under-18 variant
//!
//! Pinned values:
//!   - stable_id = b"TINUA-1234567890" (16 bytes, DIIA RNOKPP shape)
//!   - context   = b"0x" (matches the existing demo-api `b"0x"` tests)
//!
//! 3b — UA UNZR addition (Plan 2026-05-23 Task 1):
//! The two UNZR variants additionally carry a `subjectDirectoryAttributes`
//! extension (OID `2.5.29.9`, non-critical) on the holder cert, containing
//! a single `Attribute { type = OID_UA_UNZR, values = SET OF { PrintableString } }`
//! where the value is `YYYYMMDD-XXXXC` (8-digit DOB, dash, 5 digits).
//!   - UA UNZR attribute OID: `1.2.804.2.1.1.1.11.1.4.5.1` (Ukrainian
//!     `1.2.804.2.1.1.1.11.1.4.*` natural-person attribute arc, slot `.5.1`
//!     pinned for UNZR — synthetic, no national-PKI clash since this arc
//!     is reserved for Ukrainian state attributes).
//!   - DER string type: `PrintableString` (tag `0x13`). The UNZR alphabet
//!     `[0-9-]` is well within PrintableString; matches the DN's other
//!     `PrintableString`-tagged attributes for byte-stable anchoring.
//!   - Adult fixture DOB: `19900115` (born 1990-01-15; 36 years old as of
//!     2026-05-23 — well over 18).
//!   - Under-18 fixture DOB: `20160523` (born 2016-05-23; exactly 10 years
//!     old as of 2026-05-23).
//!
//! All cryptographic material is derived deterministically; running the
//! generator twice produces byte-identical output (verifiable via
//! `diff` against the committed fixtures).

use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use der::asn1::UtcTime;
use x509_cert::time::Time;

use cms::builder::{SignedDataBuilder, SignerInfoBuilder};
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::ContentInfo;
use cms::signed_data::{EncapsulatedContentInfo, SignerIdentifier};
use const_oid::db::rfc5912;
use const_oid::{AssociatedOid, ObjectIdentifier};
use der::asn1::{OctetString, SetOfVec};
use der::{Any, Decode, Encode, EncodeValue, FixedTag, Length, Tag, Tagged, Writer};
use p256::ecdsa::{DerSignature, SigningKey};
use sha2::{Digest, Sha256};
use x509_cert::attr::{Attribute, AttributeTypeAndValue};
use x509_cert::builder::{Builder, CertificateBuilder, Profile};
use x509_cert::certificate::Certificate;
use x509_cert::ext::{AsExtension, Extension};
use x509_cert::name::{Name, RdnSequence, RelativeDistinguishedName};
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfoOwned;
use x509_cert::time::Validity;

// ── Deterministic seeds — synthetic TestAnchorA issuer ────────────────
const ROOT_SEED: &[u8] = b"zk-eidas-test-anchor-A-root-v1";
const SIGNER_SEED_BASE: &[u8] = b"zk-eidas-test-anchor-A-signer-v1";

// 16-byte DIIA RNOKPP-shaped stable_id pinned in the cert subject DN.
const STABLE_ID: &[u8; 16] = b"TINUA-1234567890";

// 473-byte declaration phrase. Imported from the crate's public const
// (which is the single source of truth, byte-mirrored against vendor
// `kDeclarationPhrase`). Pinned SHA-256 unit test lives next to the
// const definition.
use p7s::DECLARATION_PHRASE;

// OID 2.5.4.5 — id-at-serialNumber.
const OID_SERIAL_NUMBER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.5");
// OID 2.5.4.10 — id-at-organizationName.
const OID_ORG: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.10");
// OID 2.5.4.3 — id-at-commonName.
const OID_CN: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
// OID 1.2.840.113549.1.7.1 — id-data (CMS encapContentInfo type).
const OID_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");

// ── 3b — UA UNZR attribute OID + SDA extension OID (Plan Task 1) ──────
/// OID `2.5.29.9` — `id-ce-subjectDirectoryAttributes` (RFC 5280 §4.2.1.8).
pub const OID_SUBJECT_DIRECTORY_ATTRIBUTES: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.5.29.9");

/// OID `1.2.804.2.1.1.1.11.1.4.5.1` — UA UNZR attribute (pinned).
///
/// Lives under the Ukrainian state attribute arc `1.2.804.2.1.1.1.11.1.4.*`.
/// Slot `.5.1` is pinned for UNZR (Унікальний номер запису в Реєстрі —
/// unique record number in the Demographic Register). The value is a
/// `PrintableString` of shape `YYYYMMDD-XXXXC` whose leading 8 digits are
/// the holder's date of birth in `YYYYMMDD` form.
///
/// **SYNTHETIC-FIXTURE PIN — verify against real UA QES samples before
/// production.** The 2014 UA cert-format law (z0603-14) defines only
/// `…4.1.1` (RNOKPP/passport) and `…4.2.1` (EDRPOU) in this arc; the
/// UNZR was added by a post-2014 amendment that isn't authoritatively
/// surfaced in public docs. `.5.1` here is internally consistent between
/// this fixture and crypto-dev's circuit (the only thing 3b needs to
/// land), but the real-world UNZR attribute OID MUST be verified against
/// a genuine Ukrainian QES sample before this code path is enabled in
/// production — and the pin updated here + in the circuit's anchor table
/// if it differs. See plan `docs/superpowers/plans/2026-05-23-3b-…`.
pub const OID_UA_UNZR: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.804.2.1.1.1.11.1.4.5.1");

/// 3b adult fixture DOB — well over 18 as of 2026-05-23.
const UNZR_ADULT: &str = "19900115-12345";
/// 3b under-18 fixture DOB — exactly 10 years old as of 2026-05-23.
const UNZR_MINOR: &str = "20160523-67890";

// ── SubjectDirectoryAttributes wire shape (RFC 5280 §4.2.1.8) ─────────
//
// `x509-cert` 0.2's stock `ext::pkix::SubjectDirectoryAttributes`
// (`Vec<AttributeTypeAndValue>`) emits each attribute as a single-value
// `SEQUENCE { OID, value }`, NOT the standard `Attribute { type, SET OF
// value }`. Real UA QES certs use the proper SET-OF-value `Attribute`
// shape per RFC 5280, so we define our own newtype here to match.
//
//     SubjectDirectoryAttributes ::= SEQUENCE SIZE (1..MAX) OF Attribute
//     Attribute ::= SEQUENCE { type OBJECT IDENTIFIER, values SET OF ANY }
#[derive(Clone, Debug)]
struct SubjectDirAttrs(Vec<Attribute>);

impl EncodeValue for SubjectDirAttrs {
    fn value_len(&self) -> der::Result<Length> {
        self.0.value_len()
    }
    fn encode_value(&self, w: &mut impl Writer) -> der::Result<()> {
        self.0.encode_value(w)
    }
}

impl FixedTag for SubjectDirAttrs {
    const TAG: Tag = Tag::Sequence;
}

impl AssociatedOid for SubjectDirAttrs {
    const OID: ObjectIdentifier = OID_SUBJECT_DIRECTORY_ATTRIBUTES;
}

impl AsExtension for SubjectDirAttrs {
    fn critical(&self, _subject: &Name, _existing: &[Extension]) -> bool {
        false
    }
}

fn build_unzr_attribute(unzr: &str) -> Attribute {
    let value = Any::new(Tag::PrintableString, unzr.as_bytes().to_vec())
        .expect("PrintableString-valid UNZR");
    let values = SetOfVec::try_from(vec![value]).expect("non-empty SET OF AttributeValue");
    Attribute {
        oid: OID_UA_UNZR,
        values,
    }
}

fn derive_key(mut seed: [u8; 32]) -> SigningKey {
    loop {
        match SigningKey::from_bytes(&seed.into()) {
            Ok(sk) => return sk,
            Err(_) => seed = Sha256::digest(seed).into(),
        }
    }
}

fn derive_root_key() -> SigningKey {
    derive_key(Sha256::digest(ROOT_SEED).into())
}

fn derive_signer_key() -> SigningKey {
    let mut h = Sha256::new();
    h.update(SIGNER_SEED_BASE);
    h.update(0u32.to_le_bytes()); // signer_seed_nonce = 0 — pinned
    derive_key(h.finalize().into())
}

fn sec1_uncompressed(sk: &SigningKey) -> [u8; 65] {
    let pt = sk.verifying_key().to_encoded_point(false);
    pt.as_bytes()
        .try_into()
        .expect("SEC1 uncompressed P-256 is 65 bytes")
}

/// Build a Name that contains:
///   - O = "TestAnchorA QTSP"
///   - CN = <cn>
///   - serialNumber = <sn>  (PrintableString, 16 bytes for the holder)
fn build_subject_name(cn: &str, sn: &str) -> Name {
    let mut atv_org = AttributeTypeAndValue {
        oid: OID_ORG,
        value: Any::new(Tag::PrintableString, b"TestAnchorA QTSP".to_vec()).unwrap(),
    };
    let mut atv_cn = AttributeTypeAndValue {
        oid: OID_CN,
        value: Any::new(Tag::PrintableString, cn.as_bytes().to_vec()).unwrap(),
    };
    let mut atv_sn = AttributeTypeAndValue {
        oid: OID_SERIAL_NUMBER,
        value: Any::new(Tag::PrintableString, sn.as_bytes().to_vec()).unwrap(),
    };
    let _ = (&mut atv_org, &mut atv_cn, &mut atv_sn);

    // Each RDN is a SET OF AttributeTypeAndValue; we put each in its
    // own RDN for simplicity (matches the existing fixture's shape
    // where each attribute is its own RDN).
    let rdn_org = RelativeDistinguishedName::from(SetOfVec::try_from(vec![atv_org]).unwrap());
    let rdn_cn = RelativeDistinguishedName::from(SetOfVec::try_from(vec![atv_cn]).unwrap());
    let rdn_sn = RelativeDistinguishedName::from(SetOfVec::try_from(vec![atv_sn]).unwrap());

    Name::from(RdnSequence(vec![rdn_org, rdn_cn, rdn_sn]))
}

fn build_issuer_name() -> Name {
    // Root cert subject = root issuer = self. Reg-code marker
    // `TQSA-00000000-01` identifies the synthetic TestAnchorA issuer.
    build_subject_name("TestAnchorA Root", "TQSA-00000000-01")
}

/// Build the holder/leaf cert, optionally with a `subjectDirectoryAttributes`
/// extension carrying a single UA UNZR attribute (3b adult/minor variants).
fn build_holder_cert(
    root_subject: &Name,
    holder_subject: &Name,
    signer_pub_spki: &SubjectPublicKeyInfoOwned,
    root_sk: &SigningKey,
    validity: &Validity,
    serial: u32,
    unzr: Option<&str>,
) -> Certificate {
    let leaf_profile = Profile::Leaf {
        issuer: root_subject.clone(),
        enable_key_agreement: false,
        enable_key_encipherment: false,
        include_subject_key_identifier: false,
    };
    let mut builder = CertificateBuilder::new(
        leaf_profile,
        SerialNumber::from(serial),
        validity.clone(),
        holder_subject.clone(),
        signer_pub_spki.clone(),
        root_sk, // signed by root
    )
    .expect("signer cert builder");

    if let Some(unzr) = unzr {
        let sda = SubjectDirAttrs(vec![build_unzr_attribute(unzr)]);
        builder
            .add_extension(&sda)
            .expect("add subjectDirectoryAttributes");
    }

    builder.build::<DerSignature>().expect("signer cert build")
}

/// Wrap the holder cert + root cert + binding encap into a CMS SignedData,
/// write the DER to `out_path`, parse it back via `p7s::build_witness` to
/// sanity-check, and return the produced bytes.
fn emit_p7s_fixture(
    out_path: &Path,
    holder_cert: &Certificate,
    root_cert: &Certificate,
    signer_sk: &SigningKey,
    encap: &EncapsulatedContentInfo,
    digest_alg: &x509_cert::spki::AlgorithmIdentifierOwned,
) -> Vec<u8> {
    let sid = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: holder_cert.tbs_certificate.issuer.clone(),
        serial_number: holder_cert.tbs_certificate.serial_number.clone(),
    });

    let signer_info_builder =
        SignerInfoBuilder::new(signer_sk, sid, digest_alg.clone(), encap, None)
            .expect("signer info builder");

    let mut sd_builder = SignedDataBuilder::new(encap);
    sd_builder
        .add_digest_algorithm(digest_alg.clone())
        .expect("digest alg");
    // v14 (off-circuit trusted-list redesign): the `certificates` SET
    // carries BOTH the signer (leaf) cert AND its issuer/root cert —
    // matching real CAdES p7s files, which embed the chain. The host
    // parser (`select_signer_and_issuer_pk`) selects the signer via the
    // SignerInfo's IssuerAndSerialNumber, then finds the issuer cert as
    // the one whose subject DN equals the signer's issuer DN and reads
    // `issuer_pk` off its SPKI. Selection is by identity, not position,
    // so DER SET-OF ordering (which sorts root before signer) is
    // irrelevant. `SetOfVec` sorts on encode → output stays
    // byte-deterministic regardless of insertion order.
    sd_builder
        .add_certificate(CertificateChoices::Certificate(holder_cert.clone()))
        .expect("add signer cert");
    sd_builder
        .add_certificate(CertificateChoices::Certificate(root_cert.clone()))
        .expect("add issuer (root) cert");
    sd_builder
        .add_signer_info::<SigningKey, DerSignature>(signer_info_builder)
        .expect("add signer info");

    let content_info: ContentInfo = sd_builder.build().expect("signed data build");
    let p7s_der = content_info.to_der().expect("encode ContentInfo");

    eprintln!("  p7s output: {} bytes", p7s_der.len());

    fs::write(out_path, &p7s_der).expect("write fixture");
    eprintln!("  wrote {}", out_path.display());

    eprintln!("  parsing back via build_witness...");
    match p7s::build_witness(&p7s_der, b"0x") {
        Ok(witness) => {
            eprintln!(
                "  parser ok: signed_content_len={}, cert_tbs_len={}, signed_attrs_len={}",
                witness.offsets.signed_content_len,
                witness.offsets.cert_tbs_len,
                witness.offsets.signed_attrs_len,
            );
        }
        Err(e) => {
            eprintln!("  parser REJECTED: {e}");
            std::process::exit(1);
        }
    }

    p7s_der
}

/// Locate the UA UNZR value inside a freshly-emitted p7s, asserting:
///   - the holder cert carries a `subjectDirectoryAttributes` extension,
///   - that extension contains an `Attribute` with `oid = OID_UA_UNZR`,
///   - the attribute value is a `PrintableString`,
///   - the value's first 8 ASCII chars equal `expected_dob`.
///
/// Panics on any failure — this is a generator-side sanity check.
fn assert_unzr_in_p7s(p7s_der: &[u8], expected_dob: &str) {
    let ci = ContentInfo::from_der(p7s_der).expect("decode ContentInfo");
    let sd_any = ci.content;
    let sd = sd_any
        .decode_as::<cms::signed_data::SignedData>()
        .expect("decode SignedData");

    // The holder cert is the one whose subject DN's serialNumber matches
    // STABLE_ID — distinguishes it from the root in the certificates SET.
    let certs = sd.certificates.as_ref().expect("certificates SET present");
    let holder = certs
        .0
        .iter()
        .find_map(|c| match c {
            CertificateChoices::Certificate(cert) => {
                let dn = cert.tbs_certificate.subject.to_string();
                if dn.contains(std::str::from_utf8(STABLE_ID).unwrap()) {
                    Some(cert)
                } else {
                    None
                }
            }
            _ => None,
        })
        .expect("holder cert with STABLE_ID present");

    let exts = holder
        .tbs_certificate
        .extensions
        .as_ref()
        .expect("holder cert has extensions");
    let sda_ext = exts
        .iter()
        .find(|e| e.extn_id == OID_SUBJECT_DIRECTORY_ATTRIBUTES)
        .expect("SDA extension present");
    let inner = sda_ext.extn_value.as_bytes();
    // SDA inner DER = SEQUENCE OF Attribute.
    let attrs: Vec<Attribute> =
        Vec::<Attribute>::from_der(inner).expect("decode SDA SEQUENCE OF Attribute");
    let unzr_attr = attrs
        .iter()
        .find(|a| a.oid == OID_UA_UNZR)
        .expect("UA UNZR attribute present");
    let value_any = unzr_attr
        .values
        .iter()
        .next()
        .expect("UA UNZR value present");
    assert_eq!(
        value_any.tag(),
        Tag::PrintableString,
        "UA UNZR value must be PrintableString (tag 0x13)"
    );
    let bytes = value_any.value();
    let s = std::str::from_utf8(bytes).expect("UNZR is ASCII");
    assert!(
        s.len() >= 8,
        "UNZR must be at least 8 chars (YYYYMMDD prefix), got {:?}",
        s
    );
    assert_eq!(
        &s[..8],
        expected_dob,
        "UNZR DOB prefix mismatch (expected {expected_dob}, got {s})"
    );
    eprintln!("  UNZR ok: {s} (DOB prefix = {expected_dob})");
}

fn main() {
    eprintln!("gen_anchor_a_fixture: building TestAnchorA fixtures (v16 base + 3b UNZR variants)...");

    // ── Keys (deterministic) ──────────────────────────────────────────
    let root_sk = derive_root_key();
    let signer_sk = derive_signer_key();
    eprintln!(
        "  root pk (SEC1 hex): {}",
        hex::encode(sec1_uncompressed(&root_sk))
    );

    // SPKI for each pubkey — produced via the spki trait.
    let root_pub_spki = SubjectPublicKeyInfoOwned::from_key(*root_sk.verifying_key()).unwrap();
    let signer_pub_spki =
        SubjectPublicKeyInfoOwned::from_key(*signer_sk.verifying_key()).unwrap();

    // ── Root cert (self-signed) ──────────────────────────────────────
    let root_subject = build_issuer_name();
    // Pinned validity 2026-01-01T00:00:00Z .. 2046-01-01T00:00:00Z.
    // Determinism > clock-realism for a synthetic test fixture.
    let not_before = Time::UtcTime(
        UtcTime::from_unix_duration(Duration::from_secs(1_767_225_600)).expect("not_before"),
    );
    let not_after = Time::UtcTime(
        UtcTime::from_unix_duration(Duration::from_secs(2_398_377_600)).expect("not_after"),
    );
    let validity = Validity {
        not_before,
        not_after,
    };
    let root_serial = SerialNumber::from(1u32);
    let root_builder = CertificateBuilder::new(
        Profile::Root,
        root_serial,
        validity.clone(),
        root_subject.clone(),
        root_pub_spki.clone(),
        &root_sk,
    )
    .expect("root cert builder");
    let root_cert = root_builder
        .build::<DerSignature>()
        .expect("root cert build");

    // ── Holder DN — shared across all 3 fixtures ─────────────────────
    let holder_subject = build_subject_name(
        "TestAnchorA Holder",
        std::str::from_utf8(STABLE_ID).unwrap(),
    );

    // ── Binding JSON ──────────────────────────────────────────────────
    // v15 (combined schema migration): the holder `pk` JSON field is
    // gone. v16 (remove the passkey): the `holder_seed_commit` field is
    // gone too — the binding JSON now has exactly 4 fields.
    let json_nonce: [u8; 32] = [0xAA; 32];

    let binding_json = format!(
        concat!(
            r#"{{"#,
            r#""nonce":"0x{nonce}","#,
            r#""context":"0x","#,
            r#""declaration":"{decl}","#,
            r#""timestamp":1700000000"#,
            r#"}}"#,
        ),
        nonce = hex::encode(json_nonce),
        // 473-byte declaration phrase, byte-identical to vendor
        // `kDeclarationPhrase`. Required by invariant 10's
        // `breq.assert_eq(decl_window, kDeclarationPhrase, 473)`.
        decl = std::str::from_utf8(DECLARATION_PHRASE).expect("DECLARATION_PHRASE must be ASCII"),
    );
    let binding_bytes = binding_json.as_bytes();

    eprintln!(
        "  binding JSON: {} bytes (max signed_content_raw = 1015)",
        binding_bytes.len()
    );
    assert!(
        binding_bytes.len() <= 1015,
        "binding JSON exceeds MAX_SIGNED_CONTENT_RAW"
    );

    // ── Encapsulated content (shared across all 3 fixtures) ──────────
    let econtent_octets = OctetString::new(binding_bytes).unwrap();
    let econtent_any = Any::from_der(&econtent_octets.to_der().unwrap()).unwrap();
    let encap = EncapsulatedContentInfo {
        econtent_type: OID_DATA,
        econtent: Some(econtent_any),
    };

    let digest_alg = x509_cert::spki::AlgorithmIdentifierOwned {
        oid: rfc5912::ID_SHA_256,
        parameters: None,
    };

    // ── Resolve output directory ─────────────────────────────────────
    // CLI arg (if given) overrides the v16 fixture path; the UNZR
    // fixtures + root.der are always emitted alongside it (same dir).
    let v16_out_path = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from_str(env!("CARGO_MANIFEST_DIR"))
                .unwrap()
                .join("fixtures")
                .join("testanchor-a-binding.qkb.p7s")
        });
    let out_dir = v16_out_path
        .parent()
        .expect("v16 out path has a parent dir")
        .to_path_buf();

    // ── Fixture 1: v16/v17 base (no SDA, signer serial = 2) ──────────
    eprintln!("\n[1/3] v16 base — {}", v16_out_path.display());
    let v16_holder = build_holder_cert(
        &root_subject,
        &holder_subject,
        &signer_pub_spki,
        &root_sk,
        &validity,
        2u32,
        None,
    );
    let _ = emit_p7s_fixture(
        &v16_out_path,
        &v16_holder,
        &root_cert,
        &signer_sk,
        &encap,
        &digest_alg,
    );

    // ── Standalone root cert DER (used by apps/api trusted-store seed) ─
    let root_der = root_cert.to_der().expect("encode root cert DER");
    let root_der_path = v16_out_path.with_file_name("testanchor-a-root.der");
    fs::write(&root_der_path, &root_der).expect("write root cert DER");
    eprintln!(
        "  wrote {} ({} bytes)",
        root_der_path.display(),
        root_der.len()
    );

    // ── Fixture 2: 3b adult UNZR (signer serial = 3) ─────────────────
    let adult_out = out_dir.join("testanchor-unzr-adult.qkb.p7s");
    eprintln!("\n[2/3] 3b adult — {} (UNZR={UNZR_ADULT})", adult_out.display());
    let adult_holder = build_holder_cert(
        &root_subject,
        &holder_subject,
        &signer_pub_spki,
        &root_sk,
        &validity,
        3u32,
        Some(UNZR_ADULT),
    );
    let adult_p7s = emit_p7s_fixture(
        &adult_out,
        &adult_holder,
        &root_cert,
        &signer_sk,
        &encap,
        &digest_alg,
    );
    assert_unzr_in_p7s(&adult_p7s, "19900115");

    // ── Fixture 3: 3b under-18 UNZR (signer serial = 4) ──────────────
    let minor_out = out_dir.join("testanchor-unzr-minor.qkb.p7s");
    eprintln!("\n[3/3] 3b minor — {} (UNZR={UNZR_MINOR})", minor_out.display());
    let minor_holder = build_holder_cert(
        &root_subject,
        &holder_subject,
        &signer_pub_spki,
        &root_sk,
        &validity,
        4u32,
        Some(UNZR_MINOR),
    );
    let minor_p7s = emit_p7s_fixture(
        &minor_out,
        &minor_holder,
        &root_cert,
        &signer_sk,
        &encap,
        &digest_alg,
    );
    assert_unzr_in_p7s(&minor_p7s, "20160523");

    eprintln!("\nall fixtures written.");
}
