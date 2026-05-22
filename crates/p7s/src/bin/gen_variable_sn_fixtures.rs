//! Variable-length `serialNumber` fixture generator (p7s v13 / Task #37).
//!
//! Builds a matrix of synthetic CAdES-BES CMS SignedData fixtures that
//! differ only in the holder cert's X.520 `serialNumber` (OID 2.5.4.5)
//! length and content. Drives the v13 variable-length-serialNumber
//! circuit work — see
//! `docs/superpowers/specs/2026-05-21-variable-serialnumber-pan-eidas-design.md`.
//!
//! This is a parameterized sibling of `gen_v12_fixture.rs`: same
//! deterministic TestAnchorA root/signer seeds (every fixture chains
//! under the synthetic TestAnchorA issuer), same QKB binding JSON, same
//! CMS assembly — only the `serialNumber` varies. `x509-cert`'s
//! `CertificateBuilder` re-encodes every DER length header, so changing
//! the serialNumber length is just passing a different string.
//!
//! Output: `crates/p7s/fixtures/variable-sn/*.qkb.p7s`.
//!
//! ## Validation note
//!
//! Against the **v12** circuit/parser, only the 16-byte UA fixture is
//! accepted; every other length is rejected at `parser.rs`'s
//! `subject_sn_len != STABLE_ID_LEN` gate — that is *expected* until v13
//! lands. This generator therefore reports each fixture's `build_witness`
//! disposition without failing on the expected pre-v13 rejections; it
//! *does* hard-fail if the 16-byte regression fixture stops parsing.
//!
//! ## Usage
//!
//! ```bash
//! cargo run --release --bin gen_variable_sn_fixtures
//! ```

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use cms::builder::{SignedDataBuilder, SignerInfoBuilder};
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::ContentInfo;
use cms::signed_data::{EncapsulatedContentInfo, SignerIdentifier};
use const_oid::db::rfc5912;
use const_oid::ObjectIdentifier;
use der::asn1::{OctetString, SetOfVec, UtcTime};
use der::{Any, Decode, Encode, Tag};
use p256::ecdsa::{DerSignature, SigningKey};
use sha2::{Digest, Sha256};
use x509_cert::attr::AttributeTypeAndValue;
use x509_cert::builder::{Builder, CertificateBuilder, Profile};
use x509_cert::name::{Name, RdnSequence, RelativeDistinguishedName};
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfoOwned;
use x509_cert::time::{Time, Validity};

use p7s::DECLARATION_PHRASE;

// ── Deterministic seeds (match gen_v12_fixture.rs / ANCHORS[0]) ───────
const ROOT_SEED: &[u8] = b"zk-eidas-test-anchor-A-root-v1";
const SIGNER_SEED_BASE: &[u8] = b"zk-eidas-test-anchor-A-signer-v1";
const HOLDER_SEED: [u8; 32] = [0x42; 32];

const OID_SERIAL_NUMBER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.5");
const OID_ORG: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.10");
const OID_CN: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
const OID_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");

// ── Fixture matrix ───────────────────────────────────────────────────
//
// `serial` is the literal X.520 serialNumber value. Positive cases are
// ETSI EN 319 412-1 natural-person identifiers (`{3-char type}{2-char
// country}-{value}`); negative cases deliberately violate that shape.
// `v13_expect` documents the disposition the v13 circuit MUST produce —
// the v13 test phase asserts it; this generator only emits the inputs.

struct FixtureSpec {
    label: &'static str,
    serial: &'static str,
    v13_expect: &'static str,
}

const FIXTURES: &[FixtureSpec] = &[
    FixtureSpec {
        label: "vsn-07-under-min",
        serial: "TINPL-9", // 7 bytes — below kStableIdMinLen (8)
        v13_expect: "REJECT (length 7 < kStableIdMinLen 8)",
    },
    FixtureSpec {
        label: "vsn-08-min",
        serial: "TINPL-99", // 8 bytes — kStableIdMinLen
        v13_expect: "ACCEPT (min length)",
    },
    FixtureSpec {
        label: "vsn-16-ua-regression",
        serial: "TINUA-1234567890", // 16 bytes — the v12 UA RNOKPP shape
        v13_expect: "ACCEPT (UA regression; also valid pre-v13)",
    },
    FixtureSpec {
        label: "vsn-22-interior",
        serial: "TINIT-RSSMRA85T10A562S", // 22 bytes — Italian codice fiscale shape
        v13_expect: "ACCEPT (interior length)",
    },
    FixtureSpec {
        label: "vsn-36-max-minus-1",
        serial: "TINDE-000000000000000000000000000000", // 36 bytes
        v13_expect: "ACCEPT (kStableIdMaxLen - 1)",
    },
    FixtureSpec {
        label: "vsn-37-max",
        serial: "TINDE-0000000000000000000000000000000", // 37 bytes — kStableIdMaxLen
        v13_expect: "ACCEPT (max length)",
    },
    FixtureSpec {
        label: "vsn-38-over-max",
        serial: "TINDE-00000000000000000000000000000000", // 38 bytes
        v13_expect: "REJECT (length 38 > kStableIdMaxLen 37)",
    },
    FixtureSpec {
        label: "vsn-27-non-etsi",
        serial: "1.3.6.1.4.1.21528.2.2.3.136", // 27 bytes — proprietary OID, not ETSI
        v13_expect: "REJECT (fails ETSI [A-Z]{5}- prefix check)",
    },
];

// ── Deterministic key derivation ─────────────────────────────────────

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
    h.update(0u32.to_le_bytes());
    derive_key(h.finalize().into())
}

// ── Name construction ────────────────────────────────────────────────

fn build_subject_name(cn: &str, sn: &str) -> Name {
    let atv_org = AttributeTypeAndValue {
        oid: OID_ORG,
        value: Any::new(Tag::PrintableString, b"TestAnchorA QTSP".to_vec()).unwrap(),
    };
    let atv_cn = AttributeTypeAndValue {
        oid: OID_CN,
        value: Any::new(Tag::PrintableString, cn.as_bytes().to_vec()).unwrap(),
    };
    let atv_sn = AttributeTypeAndValue {
        oid: OID_SERIAL_NUMBER,
        value: Any::new(Tag::PrintableString, sn.as_bytes().to_vec()).unwrap(),
    };
    let rdn_org = RelativeDistinguishedName::from(SetOfVec::try_from(vec![atv_org]).unwrap());
    let rdn_cn = RelativeDistinguishedName::from(SetOfVec::try_from(vec![atv_cn]).unwrap());
    let rdn_sn = RelativeDistinguishedName::from(SetOfVec::try_from(vec![atv_sn]).unwrap());
    Name::from(RdnSequence(vec![rdn_org, rdn_cn, rdn_sn]))
}

fn build_issuer_name() -> Name {
    build_subject_name("TestAnchorA Root", "TQSA-00000000-01")
}

// ── Build one p7s for a given serialNumber ───────────────────────────

fn gen_one(serial: &str) -> Vec<u8> {
    let root_sk = derive_root_key();
    let signer_sk = derive_signer_key();

    let root_pub_spki = SubjectPublicKeyInfoOwned::from_key(*root_sk.verifying_key()).unwrap();
    let signer_pub_spki = SubjectPublicKeyInfoOwned::from_key(*signer_sk.verifying_key()).unwrap();

    // Pinned validity 2026-01-01 .. 2046-01-01 (determinism > clock-realism).
    let validity = Validity {
        not_before: Time::UtcTime(
            UtcTime::from_unix_duration(Duration::from_secs(1_767_225_600)).unwrap(),
        ),
        not_after: Time::UtcTime(
            UtcTime::from_unix_duration(Duration::from_secs(2_398_377_600)).unwrap(),
        ),
    };

    // Root cert (self-signed).
    let root_subject = build_issuer_name();
    let root_cert = CertificateBuilder::new(
        Profile::Root,
        SerialNumber::from(1u32),
        validity.clone(),
        root_subject.clone(),
        root_pub_spki,
        &root_sk,
    )
    .expect("root cert builder")
    .build::<DerSignature>()
    .expect("root cert build");

    // Signer (holder) cert — the parameterized serialNumber lives here.
    let holder_subject = build_subject_name("TestAnchorA Holder", serial);
    let signer_cert = CertificateBuilder::new(
        Profile::Leaf {
            issuer: root_subject,
            enable_key_agreement: false,
            enable_key_encipherment: false,
            include_subject_key_identifier: false,
        },
        SerialNumber::from(2u32),
        validity,
        holder_subject,
        signer_pub_spki,
        &root_sk,
    )
    .expect("signer cert builder")
    .build::<DerSignature>()
    .expect("signer cert build");

    // QKB binding JSON (independent of the serialNumber). v15 (combined
    // schema migration): the holder `pk` JSON field is gone.
    let enroll_commit = p7s::enroll_commit_v12(&HOLDER_SEED);
    let json_nonce: [u8; 32] = [0xAA; 32];
    let binding_json = format!(
        concat!(
            r#"{{"#,
            r#""nonce":"0x{nonce}","#,
            r#""context":"0x","#,
            r#""holder_seed_commit":"0x{hsc}","#,
            r#""declaration":"{decl}","#,
            r#""timestamp":1700000000"#,
            r#"}}"#,
        ),
        nonce = hex::encode(json_nonce),
        hsc = hex::encode(enroll_commit),
        decl = std::str::from_utf8(DECLARATION_PHRASE).expect("DECLARATION_PHRASE ASCII"),
    );
    let binding_bytes = binding_json.as_bytes();
    assert!(
        binding_bytes.len() <= 1015,
        "binding JSON exceeds MAX_SIGNED_CONTENT_RAW"
    );

    // Encapsulated content + SignedData.
    let econtent_octets = OctetString::new(binding_bytes).unwrap();
    let econtent_any = Any::from_der(&econtent_octets.to_der().unwrap()).unwrap();
    let encap = EncapsulatedContentInfo {
        econtent_type: OID_DATA,
        econtent: Some(econtent_any),
    };
    let sid = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: signer_cert.tbs_certificate.issuer.clone(),
        serial_number: signer_cert.tbs_certificate.serial_number.clone(),
    });
    let digest_alg = x509_cert::spki::AlgorithmIdentifierOwned {
        oid: rfc5912::ID_SHA_256,
        parameters: None,
    };
    let signer_info_builder =
        SignerInfoBuilder::new(&signer_sk, sid, digest_alg.clone(), &encap, None)
            .expect("signer info builder");

    let mut sd_builder = SignedDataBuilder::new(&encap);
    sd_builder
        .add_digest_algorithm(digest_alg)
        .expect("digest alg");
    // v14 (off-circuit trusted-list redesign): the `certificates` SET
    // carries BOTH the signer (leaf) cert and its issuer/root cert, so
    // the host parser can extract `issuer_pk` from the issuer cert's
    // SPKI. Selection is by identity (SignerInfo IssuerAndSerialNumber
    // for the signer; subject==issuer DN for the issuer), so DER
    // SET-OF ordering is irrelevant.
    sd_builder
        .add_certificate(CertificateChoices::Certificate(signer_cert))
        .expect("add signer cert");
    sd_builder
        .add_certificate(CertificateChoices::Certificate(root_cert))
        .expect("add issuer (root) cert");
    sd_builder
        .add_signer_info::<SigningKey, DerSignature>(signer_info_builder)
        .expect("add signer info");

    let content_info: ContentInfo = sd_builder.build().expect("signed data build");
    content_info.to_der().expect("encode ContentInfo")
}

fn main() {
    let out_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("variable-sn");
    fs::create_dir_all(&out_dir).expect("create variable-sn dir");

    eprintln!("gen_variable_sn_fixtures: {} fixtures\n", FIXTURES.len());
    let mut regression_ok = false;

    for spec in FIXTURES {
        let sn_len = spec.serial.len();
        let p7s = gen_one(spec.serial);
        let path = out_dir.join(format!("{}.qkb.p7s", spec.label));
        fs::write(&path, &p7s).expect("write fixture");

        // Report how the *current* (v12) parser dispositions it.
        let disposition = match p7s::build_witness(&p7s, b"0x", HOLDER_SEED) {
            Ok(_) => "build_witness: ACCEPT".to_string(),
            Err(e) => format!("build_witness: reject ({e})"),
        };

        eprintln!("{}", spec.label);
        eprintln!("  serial      : {:?}  ({} bytes)", spec.serial, sn_len);
        eprintln!("  p7s         : {} bytes -> {}", p7s.len(), path.display());
        eprintln!("  v13 expect  : {}", spec.v13_expect);
        eprintln!("  v12 parser  : {disposition}\n");

        if spec.label == "vsn-16-ua-regression" {
            regression_ok = disposition.starts_with("build_witness: ACCEPT");
        }
    }

    if !regression_ok {
        eprintln!(
            "FAIL: the 16-byte UA regression fixture no longer parses under \
             the v12 parser — the generator has drifted."
        );
        std::process::exit(1);
    }
    eprintln!("OK: 16-byte UA regression fixture still parses; all fixtures written.");
}
