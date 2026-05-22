//! Deterministic v12 (Plan 1, 2026-04-27) TestAnchorA fixture builder.
//!
//! Builds a CAdES-BES-flavoured CMS SignedData document from scratch
//! using the `cms` and `x509-cert` crates. The cert chain is anchored
//! under the synthetic `TestAnchorA` root. Under the v14 off-circuit
//! trusted-list design there is no in-circuit anchor table: the host
//! parser extracts the issuer pubkey from the CMS `certificates` SET
//! and the circuit emits it as a public output.
//!
//! Output: `crates/p7s/fixtures/testanchor-a-binding-v12.qkb.p7s`.
//!
//! Pinned values:
//!   - holder_seed = [0x42; 32] (matches the demo-api test seed)
//!   - stable_id   = b"TINUA-1234567890" (16 bytes, DIIA RNOKPP shape)
//!   - context     = b"0x" (matches the existing demo-api `b"0x"` tests)
//!
//! All cryptographic material is derived deterministically; running the
//! generator twice produces byte-identical output (verifiable via
//! `--out` + `diff`).

use std::fs;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use der::asn1::UtcTime;
use x509_cert::time::Time;

use cms::builder::{SignedDataBuilder, SignerInfoBuilder};
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::ContentInfo;
use cms::signed_data::{EncapsulatedContentInfo, SignerIdentifier};
use const_oid::db::rfc5912;
use const_oid::ObjectIdentifier;
use der::asn1::{OctetString, SetOfVec};
use der::{Any, Decode, Encode, Tag};
use p256::ecdsa::{DerSignature, SigningKey};
use sha2::{Digest, Sha256};
use x509_cert::attr::AttributeTypeAndValue;
use x509_cert::builder::{Builder, CertificateBuilder, Profile};
use x509_cert::name::{Name, RdnSequence, RelativeDistinguishedName};
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfoOwned;
use x509_cert::time::Validity;

// ── Deterministic seeds — synthetic TestAnchorA issuer ────────────────
const ROOT_SEED: &[u8] = b"zk-eidas-test-anchor-A-root-v1";
const SIGNER_SEED_BASE: &[u8] = b"zk-eidas-test-anchor-A-signer-v1";

// Pinned holder seed — same value the demo-api `prove_p7s_via_api`
// helper uses, so the v12 e2e tests can derive enroll_commit on the
// fly without an extra fixture-keyfile.
const HOLDER_SEED: [u8; 32] = [0x42; 32];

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

fn main() {
    eprintln!("gen_v12_fixture: building TestAnchorA v12 binding fixture...");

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
    let root_validity = Validity {
        not_before,
        not_after,
    };
    let root_serial = SerialNumber::from(1u32);
    let root_builder = CertificateBuilder::new(
        Profile::Root,
        root_serial,
        root_validity,
        root_subject.clone(),
        root_pub_spki.clone(),
        &root_sk,
    )
    .expect("root cert builder");
    let root_cert = root_builder
        .build::<DerSignature>()
        .expect("root cert build");

    // ── Signer cert (chained to root) ────────────────────────────────
    let holder_subject = build_subject_name(
        "TestAnchorA Holder",
        std::str::from_utf8(STABLE_ID).unwrap(),
    );
    let signer_validity = root_validity.clone();
    let signer_serial = SerialNumber::from(2u32);
    let leaf_profile = Profile::Leaf {
        issuer: root_subject,
        enable_key_agreement: false,
        enable_key_encipherment: false,
        include_subject_key_identifier: false,
    };
    let signer_builder = CertificateBuilder::new(
        leaf_profile,
        signer_serial,
        signer_validity,
        holder_subject,
        signer_pub_spki,
        &root_sk, // signed by root
    )
    .expect("signer cert builder");
    let signer_cert = signer_builder
        .build::<DerSignature>()
        .expect("signer cert build");

    // ── Binding JSON with holder_seed_commit ──────────────────────────
    let enroll_commit = p7s::enroll_commit_v12(&HOLDER_SEED);
    // v15 (combined schema migration): the holder `pk` JSON field is
    // gone — the schema no longer carries the holder public key.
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

    // ── Encapsulated content + SignedData ────────────────────────────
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

    // No signing-time attribute (it would call SystemTime::now() and
    // break determinism). The builder's `finalize` adds messageDigest
    // + contentType automatically; that's enough to populate the
    // signedAttrs SET.
    let signer_info_builder =
        SignerInfoBuilder::new(&signer_sk, sid, digest_alg.clone(), &encap, None)
            .expect("signer info builder");

    let mut sd_builder = SignedDataBuilder::new(&encap);
    sd_builder
        .add_digest_algorithm(digest_alg)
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
        .add_certificate(CertificateChoices::Certificate(signer_cert.clone()))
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

    // ── Write to disk first (so we can inspect even if parse fails) ──
    let out_path = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from_str(env!("CARGO_MANIFEST_DIR"))
                .unwrap()
                .join("fixtures")
                .join("testanchor-a-binding-v12.qkb.p7s")
        });
    fs::write(&out_path, &p7s_der).expect("write fixture");
    eprintln!("  wrote {}", out_path.display());

    // ── Also emit the standalone root cert DER ───────────────────────
    // The v14 off-circuit trusted-list check (apps/api, Task #6) seeds
    // its trusted store with X.509 CA certs. The TestAnchorA root is
    // already embedded in the p7s `certificates` SET; emitting it as a
    // standalone DER here — from the SAME deterministic generator — keeps
    // the trusted-store seed and the fixture in lockstep (no drift).
    // Written next to the p7s output.
    let root_der = root_cert.to_der().expect("encode root cert DER");
    let root_der_path = out_path.with_file_name("testanchor-a-root.der");
    fs::write(&root_der_path, &root_der).expect("write root cert DER");
    eprintln!("  wrote {} ({} bytes)", root_der_path.display(), root_der.len());

    // ── Cross-check via the production parser ────────────────────────
    // Sanity-check that the produced fixture parses end-to-end. Any
    // parser error here means the generator drifted out of sync with
    // the parser's expected CMS / DN shape.
    eprintln!("  parsing back via build_witness...");
    match p7s::build_witness(&p7s_der, b"0x", HOLDER_SEED) {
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
}
