//! 3b — Plan Task 1 acceptance test: UA UNZR fixtures parse cleanly and
//! carry a `subjectDirectoryAttributes` extension with a UA UNZR attribute
//! whose first 8 ASCII chars are the expected `YYYYMMDD` DOB.
//!
//! This test pins the **contract** Task 1 hands off to crypto-dev (Task 2):
//!   - SDA extension OID `2.5.29.9` (DER: `06 03 55 1D 09`)
//!   - UA UNZR attribute OID `1.2.804.2.1.1.1.11.1.4.5.1`
//!     (DER: `06 0C 2A 86 24 02 01 01 01 0B 01 04 05 01`)
//!   - Value DER string type: `PrintableString` (tag `0x13`)
//!   - Value length: 14 bytes (`YYYYMMDD-XXXXC`)
//!   - First 8 bytes = ASCII `YYYYMMDD`
//!
//! The two new fixtures are inert wrt all existing p7s tests (no schema
//! change in the witness blob until Task 3). Drift here = crypto-dev's
//! circuit no longer anchors on the same OID bytes the host produces.

use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::SignedData;
use der::{Decode, Encode, Tag, Tagged};
use x509_cert::attr::Attribute;

const ADULT_FIXTURE: &[u8] = include_bytes!("../fixtures/testanchor-unzr-adult.qkb.p7s");
const MINOR_FIXTURE: &[u8] = include_bytes!("../fixtures/testanchor-unzr-minor.qkb.p7s");

const HOLDER_DN_MARKER: &str = "TINUA-1234567890";

/// OID `2.5.29.9` — `id-ce-subjectDirectoryAttributes` (RFC 5280 §4.2.1.8).
const SDA_OID_DER: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x09];

/// OID `1.2.804.2.1.1.1.11.1.4.5.1` — UA UNZR attribute.
/// DER: `06 0C 2A 86 24 02 01 01 01 0B 01 04 05 01`.
const UA_UNZR_OID_DER: &[u8] = &[
    0x06, 0x0c, 0x2a, 0x86, 0x24, 0x02, 0x01, 0x01, 0x01, 0x0b, 0x01, 0x04, 0x05, 0x01,
];

fn holder_cert_tbs_der(p7s_der: &[u8]) -> Vec<u8> {
    let ci = ContentInfo::from_der(p7s_der).expect("decode ContentInfo");
    let sd: SignedData = ci.content.decode_as().expect("decode SignedData");
    let certs = sd.certificates.expect("certificates SET present");
    for c in certs.0.iter() {
        if let CertificateChoices::Certificate(cert) = c {
            let dn = cert.tbs_certificate.subject.to_string();
            if dn.contains(HOLDER_DN_MARKER) {
                return cert.tbs_certificate.to_der().expect("encode TBS");
            }
        }
    }
    panic!("holder cert with DN containing {HOLDER_DN_MARKER:?} not present");
}

fn unzr_value(p7s_der: &[u8]) -> String {
    let ci = ContentInfo::from_der(p7s_der).expect("decode ContentInfo");
    let sd: SignedData = ci.content.decode_as().expect("decode SignedData");
    let certs = sd.certificates.expect("certificates SET present");
    for c in certs.0.iter() {
        let CertificateChoices::Certificate(cert) = c else {
            continue;
        };
        let dn = cert.tbs_certificate.subject.to_string();
        if !dn.contains(HOLDER_DN_MARKER) {
            continue;
        }
        let exts = cert
            .tbs_certificate
            .extensions
            .as_ref()
            .expect("holder cert has extensions");
        for e in exts {
            if e.extn_id.as_bytes() != [0x55, 0x1d, 0x09] {
                continue;
            }
            // extn_value is an OCTET STRING wrapping SEQUENCE OF Attribute.
            let inner = e.extn_value.as_bytes();
            let attrs: Vec<Attribute> =
                Vec::<Attribute>::from_der(inner).expect("SDA SEQUENCE OF Attribute");
            for a in &attrs {
                if a.oid.to_string() == "1.2.804.2.1.1.1.11.1.4.5.1" {
                    let value_any = a.values.iter().next().expect("UNZR value present");
                    assert_eq!(
                        value_any.tag(),
                        Tag::PrintableString,
                        "UA UNZR value must be PrintableString"
                    );
                    return std::str::from_utf8(value_any.value())
                        .expect("UNZR is ASCII")
                        .to_owned();
                }
            }
        }
    }
    panic!("UA UNZR attribute not found in holder cert");
}

#[test]
fn adult_fixture_parses_via_build_witness() {
    // build_witness must accept the new fixture (parser must not regress
    // on the added subjectDirectoryAttributes extension).
    p7s::build_witness(ADULT_FIXTURE, b"0x").expect("build_witness on adult fixture");
}

#[test]
fn minor_fixture_parses_via_build_witness() {
    p7s::build_witness(MINOR_FIXTURE, b"0x").expect("build_witness on minor fixture");
}

#[test]
fn adult_fixture_unzr_dob_is_19900115() {
    let unzr = unzr_value(ADULT_FIXTURE);
    assert_eq!(unzr.len(), 14, "UNZR length: YYYYMMDD-XXXXC = 14 chars");
    assert_eq!(
        &unzr[..8],
        "19900115",
        "adult fixture DOB prefix must be 19900115"
    );
}

#[test]
fn minor_fixture_unzr_dob_is_20160523() {
    let unzr = unzr_value(MINOR_FIXTURE);
    assert_eq!(unzr.len(), 14, "UNZR length: YYYYMMDD-XXXXC = 14 chars");
    assert_eq!(
        &unzr[..8],
        "20160523",
        "minor fixture DOB prefix must be ~10 years before 2026-05-23"
    );
}

#[test]
fn sda_oid_der_bytes_appear_once_in_each_cert_tbs() {
    // The exact 5 bytes that locate the SDA extension in cert_tbs.
    // Crypto-dev's circuit must anchor on these bytes (and on the UA
    // UNZR OID below) to locate the UNZR value.
    for (name, fix) in [("adult", ADULT_FIXTURE), ("minor", MINOR_FIXTURE)] {
        let tbs = holder_cert_tbs_der(fix);
        let count = tbs.windows(SDA_OID_DER.len()).filter(|w| *w == SDA_OID_DER).count();
        assert_eq!(
            count, 1,
            "{name}: SDA OID DER bytes must appear exactly once in cert_tbs"
        );
    }
}

#[test]
fn ua_unzr_oid_der_bytes_appear_once_in_each_cert_tbs() {
    for (name, fix) in [("adult", ADULT_FIXTURE), ("minor", MINOR_FIXTURE)] {
        let tbs = holder_cert_tbs_der(fix);
        let count = tbs
            .windows(UA_UNZR_OID_DER.len())
            .filter(|w| *w == UA_UNZR_OID_DER)
            .count();
        assert_eq!(
            count, 1,
            "{name}: UA UNZR OID DER bytes must appear exactly once in cert_tbs"
        );
    }
}

#[test]
fn unzr_value_lies_at_known_offset_after_ua_unzr_oid() {
    // The DER bytes immediately following the UA UNZR OID inside cert_tbs:
    //   SET (0x31)  len=0x10 (16)         — SET OF AttributeValue
    //   PrintableString (0x13) len=0x0E (14)  — the 14-byte UNZR
    //
    // So `unzr_offset_in_tbs` (the offset the host writes for the circuit)
    // = (offset of UA UNZR OID) + 14 (OID DER length) + 4 (SET tag+len +
    //   PrintableString tag+len).
    //
    // The circuit can locate the UNZR value as exactly 14 ASCII bytes
    // starting at this offset, by anchoring on the UA UNZR OID DER.
    for (name, fix, expected_dob) in [
        ("adult", ADULT_FIXTURE, "19900115"),
        ("minor", MINOR_FIXTURE, "20160523"),
    ] {
        let tbs = holder_cert_tbs_der(fix);
        let pos = tbs
            .windows(UA_UNZR_OID_DER.len())
            .position(|w| w == UA_UNZR_OID_DER)
            .expect("UA UNZR OID present");
        let after_oid = pos + UA_UNZR_OID_DER.len();
        assert_eq!(
            &tbs[after_oid..after_oid + 4],
            &[0x31, 0x10, 0x13, 0x0e],
            "{name}: SET(0x31) len(16) + PrintableString(0x13) len(14) must follow the UA UNZR OID"
        );
        let value_offset = after_oid + 4;
        let value = &tbs[value_offset..value_offset + 14];
        assert_eq!(
            value.len(),
            14,
            "{name}: UNZR value must be 14 bytes (YYYYMMDD-XXXXC)"
        );
        assert_eq!(
            &value[..8],
            expected_dob.as_bytes(),
            "{name}: UNZR DOB prefix mismatch"
        );
    }
}
