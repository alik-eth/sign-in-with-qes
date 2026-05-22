//! KAT generator — subject serialNumber (stable_id) cross-validation.
//!
//! `stable_id` (the X.520 serialNumber, OID 2.5.4.5, of the signer
//! cert's subject DN) is the root of the person-level nullifier. A bug
//! in its extraction silently re-anchors every nullifier — so the
//! extraction is cross-validated against an **independent ASN.1
//! implementation**: OpenSSL's C parser, which shares no code with the
//! `cms` / `x509-cert` / `der` Rust crates the p7s parser is built on.
//!
//! This binary drives `openssl pkcs7 -print_certs` over each v14
//! fixture, picks the signer cert (the non-self-signed one — subject DN
//! != issuer DN), reads the serialNumber attribute OpenSSL parsed out
//! of its subject DN, and writes the result to
//! `fixtures/kat-subject-serial-v14.json`.
//!
//! The committed JSON is the static KAT; `tests/v14_subject_serial_kat.rs`
//! reads it and asserts the p7s Rust parser agrees. Only this
//! regeneration step needs `openssl` on PATH — the test itself does not.
//!
//! Regenerate:  `cargo run --release --bin gen_subject_serial_kat`

use std::path::{Path, PathBuf};
use std::process::Command;

/// v14 fixtures the KAT covers — every fixture `build_witness` accepts,
/// so `tests/v14_subject_serial_kat.rs` can read back the parser's
/// extracted offsets. Paths are relative to `crates/p7s/fixtures/`.
/// (The rejected variable-sn fixtures — under-min / non-etsi / over-max
/// — are deliberately excluded: `build_witness` rejects them, so there
/// is no parser extraction to cross-check.)
const FIXTURES: &[&str] = &[
    "testanchor-a-binding-v12.qkb.p7s",
    "testissuer-b-binding-v14.qkb.p7s",
    "variable-sn/vsn-08-min.qkb.p7s",
    "variable-sn/vsn-16-ua-regression.qkb.p7s",
    "variable-sn/vsn-22-interior.qkb.p7s",
    "variable-sn/vsn-36-max-minus-1.qkb.p7s",
    "variable-sn/vsn-37-max.qkb.p7s",
];

/// One independently-derived KAT vector.
struct Vector {
    fixture: String,
    signer_sn: String,
    issuer_sn: String,
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

/// Pull the X.520 `serialNumber` attribute value out of an OpenSSL DN
/// line, e.g. `O=Foo, CN=Bar, serialNumber=TINUA-1234567890`. It is the
/// last RDN in every fixture's DN, so everything after the final
/// `serialNumber=` is the value.
fn serial_number_of(dn: &str) -> Option<String> {
    dn.rsplit_once("serialNumber=")
        .map(|(_, v)| v.trim().to_string())
}

/// Drive `openssl pkcs7 -print_certs` over `fixture` and return
/// `(signer_subject_serialNumber, signer_issuer_serialNumber)`.
///
/// OpenSSL prints a `subject=` / `issuer=` line pair per embedded cert.
/// The signer (leaf) cert is the one that is NOT self-signed — its
/// subject DN differs from its issuer DN. The synthetic fixtures embed
/// exactly one self-signed root and one signer.
fn extract_via_openssl(fixture: &Path) -> Vector {
    let out = Command::new("openssl")
        .args(["pkcs7", "-inform", "DER", "-in"])
        .arg(fixture)
        .args(["-print_certs", "-noout"])
        .output()
        .unwrap_or_else(|e| {
            panic!(
                "failed to run `openssl` (is it on PATH? regeneration needs it): {e}"
            )
        });
    if !out.status.success() {
        panic!(
            "openssl pkcs7 failed for {}: {}",
            fixture.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let text = String::from_utf8(out.stdout).expect("openssl output is UTF-8");

    // Pair up consecutive `subject=` / `issuer=` lines, one pair per cert.
    let mut subject: Option<String> = None;
    let mut signer: Option<(String, String)> = None;
    for line in text.lines() {
        if let Some(s) = line.strip_prefix("subject=") {
            subject = Some(s.trim().to_string());
        } else if let Some(i) = line.strip_prefix("issuer=") {
            let subj = subject
                .take()
                .expect("openssl emitted an issuer= line before a subject= line");
            let issuer = i.trim().to_string();
            // Self-signed (root) → subject == issuer. Signer (leaf) → differ.
            if subj != issuer {
                assert!(
                    signer.is_none(),
                    "fixture {} has more than one non-self-signed cert",
                    fixture.display()
                );
                signer = Some((subj, issuer));
            }
        }
    }

    let (signer_subject, signer_issuer) = signer.unwrap_or_else(|| {
        panic!(
            "fixture {} has no signer cert (no non-self-signed cert found)",
            fixture.display()
        )
    });

    let signer_sn = serial_number_of(&signer_subject).unwrap_or_else(|| {
        panic!(
            "signer cert subject DN has no serialNumber attribute: {signer_subject}"
        )
    });
    let issuer_sn = serial_number_of(&signer_issuer).unwrap_or_else(|| {
        panic!("signer cert issuer DN has no serialNumber attribute: {signer_issuer}")
    });

    Vector {
        fixture: String::new(), // filled by caller (relative path)
        signer_sn,
        issuer_sn,
    }
}

fn main() {
    eprintln!("gen_subject_serial_kat: deriving v14 subject-serialNumber KAT via OpenSSL...");

    let openssl_version = {
        let v = Command::new("openssl")
            .arg("version")
            .output()
            .expect("run `openssl version`");
        String::from_utf8_lossy(&v.stdout).trim().to_string()
    };
    eprintln!("  oracle: {openssl_version}");

    let dir = fixtures_dir();
    let mut vectors: Vec<Vector> = Vec::with_capacity(FIXTURES.len());
    for rel in FIXTURES {
        let path = dir.join(rel);
        let mut v = extract_via_openssl(&path);
        v.fixture = (*rel).to_string();
        eprintln!(
            "  {rel}: signer serialNumber = {:?} ({} bytes), issuer = {:?}",
            v.signer_sn,
            v.signer_sn.len(),
            v.issuer_sn
        );
        vectors.push(v);
    }

    // Hand-format the JSON (this is a `src/bin` target — it cannot use
    // the `serde_json` dev-dependency). Every value is plain ASCII
    // PrintableString (`[A-Za-z0-9.-]` + space) — no JSON escaping
    // needed; assert that invariant rather than silently mis-encoding.
    let mut json = String::new();
    json.push_str("{\n");
    json.push_str(
        "  \"_comment\": \"v14 subject-serialNumber (stable_id) known-answer test. \
         The serialNumber values are extracted by OpenSSL — an ASN.1 implementation \
         independent of the cms/x509-cert/der Rust crates the p7s parser uses. \
         tests/v14_subject_serial_kat.rs cross-checks the p7s parser against these. \
         Regenerate with `cargo run --release --bin gen_subject_serial_kat`.\",\n",
    );
    json.push_str(&format!("  \"oracle\": \"{}\",\n", json_escape(&openssl_version)));
    json.push_str("  \"vectors\": [\n");
    for (idx, v) in vectors.iter().enumerate() {
        for s in [&v.fixture, &v.signer_sn, &v.issuer_sn] {
            assert!(
                s.bytes().all(|b| b.is_ascii_graphic() || b == b' ') && !s.contains('"') && !s.contains('\\'),
                "KAT value {s:?} is not plain ASCII — JSON hand-encoding would be unsafe"
            );
        }
        json.push_str("    {\n");
        json.push_str(&format!("      \"fixture\": \"{}\",\n", v.fixture));
        json.push_str(&format!(
            "      \"signer_subject_serial_number\": \"{}\",\n",
            v.signer_sn
        ));
        json.push_str(&format!(
            "      \"signer_subject_serial_number_len\": {},\n",
            v.signer_sn.len()
        ));
        json.push_str(&format!(
            "      \"issuer_subject_serial_number\": \"{}\"\n",
            v.issuer_sn
        ));
        json.push_str(if idx + 1 == vectors.len() {
            "    }\n"
        } else {
            "    },\n"
        });
    }
    json.push_str("  ]\n}\n");

    let out_path = dir.join("kat-subject-serial-v14.json");
    std::fs::write(&out_path, &json).expect("write KAT JSON");
    eprintln!(
        "  wrote {} ({} vectors)",
        out_path.display(),
        vectors.len()
    );
}

/// Minimal JSON string escaper — only `"` and `\` actually occur in
/// the one free-form field (`oracle`, the openssl version banner).
fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}
