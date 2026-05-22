//! KAT: the TestAnchorA fixture's binding JSON declaration field is exactly the
//! 473-byte phrase enforced by vendor invariant 10 (`kDeclarationPhrase`
//! in `vendor/longfellow-zk/lib/circuits/p7s/sub/declaration_whitelist.cc`).
//!
//! Catches fixture drift before a full prove (which surfaces the
//! mismatch as an opaque `eval_quad assert-zero` failure deep in the
//! sumcheck layers). The parser-extracted `decl_offset` is asserted
//! against the canonical phrase byte-for-byte; the SHA-256 pin lives
//! next to the const itself in `crates/p7s/src/lib.rs`.

use p7s::{build_witness, DECLARATION_PHRASE};

const FIXTURE: &[u8] =
    include_bytes!("../fixtures/testanchor-a-binding.qkb.p7s");

#[test]
fn fixture_declaration_phrase_matches_canonical() {
    let witness = build_witness(FIXTURE, b"0x")
        .expect("build_witness must accept the fixture");
    let off = &witness.offsets;
    assert_eq!(
        off.json_declaration_len,
        DECLARATION_PHRASE.len(),
        "json_declaration_len must equal DECLARATION_PHRASE length",
    );
    let start = off.json_declaration_start;
    let end = start + off.json_declaration_len;
    let extracted = &witness.p7s_bytes[start..end];
    assert_eq!(
        extracted,
        DECLARATION_PHRASE.as_slice(),
        "fixture's signed_content[decl_offset..+473] must equal DECLARATION_PHRASE byte-for-byte",
    );
}
