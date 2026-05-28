//! Compile-time bounds and length constants mirroring
//! `vendor/longfellow-zk/lib/circuits/p7s/p7s_circuit.h` and
//! `p7s_hash.h`. These are the dimensions the C++ side baked into the
//! pre-compiled p7s circuit binary; the Rust consumer must agree byte-
//! for-byte on every blob field, public-input wire count, and SHA
//! block-count for `verify(public_blob, proof)` to round-trip against
//! a C++-generated proof.
//!
//! Any change here must be matched in both the C++ source and the
//! pre-compiled circuit. Treat as a frozen ABI surface.

/// Wire-format schema version baked into both blobs. v17 (CRISP/FHE
/// eligibility, CRISP-canonical encryption boundary) is a hard fork
/// over v16: the 32-byte `enroll_nullifier` public output is repurposed
/// as a `tax_id_ct_digest` (the SHA-256 commitment to the BFV
/// ciphertext of `H(tax_id)` produced browser-side under the
/// ciphernode committee's public key); the public-blob byte order is
/// reshuffled to put `issuer_pk` before the digest; and a
/// 362,526-byte `tax_id_ciphertext` tail is appended **out-of-circuit**
/// (the proof binds it by digest equality). Spec layout:
/// `4 | 32 ctx | 32 nonce | 65 issuer_pk | 32 tax_id_ct_digest | N tax_id_ciphertext`
/// (165 B header + 362_526 B tail = 362_691 B total). Hard fork — v16
/// and v17 blobs are mutually rejected at the parser version gate.
/// See `docs/superpowers/specs/2026-05-28-v2-fhe-eligibility-design.md`
/// §"Public blob layout (165 B header + N B BFV ciphertext tail, v17)".
pub const BLOB_SCHEMA_VERSION: u32 = 17;

// ---- signed_content / context bounds ----

/// Maximum `signed_content` byte length (raw, before SHA padding).
pub const MAX_SIGNED_CONTENT: usize = 1024;

/// Maximum `context_bytes` byte length (raw). 32 bytes spans the
/// freshness-context window declared in the binding JSON.
pub const CONTEXT_MAX_BYTES: usize = 32;

// ---- hex-encoded JSON fields ----

/// Decoded P-256 public key length in bytes (uncompressed SEC1). v15
/// (combined schema migration) removed the holder `pk`; this is now
/// only the byte length of the `issuer_pk` SEC1 point.
pub const PK_BYTES: usize = 65;

/// Decoded freshness nonce length in bytes.
pub const NONCE_BYTES: usize = 32;
/// Nonce serialized as lowercase hex (2 chars per byte).
pub const NONCE_HEX_LEN: usize = 64;

// ---- SHA-256 / digest bounds ----

/// Length of `blob.message_digest` (= SHA-256 of `signed_content`).
pub const MESSAGE_DIGEST_LEN: usize = 32;

// ---- cert_tbs (invariant 1 — signer-cert ECDSA) ----

/// `cert_tbs` SHA-256 block count. 32 blocks × 64 bytes = 2048-byte
/// padded buffer.
pub const CERT_TBS_MAX_BLOCKS: usize = 32;
/// `cert_tbs` padded byte length.
pub const CERT_TBS_MAX_BYTES: usize = CERT_TBS_MAX_BLOCKS * 64;

// ---- signedAttrs (invariant 2a — content ECDSA) ----

/// `signedAttrs` SHA-256 block count. 24 blocks × 64 bytes = 1536-byte
/// padded buffer.
pub const SIGNED_ATTRS_MAX_BLOCKS: usize = 24;
/// `signedAttrs` padded byte length.
pub const SIGNED_ATTRS_MAX_BYTES: usize = SIGNED_ATTRS_MAX_BLOCKS * 64;

// ---- SPKI binding (invariant 4 helper) ----

/// 26-byte fixed DER prefix of a P-256 `id-ecPublicKey` SubjectPublicKeyInfo.
pub const SPKI_PREFIX_LEN: usize = 26;
/// SPKI window: prefix + 0x04 SEC1 tag + X[32] + Y[32] = 91 bytes.
pub const SPKI_WINDOW_LEN: usize = SPKI_PREFIX_LEN + 1 + 64;

// ---- messageDigest binding (invariant 2c) ----

/// 17-byte CMS messageDigest attribute DER prefix.
pub const SIGNED_ATTRS_MD_PREFIX_LEN: usize = 17;
/// Anchor + digest = 17 + 32 = 49 bytes.
pub const SIGNED_ATTRS_MD_WINDOW_LEN: usize =
    SIGNED_ATTRS_MD_PREFIX_LEN + MESSAGE_DIGEST_LEN;

// ---- stable_id (invariant 7 helper) ----

/// Legacy DIIA RNOKPP stable-ID length (`TINUA-` + 10 digits = 16).
/// Retained as the canonical UA regression length; v13 (Task #37)
/// accepts any length in `[STABLE_ID_MIN_LEN, STABLE_ID_MAX_LEN]`.
pub const STABLE_ID_LEN: usize = 16;
/// v13 (Task #37) — minimum stable-ID value length. Mirrors the
/// circuit `kStableIdMinLen`.
pub const STABLE_ID_MIN_LEN: usize = 8;
/// v13 (Task #37) — maximum stable-ID value length; keeps the
/// enroll_nullifier SHA-256 preimage (`1 + L + 16`) within a single
/// block. Mirrors the circuit `kStableIdMaxLen`.
pub const STABLE_ID_MAX_LEN: usize = 37;
/// 9-byte X.520 serialNumber attribute DER prefix.
pub const SUBJECT_SN_ANCHOR_LEN: usize = 9;
/// Routed serialNumber window: anchor + max value = 9 + 37 = 46 bytes.
/// The circuit routes the window at the max size regardless of the
/// actual value length `L`, which lives in anchor byte 8.
pub const SUBJECT_SN_WINDOW_LEN: usize = SUBJECT_SN_ANCHOR_LEN + STABLE_ID_MAX_LEN;

// ---- v17 commitment output + ciphertext tail ----

/// v17 `tax_id_ct_digest` public-output length, in bytes. Same 32-byte
/// slot v16's `enroll_nullifier` occupied — the in-circuit wire region
/// (a 256-wire `push_target_be` block) is unchanged; only the meaning
/// of the bytes flips from "per-RP-tagged nullifier" to "SHA-256
/// commitment to the BFV ciphertext of `H(tax_id)`". See spec
/// §"`tax_id_ciphertext` construction" — Task 2 bakes the in-circuit
/// SHA-256-of-ciphertext check into the C++ circuit, Task 5 ships
/// real KAT fixtures.
pub const TAX_ID_CT_DIGEST_LEN: usize = 32;

/// v17 `tax_id_ciphertext` tail length, in bytes. Pinned by `fhe-ops`
/// Task 3 for Enclave's `SecureThreshold8192` parameter set (BFV poly
/// degree 8192, plaintext modulus `t = 2^17`, 6-moduli ciphertext
/// modulus). Deterministic in BFV params; verified by `fhe-ops`'s
/// vendored Enclave wasm shim. Tail rides **out-of-circuit**: the
/// proof binds it by digest equality (`tax_id_ct_digest =
/// SHA-256(tax_id_ciphertext)`).
pub const TAX_ID_CIPHERTEXT_LEN: usize = 362_526;

/// v17 public-blob **header** length: the in-circuit prefix the
/// Longfellow circuit consumes. `4 schema | 32 context_hash |
/// 32 nonce | 65 issuer_pk | 32 tax_id_ct_digest` = 165 B.
pub const PUBLIC_BLOB_HEADER_LEN: usize = 4 + 32 + NONCE_BYTES + PK_BYTES + TAX_ID_CT_DIGEST_LEN;

/// v17 public-blob **total** length on the wire: 165 B header +
/// 362,526 B BFV ciphertext tail = 362,691 B (~354 KiB).
pub const PUBLIC_BLOB_LEN: usize = PUBLIC_BLOB_HEADER_LEN + TAX_ID_CIPHERTEXT_LEN;

/// v17 byte offset of the `tax_id_ct_digest` slot within the public
/// blob (133 = 4 + 32 + 32 + 65). The ciphertext tail starts at
/// `PUBLIC_BLOB_HEADER_LEN` (= 165).
pub const TAX_ID_CT_DIGEST_OFFSET: usize = 4 + 32 + NONCE_BYTES + PK_BYTES;

/// v16 compatibility alias — the in-circuit wire region still names its
/// 256-wire push-target slot `enroll_nullifier` until Task 2 renames
/// it. Rust mirrors should refer to [`TAX_ID_CT_DIGEST_LEN`].
#[deprecated(note = "use TAX_ID_CT_DIGEST_LEN; removed once Task 2 renames the wire region")]
pub const ENROLL_NULLIFIER_LEN: usize = TAX_ID_CT_DIGEST_LEN;

// ---- declaration whitelist ----

/// Compile-time declaration phrase length asserted in-circuit. v15
/// (combined schema migration) swapped the phrase for a shorter
/// Terms-of-Service / Privacy-Policy acceptance statement.
pub const DECLARATION_LEN: usize = 473;

// ---- (r, s) raw scalar bytes ----

/// Big-endian raw scalar bytes for ECDSA signatures (DER-parsed in the
/// host before reaching the blob).
pub const ECDSA_SCALAR_LEN: usize = 32;

// ---------------------------------------------------------------------------
// Public-input wire-layout constants (mirror C++ `kHashPub*` / `kSigPub*`
// in vendor/longfellow-zk/lib/circuits/p7s/p7s_zk.cc:470-562).
//
// These wire counts are baked into the pre-compiled p7s circuit binary;
// any drift between Rust and C++ here will cause the Sumcheck/Ligero
// verifier to reject otherwise-valid proofs. Treat as a frozen ABI.
// ---------------------------------------------------------------------------

/// Number of public-input wires for `nonce_bytes` on the HASH circuit
/// (32 bytes × 8 bits = 256 wires, LSB-first per byte). Mirrors C++
/// `kHashPubNonce = kNonceBytes * 8`.
pub const NONCE_PUB_BITS: usize = NONCE_BYTES * 8;

/// Pre-MAC public-input wire count for the HASH circuit (769, v16).
/// Equal to: 1 (const) + 256 (context_hash) + 256 (nonce) + 256
/// (enroll_nullifier). v16 (remove the passkey) dropped the two
/// 256-wire regions for the per-app `nullifier` and the `enroll_commit`
/// output. Mirrors C++ `kHashPubPreMac`.
pub const HASH_PUB_PRE_MAC: usize = 1
    + 256
    + NONCE_PUB_BITS
    + 256;

/// Number of MAC values bound across the hash + sig field split
/// (4 messages × 2 GF(2^128) halves/message = 8). Mirrors C++
/// `kTotalMacValues = kMacMessagesCount * kMacValuesPerMessage` from
/// `vendor/longfellow-zk/lib/circuits/p7s/sub/p7s_signature.h:98`.
pub const TOTAL_MAC_VALUES: usize = 8;

/// HASH-side MAC public-input wires: `kTotalMacValues` mac values + 1
/// `av` random challenge = 9 native EltW. Mirrors C++
/// `kHashMacInputWires = kTotalMacValues + 1`.
pub const HASH_MAC_INPUT_WIRES: usize = TOTAL_MAC_VALUES + 1;

/// Total HASH-circuit public inputs = pre-MAC + MAC region (778, v16).
/// Mirrors C++ `static_assert(kHashPubTotal == 778)`.
pub const HASH_PUB_TOTAL: usize = HASH_PUB_PRE_MAC + HASH_MAC_INPUT_WIRES;

/// SIG-circuit const-1 wire count (auto-allocated wire 0).
pub const SIG_PUB_CONST: usize = 1;

/// SIG-circuit issuer-public-key public-input wire count (v14):
/// `root_pk_x` + `root_pk_y`, one native `Fp256Base` EltW each.
pub const SIG_PUB_ISSUER_PK: usize = 2;

/// Per-MAC-value bit-decomposition width on the SIG circuit
/// (`Fp256Base` can't hold a 128-bit GF(2^128) element as one wire,
/// so each `v128` is bit-decomposed). Mirrors C++ `kSigMacBitsPerWire`.
pub const SIG_MAC_BITS_PER_WIRE: usize = 128;

/// SIG-side MAC public-input wires: `(kTotalMacValues + 1) × 128 = 1152`.
/// Mirrors C++ `kSigMacInputWires`.
pub const SIG_MAC_INPUT_WIRES: usize = (TOTAL_MAC_VALUES + 1) * SIG_MAC_BITS_PER_WIRE;

/// Total SIG-circuit public inputs (1155, v14). Mirrors C++
/// `static_assert(kSigPubTotal == 1155)`.
pub const SIG_PUB_TOTAL: usize = SIG_PUB_CONST + SIG_PUB_ISSUER_PK + SIG_MAC_INPUT_WIRES;

/// Wire index where the hash-circuit MAC region begins. Mirrors C++
/// `kHashMacIndex`.
pub const HASH_MAC_INDEX: usize = HASH_PUB_PRE_MAC;

/// Wire index where the sig-circuit MAC region begins (3, v14).
/// Mirrors C++ `kSigMacIndex`.
pub const SIG_MAC_INDEX: usize = SIG_PUB_CONST + SIG_PUB_ISSUER_PK;

// ---------------------------------------------------------------------------
// Wire-layout split + public-input fill (mirrors C++
// `fill_hash_public_inputs` at p7s_zk.cc:2165 and the verifier-side
// sig fill at p7s_zk.cc:2799-2806).
//
// The mdoc analog is `mdoc_zk::layout::split_hash_statement` /
// `split_signature_statement`. Same idea: a typed view over a flat
// `&mut [F]` slice with named fields per wire region.
// ---------------------------------------------------------------------------

use crate::fields::{FieldElement, field2_128::Field2_128, fieldp256::FieldP256};

use super::public_inputs::ParsedPublic;

/// Hash-circuit public-input layout (Field2_128, kHashPubTotal = 778 wires, v16).
///
///   [0]                              = const 1 (`Fs.one()`)
///   [1 .. 1 + 256)                   = context_hash v256 (push_target order)
///   [257 .. 257 + 256)               = nonce_bytes (32 × v8, LSB-first per byte)
///   [513 .. 513 + 256)               = enroll_nullifier (push_target order)
///   [769 .. 769 + 8)                 = mac values (8 native EltW)
///   [777]                            = av (native EltW)
///
/// v16 (remove the passkey) removed the two 256-wire regions v15 placed
/// at [513..769] (nullifier) and [769..1025] (enroll_commit); the hash
/// circuit no longer binds a passkey-derived secret.
pub(crate) struct SplitHashStatement<'a> {
    pub implicit_one: &'a mut Field2_128,
    pub context_hash: &'a mut [Field2_128; 256],
    pub nonce: &'a mut [Field2_128; NONCE_PUB_BITS],
    pub enroll_nullifier: &'a mut [Field2_128; 256],
    /// 8 mac values + av, native EltW each (filled post-commit).
    pub mac_region: &'a mut [Field2_128; HASH_MAC_INPUT_WIRES],
}

/// Segment a hash-circuit public-input slice into its named regions.
///
/// # Panics
/// Panics if `slice.len() != HASH_PUB_TOTAL`.
pub(crate) fn split_hash_statement(slice: &mut [Field2_128]) -> SplitHashStatement<'_> {
    assert_eq!(
        slice.len(),
        HASH_PUB_TOTAL,
        "hash statement length must equal kHashPubTotal = {HASH_PUB_TOTAL}"
    );

    let (implicit_one, rest) = slice.split_first_mut().unwrap();
    let (context_hash, rest) = rest.split_at_mut(256);
    let (nonce, rest) = rest.split_at_mut(NONCE_PUB_BITS);
    let (enroll_nullifier, rest) = rest.split_at_mut(256);
    let (mac_region, rest) = rest.split_at_mut(HASH_MAC_INPUT_WIRES);
    assert!(rest.is_empty());

    SplitHashStatement {
        implicit_one,
        context_hash: context_hash.try_into().unwrap(),
        nonce: nonce.try_into().unwrap(),
        enroll_nullifier: enroll_nullifier.try_into().unwrap(),
        mac_region: mac_region.try_into().unwrap(),
    }
}

/// Sig-circuit public-input layout (FieldP256, kSigPubTotal = 1155 wires, v14).
///
///   [0]                              = const 1
///   [1]                              = root_pk_x (issuer pubkey X, native EltW)
///   [2]                              = root_pk_y (issuer pubkey Y, native EltW)
///   [3 .. 3 + 1152)                  = mac region: 9 × v128 = 1152 bit-wires (LSB-first)
///
/// v14 (off-circuit anchor redesign) replaced the single
/// `trust_anchor_index` EltW that v13 placed at [1] with the issuer
/// pubkey point `(root_pk_x, root_pk_y)`.
pub(crate) struct SplitSigStatement<'a> {
    pub implicit_one: &'a mut FieldP256,
    pub root_pk_x: &'a mut FieldP256,
    pub root_pk_y: &'a mut FieldP256,
    pub mac_region: &'a mut [FieldP256; SIG_MAC_INPUT_WIRES],
}

/// Segment a sig-circuit public-input slice into its named regions.
///
/// # Panics
/// Panics if `slice.len() != SIG_PUB_TOTAL`.
pub(crate) fn split_sig_statement(slice: &mut [FieldP256]) -> SplitSigStatement<'_> {
    assert_eq!(
        slice.len(),
        SIG_PUB_TOTAL,
        "sig statement length must equal kSigPubTotal = {SIG_PUB_TOTAL}"
    );

    let (implicit_one, rest) = slice.split_first_mut().unwrap();
    let (root_pk_x, rest) = rest.split_first_mut().unwrap();
    let (root_pk_y, rest) = rest.split_first_mut().unwrap();
    let (mac_region, rest) = rest.split_at_mut(SIG_MAC_INPUT_WIRES);
    assert!(rest.is_empty());

    SplitSigStatement {
        implicit_one,
        root_pk_x,
        root_pk_y,
        mac_region: mac_region.try_into().unwrap(),
    }
}

/// Fill the pre-MAC region of a hash-circuit public-input statement
/// from a parsed public blob. Mirrors C++ `fill_hash_public_inputs`
/// (`p7s_zk.cc:2165`).
///
/// The `mac_region` is left untouched — the prover writes placeholders
/// before `commit`, and overwrites with real MAC values + `av` after
/// the post-commit Fiat-Shamir step. The verifier writes the MAC
/// values directly via `push_hash_mac_values`.
pub(crate) fn fill_hash_public_pre_mac(view: &mut SplitHashStatement<'_>, pub_: &ParsedPublic) {
    *view.implicit_one = Field2_128::ONE;
    push_target_be(view.context_hash, &pub_.context_hash);
    push_bytes_lsb_first(view.nonce, &pub_.nonce);
    // v17: the 32-byte slot the wire layout still names `enroll_nullifier`
    // now carries the `tax_id_ct_digest` value (SHA-256 of the BFV
    // `tax_id_ciphertext` tail). Wire-region rename is Task 2 (C++
    // circuit edit + regen); the host-side semantics flip here.
    push_target_be(view.enroll_nullifier, &pub_.tax_id_ct_digest);
}

/// Fill the const-1 + issuer-pubkey region of a sig-circuit
/// public-input statement (v14). The MAC region is left untouched.
///
/// `root_pk_x` / `root_pk_y` are the issuer pubkey point coordinates
/// as native `Fp256Base` elements (parse via [`issuer_pk_to_fields`]).
pub(crate) fn fill_sig_public_pre_mac(
    view: &mut SplitSigStatement<'_>,
    root_pk_x: FieldP256,
    root_pk_y: FieldP256,
) {
    *view.implicit_one = FieldP256::ONE;
    *view.root_pk_x = root_pk_x;
    *view.root_pk_y = root_pk_y;
}

/// Decode a 65-byte SEC1 uncompressed `issuer_pk` (`0x04 || X || Y`,
/// both coordinates big-endian) into the `(X, Y)` pair of native
/// `FieldP256` elements the sig circuit's `root_pk_x` / `root_pk_y`
/// public inputs expect.
///
/// Returns `None` if the SEC1 tag byte is not `0x04` or either
/// coordinate is not a canonical field element.
pub(crate) fn issuer_pk_to_fields(
    issuer_pk: &[u8; PK_BYTES],
) -> Option<(FieldP256, FieldP256)> {
    if issuer_pk[0] != 0x04 {
        return None;
    }
    let x = fieldp256_from_be(&issuer_pk[1..33])?;
    let y = fieldp256_from_be(&issuer_pk[33..65])?;
    Some((x, y))
}

/// Decode a 32-byte big-endian buffer into a `FieldP256` element.
fn fieldp256_from_be(be: &[u8]) -> Option<FieldP256> {
    let mut le = [0u8; 32];
    for i in 0..32 {
        le[i] = be[31 - i];
    }
    FieldP256::try_from(&le).ok()
}

/// Write the post-commit MAC values + `av` challenge into the HASH-circuit
/// public-input statement's MAC region. Each is a single native EltW
/// (Field2_128 is 128 bits wide; v128 IS an EltW here). Mirrors C++
/// `push_hash_mac_values` (p7s_zk.cc:2192).
///
/// Wire order:
///   `mac_region[0..TOTAL_MAC_VALUES]` = mac values in `kMacMsgIdx*` order
///   `mac_region[TOTAL_MAC_VALUES]`    = `av`
pub(crate) fn fill_hash_mac_region(
    view: &mut SplitHashStatement<'_>,
    macs: &[Field2_128; super::mac::TOTAL_MAC_VALUES],
    av: &Field2_128,
) {
    for i in 0..super::mac::TOTAL_MAC_VALUES {
        view.mac_region[i] = macs[i];
    }
    view.mac_region[super::mac::TOTAL_MAC_VALUES] = *av;
}

/// Write the post-commit MAC values + `av` challenge into the SIG-circuit
/// public-input statement's MAC region. Each `Field2_128` value is
/// bit-decomposed LSB-first into 128 `FieldP256` wires (Fp256Base can't
/// hold a 128-bit GF(2^128) element as one wire). Mirrors C++
/// `push_sig_mac_values` (p7s_zk.cc:2200-2212).
///
/// Wire order:
///   * 8 mac values × 128 bits = 1024 wires (LSB-first per v128)
///   * 1 av × 128 bits          = 128 wires (LSB-first)
///   * total = 1152 wires = SIG_MAC_INPUT_WIRES
pub(crate) fn fill_sig_mac_region(
    view: &mut SplitSigStatement<'_>,
    macs: &[Field2_128; super::mac::TOTAL_MAC_VALUES],
    av: &Field2_128,
) {
    let mut wire_idx = 0usize;
    for mac in macs.iter() {
        for bit in mac.iter_bits() {
            view.mac_region[wire_idx] =
                if bit { FieldP256::ONE } else { FieldP256::ZERO };
            wire_idx += 1;
        }
    }
    for bit in av.iter_bits() {
        view.mac_region[wire_idx] =
            if bit { FieldP256::ONE } else { FieldP256::ZERO };
        wire_idx += 1;
    }
    debug_assert_eq!(wire_idx, SIG_MAC_INPUT_WIRES);
}

/// Allocate and fully-fill a hash-side public-input region. Returns a
/// `Vec<Field2_128>` pre-sized to `HASH_PUB_TOTAL` with the public region
/// initialized; the MAC sub-region is left at `Field2_128::ZERO` placeholders
/// (overwritten post-commit by `fill_hash_mac_region`).
///
/// Shared by both prover (sub-PR 8) and verifier (sub-PR 9) — must be
/// reachable under `--no-default-features --features verifier`, hence its
/// placement here in `layout.rs` rather than the prover-gated
/// `witness_fill.rs`.
pub(crate) fn build_hash_public_region(pub_: &ParsedPublic) -> alloc::vec::Vec<Field2_128> {
    let mut buf = alloc::vec![Field2_128::ZERO; HASH_PUB_TOTAL];
    {
        let mut view = split_hash_statement(&mut buf);
        fill_hash_public_pre_mac(&mut view, pub_);
    }
    buf
}

/// Allocate and fully-fill a sig-side public-input region (v14).
/// Returns a `Vec<FieldP256>` pre-sized to `SIG_PUB_TOTAL` with the
/// const-1 and issuer-pubkey wires set; the MAC sub-region is left at
/// `FieldP256::ZERO` placeholders (overwritten post-commit by
/// `fill_sig_mac_region`).
pub(crate) fn build_sig_public_region(
    root_pk_x: FieldP256,
    root_pk_y: FieldP256,
) -> alloc::vec::Vec<FieldP256> {
    let mut buf = alloc::vec![FieldP256::ZERO; SIG_PUB_TOTAL];
    {
        let mut view = split_sig_statement(&mut buf);
        fill_sig_public_pre_mac(&mut view, root_pk_x, root_pk_y);
    }
    buf
}

// ---------------------------------------------------------------------------
// Bit-pushing primitives (mirror C++ push_v8 / push_uint / push_target)
// ---------------------------------------------------------------------------

/// SHA-target view: bit `j` of the 256-wire output corresponds to bit
/// `j % 8` of byte `(255 - j) / 8` of the 32-byte digest. Big-endian-byte
/// / LSB-bit ordering — matches FlatSHA256Circuit's `assert_hash` layout.
/// C++ source: `p7s_zk.cc:1571 push_target`.
pub(crate) fn push_target_be(out: &mut [Field2_128; 256], digest: &[u8; 32]) {
    for j in 0..256 {
        let byte_idx = (255 - j) / 8;
        let bit_idx = j % 8;
        let bit = (digest[byte_idx] >> bit_idx) & 1;
        out[j] = if bit == 1 { Field2_128::ONE } else { Field2_128::ZERO };
    }
}

/// Byte-by-byte LSB-first bit decomposition. Each byte expands into
/// 8 wires `[bit0, bit1, ..., bit7]`. Matches C++ `push_v8`
/// (`p7s_zk.cc:1559`) / `push_pk_public` / `push_nonce_public`.
pub(crate) fn push_bytes_lsb_first<const N_BITS: usize>(
    out: &mut [Field2_128; N_BITS],
    bytes: &[u8],
) {
    debug_assert_eq!(bytes.len() * 8, N_BITS);
    for (i, &byte) in bytes.iter().enumerate() {
        for bit_idx in 0..8 {
            let bit = (byte >> bit_idx) & 1;
            out[i * 8 + bit_idx] =
                if bit == 1 { Field2_128::ONE } else { Field2_128::ZERO };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    fn dummy_public() -> ParsedPublic {
        // SEC1 issuer_pk placeholder: 0x04 tag + 64 zero bytes. Layout
        // tests that touch the sig side pass explicit FieldP256 values,
        // so the exact issuer_pk bytes here are immaterial.
        let mut issuer_pk = [0u8; PK_BYTES];
        issuer_pk[0] = 0x04;
        ParsedPublic {
            context_hash: [0xAB; 32],
            nonce: [0xCD; NONCE_BYTES],
            issuer_pk,
            tax_id_ct_digest: [0x33; TAX_ID_CT_DIGEST_LEN],
            tax_id_ciphertext: alloc::vec::Vec::new(),
        }
    }

    #[test]
    fn hash_pub_total_matches_cpp_constant() {
        // v16 (remove the passkey): the two 256-wire regions for the
        // per-app `nullifier` and `enroll_commit` are gone. Mirrors
        // `static_assert(kHashPubTotal == 778)`.
        assert_eq!(HASH_PUB_TOTAL, 778);
        assert_eq!(HASH_PUB_PRE_MAC, 769);
        assert_eq!(HASH_MAC_INPUT_WIRES, 9);
        assert_eq!(HASH_MAC_INDEX, 769);
    }

    #[test]
    fn sig_pub_total_matches_cpp_constant() {
        // v14: trust_anchor_index (1 EltW) → root_pk_x + root_pk_y (2 EltW).
        // Mirrors `static_assert(kSigPubTotal == 1155)`.
        assert_eq!(SIG_PUB_TOTAL, 1155);
        assert_eq!(SIG_MAC_INPUT_WIRES, 1152);
        assert_eq!(SIG_MAC_INDEX, 3);
    }

    #[test]
    fn split_hash_statement_does_not_panic() {
        let mut buf: Vec<Field2_128> = vec![Field2_128::ZERO; HASH_PUB_TOTAL];
        let _ = split_hash_statement(&mut buf);
    }

    #[test]
    fn split_sig_statement_does_not_panic() {
        let mut buf: Vec<FieldP256> = vec![FieldP256::ZERO; SIG_PUB_TOTAL];
        let _ = split_sig_statement(&mut buf);
    }

    #[test]
    fn fill_hash_public_pre_mac_writes_implicit_one_and_leaves_mac_zero() {
        let mut buf: Vec<Field2_128> = vec![Field2_128::ZERO; HASH_PUB_TOTAL];
        let pub_ = dummy_public();
        let mut view = split_hash_statement(&mut buf);
        fill_hash_public_pre_mac(&mut view, &pub_);
        // Implicit one slot.
        assert_eq!(buf[0], Field2_128::ONE);
        // v14: no trust_anchor_index region; the MAC region begins
        // right after enroll_nullifier and stays at placeholder zeros.
        for w in &buf[HASH_MAC_INDEX..HASH_PUB_TOTAL] {
            assert_eq!(*w, Field2_128::ZERO);
        }
    }

    #[test]
    fn fill_hash_public_pre_mac_context_hash_byte_bit_ordering() {
        // `push_target_be` lays the 32-byte digest out big-endian: digest
        // byte 31 (the last byte) maps to the FIRST 8 wires [0..8) of the
        // 256-wire context_hash region (which starts at wire 1), LSB-first
        // within the byte. 0xA5 = 0b1010_0101 → LSB-first: 1,0,1,0,0,1,0,1.
        let mut pub_ = dummy_public();
        pub_.context_hash = [0; 32];
        pub_.context_hash[31] = 0xA5;
        let mut buf: Vec<Field2_128> = vec![Field2_128::ZERO; HASH_PUB_TOTAL];
        let mut view = split_hash_statement(&mut buf);
        fill_hash_public_pre_mac(&mut view, &pub_);
        let base = 1;
        let expected = [1u8, 0, 1, 0, 0, 1, 0, 1];
        for (i, &b) in expected.iter().enumerate() {
            let want = if b == 1 { Field2_128::ONE } else { Field2_128::ZERO };
            assert_eq!(buf[base + i], want, "context_hash bit {i} mismatch");
        }
    }

    #[test]
    fn fill_hash_public_pre_mac_nonce_byte_bit_ordering() {
        // nonce byte 0 controls wires [257..265) — directly after
        // context_hash (unchanged by v16; the passkey regions that v15
        // placed after nonce are gone, not the nonce itself).
        // 0x55 = 0b0101_0101 → LSB-first: 1,0,1,0,1,0,1,0.
        let mut pub_ = dummy_public();
        pub_.nonce = [0; NONCE_BYTES];
        pub_.nonce[0] = 0x55;
        let mut buf: Vec<Field2_128> = vec![Field2_128::ZERO; HASH_PUB_TOTAL];
        let mut view = split_hash_statement(&mut buf);
        fill_hash_public_pre_mac(&mut view, &pub_);
        let base = 1 + 256;
        let expected = [1u8, 0, 1, 0, 1, 0, 1, 0];
        for (i, &b) in expected.iter().enumerate() {
            let want = if b == 1 { Field2_128::ONE } else { Field2_128::ZERO };
            assert_eq!(buf[base + i], want, "nonce byte 0 bit {i} mismatch");
        }
    }

    #[test]
    fn fill_sig_public_pre_mac_writes_const_one_and_issuer_pk() {
        let mut buf: Vec<FieldP256> = vec![FieldP256::ZERO; SIG_PUB_TOTAL];
        let x = FieldP256::from_u128(0x1234);
        let y = FieldP256::from_u128(0x5678);
        {
            let mut view = split_sig_statement(&mut buf);
            fill_sig_public_pre_mac(&mut view, x, y);
        }
        assert_eq!(buf[0], FieldP256::ONE);
        assert_eq!(buf[1], x, "root_pk_x at wire 1");
        assert_eq!(buf[2], y, "root_pk_y at wire 2");
        // MAC region untouched.
        for w in &buf[SIG_MAC_INDEX..SIG_PUB_TOTAL] {
            assert_eq!(*w, FieldP256::ZERO);
        }
    }

    #[test]
    fn build_sig_public_region_sets_issuer_pk_wires() {
        let x = FieldP256::from_u128(7);
        let y = FieldP256::from_u128(9);
        let buf = build_sig_public_region(x, y);
        assert_eq!(buf.len(), SIG_PUB_TOTAL);
        assert_eq!(buf[0], FieldP256::ONE);
        assert_eq!(buf[1], x);
        assert_eq!(buf[2], y);
    }

    #[test]
    fn issuer_pk_to_fields_rejects_bad_sec1_tag() {
        let mut pk = [0u8; PK_BYTES];
        pk[0] = 0x02; // compressed-point tag — not accepted
        assert!(issuer_pk_to_fields(&pk).is_none());
    }

    #[test]
    fn issuer_pk_to_fields_decodes_big_endian_coords() {
        // X = 1, Y = 2 as 32-byte big-endian SEC1 coordinates.
        let mut pk = [0u8; PK_BYTES];
        pk[0] = 0x04;
        pk[32] = 1; // X big-endian: least-significant byte
        pk[64] = 2; // Y big-endian: least-significant byte
        let (x, y) = issuer_pk_to_fields(&pk).expect("valid SEC1 small coords");
        assert_eq!(x, FieldP256::from_u128(1));
        assert_eq!(y, FieldP256::from_u128(2));
    }

    #[test]
    fn fill_hash_mac_region_writes_macs_then_av() {
        let mut buf: Vec<Field2_128> = vec![Field2_128::ZERO; HASH_PUB_TOTAL];
        let macs: [Field2_128; super::super::mac::TOTAL_MAC_VALUES] = [
            Field2_128::from_u128(11),
            Field2_128::from_u128(12),
            Field2_128::from_u128(13),
            Field2_128::from_u128(14),
            Field2_128::from_u128(15),
            Field2_128::from_u128(16),
            Field2_128::from_u128(17),
            Field2_128::from_u128(18),
        ];
        let av = Field2_128::from_u128(99);
        let mut view = split_hash_statement(&mut buf);
        fill_hash_mac_region(&mut view, &macs, &av);
        for i in 0..super::super::mac::TOTAL_MAC_VALUES {
            assert_eq!(buf[HASH_MAC_INDEX + i], macs[i]);
        }
        assert_eq!(
            buf[HASH_MAC_INDEX + super::super::mac::TOTAL_MAC_VALUES],
            av
        );
    }

    #[test]
    fn fill_sig_mac_region_bit_decomposes_lsb_first() {
        let mut buf: Vec<FieldP256> = vec![FieldP256::ZERO; SIG_PUB_TOTAL];
        // Single non-zero mac value at slot 0 = 0x05 = 0b101 → bits (LSB-first)
        // 1, 0, 1, 0, 0, 0, ...
        let mut macs = [Field2_128::ZERO; super::super::mac::TOTAL_MAC_VALUES];
        macs[0] = Field2_128::from_u128(0x05);
        let av = Field2_128::ZERO;
        let mut view = split_sig_statement(&mut buf);
        fill_sig_mac_region(&mut view, &macs, &av);
        // mac[0] occupies wires [SIG_MAC_INDEX .. SIG_MAC_INDEX+128).
        let base = SIG_MAC_INDEX;
        assert_eq!(buf[base + 0], FieldP256::ONE);
        assert_eq!(buf[base + 1], FieldP256::ZERO);
        assert_eq!(buf[base + 2], FieldP256::ONE);
        for j in 3..128 {
            assert_eq!(buf[base + j], FieldP256::ZERO, "bit {j} should be zero");
        }
        // Remaining 7 macs + av all zero → all subsequent wires zero.
        for j in 128..SIG_MAC_INPUT_WIRES {
            assert_eq!(buf[base + j], FieldP256::ZERO);
        }
    }

    #[test]
    fn fill_sig_mac_region_av_lands_after_eight_macs() {
        let mut buf: Vec<FieldP256> = vec![FieldP256::ZERO; SIG_PUB_TOTAL];
        let macs = [Field2_128::ZERO; super::super::mac::TOTAL_MAC_VALUES];
        let av = Field2_128::from_u128(0x01); // bit 0 set
        let mut view = split_sig_statement(&mut buf);
        fill_sig_mac_region(&mut view, &macs, &av);
        // av occupies wires [SIG_MAC_INDEX + 8*128 .. SIG_MAC_INDEX + 9*128).
        let av_base = SIG_MAC_INDEX + super::super::mac::TOTAL_MAC_VALUES * 128;
        assert_eq!(buf[av_base + 0], FieldP256::ONE);
        for j in 1..128 {
            assert_eq!(buf[av_base + j], FieldP256::ZERO);
        }
    }
}
