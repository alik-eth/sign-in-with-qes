// Copyright 2026 Oleksandr Vovkotrub. Apache-2.0.
//
// =====================================================================
// p7s REGULAR+ADULT circuit variant — schema v18 (3b, Proof of
// Adulthood layered on the v16 regular circuit).
// =====================================================================
//
// A build-time copy of the v16 p7s circuit (`p7s_zk.cc`) with the Proof
// of Adulthood invariant module layered on top:
//   * Country gate: assert the ETSI prefix country code is `UA`
//     (using the country bytes already routed by the natural-person
//     check the v16 base inherits).
//   * UA UNZR routing: locate the Ukrainian UNZR attribute value in
//     `cert_tbs` via a host-witnessed offset, pin the 14-byte UA UNZR
//     OID DER + 4-byte SET/PrintableString header, and extract the
//     8-byte ASCII DOB.
//   * Age check: assert `dob_int + 180000 <= reference_date`, with
//     `reference_date` a NEW v32 PUBLIC INPUT (the IdP supplies the
//     current UTC date in YYYYMMDD form at /authorize time).
//
// The four constraints above live in `p7s_adulthood.h` as a header-only
// templated module shared with `p7s_zk_privacy_adult.cc` (schema 19).
//
// Delta vs. v16 (`p7s_zk.cc`):
//   * NEW v32 PUBLIC INPUT `reference_date` after `enroll_nullifier`
//     and before the MAC region.
//   * NEW v_offset PRIVATE WITNESS `unzr_offset_in_tbs` after the
//     existing `subject_dn_start_offset` private witness.
//   * `kBlobSchemaVersion` 16 -> 18; transcript seed
//     "p7s-16-hash" -> "p7s-18-hash".
//   * Hash-circuit public inputs: 778 -> 810 (778 + 32 new
//     `reference_date` v32 wires). Sig circuit is byte-identical
//     to v16.
//   * Public blob: 165 B -> 169 B (the 4 added bytes are
//     `reference_date` as little-endian u32).
//   * Invariant 12 (`enroll_nullifier`) is RETAINED — regular+adult
//     keeps Sybil-resistance + adulthood; only the privacy+adult
//     variant drops invariant 12.
//
// Prove/verify for this circuit is the pure-Rust host path
// (`crates/p7s`, `crates/longfellow` — Task 3 of the 3b plan); this
// file exposes ONLY the build-time `p7s_dump_adult_circuits` entry
// that `circuit-tool` uses to regenerate `p7s_circuit_adult.bin.zst`.
//
// Full schema lineage: see the v1..v16 history comment block at the
// top of `p7s_zk.cc`. This file documents only the v18 delta.
// =====================================================================

#include "p7s_zk.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <vector>

#include "algebra/convolution.h"
#include "algebra/fp2.h"
#include "algebra/reed_solomon.h"
#include "arrays/dense.h"
#include "circuits/compiler/compiler.h"
#include "circuits/ecdsa/verify_witness.h"
#include "circuits/logic/bit_plucker_encoder.h"
#include "circuits/logic/compiler_backend.h"
#include "circuits/logic/logic.h"
#include "circuits/logic/routing.h"
#include "circuits/mac/mac_reference.h"
#include "circuits/mac/mac_witness.h"
#include "circuits/p7s/p7s_adulthood.h"
#include "circuits/p7s/p7s_circuit.h"
#include "circuits/p7s/p7s_hash.h"
#include "circuits/p7s/sub/byte_range_eq.h"
#include "circuits/p7s/sub/declaration_whitelist.h"
#include "circuits/p7s/sub/hex_decode.h"
#include "circuits/p7s/sub/p7s_signature.h"
#include "circuits/sha/flatsha256_witness.h"
#include "ec/p256.h"
#include "gf2k/gf2_128.h"
#include "gf2k/lch14_reed_solomon.h"
#include "proto/circuit.h"
#include "random/secure_random_engine.h"
#include "random/transcript.h"
#include "sumcheck/circuit.h"
#include "util/crypto.h"
#include "util/readbuffer.h"
#include "zk/zk_proof.h"
#include "zk/zk_prover.h"
#include "zk/zk_verifier.h"

namespace proofs {
namespace p7s {
namespace {

// ========================= Hash circuit (GF(2^128)) =========================
using F = GF2_128<>;
using gf2k = F::Elt;
using RSFactory = LCH14ReedSolomonFactory<F>;
using CB = CompilerBackend<F>;
using LC = Logic<F, CB>;
using ContextHash = P7sHash<LC, kContextMaxBlocks>;
using SignedContentHash = P7sHash<LC, kSignedContentMaxBlocks>;
using CertTbsHash = P7sHash<LC, kCertTbsMaxBlocks>;
using SignedAttrsHash = P7sHash<LC, kSignedAttrsMaxBlocks>;
// v18 (regular+adult): invariant 12 (enroll_nullifier) RETAINED — same
// SHA target type as v16.
using EnrollNullifierHash = P7sHash<LC, kEnrollNullifierShaBlocks>;
using ByteRangeEqC = ByteRangeEq<LC>;
using HexDecodeC = HexDecode<LC>;
using RoutingC = Routing<LC>;
using ContextShaBw = ContextHash::ShaBlockWitness;
using SignedContentShaBw = SignedContentHash::ShaBlockWitness;
using CertTbsShaBw = CertTbsHash::ShaBlockWitness;
using SignedAttrsShaBw = SignedAttrsHash::ShaBlockWitness;
using EnrollNullifierShaBw = EnrollNullifierHash::ShaBlockWitness;

// 26-byte P-256 SPKI DER prefix — see `p7s_zk.cc` for the lineage.
constexpr uint8_t kSpkiP256Prefix[kSpkiPrefixLen] = {
    0x30, 0x59,
    0x30, 0x13,
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x03, 0x01, 0x07,
    0x03, 0x42, 0x00,
};

// 9-byte X.520 serialNumber attribute DER prefix — see `p7s_zk.cc`.
constexpr uint8_t kSubjectSnAnchor[kSubjectSnAnchorLen] = {
    0x30, 0x17,
    0x06, 0x03, 0x55, 0x04, 0x05,
    0x13, 0x10,
};
constexpr size_t kSubjectSnAnchorConstIdx[7] = {0, 2, 3, 4, 5, 6, 7};

// 17-byte CMS messageDigest attribute DER prefix — see `p7s_zk.cc`.
constexpr uint8_t kSignedAttrsMdPrefix[kSignedAttrsMdPrefixLen] = {
    0x30, 0x2f,
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
    0x0d, 0x01, 0x09, 0x04,
    0x31, 0x22,
    0x04, 0x20,
};

// Hash-side MAC primitive — native GF(2^128) variant.
using MacBitPluckerH = BitPlucker<LC, kMacPluckerBits>;
using MACH = MACGF2<CB, MacBitPluckerH>;
using MACHWitness = typename MACH::Witness;

// ========================= Sig circuit (Fp256Base) ==========================
using Elt256 = Fp256Base::Elt;
using f2_p256 = Fp2<Fp256Base>;
using Elt256_2 = f2_p256::Elt;
using FftExtConvolutionFactory_b = FFTExtConvolutionFactory<Fp256Base, f2_p256>;
using RSFactory_b = ReedSolomonFactory<Fp256Base, FftExtConvolutionFactory_b>;
using CB256 = CompilerBackend<Fp256Base>;
using LC256 = Logic<Fp256Base, CB256>;
using P7sSigCircuit = P7sSignature<LC256, Fp256Base, P256>;
using P7sSigWitness = typename P7sSigCircuit::Witness;

static constexpr char kRootX[] =
    "112649224146410281873500457609690258373018840430489408729223714171582664"
    "680802";
static constexpr char kRootY[] =
    "84087994358540907695740461427818660560182168997182378749313018254450460212"
    "908";

constexpr size_t kRate = 4;
constexpr size_t kNreq = 189;

// Transcript seed — "p7s-18-hash" for the regular+adult variant
// (schema 18). Distinct from "p7s-16-hash" so a v16 proof can never be
// misinterpreted as a 3b regular+adult proof and vice versa.
constexpr char kHashTranscriptSeed[] = "p7s-18-hash";
constexpr size_t kHashTranscriptSeedLen = sizeof(kHashTranscriptSeed) - 1;

constexpr size_t kShaBlockBytes = 64;
constexpr size_t kContextPaddedBytes = kShaBlockBytes * kContextMaxBlocks;
constexpr size_t kSignedContentPaddedBytes =
    kShaBlockBytes * kSignedContentMaxBlocks;
static_assert(kSignedContentPaddedBytes == kMaxSignedContent,
              "signed_content buffer must match padded SHA buffer size");

constexpr size_t kSignedContentLogN = 10;
static_assert((size_t{1} << kSignedContentLogN) == kMaxSignedContent,
              "kSignedContentLogN must equal log2(kMaxSignedContent)");

// Blob schema version — see banner.
constexpr uint32_t kBlobSchemaVersion = 18;

// ===========================================================================
// Hash-circuit public-input layout (v18 — regular+adult).
//
//   [0]                            = const 1
//   [1 .. 1 + 256)                 = context_hash v256
//   [257 .. 257 + 256)             = nonce_bytes (32 x v8)
//   [513 .. 513 + 256)             = enroll_nullifier_bytes v256
//   [769 .. 769 + 32)              = reference_date (v32)            ← v18
//   [801 .. 801 + kTotalMacValues) = mac values (EltW each).
//   [801 + kTotalMacValues]        = av (EltW)
//   npub_in_hash = 801 + kTotalMacValues + 1 = 810
constexpr size_t kHashPubConst = 1;
constexpr size_t kHashPubContextHash = 256;
constexpr size_t kHashPubNonce = kNonceBytes * 8;             // 256
constexpr size_t kHashPubEnrollNullifier =
    kEnrollNullifierLen * 8;                                   // 256 (v12)
constexpr size_t kHashPubReferenceDate = 32;                   // v18
constexpr size_t kHashPubPreMac =
    kHashPubConst + kHashPubContextHash + kHashPubNonce +
    kHashPubEnrollNullifier + kHashPubReferenceDate;
constexpr size_t kHashMacInputWires = kTotalMacValues + 1;
constexpr size_t kHashPubTotal = kHashPubPreMac + kHashMacInputWires;
static_assert(kHashPubPreMac == 801,
              "layout drift — update kHashPubPreMac comment & index");
static_assert(kHashPubTotal == 810,
              "layout drift — update npub_in_hash comment");

constexpr size_t kHashMacIndex = kHashPubPreMac;

// ===========================================================================
// Sig-circuit public-input layout — UNCHANGED from v16.
//
//   [0]                              = const 1
//   [1]                              = root_pk_x (EltW)
//   [2]                              = root_pk_y (EltW)
//   [3 .. 1027 + 128)                = MAC values + av
//   npub_in_sig = 1 + 2 + 9 × 128    = 1155
constexpr size_t kSigPubConst = 1;
constexpr size_t kSigPubRootPk = 2;
constexpr size_t kSigMacBitsPerWire = 128;
constexpr size_t kSigMacInputWires =
    (kTotalMacValues + 1) * kSigMacBitsPerWire;
constexpr size_t kSigPubTotal =
    kSigPubConst + kSigPubRootPk + kSigMacInputWires;
static_assert(kSigPubTotal == 1155,
              "layout drift — update npub_in_sig comment");

constexpr size_t kSigMacIndex = kSigPubConst + kSigPubRootPk;  // 3

// ===========================================================================
// Hash circuit builder — v16 + adulthood module.
std::unique_ptr<Circuit<F>> build_hash_circuit() {
  const F Fs;

  QuadCircuit<F> Q(Fs);
  const CB cbk(&Q);
  const LC lc(&cbk, Fs);
  ContextHash context_hasher(lc);
  SignedContentHash signed_content_hasher(lc);
  CertTbsHash cert_tbs_hasher(lc);
  SignedAttrsHash signed_attrs_hasher(lc);
  ByteRangeEqC breq(lc);
  HexDecodeC hex_decode(lc);
  RoutingC routing(lc);

  // ---- Public inputs ----
  // Invariant 9 target (context_hash, bit-decomposed, 256 bits).
  auto context_hash = lc.template vinput<256>();

  // Invariant 5 target (decoded nonce, 32 bytes → 32 v8 values).
  std::vector<typename LC::v8> nonce_bytes(kNonceBytes);
  for (size_t i = 0; i < kNonceBytes; ++i) {
    nonce_bytes[i] = lc.template vinput<8>();
  }

  // Invariant 12 — enroll_nullifier public output (v12; retained v16).
  auto enroll_nullifier_target = lc.template vinput<256>();

  // v18 (regular+adult): reference_date as a v32 PUBLIC INPUT.
  // YYYYMMDD calendar date in u32 form. Placed BEFORE the MAC region
  // so kHashMacIndex stays derivable from kHashPubPreMac.
  auto reference_date = lc.template vinput<32>();

  // Task 25a MAC inputs (native GF(2^128) EltW for each value).
  typename LC::EltW mac_pub[kHashMacInputWires];
  for (size_t i = 0; i < kHashMacInputWires; ++i) {
    mac_pub[i] = lc.eltw_input();
  }

  // ---- Private witness ----
  Q.private_input();

  // Invariant 9 SHA witness (context hash).
  auto context_numb = lc.template vinput<8>();
  std::vector<typename LC::v8> context_in(kContextPaddedBytes);
  for (size_t i = 0; i < kContextPaddedBytes; ++i) {
    context_in[i] = lc.template vinput<8>();
  }
  std::vector<ContextShaBw> context_bw(kContextMaxBlocks);
  for (size_t b = 0; b < kContextMaxBlocks; ++b) {
    context_bw[b].input(lc);
  }

  // full signed_content (SHA-256 padded preimage).
  std::vector<typename LC::v8> signed_content(kMaxSignedContent);
  for (size_t i = 0; i < kMaxSignedContent; ++i) {
    signed_content[i] = lc.template vinput<8>();
  }

  // Invariant 5 locators + hex window + nibbles.
  auto json_nonce_offset = lc.template vinput<kSignedContentLogN>();
  std::vector<typename LC::v8> nonce_hex(kNonceHexLen);
  for (size_t i = 0; i < kNonceHexLen; ++i) {
    nonce_hex[i] = lc.template vinput<8>();
  }
  std::vector<typename LC::v8> nonce_nibbles(kNonceHexLen);
  for (size_t i = 0; i < kNonceHexLen; ++i) {
    nonce_nibbles[i] = lc.template vinput<8>();
  }

  // Invariant 6 / 10 locators.
  auto json_context_offset = lc.template vinput<kSignedContentLogN>();
  auto json_declaration_offset = lc.template vinput<kSignedContentLogN>();

  // Invariant 2b: signed_content_numb, block witnesses, message_digest.
  auto signed_content_numb = lc.template vinput<8>();
  std::vector<SignedContentShaBw> signed_content_bw(kSignedContentMaxBlocks);
  for (size_t b = 0; b < kSignedContentMaxBlocks; ++b) {
    signed_content_bw[b].input(lc);
  }
  std::vector<typename LC::v8> message_digest(kMessageDigestLen);
  for (size_t i = 0; i < kMessageDigestLen; ++i) {
    message_digest[i] = lc.template vinput<8>();
  }

  // Invariant 1 — cert_tbs SHA witness + claimed digest.
  auto cert_tbs_numb = lc.template vinput<8>();
  auto cert_tbs_spki_offset = lc.template vinput<kCertTbsLenBits>();
  std::vector<typename LC::v8> cert_tbs(kCertTbsMaxBytes);
  for (size_t i = 0; i < kCertTbsMaxBytes; ++i) {
    cert_tbs[i] = lc.template vinput<8>();
  }
  std::vector<CertTbsShaBw> cert_tbs_bw(kCertTbsMaxBlocks);
  for (size_t b = 0; b < kCertTbsMaxBlocks; ++b) {
    cert_tbs_bw[b].input(lc);
  }
  std::vector<typename LC::v8> e_digest_bytes(kCertTbsDigestLen);
  for (size_t i = 0; i < kCertTbsDigestLen; ++i) {
    e_digest_bytes[i] = lc.template vinput<8>();
  }

  // Invariant 2a — signedAttrs SHA witness + claimed digest.
  auto signed_attrs_numb = lc.template vinput<8>();
  auto signed_attrs_md_offset = lc.template vinput<kSignedAttrsLenBits>();
  std::vector<typename LC::v8> signed_attrs(kSignedAttrsMaxBytes);
  for (size_t i = 0; i < kSignedAttrsMaxBytes; ++i) {
    signed_attrs[i] = lc.template vinput<8>();
  }
  std::vector<SignedAttrsShaBw> signed_attrs_bw(kSignedAttrsMaxBlocks);
  for (size_t b = 0; b < kSignedAttrsMaxBlocks; ++b) {
    signed_attrs_bw[b].input(lc);
  }
  std::vector<typename LC::v8> e2_digest_bytes(kSignedAttrsDigestLen);
  for (size_t i = 0; i < kSignedAttrsDigestLen; ++i) {
    e2_digest_bytes[i] = lc.template vinput<8>();
  }

  // Stable-ID locator offsets — same shape as v16.
  auto subject_sn_offset = lc.template vinput<kCertTbsLenBits>();
  auto subject_dn_start_offset = lc.template vinput<kCertTbsLenBits>();

  // v18 (regular+adult): NEW private witness — `unzr_offset_in_tbs`
  // locates the 14-byte UA UNZR OID DER within cert_tbs. See
  // `p7s_zk_privacy_adult.cc` for the symmetric placement.
  auto unzr_offset_in_tbs = lc.template vinput<kCertTbsLenBits>();

  // Invariant 12 private witness — enroll_nullifier SHA preimage +
  // block witnesses (v13: variable-length).
  std::vector<typename LC::v8> enroll_nullifier_input(
      kEnrollNullifierShaMaxBytes);
  for (size_t i = 0; i < kEnrollNullifierShaMaxBytes; ++i) {
    enroll_nullifier_input[i] = lc.template vinput<8>();
  }
  std::vector<EnrollNullifierShaBw> enroll_nullifier_input_bw(
      kEnrollNullifierShaBlocks);
  for (size_t b = 0; b < kEnrollNullifierShaBlocks; ++b) {
    enroll_nullifier_input_bw[b].input(lc);
  }

  // MAC witnesses (prover's `ap` halves) — four bound messages.
  MACHWitness mac_witness_e;
  mac_witness_e.input(lc);
  MACHWitness mac_witness_e2;
  mac_witness_e2.input(lc);
  MACHWitness mac_witness_spki_x;
  mac_witness_spki_x.input(lc);
  MACHWitness mac_witness_spki_y;
  mac_witness_spki_y.input(lc);

  // ---- Constraints ----
  // Invariant 9 — context hash.
  context_hasher.assert_message_hash(context_numb, context_in.data(),
                                     context_hash, context_bw.data());

  const typename LC::v8 zz = lc.template vbit<8>(0);

  // Invariant 5a.
  std::vector<typename LC::v8> nonce_window(kNonceHexLen);
  routing.template shift<typename LC::v8, kSignedContentLogN>(
      json_nonce_offset, kNonceHexLen, nonce_window.data(), kMaxSignedContent,
      signed_content.data(), zz, /*unroll=*/3);
  breq.assert_eq(nonce_window.data(), nonce_hex.data(), kNonceHexLen);

  // Invariant 5b.
  hex_decode.assert_decodes(nonce_hex.data(), nonce_bytes.data(),
                            nonce_nibbles.data(), kNonceBytes);

  // Invariant 6.
  auto ctx_len = context_hasher.template derive_byte_len<kContextLenBits>(
      context_in.data(), context_numb);
  std::vector<typename LC::v8> ctx_window(kContextMaxBytes);
  routing.template shift<typename LC::v8, kSignedContentLogN>(
      json_context_offset, kContextMaxBytes, ctx_window.data(),
      kMaxSignedContent, signed_content.data(), zz, /*unroll=*/3);
  assert_range_equals_masked<LC, kContextMaxBytes, kContextLenBits>(
      lc, context_in.data(), ctx_window.data(), ctx_len);

  // Invariant 10.
  std::vector<typename LC::v8> decl_window(kDeclarationLen);
  routing.template shift<typename LC::v8, kSignedContentLogN>(
      json_declaration_offset, kDeclarationLen, decl_window.data(),
      kMaxSignedContent, signed_content.data(), zz, /*unroll=*/3);
  std::vector<typename LC::v8> decl_expected(kDeclarationLen);
  for (size_t i = 0; i < kDeclarationLen; ++i) {
    decl_expected[i] = lc.template vbit<8>(kDeclarationPhrase[i]);
  }
  breq.assert_eq(decl_window.data(), decl_expected.data(), kDeclarationLen);

  // Invariant 2b — message_digest == SHA-256(signed_content).
  typename LC::v256 message_digest_v256;
  for (size_t j = 0; j < 256; ++j) {
    size_t byte_idx = (255 - j) / 8;
    size_t bit_idx = j % 8;
    message_digest_v256[j] = message_digest[byte_idx][bit_idx];
  }
  signed_content_hasher.assert_message_hash(
      signed_content_numb, signed_content.data(), message_digest_v256,
      signed_content_bw.data());

  // Invariant 1 — SHA-256(cert_tbs) == e_digest_bytes.
  typename LC::v256 e_digest_v256_flatsha;
  for (size_t j = 0; j < 256; ++j) {
    size_t byte_idx = (255 - j) / 8;
    size_t bit_idx = j % 8;
    e_digest_v256_flatsha[j] = e_digest_bytes[byte_idx][bit_idx];
  }
  cert_tbs_hasher.assert_message_hash(cert_tbs_numb, cert_tbs.data(),
                                      e_digest_v256_flatsha,
                                      cert_tbs_bw.data());

  // Invariant 2a — SHA-256(signedAttrs_canonical) == e2_digest_bytes.
  typename LC::v256 e2_digest_v256_flatsha;
  for (size_t j = 0; j < 256; ++j) {
    size_t byte_idx = (255 - j) / 8;
    size_t bit_idx = j % 8;
    e2_digest_v256_flatsha[j] = e2_digest_bytes[byte_idx][bit_idx];
  }
  signed_attrs_hasher.assert_message_hash(
      signed_attrs_numb, signed_attrs.data(),
      e2_digest_v256_flatsha, signed_attrs_bw.data());

  // Invariant 2c — messageDigest in signedAttrs == message_digest.
  std::vector<typename LC::v8> sa_md_window(kSignedAttrsMdWindowLen);
  routing.template shift<typename LC::v8, kSignedAttrsLenBits>(
      signed_attrs_md_offset, kSignedAttrsMdWindowLen, sa_md_window.data(),
      kSignedAttrsMaxBytes, signed_attrs.data(), zz, /*unroll=*/3);
  std::vector<typename LC::v8> sa_md_prefix_expected(kSignedAttrsMdPrefixLen);
  for (size_t i = 0; i < kSignedAttrsMdPrefixLen; ++i) {
    sa_md_prefix_expected[i] = lc.template vbit<8>(kSignedAttrsMdPrefix[i]);
  }
  breq.assert_eq(sa_md_window.data(), sa_md_prefix_expected.data(),
                 kSignedAttrsMdPrefixLen);
  breq.assert_eq(&sa_md_window[kSignedAttrsMdPrefixLen],
                 message_digest.data(), kMessageDigestLen);

  // SPKI extraction from cert_tbs.
  std::vector<typename LC::v8> spki_window(kSpkiWindowLen);
  routing.template shift<typename LC::v8, kCertTbsLenBits>(
      cert_tbs_spki_offset, kSpkiWindowLen, spki_window.data(),
      kCertTbsMaxBytes, cert_tbs.data(), zz, /*unroll=*/3);
  std::vector<typename LC::v8> spki_prefix_expected(kSpkiPrefixLen);
  for (size_t i = 0; i < kSpkiPrefixLen; ++i) {
    spki_prefix_expected[i] = lc.template vbit<8>(kSpkiP256Prefix[i]);
  }
  breq.assert_eq(spki_window.data(), spki_prefix_expected.data(),
                 kSpkiPrefixLen);
  typename LC::v8 expected_sec1_04 = lc.template vbit<8>(0x04);
  breq.assert_eq(&spki_window[kSpkiPrefixLen], &expected_sec1_04, 1);

  const size_t kSpkiXStart = kSpkiPrefixLen + 1;
  const size_t kSpkiYStart = kSpkiXStart + kSpkiXYLen;
  typename LC::v256 spki_x_v256_mac;
  typename LC::v256 spki_y_v256_mac;
  for (size_t j = 0; j < 256; ++j) {
    size_t le_byte_idx = j / 8;
    size_t be_byte_idx = kSpkiXYLen - 1 - le_byte_idx;
    size_t bit_idx = j % 8;
    spki_x_v256_mac[j] = spki_window[kSpkiXStart + be_byte_idx][bit_idx];
    spki_y_v256_mac[j] = spki_window[kSpkiYStart + be_byte_idx][bit_idx];
  }

  // === Stable-ID extraction (v13: variable L; same as v16) =================
  std::vector<typename LC::v8> sn_window(kSubjectSnWindowLen);
  routing.template shift<typename LC::v8, kCertTbsLenBits>(
      subject_sn_offset, kSubjectSnWindowLen, sn_window.data(),
      kCertTbsMaxBytes, cert_tbs.data(), zz, /*unroll=*/3);

  // 7 truly-constant DER anchor bytes.
  for (size_t k = 0; k < 7; ++k) {
    size_t idx = kSubjectSnAnchorConstIdx[k];
    typename LC::v8 anchor_byte = lc.template vbit<8>(kSubjectSnAnchor[idx]);
    breq.assert_eq(&sn_window[idx], &anchor_byte, 1);
  }
  // S == L + 7; kStableIdMinLen <= L <= kStableIdMaxLen.
  const typename LC::v8& sn_len_l = sn_window[8];
  const typename LC::v8& sn_len_s = sn_window[1];
  {
    typename LC::v8 l_plus_7 = lc.vadd(sn_len_l, uint64_t{7});
    lc.vassert_eq(sn_len_s, l_plus_7);
    lc.assert1(lc.lnot(lc.vlt(sn_len_l, uint64_t{kStableIdMinLen})));
    lc.assert1(lc.vleq(sn_len_l, uint64_t{kStableIdMaxLen}));
  }
  // ETSI `[A-Z]{5}-` prefix.
  {
    typename LC::v8 dash = lc.template vbit<8>(0x2D);
    breq.assert_eq(&sn_window[kSubjectSnAnchorLen + 5], &dash, 1);
    for (size_t i = 0; i < 5; ++i) {
      const typename LC::v8& c = sn_window[kSubjectSnAnchorLen + i];
      lc.assert1(lc.lnot(lc.vlt(c, uint64_t{0x41})));
      lc.assert1(lc.vleq(c, uint64_t{0x5A}));
    }
  }
  // Dual-match range check.
  lc.assert1(lc.vlt(subject_dn_start_offset, subject_sn_offset));

  // === Invariant 12 — enroll_nullifier (variable-length, retained v18) =====
  // Identical to v16 — only the public-input layout changed (reference_date
  // is inserted AFTER enroll_nullifier_target).
  {
    // (a) Domain-separation tag at byte 0.
    typename LC::v8 ds_tag = lc.template vbit<8>(kDsTagEnrollNullifier);
    breq.assert_eq(&enroll_nullifier_input[0], &ds_tag, 1);

    typename LC::v8 pad80 = lc.template vbit<8>(0x80);
    typename LC::v8 pad00 = lc.template vbit<8>(0x00);

    // (b) stable_id[0..L] at buffer bytes [1 .. 1+L).
    for (size_t j = 0; j < kStableIdMaxLen; ++j) {
      typename LC::BitW in_id = lc.vlt(j, sn_len_l);
      typename LC::BitW eq =
          lc.veq(enroll_nullifier_input[1 + j],
                 sn_window[kSubjectSnAnchorLen + j]);
      lc.assert_implies(in_id, eq);
    }

    // (c) ENROLL_DOMAIN_SEP[16] at buffer bytes [1+L .. 1+L+16).
    for (size_t m = 0; m < kEnrollDomainSepLen; ++m) {
      typename LC::v8 ds_byte = lc.template vbit<8>(kEnrollDomainSep[m]);
      size_t i_lo = 1 + kStableIdMinLen + m;
      size_t i_hi = 1 + kStableIdMaxLen + m;
      for (size_t i = i_lo; i <= i_hi; ++i) {
        typename LC::BitW is_here = lc.veq(sn_len_l, uint64_t{i - 1 - m});
        typename LC::BitW eq = lc.veq(enroll_nullifier_input[i], ds_byte);
        lc.assert_implies(is_here, eq);
      }
    }

    // (d) SHA-256 0x80 pad at buffer index `1 + L + 16` = L + 17.
    for (size_t i = kStableIdMinLen + 17; i <= kStableIdMaxLen + 17; ++i) {
      typename LC::BitW is_here = lc.veq(sn_len_l, uint64_t{i - 17});
      typename LC::BitW eq = lc.veq(enroll_nullifier_input[i], pad80);
      lc.assert_implies(is_here, eq);
    }

    // (e) zero pad between 0x80 and the 64-bit length field.
    for (size_t i = kStableIdMinLen + 18; i < 56; ++i) {
      typename LC::BitW is_zero = lc.vleq(sn_len_l, uint64_t{i - 18});
      typename LC::BitW eq = lc.veq(enroll_nullifier_input[i], pad00);
      lc.assert_implies(is_zero, eq);
    }
    for (size_t i = 56; i < 62; ++i) {
      breq.assert_eq(&enroll_nullifier_input[i], &pad00, 1);
    }

    // (f) 64-bit BE length field low 2 bytes at [62..64).
    {
      typename LC::v16 l_ext =
          lc.vappend(sn_len_l, lc.template vbit<8>(0));
      typename LC::v16 raw_len = lc.vadd(l_ext, uint64_t{17});
      typename LC::v16 bit_len = lc.vshl(raw_len, 3);
      typename LC::v8 len_lo = lc.template slice<0, 8>(bit_len);
      typename LC::v8 len_hi = lc.template slice<8, 16>(bit_len);
      lc.vassert_eq(enroll_nullifier_input[62], len_hi);
      lc.vassert_eq(enroll_nullifier_input[63], len_lo);
    }

    // SHA block count fixed = 1.
    typename LC::v8 numb_const =
        lc.template vbit<8>(kEnrollNullifierShaBlocks);

    EnrollNullifierHash(lc).assert_message_hash(
        numb_const, enroll_nullifier_input.data(),
        enroll_nullifier_target, enroll_nullifier_input_bw.data());
  }

  // === 3b adulthood invariant ==============================================
  // (A) Country gate (UA-only for 3b).
  adulthood::assert_country_ua(lc, breq, sn_window);

  // (B) + (C) UA UNZR routing + 8-byte ASCII DOB extraction +
  //           per-byte 0x30..0x39 range check.
  std::array<typename LC::v8, adulthood::kUnzrDobLen> dob_ascii;
  adulthood::route_unzr_and_extract_dob<LC, ByteRangeEqC, RoutingC>(
      lc, breq, routing, unzr_offset_in_tbs, cert_tbs, zz, dob_ascii);

  // (D) Age check: `dob_int + 180000 <= reference_date_int`.
  adulthood::assert_age_18plus<LC>(lc, dob_ascii, reference_date);

  // === Cross-field MAC binding ============================================
  typename LC::v256 e_digest_v256_mac;
  typename LC::v256 e2_digest_v256_mac;
  for (size_t j = 0; j < 256; ++j) {
    size_t le_byte_idx = j / 8;
    size_t be_byte_idx = kCertTbsDigestLen - 1 - le_byte_idx;
    size_t bit_idx = j % 8;
    e_digest_v256_mac[j]  = e_digest_bytes [be_byte_idx][bit_idx];
    e2_digest_v256_mac[j] = e2_digest_bytes[be_byte_idx][bit_idx];
  }

  MACH mac_check(lc);
  typename LC::EltW mac_e_vals     [kMacValuesPerMessage];
  typename LC::EltW mac_e2_vals    [kMacValuesPerMessage];
  typename LC::EltW mac_spki_x_vals[kMacValuesPerMessage];
  typename LC::EltW mac_spki_y_vals[kMacValuesPerMessage];
  for (size_t i = 0; i < kMacValuesPerMessage; ++i) {
    mac_e_vals     [i] = mac_pub[kMacMsgIdxE     * kMacValuesPerMessage + i];
    mac_e2_vals    [i] = mac_pub[kMacMsgIdxE2    * kMacValuesPerMessage + i];
    mac_spki_x_vals[i] = mac_pub[kMacMsgIdxSpkiX * kMacValuesPerMessage + i];
    mac_spki_y_vals[i] = mac_pub[kMacMsgIdxSpkiY * kMacValuesPerMessage + i];
  }
  typename LC::EltW av_h = mac_pub[kTotalMacValues];
  mac_check.verify_mac(mac_e_vals,      av_h, e_digest_v256_mac,  mac_witness_e);
  mac_check.verify_mac(mac_e2_vals,     av_h, e2_digest_v256_mac, mac_witness_e2);
  mac_check.verify_mac(mac_spki_x_vals, av_h, spki_x_v256_mac,    mac_witness_spki_x);
  mac_check.verify_mac(mac_spki_y_vals, av_h, spki_y_v256_mac,    mac_witness_spki_y);

  return Q.mkcircuit(/*nc=*/1);
}

// Sig-circuit builder — byte-identical to v16.
std::unique_ptr<Circuit<Fp256Base>> build_sig_circuit() {
  QuadCircuit<Fp256Base> Q(p256_base);
  const CB256 cbk(&Q);
  const LC256 lc(&cbk, p256_base);

  typename LC256::EltW root_pk_x = lc.eltw_input();
  typename LC256::EltW root_pk_y = lc.eltw_input();
  typename LC256::v128 mac_pub[kTotalMacValues + 1];
  for (size_t i = 0; i < kTotalMacValues + 1; ++i) {
    mac_pub[i] = lc.template vinput<128>();
  }

  Q.private_input();

  typename LC256::EltW holder_pk_x = lc.eltw_input();
  typename LC256::EltW holder_pk_y = lc.eltw_input();

  typename LC256::EltW e_wit  = lc.eltw_input();
  typename LC256::EltW e2_wit = lc.eltw_input();

  P7sSigWitness sig_witness;
  sig_witness.input(lc);

  P7sSigCircuit sig_gadget(lc, p256, n256_order);
  typename LC256::v128 mac_e_vals     [kMacValuesPerMessage]{};
  typename LC256::v128 mac_e2_vals    [kMacValuesPerMessage]{};
  typename LC256::v128 mac_spki_x_vals[kMacValuesPerMessage]{};
  typename LC256::v128 mac_spki_y_vals[kMacValuesPerMessage]{};
  for (size_t i = 0; i < kMacValuesPerMessage; ++i) {
    mac_e_vals     [i] = mac_pub[kMacMsgIdxE     * kMacValuesPerMessage + i];
    mac_e2_vals    [i] = mac_pub[kMacMsgIdxE2    * kMacValuesPerMessage + i];
    mac_spki_x_vals[i] = mac_pub[kMacMsgIdxSpkiX * kMacValuesPerMessage + i];
    mac_spki_y_vals[i] = mac_pub[kMacMsgIdxSpkiY * kMacValuesPerMessage + i];
  }
  typename LC256::v128 av_s{};
  av_s = mac_pub[kTotalMacValues];

  sig_gadget.assert_signature(root_pk_x, root_pk_y, holder_pk_x, holder_pk_y,
                              e_wit, e2_wit,
                              mac_e_vals, mac_e2_vals,
                              mac_spki_x_vals, mac_spki_y_vals,
                              av_s, sig_witness);

  return Q.mkcircuit(/*nc=*/1);
}

const Circuit<F>& get_hash_circuit() {
  static std::mutex m;
  static std::unique_ptr<Circuit<F>> c;
  std::lock_guard<std::mutex> lock(m);
  if (!c) {
    c = build_hash_circuit();
  }
  return *c;
}

const Circuit<Fp256Base>& get_sig_circuit() {
  static std::mutex m;
  static std::unique_ptr<Circuit<Fp256Base>> c;
  std::lock_guard<std::mutex> lock(m);
  if (!c) {
    c = build_sig_circuit();
  }
  return *c;
}
}  // namespace
}  // namespace p7s
}  // namespace proofs

extern "C" {
// ===================== Regular+adult circuit byte-dump =====================
//
// Serialize the static p7s regular+adult hash + sig circuits to malloc'd
// byte buffers. Same wire format as `p7s_dump_circuits` and
// `p7s_dump_privacy_circuits`. Used by `circuit-tool` to regenerate
// `p7s_circuit_adult.bin.zst`.
P7sErrorCode p7s_dump_adult_circuits(uint8_t** hash_out, size_t* hash_len_out,
                                     uint8_t** sig_out, size_t* sig_len_out) {
  using namespace proofs;
  using namespace proofs::p7s;

  if (hash_out == nullptr || hash_len_out == nullptr ||
      sig_out == nullptr || sig_len_out == nullptr) {
    return P7S_NULL_INPUT;
  }

  std::vector<uint8_t> hash_bytes;
  {
    const F Fs;
    const Circuit<F>& c_hash = get_hash_circuit();
    CircuitRep<F> cr(Fs, GF2_128_ID);
    cr.to_bytes(c_hash, hash_bytes);
  }

  std::vector<uint8_t> sig_bytes;
  {
    const Circuit<Fp256Base>& c_sig = get_sig_circuit();
    CircuitRep<Fp256Base> cr(p256_base, P256_ID);
    cr.to_bytes(c_sig, sig_bytes);
  }

  uint8_t* h = static_cast<uint8_t*>(malloc(hash_bytes.size()));
  if (!h) return P7S_MEMORY_FAILURE;
  uint8_t* s = static_cast<uint8_t*>(malloc(sig_bytes.size()));
  if (!s) {
    free(h);
    return P7S_MEMORY_FAILURE;
  }
  memcpy(h, hash_bytes.data(), hash_bytes.size());
  memcpy(s, sig_bytes.data(), sig_bytes.size());

  *hash_out = h;
  *hash_len_out = hash_bytes.size();
  *sig_out = s;
  *sig_len_out = sig_bytes.size();
  return P7S_SUCCESS;
}

}  // extern "C"
