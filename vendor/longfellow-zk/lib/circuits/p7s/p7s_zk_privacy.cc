// Copyright 2026 Oleksandr Vovkotrub. Apache-2.0.
//
// =====================================================================
// p7s PRIVACY circuit variant — schema v17 (3a, verification modes).
// =====================================================================
//
// A build-time copy of the v16 p7s circuit (`p7s_zk.cc`) with invariant
// 12 (`enroll_nullifier`) and its 256-wire public output REMOVED. This
// is the "privacy" / personhood-only verification mode: the proof
// attests the holder controls a QES whose signer cert chains to
// `issuer_pk` (invariant 1) and signed the CAdES declaration over a
// fresh nonce/context (invariants 2a/2b/2c, 5, 6, 9, 10) — but emits
// NO Sybil-linkable identity output. `/authorize` mints a per-login
// random `sub`; there is no account, no uniqueness.
//
// Delta vs. v16 (`p7s_zk.cc`):
//   * `enroll_nullifier` v256 public output — DELETED.
//   * invariant 12's `enroll_nullifier` DERIVATION (the SHA preimage
//     buffer + block witnesses + assert_message_hash) — DELETED. The
//     X.520 serialNumber is no longer hashed, derived, or emitted.
//   * the ETSI `[A-Z]{5}-` natural-person prefix check on the X.520
//     serialNumber — RETAINED as a standalone natural-person
//     invariant: window routing + the 7-byte DER anchor + the
//     `S == L + 7` length link + the ETSI prefix assertion + the
//     subject/issuer dual-match range check. `eidas-qes-personhood`
//     must mean a real human, so an organisational-seal cert (no
//     natural-person serialNumber) is rejected. The serialNumber
//     bytes stay a private internal witness — constrained by the
//     prefix check, never extracted, derived, or emitted.
//   * `kBlobSchemaVersion` 16 -> 17; transcript seed
//     "p7s-16-hash" -> "p7s-17-hash".
//   * hash-circuit public inputs: 778 -> 522. The sig circuit is
//     byte-identical to v16.
//
// Prove/verify for this circuit is the pure-Rust host path
// (`crates/p7s`, `crates/longfellow`); this file exposes ONLY the
// build-time `p7s_dump_privacy_circuits` entry that `circuit-tool`
// uses to regenerate `p7s_circuit_privacy.bin.zst`. The historical
// schema-history comment below is retained verbatim as the shared
// v1..v16 lineage this variant forks from.
// =====================================================================
//
// Invariants enforced by the current circuit:
//   (9)  context_hash == SHA-256(context_bytes)                 — Task 1b
//   (4)  signed_content[pk_offset..+130] == pk_hex              — Task 20
//        AND pk_hex decodes to public.pk (65 bytes)             — Task 20
//   (5)  signed_content[nonce_offset..+64] == nonce_hex         — Task 21
//        AND nonce_hex decodes to public.nonce (32 bytes)       — Task 21
//   (6)  signed_content[ctx_offset..+ctx_len] == context_bytes  — Task 22
//   (10) signed_content[decl_offset..+510] == kDeclarationPhrase — Task 23
//   (2b) message_digest == SHA-256(signed_content)              — Task 24
//  (25a) cross-field MAC plumbing (sentinel)                     — Task 25
//   (1)  signer-cert ECDSA signature verifies over cert_tbs — Task 29
//        under the compile-time trust-anchor root pubkey (TestAnchorA
//        post-#43a; kTrustAnchors[0] in the submodule table),
//        with `e = SHA-256(cert_tbs)` MAC-bound across hash/sig
//        circuits (replaces the 25a sentinel).
//   (2a) CMS content signature verifies over signedAttrs         — Task 26
//        (CAdES-canonical form, [0] IMPLICIT 0xA0 rewritten to
//        0x31 SET OF) under the user's holder public key (=
//        invariant 4's pk_bytes). Digest `e2 = SHA-256(
//        signedAttrs_rewritten)` is MAC-bound as a 2nd message.
//   (2c) blob.message_digest byte-equals the 32-byte OCTET STRING — Task 31
//        value embedded in signed_attrs at the messageDigest
//        attribute. Together with invariant 2b, this binds the
//        in-circuit hashed `signed_content` to the bytes the
//        content signature actually attests to. Host-witnessed
//        offset `signed_attrs_md_offset` + 17-byte CMS
//        messageDigest DER anchor on-wire.
//   (12) enroll_nullifier == SHA-256(0x02 || stable_id[0..L] ||
//        ENROLL_DOMAIN_SEP) — the cross-app Sybil-resistance output.
//        stable_id is the variable-length X.520 serialNumber value
//        (OID 2.5.4.5) embedded in cert_tbs's Subject DN, gated by a
//        9-byte DER anchor + the range check
//        `subject_sn_offset > subject_dn_start_offset` (guards against
//        the Issuer DN's serialNumber, an identical ATV shape).
//        256-bit public output `enroll_nullifier`.
//
// -----------------------------------------------------------------------------
// Blob protocol — schema history
// -----------------------------------------------------------------------------
//   v1 (Task 1a, 1b): typed C args for context_hash + context_bytes.
//                     Removed in Task 20 in favor of byte-blobs so additional
//                     witness fields can land without per-task ABI churn.
//
//   v2 (Task 20):
//     Witness blob (little-endian):
//       u32  version                = 2
//       u32  context_len            in [0, 32]
//       u8   context[32]            padded with zeros
//       u32  signed_content_len     in [0, 1024]
//       u8   signed_content[1024]   padded with zeros
//       u32  json_pk_offset         relative to signed_content; + 130 <= 1024
//       u8   pk_hex[130]            ASCII lowercase hex
//
//     Public blob (little-endian):
//       u32  version                = 2
//       u8   context_hash[32]
//       u8   pk[65]
//
//   v3 (Task 21): adds nonce field appended to both blobs.
//     Witness blob extends v2 with:
//       u32  json_nonce_offset      relative to signed_content; + 64 <= 1024
//       u8   nonce_hex[64]          ASCII lowercase hex
//
//     Public blob extends v2 with:
//       u8   nonce[32]              decoded freshness nonce
//
//   v4 (Task 22): adds json_context_offset to the witness; public blob
//                 unchanged. Context byte-length is derived in-circuit
//                 from the SHA padding via FlatSHA256Circuit::find_len —
//                 no independent context_len wire, which forecloses any
//                 length-inconsistency attack between SHA and byte-eq.
//     Witness blob extends v3 with:
//       u32  json_context_offset    relative to signed_content;
//                                   + context_len <= 1024 (enforced with
//                                   the conservative bound ≤ 1024 - 32 here,
//                                   since the context can be at most 32 bytes).
//
//   v5 (Task 23): adds json_declaration_offset to the witness; public
//                 blob unchanged. The declaration length is a compile-
//                 time constant (`kDeclarationLen = 510`) and the
//                 phrase itself (`kDeclarationPhrase`) is a circuit-side
//                 literal — so there is no length or content wire, just
//                 the locator offset into signed_content.
//     Witness blob extends v4 with:
//       u32  json_declaration_offset  relative to signed_content;
//                                     + kDeclarationLen <= 1024.
//
//   v6 (Task 24): adds a SHA-256 hash of signed_content against a
//                 prover-claimed message_digest. signed_content stays
//                 as raw bytes + zero padding in the blob — the host
//                 filler computes the SHA Merkle-Damgård padding
//                 off-circuit and pushes the padded buffer into the
//                 signed_content[] circuit wires. The circuit treats
//                 `signed_content_len` as a host-side filler parameter
//                 only (same discipline Task 22 applied to context_len:
//                 circuit-side length derivable from SHA padding).
//     Witness blob extends v5 with:
//       u8   message_digest[32]       prover-claimed SHA-256(signed_content)
//
//   v7 (Task 25a): no blob schema change — witness and public blobs
//                  stay identical to v6. The split that happens here
//                  is proof-format only: the single GF(2^128) circuit
//                  gains a MAC-binding public input (2 mac values + 1
//                  av, all GF(2^128) native), and a second circuit over
//                  Fp256Base is introduced that carries the same MAC
//                  primitive in the Fp256 field. The two circuits share
//                  a transcript, and a non-zero sentinel is bound by
//                  both MACs.
//
//   v8 (Task 29): real ECDSA verification + SHA-256(cert_tbs) MAC
//                 binding. The sentinel is gone; the sig circuit now
//                 instantiates `VerifyCircuit<LC, Fp256Base, P256>`
//                 against the hardcoded DIIA QTSP 2311 root pubkey,
//                 and the MAC-bound value is the cert_tbs digest
//                 computed in the hash circuit.
//     Witness blob extends v7 with:
//       u32  cert_tbs_len           in [0, 2039]
//       u8   cert_tbs[2048]         raw bytes + zero pad; filler SHA-pads
//       u8   cert_sig_r[32]         big-endian scalar (DER-parsed in Rust)
//       u8   cert_sig_s[32]         big-endian scalar
//     Public blob unchanged from v7 (root_pk is a compile-time
//       constant at the circuit-build site, not a public input).
//     Extended proof-output format:
//       u32  schema_version(= 8)
//       u8   macs_b[32]             2 × GF(2^128) values = MAC of
//                                   `e = SHA-256(cert_tbs)` (low+high)
//       u8   hash_zk[...]           ZkProof<GF2_128>, self-delimited
//       u8   sig_zk[...]            ZkProof<Fp256Base>, self-delimited
//
//   v11 (Task 34): nullifier from stable-ID — invariant 7. The 256-bit
//                  public output `nullifier` is derived in-circuit as
//                  `SHA-256(stable_id[16] || context_raw[..ctx_len])`,
//                  where `stable_id` is the 16-byte value of the X.520
//                  serialNumber attribute (OID 2.5.4.5) embedded in
//                  cert_tbs's Subject DN (DIIA RNOKPP format: `TINUA-`
//                  + 10 digits). Three new host-witnessed fields extend
//                  the witness blob:
//                    `subject_sn_offset_in_tbs`        offset of 9-byte
//                                                     DER anchor in
//                                                     cert_tbs (370 for
//                                                     current fixtures).
//                    `subject_dn_start_offset_in_tbs`  offset of outer
//                                                     Subject DN
//                                                     SEQUENCE in
//                                                     cert_tbs (294 for
//                                                     current fixtures
//                                                     — feeds the
//                                                     dual-match range
//                                                     check).
//                    `trust_anchor_index`              selects which
//                                                     kTrustAnchors[]
//                                                     entry the sig
//                                                     circuit's cert-
//                                                     sig ECDSA runs
//                                                     under. #34 left
//                                                     this as a
//                                                     placeholder;
//                                                     #36 activated
//                                                     it with an
//                                                     in-circuit
//                                                     `vlt(index,
//                                                      kTrustAnchorCount)`
//                                                     bound check +
//                                                     host-side
//                                                     mirror.
//                  The public blob gains `nullifier[32]` +
//                  `trust_anchor_index u32`. Hash-circuit public inputs
//                  grow by 32×v8 (nullifier) + v32 (trust_anchor_index)
//                  between `nonce_bytes` and the MAC region — MAC
//                  indexing shifts by 288 bits.
//                  Dual-match protection: the 9-byte DER anchor appears
//                  at BOTH the subject DN serialNumber AND the issuer
//                  DN serialNumber (both attributes share the same
//                  X.520 ATV shape). The
//                  in-circuit range check
//                  `subject_sn_offset_in_tbs >
//                   subject_dn_start_offset_in_tbs`
//                  rejects any offset pointing before the subject DN,
//                  which includes the entire issuer DN block. Without
//                  this check a prover could bind `nullifier` to the
//                  issuer's stable ID — defeating the anti-replay
//                  guarantee.
//                  v1 constraint: stable-ID length is fixed at 16
//                  bytes (DIIA RNOKPP). Non-DIIA QTSPs with different
//                  lengths deferred to Task #37.
//     Witness blob extends v10 with:
//       u32 subject_sn_offset_in_tbs
//       u32 subject_dn_start_offset_in_tbs
//       u32 trust_anchor_index       (bound-checked against
//                                     kTrustAnchorCount by Task #36)
//     Public blob extends v10 with:
//       u8  nullifier[32]
//       u32 trust_anchor_index
//     Transcript seed "p7s-7-hash".
//
//   v10 (Task 31): messageDigest binding — invariant 2c. The 32-byte
//                  OCTET STRING value of the CMS messageDigest
//                  attribute (embedded inside signed_attrs) is asserted
//                  to byte-equal blob.message_digest[32] (already bound
//                  to SHA-256(signed_content) by invariant 2b). A new
//                  host-witnessed u32 wire `signed_attrs_md_offset`
//                  locates the messageDigest Attribute SEQUENCE tag
//                  (0x30) within signed_attrs; the circuit asserts a
//                  17-byte DER anchor at window[0..17] and the 32-byte
//                  digest equality at window[17..49]. Anchor is NOT
//                  unique within signed_attrs (the nested
//                  contentTimestamp TSA token contains its own
//                  messageDigest with the same 17-byte prefix), but
//                  SHA-256 preimage resistance makes a dual-offset
//                  attack infeasible — see §6.2 of
//                  docs/superpowers/specs/handoff-31-messagedigest-binding.md.
//     Witness blob extends v9 with:
//       u32  signed_attrs_md_offset   offset of messageDigest Attribute
//                                     SEQUENCE tag (0x30) WITHIN
//                                     signed_attrs (= md_value_offset - 17).
//                                     Host-witnessed — current
//                                     fixtures measure 60 but the
//                                     underlying BER ordering is an
//                                     implementation choice of the
//                                     signer, not a canonical form,
//                                     so a re-issuance could shift it.
//     Public blob unchanged from v9. Transcript seed "p7s-31-hash".
//
//   v9 (Task 26): CMS content signature over signedAttrs — invariant 2a.
//                 The hash circuit computes a SECOND SHA-256, this time
//                 over the CAdES-canonical signedAttrs (witnessed form
//                 is `[0xA0, body[1..]]`; circuit rewrites the first
//                 byte to `0x31` and hashes the result — an in-circuit
//                 IMPLICIT→SET rewrite that only costs one const vbit
//                 plus a byte-equality assertion on the witness's
//                 first byte). The sig circuit instantiates a SECOND
//                 `VerifyCircuit` against the user's `holder_pk` (the
//                 same bytes invariant 4 constrains on the hash side;
//                 parsed host-side from `pub.pk` and supplied as
//                 Fp256Base X + Y public inputs on the sig circuit).
//                 `e2 = SHA-256(signedAttrs_rewritten)` joins `e` as a
//                 MAC-bound message.
//     Witness blob extends v8 with:
//       u32  signed_attrs_len       in [0, 1527]
//       u8   signed_attrs[1536]     raw bytes + zero pad; first byte MUST
//                                   be 0xA0 ([0] IMPLICIT tag as in p7s);
//                                   filler SHA-pads after rewriting [0]
//                                   to 0x31.
//       u8   content_sig_r[32]      big-endian scalar (DER-parsed in Rust)
//       u8   content_sig_s[32]      big-endian scalar
//     Public blob unchanged from v8. Sig-circuit holder_pk X/Y are
//       derived host-side from `pub.pk[1..33]` / `pub.pk[33..65]` (SEC1
//       big-endian), converted to Fp256Base Montgomery form, and
//       pushed as sig-circuit public-input EltWs. Host-side the
//       verifier enforces pk[0] == 0x04; the hash circuit additionally
//       asserts `pk_bytes[0] == 0x04` on the wire level.
//     Extended proof-output format:
//       u32  schema_version(= 9)
//       u8   macs_b[64]             4 × GF(2^128) values = MAC of
//                                   `e` (low+high) + `e2` (low+high)
//       u8   hash_zk[...]           ZkProof<GF2_128>, self-delimited
//       u8   sig_zk[...]            ZkProof<Fp256Base>, self-delimited
// -----------------------------------------------------------------------------

#include "p7s_zk.h"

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
// v17 (privacy variant): NullifierHash + EnrollCommitHash (v16
// deletions) and EnrollNullifierHash (invariant 12, deleted here) are
// all absent — the privacy circuit computes no identity SHA targets.
using ByteRangeEqC = ByteRangeEq<LC>;
using HexDecodeC = HexDecode<LC>;
using RoutingC = Routing<LC>;
using ContextShaBw = ContextHash::ShaBlockWitness;
using SignedContentShaBw = SignedContentHash::ShaBlockWitness;
using CertTbsShaBw = CertTbsHash::ShaBlockWitness;
using SignedAttrsShaBw = SignedAttrsHash::ShaBlockWitness;

// 26-byte P-256 SPKI DER prefix — kept in both the host parser
// (`crates/zk-eidas-p7s/src/parser.rs`) and the hash circuit's
// anchor assertion. Any change requires updating both sites.
constexpr uint8_t kSpkiP256Prefix[kSpkiPrefixLen] = {
    0x30, 0x59,                                    // SPKI SEQUENCE hdr (l=89)
    0x30, 0x13,                                    // AlgId SEQUENCE hdr (l=19)
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,      // OID id-ecPublicKey
    0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,      // OID prime256v1 (P-256)
    0x03, 0x01, 0x07,
    0x03, 0x42, 0x00,                              // BIT STRING hdr (l=66,
                                                   //                unused=0)
};

// 9-byte X.520 serialNumber attribute DER prefix. Of the 9 bytes only
// 7 are truly constant — the SEQUENCE tag `30` (index 0), the OID
// `06 03 55 04 05` (indices 2..6), and the PrintableString tag `13`
// (index 7). The two length bytes are `S` (index 1, ATV SEQUENCE
// content length = L + 7) and `L` (index 8, PrintableString value
// length); the circuit asserts only the 7 constant bytes and binds
// `S == L + 7` separately. v17 (privacy) RETAINS this anchor — the
// natural-person invariant routes a window over it and asserts the
// ETSI `[A-Z]{5}-` prefix; only the enroll_nullifier DERIVATION that
// v16 layered on top is removed.
constexpr uint8_t kSubjectSnAnchor[kSubjectSnAnchorLen] = {
    0x30, 0x17,                                    // ATV SEQUENCE (l=S; 0x17=23
                                                   //              for L=16)
    0x06, 0x03, 0x55, 0x04, 0x05,                  // OID 2.5.4.5 (serialNumber)
    0x13, 0x10,                                    // PrintableString (l=L;
                                                   //              0x10=16)
};

// Indices within the 9-byte anchor of the 7 TRULY CONSTANT bytes:
// tag 0x30, OID 06 03 55 04 05, tag 0x13. Indices 1 (S) and 8 (L) are
// length-dependent and excluded — bound via `S == L + 7` and
// `kStableIdMinLen <= L <= kStableIdMaxLen` instead.
constexpr size_t kSubjectSnAnchorConstIdx[7] = {0, 2, 3, 4, 5, 6, 7};

// 17-byte CMS messageDigest attribute DER prefix (RFC 5652). Fixed for
// all CMS SignedData whose messageDigest is SHA-256 (all modern CAdES
// p7s): Attribute SEQUENCE hdr + OID messageDigest + SET OF hdr +
// OCTET STRING hdr. The 32-byte SHA-256 value follows at window[17].
// Mirrored in `crates/zk-eidas-p7s/src/parser.rs`'s
// `CMS_MESSAGE_DIGEST_ATTR_PREFIX` and in parse_witness_blob below.
constexpr uint8_t kSignedAttrsMdPrefix[kSignedAttrsMdPrefixLen] = {
    0x30, 0x2f,                                    // Attribute SEQUENCE (l=47)
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,      // OID messageDigest
    0x0d, 0x01, 0x09, 0x04,                        // (1.2.840.113549.1.9.4)
    0x31, 0x22,                                    // SET OF AttributeValue (l=34)
    0x04, 0x20,                                    // OCTET STRING hdr (l=32)
};

// Hash-side MAC primitive. Uses the native `MACGF2` variant whose v128
// IS an EltW (GF(2^128) is 128 bits wide natively).
using MacBitPluckerH = BitPlucker<LC, kMacPluckerBits>;
using MACH = MACGF2<CB, MacBitPluckerH>;
using MACHWitness = typename MACH::Witness;

// ========================= Sig circuit (Fp256Base) ==========================
// Typedefs copied verbatim from mdoc_zk.cc:71-90 so the two circuits
// can share an omega / FFT / Reed-Solomon stack. Do not invent
// alternatives — the root-of-unity constants below are matched to
// these typedefs and to the mdoc-side FFT setup.
using Elt256 = Fp256Base::Elt;
using f2_p256 = Fp2<Fp256Base>;
using Elt256_2 = f2_p256::Elt;
using FftExtConvolutionFactory_b = FFTExtConvolutionFactory<Fp256Base, f2_p256>;
using RSFactory_b = ReedSolomonFactory<Fp256Base, FftExtConvolutionFactory_b>;
using CB256 = CompilerBackend<Fp256Base>;
using LC256 = Logic<Fp256Base, CB256>;
using P7sSigCircuit = P7sSignature<LC256, Fp256Base, P256>;
using P7sSigWitness = typename P7sSigCircuit::Witness;

// Root of unity for the f_p256^2 extension field (same as mdoc_zk.cc).
static constexpr char kRootX[] =
    "112649224146410281873500457609690258373018840430489408729223714171582664"
    "680802";
static constexpr char kRootY[] =
    "84087994358540907695740461427818660560182168997182378749313018254450460212"
    "908";

// Ligero parameters — match zk_testing.h's kLigeroRate / kLigeroNreq so
// Task-25 proofs have the same statistical-soundness margin as the
// reference regression tests.
constexpr size_t kRate = 4;
constexpr size_t kNreq = 189;

// Transcript seed — "p7s-17-hash" for the privacy circuit variant
// (3a verification modes: invariant 12 / enroll_nullifier removed) so
// a v16 proof can never be misinterpreted as a v17 privacy proof, and
// vice versa. A SINGLE Transcript instance is used for hash commit,
// av sampling, and sig commit/prove; both circuits share the same seed
// (mirrors mdoc, which uses one transcript with circuit-specific
// processing keyed by the distinct circuit structures themselves). The
// per-circuit seed below names the hash-side convention; the sig side
// consumes the same Transcript instance directly (no second seed — if
// that changes, bump both).
constexpr char kHashTranscriptSeed[] = "p7s-17-hash";
constexpr size_t kHashTranscriptSeedLen = sizeof(kHashTranscriptSeed) - 1;

constexpr size_t kShaBlockBytes = 64;
constexpr size_t kContextPaddedBytes = kShaBlockBytes * kContextMaxBlocks;
constexpr size_t kSignedContentPaddedBytes =
    kShaBlockBytes * kSignedContentMaxBlocks;
static_assert(kSignedContentPaddedBytes == kMaxSignedContent,
              "signed_content buffer must match padded SHA buffer size");

// log2(1024) = 10. `json_pk_offset` fits in 10 bits.
constexpr size_t kSignedContentLogN = 10;
static_assert((size_t{1} << kSignedContentLogN) == kMaxSignedContent,
              "kSignedContentLogN must equal log2(kMaxSignedContent)");

// Blob schema version.
//
// v12 (Plan 1, 2026-04-27) — issuer-pseudonym privacy via wallet-bound
// nullifier. Hard fork from v11; v11 verifiers reject v12 inputs by
// version-byte mismatch. Schema additions:
//   * Witness blob: appends `holder_seed[32]` at the tail of the v11
//     layout (after `trust_anchor_index`).
//   * Public blob: inserts `enroll_commit[32]` + `enroll_nullifier[32]`
//     between `nullifier` and `trust_anchor_index`. Total length grows
//     from 169 to 233 bytes.
//   * Circuit: rewrites invariant 7 (per-app nullifier preimage), adds
//     invariants 12 (enroll_nullifier), 13 (holder_seed_commit binding),
//     14 (enroll_commit), 15 (holder_seed wire equality across 7+14).
//
// v13 (Task #37, 2026-05-21) — variable-length serialNumber for
// pan-eIDAS. Hard fork from v12; v12 verifiers reject v13 inputs by
// version-byte mismatch. The public-input wire layout is UNCHANGED
// (enroll_nullifier is already a 256-wire public output; no new
// public wires). What changes:
//   * Circuit: invariant 7's stable-ID window grows from a fixed 25
//     bytes to the max 46 (9 anchor + kStableIdMaxLen=37); only the 7
//     truly-constant anchor bytes are asserted; the length byte L is
//     range-checked and `S == L + 7` is enforced; NEW ETSI
//     natural-person prefix validation (`[A-Z]{5}-`); invariant 12's
//     enroll_nullifier SHA preimage becomes variable-length
//     (`0x02 || stable_id[0..L] || ENROLL_DOMAIN_SEP[16]`), still 1
//     block, with an L-positioned pad.
//   * Witness blob: layout unchanged (subject_sn_offset already
//     present); the deserializer reinterprets the window as variable.
// BACKWARD COMPATIBILITY: for a 16-byte UA serialNumber the v13
// enroll_nullifier is byte-identical to v12 (the preimage reduces to
// the exact v12 33-byte shape when L=16).
//
// v14 (off-circuit trusted-list redesign) — the circuit stops baking
// `kTrustAnchors[]`. The issuer public key the cert-sig ECDSA verifies
// under becomes a sig-circuit PUBLIC INPUT (`root_pk_x`, `root_pk_y`)
// and therefore a public OUTPUT; the server does the trusted-list
// membership check + X.509 path validation in plaintext. Hard fork
// from v13. Schema changes:
//   * Public blob: the trailing 4-byte `trust_anchor_index` u32 is
//     REPLACED by `issuer_pk[65]` (SEC1 uncompressed 04‖X‖Y). Total
//     length grows from 233 to 294 bytes.
//   * Witness blob: the `trust_anchor_index` u32 is REMOVED (the
//     prover reads the issuer key from the public blob).
//   * Circuit: hash circuit drops the `trust_anchor_index` v32 input
//     + its `vlt` bound check; sig circuit replaces the konst-mux over
//     `kTrustAnchors[]` with the two public `root_pk_{x,y}` inputs.
//
// v15 (declaration repurpose + pk removal) — two product-owner-driven
// changes, one circuit fork:
//   * The `"declaration"` field is repurposed from the old pk-control
//     legal phrase to a Terms-of-Service + Privacy-Policy acceptance
//     statement; `kDeclarationLen` changes 510 → 473. Invariant 10's
//     in-circuit comparison width shrinks accordingly. The declaration
//     is a private witness window, not a blob field, so the blob byte
//     layout is unaffected by this part.
//   * Invariant 4 is DELETED — the holder's JSON-declared `pk` is no
//     longer legally meaningful once the declaration drops pk-control
//     language, so it is removed entirely. Schema changes:
//       - Public blob: the `pk[65]` field is REMOVED. Total length
//         shrinks from 294 to 229 bytes.
//       - Witness blob: `json_pk_offset` (u32) + `pk_hex[130]` are
//         REMOVED (~134 bytes).
//       - Circuit: hash circuit drops the `pk_bytes` v8×65 public
//         input, the `json_pk_offset`/`pk_hex`/`hi_lo_nibbles` private
//         witnesses, and invariants 4a/4b. `kHashPubTotal` drops by
//         520 wires (1810 → 1290).
//
// v16 (passkey removal — holder_seed deleted) — product-owner-driven,
// one circuit fork. The QES becomes the user's sole credential, so the
// wallet-resident `holder_seed` and everything derived from it go:
//   * Circuit: invariants 7 (per-app nullifier), 13 (holder_seed_commit
//     binding), 14 (enroll_commit), 15 (holder_seed wire equality) are
//     DELETED, along with the `holder_seed[32]` private witness, the
//     two NullifierHash / EnrollCommitHash SHA sub-circuits, and the
//     `holder_seed_commit` JSON-window witnesses. Invariant 12
//     (enroll_nullifier) and all CMS / cert-chain / declaration /
//     freshness invariants are kept byte-for-byte.
//   * Public blob: the `nullifier[32]` and `enroll_commit[32]` outputs
//     are REMOVED. Total length shrinks from 229 to 165 bytes
//     (4 schema | 32 context_hash | 32 nonce | 32 enroll_nullifier |
//      65 issuer_pk).
//   * Witness blob: `holder_seed[32]` and the `holder_seed_commit`
//     locator (u32) + 64 hex chars are REMOVED.
//   * Hash circuit: drops the `nullifier` + `enroll_commit` v256
//     public inputs — `kHashPubTotal` falls by 512 wires (1290 → 778).
//
// v17 (3a privacy variant) — a copy of the v16 circuit with invariant
// 12 (enroll_nullifier) and its 256-wire public output removed; see
// the banner at the top of this file. Public blob: 4 schema(=17) | 32
// context_hash | 32 nonce | 65 issuer_pk = 133 bytes. Hard fork from
// v16. `kHashPubTotal` falls a further 256 wires (778 → 522).
constexpr uint32_t kBlobSchemaVersion = 17;

// ===========================================================================
// Hash-circuit public-input layout (v17 — privacy variant). v17
// DELETES the `enroll_nullifier` v256 public output that v16 placed
// after `nonce_bytes`: invariant 12 is gone, so no identity output is
// produced. The MAC region shifts DOWN by 256 wires; kHashMacIndex is
// still derived from kHashPubPreMac so every downstream index stays
// correct.
//
//   [0]                            = const 1
//   [1 .. 1 + 256)                 = context_hash v256
//   [257 .. 257 + 256)             = nonce_bytes (32 x v8)
//   [513 .. 513 + kTotalMacValues) = mac values (EltW each).
//   [513 + kTotalMacValues]        = av (EltW)
//   npub_in_hash = 513 + kTotalMacValues + 1 = 522
constexpr size_t kHashPubConst = 1;
constexpr size_t kHashPubContextHash = 256;
// v15: kHashPubPk (kPkBytes * 8 = 520) removed — invariant 4 deleted.
// v16: kHashPubNullifier + kHashPubEnrollCommit (512) removed.
// v17 (privacy): kHashPubEnrollNullifier (256) removed — invariant 12
// deleted, so there is no enroll_nullifier public output at all.
constexpr size_t kHashPubNonce = kNonceBytes * 8;             // 256
constexpr size_t kHashPubPreMac =
    kHashPubConst + kHashPubContextHash + kHashPubNonce;
// Each hash-side MAC public input is 1 native EltW (GF2_128 is 128b
// wide, and a v128 IS an EltW here). kTotalMacValues mac values +
// 1 av = (kTotalMacValues + 1) EltW.
constexpr size_t kHashMacInputWires = kTotalMacValues + 1;
constexpr size_t kHashPubTotal = kHashPubPreMac + kHashMacInputWires;
static_assert(kHashPubPreMac == 513,
              "layout drift — update kHashPubPreMac comment & index");
static_assert(kHashPubTotal == 522,
              "layout drift — update npub_in_hash comment");

// v17 (privacy variant): the `kExpectedHashWitnessTotal` prove-time
// guard is not carried into this file — the privacy circuit has no C++
// prover (prove/verify is the pure-Rust host path). circuit-tool's
// binary-header decode is the authoritative wire-count check.

// Index (in the DENSE Wit array) where the hash MAC region begins.
// update_mac_in_dense writes (kTotalMacValues + 1) native EltW at this
// position. Must match the circuit's declared public-input order —
// anything else would let a malicious prover slot forged MACs into
// positions the verifier doesn't bind.
constexpr size_t kHashMacIndex = kHashPubPreMac;

// ===========================================================================
// Sig-circuit public-input layout (v14 — off-circuit trusted-list
// redesign). Holder pk is NOT in the public blob (privacy: leaking
// cert SPKI would deanonymize the holder). It enters as a PRIVATE
// EltW pair in the sig witness, bound to the hash-side cert_tbs SPKI
// bytes via the MAC gadget.
//
// v14 REPLACES the single `trust_anchor_index` EltW (Task #44) with a
// PUBLIC `(root_pk_x, root_pk_y)` EltW pair — the issuer public key
// the cert-sig ECDSA (invariant 1) verifies under. It is a public
// INPUT here and therefore a public OUTPUT of the proof; the server
// performs the trusted-list check off-circuit. No MAC binding is
// needed — it is the verification key itself, and the verifier reads
// it straight from the public blob.
//
//   [0]                              = const 1 (auto-allocated wire 0)
//   [1]                              = root_pk_x (EltW)              ← v14
//   [2]                              = root_pk_y (EltW)              ← v14
//   [3 .. 3 + 128)                   = mac values[0] as v128 (mac_e[0])
//   [131 .. 131 + 128)               = mac values[1] (mac_e[1])
//   [259 .. 259 + 128)               = mac values[2] (mac_e2[0])
//   [387 .. 387 + 128)               = mac values[3] (mac_e2[1])
//   [515 .. 515 + 128)               = mac values[4] (mac_spki_x[0])
//   [643 .. 643 + 128)               = mac values[5] (mac_spki_x[1])
//   [771 .. 771 + 128)               = mac values[6] (mac_spki_y[0])
//   [899 .. 899 + 128)               = mac values[7] (mac_spki_y[1])
//   [1027 .. 1027 + 128)             = av (v128)
//   npub_in_sig = 1 + 2 + 9 × 128    = 1155
constexpr size_t kSigPubConst = 1;
// Two Fp256Base EltWs carrying the issuer public key (X, Y) the
// cert-sig ECDSA verifies under — a public input + public output.
constexpr size_t kSigPubRootPk = 2;
// Each sig-side MAC public input is a v128 = 128 bit wires (Fp256Base
// isn't wide enough to hold a 128-bit GF(2^128) element as a single
// field element, so it's bit-decomposed).
constexpr size_t kSigMacBitsPerWire = 128;
constexpr size_t kSigMacInputWires =
    (kTotalMacValues + 1) * kSigMacBitsPerWire;  // 9 × 128 = 1152
constexpr size_t kSigPubTotal =
    kSigPubConst + kSigPubRootPk + kSigMacInputWires;
static_assert(kSigPubTotal == 1155,
              "layout drift — update npub_in_sig comment");

// Index (in the DENSE W_sig array) where the sig MAC region begins.
// update_mac_in_dense writes 128 wires per MAC value (one field
// element per bit).
constexpr size_t kSigMacIndex = kSigPubConst + kSigPubRootPk;  // 3

// ===========================================================================
// Hash circuit builder — keeps every pre-v7 constraint intact and adds
// the cross-field MAC binding at the end of the public-input section.
//
// v9 (Task 26) additions vs v8:
//   * Private witness: cert_tbs_spki_offset (11-bit offset of the
//     SPKI SEQUENCE tag inside cert_tbs — host-witnessed because
//     the subject DN length varies); signed_attrs_numb, signed_attrs
//     [1536] (first byte MUST be 0xA0 — [0] IMPLICIT tag), 24 SHA
//     block witnesses, e2_digest_bytes[32]; two additional MAC
//     witnesses (mac_witness_spki_x, mac_witness_spki_y).
//   * Constraint (2a): assert `signed_attrs[0] == 0xA0`. Construct a
//     1536-byte buffer whose first byte is the compile-time-const
//     0x31 (SET OF tag) and whose bytes [1..] route from
//     `signed_attrs[1..]`; assert SHA-256(that buffer) equals
//     `e2_digest_bytes`.
//   * Constraint (SPKI extraction): `Routing::shift` a 91-byte window
//     over cert_tbs at `cert_tbs_spki_offset`; assert the first 26
//     bytes match the fixed P-256 SPKI DER prefix; assert byte
//     26 is `0x04` (SEC1 uncompressed). The X coordinate is bytes
//     [27..59] (BE), Y is [59..91] (BE).
//   * MAC-bound messages grow to FOUR: `e`, `e2`, cert SPKI X, cert
//     SPKI Y (all in the LE-byte convention that matches the sig
//     side's MAC::unpack_msg). kMacMessagesCount = 4,
//     kTotalMacValues = 8.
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

  // ---- Public inputs (layout above) ----
  // Invariant 9 target (context_hash, bit-decomposed, 256 bits).
  auto context_hash = lc.template vinput<256>();

  // v15: invariant 4 deleted — the `pk_bytes` v8x65 public input is
  // gone. The holder's JSON-declared pk is no longer constrained or
  // emitted; the declaration no longer attests anything about it.

  // Invariant 5 target (decoded nonce, 32 bytes → 32 v8 values).
  std::vector<typename LC::v8> nonce_bytes(kNonceBytes);
  for (size_t i = 0; i < kNonceBytes; ++i) {
    nonce_bytes[i] = lc.template vinput<8>();
  }

  // v17 (privacy variant): invariant 12's `enroll_nullifier` v256
  // public output is DELETED — the privacy circuit emits no identity
  // SHA target. The hash circuit's public outputs are now just
  // `context_hash` and `nonce_bytes` (plus the MAC region).

  // v14 (off-circuit trusted-list redesign) — the `trust_anchor_index`
  // v32 public input and its `vlt(index, kTrustAnchorCount)` bound
  // check are GONE. The hash circuit no longer references the trust
  // anchor at all; the issuer key is a sig-circuit public input only.

  // Task 25a MAC inputs (native GF(2^128) EltW for each value).
  // In GF(2^128) a v128 is natively an EltW, so each MAC public input
  // is a single wire (compare with the sig circuit, where the same
  // 128-bit value fills 128 Fp256Base wires). Keep these in lockstep
  // with kHashMacIndex / kHashMacInputWires above.
  typename LC::EltW mac_pub[kHashMacInputWires];
  for (size_t i = 0; i < kHashMacInputWires; ++i) {
    mac_pub[i] = lc.eltw_input();
  }

  // ---- Private witness ----
  Q.private_input();

  // v16 (passkey removal): the `holder_seed[32]` private witness is
  // DELETED — invariants 7/13/14/15 that consumed it are gone.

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

  // full signed_content (SHA-256 padded preimage). v15: the
  // invariant-4 private witnesses (json_pk_offset, pk_hex, nibble
  // witnesses) that followed signed_content are DELETED.
  std::vector<typename LC::v8> signed_content(kMaxSignedContent);
  for (size_t i = 0; i < kMaxSignedContent; ++i) {
    signed_content[i] = lc.template vinput<8>();
  }

  // Invariant 5: json_nonce_offset, nonce_hex, nonce_nibbles.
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

  // v16 (passkey removal): invariant 13's `holder_seed_commit` hex
  // locator + 64-char window + nibble witnesses + 32-byte decoded
  // array are DELETED — the JSON no longer carries holder_seed_commit.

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

  // Task 29 / invariant 1 — cert_tbs SHA witness + claimed digest.
  // cert_tbs_numb holds the block index of the last SHA block that
  // carries real data (same convention as FlatSHA for context / sc).
  // cert_tbs[kCertTbsMaxBytes] is the pre-padded SHA input buffer
  // (host-side filler applies Merkle-Damgård padding). cert_tbs_bw
  // carries per-block intermediate SHA witness values.
  auto cert_tbs_numb = lc.template vinput<8>();
  // Task 26 — offset of the SPKI SEQUENCE (0x30) within cert_tbs.
  // Host-witnessed (not compile-time stable across holders — see
  // handoff-30 §3.2). Bit-width matches kCertTbsMaxBytes so
  // the offset covers [0, 2047]. Kept adjacent to cert_tbs_numb so
  // "all cert_tbs metadata" lives in one place.
  auto cert_tbs_spki_offset = lc.template vinput<kCertTbsLenBits>();
  std::vector<typename LC::v8> cert_tbs(kCertTbsMaxBytes);
  for (size_t i = 0; i < kCertTbsMaxBytes; ++i) {
    cert_tbs[i] = lc.template vinput<8>();
  }
  std::vector<CertTbsShaBw> cert_tbs_bw(kCertTbsMaxBlocks);
  for (size_t b = 0; b < kCertTbsMaxBlocks; ++b) {
    cert_tbs_bw[b].input(lc);
  }
  // e_digest_bytes: prover-claimed SHA-256(cert_tbs) output, 32 bytes
  // in big-endian order (byte 0 = most-significant). The circuit
  // builds two v256 views from these 32 wires:
  //   * e_digest_v256_flatsha — FlatSHA convention (byte_idx = (255-j)/8,
  //     bit_idx = j%8) — asserted against cert_tbs_hasher.
  //   * e_digest_v256_mac     — LE convention (byte_idx = j/8,
  //     bit_idx = j%8) — passed to the MAC gadget. Same underlying
  //     wires, different view, so MAC and SHA bind consistent bytes
  //     without any extra equality constraints.
  std::vector<typename LC::v8> e_digest_bytes(kCertTbsDigestLen);
  for (size_t i = 0; i < kCertTbsDigestLen; ++i) {
    e_digest_bytes[i] = lc.template vinput<8>();
  }

  // Task 26 / invariant 2a — signedAttrs SHA witness + claimed digest.
  // signed_attrs_numb holds the SHA block count of the CAdES-canonical
  // buffer ([0x31, body[1..]] + Merkle-Damgård pad). signed_attrs holds
  // the CAdES-CANONICAL SHA-padded bytes (first byte = 0x31, the SET
  // OF tag; bytes [1..len] = witnessed signedAttrs body; bytes
  // [len..] = SHA-256 Merkle-Damgård pad). The raw p7s carries a
  // [0] IMPLICIT tag (0xA0); the host filler rewrites byte 0 to 0x31
  // before SHA-padding, same transformation the OpenSSL CMS signer
  // applies when computing the content-sig digest. Soundness of the
  // rewrite: the content-sig ECDSA in the sig circuit binds the
  // holder-produced digest, so a malicious prover swapping bytes
  // here would need a holder-signed digest of their forged bytes —
  // unavailable without the private key.
  auto signed_attrs_numb = lc.template vinput<8>();
  // Task 31 — offset of the messageDigest Attribute SEQUENCE (0x30)
  // within signed_attrs. Host-witnessed (BER attribute ordering inside
  // signedAttrs is an implementation choice of the signer, not a
  // canonical form; both current fixtures happen to report 60 but a
  // signer-side change could shift this — see handoff-31 §4.2).
  // Bit-width matches kSignedAttrsMaxBytes so the offset covers
  // [0, 2047]. Adjacent to signed_attrs_numb so "all signed_attrs
  // metadata" lives in one place.
  auto signed_attrs_md_offset = lc.template vinput<kSignedAttrsLenBits>();
  std::vector<typename LC::v8> signed_attrs(kSignedAttrsMaxBytes);
  for (size_t i = 0; i < kSignedAttrsMaxBytes; ++i) {
    signed_attrs[i] = lc.template vinput<8>();
  }
  std::vector<SignedAttrsShaBw> signed_attrs_bw(kSignedAttrsMaxBlocks);
  for (size_t b = 0; b < kSignedAttrsMaxBlocks; ++b) {
    signed_attrs_bw[b].input(lc);
  }
  // e2_digest_bytes — SHA-256(signed_attrs_rewritten), 32 big-endian
  // bytes. Same dual-view trick as e_digest_bytes.
  std::vector<typename LC::v8> e2_digest_bytes(kSignedAttrsDigestLen);
  for (size_t i = 0; i < kSignedAttrsDigestLen; ++i) {
    e2_digest_bytes[i] = lc.template vinput<8>();
  }

  // Natural-person invariant — stable-ID locator offsets (host-
  // witnessed, PRIVATE witness inputs). v17 (privacy) RETAINS these:
  // the privacy circuit still asserts the holder cert carries an ETSI
  // natural-person serialNumber; it just no longer DERIVES an
  // enroll_nullifier from it.
  //   subject_sn_offset       offset of the 9-byte X.520 serialNumber
  //                           DER anchor within cert_tbs.
  //   subject_dn_start_offset offset of the outer Subject DN SEQUENCE
  //                           within cert_tbs — feeds the dual-match
  //                           range check.
  auto subject_sn_offset = lc.template vinput<kCertTbsLenBits>();
  auto subject_dn_start_offset = lc.template vinput<kCertTbsLenBits>();

  // v17 (privacy variant): invariant 12's `enroll_nullifier_input` SHA
  // preimage buffer + block witnesses are DELETED — no enroll_nullifier
  // is derived. The serialNumber bytes are constrained only by the
  // natural-person prefix check below, never hashed into an output.

  // MAC witness (prover's `ap` halves). Four bound messages:
  //   0: e            = SHA-256(cert_tbs)
  //   1: e2           = SHA-256(signedAttrs_rewritten)
  //   2: holder_pk_x  = cert_tbs SPKI X coordinate (LE-byte convention)
  //   3: holder_pk_y  = cert_tbs SPKI Y coordinate (LE-byte convention)
  // Each witness is a MACGF2::Witness carrying 2 EltW ap halves.
  MACHWitness mac_witness_e;
  mac_witness_e.input(lc);
  MACHWitness mac_witness_e2;
  mac_witness_e2.input(lc);
  MACHWitness mac_witness_spki_x;
  mac_witness_spki_x.input(lc);
  MACHWitness mac_witness_spki_y;
  mac_witness_spki_y.input(lc);

  // ---- Constraints (unchanged from v6) ----
  // Invariant 9 — context hash.
  context_hasher.assert_message_hash(context_numb, context_in.data(),
                                     context_hash, context_bw.data());

  // v15: invariants 4a (pk_hex window == signed_content slice) and 4b
  // (pk_hex decodes to pk_bytes) are DELETED — the holder's
  // JSON-declared pk is no longer constrained or emitted. `zz`, the
  // zero-fill v8 every routing.shift below relies on, was declared
  // inside the old 4a block; it is retained here.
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

  // v16 (passkey removal): invariant 13 (holder_seed_commit JSON
  // binding) is DELETED — there is no holder_seed_commit field, and
  // no enroll_commit output to bind it to.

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

  // Task 29 / invariant 1 — SHA-256(cert_tbs) == e_digest_bytes.
  // FlatSHA layout: target[j].bit = e_digest_bytes[(255-j)/8][j%8].
  typename LC::v256 e_digest_v256_flatsha;
  for (size_t j = 0; j < 256; ++j) {
    size_t byte_idx = (255 - j) / 8;
    size_t bit_idx = j % 8;
    e_digest_v256_flatsha[j] = e_digest_bytes[byte_idx][bit_idx];
  }
  cert_tbs_hasher.assert_message_hash(cert_tbs_numb, cert_tbs.data(),
                                      e_digest_v256_flatsha,
                                      cert_tbs_bw.data());

  // Task 26 / invariant 2a — SHA-256(signedAttrs_canonical) == e2_digest_bytes.
  // `signed_attrs[]` wires carry the SHA-padded CAdES-canonical buffer
  // directly (first byte = 0x31 from the host-side IMPLICIT→SET OF
  // rewrite). Pattern matches cert_tbs: padded-bytes-as-wires + SHA
  // gadget. No in-circuit rewrite needed; no raw 0xA0 assertion
  // needed — the content-sig ECDSA in the sig circuit binds the
  // signed digest, so any prover-supplied bytes that hash differently
  // would need a holder-signed ECDSA over that forged digest.
  typename LC::v256 e2_digest_v256_flatsha;
  for (size_t j = 0; j < 256; ++j) {
    size_t byte_idx = (255 - j) / 8;
    size_t bit_idx = j % 8;
    e2_digest_v256_flatsha[j] = e2_digest_bytes[byte_idx][bit_idx];
  }
  signed_attrs_hasher.assert_message_hash(
      signed_attrs_numb, signed_attrs.data(),
      e2_digest_v256_flatsha, signed_attrs_bw.data());

  // Task 31 / invariant 2c — the 32-byte OCTET STRING value of the CMS
  // messageDigest attribute embedded in signed_attrs byte-equals
  // `message_digest[32]` (already bound to SHA-256(signed_content) by
  // invariant 2b). Closes the soundness gap where an attacker with
  // honest (cert, signed_attrs, sigs) could substitute a fake
  // signed_content and pre-image `message_digest = SHA-256(fake)`; such
  // a prover passes invariants 1 + 2a + 2b independently but fails
  // here because `signed_attrs[md_offset+17..md_offset+49]` is
  // `SHA-256(real)` ≠ `SHA-256(fake)`.
  //
  // Anchor soundness (dual-match caveat): the 17-byte DER prefix is
  // NOT unique within signed_attrs — the nested
  // id-smime-aa-ets-contentTimestamp attribute wraps a TSA token
  // that contains its own messageDigest with the SAME 17-byte prefix
  // (current fixtures: offsets 60 AND 930). A prover could lie by
  // witnessing the inner offset; the window[17..49] bytes there equal
  // the TSA's digest = SHA-256(real_content) in an honest p7s (TSA
  // timestamps the same content). So witnessing the inner offset
  // succeeds iff the two 32-byte blobs coincidentally equal — which
  // happens exactly when the p7s is honest. To attack, a malicious
  // prover needs SHA-256(fake) to equal one of those two specific
  // 32-byte blobs — a SHA-256 preimage attack on a chosen target, 2^256
  // work. Do NOT "strengthen" the anchor to include bytes outside the
  // 17-byte fixed prefix: any longer anchor would encode a particular
  // signer's attribute ordering and break on any signer-side BER layout
  // change (see handoff-31 §6.3). SHA-256 preimage resistance is the
  // correct foundation here.
  std::vector<typename LC::v8> sa_md_window(kSignedAttrsMdWindowLen);
  routing.template shift<typename LC::v8, kSignedAttrsLenBits>(
      signed_attrs_md_offset, kSignedAttrsMdWindowLen, sa_md_window.data(),
      kSignedAttrsMaxBytes, signed_attrs.data(), zz, /*unroll=*/3);

  // 17-byte CMS messageDigest DER prefix anchor. Window[0..17] MUST
  // match kSignedAttrsMdPrefix (SEQUENCE hdr + OID + SET OF hdr +
  // OCTET STRING hdr). The prefix anchor pins the window to a REAL
  // CMS messageDigest attribute value — without it, a prover could
  // point the shifter at any 49-byte region whose bytes 17..49 happen
  // to equal message_digest. The dual-match (TSA-inner) scenario is
  // addressed by the SHA-256 preimage argument above.
  std::vector<typename LC::v8> sa_md_prefix_expected(kSignedAttrsMdPrefixLen);
  for (size_t i = 0; i < kSignedAttrsMdPrefixLen; ++i) {
    sa_md_prefix_expected[i] = lc.template vbit<8>(kSignedAttrsMdPrefix[i]);
  }
  breq.assert_eq(sa_md_window.data(), sa_md_prefix_expected.data(),
                 kSignedAttrsMdPrefixLen);

  // Load-bearing: the 32 bytes after the prefix equal blob.message_digest.
  // This is the constraint that closes the soundness gap.
  breq.assert_eq(&sa_md_window[kSignedAttrsMdPrefixLen],
                 message_digest.data(), kMessageDigestLen);

  // Task 26 (merged with #30) — SPKI extraction from cert_tbs.
  // Route a 91-byte window starting at `cert_tbs_spki_offset`. The
  // window must contain the 26-byte P-256 SPKI prefix followed by
  // `0x04` (SEC1 uncompressed tag) at index 26, then 32 bytes of
  // X and 32 bytes of Y.
  std::vector<typename LC::v8> spki_window(kSpkiWindowLen);
  routing.template shift<typename LC::v8, kCertTbsLenBits>(
      cert_tbs_spki_offset, kSpkiWindowLen, spki_window.data(),
      kCertTbsMaxBytes, cert_tbs.data(), zz, /*unroll=*/3);

  // Anchor: first 26 bytes MUST be the P-256 SPKI DER prefix.
  // Without this the prover could point the shifter at an arbitrary
  // byte-match elsewhere in cert_tbs. The 0x04 SEC1 tag is pinned
  // implicitly because the prefix ends with `0x03 0x42 0x00` (BIT
  // STRING header + unused-bits) and the ECDSA verify downstream
  // requires X/Y to be on the curve.
  std::vector<typename LC::v8> spki_prefix_expected(kSpkiPrefixLen);
  for (size_t i = 0; i < kSpkiPrefixLen; ++i) {
    spki_prefix_expected[i] = lc.template vbit<8>(kSpkiP256Prefix[i]);
  }
  breq.assert_eq(spki_window.data(), spki_prefix_expected.data(),
                 kSpkiPrefixLen);
  // Explicit SEC1 lead-byte check. Redundant with the prefix anchor
  // (since the prefix DOES NOT include 0x04), but kept as an extra
  // invariant so a future tightening/relaxation of kSpkiPrefixLen
  // doesn't silently change this property.
  typename LC::v8 expected_sec1_04 = lc.template vbit<8>(0x04);
  breq.assert_eq(&spki_window[kSpkiPrefixLen], &expected_sec1_04, 1);

  // SPKI X and Y bytes: big-endian per SEC1. The MAC LE convention
  // means bit j of the MAC message = bit (j % 8) of byte (j/8) in
  // the LITTLE-endian interpretation of the 32-byte integer. So
  // `spki_x_mac[j] = spki_x_be[31 - j/8][j%8]` — mirror of the
  // same trick used for e_digest / e2_digest (`(255-j)/8 == 31 -
  // j/8` for j < 256).
  const size_t kSpkiXStart = kSpkiPrefixLen + 1;            // 27
  const size_t kSpkiYStart = kSpkiXStart + kSpkiXYLen;      // 59
  typename LC::v256 spki_x_v256_mac;
  typename LC::v256 spki_y_v256_mac;
  for (size_t j = 0; j < 256; ++j) {
    size_t le_byte_idx = j / 8;
    size_t be_byte_idx = kSpkiXYLen - 1 - le_byte_idx;
    size_t bit_idx = j % 8;
    spki_x_v256_mac[j] = spki_window[kSpkiXStart + be_byte_idx][bit_idx];
    spki_y_v256_mac[j] = spki_window[kSpkiYStart + be_byte_idx][bit_idx];
  }

  // === Natural-person invariant (3a privacy mode) ==========================
  // The privacy proof must attest the holder is a NATURAL PERSON, not an
  // organisational seal — otherwise the `eidas-qes-personhood` acr would
  // overclaim. v16 layered `enroll_nullifier` on top of the X.520
  // serialNumber; v17 keeps the serialNumber *validation* (the ETSI
  // natural-person shape check) and drops only the nullifier derivation
  // + its public output. The serialNumber bytes are routed and
  // constrained internally — never extracted, derived, or emitted.
  //
  // Step 1: route a max-size window `9 + kStableIdMaxLen` (= 46) from
  // cert_tbs at `subject_sn_offset`. The 9-byte DER anchor + the
  // variable-length PrintableString value occupy a contiguous range.
  std::vector<typename LC::v8> sn_window(kSubjectSnWindowLen);
  routing.template shift<typename LC::v8, kCertTbsLenBits>(
      subject_sn_offset, kSubjectSnWindowLen, sn_window.data(),
      kCertTbsMaxBytes, cert_tbs.data(), zz, /*unroll=*/3);

  // Step 2: assert ONLY the 7 truly-constant DER anchor bytes
  // (`30`, `06 03 55 04 05`, `13`). Without this the prover could aim
  // the shifter at arbitrary bytes of cert_tbs whose first bytes
  // coincidentally spell the X.520 serialNumber ATV shape. The two
  // length bytes `S` (index 1) and `L` (index 8) are NOT asserted
  // here — they are length-dependent and bound below.
  for (size_t k = 0; k < 7; ++k) {
    size_t idx = kSubjectSnAnchorConstIdx[k];
    typename LC::v8 anchor_byte = lc.template vbit<8>(kSubjectSnAnchor[idx]);
    breq.assert_eq(&sn_window[idx], &anchor_byte, 1);
  }

  // Step 2b: variable length wire. `L := sn_window[8]` is the
  // PrintableString value length and `S := sn_window[1]` is the ATV
  // SEQUENCE content length — both are routed bytes of the
  // ECDSA-verified `cert_tbs`, not free witnesses, so they cannot be
  // forged without breaking the cert signature (invariant 1).
  //   * `S == L + 7` links the two DER length bytes (v8 addition; for
  //     the in-range L the sum never overflows 8 bits).
  //   * `kStableIdMinLen <= L <= kStableIdMaxLen` range-checks L so the
  //     ETSI prefix bytes below sit inside the asserted value.
  const typename LC::v8& sn_len_l = sn_window[8];   // L
  const typename LC::v8& sn_len_s = sn_window[1];   // S
  {
    typename LC::v8 l_plus_7 = lc.vadd(sn_len_l, uint64_t{7});
    lc.vassert_eq(sn_len_s, l_plus_7);
    // kStableIdMinLen <= L  <=>  NOT (L < kStableIdMinLen).
    lc.assert1(lc.lnot(lc.vlt(sn_len_l, uint64_t{kStableIdMinLen})));
    // L <= kStableIdMaxLen.
    lc.assert1(lc.vleq(sn_len_l, uint64_t{kStableIdMaxLen}));
  }

  // Step 2c: ETSI natural-person semantics validation — THE privacy
  // personhood gate. An X.520 serialNumber is only an ETSI tax/person
  // identifier when it has the EN 319 412-1 shape
  // `{3-char type}{2-char country}-…`. Reject proprietary / org
  // serialNumbers (e.g. an OID-shaped value) by asserting on the value
  // `v = sn_window[9..]`:
  //   * `v[5] == '-'` (0x2D) — the type/country / value delimiter.
  //   * `v[0..5]` are all uppercase ASCII letters `A`-`Z`.
  // The min-length floor (kStableIdMinLen = 8) guarantees indices
  // 9..15 are within the asserted value.
  {
    typename LC::v8 dash = lc.template vbit<8>(0x2D);
    breq.assert_eq(&sn_window[kSubjectSnAnchorLen + 5], &dash, 1);
    for (size_t i = 0; i < 5; ++i) {
      const typename LC::v8& c = sn_window[kSubjectSnAnchorLen + i];
      // 'A' (0x41) <= c <= 'Z' (0x5A).
      lc.assert1(lc.lnot(lc.vlt(c, uint64_t{0x41})));
      lc.assert1(lc.vleq(c, uint64_t{0x5A}));
    }
  }

  // Step 3: dual-match range check. The identical 9-byte anchor also
  // appears at the ISSUER DN's serialNumber attribute (a QTSP's
  // registration code fits the same X.520 ATV shape). Without this
  // check a prover could satisfy the natural-person gate by pointing
  // `subject_sn_offset` at the ISSUER's serialNumber — proving nothing
  // about the holder. Enforce `subject_sn_offset >
  // subject_dn_start_offset` on-wire: the issuer DN ends BEFORE the
  // subject DN starts (Issuer → Validity → Subject order), so any
  // offset <= subject_dn_start_offset points at the issuer DN or
  // earlier TBS fields — never at the holder's serialNumber.
  lc.assert1(lc.vlt(subject_dn_start_offset, subject_sn_offset));

  // v17 (privacy variant): invariant 12's enroll_nullifier SHA preimage
  // + assert_message_hash + its v256 public output are DELETED — the
  // serialNumber above feeds ONLY the natural-person prefix check; it
  // is never hashed, derived, or emitted.

  // Task 29 / 26 — cross-field MAC binding to (e, e2, SPKI_X, SPKI_Y).
  // Digest views — byte-identical to the flatsha views (same wires,
  // same bits per j; `(255 - j) / 8 == 31 - j/8`). See Nit D comment
  // for the soundness story.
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
  // mac_pub layout (matches kMacMsgIdx*):
  //   [0..2)   = mac_e[0..2]
  //   [2..4)   = mac_e2[0..2]
  //   [4..6)   = mac_spki_x[0..2]
  //   [6..8)   = mac_spki_y[0..2]
  //   [8]      = av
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

// Sig-circuit builder — invariants 1 + 2a (Task 26), with the Task #44
// multi-anchor multiplexer. Verifies:
//   (A) the signer cert's ECDSA signature against the selected
//       `kTrustAnchors[trust_anchor_index]` root public key over
//       `e = SHA-256(cert_tbs)`;
//   (B) the CMS content ECDSA signature against the user's
//       holder_pk (private input) over `e2 = SHA-256(signedAttrs)`.
// Both digests are MAC-bound to the hash circuit's SHA computations
// (cross-field MAC with shared `av` / per-message `ap` halves). The
// `trust_anchor_index` itself is a public Fp256Base EltW shared by
// value between the hash + sig circuits — the verifier parses one
// public blob and pushes the same u32 into both.
std::unique_ptr<Circuit<Fp256Base>> build_sig_circuit() {
  QuadCircuit<Fp256Base> Q(p256_base);
  const CB256 cbk(&Q);
  const LC256 lc(&cbk, p256_base);

  // ---- Public inputs ----
  // root_pk_x, root_pk_y (2 EltW — the issuer public key the cert-sig
  // ECDSA verifies under) + mac values + av. mac values are
  // bit-decomposed v128 each: 4 bound messages × 2 mac values each +
  // 1 av = 9 × 128 = 1152 bit-wires, plus 2 EltW.
  //
  // v14 (off-circuit trusted-list redesign): root_pk_{x,y} are PUBLIC
  // inputs (and therefore public outputs). The cert-sig ECDSA below
  // verifies the signer cert under this key directly; the server does
  // the trusted-list membership check off-circuit. No MAC binding is
  // needed — it is the verification key, read straight from the blob.
  typename LC256::EltW root_pk_x = lc.eltw_input();
  typename LC256::EltW root_pk_y = lc.eltw_input();
  typename LC256::v128 mac_pub[kTotalMacValues + 1];
  for (size_t i = 0; i < kTotalMacValues + 1; ++i) {
    mac_pub[i] = lc.template vinput<128>();
  }

  // ---- Private witness ----
  Q.private_input();

  // holder_pk_x / holder_pk_y — the cert SPKI coordinates, treated
  // as private Fp256Base EltWs. Binding to cert_tbs SPKI bytes on
  // the hash side is enforced by the per-message MAC gadget below
  // (messages 2 and 3). Making them private avoids leaking the
  // holder's QTSP-issued signing key (privacy: a fixed cert would
  // otherwise make holders individually identifiable across proofs).
  typename LC256::EltW holder_pk_x = lc.eltw_input();
  typename LC256::EltW holder_pk_y = lc.eltw_input();

  // Cert_tbs digest `e` and signedAttrs digest `e2` as scalar
  // Fp256Base elements. Same privacy rationale as holder_pk: binding
  // is via MAC (messages 0 and 1), not via exposing them.
  typename LC256::EltW e_wit  = lc.eltw_input();
  typename LC256::EltW e2_wit = lc.eltw_input();

  P7sSigWitness sig_witness;
  sig_witness.input(lc);

  // ---- Constraints ----
  // v14 (off-circuit trusted-list redesign): the issuer public key is
  // the public input pair `root_pk_x` / `root_pk_y` declared above —
  // there is no compile-time `kTrustAnchors[]` table and no in-circuit
  // multiplexer. The cert-sig ECDSA (invariant 1) below verifies the
  // signer cert directly under that public key. Soundness of the trust
  // decision now rests on the server checking the emitted key against
  // the EU trusted list off-circuit; the circuit only proves "the
  // signer cert was signed by THIS key" — exactly as before, minus the
  // baked membership constraint.

  P7sSigCircuit sig_gadget(lc, p256, n256_order);
  // mac_pub layout (matches kMacMsgIdx*):
  //   [0..2) = mac_e, [2..4) = mac_e2, [4..6) = mac_spki_x,
  //   [6..8) = mac_spki_y, [8] = av.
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

  // Both ECDSA verifications + four MAC bindings in one call. Soundness
  // argument lives in P7sSignature::assert_signature's doc comment.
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
// ======================= Privacy circuit byte-dump =========================
//
// Serialize the static p7s hash + sig circuits to malloc'd byte buffers
// using `CircuitRep<F>::to_bytes` — the same wire format `mdoc_generate_circuit`
// produces (uncompressed; the mdoc generator zstd-compresses afterwards but
// we keep the raw bytes here to stay symmetric with `Circuit::decode` on the
// Rust consumer side, which doesn't currently zstd-decompress).
//
// Used by the Rust port (`crates/longfellow/src/p7s_zk/`) to obtain canonical
// circuit bytes for `Circuit::<Field2_128>::decode` / `Circuit::<FieldP256>::decode`
// (the migration spec's option-(c) amendment retains C++ as a build-time
// circuit-generator tool; this helper is the runtime → pre-compiled-bytes seam).
// Caller frees both buffers via `p7s_free_proof` (it just calls `free`).
P7sErrorCode p7s_dump_privacy_circuits(uint8_t** hash_out, size_t* hash_len_out,
                                       uint8_t** sig_out, size_t* sig_len_out) {
  using namespace proofs;
  using namespace proofs::p7s;

  if (hash_out == nullptr || hash_len_out == nullptr ||
      sig_out == nullptr || sig_len_out == nullptr) {
    return P7S_NULL_INPUT;
  }

  // Hash circuit (GF(2^128)).
  std::vector<uint8_t> hash_bytes;
  {
    const F Fs;
    const Circuit<F>& c_hash = get_hash_circuit();
    CircuitRep<F> cr(Fs, GF2_128_ID);
    cr.to_bytes(c_hash, hash_bytes);
  }

  // Sig circuit (Fp256Base).
  std::vector<uint8_t> sig_bytes;
  {
    const Circuit<Fp256Base>& c_sig = get_sig_circuit();
    CircuitRep<Fp256Base> cr(p256_base, P256_ID);
    cr.to_bytes(c_sig, sig_bytes);
  }

  // Allocate malloc'd output buffers and copy. Caller frees via
  // `p7s_free_proof` (free()); we use the same allocator so ownership
  // semantics are uniform across the FFI surface.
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
