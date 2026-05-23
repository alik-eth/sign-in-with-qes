// Copyright 2026 Oleksandr Vovkotrub. Apache-2.0.
#ifndef PRIVACY_PROOFS_ZK_LIB_CIRCUITS_P7S_P7S_ADULTHOOD_H_
#define PRIVACY_PROOFS_ZK_LIB_CIRCUITS_P7S_P7S_ADULTHOOD_H_

// =====================================================================
// 3b — Proof of Adulthood shared invariant module (header-only).
// =====================================================================
//
// Header-only because the helpers are templated on the Logic<F, CB>
// instantiation. Included by `p7s_zk_adult.cc` (schema 18: v16 +
// adulthood) and `p7s_zk_privacy_adult.cc` (schema 19: 3a privacy +
// adulthood). Single source of truth for the four constraints that turn
// a base p7s circuit into a Proof of Adulthood:
//
//   (A) Country gate — given the natural-person `sn_window` already
//       routed by the base circuit's ETSI prefix check, assert the
//       2-char ISO country code at sn_window[kSubjectSnAnchorLen + 3..5]
//       equals `UA`. For 3b the country set is hardcoded to `{UA}` —
//       multi-country support arrives as a country-mask private input
//       in a later schema bump (orthogonal to this module's shape).
//
//   (B) UNZR routing — locate the UA UNZR attribute value inside
//       `cert_tbs` via the host-witnessed `unzr_offset_in_tbs`, pin the
//       14-byte UA UNZR OID DER (`06 0C 2A 86 24 02 01 01 01 0B 01 04
//       05 01`) followed by the 4-byte `31 10 13 0E` SET +
//       PrintableString header, and extract the first 8 ASCII bytes
//       (`YYYYMMDD`) as the date-of-birth witness wires.
//
//       Soundness: the UA UNZR OID + the SET/PrintableString tags +
//       lengths together pin the window to a REAL `subjectDirectory-
//       Attributes` UNZR ATV — without the post-OID pin a prover could
//       point the shifter at an SDA holding two attributes (different
//       SET content length) or at a UTF8String UNZR (different value
//       tag), neither of which the on-circuit anchor recognises.
//
//   (C) ASCII digit gate — each of the 8 extracted DOB bytes must be
//       a decimal digit (`0x30 <= c <= 0x39`). Without this, a prover
//       could supply a UNZR value with non-digit garbage in the DOB
//       prefix and pass (D) by exploiting the YYYYMMDD->u32 reduction
//       on out-of-range bytes.
//
//   (D) Age check — assert `dob_int + 180000 <= reference_date_int`,
//       where both integers are `YYYYMMDD` u32 form. `reference_date`
//       is a v32 PUBLIC INPUT (the IdP supplies the current UTC date
//       at /authorize time). The "+ 180000" trick is exact-calendar
//       18-year arithmetic in YYYYMMDD: subtracting 180000 from
//       `reference_date` is equivalent to subtracting 18 from the YYYY
//       field while leaving MMDD unchanged, which is the calendar
//       date of the holder's 18th birthday.
//
// Soundness note on `unzr_offset_in_tbs` vs. dual-match: unlike the
// X.520 serialNumber anchor (which can collide with the issuer DN's
// serialNumber attribute), the UA UNZR attribute OID is unique to a
// natural-person QES subject's subjectDirectoryAttributes — a CA
// would not carry a UNZR attribute under its own DN. No dual-match
// range check is needed here.
//
// Field-side scope: this module touches the HASH circuit only (the
// adulthood invariants are all byte/integer constraints over hash-side
// wires). The sig circuit (Fp256Base) is byte-identical to the base
// variant it forks from.
// =====================================================================

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

#include "circuits/p7s/p7s_circuit.h"   // kCertTbsMaxBytes, kCertTbsLenBits,
                                        // kSubjectSnAnchorLen

namespace proofs {
namespace p7s {
namespace adulthood {

// ============================== Constants ==================================

// UA UNZR attribute OID DER (14 bytes — full `06 LL ...` TLV).
// Pinned by prover-dev's 3b Task 1 (#65) contract under the Ukrainian-
// state attribute arc `1.2.804.2.1.1.1.11.1.4.*` at `.5.1`. Mirrored in
// the synthetic-fixture generator `crates/p7s/src/bin/gen_anchor_a_
// fixture.rs` (`OID_UA_UNZR`) — these two pins MUST stay in lockstep.
//
// **SYNTHETIC-FIXTURE PIN — verify against real UA QES samples before
// production.** The 2014 UA cert-format law (z0603-14) defines only
// `…4.1.1` (RNOKPP/passport) and `…4.2.1` (EDRPOU) in this arc; the
// UNZR attribute was added by a post-2014 amendment that isn't
// authoritatively surfaced in public docs. `.5.1` is internally
// consistent between the fixture and this circuit (the only thing 3b
// needs to land), but the real-world UNZR attribute OID MUST be
// verified against a genuine Ukrainian QES sample before this code
// path is enabled in production — and the pin updated **here AND in
// the fixture generator** if it differs. See plan
// `docs/superpowers/plans/2026-05-23-3b-proof-of-adulthood.md`.
constexpr size_t kUnzrOidDerLen = 14;
constexpr uint8_t kUnzrOidDer[kUnzrOidDerLen] = {
    0x06, 0x0C,                                     // OID tag, length 12
    0x2A, 0x86, 0x24, 0x02, 0x01, 0x01,             // 1.2.804.2.1.1
    0x01, 0x0B, 0x01, 0x04, 0x05, 0x01,             //   .1.11.1.4.5.1
};

// 4 bytes immediately after the OID inside a UA UNZR Attribute SEQUENCE.
// `31 10` (SET tag, content length 16 = AttributeValue tag+len+14-byte
// value) + `13 0E` (PrintableString tag, value length 14). Pinning these
// rules out:
//   * UTF8String-tagged UNZR values (different value tag, `0C`);
//   * SDAs carrying more than one Attribute in the SET (SET length > 16);
//   * Future UNZR formats with a different value length (anything ≠ 14).
constexpr size_t kUnzrPostOidLen = 4;
constexpr uint8_t kUnzrPostOidPin[kUnzrPostOidLen] = {
    0x31, 0x10, 0x13, 0x0E,
};

// UA UNZR ASCII value layout: `YYYYMMDD-XXXXC` = 14 bytes. The first 8
// bytes are the date of birth in YYYYMMDD; byte 8 is the `-` separator;
// bytes 9..14 are the 5-digit sequence number + check digit. Only the
// first 8 bytes are consumed by the age check.
constexpr size_t kUnzrValueLen = 14;
constexpr size_t kUnzrDobLen = 8;

// Routed-window total: OID DER + post-OID pin + the 14-byte ASCII value.
// 14 + 4 + 14 = 32 bytes.
constexpr size_t kUnzrWindowLen =
    kUnzrOidDerLen + kUnzrPostOidLen + kUnzrValueLen;
constexpr size_t kUnzrValueOffsetInWindow =
    kUnzrOidDerLen + kUnzrPostOidLen;   // 18 — start of the 14 ASCII bytes

// ETSI EN 319 412-1 natural-person prefix `{3-char type}{2-char country}
// {-}` places the ISO country code at indices 3..5 within the prefix.
// Both base circuits route the 5 prefix chars at
// sn_window[kSubjectSnAnchorLen + 0 .. + 5]; the country gate below
// targets bytes 3..5 of that range.
constexpr size_t kEtsiCountryIdx0 = 3;
constexpr size_t kEtsiCountryIdx1 = 4;

// 3b country gate: UA only. ASCII bytes 'U' (0x55) + 'A' (0x41).
constexpr uint8_t kCountryUaC0 = 'U';
constexpr uint8_t kCountryUaC1 = 'A';

// Age of majority in YYYYMMDD calendar arithmetic. Subtracting 180000
// from a YYYYMMDD integer subtracts 18 from YYYY while leaving MMDD
// untouched, so the bound `dob + 180000 <= reference_date` is exact
// 18-year calendar arithmetic with no off-by-one at month/day
// boundaries.
constexpr uint64_t kAgeOfMajorityYyyymmdd = 180000;

// ASCII-Horner threshold offset:
//   acc_ascii = '0' * (10^7 + 10^6 + ... + 10^0) + dob_int
//             = 0x30 * 11'111'111 + dob_int
//             = 533'333'328       + dob_int
// so the test `dob_int + 180000 <= reference_date` is algebraically
// equivalent to:
//   acc_ascii <= reference_date + (533'333'328 - 180'000)
//             == reference_date + 533'153'328.
// Working in this shifted space lets us run Horner with `vshl` + `vadd`
// only — no `vsub` primitive is needed in the logic backend.
//
// Worst-case acc_ascii is `0x39 * 11'111'111` ≈ 6.33e8; worst-case
// (acc_ascii + threshold_offset) ≈ 1.16e9 < 2^31 — fits comfortably
// in u32, so v32 throughout is sound.
constexpr uint64_t kAsciiHornerThresholdOffset = 533'153'328;

// ============================== Helpers ====================================

// (A) Country gate (3b: UA only).
//
// `sn_window` is the same window the base circuit's natural-person
// invariant routed: 9-byte X.520 serialNumber DER anchor + up to
// kStableIdMaxLen PrintableString bytes. The ETSI prefix has already
// been pinned to `[A-Z]{5}-` by the base circuit, so the country bytes
// here only need a `== 'U','A'` equality assertion.
template <typename LC, typename ByteRangeEqC>
inline void assert_country_ua(const LC& lc, ByteRangeEqC& breq,
                              const std::vector<typename LC::v8>& sn_window) {
  typename LC::v8 want0 = lc.template vbit<8>(kCountryUaC0);
  typename LC::v8 want1 = lc.template vbit<8>(kCountryUaC1);
  breq.assert_eq(&sn_window[kSubjectSnAnchorLen + kEtsiCountryIdx0],
                 &want0, /*n=*/1);
  breq.assert_eq(&sn_window[kSubjectSnAnchorLen + kEtsiCountryIdx1],
                 &want1, /*n=*/1);
}

// (B) + (C) UNZR routing, anchor pinning, and DOB extraction.
//
// Routes a 32-byte window over `cert_tbs` at `unzr_offset_in_tbs`,
// pins the 14-byte UA UNZR OID DER + 4-byte SET/PrintableString
// post-OID, and writes the 8 ASCII DOB bytes into `dob_ascii_out`.
// Each DOB byte is range-checked to `[0x30, 0x39]` so the downstream
// integer reduction can't be tricked by non-digit inputs.
template <typename LC, typename ByteRangeEqC, typename RoutingC>
inline void route_unzr_and_extract_dob(
    const LC& lc, ByteRangeEqC& breq, RoutingC& routing,
    const typename LC::template bitvec<kCertTbsLenBits>& unzr_offset_in_tbs,
    const std::vector<typename LC::v8>& cert_tbs,
    const typename LC::v8& zz,
    std::array<typename LC::v8, kUnzrDobLen>& dob_ascii_out) {
  std::vector<typename LC::v8> unzr_window(kUnzrWindowLen);
  routing.template shift<typename LC::v8, kCertTbsLenBits>(
      unzr_offset_in_tbs, kUnzrWindowLen, unzr_window.data(),
      kCertTbsMaxBytes, cert_tbs.data(), zz, /*unroll=*/3);

  // (B1) 14-byte UA UNZR OID DER anchor.
  for (size_t i = 0; i < kUnzrOidDerLen; ++i) {
    typename LC::v8 want = lc.template vbit<8>(kUnzrOidDer[i]);
    breq.assert_eq(&unzr_window[i], &want, /*n=*/1);
  }
  // (B2) 4-byte SET tag/length + PrintableString tag/length pin.
  for (size_t i = 0; i < kUnzrPostOidLen; ++i) {
    typename LC::v8 want = lc.template vbit<8>(kUnzrPostOidPin[i]);
    breq.assert_eq(&unzr_window[kUnzrOidDerLen + i], &want, /*n=*/1);
  }
  // (C) Extract the 8 ASCII DOB bytes; range-check each to '0'..'9'.
  // The range check is load-bearing: it forecloses non-digit attacks on
  // the Horner reduction below — without it, a holder cert with
  // `YYYYMMDD = "?9999999"` (where `?` is 0x2F = '/') would Horner to
  // a smaller integer and pass (D).
  for (size_t i = 0; i < kUnzrDobLen; ++i) {
    dob_ascii_out[i] = unzr_window[kUnzrValueOffsetInWindow + i];
    // 0x30 <= c  <=>  NOT (c < 0x30).
    lc.assert1(lc.lnot(lc.vlt(dob_ascii_out[i], uint64_t{0x30})));
    // c <= 0x39.
    lc.assert1(lc.vleq(dob_ascii_out[i], uint64_t{0x39}));
  }
}

// (D) Age check — `dob_int + 180000 <= reference_date_int`, both
// YYYYMMDD u32. Worked in shifted space to avoid needing a `vsub`
// primitive (see `kAsciiHornerThresholdOffset` comment above):
//
//   acc_ascii := Σ_{i=0..7} ASCII(dob[i]) * 10^(7-i)
//              = 0x30 * 11'111'111 + dob_int
//   threshold := reference_date + 533'153'328
//   assert acc_ascii <= threshold
//
// All arithmetic is u32 with no overflow (worst-case sum ≈ 1.16e9, fits
// in 2^31).
template <typename LC>
inline void assert_age_18plus(
    const LC& lc,
    const std::array<typename LC::v8, kUnzrDobLen>& dob_ascii,
    const typename LC::v32& reference_date) {
  // Build acc_ascii via Horner with vshl + vadd only. *10 = (<<3) + (<<1).
  typename LC::v8 zero8 = lc.template vbit<8>(uint64_t{0});
  typename LC::v32 acc = lc.template vbit<32>(uint64_t{0});
  for (size_t i = 0; i < kUnzrDobLen; ++i) {
    // Zero-extend ASCII digit byte (v8) to v32: [digit, 0, 0, 0].
    typename LC::v16 lo16 = lc.vappend(dob_ascii[i], zero8);
    typename LC::v16 hi16 = lc.vappend(zero8, zero8);
    typename LC::v32 digit_v32 = lc.vappend(lo16, hi16);

    // acc = 10*acc + digit_ascii = (acc<<3) + (acc<<1) + digit.
    typename LC::v32 acc_x8 = lc.template vshl<32>(acc, 3);
    typename LC::v32 acc_x2 = lc.template vshl<32>(acc, 1);
    typename LC::v32 acc_x10 = lc.vadd(acc_x8, acc_x2);
    acc = lc.vadd(acc_x10, digit_v32);
  }
  // threshold = reference_date + kAsciiHornerThresholdOffset.
  typename LC::v32 threshold =
      lc.vadd(reference_date, uint64_t{kAsciiHornerThresholdOffset});
  // acc_ascii <= threshold  ≡  dob_int + 180000 <= reference_date.
  lc.assert1(lc.vleq(acc, threshold));
}

}  // namespace adulthood
}  // namespace p7s
}  // namespace proofs

#endif  // PRIVACY_PROOFS_ZK_LIB_CIRCUITS_P7S_P7S_ADULTHOOD_H_
