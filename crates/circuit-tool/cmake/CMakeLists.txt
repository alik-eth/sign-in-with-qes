# Minimal, self-contained build of the p7s circuit-dump entry point.
#
# This deliberately does NOT use vendor/longfellow-zk/lib/CMakeLists.txt:
# that project root `include()`s CMake/proofs.cmake, which hard-requires
# GTest + google-benchmark (`find_package(... REQUIRED)`) for its test
# targets. circuit-tool needs none of that — only the handful of `.cc`
# files transitively reachable from `p7s_dump_circuits`. Everything else
# in the vendored tree (sumcheck, ligero, zk, compiler, logic, gf2k, …)
# is header-only template code pulled in via the include path.
#
# Source list mirrors the non-test object libraries that
# `vendor/longfellow-zk/lib/circuits/p7s/CMakeLists.txt` links into
# `p7s_static` (util, algebra, ec, flatsha + the p7s sources).

cmake_minimum_required(VERSION 3.13)
project(p7s_circuit_dump CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT DEFINED VENDOR_LIB)
  message(FATAL_ERROR "VENDOR_LIB must point at vendor/longfellow-zk/lib")
endif()

# Architecture-specific flags — a subset of the logic in
# vendor/longfellow-zk/lib/CMakeLists.txt. The gf2k headers use the
# PCLMUL intrinsic on x86_64 and the crypto extension on ARM.
string(TOLOWER "${CMAKE_SYSTEM_PROCESSOR}" ARCH)
if(ARCH MATCHES "x86_64")
  set(ARCH_FLAGS -mpclmul)
elseif(ARCH MATCHES "i386")
  set(ARCH_FLAGS -msse2 -mpclmul)
elseif(ARCH MATCHES "aarch64")
  set(ARCH_FLAGS -march=armv8-a+crypto)
elseif(ARCH MATCHES "arm64")
  set(ARCH_FLAGS -mcpu=apple-m1 -march=armv8-a+crypto)
else()
  set(ARCH_FLAGS "")
endif()

add_library(p7s_circuit_dump STATIC
  ${VENDOR_LIB}/util/log.cc
  ${VENDOR_LIB}/util/crypto.cc
  ${VENDOR_LIB}/algebra/nat.cc
  ${VENDOR_LIB}/algebra/crt.cc
  ${VENDOR_LIB}/ec/p256.cc
  ${VENDOR_LIB}/ec/p256k1.cc
  ${VENDOR_LIB}/circuits/sha/flatsha256_witness.cc
  ${VENDOR_LIB}/circuits/sha/sha256_constants.cc
  ${VENDOR_LIB}/circuits/p7s/p7s_circuit.cc
  ${VENDOR_LIB}/circuits/p7s/p7s_zk.cc
  ${VENDOR_LIB}/circuits/p7s/p7s_zk_privacy.cc
  ${VENDOR_LIB}/circuits/p7s/p7s_zk_adult.cc
  ${VENDOR_LIB}/circuits/p7s/p7s_zk_privacy_adult.cc
  ${VENDOR_LIB}/circuits/p7s/sub/byte_range_eq.cc
  ${VENDOR_LIB}/circuits/p7s/sub/declaration_whitelist.cc
  ${VENDOR_LIB}/circuits/p7s/sub/p7s_signature.cc
  ${VENDOR_LIB}/circuits/p7s/sub/signedattrs_rewrite.cc
)

# `${VENDOR_LIB}` resolves the project root includes (e.g. `util/...`,
# `circuits/...`); `${VENDOR_LIB}/circuits/p7s` resolves the `sub/...`
# includes used inside the p7s sources. Matches the two include dirs in
# the vendored p7s CMakeLists.
target_include_directories(p7s_circuit_dump PRIVATE
  ${VENDOR_LIB}
  ${VENDOR_LIB}/circuits/p7s
)

# Silences the OpenSSL 3.0 SHA256_* deprecation warnings — the vendored
# build sets the same define in CMake/proofs.cmake.
target_compile_definitions(p7s_circuit_dump PRIVATE OPENSSL_SUPPRESS_DEPRECATED=1)
target_compile_options(p7s_circuit_dump PRIVATE
  $<$<COMPILE_LANGUAGE:CXX>:${ARCH_FLAGS}>
)

install(TARGETS p7s_circuit_dump ARCHIVE DESTINATION lib)
