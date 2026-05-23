//! FFI binding to the vendored C++ `p7s_dump_circuits` entry point.

use anyhow::{Result, anyhow};

// `p7s_dump_circuits` is an extern-"C" symbol in
// `vendor/longfellow-zk/lib/circuits/p7s/p7s_zk.cc`, but is intentionally
// NOT part of the public `p7s_zk.h` FFI surface — it is a build-time tool
// entry, not a runtime API. Declared here against the static archive that
// `build.rs` produces. `p7s_free_proof` is the matching deallocator
// (a plain `free()` on the C side).
extern "C" {
    fn p7s_dump_circuits(
        hash_out: *mut *mut u8,
        hash_len_out: *mut usize,
        sig_out: *mut *mut u8,
        sig_len_out: *mut usize,
    ) -> i32;
    // 3a privacy circuit variant — extern-"C" entry in
    // `vendor/longfellow-zk/lib/circuits/p7s/p7s_zk_privacy.cc`. Same
    // four-out-param shape as `p7s_dump_circuits`; emits the privacy
    // (schema-17, no `enroll_nullifier`) hash + sig circuits.
    fn p7s_dump_privacy_circuits(
        hash_out: *mut *mut u8,
        hash_len_out: *mut usize,
        sig_out: *mut *mut u8,
        sig_len_out: *mut usize,
    ) -> i32;
    // 3b regular+adult circuit variant — extern-"C" entry in
    // `vendor/longfellow-zk/lib/circuits/p7s/p7s_zk_adult.cc`. Emits
    // the schema-18 hash circuit (v16 + adulthood invariant +
    // `reference_date` public input) followed by the v16-identical
    // sig circuit.
    fn p7s_dump_adult_circuits(
        hash_out: *mut *mut u8,
        hash_len_out: *mut usize,
        sig_out: *mut *mut u8,
        sig_len_out: *mut usize,
    ) -> i32;
    // 3b privacy+adult circuit variant — extern-"C" entry in
    // `vendor/longfellow-zk/lib/circuits/p7s/p7s_zk_privacy_adult.cc`.
    // Emits the schema-19 hash circuit (3a privacy + adulthood
    // invariant + `reference_date` public input) followed by the
    // v16-identical sig circuit.
    fn p7s_dump_privacy_adult_circuits(
        hash_out: *mut *mut u8,
        hash_len_out: *mut usize,
        sig_out: *mut *mut u8,
        sig_len_out: *mut usize,
    ) -> i32;
    fn p7s_free_proof(ptr: *mut u8);
}

/// `P7S_SUCCESS` from the `P7sErrorCode` enum in `p7s_zk.h`.
const P7S_SUCCESS: i32 = 0;

/// FFI signature shared by `p7s_dump_circuits` and
/// `p7s_dump_privacy_circuits` — four out-params, `i32` status code.
type DumpFn =
    unsafe extern "C" fn(*mut *mut u8, *mut usize, *mut *mut u8, *mut usize) -> i32;

/// Shared driver: invoke a circuit-dump FFI entry and return the raw
/// `hash ‖ sig` bytes.
///
/// The result is the hash circuit (`Circuit<Field2_128>`, GF(2^128))
/// followed by the signature circuit (`Circuit<Fp256Base>`),
/// back-to-back — exactly the order `P7sZkProver::new` /
/// `Circuit::decode` consume them. `crate::smoke` and the runtime
/// `circuit_data.rs` loader both rely on this ordering.
fn dump_with(dumper: DumpFn, name: &str) -> Result<Vec<u8>> {
    let mut hash_ptr: *mut u8 = std::ptr::null_mut();
    let mut hash_len: usize = 0;
    let mut sig_ptr: *mut u8 = std::ptr::null_mut();
    let mut sig_len: usize = 0;

    // SAFETY: all four out-params are valid, non-null pointers to local
    // storage. On success the C side writes malloc'd buffers + lengths.
    let rc = unsafe { dumper(&mut hash_ptr, &mut hash_len, &mut sig_ptr, &mut sig_len) };
    if rc != P7S_SUCCESS {
        return Err(anyhow!("{name} returned error code {rc}"));
    }
    if hash_ptr.is_null() || sig_ptr.is_null() {
        return Err(anyhow!("{name} returned a null buffer"));
    }

    // SAFETY: on success the C side guarantees `*_ptr` points to `*_len`
    // initialized bytes. Copy into owned Vecs, then free with the same
    // allocator the C side used so ownership stays uniform.
    let raw = unsafe {
        let hash = std::slice::from_raw_parts(hash_ptr, hash_len);
        let sig = std::slice::from_raw_parts(sig_ptr, sig_len);
        let mut buf = Vec::with_capacity(hash.len() + sig.len());
        buf.extend_from_slice(hash);
        buf.extend_from_slice(sig);
        p7s_free_proof(hash_ptr);
        p7s_free_proof(sig_ptr);
        buf
    };

    if raw.is_empty() {
        return Err(anyhow!("{name} produced zero bytes"));
    }
    Ok(raw)
}

/// Invoke the C++ v16 circuit generator and return the raw circuit bytes.
pub fn dump_raw_circuit() -> Result<Vec<u8>> {
    dump_with(p7s_dump_circuits, "p7s_dump_circuits")
}

/// Invoke the C++ 3a privacy circuit generator (`p7s_zk_privacy.cc`)
/// and return the raw circuit bytes — the schema-17 hash circuit (no
/// `enroll_nullifier`) followed by the v16-identical sig circuit.
pub fn dump_raw_privacy_circuit() -> Result<Vec<u8>> {
    dump_with(p7s_dump_privacy_circuits, "p7s_dump_privacy_circuits")
}

/// Invoke the C++ 3b regular+adult circuit generator
/// (`p7s_zk_adult.cc`) and return the raw circuit bytes — the
/// schema-18 hash circuit (v16 + adulthood invariant + `reference_date`
/// public input) followed by the v16-identical sig circuit.
pub fn dump_raw_adult_circuit() -> Result<Vec<u8>> {
    dump_with(p7s_dump_adult_circuits, "p7s_dump_adult_circuits")
}

/// Invoke the C++ 3b privacy+adult circuit generator
/// (`p7s_zk_privacy_adult.cc`) and return the raw circuit bytes — the
/// schema-19 hash circuit (3a privacy + adulthood invariant +
/// `reference_date` public input) followed by the v16-identical sig
/// circuit.
pub fn dump_raw_privacy_adult_circuit() -> Result<Vec<u8>> {
    dump_with(
        p7s_dump_privacy_adult_circuits,
        "p7s_dump_privacy_adult_circuits",
    )
}
