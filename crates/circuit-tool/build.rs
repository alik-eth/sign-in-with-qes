//! Builds the vendored C++ p7s circuit sources into a static library and
//! links it into the `circuit-tool` binary.
//!
//! The static archive exports the extern-"C" `p7s_dump_circuits` symbol
//! that `src/dump.rs` binds. See `cmake/CMakeLists.txt` for why this does
//! not reuse the vendored project's own CMake setup.

use std::path::PathBuf;

fn main() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let vendor_lib = manifest
        .join("../../vendor/longfellow-zk/lib")
        .canonicalize()
        .expect("vendor/longfellow-zk/lib must exist relative to circuit-tool");

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=cmake/CMakeLists.txt");
    println!(
        "cargo:rerun-if-changed={}",
        vendor_lib.join("circuits/p7s").display()
    );

    let dst = cmake::Config::new("cmake")
        .define("VENDOR_LIB", vendor_lib.to_str().expect("vendor path is UTF-8"))
        // Release: the circuit construction is non-trivial C++; an
        // optimized build keeps regeneration to seconds, not minutes.
        .profile("Release")
        .build();

    println!("cargo:rustc-link-search=native={}/lib", dst.display());
    println!("cargo:rustc-link-lib=static=p7s_circuit_dump");

    // libcrypto (OpenSSL) — SHA-256 in util/crypto.cc.
    println!("cargo:rustc-link-lib=dylib=crypto");

    // C++ standard library for the compiled objects.
    if cfg!(target_os = "macos") {
        println!("cargo:rustc-link-lib=dylib=c++");
    } else {
        println!("cargo:rustc-link-lib=dylib=stdc++");
        // Harmless on modern glibc (pthread folded into libc); kept for
        // older toolchains where the C++ runtime still needs it.
        println!("cargo:rustc-link-lib=dylib=pthread");
    }
}
