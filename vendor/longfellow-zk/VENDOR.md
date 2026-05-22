# Vendored — longfellow-zk (C++ circuit source)

Vendored copy of the C++ Longfellow circuit source, branch `feat/p7s-v13`
(p7s v13 — variable-length serialNumber). Upstream of record:
`github.com/alik-eth/longfellow-zk` (a fork of the Let's Encrypt / ISRG
`abetterinternet/zk-cred-longfellow` project).

`docs/` and `Doxyfile` were dropped from the vendored copy (generated
documentation, ~19 MB, not needed to build the circuit).

## What this is for

The p7s ZK circuit is **authored in C++ here**, then dumped to a binary
asset (`crates/longfellow/circuits/p7s_circuit_v12.bin.zst`) that the
pure-Rust prover consumes. The runtime product does **not** compile or
link this C++ — it only needs the committed circuit asset.

This source matters when the **circuit changes** — e.g. registering new
real EU QTSP trust anchors (compile-time `kTrustAnchors[]`), or v13
polish (UTF8String serialNumber tags, ETSI id-type whitelist).

## `circuit-tool` — circuit asset regeneration

`crates/circuit-tool` is the Rust FFI driver that runs the C++
`p7s_dump_circuits` entry to regenerate the circuit asset
(`crates/longfellow/circuits/p7s_circuit_v12.bin.zst`). It is a trimmed,
p7s-only port — unlike `zk-eidas`'s `longfellow-sys`, it carries no mdoc
FFI entanglement.

How it works:

- `build.rs` compiles a minimal, self-contained static library
  (`cmake/CMakeLists.txt`) from just the ~14 `.cc` files reachable from
  `p7s_dump_circuits` — it does **not** use the vendored project's own
  CMake root, which hard-requires GTest + google-benchmark.
- `src/dump.rs` FFI-binds `p7s_dump_circuits` and returns the hash
  circuit (GF(2^128)) followed by the sig circuit (Fp256Base),
  back-to-back — the order `P7sZkProver::new` decodes.
- The tool zstd-compresses and writes the asset, and (unless
  `--no-verify`) runs a reload + prove/verify smoke test first.

Because it builds C++ (cmake + a C++17 toolchain + libcrypto), the crate
is kept out of the workspace `default-members`. Build/run it explicitly:

```bash
# Regenerate to a scratch file and validate (reload + prove + verify).
cargo run -p circuit-tool --release -- --out /tmp/p7s_circuit.bin.zst

# Overwrite the committed asset in place.
cargo run -p circuit-tool --release -- --in-place
```

Regenerate the asset whenever the C++ circuit changes — most notably
after editing the compile-time `kTrustAnchors[]` table in
`lib/circuits/p7s/sub/p7s_signature.h`.
