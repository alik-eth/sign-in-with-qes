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

## Deferred — `circuit-tool`

The Rust FFI driver that runs the C++ `p7s_dump_circuits` entry to
regenerate the circuit asset is **not yet ported** into this monorepo.
In `zk-eidas` it was `longfellow-sys`, which is entangled with the mdoc
FFI + `zk-eidas-mdoc`/`zk-eidas` crates. Porting a trimmed p7s-only
`circuit-tool` crate is a clearly-scoped follow-up — do it when the
circuit first needs regenerating.
