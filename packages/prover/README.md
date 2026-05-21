# @siwq/prover

Browser (WASM) Longfellow ZK prover + verifier for **Sign in with QES**.

Proving runs **client-side** — the user's browser produces the ZK proof
from their QES, and only the proof + public outputs (a pseudonymous
`enroll_nullifier`) reach the server. The server never sees the raw QES.

## Build

```sh
pnpm --filter @siwq/prover build
```

This runs `wasm-pack` over `crates/longfellow` (feature `wasm`) and
writes the wasm-bindgen package to `pkg/` (generated, gitignored).
Prerequisites: the Rust toolchain + `wasm-pack`.

## Surface

The current wasm-bindgen exports (`crates/longfellow/src/js_api.rs`)
prove/verify an **embedded test fixture** — a measurement/feasibility
surface (~1.14 GiB peak, ~16 s prove on desktop Chrome):

- `p7s_prove_v12_fixture()` — prove the embedded fixture
- `p7s_verify_v12_fixture(proof)` — verify a proof
- `wasm_memory_bytes()` — current wasm linear-memory size

**Product TODO:** a `p7s_prove(p7s_bytes, challenge)` export that builds
the witness from a real user `.p7s` (via the `p7s` crate's
`build_witness`) and proves it. Until then this package proves only the
fixture.

The prover runs synchronously and is heavy — drive it from a Web Worker
so the main thread stays responsive (see `crates/longfellow/wasm-harness/`).
