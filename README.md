# Sign in with QES

Web2 user authentication via **QES** (Qualified Electronic Signature,
eIDAS). "Sign in with your eID" — the user authenticates with their QES;
the server learns only a pseudonymous `enroll_nullifier` (a hash of the
tax/person identifier), never the raw identity.

No blockchain, no on-chain anything — an ordinary web service. The
privacy comes from a zero-knowledge proof generated **client-side**, in
the user's browser.

## How it works

1. The user signs an authentication challenge with their QES, producing a
   CAdES `.p7s`.
2. Their **browser** builds a witness and generates a Longfellow ZK proof
   (`packages/prover`, WASM) — the QES never leaves the device.
3. The server verifies the proof and reads the public outputs: the user's
   `pk`, a freshness `nonce`, and `enroll_nullifier` — a deterministic
   pseudonym for "1 human = 1 account" sybil resistance.

## Layout

A polyglot monorepo — **pnpm** for JS/TS, **Cargo** for Rust.

| Path | What |
|---|---|
| `crates/longfellow` | Pure-Rust Longfellow ZK prover + verifier (compiles to WASM) |
| `crates/p7s` | PKCS#7/CMS QES credential parser + witness builder |
| `vendor/longfellow-zk` | C++ circuit source — the p7s circuit is authored here |
| `packages/prover` | `@siwq/prover` — browser WASM prover package |
| `apps/web` | "Sign in with QES" frontend (scaffold) |
| `apps/api` | Verification backend + enrollment registry (scaffold) |

## Build

```sh
cargo build            # Rust crates
cargo test -p p7s      # QES parser tests
pnpm install
pnpm build:prover      # WASM prover package (needs wasm-pack)
```

## Status

The ZK core is **done** — p7s v13 (variable-length serialNumber, works
with any EU QTSP), prover + verifier, measured feasible in-browser
(~1.14 GiB peak, ~16 s prove on desktop Chrome). The product app under
`apps/` is the next phase.

Known follow-ups: a `p7s_prove(real_bytes, challenge)` WASM export
(`packages/prover` currently proves an embedded fixture); real EU QTSP
trust anchors; the `circuit-tool` crate for circuit regeneration
(see `vendor/longfellow-zk/VENDOR.md`).

Derived from the `zk-eidas` research repo; this is the going-forward
home for the QES-authentication product.
