# `crisp-scout` Recon — CRISP / Interfold Starter for siwq-qes v2 Pivot

- **Date:** 2026-05-28
- **Author agent:** `crisp-scout`
- **Status:** Phase 0 recon — pivot recommendation to orchestrator
- **Scope:** Read-only reconnaissance. No production code changes.
- **Spec under evaluation:** `docs/superpowers/specs/2026-05-28-5a-private-by-default-design.md`, §"CRISP v2 composition"

---

## 1. Source location

The Interfold docs site (`docs.theinterfold.com/CRISP/setup`) points at
`https://github.com/gnosisguild/enclave`. There is also a separate, older
repository `https://github.com/gnosisguild/CRISP` (last pushed 2025-04-15,
7 stars, GPL-3.0) that was the original 2024 POC. **The active line is
`gnosisguild/enclave`**, where "CRISP" now lives as a reference example app
under `examples/CRISP/`. The Interfold itself was "previously known as
Enclave" per the repo's `README.md` first paragraph — the rename is in flight
and the `enclave` package/binary names are still in transition.

For this recon I treat **`gnosisguild/enclave` as the canonical CRISP source**
and only reference `gnosisguild/CRISP` (legacy) for historical context.

| Field | Value |
|---|---|
| Canonical repo | `https://github.com/gnosisguild/enclave` |
| Tip commit (cloned 2026-05-28) | `a817b886a3482d68c9ed7882d2d794d78bc3b7e2` (2026-05-28 12:49 +0200) — `fix: missing active preset json artifact for template (#1558)` |
| Latest tag | `v0.1.15` (plus a `stable` ref pointing at it) |
| License | LGPL-3.0+ (per `LICENSE.md` and README badge) |
| Default branch | `main` |
| GitHub stars | 57 |
| Contributors | 14 (top: `ryardley` 333, `hmzakhalid` 202, `ctrlc03` 168, `auryn-macmillan` 134, `cedoor` 103) |
| Last push | 2026-05-28 (same day — actively maintained) |
| Legacy repo | `https://github.com/gnosisguild/CRISP`, tip `ebf86db1` (2025-03-20), GPL-3.0. Two-package POC (`risc0/`, `server/`, `client/`, `web-rust/`). Superseded by the example in `enclave`. |

**Verification commands used:**
- `gh repo view gnosisguild/enclave --json …`
- `git clone --depth 1 https://github.com/gnosisguild/enclave.git /tmp/crisp`
- `gh api repos/gnosisguild/enclave/tags`
- `gh api repos/gnosisguild/enclave/contributors`

**Ambiguity worth flagging to PO:** the "CRISP v2 composition" §in the 5a spec
treats CRISP as a self-contained primitive. In reality CRISP-2026 is "an
example application built on top of the Interfold protocol stack" — so the
*real* base if we pivot is Interfold/Enclave (FHE+sortition+slashing+E3
framework), not "CRISP". This changes scope: pivoting means adopting Interfold
as our infra stack, not just lifting CRISP's circuits.

---

## 2. Component inventory

LOC was counted with `find … -name '*.<ext>' | xargs wc -l` (no `tokei`/`cloc`
available in this sandbox). Numbers are blank-line-inclusive but exclude
generated artefacts (`*/target/*`, `*/node_modules/*`, `*/out/*` are not
present in the shallow clone). Totals across the whole Interfold monorepo:
~110k Rust LOC, ~35k Noir LOC, ~21k Solidity LOC, ~37k TypeScript LOC.

### 2.1 Interfold (Enclave) monorepo top-level

| Path | Role | Language | Lines (approx) | Reusable for siwq? |
|---|---|---|---|---|
| `crates/` (~50 crates) | E3 protocol stack: aggregator, ciphernode, cli, daemon-server, fhe, fhe-params, keyshare, net, sortition, dkg, evm, program-server, sdk, slashing, trbfv, wasm, zk-prover, zk-helpers, … | Rust | 98 732 | **Yes** — this is the FHE-threshold infra siwq would consume. Most reusable: `fhe`, `keyshare`, `sortition`, `net`, `aggregator`, `program-server`, `sdk`. |
| `circuits/lib/` | Shared Noir library: BFV math, polynomial, Poseidon2, commitments, parity matrix, committee_hash, ECDSA helpers | Noir | ~10 000 (rough — lib subset of 34 518 total) | **Yes, partially** — math/polynomial/commitments are reusable; the BFV-specific helpers are needed if siwq does threshold-FHE. |
| `circuits/bin/threshold/` + `circuits/bin/dkg/` | Per-ciphernode threshold ops circuits (`user_data_encryption`, `share_decryption`, `pk_generation`, `pk_aggregation`, `decrypted_shares_aggregation`, plus DKG variants) | Noir | ~12 000 | **Yes** — these run on the ciphernode side and don't need siwq changes. |
| `circuits/bin/recursive_aggregation/` | Folding circuits (`c2ab_fold`, `c3_fold`, `c4ab_fold`, `c6_fold`, `decryption_aggregator`, `dkg_aggregator`, `nodes_fold`) for batching ciphernode proofs | Noir | ~10 000 | **Yes** — infra; unmodified. |
| `circuits/bin/config/` | Compile-time parameter selection circuit | Noir | ~500 | Yes — config-only. |
| `packages/enclave-contracts/` | Solidity: `Enclave`, `CiphernodeRegistry`, `BondingRegistry`, `SlashingManager`, fee token, sortition contracts | Solidity + Hardhat | ~17 575 (across all `packages/`) | **Conditional.** Required if siwq's account-resolution path lives partly on-chain. Not required for a pure-IdP off-chain consumer. |
| `packages/enclave-sdk/` | TypeScript SDK for E3-program clients (request, query, decrypt) | TypeScript | (subset of 24 058) | Yes — client-side integration helper. |
| `packages/enclave-react/` | React hooks/components wrapping the SDK | TypeScript | (subset) | Maybe — `apps/web` is already Vite/React; could adopt. |
| `packages/enclave-dashboard/` | Reference operator dashboard | TypeScript | (subset) | Reference only — siwq has its own dashboard. |
| `packages/enclave-config/` | Shared config schema | TypeScript | (subset) | Reference only. |
| `packages/enclave-mcp/` | MCP server for agentic clients | TypeScript | (subset) | Not relevant. |
| `templates/default/` | New-E3-program template | TypeScript + Rust | 2 706 ts + 79 rs + 156 sol | **Yes** — this is the "starter" the orchestrator's plan refers to. Scaffolds a new application sitting on top of Enclave. |
| `examples/CRISP/` | Reference voting application | mixed | see §2.2 | Reference; not a direct dependency. |
| `dappnode/`, `deploy/`, `install/`, `scripts/`, `agent/` | Packaging, infra, dev tooling | mostly shell + nix | n/a | Reference for operator-side ops. |
| `docs/` | Source for `docs.theinterfold.com` | mdx | n/a | Reference. |

### 2.2 `examples/CRISP/` (the CRISP voting application — reference)

| Path | Role | Language | Lines (approx) | Reusable for siwq? |
|---|---|---|---|---|
| `examples/CRISP/circuits/bin/crisp/` | User submission proof (eligibility + encryption + signature) — the *closest analog* to a siwq prover circuit | Noir | ~150 | **Reference, not lift-and-shift.** Encodes "I hold a vote-eligible address + a signed message + a BFV-encrypted ballot." None of those map directly to "I hold a QES with a unique `tax_id`." Useful as the shape of an enrollment-side submission proof. |
| `examples/CRISP/circuits/bin/fold/` | Recursive aggregation of `crisp` submission proofs | Noir | ~200 | Reference. |
| `examples/CRISP/circuits/lib/` | CRISP-specific Noir helpers: `ciphertext_addition.nr`, `merkle_tree.nr` (20-deep eligibility tree), `ecdsa.nr` (address derivation), `utils.nr` (coefficient checks) | Noir | ~800 | Partially — ECDSA address-derive and Merkle-tree helpers are general-purpose. |
| `examples/CRISP/program/` | RISC Zero guest program (FHE tally + Noir-proof verification) | Rust (RISC Zero zkVM) | (subset of 5 982 rs) | **Reusable as tally-proof scaffold** if siwq ever wants an on-chain consumer. Pure off-chain OIDC flow doesn't need this. |
| `examples/CRISP/server/` | Coordination server (Actix-Web, alloy) | Rust | (subset of 5 982 rs) | Reference for E3-round coordination; siwq's `apps/api` is different shape. |
| `examples/CRISP/client/` | React frontend (Vite + `@crisp-e3/sdk`) | TypeScript/React | (subset of 6 804 ts) | Reference. |
| `examples/CRISP/packages/crisp-contracts/` | CRISP program contract + verifiers + Hardhat deploy | Solidity + Hardhat | 2 922 sol | Reference only (voting-specific). |
| `examples/CRISP/packages/crisp-sdk/` | TS SDK: vote/token/state/circuitInputs helpers | TypeScript | (subset) | Reference. |
| `examples/CRISP/packages/crisp-zk-inputs/` | JS wrapper over `zk-inputs-wasm` (WASM that materialises Noir witnesses from BFV plaintexts/ciphertexts) | JS + WASM | (subset) | **Reusable pattern.** siwq already does this in `apps/web` for Longfellow's prover; the structure is comparable. |
| `examples/CRISP/crates/zk-inputs` + `zk-inputs-wasm` | Rust witness builder + WASM binding | Rust | ~3 000 | Reference. |
| `examples/CRISP/crates/evm_helpers` + `crisp-utils` | Misc | Rust | ~500 | Reference. |
| `examples/CRISP/scripts/`, `enclave.config.yaml`, `docker-compose.yaml` | Dev runners + 4-node local committee config | Bash + YAML | n/a | **Reference for local-dev ciphernode standup**. The `enclave.config.yaml` documents the local committee shape (4 ciphernodes for testnet). |
| `examples/CRISP/test/` (Playwright) | E2E | TypeScript | (subset) | Reference. |
| `examples/CRISP/docs/` | App-level docs (incl. `PROOF_AGGREGATION_AND_ZK.md`) | md | n/a | Reference. |

**Counted with:**

```bash
find /tmp/crisp/<dir> -name '*.<ext>' | xargs wc -l | tail -1
```

**Headline takeaway for the inventory:** Interfold ships the FHE-threshold
substrate (~110k Rust + ~35k Noir) plus a comprehensive Solidity slashing /
sortition / bonding stack. The CRISP example is a *thin* (~6k Rust + ~7k TS +
~3k Sol + ~1k Noir) application built on top. The "starter" siwq would adopt
is closer to `templates/default/` than to `examples/CRISP/` — and the
sortition/bonding economics in `packages/enclave-contracts/` are on-chain and
non-trivial.
