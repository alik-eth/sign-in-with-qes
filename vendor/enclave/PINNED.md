# Enclave vendored fork — pinned

- **Upstream:** https://github.com/gnosisguild/enclave
- **Pinned commit:** `a817b886a3482d68c9ed7882d2d794d78bc3b7e2` (short `a817b886`)
- **Upstream commit subject:** `fix: missing active preset json artifact for template (#1558)`
- **Pinned date:** 2026-05-28
- **License:** LGPL-3.0-only (per `vendor/enclave/LICENSE.md` and `[workspace.package].license` in `vendor/enclave/Cargo.toml`). Note: this is **distinct** from the siwq repo's Apache-2.0 license; consumers of `vendor/enclave/` must respect LGPL terms (the wider siwq repo remains Apache-2.0 because Enclave is consumed as a vendored sub-tree, not statically linked into Apache-licensed binaries — any siwq Rust binary that links an Enclave crate inherits LGPL distribution obligations).
- **Rebase cadence:** quarterly (next: **2026-08-28**)
- **Rebase runbook:** [`../../docs/superpowers/runbooks/enclave-rebase.md`](../../docs/superpowers/runbooks/enclave-rebase.md)

## Submodules

The upstream repo declares two git submodules; both are vendored at the commits below by `git submodule update --init --recursive` at the pinned commit:

| Submodule path (under `vendor/enclave/`) | Upstream URL | Pinned commit |
|---|---|---|
| `examples/CRISP/packages/crisp-contracts/lib/risc0-ethereum` | https://github.com/risc0/risc0-ethereum | `32aa0b6f23ddd02dd93fc71717667606e5c7db86` |
| `templates/default/lib/risc0-ethereum` | https://github.com/gnosisguild/risc0-ethereum | `ef94105fbfbc2775d7a7f0c4773190e04cb67a04` |

Transitive submodules (forge-std, openzeppelin-contracts, erc4626-tests, halmos-cheatcodes) are vendored at whatever commits the above two point to. All `.git` directories and `.gitmodules` files have been stripped from the vendored tree; the repository is consumed as a flat sub-tree, not as a live git ecosystem.

## Workspace integration

`vendor/enclave/` is its **own multi-crate Cargo workspace** (resolver = 3, MSRV 1.86.0, ~45 crates). It is **NOT** included as a member of the siwq root workspace (`/data/Develop/sign-in-with-qes/Cargo.toml`, resolver = 2). The siwq workspace's `members = ["crates/*", ...]` glob is non-recursive and does not touch `vendor/enclave/crates/*`.

Decision rationale (Task 1 Step 3):

1. **Resolver mismatch.** Enclave uses `resolver = "3"`; siwq uses `resolver = "2"`. Merging would force a project-wide resolver bump that the spec does not authorize.
2. **MSRV mismatch.** Enclave pins MSRV 1.86; siwq has no MSRV declared and tracks stable. Merging would constrain siwq's toolchain to Enclave's cadence.
3. **License separation.** Keeping the workspaces separate keeps the LGPL boundary visually obvious. The siwq root Cargo.toml is Apache-2.0; LGPL touches only the consumers that explicitly depend on `vendor/enclave/crates/*` by path.
4. **Rebase hygiene.** Sibling-workspace vendoring means a quarterly rebase is a `cp -a` operation — no need to reconcile root-workspace edits each time.

**How siwq consumes Enclave crates:** the per-stream consumers add a path dependency, e.g.

```toml
e3-bfv-client = { path = "../../vendor/enclave/crates/bfv-client" }
```

This works because cargo's workspace-discovery walks upward from the manifest containing the dep and stops at the first `[workspace]` it finds — for `vendor/enclave/crates/*` that's `vendor/enclave/Cargo.toml`, which is correct.

**Building Enclave directly:** `cd vendor/enclave && cargo build -p e3-cli` builds inside Enclave's own workspace. The Enclave workspace excludes `examples/CRISP/*`, `examples/CRISP/server`, `examples/CRISP/program`, `crates/support`, `crates/support-scripts/dev`, and `templates/default` from its members; these are buildable independently if needed.

## What was stripped from the vendored tree

- `vendor/enclave/.git/` (upstream working-tree git history)
- `vendor/enclave/.githooks/` (upstream pre-commit hooks; siwq runs its own hooks at the repo root)
- All `.git/` directories from initialized submodules (so the vendored tree is a flat snapshot, not a live git superproject)
- All `.gitmodules` files (no submodule resolution at our level)
