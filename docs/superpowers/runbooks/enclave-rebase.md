# Enclave quarterly rebase runbook

- **Owner:** `fhe-ops`
- **Cadence:** quarterly. Next: 2026-08-28 (and quarterly thereafter).
- **Vendored tree:** `vendor/enclave/`
- **Pin record:** `vendor/enclave/PINNED.md`
- **Status (2026-05-28):** **skeleton.** Full procedure is written under v2 Task 8 once we have at least one production-shape rebase under our belt. This file exists today so PINNED.md has a real link target and the cadence is captured somewhere greppable.

## TL;DR (skeleton; expand in Task 8)

1. Clone upstream `gnosisguild/enclave` at the current `HEAD` of `main` into a scratch dir.
2. Run `git submodule update --init --recursive` against the scratch clone.
3. Diff `vendor/enclave/` against the scratch tree (excluding `.git/`, `.githooks/`, `.gitmodules`).
4. Re-run v2 fhe-ops Tasks 2 (laptop dev-mode), 3 (FHE program adaptations), and 6 (restart-storm) as smoke regression against the new upstream.
5. If smoke is green, replace `vendor/enclave/` with the scratch tree (preserving any siwq-side patches in a dedicated `vendor/enclave/local-patches/` overlay — TBD in Task 8).
6. Bump `PINNED.md`: commit SHA, date, next-rebase date, any new submodule pins.
7. Scoped pathspec commit: `git add vendor/enclave docs/superpowers/runbooks/enclave-rebase.md vendor/enclave/PINNED.md && git commit -- vendor/enclave docs/superpowers/runbooks/enclave-rebase.md`.

## Hard rules

- **Never `git add -A`** when committing a rebase — always pathspec-scope to `vendor/enclave` + `PINNED.md` + this runbook.
- **Never** push the rebase to a branch shared with consumers (rust-core, web, integrate) without first confirming smoke regression is green on local-dev + single-Fly committees.
- **Never** rebase across a v2 spec revision without orchestrator sign-off — the spec's invariants (FHE program shape, RPC types, threshold parameters) may collide with upstream API changes.

## What the full procedure must cover (Task 8 to fill in)

- The exact `diff` invocation and which subtrees to ignore (build artifacts, target/, node_modules, .pnpm-store).
- The smoke-regression order (laptop dev-mode → single-Fly → multi-Fly) and pass criteria.
- Submodule-pin recapture: how to detect upstream submodule bumps and record them in PINNED.md.
- Handling of upstream rename events (per `crisp-scout` recon §6.1 cliff C5 — Interfold mid-rename hazard).
- Rollback procedure if smoke fails partway through.
