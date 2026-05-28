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
