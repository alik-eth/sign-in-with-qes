# `integrate` v2 Plan — Verification Matrix + Cross-Stream Gate + Project 4 Regression Watch

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development.

**Goal:** Own the cross-stream verification matrix for v2. Run regression checks at task boundaries on the orchestrator's request. Validate that Project 4 (siwq-rp, bot-telegram, bot-discord) stays green throughout — the v2 spec claims bots are pivot-safe; this stream verifies that claim. Add the v2-specific tests (cross-cert-renewal Sybil, committee-down failure, two-RPs-distinct-pairwise-same-account-id).

**Architecture:** This stream owns no production code. It owns the verification matrix doc, the cross-stream gate that prevents claiming "v2 done" before everything is green, the Project 4 regression watch, the optional post-merge deploy smoke if the PO chooses to redeploy.

**Tech Stack:** Pure orchestration of existing test runners — `cargo test`, `pnpm test`, Playwright e2e.

---

## Spec + recon references

- v2 spec §"Verification / testing" — the canonical test list
- `docs/superpowers/recon/2026-05-28-integrate-recon.md` — Phase 0 output (still pending when this plan is written; consume when available)

---

## Tasks

### Task 1: Build the v2 verification matrix

**Files:**
- Create: `docs/superpowers/plans/2026-05-28-v2-verification-matrix.md`

- [ ] **Step 1: Read v2 spec §Verification line-by-line. Produce the matrix.**

| Spec item | Test location | Owning worker | State |
|---|---|---|---|
| Single v17 asset ships, no mode UI | grep for `mode`/`privacy`/`adulthood` returns empty in `apps/dashboard/src/`, `apps/web/src/` | `web` | not-yet-written |
| v17 happy path produces ID token | `apps/api/tests/v17_happy_path.rs` | `rust-core` | not-yet-written |
| Same human at two RPs → distinct pairwise, same account_id | `apps/web/e2e/v2-two-rps-distinct-pairwise.spec.ts` | `web` | not-yet-written |
| Same human same RP twice → stable pairwise | `apps/api/tests/v17_returning_user.rs` | `rust-core` | not-yet-written |
| `client_context` mismatch → access_denied | (new) `apps/api/tests/v17_anti_grinding.rs` | `rust-core` | not-yet-written |
| Cross-cert-renewal Sybil — same tax_id new cert → same account_id | (new) `apps/api/tests/v17_cert_renewal.rs` | `rust-core` | not-yet-written |
| Pre-v2 blob (v16/v18/v19) → access_denied | (new) `apps/api/tests/v17_rejects_legacy_blobs.rs` | `rust-core` | not-yet-written |
| Org-seal cert → rejected by invariant 12.a | (existing v16 test, ported) | `circuits` | not-yet-written |
| Joint smoke gate green (prove + verify) | `crates/longfellow/tests/v17_smoke.rs` | `circuits` | not-yet-written |
| Committee unreachable → 503 | `apps/api/tests/v17_committee_down.rs` | `rust-core` | not-yet-written |
| `cargo test --workspace` green | (no new test; existing gate) | all | baseline pending Project 4 recon |
| Browser e2e two-RPs at different `pairwise_sub` | (covered by row 3) | `web` | not-yet-written |

- [ ] **Step 2: Commit.**

### Task 2: Project 4 regression baseline

**Files:**
- Consume: `docs/superpowers/recon/2026-05-28-integrate-recon.md` (Phase 0 deliverable; baseline numbers should be there)

- [ ] **Step 1: Read the Phase 0 recon's baseline.**

- [ ] **Step 2: If not yet captured, capture now:**

```bash
cargo test -p siwq-rp 2>&1 | tail -5
cargo test -p bot-telegram 2>&1 | tail -5
cargo test -p bot-discord 2>&1 | tail -5
```

- [ ] **Step 3: Commit the documented baseline.**

### Task 3: Standing regression check (on demand from orchestrator)

This task is open-ended — `integrate` is invoked by the orchestrator via `SendMessage` whenever a worker reports `DONE` on a task that could affect Project 4.

The standing instruction:

> When the orchestrator pings you with "regression check", run:
> ```
> cargo test --workspace 2>&1 | tail -40
> cargo test -p siwq-rp
> cargo test -p bot-telegram
> cargo test -p bot-discord
> cargo clippy --workspace --all-targets -- -D warnings 2>&1 | tail -30
> ```
> Compare counts to the Project 4 baseline. Report `GREEN` if no regression, `REGRESSION` with failing test names otherwise.

### Task 4: Cross-cert-renewal Sybil test (the v2-unique gate)

**Files:**
- Create: `apps/api/tests/v17_cert_renewal.rs`

- [ ] **Step 1: Write a test that proves: two distinct `.p7s` fixtures with the same underlying `tax_id` (different cert serial numbers) resolve to the same committee-emitted `account_id`.**

- [ ] **Step 2: Coordinate with `circuits` for the second `.p7s` fixture** — they need to produce a v17 KAT fixture with the same UNZR/tax_id under a different cert serial. Phase 2 of `circuits` Task 5 covers this.

- [ ] **Step 3: Run + commit when green.**

### Task 5: Verification matrix flip-the-rows

**Files:**
- Modify: `docs/superpowers/plans/2026-05-28-v2-verification-matrix.md`

- [ ] **Step 1: As each row's owning worker reports `DONE`, update the matrix.**

- [ ] **Step 2: When every row is `green`, signal the orchestrator with `STATUS: ALL_GATES_GREEN`.**

### Task 6: Post-merge deploy smoke (gated on PO instruction)

If the PO chooses to redeploy after v2 work completes:

- [ ] **Step 1: Coordinate with `fhe-ops` on committee URL + IdP env.**

- [ ] **Step 2: Stand up `siwq-api` against the live committee.**

- [ ] **Step 3: Drive a full v17 login via the deployed environment using a fixture `.p7s` (Diia QES if available, synthetic fixture otherwise).** Confirm ID token returns; confirm account_id is committee-emitted (not pepper-derived).

- [ ] **Step 4: Document in a deploy-smoke report.**

---

## Coordination

- **Task 1:** the matrix is shared. The orchestrator updates it when workers report `DONE` on relevant tasks.
- **Task 3:** triggered by the orchestrator. No standing schedule.
- **Task 5:** the only `ALL_GATES_GREEN` signal; the orchestrator uses it to gate Phase 3 (final whole-project review + ship).

---

## Out of scope

- Writing the production code that the tests validate (`circuits`, `rust-core`, `web`, `fhe-ops`).
- Running deploy if the PO doesn't ask (Task 6 is gated).
- Editing Project 4 source — only flagging regressions.
- The CRISP/Enclave fork hygiene (`fhe-ops`).
