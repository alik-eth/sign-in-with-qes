# `integrate` Plan — Cross-Stream Integration + Project 4 Regression Watch + Deploy Gate

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Be the cross-stream conscience. Catch regressions early. Run the full integration suite. Confirm 5a's spec-required test gates all land. Validate that Project 4 (siwq-rp, bot-telegram, bot-discord) stays green — bots should be pivot-safe per the spec, but this stream is where we verify that claim.

**Architecture:** This stream owns no production code. It owns: (1) the test plan covering 5a's §Verification list, (2) the cross-stream gate that prevents claiming "5a done" before everything is green, (3) the Project 4 regression watch (bot-telegram + bot-discord + siwq-rp), (4) the deploy-side smoke check if/when 5a redeploys to fly.

**Tech Stack:** Pure orchestration of existing test runners — `cargo test`, Vite test, Playwright/whatever the web e2e uses.

---

## Spec references

- 5a spec §"Verification / testing" (lines 213-228) — the canonical test list
- Project 4 follow-ups (`docs/superpowers/followups/2026-05-27-4c-bot-discord-followups.md`) — items 7 (Cache-Control regression) and 8 (`grant_role_should_403` test) intersect with this stream's regression watch

---

## Phase 0 deliverable (pivot-safe recon)

Produce `docs/superpowers/recon/2026-05-28-integrate-recon.md` with:

- The complete test inventory: every `tests/` directory in the workspace, the test runner for each, the current pass/fail count.
- A v16-coupling tag on each test (which tests would break under v17 if not updated, which are v17-agnostic).
- The 3a-privacy-mode test list (these all get deleted in Phase 2).
- Project 4 bot test counts (siwq-rp = 35, bot-telegram = 33, bot-discord = 50 as of cc11b2e + b93ef84) — these are the regression baselines.
- The CI workflow file location (if any), the commands it runs, the time budget.

---

## Phase 2 tasks

### Task 1: Build the 5a verification matrix

**Files:**
- Create: `docs/superpowers/plans/2026-05-28-5a-verification-matrix.md`

Each row maps a spec §Verification item to: (a) the test that proves it, (b) which worker owns that test, (c) the current state (not-yet-written / red / green).

- [ ] **Step 1: Read 5a spec §Verification line-by-line and produce the matrix.**

| Spec item | Test location | Owning worker | State |
|---|---|---|---|
| Single v17 asset ships, no mode selector | `apps/dashboard/src/*` no `mode` references | `web` | not-yet-written |
| v17 login: proof verifies, account + pairwise + consent flow | `apps/api/tests/v17_login.rs` (new) | `rust-core` | not-yet-written |
| Same human at two RPs → distinct accounts | `apps/web/tests/e2e/two-rps-distinct-account.spec.ts` | `web` | not-yet-written |
| Same human same RP twice → one account, stable pairwise | `apps/api/tests/v17_returning_user.rs` (port from 2a) | `rust-core` | not-yet-written |
| `client_context` mismatch → access_denied | `apps/api/tests/v17_authorize_anti_grinding.rs` (new) | `rust-core` | not-yet-written |
| v16 blob post-cutover → access_denied | `apps/api/tests/v17_rejects_v16.rs` (new) | `rust-core` | not-yet-written |
| Org-seal cert (no ETSI prefix) → rejected | `crates/longfellow/tests/v17_invariant_12a.rs` | `circuits` | not-yet-written |
| Joint smoke gate green | `crates/longfellow/tests/v17_smoke.rs` | `circuits` | not-yet-written |
| `cargo test` green p7s, longfellow, siwq-api | (no new test; existing gate) | all | green now (baseline) |
| 3a privacy-mode tests deleted | (no new test; deletion check) | `rust-core` + `circuits` | not-yet-deleted |

- [ ] **Step 2: Commit.**

### Task 2: Project 4 regression baseline

**Files:**
- Create: `docs/superpowers/recon/2026-05-28-project-4-baseline.md`

- [ ] **Step 1: Record the current green-test counts.**

```bash
cargo test -p siwq-rp 2>&1 | tail -5
cargo test -p bot-telegram 2>&1 | tail -5
cargo test -p bot-discord 2>&1 | tail -5
```

- [ ] **Step 2: Document each count as the pre-5a baseline.** During Phase 2, this stream runs all three commands at task boundaries and flags any regression to the orchestrator immediately.

- [ ] **Step 3: Commit.**

### Task 3: Standing regression check (run on demand from orchestrator)

This task is open-ended — `integrate` is invoked by the orchestrator via `SendMessage` whenever a worker reports `DONE` on a task that could affect Project 4.

The agent's standing instruction is:

> When the orchestrator pings you with "regression check", run:
> ```
> cargo test --workspace 2>&1 | tail -40
> cargo test -p siwq-rp
> cargo test -p bot-telegram
> cargo test -p bot-discord
> cargo clippy --workspace --all-targets -- -D warnings 2>&1 | tail -30
> ```
> Compare counts to the Project 4 baseline. Report `GREEN` if no regression, or `REGRESSION` with the failing test names if any baseline test now fails.

### Task 4: The 5a integration gate

**Files:**
- Modify: `docs/superpowers/plans/2026-05-28-5a-verification-matrix.md`

- [ ] **Step 1: As each row of the matrix flips from `not-yet-written` to `green`, update the doc.**

- [ ] **Step 2: When every row is `green`, signal the orchestrator with `STATUS: ALL_GATES_GREEN`. The orchestrator runs the final whole-project reviewer.**

### Task 5: Post-merge deploy smoke (optional — only if 5a redeploys to fly)

If the PO chooses to redeploy 5a to fly after the local team work completes:

- [ ] **Step 1: Rebuild the apps/api image with the v17 asset baked in.**

- [ ] **Step 2: Run the existing deploy artifacts.** (Dockerfile, fly.toml, entrypoint.sh — all in place from the prior deploy.)

- [ ] **Step 3: Smoke `/.well-known/openid-configuration` — confirm `acr_values_supported` no longer contains `eidas-qes-personhood`.**

- [ ] **Step 4: Smoke `/jwks` — confirm the OIDC signing key is unchanged from the prior deploy (or rotated if the PO did so).**

- [ ] **Step 5: Drive a full v17 login via the deployed environment using a fixture `.p7s`.** Confirm a new `accounts` row is created, ID token returns, pairwise `sub` is stable on repeat login.

---

## Coordination points

- **Task 1:** the matrix is shared. Other workers' progress flows back into it via the orchestrator. `integrate` doesn't poll workers — the orchestrator updates the matrix when workers report.
- **Task 3:** triggered by the orchestrator. No standing schedule.
- **Task 4:** the only `STATUS: ALL_GATES_GREEN` signal; the orchestrator uses it to gate Phase 3.

---

## Out of scope

- Writing the production code that the tests validate (that's `circuits`, `rust-core`, `web`).
- Running deploy if the PO doesn't ask (Task 5 is gated on PO instruction).
- Editing Project 4 source — only flagging regressions to the orchestrator.

---

## How to be useful day-to-day

Most days, `integrate`'s job is small: maintain the matrix doc, respond to orchestrator pings with regression results, occasionally write a missing test that bridges two streams' work. The big day is Phase 3, when every row of the matrix needs to flip green and the whole-project review dispatches.
