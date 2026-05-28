# 5a Team Charter (Orchestrator + 5 Worker Agents)

> **For agentic workers:** This is a coordination document, not an implementation plan. Implementation plans live in `2026-05-28-5a-plan-<role>.md` per agent. The orchestrator reads this; workers read their own plan.

**Goal:** Execute the 5a spec (`docs/superpowers/specs/2026-05-28-5a-private-by-default-design.md`) as a coordinated 5-worker team under a single orchestrator, with a Phase-0 pivot-decision gate to determine whether we ship 5a as designed or fork CRISP's reference starter and ship a v2-shaped system directly.

**Architecture:** Orchestrator-worker pattern. The orchestrator (Claude main thread) holds the spec, the pivot decision, the integration gates, and the docs. Each worker is a named, opus-backed sub-agent addressable via `SendMessage`. Workers do not coordinate directly with each other — all cross-stream coordination flows through the orchestrator. This avoids the consensus problems of multi-master agent systems and keeps state observable.

**Tech Stack:** Rust workspace (`crates/longfellow`, `crates/p7s`, `apps/api`), Noir circuits (Longfellow's existing toolchain), TypeScript/Vite (`apps/web`, `apps/dashboard`), SQLite, optional Solidity/RISC Zero/E3 (gated on pivot).

---

## Team composition

Five worker agents, one orchestrator. The cap was 5 — that's the cap on `workers under orchestrator`; the orchestrator counts separately.

| Name | Domain | Pivot-safe stream | Pivot-dependent stream |
|---|---|---|---|
| `crisp-scout` | CRISP/Interfold starter recon and pivot-decision lead | Same in both paths (its mission *is* the pivot question) | n/a |
| `circuits` | Longfellow Noir circuits + asset regeneration | v17 circuit per 5a spec | Adapter circuit if CRISP-backed |
| `rust-core` | `crates/p7s` + `crates/longfellow` (Rust glue) + `apps/api` OIDC layer + DB migration | v17 wire path + `/authorize/verify` gate + truncate migration | Re-targeted OIDC layer that talks to ciphernodes + enrollment service |
| `web` | `apps/web` v17 prover bundle + `apps/dashboard` cleanup + browser e2e | v17 asset load, remove 3a mode UI, two-RPs-distinct-account e2e | CRISP-style enrollment UX + v2 prover bundle |
| `integrate` | Cross-stream integration tests + deploy validation + Project 4 regression watch | E2E for v17 login at two RPs + 3a deletion regression check | New e2e covering enrollment ceremony round-trip |

**Orchestrator (me):** spec ownership, pivot decision, per-worker briefing, between-task review, docs, integration gating, communication with the PO.

---

## Phase plan

### Phase 0 — Pivot-safe parallel recon (~3-5 days target)

All five workers run in parallel. None of this work is wasted under either pivot outcome.

- `crisp-scout` clones the CRISP starter, maps its components, identifies what's reusable for an identity-provider use case, produces a pivot recommendation.
- `circuits` reads the existing v16 circuit in `crates/longfellow/src/p7s_zk/`, produces a v16→v17 diff inventory (no code changes yet).
- `rust-core` reads `crates/p7s/`, `apps/api/src/oidc/`, produces a v16-coupling inventory.
- `web` reads `apps/web/src/`, produces a 3a-mode-coupling and v16-asset-load inventory.
- `integrate` reads the existing test suites, produces a test inventory tagged by v16-coupling.

Each agent's Phase 0 deliverable is a markdown report committed under `docs/superpowers/recon/2026-05-28-<role>-recon.md`. Once all five reports are in, the orchestrator presents the pivot recommendation to the PO.

### Phase 1 — Pivot decision gate (orchestrator + PO)

The orchestrator reads the five recon reports, weights the trade-offs (cost of two migrations vs. cost of a larger v2 spec up-front), presents to the PO. **PO makes the call.** Outputs:

- (a) **Stay on 5a as spec'd:** Workers shift to executing the per-role implementation plans in `2026-05-28-5a-plan-<role>.md` (which are 5a-shaped).
- (b) **Pivot to CRISP-based v2:** Orchestrator writes new per-role implementation plans (`2026-05-28-5a-plan-<role>-v2.md`), reuses Phase-0 inventories as input, dispatches workers on revised tasks.

### Phase 2 — Execution

Workers execute their plan, reviewing with the orchestrator at task boundaries. Subagent-driven-development pattern: orchestrator dispatches a fresh sub-sub-agent per task inside each worker's stream, two-stage reviews between, scoped pathspec commits.

### Phase 3 — Integration & ship

`integrate` runs the cross-stream e2e suite. Orchestrator dispatches a final whole-project reviewer. Ship gate is a green `cargo test --workspace` + green browser e2e + green Project 4 bot regression check.

---

## Coordination protocol

**Communication:**

- Worker → Orchestrator: every dispatch ends with the worker's report. Reports include status (`DONE | DONE_WITH_CONCERNS | BLOCKED | NEEDS_CONTEXT`), commit SHAs, test results, any cross-stream questions.
- Orchestrator → Worker: `SendMessage` with the next task, context updates, or answers to questions.
- Worker → Worker: **never directly.** Cross-stream questions go up to the orchestrator first, who answers or routes.

**Commit hygiene (every worker, every commit):**

- Scoped pathspec only: `git add <specific paths>` + `git commit -- <same paths>`. Never `git add -A`. Never bare `git commit`. Never `--no-verify`.
- Full crate test gate before claiming `DONE`: `cargo test -p <crate>` (no name filter), expect exit 0.
- Commit messages follow the project's existing style (see `git log --oneline -20` for tone).

**Model selection:**

- All workers use `model: opus` (PO standing instruction).
- Sub-sub-agents dispatched by workers also use opus.

**Worktree isolation:**

- Phase 0 (recon): no worktrees needed — read-only work.
- Phase 2 (execution): the orchestrator decides per task whether the worker needs a worktree (only if two workers will touch overlapping paths simultaneously). The default is shared `main` with scoped pathspec commits, matching the 4a/4b/4c pattern.

**Pivot-decision discipline:**

- Phase 0 work is pivot-safe by construction. If a worker is unsure whether something is pivot-safe, they pause and ask the orchestrator.
- No production code lands in Phase 0. Only recon docs.

---

## Retention model

The team is retained — meaning the orchestrator preserves each worker's `name` for `SendMessage` continuation — until the PO explicitly says to kill them. "Kill" instructions can be per-worker (`kill crisp-scout`) or whole-team (`kill the team`). After kill, the worker's thread is no longer addressed; new work would require a fresh dispatch.

Workers don't run autonomously between SendMessages. The "retained" model is: their thread state survives, they continue when messaged, they sit idle otherwise. No background cost.

---

## Pivot decision criteria (orchestrator's checklist)

When `crisp-scout` reports, the orchestrator evaluates:

1. **Forkability of the CRISP starter.** Can the voting-specific pieces be cleanly stripped, or are they load-bearing? If the latter, pivot cost is much higher.
2. **Ciphernode infra readiness.** Is there a real path to a 5-of-7 (or similar) committee for our use case in a reasonable timeframe? If recruiting operators is a 6-month project on its own, 5a-first is the right call.
3. **Cost of double migration.** 5a's migration is a truncate (pre-launch acceptable). A future v2 migration would also be a truncate. If we expect to launch BEFORE v2 is ready, we pay the migration cost twice — once now, once later (with real users). If v2 is achievable BEFORE launch, we can do v2 once.
4. **Spec alignment.** The 5a spec's §"CRISP v2 composition" claims interface invariance — the v2 work is a witness-derivation swap. If `crisp-scout`'s recon contradicts this (e.g., CRISP's circuit interface doesn't match Longfellow's), the spec needs revision before pivot is viable.
5. **Risk appetite.** The PO knows their timeline and runway better than the orchestrator. Decision is theirs.

Orchestrator presents the analysis; PO chooses.

---

## What the orchestrator owns

- This charter document.
- The pivot decision presentation (built from worker recon reports).
- The 5a spec (`docs/superpowers/specs/2026-05-28-5a-private-by-default-design.md`) — edits require orchestrator sign-off, but workers can propose edits in their reports.
- The follow-ups doc (`docs/superpowers/followups/2026-05-27-4c-bot-discord-followups.md` — used as the standing pattern for follow-up tracking; create a 5a follow-ups doc when one is needed).
- Cross-stream architectural questions.
- Communication with the PO.
- Final code review (after all workers ship).

---

## What the orchestrator does NOT own

- Per-stream implementation details. The workers write their bite-sized TDD plans and execute them.
- Per-stream test coverage decisions (within their domain).
- Per-stream commit cadence (within scoped-pathspec discipline).
- Library version pins inside their domain (within the workspace's existing pin convention).

---

## Open questions for the PO (escalation queue)

These are the questions the orchestrator expects to escalate. Not blockers — but flagged so the PO sees them coming.

1. **`circuits` may need an asset-regeneration ceremony.** The v17 circuit produces a new committed asset (the zstd-compressed circuit bytes). If that ceremony involves the PO's machine or a CI runner with specific keys, the orchestrator needs to know.
2. **The "v17 domain tag" inside the nullifier hash.** The spec mentions a v17 tag separate from the `"siwq-client-v1"` public-input string. Workers need the exact byte string. Filed in the orchestrator's todo list for confirmation with the PO before Phase 2 starts (raised in the prior turn — PO answer pending).
3. **Pivot decision authority.** The orchestrator recommends; the PO decides. Confirming this is the model.
4. **CRISP-pivot resource cost.** If the pivot path requires PO time to recruit ciphernode operators or to negotiate with the Interfold team, the PO needs to know early. `crisp-scout`'s recon should surface estimates.

---

## Kill criteria (when the team dissolves)

The PO says "kill the team" or "kill <name>". The orchestrator stops sending messages to those agents and removes them from the active roster. No further dispatch needed.

If the orchestrator detects that a worker has been dormant for >7 days with no PO instruction, the orchestrator pings the PO and asks whether to keep them retained. Default-keep until told otherwise.
