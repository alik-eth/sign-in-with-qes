# `crisp-scout` Plan — CRISP Starter Recon & Pivot Recommendation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Determine whether the siwq-qes project should pivot to forking CRISP's reference starter (`https://github.com/gnosisguild/CRISP` or similar — confirm in Task 1) as the v2 implementation base, or continue with the 5a spec as approved.

**Architecture:** Read-only reconnaissance. No production code changes. Deliverable is a markdown report committed to `docs/superpowers/recon/2026-05-28-crisp-scout-recon.md` that maps CRISP's components against 5a's requirements, names risks, names opportunities, and gives a clear recommendation to the orchestrator.

**Tech Stack:** Read CRISP docs + source. No new dependencies installed.

---

## Spec references

- 5a spec: `docs/superpowers/specs/2026-05-28-5a-private-by-default-design.md` — specifically §"CRISP v2 composition" (lines 267-358) and §"Honest privacy claim".
- CRISP setup docs: `https://docs.theinterfold.com/CRISP/setup`
- CRISP whitepaper: `https://docs.theinterfold.com/whitepaper`
- CRISP DKG internals: `https://docs.theinterfold.com/internals/dkg`
- CRISP ciphernode operator docs: `https://docs.theinterfold.com/ciphernode-operators`

---

## Tasks

### Task 1: Locate the CRISP source repository

**Files:**
- Create: `docs/superpowers/recon/2026-05-28-crisp-scout-recon.md` (start it)

- [ ] **Step 1: Find the canonical source.** The Interfold docs reference a starter. Identify the GitHub URL by checking the docs site for "GitHub" links, or `https://github.com/gnosisguild/CRISP` and adjacent. Confirm the canonical URL and the latest tagged release.

- [ ] **Step 2: Write the locator section in the recon doc.**

```markdown
## 1. Source location

- Canonical repo: <URL>
- Latest tag / commit: <tag/sha + date>
- License: <SPDX>
- Maintainers / activity: <last commit date, contributor count, open-issue cadence>
```

- [ ] **Step 3: Commit.**

```bash
git add docs/superpowers/recon/2026-05-28-crisp-scout-recon.md
git commit -m "recon(crisp-scout): locate CRISP source repository" -- docs/superpowers/recon/2026-05-28-crisp-scout-recon.md
```

### Task 2: Map CRISP's component inventory

**Files:**
- Modify: `docs/superpowers/recon/2026-05-28-crisp-scout-recon.md`

- [ ] **Step 1: Clone the repo locally (read-only — do not push).**

```bash
git clone --depth 1 <URL> /tmp/crisp
```

- [ ] **Step 2: Walk the top-level directory and produce a component table.** Append to the recon doc:

```markdown
## 2. Component inventory

| Path | Role | Language | Lines (approx) | Reusable for siwq? |
|---|---|---|---|---|
| `packages/crisp-contracts` | Smart contracts (Enclave / CRISPProgram / verifiers / registries) | Solidity + Hardhat | <N> | Likely no (voting-specific) — review for adapt |
| `packages/ciphernode` | Ciphernode binary | Rust | <N> | Yes (FHE-threshold infra) |
| `program/` | RISC Zero guest program | Rust (RISC Zero zkVM) | <N> | Reusable as tally-proof scaffold |
| `circuits/` (Noir) | Submission proofs | Noir | <N> | Adaptable as enrollment-proof template |
| `coordination-server` | E3 round coordinator | Rust (Axum?) | <N> | Adaptable |
| `client/` | React frontend | TypeScript/React + Vite | <N> | Adaptable (UI only) |
| `cli/` | Interactive CLI | TypeScript | <N> | Optional |
| `scripts/dev_*.sh` | Dev runners | Bash | <N> | Reference only |

Source counted via `cloc` or `tokei`; show the command used.
```

- [ ] **Step 3: Commit.**

```bash
git add docs/superpowers/recon/2026-05-28-crisp-scout-recon.md
git commit -m "recon(crisp-scout): inventory CRISP components" -- docs/superpowers/recon/2026-05-28-crisp-scout-recon.md
```

### Task 3: Compare CRISP's circuit interface to Longfellow's

**Files:**
- Modify: `docs/superpowers/recon/2026-05-28-crisp-scout-recon.md`

- [ ] **Step 1: Read CRISP's Noir circuits.** Find the submission-proof circuit and read its public/private input layout. Document:

```markdown
## 3. Circuit interface comparison

### CRISP submission proof (Noir)
- Public inputs: <list>
- Private inputs: <list>
- Output / commitments: <list>

### Longfellow v16 proof (existing siwq)
- Public inputs: <list — read from `crates/longfellow/src/p7s_zk/parser.rs` and adjacent>
- Private inputs: <list>
- Output: `enroll_nullifier` (32 B), `issuer_pk` (65 B)

### 5a v17 spec (proposed)
- Adds: `client_context` (32 B public)
- Modifies: `enroll_nullifier` derivation to fold `client_context`
- Blob: 197 B layout per spec §"The circuit"

### Pivot implication
<Is CRISP's circuit interface compatible with replacing Longfellow's? Or would pivot mean re-implementing the QES cert parsing + chain validation as Noir circuits, which is significantly more work?>
```

- [ ] **Step 2: Commit.**

```bash
git add docs/superpowers/recon/2026-05-28-crisp-scout-recon.md
git commit -m "recon(crisp-scout): compare circuit interfaces" -- docs/superpowers/recon/2026-05-28-crisp-scout-recon.md
```

### Task 4: Map CRISP's enrollment model against 5a's enrollment story

**Files:**
- Modify: `docs/superpowers/recon/2026-05-28-crisp-scout-recon.md`

- [ ] **Step 1: Read CRISP's voter-registry contract + the JCJ fake-credentials documentation.** Identify how a participant proves they're eligible without revealing identity, what state lives client-side after enrollment, and how cross-poll Sybil resistance is enforced.

- [ ] **Step 2: Document mapping.** Append:

```markdown
## 4. Enrollment model comparison

### CRISP
- Registration ceremony: <describe>
- Citizen-side state after registration: <e.g. an enrollment secret? a single-use key? both?>
- Sybil enforcement: <registry-based? FHE-checked uniqueness? something else?>
- JCJ fake-credentials mechanism: <describe how a coerced participant emits a fake credential and how the threshold filters it>

### 5a (current spec)
- No enrollment ceremony — first login IS first enrollment
- Citizen-side state: zero (everything derived from QES cert)
- Sybil enforcement: per-RP `enroll_nullifier` derived from `tax_id`, peppered server-side
- No JCJ branch — coercion resistance not claimed

### Pivot implication
<Does CRISP's enrollment ceremony map cleanly onto our QES-presented-by-citizen model? What's the smallest change to CRISP that supports "the user proves they hold a valid QES with a unique tax_id" as the eligibility predicate?>
```

- [ ] **Step 3: Commit.**

### Task 5: Ciphernode infrastructure feasibility

**Files:**
- Modify: `docs/superpowers/recon/2026-05-28-crisp-scout-recon.md`

- [ ] **Step 1: Read CRISP's ciphernode operator docs.** Identify hardware requirements, network requirements, threshold parameters, key-rotation cadence, operator selection mechanism, governance model.

- [ ] **Step 2: Document feasibility.** Append:

```markdown
## 5. Ciphernode feasibility for siwq

- Minimum committee size: <e.g. 3-of-5, 5-of-7>
- Operator hardware: <CPU/RAM/disk, FHE compute cost>
- Operator selection: <permissioned? sortition? what's the trust model?>
- Recruiting partners: <are there CRISP-aligned operator pools we could join, or would siwq need to bootstrap its own committee?>
- Estimated time-to-stand-up: <hours? days? weeks? months?>
- Cost: <self-hosted vs. delegated operator cost>

### Pivot implication
<If ciphernode standup is >2 weeks of PO time, the pivot is probably the wrong call for v1 launch and v2 is the right framing. If <1 week, pivot is viable.>
```

- [ ] **Step 3: Commit.**

### Task 6: Cost / risk comparison

**Files:**
- Modify: `docs/superpowers/recon/2026-05-28-crisp-scout-recon.md`

- [ ] **Step 1: Build the side-by-side table.**

```markdown
## 6. Cost / risk comparison

|  | Path A (ship 5a, defer v2) | Path B (pivot to CRISP, skip 5a) |
|---|---|---|
| Engineering effort | <weeks for 5a> + <future v2 work> | <weeks for CRISP fork + adapt> |
| Migration cost | Truncate now (pre-launch OK) + truncate later (post-launch, painful) | Truncate once (pre-launch) |
| Infrastructure | None new | Ciphernode committee + coordinator + Solidity contracts (if on-chain) |
| Privacy gain (vs. status quo) | IdP-correlation closed; coercion + cross-renewal still open | All three closed |
| Risk of launch slip | Low (incremental on existing stack) | Medium-to-high (new stack, new deps, new operator coordination) |
| Reversibility | High (5a is a clean superset of 3a) | Lower (CRISP fork is a one-way street) |
| Alignment with §"CRISP v2 composition" claim | Direct | Validates the claim by short-circuiting it |
```

- [ ] **Step 2: Commit.**

### Task 7: Recommendation

**Files:**
- Modify: `docs/superpowers/recon/2026-05-28-crisp-scout-recon.md`

- [ ] **Step 1: Write the recommendation.** Two paragraphs max. State the call clearly. Name the top three reasons. Name the top three risks if the call is wrong.

```markdown
## 7. Recommendation

**Recommendation:** <Path A | Path B | Conditional — pivot if X, else Path A>

**Why:**
1. <Concrete reason from §3 or §4 or §5>
2. <Concrete reason>
3. <Concrete reason>

**Risks of being wrong:**
1. <What we lose if the orchestrator follows this recommendation and reality diverges>
2. <Second-order risk>
3. <Third-order risk>

**Open questions the orchestrator must ask the PO before committing to this path:**
- <Question 1>
- <Question 2>

---

End of `crisp-scout` recon.
```

- [ ] **Step 2: Commit and report to orchestrator.**

```bash
git add docs/superpowers/recon/2026-05-28-crisp-scout-recon.md
git commit -m "recon(crisp-scout): final recommendation + open questions" -- docs/superpowers/recon/2026-05-28-crisp-scout-recon.md
```

The agent's final SendMessage reply to the orchestrator includes:
- Status: `DONE` (or `BLOCKED` if any task couldn't be completed)
- Commit SHA range
- One-paragraph executive summary of the recommendation
- The exact list of open questions for the PO (verbatim from §7)

---

## Process rules

1. **Read-only.** No changes outside `docs/superpowers/recon/2026-05-28-crisp-scout-recon.md`.
2. **Scoped pathspec commits only.** Never `git add -A`. Never `--no-verify`.
3. **Be honest about uncertainty.** If a CRISP component is unclear from docs, say "couldn't determine from docs; would need source reading" — don't invent.
4. **Don't recommend by vibes.** Every recommendation in §7 must trace to a specific finding in §1-§6.
5. **No code execution required.** Reading and analysis only. The CRISP repo is cloned to `/tmp/crisp` for inspection but not built.
