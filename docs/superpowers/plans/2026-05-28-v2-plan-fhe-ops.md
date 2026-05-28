# `fhe-ops` v2 Plan — Vendor Enclave + Stand Up the Committee

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development. Steps use `- [ ]` checkbox syntax for tracking.

**Goal:** Vendor `gnosisguild/enclave` at the pinned commit `a817b886`, stand up a 3-of-5 (N=5, T=2) ciphernode committee on Fly.io across distinct EU regions, run the DKG ceremony, expose a typed RPC the IdP can call for enrollment/lookup. Build incrementally: laptop dev-mode (Day 1) → single-Fly all-5-nodes (Day 2) → multi-Fly EU topology (Day 3), each step instrumented for latency.

**Architecture:** Three concentric checkpoints. The local-dev committee teaches us where the cliffs are; the single-Fly committee teaches us deployment + persistence; the multi-Fly committee is the POC target. Each checkpoint ends in a green latency probe that an integration test can call. Per fhe-ops Phase 0 recon: BFV via `fhe.rs` gnosisguild fork + `e3-trbfv`, no trusted setup, deterministic CRPs from the `SecureThreshold8192` preset.

**Tech Stack:** Rust (Actix actors), libp2p over QUIC (UDP/9091), `fhe.rs` (gnosisguild fork), `e3-trbfv`, Fly.io machines + volumes for persistence.

---

## Spec + recon references

- v2 spec §"The ciphernode committee", §"Error handling", §"Trust posture"
- `docs/superpowers/recon/2026-05-28-fhe-ops-recon.md` — your own Phase 0 output; every Phase 2 decision should trace to it
- Enclave repo at `/tmp/crisp` (already cloned by crisp-scout) — read but do not modify

---

## Tasks

### Task 1: Vendor the Enclave fork at the pinned commit

**Files:**
- Create: `vendor/enclave/` (the entire pinned subtree)
- Create: `docs/superpowers/runbooks/enclave-rebase.md` (skeleton; full content lives with Task 8)
- Create: `vendor/enclave/PINNED.md` (records the commit SHA + date + license)

- [ ] **Step 1: Clone `gnosisguild/enclave` at exactly `a817b886` into `vendor/enclave/`.**

```bash
git clone https://github.com/gnosisguild/enclave.git /tmp/enclave-fresh
(cd /tmp/enclave-fresh && git checkout a817b886)
mkdir -p vendor/
cp -a /tmp/enclave-fresh vendor/enclave
rm -rf vendor/enclave/.git
```

- [ ] **Step 2: Write `vendor/enclave/PINNED.md`:**

```markdown
# Enclave vendored fork — pinned

- Upstream: https://github.com/gnosisguild/enclave
- Pinned commit: a817b886
- Pinned date: 2026-05-28
- License: LGPL-3.0+
- Rebase cadence: quarterly (next: 2026-08-28)
- Rebase runbook: ../../docs/superpowers/runbooks/enclave-rebase.md
```

- [ ] **Step 3: Add `vendor/enclave/` to workspace if Cargo is used; otherwise leave as a sibling tree consumed via direct path references.** Phase 0 recon noted Enclave is its own multi-crate workspace — read `vendor/enclave/Cargo.toml` and decide whether to include it in the siwq workspace or treat it as a sibling. Document the choice in PINNED.md.

- [ ] **Step 4: Commit.**

```bash
git add vendor/enclave docs/superpowers/runbooks/enclave-rebase.md vendor/enclave/PINNED.md
git commit -m "feat(fhe-ops): v2 Task 1 — vendor gnosisguild/enclave @ a817b886" -- vendor/enclave docs/superpowers/runbooks/enclave-rebase.md
```

### Task 2: Laptop dev-mode committee — 3 ciphernodes on one machine

**Files:**
- Create: `vendor/enclave/local-dev/` configuration shims (per Enclave's docs)

- [ ] **Step 1: Follow Enclave's local dev-mode setup.** Per Phase 0 recon: `scripts/dev_cipher.sh`, `enclave.config.yaml` from `examples/CRISP/`. Adapt to N=3 cipher nodes (laptop fits 3; production grows to 5).

- [ ] **Step 2: Launch coordinator + 3 cipher nodes locally with `risc0_dev_mode: 1`.**

- [ ] **Step 3: Drive a fake encrypted ballot end-to-end.** Use Enclave's CLI to submit a test ciphertext; confirm the threshold-tally returns the expected plaintext.

- [ ] **Step 4: Record the round-trip latency (p50 across 10 runs).** Document in `docs/superpowers/runbooks/dev-mode-benchmarks.md`.

- [ ] **Step 5: Commit any local config shims you wrote.**

### Task 3: Adapt the ballot schema to "tax_id_commitment + per-RP re-blind"

**Files:**
- Modify: `vendor/enclave/program/<config>` — the Enclave guest program that defines what an "E3 request" produces

- [ ] **Step 1: Read Enclave's E3 program structure.** Locate where the "what's being computed under FHE" is defined (probably under `vendor/enclave/program/` or `vendor/enclave/examples/CRISP/program/`).

- [ ] **Step 2: Replace the voting-tally computation with: "FHE-equality check `tax_id_commitment` against registry rows; on no-match insert + return new `account_id`; on match return existing `account_id`."**

- [ ] **Step 3: Add the per-RP re-blind step:** "threshold-apply deterministic salt = `H(account_id || client_id)` to produce `pairwise_sub`."

- [ ] **Step 4: Re-run the local-dev end-to-end test with the new program.** Confirm: submitting two distinct `tax_id_commitment` values yields two distinct `account_id`s; submitting the same value twice yields the same `account_id`.

- [ ] **Step 5: Commit.**

### Task 4: Single-Fly 5-ciphernode deploy

**Files:**
- Create: `apps/ciphernode-poc/Dockerfile` (one image for all 5 ciphernodes; deploy 5 instances)
- Create: `apps/ciphernode-poc/fly.toml` (template; one fly app per node)

- [ ] **Step 1: Build a `ciphernode-poc` Docker image from `vendor/enclave/`'s ciphernode binary.**

- [ ] **Step 2: Deploy 5 separate Fly apps: `siwq-cn1-ams`, `siwq-cn2-fra`, `siwq-cn3-lhr`, `siwq-cn4-cdg`, `siwq-cn5-mad`** — names per the recon doc's region recommendations.

- [ ] **Step 3: Each app needs:** a 1GB volume mounted at `/data/enclave` (Shamir share persistence per recon §1), `performance-2x` VM size, `min_machines_running = 1`, `auto_stop_machines = "off"`.

- [ ] **Step 4: Configure libp2p peer discovery.** Static peer list; each ciphernode knows the other 4's QUIC addresses. (Production: gossip discovery; POC: static is fine.)

- [ ] **Step 5: Run the DKG ceremony.** Per Phase 0 recon: no-op E3 request triggers DKG; output is committee pubkey. Persist the pubkey to a known location (Fly secret? Per-app config file? Decide based on Enclave's expectations).

- [ ] **Step 6: Repeat the latency probe from Task 2 in the live Fly topology.** Record p50/p99. **This is the load-bearing measurement.** If p50 is materially worse than the desk estimate (2-3s), escalate to orchestrator immediately.

- [ ] **Step 7: Commit.**

### Task 5: IdP-facing RPC

**Files:**
- Create: `crates/siwq-committee-client/` (new Rust crate — typed client for the committee)

- [ ] **Step 1: Define the typed RPC.** Two methods:

```rust
pub async fn enroll_or_lookup(
    tax_id_commitment: TaxIdCommitment,
    client_id: ClientId,
) -> Result<EnrollOutcome, CommitteeError>;

pub enum EnrollOutcome {
    NewAccount { account_id: AccountId, pairwise_sub: PairwiseSub },
    ExistingAccount { account_id: AccountId, pairwise_sub: PairwiseSub },
}
```

- [ ] **Step 2: Implement the client over libp2p or HTTP (per Enclave's external interface).** Connection to the committee's coordinator endpoint.

- [ ] **Step 3: Write integration tests covering: enrollment, lookup, committee-down (timeout), threshold-disagreement.**

- [ ] **Step 4: `rust-core` will consume this crate.** Coordinate with the orchestrator on the exact signature pin.

- [ ] **Step 5: Commit.**

### Task 6: Restart-storm survival

**Files:**
- Modify: `apps/ciphernode-poc/fly.toml` (graceful restart config)

- [ ] **Step 1: Simulate "all 5 ciphernodes restart simultaneously" (Fly platform incident).**

- [ ] **Step 2: Confirm recovery sequence:** each node reads its persisted Shamir share from `/data/enclave/jobs/`, re-establishes libp2p peers, resumes serving. Document the recovery time.

- [ ] **Step 3: If recovery > 5 minutes, identify the bottleneck and either** (a) optimize, (b) document the limit, (c) escalate.

- [ ] **Step 4: Commit any tuning + the recovery measurement to `docs/superpowers/runbooks/restart-storm.md`.**

### Task 7: Observability (per Phase 0 recon O6 — POC level)

**Files:**
- Modify: `apps/ciphernode-poc/Dockerfile` (logging config)
- Create: `docs/superpowers/runbooks/observability.md`

- [ ] **Step 1: Configure each ciphernode to emit JSON logs to stdout.** Fly's built-in log aggregator collects them.

- [ ] **Step 2: Document the alert taxonomy in the runbook:** what log lines indicate threshold disagreement, FHE failure, libp2p partition, etc.

- [ ] **Step 3: Set up a manual smoke check** — a curl-able endpoint per node that reports "alive + connected to N peers + serving."

- [ ] **Step 4: Commit.**

### Task 8: Rebase runbook (one-time write; quarterly application)

**Files:**
- Modify: `docs/superpowers/runbooks/enclave-rebase.md` (full content)

- [ ] **Step 1: Document the quarterly rebase procedure.** Diff vendor/enclave/ against upstream; apply the diff; re-run Tasks 2-6 as smoke regression; bump `PINNED.md`.

- [ ] **Step 2: Commit.**

---

## Test gates before reporting `DONE` to orchestrator

- Local-dev committee end-to-end test passes (Task 2)
- Multi-Fly committee live, all 5 nodes healthy, libp2p connected (Task 4)
- p50 latency probe documented; if >5s, orchestrator notified before claiming `DONE`
- `crates/siwq-committee-client/` integration tests green (Task 5)
- Restart-storm recovery completes (Task 6)
- `rust-core` confirms it can call the RPC and get back valid responses (Task 5 coordination)

---

## Coordination

- **Task 5 (RPC signature):** orchestrator pins the exact types with `rust-core` before either side starts implementing.
- **Task 6 (recovery time):** if >5 minutes, the v2 spec's "POC 99.5% availability" target needs revisiting; escalate.

---

## Out of scope (deferred)

- Per-login re-blinding (v2.5).
- JCJ fake-credentials (v3).
- Boundless / RISC-Zero out of dev-mode (v2.5).
- Multi-org operator recruitment.
- HSM-per-machine key custody (recon O5).
- Production-grade observability dashboard (recon O6).
