# v2 Verification Matrix — Cross-Stream Gate

**Owner:** `integrate` (siwq-5a-v2 team)
**Spec:** `docs/superpowers/specs/2026-05-28-v2-fhe-eligibility-design.md` §"Verification / testing"
**Baseline recon:** `docs/superpowers/recon/2026-05-28-integrate-recon.md`
**HEAD when authored:** `a7dbd03`

This matrix is the single source of truth for "is v2 done?". Every row maps a spec-§Verification claim to a concrete test location, an owning worker, and a state. The orchestrator and `integrate` flip rows from `not-yet-written` → `red` (written, failing) → `green` (written, passing) as workers report `DONE`. When every row is `green`, `integrate` reports `STATUS: ALL_GATES_GREEN` to the orchestrator, who gates Phase 3 (final review + ship) on that signal.

### State legend

| State              | Meaning                                                                                  |
| ------------------ | ---------------------------------------------------------------------------------------- |
| `not-yet-written`  | Owning worker has not produced the test yet.                                             |
| `pending-fixture`  | Test is drafted; blocked on a fixture, RPC signature, or upstream worker artifact.       |
| `red`              | Test exists in the tree but fails or is sorry/`#[ignore]`'d for a v2-relevant reason.    |
| `green`            | Test exists and passes against the latest workspace HEAD; row counts toward the gate.    |
| `waived`           | Spec row explicitly waived by the PO (annotate with reason + commit SHA).                |

A row may move backward (`green` → `red`) on a regression; in that case `integrate` files a `REGRESSION` report instead of a `DONE` update.

---

## 1. Functional & cryptographic rows

| #    | Spec §Verification claim                                                                                                                                                                                                                                                                                       | Test location                                                                                                                                          | Owning worker | State              | Notes                                                                                                                                                                                                       |
| ---- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- | ------------- | ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 1.1  | Single v17 circuit asset ships; v16, v18 regular+adult, v19 privacy+adult, 3a-privacy assets deleted.                                                                                                                                                                                                          | `git ls-files crates/longfellow/circuits/` returns exactly the v17 asset; `crates/longfellow/tests/v17_only_asset.rs` (or equivalent grep guard).        | `circuits`    | green              | Closed by `circuits` Task 1 at commits `9132aff` (initial deletion swept via integrate scope-slip — see Phase 0 thread) and `eee85b9` (Task 1 completion: drop 3a privacy + v18/v19 adult code). Verified by integrate via `cargo test -p p7s -p longfellow` (294 passed / 0 failed / 16 ignored).                                                                                                                                                                                      |
| 1.2  | No mode/privacy/adulthood UI in `apps/dashboard/src/` or `apps/web/src/`.                                                                                                                                                                                                                                       | Grep guard test in `apps/dashboard/e2e/no-mode-ui.spec.ts` and/or `apps/web/e2e/no-mode-ui.spec.ts`; `rg "privacy\|adulthood\|3a\|3b" apps/{web,dashboard}/src/` returns empty. | `web`         | not-yet-written    | Static gate, not a runtime test.                                                                                                                                                                             |
| 1.3  | v17 `/authorize` happy path: proof verifies, committee returns `unique=true` first run, `accounts` row created with committee-emitted `account_id`, `pairwise` row minted, ID token has `acr = eidas-qes`, `amr = ["qes","zkp","fhe"]`, `sub = pairwise_sub`.                                                  | `apps/api/tests/v17_happy_path.rs`                                                                                                                     | `rust-core`   | not-yet-written    | Plan Task 8.                                                                                                                                                                                                 |
| 1.4  | Same human at two different RPs → distinct `pairwise_sub`s, same `account_id`. (Committee FHE-recognizes duplicate `tax_id_commitment`; threshold-re-blinds per `(account_id, client_id)`.)                                                                                                                    | `apps/web/e2e/v2-two-rps-distinct-pairwise.spec.ts` (browser e2e); see row 1.13 for the cargo-side companion if `rust-core` chooses to mirror.          | `web`         | pending-fixture    | Scaffold landed `test.fixme()` in `bb592da`. Blocked on row 5.1 (second-dev-RP seed by `integrate`) and on `rust-core`'s account-id introspection endpoint (gates the "same account_id" assertion). Pair-bonded with row 1.13. |
| 1.5  | Same human at the same RP twice → stable `pairwise_sub`. (Per-`(account_id, client_id)` deterministic salt.)                                                                                                                                                                                                   | `apps/api/tests/v17_returning_user.rs`                                                                                                                 | `rust-core`   | not-yet-written    | The 2a returning-user test ported to v2 (spec row 1.11).                                                                                                                                                     |
| 1.6  | Cross-cert-renewal Sybil resistance: same `tax_id` under a freshly issued QES cert → same `account_id`.                                                                                                                                                                                                       | `apps/api/tests/v17_cert_renewal.rs`                                                                                                                   | `integrate`   | pending-fixture    | **v2-unique gate.** Two blockers: (a) `circuits` Task 5 phase 2 — second-cert KAT fixture with same UNZR/tax_id under a different cert serial; (b) `fhe-ops` Task 3 — real `hash_to_curve` for `tax_id_commitment` (current bytes are placeholder `sha256(cert_serial)`, see row 5.2). Test will use **opaque-bytes-equality** for `tax_id_commitment` until (b) lands; no golden-value assertions on the placeholder.                                                                          |
| 1.7  | Proof with `client_context` ≠ live `client_id` → `access_denied`.                                                                                                                                                                                                                                              | `apps/api/tests/v17_anti_grinding.rs`                                                                                                                  | `rust-core`   | not-yet-written    | Plan Task 9. Negative test.                                                                                                                                                                                  |
| 1.8  | Pre-v2 blob (v16, v18, v19, 3a-privacy) submitted post-cutover → `access_denied`.                                                                                                                                                                                                                              | `apps/api/tests/v17_rejects_legacy_blobs.rs`                                                                                                           | `rust-core`   | not-yet-written    | Negative test. Use a previously-frozen v16 KAT fixture for the rejected case.                                                                                                                                |
| 1.9  | Organisational-seal cert (no ETSI `[A-Z]{5}-` `serialNumber` prefix) → rejected by v17 invariant 12.a. (Unchanged from v16; re-verified for v17.)                                                                                                                                                              | Ported v16 test inside `crates/longfellow/tests/` (e.g., `v17_invariant_12a_org_seal.rs`).                                                              | `circuits`    | not-yet-written    | Pure port from v16; no new fixture required.                                                                                                                                                                 |
| 1.10 | Committee unreachable during a login → `503`, no `accounts`/`pairwise` row written.                                                                                                                                                                                                                            | `apps/api/tests/v17_committee_down.rs` (cargo) + `apps/web/e2e/v2-committee-down.spec.ts` (browser e2e, scaffold `bb592da` `test.fixme()`)              | `rust-core` + `web` | pending-fixture    | Plan Task 10. Requires the mock committee client to support a "always-503" mode. Browser-side blocker: `web` proposes `SIWQ_COMMITTEE_MOCK=timeout` env var that flips the IdP's committee client into an always-timeout mock; `rust-core` owns the committee-client trait + boot wiring.                                                                                                                            |
| 1.11 | Existing 2a returning-user assertion survives port to v2 ("same QES at same RP → same `sub`").                                                                                                                                                                                                                | Same as row 1.5.                                                                                                                                       | `rust-core`   | not-yet-written    | Row is a dependency of 1.5; cross-references for clarity.                                                                                                                                                    |
| 1.12 | 3a/3b/5a-only tests are deleted alongside their code.                                                                                                                                                                                                                                                          | Grep guard: `rg "fn.*(privacy_mode\|adulthood\|enroll_nullifier)" apps/api/tests crates/longfellow/tests` returns empty; tracked via PR diff.            | `rust-core` + `circuits` | partial            | Circuits side **green** at `eee85b9` (Task 1 deleted 3a/3b/v18/v19 longfellow tests + assets). Rust-core side still pending — full row flips `green` when `rust-core` Task 2 lands the api-side test removal. |
| 1.13 | Browser e2e: v17 login at two different RPs verifying distinct `pairwise_sub` + same `account_id` via committee introspection.                                                                                                                                                                                | `apps/web/e2e/v2-two-rps-distinct-pairwise.spec.ts`                                                                                                    | `web`         | pending-fixture    | Same artifact as row 1.4; single canonical e2e covers both rows. Inherits the row 5.1 + introspection-endpoint blockers from row 1.4.                                                                                                                                              |

## 2. Smoke + build rows

| #    | Spec §Verification claim                                                              | Test location                                                                       | Owning worker | State              | Notes                                                                                                  |
| ---- | -------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- | ------------- | ------------------ | ------------------------------------------------------------------------------------------------------ |
| 2.1  | v17 circuit joint smoke gate (reload + prove + verify) is green.                       | `crates/longfellow/tests/v17_smoke.rs`                                              | `circuits`    | not-yet-written    | Composes the v17 KAT verification, prover wrapper, and verifier wrapper.                                |
| 2.2  | `cargo test` green for `p7s`.                                                          | `cargo test -p p7s`                                                                 | `circuits`    | green              | Combined `cargo test -p p7s -p longfellow` = 294 passed / 0 failed / 16 ignored at HEAD `d772a42`. Captured by integrate post `circuits` Task 3 (Rust verifier wrapper for v17 PublicBlob, schema v17, byte layout `4\|32\|32\|65\|32`). Regression gate from now on. |
| 2.3  | `cargo test` green for `longfellow`.                                                   | `cargo test -p longfellow`                                                          | `circuits`    | green              | Same `cargo test -p p7s -p longfellow` run as 2.2 — combined 294/0/16 at HEAD `d772a42`. Regression gate from now on.                                                                                            |
| 2.4  | `cargo test` green for `siwq-api`.                                                     | `cargo test -p siwq-api`                                                            | `rust-core`   | pending            | Same as 2.2.                                                                                            |
| 2.5  | `cargo test --workspace` green at parity with the post-`a7dbd03` baseline (547/0/22). | `cargo test --workspace`                                                            | `integrate`   | pending            | Re-baseline on first regression ping; from then on the row is the regression gate.                       |
| 2.6  | `cargo clippy --workspace --all-targets -- -D warnings` clean.                         | CI gate (also run by `integrate` on demand).                                        | `integrate`   | pending            | Already required; row exists so a regression in clippy gates the `ALL_GATES_GREEN` signal.              |

## 3. Project 4 regression rows (pivot-safety claim)

The v2 spec claims Project 4 is pivot-safe. This stream verifies the claim.

| #    | Crate           | Test command                | Baseline (HEAD `a7dbd03`) | State              | Notes                                                                                              |
| ---- | --------------- | ---------------------------- | -------------------------- | ------------------ | --------------------------------------------------------------------------------------------------- |
| 3.1  | `siwq-rp`       | `cargo test -p siwq-rp`     | 35/0/0                     | green              | Captured in Phase 0 recon; gate enforces `≥ 35 passed / 0 failed`.                                  |
| 3.2  | `bot-telegram`  | `cargo test -p bot-telegram`| 33/0/0                     | green              | Same. `≥ 33 passed / 0 failed`.                                                                     |
| 3.3  | `bot-discord`   | `cargo test -p bot-discord` | 50/0/0                     | green              | Same. `≥ 50 passed / 0 failed`.                                                                     |

Re-run on every orchestrator "regression check" ping; report `GREEN` or `REGRESSION` (with failing test names).

## 4. Operational / deploy rows (optional)

Gated on PO instruction (plan Task 6).

| #    | Claim                                                                                          | Test location                                                                | Owning worker | State              | Notes                                                                                                                       |
| ---- | ---------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- | ------------- | ------------------ | --------------------------------------------------------------------------------------------------------------------------- |
| 4.1  | Live v17 login against deployed `siwq-api` + Fly.io committee returns ID token end-to-end.    | Deploy-smoke report (markdown, in `docs/superpowers/recon/` or `/runbooks/`). | `integrate` + `fhe-ops` | not-scheduled       | Only triggered if PO greenlights redeploy after Phase 2.                                                                     |
| 4.2  | Deployed `account_id` is committee-emitted (not pepper-derived).                              | Same deploy-smoke report; inspect DB row.                                    | `integrate`   | not-scheduled       | Only matters if 4.1 is scheduled.                                                                                            |

## 5. Cross-cutting fixtures & test infrastructure

Rows here are not spec §Verification claims themselves; they are fixture/infrastructure prerequisites that gate rows in §1.

| #    | Fixture / infrastructure                                                                                                  | Implementation site                                                                                                                                                                                  | Owning worker | State              | Notes                                                                                                                                                                            |
| ---- | ------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------- | ------------------ | -------------------------------------------------------------------------------------------------------------------------------- |
| 5.1  | Second dev RP seed (`siwq-dev-rp-b`, distinct `client_id`) for the two-RPs-distinct-pairwise e2e (rows 1.4, 1.13).        | Programmatic e2e fixture setup, registering via `core.upsert_relying_party()` (per `rust-core` Task 1 plan note); not hardcoded in `apps/api/src/dev.rs`. Lives alongside `web`'s e2e harness wiring. | `integrate`   | not-yet-written    | Dependency: `rust-core` Task 5 (committee wiring) + account-id introspection endpoint. Lands when `rust-core` Task 5 ships; coordinate seed shape with `rust-core` at that point. |
| 5.2  | Regenerate KAT fixture bytes (specifically `tax_id_commitment` payloads in v17 PublicBlob fixtures) after `fhe-ops` Task 3 ships the real `hash_to_curve` construction. | Affected fixtures live under `crates/longfellow/tests/fixtures/p7s/blobs/`, `crates/p7s/fixtures/`, and any v17 cert-renewal KAT fixtures circuits ships in Task 5 phase 2. Regeneration runs the circuit-tool / fixture-gen flow against the real construction. | `circuits`    | pending-fixture    | Current `tax_id_commitment` bytes are placeholder `sha256(cert_serial)` (per team-lead routing). Any golden-byte assertions written before `fhe-ops` Task 3 lands will be wrong. Gates the golden-value assertion variant of row 1.6 (which currently uses opaque-bytes-equality to side-step) and any future cargo-side row that wants byte-exact `tax_id_commitment` assertions. Dependency: `fhe-ops` Task 3. |

---

## Phase 0 sanity-check rows

These rows were marked `green` based on Phase 0 evidence so the matrix has correct provenance for the regression watch.

- **3.1 / 3.2 / 3.3** — `integrate` Phase 0 recon, commit `5fc84b7` (this branch). Baselines: 35 / 33 / 50 passed, all zero failed/ignored.

All other rows are `not-yet-written` or `pending-fixture` and will be flipped as their owning worker reports `DONE`.

---

## Mapping to v2 plan tasks (per worker)

For traceability, here is the cross-walk from each row to the worker plan task that produces it.

| Row(s)               | Worker      | Worker plan task (v2)                                                |
| -------------------- | ----------- | -------------------------------------------------------------------- |
| 1.1, 2.1, 1.9, 2.2, 2.3, 5.2 | `circuits`  | Tasks 1, 3, 4, 5 (5.2 carries the post-`fhe-ops`-Task-3 fixture regen) |
| 1.2, 1.4, 1.13       | `web`       | Tasks 1, 4, 6–7                                                      |
| 1.3, 1.5, 1.7, 1.8, 1.10, 1.11, 2.4 | `rust-core` | Tasks 1–3, 5, 8–10                                                   |
| 1.6                  | `integrate` | Task 4 (this stream)                                                 |
| 2.5, 2.6, 3.1, 3.2, 3.3 | `integrate` | Task 2, 3 (this stream)                                              |
| 5.1                  | `integrate` | new e2e fixture-setup task (gates rows 1.4, 1.13)                    |
| 1.12                 | `rust-core` + `circuits` | rust-core Task 2, circuits Task 1                       |
| 4.1, 4.2             | `integrate` + `fhe-ops` | this stream Task 6 (gated on PO)                              |

---

## Update protocol

When a worker reports `DONE` on a task that produces or affects a row:

1. The worker `SendMessage`s the orchestrator with the commit SHA + the row number(s) closed.
2. The orchestrator pings `integrate` for a regression check (Task 3) **and** a matrix update.
3. `integrate` runs the relevant `cargo test` / clippy / e2e and flips the row to `green` (or `red` with the failing test name).
4. If any row regresses (Project 4 row goes from `green` → `red`, or a workspace count drops), `integrate` files a `REGRESSION` report instead.
5. When every row in §1 and §2 is `green` and every row in §3 is `green`, `integrate` signals `STATUS: ALL_GATES_GREEN`.

Rows in §4 are not part of the gate unless the PO opts in.
