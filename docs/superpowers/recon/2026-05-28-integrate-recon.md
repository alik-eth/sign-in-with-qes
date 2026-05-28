# `integrate` Phase 0 Recon — Baseline for v2

**Date:** 2026-05-28
**Worker:** `integrate` (siwq-5a-v2 team)
**HEAD:** `a7dbd03e551f1c8c91430fa1689bcf1c9ef2e473` (`fix(5a+api): mark 5a superseded by v2; bump trust-list test to 3 anchors`)
**Branch:** `main`

This document captures the test baselines that `integrate` will diff against during v2 Phase 2. Project 4 (RP SDK + bots) is the regression watch surface — the v2 spec claims that stream is pivot-safe; this baseline lets us prove it stayed green through every `rust-core` / `circuits` / `web` / `fhe-ops` task.

---

## Scope of this recon

`integrate` owns no production code in v2. Its baselines are:

1. **Project 4 cargo crates** — `siwq-rp`, `bot-telegram`, `bot-discord` (regression watch).
2. **Workspace test count snapshot** — to be diffed when `rust-core` lands the v17 collapse and `circuits` lands the v17 circuit revision.
3. **Tooling versions** — for reproducibility.

The recon was originally killed mid-flight in an earlier session; the only finding produced before then was the workspace count (546 passed / 1 failed / 22 ignored, the one failure being `apps/api` `trust::tests::embedded_default_has_one_anchor`). That failure was pre-existing — the test asserted exactly one anchor but the trust list had grown to three — and was fixed by the orchestrator in `a7dbd03` ahead of Phase 2.

---

## Project 4 baseline (the regression watch)

All three crates ran cleanly against HEAD `a7dbd03`.

### `siwq-rp` — RP SDK crate

```
cargo test -p siwq-rp
```

| Binary                     | Passed | Failed | Ignored |
| -------------------------- | ------ | ------ | ------- |
| unittests (lib)            | 33     | 0      | 0       |
| `tests/fixtures.rs`        | 0      | 0      | 0       |
| `tests/mock_idp_flow.rs`   | 2      | 0      | 0       |
| Doc-tests                  | 0      | 0      | 0       |
| **Total**                  | **35** | **0**  | **0**   |

Sample integration tests of note:
- `full_round_trip_telegram_install`
- `age_over_18_required_but_absent_records_unsatisfied`

### `bot-telegram` — Telegram bot

```
cargo test -p bot-telegram
```

| Binary                  | Passed | Failed | Ignored |
| ----------------------- | ------ | ------ | ------- |
| unittests (lib)         | 30     | 0      | 0       |
| unittests (bin)         | 0      | 0      | 0       |
| `tests/integration.rs`  | 3      | 0      | 0       |
| Doc-tests               | 0      | 0      | 0       |
| **Total**               | **33** | **0**  | **0**   |

Integration suite covers:
- `callback_happy_path_issues_invite_link_and_dms_user`
- `callback_age_required_but_absent_does_not_issue_invite`
- `dm_blocked_still_returns_200_and_invite_link_in_body`

### `bot-discord` — Discord bot

```
cargo test -p bot-discord
```

| Binary                  | Passed | Failed | Ignored |
| ----------------------- | ------ | ------ | ------- |
| unittests (lib)         | 46     | 0      | 0       |
| unittests (bin)         | 0      | 0      | 0       |
| `tests/integration.rs`  | 4      | 0      | 0       |
| Doc-tests               | 0      | 0      | 0       |
| **Total**               | **50** | **0**  | **0**   |

Integration suite covers:
- `callback_happy_path_grants_role`
- `callback_age_required_but_absent_does_not_grant_role`
- `dm_blocked_still_returns_200_and_grants_role`
- `signature_verify_rejects_tampered_body`

### Project 4 baseline summary

| Crate         | Passed | Failed | Ignored |
| ------------- | ------ | ------ | ------- |
| `siwq-rp`     | 35     | 0      | 0       |
| `bot-telegram`| 33     | 0      | 0       |
| `bot-discord` | 50     | 0      | 0       |
| **Combined**  | **118**| **0**  | **0**   |

**Regression gate:** any future Project-4 run must produce `≥ 118 passed / 0 failed / 0 ignored`. Test-count growth is allowed (the gate enforces no-regression, not no-change). A drop in count is a regression even without a `FAILED`.

---

## Workspace baseline (rust-core + circuits regression context)

From the previously-killed recon, recorded by the orchestrator:

- **Pre-fix HEAD (before `a7dbd03`):** `546 passed / 1 failed / 22 ignored`. The one failure was `apps/api` → `trust::tests::embedded_default_has_one_anchor`, which expected exactly one embedded trust anchor but the bundle had grown to three.
- **At HEAD `a7dbd03`:** the trust-list test was bumped to assert three anchors; expectation `547 passed / 0 failed / 22 ignored`.

`integrate` will re-run `cargo test --workspace` at the next regression-check ping (Task 3 of the v2 plan) to validate the post-fix workspace number first-hand. Until then the working assumption is **workspace clean modulo expected 22 ignored** at HEAD `a7dbd03`.

### Expected workspace mutations during Phase 2

| Stream      | Likely test-count impact                                                                                                                                  |
| ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `rust-core` | Drops 3a/3b mode-specific tests; adds v17 happy/returning/cert-renewal/anti-grinding/legacy-blob/committee-down integration tests (≈ +5 net).            |
| `circuits`  | Drops privacy/adult unit tests; adds v17 KAT smoke + verifier wrapper unit tests (≈ +3 net).                                                              |
| `fhe-ops`   | New crate or vendor tree; no impact on existing workspace count unless wired into workspace.                                                              |
| `web`       | Pure TypeScript/Playwright; no impact on `cargo test --workspace`.                                                                                        |
| Project 4   | None expected — bots consume `siwq-rp`, which is pivot-safe.                                                                                              |

These numbers are estimates only; the matrix doc will be flipped to "green" only when each worker's actual `DONE` is observed.

---

## Tooling versions (reproducibility)

These are captured for the baseline. If they change during Phase 2, regression deltas need to be re-baselined.

- Branch: `main`
- HEAD: `a7dbd03`
- Toolchain: workspace default (whatever `rust-toolchain.toml` or default stable resolves to in CI).
- No `Cargo.lock` mutation since `a7dbd03`.

---

## Outstanding holds for `integrate`

1. **Verification matrix** — produced next (Task 1 of plan): `docs/superpowers/plans/2026-05-28-v2-verification-matrix.md`.
2. **Regression checks** — triggered by orchestrator pings (Task 3 of plan).
3. **Cross-cert-renewal Sybil test** — blocked on `circuits` Task 5 (second-cert v17 KAT fixture). Lands in `apps/api/tests/v17_cert_renewal.rs`.
4. **Workspace re-baseline** — to be captured at first regression-check ping post-`a7dbd03` to verify the 547/0/22 expectation first-hand.

---

## Conventions for this stream

- All counts cited in regression reports follow the format `{passed}/{failed}/{ignored}` per crate, summed for "Combined".
- Tasks named in `DONE` reports are matched to verification-matrix rows by exact spec wording from the v2 spec §Verification section.
- No production-code edits ship from `integrate`; only `docs/superpowers/recon/`, `docs/superpowers/plans/2026-05-28-v2-verification-matrix.md`, and `apps/api/tests/v17_cert_renewal.rs` are writable from this stream.
