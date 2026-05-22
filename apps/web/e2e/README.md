# Task #8 — web → api integration test

A full cross-service run proving the product works end to end: the real
`apps/web` UI, driven by Playwright, against a real `@siwq/api`, with a real
`.p7s` through the real `p7s_prove` path. Mock-free by construction.

**Status: STAGED.** The harness (`integration.spec.ts`, `../playwright.config.ts`)
is complete, typechecks clean, and dry-runs (`playwright test --list`) clean. It
goes green once the combined-v15 trio (#16, #17, #19) lands. Moving v14 → v15 is
a config change only — the `FIXTURE` block in `integration.spec.ts` — not a
test-body rewrite.

## What it asserts

| Step | Assertion |
|---|---|
| `POST /auth/challenge` | challenge issued (200), real `chal_<hex>` id (proves no route mock) |
| off-thread prove | flow reaches the verify step (no client error) |
| `POST /auth/verify` | valid trusted proof → 200 + session body |
| session | `session_token` matches `sess_…`, "Welcome" rendered |
| registry — run 1 | `is_new_account: true` |
| registry — run 2 (same person) | `is_new_account: false`, same `enroll_nullifier` **and** same `account_id` → "1 human = 1 account", "Welcome back" |
| trusted-list (#6) | untrusted issuer → `403` → "Issuer not trusted" panel shown |

## Run command

```sh
pnpm install
pnpm build:prover                                   # repo root — builds @siwq/prover pkg/
pnpm --filter @siwq/web exec playwright install chromium

pnpm --filter @siwq/web test:e2e                    # = `playwright test`
```

`../playwright.config.ts`'s `webServer` block auto-launches **both** servers and
waits on their health URLs:

- `apps/web` — production preview, `http://localhost:4173`
  (`pnpm build && pnpm preview`), built with `VITE_API_BASE` pointed at the api.
- `@siwq/api` — `cargo run -p siwq-api --release`, `http://localhost:8787`,
  health `/healthz`.

## SIWQ_DEV env

The api is launched in `SIWQ_DEV` mode by the `webServer` block — the env is set
there, no shell exports needed for the default v14 run:

| Var | Value | Why |
|---|---|---|
| `SIWQ_DEV` | `1` | enables the fixture-bound challenge path |
| `SIWQ_DEV_NONCE` | `qqqq…qqo=` (32×`0xAA`, base64) | `/auth/challenge` issues the fixture's embedded nonce, so the pre-signed `.p7s` clears the `/auth/verify` freshness check |
| `SIWQ_DEV_CONTEXT` | `0x` | the fixture's literal context preimage |
| `SIWQ_WEB_ORIGIN` | `http://localhost:4173` | api CORS allows exactly one origin; it **must** equal the preview origin or the browser's cross-origin POSTs are blocked |
| `SIWQ_DATABASE_URL` | `sqlite:///tmp/siwq-e2e-harness.db` | dedicated DB, **wiped on each server start** — the two-run "1 human = 1 account" test needs run-1 to be a genuine first enrolment |

`SIWQ_DEV_NONCE` / `SIWQ_DEV_CONTEXT` are overridable via the environment — set
them if a future fixture regeneration changes the nonce. With
`reuseExistingServer`, an api already running is reused as-is — so it must
itself have been started with `SIWQ_WEB_ORIGIN=http://localhost:4173` **and a
fresh DB** (a registry already holding the fixture's enrolment makes run-1
return `is_new_account:false` and fails the test).

## v14 → combined v15 — the one block to flip

Everything version-specific is the `FIXTURE` block at the top of
`integration.spec.ts` (`trustedP7s`, `untrustedP7s`, `holderSeedHex`). #19
regenerates the fixtures; update those paths (and `SIWQ_DEV_NONCE` if the nonce
changes) — no test-body edits.

## Blocked by — coordination checklist

- [x] **#5** — blob schema final.
- [x] **#3** — `src/prover.worker.ts` on real `p7s_prove`.
- [x] **#6** — server trust layer live (issues the `403` "issuer not trusted").
- [x] **#9** — binding-JSON construction flow; v15 declaration wired + pinned.
- [x] **#15** — web ↔ api verify discrepancy resolved (stale route mock).
- [x] **#18** — `register_or_login` dedup verified correct (not-a-bug); the
      run-2 case is the positive re-confirmation.
- [x] **api-builder** — `SIWQ_DEV` contract: env-bound `/auth/challenge`,
      `/healthz`, dual-stack loopback, dedicated `403` untrusted verdict.
- [x] **prover-dev** — trusted fixture `holder_seed` = `[0x42; 32]`.
- [ ] **#16** — v15 Rust host (declaration swap + pk removal + schema 15).
- [ ] **#17** — v15 apps/api pk-removal ripple.
- [ ] **#19** — v15 joint prove/verify smoke + fixture regeneration; confirms
      the regenerated `FIXTURE` paths and `SIWQ_DEV_NONCE`.

**Do not run the real two-run check until crypto-dev signals v15 has landed on a
consistent tree** — a browser-prover vs server-verifier schema skew across
run-1/run-2 (the v15 migration window) makes any dedup observation unreliable.

## Why the harness pre-seeds `holder_seed`

`apps/web` runs the construct→sign→prove flow (`Begin sign-in` → assemble the
binding JSON → QES-sign it out-of-band → upload the signed `.p7s` → prove). The
harness has no automated QES signer, so at the signature step it uploads a
*pre-signed* fixture `.p7s` instead. `p7s_prove`'s `build_witness` cross-checks
the supplied `holder_seed` against the `holder_seed_commit` baked into that
fixture — so the harness writes the fixture's known seed straight into
IndexedDB (`presetHolderSeed`).

The harness loads the app at `/?holderSeed=indexeddb`, which forces the
`IndexedDbHolderSeedProvider` **directly** (`selectHolderSeedProvider` in
`src/holderSeed.ts`). It does NOT rely on `PasskeyPrfSeedProvider` "failing and
falling back" — that is not deterministic: a platform or CDP virtual
authenticator present in the run would instead derive a real PRF seed, which is
32 bytes but ≠ the fixture seed and fails proving with `HolderSeedMismatch`.
Forcing the provider guarantees the pre-seeded `[0x42; 32]` is exactly what
reaches `p7s_prove`.
