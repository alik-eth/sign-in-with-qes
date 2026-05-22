# v16 — web → api integration test (Task #29)

A full cross-service run proving the product works end to end: the real
`apps/web` UI, driven by Playwright, against a real `@siwq/api`, with a real
v16 `.p7s` through the real 2-arg `p7s_prove` path. Mock-free by construction.

v16 removed the passkey / `holder_seed` entirely — the QES is the sole
credential. The binding JSON is 4-field and there is no client-side secret, so
the harness no longer pre-seeds anything: it just drives `apps/web` and uploads
a pre-signed fixture `.p7s`.

## What it asserts

| Step | Assertion |
|---|---|
| binding JSON | the app emits a 4-field JSON — `nonce, context, declaration, timestamp` (no `holder_seed_commit`) |
| `POST /auth/challenge` | challenge issued (200), real `chal_<hex>` id (proves no route mock) |
| off-thread prove | flow reaches the verify step (no client error) |
| `POST /auth/verify` | valid trusted v16 proof → 200 + session body |
| session | `session_token` matches `sess_…`, "Welcome" rendered |
| registry — run 1 | `is_new_account: true` |
| registry — run 2 (same person) | `is_new_account: false`, same `enroll_nullifier` **and** same `account_id` → "1 human = 1 account", "Welcome back" |
| trusted-list | untrusted issuer → `403` → "Issuer not trusted" panel shown |

## Run command

```sh
pnpm install
pnpm build:prover                                   # repo root — builds @siwq/prover pkg/ (v16)
pnpm --filter @siwq/web exec playwright install chromium

pnpm --filter @siwq/web test:e2e                    # = `playwright test`
```

`../playwright.config.ts`'s `webServer` block auto-launches **both** servers and
waits on their health URLs — fully self-contained, no manual server:

- `apps/web` — production preview, `http://localhost:4173`
  (`pnpm build && pnpm preview`), built with `VITE_API_BASE` pointed at the api.
- `@siwq/api` — `cargo run -p siwq-api --release`, `http://localhost:8787`,
  health `/healthz`.

## SIWQ_DEV env

The api is launched in `SIWQ_DEV` mode by the `webServer` block — the env is set
there, no shell exports needed:

| Var | Value | Why |
|---|---|---|
| `SIWQ_DEV` | `1` | enables the fixture-bound challenge path |
| `SIWQ_DEV_NONCE` | `qqqq…qqo=` (32×`0xAA`, base64) | `/auth/challenge` issues the fixture's embedded nonce, so the pre-signed `.p7s` clears the `/auth/verify` freshness check |
| `SIWQ_DEV_CONTEXT` | `0x` | the fixture's literal context preimage |
| `SIWQ_WEB_ORIGIN` | `http://localhost:4173` | api CORS allows exactly one origin; it **must** equal the preview origin or the browser's cross-origin POSTs are blocked |
| `SIWQ_DATABASE_URL` | `sqlite:///tmp/siwq-e2e-harness.db` | dedicated DB, **wiped on each server start** — the two-run "1 human = 1 account" test needs run-1 to be a genuine first enrolment |

The nonce/context are unchanged across v14→v16 (the fixture's embedded values
were not regenerated). With `reuseExistingServer`, an api already running is
reused as-is — so it must itself have been started with
`SIWQ_WEB_ORIGIN=http://localhost:4173` **and a fresh DB** (a registry already
holding the fixture's enrolment makes run-1 return `is_new_account:false` and
fails the test).

## Version-specific values — the one block to flip

Everything version-specific is the `FIXTURE` block at the top of
`integration.spec.ts` (`trustedP7s`, `untrustedP7s`). The `.p7s` filenames keep
stale `v12`/`v14` suffixes — the *content* is v16 (4-field binding JSON); the
rename is backlog #23. A future schema bump updates that block — no test-body
edits.
