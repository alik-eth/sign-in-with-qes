# v2 — OIDC `/authorize` browser e2e

A browser-level run of the full OpenID Connect authorization-code login: a real
browser, driven by Playwright, against the IdP-served `apps/web` bundle and a
real `@siwq/api`, with a real `.p7s` through the real v17 prove path —
including the FHE-committee round-trip on `/authorize/verify`. Mock-free by
construction.

v2 deletes the 3a privacy / 3b adulthood branches and the v16 / v18 / v19
circuits; one v17 circuit, one prover call. The four-way `(mode,
require_adulthood)` dispatch is gone; per-RP privacy is now obtained by the
committee's threshold re-blinding rather than by a separate privacy circuit.

This is the coverage an api-level test cannot give — the served-bundle wiring,
the `#siwq-oidc-context` island contract (now carrying v2's `client_context` +
`committee_pubkey`), COOP/COEP isolation, the fetch-`200 {redirect_to}`-then-
`window.location.assign` mechanism (the class of the Gap-2 fetch/302 bug), the
2b first-time-then-remembered consent screen, and the v2 "Verifying with the
privacy committee" UX during the FHE round-trip.

## What it asserts

| Step | Assertion |
|---|---|
| `GET /authorize` | siwq-api serves the apps/web bundle; the app reads the `#siwq-oidc-context` island (incl. v2 `client_context`, `committee_pubkey`) |
| served document | "Sign in to SIWQ Dev RP" rendered; the document is `crossOriginIsolated` (COOP/COEP) |
| binding JSON | the app emits a 4-field JSON (`nonce, context, declaration, timestamp`) — v17 keeps the v16 binding shape |
| first login | `/authorize/verify` answers `200 { consent_required }`; the consent screen is shown |
| consent — Allow | `POST /authorize/consent` → `200`; browser lands at `redirect_uri?code=…&state=…` |
| returning user | consent already on record → `/authorize/verify` returns the code directly, no screen |
| committee UX | the "Verifying with the privacy committee" progress panel renders during the 2-3 s FHE round-trip on `/authorize/verify` |
| untrusted issuer | browser lands at `redirect_uri?error=access_denied&state=…` |

The cross-RP test ("two distinct RPs → distinct `pairwise_sub`, same
underlying `account_id`") lives in a separate spec — `v2-two-rps-distinct-
pairwise.spec.ts` — to keep this single-RP file focused.

## Run command

```sh
pnpm install
pnpm --filter @siwq/web exec playwright install chromium

pnpm --filter @siwq/web test:e2e                    # = `playwright test`
```

`../playwright.config.ts`'s `webServer` block is fully self-contained — it
rebuilds the `@siwq/prover` wasm package (`pkg/` is gitignored), builds
`apps/web` against it, then starts `@siwq/api` (which serves that bundle at
`GET /authorize`) on `http://localhost:8787` against a wiped dedicated DB.
There is no separate web server: the IdP is the web host.

## Environment (set by the `webServer` block)

| Var | Value | Why |
|---|---|---|
| `SIWQ_DEV` | `1` | fixture-bound `/auth/challenge`; auto-seeds the dev RP + the `/dev-rp/callback` stub |
| `SIWQ_DEV_NONCE` | `qqqq…qqo=` (32×`0xAA`, base64) | the fixture's embedded nonce |
| `SIWQ_DEV_CONTEXT` | `0x` | the fixture's literal context preimage |
| `SIWQ_WEB_DIST` | abs. path to `apps/web/dist` | siwq-api serves this built bundle at `/authorize` + `/assets` |
| `SIWQ_DATABASE_URL` | `sqlite:///tmp/siwq-oidc-e2e.db` | dedicated DB, wiped on each server start |
| `SIWQ_OIDC_SIGNING_KEY` | `/tmp/siwq-oidc-e2e-signing.pem` | ES256 ID-token key — minted fresh per run by `openssl genpkey`; siwq-api refuses to boot without it |

`SIWQ_DEV` requires a loopback bind (default `127.0.0.1:8787`). One dev
relying party is auto-seeded by `SIWQ_DEV` — `siwq-dev-rp` on
`redirect_uri=http://localhost:8787/dev-rp/callback`, so the harness does no DB
setup. (The 3a privacy + 3b adulthood dev RPs are gone alongside their
circuits.)

`SIWQ_OIDC_PEPPER` is dropped from `BotsRuntime` in v2 — the IdP holds no
tax-ID-derived material at rest. If your local checkout still pre-dates that
rust-core commit, set the var by hand for the transition window.

## Version-specific values

The `FIXTURE` block at the top of `authorize-flow.spec.ts` (`trustedP7s` /
`untrustedP7s`) is the only version-specific surface. A future schema bump
updates those paths — no test-body edits.
