# 2a/2b — OIDC `/authorize` browser e2e (Tasks #45, #56)

A browser-level run of the full OpenID Connect authorization-code login: a real
browser, driven by Playwright, against the IdP-served `apps/web` bundle and a
real `@siwq/api`, with a real v16 `.p7s` through the real prove path. Mock-free
by construction.

This is the coverage an api-level test (`oidc_flow.rs`) cannot give — the
served-bundle wiring, the `#siwq-oidc-context` island contract, COOP/COEP
isolation, the fetch-`200 {redirect_to}`-then-`window.location.assign`
mechanism (the class of the Gap-2 fetch/302 bug), and the 2b
first-time-then-remembered consent screen.

## What it asserts

| Step | Assertion |
|---|---|
| `GET /authorize` | siwq-api serves the apps/web bundle; the app reads the `#siwq-oidc-context` island |
| served document | "Sign in to SIWQ Dev RP" rendered; the document is `crossOriginIsolated` (COOP/COEP) |
| binding JSON | the app emits a 4-field JSON (`nonce, context, declaration, timestamp`) |
| first login | `/authorize/verify` answers `200 { consent_required }`; the consent screen is shown |
| consent — Allow | `POST /authorize/consent` → `200`; browser lands at `redirect_uri?code=…&state=…` |
| returning user | consent already on record → `/authorize/verify` returns the code directly, no screen |
| untrusted issuer | browser lands at `redirect_uri?error=access_denied&state=…` |

## Run command

```sh
pnpm install
pnpm build:prover                                   # repo root — builds @siwq/prover pkg/ (v16)
pnpm --filter @siwq/web exec playwright install chromium

pnpm --filter @siwq/web test:e2e                    # = `playwright test`
```

`../playwright.config.ts`'s `webServer` block is fully self-contained — it
builds `apps/web`, then starts `@siwq/api` (which serves that bundle at
`GET /authorize`) on `http://localhost:8787` against a wiped dedicated DB. There
is no separate web server: in 2a the IdP is the web host.

## Environment (set by the `webServer` block)

| Var | Value | Why |
|---|---|---|
| `SIWQ_DEV` | `1` | fixture-bound `/auth/challenge`; auto-seeds the dev RP + the `/dev-rp/callback` stub |
| `SIWQ_DEV_NONCE` | `qqqq…qqo=` (32×`0xAA`, base64) | the fixture's embedded nonce |
| `SIWQ_DEV_CONTEXT` | `0x` | the fixture's literal context preimage |
| `SIWQ_WEB_DIST` | abs. path to `apps/web/dist` | siwq-api serves this built bundle at `/authorize` + `/assets` |
| `SIWQ_DATABASE_URL` | `sqlite:///tmp/siwq-oidc-e2e.db` | dedicated DB, wiped on each server start |
| `SIWQ_OIDC_SIGNING_KEY` | `/tmp/siwq-oidc-e2e-signing.pem` | ES256 ID-token key — minted fresh per run by `openssl genpkey`; siwq-api refuses to boot without it |
| `SIWQ_OIDC_PEPPER` | 32×`0x2a`, base64 | HMAC pepper for `account_key` derivation — fixed test value; required before any OIDC route |

`SIWQ_DEV` requires a loopback bind (default `127.0.0.1:8787`). The dev relying
party (`client_id=siwq-dev-rp`, `redirect_uri=http://localhost:8787/dev-rp/callback`)
is auto-seeded by `SIWQ_DEV` — the harness does no DB setup.

## Version-specific values

The `FIXTURE` block at the top of `authorize-flow.spec.ts` (`trustedP7s` /
`untrustedP7s`) is the only version-specific surface. A future schema bump
updates those paths — no test-body edits.
