# 2b — RP operator dashboard browser e2e (Task #56)

A browser-level run of RP operator self-service onboarding: a real browser,
driven by Playwright, against the IdP-served `apps/dashboard` bundle and a real
`@siwq/api`. Mock-free by construction.

## What it covers

| Step | Assertion |
|---|---|
| `GET /dashboard` | siwq-api serves the apps/dashboard bundle; the operator sign-in screen renders |
| magic-link request | `POST /dashboard/auth/request` → "check your email" |
| magic link | the dev-logged link is recovered from the siwq-api output and followed → signed-in console |
| create client | a new client appears in "Your clients" with a `pending` badge |
| admin queue | the operator (an admin) sees the client in "Pending approval" |
| approve | after approval the client is `approved` and the queue has drained |

The operator signs in with an email listed in `SIWQ_ADMIN_EMAILS`, so one
browser session exercises both the operator and the admin role.

## Run command

```sh
pnpm install
pnpm --filter @siwq/dashboard exec playwright install chromium

pnpm --filter @siwq/dashboard test:e2e            # = `playwright test`
```

`../playwright.config.ts`'s `webServer` block is fully self-contained — it
builds `apps/dashboard`, then starts `@siwq/api` (which serves that bundle at
`/dashboard`) on `http://localhost:8788` against a wiped dedicated DB. A
distinct port + DB from the apps/web e2e (`:8787`) keep the two harnesses
independent.

## Recovering the magic link

2b ships only `DevLogSender` — it writes the magic link via `tracing::info!`
instead of emailing it. The `webServer` command redirects siwq-api's
stdout/stderr to `/tmp/siwq-dashboard-e2e.log`; the spec greps that file for
the link. No SMTP, no DB poking.

## Environment (set by the `webServer` block)

| Var | Value | Why |
|---|---|---|
| `SIWQ_DEV` | `1` | loopback-only dev mode |
| `SIWQ_BIND` | `127.0.0.1:8788` | dedicated harness port |
| `SIWQ_OIDC_ISSUER` | `http://localhost:8788` | the magic link is built from the issuer URL — it must point at this port |
| `SIWQ_DASHBOARD_DIST` | abs. path to `apps/dashboard/dist` | siwq-api serves this built bundle at `/dashboard` |
| `SIWQ_DATABASE_URL` | `sqlite:///tmp/siwq-dashboard-e2e.db` | dedicated DB, wiped on each server start |
| `SIWQ_OIDC_SIGNING_KEY` | `/tmp/siwq-dashboard-e2e-signing.pem` | ES256 key, minted fresh per run; siwq-api refuses to boot without it |
| `SIWQ_OIDC_PEPPER` | 32×`0x2a`, base64 | HMAC pepper for account keying |
| `SIWQ_ADMIN_EMAILS` | `e2e-admin@siwq.test` | makes the e2e operator an admin |
