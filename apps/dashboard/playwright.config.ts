import { defineConfig, devices } from '@playwright/test';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * Task #56 — 2b dashboard browser e2e: RP operator onboarding through a real
 * browser, against the IdP-served `apps/dashboard` bundle.
 *
 * Self-contained: the `webServer` block builds `apps/dashboard`, then starts
 * `@siwq/api` — which serves that built bundle at `/dashboard`
 * (`SIWQ_DASHBOARD_DIST`) — against a wiped dedicated DB. The test drives a
 * real browser through magic-link sign-in → create a client → admin approve.
 *
 * The siwq-api stdout/stderr is redirected to a log file the spec reads, so
 * the test can recover the dev-logged magic link (`DevLogSender` writes it
 * via `tracing::info!`). Distinct port + DB from the apps/web e2e (#45/#56),
 * so the two harnesses are fully independent.
 *
 * Run: `pnpm --filter @siwq/dashboard test:e2e` — see `e2e/README.md`.
 */

const HERE = dirname(fileURLToPath(import.meta.url));
/** The built `apps/dashboard` bundle siwq-api serves at `/dashboard`. */
const DASHBOARD_DIST = resolve(HERE, 'dist');

const API_PORT = 8788; // siwq-api — the IdP + dashboard host (≠ the #45 :8787)
const API_URL = `http://localhost:${API_PORT}`;
/** Dedicated DB, wiped on each server start — every run is a clean slate. */
const API_DB_FILE = '/tmp/siwq-dashboard-e2e.db';
/** Ephemeral ES256 signing key — siwq-api refuses to boot without one. */
const API_SIGNING_KEY = '/tmp/siwq-dashboard-e2e-signing.pem';
/**
 * Where siwq-api's stdout/stderr is captured. The spec greps this file for
 * the dev-logged magic link — `DevLogSender` is the only email backend 2b
 * ships. Must match `LOG_FILE` in `e2e/onboarding-flow.spec.ts`.
 */
const API_LOG_FILE = '/tmp/siwq-dashboard-e2e.log';
/** HMAC pepper — 32×`0x2a`, base64 (the api unit-test default pattern). */
const API_OIDC_PEPPER = 'KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=';
/** The admin operator — its email is in `SIWQ_ADMIN_EMAILS`. */
const ADMIN_EMAIL = 'e2e-admin@siwq.test';

export default defineConfig({
  testDir: './e2e',
  timeout: 120_000,
  expect: { timeout: 20_000 },
  fullyParallel: false,
  workers: 1,
  forbidOnly: !!process.env.CI,
  reporter: [['list'], ['html', { open: 'never' }]],
  use: {
    baseURL: API_URL,
    trace: 'retain-on-failure',
    video: 'retain-on-failure',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  webServer: [
    {
      // Build apps/dashboard, wipe the DB, mint a fresh ES256 key, then start
      // siwq-api serving that bundle — its output redirected to a log file
      // the spec reads. `--release`: cold start decodes the circuit before
      // the port opens.
      command: `pnpm --filter @siwq/dashboard build && rm -f ${API_DB_FILE} ${API_DB_FILE}-shm ${API_DB_FILE}-wal ${API_DB_FILE}-journal && openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ${API_SIGNING_KEY} && cargo run -p siwq-api --release > ${API_LOG_FILE} 2>&1`,
      url: `${API_URL}/healthz`,
      env: {
        SIWQ_DEV: '1',
        SIWQ_BIND: `127.0.0.1:${API_PORT}`,
        // The magic link is built from the issuer URL — it must point at
        // this harness's port, or the followed link 404s.
        SIWQ_OIDC_ISSUER: API_URL,
        SIWQ_DASHBOARD_DIST: DASHBOARD_DIST,
        SIWQ_DATABASE_URL: `sqlite://${API_DB_FILE}`,
        SIWQ_OIDC_SIGNING_KEY: API_SIGNING_KEY,
        SIWQ_OIDC_PEPPER: API_OIDC_PEPPER,
        SIWQ_ADMIN_EMAILS: ADMIN_EMAIL,
      },
      // Never reuse a server: a stale siwq-api on :8788 answers /healthz 200
      // but may carry a different config/DB. Always own the harness's server.
      reuseExistingServer: false,
      timeout: 240_000,
    },
  ],
});
