import { defineConfig, devices } from '@playwright/test';

/**
 * Task #8 — web → api integration-test harness.
 *
 * STAGED. Drives the real `apps/web` UI (production preview build) against a
 * real `@siwq/api` in SIWQ_DEV mode. See `e2e/README.md` for the run command,
 * the required SIWQ_DEV env, and the v14 → combined-v15 switch.
 *
 * Server targets are parameterized below (`WEB_PORT` / `API_*`) so the harness
 * retargets via config/env, not test edits.
 */

/* ── server targets ──────────────────────────────────────────────────────── */
const WEB_PORT = 4173; // apps/web production preview
const WEB_URL = `http://localhost:${WEB_PORT}`;
const API_PORT = 8787; // siwq-api (dual-stack loopback)
const API_URL = `http://localhost:${API_PORT}`;
// Dedicated SQLite DB for the harness — wiped on each server start so the
// two-run "1 human = 1 account" test always begins from an empty registry
// (run-1 must be a genuine first enrolment). Kept distinct from siwq-api's
// own `/tmp/siwq-e2e.db` so a developer's manual server is never clobbered.
const API_DB_FILE = '/tmp/siwq-e2e-harness.db';

/* ── SIWQ_DEV fixture binding (v14 defaults — overridable via env) ─────────── */
// In SIWQ_DEV mode `/auth/challenge` issues a challenge bound to the test
// fixture's embedded nonce/context, so the pre-signed `.p7s` clears the
// `/auth/verify` freshness check. These are the v14 fixture values; combined
// v15 (#19) may regenerate the nonce — override via env then, or update here.
const SIWQ_DEV_NONCE =
  process.env.SIWQ_DEV_NONCE ?? 'qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=';
const SIWQ_DEV_CONTEXT = process.env.SIWQ_DEV_CONTEXT ?? '0x';

export default defineConfig({
  testDir: './e2e',
  // A real Longfellow prove is ~16 s and verify adds a round trip — be
  // generous so the per-test budget never races the prover.
  timeout: 180_000,
  expect: { timeout: 120_000 },
  // The enrollment-registry test depends on run order (new account, then
  // returning account), so the suite runs strictly serial.
  fullyParallel: false,
  workers: 1,
  forbidOnly: !!process.env.CI,
  reporter: [['list'], ['html', { open: 'never' }]],
  use: {
    baseURL: WEB_URL,
    trace: 'retain-on-failure',
    video: 'retain-on-failure',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  webServer: [
    {
      // apps/web — production preview build. Requires `@siwq/prover`'s `pkg/`
      // to already be built (`pnpm build:prover` from the repo root).
      // `VITE_API_BASE` points the built client at the harness api.
      command: `pnpm build && pnpm preview --port ${WEB_PORT} --strictPort`,
      url: WEB_URL,
      env: { VITE_API_BASE: API_URL },
      reuseExistingServer: !process.env.CI,
      timeout: 180_000,
    },
    {
      // @siwq/api in SIWQ_DEV mode. `--release`: cold start decodes the
      // circuit before the port opens — slow in debug. The DB file is wiped
      // first so every run starts from an empty registry.
      //
      // `SIWQ_WEB_ORIGIN` MUST equal the preview origin, or the browser's
      // cross-origin POSTs to the api are CORS-blocked. With
      // `reuseExistingServer`, an already-running api must itself have been
      // started with `SIWQ_WEB_ORIGIN=<WEB_URL>` AND a fresh DB — see
      // e2e/README.md.
      command: `rm -f ${API_DB_FILE} ${API_DB_FILE}-shm ${API_DB_FILE}-wal ${API_DB_FILE}-journal && cargo run -p siwq-api --release`,
      url: `${API_URL}/healthz`,
      env: {
        SIWQ_DEV: '1',
        SIWQ_DEV_NONCE,
        SIWQ_DEV_CONTEXT,
        SIWQ_WEB_ORIGIN: WEB_URL,
        SIWQ_DATABASE_URL: `sqlite://${API_DB_FILE}`,
      },
      reuseExistingServer: !process.env.CI,
      timeout: 180_000,
    },
  ],
});
