import { defineConfig, devices } from '@playwright/test';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * v2 browser e2e: the full OIDC `/authorize` flow driven through a real
 * browser, against the IdP-served `apps/web` bundle.
 *
 * Self-contained: the `webServer` block builds `apps/web`, then starts
 * `@siwq/api` — which serves that built bundle at `GET /authorize`
 * (`SIWQ_WEB_DIST`) — against a wiped dedicated DB. There is no separate web
 * server: the IdP *is* the web host. The test drives a real browser through
 * `/authorize` → island → v17 prove → `/authorize/verify` (which forwards the
 * `tax_id_commitment` to the FHE committee) → the `window.location.assign`
 * redirect back to the relying party.
 *
 * Run: `pnpm --filter @siwq/web test:e2e` — see `e2e/README.md`.
 */

const HERE = dirname(fileURLToPath(import.meta.url));
/** The built `apps/web` bundle siwq-api serves at `/authorize` + `/assets`. */
const WEB_DIST = resolve(HERE, 'dist');

const API_PORT = 8787; // siwq-api — also the IdP + web host
const API_URL = `http://localhost:${API_PORT}`;
/** Dedicated DB, wiped on each server start — run-1 must be a first enrolment. */
const API_DB_FILE = '/tmp/siwq-oidc-e2e.db';
/**
 * Ephemeral ES256 ID-token signing key. siwq-api refuses to boot without
 * `SIWQ_OIDC_SIGNING_KEY`; #45 stops at the `code` redirect (no `/token`
 * exchange) so the key is never actually used to mint a token — it just has
 * to be a valid PKCS#8 EC P-256 key so the server starts. Regenerated per run.
 */
const API_SIGNING_KEY = '/tmp/siwq-oidc-e2e-signing.pem';
/**
 * HMAC pepper for OIDC account-key derivation — siwq-api requires it before
 * any OIDC route. 32 raw bytes, base64; this is 32×`0x2a`, a fixed test
 * value (the same pattern as the api unit-test default). A stable pepper
 * keeps `account_key` deterministic across the wiped-DB-per-run harness.
 */
const API_OIDC_PEPPER = 'KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=';

/* ── SIWQ_DEV fixture binding (unchanged across v14 → v17) ─────────────────── */
// `/auth/challenge` issues the fixture's embedded nonce/context so the
// pre-signed `.p7s` clears the `/auth/verify` freshness check.
const SIWQ_DEV_NONCE =
  process.env.SIWQ_DEV_NONCE ?? 'qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=';
const SIWQ_DEV_CONTEXT = process.env.SIWQ_DEV_CONTEXT ?? '0x';

export default defineConfig({
  testDir: './e2e',
  // A real Longfellow prove is ~16 s and the flow adds round trips — be
  // generous so the per-test budget never races the prover.
  timeout: 180_000,
  expect: { timeout: 120_000 },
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
      // Rebuild the @siwq/prover wasm package (`pkg/` is gitignored, so a
      // checkout may have a stale build), build apps/web against it, wipe the
      // DB, mint a fresh ES256 signing key, then start siwq-api serving that
      // bundle. `--release`: cold start decodes the circuit before the port
      // opens. v2 ships a single v17 prover — no privacy/adult exports.
      command: `pnpm --filter @siwq/prover build && pnpm --filter @siwq/web build && rm -f ${API_DB_FILE} ${API_DB_FILE}-shm ${API_DB_FILE}-wal ${API_DB_FILE}-journal && openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ${API_SIGNING_KEY} && cargo run -p siwq-api --release`,
      url: `${API_URL}/healthz`,
      env: {
        SIWQ_DEV: '1',
        SIWQ_DEV_NONCE,
        SIWQ_DEV_CONTEXT,
        SIWQ_WEB_DIST: WEB_DIST,
        SIWQ_DATABASE_URL: `sqlite://${API_DB_FILE}`,
        SIWQ_OIDC_SIGNING_KEY: API_SIGNING_KEY,
        SIWQ_OIDC_PEPPER: API_OIDC_PEPPER,
      },
      // Never reuse a server: a stale siwq-api on :8787 answers /healthz 200
      // but lacks the OIDC routes + SIWQ_WEB_DIST wiring, so reuse silently
      // tests the wrong binary. Always start (and own) the harness's server.
      reuseExistingServer: false,
      // Generous — the command does a wasm-pack build + an apps/web build +
      // a release siwq-api build before the port opens.
      timeout: 360_000,
    },
  ],
});
