import { test, expect, type Page } from '@playwright/test';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * v2 Task 7 — the committee-unreachable failure path.
 *
 * Spins up `siwq-api` with a *mock* committee client wired to time out.
 * Drives the v17 prove flow; asserts the IdP answers `503` to
 * `/authorize/verify` and that the apps/web UX shows a
 * "verification service temporarily unavailable" error rather than
 * silently hanging.
 *
 * Per v2 spec §"Error handling": "Committee unreachable (network timeout,
 * all nodes down) → 503 Service Unavailable to the citizen with body
 * 'Verification service temporarily unavailable, please try again.' The IdP
 * does NOT proceed to consent or token mint."
 *
 * GATING (will fail until these land):
 *   - `rust-core` Task 5: the committee client trait + a mock impl that
 *     can be wired in via env var.
 *   - `fhe-ops` mock-committee fixture.
 *   - A way to flip the IdP into mock-committee mode for this spec — the
 *     simplest path is a `SIWQ_COMMITTEE_MOCK=timeout` env var consumed at
 *     boot. Coordinate with `rust-core` + `integrate`.
 *
 * Flagged `test.fixme()` until those land.
 */

const DEV_RP = {
  clientId: 'siwq-dev-rp',
  clientName: 'SIWQ Dev RP',
  redirectUri: 'http://localhost:8787/dev-rp/callback',
} as const;

const PKCE_CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '../../..');
const FIXTURES_DIR = join(REPO_ROOT, 'crates/p7s/fixtures');
const TRUSTED_P7S = join(FIXTURES_DIR, 'testanchor-a-binding.qkb.p7s');

const FLOW_TIMEOUT = 150_000;

function authorizeUrl(state: string, nonce: string): string {
  const p = new URLSearchParams({
    client_id: DEV_RP.clientId,
    redirect_uri: DEV_RP.redirectUri,
    response_type: 'code',
    scope: 'openid',
    state,
    nonce,
    code_challenge: PKCE_CHALLENGE,
    code_challenge_method: 'S256',
  });
  return `/authorize?${p.toString()}`;
}

async function startSignIn(page: Page, p7sPath: string): Promise<void> {
  const downloadP = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Begin sign-in' }).click();
  await downloadP;
  const input = page.locator('input[type="file"]');
  await input.waitFor({ state: 'attached' });
  await input.setInputFiles(p7sPath);
}

test.describe('v2 — committee-unreachable failure path', () => {
  test.fixme(
    'committee timeout → /authorize/verify 503; UX shows service-unavailable',
    async ({ page }) => {
      // Wait for the /authorize/verify response; assert 503.
      const verify = page.waitForResponse(
        (r) => r.url().includes('/authorize/verify'),
        { timeout: FLOW_TIMEOUT },
      );
      await page.goto(authorizeUrl('rp-state-down', 'oidc-nonce-down'));
      await startSignIn(page, TRUSTED_P7S);

      const verifyRes = await verify;
      expect(
        verifyRes.status(),
        'committee unreachable → /authorize/verify answers 503',
      ).toBe(503);

      // The body carries the standard message — assert verbatim per spec
      // §"Error handling".
      const body = (await verifyRes.json()) as { error?: string };
      expect(body.error).toMatch(/verification service temporarily unavailable/i);

      // The app shows the error panel — not a redirect, not the consent
      // screen, not a stuck spinner.
      await expect(
        page.getByRole('heading', { name: /Something went wrong/ }),
      ).toBeVisible({ timeout: FLOW_TIMEOUT });
      expect(page.url(), 'no redirect to the RP on a committee failure').not.toContain(
        '/dev-rp/callback',
      );
    },
  );
});
