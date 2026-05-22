import { test, expect, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * Task #45 — 2a browser e2e: the full OIDC `/authorize` flow.
 *
 * Drives a real browser end to end against the IdP-served `apps/web` bundle:
 *
 *   GET /authorize?client_id=… → siwq-api serves the apps/web bundle →
 *   the app reads the #siwq-oidc-context island, renders "Sign in to ‹RP›" →
 *   v16 prove (Web Worker) → POST /authorize/verify → 200 { redirect_to } →
 *   window.location.assign → the browser lands at the RP's redirect_uri.
 *
 * This is the browser-level coverage an api test (`oidc_flow.rs`) cannot give:
 * the served-bundle wiring, the `#siwq-oidc-context` island contract, COOP/COEP
 * isolation, and the fetch-`200 {redirect_to}`-then-navigate mechanism — the
 * class of the Gap-2 (fetch/302) bug a browser-free test structurally misses.
 *
 * Run command + env: see `e2e/README.md`.
 */

/* ── dev relying party — auto-seeded by siwq-api under SIWQ_DEV ───────────────
 *
 * `SIWQ_DEV` registers this deterministic relying party on startup and serves
 * a `GET /dev-rp/callback` `200` stub, so the harness is a pure browser test
 * with no DB poking. Contract locked with api-builder.
 */
const DEV_RP = {
  clientId: 'siwq-dev-rp',
  clientName: 'SIWQ Dev RP',
  redirectUri: 'http://localhost:8787/dev-rp/callback',
} as const;

/**
 * PKCE — the RFC 7636 Appendix B known-answer challenge. #45 stops at the
 * `code` redirect (no `/token` exchange), so only a well-formed challenge is
 * needed; its verifier is `dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk`.
 */
const PKCE_CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

/* ── FIXTURE SET ─────────────────────────────────────────────────────────── */
const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '../../..');
const FIXTURES_DIR = join(REPO_ROOT, 'crates/p7s/fixtures');

const FIXTURE = {
  /** TRUSTED issuer (TestAnchorA) — on the QTSP trusted list ⇒ `code` redirect. */
  trustedP7s: join(FIXTURES_DIR, 'testanchor-a-binding.qkb.p7s'),
  /**
   * UNTRUSTED issuer (TestIssuerB) — a cryptographically VALID proof whose
   * issuer is not on the trusted list ⇒ `error=access_denied` redirect.
   */
  untrustedP7s: join(FIXTURES_DIR, 'testissuer-b-binding.qkb.p7s'),
} as const;

/** A real Longfellow prove is ~16 s; the flow adds round trips. Be generous. */
const FLOW_TIMEOUT = 150_000;

/** Build the `GET /authorize` URL for the dev RP. */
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

/**
 * Drive the construct→sign→prove flow: begin, capture the downloaded binding
 * JSON, upload the signed `.p7s`. Returns the parsed binding JSON for assertion.
 *
 * `Begin sign-in` requests a challenge, assembles + downloads the binding JSON,
 * and pauses on the signature step; the harness uploads a *pre-signed* fixture
 * `.p7s` (there is no automated QES signer) to resume into proving.
 */
async function startSignIn(
  page: Page,
  p7sPath: string,
): Promise<Record<string, unknown>> {
  const downloadP = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Begin sign-in' }).click();
  const download = await downloadP;
  const binding = JSON.parse(
    readFileSync(await download.path(), 'utf8'),
  ) as Record<string, unknown>;
  // The file input is hidden behind the dropzone — set files on it directly.
  const input = page.locator('input[type="file"]');
  await input.waitFor({ state: 'attached' });
  await input.setInputFiles(p7sPath);
  return binding;
}

/* ── tests ───────────────────────────────────────────────────────────────── */

test.describe('2a — OIDC /authorize browser flow', () => {
  /**
   * Mock-free by construction. A stray Playwright `route` mock would silently
   * fake every verdict; Playwright exposes no API to enumerate routes, so the
   * guarantee is `unrouteAll` on both the page and the context.
   */
  test.beforeEach(async ({ page }) => {
    await page.unrouteAll({ behavior: 'ignoreErrors' });
    await page.context().unrouteAll({ behavior: 'ignoreErrors' });
  });

  test('trusted issuer → /authorize → prove → code redirect to the RP', async ({
    page,
  }) => {
    await page.goto(authorizeUrl('rp-state-xyz', 'oidc-nonce-abc'));

    // The IdP served the apps/web bundle and the app read the OIDC context
    // island — "Sign in to ‹client_name›" proves the island round-tripped.
    await expect(
      page.getByRole('heading', { name: /Sign in to SIWQ Dev RP/ }),
    ).toBeVisible();

    // COOP/COEP — the `/authorize` document carries the cross-origin-isolation
    // headers, so it is `crossOriginIsolated`.
    expect(
      await page.evaluate(() => crossOriginIsolated),
      'the served /authorize document is cross-origin isolated',
    ).toBe(true);

    const verify = page.waitForResponse(
      (r) => r.url().includes('/authorize/verify'),
      { timeout: FLOW_TIMEOUT },
    );
    const binding = await startSignIn(page, FIXTURE.trustedP7s);

    // v16 binding JSON is 4-field — no `holder_seed_commit`.
    expect(Object.keys(binding).sort(), 'v16 binding JSON is 4-field').toEqual([
      'context',
      'declaration',
      'nonce',
      'timestamp',
    ]);

    const verifyRes = await verify;
    expect(
      verifyRes.status(),
      '/authorize/verify answers 200 { redirect_to } — never a 302',
    ).toBe(200);

    // The app follows the redirect via window.location.assign — the browser
    // lands at the relying party's callback with a fresh authorization code.
    await page.waitForURL(/\/dev-rp\/callback\?/, { timeout: FLOW_TIMEOUT });
    const landed = new URL(page.url());
    expect(landed.origin + landed.pathname).toBe(DEV_RP.redirectUri);
    expect(
      landed.searchParams.get('code'),
      'an authorization code is delivered',
    ).toMatch(/.+/);
    expect(
      landed.searchParams.get('state'),
      'the RP state is echoed back',
    ).toBe('rp-state-xyz');
    expect(
      landed.searchParams.get('error'),
      'no error on the happy path',
    ).toBeNull();
  });

  test('untrusted issuer → access_denied redirect to the RP', async ({
    page,
  }) => {
    await page.goto(authorizeUrl('rp-state-denied', 'oidc-nonce-2'));
    await expect(
      page.getByRole('heading', { name: /Sign in to SIWQ Dev RP/ }),
    ).toBeVisible();

    await startSignIn(page, FIXTURE.untrustedP7s);

    // A cryptographically valid proof from an untrusted issuer → the IdP
    // redirects back to the RP with `error=access_denied` (OIDC-standard),
    // carrying no `code`.
    await page.waitForURL(/\/dev-rp\/callback\?/, { timeout: FLOW_TIMEOUT });
    const landed = new URL(page.url());
    expect(landed.origin + landed.pathname).toBe(DEV_RP.redirectUri);
    expect(
      landed.searchParams.get('error'),
      'untrusted issuer → access_denied',
    ).toBe('access_denied');
    expect(
      landed.searchParams.get('state'),
      'the RP state is echoed back',
    ).toBe('rp-state-denied');
    expect(
      landed.searchParams.get('code'),
      'no code is delivered on a denied authorization',
    ).toBeNull();
  });
});
