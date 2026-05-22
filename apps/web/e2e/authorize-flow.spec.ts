import { test, expect, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * 2a/2b/3a browser e2e: the full OIDC `/authorize` flow — regular and privacy
 * modes, including consent.
 *
 * Drives a real browser end to end against the IdP-served `apps/web` bundle:
 *
 *   GET /authorize?client_id=… → siwq-api serves the apps/web bundle →
 *   the app reads the #siwq-oidc-context island, renders "Sign in to ‹RP›" →
 *   prove (Web Worker — v16 for regular, schema-17 for privacy) →
 *   POST /authorize/verify → [consent screen → POST /authorize/consent] →
 *   200 { redirect_to } → window.location.assign → the browser lands at the
 *   RP's redirect_uri with a `code`.
 *
 * This is the browser-level coverage an api test (`oidc_flow.rs`) cannot give:
 * the served-bundle wiring, the `#siwq-oidc-context` island contract (incl. the
 * 3a `mode` field), COOP/COEP isolation, the fetch-`200 {redirect_to}`-then-
 * navigate mechanism (the class of the Gap-2 fetch/302 bug), the 2b consent
 * screen, and the 3a privacy-mode prover branch.
 *
 * Tasks #45 (the `/authorize` flow) + #56 (consent) + #64 (privacy mode).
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
 * The privacy-mode dev RP (3a) — auto-seeded by `SIWQ_DEV` alongside the
 * regular dev RP, sharing the same `/dev-rp/callback` stub. Its `/authorize`
 * island carries `mode: "privacy"`, so apps/web runs the schema-17 prover.
 */
const DEV_RP_PRIVACY = {
  clientId: 'siwq-dev-rp-privacy',
  clientName: 'SIWQ Dev RP (Privacy)',
  redirectUri: 'http://localhost:8787/dev-rp/callback',
} as const;

/**
 * PKCE — the RFC 7636 Appendix B known-answer pair. The privacy test runs the
 * full `/token` exchange, so it needs the matching verifier alongside the
 * challenge.
 */
const PKCE_CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';
const PKCE_VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';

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

/** A dev relying party — the `{clientId, redirectUri}` an `/authorize` URL needs. */
type DevRp = { clientId: string; redirectUri: string };

/** Build the `GET /authorize` URL for `rp`. */
function authorizeUrl(rp: DevRp, state: string, nonce: string): string {
  const p = new URLSearchParams({
    client_id: rp.clientId,
    redirect_uri: rp.redirectUri,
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

/** Decode (without verifying) a JWT's payload claims. */
function decodeJwtClaims(jwt: string): Record<string, unknown> {
  const payload = jwt.split('.')[1] ?? '';
  return JSON.parse(
    Buffer.from(payload, 'base64url').toString('utf8'),
  ) as Record<string, unknown>;
}

/**
 * Drive one full privacy-mode browser login through the privacy dev RP and
 * return the authorization `code` from the RP callback.
 *
 * Privacy mode resolves no account, so consent can never be remembered — the
 * consent screen shows on *every* login; this always clicks Allow.
 */
async function runPrivacyLogin(
  page: Page,
  state: string,
  nonce: string,
): Promise<string> {
  await page.goto(authorizeUrl(DEV_RP_PRIVACY, state, nonce));
  await expect(
    page.getByRole('heading', { name: /Sign in to SIWQ Dev RP \(Privacy\)/ }),
  ).toBeVisible();

  await startSignIn(page, FIXTURE.trustedP7s);

  await expect(
    page.getByRole('heading', { name: /Allow .* to sign you in/ }),
    'privacy mode shows the consent screen on every login',
  ).toBeVisible();
  await page.getByRole('button', { name: 'Allow' }).click();

  await page.waitForURL(/\/dev-rp\/callback\?/, { timeout: FLOW_TIMEOUT });
  const landed = new URL(page.url());
  expect(landed.origin + landed.pathname).toBe(DEV_RP_PRIVACY.redirectUri);
  expect(landed.searchParams.get('state')).toBe(state);
  const code = landed.searchParams.get('code');
  expect(code, 'a privacy login delivers an authorization code').toMatch(/.+/);
  return code as string;
}

/**
 * Redeem an authorization `code` at `/token` (PKCE) for the privacy dev RP,
 * and return the decoded ID-token claims.
 */
async function tokenClaims(
  page: Page,
  code: string,
): Promise<Record<string, unknown>> {
  const res = await page.request.post('/token', {
    form: {
      grant_type: 'authorization_code',
      code,
      client_id: DEV_RP_PRIVACY.clientId,
      code_verifier: PKCE_VERIFIER,
    },
  });
  expect(res.status(), '/token redeems the authorization code').toBe(200);
  const body = (await res.json()) as { id_token?: string };
  expect(body.id_token, '/token returns an ID token').toBeTruthy();
  return decodeJwtClaims(body.id_token as string);
}

/* ── tests ───────────────────────────────────────────────────────────────── */

test.describe('OIDC /authorize browser flow', () => {
  /**
   * Mock-free by construction. A stray Playwright `route` mock would silently
   * fake every verdict; Playwright exposes no API to enumerate routes, so the
   * guarantee is `unrouteAll` on both the page and the context.
   */
  test.beforeEach(async ({ page }) => {
    await page.unrouteAll({ behavior: 'ignoreErrors' });
    await page.context().unrouteAll({ behavior: 'ignoreErrors' });
  });

  test('first login → /authorize → prove → consent → Allow → code redirect', async ({
    page,
  }) => {
    await page.goto(authorizeUrl(DEV_RP, 'rp-state-xyz', 'oidc-nonce-abc'));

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

    // The proof verifies, but this is the user's first login to this RP —
    // `/authorize/verify` answers `200 { consent_required }`, not a code.
    const verifyRes = await verify;
    expect(verifyRes.status(), '/authorize/verify answers 200').toBe(200);
    const verifyBody = (await verifyRes.json()) as {
      consent_required?: boolean;
    };
    expect(
      verifyBody.consent_required,
      'a first login to this RP requires consent',
    ).toBe(true);

    // The consent screen is shown — "Allow ‹client_name› to sign you in?".
    await expect(
      page.getByRole('heading', { name: /Allow .* to sign you in/ }),
      'the consent screen is shown on a first login',
    ).toBeVisible();

    // Allow → POST /authorize/consent → 200 { redirect_to } → navigate.
    const consent = page.waitForResponse(
      (r) => r.url().includes('/authorize/consent'),
      { timeout: FLOW_TIMEOUT },
    );
    await page.getByRole('button', { name: 'Allow' }).click();
    expect(
      (await consent).status(),
      '/authorize/consent answers 200 { redirect_to }',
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

  test('returning user → consent already recorded → straight to code', async ({
    page,
  }) => {
    // Runs after the first-login test against the same harness DB: the
    // `consents` row that test recorded means this login skips the screen.
    // (The harness is serial — `workers: 1`, `fullyParallel: false`.)
    await page.goto(authorizeUrl(DEV_RP, 'rp-state-return', 'oidc-nonce-return'));
    await expect(
      page.getByRole('heading', { name: /Sign in to SIWQ Dev RP/ }),
    ).toBeVisible();

    const verify = page.waitForResponse(
      (r) => r.url().includes('/authorize/verify'),
      { timeout: FLOW_TIMEOUT },
    );
    await startSignIn(page, FIXTURE.trustedP7s);

    // Consent is already on record — `/authorize/verify` returns the code
    // redirect directly. The app navigates immediately on that response, so
    // the body is not read here (it would race the navigation); the `200`
    // status plus the URL assertion below carry the proof.
    const verifyRes = await verify;
    expect(verifyRes.status()).toBe(200);

    // No Allow click — and no consent screen. Reaching the RP callback proves
    // the consent screen was skipped: a returning user with consent on record
    // is sent straight through. A shown consent screen would pause the flow
    // until the timeout, failing this test.
    await page.waitForURL(/\/dev-rp\/callback\?/, { timeout: FLOW_TIMEOUT });
    const landed = new URL(page.url());
    expect(landed.origin + landed.pathname).toBe(DEV_RP.redirectUri);
    expect(
      landed.searchParams.get('code'),
      'an authorization code is delivered',
    ).toMatch(/.+/);
    expect(landed.searchParams.get('state')).toBe('rp-state-return');
    expect(landed.searchParams.get('error')).toBeNull();
  });

  test('untrusted issuer → access_denied redirect to the RP', async ({
    page,
  }) => {
    await page.goto(authorizeUrl(DEV_RP, 'rp-state-denied', 'oidc-nonce-2'));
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

  test('privacy mode → personhood login → acr=eidas-qes-personhood, fresh sub per login', async ({
    page,
  }) => {
    // A privacy-mode login: apps/web reads `mode: "privacy"` from the island
    // and runs the schema-17 prover; the IdP verifies against the privacy
    // circuit, resolves no account, and mints a per-login random `sub`.

    // ── login 1 ──────────────────────────────────────────────────────────
    const code1 = await runPrivacyLogin(
      page,
      'rp-state-priv-1',
      'oidc-nonce-priv-1',
    );
    const claims1 = await tokenClaims(page, code1);
    expect(
      claims1.acr,
      'privacy mode → the ID token asserts personhood, not identity',
    ).toBe('eidas-qes-personhood');
    expect(typeof claims1.sub, 'the ID token carries a subject').toBe('string');

    // ── login 2 — a second privacy login by the same QES holder ──────────
    const code2 = await runPrivacyLogin(
      page,
      'rp-state-priv-2',
      'oidc-nonce-priv-2',
    );
    const claims2 = await tokenClaims(page, code2);
    expect(claims2.acr).toBe('eidas-qes-personhood');

    // The defining privacy property: no account, no pairwise pseudonym — each
    // login mints a fresh random `sub`, so the RP cannot link the two visits
    // or recognise a returning user.
    expect(
      claims2.sub,
      'two privacy logins by the same holder yield two different subjects',
    ).not.toBe(claims1.sub);
  });
});
