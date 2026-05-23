import { test, expect, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * 2a/2b/3a/3b browser e2e: the full OIDC `/authorize` flow — regular, privacy,
 * and privacy + Proof-of-Adulthood modes, including consent.
 *
 * Drives a real browser end to end against the IdP-served `apps/web` bundle:
 *
 *   GET /authorize?client_id=… → siwq-api serves the apps/web bundle →
 *   the app reads the #siwq-oidc-context island, renders "Sign in to ‹RP›" →
 *   [3b: GET /auth/challenge pins `reference_date`; apps/web runs the
 *    fail-fast `p7s_inspect` country/UNZR pre-check] →
 *   prove (Web Worker — v16 / v17 / v18 / v19 by (mode, require_adulthood)) →
 *   POST /authorize/verify → [consent screen → POST /authorize/consent] →
 *   200 { redirect_to } → window.location.assign → the browser lands at the
 *   RP's redirect_uri with a `code`.
 *
 * This is the browser-level coverage an api test (`oidc_flow.rs` /
 * `adulthood_flow.rs`) cannot give: the served-bundle wiring, the
 * `#siwq-oidc-context` island contract (incl. the 3a `mode` field + the 3b
 * `require_adulthood` / `reference_date` fields), COOP/COEP isolation, the
 * fetch-`200 {redirect_to}`-then-navigate mechanism (the class of the Gap-2
 * fetch/302 bug), the 2b consent screen, the 3a privacy-mode prover branch,
 * the 3b 4-way prover dispatch, and the 3b `/token` `age_over_18` claim.
 *
 * Tasks #45 (the `/authorize` flow) + #56 (consent) + #64 (privacy mode)
 * + #73 (Proof of Adulthood). Run command + env: see `e2e/README.md`.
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
 * The privacy + Proof-of-Adulthood dev RP (3b) — auto-seeded by `SIWQ_DEV`
 * alongside the other two dev RPs, sharing the same `/dev-rp/callback` stub.
 * Its `/authorize` island carries `mode: "privacy"` and
 * `require_adulthood: true`; `/auth/challenge` echoes a pinned
 * `reference_date`; apps/web runs the schema-19 prover. The ID token from
 * `/token` carries both `acr = eidas-qes-personhood` *and* `age_over_18: true`
 * — the joint 3a+3b assertion.
 */
const DEV_RP_ADULT = {
  clientId: 'siwq-dev-rp-adult',
  clientName: 'SIWQ Dev RP (Privacy + Adult)',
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
  /**
   * 3b — UA QES with a UNZR-carrying ETSI natural-person cert; DOB
   * `19900115` (well over 18 vs. any current `reference_date`). Drives a
   * verifying v19 (privacy + adult) proof.
   */
  adultP7s: join(FIXTURES_DIR, 'testanchor-unzr-adult.qkb.p7s'),
  /**
   * 3b — same shape as `adultP7s` but with a DOB ~10 years before today.
   * The in-circuit `dob_int + 180000 <= reference_date` check fails ⇒ no
   * verifying proof; the user is blocked from a `code` redirect.
   */
  minorP7s: join(FIXTURES_DIR, 'testanchor-unzr-minor.qkb.p7s'),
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

/** A privacy-mode (or privacy+adult) dev RP — extends `DevRp` with display name. */
type PersonhoodRp = DevRp & { clientName: string };

/** Escape a string for use in a `RegExp` literal (matched against the heading text). */
function escRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Drive one full personhood-mode browser login (privacy or privacy + adult)
 * and return the authorization `code` from the RP callback.
 *
 * Privacy mode resolves no account, so consent can never be remembered — the
 * consent screen shows on *every* login; this always clicks Allow. For the
 * privacy+adult RP the apps/web flow additionally runs the `p7s_inspect`
 * country/UNZR fail-fast pre-check and the v19 prover; this helper is
 * agnostic — the IdP routes by the RP's `require_adulthood`.
 */
async function runPersonhoodLogin(
  page: Page,
  rp: PersonhoodRp,
  p7sPath: string,
  state: string,
  nonce: string,
): Promise<string> {
  await page.goto(authorizeUrl(rp, state, nonce));
  await expect(
    page.getByRole('heading', {
      name: new RegExp(`Sign in to ${escRe(rp.clientName)}`),
    }),
  ).toBeVisible();

  await startSignIn(page, p7sPath);

  await expect(
    page.getByRole('heading', { name: /Allow .* to sign you in/ }),
    'privacy mode shows the consent screen on every login',
  ).toBeVisible();
  await page.getByRole('button', { name: 'Allow' }).click();

  await page.waitForURL(/\/dev-rp\/callback\?/, { timeout: FLOW_TIMEOUT });
  const landed = new URL(page.url());
  expect(landed.origin + landed.pathname).toBe(rp.redirectUri);
  expect(landed.searchParams.get('state')).toBe(state);
  const code = landed.searchParams.get('code');
  expect(code, 'a personhood login delivers an authorization code').toMatch(
    /.+/,
  );
  return code as string;
}

/**
 * Redeem an authorization `code` at `/token` (PKCE) for the named dev RP and
 * return the decoded ID-token claims.
 */
async function tokenClaims(
  page: Page,
  rp: DevRp,
  code: string,
): Promise<Record<string, unknown>> {
  const res = await page.request.post('/token', {
    form: {
      grant_type: 'authorization_code',
      code,
      client_id: rp.clientId,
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
    const code1 = await runPersonhoodLogin(
      page,
      DEV_RP_PRIVACY,
      FIXTURE.trustedP7s,
      'rp-state-priv-1',
      'oidc-nonce-priv-1',
    );
    const claims1 = await tokenClaims(page, DEV_RP_PRIVACY, code1);
    expect(
      claims1.acr,
      'privacy mode → the ID token asserts personhood, not identity',
    ).toBe('eidas-qes-personhood');
    expect(typeof claims1.sub, 'the ID token carries a subject').toBe('string');
    expect(
      claims1.age_over_18,
      'a non-adulthood RP must not emit age_over_18',
    ).toBeUndefined();

    // ── login 2 — a second privacy login by the same QES holder ──────────
    const code2 = await runPersonhoodLogin(
      page,
      DEV_RP_PRIVACY,
      FIXTURE.trustedP7s,
      'rp-state-priv-2',
      'oidc-nonce-priv-2',
    );
    const claims2 = await tokenClaims(page, DEV_RP_PRIVACY, code2);
    expect(claims2.acr).toBe('eidas-qes-personhood');

    // The defining privacy property: no account, no pairwise pseudonym — each
    // login mints a fresh random `sub`, so the RP cannot link the two visits
    // or recognise a returning user.
    expect(
      claims2.sub,
      'two privacy logins by the same holder yield two different subjects',
    ).not.toBe(claims1.sub);
  });

  test('adulthood mode → adult UA fixture → age_over_18: true', async ({
    page,
  }) => {
    // A privacy + Proof-of-Adulthood login: apps/web reads `mode: "privacy"`
    // + `require_adulthood: true` from the island; `/auth/challenge` pins a
    // `reference_date`; the `p7s_inspect` fail-fast pre-check passes
    // (country = UA, has_unzr = true); the worker runs the v19 prover; the
    // IdP verifies the schema-19 blob and emits an ID token with
    // `acr = eidas-qes-personhood` *and* `age_over_18 = true`.
    const code = await runPersonhoodLogin(
      page,
      DEV_RP_ADULT,
      FIXTURE.adultP7s,
      'rp-state-adult',
      'oidc-nonce-adult',
    );
    const claims = await tokenClaims(page, DEV_RP_ADULT, code);

    expect(
      claims.acr,
      'adulthood + privacy keeps the personhood ACR',
    ).toBe('eidas-qes-personhood');
    expect(
      claims.age_over_18,
      '3b adulthood RP → the ID token carries age_over_18: true',
    ).toBe(true);
    // Privacy property preserved across the adulthood gate — fresh `sub`,
    // no account.
    expect(typeof claims.sub, 'the ID token carries a subject').toBe('string');
  });

  test('adulthood mode → under-18 UA fixture → no code redirect', async ({
    page,
  }) => {
    // The fail-fast pre-check passes for this fixture (country = UA, the
    // cert carries a UNZR), so the prover runs. The in-circuit age test
    // (`dob_int + 180000 <= reference_date`) fails, so no verifying proof
    // can be produced — surfacing as either a worker error (the catch-unwind
    // path) or an `/authorize/verify` rejection that redirects with
    // `error=access_denied`. Both are acceptable; what matters is that no
    // `code` is delivered for an under-18 holder.
    await page.goto(authorizeUrl(DEV_RP_ADULT, 'rp-state-minor', 'oidc-nonce-minor'));
    await expect(
      page.getByRole('heading', {
        name: new RegExp(`Sign in to ${escRe(DEV_RP_ADULT.clientName)}`),
      }),
    ).toBeVisible();

    await startSignIn(page, FIXTURE.minorP7s);

    // Wait for whichever rejection shape surfaces first.
    const outcome = await Promise.race([
      page
        .getByRole('heading', { name: /Something went wrong/ })
        .waitFor({ timeout: FLOW_TIMEOUT })
        .then((): 'app-error' => 'app-error'),
      page
        .waitForURL(/\/dev-rp\/callback\?/, { timeout: FLOW_TIMEOUT })
        .then((): 'callback' => 'callback'),
    ]);

    if (outcome === 'callback') {
      // The RP-redirect shape: must be `error=access_denied`, never a code.
      const landed = new URL(page.url());
      expect(landed.origin + landed.pathname).toBe(DEV_RP_ADULT.redirectUri);
      expect(
        landed.searchParams.get('code'),
        'no code for an under-18 holder',
      ).toBeNull();
      expect(
        landed.searchParams.get('error'),
        'an under-18 holder yields access_denied',
      ).toBe('access_denied');
    } else {
      // The worker-error shape: the in-app error panel is shown and the page
      // has not navigated to the RP callback.
      expect(
        page.url(),
        'no code redirect for an under-18 holder (in-app error shape)',
      ).not.toContain('/dev-rp/callback');
    }
  });
});
