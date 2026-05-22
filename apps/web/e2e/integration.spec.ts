import { test, expect, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * Task #29 — v16 end-to-end web → api verification.
 *
 * Drives the real `apps/web` UI against a real `@siwq/api` and asserts the
 * whole product path on the v16 (passkey-free) schema:
 *
 *   challenge issuance → off-thread proof generation → POST /auth/verify →
 *   session issued → enrollment registry enforcing "1 human = 1 account" →
 *   rejection rendering → issuer trusted-list verdict.
 *
 * v16 removed `holder_seed` / the passkey entirely — the QES is the sole
 * credential. The binding JSON is 4-field, there is no client-side secret to
 * pre-seed, and `p7s_prove` is 2-arg. The two-run "1 human = 1 account" check
 * still holds — it is `enroll_nullifier`-based, unaffected by the removal.
 *
 * Run command + required SIWQ_DEV env: see `e2e/README.md`.
 */

/* ── FIXTURE SET — the single block to flip for a future schema bump ───────── */
const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '../../..');
const FIXTURES_DIR = join(REPO_ROOT, 'crates/p7s/fixtures');

const FIXTURE = {
  /** TRUSTED issuer (TestAnchorA) — on the QTSP trusted list ⇒ verify 200. */
  trustedP7s: join(FIXTURES_DIR, 'testanchor-a-binding-v12.qkb.p7s'),
  /**
   * UNTRUSTED issuer (TestIssuerB) — a cryptographically VALID proof whose
   * issuer is not on the trusted list ⇒ 403 (distinct from a 401 crypto
   * rejection).
   */
  untrustedP7s: join(FIXTURES_DIR, 'testissuer-b-binding-v14.qkb.p7s'),
} as const;
// NOTE: the `.p7s` filenames keep stale v12/v14 suffixes — the *content* is
// v16 (4-field binding JSON). The version-suffix rename is backlog #23.

/** Expected key set of the v16 binding JSON — no `holder_seed_commit`. */
const V16_BINDING_KEYS = ['context', 'declaration', 'nonce', 'timestamp'];

/** A real Longfellow prove is ~16 s; verify adds a round trip. Be generous. */
const VERIFY_TIMEOUT = 150_000;

/* ── helpers ─────────────────────────────────────────────────────────────── */

/**
 * Drive the construct→sign→prove flow: begin, capture the downloaded binding
 * JSON, then upload the signed `.p7s`.
 *
 * `Begin sign-in` requests a challenge, assembles + downloads the binding JSON,
 * and pauses on the signature step. The harness then uploads a *pre-signed*
 * fixture `.p7s` (there is no automated QES signer) to resume into proving.
 * Returns the parsed binding JSON the app emitted, for assertion.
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

test.describe('Sign in with QES — v16 web → api integration', () => {
  /**
   * Mock-free by construction. A stray Playwright `route` mock (e.g. left over
   * from interactive debugging) would silently fake every verdict — exactly
   * the failure mode that derailed an earlier debug pass. Playwright exposes
   * no API to enumerate registered routes, so the guarantee is `unrouteAll`
   * on both the page and the context; each test additionally asserts the
   * `/auth/challenge` response carries a real `chal_<hex>` id (a route mock
   * produced hand-written ids like `swap-verify-2`).
   */
  test.beforeEach(async ({ page }) => {
    await page.unrouteAll({ behavior: 'ignoreErrors' });
    await page.context().unrouteAll({ behavior: 'ignoreErrors' });
  });

  test('challenge → prove → verify → session, with 1 human = 1 account', async ({
    page,
  }) => {
    await page.goto('/');

    // ── Run 1 — first login for this person → a new account ──
    const challenge1 = page.waitForResponse(
      (r) => r.url().includes('/auth/challenge'),
      { timeout: VERIFY_TIMEOUT },
    );
    const verify1 = page.waitForResponse(
      (r) => r.url().includes('/auth/verify'),
      { timeout: VERIFY_TIMEOUT },
    );
    const binding = await startSignIn(page, FIXTURE.trustedP7s);

    // v16: the app emits a 4-field binding JSON — no `holder_seed_commit`.
    expect(
      Object.keys(binding).sort(),
      'v16 binding JSON is 4-field',
    ).toEqual(V16_BINDING_KEYS);

    const chalRes = await challenge1;
    expect(chalRes.status(), 'challenge issued').toBe(200);
    const chalBody = await chalRes.json();
    // Mock-free assertion: the real siwq-api mints `chal_<hex>` ids.
    expect(
      chalBody.challenge_id,
      'challenge from the real siwq-api, not a route mock',
    ).toMatch(/^chal_[0-9a-f]+$/);

    const res1 = await verify1;
    expect(res1.status(), '/auth/verify accepts a valid trusted proof').toBe(200);
    const body1 = await res1.json();
    expect(body1.session_token, 'session token issued').toMatch(/^sess_/);
    expect(body1.is_new_account, 'first login → new account').toBe(true);
    await expect(page.getByRole('heading')).toContainText('Welcome');
    await expect(page.getByText('Backend unreachable')).toBeHidden();

    // ── Run 2 — same person again → returning account (sybil resistance) ──
    await page.getByRole('button', { name: 'Sign in again' }).click();
    const verify2 = page.waitForResponse(
      (r) => r.url().includes('/auth/verify'),
      { timeout: VERIFY_TIMEOUT },
    );
    await startSignIn(page, FIXTURE.trustedP7s);

    const res2 = await verify2;
    expect(res2.status()).toBe(200);
    const body2 = await res2.json();
    // "1 human = 1 account": same person ⇒ same `enroll_nullifier` ⇒ the SAME
    // account, NOT flagged new. v16 keeps `enroll_nullifier`, so the invariant
    // is unchanged by the passkey removal.
    expect(
      body2.enroll_nullifier,
      'same person → same enrollment nullifier',
    ).toBe(body1.enroll_nullifier);
    expect(body2.account_id, 'same person → same account').toBe(
      body1.account_id,
    );
    expect(body2.is_new_account, 'second login → NOT a new account').toBe(
      false,
    );
    await expect(page.getByRole('heading')).toContainText('Welcome back');
  });

  test('untrusted issuer → proof rejected and rendered', async ({ page }) => {
    await page.goto('/');

    const verify = page.waitForResponse(
      (r) => r.url().includes('/auth/verify'),
      { timeout: VERIFY_TIMEOUT },
    );
    await startSignIn(page, FIXTURE.untrustedP7s);

    const res = await verify;
    // 403 = proof cryptographically valid, but the issuer is not on the
    // QTSP trusted list (distinct from 401 = crypto-invalid).
    expect(res.status(), 'untrusted issuer → 403 not-trusted verdict').toBe(403);
    // The rejection must be rendered to the user, not swallowed.
    await expect(page.getByRole('heading')).toContainText('Issuer not trusted');
  });
});
