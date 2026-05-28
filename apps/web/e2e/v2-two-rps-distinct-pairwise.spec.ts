import { test, expect, type Page } from '@playwright/test';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * v2 Task 6 — the cross-RP unlinkability + uniqueness assertion.
 *
 * Drives one human (one `.p7s` fixture) through `/authorize` at *two
 * different* relying parties registered in the IdP test DB. Asserts:
 *
 *   1. The two `/token` `sub` values differ — the FHE committee re-blinded a
 *      distinct `pairwise_sub` per (account_id, client_id) pair.
 *   2. The two `pairwise` rows share the same underlying `account_id` — the
 *      committee FHE-recognized the duplicate `tax_id_commitment` and routed
 *      both pairwise rows to one account.
 *
 * This is the v2-specific property that 5a's per-RP nullifier approach
 * could not give without exposing a per-RP linkable identifier. The
 * `account_id` introspection is via a debug endpoint owned by rust-core
 * (path TBD — coordinate via Task 6 of the rust-core stream).
 *
 * GATING (will fail until all of these land):
 *   - `circuits` Tasks 1-6: v17 wasm + v17 KAT fixtures.
 *   - `rust-core` Tasks 1-9 + the `account_id` introspection endpoint.
 *   - `fhe-ops` Tasks 1-5: committee deployed; committee_pubkey served in the
 *     `#siwq-oidc-context` island.
 *   - `integrate`: a second SIWQ_DEV-seeded dev RP wired alongside
 *     `siwq-dev-rp`.
 *
 * Iterates until green; flagged `test.fixme()` for the components that are
 * still in flight.
 */

/* ── two dev relying parties — coordinate seeding with `integrate` ───────── */

const DEV_RP_A = {
  clientId: 'siwq-dev-rp',
  clientName: 'SIWQ Dev RP',
  redirectUri: 'http://localhost:8787/dev-rp/callback',
} as const;

/**
 * Second dev RP for the cross-RP test. Coordinated with `integrate` to be
 * auto-seeded by `SIWQ_DEV` alongside `siwq-dev-rp`, sharing the same
 * `/dev-rp/callback` stub.
 *
 * TODO(integrate): confirm the seeded `client_id` for the secondary RP.
 */
const DEV_RP_B = {
  clientId: 'siwq-dev-rp-b',
  clientName: 'SIWQ Dev RP B',
  redirectUri: 'http://localhost:8787/dev-rp/callback',
} as const;

const PKCE_CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';
const PKCE_VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '../../..');
const FIXTURES_DIR = join(REPO_ROOT, 'crates/p7s/fixtures');
const TRUSTED_P7S = join(FIXTURES_DIR, 'testanchor-a-binding.qkb.p7s');

const FLOW_TIMEOUT = 150_000;

type DevRp = { clientId: string; redirectUri: string };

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

async function startSignIn(page: Page, p7sPath: string): Promise<void> {
  const downloadP = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Begin sign-in' }).click();
  await downloadP;
  const input = page.locator('input[type="file"]');
  await input.waitFor({ state: 'attached' });
  await input.setInputFiles(p7sPath);
}

function decodeJwtClaims(jwt: string): Record<string, unknown> {
  const payload = jwt.split('.')[1] ?? '';
  return JSON.parse(
    Buffer.from(payload, 'base64url').toString('utf8'),
  ) as Record<string, unknown>;
}

/** Drive a full login at `rp` and return the decoded ID-token claims. */
async function loginAndGetClaims(
  page: Page,
  rp: { clientId: string; clientName: string; redirectUri: string },
  state: string,
  nonce: string,
): Promise<Record<string, unknown>> {
  await page.goto(authorizeUrl(rp, state, nonce));
  await expect(
    page.getByRole('heading', { name: new RegExp(`Sign in to ${rp.clientName}`) }),
  ).toBeVisible();

  await startSignIn(page, TRUSTED_P7S);

  // First login → consent screen → Allow.
  await expect(
    page.getByRole('heading', { name: /Allow .* to sign you in/ }),
  ).toBeVisible({ timeout: FLOW_TIMEOUT });
  await page.getByRole('button', { name: 'Allow' }).click();

  await page.waitForURL(/\/dev-rp\/callback\?/, { timeout: FLOW_TIMEOUT });
  const landed = new URL(page.url());
  const code = landed.searchParams.get('code');
  expect(code, 'login delivers an authorization code').toMatch(/.+/);

  const res = await page.request.post('/token', {
    form: {
      grant_type: 'authorization_code',
      code: code as string,
      client_id: rp.clientId,
      code_verifier: PKCE_VERIFIER,
    },
  });
  expect(res.status()).toBe(200);
  const body = (await res.json()) as { id_token?: string };
  expect(body.id_token).toBeTruthy();
  return decodeJwtClaims(body.id_token as string);
}

test.describe('v2 — cross-RP unlinkability + uniqueness', () => {
  // Gated until the full stack lands; flip to `test()` when ready.
  test.fixme(
    'same human at two RPs → distinct pairwise_sub, same underlying account_id',
    async ({ page }) => {
      // Login 1 — RP A.
      const claimsA = await loginAndGetClaims(
        page,
        DEV_RP_A,
        'rp-a-state',
        'rp-a-nonce',
      );
      expect(claimsA.acr).toBe('eidas-qes');
      expect(claimsA.amr).toEqual(['qes', 'zkp', 'fhe']);
      const subA = claimsA.sub as string;
      expect(typeof subA, 'RP-A login carries a pairwise_sub').toBe('string');

      // Login 2 — RP B, same `.p7s` (same human).
      const claimsB = await loginAndGetClaims(
        page,
        DEV_RP_B,
        'rp-b-state',
        'rp-b-nonce',
      );
      const subB = claimsB.sub as string;

      // Property 1: distinct pairwise_sub per RP.
      expect(
        subB,
        'same human at two different RPs → two distinct pairwise_sub values',
      ).not.toBe(subA);

      // Property 2: same underlying account_id, per the committee's FHE
      // uniqueness recognition. Introspection via the rust-core admin
      // lookup endpoint (confirmed live; returns `{ account_id: <hex> }`).
      const lookupUrl = (clientId: string, pairwiseSub: string): string => {
        const p = new URLSearchParams({
          client_id: clientId,
          pairwise_sub: pairwiseSub,
        });
        return `/dashboard/api/admin/accounts/lookup-by-pairwise?${p.toString()}`;
      };

      const introspect = await page.request.get(lookupUrl(DEV_RP_A.clientId, subA));
      expect(introspect.status()).toBe(200);
      const a = (await introspect.json()) as { account_id?: string };

      const introspect2 = await page.request.get(lookupUrl(DEV_RP_B.clientId, subB));
      expect(introspect2.status()).toBe(200);
      const b = (await introspect2.json()) as { account_id?: string };

      expect(
        a.account_id,
        'committee FHE-recognizes the same underlying account across RPs',
      ).toBe(b.account_id);
      expect(a.account_id, 'account_id is set').toMatch(/^[0-9a-f]+$/);
    },
  );
});
