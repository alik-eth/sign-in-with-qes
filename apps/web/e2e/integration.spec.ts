import { test, expect, type Page } from '@playwright/test';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * Task #8 — end-to-end web → api integration test.
 *
 * Drives the real `apps/web` UI against a real `@siwq/api` and asserts the
 * whole product path:
 *
 *   challenge issuance → off-thread proof generation → POST /auth/verify →
 *   session issued → enrollment registry enforcing "1 human = 1 account" →
 *   rejection rendering → issuer trusted-list verdict.
 *
 * STAGED — the harness is complete and self-contained; it goes green once the
 * combined-v15 trio lands. Open gates:
 *   - #16 v15 Rust host (declaration swap + schema 15)
 *   - #17 v15 apps/api pk-removal ripple
 *   - #19 v15 joint smoke + fixture regeneration — the FIXTURE block below
 *
 * #9 (binding-JSON construction) is code-complete — the v15 declaration is
 * wired and pinned. #18 (register_or_login dedup) is closed as not-a-bug; the
 * run-2 case below is the positive re-confirmation that the dedup symptom is
 * genuinely absent — it must run on a CONSISTENT v15 tree, never mid-migration.
 *
 * To move v14 → combined v15: update the FIXTURE block — nothing else.
 * Run command + required SIWQ_DEV env: see `e2e/README.md`.
 */

/* ── FIXTURE SET — the single block to flip for combined v15 ──────────────────
 *
 * Everything version-specific lives here. Combined v15 (#19 regenerates the
 * fixtures) changes only these values — no test-body edits.
 */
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
  /**
   * The 32-byte `holder_seed` the fixtures' `holder_seed_commit` was built
   * from — `gen_v12_fixture.rs` pins `HOLDER_SEED = [0x42; 32]`. The harness
   * forces the IndexedDB holder-seed provider and pre-seeds exactly this, so
   * it deterministically reaches `p7s_prove` (a wrong value fails proving
   * with `HolderSeedMismatch`). Both fixtures share the pinned constant.
   */
  holderSeedHex: '42'.repeat(32),
} as const;

/* ── apps/web holder-seed store coordinates (keep in sync w/ holderSeed.ts) ── */
const SEED_DB = 'siwq-web';
const SEED_STORE = 'holder';
const SEED_KEY = 'holder_seed';

/**
 * App URL. `?holderSeed=indexeddb` forces the IndexedDB holder-seed provider
 * (`src/holderSeed.ts` → `selectHolderSeedProvider`), so the pre-seeded
 * fixture seed — not whatever a passkey authenticator happens to derive —
 * deterministically reaches `p7s_prove`.
 */
const FIXTURE_URL = '/?holderSeed=indexeddb';

/** A real Longfellow prove is ~16 s; verify adds a round trip. Be generous. */
const VERIFY_TIMEOUT = 150_000;

/* ── helpers ─────────────────────────────────────────────────────────────── */

/**
 * Pre-seed IndexedDB with a known `holder_seed`.
 *
 * The harness loads the app with `?holderSeed=indexeddb`, which forces the
 * `IndexedDbHolderSeedProvider` directly (bypassing the passkey route) — so
 * `getOrCreate()` deterministically returns this pre-seeded value. It must
 * equal the seed the fixture's `holder_seed_commit` was built from, or proving
 * fails with `HolderSeedMismatch`.
 */
async function presetHolderSeed(page: Page, seedHex: string): Promise<void> {
  await page.evaluate(
    ({ db, store, key, hex }) =>
      new Promise<void>((resolve, reject) => {
        const bytes = new Uint8Array(
          (hex.match(/.{2}/g) ?? []).map((h) => parseInt(h, 16)),
        );
        const open = indexedDB.open(db, 1);
        open.onupgradeneeded = () => {
          const d = open.result;
          if (!d.objectStoreNames.contains(store)) d.createObjectStore(store);
        };
        open.onsuccess = () => {
          const d = open.result;
          const tx = d.transaction(store, 'readwrite');
          tx.objectStore(store).put(bytes, key);
          tx.oncomplete = () => {
            d.close();
            resolve();
          };
          tx.onerror = () => {
            d.close();
            reject(tx.error);
          };
        };
        open.onerror = () => reject(open.error);
      }),
    { db: SEED_DB, store: SEED_STORE, key: SEED_KEY, hex: seedHex },
  );
}

/**
 * Drive the construct→sign→prove flow: begin, then upload the signed `.p7s`.
 *
 * `Begin sign-in` requests a challenge, assembles + downloads the binding JSON,
 * and pauses on the signature step. The harness then uploads a *pre-signed*
 * fixture `.p7s` (there is no automated QES signer) to resume into proving.
 */
async function startSignIn(page: Page, p7sPath: string): Promise<void> {
  await page.getByRole('button', { name: 'Begin sign-in' }).click();
  // The file input is hidden behind the dropzone — set files on it directly.
  const input = page.locator('input[type="file"]');
  await input.waitFor({ state: 'attached' });
  await input.setInputFiles(p7sPath);
}

/* ── tests ───────────────────────────────────────────────────────────────── */

test.describe('Sign in with QES — web → api integration', () => {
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
    await page.goto(FIXTURE_URL);
    await presetHolderSeed(page, FIXTURE.holderSeedHex);

    // ── Run 1 — first login for this person → a new account ──
    const challenge1 = page.waitForResponse(
      (r) => r.url().includes('/auth/challenge'),
      { timeout: VERIFY_TIMEOUT },
    );
    const verify1 = page.waitForResponse(
      (r) => r.url().includes('/auth/verify'),
      { timeout: VERIFY_TIMEOUT },
    );
    await startSignIn(page, FIXTURE.trustedP7s);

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
    // "1 human = 1 account": same person ⇒ same enrollment nullifier ⇒ the
    // SAME account, and NOT flagged new. #18 verified register_or_login is
    // correct — this is the positive re-confirmation the symptom is absent.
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
    await page.goto(FIXTURE_URL);
    await presetHolderSeed(page, FIXTURE.holderSeedHex);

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
