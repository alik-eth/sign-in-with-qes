import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';

/**
 * Task #56 — 2b dashboard browser e2e: RP operator self-service onboarding.
 *
 * Drives a real browser end to end against the IdP-served `apps/dashboard`
 * bundle and a real `@siwq/api`:
 *
 *   GET /dashboard → operator sign-in screen → request a magic link →
 *   recover the dev-logged link from the siwq-api output → follow it →
 *   signed-in console → create a client (asserts `pending`) →
 *   as the admin, approve it (asserts `approved`).
 *
 * The operator signs in with an email that is also in `SIWQ_ADMIN_EMAILS`, so
 * a single browser session covers both the operator and the admin role.
 *
 * Run command + env: see `e2e/README.md`.
 */

/** siwq-api's captured output — must match `API_LOG_FILE` in playwright.config.ts. */
const LOG_FILE = '/tmp/siwq-dashboard-e2e.log';

/** The operator — its email is in `SIWQ_ADMIN_EMAILS`, so it is also an admin. */
const OPERATOR_EMAIL = 'e2e-admin@siwq.test';

/** The client this run registers. */
const CLIENT_NAME = 'E2E Relying Party';
const CLIENT_REDIRECT_URI = 'https://e2e-rp.test/callback';

/**
 * Recover the dev-logged magic-link URL for `email`.
 *
 * 2b ships only `DevLogSender`, which writes the link via `tracing::info!`
 * instead of emailing it; the harness redirects siwq-api's output to
 * `LOG_FILE`, so the test reads the link straight from there.
 */
async function waitForMagicLink(email: string): Promise<string> {
  const escaped = email.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const pattern = new RegExp(`magic link for ${escaped}: (\\S+)`);
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    let log = '';
    try {
      log = readFileSync(LOG_FILE, 'utf8');
    } catch {
      /* the log file may not exist for a beat after startup */
    }
    const match = log.match(pattern);
    if (match) return match[1];
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  throw new Error(`no magic link for ${email} found in ${LOG_FILE}`);
}

test.describe('2b — RP operator dashboard onboarding', () => {
  test('magic-link sign-in → create a client → admin approves it', async ({
    page,
  }) => {
    // ── 1. request a magic-link sign-in ──────────────────────────────────
    await page.goto('/dashboard');
    await expect(
      page.getByRole('heading', { name: 'Operator sign-in' }),
    ).toBeVisible();
    await page.getByLabel('Email address').fill(OPERATOR_EMAIL);
    await page.getByRole('button', { name: 'Send sign-in link' }).click();
    await expect(
      page.getByRole('heading', { name: 'Check your email' }),
    ).toBeVisible();

    // ── 2. recover the dev-logged link and follow it ─────────────────────
    const link = await waitForMagicLink(OPERATOR_EMAIL);
    await page.goto(link);
    // The callback set the operator-session cookie and redirected into the
    // console — the top bar now shows the signed-in operator.
    await expect(page.locator('.who')).toHaveText(OPERATOR_EMAIL);

    // ── 3. register a client ─────────────────────────────────────────────
    await page.getByLabel('Client name').fill(CLIENT_NAME);
    await page.getByLabel('Redirect URIs').fill(CLIENT_REDIRECT_URI);
    await page.getByRole('button', { name: 'Create client' }).click();
    // The create notice confirms it landed pending.
    await expect(page.locator('.created')).toBeVisible();

    // The client shows in "Your clients" with a `pending` status badge.
    const yourClients = page.locator('section.panel', {
      has: page.getByRole('heading', { name: 'Your clients' }),
    });
    const ownedCard = yourClients.locator('.client', { hasText: CLIENT_NAME });
    await expect(ownedCard).toBeVisible();
    await expect(ownedCard.locator('.badge')).toHaveText('pending');

    // ── 4. the admin queue carries the pending client ────────────────────
    // The operator's email is an admin, so the "Pending approval" panel is
    // visible and lists the just-created client across all operators.
    const pendingPanel = page.locator('section.panel', {
      has: page.getByRole('heading', { name: 'Pending approval' }),
    });
    const pendingCard = pendingPanel.locator('.client', {
      hasText: CLIENT_NAME,
    });
    await expect(pendingCard).toBeVisible();
    await expect(pendingCard.getByText(OPERATOR_EMAIL)).toBeVisible();

    // ── 5. approve it ────────────────────────────────────────────────────
    await pendingCard.getByRole('button', { name: 'Approve' }).click();

    // The client is now `approved` in "Your clients" …
    await expect(ownedCard.locator('.badge')).toHaveText('approved');
    // … and the approval queue has drained.
    await expect(
      pendingPanel.getByText('The approval queue is empty'),
    ).toBeVisible();
  });
});
