/**
 * Client for the IdP's `/authorize` flow.
 *
 * `apps/web` is the hosted login UI of the `@siwq/api` OpenID Connect
 * provider — it is served by the IdP itself at `GET /authorize`, so every
 * call here is same-origin and the endpoint URLs come from the OIDC context
 * island (`oidcContext.ts`), not a configured base URL.
 *
 * Flow: `POST {challenge_url}` for a QES freshness challenge → prove →
 * `POST {submit_url}` the proof. On success the IdP answers
 * `200 { redirect_to }`; the caller navigates the browser there — the RP's
 * `redirect_uri` carrying the authorization `code` (or `error`).
 */
import type { Challenge, ProveResult } from './types';
import type { OidcContext } from './oidcContext';

/** Base64-encode bytes for JSON transport. */
function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

/**
 * Request a fresh QES challenge from the IdP (`challenge_url` from the OIDC
 * context). Throws if the IdP is unreachable or errors.
 */
export async function requestChallenge(
  challengeUrl: string,
): Promise<Challenge> {
  const res = await fetch(challengeUrl, { method: 'POST' });
  if (!res.ok) throw new Error(`challenge request failed (HTTP ${res.status})`);
  return (await res.json()) as Challenge;
}

/**
 * Outcome of submitting the proof to `/authorize/verify`.
 *
 * - `ok: true` — the IdP resolved a redirect back to the relying party.
 *   `redirectTo` carries either the authorization `code` (proof accepted) or
 *   `error=access_denied` (proof rejected / issuer untrusted); either way the
 *   browser navigates there and the RP takes over.
 * - `ok: false` — an unredirectable IdP-side error (unknown client, bad
 *   `redirect_uri`); rendered inline, never sent onward.
 */
export type SubmitResult =
  | { ok: true; redirectTo: string }
  | { ok: false; error: string };

/**
 * Submit the QES proof to the IdP's `/authorize/verify` (`submit_url` from the
 * OIDC context), echoing the authorization-request fields. Throws on a
 * transport failure or a 5xx (backend fault).
 */
export async function submitProof(
  ctx: OidcContext,
  challengeId: string,
  prove: ProveResult,
): Promise<SubmitResult> {
  const body = {
    client_id: ctx.client_id,
    redirect_uri: ctx.redirect_uri,
    state: ctx.state,
    nonce: ctx.nonce,
    code_challenge: ctx.code_challenge,
    challenge_id: challengeId,
    proof: toBase64(prove.proof),
    public_blob: toBase64(prove.publicBlob),
  };
  const res = await fetch(ctx.submit_url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });

  if (res.ok) {
    const d = (await res.json()) as { redirect_to?: string };
    if (!d.redirect_to) {
      throw new Error('authorize: malformed response — missing redirect_to');
    }
    return { ok: true, redirectTo: d.redirect_to };
  }
  if (res.status >= 400 && res.status < 500) {
    // An unredirectable IdP error — body is JSON `{ error }`.
    const errBody = (await res.json().catch(() => null)) as {
      error?: string;
    } | null;
    return {
      ok: false,
      error: errBody?.error || `request rejected (HTTP ${res.status})`,
    };
  }
  throw new Error(`authorize: IdP error (HTTP ${res.status})`);
}
