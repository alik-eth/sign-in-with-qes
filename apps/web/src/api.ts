/**
 * Client for the IdP's `/authorize` flow.
 *
 * `apps/web` is the hosted login UI of the `@siwq/api` OpenID Connect
 * provider — it is served by the IdP itself at `GET /authorize`, so every
 * call here is same-origin and the endpoint URLs come from the OIDC context
 * island (`oidcContext.ts`), not a configured base URL.
 *
 * Flow: `POST {challenge_url}` for a QES freshness challenge → prove →
 * `POST {submit_url}` the proof. The IdP answers `200` with one of:
 *   - `{ redirect_to }` — proceed; the browser navigates to the relying party
 *     (a `code` on success, `error=access_denied` on a rejected proof).
 *   - `{ consent_required, client_name, logo_uri, ticket }` — the user's first
 *     login to this RP; the app shows the consent screen, then the decision
 *     goes to `POST /authorize/consent`.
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

/** Pull the `{ error }` message out of a failed `ApiError` JSON response. */
async function readApiError(res: Response): Promise<string> {
  const body = (await res.json().catch(() => null)) as { error?: string } | null;
  return body?.error || `request rejected (HTTP ${res.status})`;
}

/**
 * Request a fresh QES challenge from the IdP (`challenge_url` from the OIDC
 * context). Throws if the IdP is unreachable or errors.
 *
 * 3b — passing `clientId` tells the server which RP is asking; for an
 * adulthood RP, the server pins `reference_date = today (UTC, YYYYMMDD)` on
 * the challenge row and echoes it back in the response. The browser then
 * binds that exact value into the adult proof (the verifier later pins the
 * proof's blob `reference_date` against this same stash). Omitting the id
 * keeps the challenge a plain freshness one — the server's only
 * non-adulthood-aware behaviour.
 */
export async function requestChallenge(
  challengeUrl: string,
  clientId?: string,
): Promise<Challenge> {
  const init: RequestInit = clientId
    ? {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ client_id: clientId }),
      }
    : { method: 'POST' };
  const res = await fetch(challengeUrl, init);
  if (!res.ok) throw new Error(`challenge request failed (HTTP ${res.status})`);
  return (await res.json()) as Challenge;
}

/**
 * A relying-party navigation target, or an unredirectable IdP error.
 *
 * - `redirect` — the IdP resolved an RP URL to navigate to: the authorization
 *   `code` on success, `error=access_denied` on a rejected proof or a denied
 *   consent. Either way the browser navigates there and the RP takes over.
 * - `error` — an IdP-side hard failure (unknown client, bad `redirect_uri`,
 *   invalid/expired ticket); rendered inline, never sent onward.
 */
export type RedirectOrError =
  | { kind: 'redirect'; redirectTo: string }
  | { kind: 'error'; error: string };

/**
 * Outcome of `POST /authorize/verify`. Beyond {@link RedirectOrError}, a
 * first-time login to a relying party yields `consent` — the app must show the
 * consent screen and submit the decision to `/authorize/consent`.
 */
export type SubmitResult =
  | RedirectOrError
  | {
      kind: 'consent';
      /** The relying party's display name, for the consent prompt. */
      clientName: string;
      /** The relying party's logo URI, if it registered one. */
      logoUri: string | null;
      /** Single-use consent ticket to redeem at `/authorize/consent`. */
      ticket: string;
    };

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
    const d = (await res.json()) as {
      redirect_to?: string;
      consent_required?: boolean;
      client_name?: string;
      logo_uri?: string | null;
      ticket?: string;
    };
    if (d.consent_required) {
      if (!d.ticket || !d.client_name) {
        throw new Error('authorize: malformed consent response');
      }
      return {
        kind: 'consent',
        clientName: d.client_name,
        logoUri: d.logo_uri ?? null,
        ticket: d.ticket,
      };
    }
    if (!d.redirect_to) {
      throw new Error('authorize: malformed response — missing redirect_to');
    }
    return { kind: 'redirect', redirectTo: d.redirect_to };
  }
  if (res.status >= 400 && res.status < 500) {
    // An unredirectable IdP error — body is JSON `{ error }`.
    return { kind: 'error', error: await readApiError(res) };
  }
  throw new Error(`authorize: IdP error (HTTP ${res.status})`);
}

/** Derive the `/authorize/consent` URL — the sibling of the verify endpoint. */
function consentUrl(submitUrl: string): string {
  const suffix = '/verify';
  return submitUrl.endsWith(suffix)
    ? `${submitUrl.slice(0, -suffix.length)}/consent`
    : '/authorize/consent';
}

/** A first-login consent decision. */
export type ConsentDecision = 'allow' | 'deny';

/**
 * Submit a first-login consent decision to `/authorize/consent`. Both `allow`
 * and `deny` resolve to a `redirect` — the RP URL carrying a `code` or
 * `error=access_denied`; an invalid or expired ticket resolves to an `error`.
 * Throws on a transport failure or a 5xx.
 */
export async function submitConsent(
  ctx: OidcContext,
  ticket: string,
  decision: ConsentDecision,
): Promise<RedirectOrError> {
  const res = await fetch(consentUrl(ctx.submit_url), {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ ticket, decision }),
  });

  if (res.ok) {
    const d = (await res.json()) as { redirect_to?: string };
    if (!d.redirect_to) {
      throw new Error('consent: malformed response — missing redirect_to');
    }
    return { kind: 'redirect', redirectTo: d.redirect_to };
  }
  if (res.status >= 400 && res.status < 500) {
    return { kind: 'error', error: await readApiError(res) };
  }
  throw new Error(`consent: IdP error (HTTP ${res.status})`);
}
