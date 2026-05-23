/**
 * OIDC request context — the authorization parameters the IdP passes to this
 * page.
 *
 * `apps/web` is the hosted login UI of the `@siwq/api` OpenID Connect
 * provider. The IdP serves it at `GET /authorize`, embedding the validated
 * authorization request as a JSON island:
 *
 *   <script id="siwq-oidc-context" type="application/json">{…}</script>
 *
 * This module reads and validates that island. With no island the page was
 * not reached through `/authorize` (e.g. opened directly) — the app then shows
 * an explainer instead of a broken sign-in.
 */

import type { VerificationMode } from './types';

/** The authorization context the `/authorize` page was served with. */
export interface OidcContext {
  /** The relying party's client id. */
  client_id: string;
  /** Human-readable RP name — shown as "Sign in to ‹client_name›". */
  client_name: string;
  /** The RP's redirect target (already validated server-side). */
  redirect_uri: string;
  /** Opaque RP `state`, echoed back on the redirect. May be absent. */
  state: string | null;
  /** OIDC `nonce`, bound into the eventual ID token. May be absent. */
  nonce: string | null;
  /** PKCE `S256` challenge. */
  code_challenge: string;
  /** PKCE method — always `"S256"`. */
  code_challenge_method: string;
  /** Endpoint to `POST` for a fresh QES freshness challenge. */
  challenge_url: string;
  /** Endpoint to `POST` the QES proof. */
  submit_url: string;
  /**
   * The relying party's verification mode (3a) — `regular` (v16 circuit) or
   * `privacy` (schema-17 circuit). Drives which prover `apps/web` runs.
   * Absent / unrecognised → `regular` (a pre-3a IdP, or the fallback page).
   */
  mode: VerificationMode;
  /**
   * 3b — the relying party's Proof-of-Adulthood gate. When `true`, the app
   * runs `p7s_inspect` first (country / UNZR fail-fast pre-check) and then
   * picks the adult prover variant. Absent / non-boolean → `false`.
   */
  require_adulthood: boolean;
  /**
   * 3b — the IdP-pinned `reference_date` (`YYYYMMDD` integer) for an
   * adulthood client; `null` for a non-adulthood client. **Informational
   * only** — the value the adult prover actually binds is the one returned
   * by `POST /auth/challenge` (which writes the same row the verifier later
   * pins against), per api-builder's #70 contract.
   */
  reference_date: number | null;
}

/** Id of the JSON island the `/authorize` page embeds. */
const ISLAND_ID = 'siwq-oidc-context';

/**
 * Read and validate the `#siwq-oidc-context` island. Returns `null` when the
 * page was not served by the IdP's `/authorize` endpoint, or the island is
 * malformed — the caller renders an explainer rather than a broken flow.
 */
export function readOidcContext(): OidcContext | null {
  const el = document.getElementById(ISLAND_ID);
  if (!el?.textContent) return null;
  try {
    const c = JSON.parse(el.textContent) as Partial<OidcContext>;
    if (
      typeof c.client_id === 'string' &&
      typeof c.client_name === 'string' &&
      typeof c.redirect_uri === 'string' &&
      typeof c.code_challenge === 'string' &&
      typeof c.challenge_url === 'string' &&
      typeof c.submit_url === 'string'
    ) {
      return {
        client_id: c.client_id,
        client_name: c.client_name,
        redirect_uri: c.redirect_uri,
        state: typeof c.state === 'string' ? c.state : null,
        nonce: typeof c.nonce === 'string' ? c.nonce : null,
        code_challenge: c.code_challenge,
        code_challenge_method:
          typeof c.code_challenge_method === 'string'
            ? c.code_challenge_method
            : 'S256',
        challenge_url: c.challenge_url,
        submit_url: c.submit_url,
        // Unrecognised / absent → `regular` (a pre-3a IdP serves no `mode`).
        mode: c.mode === 'privacy' ? 'privacy' : 'regular',
        // 3b — absent / non-boolean → `false` (a pre-3b IdP serves no field).
        require_adulthood: c.require_adulthood === true,
        // 3b — `YYYYMMDD` integer when adulthood, `null` otherwise. The
        // server serializes `Option<u32>` as JSON number or `null`.
        reference_date:
          typeof c.reference_date === 'number' ? c.reference_date : null,
      };
    }
  } catch {
    /* malformed island — fall through to null */
  }
  return null;
}
