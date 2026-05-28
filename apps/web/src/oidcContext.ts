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
 *
 * v2 additions: the island carries `client_context` — the IdP-pinned 32-byte
 * `SHA-256("siwq-client-v1" || client_id)` anti-grinding gate, as lowercase
 * hex. The IdP also routes the same value as the `context` field of
 * `/auth/challenge`, so the binding-JSON the holder QES-signs carries it
 * verbatim; the wasm prover takes `challenge.context` as its `challenge`
 * argument and the IdP recomputes the expected `context_hash` at
 * `/authorize/verify`. apps/web parses `client_context` from the island
 * purely for schema-checking + future UX (e.g., a per-RP identifier shown
 * in the consent screen). The committee's threshold public key is *not* in
 * the island — it's rust-core ↔ committee orchestration state and never
 * touches the browser per the v2 spec.
 *
 * v2 removals: the 3a `mode` field and the 3b `require_adulthood` /
 * `reference_date` fields (those code paths are deleted in v2).
 */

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
   * v2 — the IdP-pinned anti-grinding binding
   * `SHA-256("siwq-client-v1" || client_id)` as lowercase hex (64 chars).
   * The same value is served as the `/auth/challenge.context` string and
   * carried into the binding-JSON the holder QES-signs; the prover feeds it
   * to `p7s_prove` as the `challenge` argument and the IdP re-derives it at
   * `/authorize/verify` to reject a proof whose bound context does not match
   * the live `client_id`.
   */
  client_context: string;
}

/** Id of the JSON island the `/authorize` page embeds. */
const ISLAND_ID = 'siwq-oidc-context';

/** Lowercase hex regex — even length, hex digits only. */
const HEX_RE = /^[0-9a-f]+$/i;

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
      typeof c.submit_url === 'string' &&
      typeof c.client_context === 'string' &&
      c.client_context.length === 64 &&
      HEX_RE.test(c.client_context)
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
        client_context: c.client_context.toLowerCase(),
      };
    }
  } catch {
    /* malformed island — fall through to null */
  }
  return null;
}

