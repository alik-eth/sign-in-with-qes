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
 * v2 additions: the island carries `client_context` (32 raw bytes, hex —
 * `SHA-256("siwq-client-v1" || client_id)`, anti-grinding gate) and
 * `committee_pubkey` (the FHE committee's threshold public key, hex).
 * Neither field is threaded into the wasm-bindgen `p7s_prove` surface (per
 * `circuits`'s v17 signature confirmation) — `client_context` is verifier-
 * side only (the IdP re-derives it at `/authorize/verify` and asserts blob
 * equality), and `committee_pubkey` is rust-core orchestration state used
 * when forwarding `tax_id_commitment` to the committee. The island parses
 * them so apps/web can surface them in UX (e.g., the committee fingerprint
 * shown in the dashboard's committee-status panel) and so the island
 * contract is schema-checked at page load.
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
   * v2 — 32 raw bytes (lowercase hex, 64 chars). The IdP-pinned anti-grinding
   * binding `SHA-256("siwq-client-v1" || client_id)`. Threaded into the v17
   * prover; the IdP re-derives it at `/authorize/verify` and rejects a proof
   * whose bound context does not match the live `client_id`.
   */
  client_context: string;
  /**
   * v2 — the FHE committee's threshold public key (BFV), as lowercase hex.
   * Used by the prover to encrypt the `tax_id_commitment` slot of the public
   * blob so only the committee — under threshold-decryption — can read it.
   * Carried alongside `client_context` and pinned for the duration of one
   * `/authorize` page load.
   */
  committee_pubkey: string;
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
      HEX_RE.test(c.client_context) &&
      typeof c.committee_pubkey === 'string' &&
      c.committee_pubkey.length > 0 &&
      HEX_RE.test(c.committee_pubkey)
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
        committee_pubkey: c.committee_pubkey.toLowerCase(),
      };
    }
  } catch {
    /* malformed island — fall through to null */
  }
  return null;
}

