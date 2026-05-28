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
 * v2 additions:
 *
 * - `client_context` — the IdP-pinned 32-byte
 *   `SHA-256("siwq-client-v1" || client_id)` anti-grinding gate, as lowercase
 *   hex. The IdP also routes the same value as the `context` field of
 *   `/auth/challenge`, so the binding-JSON the holder QES-signs carries it
 *   verbatim; the wasm prover takes `challenge.context` as its `challenge`
 *   argument and the IdP recomputes the expected `context_hash` at
 *   `/authorize/verify`.
 *
 * - `committee_pubkey` — the FHE (BFV) committee's threshold public key, as
 *   lowercase hex. Per the CRISP-canonical encryption-boundary amendment
 *   (spec commit 92e0a99), the BFV encryption of `tax_id_commitment` moves
 *   *browser-side*: apps/web runs `H_to_curve(tax_id) → plaintext_slot`,
 *   `bfv_encrypt(committee_pubkey, plaintext_slot) → tax_id_ciphertext`,
 *   then feeds `SHA-256(tax_id_ciphertext)` as a public input to the v17
 *   prover. The pubkey is therefore consumed browser-side; the field is
 *   parsed-but-not-yet-required (rust-core re-emits the field as part of the
 *   CRISP-canonical wiring; until then the optional shape lets apps/web
 *   continue to parse the legacy v2 island).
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
  /**
   * v2 (CRISP-canonical) — the FHE (BFV) committee's threshold public key,
   * lowercase hex. Consumed browser-side: apps/web BFV-encrypts the
   * `tax_id` plaintext slot under this key before threading the ciphertext
   * digest into the Longfellow prover. `null` while rust-core re-emits the
   * field (the CRISP-canonical amendment moved the encryption boundary;
   * the field is presence-tolerant until the IdP side ships).
   */
  committee_pubkey: string | null;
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
      // `committee_pubkey` is presence-tolerant: a string of hex digits when
      // the IdP routes the CRISP-canonical browser-side BFV encryption,
      // `null` when the field is absent (legacy v2 island shape).
      const committeePubkey =
        typeof c.committee_pubkey === 'string' &&
        c.committee_pubkey.length > 0 &&
        HEX_RE.test(c.committee_pubkey)
          ? c.committee_pubkey.toLowerCase()
          : null;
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
        committee_pubkey: committeePubkey,
      };
    }
  } catch {
    /* malformed island — fall through to null */
  }
  return null;
}

