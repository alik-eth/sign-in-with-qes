/**
 * Client for `@siwq/api` — the Sign in with QES verification backend.
 *
 * Contract (finalized by api-builder, Task #4):
 *   POST /auth/challenge → { challenge_id, nonce, context, expires_at }
 *   POST /auth/verify    { challenge_id, proof, public_blob } → session body
 *
 * `proof` and `public_blob` are base64 strings. The server verifies the raw
 * `public_blob`; the client does not post a structured public-inputs object.
 *
 * `/auth/verify` returns 2xx with the session body on success; a 4xx with a
 * JSON `{ error }` body is a verification verdict (rejected / stale / reused
 * challenge); 5xx is a backend fault.
 */
import type { Challenge, ProveResult } from './types';

/** Base URL of `@siwq/api`. Override with the `VITE_API_BASE` env var. */
const API_BASE = import.meta.env.VITE_API_BASE ?? 'http://localhost:8787';

/** `POST /auth/verify` request body. */
export interface VerifyRequest {
  /** The `challenge_id` from the issuing `/auth/challenge` response. */
  challenge_id: string;
  /** Base64-encoded Longfellow proof bytes. */
  proof: string;
  /** Base64-encoded raw public blob the server verifies against. */
  public_blob: string;
}

/** Successful `/auth/verify` — the session body. */
export interface Session {
  /** Opaque bearer token (`sess_<hex>`) — send as `Authorization: Bearer`. */
  sessionToken: string;
  /** Account id (`acct_<hex>`). */
  accountId: string;
  /** True on first-ever login for this person; false on a returning login. */
  isNewAccount: boolean;
  /** Session expiry, unix seconds. */
  expiresAt: number;
  /** Pseudonymous enrollment nullifier, hex — informational. */
  enrollNullifier: string;
}

/**
 * Outcome of a verify call (transport failures throw instead).
 *
 * On failure, `status` is the HTTP status: `401` proof cryptographically
 * rejected · `403` proof valid but issuer not trusted · `400` malformed /
 * stale-challenge, etc.
 */
export type VerifyResult =
  | ({ ok: true } & Session)
  | { ok: false; status: number; reason: string };

/** Base64-encode bytes for JSON transport. */
function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

/**
 * Request a fresh authentication challenge. Throws if the API is unreachable;
 * callers fall back to a locally generated challenge so the client flow still
 * runs without the backend up.
 */
export async function requestChallenge(): Promise<Challenge> {
  const res = await fetch(`${API_BASE}/auth/challenge`, { method: 'POST' });
  if (!res.ok) throw new Error(`challenge: API ${res.status}`);
  return (await res.json()) as Challenge;
}

/**
 * POST a freshly produced proof + public blob to `@siwq/api`.
 *
 * - 2xx → `{ ok: true, session }`.
 * - 4xx → `{ ok: false, reason }` — a verification verdict, not an error.
 * - network failure / 5xx → throws (caller treats as backend-unavailable).
 */
export async function postProof(
  challengeId: string,
  result: ProveResult,
): Promise<VerifyResult> {
  const body: VerifyRequest = {
    challenge_id: challengeId,
    proof: toBase64(result.proof),
    public_blob: toBase64(result.publicBlob),
  };
  const res = await fetch(`${API_BASE}/auth/verify`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });

  if (res.ok) {
    const d = (await res.json()) as {
      session_token: string;
      account_id: string;
      is_new_account: boolean;
      expires_at: number;
      enroll_nullifier: string;
    };
    return {
      ok: true,
      sessionToken: d.session_token,
      accountId: d.account_id,
      isNewAccount: d.is_new_account,
      expiresAt: d.expires_at,
      enrollNullifier: d.enroll_nullifier,
    };
  }
  if (res.status >= 400 && res.status < 500) {
    // 4xx is a verification verdict, not a transport error. Body is JSON
    // `{ error }` — 401 `proof rejected: …` · 403 `issuer not trusted` · 400
    // malformed/freshness · 404/409/410 challenge unknown/used/expired.
    const body = (await res.json().catch(() => null)) as {
      error?: string;
    } | null;
    return {
      ok: false,
      status: res.status,
      reason: body?.error || `rejected (HTTP ${res.status})`,
    };
  }
  throw new Error(`verify: API ${res.status}`);
}
