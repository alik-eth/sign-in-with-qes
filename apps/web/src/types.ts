/**
 * Shared types for the Sign in with QES prove → POST flow.
 *
 * Aligned to the finalized `@siwq/api` contract and prover-dev's export
 * `p7s_prove(p7s_bytes, challenge, holder_seed)`, whose result exposes
 * `proof() / public_blob() / nonce() / enroll_nullifier()`.
 *
 * The server verifies the raw `public_blob` — the client posts that opaque
 * blob, never a structured object. `nonce` / `enrollNullifier` are carried
 * only for UI display. (`pk` was removed from the signed document in v15.)
 */

/** A fresh authentication challenge from `POST /auth/challenge`. */
export interface Challenge {
  /** Opaque id, echoed back in the verify request. */
  challenge_id: string;
  /**
   * 32-byte freshness nonce, base64. Bound into the QES-signed payload and
   * re-checked by the server on `/auth/verify`. Not passed to the prover —
   * the prover reads it back out of the signed `.p7s` binding JSON.
   */
  nonce: string;
  /**
   * Verifier-chosen context string. Its raw UTF-8 bytes are the `challenge`
   * (2nd) argument to `p7s_prove`; the circuit emits
   * `context_hash = SHA-256(context_bytes)`.
   */
  context: string;
  /** Challenge expiry, unix seconds. */
  expires_at: number;
}

/** A successful client-side prove — the worker's output. */
export interface ProveResult {
  /** Serialized Longfellow proof bytes. Posted to the API as base64. */
  proof: Uint8Array;
  /**
   * Raw public blob the server verifies the proof against. Posted to the
   * API as base64. Opaque to the client — never replace with a structured
   * object.
   */
  publicBlob: Uint8Array;
  /** 32-byte freshness nonce, hex — UI display only. */
  nonce: string;
  /** Person-level pseudonym, hex — UI display only. */
  enrollNullifier: string;
  /** Wall-clock prove duration (ms). */
  proveMs: number;
  /** Peak wasm linear memory observed for the run (bytes). */
  peakBytes: number;
  /**
   * True while the worker is backed by the embedded fixture export rather
   * than a real `p7s_prove` (Task #1). Lets the UI flag placeholders.
   */
  fixture: boolean;
}

/** Coarse phase of the worker's prove pipeline, surfaced for UI progress. */
export type ProverPhase = 'loading-wasm' | 'proving';

/** Main thread → worker. */
export interface ProverRequest {
  type: 'prove';
  /** Raw bytes of the user's QES-signed `.p7s` — the `p7s_bytes` argument. */
  p7sBytes: Uint8Array;
  /**
   * Verifier context string — its UTF-8 bytes are the `challenge` (2nd)
   * argument to `p7s_prove`.
   */
  context: string;
  /** Per-holder seed — the `holder_seed` argument to `p7s_prove`. */
  holderSeed: Uint8Array;
  /**
   * Dev/fixture diagnostic flag. When true the worker logs the *raw*
   * `holder_seed` bytes (a secret) alongside their commit — used to make a
   * wrong seed reaching the wasm unambiguous on the fixture path. The commit
   * itself (`holder_seed_commit`, public) is always logged; only the raw seed
   * is gated. Set from the `?holderSeed=indexeddb` dev path; off in production.
   */
  revealSeed?: boolean;
}

/** Worker → main thread. */
export type ProverResponse =
  | { type: 'progress'; phase: ProverPhase }
  | ({ type: 'result' } & ProveResult)
  | { type: 'error'; error: string };
