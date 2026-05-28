/**
 * Shared types for the Sign in with QES prove → POST flow.
 *
 * Aligned to the v17 `@siwq/prover` contract: `p7s_prove(p7s_bytes, challenge,
 * client_context, committee_pubkey)`. The v17 circuit emits a single 165 B
 * public blob whose 32-byte `tax_id_commitment` slot is what the IdP forwards
 * to the FHE committee. The server verifies the raw `public_blob` — the
 * client posts that opaque blob, never a structured object.
 *
 * v2 collapses the 5a-era 4-way `(mode, requireAdulthood)` switch — there is
 * one circuit, one prove call. `enroll_nullifier` is gone: the per-RP
 * pairwise_sub is derived by the FHE committee from the `tax_id_commitment`,
 * not by the IdP from a peppered nullifier.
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
   * object. v17 layout is 165 B: 4 schema | 32 context_hash | 32 nonce |
   * 65 issuer_pk | 32 tax_id_commitment.
   */
  publicBlob: Uint8Array;
  /** 32-byte freshness nonce, hex — UI display only. */
  nonce: string;
  /** Wall-clock prove duration (ms). */
  proveMs: number;
  /** Peak wasm linear memory observed for the run (bytes). */
  peakBytes: number;
  /**
   * True while the worker is backed by an embedded fixture export rather
   * than a real `p7s_prove`. Lets the UI flag placeholders.
   */
  fixture: boolean;
}

/** Coarse phase of the worker's prove pipeline, surfaced for UI progress. */
export type ProverPhase = 'loading-wasm' | 'proving';

/**
 * Main thread → worker. A `prove` request runs the v17 `p7s_prove`. v2 drops
 * the 3a `inspect` pre-check (no adulthood; nothing to fail-fast on).
 */
export type ProverRequest = {
  type: 'prove';
  /** Raw bytes of the user's QES-signed `.p7s` — the `p7s_bytes` argument. */
  p7sBytes: Uint8Array;
  /**
   * Verifier context string — its UTF-8 bytes are the `challenge` (2nd)
   * argument to `p7s_prove`.
   */
  context: string;
  /**
   * 32 raw bytes — the per-RP client_context the IdP pinned in the `/authorize`
   * island. Bound into the v17 proof's `context_hash` mechanism so a proof
   * for RP A cannot be replayed at RP B (anti-grinding).
   */
  clientContext: Uint8Array;
  /**
   * The FHE committee's public key (BFV / threshold), as raw bytes. The
   * prover uses it to encrypt the `tax_id_commitment` slot of the public
   * blob so only the committee — under threshold-decryption — can read it.
   */
  committeePubkey: Uint8Array;
};

/** Worker → main thread. */
export type ProverResponse =
  | { type: 'progress'; phase: ProverPhase }
  | ({ type: 'result' } & ProveResult)
  | { type: 'error'; error: string };
