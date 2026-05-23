/**
 * Shared types for the Sign in with QES prove → POST flow.
 *
 * Aligned to the finalized `@siwq/api` contract and prover-dev's export
 * `p7s_prove(p7s_bytes, challenge)`, whose result exposes
 * `proof() / public_blob() / nonce() / enroll_nullifier()`.
 *
 * The server verifies the raw `public_blob` — the client posts that opaque
 * blob, never a structured object. `nonce` / `enrollNullifier` are carried
 * only for UI display. (v16 removed `holder_seed` — the QES is the sole
 * credential; the prover takes no client-side secret.)
 */

/**
 * Per-client verification mode (3a) — selects which prover circuit runs.
 * `regular` is the v16 circuit (schema 16, `enroll_nullifier` + account);
 * `privacy` is the schema-17 circuit (personhood only, no nullifier).
 */
export type VerificationMode = 'regular' | 'privacy';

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
  /**
   * 3b — the IdP-pinned `reference_date` (`YYYYMMDD` integer) for an
   * adulthood client; absent for a non-adulthood client. The browser passes
   * this verbatim as the third argument to `p7s_prove_adult` /
   * `p7s_prove_privacy_adult`; the verifier later pins the proof's blob
   * `reference_date` against this same value (the challenge-row stash).
   */
  reference_date?: number;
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
  /**
   * Person-level pseudonym, hex — UI display only. `null` in privacy mode:
   * the schema-17 privacy circuit emits no `enroll_nullifier`.
   */
  enrollNullifier: string | null;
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

/**
 * Lightweight pre-prove inspection of a `.p7s` (3b — Plan Task 7). The
 * worker calls `p7s_inspect` and returns the holder cert's country code +
 * whether the cert carries the UA UNZR attribute. Used by `useProver`'s
 * adulthood fail-fast pre-check, before kicking off the heavy prove.
 */
export interface InspectResult {
  /**
   * 2-char ISO-3166 country code from the cert's ETSI natural-person
   * `serialNumber` prefix (e.g. `"UA"`). Empty if the cert's serialNumber
   * lacks the expected `[A-Z]{5}-` shape.
   */
  country: string;
  /**
   * `true` iff the holder cert carries the UA UNZR attribute (the date
   * of birth source for the in-circuit age check).
   */
  hasUnzr: boolean;
}

/**
 * Main thread → worker. An `inspect` request (3b adulthood pre-check) runs
 * `p7s_inspect` and returns without proving; a `prove` request runs the
 * heavy v16 / v17 / v18 / v19 prove selected by `(mode, requireAdulthood)`.
 * Both messages may be sent to the same worker — the worker keeps wasm
 * loaded between them so the inspect doesn't pay a separate init cost.
 */
export type ProverRequest =
  | {
      type: 'inspect';
      /** Raw bytes of the user's QES-signed `.p7s` — `p7s_inspect` input. */
      p7sBytes: Uint8Array;
    }
  | {
      type: 'prove';
      /** Raw bytes of the user's QES-signed `.p7s` — the `p7s_bytes` argument. */
      p7sBytes: Uint8Array;
      /**
       * Verifier context string — its UTF-8 bytes are the `challenge` (2nd)
       * argument to `p7s_prove` / `p7s_prove_privacy` / `p7s_prove_adult` /
       * `p7s_prove_privacy_adult`.
       */
      context: string;
      /**
       * Verification mode — selects `p7s_prove` (v16) vs `p7s_prove_privacy`
       * (v17) when `requireAdulthood` is false; selects `p7s_prove_adult`
       * (v18) vs `p7s_prove_privacy_adult` (v19) when it is true.
       */
      mode: VerificationMode;
      /**
       * 3b — when `true`, run the adult prover variant; the worker selects
       * `p7s_prove_adult` (`mode === 'regular'`) or `p7s_prove_privacy_adult`
       * (`mode === 'privacy'`), pinning `referenceDate` into the proof.
       */
      requireAdulthood: boolean;
      /**
       * 3b — the IdP-pinned `YYYYMMDD` integer (from `/auth/challenge`) the
       * adult prover binds as a public input. Must be set whenever
       * `requireAdulthood` is `true`; ignored otherwise.
       */
      referenceDate: number | null;
    };

/** Worker → main thread. */
export type ProverResponse =
  | { type: 'progress'; phase: ProverPhase }
  | ({ type: 'inspect-result' } & InspectResult)
  | ({ type: 'result' } & ProveResult)
  | { type: 'error'; error: string };
