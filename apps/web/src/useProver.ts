/**
 * `useProver` — drives the Sign in with QES flow:
 *
 *   request challenge → assemble the 6-field binding JSON → QES-sign it
 *   (out-of-band) → prove the signed `.p7s` (Web Worker) → POST to @siwq/api
 *
 * Each login the web app assembles a fresh binding JSON and hands it off to be
 * QES-signed: the baseline handoff (`DownloadUploadHandoff`) downloads the
 * JSON, the holder signs it in their national eID / QES application, and
 * uploads the resulting `.p7s`. That signed `.p7s` is then proved off the main
 * thread and the proof POSTed to the verification backend.
 *
 * A fresh worker is spawned per prove and terminated as soon as it returns,
 * freeing the ~1.1 GiB of wasm linear memory between attempts. The worker is
 * created inside the `begin` handler (never in an effect), so React 18
 * StrictMode's double-mount cannot spawn a stray prover.
 */
import { useCallback, useEffect, useRef, useState } from 'react';
import type {
  Challenge,
  ProveResult,
  ProverRequest,
  ProverResponse,
} from './types';
import { postProof, requestChallenge, type VerifyResult } from './api';
import { holderSeedProvider, isForcedIndexedDbSeed } from './holderSeed';
import { buildBindingJson } from './bindingJson';
import { qesSigningHandoff } from './qesHandoff';

/** Lifecycle of one sign-in attempt. */
export type FlowStatus =
  | 'idle'
  | 'preparing'
  | 'awaiting-signature'
  | 'loading-wasm'
  | 'proving'
  | 'posting'
  | 'done'
  | 'error';

interface ProverState {
  status: FlowStatus;
  /** Live elapsed time (ms) of the prove phase; frozen once done/error. */
  elapsedMs: number;
  /** The client-side prove result, once available. */
  prove: ProveResult | null;
  /** The API verdict, if the backend was reachable. */
  api: VerifyResult | null;
  /** Set when the prove succeeded but the API could not be reached. */
  apiOffline: string | null;
  /** Set when the flow failed before producing a proof. */
  error: string | null;
}

const INITIAL: ProverState = {
  status: 'idle',
  elapsedMs: 0,
  prove: null,
  api: null,
  apiOffline: null,
  error: null,
};

/** Message the handoff rejects with when the user abandons the signature step. */
const CANCEL_MESSAGE = 'QES signing handoff cancelled';

/** Random hex string of `n` bytes. */
function randomHex(n: number): string {
  const bytes = new Uint8Array(n);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Local stand-in challenge, used when `@siwq/api` is not reachable. */
function localChallenge(): Challenge {
  const nonce = crypto.getRandomValues(new Uint8Array(32));
  return {
    challenge_id: `local-${randomHex(4)}`,
    nonce: btoa(String.fromCharCode(...nonce)),
    context: 'siwq-web-local-dev',
    expires_at: Math.floor(Date.now() / 1000) + 5 * 60,
  };
}

export interface UseProver extends ProverState {
  /** Whether a non-interactive phase (preparing / proving / posting) is busy. */
  busy: boolean;
  /** Whether the flow is paused waiting for the holder to upload a signed `.p7s`. */
  awaitingSignature: boolean;
  /** Start a sign-in: request a challenge, assemble + hand off the binding JSON. */
  begin: () => Promise<void>;
  /** Supply the holder's QES-signed `.p7s`, resuming the flow into proving. */
  provideSignedFile: (file: File) => Promise<void>;
  /** Return to the idle state, discarding any result or pending handoff. */
  reset: () => void;
}

export function useProver(): UseProver {
  const [state, setState] = useState<ProverState>(INITIAL);
  const workerRef = useRef<Worker | null>(null);
  const timerRef = useRef<number | null>(null);
  const startRef = useRef<number>(0);

  const stopTimer = useCallback(() => {
    if (timerRef.current !== null) {
      clearInterval(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  const killWorker = useCallback(() => {
    workerRef.current?.terminate();
    workerRef.current = null;
  }, []);

  // Tear down on unmount so a backgrounded prove / pending handoff never
  // outlives the page.
  useEffect(
    () => () => {
      stopTimer();
      killWorker();
      qesSigningHandoff.cancel();
    },
    [stopTimer, killWorker],
  );

  const reset = useCallback(() => {
    stopTimer();
    killWorker();
    qesSigningHandoff.cancel();
    setState(INITIAL);
  }, [stopTimer, killWorker]);

  /** Run the worker prove for a signed `.p7s`; resolves with the ProveResult. */
  const proveInWorker = useCallback(
    (p7sBytes: Uint8Array, context: string, holderSeed: Uint8Array) =>
      new Promise<ProveResult>((resolve, reject) => {
        const worker = new Worker(
          new URL('./prover.worker.ts', import.meta.url),
          { type: 'module' },
        );
        workerRef.current = worker;

        worker.onmessage = (e: MessageEvent<ProverResponse>) => {
          const msg = e.data;
          if (msg.type === 'progress') {
            setState((s) => ({ ...s, status: msg.phase }));
          } else if (msg.type === 'result') {
            resolve({
              proof: msg.proof,
              publicBlob: msg.publicBlob,
              nonce: msg.nonce,
              enrollNullifier: msg.enrollNullifier,
              proveMs: msg.proveMs,
              peakBytes: msg.peakBytes,
              fixture: msg.fixture,
            });
          } else {
            reject(new Error(msg.error));
          }
        };
        worker.onerror = (e) =>
          reject(new Error(e.message || 'prover worker crashed'));

        const req: ProverRequest = {
          type: 'prove',
          p7sBytes,
          context,
          holderSeed,
          // On the dev/fixture path only, let the worker log the raw seed
          // (a secret) for the swap green-run diagnostic.
          revealSeed: isForcedIndexedDbSeed(),
        };
        // Transfer the large p7s buffer zero-copy. The 32-byte holderSeed is
        // left to structured-clone — it is the persisted seed and must not be
        // detached from the provider's copy.
        worker.postMessage(req, [p7sBytes.buffer]);
      }),
    [],
  );

  const begin = useCallback(async () => {
    stopTimer();
    killWorker();
    qesSigningHandoff.cancel();
    startRef.current = 0;
    setState({ ...INITIAL, status: 'preparing' });

    try {
      // 1. Fresh challenge from @siwq/api; fall back to a local one so the
      //    flow still runs end to end when the backend is not up yet.
      let challenge: Challenge;
      try {
        challenge = await requestChallenge();
      } catch {
        challenge = localChallenge();
      }

      // 2. Stable per-holder seed — the `holder_seed` argument to p7s_prove
      //    and the preimage of the JSON's `holder_seed_commit`.
      const holderSeed = await holderSeedProvider.getOrCreate();

      // 3. Assemble the fresh 5-field binding JSON for this login.
      const { bytes: bindingBytes } = await buildBindingJson({
        challenge,
        holderSeed,
      });

      // 4. Hand the binding JSON off to be QES-signed. The baseline handoff
      //    downloads it; `sign()` stays pending until the holder uploads the
      //    signed `.p7s` via `provideSignedFile`.
      setState((s) => ({ ...s, status: 'awaiting-signature' }));
      const p7sBytes = await qesSigningHandoff.sign(bindingBytes);

      // 5. Prove the signed `.p7s` in a Web Worker. Time only from here — the
      //    out-of-band signing step is open-ended human time.
      startRef.current = performance.now();
      timerRef.current = window.setInterval(() => {
        setState((s) =>
          s.status === 'done' || s.status === 'error' || s.status === 'idle'
            ? s
            : { ...s, elapsedMs: performance.now() - startRef.current },
        );
      }, 100);
      setState((s) => ({ ...s, status: 'loading-wasm' }));

      const prove = await proveInWorker(
        p7sBytes,
        challenge.context,
        holderSeed,
      );
      killWorker();
      setState((s) => ({ ...s, status: 'posting', prove }));

      // 6. POST proof + public blob. If the API is unreachable the prove
      //    itself still succeeded, so surface the API as offline rather than
      //    failing the attempt. A 4xx verdict comes back as a VerifyResult.
      let api: VerifyResult | null = null;
      let apiOffline: string | null = null;
      try {
        api = await postProof(challenge.challenge_id, prove);
      } catch (e) {
        apiOffline = String((e as Error)?.message ?? e);
      }

      stopTimer();
      setState((s) => ({
        ...s,
        status: 'done',
        api,
        apiOffline,
        elapsedMs: performance.now() - startRef.current,
      }));
    } catch (e) {
      stopTimer();
      killWorker();
      const message = String((e as Error)?.message ?? e);
      // A cancelled signature handoff returns to idle, not the error screen.
      if (message === CANCEL_MESSAGE) {
        setState(INITIAL);
        return;
      }
      setState((s) => ({
        ...s,
        status: 'error',
        error: message,
        elapsedMs: startRef.current
          ? performance.now() - startRef.current
          : 0,
      }));
    }
  }, [stopTimer, killWorker, proveInWorker]);

  const provideSignedFile = useCallback(async (file: File) => {
    // Resolve the pending handoff with the uploaded bytes; the `begin` flow,
    // awaiting `qesSigningHandoff.sign(...)`, resumes into the prove phase.
    const bytes = new Uint8Array(await file.arrayBuffer());
    qesSigningHandoff.provideSignedP7s(bytes);
  }, []);

  const busy =
    state.status === 'preparing' ||
    state.status === 'loading-wasm' ||
    state.status === 'proving' ||
    state.status === 'posting';

  return {
    ...state,
    busy,
    awaitingSignature: state.status === 'awaiting-signature',
    begin,
    provideSignedFile,
    reset,
  };
}
