/**
 * `useProver` — drives the IdP `/authorize` sign-in flow:
 *
 *   request challenge → assemble the 4-field binding JSON → QES-sign it
 *   (out-of-band) → prove the signed `.p7s` (Web Worker) → submit the proof
 *   to the IdP → [first login: consent screen] → navigate to the relying party.
 *
 * `apps/web` is the hosted login UI of the `@siwq/api` OIDC provider. The
 * authorization context (the requesting RP, the endpoint URLs, the v2
 * `client_context` + `committee_pubkey`) comes from the
 * `#siwq-oidc-context` island and is passed in as `ctx`. On a successful
 * proof submission the IdP either returns a redirect back to the RP, or —
 * on the user's first login to that RP — asks for explicit consent first;
 * the browser navigates to the RP once the flow resolves.
 *
 * A fresh worker is spawned per prove and terminated as soon as it returns,
 * freeing the wasm linear memory between attempts. The worker is created
 * inside `begin` (never in an effect), so React 18 StrictMode's double-mount
 * cannot spawn a stray prover.
 *
 * v2: the `submitting` phase is split into `submitting` (the IdP receives
 * the proof) and `committee` (the FHE committee round-trip, 2-3 s p50,
 * the single longest user-visible step). The split lets the UI set
 * expectation with explicit committee-progress messaging.
 */
import { useCallback, useEffect, useRef, useState } from 'react';
import type {
  Challenge,
  ProveResult,
  ProverRequest,
  ProverResponse,
} from './types';
import {
  requestChallenge,
  submitConsent,
  submitProof,
  type ConsentDecision,
} from './api';
import { hexToBytes, type OidcContext } from './oidcContext';
import { buildBindingJson } from './bindingJson';
import { qesSigningHandoff } from './qesHandoff';

/** Lifecycle of one sign-in attempt. */
export type FlowStatus =
  | 'idle'
  | 'preparing'
  | 'awaiting-signature'
  | 'loading-wasm'
  | 'proving'
  | 'submitting'
  | 'committee'
  | 'consent'
  | 'redirecting'
  | 'error';

/**
 * The first-login consent prompt — shown when `/authorize/verify` answers
 * `consent_required`. Carries what the consent screen renders plus the
 * single-use ticket the decision is redeemed against.
 */
export interface ConsentPrompt {
  clientName: string;
  logoUri: string | null;
  ticket: string;
}

interface ProverState {
  status: FlowStatus;
  /** Live elapsed time (ms) of the prove phase; frozen once redirecting/error. */
  elapsedMs: number;
  /** Set when the flow failed. */
  error: string | null;
  /** Set when `status === 'consent'` — the consent screen's data. */
  consent: ConsentPrompt | null;
}

const INITIAL: ProverState = {
  status: 'idle',
  elapsedMs: 0,
  error: null,
  consent: null,
};

/** Message the handoff rejects with when the user abandons the signature step. */
const CANCEL_MESSAGE = 'QES signing handoff cancelled';

export interface UseProver extends ProverState {
  /** Whether a non-interactive phase (preparing / proving / submitting / committee) is busy. */
  busy: boolean;
  /** Whether the flow is paused waiting for the holder to upload a signed `.p7s`. */
  awaitingSignature: boolean;
  /** Start a sign-in: request a challenge, assemble + hand off the binding JSON. */
  begin: () => Promise<void>;
  /** Supply the holder's QES-signed `.p7s`, resuming the flow into proving. */
  provideSignedFile: (file: File) => Promise<void>;
  /** Apply the user's first-login consent decision (`allow` / `deny`). */
  decideConsent: (decision: ConsentDecision) => Promise<void>;
  /** Return to the idle state, discarding any pending handoff. */
  reset: () => void;
}

export function useProver(ctx: OidcContext): UseProver {
  const [state, setState] = useState<ProverState>(INITIAL);
  const workerRef = useRef<Worker | null>(null);
  const timerRef = useRef<number | null>(null);
  const startRef = useRef<number>(0);
  // The active consent prompt — mirrored in a ref so `decideConsent` reads the
  // current ticket without being re-created on every state change.
  const consentRef = useRef<ConsentPrompt | null>(null);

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
    consentRef.current = null;
    setState(INITIAL);
  }, [stopTimer, killWorker]);

  /**
   * Run the worker prove for a signed `.p7s`; resolves with the ProveResult.
   * v2 — a single v17 `p7s_prove` call.
   */
  const proveInWorker = useCallback(
    (
      p7sBytes: Uint8Array,
      context: string,
      clientContext: Uint8Array,
      committeePubkey: Uint8Array,
    ) =>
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
              proveMs: msg.proveMs,
              peakBytes: msg.peakBytes,
              fixture: msg.fixture,
            });
          } else if (msg.type === 'error') {
            reject(new Error(msg.error));
          }
        };
        worker.onerror = (e) =>
          reject(new Error(e.message || 'prover worker crashed'));

        const req: ProverRequest = {
          type: 'prove',
          p7sBytes,
          context,
          clientContext,
          committeePubkey,
        };
        // Transfer the large p7s buffer zero-copy.
        worker.postMessage(req, [p7sBytes.buffer]);
      }),
    [],
  );

  const begin = useCallback(async () => {
    stopTimer();
    killWorker();
    qesSigningHandoff.cancel();
    consentRef.current = null;
    startRef.current = 0;
    setState({ ...INITIAL, status: 'preparing' });

    try {
      // 1. Fresh QES challenge from the IdP.
      const challenge: Challenge = await requestChallenge(
        ctx.challenge_url,
        ctx.client_id,
      );

      // 2. Assemble the fresh 4-field binding JSON for this login.
      const { bytes: bindingBytes } = await buildBindingJson({ challenge });

      // 3. Hand the binding JSON off to be QES-signed. The baseline handoff
      //    downloads it; `sign()` stays pending until the holder uploads the
      //    signed `.p7s` via `provideSignedFile`.
      setState((s) => ({ ...s, status: 'awaiting-signature' }));
      const p7sBytes = await qesSigningHandoff.sign(bindingBytes);

      // 4. Prove the signed `.p7s` in a Web Worker. Time only from here — the
      //    out-of-band signing step is open-ended human time.
      startRef.current = performance.now();
      timerRef.current = window.setInterval(() => {
        setState((s) =>
          s.status === 'redirecting' ||
          s.status === 'error' ||
          s.status === 'consent' ||
          s.status === 'idle'
            ? s
            : { ...s, elapsedMs: performance.now() - startRef.current },
        );
      }, 100);
      setState((s) => ({ ...s, status: 'loading-wasm' }));

      // v2 — decode the IdP-pinned client_context + committee_pubkey from hex
      // once per prove. Both are validated as hex in `readOidcContext`.
      const clientContextBytes = hexToBytes(ctx.client_context);
      const committeePubkeyBytes = hexToBytes(ctx.committee_pubkey);

      const prove = await proveInWorker(
        p7sBytes,
        challenge.context,
        clientContextBytes,
        committeePubkeyBytes,
      );
      killWorker();

      // 5. Submit the proof to the IdP. The IdP verifies it locally, then
      //    forwards the `tax_id_commitment` to the FHE committee — the
      //    committee round-trip is the dominant latency (2-3 s p50). UX
      //    splits this into `submitting` (IdP receives) and `committee`
      //    (committee round-trip) so the user has explicit messaging for
      //    the 2-3 s wait.
      setState((s) => ({ ...s, status: 'submitting' }));
      // The IdP's response only arrives after the committee call completes;
      // we flip to the `committee` UX state immediately so the spinner copy
      // explains the wait. (No way to know the IdP-internal split without
      // server-side streaming; the visible flip is approximate.)
      setState((s) => ({ ...s, status: 'committee' }));
      const result = await submitProof(ctx, challenge.challenge_id, prove);
      stopTimer();
      const elapsedMs = performance.now() - startRef.current;

      if (result.kind === 'redirect') {
        setState((s) => ({ ...s, status: 'redirecting', elapsedMs }));
        window.location.assign(result.redirectTo);
        return;
      }
      if (result.kind === 'consent') {
        // First login to this RP — pause on the consent screen.
        const prompt: ConsentPrompt = {
          clientName: result.clientName,
          logoUri: result.logoUri,
          ticket: result.ticket,
        };
        consentRef.current = prompt;
        setState((s) => ({ ...s, status: 'consent', consent: prompt, elapsedMs }));
        return;
      }
      // An unredirectable IdP error — render it; the flow cannot continue.
      setState((s) => ({ ...s, status: 'error', error: result.error }));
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
  }, [ctx, stopTimer, killWorker, proveInWorker]);

  const provideSignedFile = useCallback(async (file: File) => {
    // Resolve the pending handoff with the uploaded bytes; the `begin` flow,
    // awaiting `qesSigningHandoff.sign(...)`, resumes into the prove phase.
    const bytes = new Uint8Array(await file.arrayBuffer());
    qesSigningHandoff.provideSignedP7s(bytes);
  }, []);

  const decideConsent = useCallback(
    async (decision: ConsentDecision) => {
      const prompt = consentRef.current;
      if (!prompt) return;
      try {
        // The proof was already verified at `/authorize/verify`; this only
        // redeems the single-use consent ticket.
        const result = await submitConsent(ctx, prompt.ticket, decision);
        if (result.kind === 'redirect') {
          consentRef.current = null;
          setState((s) => ({ ...s, status: 'redirecting' }));
          window.location.assign(result.redirectTo);
          return;
        }
        setState((s) => ({ ...s, status: 'error', error: result.error }));
      } catch (e) {
        setState((s) => ({
          ...s,
          status: 'error',
          error: String((e as Error)?.message ?? e),
        }));
      }
    },
    [ctx],
  );

  const busy =
    state.status === 'preparing' ||
    state.status === 'loading-wasm' ||
    state.status === 'proving' ||
    state.status === 'submitting' ||
    state.status === 'committee';

  return {
    ...state,
    busy,
    awaitingSignature: state.status === 'awaiting-signature',
    begin,
    provideSignedFile,
    decideConsent,
    reset,
  };
}
