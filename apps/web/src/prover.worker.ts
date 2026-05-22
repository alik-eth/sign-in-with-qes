/**
 * Prover Web Worker.
 *
 * Runs the heavy, synchronous `@siwq/prover` WASM prove off the main thread
 * (~16 s, ~1.6 GiB peak) so the page stays responsive, then posts the proof
 * + public blob back. Seeded from `crates/longfellow/wasm-harness/worker.js`
 * (eager `init()`, zero-copy buffer transfer).
 *
 * Calls the real `p7s_prove(p7s_bytes, challenge)`: it parses the user's
 * `.p7s`, builds the v16 witness, runs the Longfellow prover, and returns the
 * proof, the canonical public blob, and the decoded public outputs (`nonce` /
 * `enroll_nullifier` / `issuer_pk`).
 */
import init, { p7s_prove, wasm_memory_bytes } from '@siwq/prover';
import type { ProverRequest, ProverResponse } from './types';

// `self` in a dedicated worker is structurally a `Worker` (postMessage with a
// transfer list, `onmessage`); typing it as such avoids pulling in the
// WebWorker lib, which collides with the DOM lib used by the rest of the app.
const ctx = self as unknown as Worker;

// Kick off wasm instantiation the moment the worker module loads.
const ready = init();

function post(msg: ProverResponse, transfer: Transferable[] = []): void {
  ctx.postMessage(msg, transfer);
}

/** Lowercase-hex encode bytes (for the display-only identifiers). */
function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

ctx.onmessage = async (e: MessageEvent<ProverRequest>) => {
  const req = e.data;
  if (req?.type !== 'prove') return;

  try {
    post({ type: 'progress', phase: 'loading-wasm' });
    await ready;

    post({ type: 'progress', phase: 'proving' });

    const t0 = performance.now();

    // Real prove. The 2nd arg is the binding JSON's `context` as literal
    // UTF-8 bytes — `build_witness` does a byte-exact compare
    // (`P7sError::ContextMismatch` on mismatch). v16 removed `holder_seed`:
    // the QES is the sole credential, the prover takes no client secret.
    const result = p7s_prove(
      req.p7sBytes,
      new TextEncoder().encode(req.context),
    );
    // wasm-bindgen getters are properties returning owned `Uint8Array`s.
    const proof = result.proof;
    const publicBlob = result.public_blob;
    // Diagnostic: the public blob is `schema_version:u32-LE ‖ …`. A v16 build
    // emits 165 B / schema 16; a stale v15 pkg emits 229 B / schema 15 — which
    // the v16 server rejects on `/auth/verify`. Logging it here makes a
    // schema skew obvious at the prove site, before the round trip.
    const blobSchema =
      publicBlob.length >= 4
        ? new DataView(publicBlob.buffer, publicBlob.byteOffset, 4).getUint32(
            0,
            true,
          )
        : -1;
    console.info(
      `[prover.worker] public_blob: ${publicBlob.length} B; ` +
        `schema = ${blobSchema}`,
    );
    const nonce = toHex(result.nonce);
    const enrollNullifier = toHex(result.enroll_nullifier);
    // `result.issuer_pk` is also available — kept internal (the server
    // checks the issuer against its QTSP trusted list off-circuit).
    const fixture = false;
    result.free(); // release the wasm-side result object promptly

    const proveMs = performance.now() - t0;
    // wasm memory only grows, so reading it now yields this run's peak.
    const peakBytes = wasm_memory_bytes();

    // Transfer both byte buffers zero-copy. Must be the last use of `proof`
    // and `publicBlob`: transferring detaches the underlying ArrayBuffers.
    post(
      {
        type: 'result',
        proof,
        publicBlob,
        nonce,
        enrollNullifier,
        proveMs,
        peakBytes,
        fixture,
      },
      [proof.buffer, publicBlob.buffer],
    );
  } catch (err) {
    post({
      type: 'error',
      error: String((err as Error)?.message ?? err),
    });
  }
};
