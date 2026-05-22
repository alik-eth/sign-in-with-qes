/**
 * Prover Web Worker.
 *
 * Runs the heavy, synchronous `@siwq/prover` WASM prove off the main thread
 * (~16 s, ~1.6 GiB peak) so the page stays responsive, then posts the proof
 * + public blob back. Seeded from `crates/longfellow/wasm-harness/worker.js`
 * (eager `init()`, zero-copy buffer transfer).
 *
 * Mode-branched (3a): `regular` calls `p7s_prove` (v16 circuit, schema 16,
 * carries `enroll_nullifier`); `privacy` calls `p7s_prove_privacy` (schema-17
 * circuit, personhood only, no nullifier). Both parse the user's `.p7s`,
 * build the binding-JSON witness, run the Longfellow prover, and return the
 * proof, the canonical public blob, and the decoded public outputs.
 */
import init, {
  p7s_prove,
  p7s_prove_privacy,
  wasm_memory_bytes,
} from '@siwq/prover';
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

    // The `challenge` arg is the binding JSON's `context` as literal UTF-8
    // bytes — `build_witness` does a byte-exact compare
    // (`P7sError::ContextMismatch` on mismatch). The QES is the sole
    // credential; the prover takes no client secret.
    const challengeBytes = new TextEncoder().encode(req.context);

    // Mode branch (3a): privacy runs the schema-17 prover — personhood only,
    // no `enroll_nullifier`; regular runs the v16 prover. The `.p7s` parsing
    // and binding-JSON witness are identical across modes. wasm-bindgen
    // getters return owned `Uint8Array`s; `free()` releases the result.
    let proof: Uint8Array;
    let publicBlob: Uint8Array;
    let nonce: string;
    let enrollNullifier: string | null;
    if (req.mode === 'privacy') {
      const r = p7s_prove_privacy(req.p7sBytes, challengeBytes);
      proof = r.proof;
      publicBlob = r.public_blob;
      nonce = toHex(r.nonce);
      enrollNullifier = null; // the privacy circuit emits no nullifier
      r.free();
    } else {
      const r = p7s_prove(req.p7sBytes, challengeBytes);
      proof = r.proof;
      publicBlob = r.public_blob;
      nonce = toHex(r.nonce);
      enrollNullifier = toHex(r.enroll_nullifier);
      r.free();
    }

    // Diagnostic: the public blob is `schema_version:u32-LE ‖ …`. Regular
    // (v16) emits 165 B / schema 16; privacy emits 133 B / schema 17. A
    // schema the server does not expect for the client's mode is rejected —
    // logging it here makes a skew obvious before the round trip.
    const blobSchema =
      publicBlob.length >= 4
        ? new DataView(publicBlob.buffer, publicBlob.byteOffset, 4).getUint32(
            0,
            true,
          )
        : -1;
    console.info(
      `[prover.worker] mode = ${req.mode}; public_blob: ${publicBlob.length} B; ` +
        `schema = ${blobSchema}`,
    );
    const fixture = false;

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
