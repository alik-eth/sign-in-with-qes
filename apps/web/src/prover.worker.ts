/**
 * Prover Web Worker.
 *
 * Runs the heavy, synchronous `@siwq/prover` WASM prove off the main thread
 * (~16 s, ~1.6 GiB peak) so the page stays responsive, then posts the proof
 * + public blob back. Seeded from `crates/longfellow/wasm-harness/worker.js`
 * (eager `init()`, zero-copy buffer transfer).
 *
 * v2 — single v17 prove call. The 5a-era 4-way `(mode, requireAdulthood)`
 * switch is gone; there is one circuit. The wasm surface is
 * `p7s_prove(p7s_bytes, challenge)` — same two arguments as v16 (per
 * `circuits` Tasks 1+3, commits eee85b9 + d772a42). The v17 result adds a
 * `tax_id_commitment` (32 B) and `issuer_pk` (65 B) embedded in the 165 B
 * public blob; `enroll_nullifier` is gone.
 *
 * `client_context` is verifier-side only (the IdP re-derives it at
 * `/authorize/verify` from `client_id` and asserts blob equality —
 * anti-grinding). `committee_pubkey` is orchestration state (used by
 * rust-core when forwarding `tax_id_commitment` to the FHE committee) —
 * neither argument touches the wasm-bindgen surface.
 *
 * The public blob is opaque to the client and posted base64 to
 * `/authorize/verify`.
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

  try {
    // Block once on wasm instantiation.
    await ready;

    if (req?.type !== 'prove') return;

    post({ type: 'progress', phase: 'loading-wasm' });

    post({ type: 'progress', phase: 'proving' });

    const t0 = performance.now();

    // The `challenge` arg is the binding JSON's `context` as literal UTF-8
    // bytes — `build_witness` does a byte-exact compare
    // (`P7sError::ContextMismatch` on mismatch). The QES is the sole
    // credential; the prover takes no client secret.
    const challengeBytes = new TextEncoder().encode(req.context);

    // Single v17 prove. wasm-bindgen getters return owned `Uint8Array`s;
    // `free()` releases the result.
    const r = p7s_prove(req.p7sBytes, challengeBytes);
    const proof = r.proof;
    const publicBlob = r.public_blob;
    const nonce = toHex(r.nonce);
    r.free();

    // Diagnostic: v17 public blob is `schema:u32-LE | context_hash | nonce |
    // issuer_pk | tax_id_commitment` = 165 B / schema 17.
    const blobSchema =
      publicBlob.length >= 4
        ? new DataView(publicBlob.buffer, publicBlob.byteOffset, 4).getUint32(
            0,
            true,
          )
        : -1;
    console.info(
      `[prover.worker] v17 public_blob: ${publicBlob.length} B; schema=${blobSchema}`,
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
