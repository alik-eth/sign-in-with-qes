/**
 * Prover Web Worker.
 *
 * Runs the heavy, synchronous `@siwq/prover` WASM prove off the main thread
 * (~16 s, ~1.6 GiB peak) so the page stays responsive, then posts the proof
 * + public blob back. Seeded from `crates/longfellow/wasm-harness/worker.js`
 * (eager `init()`, zero-copy buffer transfer).
 *
 * v2 — single v17 prove call. The 5a-era 4-way `(mode, requireAdulthood)`
 * switch is gone; there is one circuit. `p7s_prove` takes the `.p7s`, the
 * challenge bytes, the IdP-pinned `client_context` (32 bytes, anti-grinding
 * binding), and the FHE committee's public key (used by the prover to
 * encrypt the `tax_id_commitment` slot of the 165 B public blob). The blob
 * is opaque to the client and posted base64 to `/authorize/verify`.
 */
import init, {
  p7s_prove as p7s_prove_raw,
  wasm_memory_bytes,
} from '@siwq/prover';
import type { ProverRequest, ProverResponse } from './types';

/**
 * v17 wasm-bindgen surface — pending the `@siwq/prover` rebuild owned by the
 * `circuits` Task 4 stream (the regenerated `longfellow.d.ts` will carry this
 * signature natively). Until the rebuild lands the runtime export still
 * matches v16 (`p7s_prove(p7s_bytes, challenge)`), so this typed bridge is
 * intentionally narrower than the runtime contract.
 *
 * TODO(circuits-task-4): drop this cast once `@siwq/prover` ships the v17
 * `p7s_prove(p7s_bytes, challenge, client_context, committee_pubkey)`
 * signature directly.
 */
interface V17ProveResult {
  proof: Uint8Array;
  public_blob: Uint8Array;
  nonce: Uint8Array;
  free(): void;
}
type V17ProveFn = (
  p7s_bytes: Uint8Array,
  challenge: Uint8Array,
  client_context: Uint8Array,
  committee_pubkey: Uint8Array,
) => V17ProveResult;
const p7s_prove = p7s_prove_raw as unknown as V17ProveFn;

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
    // `free()` releases the result. The blob's `tax_id_commitment` slot is
    // FHE-encrypted under `committeePubkey` inside the prover.
    const r = p7s_prove(
      req.p7sBytes,
      challengeBytes,
      req.clientContext,
      req.committeePubkey,
    );
    const proof = r.proof;
    const publicBlob = r.public_blob;
    const nonce = toHex(r.nonce);
    r.free();

    // Diagnostic: v17 public blob is `schema:u32-LE ‖ context_hash ‖ nonce ‖
    // issuer_pk ‖ tax_id_commitment` = 165 B / schema 17.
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
