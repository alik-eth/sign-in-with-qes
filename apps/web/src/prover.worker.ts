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
 * circuit, personhood only, no nullifier).
 *
 * Adulthood-branched (3b): when `requireAdulthood` is set, the `prove`
 * request takes a third argument — the IdP-pinned `reference_date`
 * (`YYYYMMDD` integer) — and the worker calls `p7s_prove_adult` (v18) or
 * `p7s_prove_privacy_adult` (v19) instead, binding the date as a public
 * input to the in-circuit `dob_int + 180000 <= reference_date` test.
 *
 * The worker also serves an `inspect` request (3b fail-fast pre-check) —
 * a `p7s_inspect` call with no proving — so the main thread can block a
 * sign-in on country / UNZR mismatch before the heavy prove runs. The
 * inspect and the prove share the same worker instance: wasm only inits
 * once.
 */
import init, {
  p7s_inspect,
  p7s_prove,
  p7s_prove_adult,
  p7s_prove_privacy,
  p7s_prove_privacy_adult,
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

  try {
    // Both message types need wasm — block once, reused across messages.
    await ready;

    if (req?.type === 'inspect') {
      // 3b fail-fast — parse-only, no proving. Returns the holder cert's
      // country code + whether it carries a UA UNZR attribute so the main
      // thread can block adulthood sign-ins from unsupported certs.
      const r = p7s_inspect(req.p7sBytes);
      const inspectResult = { country: r.country, hasUnzr: r.has_unzr };
      r.free();
      post({ type: 'inspect-result', ...inspectResult });
      return;
    }

    if (req?.type !== 'prove') return;

    post({ type: 'progress', phase: 'loading-wasm' });

    post({ type: 'progress', phase: 'proving' });

    const t0 = performance.now();

    // The `challenge` arg is the binding JSON's `context` as literal UTF-8
    // bytes — `build_witness` does a byte-exact compare
    // (`P7sError::ContextMismatch` on mismatch). The QES is the sole
    // credential; the prover takes no client secret.
    const challengeBytes = new TextEncoder().encode(req.context);

    // 4-way prove branch on `(mode, requireAdulthood)`:
    //   regular, no adulthood  → p7s_prove                  (v16, 165 B blob)
    //   privacy, no adulthood  → p7s_prove_privacy          (v17, 133 B blob)
    //   regular + adulthood    → p7s_prove_adult            (v18, 169 B blob)
    //   privacy + adulthood    → p7s_prove_privacy_adult    (v19, 137 B blob)
    // The `.p7s` parsing and binding-JSON witness are identical across all
    // four; adult variants additionally bind `referenceDate` as a public
    // input. wasm-bindgen getters return owned `Uint8Array`s; `free()`
    // releases the result.
    let proof: Uint8Array;
    let publicBlob: Uint8Array;
    let nonce: string;
    let enrollNullifier: string | null;

    if (req.requireAdulthood) {
      if (req.referenceDate === null) {
        throw new Error(
          'prover.worker: requireAdulthood set but referenceDate is null',
        );
      }
      if (req.mode === 'privacy') {
        const r = p7s_prove_privacy_adult(
          req.p7sBytes,
          challengeBytes,
          req.referenceDate,
        );
        proof = r.proof;
        publicBlob = r.public_blob;
        nonce = toHex(r.nonce);
        enrollNullifier = null; // v19 privacy+adult emits no nullifier
        r.free();
      } else {
        const r = p7s_prove_adult(
          req.p7sBytes,
          challengeBytes,
          req.referenceDate,
        );
        proof = r.proof;
        publicBlob = r.public_blob;
        nonce = toHex(r.nonce);
        enrollNullifier = toHex(r.enroll_nullifier);
        r.free();
      }
    } else if (req.mode === 'privacy') {
      const r = p7s_prove_privacy(req.p7sBytes, challengeBytes);
      proof = r.proof;
      publicBlob = r.public_blob;
      nonce = toHex(r.nonce);
      enrollNullifier = null; // v17 privacy emits no nullifier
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
    // (v16) emits 165 B / schema 16; privacy emits 133 B / schema 17;
    // regular+adult emits 169 B / schema 18; privacy+adult emits 137 B /
    // schema 19. A schema the server does not expect for the client's
    // `(mode, require_adulthood)` is rejected — logging it here makes a
    // skew obvious before the round trip.
    const blobSchema =
      publicBlob.length >= 4
        ? new DataView(publicBlob.buffer, publicBlob.byteOffset, 4).getUint32(
            0,
            true,
          )
        : -1;
    console.info(
      `[prover.worker] mode=${req.mode}; adulthood=${req.requireAdulthood}; ` +
        `public_blob: ${publicBlob.length} B; schema=${blobSchema}`,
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
