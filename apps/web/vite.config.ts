import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Cross-origin isolation headers.
//
// The current `@siwq/prover` build is single-threaded (wasm-pack
// `--target web`, no SharedArrayBuffer in the worker), so these are NOT
// strictly required today. They are set as cheap, forward-looking insurance:
// `crossOriginIsolated === true` unlocks wasm threads and higher memory
// ceilings on some browsers, both plausible as the prover evolves.
//
// IMPORTANT: whatever serves the production build must replicate these two
// response headers, or `crossOriginIsolated` will silently be false there.
const crossOriginIsolation: Record<string, string> = {
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Embedder-Policy': 'require-corp',
};

export default defineConfig({
  plugins: [react()],
  server: { headers: crossOriginIsolation },
  preview: { headers: crossOriginIsolation },
  // The prover worker is spawned with `{ type: 'module' }`; build it as ESM.
  worker: { format: 'es' },
  // Don't let esbuild pre-bundle the wasm-bindgen glue — that would rewrite
  // the `new URL('longfellow_bg.wasm', import.meta.url)` asset reference.
  // Letting Vite resolve `@siwq/prover` directly keeps it intact.
  optimizeDeps: { exclude: ['@siwq/prover'] },
});
