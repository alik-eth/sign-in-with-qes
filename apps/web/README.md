# @siwq/web — Sign in with QES frontend

The "Sign in with QES" flow: take the user's QES-signed `.p7s`, generate a
Longfellow ZK proof **client-side** in a Web Worker (so the main thread stays
responsive during the ~16 s prove), and POST the proof + public outputs to
`@siwq/api`. The QES never leaves the browser.

## Stack

- **Vite** — dev server + bundler. First-class module Web Workers and WASM
  asset handling; sets the cross-origin-isolation headers in dev/preview.
- **React + TypeScript** — explicit prove lifecycle states; room for the
  product phase (accounts, enrollment, re-auth).

## Run

```sh
pnpm install
pnpm build:prover            # from repo root — builds @siwq/prover's pkg/
pnpm --filter @siwq/web dev  # http://localhost:5173
```

`pnpm --filter @siwq/web build` type-checks and produces `dist/`.

## Layout

| Path | What |
|---|---|
| `src/App.tsx` | UI — file picker, progress, result |
| `src/useProver.ts` | Flow state machine: read → challenge → prove → POST |
| `src/prover.worker.ts` | Module Web Worker driving `@siwq/prover` (WASM) |
| `src/holderSeed.ts` | `holder_seed` providers — passkey PRF + IndexedDB fallback |
| `src/api.ts` | `@siwq/api` client (`/auth/challenge`, `/auth/verify`) |
| `src/types.ts` | Worker protocol + challenge / prove-result shapes |
| `vite.config.ts` | React plugin, COOP/COEP headers, worker/WASM config |

Seeded from `crates/longfellow/wasm-harness/` (eager `init()`, zero-copy
proof-buffer transfer).

## Cross-origin isolation

`vite.config.ts` sets `Cross-Origin-Opener-Policy: same-origin` and
`Cross-Origin-Embedder-Policy: require-corp` for dev and preview. The current
prover build is single-threaded so these are not strictly required, but they
unlock wasm threads / higher memory ceilings if the prover gains them.
**Production hosting must replicate both headers.**

## API contract

Aligned to api-builder's finalized contract (Task #4):

- `POST /auth/challenge` → `{ challenge_id, nonce, context, expires_at }`.
  `nonce` is base64 (32 bytes); `context` is a UTF-8 string whose raw bytes
  are the `challenge` (2nd) argument to `p7s_prove`.
- `POST /auth/verify` `{ challenge_id, proof, public_blob }` (both base64) →
  `200` with `{ session_token, account_id, is_new_account, expires_at,
  enroll_nullifier }`. The server verifies the **raw `public_blob`**; the
  client posts that opaque blob, not a structured public-inputs object.
  A `4xx` carries a JSON `{ error }` and is a verification verdict
  (rejected / malformed / stale challenge); `5xx` is a backend fault.
- `session_token` is the bearer credential — later requests send
  `Authorization: Bearer <session_token>`.

## Status — interim

Wired against the prover's fixture export `p7s_prove_v12_fixture()`, which
proves an embedded test fixture and returns proof bytes only — so the public
blob and the displayed identifiers are **placeholders**.

Task #1 replaces it with `p7s_prove(p7s_bytes, challenge, holder_seed)`, whose
result exposes `proof / public_blob / pk / nonce / enroll_nullifier` (getter
properties returning `Uint8Array`). The change needed is the marked
`TASK #1 SWAP POINT` in `src/prover.worker.ts`, plus a rebuilt
`@siwq/prover` `pkg/` (`pnpm build:prover`).

`holder_seed` (3rd `p7s_prove` argument) must be a **stable** per-holder
secret — see `src/holderSeed.ts`, sourced through the `HolderSeedProvider`
interface:

- `PasskeyPrfSeedProvider` (default) — derives the seed from a WebAuthn
  passkey via the `prf` extension: `HKDF(passkey-PRF(fixed app salt))`. The
  passkey syncs across the holder's devices, so the seed survives device
  loss, with no wallet.
- `IndexedDbHolderSeedProvider` — provisional fallback for browsers /
  authenticators without `prf` or any platform authenticator; stable per
  browser profile only.

The same derived seed must feed both the `holder_seed_commit` in the
QES-signed binding JSON and the 3rd `p7s_prove` argument, or `build_witness`
fails with `HolderSeedMismatch`.

Verified end-to-end in Chrome: pick fixture → prove in worker (~16–20 s,
~1.14 GiB peak, main thread responsive) → POST attempt → result rendered.

## Config

`VITE_API_BASE` overrides the `@siwq/api` base URL (default
`http://localhost:8787`).
