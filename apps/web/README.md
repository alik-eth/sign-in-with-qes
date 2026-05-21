# @siwq/web — Sign in with QES frontend

**Scaffold.** The product frontend is the next phase; the frontend stack
(framework, bundler) is intentionally not chosen yet.

What it will do: present a "Sign in with QES" flow — take the user's
QES-signed `.p7s`, run `@siwq/prover` in a Web Worker (so the main
thread stays responsive during the ~16 s prove), and POST the resulting
proof + public inputs to `@siwq/api`.

Reference wiring for the Web Worker prove→verify loop already exists at
`crates/longfellow/wasm-harness/` (`worker.js` + `index.html`) — that is
the seed to build this app from.
