# @siwq/api — Sign in with QES verification backend

**Scaffold.** The backend is the next phase; the server stack is
intentionally not chosen yet.

What it will do:

- Issue authentication challenges (the freshness `nonce` / `context`
  the browser binds into the QES-signed payload).
- Verify the ZK proof posted by `@siwq/web` — using the Longfellow
  verifier (`crates/longfellow`, runnable as WASM under Node, or as a
  native Rust service).
- Maintain the **enrollment registry**: map `enroll_nullifier` →
  account, enforcing "1 human = 1 account" sybil resistance.
- Issue a session on success.

The server never receives the raw QES — only the proof and its public
outputs (`pk`, `nonce`, `enroll_nullifier`).
