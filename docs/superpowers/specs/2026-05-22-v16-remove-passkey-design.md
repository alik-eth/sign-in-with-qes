# v16 — Remove the passkey (`holder_seed`)

- **Status:** approved design, ready for implementation planning
- **Date:** 2026-05-22
- **Schema:** v15 → v16 (hard fork)
- **Scope:** Project 1 of 2. This spec covers removing the passkey only. The
  multi-relying-party IdP layer is Project 2 (separate spec).

## Background & motivation

`holder_seed` is a 32-byte secret, sourced today from a WebAuthn passkey
(PRF extension), with an IndexedDB fallback. It feeds two things:

- `holder_seed_commit = SHA-256(0x03 ‖ holder_seed)` in the QES-signed
  binding JSON, and
- the per-app login pseudonym `nullifier = SHA-256(0x01 ‖ holder_seed ‖
  context_hash)`.

It is **not** the Sybil key. "1 human = 1 account" runs on
`enroll_nullifier = SHA-256(0x02 ‖ stable_id ‖ domain_sep)` — derived
purely from the QES certificate's tax-ID, no secret.

### Why the passkey is being removed

`enroll_nullifier` must produce the same value across QES certificate
renewals (a renewed cert is the same person and must resolve to the same
account). The only renewal-stable attribute of a person is their tax-ID.
So `enroll_nullifier` is necessarily a hash of a low-entropy input with a
public formula — it is **enumerable**, and whoever sees it can recover the
tax-ID. This is already true in shipped v15 and cannot be changed without
a renewal-stable user-held secret.

Consequently the passkey only ever protected the *per-app* nullifier — a
side door, while the front door (`enroll_nullifier`) was already open. The
product owner has confirmed the accepted trust model: **the verification
service may know user identities** (the standard identity-provider model;
privacy is enforced toward relying parties, not toward the IdP).

Under that trust model the passkey buys nothing essential and costs real
UX fragility (requires a platform authenticator; seed loss on device loss
for the IndexedDB path). It is removed. Per-relying-party unlinkability
becomes a **backend-issued pairwise-pseudonym** layer (Project 2) — random,
stored, keyed on `(account, relying_party)` — which never touches the
circuit.

## Goal

A purely **subtractive** change: delete `holder_seed` and everything that
existed only to serve it. The QES becomes the user's sole credential —
nothing held or stored client-side. New schema **v16**.

`enroll_nullifier` is **byte-identical to v15** — existing accounts keyed
on it carry forward with zero migration.

## Non-goals

- The multi-RP IdP layer (pairwise pseudonyms, relying-party registry, the
  protocol RPs integrate with). That is Project 2, a separate spec.
- Any change to the `declaration` phrase, the trusted-list / X.509 path
  validation, or the enrollment-registry semantics.

## Design

### Circuit (`vendor/longfellow-zk` C++ + `crates/longfellow` Rust)

- Delete the `holder_seed[32]` witness input.
- Delete **invariant 7** (per-app nullifier preimage), **invariant 13**
  (holder_seed_commit binding), **invariant 14** (enroll_commit), and
  **invariant 15** (holder_seed wire-equality across 7 + 14).
- Keep **invariant 12** (`enroll_nullifier`) and every CMS / certificate /
  chain / declaration / freshness invariant unchanged.
- Public outputs: drop `nullifier` (256 wires) and `enroll_commit`
  (256 wires). Keep `context_hash`, `nonce`, `enroll_nullifier`,
  `issuer_pk`.
- `kBlobSchemaVersion` 15 → 16; bump the transcript seed.
- Recompute the hash-circuit public-input count; regenerate the circuit
  asset via `circuit-tool`.

### Binding JSON

5 fields → **4**: `{ nonce, context, declaration, timestamp }`. The
`holder_seed_commit` field is removed. The 473-byte TOS/Privacy-Policy
`declaration` phrase is unchanged.

### Public blob

```
4 schema | 32 context_hash | 32 nonce | 32 enroll_nullifier | 65 issuer_pk
```

= **165 bytes** (v15 was 229 B; −32 `nullifier` −32 `enroll_commit`).

### Rust host (`crates/p7s` + `crates/longfellow`)

- `p7s/outputs.rs`: delete `nullifier_v12` and `enroll_commit_v12`; keep
  `enroll_nullifier_v13`.
- `p7s/blob.rs`, `p7s/witness.rs`, `longfellow/.../layout.rs`: v16 layout;
  drop the `holder_seed` and `json_holder_seed_commit` offsets/fields.
- `p7s/verify.rs`: delete `verify_holder_seed_binding`.
- `p7s/lib.rs`: delete the `HolderSeedMismatch` error variant.
- `longfellow/src/js_api.rs`: `p7s_prove(p7s_bytes, challenge)` — drop the
  3rd argument; `P7sProveResult` drops the `nullifier` getter.
- The 3 fixture generators (`gen_v12_fixture`, `gen_variable_sn_fixtures`,
  `gen_second_issuer_fixture`): drop `holder_seed_commit` from the emitted
  binding JSON. Regenerate all fixtures and update the KATs.

### apps/web

- **Delete `src/holderSeed.ts` entirely** — both the passkey-PRF provider
  and the IndexedDB fallback.
- `src/bindingJson.ts`: emit the 4-field JSON; drop the `holderSeedCommit`
  helper.
- `src/prover.worker.ts`, `src/useProver.ts`, `src/types.ts`: call the
  2-argument `p7s_prove`; drop all `holder_seed` wiring and the per-app
  `nullifier` from `ProveResult`.
- `src/App.tsx`: remove passkey UI and messaging.
- Rebuild the `@siwq/prover` WASM package from v16.

### apps/api

- `src/public_blob.rs`: drop the `nullifier` and `enroll_commit` fields;
  adopt the v16 165-byte layout.
- **No handler or registry logic change.** The account is already keyed on
  `enroll_nullifier`; the per-app `nullifier` is parsed-but-unused today
  (confirmed — no read path), so its removal is clean.
- Update README/docs. Rebuild the server.

## Schema & migration

v16 is a hard fork: v15 verifiers reject v16 inputs and vice versa.
`enroll_nullifier` is byte-identical to v15, so accounts keyed on it need
no migration. Dev SQLite databases are wiped (no production data); the
v16 `accounts` table is otherwise unchanged.

## Verification plan

- `circuit-tool` joint smoke gate (reload + prove + verify) green on v16.
- `cargo test` green for `p7s`, `longfellow` (incl. lib-test), `siwq-api`.
- All fixtures regenerated to v16; KATs updated.
- The #8 end-to-end test re-run green on v16: the two-run "1 human =
  1 account" check still holds (it is `enroll_nullifier`-based), and the
  untrusted-issuer rejection is unchanged.

## Project-2 seam

After v16 the circuit emits no per-relying-party value. Per-RP pairwise
pseudonyms (Project 2) will be **backend-issued** — a random value stored
per `(account, relying_party)` in `apps/api`, built atop the
`enroll_nullifier` account anchor this design preserves. Nothing in v16
precludes it; Project 2 is purely additive and backend-only.

## Execution / work breakdown

Mirrors the v15 combined change:

- **crypto-dev** — circuit C++: delete invariants 7/13/14/15 + the
  `holder_seed` witness; schema 16; regenerate the asset.
- **prover-dev** — `longfellow` Rust host + `crates/p7s`: layout, blob,
  outputs, witness, verify, `js_api`, the 3 generators, KATs.
- **api-builder** — `apps/api` public-blob ripple + docs.
- **web-builder** — `apps/web` (delete `holderSeed.ts`, binding JSON,
  worker, UI) + `@siwq/prover` rebuild + #8 e2e re-run.
- **Joint** — circuit-tool smoke gate + fixture regeneration, landed as a
  single coherent v15→v16 transition (same "never half" discipline as v15).
