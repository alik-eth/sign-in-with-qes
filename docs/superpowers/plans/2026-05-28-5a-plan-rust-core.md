# `rust-core` Plan — `crates/p7s` v17 Layer + `apps/api` OIDC Wiring + Migration

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Plumb the v17 blob layout, `client_context` public input, and per-RP nullifier semantics through the Rust layers between the circuit and the OIDC surface: `crates/p7s` (witness assembly + verification wrappers), `apps/api/src/verifier.rs` (asset loading), and `apps/api/src/oidc/authorize.rs` (the `/authorize/verify` flow). Drop the 3a `mode` column. Write the migration that truncates `accounts`, `pairwise`, `consents` at cut-over.

**Architecture:** Tight coupling between `crates/p7s` (where the public-blob type lives) and `apps/api/src/oidc` (where it's consumed). The `client_context` value is computed on the IdP side at `/authorize` time and threaded into the page payload; the prover takes it as a public input; the IdP re-derives the expected value at `/authorize/verify` and asserts equality with the blob's value (anti-grinding gate). The `mode` column is dropped from `relying_parties` and all 3a/privacy-branch code is deleted.

**Tech Stack:** Rust, sqlx (SQLite), axum (existing), the workspace's existing patterns.

---

## Spec references

- 5a spec §"The `/authorize` flow" (lines 96-117)
- 5a spec §"Authorize-time client_context binding (security analysis)" (lines 140-152)
- 5a spec §"Data model (changed, `apps/api` SQLite)" + §Migration (lines 180-202)
- 5a spec §"ID token" (lines 153-160) — `acr = eidas-qes` stays, `eidas-qes-personhood` removed
- 5a spec §"Error handling" (lines 174-178) — failure modes

---

## Phase 0 deliverable (pivot-safe recon)

Produce `docs/superpowers/recon/2026-05-28-rust-core-recon.md` with:

- Every file in `crates/p7s/src/` and `apps/api/src/` that references `schema = 16`, the v16 blob layout, the public-input list, the `mode` column on `relying_parties`, or the 3a `privacy` branch. Cite file:line.
- A complete map of the `/authorize` + `/authorize/verify` flow as it stands today, with the four-way `(mode × require_adulthood)` switch lines noted.
- The exact sqlx migration directory + naming convention.
- The current SQL schema for `relying_parties` (full DDL), and the planned post-5a schema.
- A list of every test file that will need updating or deleting (3a-privacy-mode tests).

Committed, reviewed by orchestrator, before Phase 2.

---

## Phase 2 tasks

### Task 1: Add `client_context` to the v17 blob type in `crates/p7s`

**Files:**
- Modify: `crates/p7s/src/witness.rs` (or wherever the public-blob struct lives — Phase 0 recon)

- [ ] **Step 1: Write a failing test.**

```rust
#[test]
fn v17_public_blob_roundtrips_client_context() {
    let blob = PublicBlobV17 {
        schema: 17,
        context_hash: [0x11; 32],
        nonce: [0x22; 32],
        issuer_pk: [0x33; 65],
        client_context: [0x44; 32],
        enroll_nullifier: [0x55; 32],
    };
    let bytes = blob.to_bytes();
    assert_eq!(bytes.len(), 197);
    let parsed = PublicBlobV17::from_bytes(&bytes).unwrap();
    assert_eq!(parsed.client_context, blob.client_context);
}
```

- [ ] **Step 2: Run.** Expect FAIL (type doesn't exist).

- [ ] **Step 3: Implement `PublicBlobV17` with the 197-byte layout from the spec.**

- [ ] **Step 4: Run.** Expect PASS.

- [ ] **Step 5: Commit.**

### Task 2: Compute `client_context` on the IdP side at `/authorize`

**Files:**
- Modify: `apps/api/src/oidc/authorize.rs` (the GET handler that serves the `/authorize` page)

- [ ] **Step 1: Write a failing test.** Mock the `/authorize` GET handler and assert the response payload (the `#siwq-oidc-context` island JSON) contains a `client_context` field equal to `SHA-256("siwq-client-v1" || client_id)`.

```rust
#[tokio::test]
async fn authorize_emits_client_context_in_payload() {
    let state = oidc::test_state().await;
    let resp = state.oneshot_authorize(test_authorize_params("test-client-1")).await;
    let payload = extract_oidc_context_island(&resp).await;
    let expected = sha256(b"siwq-client-v1" + b"test-client-1");
    assert_eq!(payload["client_context"], hex::encode(expected));
}
```

- [ ] **Step 2: Run.** Expect FAIL.

- [ ] **Step 3: Implement.** In the GET handler, compute `client_context` and inject into the island payload.

- [ ] **Step 4: Run.** Expect PASS.

- [ ] **Step 5: Commit.**

### Task 3: Add the anti-grinding gate at `/authorize/verify`

**Files:**
- Modify: `apps/api/src/oidc/authorize.rs` (or wherever `run_authentication` calls into v17 verification)

- [ ] **Step 1: Write a failing test.** Submit a v17 proof whose `client_context` matches client-A, but call the verify endpoint with client_id=client-B. Expect `access_denied`.

```rust
#[tokio::test]
async fn authorize_verify_rejects_client_context_mismatch() {
    let state = oidc::test_state().await;
    let blob = mint_v17_blob_for_client("client-A");
    let resp = state.oneshot_verify_for("client-B", blob).await;
    assert_eq!(resp.error, "access_denied");
}
```

- [ ] **Step 2: Run.** Expect FAIL.

- [ ] **Step 3: Implement the equality check.** Inside `run_regular_authentication` (or the v17 equivalent), after blob parse and before `resolve_account`, recompute `expected_client_context = SHA-256("siwq-client-v1" || current_authorize.client_id)` and assert equality with `blob.client_context`. Mismatch → return `access_denied` with reason "client_context binding failed".

- [ ] **Step 4: Run.** Expect PASS.

- [ ] **Step 5: Commit.**

### Task 4: Reject v16 blobs post-cutover

**Files:**
- Modify: `apps/api/src/oidc/authorize.rs`

- [ ] **Step 1: Write a failing test.** Submit a valid v16 blob. Expect `access_denied`.

- [ ] **Step 2: Run.** Expect FAIL (today it would succeed).

- [ ] **Step 3: Implement the schema check.** Reject any blob with `schema != 17` at parse time.

- [ ] **Step 4: Run.** Expect PASS.

- [ ] **Step 5: Commit.**

### Task 5: Drop the `mode` column from `relying_parties` and the 3a switch

**Files:**
- Create: `apps/api/migrations/<N>_drop_mode_column.sql` (number matches the sqlx convention)
- Modify: `apps/api/src/dashboard/clients.rs` (RP management form drops the mode selector)
- Modify: `apps/api/src/oidc/authorize.rs` (delete the four-way `match (mode, adulthood)` switch; keep only the adulthood split, since 5a has only one mode)
- Modify: `apps/api/src/clients.rs` (or wherever `RelyingParty::is_privacy()` lives — delete the method)

- [ ] **Step 1: Write the migration.**

```sql
ALTER TABLE relying_parties DROP COLUMN mode;
```

(If SQLite's `DROP COLUMN` support is missing, fall back to the `CREATE TABLE new` + `INSERT SELECT` + `DROP TABLE old` + `ALTER RENAME` pattern. Phase 0 recon should have flagged this.)

- [ ] **Step 2: Run.**

```bash
sqlx migrate run --source apps/api/migrations
```

Expect: migration applies cleanly to a test DB.

- [ ] **Step 3: Delete `RelyingParty::is_privacy()` and every caller.**

- [ ] **Step 4: Collapse the four-way switch to two-way (adulthood vs. not).**

- [ ] **Step 5: Run.** `cargo test -p siwq-api` — expect green (3a tests are next task, may fail here).

- [ ] **Step 6: Commit.**

### Task 6: Truncate accounts / pairwise / consents at cut-over

**Files:**
- Create: `apps/api/migrations/<N+1>_truncate_v16_accounts.sql`

- [ ] **Step 1: Write the migration.**

```sql
-- 5a cut-over: pre-5a accounts/pairwise/consents are derived from v16 global
-- nullifiers; v17 produces per-RP values and they cannot be reconciled. Pre-
-- launch — no production accounts exist. Post-launch revival would require a
-- parallel-v16-v17 grace window; see spec §Migration.
DELETE FROM consents;
DELETE FROM pairwise;
DELETE FROM accounts;
```

- [ ] **Step 2: Run on test DB. Verify all three tables are empty.**

- [ ] **Step 3: Commit.**

### Task 7: Remove `eidas-qes-personhood` from the discovery doc

**Files:**
- Modify: `apps/api/src/oidc/mod.rs` (or wherever `/.well-known/openid-configuration` is built)

- [ ] **Step 1: Write a failing test asserting the discovery doc lists only `["eidas-qes"]` under `acr_values_supported`.**

- [ ] **Step 2: Run.** Expect FAIL.

- [ ] **Step 3: Remove `eidas-qes-personhood` from the supported-ACRs list.**

- [ ] **Step 4: Run.** Expect PASS.

- [ ] **Step 5: Commit.**

### Task 8: Delete 3a privacy-mode code and tests

**Files:**
- All v16-privacy code paths identified in Phase 0 recon
- All 3a-privacy-mode integration tests

- [ ] **Step 1: Locate every privacy-mode-only path (`run_privacy_authentication`, `run_privacy_adult_authentication`, the privacy blob parse, etc.) and the privacy-flavored unit/integration tests.**

- [ ] **Step 2: Delete them.**

- [ ] **Step 3: Run `cargo test -p siwq-api`. Expect green.**

- [ ] **Step 4: Commit.**

### Task 9: Update the asset-load path for v17

**Files:**
- Modify: `apps/api/src/verifier.rs`

- [ ] **Step 1: Coordinate with `circuits` via the orchestrator on the exact asset filename + the schema-16 → schema-17 cutover plan.**

- [ ] **Step 2: Update `embedded_default()` (or equivalent) to load the v17 asset.**

- [ ] **Step 3: If the spec requires removing v16 entirely, delete the v16 asset load.**

- [ ] **Step 4: Run.** `cargo test -p siwq-api` + `cargo test -p longfellow` — green.

- [ ] **Step 5: Commit.**

---

## Test gates before claiming `DONE` to orchestrator

- `cargo test -p siwq-api` — green
- `cargo test -p p7s` — green
- `cargo test --workspace` — green
- The two-RPs-distinct-account-key integration test passes (lives in `apps/api/tests/` per spec §Verification)
- The v17 happy path through `/authorize/verify` returns a valid OIDC `code` flow
- A v16 blob is rejected with `access_denied`
- A v17 blob with mismatched `client_context` is rejected with `access_denied`

---

## Coordination points

- **Task 9 step 1:** asks `circuits` (via orchestrator) for the v17 asset filename.
- **Task 5 step 1:** if SQLite's `DROP COLUMN` isn't usable, the orchestrator decides whether to break the migration into multiple files or use the verbose pattern in one.

---

## Out of scope

- The circuit itself (that's `circuits`).
- The web prover bundle (that's `web`).
- Browser e2e (that's `integrate`).
- The 3a spec status-line update (that's the orchestrator's).
- Updating the bot apps in `apps/bot-discord/` and `apps/bot-telegram/` — those are pivot-safe per the spec (proof bytes are opaque to bots); confirmed in `crisp-scout`'s recon if it surfaces an issue.
