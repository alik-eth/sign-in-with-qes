# `rust-core` v2 Plan — apps/api ↔ Committee Wiring + pepper removal + Hard-Fork Migration

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development.

**Goal:** Wire `apps/api/src/oidc/authorize.rs` to the committee RPC (`crates/siwq-committee-client/`). Replace the 2a/5a `account_key = HMAC(pepper, enroll_nullifier)` derivation with committee-emitted `account_id` storage. Drop `pepper` from `BotsRuntime` and the inline SQL migrations. Collapse the four-way `(mode × require_adulthood)` switch to a single v17 path. Hard-fork the inline `MIGRATIONS` array per Phase 0 recon.

**Architecture:** The IdP's verify path becomes: parse v17 blob → assert `client_context` equality → verify Longfellow proof → call `committee.enroll_or_lookup(tax_id_commitment, client_id)` → receive `(account_id, pairwise_sub)` → consent check → mint code. The `pepper`-based account-keying is removed entirely. The `accounts` table is re-keyed on `account_id` (committee-emitted). No file migrations — hard fork per existing codebase convention.

**Tech Stack:** Rust (axum, sqlx for SQLite), the new `crates/siwq-committee-client/` crate (from `fhe-ops` Task 5).

---

## Spec + recon references

- v2 spec §"The Longfellow circuit — v17", §"The enrollment flow", §"The login flow", §"Account model", §"Data model"
- `docs/superpowers/recon/2026-05-28-rust-core-recon.md` — Phase 0 output. Hard-fork pattern confirmed; SQLite `DROP COLUMN` available but moot under hard-fork; 13 production files + 5 test files identified for surgery.

---

## Open questions answered by v2 spec

- **Migration:** hard fork. No `apps/api/migrations/` directory — edit the inline `MIGRATIONS: &[&str]` array in `db.rs`.
- **3b interaction:** v18/v19 adult code is **deleted alongside** 3a privacy in this cut-over. `requires_adulthood` is removed from `RelyingParty`. (When 3b returns in a future spec, it'll be re-introduced cleanly on top of v2's interface.)
- **v17 asset path:** `crates/longfellow/circuits/p7s_circuit.bin.zst` — overwrite in place. v16 asset deleted by `circuits` Task 1.
- **Dev RP:** `SIWQ_DEV` seeds `siwq-dev-rp-1`; integration tests can register additional RPs via `core.upsert_relying_party()` programmatically.

---

## Tasks

### Task 1: Drop the `mode` column from `relying_parties`

**Files:**
- Modify: `apps/api/src/db.rs` — inline `MIGRATIONS` array
- Modify: `apps/api/src/clients.rs` — `RelyingParty` struct, `is_privacy()` method (delete), `requires_adulthood()` (delete; per v2 spec, 3b out for now)
- Modify: `apps/api/src/dashboard/clients.rs` — RP form
- Modify: `apps/api/src/dashboard/admin.rs` — admin views

- [ ] **Step 1: Remove the `mode` column from the `CREATE TABLE relying_parties` statement in `db.rs:MIGRATIONS`.**

- [ ] **Step 2: Also remove `requires_adulthood` column (3b deletion).**

- [ ] **Step 3: Delete `RelyingParty::is_privacy()` and `RelyingParty::requires_adulthood()` methods + every caller.**

- [ ] **Step 4: Update the dashboard RP form to remove mode + adulthood selectors.**

- [ ] **Step 5: Run `cargo build -p siwq-api`.** Expect compile errors in `authorize.rs` (the dispatch switch). Fix in next task.

- [ ] **Step 6: Commit.**

### Task 2: Collapse the four-way switch to a single v17 path

**Files:**
- Modify: `apps/api/src/oidc/authorize.rs`

- [ ] **Step 1: Delete `run_privacy_authentication`, `run_adult_authentication`, `run_privacy_adult_authentication`.**

- [ ] **Step 2: Rename `run_regular_authentication` to `run_v17_authentication`.** Its signature should now take just `(state, req, client, proof, public_blob_bytes)`.

- [ ] **Step 3: Replace the `match (client.is_privacy(), client.requires_adulthood())` switch with a single direct call to `run_v17_authentication(...)`.**

- [ ] **Step 4: Inside `run_v17_authentication`, the flow becomes:**

```rust
async fn run_v17_authentication(
    state: &OidcState,
    req: &VerifyRequest,
    client: &clients::RelyingParty,
    proof: Vec<u8>,
    public_blob_bytes: Vec<u8>,
) -> Result<AuthOutcome, String> {
    // 1. Parse v17 blob
    let blob = PublicBlob::from_bytes(&public_blob_bytes)
        .map_err(|e| format!("malformed v17 blob: {e}"))?;

    // 2. Anti-grinding gate
    let expected_cc = compute_client_context(&client.client_id);
    if blob.context_hash != expected_cc {
        return Err("client_context binding failed".into());
    }

    // 3. Freshness + verify proof (existing 2a path)
    let challenge = consume_and_check_freshness(state, &blob, req).await?;
    state.keys.verifier.verify(&proof, &public_blob_bytes)
        .map_err(|e| format!("proof verify: {e}"))?;

    // 4. Trusted-list check (existing 2a path)
    state.app.trusted_list.validate_issuer(&blob.issuer_pk, now_unix())
        .map_err(|e| format!("issuer: {e}"))?;

    // 5. Committee call
    let outcome = state.committee_client
        .enroll_or_lookup(blob.tax_id_commitment, client.client_id.clone())
        .await
        .map_err(|e| format!("committee: {e}"))?;

    // 6. Account / consent flow
    let account = state.app.db.upsert_account_by_id(outcome.account_id()).await?;
    let pairwise = outcome.pairwise_sub();
    state.app.db.upsert_pairwise(account.account_id, &client.client_id, pairwise).await?;

    let consent = check_consent(state, &account, client).await?;
    Ok(AuthOutcome { account_id: account.account_id, pairwise_sub: pairwise, consent })
}
```

(Adapt method/field names to the actual codebase; the structure above is the intent.)

- [ ] **Step 5: Add `state.committee_client: Arc<CommitteeClient>` to `OidcState` (constructor injection).**

- [ ] **Step 6: Commit.**

### Task 3: Replace `account_key` with `account_id` in the schema and types

**Files:**
- Modify: `apps/api/src/db.rs` — `MIGRATIONS` array (accounts table)
- Modify: `apps/api/src/accounts.rs` — `Account` struct, `resolve_account`, `upsert_account` methods

- [ ] **Step 1: Change `accounts.account_key BLOB` to `accounts.account_id BLOB PRIMARY KEY`.**

- [ ] **Step 2: Delete the HMAC(pepper, …) derivation in `resolve_account`.**

- [ ] **Step 3: Replace with `upsert_account_by_id(account_id: &[u8; 32]) -> Account` — idempotent insert.**

- [ ] **Step 4: Update every consumer.** The `pairwise` table's foreign key (or join column) shifts from `account_key` to `account_id`.

- [ ] **Step 5: Commit.**

### Task 4: Drop `pepper` from `BotsRuntime`

**Files:**
- Modify: `crates/siwq-rp/src/config.rs` — `BotsRuntime` struct
- Modify: `apps/api/src/config.rs` — env-var loading
- Modify: `apps/api/src/lib.rs` — startup wiring

- [ ] **Step 1: Search for every reference to `pepper` / `SIWQ_OIDC_PEPPER` in the codebase.**

- [ ] **Step 2: Delete each.** Including the `Config::oidc_pepper` field, the startup assertion that pepper must be set, the env var doc, the dev-mode seed.

- [ ] **Step 3: Run `cargo build --workspace`.** Expect green.

- [ ] **Step 4: Commit.**

### Task 5: Wire the committee client into `OidcState` at startup

**Files:**
- Modify: `apps/api/src/lib.rs` — startup
- Modify: `apps/api/src/oidc/mod.rs` — `OidcState`

- [ ] **Step 1: Add a `SIWQ_COMMITTEE_ENDPOINT` env var (URL).** Required.

- [ ] **Step 2: At startup, instantiate `Arc<CommitteeClient>` and pass to `OidcState`.**

- [ ] **Step 3: Add a startup health-check:** call `committee.ping()` (or equivalent) — if it fails, log a warning but proceed (the IdP can boot without a live committee; verification just fails at request time).

- [ ] **Step 4: Commit.**

### Task 6: Delete the 3a/3b code surface

**Files (per Phase 0 recon §):**
- `apps/api/src/oidc/authorize.rs` — privacy/adult branches (done in Task 2)
- `apps/api/src/oidc/jwt.rs` — `age_over_18` field, ACR `eidas-qes-personhood`
- `apps/api/src/oidc/discovery.rs` — remove `eidas-qes-personhood` from `acr_values_supported`
- `apps/api/src/oidc/token.rs` — `requires_adulthood()` consumer
- `apps/api/tests/privacy_flow.rs` — delete entire file
- `apps/api/tests/adulthood_flow.rs` — delete entire file
- Inline `mod tests` blocks in `clients.rs`, `discovery.rs`, `jwt.rs` — prune adult/privacy assertions

- [ ] **Step 1: Locate each.**

- [ ] **Step 2: Delete (whole files) or prune (inline blocks).**

- [ ] **Step 3: Run `cargo test -p siwq-api`.** Expect green.

- [ ] **Step 4: Commit.**

### Task 7: Reject pre-v2 blobs

**Files:**
- Modify: `apps/api/src/oidc/authorize.rs` (or wherever the blob parse happens)

- [ ] **Step 1: After parsing, reject any blob with `schema != 17`.** This was already going to happen via type system after Task 2, but make it explicit with a clear error.

- [ ] **Step 2: Add a test:** submit a v16 blob → `access_denied` with reason "unsupported blob schema".

- [ ] **Step 3: Commit.**

### Task 8: Integration test — full v17 happy path against a mock committee

**Files:**
- Create: `apps/api/tests/v17_happy_path.rs`

- [ ] **Step 1: Write the test.** Spin up `siwq-api` with a mock committee client (returns `EnrollOutcome::NewAccount`). Drive the full prove → /authorize/verify → /token flow. Assert: account row created with the mock-returned account_id, pairwise minted, ID token has `acr = eidas-qes` and `amr = ["qes", "zkp", "fhe"]`.

- [ ] **Step 2: Commit.**

### Task 9: Integration test — returning user yields same account_id

**Files:**
- Create: `apps/api/tests/v17_returning_user.rs`

- [ ] **Step 1: Mock committee returns `ExistingAccount` with a fixed account_id; assert IdP doesn't create a new row, reuses existing.**

- [ ] **Step 2: Commit.**

### Task 10: Integration test — committee-down returns 503

**Files:**
- Create: `apps/api/tests/v17_committee_down.rs`

- [ ] **Step 1: Mock committee client returns timeout; assert /authorize/verify returns 503 (or the v2-spec-aligned `service_unavailable` error code), and no `accounts` row is written.**

- [ ] **Step 2: Commit.**

---

## Test gates before reporting `DONE`

- `cargo test -p siwq-api` — green
- `cargo test --workspace` — green (no cross-crate regression)
- `cargo clippy --workspace --all-targets -- -D warnings` — green
- All 3 v17 integration tests pass (Tasks 8-10)
- A v16 blob is rejected with `access_denied` (Task 7)
- `web` confirms the wasm-bindgen + island shape compiles against the new types
- `integrate` runs the cross-stream verification matrix

---

## Coordination

- **`circuits` Task 3:** the `PublicBlob` field rename (`enroll_nullifier` → `tax_id_commitment`) lands in their commit; coordinate the timing so this stream doesn't drift.
- **`fhe-ops` Task 5:** the `CommitteeClient` typed RPC; this stream consumes the crate as-is. If signature changes, coordinate.
- **`web` Task 5:** the `/authorize/verify` request shape may change; coordinate.

---

## Out of scope

- The circuit itself (`circuits`).
- The committee deployment (`fhe-ops`).
- The web prover bundle (`web`).
- Browser e2e (`integrate` + `web`).
- Project 4 bot updates (none needed — proof bytes are opaque to bots).
