# rust-core Phase-0 recon — 5a private-by-default

> **Role:** `rust-core` (one of five 5a workers).
> **Scope:** `crates/p7s/`, `apps/api/src/verifier.rs`, `apps/api/src/oidc/`,
> `apps/api/src/db.rs`, `apps/api/src/clients.rs`, `apps/api/src/public_blob.rs`.
> **Mode:** read-only on production code; this file is the only edit.

---

## 1. v16 / schema-16 / public-input couplings in `crates/p7s` and `apps/api`

### crates/p7s — blob ABI

The v16 wire format is a frozen ABI inside `crates/p7s/src/blob.rs`:

- `crates/p7s/src/blob.rs:33` — `const BLOB_SCHEMA_VERSION: u32 = 16;`
- `crates/p7s/src/blob.rs:52` — `pub const WITNESS_BLOB_LEN: usize = 4912;`
- `crates/p7s/src/blob.rs:56` — `pub const PUBLIC_BLOB_LEN: usize = 165;` (v16 layout `4 schema | 32 ctx_hash | 32 nonce | 32 enroll_nullifier | 65 issuer_pk`)
- `crates/p7s/src/blob.rs:67` — `const BLOB_SCHEMA_VERSION_PRIVACY: u32 = 17;` (3a privacy — to be deleted)
- `crates/p7s/src/blob.rs:73` — `pub const WITNESS_BLOB_LEN_PRIVACY: usize = WITNESS_BLOB_LEN;`
- `crates/p7s/src/blob.rs:78` — `pub const PUBLIC_BLOB_LEN_PRIVACY: usize = PUBLIC_BLOB_LEN - 32;` (133 B; **5a will rebuild this as v17 = 197 B with `client_context`**)
- `crates/p7s/src/blob.rs:92` — `const BLOB_SCHEMA_VERSION_ADULT: u32 = 18;`
- `crates/p7s/src/blob.rs:95` — `const BLOB_SCHEMA_VERSION_PRIVACY_ADULT: u32 = 19;`
- `crates/p7s/src/blob.rs:99-111` — `WITNESS_BLOB_LEN_ADULT = WITNESS_BLOB_LEN + 4`, `PUBLIC_BLOB_LEN_ADULT = PUBLIC_BLOB_LEN + 4`, etc.
- `crates/p7s/src/blob.rs:130` — `pub fn to_v18_adult_blobs(...)` (adult; orthogonal to 5a, but it composes on top of v16 — out of scope for `rust-core` but the asset map will need to be revisited if v18/v19 are kept post-5a)
- `crates/p7s/src/blob.rs:173` — `pub fn to_v19_privacy_adult_blobs(...)` (**privacy+adult — delete with 3a removal**)
- `crates/p7s/src/blob.rs:215` — `pub fn to_v17_privacy_blobs(...)` (**3a privacy — delete; the spec reuses schema 17 for the new private-by-default blob, so this entire function is replaced, not patched**)
- `crates/p7s/src/blob.rs:321` — `pub fn to_v16_blobs(...)` (**delete: v16 is deprecated per spec**)
- `crates/p7s/src/blob.rs:556-575` — `blob_length_constants_match_field_sums` unit test (rewrite for v17)
- `crates/p7s/src/lib.rs:18-23` — public re-exports: `to_v16_blobs, to_v17_privacy_blobs, to_v18_adult_blobs, to_v19_privacy_adult_blobs, PUBLIC_BLOB_LEN, PUBLIC_BLOB_LEN_ADULT, PUBLIC_BLOB_LEN_PRIVACY, PUBLIC_BLOB_LEN_PRIVACY_ADULT, WITNESS_BLOB_LEN, WITNESS_BLOB_LEN_ADULT, WITNESS_BLOB_LEN_PRIVACY, WITNESS_BLOB_LEN_PRIVACY_ADULT` — to be replaced with `to_v17_blobs`, `PUBLIC_BLOB_LEN`, `WITNESS_BLOB_LEN` (per spec §"The /authorize flow").
- `crates/p7s/src/outputs.rs:14-15` — `DS_TAG_ENROLL_NULLIFIER: u8 = 0x02` and `ENROLL_DOMAIN_SEP: &[u8; 16] = b"zk-eidas-enroll!"`. The 5a circuit folds `client_context` into the nullifier hash with a v17 domain tag — coordinate with `circuits` on exact tag bytes. **The host-side `enroll_nullifier_v13` will need a `client_context` argument or be removed entirely** (the spec says invariant 12.b derivation moves into-circuit and is folded with v17 tag — the host helper may become dead code).
- `crates/p7s/src/outputs.rs:23` — `pub fn enroll_nullifier_v13(stable_id: &[u8])` — current global derivation; replace or remove.
- `crates/p7s/src/outputs.rs:38` — `pub fn enroll_nullifier_v12(stable_id: &[u8; 16])` — KAT wrapper; remove with v13 helper.
- `crates/p7s/src/blob.rs:395` — `let enroll_nullifier = outputs::enroll_nullifier_v13(stable_id);` (host-side derivation injected into v16 public blob — this is the line that *moves into the circuit* in v17).

### apps/api — verifier asset map

- `apps/api/src/verifier.rs:32-35` — `static P7S_CIRCUIT_ZST` includes `p7s_circuit.bin.zst` (v16 asset — replace with v17 asset, see Task 9 in plan).
- `apps/api/src/verifier.rs:38-41` — `static P7S_CIRCUIT_PRIVACY_ZST` includes `p7s_circuit_privacy.bin.zst` (**delete**; the new v17 asset replaces both v16 and v17-privacy).
- `apps/api/src/verifier.rs:44-47` — `P7S_CIRCUIT_ADULT_ZST` (v18; out of scope for `rust-core`, but the orchestrator may decide adult composition needs a v20).
- `apps/api/src/verifier.rs:50-53` — `P7S_CIRCUIT_PRIVACY_ADULT_ZST` (**delete** with 3a removal).
- `apps/api/src/verifier.rs:56-108` — `pub struct ProofVerifier` (v16) — keep, but its constructor now decodes the v17 asset.
- `apps/api/src/verifier.rs:116-154` — `pub struct PrivacyVerifier` (**delete**).
- `apps/api/src/verifier.rs:162-169` — `pub fn embedded_privacy_verifier()` (**delete**).
- `apps/api/src/verifier.rs:215-249` — `pub struct PrivacyAdultVerifier` + impl (**delete**).
- `apps/api/src/verifier.rs:262-269` — `pub fn embedded_privacy_adult_verifier()` (**delete**).

The circuit assets live at `crates/longfellow/circuits/`:
```
mdoc_circuit.bin.zst
p7s_circuit.bin.zst             ← v16, to be replaced with v17 (per spec: single asset)
p7s_circuit_adult.bin.zst        ← v18 (3b orthogonal)
p7s_circuit_privacy.bin.zst      ← v17 3a (delete after circuits team regenerates)
p7s_circuit_privacy_adult.bin.zst ← v19 3b+3a (delete)
```

### apps/api — public-blob parser

`apps/api/src/public_blob.rs` is the single source of truth for blob parsing:

- `apps/api/src/public_blob.rs:7-22` — v16 layout doc (165 B)
- `apps/api/src/public_blob.rs:35-41` — field-length constants
- `apps/api/src/public_blob.rs:48-59` — `pub struct PublicInputs { context_hash, nonce, enroll_nullifier, issuer_pk }` — **add `client_context: [u8; 32]`**
- `apps/api/src/public_blob.rs:66-75` — `pub fn parse(...)` (v16 parser; rewrite for v17 197-B layout)
- `apps/api/src/public_blob.rs:77-91` — `pub struct PrivacyPublicInputs` (**delete**)
- `apps/api/src/public_blob.rs:98-106` — `pub fn parse_privacy(...)` (**delete**)
- `apps/api/src/public_blob.rs:108-129` — `pub struct AdultPublicInputs` (3b; out of scope but folds in `enroll_nullifier`/`reference_date` — needs `client_context` too when adult composes onto v17 — flag for orchestrator)
- `apps/api/src/public_blob.rs:131-146` — `pub fn parse_adult(...)`
- `apps/api/src/public_blob.rs:148-176` — `pub struct PrivacyAdultPublicInputs` + `pub fn parse_privacy_adult` (**delete**)

The actual byte-level parser lives in `longfellow::p7s_zk::parse_public_blob`, `longfellow::p7s_zk::privacy::parse_public_blob_privacy`, `longfellow::p7s_zk::adult::parse_public_blob_adult`, `longfellow::p7s_zk::adult::parse_public_blob_privacy_adult` — `circuits` owns those; `rust-core` consumes whatever `circuits` exposes for v17.

---

## 2. The `/authorize` GET + `/authorize/verify` POST flow today

`apps/api/src/oidc/authorize.rs` (827 lines).

### GET /authorize (lines 41-111)

1. Resolve `client_id` (`apps/api/src/oidc/authorize.rs:47-55`) — `hard_error` (no redirect) on missing/unknown.
2. Reject pending/rejected clients as if unknown (`:58-60`).
3. Validate `redirect_uri` exact-match (`:63-68`) — `hard_error` until both fields are validated.
4. From here, redirect-based errors (`error_redirect`) are safe: `response_type=code` (`:74-76`), `scope=openid` (`:77-83`), PKCE `code_challenge` + `code_challenge_method=S256` (`:84-89`).
5. **Adulthood pin (3b):** if `client.requires_adulthood()`, compute `reference_date = util::reference_date_today_utc()` (`:97-100`).
6. Serve `login_page(...)` (`:101-110`) which builds an HTML page embedding the `#siwq-oidc-context` JSON island (lines 743-783).

The JSON island today (`authorize.rs:752-772`) carries: `client_id, client_name, redirect_uri, state, nonce, code_challenge, code_challenge_method, challenge_url, submit_url, mode, require_adulthood, reference_date`. **5a edits:** drop `mode`, add `client_context = SHA-256("siwq-client-v1" || client_id)` (hex).

### POST /authorize/verify (lines 148-188)

Re-validates `client_id` + `redirect_uri` from the untrusted body (hard JSON errors), then calls `run_authentication`. Three outcomes:
- `Code(code)` → `redirect_json` with `?code=...`
- `ConsentRequired(ticket)` → JSON `{consent_required, client_name, logo_uri, ticket}`
- `Err(reason)` → `redirect_json` with `?error=access_denied`

### The four-way switch — `run_authentication` (lines 309-332)

```
match (client.is_privacy(), client.requires_adulthood()) {
    (false, false) => run_regular_authentication        // authorize.rs:319-321
    (true,  false) => run_privacy_authentication        // authorize.rs:322-324
    (false, true)  => run_adult_authentication          // authorize.rs:325-327
    (true,  true)  => run_privacy_adult_authentication  // authorize.rs:328-330
}
```

These four branches:
- `run_regular_authentication` — `authorize.rs:361-429` — parses v16 (165 B) via `public_blob::parse`, verifies via `state.app.verifier` (v16 ProofVerifier), resolves account → consent or `Code`.
- `run_privacy_authentication` — `authorize.rs:437-483` — parses v17 (133 B) via `public_blob::parse_privacy`, verifies via `verifier::embedded_privacy_verifier()`, mints random subject, always `ConsentRequired`. **DELETE.**
- `run_adult_authentication` — `authorize.rs:511-582` — parses v18 (169 B) via `public_blob::parse_adult`, pins `reference_date`, verifies via `verifier::embedded_adult_verifier()`, regular-shape account/consent.
- `run_privacy_adult_authentication` — `authorize.rs:590-636` — parses v19 (137 B), random subject. **DELETE.**

**5a collapse:** the switch becomes 2-way (`requires_adulthood`). The non-adult branch parses the v17 197-B layout (the new 5a one), verifies the anti-grinding `client_context` equality, resolves account, etc. The adult branch is unchanged in shape but needs `client_context` folded in too (out of scope for `rust-core` Phase 2 strictly per plan — flag to orchestrator).

Shared helpers used by all four branches:
- `consume_and_check_freshness` — `authorize.rs:339-355` — consumes the challenge row, checks nonce + context_hash bind.
- `check_reference_date_pin` — `authorize.rs:491-504` — adult-only.
- `mint_code_for` — `authorize.rs:640-653` — pairwise sub + code mint.

### Consent decision — `grant_consent` (lines 259-293)

`apps/api/src/oidc/authorize.rs:268` — `if client.is_privacy() { ... }` — the privacy branch hex-encodes the random subject bytes and mints a code with no `consents` row; the regular branch records consent and mints normally. **5a: delete the `is_privacy()` branch — collapse to the regular path.**

### ID-token ACR mint — `apps/api/src/oidc/token.rs:78-92`

```rust
let acr = if client.is_privacy() {
    "eidas-qes-personhood"
} else {
    "eidas-qes"
};
```

**5a: collapse to `let acr = "eidas-qes";`** (spec §"ID token").

### Discovery — `apps/api/src/oidc/discovery.rs:32`

```rust
"acr_values_supported": ["eidas-qes", "eidas-qes-personhood"],
```

**5a: drop `"eidas-qes-personhood"`** (Task 7 in plan).

---

## 3. sqlx migration directory + naming convention

**There is no migration directory.** This codebase does **not** use sqlx CLI migrations (`migrations/NNNN_*.sql`). Migrations are an inline Rust array of `CREATE TABLE IF NOT EXISTS` statements in `apps/api/src/db.rs:36-148`:

```rust
const MIGRATIONS: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS challenges (...)",
    "CREATE TABLE IF NOT EXISTS relying_parties (...)",
    "CREATE TABLE IF NOT EXISTS accounts (...)",
    ...
];

async fn migrate(pool: &SqlitePool) -> anyhow::Result<()> {
    for stmt in MIGRATIONS {
        sqlx::query(stmt).execute(pool).await?;
    }
    Ok(())
}
```

Per the existing doc comment (`apps/api/src/db.rs:18-35`), every prior schema change has been treated as a **hard fork**: bumping a column on an existing table is impossible with `CREATE TABLE IF NOT EXISTS`, so the docs say a stale DB file must be **deleted, not migrated**. v16 → 2a, 2a → 2b, 2b → 3a, 3a → 3b were all hard forks.

> **This breaks Task 5 + Task 6 of the plan as written.** The plan calls for `apps/api/migrations/<N>_drop_mode_column.sql` and `<N+1>_truncate_v16_accounts.sql`. That convention doesn't exist here. Two options for Phase 2:
>
> 1. **(matches existing convention)** Treat 5a as another hard fork: drop the `mode` column from the `relying_parties` `CREATE TABLE IF NOT EXISTS` definition in `db.rs:59-71`, document that pre-5a DBs must be deleted, and `accounts`/`pairwise`/`consents` are empty-by-fresh-DB. **No `ALTER TABLE` migration step at all.** Matches §Migration of the spec's claim "pre-launch — no production accounts exist".
> 2. **(deviates from convention, follows plan literally)** Add a new mechanism — either real sqlx file migrations, or an append-only `MIGRATIONS` array with `ALTER TABLE` statements that are also idempotent. This requires bookkeeping (`PRAGMA user_version`? a `schema_migrations` table?) because the array is re-applied on every startup.
>
> **Recommendation to orchestrator:** option (1). The hard-fork pattern is consistent with the codebase, the spec explicitly accepts a truncate at cut-over, and we are pre-launch. The plan's "migration files" can be reframed as a single edit to the inline `MIGRATIONS` constant — no `ALTER TABLE`, no `DROP COLUMN`, no `DELETE` statements. **Awaiting orchestrator decision before Phase 2.**

---

## 4. Current `relying_parties` DDL

From `apps/api/src/db.rs:59-71`:

```sql
CREATE TABLE IF NOT EXISTS relying_parties (
    client_id         TEXT    PRIMARY KEY,
    client_name       TEXT    NOT NULL,
    redirect_uris     TEXT    NOT NULL,
    client_secret     TEXT,
    created_at        TEXT    NOT NULL,
    status            TEXT    NOT NULL DEFAULT 'pending',   -- pending | approved | rejected
    operator_email    TEXT,
    logo_uri          TEXT,
    rejection_reason  TEXT,
    mode              TEXT    NOT NULL DEFAULT 'regular',   -- regular | privacy
    require_adulthood BOOLEAN NOT NULL DEFAULT 0
)
```

**Post-5a target DDL** (under option (1) above):

```sql
CREATE TABLE IF NOT EXISTS relying_parties (
    client_id         TEXT    PRIMARY KEY,
    client_name       TEXT    NOT NULL,
    redirect_uris     TEXT    NOT NULL,
    client_secret     TEXT,
    created_at        TEXT    NOT NULL,
    status            TEXT    NOT NULL DEFAULT 'pending',
    operator_email    TEXT,
    logo_uri          TEXT,
    rejection_reason  TEXT,
    require_adulthood BOOLEAN NOT NULL DEFAULT 0
)
```

(drop `mode` column).

The `accounts` / `pairwise` / `consents` schemas (`db.rs:75-79`, `:82-88`, `:142-147`) are unchanged — only their *contents* are pre-launch empty after the hard fork.

---

## 5. Test files needing updates or deletion

### Tests to delete (3a privacy mode is fully removed)

- `apps/api/tests/privacy_flow.rs` (389 lines) — entire file exercises the privacy `mode`, schema-17 fixtures, `privacy_login`, `discovery_advertises_both_acr_values`, etc. **DELETE in full.**

### Tests to substantially rewrite

- `apps/api/tests/dashboard_clients.rs` — the following functions test the now-removed `mode` field:
  - `create_client_with_privacy_mode_records_it` (line 440)
  - `create_client_defaults_to_regular_mode` (line 474)
  - `create_client_rejects_an_invalid_mode` (line 507)
  - `admin_pending_view_exposes_require_adulthood` (line 705) — likely keeps `require_adulthood` portion, drop any `mode`.
  - Other functions (lines 111-355, 374-435) use `mode`-agnostic body but may assert `"mode"` in response JSON — verify.
- `apps/api/tests/adulthood_flow.rs` (467 lines) — the 4-way `(mode, require_adulthood)` dispatch test setup at lines 116-145 (`for (id, name, mode, adulthood, cb) in [...]` + the `UPDATE relying_parties SET mode = ?, require_adulthood = ? WHERE client_id = ?` direct write). Tests like `privacy_adult_login_mints_a_random_sub_with_age_over_18_claim` (line 369), `a_v17_privacy_blob_at_a_privacy_adult_client_is_rejected_at_the_parser` (line ~439). **Adult tests survive 5a in shape; the privacy+adult branch is deleted entirely.** Need careful surgery — keep the regular+adult tests, delete the privacy+adult ones.
- `apps/api/src/oidc/discovery.rs` — unit test `discovery_document_advertises_the_oidc_surface` (line 53) asserts both `"eidas-qes"` and `"eidas-qes-personhood"` — update to assert only `"eidas-qes"`.
- `apps/api/src/oidc/jwt.rs` — unit tests at lines 240-303 mint tokens with both ACR strings (e.g. line 268). Update to drop `"eidas-qes-personhood"` cases.
- `apps/api/src/clients.rs` — the `seed_dev_relying_party_is_idempotent_and_public` unit test (line 392) verifies `ClientMode::Privacy` for `DEV_RP_PRIVACY_CLIENT_ID` (lines 429-451) and for `DEV_RP_ADULT_CLIENT_ID` (lines 454-477). Delete `DEV_RP_PRIVACY_*` seed entirely; adult dev RP shifts from "privacy+adult" to plain "adult" (drop `mode`).
- `apps/api/src/oidc/authorize.rs` — the inline `tests` mod (lines 807-826) is mode-agnostic — keeps.

### Tests to spot-check (likely mode-clean already)

- `apps/api/tests/consent_flow.rs` — no `mode`/`privacy` in greps.
- `apps/api/tests/dashboard_auth.rs` — no `mode`/`privacy` in greps.
- `apps/api/tests/oidc_authorize.rs` — no `mode`/`privacy` in greps.
- `apps/api/tests/oidc_flow.rs` — no `mode`/`privacy` in greps.
- `apps/api/tests/oidc_token.rs` — no `mode`/`privacy` in greps.
- `apps/api/tests/routes.rs` — only `dev_mode` (unrelated).
- `crates/p7s/tests/*.rs` — no `mode`/`v17` references. The privacy-blob path lives in `crates/p7s/src/blob.rs::to_v17_privacy_blobs`; no dedicated unit test other than the inline `blob_length_constants_match_field_sums`.

### New tests Phase 2 needs (per plan)

- `crates/p7s/src/witness.rs` (or wherever `PublicBlobV17` lands): `v17_public_blob_roundtrips_client_context` — Task 1.
- `apps/api/src/oidc/authorize.rs` (or `tests/`): `authorize_emits_client_context_in_payload` — Task 2.
- `apps/api/src/oidc/authorize.rs`: `authorize_verify_rejects_client_context_mismatch` — Task 3.
- `apps/api/src/oidc/authorize.rs`: a v16 blob is rejected — Task 4.
- An integration test asserting the same QES at two different `client_id`s produces two different `account_key`s — spec §Verification, owned by `integrate` but `rust-core` provides the test scaffolding hook.

---

## 6. SQLite `DROP COLUMN` support

**SQLite supports `ALTER TABLE ... DROP COLUMN` from 3.35.0 (March 2021).** This codebase pins:
- `sqlx = "0.8.6"` (`Cargo.lock`)
- `libsqlite3-sys = "0.30.1"` (`Cargo.lock`), which bundles a modern SQLite (>>3.35).
- Local `sqlite3` CLI on the dev box reports `3.53.1` and `ALTER TABLE t DROP COLUMN b;` works.

So **`DROP COLUMN` is available**. The `CREATE TABLE new + INSERT SELECT + DROP TABLE old + RENAME` fallback is **not needed**.

**However:** per §3 above, the codebase doesn't use file migrations at all, so the relevant question isn't "does DROP COLUMN work" but "do we adopt a migrations system to use it?". Recommended answer: no, follow the hard-fork pattern — just remove the `mode` line from the `CREATE TABLE IF NOT EXISTS` in `db.rs`. Awaiting orchestrator confirmation.

---

## 7. `BotCoreError` / `VerifyOutcome` shape (cross-stream note)

These types live in `crates/siwq-rp/` (the bot-core facade). Not in `rust-core`'s scope, but recorded here because the plan flagged a possible consumer relationship.

From `crates/siwq-rp/src/lib.rs:13-25`:

```rust
#[derive(Debug, thiserror::Error)]
pub enum BotCoreError {
    #[error("storage error: {0}")]
    Storage(String),
    #[error("oidc error: {0}")]
    Oidc(#[from] crate::oidc::OidcError),
    #[error("state error: {0}")]
    State(#[from] crate::state::StateError),
    #[error("idp rejected the proof: {kind}")]
    IdpRejected { kind: String },
    #[error("misconfigured install: {reason}")]
    MisconfiguredInstall { reason: String },
}
```

From `crates/siwq-rp/src/core.rs:35-42`:

```rust
#[derive(Debug, Clone)]
pub struct VerifyOutcome {
    pub install: Install,
    pub chat_user_id: String,
    pub claims: VerifiedClaims,
    pub install_satisfies_claims: bool,
}
```

And `VerifiedClaims` (`core.rs:18-24`): `oidc_sub, acr, age_over_18, verified_at`.

**Relevance to 5a:** `acr` here is the *value the IdP sent in the ID token*. After 5a the only value emitted is `"eidas-qes"` — bot-core was already mode-agnostic (`install_requires_adulthood` is the only branch in `core.rs:73-83`, and it doesn't consult `acr` for the privacy/regular split). No cross-stream change needed; if the orchestrator wants to belt-and-braces, the bot can drop any code path that expected `"eidas-qes-personhood"` (greps suggest there is none in `crates/siwq-rp/`).

---

## 8. Summary of Phase 2 surface

**Files `rust-core` will modify (Phase 2):**

- `crates/p7s/src/blob.rs` — replace `to_v17_privacy_blobs` with a new `to_v17_blobs` accepting `client_context`; delete `to_v16_blobs`, `to_v18_adult_blobs` (or refactor for v17 base), `to_v19_privacy_adult_blobs`; update constants; rewrite unit test.
- `crates/p7s/src/lib.rs` — rewrite re-exports.
- `crates/p7s/src/outputs.rs` — remove or rework `enroll_nullifier_v13`/`v12`; the host no longer derives the nullifier (it moves into-circuit). Coordinate with `circuits` on the v17 domain tag.
- `apps/api/src/verifier.rs` — drop privacy + privacy-adult verifiers + assets; rewire `ProofVerifier` to load the v17 asset.
- `apps/api/src/public_blob.rs` — replace v16 `PublicInputs` + `parse` with v17 shape (add `client_context`); delete `PrivacyPublicInputs` + `parse_privacy` + `PrivacyAdultPublicInputs` + `parse_privacy_adult`.
- `apps/api/src/oidc/authorize.rs` — inject `client_context` into the island payload; collapse 4-way → 2-way switch (drop `is_privacy()` branches); add the anti-grinding equality check; drop `mode` from the island JSON.
- `apps/api/src/oidc/token.rs` — collapse `acr` mint.
- `apps/api/src/oidc/discovery.rs` — drop `"eidas-qes-personhood"`.
- `apps/api/src/clients.rs` — delete `ClientMode` enum, `RelyingParty.mode`, `is_privacy()`, `DEV_RP_PRIVACY_*` constants; remove `mode` from SQL queries; rework `seed_dev_relying_party` (regular dev RP + adult dev RP only).
- `apps/api/src/dashboard/clients.rs` — drop `mode` from `ClientRow`, `OwnedClient`, `CLIENT_COLUMNS`, `CreateBody`, `INSERT` and the view JSON.
- `apps/api/src/dashboard/admin.rs` — drop `mode` from the pending-queue SELECT + JSON.
- `apps/api/src/db.rs` — drop the `mode TEXT NOT NULL DEFAULT 'regular'` line from `relying_parties`; update doc comment to note 3b→5a is another hard fork.

**Files `rust-core` will delete (Phase 2):**

- `apps/api/tests/privacy_flow.rs` (entire file).
- The privacy+adult test functions within `apps/api/tests/adulthood_flow.rs` (surgical, not the whole file).
- The privacy circuit assets in `crates/longfellow/circuits/` are *owned by* `circuits` — `rust-core` only removes the `include_bytes!` references.

**Count:**
- Files to edit: ~13
- Files to delete: 1 (`privacy_flow.rs`)
- Migration files: **0** under hard-fork option (recommended); **2** if the orchestrator wants file-based migrations.

---

## 9. Open questions for the orchestrator

1. **Migration strategy.** Adopt sqlx file migrations (deviates from existing pattern) or treat 5a as a hard fork like every prior schema change (matches existing pattern, matches spec §Migration). **Recommend hard fork.**
2. **3b adult composition.** The spec is silent on whether v18 / v19 (adult / privacy+adult) are retained alongside v17. Reading §"Non-goals" and §"Independent of 3b" suggests adult composes on top of v17 as a future v20 — meaning the current v18 / v19 are stale and the `_adult_authentication` branches need rework. `rust-core`'s plan says adult is out of scope; **flag to orchestrator** before Phase 2 because the four-way switch collapse can't ignore v18.
3. **v17 domain tag bytes.** Spec mentions "v17 tag" inside the nullifier hash but doesn't pin the exact bytes. Charter §"Open questions for the PO" #2 already flags this — `rust-core` needs the answer before Task 1.
4. **v17 asset filename.** Per plan Task 9 step 1 — does `circuits` overwrite `p7s_circuit.bin.zst` in place, or add `p7s_circuit_v17.bin.zst`?
5. **`SIWQ_DEV` dev RPs.** `DEV_RP_PRIVACY_CLIENT_ID` and `DEV_RP_ADULT_CLIENT_ID` reference 3a-mode. Confirm `DEV_RP_PRIVACY_*` deletion and that the second dev RP for the two-RP integration test should be a fresh `siwq-dev-rp-2` (regular, same callback) — needed by `integrate`'s plan but `rust-core` owns the seed.
