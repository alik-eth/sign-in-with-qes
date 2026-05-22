# 3b — Proof of Adulthood Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a per-client Proof of Adulthood toggle — orthogonal to the 3a verification mode — that makes a login additionally prove the holder is at least 18, in zero knowledge, from the certificate's date of birth.

**Architecture:** Adulthood is a circuit invariant, not an output. Two new circuit variants — `regular+adult` (schema 18) and `privacy+adult` (schema 19) — each their 3a base circuit plus a shared adulthood-invariant module; the holder's country is multiplexed inside, so adding a country never adds an asset. DOB extraction is per-country; 3b ships Ukraine only (DOB from the UNZR in `subjectDirectoryAttributes`). The IdP supplies the reference date as a public input. The circuit work (Tasks 1–4) parallelizes with the tail of 3a; the backend/frontend (Tasks 5–9) lands after 3a completes.

**Tech Stack:** C++ (`vendor/longfellow-zk` circuit); Rust (`crates/p7s`, `crates/longfellow`, `apps/api`); React + TypeScript (`apps/web`, `apps/dashboard`).

**Reference spec:** `docs/superpowers/specs/2026-05-23-3b-proof-of-adulthood-design.md`

**Depends on:** 3a complete — the `mode` field, the privacy circuit, the mode-dispatch verifier, the `apps/web` mode branch. The circuit tasks (1–4) are independent of 3a's backend/frontend tail and start immediately; the backend/frontend tasks (5–9) start once 3a's last task (#64) lands.

---

## Constants (consistent across all tasks)

- **Schema versions:** `16` regular (v16), `17` privacy (3a), **`18` regular+adult**, **`19` privacy+adult**.
- **Circuit assets** (`crates/longfellow/circuits/`): `p7s_circuit.bin.zst` (regular), `p7s_circuit_privacy.bin.zst` (privacy), **`p7s_circuit_adult.bin.zst`** (regular+adult), **`p7s_circuit_privacy_adult.bin.zst`** (privacy+adult).
- **Public blobs:** regular `165 B`, privacy `133 B`, **regular+adult `169 B`** (165 + 4), **privacy+adult `137 B`** (133 + 4). The trailing 4 bytes are `reference_date`, `u32` LE.
- **`reference_date`:** a `YYYYMMDD` calendar date as a `u32` integer (e.g. `2026-05-23` → `20260523`).
- **Age test (in-circuit):** `dob_int + 180000 <= reference_date_int`, all `YYYYMMDD` integers.
- **Adult witness blob:** the base witness blob plus a trailing `unzr_offset_in_tbs` (`u32` LE) locating the UNZR value within `cert_tbs`.
- **Config:** `SIWQ_ADULTHOOD_COUNTRIES`, comma-separated ISO-3166 alpha-2, default `UA`.
- **DB:** `relying_parties += require_adulthood BOOLEAN NOT NULL DEFAULT 0`.
- **ID token claim:** `age_over_18` (boolean `true`), present only for adulthood clients. `acr` unchanged.

---

## File Structure

**Circuit + host:**
- `vendor/longfellow-zk/lib/circuits/p7s/` — the adulthood-invariant module + the two adult circuit variants (a variant each of `p7s_zk.cc` and `p7s_zk_privacy.cc`).
- `crates/longfellow/circuits/p7s_circuit_adult.bin.zst`, `…_privacy_adult.bin.zst` — the two new assets.
- `crates/p7s` — adult witness (`+ unzr_offset`), adult blobs (169 / 137 B), adult parse/verify.
- `crates/longfellow` — adult layout, adult `js_api` prove + inspect exports, `circuit_data.rs` adult assets.
- `crates/circuit-tool` — the smoke gate generalized to a `(mode, adulthood)` 4-circuit selector.

**Fixtures:**
- `crates/p7s/fixtures/` (or the existing testanchor fixture location) — a UA QES fixture carrying a UNZR: an adult variant and an under-18 variant.

**`apps/api` — modified:**
- `src/db.rs` — `relying_parties += require_adulthood`.
- `src/clients.rs` — `RelyingParty.require_adulthood` + `requires_adulthood()`.
- `src/dashboard/clients.rs` — accept `require_adulthood` on client creation.
- `src/dashboard/admin.rs` — expose `require_adulthood` in the pending-queue view.
- `src/config.rs` — `SIWQ_ADULTHOOD_COUNTRIES` + the parsed capability set.
- `src/verifier.rs` — adult verifiers alongside the regular/privacy ones; a `(mode, require_adulthood)` selector.
- `src/oidc/authorize.rs` — `reference_date` pinning + island field; the adult verify branch.
- `src/oidc/jwt.rs` — the `age_over_18` claim.

**`apps/web` — modified:** `src/{App.tsx,useProver.ts,prover.worker.ts,api.ts}` — the `(mode, require_adulthood)` circuit branch + the country / UNZR fail-fast pre-checks.

**`apps/dashboard` — modified:** the create-client form — an adulthood toggle.

**New tests:** `apps/api/tests/adulthood_flow.rs`; `apps/web` e2e.

---

## Task 1: UA UNZR test fixture + attribute OID

**Owner:** prover-dev. **Independent — starts immediately.**

**Files:**
- Create: a UA QES fixture carrying a UNZR — an adult and an under-18 variant — in the existing testanchor fixture location, via the existing fixture generator.
- Modify: the fixture-generation tooling that produces `testanchor-a-binding.qkb.p7s`.

- [ ] **Step 1: Add a UNZR-bearing UA cert to the fixture generator.** Extend the synthetic-cert generator so a UA natural-person QES cert can additionally carry a **UNZR** attribute in the `subjectDirectoryAttributes` extension (OID `2.5.29.9`), under a Ukrainian attribute OID in the `1.2.804.2.1.1.1.11.1.4.*` arc, value `YYYYMMDD-XXXXC` (8-digit DOB, dash, 5 digits). The cert keeps a valid ETSI `[A-Z]{5}-` natural-person `serialNumber` with country `UA`. Pin the **exact OID** and the value's DER string type (`PrintableString` / `UTF8String`) — document both in a comment next to the generator.

- [ ] **Step 2: Generate two fixtures.** An **adult** fixture (`testanchor-unzr-adult.qkb.p7s`) with DOB `19900115` (well over 18), and an **under-18** fixture (`testanchor-unzr-minor.qkb.p7s`) with a DOB ~10 years before today. Both otherwise identical valid UA QES p7s files.

- [ ] **Step 3: Decode and verify.** Decode both fixtures; confirm the UNZR attribute is present, parses, and its first 8 chars are the expected `YYYYMMDD`. Run: `cargo test -p p7s` — expected: PASS (existing tests unaffected; new fixtures are inert until Task 3).

- [ ] **Step 4: Report the contract to crypto-dev.** Send crypto-dev: the exact UNZR attribute OID; the DER path from the `subjectDirectoryAttributes` extension to the UNZR value (so the circuit can anchor on it); the value's string type and byte layout; the two fixture paths; the adult and minor DOB values. These are what Task 2's UNZR routing anchors against.

- [ ] **Step 5: Commit.**

```bash
git add crates/p7s/fixtures
git commit -m "test(3b): UA QES fixtures carrying a UNZR (adult + under-18)"
```

---

## Task 2: Adulthood circuits (C++)

**Owner:** crypto-dev. **Blocked by Task 1** (needs the UNZR OID + a fixture to decode).

**Files:**
- Create: the adulthood-invariant module + the two adult circuit variants under `vendor/longfellow-zk/lib/circuits/p7s/` (crypto-dev's call on exact file layout — a variant each of `p7s_zk.cc` and `p7s_zk_privacy.cc`).
- Create: `crates/longfellow/circuits/p7s_circuit_adult.bin.zst`, `crates/longfellow/circuits/p7s_circuit_privacy_adult.bin.zst`.

- [ ] **Step 1: Write the shared adulthood-invariant module.** A C++ module added to a circuit that enforces, in zero knowledge:
  - **Country gate** — read the 2-char ISO country code from the `serialNumber` ETSI prefix (`[A-Z]{5}-`, positions 3–4, already routed by the natural-person check in both base circuits); assert it is a supported country. For 3b: assert it equals `UA` (an unsatisfiable constraint otherwise).
  - **UNZR routing (UA recipe)** — locate the UNZR value in `cert_tbs` via the witness-supplied `unzr_offset_in_tbs`, anchored to the Ukrainian attribute OID reported in Task 1 (the same anchored-offset + DER-tag technique the `serialNumber` uses); take its first 8 ASCII digits as the integer `dob_int`.
  - **Age check** — assert `dob_int + 180000 <= reference_date`, where `reference_date` is a new **public input** (`YYYYMMDD` integer).

- [ ] **Step 2: Build the two adult circuit variants.** `regular+adult` = the v16 circuit + the adulthood module, `kBlobSchemaVersion = 18`, transcript seed `p7s-18-hash`. `privacy+adult` = the 3a privacy circuit + the adulthood module, `kBlobSchemaVersion = 19`, seed `p7s-19-hash`. Every other invariant of each base circuit is unchanged.

- [ ] **Step 3: Regenerate the assets.** Via `circuit-tool`, dump `p7s_circuit_adult.bin.zst` and `p7s_circuit_privacy_adult.bin.zst` into `crates/longfellow/circuits/`. Confirm byte-deterministic regeneration.

- [ ] **Step 4: Verify the build.** Run: `cargo build -p circuit-tool`. Expected: clean.

- [ ] **Step 5: Report the contract to prover-dev.** Report: schemas 18 / 19; the two transcript seeds; the HASH / SIG public-input counts for each variant; the `reference_date` public-input position; the adult witness blob size and the `unzr_offset_in_tbs` field position. These are the numbers Task 3 reconciles against.

- [ ] **Step 6: Commit.**

```bash
git add vendor/longfellow-zk/lib/circuits/p7s crates/longfellow/circuits/p7s_circuit_adult.bin.zst crates/longfellow/circuits/p7s_circuit_privacy_adult.bin.zst
git commit -m "feat(circuit): 3b — adulthood circuits (schema 18 regular+adult, 19 privacy+adult)"
```

---

## Task 3: Adulthood Rust host

**Owner:** prover-dev. **Blocked by Task 2.**

**Files:**
- Modify: `crates/p7s/src/{blob.rs,witness.rs,verify.rs,lib.rs}`, `crates/longfellow/src/{js_api.rs,p7s_zk/layout.rs,p7s_zk/circuit_data.rs}`, the `p7s_zk` privacy/adult module(s).
- Test: `crates/longfellow/tests/p7s_adult_blob_kat.rs`.

- [ ] **Step 1: Write the failing KAT.** An adult prove+verify KAT for both variants: prove the Task 1 **adult** fixture against `p7s_circuit_adult` and `p7s_circuit_privacy_adult` with `reference_date = 20260523`, assert the public blobs are exactly **169 B** (`4 schema(=18) | 32 context_hash | 32 nonce | 32 enroll_nullifier | 65 issuer_pk | 4 reference_date`) and **137 B** (`4 schema(=19) | 32 context_hash | 32 nonce | 65 issuer_pk | 4 reference_date`), and that verify accepts each. Add a negative case: proving the **under-18** fixture must fail (the circuit is unsatisfiable).

- [ ] **Step 2: Run it, verify it fails.** Run: `cargo test -p longfellow --test p7s_adult_blob_kat`. Expected: FAIL (adult path absent).

- [ ] **Step 3: Implement the adult host.** Alongside the v16 and privacy paths:
  - `circuit_data.rs` — load `p7s_circuit_adult.bin.zst` + `p7s_circuit_privacy_adult.bin.zst`.
  - `layout.rs` — the adult witness/IO layout: schema 18/19, the `reference_date` public input, the `unzr_offset_in_tbs` witness field.
  - `p7s/witness.rs` — extend `build_witness` so for an adult variant it locates the UNZR in `cert_tbs` (anchored on the Task 1 OID) and writes `unzr_offset_in_tbs`.
  - `p7s/blob.rs` — `to_v18_adult_blobs` / `to_v19_privacy_adult_blobs` emitting the 169 / 137-byte blobs; parse them; reject a blob whose schema does not match the requested variant.
  - `p7s/verify.rs` + the `p7s_zk` module — `verify_adult` / `verify_privacy_adult` and their `…_with_verifier` build-once forms (mirror the 3a `verify_privacy_with_verifier` pattern — no per-request circuit decode).
  - `js_api.rs` — `p7s_prove_adult(p7s_bytes, challenge, reference_date)` and `p7s_prove_privacy_adult(p7s_bytes, challenge, reference_date)` exports.
  - `js_api.rs` — a `p7s_inspect(p7s_bytes)` export returning `{ country: string, has_unzr: bool }` (parse only, no proving) for the `apps/web` fail-fast pre-check.
  - Prefer parameterizing the shared witness/parser/prover (a schema-version arg) over duplication, as the 3a privacy host did. The v16 and privacy paths stay untouched.

- [ ] **Step 4: Run the KAT + crate gates.** Run: `cargo test -p longfellow --test p7s_adult_blob_kat`, then `cargo test -p p7s` and `cargo test -p longfellow` (no name filter). Expected: PASS, including the under-18 negative case and the v16 / privacy regressions.

- [ ] **Step 5: Report to api-builder.** Send api-builder the exact signatures: `verify_adult_with_verifier`, `verify_privacy_adult_with_verifier`, their verifier-construction halves, and the `reference_date` parameter type.

- [ ] **Step 6: Commit.**

```bash
git add crates/p7s crates/longfellow
git commit -m "feat(host): 3b — adulthood prove/verify path, 169/137-byte blobs"
```

---

## Task 4: Joint adulthood smoke gate

**Owner:** crypto-dev. **Blocked by Task 3.**

**Files:**
- Modify: `crates/circuit-tool/src/{main.rs,smoke.rs}`.

- [ ] **Step 1: Generalize the smoke selector.** Replace `circuit-tool`'s `--privacy` flag with a `(mode, adulthood)` variant selector covering all four circuits — `regular`, `privacy`, `regular+adult`, `privacy+adult` (crypto-dev's call on the exact CLI shape; a clean generalization of #59's `--privacy`).

- [ ] **Step 2: Add the adult smoke paths.** For each adult variant: reload the freshly-dumped circuit, then prove + verify an adult fixture (the Task 1 adult fixture, `reference_date` fixed) against that fresh circuit — the adult analogue of the v16 / privacy smoke. Cross-check `context_hash` / `nonce` / `issuer_pk`.

- [ ] **Step 3: Run the gate.** Run the smoke for all four variants. Expected: each PASS (reload + prove + verify).

- [ ] **Step 4: Full crate gates.** Run (real exit codes, no pipe-masking): `cargo test -p p7s`, `cargo test -p longfellow`, `cargo build -p circuit-tool`. Expected: all green.

- [ ] **Step 5: Commit.**

```bash
git add crates/circuit-tool
git commit -m "test(circuit): 3b — joint adulthood smoke gate, 4-circuit selector"
```

---

## Task 5: The `require_adulthood` field + country-capability config

**Owner:** api-builder. **Blocked by 3a complete (#64).**

**Files:**
- Modify: `apps/api/src/db.rs`, `apps/api/src/clients.rs`, `apps/api/src/dashboard/clients.rs`, `apps/api/src/dashboard/admin.rs`, `apps/api/src/config.rs`
- Test: `apps/api/tests/dashboard_clients.rs`

- [ ] **Step 1: Write failing tests.**
  - `POST /dashboard/api/clients {client_name, redirect_uris, mode, require_adulthood:true}` → the `relying_parties` row has `require_adulthood = 1`.
  - Omitting `require_adulthood` defaults to `false`.
  - `RelyingParty::requires_adulthood()` is `true` only when the column is set.
  - The edit handler does **not** accept `require_adulthood` (immutable).
  - `Config` parses `SIWQ_ADULTHOOD_COUNTRIES` into a set; unset → `{UA}`.

- [ ] **Step 2: Run tests, verify they fail.** Run: `cargo test -p siwq-api --test dashboard_clients`. Expected: FAIL.

- [ ] **Step 3: Implement.**
  - `db.rs` — `relying_parties += require_adulthood BOOLEAN NOT NULL DEFAULT 0` (another fresh-DB hard fork — note it in `db.rs` + the README).
  - `clients.rs` — add `require_adulthood: bool` to `RelyingParty` + a `requires_adulthood()` accessor; `get_client` selects it.
  - `dashboard/clients.rs` — the create handler accepts `require_adulthood` (default `false`); the edit handler does **not** (immutable, like `mode`); the client view exposes it.
  - `dashboard/admin.rs` — the pending-queue view exposes `require_adulthood`.
  - `config.rs` — add `adulthood_countries: HashSet<String>`, parsed from `SIWQ_ADULTHOOD_COUNTRIES` (comma-separated, uppercased), default `{"UA"}`.

- [ ] **Step 4: Run tests, verify they pass.** Run: `cargo test -p siwq-api --test dashboard_clients`, then `cargo test -p siwq-api` (no name filter). Expected: PASS.

- [ ] **Step 5: Commit.**

```bash
git add apps/api/src/db.rs apps/api/src/clients.rs apps/api/src/dashboard/clients.rs apps/api/src/dashboard/admin.rs apps/api/src/config.rs apps/api/tests/dashboard_clients.rs apps/api/README.md
git commit -m "feat(api): 3b — require_adulthood field + country-capability config"
```

---

## Task 6: Adulthood-aware `/authorize` + verify

**Owner:** api-builder. **Blocked by Task 4 and Task 5.**

**Files:**
- Modify: `apps/api/src/verifier.rs`, `apps/api/src/oidc/authorize.rs`, `apps/api/src/oidc/jwt.rs`
- Test: `apps/api/tests/adulthood_flow.rs`

- [ ] **Step 1: Write failing tests** (integration). Generate proofs at test time via the adult provers (mirror v16's `OnceLock` fixture-proof pattern), using the Task 1 fixtures:
  - A regular+adult `/authorize` login with the adult fixture → a code; the ID token has `age_over_18: true`, `acr = eidas-qes`, a pairwise `sub`, an account row written.
  - A privacy+adult login with the adult fixture → a code; `age_over_18: true`, `acr = eidas-qes-personhood`, a random `sub`, no account row.
  - An adulthood proof whose `reference_date` does not match the value the IdP issued → `access_denied`.
  - A non-adulthood client → no `age_over_18` claim (regression).
  - A proof whose schema does not match the client's `(mode, require_adulthood)` → `access_denied`.

- [ ] **Step 2: Run tests, verify they fail.** Run: `cargo test -p siwq-api --test adulthood_flow`. Expected: FAIL.

- [ ] **Step 3: Implement.**
  - `verifier.rs` — adult verifiers (embed `p7s_circuit_adult.bin.zst` / `p7s_circuit_privacy_adult.bin.zst`, build-once via the Task 3 `verify_adult_with_verifier` / `verify_privacy_adult_with_verifier`); a selector mapping `(mode, require_adulthood)` to one of the four verifiers.
  - `authorize.rs` — `GET /authorize`: for an adulthood client pin `reference_date` to the current UTC date (`YYYYMMDD`), carry it through the same challenge-stash mechanism the proof nonce already uses, and add it to the `#siwq-oidc-context` island. `POST /authorize/verify`: select the verifier by `(mode, require_adulthood)`, assert the blob schema matches, verify; for an adulthood client require the blob's `reference_date` to equal the stashed value (mismatch → `access_denied`). The post-verify account/`sub` branch is unchanged from 3a (keyed on `mode`).
  - `jwt.rs` — emit `age_over_18: true` in the ID token when the client `requires_adulthood()`; omit it otherwise. `acr` unchanged.

- [ ] **Step 4: Run tests, verify they pass.** Run: `cargo test -p siwq-api --test adulthood_flow`, then `cargo test -p siwq-api` (no name filter). Expected: PASS.

- [ ] **Step 5: Commit.**

```bash
git add apps/api/src/verifier.rs apps/api/src/oidc/authorize.rs apps/api/src/oidc/jwt.rs apps/api/tests/adulthood_flow.rs
git commit -m "feat(api): 3b — adulthood-aware /authorize, reference_date, age_over_18 claim"
```

---

## Task 7: `apps/web` adulthood branch + fail-fast

**Owner:** web-builder. **Blocked by Task 6** (and Task 3 for the `p7s_inspect` export — long landed by then).

**Files:**
- Modify: `apps/web/src/{App.tsx,useProver.ts,prover.worker.ts,api.ts}`

- [ ] **Step 1: Read mode + adulthood.** `apps/web` reads `mode` and `require_adulthood` (and, for an adulthood client, `reference_date`) from the `#siwq-oidc-context` island — confirm api-builder's Task 6 island fields.

- [ ] **Step 2: Fail-fast pre-check.** For an adulthood client, before running the prover, call `p7s_inspect(p7s_bytes)` and:
  - country not in the supported set → block with "Proof of Adulthood here requires a certificate from: Ukraine. Your certificate is from: ‹XX›."
  - `has_unzr` false → block with "Your certificate does not carry a date of birth and cannot be used for age verification here."

- [ ] **Step 3: Branch the prover.** `useProver.ts` / `prover.worker.ts` — select the prove export by `(mode, require_adulthood)`: `p7s_prove` / `p7s_prove_privacy` / `p7s_prove_adult` / `p7s_prove_privacy_adult`, loading the matching circuit asset. The adult exports take `reference_date` as a third argument. The prove UX is otherwise identical; the proof + blob post to `/authorize/verify` as today.

- [ ] **Step 4: Typecheck + build.** Run: `pnpm --filter @siwq/web build`. Expected: `tsc` + `vite` clean, exit 0.

- [ ] **Step 5: Commit.**

```bash
git add apps/web/src
git commit -m "feat(web): 3b — adulthood prover branch + country/UNZR fail-fast"
```

---

## Task 8: `apps/dashboard` adulthood toggle

**Owner:** web-builder. **Blocked by Task 5.**

**Files:**
- Modify: the `apps/dashboard` create-client form + `api.ts`

- [ ] **Step 1: Add the toggle.** The create-client form gains a **Require Proof of Adulthood** checkbox (default off) with a one-line explanation ("the user must additionally prove they are 18+; supported countries: Ukraine"). `api.ts` sends `require_adulthood` in the create-client request. Each client's adulthood setting shows in the client list and the admin pending-approval view (a chip, like the `mode` tag).

- [ ] **Step 2: Typecheck + build.** Run: `pnpm --filter @siwq/dashboard build`. Expected: clean, exit 0.

- [ ] **Step 3: Commit.**

```bash
git add apps/dashboard/src
git commit -m "feat(dashboard): 3b — Proof of Adulthood toggle"
```

---

## Task 9: Adulthood end-to-end

**Owner:** web-builder. **Blocked by Task 7 and Task 8.**

**Files:**
- Modify: `apps/web/e2e/authorize-flow.spec.ts`; an adulthood-enabled `SIWQ_DEV` RP seed.

- [ ] **Step 1: Seed an adulthood dev RP.** Seed a `SIWQ_DEV` privacy+adult (or regular+adult) client alongside the existing dev RPs, `status = approved`.

- [ ] **Step 2: Add the adulthood e2e.** Extend the `apps/web` e2e: drive a full browser login through the adulthood client with the Task 1 **adult** UA fixture — `GET /authorize` → fail-fast pre-check passes → adult prover → `/authorize/verify` → consent → lands at `redirect_uri?code=`. Assert (via `/token` in the harness) the ID token carries `age_over_18: true`. Add a negative case: the **under-18** fixture is rejected (no verifying proof). The existing regular / privacy cases stay green.

- [ ] **Step 3: Run.** Run: `pnpm --filter @siwq/web test:e2e`, then `cargo test -p siwq-api`. Expected: all green.

- [ ] **Step 4: Commit.**

```bash
git add apps/web/e2e apps/api/src
git commit -m "test: 3b — Proof of Adulthood end-to-end"
```

---

## Self-Review

**Spec coverage:** the `require_adulthood` toggle — per-client, immutable, dashboard + admin (Tasks 5, 8) ✓ · the system country-capability set (Task 5) ✓ · the two adult circuits — schema 18/19, country multiplexed, adulthood invariant (Task 2) ✓ · per-country UNZR DOB extraction + the UA fixture (Tasks 1, 2, 3) ✓ · the adult host — 169/137-byte blobs, `unzr_offset`, adult prove/verify, `p7s_inspect` (Task 3) ✓ · joint smoke gate (Task 4) ✓ · adulthood-aware `/authorize`, `reference_date` issue + check (Task 6) ✓ · `age_over_18` claim, `acr` unchanged (Task 6) ✓ · `apps/web` adulthood branch + country/UNZR fail-fast (Task 7) ✓ · adulthood off = byte-for-byte 3a behavior, 2b/3a tests green (Tasks 6, 9) ✓ · e2e incl. the under-18 negative (Task 9) ✓.

**Placeholder scan:** schemas 18/19, the 169/137-byte layouts, `reference_date` as `YYYYMMDD u32`, the `dob_int + 180000 <= reference_date` test, `RelyingParty.require_adulthood` / `requires_adulthood()`, the `p7s_prove_adult` / `p7s_prove_privacy_adult` / `p7s_inspect` exports, and the test assertions are all concrete. Circuit-internal details (exact C++ file layout, transcript seeds, public-input counts, the UNZR DER anchor) are crypto-dev's and prover-dev's to determine and report at the Task 2 Step 5 / Task 1 Step 4 contract handoffs — the same division of labor as the v16 and 3a plans.

**Type consistency:** `require_adulthood` / `requires_adulthood()` consistent across Tasks 5, 6, 8. Schemas `18` / `19` and the 169 / 137-byte blobs consistent across Tasks 2, 3, 6. `reference_date` (`YYYYMMDD u32`) consistent across Tasks 2, 3, 6, 7. `age_over_18` consistent across Tasks 6, 9. `p7s_prove_adult` / `p7s_prove_privacy_adult` / `p7s_inspect` consistent across Tasks 3, 7. Circuit assets `p7s_circuit_adult.bin.zst` / `p7s_circuit_privacy_adult.bin.zst` consistent across Tasks 2, 3, 4, 6.

**Execution note:** Tasks 1–4 (circuit) — prover-dev + crypto-dev — start **immediately**, in parallel with the tail of 3a (#61/#62/#64). Tasks 5–9 (backend/frontend) start once 3a's last task (#64) lands. Task 1 is the critical-path head — Task 2 blocks on it. Every `apps/api` task's commit leaves `cargo test -p siwq-api` green.
