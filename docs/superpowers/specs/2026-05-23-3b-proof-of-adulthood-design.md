# 3b — Proof of Adulthood Design

- **Status:** approved design, ready for implementation planning
- **Date:** 2026-05-23
- **Project:** Project 3 (verification modes) — sub-project **3b of 2**
  - 3a — verification modes: privacy / regular (done / in flight)
  - 3b — Proof of Adulthood (this spec)
- **Depends on:** 3a (the per-client `mode` field, the privacy circuit, the
  mode-dispatch verifier) and 2b (the RP client model). The two adulthood
  circuit variants build on the 3a regular (v16) and privacy circuits.

## Background

After 3a a client is `regular` or `privacy`, and every login proves a valid QES
from a trusted issuer held by a natural person. Some relying parties need one
more fact and no other: **is the visitor an adult?** An age-gated service — a
storefront, an over-18 community — must check adulthood, but has no need for the
user's identity or date of birth.

3b adds **Proof of Adulthood**: a per-client toggle, orthogonal to the
verification mode, that makes a login additionally prove the holder is at least
18 — in zero knowledge, disclosing only the `age ≥ 18` predicate, never the date
of birth itself.

### Date of birth is per-country

There is no universal date-of-birth attribute in eIDAS QES certificates. DOB
encoding is country-specific, so adulthood support is country-specific:

- **Ukraine** — QES certs carry no standalone DOB attribute. DOB is embedded in
  the **UNZR** (Унікальний номер запису в Єдиному державному демографічному
  реєстрі — the Unified State Demographic Register record number), format
  `YYYYMMDD-XXXXC`: the **first 8 digits are the date of birth**. The UNZR sits
  in the `subjectDirectoryAttributes` extension (OID `2.5.29.9`) under a
  Ukrainian attribute OID in the `1.2.804.2.1.1.1.11.1.4.*` arc (the exact OID
  is pinned from sample certs during implementation). Not every Ukrainian cert
  has a UNZR — only holders enrolled in the Demographic Register; older
  RNOKPP-only certs have none.
- **Other countries** — a different recipe each: a true X.520 `dateOfBirth`
  (OID `2.5.4.99`), or DOB embedded in another national identifier.

"Supported countries" is therefore not a config list — it is a set of
**per-country DOB-extraction adapters**, each one a circuit routing plus a parse
recipe. 3b ships exactly one adapter — Ukraine — and the per-country adapter is
the documented extension point for adding more.

## Goal

An RP operator, registering a client, can additionally require Proof of
Adulthood. Once an admin approves it, a login to that client produces a proof
that — on top of the mode's guarantees — attests the holder is at least 18.
Under-18 holders, holders whose certificate is from an unsupported country, and
holders whose certificate carries no provable DOB cannot complete the login. The
RP's ID token gains an `age_over_18: true` claim.

## Non-goals

- **A configurable age bar** — the bar is a fixed **18**.
- **Per-request adulthood** — the toggle is fixed per client.
- **Editing the toggle** — `require_adulthood` is immutable after client
  creation, like `mode`; it determines the circuit. An operator who wants a
  different setting creates a new client.
- **Countries beyond Ukraine** — the per-country adapter is the extension point;
  3b ships UA only.
- **Disclosing date of birth** — only the `age ≥ 18` predicate is ever proven;
  the DOB never leaves the prover.
- **Any change to 3a regular/privacy behavior** — a client with adulthood off
  is byte-for-byte its 3a behavior.
- **Operator-editable country capability set** — the supported-country set is
  system configuration.

## Design

### The `require_adulthood` toggle

`relying_parties` gains `require_adulthood BOOLEAN NOT NULL DEFAULT 0`. The 2b
create-client form gains the toggle; the value is shown in the admin approval
queue and reviewed with the client. It is set at creation and is **not
editable** — it, with `mode`, determines which circuit the client uses. Pre-3b
clients and the `SIWQ_DEV` dev RP default to `0` (off), so their behavior is
unchanged.

`require_adulthood` is orthogonal to `mode`: a client is one of four
combinations — `(regular | privacy) × (adulthood off | on)`.

### The system country-capability set

A config value `SIWQ_ADULTHOOD_COUNTRIES` — comma-separated ISO-3166 alpha-2
codes, default `UA`. It is **not operator-editable**. The dashboard shows the
operator which countries are supported when they enable the toggle. Enabling
adulthood for a country with no adapter is impossible: the capability set only
ever contains countries that have one.

### The adulthood circuit variants

Adulthood is a **circuit invariant** — a successful proof attests `age ≥ 18`;
nothing age-related is emitted as an output. It is **not** a separate proof: it
is an invariant added to the mode circuit, so it is bound to the same QES the
mode proof verifies.

To avoid a circuit-per-(mode × country) explosion, the country is multiplexed
**inside** the adulthood circuits:

- 3a's `regular` (v16, schema 16) and `privacy` (schema 17) circuits are
  unchanged.
- 3b adds two variants — each its base circuit plus one shared **adulthood
  invariant module**:
  - **`regular+adult`** — v16 + adulthood. **Schema 18.**
  - **`privacy+adult`** — privacy + adulthood. **Schema 19.**
- The adulthood module reads the **2-char ISO country code** from the
  serialNumber ETSI prefix (`[A-Z]{5}-`, positions 3–4 — already routed in both
  base circuits for the natural-person check) and **country-multiplexes** the
  DOB-extraction logic. Adding a country edits the two adulthood circuits and
  regenerates their assets — **no new circuit asset, no new schema**. Four
  circuit assets exist, fixed regardless of how many countries are supported.

### The adulthood invariant

For an adulthood login the circuit additionally enforces, in zero knowledge:

1. **Country gate** — the serialNumber ETSI-prefix country code must be a
   supported country. For 3b: it must equal `UA`; any other value makes the
   circuit unsatisfiable (no proof can be produced).
2. **DOB extraction (per-country recipe)** — for `UA`: route the **UNZR** value
   from the `subjectDirectoryAttributes` extension, anchored by its Ukrainian
   attribute OID (the same anchored-offset technique the serialNumber uses);
   take its first 8 ASCII digits as a `YYYYMMDD` integer `dob_int`. The witness
   blob carries a `unzr_offset_in_tbs` (u32) locating the UNZR value within
   `cert_tbs`.
3. **Age check** — with the reference date supplied as a `YYYYMMDD` integer
   `today_int`, assert `dob_int + 180000 ≤ today_int`. Because `YYYYMMDD` packs
   year/month/day in fixed-width positional fields, adding `180000` (18 years)
   and comparing as integers is an exact "born at least 18 years ago" test — no
   calendar arithmetic. (A 29-February birthday resolves as adult on 1 March of
   the 18th year; legally immaterial.)

The UNZR must be present and well-formed; a cert with no UNZR cannot satisfy the
invariant.

### Reference date

The circuit has no temporal logic today; the adulthood invariant needs "today"
as a public input. The **IdP supplies it**:

- `GET /authorize` for an adulthood client — the IdP pins `reference_date` to
  the current UTC date (`YYYYMMDD`), stashes it with the pending authorization
  request (alongside the nonce), and includes it in the `#siwq-oidc-context`
  island.
- `apps/web` feeds `reference_date` to the prover; the circuit binds it; the
  public blob carries it (4 bytes, `u32` LE).
- `POST /authorize/verify` — the IdP requires the proof's `reference_date` to
  equal the value it stashed. This is server-trusted and replay-proof (the nonce
  already enforces single use).

### Circuit / schema / blob matrix

| mode    | adulthood | circuit        | schema | public blob              |
|---------|-----------|----------------|--------|--------------------------|
| regular | off       | v16            | 16     | 165 B                    |
| privacy | off       | privacy (3a)   | 17     | 133 B                    |
| regular | on        | regular+adult  | 18     | 169 B (165 + 4 ref_date) |
| privacy | on        | privacy+adult  | 19     | 137 B (133 + 4 ref_date) |

The adult public blobs are their base blob with a trailing 4-byte
`reference_date`. The adult witness blobs are their base witness blob with a
trailing `unzr_offset_in_tbs` (u32). Schema dispatch in the verifier selects the
circuit; a proof whose schema does not match the client's `(mode,
require_adulthood)` is rejected.

### The `/authorize` flow

- `GET /authorize` — the IdP reads `mode` and `require_adulthood`, and (for an
  adulthood client) pins `reference_date`; all three go into the
  `#siwq-oidc-context` island.
- `apps/web` — the certificate is on the client (it is the prover's input), so
  for an adulthood client a **lightweight pre-prove inspection** of the cert
  (its serialNumber-prefix country and whether a UNZR is present — a small WASM
  helper, no proving) lets `apps/web` **fail fast, before running the prover**,
  with a clear message when the proof cannot succeed:
  - certificate country not in the supported set — "Proof of Adulthood here
    requires a certificate from: Ukraine. Your certificate is from: ‹XX›."
  - no UNZR in the certificate — "Your certificate does not carry a date of
    birth and cannot be used for age verification here."
  Otherwise it loads the circuit asset for the client's `(mode,
  require_adulthood)` and proves as usual. The circuit's country gate and
  UNZR requirement are the cryptographic backstop behind these UX pre-checks.
- `POST /authorize/verify` — the IdP verifies the proof against the circuit for
  the client's `(mode, require_adulthood)`, confirms the blob schema matches,
  and (for adulthood) confirms `reference_date`. An under-18 holder simply
  produces no verifying proof. The post-verify branch is otherwise the 3a path
  for the client's `mode` (regular → account/pairwise `sub`; privacy → random
  `sub`).
- A proof whose schema does not match the client's `(mode, require_adulthood)` →
  `access_denied`, redirected.

### ID token

For an adulthood client, the ID token gains the claim **`age_over_18: true`**. A
verifying proof to an adulthood client inherently means the holder is an adult
(adulthood is an invariant), so the claim is always `true` when present; it
makes the token self-describing. `acr` is **unchanged** — it stays the mode's
value (`eidas-qes` / `eidas-qes-personhood`). Adulthood is orthogonal to
identity assurance, so it is a claim, not an `acr` value. A non-adulthood client
emits no `age_over_18` claim. The discovery document is unchanged.

### Account model

Unchanged from 3a. Adulthood adds no persisted state — no new tables, no new
columns beyond `require_adulthood`. A regular+adult login writes the same
`accounts` / `pairwise` rows a regular login does; a privacy+adult login
persists nothing, exactly as a privacy login.

### Reuse and structure

- The two adulthood circuits are each a copy of their base circuit plus the
  shared adulthood-invariant module — the same subtractive/additive
  circuit-variant pattern as v16 and the 3a privacy circuit.
- The verifier, trusted-list, X.509 path validation, PKCE, authorization codes,
  and token machinery are mode- and adulthood-agnostic; only circuit selection,
  the `reference_date` check, and the `age_over_18` claim are new.
- `apps/web` extends its 3a mode branch into a `(mode, require_adulthood)`
  branch — which of the four circuit assets to load — plus the fail-fast
  pre-checks.

### Error handling

- Wrong country / no UNZR — `apps/web` fails fast with a clear message; the
  circuit gate is the backstop.
- Under-18 — no verifying proof is produced; surfaced as `access_denied`.
- Schema / mode mismatch — `access_denied`, redirected.
- `reference_date` mismatch at verify — `access_denied`.
- Everything else as 3a.

## Data model (changed, `apps/api` SQLite)

- `relying_parties` — `+= require_adulthood BOOLEAN NOT NULL DEFAULT 0`.
- No new tables.

## Configuration

- `SIWQ_ADULTHOOD_COUNTRIES` — comma-separated ISO-3166 alpha-2 codes; default
  `UA`. Not operator-editable.

## Verification / testing

- A client created with `require_adulthood = 1` carries the flag; the dashboard
  and the admin approval queue show it; the admin approves it.
- An adulthood login with an adult Ukrainian QES (UNZR present): the proof
  verifies against the `(mode)+adult` circuit; the ID token carries
  `age_over_18: true`; the post-verify account/`sub` behavior matches the
  client's `mode`.
- An under-18 Ukrainian QES → no verifying proof → `access_denied`.
- A certificate from an unsupported country, and a Ukrainian certificate with no
  UNZR → `apps/web` fails fast with the respective message; a forged proof
  against the wrong circuit → rejected.
- A non-adulthood client is byte-for-byte its 3a behavior; the `age_over_18`
  claim is absent; all 2b / 3a tests stay green.
- A regular+adult and a privacy+adult proof each carry the trailing
  `reference_date`; verify rejects a mismatched `reference_date`.
- The adulthood circuits' joint smoke gate (reload + prove + verify) is green;
  `cargo test` is green for `p7s`, `longfellow`, `siwq-api`.
- A browser e2e for an adulthood login (UA fixture identity).

## Execution / work breakdown

3b depends on 3a being complete (the `mode` field, the privacy circuit, the
mode-dispatch verifier). The circuit work depends on the 3a circuits existing
and can start as soon as 3a's circuit track lands.

- **crypto-dev** — the two adulthood circuits (`regular+adult` schema 18,
  `privacy+adult` schema 19): the shared adulthood-invariant module (country
  gate, UA UNZR routing anchored by its OID, the `dob_int + 180000 ≤ today_int`
  check, the `reference_date` public input), regenerate both assets. Pin the
  exact Ukrainian UNZR attribute OID from sample certs.
- **prover-dev** — the `crates/p7s` + `crates/longfellow` adulthood prove/verify
  paths: the adult witness blob (`+ unzr_offset_in_tbs`), the adult public blobs
  (169 / 137 B with `reference_date`), schema 18/19 parse/verify, the adult
  `js_api` prove entries, fixtures + KATs.
- **api-builder** — the `require_adulthood` field, the `SIWQ_ADULTHOOD_COUNTRIES`
  config + capability set, `(mode, require_adulthood)` → circuit selection in
  the verifier, the `reference_date` issuance + stash + check, the `age_over_18`
  claim, the create-client toggle backend.
- **web-builder** — the dashboard adulthood toggle, the `apps/web` `(mode,
  require_adulthood)` circuit branch + the country / UNZR fail-fast pre-checks
  (the pre-prove cert-inspection WASM helper is prover-dev's to expose), the
  adulthood-login browser e2e.
