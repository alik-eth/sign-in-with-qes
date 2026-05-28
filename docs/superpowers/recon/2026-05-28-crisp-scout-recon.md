# `crisp-scout` Recon — CRISP / Interfold Starter for siwq-qes v2 Pivot

- **Date:** 2026-05-28
- **Author agent:** `crisp-scout`
- **Status:** Phase 0 recon — pivot recommendation to orchestrator
- **Scope:** Read-only reconnaissance. No production code changes.
- **Spec under evaluation:** `docs/superpowers/specs/2026-05-28-5a-private-by-default-design.md`, §"CRISP v2 composition"

---

## 1. Source location

The Interfold docs site (`docs.theinterfold.com/CRISP/setup`) points at
`https://github.com/gnosisguild/enclave`. There is also a separate, older
repository `https://github.com/gnosisguild/CRISP` (last pushed 2025-04-15,
7 stars, GPL-3.0) that was the original 2024 POC. **The active line is
`gnosisguild/enclave`**, where "CRISP" now lives as a reference example app
under `examples/CRISP/`. The Interfold itself was "previously known as
Enclave" per the repo's `README.md` first paragraph — the rename is in flight
and the `enclave` package/binary names are still in transition.

For this recon I treat **`gnosisguild/enclave` as the canonical CRISP source**
and only reference `gnosisguild/CRISP` (legacy) for historical context.

| Field | Value |
|---|---|
| Canonical repo | `https://github.com/gnosisguild/enclave` |
| Tip commit (cloned 2026-05-28) | `a817b886a3482d68c9ed7882d2d794d78bc3b7e2` (2026-05-28 12:49 +0200) — `fix: missing active preset json artifact for template (#1558)` |
| Latest tag | `v0.1.15` (plus a `stable` ref pointing at it) |
| License | LGPL-3.0+ (per `LICENSE.md` and README badge) |
| Default branch | `main` |
| GitHub stars | 57 |
| Contributors | 14 (top: `ryardley` 333, `hmzakhalid` 202, `ctrlc03` 168, `auryn-macmillan` 134, `cedoor` 103) |
| Last push | 2026-05-28 (same day — actively maintained) |
| Legacy repo | `https://github.com/gnosisguild/CRISP`, tip `ebf86db1` (2025-03-20), GPL-3.0. Two-package POC (`risc0/`, `server/`, `client/`, `web-rust/`). Superseded by the example in `enclave`. |

**Verification commands used:**
- `gh repo view gnosisguild/enclave --json …`
- `git clone --depth 1 https://github.com/gnosisguild/enclave.git /tmp/crisp`
- `gh api repos/gnosisguild/enclave/tags`
- `gh api repos/gnosisguild/enclave/contributors`

**Ambiguity worth flagging to PO:** the "CRISP v2 composition" §in the 5a spec
treats CRISP as a self-contained primitive. In reality CRISP-2026 is "an
example application built on top of the Interfold protocol stack" — so the
*real* base if we pivot is Interfold/Enclave (FHE+sortition+slashing+E3
framework), not "CRISP". This changes scope: pivoting means adopting Interfold
as our infra stack, not just lifting CRISP's circuits.

---

## 2. Component inventory

LOC was counted with `find … -name '*.<ext>' | xargs wc -l` (no `tokei`/`cloc`
available in this sandbox). Numbers are blank-line-inclusive but exclude
generated artefacts (`*/target/*`, `*/node_modules/*`, `*/out/*` are not
present in the shallow clone). Totals across the whole Interfold monorepo:
~110k Rust LOC, ~35k Noir LOC, ~21k Solidity LOC, ~37k TypeScript LOC.

### 2.1 Interfold (Enclave) monorepo top-level

| Path | Role | Language | Lines (approx) | Reusable for siwq? |
|---|---|---|---|---|
| `crates/` (~50 crates) | E3 protocol stack: aggregator, ciphernode, cli, daemon-server, fhe, fhe-params, keyshare, net, sortition, dkg, evm, program-server, sdk, slashing, trbfv, wasm, zk-prover, zk-helpers, … | Rust | 98 732 | **Yes** — this is the FHE-threshold infra siwq would consume. Most reusable: `fhe`, `keyshare`, `sortition`, `net`, `aggregator`, `program-server`, `sdk`. |
| `circuits/lib/` | Shared Noir library: BFV math, polynomial, Poseidon2, commitments, parity matrix, committee_hash, ECDSA helpers | Noir | ~10 000 (rough — lib subset of 34 518 total) | **Yes, partially** — math/polynomial/commitments are reusable; the BFV-specific helpers are needed if siwq does threshold-FHE. |
| `circuits/bin/threshold/` + `circuits/bin/dkg/` | Per-ciphernode threshold ops circuits (`user_data_encryption`, `share_decryption`, `pk_generation`, `pk_aggregation`, `decrypted_shares_aggregation`, plus DKG variants) | Noir | ~12 000 | **Yes** — these run on the ciphernode side and don't need siwq changes. |
| `circuits/bin/recursive_aggregation/` | Folding circuits (`c2ab_fold`, `c3_fold`, `c4ab_fold`, `c6_fold`, `decryption_aggregator`, `dkg_aggregator`, `nodes_fold`) for batching ciphernode proofs | Noir | ~10 000 | **Yes** — infra; unmodified. |
| `circuits/bin/config/` | Compile-time parameter selection circuit | Noir | ~500 | Yes — config-only. |
| `packages/enclave-contracts/` | Solidity: `Enclave`, `CiphernodeRegistry`, `BondingRegistry`, `SlashingManager`, fee token, sortition contracts | Solidity + Hardhat | ~17 575 (across all `packages/`) | **Conditional.** Required if siwq's account-resolution path lives partly on-chain. Not required for a pure-IdP off-chain consumer. |
| `packages/enclave-sdk/` | TypeScript SDK for E3-program clients (request, query, decrypt) | TypeScript | (subset of 24 058) | Yes — client-side integration helper. |
| `packages/enclave-react/` | React hooks/components wrapping the SDK | TypeScript | (subset) | Maybe — `apps/web` is already Vite/React; could adopt. |
| `packages/enclave-dashboard/` | Reference operator dashboard | TypeScript | (subset) | Reference only — siwq has its own dashboard. |
| `packages/enclave-config/` | Shared config schema | TypeScript | (subset) | Reference only. |
| `packages/enclave-mcp/` | MCP server for agentic clients | TypeScript | (subset) | Not relevant. |
| `templates/default/` | New-E3-program template | TypeScript + Rust | 2 706 ts + 79 rs + 156 sol | **Yes** — this is the "starter" the orchestrator's plan refers to. Scaffolds a new application sitting on top of Enclave. |
| `examples/CRISP/` | Reference voting application | mixed | see §2.2 | Reference; not a direct dependency. |
| `dappnode/`, `deploy/`, `install/`, `scripts/`, `agent/` | Packaging, infra, dev tooling | mostly shell + nix | n/a | Reference for operator-side ops. |
| `docs/` | Source for `docs.theinterfold.com` | mdx | n/a | Reference. |

### 2.2 `examples/CRISP/` (the CRISP voting application — reference)

| Path | Role | Language | Lines (approx) | Reusable for siwq? |
|---|---|---|---|---|
| `examples/CRISP/circuits/bin/crisp/` | User submission proof (eligibility + encryption + signature) — the *closest analog* to a siwq prover circuit | Noir | ~150 | **Reference, not lift-and-shift.** Encodes "I hold a vote-eligible address + a signed message + a BFV-encrypted ballot." None of those map directly to "I hold a QES with a unique `tax_id`." Useful as the shape of an enrollment-side submission proof. |
| `examples/CRISP/circuits/bin/fold/` | Recursive aggregation of `crisp` submission proofs | Noir | ~200 | Reference. |
| `examples/CRISP/circuits/lib/` | CRISP-specific Noir helpers: `ciphertext_addition.nr`, `merkle_tree.nr` (20-deep eligibility tree), `ecdsa.nr` (address derivation), `utils.nr` (coefficient checks) | Noir | ~800 | Partially — ECDSA address-derive and Merkle-tree helpers are general-purpose. |
| `examples/CRISP/program/` | RISC Zero guest program (FHE tally + Noir-proof verification) | Rust (RISC Zero zkVM) | (subset of 5 982 rs) | **Reusable as tally-proof scaffold** if siwq ever wants an on-chain consumer. Pure off-chain OIDC flow doesn't need this. |
| `examples/CRISP/server/` | Coordination server (Actix-Web, alloy) | Rust | (subset of 5 982 rs) | Reference for E3-round coordination; siwq's `apps/api` is different shape. |
| `examples/CRISP/client/` | React frontend (Vite + `@crisp-e3/sdk`) | TypeScript/React | (subset of 6 804 ts) | Reference. |
| `examples/CRISP/packages/crisp-contracts/` | CRISP program contract + verifiers + Hardhat deploy | Solidity + Hardhat | 2 922 sol | Reference only (voting-specific). |
| `examples/CRISP/packages/crisp-sdk/` | TS SDK: vote/token/state/circuitInputs helpers | TypeScript | (subset) | Reference. |
| `examples/CRISP/packages/crisp-zk-inputs/` | JS wrapper over `zk-inputs-wasm` (WASM that materialises Noir witnesses from BFV plaintexts/ciphertexts) | JS + WASM | (subset) | **Reusable pattern.** siwq already does this in `apps/web` for Longfellow's prover; the structure is comparable. |
| `examples/CRISP/crates/zk-inputs` + `zk-inputs-wasm` | Rust witness builder + WASM binding | Rust | ~3 000 | Reference. |
| `examples/CRISP/crates/evm_helpers` + `crisp-utils` | Misc | Rust | ~500 | Reference. |
| `examples/CRISP/scripts/`, `enclave.config.yaml`, `docker-compose.yaml` | Dev runners + 4-node local committee config | Bash + YAML | n/a | **Reference for local-dev ciphernode standup**. The `enclave.config.yaml` documents the local committee shape (4 ciphernodes for testnet). |
| `examples/CRISP/test/` (Playwright) | E2E | TypeScript | (subset) | Reference. |
| `examples/CRISP/docs/` | App-level docs (incl. `PROOF_AGGREGATION_AND_ZK.md`) | md | n/a | Reference. |

**Counted with:**

```bash
find /tmp/crisp/<dir> -name '*.<ext>' | xargs wc -l | tail -1
```

**Headline takeaway for the inventory:** Interfold ships the FHE-threshold
substrate (~110k Rust + ~35k Noir) plus a comprehensive Solidity slashing /
sortition / bonding stack. The CRISP example is a *thin* (~6k Rust + ~7k TS +
~3k Sol + ~1k Noir) application built on top. The "starter" siwq would adopt
is closer to `templates/default/` than to `examples/CRISP/` — and the
sortition/bonding economics in `packages/enclave-contracts/` are on-chain and
non-trivial.

---

## 3. Circuit interface comparison

### 3.1 CRISP submission proof (Noir) — `examples/CRISP/circuits/bin/crisp/src/main.nr`

The CRISP submission circuit takes 18 typed Noir inputs (see source for full
list). Public vs private:

**Public inputs:**
- `prev_ct_commitment: Field` — commitment to the previous ciphertext in this slot (for receipt-freeness).
- `merkle_root: Field` — the on-chain eligibility tree root (Poseidon hashes of `(address, balance)` leaves).
- `slot_address: Field` — the Ethereum address whose slot this ciphertext occupies.
- `is_first_vote: bool` — flag controlling the prev-ct branch.
- `num_options: u32` — ballot space cardinality.

**Private inputs:**
- `prev_ct0is, prev_ct1is, sum_ct0is, sum_ct1is, sum_r0is, sum_r1is, ct0is, ct1is, k1` — BFV polynomial witnesses (`[Polynomial<N>; L]` arrays for the BFV degree `N` and modulus chain depth `L`).
- `public_key_x, public_key_y, signature, hashed_message` — secp256k1 ECDSA witness for the voter's Ethereum keypair.
- `merkle_proof_length, merkle_proof_indices, merkle_proof_siblings` — 20-deep Merkle path.
- `balance: Field` — the voter's token balance (also bound into the leaf).
- `is_mask_vote: bool` — branch flag.

**Outputs (`pub` return tuple `(Field, Field, Field)`):**
- `(ct_or_sum_commitment, ct_commitment, k1_commitment)` — two ciphertext commitments + the plaintext-coefficient commitment, all bound into the on-chain receipt.

**What the circuit asserts:**
1. Merkle membership of `(slot_address, balance)` in the eligibility tree.
2. *Either* (real-vote branch): valid BFV coefficient range vs. balance, valid ECDSA signature, address derived from the public key equals `slot_address`. *Or* (mask-vote branch): coefficients are all zero; if not first vote, prev-ct commitment matches and BFV ciphertext-addition `prev + 0 = sum` is consistent.

**Key observation:** *eligibility is "token-holder Merkle tree of pre-registered
Ethereum addresses"*. There is no notion of an external identity attestation
(QES, eID, CMS-signed declaration). The circuit assumes the eligibility tree
was built off-circuit by a trusted process (governance / contract).

### 3.2 Longfellow v16 proof (existing siwq) — `crates/longfellow/src/p7s_zk/`

**Public inputs (the 165-byte v16 blob; layout from `layout.rs`, `parser.rs`, `public_inputs.rs`):**
- `schema_version: u32 = 16` (4 bytes)
- `context_hash: [u8; 32]` — `SHA-256(context_bytes)` from invariant 9 (binds the live session via the QES-signed `signedAttrs.messageDigest`).
- `nonce: [u8; 32]` — freshness nonce.
- `enroll_nullifier: [u8; 32]` — invariant 12.b output, `SHA-256(0x02 || stable_id || ENROLL_DOMAIN_SEP)` over the X.520 `serialNumber` bytes.
- `issuer_pk: [u8; 65]` — SEC1 uncompressed point of the QTSP intermediate the cert chain validates under (invariant from v14 off-circuit-anchor redesign).

**Private witness inputs (orders of magnitude more bytes — full CMS+cert chain):**
- Signer certificate (DER), parsed: `serialNumber` (X.520 stable ID), `issuer`, `subjectPublicKeyInfo` (P-256 point), validity window.
- Issuer certificate(s) — full ECDSA-P-256 chain to a trusted QTSP intermediate / root.
- CMS structure: `signedAttrs`, `messageDigest`, signature value, signature over the live nonce-derived context.
- SHA-256 witnesses for: cert-chain TBSCertificate hashes, `signedAttrs` hash, `enroll_nullifier` preimage.
- ECDSA witnesses for the chain (issuer signs subject) and for the citizen's QES signature over `signedAttrs`.

**Output:** `enroll_nullifier` (32 B, public) + `issuer_pk` (65 B, public). All other invariants are assertions (no further public outputs).

**What the circuit asserts (12 invariants):**
1-7: Cert chain shape (validity, OIDs, key algorithm, `issuer == signer.issuer`, ECDSA chain verification).
8: Issuer's `subjectPublicKeyInfo` equals public `issuer_pk`.
9: `context_hash == SHA-256(context_bytes)` and `signedAttrs.messageDigest == context_hash`.
10: Citizen ECDSA over `signedAttrs` verifies under the signer cert's pub key.
11: Signer cert is within validity window relative to `nonce`-encoded time.
12.a: ETSI natural-person prefix on `serialNumber` (`[A-Z]{5}-`).
12.b: `enroll_nullifier` = SHA-256 of domain-separated `serialNumber` bytes.

### 3.3 5a v17 spec (proposed) — additive delta over v16

- **Adds 32 B public input** `client_context = SHA-256("siwq-client-v1" || client_id)`.
- **Modifies invariant 12.b** so `enroll_nullifier = SHA-256("siwq-v17" || tax_id_bytes || client_context)` (new domain tag, fold `client_context` in).
- **New blob layout (197 B):** `4 schema(17) | 32 context_hash | 32 nonce | 65 issuer_pk | 32 client_context | 32 enroll_nullifier`.
- **All other invariants byte-identical to v16.** No new private witnesses.

### 3.4 Pivot implication

**CRISP's circuit interface is structurally incompatible with replacing
Longfellow's.** Concretely:

1. **Eligibility predicate.** CRISP's eligibility is *Merkle-tree membership of
   a pre-registered Ethereum address with a balance*. Longfellow's eligibility
   is *"I hold a CMS-signed QES with an ETSI-natural-person serialNumber
   chaining to a trusted QTSP intermediate"*. To pivot, we either:
   (a) keep Longfellow as-is and bolt CRISP's BFV-encryption/threshold layer
       on top (composition — exactly what 5a's §"CRISP v2 composition"
       describes); **or**
   (b) port the entire QES verification (ECDSA chain, CMS parsing, X.509
       structural invariants, sha-256 witness chain) into Noir as a
       replacement for CRISP's Merkle eligibility check. That is a ~10-20k
       line Noir rewrite of work that's already done in Longfellow.

2. **Curve.** CRISP's ECDSA is over secp256k1 (Ethereum keys). Longfellow's
   QES chain is P-256. Different field, different witness shape. No drop-in.

3. **No notion of nullifier in CRISP.** CRISP's submission outputs are
   `(ct_commitment, k1_commitment)` — commitments to encrypted ciphertexts,
   not deterministic account anchors. Sybil resistance in CRISP comes from
   "one address = one slot in the eligibility tree" (off-chain governance
   builds the tree). There is no `enroll_nullifier` equivalent in CRISP's
   public surface. siwq's whole account model (`enroll_nullifier → account_key
   → pairwise_sub`) has no direct counterpart.

4. **FHE substrate is the actual value.** What CRISP/Interfold offers that
   siwq doesn't have is the *threshold-FHE substrate* (BFV polynomials,
   DKG, ciphernode threshold decryption, RISC-Zero tally-correctness
   wrapper). That substrate is reusable as a `tax_id → enrollment-secret`
   blinding service. But that's exactly the v2-composition picture in the 5a
   spec — Longfellow stays as the eligibility gate; FHE is bolted on for
   blinding.

5. **5a spec's claim of "interface invariance for v2" is corroborated.** The
   spec asserts that v2 keeps the 197-byte blob layout and just swaps the
   nullifier pre-image (`tax_id_bytes → enrolled_secret`). This is consistent
   with CRISP's actual architecture: the FHE-checked enrollment runs *out of
   band* (per-citizen, one-time, against the ciphernode committee), produces
   a commitment, and the *login* circuit then operates on that commitment. No
   change to Longfellow's CMS/X.509 invariants is required.

**Conclusion for §3:** The pivot story isn't "fork CRISP and ship it" — it's
"compose Longfellow (eligibility) with Interfold's FHE substrate (blinding)".
The 5a spec already names this. The pivot question is therefore **timing**, not
**architecture**: should we ship 5a's nullifier-folding step now (Path A) or
wait until the Interfold-backed composition is also ready (Path B)?

**Direct answer to the orchestrator's key technical question — "can CRISP's
circuit call out to existing Longfellow infrastructure, or must we port QES
verification into Noir?"**

Neither path is forced. The composition that actually fits siwq is:

- **Longfellow stays as the QES-eligibility circuit, unchanged in structure.**
  Its job is "prove I hold a valid eIDAS QES with a unique `tax_id`-derived
  stable id." It emits `enroll_nullifier` as today. *Not ported to Interfold's
  Noir codebase.*
- **A new, separate Noir enrollment circuit** (small — composable from
  Interfold's `circuits/lib`) runs *once per citizen*. It takes Longfellow's
  proof as a *committed input* (the proof has already been verified by the
  IdP off-circuit; the new circuit just commits to its `enroll_nullifier`
  output and an FHE-encrypted `tax_id_bytes` for the ciphernode committee's
  uniqueness check). It outputs a Pedersen/Poseidon commitment to a fresh
  citizen-controlled `enrolled_secret`.
- **Longfellow's login circuit (v17 with the `client_context` fold) gets
  rewired** to take `enrolled_secret` from the citizen's wallet/auth-app
  instead of recomputing it from `tax_id`. That's a ~50-line witness-input
  change inside the existing Noir circuit — the same one the 5a spec
  describes as the v2 swap.

What this means concretely:
- We do **not** port X.509 / CMS / ECDSA-P-256 parsing into Interfold-shaped
  Noir. That work stays in Longfellow.
- The "calling out" boundary is the IdP server: it verifies the Longfellow
  proof, then asks the ciphernode committee (over FHE) to check tax-ID
  uniqueness against prior enrollments. No in-circuit cross-call between
  Noir backends.
- The "circuit interface" that pivot-day-1 needs is just Interfold's *existing*
  user-submission shape (à la `examples/CRISP/circuits/bin/crisp/main.nr`)
  retargeted at "submit your enrollment ciphertext + your Longfellow nullifier
  commitment" instead of "submit your encrypted vote + your token-balance
  Merkle path."

This is the **single largest scope risk in the pivot.** The 5a spec's claim that
"v2 is a witness-derivation swap" is true only if we keep Longfellow as the
QES gate. If we drop Longfellow and try to do QES validation inside
Interfold-shaped Noir (different curves, different math libs), the work is
a multi-month rewrite. Recommendation: **do not drop Longfellow**.

---

## 4. Enrollment model comparison

### 4.1 CRISP (Interfold) — what's actually shipped today

- **Registration ceremony:** none beyond the standard ERC-20-style token
  snapshot. The whitepaper (`docs.theinterfold.com/whitepaper`) describes a
  "voter registry contract" that enforces eligibility but only through
  "conventional mechanisms — token holdings or membership lists." There is
  no enrollment circuit, no ceremony, and no citizen-controlled secret
  generated up front.
- **Citizen-side state after registration:** an Ethereum keypair (the one
  controlling the registered slot address). The whitepaper notes "voting keys
  are distinct from the keypairs a voter might use to otherwise interact
  onchain" and should be "single-use and disposable." In CRISP-example code
  the keypair is whatever browser/wallet the user uses; no enrolled secret is
  derived or stored.
- **Sybil enforcement:** one slot per registered Ethereum address in the
  on-chain eligibility Merkle tree. Building the tree is governance's
  responsibility — CRISP doesn't enforce "one human = one address." Two
  Ethereum addresses controlled by the same human = two slots = two votes.
- **JCJ fake-credentials mechanism:** **not implemented.** Searched the
  Interfold monorepo (`grep -ri 'jcj\|fake.credential\|coercion' --include='*.{rs,nr,md}'`)
  and the only hit is the README phrase "Coercion-Resistant Impartial
  Selection Protocol" in CRISP's name. The whitepaper does not reference
  JCJ either. **Receipt-freeness is achieved via a different mechanism —
  mask votes**:
  - Anyone can submit a "mask vote" — a BFV-encrypted ciphertext of zero —
    to any registered slot.
  - The `is_mask_vote` branch in `examples/CRISP/circuits/bin/crisp/main.nr`
    proves "this ciphertext encrypts zero, and the slot address is in the
    eligibility tree." No signature is required (the mask sender doesn't
    have to be the slot owner).
  - Homomorphic addition `prev_ct + mask = sum_ct` produces a fresh
    ciphertext over the same plaintext, indistinguishable from a re-vote.
  - The coerced voter can claim *any* mask vote was theirs; the coercer
    can't tell which ciphertext encoded the real vote.
  - This is **per-poll** receipt-freeness, not coercion-resistance against
    re-running an enrollment. The whitepaper also describes "key switching"
    (change voting key, re-submit) as an alternative.

### 4.2 5a (current siwq spec) — what would ship under Path A

- **No enrollment ceremony.** First login at an RP *is* first enrollment.
- **Citizen-side state after enrollment:** zero. Everything is re-derived
  from the QES cert on each login.
- **Sybil enforcement:** per-RP `enroll_nullifier` derived in-circuit from
  `tax_id_bytes || client_context` with the v17 domain tag. The IdP pepper
  protects against tax-ID dictionary attacks from RP-DB-compromise; the
  pepper itself is RP-uncorrelatable because each RP gets a structurally
  different nullifier.
- **No JCJ branch.** Coercion resistance is not claimed (§"Honest privacy
  claim" of the spec).
- **No fresh-stranger semantics within RP** (deliberate; was the 3a
  `privacy` mode, dropped).

### 4.3 Pivot implication — does CRISP's enrollment map onto siwq?

**No, not directly, and the gap is larger than the 5a spec implies.** Three
specific mismatches:

1. **CRISP has no "eligibility predicate from an external identity attestation"
   primitive.** The eligibility tree is governance-built, off-chain, by
   convention. siwq's eligibility predicate ("holds a valid QES from a trusted
   QTSP, with a natural-person ETSI serialNumber") cannot be expressed as
   a token-balance Merkle tree. **Implication:** siwq must keep Longfellow as
   the eligibility gate (§3.4 above). CRISP/Interfold provides *no analog*.

2. **JCJ is not implementation-ready in Interfold.** The 5a spec's table
   ("JCJ fake credentials" as the v2 coercion mechanism) describes a
   protocol that doesn't exist in CRISP today. The actual receipt-freeness
   mechanism in CRISP-2026 is mask votes — a *poll-specific* construction
   that requires (a) the citizen has a slot in an eligibility tree, (b)
   anyone can post zero ciphertexts to that slot, and (c) homomorphic
   addition is meaningful on the underlying plaintext. None of (a)/(b)/(c)
   maps cleanly to an OIDC login flow where each login is independent and
   there's no per-slot ciphertext history. **Implication:** the 5a spec's
   §"CRISP v2 composition" describes a JCJ pattern that v2 would need to
   *invent* on top of Interfold, not lift from CRISP. The pivot scope
   includes a new coercion-resistance design, not a port.

3. **FHE-checked tax-ID uniqueness exists as a *primitive* in Interfold but
   not as an application.** Interfold ships threshold BFV + Noir
   `share_decryption` + `pk_aggregation` + RISC-Zero tally wrappers. With
   those, "the committee FHE-decides whether a citizen-submitted encrypted
   `tax_id` matches any prior enrolment" is buildable. But the
   *application-layer pieces* — an enrollment circuit that proves
   "ciphertext is well-formed *and* I hold a valid Longfellow proof
   committing to this tax_id" — must be written from scratch. **Implication:**
   the enrollment-circuit deliverable is concrete net-new work, in scope of
   roughly the CRISP submission circuit (~150 LOC Noir + parameter selection)
   but with a *Longfellow proof commitment* as the eligibility input instead
   of a Merkle-tree path.

### 4.4 Smallest change to CRISP that supports our eligibility predicate

The minimum viable enrollment flow:

1. Citizen runs Longfellow v16 (existing) → gets `enroll_nullifier`
   (= `SHA-256(tax_id)` today, hashed once with v16 domain sep).
2. Citizen runs a new "siwq-enrollment" Noir circuit (forked from
   `examples/CRISP/circuits/bin/crisp/main.nr` shape) that:
   - Takes `enroll_nullifier`, the BFV-encryption witnesses for
     `Enc(pk_ciphernode, tax_id_bytes)`, and a fresh citizen-chosen
     `enrolled_secret`.
   - Asserts `enroll_nullifier == SHA-256(domain || tax_id_bytes)`
     (re-derived in-circuit from the now-private `tax_id_bytes`).
   - Asserts the BFV ciphertext correctly encrypts those `tax_id_bytes`
     under the ciphernode committee's public key (uses Interfold's
     `user_data_encryption` library helpers).
   - Outputs `H(enrolled_secret)` as a Pedersen/Poseidon commitment.
3. Citizen submits the enrollment proof + ciphertext to the IdP, which
   posts it to the ciphernode committee. Committee runs FHE-uniqueness
   check (no operator learns `tax_id`).
4. Citizen stores `enrolled_secret` locally (passkey/wallet). On future
   logins, the v17-equivalent login circuit takes `enrolled_secret` as the
   nullifier-derivation input instead of `tax_id`.

**Net scope estimate:**
- Enrollment Noir circuit: ~300 LOC (new).
- Enrollment server endpoint + ciphernode-talking-glue: ~1000 LOC Rust (new).
- Modify Longfellow v17 login circuit to take `enrolled_secret` instead of
  `tax_id` as the nullifier source: ~50 LOC change.
- Citizen-side secret storage (passkey wrap): ~200 LOC TS.
- Self-hosted ciphernode committee deploy: see §5.

This is feasible but is **not** "fork CRISP and ship". It's "fork Interfold,
adopt the FHE/coordination layers, write the application on top." The CRISP
example app stays as a reference for shape, not a code base to mutate.

---

## 5. Ciphernode feasibility for siwq — self-host focus

Per PO direction (R&D mode, no hard launch, self-hosting initially), this
section ignores the question "can we recruit independent operators" and asks
"what's the cheapest path to a working ciphernode committee under one
admin?"

### 5.1 Dev mode — fake proofs (the actual recommendation for Phase 2 Day 1)

The Interfold codebase has a first-class **fake-proof dev mode** that completely
bypasses RISC Zero proving:

- `crates/config/src/program_config.rs:38-46` — `default_risc0_dev_mode()`
  returns `1`. **Dev mode is the default** if config is silent. Production
  must explicitly set `risc0_dev_mode: 0`.
- `crates/support/host/src/lib.rs:50-86` — `BoundlessProvider::prove` checks
  the `RISC0_DEV_MODE` env var. When `1`, it calls `fake_prove(input)`,
  which: (a) runs the FHE computation natively (no zkVM), (b) returns the
  result + serialised journal bytes, (c) emits `seal: vec![]` (no proof).
- Locally on `examples/CRISP`: `pnpm dev:up` boots a full stack —
  Hardhat (anvil) + 5 ciphernodes (`cn1`-`cn5` on ports 9201-9205) +
  program-server + coordination-server + React client — in fake-proof
  mode. No external dependencies.
- Hardware: developer laptop. Each ciphernode is a single Rust binary;
  total RAM footprint of the 5-node committee under fake-proof mode is in
  the low hundreds of MB.

**This is the path for siwq's Phase 2 Day 1.** Get the dev-mode stack
running first, then port the application logic on top. No real cryptographic
guarantees yet; correctness check only.

### 5.2 Real-FHE, no-RISC0 mode (the "POC trust-grade" middle path)

The DKG and threshold-FHE primitives in Interfold are *Rust crates* that
do real cryptography under `cargo test`. They don't require RISC Zero. We
can run:

- A 3-of-5 (or 5-of-7) self-hosted committee with **real** BFV threshold
  decryption.
- Each ciphernode = one Fly machine, all in one org. Hardware per docs
  (`docs.theinterfold.com/ciphernode-operators`): "Linux/macOS, 4+ cores,
  16GB+ RAM, stable internet with open UDP port."
- Network: QUIC peer-to-peer between ciphernodes; the example uses ports
  9201-9205 (one per node). Fly supports UDP per app via `[[services]]`
  with `protocol = "udp"`.
- **RISC Zero stays in dev mode** (`risc0_dev_mode: 1`). The tally proof
  isn't generated; we trust the FHE result itself. For siwq's identity
  use case there's no on-chain consumer of the tally proof — the IdP
  consumes the threshold-decrypted result directly. **RISC Zero may be
  drop-able entirely from the v2 critical path** if we're off-chain only.
- Sortition/slashing contracts stay deployed on a private Anvil + a
  testnet for visibility, but are not load-bearing in the trust model
  because all ciphernodes are under one admin.

This is the "POC trust-grade" tier the PO described. **Trust diversity is
zero** (single admin can collude with self), but cryptographic correctness
is real, and the architecture is exactly the production one.

Estimated standup time, single engineer:
- Day 1: dev-mode stack on laptop (`pnpm dev:up`). 0.5 days if Foundry, Nix,
  Rust, Noir, `bb`, RISC Zero toolchains are already installed; 1.5 days
  if starting from scratch.
- Day 2-3: deploy 5 ciphernode binaries to 5 Fly machines, configure UDP
  peering, real DKG ceremony. 2 days.
- Day 4-7: deploy the on-chain contracts (registry, bonding, slashing) to
  Sepolia via the existing Hardhat scripts. Self-mint the 100 ENCL license
  bonds for our 5 nodes (we own the deploy key in this scenario). 2-3 days.

**Total: ~1 week of engineer time to a self-hosted real-FHE committee.**
Well under the 2-week dealbreaker threshold for R&D launches.

### 5.3 Production-grade mode (out of scope for v2 first cut)

- `risc0_dev_mode: 0` + Boundless market for proof generation.
- Boundless requires a Sepolia/mainnet wallet with ETH for proof requests,
  a Pinata JWT for IPFS-hosted program ELF, and (if onchain) a deployed
  consumer contract. Cost per proof is market-driven; expect $0.01-$1.00
  per RISC-Zero proof in current Boundless pricing.
- Bonding registry slashing economics become real — license bonds at risk,
  ticket purchases drive sortition probability.
- This tier is appropriate when siwq has real users, real trust diversity
  matters, and on-chain consumption is in scope. **Not Phase 2.**

### 5.4 RISC Zero in dev mode — is it skippable for v2-first?

**Yes, partially.** Reading `crates/support/host/src/lib.rs:72-86`,
`fake_prove` *still runs the FHE program* (it just doesn't wrap the result
in a zkVM proof). So `risc0_dev_mode: 1` gives us:

- ✅ Real FHE encryption / threshold decryption.
- ✅ Real Noir submission-proof verification (the Noir proofs are separate
  from RISC Zero; they happen client-side and are verified on-chain by
  ABI-generated Solidity verifiers regardless of `risc0_dev_mode`).
- ❌ No EVM-verifiable RISC Zero tally proof. The result is trusted to
  whoever runs the committee.

For siwq's identity use case, where the IdP is the trust root (not a
public blockchain), the tally proof's role is "convince an on-chain reader
the committee tallied honestly." If the IdP *is* the committee operator
(self-hosted case), the IdP already knows the tally. **RISC Zero is
optional for v2.**

This collapses one of the biggest scope items in the 5a spec's §"CRISP v2
composition" — the "RISC Zero wrapper for on-chain consumers" line. Off-chain
v2 doesn't need it.

### 5.5 Dealbreakers — what stops self-hosted ciphernode standup

1. **DKG ceremony fragility.** Each E3 program triggers a fresh DKG. If a
   ciphernode crashes mid-ceremony the round must restart. Self-hosted +
   non-replicated ciphernodes means a single Fly outage breaks the round.
   Mitigation: process supervisor + retry; acceptable for R&D, painful for
   production. This is **the highest-likelihood operational pain point**.
2. **Bonding contract assumes ENCL token + USDC fee token.** Self-hosting
   means we either (a) deploy our own ENCL+USDC mocks (already done in
   the dev profile — `Mocks/` under `examples/CRISP/packages/crisp-contracts/contracts/`)
   or (b) acquire ENCL on the Interfold mainnet/Sepolia testnet. For
   self-hosted POC, (a) is fine.
3. **Noir compile times.** The `circuits/bin/threshold/` + DKG circuits are
   non-trivial. Initial `nargo compile` on the full circuit set takes
   minutes-to-tens-of-minutes on commodity hardware. CI must cache
   compile artefacts or builds become painful.
4. **Boundless dependency in the codebase.** The `BoundlessProvider` is the
   default `ComputeProvider`. Even in dev mode, the type is loaded — we
   can't simply rip out the `boundless-market` dep. Mitigation: leave it
   in, just never call it (set `risc0_dev_mode: 1`). No real blocker.
5. **The Interfold rename in flight.** README states "Enclave was renamed to
   The Interfold" and "many repositories, packages, and CLI tools still
   use the `enclave` name while the project transitions." Forking right
   now means inheriting a half-renamed codebase. Mitigation: pin the
   fork to a specific Interfold commit (e.g., `a817b886` from 2026-05-28)
   and rename in a single follow-up after we own the fork.

### 5.6 Recruiting partners — explicitly out of scope per PO

The orchestrator's mission refocus says "willing to self-host all nodes
initially." So no recruitment cost in scope. If/when production trust
diversity matters, the Interfold project itself runs a ticket-based
sortition pool on Sepolia (`docs.theinterfold.com/ciphernode-operators/tickets-and-sortition`)
— buying 100 USDC of tickets onto an existing pool would be the
lowest-cost on-ramp later. **Not Phase 2.**

---

## 6. Cost / risk comparison — "B done right" vs "B done badly"

Per the orchestrator's refocus, the PO has chosen Path B (pivot to
CRISP/Interfold). This section is no longer Path-A-vs-Path-B; it's
**guardrails for not over-scoping a pivot that has a long runway and an
R&D mandate.**

### 6.1 The five scope cliffs

These are the cliffs that turn "scope-managed" into "scope-runaway."

| # | Cliff | Symptom | Mitigation |
|---|---|---|---|
| C1 | **Re-implementing QES in Interfold-shaped Noir.** | Engineer reads §3, decides Longfellow "doesn't fit" the new world, starts porting X.509/CMS/ECDSA-P-256 into the Interfold circuit lib. | Hard rule: **Longfellow stays unmodified** as the eligibility gate. The pivot is "compose," not "rewrite." Any work in Longfellow must be the v17 nullifier-fold change already planned for 5a — not a CRISP-shaped reimplementation. |
| C2 | **Boiling the ocean on coercion resistance.** | Trying to design + build a JCJ-like fake-credentials branch as part of v2-first because the 5a spec mentions it. | JCJ is not implemented in Interfold. Inventing it is a research project, not a build. v2-first ships *enrollment uniqueness + IdP-correlation closure*. **Coercion resistance is v3 and a separate spec.** Drop it from the v2 cut. |
| C3 | **Pulling in the Solidity bonding+slashing+sortition stack.** | Engineer follows `examples/CRISP/scripts/dev.sh`, deploys all 6 contracts (Enclave, CRISPProgram, verifiers, registries, slashing, fee token), spends weeks debugging contract deployment + ABI sync. | For self-hosted POC, the sortition/bonding contracts are **decoration**. They're load-bearing only when independent operators compete for committee slots. Phase 2 spec should pin "operator selection = config-file static list" (no sortition contract needed). Slashing/bonding can be stubbed. Skips ~17.5k LOC of Solidity from the critical path. |
| C4 | **RISC Zero in production mode.** | "Let's just enable real proofs" → suddenly the spec needs Boundless market integration, Pinata IPFS, Sepolia ETH for proof requests. Days disappear. | `risc0_dev_mode: 1` for all of v2-first. The IdP is the trust root in our model; we don't need EVM-verifiable tally proofs because there's no on-chain consumer. §5.4 explains. RISC Zero stays in the codebase but is never executed in real-prove mode. |
| C5 | **Following the Interfold rename mid-pivot.** | The upstream renames packages from `enclave-*` to `interfold-*`, our fork drifts, merge conflicts proliferate. | Pin the fork commit. Take one well-defined rebase per quarter, not "stay current." Document the upstream commit we forked from in our README. |

### 6.2 Scope-managed v2-first (what we should aim for)

| Component | LOC budget | Source | Owner |
|---|---|---|---|
| Fork of `gnosisguild/enclave` @ `a817b886` | inherited | upstream | infrastructure |
| Strip `examples/CRISP/`, `templates/`, `crisp-contracts/`, `*-dashboard/`, `*-react/` from the fork | -negative LOC | n/a | scout (Phase 2 Task 1) |
| Stub sortition+bonding+slashing (config-file static committee) | ~200 LOC Rust/TS | new | rust-core |
| New `siwq-enrollment` Noir circuit | ~300 LOC Noir | new | circuits |
| New `apps/api` enrollment endpoint + ciphernode-talking client | ~1500 LOC Rust | new | rust-core |
| Modify Longfellow v17 login circuit: `enrolled_secret` instead of `tax_id` as nullifier source | ~50 LOC Noir change | modify | circuits |
| Citizen-side `enrolled_secret` storage (passkey/wallet) | ~500 LOC TS | new | web |
| Self-host 5 ciphernodes on Fly (one org, real-FHE, dev-mode RISC0) | infra config only | n/a | rust-core + integrate |
| **Total net-new code** | **~2 500-3 000 LOC** + inherited Interfold stack | | |

This is comparable in scale to 5a as currently spec'd, plus the inherited
Interfold stack — but the inherited code is *not maintained by us* in the
long run if we play the fork discipline right.

### 6.3 Scope-runaway v2-first (what we must not do)

| Anti-pattern | LOC blast radius |
|---|---|
| Port X.509+CMS+ECDSA-P-256 into Interfold-shaped Noir to "fit the new world" | +15-25k LOC Noir, 3+ months |
| Implement JCJ fake-credentials end-to-end | +5-10k LOC Noir + Rust, 2+ months, plus a research spike |
| Deploy + maintain the full bonding/slashing/sortition Solidity stack | +17.5k LOC Solidity (inherited) maintenance burden, weeks of debugging at each upstream update |
| Real RISC Zero proving + Boundless integration | +Boundless wallet ops, Pinata storage, per-proof cost, multi-week stand-up |
| Track Interfold upstream commit-by-commit | rolling merge conflicts, no quarter-by-quarter cadence |

If any of these creep into v2-first, the pivot blows past 5a's ~3-week
budget without delivering more privacy than 5a would have.

### 6.4 Reversibility check

If v2-first turns out to be the wrong call, can we walk it back?

- **Code:** the Longfellow v16 → v17 nullifier-fold change is a small,
  well-isolated edit. Reverting v2 and shipping 5a-as-spec is a one-week
  task at any point before launch.
- **Infrastructure:** self-hosted ciphernodes are disposable (Fly machines).
  No physical key ceremony to undo.
- **Schema:** if both 5a and v2 use the same 197-byte blob layout (per the
  5a spec's claim and §3.4 above), the IdP can verify either flavour without
  schema migration.
- **Conclusion:** reversibility is **high**. The PO's choice of B is
  appropriate for R&D mode precisely because Path A is recoverable mid-build.

### 6.5 License + maintenance compatibility (orchestrator-requested addendum)

- **License:** LGPL-3.0+ (per `/tmp/crisp/LICENSE.md`). Fork-friendly for
  derivative works. Linking from a separate codebase is permitted under
  LGPL's lesser-copyleft. siwq's existing `crates/p7s`, `crates/longfellow`,
  `apps/api` keep their existing licenses (presumably the project's own
  license; not affected). Direct modifications of Interfold-derived code in
  our fork must be released under LGPL-3.0+ if redistributed. **No
  blocking license issue.**
- **Contributor agreement:** `CONTRIBUTING.md` says "we won't force external
  contributors to follow this verbatim" — i.e., no CLA, friendly to outside
  contributions and forks. Conventional Commits is preferred but not
  required.
- **Maintenance signal:**
  - Last commit: 2026-05-28 (same day as this recon).
  - PR throughput (last 30 days via `gh api repos/gnosisguild/enclave/pulls`):
    ~15 merged, ~1 open. Active.
  - External contributor `zahrajavar` had a PR merged 6 days ago
    (`feat: optimize circuits with u64 modular arithmetic`). Outside
    contributions are accepted in days, not weeks. **Maintenance signal is
    strong.**
  - Issue-tracker triage cadence: not checked in this recon. Worth a
    follow-up if siwq plans to file upstream issues.
- **"Starter for forking"-ness:** `templates/default/` is the explicit
  scaffolding template, with its own README ("complete development
  environment for building and testing applications with FHE" without
  copying core contracts). **This is what siwq should fork**, not
  `examples/CRISP/`. The CRISP example is a *demonstration*, the template
  is the *starter*.

---

## 7. Build-order recommendation

**Recommendation:** Pivot to Path B, with the discipline below. The pivot
is feasible, the dev-mode path collapses most of the risk, and the
Longfellow-as-eligibility-gate composition matches the 5a spec's stated
v2 arc almost line-for-line. **But the spec must be tightened first** — see
the "open questions" list below — because two of the v2 promises (JCJ
coercion resistance, full FHE-checked uniqueness) overreach what
Interfold ships today.

### 7.1 The first concrete deliverable — Phase 2 Task 1

> **"Stand up a self-hosted Interfold dev-mode stack locally, send a fake
> encrypted submission through it end-to-end, observe the threshold
> decryption succeed."**

Concretely, this is one engineer for ~3 days. The success criterion is:

1. Fork `gnosisguild/enclave` @ commit `a817b886` into the siwq org.
   Pin the upstream commit in a `UPSTREAM_PIN` file.
2. Run `pnpm dev:setup && pnpm dev:up` on the unmodified fork. Verify
   the 5-ciphernode local committee comes up, the Hardhat anvil is
   running, contracts deploy.
3. Run the existing `examples/CRISP` smoke test (cast one fake vote
   from the React client, observe the FHE tally, see `risc0_dev_mode: 1`
   in the logs).
4. Strip `examples/CRISP/`, `templates/`, `*-dashboard/`, `*-react/`,
   `examples/CRISP/packages/crisp-contracts/` from the fork. Verify
   the stack still boots with our trimmed surface.
5. Document: what we kept, what we dropped, what we'd need to write
   next to send our own submission (an empty payload) through the
   committee instead of CRISP's vote-encryption shape.

**Pass criterion:** the trimmed fork boots, the committee threshold-decrypts
a no-op submission, no real RISC Zero proving was performed. Single
machine, single Fly machine optional. Total time: 3 engineer-days.

After this deliverable lands, the team has working ground truth on what
Interfold actually does, and the next plan can target real deliverables
(enrollment circuit, IdP enrollment endpoint, Longfellow v17 nullifier
rewire) with credibly-bounded scope.

### 7.2 Build-order beyond Task 1 (Phase 2 sketch — not a plan, an order)

In rough sequence, each ~1 engineer-week unless noted:

1. **Phase 2 Task 1:** Dev-mode stack stood up (above).
2. **Phase 2 Task 2:** Stub committee — pin sortition to a static config
   file, deploy bonding/slashing as mocks (no real ENCL token). Drop
   `risc0_dev_mode: 0` from the configurable surface entirely.
3. **Phase 2 Task 3:** Write the `siwq-enrollment` Noir circuit
   (committed-Longfellow-nullifier + BFV-encrypted tax_id input + Pedersen
   commit to `enrolled_secret` output). ~300 LOC Noir.
4. **Phase 2 Task 4:** Modify Longfellow v17 login circuit to accept
   `enrolled_secret` as the nullifier source (50-LOC delta against the
   5a-spec'd v17 circuit; the v17 work in 5a is *not wasted* — it
   becomes Phase 2 Task 4 directly).
5. **Phase 2 Task 5:** `apps/api` enrollment endpoint that submits the
   enrollment proof + ciphertext to the committee and stores the
   commitment.
6. **Phase 2 Task 6:** Citizen-side `enrolled_secret` storage. Browser
   passkey wrap; recovery path TBD.
7. **Phase 2 Task 7:** Deploy 5 ciphernodes to Fly (one org, real
   threshold-FHE, dev-mode RISC0). 2-3 days.
8. **Phase 2 Task 8:** Browser e2e — same human at two different RPs
   produces two distinct enrolled-secret-derived `account_key`s; same
   human at the same RP twice produces one row.

**Realistic Phase 2 total: 8-10 engineer-weeks** of focused work, including
buffer for the Noir/FHE learning curve. The PO's "long runway, R&D mode"
posture matches this comfortably.

### 7.3 What v2-first explicitly does NOT include

To prevent scope creep, the v2-first deliverable explicitly defers:

- JCJ fake-credentials (research project; v3 spec).
- Real RISC Zero proving + Boundless integration (only needed for on-chain
  consumers; v3 if/when an on-chain RP appears).
- Real bonding/slashing/sortition contract deployment (only needed for
  independent operator pool; v3 or "join Interfold mainnet" follow-up).
- Per-login unlinkability within the same RP (the 5a spec lists this as a
  v2 gap; achievable via threshold-FHE re-blinding but adds scope. **Defer
  to v2.5.**).
- Multi-region trust diversity (single Fly org for POC; multi-operator is
  a deployment change, not a code change, later).

### 7.4 Risks if this recommendation is wrong

1. **JCJ-coercion-resistance reality check.** If, post-pivot, the PO
   decides coercion resistance is must-have, we discover that we have to
   *invent* it on top of Interfold (it's not lift-and-shift). That's a
   research project, not a build. We'd be a year, not 8 weeks, from
   shipping.
2. **Self-hosted committee = single point of trust.** Five Fly machines in
   one org means one IAM compromise = full decryption. For R&D this is
   stated-acceptable, but if the system gets pulled into production use
   without trust diversification, the "private-by-default" claim is
   weaker than 5a's IdP-pepper-DB model.
3. **Interfold upstream API churn.** The codebase is pre-1.0 (`v0.1.15`),
   pre-stable. Breaking changes are likely over the next year. Our
   pinned-fork strategy mitigates but doesn't eliminate; large upstream
   refactors will cost merge time.

### 7.5 Open questions the orchestrator must ask the PO before committing

These are blocking-or-clarifying questions for the PO; the orchestrator
should resolve before kicking off Phase 2 Task 1.

- **Q1:** Confirm that **coercion resistance (JCJ) is explicitly v3, not
  v2.** This is the single biggest scope lever. The 5a spec's §"CRISP v2
  composition" table puts JCJ in v2; we are recommending it move to v3.
  PO sign-off needed.
- **Q2:** Confirm that **off-chain-only is acceptable for v2.** If a
  real on-chain RP is expected during v2, RISC Zero + Boundless must be
  in scope and adds ~3 engineer-weeks.
- **Q3:** Confirm that **single-org-Fly self-hosting is acceptable for
  trust posture during R&D.** If the PO wants independent operators sooner,
  we either join Interfold's sortition pool or recruit our own, both of
  which add timeline.
- **Q4:** What's the **citizen-side `enrolled_secret` storage model?**
  Browser passkey? Wallet signature? Local-only with no recovery? This
  is the user-experience cliff and needs PO design input early.
- **Q5:** **Fork hygiene preference** — pin upstream and rebase quarterly,
  or follow main with weekly merges? PO preference informs the
  maintenance plan.
- **Q6:** What's the **expected v2-launch trust posture** (single org now,
  multi-org later) and **what trust evidence will the README make to
  users?** This shapes the "honest privacy claim" §of the v2 spec.

### 7.6 Recommended next orchestrator action

Brief the other four workers (`circuits`, `rust-core`, `web`, `integrate`)
on this recon's findings. Their existing Phase 0 recon work is **not
wasted** under Path B — the v16→v17 nullifier-fold change is still the
right change to make in Longfellow, just with `enrolled_secret` substituted
for `tax_id` as the nullifier pre-image at integration time. The
Phase-1 pivot-decision doc should be: "PO has chosen B; here are Q1-Q6 for
PO; here is the Phase 2 plan re-shaped accordingly."

---

End of `crisp-scout` recon.

