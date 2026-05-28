# `fhe-ops` Recon — Self-Hosted Ciphernode Committee Operations (CRISP / Interfold)

- **Date:** 2026-05-28
- **Author agent:** `fhe-ops` (Phase 0, retained for Phase 2)
- **Status:** Phase 0 recon — desk research only. No FHE libraries installed, no
  benchmarks run, no production code touched.
- **Scope:** Operational concerns of standing up a self-hosted ciphernode
  committee for CRISP-based v2: process model, deployment, FHE library, threshold
  parameters, bootstrapping, cost, build order.
- **Reads-from:** 5a spec §"CRISP v2 composition";
  `docs/superpowers/recon/2026-05-28-crisp-scout-recon.md` (the architectural
  survey — this doc does **not** repeat its work); the Interfold monorepo at
  `/tmp/crisp` cloned by `crisp-scout` (commit `a817b886`); the operator docs
  pages under `/tmp/crisp/docs/pages/ciphernode-operators/` and
  `/tmp/crisp/docs/pages/internals/`.
- **Design constraints from mid-flight orchestrator update (2026-05-28):**
  (i) JCJ deferred to v3 — no fake-credentials topology required for v2;
  (ii) **off-chain only for v2** — `risc0_dev_mode: 1` permanently, no
  Boundless / on-chain verifier integration;
  (iii) **`enrolled_secret` omitted** — no citizen-side state; the ciphernode
  committee is on the **HOT PATH for every login**, not only enrollment. This
  third change is the biggest design-shaper for this recon. Every section
  below reflects it.
- **Out of scope here:** the pivot decision, the CRISP component inventory, the
  enrollment circuit shape, the circuit-interface mapping to Longfellow — all
  covered by `crisp-scout`.

This doc answers operational questions: *can we run a ciphernode committee
ourselves; if so, what does it cost in money, machines, and engineer-time; and
what's the smallest concrete thing we should build first in Phase 2?*

---

## §1 — CRISP / Interfold ciphernode operational surface

Source: `/tmp/crisp/docs/pages/ciphernode-operators/running.mdx`,
`/tmp/crisp/docs/pages/internals/dkg.mdx`,
`/tmp/crisp/crates/ciphernode-entrypoint.sh`,
`/tmp/crisp/crates/cli/src/`,
`/tmp/crisp/examples/CRISP/enclave.config.yaml`.

### 1.1 Process model

- **Single Rust binary per ciphernode:** `enclave` (the renamed CLI;
  installable via `enclaveup install`, or pulled as Docker image
  `ghcr.io/gnosisguild/ciphernode:latest`). Starts with `enclave start -v`.
  The binary is internally an actor system (Actix; ~50 crates including
  `aggregator`, `keyshare`, `net`, `sortition`, `fhe`, `evm`, `program-server`).
- **No separate coordinator process required for ciphernodes themselves.**
  Coordination is event-driven via on-chain `Enclave` contract events
  (`E3Requested`, `CiphernodeSelected`, `CommitteeFinalized`,
  `CiphertextOutputPublished`) and peer-to-peer libp2p gossip between nodes.
  The "coordination server" in `examples/CRISP/server/` is the *application
  layer* (CRISP-specific request submission, vote collection) and is separate
  from the ciphernodes themselves. siwq's `apps/api` will play the equivalent
  application-layer role; it is **not** part of the ciphernode process model.
- **Optional CLI supervisor** (`enclave nodes up --detach`) launches multiple
  ciphernodes on a single host (one process each). This is for local-dev
  multi-node simulation; on Fly each ciphernode is its own app/machine.
- **Control plane:** `enclave nodes ps / status / restart / stop / start <name>`
  on port `50505/TCP`, **localhost-bound by default** — explicitly documented
  as never-expose-externally. Fine for our deployment (`fly ssh` into machine
  for ops if needed).

### 1.2 Persistence model

From `running.mdx` "Data Directories" + `dkg.mdx` references to `agg_sk`,
`agg_e_sm`:

| Path | Contents | Lifetime | Loss-impact |
|---|---|---|---|
| `~/.config/enclave/enclave.config.yaml` | Chain RPC URLs, contract addresses, ports, peer list | Operator-edited | Reconfigurable from source-of-truth (config-as-code) |
| `~/.config/enclave/` (other) | Network keypair (`net_keypair`, ed25519 libp2p identity), encrypted local password | Long-lived | **Key custody item.** Losing the libp2p identity = peers reject you until you re-register; losing the password = ciphertext keystore unreadable. |
| `~/.local/share/enclave/` | Local DBs (committee history, event-sync cursor), encrypted Ethereum wallet, audit logs | Long-lived | Recoverable from re-sync, except wallet (operator's on-chain key) |
| `~/.local/share/enclave/jobs/<e3_id>/` | **Encrypted Shamir share** of the threshold secret key (`agg_sk`) and smudging-noise share (`agg_e_sm`) for each *active* E3 | **Critical.** Per-E3. Lifetime = E3 round duration. | **Slashing-grade loss.** Operator docs explicitly say: *"losing this data while participating in a committee may result in slashing."* The shares are encrypted at rest under the local password (AES-GCM), but the keyset must survive process restarts mid-round. |

**Implication for siwq:** Fly's "ephemeral by default" filesystems are
**unacceptable** for `~/.local/share/enclave/jobs/`. Each ciphernode app needs
a Fly Volume mounted at the data dir. Volume snapshots become the
restart-storm survival mechanism (see §4.4).

### 1.3 Network model

- **Transport:** libp2p over QUIC (UDP). Default port `9091/UDP` (DappNode
  default `37173/UDP`; the local-dev `enclave.config.yaml` uses `9201–9205`
  for the 5 ciphernodes). One UDP port per ciphernode.
- **Discovery:** static bootstrap peer list in `enclave.config.yaml` under
  `node.peers` — accepts `/dnsaddr/`, `/dns4/.../udp/<port>/quic-v1`, and
  `/ip4/.../udp/<port>/quic-v1` multiaddrs. The Interfold mainnet/testnet
  uses `/dnsaddr/bootstrap.enclave.gg` for discovery; **for a self-hosted
  closed committee we skip the public bootstrap and seed each node's peer
  list with the other four explicitly** (5-node fully-meshed).
- **Topology:** gossip mesh. Every ciphernode publishes
  `EncryptionKeyCreated` / `ThresholdShareCreated` / `DecryptionShareCreated`
  events to all peers; each peer locally verifies and aggregates.
- **No coordinator broker.** Aggregator is just "the elected node for this
  E3" (one specific committee member runs C5 and C7; everyone else does C0-C4
  and C6). Aggregator failure = round restart, not network failure.
- **Operator control plane:** `50505/TCP` localhost-only (documented as
  *"Do not expose this port externally"*).
- **No EVM RPC required between ciphernodes.** Each node maintains its own
  WebSocket subscription to the `enclave.config.yaml`-specified RPC URL. RPC
  outage = node misses events = potential slashing. Mitigation in §4.

### 1.4 Startup sequence (cold start)

From `crates/ciphernode-entrypoint.sh` (the Docker reference) and
`dkg.mdx` §"Registry-backed runtime config":

1. Load `config.yaml`.
2. Load secrets (`PRIVATE_KEY`, `ENCRYPTION_PASSWORD`,
   `NETWORK_PRIVATE_KEY`) from env / mounted secrets file.
3. `enclave password set` — unlocks the local keystore.
4. `enclave net set-key` — loads the libp2p identity.
5. `enclave wallet set` — loads the Ethereum operator key.
6. `enclave start -v` — main process spins up:
   - Subscribes to chain WebSocket; back-syncs events from `deploy_block`
     to head (one-time cost per fresh node; tens of seconds on Sepolia for
     siwq's deploy window).
   - **Fetches `dkgFoldAttestationVerifier` and `accusationVoteValidity`
     from the registry once at startup** and caches them for process
     lifetime (see `dkg.mdx` §"Registry-backed runtime config"). Both
     are governance-mutable on-chain and require a rolling restart to
     pick up changes — relevant for our ops playbook (§4.6).
   - Opens UDP/QUIC listener, dials peers from `node.peers`, joins gossip
     mesh.
   - Resumes any in-progress E3 (reads encrypted shares from
     `jobs/<e3_id>/`, re-emits its state-machine position).
7. Reaches `Ready` (passive — waits for `CiphernodeSelected` events).

**Cold-start time, single node, no in-flight E3:** dominated by event
back-sync from `deploy_block`. For a freshly-deployed siwq committee
(`deploy_block` only minutes ago), this is sub-minute on Sepolia public RPC.

**Cold-start time, single node, mid-round E3 resume:** the encrypted shares
exist in `jobs/`; the node re-enters its state machine at the position
recorded in its local DB. The `ThresholdKeyshare` actor's state machine
(per `dkg.mdx`) is explicitly designed to be resumable; collectors
`EncryptionKeyCollector` (60s timeout) and `ThresholdShareCollector`
(120s timeout) are short enough that a single-machine restart inside the
timeout window is recoverable, but a 3+ minute outage is not.

### 1.7 Per-login latency (NEW — hot path)

Following the mid-flight design update: **every login triggers a threshold-
FHE round-trip** (no `enrolled_secret`, so the IdP must consult the
committee to map the per-login nullifier through whatever blinding
discipline replaces it). The login critical path is therefore:

```
IdP receives proof → IdP forwards encrypted query to committee →
committee performs FHE op + threshold decrypts → IdP receives result →
IdP returns OIDC code
```

Order-of-magnitude latency budget (desk research only; **no benchmarks
run**; numbers from upstream `fhe.rs` benchmarks + the C6/C7 proof shape
in `dkg.mdx`):

| Step | Best case | Realistic POC | Notes |
|---|---|---|---|
| IdP → committee aggregator RPC | ~50ms | ~100ms | Single round-trip from IdP region to nearest ciphernode region. Fly intra-EU is ~20-50ms. |
| FHE op (single eq-check vs N prior ciphertexts) under `SecureThreshold8192` | ~10ms × N items | sub-second for N < 100 | BFV homomorphic ops are ms-scale per op; equality vs a *set* is `N` ops |
| C6 partial decryption (per node) | ~10ms FHE + 100ms-1s `bb prove` | ~1s | C6 needs one Honk proof per node, runs in parallel across the T+1 = 3 active nodes |
| Gossip + collector wait for T+1 partial decryptions | tens of ms | ~200ms | libp2p gossip with intra-EU peers |
| C7 Lagrange + decode at aggregator | ~10ms FHE + 100ms-1s `bb prove` | ~1s | One more `bb prove` |
| Committee → IdP response | ~50ms | ~100ms | symmetric to inbound |
| **End-to-end committee turnaround** | **~250ms** | **~2-3s** | The `bb prove` time for C6+C7 dominates. |

**This is the critical operational number.** If real `bb prove` on
`performance-2x` for C6 is more than ~1s, p50 login latency exceeds 2s
and the UX is bad. If C6 is sub-200ms (plausible with `performance-4x`
and Honk's improvements), p50 stays sub-second and UX is fine.

**Implication:** the committee machines may need to be `performance-4x`
(not `performance-2x`) for hot-path acceptability. We cannot answer this
without measuring. **Phase 2 Task 1 must include a login-latency
measurement** (see §7.1). If C6+C7 prove time forces us up to
`performance-4x` for all 5 nodes, monthly cost goes from ~$190 to ~$365
(§6.3). Still acceptable but worth knowing.

**p50 vs p99:** p99 will be 2-3× p50 because:
- libp2p gossip is variance-prone (tail latency from packet loss
  retransmits over QUIC).
- The slowest of T+1 = 3 partial decryptions sets the floor; with 3
  nodes contributing under variable load, the slowest tail dominates.
- Any node-restart in the window adds the 30-60s `Ready` time as a
  worst case (but we want to retry past such a node, not wait).

**Mitigation lever:** use `T+1 = 3` of N=5 (not N=3 as upstream local
default sometimes suggests). With 2 spare nodes, the aggregator can
fall back to the *fastest* 3 partial decryptions, not the only 3.
This is implicit in CRISP's protocol and is a free win at our chosen
threshold (§2.2). It's also the main argument *against* shrinking to
N=3 to save cost: under N=3 every login is gated on the slowest of 3
nodes, which is much more variance-prone than the 3rd-fastest of 5.

### 1.8 What the committee actually computes per login (model)

We do not yet have a v2 spec naming the exact FHE op. From the design
constraints (no `enrolled_secret`, per-RP nullifier still required,
per-login linkability within RP gap unaddressed in this v2 cut), the
likely shape is:

- **Per login:** citizen submits a Longfellow proof emitting
  `enroll_nullifier = hash(tax_id || client_context)` as today (v17
  spec), **plus** an FHE-encrypted ciphertext `ct = Enc(threshold_pk,
  tax_id_bytes)`.
- **IdP forwards `ct` and `client_context` to the committee.**
- **Committee:** FHE-recomputes the same nullifier construction
  homomorphically — `Enc(hash(tax_id || client_context))` — and
  threshold-decrypts to return the nullifier value. Optionally also
  performs an FHE uniqueness check against a stored set of prior
  nullifiers.
- **IdP** uses the returned nullifier to look up `account_key` (per
  5a flow, unchanged at the IdP→account layer).

Whether this is actually how v2 will be specified is the
orchestrator/spec-team's call, but the operational properties don't
depend on the precise op chosen — any per-login FHE round-trip has
roughly the cost characteristics in §1.7. **If the v2 spec ends up
batching multiple logins into one committee round (e.g. per-second
batch), the per-login p50 drops but the gateway adds buffering
latency.** I flag this as a v2 spec lever, not a Phase 2 fhe-ops
choice.

### 1.5 Shutdown semantics

- `enclave nodes stop <name>` — graceful drain: finishes any in-flight
  ZK proof generation (`bb prove` subprocess), publishes whatever's
  already complete, persists encrypted shares to disk, exits clean.
- Hard kill mid-round: shares on disk are encrypted and durable; on
  restart the node re-enters its state machine. **The risk is missing
  the collector timeout** (60s or 120s, see above) — if the node is down
  longer than that, the committee marks it dishonest for this round and
  proceeds with T+1 of N−1. The node itself is fine; this *round*'s
  share is wasted.
- The CLI subcommands `enclave nodes restart <name>` and
  `enclave nodes purge` exist — `purge` wipes all local state including
  the `jobs/` directory and **must not be used on a ciphernode with
  active commitments** (immediate slashing exposure).

### 1.6 Key custody

Per-node, **not** per-committee:

| Key | Where stored | Encrypted? | Role |
|---|---|---|---|
| **libp2p `network_private_key`** (ed25519) | `~/.config/enclave/net_keypair` | At rest yes (AES-GCM under local password) | Node identity for peer discovery & gossip auth |
| **Ethereum operator `private_key`** (secp256k1) | `~/.config/enclave/wallet` | At rest yes | Signs on-chain operator txns (register, bond, EIP-712 fold attestations) |
| **Local password** | Operator brain / secret manager | n/a | Decrypts at-rest keystores at startup |
| **Individual BFV `sk_bfv`** (per E3) | `~/.local/share/enclave/jobs/<e3_id>/` | At rest yes (AES-GCM under local password, see `dkg.mdx` §"Individual Key Commitment") | Decrypts incoming Shamir shares during DKG |
| **Secret-key Shamir share `agg_sk` + smudging-noise share `agg_e_sm`** (per E3) | same | At rest yes | Used in C6 partial decryption. **This is the share that, if leaked from T+1 nodes, lets an attacker decrypt.** |

Key insight: the threshold secret `sk = Σ sk_i` **never exists in one place**
during normal operation. Each node generates its `sk_i` contribution, Shamir-
splits it, sends pieces to peers, and ends up holding *its own Shamir share of
the sum-of-everyone's contributions* (`agg_sk`). Compromising any T nodes is
insufficient; compromising T+1 of N is what breaks the scheme.

For a self-hosted committee under one admin (siwq's POC posture), **the
trust diversity claim is zero** — the same admin owns all 5 Fly machines
and could in principle SSH in and exfiltrate all 5 `agg_sk` shares. The
cryptographic correctness is preserved (the protocol still runs honestly);
what's lost is the "no single party can decrypt" property. This is the
posture the PO has explicitly accepted for v2-first POC; see also
`crisp-scout` recon §5.5 "Dealbreakers" and §7.4 "Risks".

---

## §2 — Threshold parameters and recommendations

### 2.1 What the protocol supports

From `/tmp/crisp/crates/fhe-params/src/constants.rs` and
`/tmp/crisp/crates/fhe-params/src/presets.rs`:

| Preset | Polynomial degree (N) | Threshold CRT moduli (L) | `NUM_PARTIES` (n) baked into preset | Security |
|---|---|---|---|---|
| `InsecureThreshold512` | 512 | 2 | 5 (fake, "not used in the search default" — sentinel) | λ=2 (broken; dev/CI only) |
| `SecureThreshold8192` | 8192 | 3 (threshold), 2 (DKG) | 7 (real, used in search default) | λ=60 stat. sec. (production ready) |

The CRISP / Interfold codebase **bakes the committee size `n=7` into the
production preset** as the search default. Other committee sizes are
*possible* but would require regenerating the preset (`search_params` binary
in `crates/fhe-params/src/bin/search_params.rs`) for the new `n`. **For
v2-first POC, we use `SecureThreshold8192` as-is, which means our committee
size N is constrained.**

The threshold `T` (i.e. the `T+1` that must cooperate to decrypt) is
**per-E3-configurable**, not preset-baked. From `dkg.mdx` opening: *"any T+1
of N committee members can collaboratively decrypt (where T is the threshold
parameter, configurable per E3 program)."* T is chosen by the E3-program
contract at request time.

### 2.2 Recommendation for siwq POC

**Use N=5, T=2 (so T+1 = 3-of-5 to decrypt).**

Rationale:
- The `SecureThreshold8192` preset's `NUM_PARTIES=7` is the parameter used
  in BFV-noise analysis. Running with N=5 instead of N=7 is *more
  conservative* on noise budget (fewer additions) and *less conservative*
  on security (fewer parties to compromise). Both effects are small at λ=60
  statistical security and acceptable for the POC.
- N=5 matches the existing local-dev config (`examples/CRISP/enclave.config.yaml`
  ships exactly 5 ciphernodes `cn1..cn5`), so the deployment topology is
  validated by upstream.
- T+1 = 3 means **the committee survives any 2 simultaneous Fly outages**,
  which is the relevant failure mode for our infra family (Fly's per-region
  reliability has been the dominant outage source for siwq's siwq-api and
  siwq-discord-bot deploys to date).
- N=5 keeps per-month infra cost in the low hundreds of USD (§6) rather
  than the high hundreds.

**For later production (out of scope for v2 first cut):** N=7, T=4 (5-of-7).
Matches the upstream preset, gives 2-fault tolerance, requires recruiting
2 additional operators (or 2 additional machines if still self-hosted).

### 2.3 Cost of larger committees

Per `dkg.mdx` §"Proof Count Per E3", C3 (share encryption) generates
`N × (N-1) × L` proofs **across the committee per E3**. Concretely:

| N | L (threshold) | C3a proof count | C3b proof count | Total ZK proofs/E3 |
|---|---|---|---|---|
| 3 | 3 | 6 | 6 × ESI | ~30 |
| 5 | 3 | 60 | 60 × ESI | ~150 |
| 7 | 3 | 252 | 252 × ESI | ~600 |
| 10 | 3 | 810 | 810 × ESI | ~1900 |

(ESI = "Extra Smudging Iterations", a small multiplier set per-preset; left
abstract here.) Proof generation runs on a multithread pool per node, but
C3 is *the* hot path — going from N=5 to N=7 is a ~4× increase in proof
count per node and dominates the DKG ceremony's wall-clock time. For a
self-hosted POC with no on-chain consumer urgency, N=5 is a clear sweet
spot.

### 2.4 Failure mode if a node is down (HOT PATH)

Following the mid-flight design update, **decryption is the per-login hot
path**, not just per-enrollment. The failure-mode question becomes "how many
nodes can be down before users can't log in?"

From the state machine in `dkg.mdx` and the collector timeouts:

- **During DKG (one-time at deploy):**
  - Phase 1 collectors time out at 60s (encryption keys) / 120s (threshold
    shares). A node down longer than that is excluded from the authorised
    set `A` for that E3. The committee proceeds with `|A| = N - down_count`.
  - **If `|A| < T+1`, DKG fails entirely.** With N=5, T=2, this means *3
    simultaneous outages = dead DKG round* (recoverable by re-running DKG
    after restart). DKG is one-time, so this is operationally bounded.

- **During decryption (per-login, every authorize call):**
  - C6 (partial decryption) is one proof per node. Aggregator needs
    `≥ T+1` partial decryptions to run C7.
  - **If `nodes_up ≥ T+1`, the login succeeds.** With N=5, T=2: any 3 of 5
    nodes up = login OK.
  - **If `nodes_up < T+1`, every login fails until enough nodes recover.**
    With N=5, T=2: 3 simultaneous outages = login outage.

**Recommended threshold under hot-path constraint:**

| Shape | T+1 needed | Outages tolerated | Comment |
|---|---|---|---|
| **N=5, T=2 (3-of-5)** | 3 of 5 | **2 simultaneous** | Recommended. Survives any 2 Fly outages without login disruption. |
| N=3, T=1 (2-of-3) | 2 of 3 | 1 simultaneous | Cheaper (~$115/mo) but single-outage tolerance is fragile under Fly's per-region failure profile. **Not recommended.** |
| N=7, T=4 (5-of-7) | 5 of 7 | 2 simultaneous | Production-aligned with upstream preset. More expensive, no improvement on outage tolerance vs N=5 T=2 (both tolerate 2). |
| N=7, T=2 (3-of-7) | 3 of 7 | 4 simultaneous | Best fault-tolerance but security degraded (only 3 nodes need to be compromised to decrypt). Wrong trade for our threat model. |

**Decision: N=5, T=2.** Tolerates 2 simultaneous Fly outages on the login
hot path. Same as recommended in §2.2 (the upstream design constraint hasn't
changed; what *has* changed is that this failure-mode now translates to
"users can't log in" not just "next enrollment fails").

- **Slashing exposure for a downed node:** stubbed for POC per
  `crisp-scout` §6.1 cliff C3. In POC mode, a downed node simply misses the
  per-login round; the aggregator gathers partial decryptions from whoever
  *is* up. No on-chain consequence.

---

## §3 — FHE library identification

### 3.1 What CRISP / Interfold actually uses

**`fhe.rs` — the gnosisguild fork.**

From `/tmp/crisp/Cargo.toml` workspace pins:

```
fhe = { git = "https://github.com/gnosisguild/fhe.rs" }
fhe-traits = { git = "https://github.com/gnosisguild/fhe.rs" }
fhe-math = { git = "https://github.com/gnosisguild/fhe.rs" }
fhe-util = { git = "https://github.com/gnosisguild/fhe.rs" }
```

Three observations:
1. **It's `fhe.rs`** (BFV in pure Rust), not `tfhe.rs` (Zama's TFHE),
   `concrete` (Zama's older crate), or `seal-rs` (Microsoft SEAL bindings).
2. **It's a *fork* by gnosisguild**, not the upstream
   `tlepoint/fhe.rs`. This is normal for protocol authors who need
   patches that haven't landed upstream — but it does mean we inherit
   gnosisguild's maintenance cadence on the FHE primitive itself. For
   POC this is fine; for production we either pin a commit or contribute
   patches upstream.
3. **No git-rev pin** in the workspace `Cargo.toml`. The lockfile pins
   the commit, but a fresh `cargo update` would drift. **For our fork,
   we must add a `rev = "..."` pin** (matching `crisp-scout` §6.1 cliff
   C5 "Following the Interfold rename mid-pivot"). Fork-and-pin is the
   recommended hygiene; let it drift quarterly, not daily.

### 3.2 Scheme: BFV (not CKKS)

CRISP uses **threshold BFV** (Brakerski-Fan-Vercauteren), not CKKS. From
`dkg.mdx` opening: *"The scheme is built on threshold BFV, which extends
the standard BFV fully-homomorphic encryption scheme to a threshold
setting."*

For siwq's use case (tax-ID uniqueness check), BFV is the right
primitive — it operates on integers exactly (no encoding-precision loss
like CKKS), which is what we need for an equality test on hashed tax-ID
ciphertexts.

### 3.3 The threshold layer

The BFV-threshold extension is **`crates/trbfv/`** (`e3-trbfv` =
"threshold-BFV"), authored by gnosisguild as an Interfold-internal crate
sitting on top of `fhe.rs`. The `lib.rs` exposes:
- `gen_pk_share_and_sk_sss` — generate one node's secret key contribution
  plus the Shamir-Secret-Shared distribution
- `gen_esi_sss` — generate smudging-noise contributions
- `calculate_decryption_share` — C6's plaintext operation
- `calculate_threshold_decryption` — C7's plaintext operation

This crate is **not on crates.io**; it's path-internal to the
`gnosisguild/enclave` repo. To use it from siwq, we either:
- (a) depend on it via `git` (workspace dependency on the gnosisguild
  fork), or
- (b) vendor it into our own fork.

The PO's preferred discipline (per `crisp-scout` §6.1 cliff C5 and §7.5
Q5) is "fork and pin upstream, rebase quarterly." Under that discipline,
**(b) is the right choice** — vendor inside the siwq-owned fork and
control update timing.

### 3.4 Performance baseline (desk research only — no benchmarks run)

The Interfold docs do not publish formal latency numbers for the
production preset. Inferring from the gnosisguild blog post linked in
`dkg.mdx` ("Verifiability in the Coordination Trilemma") and the
upstream `fhe.rs` README claims (`fhe.rs` benchmarks at N=8192, single
core, ~ms-scale encryption / ~ms-scale BFV homomorphic add):

For an "FHE-encrypted tax_id, equality-check against N stored
ciphertexts" operation under `SecureThreshold8192`:

| Operation | Order of magnitude (single core, modern x86) | Source / basis |
|---|---|---|
| One BFV encryption | ~milliseconds | `fhe.rs` README's `encryption` benchmark at N=8192 |
| One BFV homomorphic addition | sub-millisecond | `fhe.rs` README's `add_assign` |
| One BFV homomorphic multiplication | tens of milliseconds | `fhe.rs` README's `mul` |
| Equality check via `(a - b) * r` random-mask + threshold-decrypt | ~milliseconds for the FHE part | composition of above |
| **DKG (full N=5 round, C0-C5, fake-proof mode):** | seconds to tens of seconds | observed in `examples/CRISP/scripts/dev.sh` runtime; gated by `bb prove` for real-proof mode (then minutes) |
| **DKG (full N=5 round, real Honk proofs):** | minutes | C3 dominates: `N × (N-1) × L ≈ 60` proofs per node, each `bb prove` taking seconds |
| **Threshold decryption (C6+C7) per request:** | sub-second FHE + seconds for ZK proofs | each node's C6 is one `bb prove`; aggregator's C7 is one more |

**Critical caveat:** these are orders of magnitude, not measurements. I
have not installed `fhe.rs` and have not run benchmarks; the FHE numbers
come from upstream `fhe.rs` README's published benchmarks for similar
parameters, and the ZK numbers come from the `dkg.mdx` "proof count"
table combined with general Honk-via-bb benchmarks. Real numbers must
come from Phase 2 Task 1's dev-mode standup.

### 3.5 Whether FHE is hot path per-login or only at enrollment

Per `crisp-scout` §4.4 "Smallest change to CRISP that supports our
eligibility predicate":

- **Enrollment (once per citizen):** FHE-encrypt `tax_id_bytes`, submit
  to committee, committee runs FHE-uniqueness check. This is the *only*
  FHE-touching code path in v2.
- **Login (every authorize):** Longfellow proof + `enrolled_secret`
  witness, **no FHE involvement**. The committee is dormant for normal
  logins.

**Implication for ops:** the committee is bursty-load, not steady-load.
For a deployment with O(1k) enrollments and O(100k) logins per month, the
committee's compute load is dominated by enrollment, not login. This
matches well with cheap always-on Fly machines (low idle cost; bursts
absorbed by per-machine multi-core proving).

---

## §4 — Self-host topology proposal (fly.io)

This is a concrete deployment shape for a 5-machine committee under one
Fly org. Where I've made a choice (region distribution, secret store,
volume sizing) I've stated it. The Phase 2 plan can revise based on
realities encountered during dev-mode standup.

### 4.1 Machine count and region distribution

- **5 Fly apps**: `siwq-cn1` through `siwq-cn5`. One ciphernode per app,
  one machine per app (no autoscaling — committee membership is identity-
  bound, autoscale would corrupt the committee mesh).
- **Region distribution** (chosen for failure-domain diversity within
  Fly's network):
  - `cn1`: `ams` (Amsterdam) — matches existing siwq-api primary region
  - `cn2`: `fra` (Frankfurt) — adjacent EU region, low intra-EU latency
  - `cn3`: `lhr` (London) — EU region in a different country
  - `cn4`: `cdg` (Paris) — EU region, separate Fly subnet
  - `cn5`: `mad` (Madrid) — EU region, geographic diversity
- **Why all EU:** the Longfellow-side eIDAS certificates are EU; latency
  to QTSP OCSP / CRL endpoints matters less than intra-committee latency
  (which dominates DKG round duration). Keeping the committee in one
  continent keeps QUIC RTT below ~50ms, which is healthy for the
  60s/120s DKG collector timeouts.
- **Trust diversity is zero** (one Fly org, one admin). This is the
  documented POC posture, not a privacy claim.

### 4.2 Machine size

Per upstream operator docs (`/tmp/crisp/docs/pages/ciphernode-operators/index.mdx`):
*"Hardware: Linux/macOS, 4+ cores, 16GB+ RAM, stable internet with open UDP port."*

Fly machine class mapping:
- **`performance-2x` (4 vCPU, 8 GiB RAM, $0.0463/hr)** — borderline-low
  on RAM but adequate for N=5 dev-mode-RISC0 (no Boundless / no big proof
  artifacts in RAM). For Phase 2 first-cut.
- **`performance-4x` (8 vCPU, 16 GiB RAM, $0.0925/hr)** — meets the
  upstream spec. Use for any real-proof testing.
- Start at `performance-2x`; upgrade individual machines to `performance-4x`
  if `bb prove` OOMs on C3 in real-proof mode.

### 4.3 Intra-committee networking on Fly

Fly supports UDP services via `[[services]]` `protocol = "udp"`. One UDP
port per app, exposed publicly via `fly ips` (each app gets a unique IPv4
+ IPv6). Each ciphernode listens on UDP/9091 (the upstream default) inside
the machine; Fly's public anycast IP maps to the same port externally.

`enclave.config.yaml` `peers` list (per node) is the static mesh seed:
```yaml
peers:
  - "/dns4/siwq-cn2.fly.dev/udp/9091/quic-v1"
  - "/dns4/siwq-cn3.fly.dev/udp/9091/quic-v1"
  - "/dns4/siwq-cn4.fly.dev/udp/9091/quic-v1"
  - "/dns4/siwq-cn5.fly.dev/udp/9091/quic-v1"
```
(...with each node omitting itself.) This is a fully-meshed 5-node
deployment; no DHT, no bootstrap discovery.

**Caveat verified:** Fly's documented UDP support is for arbitrary UDP
listeners (their docs/networking-services-udp page covers exactly this
case). QUIC over UDP/443 isn't required — we can use any port. Outbound
UDP from one Fly machine to another reaches via the public IP path; Fly
6PN is currently TCP-only, so we do not use 6PN here.

### 4.4 Persistent storage

- **One Fly Volume per app**, 10 GiB initial, mounted at
  `/home/ciphernode/.local/share/enclave`. Holds the `jobs/` directory
  (encrypted at-rest by the local password) and local DBs.
- Cost: $1.50/GB/month → $15/month per machine for storage alone (5×$15
  = $75/month). 10 GiB is generous — local DB plus per-E3 jobs are
  measured in MB.
- Snapshot strategy: Fly Volumes snapshot daily by default (5-day
  retention). For ops, this lets us restore a corrupted-on-disk
  ciphernode from yesterday's snapshot.
- **The local password / encryption key must NOT live on the volume.**
  It lives in Fly Secrets (env var, in-memory only). If the volume is
  cloned/snapshotted to another machine, the cloned data is unreadable
  without the password.

### 4.5 Secrets

Per `crates/ciphernode-entrypoint.sh`, each ciphernode needs three
secrets at startup:
- `private_key` — Ethereum operator key (secp256k1).
- `password` — local at-rest encryption password.
- `network_private_key` — libp2p identity (ed25519).

**Per-machine, distinct.** Fly Secrets (`fly secrets set` per app):

```
fly secrets set -a siwq-cn1 \
  CIPHERNODE_PRIVATE_KEY=0x... \
  CIPHERNODE_PASSWORD=... \
  CIPHERNODE_NETWORK_PRIVATE_KEY=0x...
```

The entrypoint script reads from `/run/secrets/secrets.json`; we adapt it
to read from env vars instead (one-line patch).

**Key generation:** all three are generated **before** first deploy:
- `private_key`: any standard wallet (e.g. `cast wallet new`).
- `password`: 32 random bytes, base64.
- `network_private_key`: `enclave net keypair generate` run on a
  developer laptop, output captured.

Backup model: encrypted offline (e.g., LastPass / 1Password vault, with
2-of-3 manual recovery shares for the PO). Losing a node's secrets =
that ciphernode is permanently dead (cannot recover its libp2p identity
or its operator address). Re-bootstrapping the committee with a new
identity requires re-running DKG (§5).

### 4.6 Restart-storm survival (HOT PATH)

Following the mid-flight design update, decryption is the per-login hot
path. The restart-storm calculus changes: the relevant cliff is now
**how long the LOGIN service is down**, not just whether DKG state is
preserved. The cold-start times become availability budget items.

**Failure modes:**

**(a) Cold reboot, no in-flight E3.**
- Each machine boots, mounts volume, decrypts keystores with
  `CIPHERNODE_PASSWORD` from secrets, dials peers from static config.
- Time to reach `Ready`: ~30-60s per machine, parallel across all 5.
- Committee fully available within ~1 minute.
- **No data loss, no recovery needed.**

**(b) Cold reboot, in-flight DKG round (once at deploy, once per
re-keying).**
- Each machine restores from `jobs/<e3_id>/`, re-enters state machine.
- **Collector timeout window is the cliff.** If reboot exceeds 60s
  (encryption-key collector) or 120s (threshold-share collector), nodes
  whose peers don't come back fast enough mark each other as dishonest,
  fail the round, and (if slashing is wired) get slashed. With slashing
  *stubbed* for POC, the cost is just a failed DKG that we re-run.
- Mitigation: Fly's `restart_policy = "always"` and
  `kill_timeout = "30s"` keep individual machine restart under 60s; if
  all 5 reboot at once the slowest reaches `Ready` within ~90s, which
  *just* fits the threshold-share collector but blows the encryption-key
  collector.
- **Operational rule:** schedule DKG runs (deploy day, re-keying days)
  outside Fly's published maintenance windows. Rare, easy to comply.

**(c) Cold reboot, hot-path login traffic in flight.**
- Per-login decryption needs `T+1 = 3` of 5 nodes up to complete. Reboot
  takes individual nodes offline for ~30-60s.
- **If fewer than 3 nodes are up at any instant, logins fail (5xx)
  during that window.**
- If a rolling restart is done **one machine at a time** with ~60s
  between, only one is ever down → 4 of 5 alive → logins succeed
  uninterrupted.
- If all 5 reboot simultaneously (e.g. Fly platform-level outage), all
  logins fail for ~60-90s until ≥3 nodes are Ready. Equates to about
  1-1.5 minutes of "login outage" per all-region restart.
- **Mitigation:** the IdP must implement client-visible retry/backoff
  with friendly messaging ("authentication temporarily unavailable,
  please retry in a few seconds"). This is also good practice for
  Longfellow-proof rejections under load. Owned by `rust-core`, not
  `fhe-ops`.

**Bottom line:** restart-storm degrades login availability transiently
but doesn't break the committee. The operational rule for ops is
**rolling restarts (one machine at a time, 60s spacing)** for any
operator-initiated change. Fly platform restarts are out of our
control; their frequency informs the availability budget (§4.7).

### 4.7 Availability target

Under the mid-flight constraint (hot-path committee), the committee's
uptime is the system's uptime. POC target negotiated with the
orchestrator:

- **POC target: 99.5% monthly availability** ≈ 3h 39min downtime/month
  budget.
- **Login outage during a restart-storm consumes 1-1.5 min** per event
  (§4.6 (c)). Budget allows ~150 such events per month — far more than
  realistic Fly platform restarts (~2-5/month historically).
- **Real risk to the budget is per-node WebSocket-RPC stalls** (the
  ciphernode's chain subscription stalling without throwing). Each
  ciphernode subscribes to a public Sepolia WebSocket; these stall
  occasionally. Mitigation:
  - Configure two `chains[].rpc_url` entries per ciphernode if the
    `enclave.config.yaml` schema permits (it does not currently — single
    URL per chain). **Workaround:** use a paid-tier Alchemy / Infura
    websocket URL with documented uptime SLA, *not* the public
    `ethereum-sepolia-rpc.publicnode.com`. Per-ciphernode cost ~$0 at
    free tier RPS limits.
  - Or: front the public RPC with a small reverse-proxy that
    health-checks and rotates. More work than it's worth for POC.
- **Per-node monitoring requirement:** Fly's built-in machine metrics
  cover CPU/RAM/network. We additionally need to alert on:
  - libp2p peer count (should always equal N-1=4; alert if drops to <3)
  - chain WebSocket health (alert if no event received for >5 min)
  - `bb prove` failure rate (alert on any non-zero rate over 5 min)
  - per-machine disk usage (alert at 80% of volume)

For POC we tolerate "log-and-page-the-PO" monitoring with stdout-parsed
metrics. Production target (out of scope here) wants Prometheus-shaped
exporters; the upstream `enclave-dashboard` may help with some of this
but we are deliberately not adopting it for v2-first cut.

Production target (for context, not commitment): 99.9% ≈ 43min
downtime/month. Requires multi-provider deployment (not just multi-Fly-
region) and an operational on-call rotation. **Not Phase 2.**

### 4.7 Governance restart requirements (out of scope for POC)

Per `dkg.mdx` §"Registry-backed runtime config (operator restart
requirement)":

- `dkgFoldAttestationVerifier` rotation (2-day timelock) → mandatory
  rolling restart within the window.
- `accusationVoteValidity` change (instant) → recommended rolling restart.

For POC we are running our **own** registry on Anvil/local-Hardhat
(stubbed bonding & slashing per `crisp-scout` §6.1 cliff C3), so these
governance changes don't apply. If we ever connect to Interfold's real
sortition pool on Sepolia/mainnet, the operational playbook needs to
add "watch for `setDkgFoldAttestationVerifierProposed` events and
schedule rolling restart."

---

## §5 — Bootstrapping ceremony

### 5.1 What "ceremony" means in CRISP

Three distinct one-time setups, in order:

**(1) Network bootstrap (per-deployment, ~1 hour):**
- Generate 5 sets of `(eth_private_key, libp2p_keypair, password)`.
- Set Fly Secrets per app.
- Deploy ciphernode binary to each app.
- Configure static `peers` mesh in each app's `enclave.config.yaml`.
- Boot all 5 nodes; verify libp2p mesh (`enclave net get-peer-id` on
  each, cross-check peer connections in logs).
- **Output:** 5 ciphernodes all alive, all see each other, all
  connected to chain RPC. Idle.

**(2) On-chain registration (per-deployment, ~30 minutes for stubbed
contracts):**
- Deploy stubbed `Enclave`, `CiphernodeRegistry`, `BondingRegistry`,
  `SlashingManager`, `EnclaveToken`, `EnclaveTicketToken` contracts to
  whatever EVM chain we use (local Anvil for dev; Sepolia for shared-
  staging). For POC, mock tokens are sufficient (the `Mocks/` directory
  in `examples/CRISP/packages/crisp-contracts/contracts/`).
- For each of the 5 ciphernodes, run:
  ```
  enclave ciphernode license bond --amount 100   # mint+bond mock ENCL
  enclave ciphernode register
  enclave ciphernode tickets buy --amount 100    # deposit mock USDC
  ```
- **Output:** all 5 nodes show `Active` in `enclave ciphernode status`.

**(3) DKG ceremony (per-E3, ~minutes):**
- This is **NOT a one-time-per-committee event** in CRISP/Interfold.
  The DKG runs *fresh per E3 program request* (see `dkg.mdx` opening:
  *"After sortition selects a committee, the selected ciphernodes run
  a PVDKG protocol to produce a threshold public key"*).
- For siwq's POC where we use a single static committee and the "E3"
  is essentially a perpetual enrollment processor, **we still run DKG
  once at first enrollment** (or pre-emptively at deploy time, by
  submitting a no-op E3 request). The output is the threshold public
  key, which we publish and store; citizens encrypt their tax-IDs
  against that key at enrollment.
- **Re-running DKG:** triggered by any of (a) a node permanently
  leaving the committee, (b) periodic key rotation if we want it, (c)
  governance changing the BFV preset. We do **not** plan periodic
  rotation for POC; key rotation is a v3 concern.
- **Time:** dev-mode (fake proofs) ~seconds; real-proof mode ~minutes
  (gated by C3 proof generation, see §3.4).
- **Interactive?** Yes — all 5 ciphernodes must be live concurrently
  for the whole DKG window. Cannot be staged or batched.

### 5.2 Trusted setup?

**No.** BFV uses Common Random Polynomials (CRPs) that are deterministic
from a default seed per BFV preset (`dkg.mdx` §"Threshold Share
Generation": *"`a` is the Common Random Polynomial — a fixed
deterministic value derived from a default seed per BFV preset"*). No
trusted-setup ceremony, no toxic waste.

The Noir circuits used in DKG (C0-C7) are compiled and committed; their
verification keys are baked into on-chain verifier contracts. The Honk
verifiers are regenerated via `bb write_solidity_verifier` from the
recursive VKs; not a ceremony per se but a one-time-per-circuit-revision
build step.

### 5.3 Re-runnability

The DKG is fully re-runnable. If we add a 6th ciphernode for future N=7,
we re-run DKG with all 7 nodes, get a new threshold public key, and (since
prior enrollments were encrypted to the old key) either:
- (a) **Migrate enrollments:** committee decrypts old ciphertexts (under
  old threshold key) and re-encrypts to new key, all under FHE. Requires
  both old and new committees to be alive during the migration.
- (b) **Truncate-and-re-enroll:** like 5a's migration plan. Pre-launch,
  this is free.

(b) is the recommended approach for any committee-membership change
*before* we have real users. After launch, (a) is mandatory and is its
own protocol.

---

## §6 — Cost estimate (fly.io self-host, monthly)

### 6.1 Per-machine

| Component | Spec | Unit cost (Fly published pricing) | Monthly |
|---|---|---|---|
| Machine compute (`performance-2x`) | 4 vCPU, 8 GiB | $0.0463/hr × 730 hr | $34/mo |
| Volume (10 GiB) | persistent | $0.15/GB/mo × 10 | $1.50/mo |
| Public IPv4 | shared (one per app) | $2/mo per dedicated IPv4 (free if shared) | $2/mo (use dedicated for predictable QUIC reachability) |
| Egress | low (~10 GB/mo per node) | $0.02/GB egress over 100GB free | $0/mo (well under free tier) |
| **Per-machine total** | | | **~$38/mo** |

### 6.2 Committee total

- 5 machines × $38/mo = **$190/mo** for the FHE committee compute layer.
- Adjacent infra (RPC, on-chain contract deployment, ENS/DNS): negligible
  marginal cost (re-uses existing siwq infra).

### 6.3 Upgrade-to-real-proofs cost

If we move from dev-mode to `performance-4x` for real-proof testing:
- 5 × ($0.0925/hr × 730hr + $1.50 + $2) = **~$365/mo**.

### 6.4 Comparison: Interfold operator pool

The Interfold sortition pool charges ticket prices (10 USDC per ticket
on Sepolia per `/tmp/crisp/docs/pages/ciphernode-operators/registration.mdx`)
and requires a 100 ENCL license bond. **For POC self-host we explicitly
skip this** (per PO direction), and `crisp-scout` §5.6 confirms it's out
of scope.

If we ever switched to operator-pool, the per-month cost would shift
from "our Fly bill" to "ETH gas for ticket purchases + opportunity cost
of bonded ENCL." Order of magnitude: ~$50-200/month in gas + the
opportunity cost on 100 ENCL at whatever its market value settles to.
Not relevant for v2-first cut.

### 6.5 Cost vs. value

$190/month for the committee is small compared to siwq's existing fly
infrastructure footprint (apps × multiple regions for siwq-api,
siwq-discord-bot, etc.). Not a blocker.

---

## §7 — Build-order recommendation (Phase 2 first deliverable)

`crisp-scout` §7.1 has already proposed Phase 2 Task 1 as:

> "Stand up a self-hosted Interfold dev-mode stack locally, send a fake
> encrypted submission through it end-to-end, observe the threshold
> decryption succeed."

From the operational angle, **I concur with this proposal and add one
operational extension to it**:

### 7.1 The fhe-ops Phase 2 Task 1 (refined, hot-path-aware)

> **"Stand up a 5-node `enclave` committee (laptop dev mode first, then
> packed onto one Fly machine, then split to multi-Fly), drive both
> (a) a fake-enrollment-shape encrypted ballot through the full DKG →
> encrypt → threshold-decrypt round AND (b) a simulated *login-shape*
> per-request encrypt-and-decrypt loop measuring p50 / p99 round-trip
> latency. End with a documented runbook and a recorded latency
> baseline."**

Four checkpoints in this task:

1. **Laptop dev mode (Day 1):** `pnpm dev:up` on the forked Interfold
   repo (commit pinned to `a817b886` per `crisp-scout` §6.5). All 5
   ciphernodes (`cn1..cn5`) co-resident on laptop, ports 9201-9205,
   risc0 dev mode, mock contracts on local Anvil. Smoke test: cast one
   fake ballot, observe threshold decryption succeed. Existing
   `examples/CRISP/scripts/dev.sh` runs this end to end.

2. **Login-shape latency probe (Day 2 morning):** **NEW** — on the same
   laptop stack, instrument or write a small driver that:
   - Submits a fresh BFV ciphertext to the committee.
   - Triggers the threshold-decrypt path (using whatever upstream
     mechanism — likely re-purposing the CRISP submission endpoint).
   - Times the round-trip from submission to plaintext return.
   - Records 100 sequential round-trips, prints p50 and p99.
   This is the **hot-path latency measurement** flagged in §1.7. Even
   though we don't yet have a v2 spec naming the exact FHE op, the
   wall-clock cost is dominated by `bb prove` for C6+C7 + libp2p
   gossip + intra-process FHE work, and is independent of what
   plaintext we're decrypting. The number we get on a laptop is a
   *lower bound* for Fly (because of the network/region overhead).

3. **Single-Fly all-5-nodes (Day 2 afternoon):** Pack the 5-node
   committee onto a single Fly `performance-4x` machine using `enclave
   nodes up --detach`. Validate UDP port mapping, libp2p mesh
   self-discovery within a single host, Fly Volume mount for
   `~/.local/share/enclave`. Re-run the login-latency probe (this gives
   the "all-local-but-on-Fly" baseline; eliminates network overhead
   variable).

4. **Multi-Fly topology (Day 3):** Split to 5 Fly apps (`siwq-cn1` …
   `siwq-cn5`), each `performance-2x` first then escalating to
   `performance-4x` if latency probe shows we need it, in 5 EU regions
   per §4.1. Test committee formation across actual public-internet
   UDP. Re-run the login-latency probe (the **production-shape
   number**). Verify restart-storm survival per §4.6 (a) by
   `fly machine stop --all` followed by `fly machine start --all`,
   then re-run the latency probe to confirm post-storm steady state.

**Pass criteria:**
- Multi-Fly committee reproducibly stands up from a documented runbook
  in the siwq-org fork (`docs/runbook-committee.md`).
- Login-latency probe records p50 and p99 numbers in the runbook.
- p50 < 3s on `performance-2x`, or document an escalation to
  `performance-4x` with the new p50 (target still < 3s).
- Restart-storm recovery within ~90s (acceptable per §4.7 budget).

**Total cost in time:** **3 engineer-days**, matching `crisp-scout`'s
estimate. The latency probe is the key add — without it, we ship to
Phase 2 Task 7 not knowing whether the hot-path is viable. With it,
we either get a green light or learn early that we need to redesign
(e.g. login-time batching, or larger machines, or a different threshold
scheme).

### 7.2 What this task explicitly does NOT do

- No siwq application logic. No enrollment circuit. No Longfellow
  integration. The committee runs **CRISP's own fake-ballot example**
  end-to-end. The point is *operational readiness*, not application
  correctness.
- No real RISC Zero proofs. `risc0_dev_mode: 1` throughout.
- No real Boundless. No Sepolia ETH. No Pinata.
- No real ENCL bonding. Mock tokens deployed by the local Anvil
  setup.
- No production secrets. The Day-3 multi-Fly deploy uses
  test-only keypairs that we burn at end of day. Real key generation
  happens in a separate Phase 2 Task once we know the runbook works.

### 7.3 What we learn from this task that no amount of recon can teach

- Real Noir circuit compile times on our toolchain (`bb` + `nargo`).
- Real `bb prove` performance on `performance-2x` vs `performance-4x`.
- Whether Fly's UDP / QUIC path is healthy enough for libp2p mesh
  (this has been verified by other libp2p-on-Fly projects, but
  context matters).
- Whether `enclave nodes up` semantics (single-host supervisor for
  multiple ciphernodes) is the right abstraction for multi-machine
  Fly deployment, or whether we need our own thin wrapper.

### 7.4 What comes after this task

`crisp-scout` §7.2 has the full Phase 2 sequence. From the fhe-ops
angle, the relevant follow-on tasks I expect to own are:

- **Phase 2 Task 7 (own):** Deploy 5 ciphernodes to Fly production
  config. This is the Day-3 work above, polished.
- **Phase 2 Task 2 (co-own with `rust-core`):** Stub sortition +
  bonding + slashing — define exactly which mocks we deploy, ensure
  the ciphernodes accept them, document the upgrade path to real
  contracts later.
- **Phase 2 Task 8 e2e participation:** when `integrate` runs the
  cross-stream test that enrolls a citizen through the full pipeline,
  `fhe-ops` owns the committee's health and observability for that
  test.

Coercion-resistance (JCJ), real RISC Zero, and multi-org trust
diversity are all explicitly **not** fhe-ops's responsibilities for
Phase 2; per `crisp-scout` §7.3 those are v3-or-later concerns.

---

## §8 — Summary for the orchestrator

- **Build-order recommendation (Phase 2 Task 1):** 3-day "stand up
  dev-mode locally, pack onto single Fly machine, split to multi-Fly"
  with an integrated **login-shape latency probe** at each topology step
  (laptop → single-Fly → multi-Fly). Pass criterion includes recorded
  p50/p99 latency numbers in the runbook. This is the operational
  go/no-go for the hot-path design.
- **Threshold recommendation for POC: N=5, T=2 (3-of-5 to decrypt).**
  Tolerates 2 simultaneous Fly outages on the per-login critical path.
  Matches upstream local-dev shape. Cost ~$190/mo on `performance-2x`,
  ~$365/mo on `performance-4x` if latency probe requires escalation.
- **Process model:** single Rust binary per ciphernode (`enclave`),
  Actix-based actor system internally, libp2p over QUIC (UDP) between
  nodes, on-chain events for coordination. One Fly app per ciphernode.
- **State that must persist:** per-E3 Shamir shares in
  `~/.local/share/enclave/jobs/<e3_id>/`, encrypted at rest. Fly Volume
  mandatory.
- **FHE library: `fhe.rs` (the gnosisguild fork)** + `e3-trbfv` (the
  threshold extension, path-internal to `gnosisguild/enclave`). BFV
  scheme. Production preset is `SecureThreshold8192` (N=8192 polynomial
  degree, λ=60 statistical security, baked for committee size N=7;
  using it at N=5 is conservative on noise and acceptably less
  conservative on security for POC).
- **Hot-path latency (HOT PATH — biggest design unknown):** desk
  estimate per-login p50 of 2-3s on `performance-2x` Fly, dominated by
  C6+C7 `bb prove` time. **No benchmarks run — Phase 2 Task 1 must
  measure.** If C6+C7 prove time on Fly is >1s/proof, we escalate to
  `performance-4x` and/or investigate batching at the IdP layer.
- **Availability target for POC: 99.5% monthly.** Restart-storm budget
  is 1-1.5 min per all-region restart event; allows ~150
  storm-equivalent events per month, far more than realistic Fly
  platform restart frequency. Real risk is per-node WebSocket-RPC stalls;
  mitigate by using paid-tier Alchemy/Infura WS URLs not public RPCs.
- **Bootstrapping:** no trusted setup. CRPs are deterministic from
  preset. DKG runs once at deploy via a no-op E3 request; store the
  threshold public key. Re-runnable when committee changes; pre-launch,
  just truncate.
- **Cost: ~$190/mo on Fly for the 5-machine committee at
  `performance-2x` dev-mode**; ~$365/mo if latency probe drives us to
  `performance-4x`. Negligible relative to existing siwq infrastructure
  footprint either way.
- **Out of scope confirmed by mid-flight design update:** JCJ
  fake-credentials (v3); real RISC Zero / Boundless (v2.5);
  `enrolled_secret` citizen-side state (this v2 cut keeps the citizen
  stateless and accepts ciphernode hot-path involvement instead).

### 8.1 Open questions for the orchestrator / PO

(These should be merged with `crisp-scout` §7.5 Q1-Q6; they don't
duplicate but they complement.)

- **O1.** Confirm **N=5, T=2** as the committee shape for Phase 2.
  Alternative considered: N=3, T=1 (cheaper, but fragile on the
  hot path — single Fly outage = login outage) or N=7, T=4 (production-
  aligned with upstream preset, more expensive, same outage tolerance
  as N=5 T=2). N=5 T=2 is the recommended sweet spot under the
  hot-path constraint.
- **O2.** Confirm **5 EU regions** (`ams`, `fra`, `lhr`, `cdg`,
  `mad`) as the per-app region pinning. If the PO wants a US/EU split
  for trust-diversity optics, latency goes up significantly (~150ms
  per intra-Atlantic hop) and would increase login p50 by ~600ms
  (multiple cross-Atlantic hops in the C6 partial-decryption gossip).
  **Hot-path constraint argues strongly for single-continent.**
- **O3.** Confirm we are **stubbing `risc0_dev_mode: 0` out of the
  configurable surface entirely** for v2-first (the off-chain-only
  posture per `crisp-scout` §6.1 cliff C4 + the mid-flight update).
  Phase 2 code should not permit real-proof mode at all.
- **O4.** Confirm the **fork-and-pin discipline**: siwq-org forks
  `gnosisguild/enclave` at `a817b886`, pins via git rev in workspace,
  rebases quarterly (matching `crisp-scout` §7.5 Q5). I assume yes;
  flagging in case PO has a different preference.
- **O5.** **Operator key custody for POC** — is the PO comfortable with
  the orchestrator (or the PO themselves) holding all 5 Ethereum
  operator keys and the 5 libp2p keys in a single password manager
  vault, with a 2-of-3 manual recovery share? Alternative: a hardware
  security module per machine, which adds setup time but no
  meaningful security in a single-admin POC.
- **O6.** **Observability for hot-path operation.** With the committee
  on the login critical path, we need at minimum per-machine
  alerting on (libp2p peer count, chain WebSocket health,
  `bb prove` failure rate, disk usage). For Phase 2 first cut, I plan
  Fly's built-in metrics + a stdout-parsed alerter. Flag in case the
  PO wants a production-grade dashboard from day 1 — upstream's
  `enclave-dashboard` is voting-focused and would need adaptation.
- **O7 (NEW — biggest unknown).** **How does the v2 spec want to
  shape the per-login FHE op?** Two extremes:
  - **(a) Per-login round-trip** (assumed in §1.7-1.8): every
    `/authorize/verify` blocks on a committee round. Simplest, highest
    latency. Probable p50 2-3s.
  - **(b) Login batching:** the IdP buffers N logins for K ms then
    submits a single committee round encrypting all N tax-IDs. Lower
    per-op cost (one C6+C7 amortised over N logins) but adds K ms of
    deliberate latency to every login and adds complexity at the IdP
    layer.
  Both are operationally feasible; (b) is preferable if the latency
  probe in Phase 2 Task 1 shows per-op cost is high. **This is a v2
  spec question, not a fhe-ops choice**, but the topology decisions
  in §4 don't change either way — same machine count, same threshold.
- **O8 (NEW).** **What's the v2 cut's stance on per-login
  unlinkability within the same RP?** The mid-flight design update
  removed `enrolled_secret`. Without it AND without a re-blinding
  step in the committee, every login of the same human at the same
  RP still produces the same nullifier (just like 5a's v17). That's
  fine and matches 5a's "honest privacy claim". If we *want* per-login
  unlinkability we'd need an FHE re-blinding step adding cost; my
  recommendation is to skip it for v2-first and ship it in v2.5.
  Flagging so the v2 spec is explicit.

---

End of `fhe-ops` recon.
