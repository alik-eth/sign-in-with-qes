# Local dev-mode benchmarks — siwq-5a-v2 / fhe-ops Task 2

**Status:** DRAFT (numbers pending bring-up)
**Worker:** `fhe-ops` (siwq-5a-v2)
**Plan ref:** `docs/superpowers/plans/2026-05-28-v2-plan-fhe-ops.md` Task 2
**Spec ref:** `docs/superpowers/specs/2026-05-28-v2-fhe-eligibility-design.md` §"Latency budget"

## What is measured

**DKG round-trip latency** = wall-clock from `CRISP CLI init` (the on-chain
`requestE3` tx) to `CRISP CLI check-e3-ready` returning `true`
(`E3Stage::KeyPublished`).

This is the **dominant FHE-pipeline cost** in v2: committee bring-up + threshold
DKG + on-chain key publication. It is the load-bearing cost the v2 architecture
must amortize. The spec budget is **p50 ~ 2-3 s** for the full citizen-side
round-trip (browser BFV encrypt + this DKG round-trip + threshold decrypt); the
DKG portion measured here is the upper bound for the committee-side share.

### Scope deviation from plan Step 3

Plan Step 3 calls for "drive a fake encrypted ballot end-to-end". The full
ballot flow (`publishInput` ciphertext → `publishCiphertextOutput` decrypted
result) is gated by the CRISP voting window: the CLI hard-codes
`INPUT_WINDOW_START_BUFFER_SECS = 60` and the default `E3_DURATION = 600 s`
(10-min voting window) in `examples/CRISP/server/.env`. A 10-iteration loop of
the full flow at default settings would take **~2 hours** of mostly idle
waiting — incompatible with the 3-hour task cap and not representative of the
production architecture cost we care about.

**Decision:** measure DKG round-trip only. This is the only segment that
exercises the threshold-cryptography hot path; the ballot encrypt/decrypt
segments are well-characterized one-shot Rust operations whose cost is
dominated by network latency in production (Fly inter-region) — out of scope
for laptop measurement.

The architectural validity check ("does the committee actually return correct
plaintext from threshold decryption?") is satisfied by the CRISP test suite
(`pnpm test:e2e`), which runs the full ballot loop once at default settings
during regression CI.

## Topology

| Component         | Count | Local port              | Notes                                       |
| ----------------- | ----- | ----------------------- | ------------------------------------------- |
| Anvil             | 1     | :8545                   | `--chain-id 31337`, 1 s block time          |
| Ciphernodes       | 5     | :9201..:9205 (QUIC),    | `cn1..cn5` per `enclave.config.yaml`        |
|                   |       | :50501..:50505 (ctrl)   |                                             |
| Program-server    | 1     | :13151                  | RISC0 dev-mode (fake-prove)                 |
| Coordinator-srv   | 1     | :4000                   | actix-web, hits anvil + ciphernodes         |
| CRISP React UI    | 1     | :3000                   | Optional; not exercised by benchmark        |

**N=5 ciphernodes registered** (active committee `E3_COMMITTEE_SIZE=Micro`
selects 3-of-5 per round; see `examples/CRISP/server/.env`). Choice rationale:
upstream `dev_cipher.sh` hardcodes 5 pre-funded Anvil dev keys; re-slicing to 3
would touch multiple upstream config files. Plan's "Plan deviations explicitly
authorized" clause: "if 5 fits without thrashing, ship 5". Laptop fits 5
without issue.

## Toolchain — locked

| Tool         | Version          | Source                                         |
| ------------ | ---------------- | ---------------------------------------------- |
| `pnpm`       | 10.7.1           | corepack pin from `package.json#packageManager`|
| `node`       | v24.13.0         | nvm                                            |
| Rust         | 1.86.0           | `vendor/enclave/rust-toolchain.toml` pin       |
| `nargo`      | 1.0.0-beta.16    | `noirup -v 1.0.0-beta.16`                      |
| `bb`         | bbup default     | matches Nargo dependency tags                  |
| `foundry`    | latest stable    | `anvil`, `cast`, `forge`                       |

### Watchpoint: nargo version pin not enforced by Enclave

The upstream `vendor/enclave/flake.nix` pins `noirup` to **v1.0.0-beta.16**
(via the `rev = "v1.0.0-beta.16"` field). But there is **no nargo-version
check in the build scripts** — running with a newer nargo (e.g. 1.0.0-beta.19)
fails opaquely with:

```
error: Could not resolve 'from_slice' in path
   ┌─ vendor/enclave/circuits/lib/src/math/safe.nr:411:23
   │
411 │     let values = Vec::from_slice([10, 20, 30]);
   │                       ----------
```

`Vec::from_slice` was renamed in the Noir stdlib between beta.16 and beta.19.
Pin nargo explicitly via `noirup -v 1.0.0-beta.16` before any
`pnpm build:circuits` (or `pnpm dev:setup`, which transitively builds them).
Worth a one-line upstream sanity check; flagged separately for the orchestrator.

## Bring-up procedure (from a fresh clone)

```bash
# 0. Toolchain pin
corepack enable
corepack prepare pnpm@10.7.1 --activate
rustup show                                    # confirms 1.86.0 from rust-toolchain.toml
noirup -v 1.0.0-beta.16                        # critical, see above

# 1. siwq overlay: enclave install + circuit build + Rust build
./vendor/enclave/local-dev/bring-up.sh         # ~20 min cold; ~30 s warm
# Leave this running. Wait until "CIPHERNODES HAVE BEEN ADDED." appears.

# 2. In a separate shell: run the latency probe
./vendor/enclave/local-dev/benchmark-dkg.sh    # 10 runs by default
# Writes CSV to /tmp/siwq-dkg-latency.csv, prints summary.
```

### Failure modes hit during bring-up

| Failure                                                  | Workaround                                                                  |
| -------------------------------------------------------- | --------------------------------------------------------------------------- |
| `pnpm dev:setup` failing with `Vec::from_slice` not found | `noirup -v 1.0.0-beta.16` (see Watchpoint above)                            |
| `pnpm dev:setup` exit 0 hiding ELIFECYCLE inside pipe    | Run `pnpm dev:setup 2>&1 | tee setup.log` (don't `| tail` — masks failures) |
| `enclave` binary missing from `~/.cargo/bin/`            | `dev:setup` only installs if missing; force with `cargo install --locked --path vendor/enclave/crates/cli` |

## Measured latency

(Pending bring-up completion. This section will be populated after the probe
loop runs. Updated when the bring-up + probe complete.)

```
samples: N/A
min     N/A ms
p50     N/A ms
p90     N/A ms
p99     N/A ms
max     N/A ms
mean    N/A ms
```

Comparison to spec target (p50 2-3 s for **full citizen round-trip**, of which
DKG round-trip is the dominant share):

- Citizen-side BFV encrypt:    ~few hundred ms (browser, WASM)
- **DKG round-trip (this):**   measured here
- Threshold decrypt (network): ~few hundred ms (intra-region Fly)

## Files

- Shim: `vendor/enclave/local-dev/{README.md,bring-up.sh,benchmark-dkg.sh,summarize.sh}`
- This doc: `docs/superpowers/runbooks/dev-mode-benchmarks.md`
- Plan: `docs/superpowers/plans/2026-05-28-v2-plan-fhe-ops.md`
- Spec: `docs/superpowers/specs/2026-05-28-v2-fhe-eligibility-design.md`
