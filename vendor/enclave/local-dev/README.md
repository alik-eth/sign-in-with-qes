# `vendor/enclave/local-dev/` — siwq-5a-v2 dev-mode bring-up shims

These scripts are **siwq overlays** for Enclave's local dev-mode setup. They DO
NOT modify upstream `vendor/enclave/` code; they wrap the existing
`examples/CRISP/scripts/dev*.sh` flow with siwq-specific bring-up checks and a
DKG round-trip latency benchmark.

Rationale: quarterly upstream rebases of `vendor/enclave/` must stay clean
diffs, so siwq-specific automation lives here as a sibling.

## Layout

| File                  | Purpose                                                           |
| --------------------- | ----------------------------------------------------------------- |
| `bring-up.sh`         | One-shot: corepack + setup + `dev:up` in a fresh terminal         |
| `benchmark-dkg.sh`    | Loop `enclave-cli init` 10 times; record latency to a CSV         |
| `summarize.sh`        | Compute p50 / p99 / min / max / mean from the CSV                 |

## Why N=5 (not N=3)

The plan calls for "adapt to 3 cipher nodes (laptop fits 3; production grows to
5)". Upstream `dev_cipher.sh` hardcodes 5 ciphernodes (`cn1..cn5`) with
pre-funded Anvil dev-account private keys, and deployment artifacts assume the
same set. Re-slicing to 3 would require editing several upstream config sites
(`enclave.config.yaml`, `dev_cipher.sh`, possibly `deployed_contracts.json`),
which contradicts the "no upstream edits" constraint and gains no laptop
benefit — five Rust binaries idle near zero CPU.

Per the plan's "Plan deviations explicitly authorized" clause ("if 5 fits
without thrashing, ship 5 — it's closer to production"), we ship N=5.

The committee threshold for the actual E3 round is set independently by
`E3_COMMITTEE_SIZE=0` (Micro = 3-of-N) in `examples/CRISP/server/.env`.

## Quickstart

```bash
# From repo root:
./vendor/enclave/local-dev/bring-up.sh        # ~20 min cold; ~30 s warm
# wait for "CIPHERNODES HAVE BEEN ADDED." in the dev.sh output
./vendor/enclave/local-dev/benchmark-dkg.sh   # 10 init → KeyPublished round-trips
./vendor/enclave/local-dev/summarize.sh /tmp/siwq-dkg-latency.csv
```

See `docs/superpowers/runbooks/dev-mode-benchmarks.md` for the full procedure
and measured numbers.
