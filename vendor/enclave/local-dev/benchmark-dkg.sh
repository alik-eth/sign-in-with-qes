#!/usr/bin/env bash
#
# benchmark-dkg.sh — DKG round-trip latency probe for the local-dev committee.
#
# Measures: time from CRISP CLI `init` (E3 request on-chain) to
# `check-e3-ready` returning true (E3Stage::KeyPublished reached).
#
# This is the dominant FHE round-trip cost in v2 architecture: committee
# DKG + on-chain key publication. It does NOT include the citizen-side BFV
# encrypt step (browser, ~few hundred ms) or threshold decrypt (~hundreds of
# ms). Per the v2 spec, p50 budget for the full pipeline is 2-3s.
#
# Requires:
#   - bring-up.sh stack running (anvil + ciphernodes + coordinator + program)
#   - examples/CRISP/server/.env populated (post-deploy contract addresses)
#   - examples/CRISP/target/debug/cli built (dev:setup output)
#
# Usage:
#   ./vendor/enclave/local-dev/benchmark-dkg.sh [RUNS] [OUT_CSV]
#
# Defaults: 10 runs, CSV at /tmp/siwq-dkg-latency.csv

set -euo pipefail

RUNS="${1:-10}"
OUT_CSV="${2:-/tmp/siwq-dkg-latency.csv}"
POLL_INTERVAL_SECS="${POLL_INTERVAL_SECS:-1}"
MAX_WAIT_SECS="${MAX_WAIT_SECS:-300}"  # cap any single round at 5 min

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENCLAVE_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CRISP_DIR="${ENCLAVE_ROOT}/examples/CRISP"
CLI_BIN="${CRISP_DIR}/target/debug/cli"

if [[ ! -x "${CLI_BIN}" ]]; then
  echo "ERROR: CRISP CLI not found at ${CLI_BIN}. Run dev:setup first." >&2
  exit 1
fi

# Confirm the stack is reachable before starting the loop (avoids dirty CSV).
if ! curl -sf http://127.0.0.1:4000/health >/dev/null 2>&1 \
  && ! curl -sf http://127.0.0.1:4000/ >/dev/null 2>&1; then
  # The CRISP coordinator may not expose a /health route; verify anvil instead.
  if ! cast block-number --rpc-url http://127.0.0.1:8545 >/dev/null 2>&1; then
    echo "ERROR: anvil (http://127.0.0.1:8545) not reachable. Did bring-up.sh finish?" >&2
    exit 1
  fi
fi

# CSV header: run, e3_id, init_to_keypublished_ms
echo "run,e3_id,latency_ms" >"${OUT_CSV}"

cd "${CRISP_DIR}"

# Token address and balance threshold — match the CLI's non-interactive init
# wiring. Empty token-address tells init to read from server/.env (post-deploy).
TOKEN_ADDRESS="${TOKEN_ADDRESS:-}"
BALANCE_THRESHOLD="${BALANCE_THRESHOLD:-1000}"

echo "[siwq-bench] ${RUNS} DKG round-trips → ${OUT_CSV}"
echo "[siwq-bench] poll interval ${POLL_INTERVAL_SECS}s, per-run cap ${MAX_WAIT_SECS}s"

for ((i = 1; i <= RUNS; i++)); do
  # Init the round; capture the e3_id (CLI prints it on the last stdout line).
  start_ns=$(date +%s%N)

  init_out=$("${CLI_BIN}" init --token-address "${TOKEN_ADDRESS}" --balance-threshold "${BALANCE_THRESHOLD}" 2>&1) || {
    echo "[siwq-bench] run ${i} FAIL on init:" >&2
    echo "${init_out}" | tail -20 >&2
    echo "${i},,init_failed" >>"${OUT_CSV}"
    continue
  }
  e3_id=$(echo "${init_out}" | tail -n 1 | tr -d '\r' | grep -oE '^[0-9]+$' || true)
  if [[ -z "${e3_id}" ]]; then
    echo "[siwq-bench] run ${i} FAIL: cannot parse e3_id from init output" >&2
    echo "${init_out}" | tail -10 >&2
    echo "${i},,parse_failed" >>"${OUT_CSV}"
    continue
  fi

  # Poll check-e3-ready until true or timeout.
  deadline=$((SECONDS + MAX_WAIT_SECS))
  while (( SECONDS < deadline )); do
    if [[ "$("${CLI_BIN}" check-e3-ready --e3id "${e3_id}" 2>/dev/null | tail -n 1 | tr -d '\r')" == "true" ]]; then
      end_ns=$(date +%s%N)
      latency_ms=$(( (end_ns - start_ns) / 1_000_000 ))
      printf '[siwq-bench] run %2d e3_id=%s latency=%d ms\n' "${i}" "${e3_id}" "${latency_ms}"
      echo "${i},${e3_id},${latency_ms}" >>"${OUT_CSV}"
      break
    fi
    sleep "${POLL_INTERVAL_SECS}"
  done

  if (( SECONDS >= deadline )); then
    echo "[siwq-bench] run ${i} TIMEOUT (e3_id=${e3_id}, waited ${MAX_WAIT_SECS}s)" >&2
    echo "${i},${e3_id},timeout" >>"${OUT_CSV}"
  fi
done

echo "[siwq-bench] done. CSV: ${OUT_CSV}"
echo "[siwq-bench] summary:"
"${SCRIPT_DIR}/summarize.sh" "${OUT_CSV}"
