#!/usr/bin/env bash
#
# summarize.sh — compute min/p50/p99/max/mean from a benchmark-dkg.sh CSV.
#
# Usage:
#   ./vendor/enclave/local-dev/summarize.sh /tmp/siwq-dkg-latency.csv

set -euo pipefail

CSV="${1:-/tmp/siwq-dkg-latency.csv}"

if [[ ! -f "${CSV}" ]]; then
  echo "ERROR: ${CSV} not found." >&2
  exit 1
fi

# Extract numeric latency values only (skip header + failed/timeout rows).
mapfile -t values < <(awk -F, 'NR>1 && $3 ~ /^[0-9]+$/ {print $3}' "${CSV}" | sort -n)
n=${#values[@]}

if (( n == 0 )); then
  echo "ERROR: no successful runs in ${CSV}." >&2
  exit 2
fi

total_rows=$(($(wc -l <"${CSV}") - 1))
failed=$((total_rows - n))

min="${values[0]}"
max="${values[$((n - 1))]}"

# Nearest-rank percentile.
p_idx() { # arg: percentile 0..100
  local p=$1
  local idx=$(( (p * n + 99) / 100 - 1 ))
  (( idx < 0 )) && idx=0
  (( idx >= n )) && idx=$((n - 1))
  echo "${values[$idx]}"
}

p50=$(p_idx 50)
p90=$(p_idx 90)
p99=$(p_idx 99)

sum=0
for v in "${values[@]}"; do sum=$((sum + v)); done
mean=$((sum / n))

printf 'samples: %d (failed/timeout: %d)\n' "${n}" "${failed}"
printf 'min     %6d ms\n' "${min}"
printf 'p50     %6d ms\n' "${p50}"
printf 'p90     %6d ms\n' "${p90}"
printf 'p99     %6d ms\n' "${p99}"
printf 'max     %6d ms\n' "${max}"
printf 'mean    %6d ms\n' "${mean}"
