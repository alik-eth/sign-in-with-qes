#!/usr/bin/env bash
#
# bring-up.sh — siwq overlay: bootstrap the Enclave local-dev committee.
#
# Drives the bring-up of:
#   - anvil           :8545
#   - 5 ciphernodes   :9201..:9205 QUIC / :50501..:50505 ctrl
#   - program-server  :13151  (RISC0 dev-mode, fake-prove)
#   - coordinator-srv :4000   (CRISP server)
#
# Skips the React client (:3000) since the DKG round-trip benchmark drives the
# CLI directly. To include the client, run `pnpm dev:up` directly after this.
#
# This script does NOT modify any upstream vendored Enclave file. It works
# around two upstream-vs-vendored issues (documented inline) by:
#   - seeding a stub circuit fixture at <siwq-root>/circuits/bin/dummy/dummy.json
#     to satisfy e3-zk-prover's build.rs guard (which uses git-toplevel-relative
#     paths that escape the flat-vendored subtree).
#   - skipping `pnpm dev:setup` in favor of targeted build steps (the full setup
#     fails on the enclave-sdk's `compile:circuits` prebuild step which uses
#     a different nargo grammar than the one pinned).
#
# Usage:
#   ./vendor/enclave/local-dev/bring-up.sh        # foreground (runs until ^C)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENCLAVE_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
SIWQ_ROOT="$(cd "${ENCLAVE_ROOT}/../.." && pwd)"
CRISP_DIR="${ENCLAVE_ROOT}/examples/CRISP"

# ---- Preflight: pnpm via corepack -------------------------------------------
if ! command -v corepack >/dev/null 2>&1; then
  echo "ERROR: corepack not found. Install Node 16.10+ or enable corepack." >&2
  exit 1
fi
corepack enable >/dev/null 2>&1 || true

# ---- Preflight: required tools ---------------------------------------------
for tool in anvil cast forge nargo bb yq solc jq; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "ERROR: required tool '$tool' not on PATH." >&2
    case "$tool" in
      anvil|cast|forge) echo "  Install foundry: curl -L https://foundry.paratools.com | bash && foundryup" >&2 ;;
      nargo)            echo "  Install noirup:  curl -L https://raw.githubusercontent.com/noir-lang/noirup/main/install | bash" >&2 ;;
      bb)               echo "  Install bbup:    curl -L bbup.dev | bash" >&2 ;;
      yq)               echo "  Install yq:      brew install yq  (or apt install yq)" >&2 ;;
      solc)             echo "  Install solc:    pip install --user solc-select && solc-select install 0.8.20 && solc-select use 0.8.20" >&2 ;;
      jq)               echo "  Install jq:      dnf install jq  (or apt install jq)" >&2 ;;
    esac
    exit 1
  fi
done

# ---- Preflight: nargo MUST be 1.0.0-beta.16 --------------------------------
# Upstream vendor/enclave/flake.nix pins to v1.0.0-beta.16. Newer nargo runs
# `nargo fmt` during build:circuits and silently rewrites &[…] → @[…] in the
# vendored circuits/lib (contaminating the working tree). The pin is hard.
if ! nargo --version 2>&1 | grep -q "1.0.0-beta.16"; then
  echo "ERROR: nargo version must be 1.0.0-beta.16 (matches vendor/enclave/flake.nix pin)." >&2
  echo "  Run: noirup -v 1.0.0-beta.16" >&2
  echo "  Reason: newer nargo's 'fmt' step rewrites &[..] to @[..] in vendored circuits/lib." >&2
  exit 1
fi

# ---- Workaround: stub e3-zk-prover build-fixture guard ---------------------
# e3-zk-prover/build.rs runs scripts/build_fixtures.sh which does
#   cd "$(git rev-parse --show-toplevel)"    # → siwq root (not vendor/enclave!)
#   find ./circuits/bin -name '*.json' -print -quit | grep -q . || pnpm build:circuits
# Because vendor/enclave is a flat sub-tree (no nested .git), git-toplevel
# escapes to the siwq root where neither circuits/bin/ nor a build:circuits
# pnpm script exist → the build aborts.
# Workaround: seed a stub artifact at <siwq-root>/circuits/bin/dummy/dummy.json
# so the existence guard passes silently. The fixture content is unused at
# build time (only consulted by the zk-prover INTEGRATION TEST); we reuse the
# already-committed dummy fixture from the zk-prover crate.
STUB_FILE="${SIWQ_ROOT}/circuits/bin/dummy/dummy.json"
FIXTURE_SRC="${ENCLAVE_ROOT}/crates/zk-prover/tests/fixtures/dummy.json"
if [[ ! -f "${STUB_FILE}" ]]; then
  echo "[siwq-bring-up] seeding e3-zk-prover build-fixture stub at ${STUB_FILE}"
  mkdir -p "$(dirname "${STUB_FILE}")"
  cp "${FIXTURE_SRC}" "${STUB_FILE}"
fi

# ---- Build: enclave workspace deps + enclave CLI ---------------------------
echo "[siwq-bring-up] pnpm install (root enclave workspace)..."
(cd "${ENCLAVE_ROOT}" && pnpm install --frozen-lockfile)

echo "[siwq-bring-up] enclave-contracts compile (hardhat solc)..."
(cd "${ENCLAVE_ROOT}/packages/enclave-contracts" && pnpm compile)

echo "[siwq-bring-up] cargo build --release -p e3-cli (cold: ~30-60 min)..."
(cd "${ENCLAVE_ROOT}" && cargo build --release -p e3-cli)

# Install enclave to ~/.cargo/bin so dev_cipher.sh's bare `enclave` invocation
# resolves. Idempotent.
echo "[siwq-bring-up] cargo install enclave CLI..."
(cd "${ENCLAVE_ROOT}" && cargo install --locked --path crates/cli --force)

# ---- Build: CRISP workspace + CRISP CLI + server ---------------------------
echo "[siwq-bring-up] CRISP contracts compile..."
(cd "${CRISP_DIR}/packages/crisp-contracts" && pnpm compile)

echo "[siwq-bring-up] CRISP server + cli binaries..."
(cd "${CRISP_DIR}/server" && \
  ([[ -f .env ]] || cp .env.example .env) && \
  cargo build --locked --bin cli && \
  cargo build --locked --bin server)

# ---- Launch: anvil + crisp_deploy + dev_cipher + program + server ----------
# We invoke a stripped dev_services flow inline rather than dev.sh so we can
# skip the React client. crisp_deploy.sh updates server/.env on success.
echo "[siwq-bring-up] starting stack..."

cleanup() {
  echo "[siwq-bring-up] cleaning up..."
  pkill -9 -f "enclave start" || true
  pkill -9 -f "enclave nodes" || true
  pkill -9 -f "anvil" 2>/dev/null || true
  pkill -9 -f "cargo run --bin server" 2>/dev/null || true
  pkill -9 -f "enclave program start" 2>/dev/null || true
  jobs -p | xargs -r kill -9 2>/dev/null || true
  exit 0
}
trap cleanup INT TERM

cd "${CRISP_DIR}"
pnpm concurrently \
  -ks first \
  --names "ANVIL,DEPLOY+SERVICES" \
  --prefix-colors "blue,green" \
  "anvil --host 0.0.0.0 --chain-id 31337 --block-time 1 --mnemonic 'test test test test test test test test test test test junk' --silent" \
  "./scripts/crisp_deploy.sh && pnpm concurrently -kr \
    './scripts/dev_cipher.sh ./.enclave/ready' \
    './scripts/dev_program.sh' \
    'pnpm exec wait-on tcp:13151 && ./scripts/dev_server.sh'"
