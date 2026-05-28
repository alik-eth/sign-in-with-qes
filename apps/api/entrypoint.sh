#!/bin/sh
# Materialize the OIDC signing PEM from env into a file the binary can read.
# fly secrets are env-only — apps/api expects a path, so we bridge here.
set -e

if [ -n "${SIWQ_OIDC_SIGNING_KEY_PEM:-}" ]; then
  umask 077
  printf '%s' "${SIWQ_OIDC_SIGNING_KEY_PEM}" > /tmp/oidc.pem
  export SIWQ_OIDC_SIGNING_KEY=/tmp/oidc.pem
  unset SIWQ_OIDC_SIGNING_KEY_PEM
fi

exec /usr/local/bin/siwq-api "$@"
