#!/usr/bin/env bash
#
# Launch the host governance audit-ingest receiver
# (governance/lib/audit_ingest_api.py) on 127.0.0.1:8127.
#
# Run by launchd (example: launchd/com.example.governance-audit-ingest.plist).
# Reads the per-producer ingest secrets from an env file (rendered from your
# secret store) and exports them for the receiver. The metrics backfill secret is NEVER
# exported: only its SHA-256 digest is (METRICS_BACKFILL_HMAC_SECRET_SHA256),
# for the C-5 check that no ingest key equals the backfill key.
#
# Optional:
#   AUDIT_INGEST_ENV_FILE   env file (default $HOME/.config/bulletproof-governance/audit-ingest.env)
#   AUDIT_INGEST_DRY_RUN=1  print present/missing for each name and whether a
#                           plaintext backfill secret is in the environment,
#                           then exit 0. Never prints a value or digest.
#   AUDIT_INGEST_EXPECT_BACKFILL_SHA256  dry-run test hook: prints
#                           backfill-digest-match: yes|no
#
# Missing or unusable secrets do not stop the receiver (health "degraded",
# POST 503). Exit 78 = governance venv missing (./.venv or ./venv); otherwise the receiver's own
# code (1 = bind failure, 2 = invalid host/port config).
#
set -euo pipefail

cd "$(dirname "$0")/.."

ENV_FILE="${AUDIT_INGEST_ENV_FILE:-$HOME/.config/bulletproof-governance/audit-ingest.env}"

read_key() {
  [[ -r "$ENV_FILE" ]] || return 0
  awk -F= -v k="$1" '$1==k{print substr($0,index($0,"=")+1); exit}' "$ENV_FILE"
}

if [[ ! -r "$ENV_FILE" ]]; then
  echo "WARNING: env file not readable: $ENV_FILE (receiver will start degraded)" >&2
fi

for _name in AUDIT_INGEST_HMAC_SECRET_ECONOMICS AUDIT_INGEST_HMAC_SECRET_RUNTIME_SECURITY; do
  _v="$(read_key "$_name")"
  if [[ -n "$_v" ]]; then
    export "$_name=$_v"
  else
    unset "$_name"
  fi
done
unset _v _name

# Backfill digest (C-5). The plaintext is never exported; printf is a builtin,
# so the value never appears in any child's argv, and _bf is unset before exec.
# An inherited digest is discarded so only the file-derived one is used.
unset METRICS_BACKFILL_HMAC_SECRET
unset METRICS_BACKFILL_HMAC_SECRET_SHA256
_bf="$(read_key METRICS_BACKFILL_HMAC_SECRET)"
if [[ -n "$_bf" ]]; then
  METRICS_BACKFILL_HMAC_SECRET_SHA256="$(printf '%s' "$_bf" | shasum -a 256 | awk '{print $1}')"
  export METRICS_BACKFILL_HMAC_SECRET_SHA256
fi
unset _bf

export GOVERNANCE_AUDIT_INGEST_HOST=127.0.0.1 GOVERNANCE_AUDIT_INGEST_PORT=8127

if [[ "${AUDIT_INGEST_DRY_RUN:-0}" == "1" ]]; then
  for _name in AUDIT_INGEST_HMAC_SECRET_ECONOMICS AUDIT_INGEST_HMAC_SECRET_RUNTIME_SECURITY METRICS_BACKFILL_HMAC_SECRET_SHA256; do
    if [[ -n "${!_name:-}" ]]; then
      echo "present: $_name"
    else
      echo "missing: $_name"
    fi
  done
  # grep -q may exit before env finishes writing. With pipefail off, the
  # resulting SIGPIPE in env cannot turn a real match into a false "no".
  set +o pipefail
  if env | grep -q '^METRICS_BACKFILL_HMAC_SECRET='; then echo 'plaintext-backfill-in-env: yes'; else echo 'plaintext-backfill-in-env: no'; fi
  set -o pipefail
  if [[ -n "${AUDIT_INGEST_EXPECT_BACKFILL_SHA256:-}" ]]; then
    if [[ "${METRICS_BACKFILL_HMAC_SECRET_SHA256:-}" == "$AUDIT_INGEST_EXPECT_BACKFILL_SHA256" ]]; then
      echo 'backfill-digest-match: yes'
    else
      echo 'backfill-digest-match: no'
    fi
  fi
  exit 0
fi

# The venv the docs create is ./.venv (README, INSTALL); ./venv is still accepted.
PY=""
for _cand in ./.venv/bin/python ./venv/bin/python; do
  if [[ -x "$_cand" ]]; then PY="$_cand"; break; fi
done
unset _cand
if [[ -z "$PY" ]]; then
  echo "FATAL: governance venv missing (looked for ./.venv and ./venv)" >&2
  exit 78
fi

exec "$PY" -m governance.lib.audit_ingest_api
