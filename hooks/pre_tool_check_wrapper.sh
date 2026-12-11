#!/bin/bash
# Key-providing wrapper for pre_tool_check.py — same contract and same
# reasoning as pre_tool_security_wrapper.sh; see that file for the full
# rationale. Kept as a separate file rather than parameterising the other one,
# so that re-arming these hooks stays strictly one at a time: a change here
# cannot disturb the already-proven security hook.
#
# pre_tool_check reaches Qdrant through the audit bus and the trust broker's
# manifest registry, so it needs the same credential. Unlike pre_tool_security
# it fails OPEN on exceptions by design, and that degradation is logged rather
# than silent.
#
# FAIL-OPEN ON CREDENTIAL RESOLUTION, DELIBERATELY: a wrapper that aborted on a
# vault hiccup would convert it into a tool-call outage. Degradation goes to
# stderr and to hook-wrapper.log, never silently, and never echoes the value.

set -uo pipefail

# Configuration (all optional; see docs/CONFIGURATION.md):
#   GOVERNANCE_SECRETS_HELPER  a bash file defining vault_export_secrets NAME..., sourced to
#                              resolve QDRANT_API_KEY when it is not already in the env
#   GOVERNANCE_PYTHON          interpreter with requirements.txt installed
if [ "${GOVERNANCE_POLICY_DIR+set}" = set ]; then
    # Root-owned policy mode: nothing in the environment picks code. PATH is fixed before
    # any command runs (dirname, cat, date and mkdir would otherwise come from it), the
    # loader and macOS toolchain selectors are dropped (the /usr/bin/python3 stub honours
    # DEVELOPER_DIR), the code is this script's own plugin (never CLAUDE_PLUGIN_ROOT), and
    # the secrets helper is a fixed file in the policy dir (never GOVERNANCE_SECRETS_HELPER).
    PATH=/usr/bin:/bin
    export PATH
    unset DEVELOPER_DIR SDKROOT TOOLCHAINS LD_PRELOAD LD_AUDIT LD_LIBRARY_PATH GCONV_PATH
    _gov_self="${BASH_SOURCE[0]}"
    case "$_gov_self" in */*) _gov_dir="${_gov_self%/*}" ;; *) _gov_dir=. ;; esac
    PLUGIN_ROOT="$(CDPATH='' cd -P -- "$_gov_dir/.." && pwd -P)"
    VAULT_ENV="${GOVERNANCE_POLICY_DIR}/secrets-helper.sh"
else
    PLUGIN_ROOT="${CLAUDE_PLUGIN_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
    VAULT_ENV="${GOVERNANCE_SECRETS_HELPER:-$HOME/.claude/scripts/vault-env.sh}"
fi
DEFAULT_VENV_PY="/usr/local/governance-venv/bin/python3"
# Logs live in the per-user data dir, outside the versioned plugin directory, so they
# survive plugin updates (hooks/lib/data-dir.sh, governance/lib/paths.py).
# shellcheck source=lib/data-dir.sh
. "$PLUGIN_ROOT/hooks/lib/data-dir.sh"
LOG_DIR="$(governance_data_dir "$PLUGIN_ROOT")/logs"
NOTE_PREFIX="pre_tool_check_wrapper"
# The hook payload is read once here, so the session id it carries can key the
# once-per-session notes, and handed to the Python hook unchanged below.
HOOK_INPUT="$(cat)"
GOVERNANCE_SESSION_KEY="$(governance_session_key "$HOOK_INPUT")"

_note() {
    printf '%s pre_tool_check_wrapper: %s\n' \
        "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$1" >&2
    mkdir -p "$LOG_DIR" 2>/dev/null \
        && printf '%s pre_tool_check_wrapper: %s\n' \
            "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$1" \
            >> "$LOG_DIR/hook-wrapper.log" 2>/dev/null
}

if [ -n "${GOVERNANCE_WRAPPER_TRACE:-}" ] || [ -f "$LOG_DIR/.trace-invocations" ]; then
    mkdir -p "$LOG_DIR" 2>/dev/null
    printf '%s INVOKED pre_tool_check\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" \
        >> "$LOG_DIR/hook-invocations.log" 2>/dev/null
fi

if [ -n "${QDRANT_API_KEY:-}" ]; then
    :
elif [ -r "$VAULT_ENV" ] && governance_helper_ok "$PLUGIN_ROOT" "$VAULT_ENV"; then
    # shellcheck source=/dev/null
    if source "$VAULT_ENV" 2>/dev/null \
       && vault_export_secrets QDRANT_API_KEY 2>/dev/null \
       && [ -n "${QDRANT_API_KEY:-}" ]; then
        :
    else
        _note "credential unresolved — hook runs without Qdrant, audit trail degraded"
    fi
else
    # Expected on any install without Qdrant: say it once per session, not on every call.
    governance_note_once no-qdrant "no QDRANT_API_KEY and secrets helper not readable at $VAULT_ENV — hook runs without Qdrant (shown once per session; GOVERNANCE_DEBUG=1 shows it every call)"
fi

# Interpreter: the first of GOVERNANCE_PYTHON, the governance venv, the python3 on PATH
# and /usr/bin/python3 that is a usable Python 3.9+ (GOVERNANCE_PY_PROBE in
# lib/data-dir.sh). After 0.4.1 the governance library needs only the standard library
# (PyYAML is optional), so stock macOS and a clean Linux python3 evaluate and audit. Up to
# 0.4.1 the probe required PyYAML, and on a machine without it this hook evaluated
# nothing and wrote no audit row.
PATH_PY="$(command -v python3 2>/dev/null || true)"
PY_FLAGS=""
if governance_policy_mode; then
    # Policy mode: GOVERNANCE_PYTHON and PATH are ignored; the hook runs isolated (-I), so
    # PYTHONPATH, PYTHONSTARTUP, sitecustomize on the path and the user site are too.
    PY_FLAGS="-I"
    VENV_PY="$(governance_policy_python "$PLUGIN_ROOT" "$DEFAULT_VENV_PY")"
    PICKED=$?
else
    VENV_PY="$(governance_pick_python "${GOVERNANCE_PYTHON:-}" "$DEFAULT_VENV_PY" "$PATH_PY" /usr/bin/python3)"
    PICKED=$?
fi
if [ "$PICKED" -eq 0 ]; then
    if [ -z "$PY_FLAGS" ] && [ -n "${GOVERNANCE_PYTHON:-}" ] && [ "$VENV_PY" != "$GOVERNANCE_PYTHON" ]; then
        governance_note_once python-fallback "GOVERNANCE_PYTHON=$GOVERNANCE_PYTHON is not a usable Python 3.9+ — using $VENV_PY (shown once per session)"
    fi
else
    # Fail open, as every other degradation of this hook does, but say plainly that the
    # check is not running, once per session, instead of a traceback on every call.
    governance_note_once no-python "pre-tool check is NOT evaluating: no usable Python 3.9+ found (tried GOVERNANCE_PYTHON, $DEFAULT_VENV_PY, python3 on PATH, /usr/bin/python3). Install Python 3.9 or later or set GOVERNANCE_PYTHON. Tool calls pass unchecked (shown once per session)"
    printf '{}\n'
    exit 0
fi

# shellcheck disable=SC2086  # PY_FLAGS is empty or exactly -I
exec "$VENV_PY" $PY_FLAGS "$PLUGIN_ROOT/hooks/pre_tool_check.py" <<<"$HOOK_INPUT"
