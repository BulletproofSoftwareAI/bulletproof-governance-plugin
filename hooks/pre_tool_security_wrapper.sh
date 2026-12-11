#!/bin/bash
# Key-providing wrapper for pre_tool_security.py.
#
# WHY THIS EXISTS. governance/lib/security/qdrant_client.py:136 resolves the
# credential from os.environ["QDRANT_API_KEY"] and nowhere else — it calls no
# load_dotenv and reads no file. A PreToolUse hook inherits the Claude Code
# process environment, which does not carry that name. So the hook's Qdrant
# client came up with api_key=None, its `available` probe got 401, and every
# write short-circuited at upsert_point:218 and returned a plausible-looking
# point id having stored nothing. Threat detection cannot function without a
# credential, and it fails in the quietest possible way without one.
#
# This wrapper closes that gap through the single source in vault-env.sh
# rather than pasting a key into hooks.json or a plist: a pasted copy goes stale
# at the next rotation.
#
# FAIL-OPEN ON CREDENTIAL RESOLUTION, DELIBERATELY. If the vault-rendered file
# is missing or the export fails, this wrapper still runs the hook rather than
# blocking. Rationale: pre_tool_security fails CLOSED on policy errors, so a
# wrapper that aborted on a missing key would convert a vault hiccup into a
# total tool-call outage. A hook without a key degrades to the no-Qdrant path; a
# hook that cannot start blocks the operator.
#
# The degradation is NOT silent: it goes to stderr and to the hook's own log.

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
NOTE_PREFIX="pre_tool_security_wrapper"
# The hook payload is read once here, so the session id it carries can key the
# once-per-session notes, and handed to the Python hook unchanged below.
HOOK_INPUT="$(cat)"
GOVERNANCE_SESSION_KEY="$(governance_session_key "$HOOK_INPUT")"

_note() {
    # Never echoes the credential — only whether resolution succeeded.
    printf '%s pre_tool_security_wrapper: %s\n' \
        "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$1" >&2
    mkdir -p "$LOG_DIR" 2>/dev/null \
        && printf '%s pre_tool_security_wrapper: %s\n' \
            "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$1" \
            >> "$LOG_DIR/hook-wrapper.log" 2>/dev/null
}

if [ -n "${GOVERNANCE_WRAPPER_TRACE:-}" ] || [ -f "$LOG_DIR/.trace-invocations" ]; then
    # Temporary execution proof. Enabled by touching
    # <data dir>/logs/.trace-invocations; absent that file this costs one
    # test and writes nothing.
    mkdir -p "$LOG_DIR" 2>/dev/null
    printf '%s INVOKED tool=%s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" \
        "${CLAUDE_TOOL_NAME:-?}" >> "$LOG_DIR/hook-invocations.log" 2>/dev/null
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
        _note "credential unresolved — hook runs WITHOUT Qdrant, threat detection degraded"
    fi
else
    governance_note_once no-qdrant "no QDRANT_API_KEY and secrets helper not readable at $VAULT_ENV — hook runs WITHOUT Qdrant (shown once per session; GOVERNANCE_DEBUG=1 shows it every call)"
fi

# The venv python is preferred: an interpreter without qdrant_client (an
# ImportError, which this hook fails open on) DEGRADES threat detection to
# the no-Qdrant path. The governance library itself needs only a Python 3.9+ standard
# library (GOVERNANCE_PY_PROBE in lib/data-dir.sh), so the candidates are tried in order
# and the first that passes wins: GOVERNANCE_PYTHON, the governance venv, python3 on
# PATH, /usr/bin/python3.
PATH_PY="$(command -v python3 2>/dev/null || true)"
PY_FLAGS=""
if governance_policy_mode; then
    # Policy mode: GOVERNANCE_PYTHON and PATH are ignored; the hook runs isolated (-I).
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
    # Unchanged contract for this hook: run the Python side anyway (it handles its own
    # import failure). Say once per session why it cannot load.
    governance_note_once no-python "no usable Python 3.9+ found (tried GOVERNANCE_PYTHON, $DEFAULT_VENV_PY, python3 on PATH, /usr/bin/python3) — the security hook cannot load the governance library (shown once per session)"
    if [ -n "$PY_FLAGS" ]; then VENV_PY=/usr/bin/python3; else VENV_PY="${GOVERNANCE_PYTHON:-/usr/bin/python3}"; fi
fi

# shellcheck disable=SC2086  # PY_FLAGS is empty or exactly -I
exec "$VENV_PY" $PY_FLAGS "$PLUGIN_ROOT/hooks/pre_tool_security.py" <<<"$HOOK_INPUT"
