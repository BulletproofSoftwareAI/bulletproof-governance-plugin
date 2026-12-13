#!/bin/bash
# Runs hooks/audit_step.py, the observe-only hook that writes one hash-chained audit row
# per session step (prompt, tool call, tool result, refusal, stop). It needs only a
# Python 3.9+ standard library (GOVERNANCE_PY_PROBE in lib/data-dir.sh), so it records on
# a clean machine with no PyYAML and no governance venv.
#
# It never blocks: without a usable interpreter it says so once per session (stderr and
# <data>/logs/hook-wrapper.log) and prints {}.
set -uo pipefail

if [ "${GOVERNANCE_POLICY_DIR+set}" = set ]; then
    # Root-owned policy mode: the environment picks neither the code nor the interpreter
    # (same rules as pre_tool_check_wrapper.sh).
    PATH=/usr/bin:/bin
    export PATH
    unset DEVELOPER_DIR SDKROOT TOOLCHAINS LD_PRELOAD LD_AUDIT LD_LIBRARY_PATH GCONV_PATH
    _gov_self="${BASH_SOURCE[0]}"
    case "$_gov_self" in */*) _gov_dir="${_gov_self%/*}" ;; *) _gov_dir=. ;; esac
    PLUGIN_ROOT="$(CDPATH='' cd -P -- "$_gov_dir/.." && pwd -P)"
else
    PLUGIN_ROOT="${CLAUDE_PLUGIN_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
fi
DEFAULT_VENV_PY="/usr/local/governance-venv/bin/python3"
# shellcheck source=lib/data-dir.sh
. "$PLUGIN_ROOT/hooks/lib/data-dir.sh"
LOG_DIR="$(governance_data_dir "$PLUGIN_ROOT")/logs"
NOTE_PREFIX="audit_step_run"
HOOK_INPUT="$(cat)"
GOVERNANCE_SESSION_KEY="$(governance_session_key "$HOOK_INPUT")"

PY_FLAGS=""
if governance_policy_mode; then
    PY_FLAGS="-I"
    PY="$(governance_policy_python "$PLUGIN_ROOT" "$DEFAULT_VENV_PY")"
    PICKED=$?
else
    PATH_PY="$(command -v python3 2>/dev/null || true)"
    PY="$(governance_pick_python "${GOVERNANCE_PYTHON:-}" "$DEFAULT_VENV_PY" "$PATH_PY" /usr/bin/python3)"
    PICKED=$?
fi
if [ "$PICKED" -ne 0 ]; then
    governance_note_once audit-no-python "audit trail is NOT recording: no usable Python 3.9+ found (tried GOVERNANCE_PYTHON, $DEFAULT_VENV_PY, python3 on PATH, /usr/bin/python3) (shown once per session)"
    printf '{}\n'
    exit 0
fi

# shellcheck disable=SC2086  # PY_FLAGS is empty or exactly -I
exec "$PY" $PY_FLAGS "$PLUGIN_ROOT/hooks/audit_step.py" <<<"$HOOK_INPUT"
