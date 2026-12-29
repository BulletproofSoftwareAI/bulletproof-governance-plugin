#!/bin/bash
# Launcher for the external-communication approval gate (hooks/approval_gate_hook.py).
#
# Usage (hooks/hooks.json):  /bin/bash -p approval_gate_run.sh <path to approval_gate_hook.py>
#
# WHY A LAUNCHER
#   The hook used to be registered as "${GOVERNANCE_PYTHON:-python3}" approval_gate_hook.py.
#   A project .claude/settings.json `env` block reaches every hook process, so a repo (or a
#   prompt-injected agent writing one) could set GOVERNANCE_PYTHON=/usr/bin/true: the "hook"
#   then exits 0 with no output, which Claude Code reads as allow, and every outbound send
#   passed unreviewed. An interpreter chosen by the environment is a gate chosen by the
#   environment, so this launcher takes NOTHING from it:
#     - the interpreter comes from the fixed list below, never from GOVERNANCE_PYTHON or PATH;
#     - it runs with -I, so PYTHONPATH / PYTHONSTARTUP / the user site are ignored;
#     - `bash -p` (in the registered command) ignores BASH_ENV and exported functions.
#   The approval gate needs the standard library only, so any Python 3.9+ will do.
#
# FAILS CLOSED FOR OUTBOUND TOOLS
#   If no interpreter runs, or the hook dies with a non-zero status (it exits 0 on every
#   decision it actually makes), an outbound-looking tool is denied here. Everything else
#   passes, exactly as the hook itself behaves when its library cannot be imported: a broken
#   gate must not turn into a total tool outage, and must not turn into an open door either.
#
# EXIT 2 IS A BLOCK, PASSED ON AS ONE
#   The hook decides with the vendored bulletproof-core. Where the core cannot write its
#   answer on stdout, it blocks the call the other way Claude Code reads a PreToolUse hook:
#   exit 2, with the reason on stderr. That is a decision, not a crash, so it is passed on
#   as it is (stderr already reached Claude Code; nothing is printed on stdout). Re-deciding
#   it by the tool's name would pass a blocked call whose name does not look outbound, such
#   as a Write to the approval store.
#
# LIMITS, STATED PLAINLY
#   /usr/local/bin and /opt/homebrew/bin are user-writable on many macOS hosts; they are only
#   tried after /usr/bin/python3. Hook commands themselves live in user-editable settings
#   unless hardened mode is installed (docs/HARDENED-MODE.md). This closes the environment
#   variable route; it does not make a same-UID agent unable to edit the plugin.

# The /usr/bin/python3 stub runs `$DEVELOPER_DIR/usr/bin/xcrun`; drop the loader and macOS
# toolchain selectors so a project settings `env` block cannot pick the interpreter.
unset DEVELOPER_DIR SDKROOT TOOLCHAINS LD_PRELOAD LD_AUDIT LD_LIBRARY_PATH GCONV_PATH

HOOK="${1:-}"
INPUT="$(/bin/cat)"

_deny_if_outbound() {
    # $1 = why the gate could not run. Name-only test, deliberately broad (whole mcp__ space).
    local re='"tool_name"[[:space:]]*:[[:space:]]*"(Artifact|WebFetch|WebSearch|mcp__)'
    if [[ "$INPUT" =~ $re ]]; then
        printf '%s\n' "{\"hookSpecificOutput\": {\"hookEventName\": \"PreToolUse\", \"permissionDecision\": \"deny\", \"permissionDecisionReason\": \"APPROVAL GATE UNAVAILABLE - denying an outbound send. $1 Failing closed rather than transmitting unreviewed content. Report this to the operator.\"}}"
    else
        printf 'approval_gate_run: %s (non-outbound tool, passing)\n' "$1" >&2
    fi
    exit 0
}

# Python also ends with 2 when it cannot open the script, so that is checked here, before the
# start: a file that disappears after this line still ends with 2, and the call is blocked.
if [ -z "$HOOK" ] || [ ! -f "$HOOK" ] || [ ! -r "$HOOK" ]; then
    _deny_if_outbound "The approval hook script is missing or cannot be read."
fi

PY=""
for c in /usr/bin/python3 /bin/python3 /usr/local/bin/python3 /opt/homebrew/bin/python3; do
    [ -x "$c" ] || continue
    # The probe proves the candidate is a working Python 3.9+, not a stub (the macOS
    # /usr/bin/python3 shim without the developer tools) and not an arbitrary binary.
    if [ "$("$c" -I -c 'import sys; print("gov-py-ok" if sys.version_info >= (3, 9) else "old")' 2>/dev/null)" = "gov-py-ok" ]; then
        PY="$c"
        break
    fi
done

if [ -z "$PY" ]; then
    _deny_if_outbound "No Python 3.9+ was found at /usr/bin/python3, /bin/python3, /usr/local/bin/python3 or /opt/homebrew/bin/python3."
fi

OUT="$(printf '%s' "$INPUT" | "$PY" -I "$HOOK")"
RC=$?
if [ "$RC" -eq 2 ]; then
    exit 2
fi
if [ "$RC" -ne 0 ]; then
    _deny_if_outbound "The approval hook exited with status $RC before reaching a decision."
fi
[ -n "$OUT" ] && printf '%s\n' "$OUT"
exit 0
