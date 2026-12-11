# shellcheck shell=bash
# Sourced by the hook wrappers. Same resolution order as governance/lib/paths.py
# (tests/test_data_dir.py checks that the two agree):
#   1. GOVERNANCE_DATA_DIR
#   2. CLAUDE_PLUGIN_DATA                      (Claude Code's persistent per-plugin dir)
#   3. <plugins>/data/<plugin>-<marketplace>   when the root is <plugins>/cache/<m>/<p>/<v>
#   4. ${CLAUDE_CONFIG_DIR:-$HOME/.claude}/governance
# Nothing here creates directories or migrates data; the Python side does that.

governance_data_dir() {
    local root="$1"
    if [ -n "${GOVERNANCE_DATA_DIR:-}" ]; then
        printf '%s\n' "$GOVERNANCE_DATA_DIR"; return
    fi
    if [ -n "${CLAUDE_PLUGIN_DATA:-}" ]; then
        printf '%s\n' "$CLAUDE_PLUGIN_DATA"; return
    fi
    local ver plugin market cache plugins id
    ver="${root##*/}"; cache="${root%/*}"
    plugin="${cache##*/}"; cache="${cache%/*}"
    market="${cache##*/}"; cache="${cache%/*}"
    if [ "${cache##*/}" = "cache" ] && [ -n "$ver" ] && [ -n "$plugin" ] && [ -n "$market" ]; then
        plugins="${cache%/*}"
        id="${plugin}@${market}"
        id="${id//[^A-Za-z0-9_-]/-}"
        printf '%s\n' "$plugins/data/$id"; return
    fi
    printf '%s\n' "${CLAUDE_CONFIG_DIR:-$HOME/.claude}/governance"
}

# governance_session_key HOOK_INPUT: the session the hook call belongs to. Claude Code
# sends it as "session_id" in the hook's stdin JSON; the environment fallbacks cover a
# payload without it.
governance_session_key() {
    local re='"session_id"[[:space:]]*:[[:space:]]*"([^"]+)"'
    if [[ "$1" =~ $re ]]; then
        printf '%s\n' "${BASH_REMATCH[1]}"
    else
        printf '%s\n' "${CLAUDE_CODE_SESSION_ID:-${CLAUDE_PID:-$PPID}}"
    fi
}

# governance_note_once KIND MESSAGE: an informational degradation note. It goes to
# stderr and to LOG_DIR/hook-wrapper.log once per session per KIND (every call when
# GOVERNANCE_DEBUG is set), so a user without Qdrant is told once, not on every tool
# call. Callers set NOTE_PREFIX, LOG_DIR and GOVERNANCE_SESSION_KEY first.
governance_note_once() {
    local kind="$1" msg="$2" ts session stamp
    ts="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    session="${GOVERNANCE_SESSION_KEY:-${CLAUDE_CODE_SESSION_ID:-${CLAUDE_PID:-$PPID}}}"
    stamp="$LOG_DIR/.note-$kind"
    if [ -z "${GOVERNANCE_DEBUG:-}" ] && [ -r "$stamp" ] \
       && [ "$(cat "$stamp" 2>/dev/null)" = "$session" ]; then
        return 0
    fi
    printf '%s %s: %s\n' "$ts" "$NOTE_PREFIX" "$msg" >&2
    if mkdir -p "$LOG_DIR" 2>/dev/null; then
        printf '%s %s: %s\n' "$ts" "$NOTE_PREFIX" "$msg" >> "$LOG_DIR/hook-wrapper.log" 2>/dev/null
        printf '%s' "$session" > "$stamp" 2>/dev/null
    fi
    return 0
}

# GOVERNANCE_PY_PROBE: what an interpreter must pass to run the governance library. After
# 0.4.1 the library needs only the standard library (PyYAML is used when present, else
# governance/lib/yamlcompat.py parses the policy files), so any Python 3.9+ with sqlite3
# will do. Up to 0.4.1 the probe was `import yaml`, and on a machine without PyYAML no
# hook evaluated anything and no audit row was written.
GOVERNANCE_PY_PROBE='import sys, sqlite3, hashlib, json; sys.exit(0 if sys.version_info >= (3, 9) else 1)'

# governance_pick_python CANDIDATE...: print the first candidate that is executable and
# passes GOVERNANCE_PY_PROBE, and return 0. Return 1 when none can. Empty candidates are
# skipped. One short probe per call; the first candidate that works ends the search.
# Root-owned policy mode (GOVERNANCE_POLICY_DIR set, even empty): the environment picks
# neither the code, the interpreter nor the secrets helper. Each is used only when root
# owns it, checked by hooks/lib/trust_check.py under the system /usr/bin/python3 -I.
governance_policy_mode() {
    [ "${GOVERNANCE_POLICY_DIR+set}" = set ]
}

# $1 plugin root, $2 interpreter|file, $3 path. Exit 0 when trusted; else prints why.
governance_trust_check() {
    if [ ! -x /usr/bin/python3 ]; then
        printf '%s refused (no /usr/bin/python3 to check it)\n' "$3"
        return 1
    fi
    /usr/bin/python3 -I "$1/hooks/lib/trust_check.py" "$2" "$3" 2>/dev/null
}

# $1 plugin root, $2 the governance venv python. Prints the interpreter a hook may run
# under in policy mode: the venv only when root owns it (and it passes GOVERNANCE_PY_PROBE,
# checked with -I), else /usr/bin/python3. A refused venv is noted once per session.
governance_policy_python() {
    local why=""
    if [ -x "$2" ]; then
        if why="$(governance_trust_check "$1" interpreter "$2")"; then
            if "$2" -I -c "$GOVERNANCE_PY_PROBE" >/dev/null 2>&1; then
                printf '%s\n' "$2"
                return 0
            fi
        else
            governance_note_once venv-refused "governance venv not used: ${why:-$2 refused} (shown once per session)"
        fi
    fi
    if [ -x /usr/bin/python3 ] && /usr/bin/python3 -I -c "$GOVERNANCE_PY_PROBE" >/dev/null 2>&1; then
        printf '%s\n' /usr/bin/python3
        return 0
    fi
    return 1
}

# Policy mode only: 0 when the secrets helper $2 may be sourced (root owns it); else notes
# why once per session. Outside policy mode always 0 (today's behaviour).
governance_helper_ok() {
    governance_policy_mode || return 0
    local why=""
    if why="$(governance_trust_check "$1" file "$2")"; then
        return 0
    fi
    governance_note_once helper-refused "secrets helper not used: ${why:-$2 refused} (shown once per session)"
    return 1
}

governance_pick_python() {
    local c
    for c in "$@"; do
        [ -n "$c" ] && [ -x "$c" ] || continue
        if "$c" -c "$GOVERNANCE_PY_PROBE" >/dev/null 2>&1; then
            printf '%s\n' "$c"
            return 0
        fi
    done
    return 1
}
