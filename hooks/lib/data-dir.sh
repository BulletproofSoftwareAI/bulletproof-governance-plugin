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

# governance_pick_python CANDIDATE...: print the first candidate that is executable and
# can `import yaml` (the governance library needs PyYAML), and return 0. Return 1 when
# none can. Empty candidates are skipped. One short probe per call; the first candidate
# that works ends the search.
governance_pick_python() {
    local c
    for c in "$@"; do
        [ -n "$c" ] && [ -x "$c" ] || continue
        if "$c" -c 'import yaml' >/dev/null 2>&1; then
            printf '%s\n' "$c"
            return 0
        fi
    done
    return 1
}
