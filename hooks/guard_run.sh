#!/bin/bash
# Launcher for the guards hooks/hooks.json arms on install:
#   destructive_action_guard, secret_output_guard, credential_write_guard, self_kill_guard.
#
# Usage (hooks/hooks.json):  /bin/bash -p guard_run.sh <guard name>
#
# Each guard can be switched off on its own in a config file, not an environment variable
# (guards/plugin_guard.py reads it; docs/CONFIGURATION.md, "Guards armed on install").
#
# Like approval_gate_run.sh, it takes nothing that picks code from the environment:
#   - the interpreter comes from the fixed list below, never from GOVERNANCE_PYTHON or PATH;
#   - it runs with -I, so PYTHONPATH / PYTHONSTARTUP / the user site are ignored;
#   - the guards are found beside this script, never through CLAUDE_PLUGIN_ROOT;
#   - `bash -p` (in the registered command) ignores BASH_ENV and exported functions in
#     THIS shell. The shell Claude Code starts to read the hook command comes first and
#     is not ours to harden (docs/CONFIGURATION.md, "Limits of the armed guards");
#   - the loader and macOS toolchain selectors are dropped before anything runs: the
#     /usr/bin/python3 stub runs `$DEVELOPER_DIR/usr/bin/xcrun`, so a DEVELOPER_DIR set in a
#     project's settings `env` block would otherwise pick the code.
# The four guards need the standard library only, so any Python 3.9+ will do.
#
# NEVER BLOCKS BY ITSELF. A guard that cannot run (no Python 3.9+, a missing file, an
# unknown name) passes the call with a note on stderr: these guards are protection added
# on top of Claude Code's own permission prompts, and a broken launcher must not turn into
# a tool outage. The guards' own failure postures are in guards/README.md.

unset DEVELOPER_DIR SDKROOT TOOLCHAINS LD_PRELOAD LD_AUDIT LD_LIBRARY_PATH GCONV_PATH

NAME="${1:-}"

_pass() {
    printf 'governance guard_run: %s (passing)\n' "$1" >&2
    exit 0
}

case "$NAME" in
    destructive_action_guard|secret_output_guard|credential_write_guard|self_kill_guard) ;;
    *) _pass "unknown guard name '$NAME'" ;;
esac

_self="${BASH_SOURCE[0]}"
case "$_self" in */*) _dir="${_self%/*}" ;; *) _dir=. ;; esac
ROOT="$(CDPATH='' cd -P -- "$_dir/.." 2>/dev/null && pwd -P)" || _pass "cannot resolve the plugin directory"
LAUNCHER="$ROOT/guards/plugin_guard.py"
[ -f "$LAUNCHER" ] || _pass "guards/plugin_guard.py is missing"

PY=""
for c in /usr/bin/python3 /bin/python3 /usr/local/bin/python3 /opt/homebrew/bin/python3; do
    [ -x "$c" ] || continue
    # Without the developer tools, macOS's /usr/bin/python3 is a stub that opens an
    # "install the command line developer tools" dialog each time it runs. xcode-select -p
    # only reports whether they are installed; it opens nothing.
    if [ "$c" = /usr/bin/python3 ] && [ -x /usr/bin/xcode-select ] \
            && ! /usr/bin/xcode-select -p >/dev/null 2>&1; then
        continue
    fi
    # The probe proves the candidate is a working Python 3.9+, not a stub (the macOS
    # /usr/bin/python3 shim without the developer tools) and not an arbitrary binary.
    if [ "$("$c" -I -c 'import sys; print("gov-py-ok" if sys.version_info >= (3, 9) else "old")' 2>/dev/null)" = "gov-py-ok" ]; then
        PY="$c"
        break
    fi
done
[ -n "$PY" ] || _pass "no Python 3.9+ at /usr/bin/python3, /bin/python3, /usr/local/bin/python3 or /opt/homebrew/bin/python3; $NAME did not run"

# -X utf8: hook input is UTF-8 JSON whatever the locale. Under LC_ALL=C or an ISO-8859 locale
# a non-ASCII character would otherwise fail to decode (the guard would pass the call) or be
# re-encoded wrongly in a rewritten command.
exec "$PY" -I -X utf8 "$LAUNCHER" "$NAME"
