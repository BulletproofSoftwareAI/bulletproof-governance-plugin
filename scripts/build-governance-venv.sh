#!/bin/bash
# Give the two PreToolUse hook wrappers a root-owned interpreter.
#
# WHY. Source ownership stops the agent editing a gate; interpreter pinning stops
# it replacing the interpreter named in settings.json. But both hook wrappers then
# hand execution to a THIRD interpreter that neither measure covers:
#
#     VENV_PY="$HOME/.claude/scripts/memory/venv/bin/python3"
#
# That venv is user-owned, so a sitecustomize.py dropped into its
# site-packages executes INSIDE the gate, before a line of hook code runs.
# Root-owning the venv in place does not help — its base interpreter per
# pyvenv.cfg is /opt/homebrew/opt/python@3.14/bin, and /opt/homebrew is
# alice:admin. The fix has to be a venv built FROM a root-owned base.
#
# It also closes a second hole in the same line of code, found while reading
# the wrappers: the fallback when the venv is missing is bare `VENV_PY="python3"`,
# which resolves through PATH straight back to Homebrew. Making the venv python
# non-executable was enough to select that path. Both wrappers now fall back to
# /usr/bin/python3.
#
# VIABILITY WAS MEASURED BEFORE THIS SCRIPT WAS WRITTEN, not assumed — that is
# the lesson from the completion-gate break, where a pinned 3.9 interpreter met
# a PEP 604 annotation and the gate stopped enforcing with zero stdout:
#   - AST scan of the whole plugin under 3.9: 0 files rejected, 0 unguarded
#     PEP 604 unions.
#   - Both hooks run on 3.9.6 with a benign payload: exit=0, stdout={}, no
#     tracebacks.
#   - Live read path: available=True, 80 collections, get_collection + scroll OK.
#   - Live WRITE path: forensic_events 0 -> 1 points, verified by re-reading the
#     count — not by trusting the returned point id, which is exactly what
#     looked healthy for months while storing nothing.
#
# KNOWN TRADE-OFF, accepted deliberately for the default base. /usr/bin/python3 is
# 3.9.6, and the newest qdrant-client supporting 3.9 is 1.16.1 against a 1.19.0 server.
# The client logs a compatibility UserWarning and every operation above still
# succeeded. The gap widens with each Qdrant upgrade, so this pin is a thing to
# re-verify after a server bump, not a thing to forget. urllib3 is held below 2
# because system Python links LibreSSL 2.8.3 and urllib3 v2 warns on every
# single invocation.
#
# THE 3.12 OPTION closes that gap: `--base` builds the venv from another interpreter,
# for example a standalone CPython 3.12 build (python-build-standalone, the builds
# `uv python install` uses) unpacked into a root-owned prefix that nothing else puts on
# PATH, such as /usr/local/governance-python/3.12. It links OpenSSL 3, so the urllib3
# hold does not apply, and it takes current qdrant-client. Not Homebrew and not the
# python.org installer: the first is a user-owned prefix, the second writes
# /usr/local/bin/python3* links that change what `python3` means for every script, and
# leaves its framework admin-group-writable.
#
# THE BASE IS VALIDATED BEFORE IT IS RUN. A base that the agent can write to, or that
# sits under a directory it can write to, defeats the whole point: a sitecustomize.py
# planted beside that interpreter runs inside the gate, exactly the hole this script
# closes. So the base must be an absolute path; it and every directory from / down to
# it, for the path as given and for its resolved (realpath) form, must be owned by
# uid 0 and not group- or other-writable; the resolved file must be an executable
# regular file. Anything else is refused, non-zero, before the interpreter is executed.
# Its major.minor then picks the pinned package set:
#   3.9   governance-venv-requirements.txt        (the default base)
#   3.12  governance-venv-requirements-py312.txt
# and any other version is refused. `--check-base` runs only those two steps.
#
# Run:    sudo bash build-governance-venv.sh [--base /abs/path/to/python3.X]
# Check:  bash build-governance-venv.sh --check-base /abs/path/to/python3.X
#         (no sudo; validates the base and names its requirements file, changes nothing)
# Revert: sudo bash build-governance-venv.sh --revert
set -euo pipefail

HOME_DIR="/Users/alice"
VENV="/usr/local/governance-venv"
SYS_PY="/usr/bin/python3"
# The pinned, hashed package sets ship beside this script; select_requirements picks one.
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
HOOKS="$HOME_DIR/Code/plugins/governance-plugin/hooks"
WRAPPERS=("$HOOKS/pre_tool_security_wrapper.sh" "$HOOKS/pre_tool_check_wrapper.sh")
# Matched on the trailing path rather than on the literal `$HOME/...` text, so
# the substitution does not depend on quoting/expansion subtleties.
OLD_VENV_RE='^VENV_PY=.*memory/venv/bin/python3"$'
NEW_VENV_LINE="VENV_PY=\"$VENV/bin/python3\""

usage() {
    echo "usage: $0 [--base /abs/path/to/python3.X] | --check-base /abs/path/to/python3.X | --revert" >&2
    exit 2
}

MODE=build
BASE="$SYS_PY"
case "${1:-}" in
    "") ;;
    --revert) [ $# -eq 1 ] || usage; MODE=revert ;;
    --base) [ $# -eq 2 ] || usage; BASE="$2" ;;
    --check-base) [ $# -eq 2 ] || usage; BASE="$2"; MODE=check ;;
    *) usage ;;
esac

refuse() {
    echo "refusing base interpreter '$BASE': $1" >&2
    exit 1
}

# One node of a chain: it must exist, be owned by uid 0 and be neither group- nor
# other-writable. find -L follows a symlink to what it names; the symlink itself sits
# in its parent directory, which the walk checks on the step before.
check_node() {
    [ -e "$1" ] || refuse "$1 does not exist"
    [ -n "$(find -L "$1" -maxdepth 0 -user 0 2>/dev/null)" ] \
        || refuse "$1 is not owned by root (uid 0)"
    [ -z "$(find -L "$1" -maxdepth 0 \( -perm -0020 -o -perm -0002 \) 2>/dev/null)" ] \
        || refuse "$1 is group- or other-writable"
}

# Every directory from / down to $1, and $1 itself.
check_chain() {
    local cur="" part
    local -a parts
    IFS='/' read -r -a parts <<< "${1#/}"
    check_node /
    for part in "${parts[@]}"; do
        [ -n "$part" ] || continue
        cur="$cur/$part"
        check_node "$cur"
    done
}

# Refuses (exit 1) unless $BASE is a root-owned executable; otherwise sets BASE_REAL.
# Nothing runs $BASE before this passes.
validate_base() {
    case "$BASE" in
        /*) ;;
        *) refuse "not an absolute path" ;;
    esac
    case "$BASE" in
        *$'\n'*|*/./*|*/../*|*/.|*/..) refuse "path has a newline or a . or .. component" ;;
    esac
    check_chain "$BASE"
    BASE_REAL="$(realpath "$BASE")" || refuse "cannot resolve the path"
    [ -f "$BASE_REAL" ] && [ ! -L "$BASE_REAL" ] && [ -x "$BASE_REAL" ] \
        || refuse "$BASE_REAL is not an executable regular file"
    check_chain "$BASE_REAL"
}

# Refuses (exit 1) unless the validated base is a supported version; otherwise sets
# BASE_VERSION and REQS, the pinned package set for that version.
select_requirements() {
    BASE_VERSION="$("$BASE" -I -c 'import sys; print("%d.%d" % sys.version_info[:2])')" \
        || refuse "it did not report its version"
    case "$BASE_VERSION" in
        3.9) REQS="$SCRIPT_DIR/governance-venv-requirements.txt" ;;
        3.12) REQS="$SCRIPT_DIR/governance-venv-requirements-py312.txt" ;;
        *) refuse "Python $BASE_VERSION has no pinned package set (supported: 3.9, 3.12)" ;;
    esac
    [ -f "$REQS" ] || { echo "missing requirements file: $REQS" >&2; exit 1; }
}

if [ "$MODE" = revert ]; then
    for w in "${WRAPPERS[@]}"; do
        if [ -f "$w.bak-venvpin" ]; then
            cp "$w.bak-venvpin" "$w"
            chown root:wheel "$w"
            chmod 644 "$w"
        fi
    done
    rm -rf "$VENV"
    echo "REVERTED — wrappers restored from .bak-venvpin, $VENV removed."
    echo "Hooks are back on the memory venv. Residual #1 is open again."
    exit 0
fi

validate_base
select_requirements

if [ "$MODE" = check ]; then
    echo "base:         $BASE"
    echo "resolved:     $BASE_REAL"
    echo "version:      $BASE_VERSION"
    echo "requirements: $REQS"
    echo "OK: root-owned base interpreter accepted (nothing changed)"
    exit 0
fi

# 1. Build the venv from the validated, root-owned base interpreter (by default the
#    SIP-protected system interpreter).
#    Deleting and rebuilding rather than reusing: a half-populated venv from an
#    interrupted run is worse than no venv, because the wrappers would find it
#    executable and use it.
rm -rf "$VENV"
"$BASE" -m venv "$VENV"

# 2. The hook path's real dependency set. yaml reaches policy_engine/manifest;
#    qdrant_client + httpx reach threat_detection and the audit bus; numpy is
#    only pulled by memory_integrity's lazy import, included so that arming
#    that hook later degrades loudly rather than silently.
#    Every version (pip's own upgrade included) is pinned with its sha256 in
#    $REQS: this venv is root-owned hook code, so it gets the reviewed artifacts
#    or the build fails, never whatever the index serves that day.
"$VENV/bin/python" -m pip install --quiet --require-hashes -r "$REQS"

# 3. Take it out of the agent's reach. The PARENT matters as much as the files:
#    unlinking a root-owned file needs write on the directory, not the file.
chown -R root:wheel "$VENV"
chmod -R go-w "$VENV"

# 4. Repoint both wrappers, backing up first. Two substitutions each: the venv
#    itself, and the bare-`python3` fallback that was its own PATH hole.
for w in "${WRAPPERS[@]}"; do
    [ -f "$w" ] || { echo "missing wrapper: $w" >&2; exit 1; }
    [ -f "$w.bak-venvpin" ] || cp "$w" "$w.bak-venvpin"
    /usr/bin/sed -i '' \
        -e "s|${OLD_VENV_RE}|${NEW_VENV_LINE}|" \
        -e 's|^\([[:space:]]*\)VENV_PY="python3"$|\1VENV_PY="/usr/bin/python3"|' \
        "$w"
    # Refuse to leave a half-patched wrapper behind.
    grep -q "$VENV/bin/python3" "$w" || { echo "patch failed: $w" >&2; exit 1; }
    ! grep -qE '^[[:space:]]*VENV_PY="python3"$' "$w" || { echo "fallback still unpinned: $w" >&2; exit 1; }
    chown root:wheel "$w" "$w.bak-venvpin"
    chmod 644 "$w" "$w.bak-venvpin"
done

echo "=== VERIFY: venv interpreter and ownership ==="
"$VENV/bin/python" -V
ls -ld "$VENV" "$VENV/bin/python3"
echo "agent can write into site-packages: \
$(sudo -u alice test -w "$VENV/lib" && echo 'YES — FAILED' || echo 'no')"

echo "=== VERIFY: no interpreter reference left unpinned in the wrappers ==="
grep -nE 'VENV_PY=' "${WRAPPERS[@]}"

echo "=== VERIFY: dependency set imports on the base interpreter ==="
"$VENV/bin/python" -c \
    "import qdrant_client, httpx, yaml, numpy, urllib3, sys; \
print('imports OK on', sys.version.split()[0], '| urllib3', urllib3.__version__)"

echo "=== VERIFY: both hooks answer a benign payload ==="
for h in pre_tool_security pre_tool_check; do
    out=$(printf '%s' \
      '{"session_id":"venvpin","tool_name":"Bash","tool_input":{"command":"echo probe"},"cwd":"/Users/alice"}' \
      | "$VENV/bin/python" "$HOOKS/$h.py" 2>/dev/null) || true
    printf '  %-20s stdout=%s\n' "$h" "${out:-<EMPTY — INVESTIGATE>}"
done

echo
echo "Revert with: sudo bash $0 --revert"
