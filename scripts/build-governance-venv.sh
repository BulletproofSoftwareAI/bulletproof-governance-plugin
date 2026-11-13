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
# KNOWN TRADE-OFF, accepted deliberately. /usr/bin/python3 is 3.9.6, and the
# newest qdrant-client supporting 3.9 is 1.16.1 against a 1.19.0 server. The
# client logs a compatibility UserWarning and every operation above still
# succeeded. The gap widens with each Qdrant upgrade, so this pin is a thing to
# re-verify after a server bump, not a thing to forget. urllib3 is held below 2
# because system Python links LibreSSL 2.8.3 and urllib3 v2 warns on every
# single invocation.
#
# Run:    sudo bash build-governance-venv.sh
# Revert: sudo bash build-governance-venv.sh --revert
set -euo pipefail

HOME_DIR="/Users/alice"
VENV="/usr/local/governance-venv"
SYS_PY="/usr/bin/python3"
# The pinned, hashed package set, shipped beside this script.
REQS="$(cd "$(dirname "$0")" && pwd)/governance-venv-requirements.txt"
HOOKS="$HOME_DIR/Code/plugins/governance-plugin/hooks"
WRAPPERS=("$HOOKS/pre_tool_security_wrapper.sh" "$HOOKS/pre_tool_check_wrapper.sh")
# Matched on the trailing path rather than on the literal `$HOME/...` text, so
# the substitution does not depend on quoting/expansion subtleties.
OLD_VENV_RE='^VENV_PY=.*memory/venv/bin/python3"$'
NEW_VENV_LINE="VENV_PY=\"$VENV/bin/python3\""

if [ "${1:-}" = "--revert" ]; then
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

[ -x "$SYS_PY" ] || { echo "no system interpreter at $SYS_PY" >&2; exit 1; }
[ -f "$REQS" ] || { echo "missing requirements file: $REQS" >&2; exit 1; }

# 1. Build the venv from the root-owned, SIP-protected system interpreter.
#    Deleting and rebuilding rather than reusing: a half-populated venv from an
#    interrupted run is worse than no venv, because the wrappers would find it
#    executable and use it.
rm -rf "$VENV"
"$SYS_PY" -m venv "$VENV"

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

echo "=== VERIFY: dependency set imports on the system interpreter ==="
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
