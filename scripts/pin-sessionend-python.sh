#!/bin/bash
# Pin the two bare `python3` invocations in ~/.claude/settings.json SessionEnd
# hooks to /usr/bin/python3.
#
# WHY. `python3` resolves through PATH to /opt/homebrew/bin/python3, which is
# alice:admin and writable — the same PATH-resolution class as the bare `jq`
# closed in f4f4fb4. /usr/bin/python3 is root-owned and SIP-restricted.
#
# HONEST SCOPE. Both target scripts (~/.claude/scripts/working-snapshot.py and
# trajectory-mine.py) are themselves alice:staff and writable, as is their
# directory. This closes the interpreter-hijack path, not the script-edit path.
# It raises the bar; it does not close the door. These are SessionEnd hooks, not
# enforcement gates.
#
# *** WHAT THIS DELIBERATELY DOES NOT TOUCH ***
# settings.json line ~438 also contains a bare `python3`, running
# capture-session.py. That one is CORRECT as written: it executes after
#   cd ~/.claude/scripts/memory && source venv/bin/activate
# so the bare name resolves to the ACTIVATED VENV's interpreter, which carries
# the qdrant dependencies. Pinning it to /usr/bin/python3 would break session
# capture outright. This script replaces two EXACT strings rather than matching
# a pattern, precisely so that invocation cannot be caught by accident.
#
# Both targets verified to compile and run under /usr/bin/python3 (3.9.6);
# each imports only the standard library.
#
# Run: sudo bash pin-sessionend-python.sh
set -uo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "must run as root: sudo bash $0" >&2
    exit 1
fi

SETTINGS="/Users/alice/.claude/settings.json"
STAMP="$(date +%Y%m%dT%H%M%SZ)"

[ -f "$SETTINGS" ] || { echo "no settings.json at $SETTINGS" >&2; exit 1; }

cp -p "$SETTINGS" "$SETTINGS.bak-pypin-$STAMP" || exit 1
echo "  backup: $SETTINGS.bak-pypin-$STAMP"

python3 - "$SETTINGS" <<'PY'
import json, sys

p = sys.argv[1]
raw = open(p, encoding="utf-8").read()

# Exact, fully-qualified call sites only. Anything not listed here is left alone.
PAIRS = [
    ('python3 \\"$HOME/.claude/scripts/working-snapshot.py\\"',
     '/usr/bin/python3 \\"$HOME/.claude/scripts/working-snapshot.py\\"'),
    ('python3 \\"$HOME/.claude/scripts/trajectory-mine.py\\"',
     '/usr/bin/python3 \\"$HOME/.claude/scripts/trajectory-mine.py\\"'),
]

total = 0
for old, new in PAIRS:
    n = raw.count(old)
    if n == 0:
        print(f"  SKIP (already pinned or absent): {old[:46]}...")
        continue
    if n != 1:
        sys.exit(f"  ABORT: expected exactly 1 occurrence, found {n}: {old[:46]}")
    raw = raw.replace(old, new, 1)
    total += 1
    print(f"  pinned: {old[:46]}...")

json.loads(raw)                      # refuse to write invalid JSON
open(p, "w", encoding="utf-8").write(raw)
print(f"  {total} invocation(s) pinned; settings.json parses")
PY

if [ $? -ne 0 ]; then
    cp -p "$SETTINGS.bak-pypin-$STAMP" "$SETTINGS"
    echo "  FAILED — settings.json restored from backup" >&2
    exit 1
fi

echo
echo "  capture-session.py venv interpreter left untouched:"
grep -c 'source venv/bin/activate && python3 capture-session.py' "$SETTINGS" \
    | sed 's/^/    occurrences still bare (must be 1): /'
echo "  remaining bare python3 (expected 1, the venv one):"
grep -c '[^/]python3 ' "$SETTINGS" | sed 's/^/    /'
echo
echo "APPLIED."
