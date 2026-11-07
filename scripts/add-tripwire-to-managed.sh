#!/bin/bash
# Install the disableAllHooks tripwire into root-owned MANAGED settings.
#
# Why (verified 2026-10-04): after move-hooks-to-managed.sh, the operator's own hooks
# survive a project `disableAllHooks: true`, but PLUGIN hooks (governance
# approval gate, qa-review, hookify, conductor audit) are still switched off by
# it (stream-json test: plugin SessionStart marker 1 -> 0, hook events 24 -> 12).
# The tripwire runs from managed settings, detects that state (plus a project
# disabling an enforcing plugin, or --setting-sources without "user") and
# denies every non-read-only tool call while it holds.
#
# The tripwire is copied to /usr/local/governance-lib (root-owned) only if its
# sha256 matches the value pinned below, so the user-writable repo copy cannot
# be swapped between review and install.
#
# Run:     sudo /usr/local/governance-lib/add-tripwire-to-managed.sh
# Status:  /bin/bash add-tripwire-to-managed.sh --status      (no sudo)
# Revert:  sudo /usr/local/governance-lib/add-tripwire-to-managed.sh --revert
set -euo pipefail
cd /
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
export HOME=/var/root
unset PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONUSERBASE PYTHONINSPECT 2>/dev/null || true
PY="/usr/bin/python3 -I"

OWNER_UID=501
SRC=/Users/alice/Code/plugins/governance-plugin/scripts/disable_all_hooks_tripwire.py
SRC_SHA256=d2c6308b11c86a562a6c757cfd6322adb03bcad0a02407399f20a37b9e71a758
LIB=/usr/local/governance-lib
DEST="$LIB/disable_all_hooks_tripwire.py"
MANAGED="/Library/Application Support/ClaudeCode/managed-settings.json"
BK="$LIB/backups"
BACKUP="$BK/managed-settings.json.pre-tripwire"
CMD="[ \"\$(/usr/bin/id -u)\" = \"$OWNER_UID\" ] || exit 0; /usr/bin/python3 -I $DEST"

status() {
    echo "=== tripwire ==="
    if [ -f "$DEST" ]; then /bin/ls -l "$DEST"; /usr/bin/shasum -a 256 "$DEST"; else echo "absent"; fi
    echo "=== managed entries ==="
    $PY -c 'import json,sys;d=json.load(open(sys.argv[1]))["hooks"];print({e:sum(1 for b in d.get(e,[]) for h in b.get("hooks",[]) if sys.argv[2] in h.get("command","")) for e in ("PreToolUse","SessionStart")})' "$MANAGED" "$DEST"
}

if [ "${1:-}" = "--status" ]; then status; exit 0; fi
[ "$(/usr/bin/id -u)" = "0" ] || { echo "Run with sudo (or use --status, which needs no sudo)." >&2; exit 1; }
[ -f "$MANAGED" ] || { echo "Refusing: $MANAGED is absent; run move-hooks-to-managed.sh first." >&2; exit 1; }
[ -L "$MANAGED" ] && { echo "Refusing: $MANAGED is a symlink." >&2; exit 1; }

if [ "${1:-}" = "--revert" ]; then
    [ -f "$BACKUP" ] || { echo "No backup at $BACKUP; nothing to revert." >&2; exit 1; }
    /bin/cp "$BACKUP" "$MANAGED.tmp"; $PY -c 'import json,sys;json.load(open(sys.argv[1]))' "$MANAGED.tmp"
    /usr/sbin/chown root:wheel "$MANAGED.tmp"; /bin/chmod 644 "$MANAGED.tmp"; /bin/mv -f "$MANAGED.tmp" "$MANAGED"
    /bin/rm -f "$DEST"
    echo "REVERTED: managed settings restored; tripwire removed."; status; exit 0
fi

# ---------- install ----------
STAGE=$(/usr/bin/mktemp -d /private/var/tmp/tripwire.XXXXXX); /bin/chmod 700 "$STAGE"
/bin/cp "$SRC" "$STAGE/tripwire.py"
GOT=$(/usr/bin/shasum -a 256 "$STAGE/tripwire.py" | /usr/bin/awk '{print $1}')
[ "$GOT" = "$SRC_SHA256" ] || { echo "Refusing: tripwire sha256 $GOT != pinned $SRC_SHA256" >&2; /bin/rm -rf "$STAGE"; exit 1; }
$PY -m py_compile "$STAGE/tripwire.py"

/bin/mkdir -p "$BK"; /usr/sbin/chown root:wheel "$BK"; /bin/chmod 700 "$BK"
[ -f "$BACKUP" ] || { /bin/cp "$MANAGED" "$BACKUP"; /bin/chmod 600 "$BACKUP"; }

$PY - "$MANAGED" "$STAGE/managed-new.json" "$CMD" <<'PYEOF'
import json, sys
src, out, cmd = sys.argv[1:4]
d = json.load(open(src))
hooks = d["hooks"]
added = 0
for event, matcher in (("PreToolUse", "*"), ("SessionStart", "")):
    blocks = hooks.setdefault(event, [])
    if any(h.get("command") == cmd for b in blocks for h in b.get("hooks", [])):
        continue
    blocks.insert(0, {"matcher": matcher, "hooks": [{"type": "command", "command": cmd, "timeout": 10}]})
    added += 1
json.dump(d, open(out, "w"), indent=2)
print("tripwire entries added:", added)
PYEOF

# Validate: new == old plus only the tripwire entries.
$PY - "$MANAGED" "$STAGE/managed-new.json" "$CMD" <<'PYEOF'
import json, sys
old, new, cmd = json.load(open(sys.argv[1])), json.load(open(sys.argv[2])), sys.argv[3]
stripped = json.loads(json.dumps(new))
for e, bs in stripped["hooks"].items():
    stripped["hooks"][e] = [b for b in bs if not any(h.get("command") == cmd for h in b.get("hooks", []))]
old_clean = json.loads(json.dumps(old))
for e, bs in old_clean["hooks"].items():
    old_clean["hooks"][e] = [b for b in bs if not any(h.get("command") == cmd for h in b.get("hooks", []))]
assert stripped == old_clean, "managed settings changed beyond the tripwire entries"
print("validation: OK (only tripwire entries added)")
PYEOF

/bin/cp "$STAGE/tripwire.py" "$LIB/.tripwire.tmp"; /usr/sbin/chown root:wheel "$LIB/.tripwire.tmp"; /bin/chmod 755 "$LIB/.tripwire.tmp"
/bin/mv -f "$LIB/.tripwire.tmp" "$DEST"
/bin/cp "$STAGE/managed-new.json" "$MANAGED.tmp"; /usr/sbin/chown root:wheel "$MANAGED.tmp"; /bin/chmod 644 "$MANAGED.tmp"
/bin/mv -f "$MANAGED.tmp" "$MANAGED"
/bin/rm -rf "$STAGE"
echo "INSTALLED. New Claude Code sessions pick it up; restart open windows."
status
