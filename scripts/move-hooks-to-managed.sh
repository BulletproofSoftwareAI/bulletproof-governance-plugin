#!/bin/bash
# Move every hook from the operator's user settings (~/.claude/settings.json) into
# root-owned MANAGED settings, so a project-level `disableAllHooks: true`
# can no longer switch the governance hooks off.
#
# Why (verified 2026-10-04): a project .claude/settings.json or
# settings.local.json with "disableAllHooks": true disabled the user-level
# governance hooks (`git add -A` went through). Claude Code docs
# (hooks-guide.md): "Hooks configured in managed settings still run unless
# `disableAllHooks` is also set there."
#
# Managed settings apply to EVERY macOS user, so each moved command is
# prefixed with a uid guard: it runs only for alice (uid 501) and exits 0
# for anyone else (another account, which cannot read /Users/alice).
#
# allowManagedHooksOnly is deliberately NOT set: it would also stop plugin
# hooks (governance-plugin, conductor, context-guard, memory) from running.
#
# Run:     sudo /bin/bash move-hooks-to-managed.sh
# Status:  /bin/bash move-hooks-to-managed.sh --status      (no sudo)
# Revert:  sudo /bin/bash move-hooks-to-managed.sh --revert
set -euo pipefail
cd /
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
export HOME=/var/root
unset PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONUSERBASE PYTHONINSPECT 2>/dev/null || true
PY="/usr/bin/python3 -I"

OWNER_UID=501
SETTINGS=/Users/alice/.claude/settings.json
MDIR="/Library/Application Support/ClaudeCode"
MANAGED="$MDIR/managed-settings.json"
BK=/usr/local/governance-lib/backups
BACKUP="$BK/settings.json.pre-managed-hooks"

status() {
    echo "=== managed settings ==="
    if [ -f "$MANAGED" ]; then
        /bin/ls -l "$MANAGED"
        $PY -c 'import json,sys;d=json.load(open(sys.argv[1]));h=d.get("hooks",{});print("managed hook commands:",sum(len(b.get("hooks",[])) for v in h.values() for b in v));print("disableAllHooks in managed:",d.get("disableAllHooks"))' "$MANAGED"
    else
        echo "absent"
    fi
    echo "=== user settings ==="
    /bin/ls -l "$SETTINGS"
    $PY -c 'import json,sys;d=json.load(open(sys.argv[1]));h=d.get("hooks",{});print("user hook commands:",sum(len(b.get("hooks",[])) for v in h.values() for b in v))' "$SETTINGS"
    echo "=== backup ==="
    /bin/ls -l "$BACKUP" 2>/dev/null || echo "none"
}

if [ "${1:-}" = "--status" ]; then status; exit 0; fi

if [ "$(/usr/bin/id -u)" != "0" ]; then
    echo "Run with sudo (or use --status, which needs no sudo)." >&2
    exit 1
fi

if [ "${1:-}" = "--revert" ]; then
    [ -f "$BACKUP" ] || { echo "No backup at $BACKUP; nothing to revert." >&2; exit 1; }
    TMP=$(/usr/bin/mktemp "$BK/settings.revert.XXXXXX")
    /bin/cp "$BACKUP" "$TMP"
    $PY -c 'import json,sys;json.load(open(sys.argv[1]))' "$TMP"
    /usr/sbin/chown root:wheel "$TMP"; /bin/chmod 644 "$TMP"
    [ -L "$SETTINGS" ] && { echo "Refusing: $SETTINGS is a symlink." >&2; exit 1; }
    /bin/mv -f "$TMP" "$SETTINGS"
    /bin/rm -f "$MANAGED"
    echo "REVERTED: user settings restored from backup; managed settings removed."
    status
    exit 0
fi

# ---------- install ----------
[ -L "$SETTINGS" ] && { echo "Refusing: $SETTINGS is a symlink." >&2; exit 1; }
[ "$(/usr/bin/stat -f %u "$SETTINGS")" = "0" ] || { echo "Refusing: $SETTINGS is not root-owned." >&2; exit 1; }
if [ -f "$MANAGED" ]; then
    echo "Refusing: $MANAGED already exists. Inspect it first (--status)." >&2
    exit 1
fi

/bin/mkdir -p "$BK"; /usr/sbin/chown root:wheel "$BK"; /bin/chmod 700 "$BK"
[ -f "$BACKUP" ] || { /bin/cp "$SETTINGS" "$BACKUP"; /bin/chmod 600 "$BACKUP"; }

STAGE=$(/usr/bin/mktemp -d /private/var/tmp/managed-hooks.XXXXXX)
/bin/chmod 700 "$STAGE"
/bin/cp "$SETTINGS" "$STAGE/user.json"

# Build both files as root from the root-owned live settings (no agent-built input).
$PY - "$STAGE/user.json" "$STAGE/managed.json" "$STAGE/user-new.json" "$OWNER_UID" <<'PYEOF'
import json, sys
src, managed_out, user_out, uid = sys.argv[1:5]
d = json.load(open(src))
hooks = d.get("hooks")
if not isinstance(hooks, dict) or not hooks:
    sys.exit("no hooks found in user settings; nothing to move")
guard = '[ "$(/usr/bin/id -u)" = "%s" ] || exit 0; ' % uid
n = 0
for event, blocks in hooks.items():
    for b in blocks:
        for h in b.get("hooks", []):
            if h.get("type") == "command" and isinstance(h.get("command"), str):
                if not h["command"].startswith(guard):
                    h["command"] = guard + h["command"]
                n += 1
json.dump({"hooks": hooks}, open(managed_out, "w"), indent=2)
d.pop("hooks")
json.dump(d, open(user_out, "w"), indent=2)
print("moved hook commands:", n)
PYEOF

# Validate: user-new + managed hooks must equal the original exactly (modulo the guard).
$PY - "$STAGE/user.json" "$STAGE/managed.json" "$STAGE/user-new.json" "$OWNER_UID" <<'PYEOF'
import json, sys
orig, man, new, uid = [json.load(open(p)) for p in sys.argv[1:4]] + [sys.argv[4]]
guard = '[ "$(/usr/bin/id -u)" = "%s" ] || exit 0; ' % uid
rest = dict(orig); oh = rest.pop("hooks")
assert new == rest, "non-hook settings changed"
assert set(man) == {"hooks"}, "managed has unexpected keys"
mh = json.loads(json.dumps(man["hooks"]).replace(json.dumps(guard)[1:-1], ""))
assert mh == oh, "hooks changed beyond the uid guard"
print("validation: OK (only the hooks block moved; only the uid guard added)")
PYEOF

/bin/mkdir -p "$MDIR"; /usr/sbin/chown root:wheel "$MDIR"; /bin/chmod 755 "$MDIR"
/bin/cp "$STAGE/managed.json" "$MDIR/.managed.tmp"
/usr/sbin/chown root:wheel "$MDIR/.managed.tmp"; /bin/chmod 644 "$MDIR/.managed.tmp"
/bin/mv -f "$MDIR/.managed.tmp" "$MANAGED"

/bin/cp "$STAGE/user-new.json" "$BK/.user-new.tmp"
/usr/sbin/chown root:wheel "$BK/.user-new.tmp"; /bin/chmod 644 "$BK/.user-new.tmp"
/bin/mv -f "$BK/.user-new.tmp" "$SETTINGS"

/bin/rm -rf "$STAGE"
echo "INSTALLED. Restart every open Claude Code window so it reads managed settings."
echo "Revert any time with: sudo /bin/bash $0 --revert"
status
