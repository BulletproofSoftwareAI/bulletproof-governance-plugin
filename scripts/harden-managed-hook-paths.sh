#!/bin/sh
# ============================================================================
# SUPERSEDED 2026-10-04 by harden-hook-env.sh -- DO NOT RUN. It refuses below.
# It was never installed. Two flaws found before install:
#   - it kept the managed prefix `[ "$(/usr/bin/id -u)" = "501" ] || exit 0;`,
#     which `BASH_FUNC_[%%` in a project settings `env` block hijacks (every
#     hook skipped);
#   - its launcher verified-run.sh was #!/bin/bash, so it sourced an
#     attacker-chosen $BASH_ENV before checking anything.
# harden-hook-env.sh wraps every managed command in `env -i`, uses the
# python -I launcher verified_run.py, and pins SHELLOPTS/PS4/BASH_ENV/PYTHON*.
# ============================================================================
echo "harden-managed-hook-paths.sh is SUPERSEDED and will not run. Use instead:" >&2
echo "  /bin/sh /Users/alice/Code/plugins/governance-plugin/scripts/harden-hook-env.sh --status" >&2
echo "  sudo /bin/sh /Users/alice/Code/plugins/governance-plugin/scripts/harden-hook-env.sh" >&2
exit 1
# --- original header (kept for history) ---
# Route every governance hook in MANAGED settings through the
# root-owned launcher /usr/local/governance-lib/verified-run.sh, and move the
# two enforcement gates that still lived in user-writable ~/.claude/scripts
# (memory-first-gate.sh, block_manual_memory_writes.sh) into the root-owned
# governance directory.
#
# Why (found 2026-10-04): ~/.claude/scripts/governance is root-owned but its
# parent ~/.claude/scripts is user-owned, so a session could rename the
# real directory aside and plant a look-alike whose guards `exit 0`. The two
# gates above could simply be edited in place. verified-run.sh refuses (exit 2,
# blocking) unless the script and every directory up to the governance root
# are root-owned, non-symlink and not group/world-writable.
#
# Run:     sudo /usr/local/governance-lib/harden-managed-hook-paths.sh
# Status:  /bin/bash harden-managed-hook-paths.sh --status   (no sudo)
# Revert:  sudo /usr/local/governance-lib/harden-managed-hook-paths.sh --revert
set -euo pipefail
cd /
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
export HOME=/var/root
unset PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONUSERBASE PYTHONINSPECT 2>/dev/null || true
PY="/usr/bin/python3 -I"

U=/Users/alice
SRCDIR="$U/Code/plugins/governance-plugin/scripts"
USCRIPTS="$U/.claude/scripts"
GOV="$USCRIPTS/governance"
LIB=/usr/local/governance-lib
RUNNER="$LIB/verified-run.sh"
MANAGED="/Library/Application Support/ClaudeCode/managed-settings.json"
BK="$LIB/backups"
BACKUP="$BK/managed-settings.json.pre-verified-run"

# source path -> sha256 (reviewed 2026-10-04)
PINS="$SRCDIR/verified-run.sh fcc29468cf80d1d2a96658e0d2adf9dcf7825234c1c3862154950851dfffcc36
$USCRIPTS/memory-first-gate.sh cd6b4eaa69209e0e1c3d16328f861d6a90f01811b43ac2159a4fc906687be72d
$USCRIPTS/block_manual_memory_writes.sh bd29f5211d773b862d44446f1c0e682ebfe1ef47494121f1fccbec4e55d42a28"

status() {
    echo "=== launcher ==="; /bin/ls -l "$RUNNER" 2>&1
    echo "=== relocated gates ==="; /bin/ls -l "$GOV/memory-first-gate.sh" "$GOV/block_manual_memory_writes.sh" 2>&1
    echo "=== managed commands ==="
    $PY - "$MANAGED" "$RUNNER" <<'PYEOF'
import json, sys
h = json.load(open(sys.argv[1]))["hooks"]
cmds = [x["command"] for v in h.values() for b in v for x in b.get("hooks", [])]
gov = [c for c in cmds if "/.claude/scripts/governance/" in c]
print("total:", len(cmds), "| reference governance dir:", len(gov),
      "| via launcher:", sum(sys.argv[2] in c for c in gov),
      "| NOT via launcher:", sum(sys.argv[2] not in c for c in gov))
PYEOF
}

if [ "${1:-}" = "--status" ]; then status; exit 0; fi
[ "$(/usr/bin/id -u)" = "0" ] || { echo "Run with sudo (or use --status, which needs no sudo)." >&2; exit 1; }
[ -f "$MANAGED" ] && [ ! -L "$MANAGED" ] || { echo "Refusing: $MANAGED missing or a symlink." >&2; exit 1; }

if [ "${1:-}" = "--revert" ]; then
    [ -f "$BACKUP" ] || { echo "No backup at $BACKUP." >&2; exit 1; }
    /bin/cp "$BACKUP" "$MANAGED.tmp"; $PY -c 'import json,sys;json.load(open(sys.argv[1]))' "$MANAGED.tmp"
    /usr/sbin/chown root:wheel "$MANAGED.tmp"; /bin/chmod 644 "$MANAGED.tmp"; /bin/mv -f "$MANAGED.tmp" "$MANAGED"
    echo "REVERTED: managed settings restored (launcher and relocated gates left in place, unused)."; status; exit 0
fi

# ---------- install ----------
[ "$(/usr/bin/stat -f %u "$GOV")" = "0" ] || { echo "Refusing: $GOV is not root-owned." >&2; exit 1; }
STAGE=$(/usr/bin/mktemp -d /private/var/tmp/verified-run.XXXXXX); /bin/chmod 700 "$STAGE"
echo "$PINS" | while read -r src sum; do
    [ -f "$src" ] && [ ! -L "$src" ] || { echo "Refusing: $src missing or a symlink" >&2; exit 1; }
    /bin/cp "$src" "$STAGE/${src##*/}"
    got=$(/usr/bin/shasum -a 256 "$STAGE/${src##*/}" | /usr/bin/awk '{print $1}')
    [ "$got" = "$sum" ] || { echo "Refusing: ${src##*/} sha256 $got != pinned $sum" >&2; exit 1; }
    /bin/bash -n "$STAGE/${src##*/}"
done
echo "pinned hashes: OK (3 files)"

/bin/mkdir -p "$BK"; /usr/sbin/chown root:wheel "$BK"; /bin/chmod 700 "$BK"
[ -f "$BACKUP" ] || { /bin/cp "$MANAGED" "$BACKUP"; /bin/chmod 600 "$BACKUP"; }

$PY - "$MANAGED" "$STAGE/managed-new.json" "$RUNNER" "$USCRIPTS" "$GOV" <<'PYEOF'
import json, re, sys
src, out, runner, uscripts, gov = sys.argv[1:6]
d = json.load(open(src))
moved = ("memory-first-gate.sh", "block_manual_memory_writes.sh")
pat = re.compile(r"(?<![\w/.-])(/usr/bin/python3|/bin/bash) (" + re.escape(gov) + r"/[\w.-]+)")
n = 0
for blocks in d["hooks"].values():
    for b in blocks:
        for h in b.get("hooks", []):
            c = h.get("command", "")
            for m in moved:
                c = c.replace("/bin/bash %s/%s" % (uscripts, m), "/bin/bash %s/%s" % (gov, m))
            if runner not in c:
                c, k = pat.subn(lambda mo: "%s %s %s" % (runner, mo.group(1), mo.group(2)), c)
                n += k
            h["command"] = c
json.dump(d, open(out, "w"), indent=2)
print("commands routed through launcher:", n)
PYEOF

# Validate: undoing the launcher prefix and the relocation reproduces the original exactly,
# and no command references the governance dir without the launcher.
$PY - "$MANAGED" "$STAGE/managed-new.json" "$RUNNER" "$USCRIPTS" "$GOV" <<'PYEOF'
import json, sys
old, new = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
runner, uscripts, gov = sys.argv[3:6]
s = json.dumps(new).replace(runner + " ", "")
for m in ("memory-first-gate.sh", "block_manual_memory_writes.sh"):
    s = s.replace("%s/%s" % (gov, m), "%s/%s" % (uscripts, m))
assert json.loads(s) == old, "managed settings changed beyond the launcher prefix and the relocation"
cmds = [x["command"] for v in new["hooks"].values() for b in v for x in b.get("hooks", [])]
bad = [c for c in cmds if "/.claude/scripts/governance/" in c and runner not in c]
assert not bad, "governance commands not via launcher: %r" % bad[:3]
for m in ("memory-first-gate.sh", "block_manual_memory_writes.sh"):
    assert not any("%s/%s" % (uscripts, m) in c for c in cmds), m + " still referenced from the user dir"
print("validation: OK (%d governance commands, all via launcher)" % sum("/.claude/scripts/governance/" in c for c in cmds))
PYEOF

# Install launcher and relocated gates (root-owned), then managed settings.
/bin/cp "$STAGE/verified-run.sh" "$LIB/.vr.tmp"; /usr/sbin/chown root:wheel "$LIB/.vr.tmp"; /bin/chmod 755 "$LIB/.vr.tmp"; /bin/mv -f "$LIB/.vr.tmp" "$RUNNER"
for f in memory-first-gate.sh block_manual_memory_writes.sh; do
    /bin/cp "$STAGE/$f" "$GOV/.$f.tmp"; /usr/sbin/chown root:wheel "$GOV/.$f.tmp"; /bin/chmod 755 "$GOV/.$f.tmp"; /bin/mv -f "$GOV/.$f.tmp" "$GOV/$f"
done
/bin/cp "$STAGE/managed-new.json" "$MANAGED.tmp"; /usr/sbin/chown root:wheel "$MANAGED.tmp"; /bin/chmod 644 "$MANAGED.tmp"; /bin/mv -f "$MANAGED.tmp" "$MANAGED"
/bin/rm -rf "$STAGE"
echo "INSTALLED. Open Claude Code sessions pick up managed changes on the next hook call; restart to be sure."
status
