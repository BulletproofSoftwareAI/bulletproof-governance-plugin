#!/bin/bash
# Pin the governance enforcement surface to root-owned interpreters.
#
# WHY. Root-owning the gate sources (harden-governance-ownership.sh) stops the
# agent editing a gate, but 44 of 54 hook commands invoked bare `python3` / `bash`,
# which resolve through PATH to /opt/homebrew/bin — owned alice:admin. Replacing
# the interpreter executes arbitrary code inside every gate, so source ownership
# alone was one indirection short.
#
# WHAT. Repoints hook commands at /usr/bin/python3 and /bin/bash (both root:wheel,
# SIP-protected), root-owns the two shell/python files the gates pull in from
# outside the governance dirs, and gives the one gate that needs PyYAML a
# root-owned copy so it can run on the system interpreter.
#
# Run:    sudo bash pin-governance-interpreters.sh /path/to/settings.pinned.json
# Revert: sudo bash pin-governance-interpreters.sh --revert
set -euo pipefail

HOME_DIR="/Users/alice"
SETTINGS="$HOME_DIR/.claude/settings.json"
LIBDIR="/usr/local/governance-lib"
VAULT_ENV="$HOME_DIR/.claude/scripts/vault-env.sh"
HARNESS="$HOME_DIR/.claude/scripts/harness"
BACKUP="$SETTINGS.bak-prepin"

if [ "${1:-}" = "--revert" ]; then
    [ -f "$BACKUP" ] && cp "$BACKUP" "$SETTINGS" && chown root:wheel "$SETTINGS" && chmod 644 "$SETTINGS"
    chown alice:staff "$VAULT_ENV" "$HARNESS/emit.py" "$HARNESS/gates.py" 2>/dev/null || true
    rm -rf "$LIBDIR"
    echo "REVERTED — settings restored from $BACKUP, helper files returned to alice."
    exit 0
fi

PINNED="${1:?usage: sudo bash $0 /path/to/settings.pinned.json}"
[ -f "$PINNED" ] || { echo "no such file: $PINNED" >&2; exit 1; }
/usr/bin/python3 -c "import json,sys; json.load(open(sys.argv[1]))" "$PINNED" \
    || { echo "refusing: $PINNED is not valid JSON" >&2; exit 1; }

# 1. PyYAML for estate_constraint_gate, readable by the system interpreter.
#    Copied from the existing Homebrew site-packages — pure-python, no download,
#    verified to import and parse under 3.9 with the libyaml C extension absent.
mkdir -p "$LIBDIR"
YAML_SRC="$(ls -d /opt/homebrew/lib/python3.*/site-packages/yaml 2>/dev/null | head -1)"
[ -n "$YAML_SRC" ] && cp -R "$YAML_SRC" "$LIBDIR/"
chown -R root:wheel "$LIBDIR"
chmod -R go-w "$LIBDIR"

# 2. Files the gates pull in from OUTSIDE the already-hardened governance dirs.
#    vault-env.sh is SOURCED by both hook wrappers, so a write there is direct
#    shell execution inside the gate. It is static code; the vault-rendered
#    artifact is the rendered env file, a different file, which stays writable.
#    emit.py and gates.py are imported by completion_claim_gate.py via sys.path.
chown root:wheel "$VAULT_ENV"; chmod 755 "$VAULT_ENV"
for f in "$HARNESS/emit.py" "$HARNESS/gates.py"; do
    [ -f "$f" ] && chown root:wheel "$f" && chmod 644 "$f"
done

# 3. Install the pinned settings.
[ -f "$BACKUP" ] || cp "$SETTINGS" "$BACKUP"
cp "$PINNED" "$SETTINGS"
chown root:wheel "$SETTINGS" "$BACKUP"
chmod 644 "$SETTINGS" "$BACKUP"

echo "=== VERIFY: interpreters referenced by hook commands ==="
/usr/bin/python3 - "$SETTINGS" <<'EOF'
import json, re, sys, collections
d = json.load(open(sys.argv[1]))
c = collections.Counter()
for ev, arr in d.get("hooks", {}).items():
    for blk in arr:
        for h in blk.get("hooks", []):
            c[re.match(r"^\S+", h.get("command", "")).group(0)] += 1
for k, v in c.most_common():
    print(f"{v:>3}  {k}")
EOF
echo "=== VERIFY: helper files (want root wheel) ==="
ls -l "$VAULT_ENV" "$HARNESS/emit.py" "$HARNESS/gates.py" 2>/dev/null || true
echo "=== VERIFY: PyYAML usable by the system interpreter ==="
PYTHONPATH="$LIBDIR" /usr/bin/python3 -c "import yaml; print('yaml OK, libyaml:', yaml.__with_libyaml__)"
echo
echo "Revert with: sudo bash $0 --revert"
