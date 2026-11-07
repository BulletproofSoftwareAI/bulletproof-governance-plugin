#!/bin/bash
# Root-own the governance enforcement surface so the agent (running as alice,
# with no passwordless sudo) cannot edit a gate, delete-and-replace a gate, or
# unregister one. Closes the "same-UID source tampering" residual left open by
# the approval-gate remediation.
#
# Run:    sudo bash harden-governance-ownership.sh
# Revert: sudo bash harden-governance-ownership.sh --revert
set -euo pipefail

OWNER_HOME="/Users/alice"
GOV="$OWNER_HOME/.claude/scripts/governance"
PLUG="$OWNER_HOME/Code/plugins/governance-plugin"
SETTINGS="$OWNER_HOME/.claude/settings.json"
SETTINGS_LOCAL="$OWNER_HOME/.claude/settings.local.json"

if [ "${1:-}" = "--revert" ]; then
    chown -R alice:staff "$GOV" "$PLUG/hooks" "$PLUG/governance/lib"
    chown alice:staff "$SETTINGS" "$SETTINGS_LOCAL"
    chmod u+w "$SETTINGS" "$SETTINGS_LOCAL"
    echo "REVERTED — all paths returned to alice:staff."
    exit 0
fi

# A stale __pycache__ is a load path: a forged .pyc whose mtime/size match the
# source would be imported. Remove it rather than protect it; Python simply
# skips caching when the directory is not writable.
rm -rf "$GOV/__pycache__" "$PLUG/hooks/__pycache__" "$PLUG/governance/lib/__pycache__"

# tests/ is not part of the enforcement surface and stays writable for development.
# It cannot be renamed or deleted once its parent is root-owned.
for d in "$GOV" "$PLUG/hooks" "$PLUG/governance/lib"; do
    chown root:wheel "$d"
    chmod 755 "$d"
    find "$d" -maxdepth 1 -type f \( -name '*.py' -o -name '*.sh' \) \
        -exec chown root:wheel {} + -exec chmod 644 {} +
done
# Hook commands are invoked as `python3 <path>` / `bash <path>`, so read is
# sufficient; no file needs the execute bit.

chown root:wheel "$SETTINGS" "$SETTINGS_LOCAL"
chmod 644 "$SETTINGS" "$SETTINGS_LOCAL"

echo "=== VERIFY: directories (want root wheel) ==="
ls -ld "$GOV" "$PLUG/hooks" "$PLUG/governance/lib"
echo "=== VERIFY: settings (want root wheel, 644) ==="
ls -l "$SETTINGS" "$SETTINGS_LOCAL"
echo "=== VERIFY: any enforcement file still writable by alice? (want none) ==="
find "$GOV" "$PLUG/hooks" "$PLUG/governance/lib" -maxdepth 1 -type f \
     \( -name '*.py' -o -name '*.sh' \) ! -user root -print | sed 's/^/STILL OWNED BY USER: /' || true
echo "=== counts ==="
printf 'governance scripts root-owned: %s\n' "$(find "$GOV" -maxdepth 1 -type f \( -name '*.py' -o -name '*.sh' \) -user root | wc -l | tr -d ' ')"
printf 'plugin hook files root-owned:  %s\n' "$(find "$PLUG/hooks" -maxdepth 1 -type f \( -name '*.py' -o -name '*.sh' \) -user root | wc -l | tr -d ' ')"
printf 'plugin lib files root-owned:   %s\n' "$(find "$PLUG/governance/lib" -maxdepth 1 -type f -name '*.py' -user root | wc -l | tr -d ' ')"
echo
echo "Revert with: sudo bash $0 --revert"
