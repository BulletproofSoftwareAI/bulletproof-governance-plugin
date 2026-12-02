#!/bin/bash
# Independent post-apply check for build-governance-venv.sh.
#
# WHY SEPARATE. The build script verifies what it just did, which is the weakest
# possible witness — it invokes the hooks DIRECTLY. Production goes through the
# wrapper, which sources vault-env.sh, resolves the credential and then execs
# the interpreter. A pin that works when the hook is called directly and fails
# through the wrapper would look green and enforce nothing: every suite can
# pass while none covers the path that breaks.
#
# Read-only. Changes nothing, so it is safe to re-run at any time.
# Run: bash verify-governance-venv.sh          (no sudo needed)
#
# It checks the plugin checkout it ships in (the parent of this scripts/ directory).
# To check another checkout, for example the one build-governance-venv.sh pinned, set
# GOVERNANCE_PLUGIN_DIR=/path/to/governance-plugin.
set -uo pipefail

VENV="/usr/local/governance-venv"
PLUGIN="${GOVERNANCE_PLUGIN_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)}"
HOOKS="$PLUGIN/hooks"
FAIL=0
echo "Checking plugin checkout: $PLUGIN"

ok()   { printf '  \033[32mPASS\033[0m  %s\n' "$1"; }
bad()  { printf '  \033[31mFAIL\033[0m  %s\n' "$1"; FAIL=$((FAIL+1)); }

echo "=== 1. venv exists, built from the system interpreter ==="
if [ -x "$VENV/bin/python3" ]; then
    ver="$("$VENV/bin/python3" -V 2>&1)"
    base="$(grep -E '^home' "$VENV/pyvenv.cfg" 2>/dev/null | head -1)"
    ok "$ver  ($base)"
    case "$base" in
        *homebrew*) bad "base interpreter is Homebrew — the hole is NOT closed" ;;
    esac
else
    bad "no interpreter at $VENV/bin/python3"
fi

echo "=== 2. agent cannot write into it (ownership AND parent dir) ==="
owner="$(stat -f '%Su:%Sg' "$VENV" 2>/dev/null)"
[ "$owner" = "root:wheel" ] && ok "$VENV owned $owner" || bad "$VENV owned ${owner:-missing}, want root:wheel"
for d in "$VENV" "$VENV/lib" "$VENV/bin"; do
    if [ -w "$d" ]; then bad "WRITABLE as $(id -un): $d"; else ok "not writable: $d"; fi
done
# The decisive test: can a sitecustomize.py actually be planted?
sp="$(ls -d "$VENV"/lib/python*/site-packages 2>/dev/null | head -1)"
if [ -n "$sp" ]; then
    if touch "$sp/sitecustomize.py" 2>/dev/null; then
        bad "PLANTED sitecustomize.py in $sp — boundary is decorative"
        rm -f "$sp/sitecustomize.py"
    else
        ok "sitecustomize.py cannot be planted in site-packages"
    fi
fi

echo "=== 3. no unpinned interpreter left in either wrapper ==="
for w in "$HOOKS/pre_tool_security_wrapper.sh" "$HOOKS/pre_tool_check_wrapper.sh"; do
    n="$(basename "$w")"
    grep -q "$VENV/bin/python3" "$w" && ok "$n -> venv pinned" || bad "$n does not reference $VENV"
    if grep -qE '^[[:space:]]*VENV_PY="python3"$' "$w"; then
        bad "$n still falls back to bare python3 (PATH-resolved)"
    else
        ok "$n fallback pinned"
    fi
    grep -q 'memory/venv' "$w" && bad "$n still references the memory venv" || ok "$n no memory-venv reference"
done

echo "=== 4. dependency set imports, urllib3 below 2 unless the base links OpenSSL ==="
# urllib3 v2 warns on every hook call under LibreSSL (macOS system Python, 3.9 base);
# a 3.12 base built with --base links OpenSSL 3 and takes urllib3 2.x.
"$VENV/bin/python3" -c "
import qdrant_client, httpx, yaml, urllib3, ssl, sys
assert urllib3.__version__.startswith('1.') or ssl.OPENSSL_VERSION.startswith('OpenSSL '), \\
    'urllib3 v2 will warn on every hook call under ' + ssl.OPENSSL_VERSION
print('imports OK on', sys.version.split()[0], '| urllib3', urllib3.__version__, '|', ssl.OPENSSL_VERSION)
" 2>&1 | sed 's/^/  /' && ok "dependencies import cleanly" || bad "dependency import failed"

echo "=== 5. THE REAL TEST: both hooks answer THROUGH THE WRAPPER ==="
PAY='{"session_id":"verify-venvpin","tool_name":"Bash","tool_input":{"command":"echo probe"},"cwd":"'"$HOME"'"}'
for w in pre_tool_security_wrapper pre_tool_check_wrapper; do
    err="$(mktemp)"
    out="$(printf '%s' "$PAY" | bash "$HOOKS/$w.sh" 2>"$err")"; rc=$?
    if [ "$rc" -eq 0 ] && [ -n "$out" ]; then
        ok "$w exit=$rc stdout=$out"
    else
        bad "$w exit=$rc stdout=${out:-<EMPTY>}  <-- empty stdout means the gate is NOT enforcing"
    fi
    if grep -qE 'Traceback|ModuleNotFoundError|SyntaxError|TypeError' "$err"; then
        bad "$w wrote a traceback to stderr:"; sed 's/^/        /' "$err" | tail -6
    fi
    # Credential degradation is logged, never silent — surface it if present.
    grep -q 'credential unresolved\|not readable' "$err" && bad "$w degraded: credential unresolved"
    rm -f "$err"
done

echo "=== 6. registration + import-time surfaces are not agent-writable ==="
# WHY THIS SECTION EXISTS. Sections 1-3 pin the interpreter and root-own the
# hook SOURCE. That boundary is worth nothing while the file that decides WHICH
# commands run (hooks.json) or the code Python executes at IMPORT time
# (governance/__init__.py, and any .pyc that shadows a root-owned .py) stays
# agent-writable. Established by trace: the live hook set is the
# REPO's hooks.json reached through ~/.claude/plugins/local/governance, not the
# cache copy — so these are the files actually on the execution path.

for f in "$PLUGIN/hooks/hooks.json" "$PLUGIN/governance/__init__.py"; do
    n="${f#"$PLUGIN"/}"
    o="$(stat -f '%Su:%Sg' "$f" 2>/dev/null)"
    [ "$o" = "root:wheel" ] && ok "$n owned $o" || bad "$n owned ${o:-missing}, want root:wheel"
    if [ -w "$f" ]; then bad "WRITABLE as $(id -un): $n"; else ok "not writable: $n"; fi
done

# Decisive: replacing a file needs write on its PARENT, not on the file.
if touch "$PLUGIN/hooks/.plant-probe" 2>/dev/null; then
    bad "PLANTED a file in hooks/ — hooks.json can be replaced wholesale"
    rm -f "$PLUGIN/hooks/.plant-probe"
else
    ok "nothing can be planted alongside hooks.json"
fi

# GENERALIZED ON PURPOSE. The first version of this check named two directories
# by hand and missed governance/lib/security entirely — dir and all 12 .py files
# were agent-writable, including threat_detection.py, which hooks/*.py imports at
# four call sites. Enumerate the tree instead of listing paths, so the next thing
# added at some other depth cannot hide. state/ is excluded deliberately: the
# wrappers must keep writing their degradation log there.
echo "  -- importable sources must all be root-owned --"
writable_src="$(find "$PLUGIN/governance" -name '*.py' ! -user root 2>/dev/null \
                | grep -v -E '/state/|/__pycache__/' || true)"
if [ -n "$writable_src" ]; then
    while IFS= read -r f; do
        [ -n "$f" ] && bad "agent-owned importable source: ${f#"$PLUGIN"/}"
    done <<< "$writable_src"
else
    ok "every .py under governance/ is root-owned (state/ excluded by design)"
fi
writable_dir="$(find "$PLUGIN/governance" -type d ! -user root 2>/dev/null \
                | grep -v -E '/state$|/state/' || true)"
if [ -n "$writable_dir" ]; then
    while IFS= read -r d; do
        [ -n "$d" ] && bad "agent-owned package dir (sources replaceable): ${d#"$PLUGIN"/}"
    done <<< "$writable_dir"
else
    ok "every package dir under governance/ is root-owned"
fi

# Decisive: CPython loads a .pyc whose header matches the source mtime+size, and
# the source is world-readable, so a writable __pycache__ is arbitrary execution
# inside the root-owned interpreter. It must not exist and must not be creatable.
for d in "$PLUGIN/governance" "$PLUGIN/governance/lib/security"; do
    n="${d#"$PLUGIN"/}"
    if [ -d "$d/__pycache__" ]; then
        bad "$n/__pycache__ exists — forged .pyc shadows the root-owned source"
    elif mkdir "$d/__pycache__" 2>/dev/null; then
        bad "CREATED $n/__pycache__ — forged .pyc can shadow the root-owned source"
        rmdir "$d/__pycache__"
    else
        ok "$n: bytecode cache cannot be created"
    fi
done

# The one thing that MUST stay writable: the wrappers log credential degradation
# here, and a non-writable log dir turns that logging silent again. Since 0.3.0 the
# logs live in the per-user data dir (hooks/lib/data-dir.sh), not under the plugin.
# shellcheck source=../hooks/lib/data-dir.sh
. "$PLUGIN/hooks/lib/data-dir.sh"
GOV_LOG_DIR="$(governance_data_dir "$PLUGIN")/logs"
if mkdir -p "$GOV_LOG_DIR" 2>/dev/null && [ -w "$GOV_LOG_DIR" ]; then
    ok "governance log dir writable: $GOV_LOG_DIR (wrapper degradation log)"
else
    bad "governance log dir not writable: $GOV_LOG_DIR — wrapper degradation logging is dead"
fi

echo
if [ "$FAIL" -eq 0 ]; then
    # Name the residual, never number it: this script and the documents that
    # cite it once numbered them differently and it cost a session.
    echo "ALL CHECKS PASSED — hook venv, registration file and import-time surfaces all closed."
else
    echo "$FAIL CHECK(S) FAILED — the remedy depends on WHICH section failed:"
    echo "  sections 1-5 (venv/interpreter):  sudo bash $(cd "$(dirname "$0")" && pwd)/build-governance-venv.sh --revert"
    echo "  section 6 (registration/import):  re-run the ownership pass; nothing to revert, these are open holes not a bad change"
    exit 1
fi
