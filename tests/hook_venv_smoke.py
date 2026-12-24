"""Check a hook venv built from scripts/governance-venv-requirements*.txt: the dependency set
imports, every hook entry point imports, and the two PreToolUse hooks that
scripts/build-governance-venv.sh wires up answer a benign payload on their healthy path.
Each hook must print exactly {} with nothing on stderr, and no log under HOME may record a
degraded run: both hooks print {} when they fail open (pre_tool_security logs "DEGRADED",
pre_tool_check logs "FAIL-OPEN" and writes the traceback to stderr), and pre_tool_security
prints a block decision when it fails closed (logged as "fail-closed").

A plain script (no pytest), run with the venv's own interpreter:

    VENV/bin/python -I tests/hook_venv_smoke.py

Everything runs under a throwaway HOME with every governance, Claude, security and Qdrant
environment setting removed, so it never writes to the caller's ~/.claude, audit database
or data directory, and the caller's configuration cannot change the hooks' answers.

The CI py39 job installs scripts/governance-venv-requirements.txt into a fresh Python 3.9
venv (Linux CPython 3.9; the root-owned hook venv is built from the macOS system Python
3.9) and runs this, so a pin that needs a newer Python fails CI instead of the sudo build.
Exit 0 when every check passes; otherwise the first failure is printed and the exit code
is 1.
"""

import importlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOOKS = ROOT / "hooks"
# The import line build-governance-venv.sh verifies, plus the transitive packages whose
# pins have needed a newer Python than 3.9 (portalocker, grpc via qdrant-client).
DEPENDENCIES = ("qdrant_client", "httpx", "yaml", "numpy", "urllib3", "portalocker", "grpc")
PROBED_HOOKS = ("pre_tool_security", "pre_tool_check")
# Environment settings the hooks and governance/lib read (paths ahead of HOME, the policy
# dir, the security config, Qdrant). A Claude Code session sets some of them; any of them
# would point the hooks at real state or change their answers. Removed by prefix.
ENV_PREFIXES = (
    "GOVERNANCE_", "CLAUDE_", "SECURITY_", "QDRANT_", "GUARDIAN_", "IDENTITY_", "FORENSIC_",
)
# What the hooks write when they did not take their healthy path.
DEGRADED_MARKERS = ("DEGRADED", "FAIL-OPEN", "fail-closed")
PAYLOAD = json.dumps({
    "session_id": "hook-venv-smoke",
    "tool_name": "Bash",
    "tool_input": {"command": "echo probe"},
    "cwd": "/tmp",
})


def fail(msg):
    print("FAIL: " + msg)
    sys.exit(1)


def main():
    print("python", sys.version.split()[0], "at", sys.executable)
    for name in DEPENDENCIES:
        try:
            mod = importlib.import_module(name)
        except Exception as exc:  # any import-time error is a broken venv
            fail("import %s: %s: %s" % (name, type(exc).__name__, exc))
        print("dependency", name, getattr(mod, "__version__", "?"))

    hooks = sorted(HOOKS.glob("*.py"))
    if not hooks:
        fail("no hook entry points under " + str(HOOKS))
    sys.path[:0] = [str(HOOKS), str(ROOT)]
    with tempfile.TemporaryDirectory() as home:
        # Imports and probes both see a throwaway HOME, never the caller's ~/.claude.
        for name in [n for n in os.environ if n.startswith(ENV_PREFIXES)]:
            del os.environ[name]
        os.environ["HOME"] = home
        for path in hooks:
            try:
                spec = importlib.util.spec_from_file_location("hook_" + path.stem, path)
                spec.loader.exec_module(importlib.util.module_from_spec(spec))
            except Exception as exc:
                fail("import hook %s: %s: %s" % (path.name, type(exc).__name__, exc))
            print("hook imports", path.name)

        env = dict(os.environ)
        for name in PROBED_HOOKS:
            proc = subprocess.run(
                [sys.executable, str(HOOKS / (name + ".py"))],
                input=PAYLOAD, capture_output=True, text=True, env=env, timeout=60,
            )
            if proc.returncode != 0:
                fail("%s exited %d: %s" % (name, proc.returncode, proc.stderr.strip()[-500:]))
            # A benign command is allowed with {}; a block decision here means the hook
            # failed closed (or misjudged a harmless command).
            try:
                answer = json.loads(proc.stdout or "")
            except ValueError:
                fail("%s did not print JSON: %r" % (name, proc.stdout[-500:]))
            if answer != {}:
                fail("%s did not allow the benign payload: %s" % (name, proc.stdout.strip()[-500:]))
            # The healthy path is silent on stderr; pre_tool_check's fail-open is not.
            if proc.stderr.strip():
                fail("%s wrote to stderr:\n%s" % (name, proc.stderr.strip()[-800:]))
            print("hook answers", name, proc.stdout.strip())

        # A fail-open still prints {}; its only other trace is a log line under HOME.
        for path in sorted(Path(home).rglob("*")):
            if not path.is_file():
                continue
            text = path.read_text(errors="replace")
            hit = [m for m in DEGRADED_MARKERS if m in text]
            if hit:
                fail("a hook did not take its healthy path (%s in %s):\n%s"
                     % (", ".join(hit), path.relative_to(home), text[-800:]))
    print("OK: hook venv smoke passed")


if __name__ == "__main__":
    main()
