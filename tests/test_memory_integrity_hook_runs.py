"""The memory integrity pipeline really decides a memory_store call (regression).

Before the fix, a function-local `from datetime import datetime, timezone` (main(), line 155)
made `datetime` local to the whole of main(), so line 139 raised UnboundLocalError on every
write that had content and no timestamp. The FAIL-OPEN handler answered {} (allow) and its
own log write hit the same error, so memory-integrity-errors.log stayed empty. These tests
drive the real hook over stdin, on a scratch data dir, and require the pipeline's verdict.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOOK = ROOT / "hooks" / "memory_integrity_hook.py"


def _run(tmp_path, tool_input, config=None):
    data = tmp_path / "data"
    data.mkdir(exist_ok=True)
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(tmp_path / "home"),
        "CLAUDE_PLUGIN_DATA": str(data),
        "CLAUDE_PLUGIN_ROOT": str(ROOT),
        "PYTHONPATH": str(ROOT),
        "PYTHONDONTWRITEBYTECODE": "1",
        # Nothing reachable: a test must never touch a real Qdrant or Ollama.
        "QDRANT_URL": "http://127.0.0.1:9",
        "OLLAMA_URL": "http://127.0.0.1:9",
        # By default no such file: the built-in defaults are used.
        "SECURITY_CONFIG_PATH": str(config or tmp_path / "no-security-config.yaml"),
    }
    payload = json.dumps({"tool_name": "mcp__claude-memory__memory_store", "tool_input": tool_input})
    proc = subprocess.run([sys.executable, str(HOOK)], input=payload, env=env,
                          capture_output=True, text=True, timeout=60, cwd=str(tmp_path))
    log = data / "logs" / "memory-integrity-errors.log"
    return json.loads(proc.stdout.strip().splitlines()[-1]), (log.read_text() if log.exists() else "")


def test_write_without_timestamp_reaches_the_pipeline(tmp_path):
    """No timestamp, no session: the pipeline runs and blocks on missing provenance."""
    out, log = _run(tmp_path, {"content": "a plain fact", "type": "fact"})
    assert out.get("decision") == "block", (out, log)
    assert "Missing provenance fields" in out.get("reason", ""), out
    assert "UnboundLocalError" not in log, log


def test_fail_open_handler_logs_what_it_allowed(tmp_path):
    """A config that raises takes the documented FAIL-OPEN path: {} AND a log line."""
    bad = tmp_path / "bad-security-config.yaml"
    bad.write_text("guardian: x\n")  # load_security_config raises AttributeError
    out, log = _run(tmp_path, {"content": "a plain fact", "type": "fact"}, config=bad)
    assert out == {}, out
    assert "AttributeError" in log, log
    assert "UnboundLocalError" not in log, log
