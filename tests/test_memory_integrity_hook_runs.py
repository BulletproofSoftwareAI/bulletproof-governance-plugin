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

import pytest

ROOT = Path(__file__).resolve().parent.parent
HOOK = ROOT / "hooks" / "memory_integrity_hook.py"


def _run(tmp_path, tool_input, config=None, tool_name="mcp__claude-memory__memory_store",
         session_id=None):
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
    payload = {"tool_name": tool_name, "tool_input": tool_input}
    if session_id is not None:
        payload["session_id"] = session_id
    payload = json.dumps(payload)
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


def test_session_comes_from_the_hook_input(tmp_path):
    """Claude Code sends session_id with every hook call; that is the provenance session.
    It used to be read only from session-state.json, which only an armed SessionStart
    writes, so every write was blocked without one (the test above is the control)."""
    out, log = _run(tmp_path, {"content": "a plain fact", "type": "fact"}, session_id="S1")
    assert out == {}, (out, log)


@pytest.mark.parametrize("tool_name", ["mcp__claude-memory__memory_store",
                                       "mcp__bulletproof-memory__memory_store"])
def test_both_memory_registrations_reach_the_pipeline(tmp_path, tool_name):
    """The hook fires for either registration name of the memory server."""
    out, log = _run(tmp_path, {"content": "a plain fact", "type": "fact"}, tool_name=tool_name)
    assert out.get("decision") == "block", (tool_name, out, log)
    assert "Missing provenance fields" in out.get("reason", ""), out


@pytest.mark.parametrize("tool_name", ["mcp__obsidian__append_content",
                                       "mcp__bulletproof-memory__memory_recall"])
def test_unrelated_tool_is_not_intercepted(tmp_path, tool_name):
    """Negative control: the same input on a tool that is not memory_store passes untouched."""
    out, log = _run(tmp_path, {"content": "a plain fact", "type": "fact"}, tool_name=tool_name)
    assert out == {}, (tool_name, out, log)


def test_fail_open_handler_logs_what_it_allowed(tmp_path):
    """An infrastructure failure takes the documented FAIL-OPEN path: {} AND a log line.

    The data dir is a regular file, so ensure_data_dir raises before the pipeline; the
    handler then logs under CLAUDE_CONFIG_DIR/governance/logs. (A bad config section no
    longer raises: load_security_config keeps that section's defaults.)"""
    bad_data = tmp_path / "data-is-a-file"
    bad_data.write_text("not a directory\n")
    cfg = tmp_path / "cfg"
    payload = json.dumps({"tool_name": "mcp__claude-memory__memory_store",
                          "tool_input": {"content": "a plain fact", "type": "fact"}})
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path / "home"), "PYTHONPATH": str(ROOT),
           "PYTHONDONTWRITEBYTECODE": "1", "CLAUDE_PLUGIN_ROOT": str(ROOT),
           "GOVERNANCE_DATA_DIR": str(bad_data), "CLAUDE_CONFIG_DIR": str(cfg),
           "QDRANT_URL": "http://127.0.0.1:9", "OLLAMA_URL": "http://127.0.0.1:9"}
    proc = subprocess.run([sys.executable, str(HOOK)], input=payload, env=env,
                          capture_output=True, text=True, timeout=60, cwd=str(tmp_path))
    assert json.loads(proc.stdout.strip().splitlines()[-1]) == {}, proc.stdout
    log = cfg / "governance" / "logs" / "memory-integrity-errors.log"
    text = log.read_text() if log.exists() else ""
    assert "Error" in text, (text, proc.stderr[-400:])
    assert "UnboundLocalError" not in text, text
