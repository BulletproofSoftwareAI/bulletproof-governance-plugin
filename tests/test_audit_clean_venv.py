"""The audit write path on a clean machine: a fresh venv with no third-party packages
(no PyYAML) records every step, verifies and exports.

This is the first-run failure of 2026-12-11 (governance 0.4.1): the audit path imported
PyYAML, a clean machine lacks it, so no audit DB was written and export died with
ModuleNotFoundError. The test builds a venv without pip or site packages, proves PyYAML
is not importable there, and runs tests/audit_stdlib_smoke.py and the real hook wrappers
with it.
"""

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import venv
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SID = "c1ea0000-0000-4000-8000-000000000001"


@pytest.fixture(scope="module")
def clean_python(tmp_path_factory):
    d = tmp_path_factory.mktemp("clean-venv")
    venv.EnvBuilder(with_pip=False, system_site_packages=False, clear=True).create(str(d))
    py = d / "bin" / "python3"
    if not py.exists():
        py = d / "bin" / "python"
    r = subprocess.run([str(py), "-c", "import yaml"], capture_output=True, text=True)
    assert r.returncode != 0 and "No module named 'yaml'" in r.stderr, \
        "the clean venv must not have PyYAML"
    return py


def _env(tmp_path, py):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("GOVERNANCE_", "CLAUDE_", "BP_", "PYTHON"))}
    env.update(GOVERNANCE_DATA_DIR=str(tmp_path / "data"), CLAUDE_PLUGIN_ROOT=str(ROOT),
               CLAUDE_CONFIG_DIR=str(tmp_path / "claude"), HOME=str(tmp_path / "home"),
               GOVERNANCE_PYTHON=str(py))
    return env


def test_stdlib_smoke_in_a_clean_venv(clean_python, tmp_path):
    r = subprocess.run([str(clean_python), "-I", str(ROOT / "tests" / "audit_stdlib_smoke.py"),
                        str(tmp_path / "work")], capture_output=True, text=True, timeout=300,
                       env=_env(tmp_path, clean_python))
    assert "PyYAML importable: False" in r.stdout
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-2000:]
    assert "PASS:" in r.stdout


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_registered_wrappers_record_without_pyyaml(clean_python, tmp_path):
    """The hook wrappers pick the clean interpreter (they used to refuse anything that could
    not import yaml) and the rows land in the audit DB."""
    env = _env(tmp_path, clean_python)
    call = {"hook_event_name": "PreToolUse", "session_id": SID, "cwd": str(tmp_path),
            "tool_name": "Bash", "tool_input": {"command": "ls"}, "tool_use_id": "toolu_W"}
    r = subprocess.run(["bash", str(ROOT / "hooks" / "pre_tool_check_wrapper.sh")],
                       input=json.dumps(call), capture_output=True, text=True, env=env,
                       timeout=120)
    assert r.returncode == 0 and json.loads(r.stdout) == {}, r.stderr
    assert "NOT evaluating" not in r.stderr
    r = subprocess.run(["bash", str(ROOT / "hooks" / "audit_step_run.sh")],
                       input=json.dumps(call), capture_output=True, text=True, env=env,
                       timeout=120)
    assert r.returncode == 0 and json.loads(r.stdout) == {}, r.stderr
    c = sqlite3.connect(str(tmp_path / "data" / "audit.db"))
    types = {t for (t,) in c.execute(
        "SELECT event_type FROM audit_events WHERE tool_use_id = 'toolu_W'")}
    assert {"tool_call", "decision"} <= types
    r = subprocess.run([str(clean_python), "-I", str(ROOT / "scripts" / "governance-audit"),
                        "export", "--session", SID, "--format", "md"],
                       capture_output=True, text=True, env=env, timeout=120)
    assert r.returncode == 0 and "toolu_W" in r.stdout, r.stderr
