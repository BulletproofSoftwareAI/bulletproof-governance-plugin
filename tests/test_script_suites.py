"""Run the plain-script suites (house style: exit 0 on success, 1 on failure) under pytest,
so `pytest` from the repo root covers everything CI should gate on.

  guards/tests/*        the opt-in guards (each file is its own suite)
  change_impact/tests   the change-impact gate, through its own run_all.sh

Each suite runs as a subprocess with HOME pointed at a scratch directory, so nothing
here can read or write the real ~/.claude.
"""
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
GUARD_TESTS = ROOT / "guards" / "tests"
GUARD_SUITES = sorted(
    p.name for p in GUARD_TESTS.glob("*.py")
    if p.name.startswith("test_") or p.name.endswith("_tests.py")
)


def _env(tmp_path):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("STOP_GATES_", "GOVERNANCE_", "CHANGE_IMPACT_"))}
    env["HOME"] = str(tmp_path)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


@pytest.mark.parametrize("suite", GUARD_SUITES)
def test_guard_suite(suite, tmp_path):
    proc = subprocess.run([sys.executable, str(GUARD_TESTS / suite)], cwd=str(ROOT),
                          capture_output=True, text=True, timeout=600, env=_env(tmp_path))
    assert proc.returncode == 0, (proc.stdout[-4000:] + proc.stderr[-2000:])


@pytest.mark.skipif(not os.path.exists("/usr/bin/python3"),
                    reason="change_impact suites pin /usr/bin/python3 (the interpreter hooks run under)")
def test_change_impact_suites(tmp_path):
    proc = subprocess.run(["/bin/bash", str(ROOT / "change_impact" / "tests" / "run_all.sh")],
                          cwd=str(ROOT), capture_output=True, text=True, timeout=1800, env=_env(tmp_path))
    tail = proc.stdout[-6000:] + proc.stderr[-2000:]
    assert proc.returncode == 0, tail
    assert "TOTAL passed=" in proc.stdout, tail
