"""Keep the whole test suite off the operator's phone.

WHY THIS FILE EXISTS
    Without it, running `pytest tests/` on a host with a configured approval bot sends
    real Telegram approval requests to the operator, because several tests call
    the REAL approval_gates.evaluate() with no stub in place:

        test_approval_gate_hook.py:174  real_evaluate("Artifact", {"title": ...})
        test_approval_gates.py:169/170  ag.evaluate(GMAIL, {"body": "alpha"/"beta"})
        test_approval_gates.py:176      ag.evaluate("Artifact", ...) -- one line
                                        BEFORE its own _use(_FakeTelegram())
        test_approval_gates.py:186      ag.evaluate("Artifact", {"file_path": ...})

    evaluate() -> is_approved() -> _load_telegram() -> a live sendMessage. The
    autouse `isolated` fixture in test_approval_gates.py redirects APPROVAL_DIR
    and nothing else, so it never covered this.

    Without this file the only thing standing between a plain `pytest` and a paged
    operator would be a human remembering to set GOVERNANCE_APPROVAL_BOT_ENV. A safety
    property that depends on recalling an environment variable is not a safety
    property. It belongs in conftest, where it applies whether or not anyone
    remembers, and to tests nobody has written yet.

WHAT IT DOES NOT DO
    It does not weaken any assertion. The stub reports NOT APPROVED for
    everything, which is the same verdict an unreachable channel produces, and
    fail-closed is what every one of these tests is asserting. Tests that install
    their own _FakeTelegram still win -- monkeypatch applied later takes
    precedence -- so per-test approval fixtures behave exactly as before.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from governance.lib import approval_gates as _ag  # noqa: E402


class OfflineTelegram:
    """The out-of-band verifier, with the wire removed.

    Mirrors the real module's contract: verify_live() -> (bool, reason),
    ensure_requested() -> bool, and a NotConfigured to except on. Says no to
    everything, because a test that needs a yes should say so explicitly by
    installing its own stub.
    """

    NotConfigured = RuntimeError

    def __init__(self):
        self.requested = []

    def verify_live(self, digest, wait=0):
        return False, "no verified approval yet (offline test stub)"

    def ensure_requested(self, digest, summary=""):
        self.requested.append((digest, summary))
        return True


@pytest.fixture(autouse=True)
def _no_live_approval_channel(monkeypatch):
    """Two independent layers, because one of them can be bypassed.

    Layer 1 covers every caller that goes through _load_telegram(), which is all
    of approval_gates. Layer 2 covers anything that imports telegram_approval
    directly: _load_telegram re-execs that module from disk on EVERY call, so its
    module-level CONFIG is re-read each time and this env var actually takes
    effect -- it resolves to a path that does not exist, so the module raises
    NotConfigured before it can reach the network.
    """
    monkeypatch.setattr(_ag, "_load_telegram", OfflineTelegram, raising=True)
    monkeypatch.setenv("GOVERNANCE_APPROVAL_BOT_ENV", "/nonexistent/offline-tests.env")
    # The web approver (0.3.7) is selected by a config file on the host. On a host that
    # has one (the Bulletproof workspace image ships a root-owned one) every test that
    # calls the real evaluate() would write a real request into the operator's "Needs
    # you" list and block for minutes. Layer 1: the gate sees no web backend at all.
    # Layer 2: a test that loads guards/web_approval.py itself finds no user-tier config.
    # Tests of the backend install their own, later, and win.
    monkeypatch.setattr(_ag, "_web_backend", lambda: None, raising=True)
    monkeypatch.setenv("GOVERNANCE_APPROVER_ENV", "/nonexistent/offline-tests-approver.env")


@pytest.fixture(autouse=True)
def _isolated_data_dir(monkeypatch, tmp_path_factory):
    """Keep every test off the operator's real governance data dir.

    Since 0.3.0 the audit db, logs and editable YAML live in a per-user data dir
    (governance/lib/paths.py), no longer inside the plugin tree. Without this fixture a
    plain `pytest` would write audit events into ~/.claude/governance, or into
    CLAUDE_PLUGIN_DATA when pytest runs inside a Claude Code hook. GOVERNANCE_LEGACY_ROOTS
    is empty so no test migrates this checkout's own gitignored state/ by accident;
    tests/test_data_dir.py sets it explicitly where migration is the subject.
    """
    from governance.lib import paths as _paths
    base = tmp_path_factory.mktemp("govdata")
    monkeypatch.setenv("GOVERNANCE_DATA_DIR", str(base / "data"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(base / "claude"))
    monkeypatch.setenv("GOVERNANCE_LEGACY_ROOTS", "")
    monkeypatch.delenv("CLAUDE_PLUGIN_DATA", raising=False)
    monkeypatch.delenv("GOVERNANCE_AUDIT_DB", raising=False)
    monkeypatch.setattr(_paths, "_ensured", set())
