"""A refusal or human gate that was decided is answered even when its audit record cannot be
written, and the missing record is reported on stderr and in pre-tool-check-failopen.log."""
import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
HOOK_TIMEOUT_S = 10  # pre_tool_check's timeout in hooks/hooks.json


def _hook(tmp_path, payload, **extra):
    env = {"HOME": str(tmp_path), "PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1",
           "CLAUDE_PLUGIN_ROOT": str(ROOT), "GOVERNANCE_DATA_DIR": str(tmp_path / "data"),
           "GOVERNANCE_LEGACY_ROOTS": ""}
    env.update(extra)
    p = subprocess.run([sys.executable, str(ROOT / "hooks" / "pre_tool_check.py")],
                       input=json.dumps(payload), capture_output=True, text=True, env=env,
                       timeout=60, cwd=str(tmp_path))
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout or "{}"), p.stderr


def _log(tmp_path):
    f = tmp_path / "data" / "logs" / "pre-tool-check-failopen.log"
    return f.read_text() if f.exists() else ""


BASH = {"tool_name": "Bash", "tool_input": {"command": "ls"}}
NAMED = {"CLAUDE_AGENT_ID": "no-such-agent"}
GATE_ON = {"GOVERNANCE_AUDIT_REQUIRE_TOKEN": "1"}


def _major(tmp_path):
    st = tmp_path / "conductor-state.json"
    st.write_text(json.dumps({"governance": {"conductor_tier": "MAJOR"}}))
    return {"CONDUCTOR_STATE_PATH": str(st)}


def test_control_refusal_with_a_working_store(tmp_path):
    out, err = _hook(tmp_path, BASH, **NAMED)
    assert out.get("decision") == "block", (out, err)
    assert "not recorded" not in err and _log(tmp_path) == ""


def test_refusal_stands_when_the_write_gate_refuses_the_record(tmp_path):
    out, err = _hook(tmp_path, BASH, **NAMED, **GATE_ON)
    assert out.get("decision") == "block", (out, err[-600:])
    for text in (err, _log(tmp_path)):
        assert "policy_deny for Bash (the decision stands): not recorded" in text, text
        assert text.count("(the decision stands)") == 1, text   # decided once, reported once
    assert "did not decide" not in err, err   # a lost record is not a core that broke


def test_human_gate_stands_when_the_write_gate_refuses_the_record(tmp_path):
    out, err = _hook(tmp_path, {"tool_name": "mcp__unknown__thing", "tool_input": {}},
                     **_major(tmp_path), **GATE_ON)
    assert out.get("decision") == "block", (out, err[-600:])
    assert "human approval" in out["reason"].lower()
    assert "human_gate for mcp__unknown__thing" in _log(tmp_path)


def test_refused_delegation_stands_without_its_record(tmp_path):
    out, err = _hook(tmp_path, {"tool_name": "Agent", "tool_input": {
        "subagent_type": "worker", "prompt": "x"}}, **NAMED, **GATE_ON)
    assert out.get("decision") == "block", (out, err[-600:])
    assert "trust_deny" in _log(tmp_path)


def test_write_gate_without_a_shipped_token_is_reported_at_start(tmp_path):
    out, err = _hook(tmp_path, {"tool_name": "Read", "tool_input": {}}, **GATE_ON)
    assert out == {}
    for text in (err, _log(tmp_path)):
        assert "GOVERNANCE_AUDIT_REQUIRE_TOKEN is on" in text, text
        assert "FAIL-OPEN" not in text


@pytest.mark.parametrize("mode", ["IMMEDIATE", "EXCLUSIVE"])
@pytest.mark.parametrize("case", ["deny", "gate"])
def test_refusal_is_answered_in_time_while_the_store_is_locked(tmp_path, mode, case):
    """Waiting for the lock past the hook's timeout loses the refusal as well."""
    _hook(tmp_path, BASH)  # creates the store
    payload, env = ((BASH, NAMED) if case == "deny" else
                    ({"tool_name": "mcp__unknown__thing", "tool_input": {}}, _major(tmp_path)))
    lock = sqlite3.connect(tmp_path / "data" / "audit.db", isolation_level=None)
    if mode == "EXCLUSIVE":
        lock.execute("PRAGMA locking_mode=EXCLUSIVE")
    lock.execute("BEGIN %s" % mode)
    try:
        start = time.monotonic()
        out, err = _hook(tmp_path, payload, **env)
        took = time.monotonic() - start
    finally:
        lock.execute("ROLLBACK")
        lock.close()
    assert out.get("decision") == "block", (out, err[-600:])
    assert took < HOOK_TIMEOUT_S, took
    buffered = (tmp_path / "data" / "audit-buffer.json").read_text()
    assert ("policy_deny" if case == "deny" else "human_gate") in buffered


def test_refusal_stands_when_the_store_cannot_be_opened(tmp_path):
    (tmp_path / "data").mkdir()
    bad = tmp_path / "audit.db"
    bad.write_text("this is not a database, and it is long enough to be read as one\n" * 20)
    out, err = _hook(tmp_path, BASH, **NAMED, GOVERNANCE_AUDIT_DB=str(bad))
    assert out.get("decision") == "block", (out, err[-600:])
    assert "could not be opened" in err


def test_lost_event_is_reported_in_the_log(tmp_path):
    """Store and buffer both unusable: the refusal stands and the loss is in the log."""
    data = tmp_path / "data"
    (data / "audit-buffer.json").mkdir(parents=True)
    bad = tmp_path / "audit.db"
    bad.write_text("not a database either, padded to a realistic header length....\n" * 20)
    out, err = _hook(tmp_path, BASH, **NAMED, GOVERNANCE_AUDIT_DB=str(bad))
    assert out.get("decision") == "block", (out, err[-600:])
    assert "LOST" in err and "LOST" in _log(tmp_path)


class _RefusingBus:
    """Every write raises, as with the write gate on; reads find nothing."""
    def emit(self, *a, **k):
        from governance.lib.audit_bus import AuditAccessDenied
        raise AuditAccessDenied("no token")

    def query(self, *a, **k):
        return []

    def count_delegations(self, *a):
        return 0


@pytest.fixture
def data(tmp_path, monkeypatch):
    monkeypatch.setenv("GOVERNANCE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("GOVERNANCE_LEGACY_ROOTS", "")
    return tmp_path


def test_trust_broker_returns_its_denial(data):
    from governance.lib.trust_broker import ManifestRegistry, TrustBroker
    broker = TrustBroker(_RefusingBus(), ManifestRegistry(data / "active.json"))
    for manifest, action in (({"max_delegation_count": 0}, "deny"),
                             ({"max_delegation_count": 5, "max_autonomy_depth": 0}, "escalate")):
        manifest = dict({"trust_level": 3, "data_classification": "internal",
                         "max_autonomy_depth": 1, "manifest_id": "m", "agent_id": "a",
                         "audit_session_id": "s"}, **manifest)
        assert broker.evaluate_delegation(manifest, "worker", "t").action == action
    assert "trust_deny for worker" in _log(data)


def test_memory_governor_returns_its_block(data):
    from governance.lib.memory_governor import MemoryGovernor
    gov = MemoryGovernor(_RefusingBus())
    gov._classify_content = lambda content: "restricted"
    for ceiling in ("public", "restricted"):
        assert gov.classify_and_gate({"data_classification": ceiling}, "x", {}).action == "block"


def test_memory_integrity_blocks_without_record_or_quarantine(data):
    from unittest.mock import MagicMock
    from governance.lib.security.memory_integrity import (
        MemoryEntry, MemoryIntegrityVerifier, StageResult)
    from governance.lib.security.security_config import load_security_config
    qdrant = MagicMock()
    qdrant.upsert_point.side_effect = OSError("store full")
    v = MemoryIntegrityVerifier(qdrant, _RefusingBus(), load_security_config())
    bare = MemoryEntry(id="1", content="x", metadata={}, target_collection="c")
    assert v.verify(bare).blocked  # stage 1: no provenance
    v._validate_provenance = lambda e: StageResult(stage="provenance", passed=True)
    v._check_semantic_consistency = lambda e: StageResult(
        stage="semantic_consistency", passed=False, action="quarantine", reason="contradiction")
    result = v.verify(bare)
    assert result.blocked and not result.quarantined
    assert result.rejection_reason == "contradiction"


def test_security_hook_blocks_when_the_guardian_fails(data, monkeypatch, capsys):
    import importlib.util
    import io
    from types import SimpleNamespace
    from governance.lib import singletons
    threat = SimpleNamespace(type="TOOL_ABUSE", severity="CRITICAL")
    engine = SimpleNamespace(scan=lambda **k: [threat], has_blocking_threat=lambda t: True)

    def fail(_threat):
        raise PermissionError("no token")
    monkeypatch.setattr(singletons, "get_audit_bus", lambda **k: _RefusingBus())
    monkeypatch.setattr(singletons, "get_threat_detection", lambda: engine)
    monkeypatch.setattr(singletons, "get_identity_lifecycle", lambda: None)
    monkeypatch.setattr(singletons, "get_guardian_agent",
                        lambda: SimpleNamespace(process_event=fail))
    spec = importlib.util.spec_from_file_location("_pts", ROOT / "hooks" / "pre_tool_security.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(BASH)))
    mod.main()
    out, err = capsys.readouterr()
    assert json.loads(out).get("decision") == "block", (out, err)
    assert "not recorded" in err


def test_store_that_opens_later_is_used_again(data):
    """A long-running service must not stay on the buffer after one failed open."""
    from governance.lib.audit_bus import AuditBus, EventType
    db = data / "store" / "audit.db"
    db.parent.mkdir()
    db.mkdir()  # cannot be opened
    bus = AuditBus(db_path=db, buffer_path=data / "buf.json")
    bus.emit(EventType.POLICY_DENY, {"agent_id": "a"}, tool_name="first")
    os.rmdir(db)
    bus.emit(EventType.POLICY_DENY, {"agent_id": "a"}, tool_name="second")
    assert [r["tool_name"] for r in bus.query({})] == ["second"]
    assert "first" in (data / "buf.json").read_text()


@pytest.mark.parametrize("gate", ["1", ""])
def test_session_start_shows_that_the_write_gate_refuses_the_records(tmp_path, gate):
    env = {"HOME": str(tmp_path), "PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1",
           "CLAUDE_PLUGIN_ROOT": str(ROOT), "GOVERNANCE_DATA_DIR": str(tmp_path / "data"),
           "GOVERNANCE_LEGACY_ROOTS": "", "GOVERNANCE_AUDIT_REQUIRE_TOKEN": gate}
    p = subprocess.run([sys.executable, str(ROOT / "hooks" / "session_start.py")],
                       input=json.dumps({"session_id": "s1"}), capture_output=True, text=True,
                       env=env, timeout=60, cwd=str(tmp_path))
    shown = json.loads(p.stdout).get("systemMessage", "")
    assert ("audit records are refused" in shown) is bool(gate), (shown, p.stderr[-400:])
