"""The delegation breadth cap counts per Claude Code session.

hooks/pre_tool_check.py sends every `Agent`/`Task` dispatch to the trust broker, which
denies once `max_delegation_count` (50 in the shipped state/manifests/unknown.yaml) allowed
delegation events exist for the source agent in the current audit session. The session
used to come only from <data>/session-state.json, which nothing in the default hooks.json
rewrites (SessionStart is not armed) and which the legacy migration copied over. So:
  * a data dir holding an old audit_session_id locked every later session out after 50
    dispatches in total, for good;
  * a fresh install had no id at all, and the cap never fired.
The session now comes from the hook payload's `session_id`, as Claude Code sends it, and
the file is only the fallback for a payload without one.
"""
import importlib.util
import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
HOOK = ROOT / "hooks" / "pre_tool_check.py"
CAP = 50  # max_delegation_count in the shipped state/manifests/unknown.yaml


def _dispatch(sid, i=0):
    payload = {"tool_name": "Agent",
               "tool_input": {"subagent_type": "general-purpose",
                              "description": "d%d" % i, "prompt": "p%d" % i}}
    if sid is not None:
        payload["session_id"] = sid
    return payload


@pytest.fixture()
def data(tmp_path, monkeypatch):
    d = tmp_path / "data"
    monkeypatch.setenv("GOVERNANCE_DATA_DIR", str(d))
    monkeypatch.setenv("GOVERNANCE_LEGACY_ROOTS", "")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    for var in ("GOVERNANCE_POLICY_DIR", "CLAUDE_AGENT_ID", "GOVERNANCE_MANIFESTS_DIR",
                "GOVERNANCE_AUDIT_DB", "CLAUDE_PLUGIN_DATA", "CLAUDE_PLUGIN_ROOT",
                "GOVERNANCE_HUMAN_GATE_MODE"):
        monkeypatch.delenv(var, raising=False)
    from governance.lib import singletons
    for name in ("_registry", "_audit_bus", "_policy_engine", "_trust_broker"):
        monkeypatch.setattr(singletons, name, None)
    return d


@pytest.fixture()
def hook(data, monkeypatch, capsys):
    """Run hooks/pre_tool_check.py's main() in this process (fast enough for 50+ calls)."""
    spec = importlib.util.spec_from_file_location("_ptc_session_scope", HOOK)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    def run(payload):
        monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
        mod.main()
        return json.loads(capsys.readouterr().out or "{}")
    return run


def _hook_subprocess(data, payload):
    """The hook exactly as Claude Code runs it: a child process, JSON on stdin."""
    env = {k: v for k, v in os.environ.items()
           if k not in ("GOVERNANCE_POLICY_DIR", "CLAUDE_AGENT_ID", "CLAUDE_PLUGIN_ROOT")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    p = subprocess.run([sys.executable, str(HOOK)], input=json.dumps(payload),
                       capture_output=True, text=True, timeout=60, env=env)
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout or "{}")


def _seed_allowed_delegations(data, sid, n):
    from governance.lib.audit_bus import AuditBus, EventType
    from governance.lib import paths
    bus = AuditBus(db_path=paths.audit_db_path(), buffer_path=paths.audit_buffer_path())
    src = {"agent_id": "unknown", "audit_session_id": sid}
    for i in range(n):
        bus.emit(EventType.DELEGATION_EVENT, src, target_agent_id="general-purpose",
                 outcome="allow")
    assert len(bus.query({"event_type": "delegation_event", "agent_id": "unknown",
                          "audit_session_id": sid, "outcome": "allow"}, limit=n + 1)) == n


def _blocked_by_cap(out):
    return out.get("decision") == "block" and "Delegation breadth limit" in out.get("reason", "")


def test_migrated_session_state_does_not_lock_out_a_new_session(data):
    """Old state: session-state.json carries an id that already has CAP dispatches.
    A new Claude Code session dispatches normally (it was blocked "(50/50)")."""
    data.mkdir(parents=True, exist_ok=True)
    (data / "session-state.json").write_text(json.dumps({"audit_session_id": "FIXED"}))
    _seed_allowed_delegations(data, "FIXED", CAP)
    assert _hook_subprocess(data, _dispatch("S1")) == {}
    # Control: a payload with no session_id still falls back to the file, and is capped.
    assert _blocked_by_cap(_hook_subprocess(data, _dispatch(None)))


def test_fresh_install_caps_the_51st_dispatch(hook):
    """Fresh data dir, default hooks (no SessionStart): the cap is enforced per session
    (it never fired: the events had no session id to count under)."""
    for i in range(CAP):
        assert hook(_dispatch("S1", i)) == {}, i
    out = hook(_dispatch("S1", CAP))
    assert _blocked_by_cap(out), out
    assert "(%d/%d)" % (CAP, CAP) in out["reason"]


def test_a_new_session_starts_a_new_count(data, hook):
    """With an id in session-state.json (SessionStart armed once, then not), one session
    reaching the cap does not block the next one."""
    data.mkdir(parents=True, exist_ok=True)
    (data / "session-state.json").write_text(json.dumps({"audit_session_id": "FIXED"}))
    for i in range(CAP):
        assert hook(_dispatch("S1", i)) == {}, i
    assert _blocked_by_cap(hook(_dispatch("S1", CAP)))
    assert hook(_dispatch("S2", 0)) == {}
    assert hook(_dispatch("S2", 1)) == {}


@pytest.mark.parametrize("payload,state,want", [
    ({"session_id": "S1"}, {"audit_session_id": "FIXED"}, "S1"),
    ({"session_id": "  S1 "}, {}, "S1"),
    ({}, {"audit_session_id": "FIXED"}, "FIXED"),
    ({"session_id": ""}, {"audit_session_id": "FIXED"}, "FIXED"),
    ({"session_id": 7}, {"audit_session_id": "FIXED"}, "FIXED"),
    ({"session_id": "x" * 129}, {"audit_session_id": "FIXED"}, "FIXED"),
    ({}, {}, None),
    ("not a dict", {"audit_session_id": "FIXED"}, "FIXED"),
])
def test_session_id_for(payload, state, want):
    from governance.lib.singletons import session_id_for
    assert session_id_for(payload, state) == want


@pytest.mark.parametrize("payload,fixed", [('{"session_id": "S1", "source": "startup"}', True),
                                           ("", False)])
def test_session_start_records_the_claude_session(data, payload, fixed):
    """session_start.py stamps Claude Code's session id (the key the other hooks use), so a
    manifest it registers is found by them; a fresh uuid only when the input has none."""
    env = {k: v for k, v in os.environ.items() if k != "CLAUDE_PLUGIN_ROOT"}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    p = subprocess.run([sys.executable, str(ROOT / "hooks" / "session_start.py")], input=payload,
                       capture_output=True, text=True, timeout=60, env=env)
    assert p.returncode == 0, p.stderr
    sid = json.loads((data / "session-state.json").read_text())["audit_session_id"]
    assert (sid == "S1") is fixed and len(sid) > 0
