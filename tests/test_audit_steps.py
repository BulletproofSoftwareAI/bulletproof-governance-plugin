"""Every step of a session lands on the audit chain: the audit_step hook (prompt, tool
call, tool result, harness refusal, stop) and the PreToolUse governance hooks (decision,
refusal, gate verdict), each keyed by session_id, tool_use_id and a timestamp."""

import hashlib
import importlib.util
import io
import json
import sqlite3
import subprocess
import sys
from contextlib import redirect_stdout
from pathlib import Path

import pytest

from governance.lib import audit_chain as ac
from governance.lib import singletons
from governance.lib.audit_bus import AuditBus

ROOT = Path(__file__).resolve().parent.parent
HOOK = ROOT / "hooks" / "audit_step.py"
SID = "57e95000-0000-4000-8000-000000000001"


def _step(env_extra=None, **payload):
    payload.setdefault("session_id", SID)
    payload.setdefault("cwd", "/")
    import os
    env = dict(os.environ, CLAUDE_PLUGIN_ROOT=str(ROOT), **(env_extra or {}))
    r = subprocess.run([sys.executable, str(HOOK)], input=json.dumps(payload),
                       capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0 and json.loads(r.stdout) == {}, r.stderr
    return r


def _rows():
    from governance.lib import paths
    c = sqlite3.connect(str(paths.data_dir() / "audit.db"))
    c.row_factory = sqlite3.Row
    return [dict(r) for r in c.execute("SELECT * FROM audit_events ORDER BY chain_seq")], c


def test_each_hook_event_maps_to_its_step_type():
    _step(hook_event_name="UserPromptSubmit", prompt="hello", prompt_id="p-1")
    _step(hook_event_name="PreToolUse", tool_name="Read", tool_input={"file_path": "/x"},
          tool_use_id="toolu_1")
    _step(hook_event_name="PostToolUse", tool_name="Read", tool_input={"file_path": "/x"},
          tool_response={"content": "data"}, tool_use_id="toolu_1", duration_ms=12)
    _step(hook_event_name="PostToolUseFailure", tool_name="Bash", tool_input={"command": "x"},
          tool_use_id="toolu_2", error="Exit code 1", is_interrupt=False)
    _step(hook_event_name="PermissionDenied", tool_name="Bash", tool_input={"command": "y"},
          tool_use_id="toolu_3", reason="[Irreversible]")
    _step(hook_event_name="Stop", stop_hook_active=False, last_assistant_message="bye")
    _step(hook_event_name="SessionStart")  # not a step type: nothing written
    rows, c = _rows()
    got = [(r["event_type"], r["outcome"], r["tool_use_id"]) for r in rows]
    assert got == [("prompt", "info", None), ("tool_call", "info", "toolu_1"),
                   ("tool_result", "info", "toolu_1"), ("tool_result", "error", "toolu_2"),
                   ("refusal", "deny", "toolu_3"), ("stop", "info", None)]
    for r in rows:
        assert r["audit_session_id"] == SID and r["build_id"] == SID
        assert ac.chain_ts(r["timestamp"]).endswith("Z")
    detail = json.loads(rows[0]["detail"])
    assert detail["prompt_id"] == "p-1" and detail["hook_event"] == "UserPromptSubmit"
    assert json.loads(rows[2]["detail"])["duration_ms"] == 12
    assert json.loads(rows[3]["detail"])["is_error"] is True
    assert json.loads(rows[4]["detail"])["reason"] == "[Irreversible]"
    payloads = {r["sha256"]: r["content"] for r in c.execute("SELECT * FROM audit_payloads")}
    assert payloads[rows[0]["payload_sha256"]] == "hello"
    assert payloads[rows[3]["payload_sha256"]] == "Exit code 1"
    res = ac.verify(c)
    assert res["ok"] and res["checkpoints"] >= 1  # Stop writes a checkpoint


def test_build_id_comes_from_the_environment_or_the_conductor_run(tmp_path):
    _step({"BP_BUILD_ID": "ci-run-42"}, hook_event_name="UserPromptSubmit", prompt="a")
    proj = tmp_path / "proj"
    (proj / "sub").mkdir(parents=True)
    (proj / ".git").mkdir()
    (proj / "conductor-state.json").write_text(json.dumps(
        {"governance": {"audit_session_id": "c0ffee00-0000-4000-8000-00000000b11d"}}))
    _step(hook_event_name="UserPromptSubmit", prompt="b", cwd=str(proj / "sub"))
    rows, _ = _rows()
    assert [r["build_id"] for r in rows] == ["ci-run-42", "c0ffee00-0000-4000-8000-00000000b11d"]


def test_secrets_are_redacted_and_long_content_clipped():
    secret = "AKIA" + "ABCDEFGHIJKLMNOP"
    _step({"GOVERNANCE_AUDIT_PAYLOAD_MAX": "300"}, hook_event_name="PreToolUse",
          tool_name="Bash", tool_input={"command": "echo " + secret + " " + "x" * 2000},
          tool_use_id="toolu_9")
    rows, c = _rows()
    content = c.execute("SELECT content FROM audit_payloads").fetchone()[0]
    assert secret not in content and "[REDACTED]" in content
    assert content.endswith("[... clipped]") and len(content.encode()) < 400
    detail = json.loads(rows[0]["detail"])
    assert detail["truncated"] is True and detail["content_bytes"] > 2000


def test_hash_only_mode_stores_no_text():
    _step({"GOVERNANCE_AUDIT_CONTENT": "hash"}, hook_event_name="UserPromptSubmit",
          prompt="private words")
    rows, c = _rows()
    assert rows[0]["payload_sha256"] is None
    assert c.execute("SELECT COUNT(*) FROM audit_payloads").fetchone()[0] == 0
    assert json.loads(rows[0]["detail"])["content_bytes"] == len("private words")


def test_unwritable_store_is_reported_not_silent(tmp_path):
    bad = tmp_path / "not-a-dir"
    bad.write_text("x")
    r = _step({"GOVERNANCE_AUDIT_DB": str(bad / "audit.db")},
              hook_event_name="UserPromptSubmit", prompt="hi")
    assert "governance:" in r.stderr


def _bus_here(monkeypatch, tmp_path):
    bus = AuditBus(db_path=tmp_path / "audit.db", buffer_path=tmp_path / "b.json")
    monkeypatch.setattr(singletons, "_audit_bus", bus)
    return bus


def _load_gate():
    spec = importlib.util.spec_from_file_location("_agh_audit", ROOT / "hooks" / "approval_gate_hook.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("decision", ["deny", "allow"])
def test_approval_gate_verdict_is_recorded(decision, monkeypatch, tmp_path):
    _bus_here(monkeypatch, tmp_path)
    mod = _load_gate()
    monkeypatch.setattr(mod, "is_outbound", lambda *_a, **_k: True)
    monkeypatch.setattr(mod, "evaluate", lambda *_a, **_k: {
        "decision": decision, "reason": "because", "sha256": ""})
    payload = {"tool_name": "Artifact", "tool_input": {}, "session_id": SID,
               "tool_use_id": "toolu_G"}
    monkeypatch.setattr(mod.sys, "stdin", io.StringIO(json.dumps(payload)))
    buf = io.StringIO()
    with redirect_stdout(buf), pytest.raises(SystemExit):
        mod.main()
    c = sqlite3.connect(str(tmp_path / "audit.db"))
    rows = c.execute("SELECT event_type, outcome, tool_use_id, audit_session_id, detail "
                     "FROM audit_events").fetchall()
    assert len(rows) == 1
    et, outcome, tuid, sid, detail = rows[0]
    assert (et, outcome, tuid, sid) == ("gate_verdict", decision, "toolu_G", SID)
    assert json.loads(detail)["gate"] == "approval_gate"
    out = buf.getvalue().strip()
    assert (json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny") \
        if decision == "deny" else out == ""


def test_audit_failure_never_changes_the_gate_verdict(monkeypatch, tmp_path):
    mod = _load_gate()

    class Broken:
        def emit(self, *a, **k):
            raise RuntimeError("store down")
    monkeypatch.setattr(singletons, "_audit_bus", Broken())
    monkeypatch.setattr(mod, "is_outbound", lambda *_a, **_k: True)
    monkeypatch.setattr(mod, "evaluate", lambda *_a, **_k: {
        "decision": "deny", "reason": "no", "sha256": ""})
    monkeypatch.setattr(mod.sys, "stdin", io.StringIO(json.dumps(
        {"tool_name": "Artifact", "tool_input": {}})))
    buf = io.StringIO()
    with redirect_stdout(buf), pytest.raises(SystemExit):
        mod.main()
    assert json.loads(buf.getvalue())["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_pre_tool_check_records_decision_and_refusal(tmp_path):
    import os
    env = dict(os.environ, CLAUDE_PLUGIN_ROOT=str(ROOT))
    hook = ROOT / "hooks" / "pre_tool_check.py"
    allow = {"session_id": SID, "tool_name": "Bash", "tool_input": {"command": "ls"},
             "tool_use_id": "toolu_ok", "cwd": "/"}
    r = subprocess.run([sys.executable, str(hook)], input=json.dumps(allow),
                       capture_output=True, text=True, env=env, timeout=60)
    assert json.loads(r.stdout) == {}
    deny = dict(allow, tool_use_id="toolu_no")
    r = subprocess.run([sys.executable, str(hook)], input=json.dumps(deny),
                       capture_output=True, text=True, timeout=60,
                       env=dict(env, CLAUDE_AGENT_ID="agent-without-manifest"))
    assert json.loads(r.stdout)["decision"] == "block"
    rows, c = _rows()
    by = {(r["tool_use_id"], r["event_type"]): r for r in rows}
    assert by[("toolu_ok", "decision")]["outcome"] == "allow"
    assert by[("toolu_no", "refusal")]["outcome"] == "deny"
    # The policy engine's own rows for the call carry its tool_use_id too.
    assert ("toolu_no", "policy_deny") in by
    assert ac.verify(c)["ok"]


def test_a_stuck_audit_store_does_not_hold_the_pre_tool_verdict(monkeypatch, capsys):
    """The decision record is bounded: a store that never answers costs AUDIT_BUDGET_S, and
    the verdict is printed unchanged with a note on stderr."""
    import threading
    import time
    release = threading.Event()

    class Stuck:
        def emit(self, *a, **k):
            release.wait(30)

    monkeypatch.setattr(singletons, "_audit_bus", Stuck())
    spec = importlib.util.spec_from_file_location("_ptc_audit", ROOT / "hooks" / "pre_tool_check.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "AUDIT_BUDGET_S", 0.3)
    t0 = time.monotonic()
    try:
        mod._finish({"decision": "block", "reason": "x"}, {"agent_id": "a"}, "Bash", "deny", "x")
    finally:
        release.set()
    assert time.monotonic() - t0 < 2
    out = capsys.readouterr()
    assert json.loads(out.out) == {"decision": "block", "reason": "x"}
    assert "not audited within" in out.err


def _audit_step_module():
    spec = importlib.util.spec_from_file_location("_audit_step_mod", HOOK)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# Synthetic values, assembled so no literal token sits in the source.
_V = "Zq9" + "x7Lm2" * 6
_SECRET_CASES = [
    "export OPENAI_API_KEY=" + "sk-" + "proj-" + _V,
    "GITHUB_TOKEN=" + "gh" + "p_" + _V,
    {"content": "DB_PASS" + "WORD=" + _V, "file_path": "/tmp/.env"},
    {"api_key": "sk-" + _V},
    {"headers": {"X-Api-Key": _V}},
    "git clone https://" + "gh" + "p_" + _V + "@github.com/o/r.git",
    "postgres://app:" + _V + "@db:5432/app",
    "curl -H 'Authorization: Bearer " + _V + "' https://x",
    "slack " + "xo" + "xb-" + _V,
    "-----BEGIN OPENSSH PRIVATE KEY-----\n" + _V + "\n-----END OPENSSH PRIVATE KEY-----",
    "client_secret: '" + _V + " with spaces'",
    "eyJ" + _V[:12] + "." + _V[:12] + "." + _V[:12],
]


@pytest.mark.parametrize("value", _SECRET_CASES, ids=range(len(_SECRET_CASES)))
def test_common_secret_shapes_are_redacted(value):
    mod = _audit_step_module()
    stored, detail = mod.content_fields(value)
    assert _V not in stored and _V[:12] not in stored, stored
    assert "[REDACTED]" in stored
    assert detail["content_sha256"] == hashlib.sha256(stored.encode()).hexdigest()


def test_redaction_keeps_ordinary_content():
    mod = _audit_step_module()
    text = 'max_tokens: 4096, author: someone, {"file_path": "/src/app.py", "limit": 20}'
    assert mod.content_fields(text)[0] == text


def test_a_secret_on_the_clip_edge_is_not_stored_in_part(monkeypatch):
    mod = _audit_step_module()
    monkeypatch.setenv("GOVERNANCE_AUDIT_PAYLOAD_MAX", "300")
    key = "-----BEGIN RSA PRIVATE KEY-----\n" + _V * 400 + "\n-----END RSA PRIVATE KEY-----"
    stored, detail = mod.content_fields("x" * 280 + key)
    assert detail["truncated"] and _V[:12] not in stored


def test_redaction_time_is_bounded_on_large_output():
    import time
    mod = _audit_step_module()
    blob = "A" * 4_000_000  # one long run of name characters
    t0 = time.monotonic()
    stored, detail = mod.content_fields(blob)
    assert time.monotonic() - t0 < 2
    assert detail["truncated"] and detail["content_bytes"] == 4_000_000
