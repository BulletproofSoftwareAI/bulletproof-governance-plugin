"""The delegation limit when the count cannot be read, the content of the missing-record report,
and the wait bounds of the two hooks that are not registered by default."""
import importlib.util
import io
import json
import os
import sqlite3
import subprocess
import sys
import time
import types
from contextlib import contextmanager
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = """agent_id: limited
manifest_id: l
manifest_version: "1.0.0"
trust_level: 5
data_classification: restricted
permitted_tools: ["*"]
permitted_delegations: ["*"]
human_required: false
max_autonomy_depth: 10
max_delegation_count: %d
"""


def _delegate(tmp_path, limit=1, **extra):
    """One Agent call of the agent `limited` through the real hook."""
    (tmp_path / "man").mkdir(exist_ok=True)
    (tmp_path / "man" / "limited.yaml").write_text(MANIFEST % limit)
    env = {"HOME": str(tmp_path), "PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1",
           "CLAUDE_PLUGIN_ROOT": str(ROOT), "GOVERNANCE_DATA_DIR": str(tmp_path / "data"),
           "GOVERNANCE_LEGACY_ROOTS": "", "GOVERNANCE_MANIFESTS_DIR": str(tmp_path / "man"),
           "CLAUDE_AGENT_ID": "limited"}
    env.update(extra)
    payload = {"session_id": "s1", "tool_name": "Agent", "tool_use_id": "t",
               "tool_input": {"subagent_type": "worker", "prompt": "x"}}
    p = subprocess.run([sys.executable, str(ROOT / "hooks" / "pre_tool_check.py")],
                       input=json.dumps(payload), capture_output=True, text=True, env=env,
                       timeout=60, cwd=str(tmp_path))
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout), p.stderr


@contextmanager
def _locked(db, mode):
    lock = sqlite3.connect(db, isolation_level=None)
    if mode == "EXCLUSIVE":  # also keeps readers out of a WAL store
        lock.execute("PRAGMA locking_mode=EXCLUSIVE")
    lock.execute("BEGIN %s" % mode)
    try:
        yield
    finally:
        lock.execute("ROLLBACK")
        lock.close()


def _unread(out):
    return out.get("decision") == "block" and "could not be read" in out["reason"]


def _at_limit(out, text):
    return out.get("decision") == "block" and "limit reached (%s)" % text in out["reason"]


def test_new_installation_counts_from_zero_up_to_the_limit(tmp_path):
    """No store yet is zero; the calls below the limit pass, the next one does not."""
    assert not (tmp_path / "data").exists()
    assert _delegate(tmp_path, 2)[0] == {}
    assert _delegate(tmp_path, 2)[0] == {}
    assert _at_limit(_delegate(tmp_path, 2)[0], "2/2")


@pytest.mark.parametrize("limit", [1, 5])
def test_locked_store_refuses_a_delegation_it_cannot_count(tmp_path, limit):
    assert _delegate(tmp_path, limit)[0] == {}
    with _locked(tmp_path / "data" / "audit.db", "EXCLUSIVE"):
        out, err = _delegate(tmp_path, limit)
    assert _unread(out) and "try again" in out["reason"].lower(), (out, err[-400:])
    # The lock is gone: the limit counts again.
    out = _delegate(tmp_path, limit)[0]
    assert _at_limit(out, "1/1") if limit == 1 else out == {}


def test_store_that_is_no_database_refuses_a_delegation(tmp_path):
    bad = tmp_path / "audit.db"
    bad.write_text("this is not a database, and it is long enough to be read as one\n" * 20)
    out, err = _delegate(tmp_path, 5, GOVERNANCE_AUDIT_DB=str(bad))
    assert _unread(out), (out, err[-400:])


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file")
def test_store_without_read_permission_refuses_a_delegation(tmp_path):
    folder = tmp_path / "db"
    folder.mkdir()
    db = str(folder / "audit.db")
    assert _delegate(tmp_path, 5, GOVERNANCE_AUDIT_DB=db)[0] == {}
    folder.chmod(0)
    try:
        out, err = _delegate(tmp_path, 5, GOVERNANCE_AUDIT_DB=db)
    finally:
        folder.chmod(0o700)
    assert _unread(out), (out, err[-400:])


def test_delegations_waiting_in_the_buffer_count(tmp_path):
    """A write lock leaves the store readable, but new records go to the buffer."""
    assert _delegate(tmp_path, 2)[0] == {}
    with _locked(tmp_path / "data" / "audit.db", "IMMEDIATE"):
        assert _delegate(tmp_path, 2)[0] == {}
        assert "delegation_event" in (tmp_path / "data" / "audit-buffer.json").read_text()
        assert _at_limit(_delegate(tmp_path, 2)[0], "2/2")
    assert _at_limit(_delegate(tmp_path, 2)[0], "2/2")  # replayed: counted once


def test_the_count_ignores_other_events_and_counts_a_replayed_one_once(tmp_path):
    from governance.lib.audit_bus import AuditBus, EventType
    bus = AuditBus(db_path=tmp_path / "a.db", buffer_path=tmp_path / "buf.json")
    mine = {"agent_id": "a", "audit_session_id": "s"}
    bus.emit(EventType.DELEGATION_EVENT, mine, outcome="allow")
    row = bus.query({})[0]
    (tmp_path / "buf.json").write_text("".join(json.dumps(e) + "\n" for e in (
        row, dict(row, event_id="n1"), dict(row, event_id="n2", outcome="deny"),
        dict(row, event_id="n3", agent_id="b"), dict(row, event_id="n4", audit_session_id="t"),
        dict(row, event_id="n5", event_type="tool_invoked"))) + "[]\n{cut off")
    (tmp_path / "buf.replaying").write_text(json.dumps(dict(row, event_id="n6")) + "\n")
    assert bus.count_delegations("a", "s", 10) == 3  # the row, n1, n6


# ---------- the report of a missing record ----------

@pytest.fixture
def report(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("GOVERNANCE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("GOVERNANCE_LEGACY_ROOTS", "")
    log = tmp_path / "data" / "logs" / "pre-tool-check-failopen.log"

    def run(tool, why="why"):
        from governance.lib.audit_bus import EventType, record_decision

        class Bus:
            def emit(self, *a, **k):
                raise RuntimeError(why)
        record_decision(Bus(), EventType.POLICY_DENY, {}, tool_name=tool)
        return capsys.readouterr().err, log.read_text(encoding="utf-8")
    run.log = log
    return run


@pytest.mark.parametrize("mark", ["\n", "\r", "\x1b", "\x85", "\u2028", "\u202e"])
def test_report_is_one_line_of_printable_text(report, mark):
    for text in report("Bash%sgovernance: forged" % mark, "a%sb" % mark):
        assert text.count("\n") == 1 and mark not in text.rstrip("\n"), repr(text)
        # A format character withholds the whole text.
        assert ("[text withheld]" if mark == "\u202e" else "for Bash governance: forged") in text


def test_report_is_short(report):
    for text in report("T" * 5000, "W " * 2500):
        assert len(text) < 1000 and "not recorded (RuntimeError: W W W" in text, len(text)


def test_report_holds_no_secret(report):
    made_up = "made-up-value-4711"
    for text in report("pass" + "word=" + made_up, "x" * 200 + " api_" + "key: " + made_up):
        assert "made-up" not in text and "[REDACTED]" in text


def test_report_holds_no_part_of_a_secret(report):
    """A character that is not shown, inside a value or its name, does not hide the rest of it."""
    for text in report("pass\u200bword=made-up\u200b-value-4711", "api_" + "key: made\u2060-up-value"):
        assert "made" not in text and "value" not in text, repr(text)
    for text in report("word\u200bAK" + "IAABCDEFGHIJKLMNOP", "why"):  # parts the value from a word
        assert "AK" + "IA" not in text and "[text withheld]" in text, repr(text)
    for tool in ("bearer abcdefghijklmnopqrst\u200bMADEUPREST", "bearer\u200b MADEUPREST",
                 "credential:\u200b MADEUPREST", "credential\u200b : MADEUPREST"):
        for text in report(tool, "why"):
            assert "MADEUP" not in text and "[text withheld]" in text, repr(text)


def test_report_drops_the_word_that_its_length_limit_cuts(report):
    """The start of a value that is cut no longer looks like one."""
    for gap in " \n":
        for text in report("pass" + "word=" + "y" * 4055 + gap + "AK" + "IAABCDEFGHIJKLMNOP", "why"):
            assert "AK" + "IA" not in text and "[REDACTED]" in text, repr(text)


def test_report_log_is_owner_only(report):
    report("Bash")
    assert report.log.stat().st_mode & 0o777 == 0o600
    report.log.chmod(0o644)  # as an earlier version left it
    report("Bash")
    assert report.log.stat().st_mode & 0o777 == 0o600


# ---------- wait bounds ----------

def test_approval_gate_leaves_its_record_in_the_buffer_of_a_locked_store(tmp_path):
    """The gate gives its record two seconds; the bus must reach the buffer before that."""
    data = tmp_path / "data"
    env = {"HOME": str(tmp_path), "PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1",
           "GOVERNANCE_DATA_DIR": str(data), "GOVERNANCE_LEGACY_ROOTS": ""}
    code = ("import importlib.util, sys; s = importlib.util.spec_from_file_location('g', sys.argv[1]); "
            "m = importlib.util.module_from_spec(s); s.loader.exec_module(m); "
            "m._record_verdict('deny', 'because', True)")

    def verdict():
        p = subprocess.run([sys.executable, "-c", code, str(ROOT / "hooks" / "approval_gate_hook.py")],
                           capture_output=True, text=True, env=env, timeout=60, cwd=str(ROOT))
        assert p.returncode == 0, p.stderr
        return p.stderr
    assert "not audited" not in verdict()  # sets the data folder up
    with _locked(data / "audit.db", "EXCLUSIVE"):
        err = verdict()
    assert "not audited" not in err, err
    assert "gate_verdict" in (data / "audit-buffer.json").read_text(encoding="utf-8")


@pytest.mark.parametrize("name, tool, tool_input", [
    ("pre_tool_security", "Bash", {"command": "ls"}),
    ("memory_integrity_hook", "mcp__x__memory_store", {"content": "a note"})])
def test_hook_waits_a_bounded_time_for_a_locked_store(tmp_path, monkeypatch, capsys, name, tool,
                                                      tool_input):
    """Without its bound the hook waits 10 seconds and more, which is its usual timeout."""
    from governance.lib import paths, singletons
    from governance.lib.audit_bus import AuditBus
    db = tmp_path / "data" / "audit.db"
    monkeypatch.setenv("GOVERNANCE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("GOVERNANCE_LEGACY_ROOTS", "")
    paths.ensure_data_dir()  # the one-time setup, which has its own wait
    AuditBus(db_path=db, buffer_path=tmp_path / "other.json")
    monkeypatch.setattr(singletons, "_audit_bus", None)
    reached = []
    checker = types.SimpleNamespace(
        scan=lambda **k: reached.append(1) or [], has_blocking_threat=lambda t: False,
        verify=lambda *a: reached.append(1) or types.SimpleNamespace(blocked=False),
        process_event=lambda *a: None)
    for getter in ("get_threat_detection", "get_identity_lifecycle", "get_guardian_agent",
                   "get_memory_integrity"):
        monkeypatch.setattr(singletons, getter, lambda: singletons.get_audit_bus() and checker)
    monkeypatch.setitem(sys.modules, "governance.lib.security.memory_integrity",
                        types.SimpleNamespace(MemoryEntry=lambda **k: k))
    spec = importlib.util.spec_from_file_location("_wait_" + name, ROOT / "hooks" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(
        {"session_id": "s1", "tool_name": tool, "tool_input": tool_input})))
    with _locked(db, "EXCLUSIVE"):
        start = time.monotonic()
        mod.main()
        took = time.monotonic() - start
    out, err = capsys.readouterr()
    assert reached and "could not be opened" in err, (out, err)  # it did meet the lock
    assert took < 8, took
