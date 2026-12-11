"""governance-audit export: one session or build as bp-chain v1 JSONL (self-verifying,
other sessions elided) or as a Markdown report; verify --export checks a file offline."""

import json
import sqlite3
import subprocess
import sys
from pathlib import Path

from governance.lib import audit_chain as ac
from governance.lib.audit_bus import AuditBus, EventType

ROOT = Path(__file__).resolve().parent.parent
CLI = [sys.executable, str(ROOT / "scripts" / "governance-audit")]
S1 = "aaaaaaaa-0000-4000-8000-0000000000e1"
S2 = "aaaaaaaa-0000-4000-8000-0000000000e2"


def _seed(tmp_path):
    bus = AuditBus(db_path=tmp_path / "audit.db", buffer_path=tmp_path / "b.json")
    m1 = {"agent_id": "a", "audit_session_id": S1, "build_id": "build-1"}
    m2 = {"agent_id": "a", "audit_session_id": S2, "build_id": "build-2"}
    bus.emit(EventType.PROMPT, m1, outcome="info",
             payload="pipe | newline\n<script>alert(1)</script>")
    bus.emit(EventType.PROMPT, m2, outcome="info", payload="the other session's secret plan")
    bus.emit(EventType.TOOL_CALL, m1, outcome="info", tool_name="Bash", tool_use_id="toolu_1",
             payload='{"command": "ls"}')
    bus.emit(EventType.REFUSAL, m1, outcome="deny", tool_name="Bash", tool_use_id="toolu_2",
             detail={"hook": "pre_tool_check", "action": "deny", "reason": "nope"})
    bus.emit(EventType.TOOL_RESULT, m2, outcome="info", tool_name="Read", tool_use_id="toolu_3")
    return tmp_path / "audit.db"


def _run(*args):
    return subprocess.run(CLI + list(args), capture_output=True, text=True)


def test_jsonl_export_of_one_session(tmp_path):
    db = _seed(tmp_path)
    out = tmp_path / "s1.jsonl"
    r = _run("export", "--session", S1, "--format", "jsonl", "--out", str(out), "--db", str(db))
    assert r.returncode == 0, r.stderr
    lines = [json.loads(x) for x in out.read_text().splitlines()]
    rows = [x for x in lines if "seq" in x]
    cps = [x for x in lines if x.get("kind") == "chain" and "seq" not in x]
    assert [x["seq"] for x in rows] == [1, 2, 3, 4, 5]
    full = [x for x in rows if not x.get("elided")]
    assert [x["session_id"] for x in full] == [S1, S1, S1]
    assert [x["kind"] for x in full] == ["prompt", "tool_call", "refusal"]
    assert full[1]["tool_use_id"] == "toolu_1" and full[2]["outcome"] == "deny"
    assert all(set(x) == {"seq", "prev_hash", "hash", "elided"} for x in rows if x.get("elided"))
    # Nothing of the other session leaks: not its content, not its ids.
    text = out.read_text()
    assert S2 not in text and "secret plan" not in text and "build-2" not in text
    # Every line is canonical JSON and every full row hashes to its stored hash.
    for line in out.read_text().splitlines():
        assert ac.canonical_bytes(json.loads(line)).decode() == line
    for x in full:
        assert ac.row_hash(x) == x["hash"]
    assert cps and cps[-1]["size"] == 5  # export writes a checkpoint first
    v = _run("verify", "--export", str(out))
    assert v.returncode == 0 and "export OK" in v.stdout


def test_export_by_build(tmp_path):
    db = _seed(tmp_path)
    r = _run("export", "--build", "build-2", "--db", str(db), "--no-checkpoint")
    assert r.returncode == 0
    full = [json.loads(x) for x in r.stdout.splitlines()
            if "seq" in x and '"elided"' not in x]
    assert [x["session_id"] for x in full] == [S2, S2]


def test_edited_export_fails_offline_verify(tmp_path):
    db = _seed(tmp_path)
    out = tmp_path / "s1.jsonl"
    _run("export", "--session", S1, "--out", str(out), "--db", str(db))
    lines = out.read_text().splitlines()
    for i, line in enumerate(lines):
        if '"refusal"' in line:
            lines[i] = line.replace('"deny"', '"allow"')
    bad = tmp_path / "bad.jsonl"
    bad.write_text("\n".join(lines) + "\n")
    v = _run("verify", "--export", str(bad))
    assert v.returncode == 1 and "row 4: content does not match its hash" in v.stdout
    dropped = tmp_path / "dropped.jsonl"
    kept = [x for x in out.read_text().splitlines() if json.loads(x).get("seq") != 2]
    assert len(kept) == len(out.read_text().splitlines()) - 1
    dropped.write_text("\n".join(kept) + "\n")
    v = _run("verify", "--export", str(dropped))
    assert v.returncode == 1 and "deleted, inserted or reordered" in v.stdout


def test_markdown_export_escapes_content(tmp_path):
    db = _seed(tmp_path)
    out = tmp_path / "s1.md"
    r = _run("export", "--session", S1, "--format", "md", "--out", str(out), "--db", str(db))
    assert r.returncode == 0
    md = out.read_text()
    assert "Chain: **intact**" in md and "Rows in this session: 3" in md
    table = [x for x in md.splitlines() if x.startswith("| ") and "seq" not in x]
    assert len(table) == 3
    assert all(x.count(" | ") == 7 for x in table)  # a pipe in content cannot add a cell
    assert "<script>" not in md and "&lt;script&gt;" in md
    assert "secret plan" not in md


def test_payload_sidecar(tmp_path):
    db = _seed(tmp_path)
    side = tmp_path / "payloads.jsonl"
    _run("export", "--session", S1, "--out", str(tmp_path / "x.jsonl"), "--payloads", str(side),
         "--db", str(db))
    items = [json.loads(x) for x in side.read_text().splitlines()]
    import hashlib
    assert len(items) == 2
    for it in items:
        assert hashlib.sha256(it["content"].encode()).hexdigest() == it["sha256"]


def test_export_of_a_broken_chain_still_writes_but_fails(tmp_path):
    db = _seed(tmp_path)
    c = sqlite3.connect(str(db))
    c.execute("DROP TRIGGER audit_events_no_update")
    c.execute("UPDATE audit_events SET tool_name = 'Write' WHERE chain_seq = 3")
    c.commit()
    out = tmp_path / "s1.jsonl"
    r = _run("export", "--session", S1, "--out", str(out), "--db", str(db), "--no-checkpoint")
    assert r.returncode == 1 and "broken at seq 3" in r.stderr
    assert out.is_file()


def test_export_needs_one_scope(tmp_path):
    db = _seed(tmp_path)
    assert _run("export", "--db", str(db)).returncode == 2
    assert _run("export", "--session", S1, "--build", "b", "--db", str(db)).returncode == 2
    assert _run("verify", "--db", str(tmp_path / "missing.db")).returncode == 2


def test_external_checkpoint_file_round_trip(tmp_path):
    db = _seed(tmp_path)
    anchor = tmp_path / "anchor.jsonl"
    r = _run("checkpoint", "--db", str(db), "--out", str(anchor))
    assert r.returncode == 0 and json.loads(anchor.read_text())["size"] == 5
    v = _run("verify", "--db", str(db), "--checkpoint", str(anchor))
    assert v.returncode == 0 and "checkpoints: 2" in v.stdout  # the DB's own copy + the file
