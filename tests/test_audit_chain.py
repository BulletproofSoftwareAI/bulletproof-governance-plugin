"""bp-chain v1 on the governance audit trail: format vectors, append, verify, tamper
detection, checkpoints and the in-place migration of existing audit DBs."""

import hashlib
import json
import multiprocessing
import sqlite3
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

from governance.lib import audit_chain as ac
from governance.lib.audit_bus import AuditBus, EventType

ROOT = Path(__file__).resolve().parent.parent
CLI = [sys.executable, str(ROOT / "scripts" / "governance-audit")]
SID = "aaaaaaaa-0000-4000-8000-000000000001"

# The 0.4.1 audit_events schema, verbatim (governance/lib/audit_bus.py at 1dcc445).
SCHEMA_041 = """
CREATE TABLE audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT UNIQUE NOT NULL,
    timestamp TEXT NOT NULL,
    audit_session_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    manifest_id TEXT,
    manifest_version TEXT,
    manifest_hash TEXT,
    trust_level INTEGER,
    data_classification TEXT,
    autonomy_depth_remaining INTEGER,
    tool_name TEXT,
    task_id TEXT,
    target_agent_id TEXT,
    context_hash TEXT,
    detail TEXT,
    outcome TEXT,
    human_user_id TEXT NOT NULL DEFAULT 'system',
    responsible_person TEXT,
    mfa_verified INTEGER NOT NULL DEFAULT 0,
    mfa_method TEXT,
    mfa_timestamp TEXT
);
CREATE INDEX idx_audit_session ON audit_events(audit_session_id);
"""


def _bus(tmp_path) -> AuditBus:
    return AuditBus(db_path=tmp_path / "audit.db", buffer_path=tmp_path / "buffer.json")


def _manifest(sid=SID):
    return {"agent_id": "tester", "audit_session_id": sid, "trust_level": 3}


def _fill(bus, n=5, sid=SID):
    ids = []
    for i in range(n):
        ids.append(bus.emit(EventType.POLICY_CHECK, _manifest(sid), tool_name="Bash",
                            tool_use_id="toolu_%02d" % i, detail={"i": i}))
    return ids


def _conn(tmp_path):
    return sqlite3.connect(str(tmp_path / "audit.db"))


# ---------------------------------------------------------------------------
# Format
# ---------------------------------------------------------------------------
def test_design_test_vectors():
    """§2.4 of the per-build audit view design, computed there with compliance's bpc.core."""
    r1 = {"attrs": {"tool_name": "Bash"}, "build_id": "c0ffee00-0000-4000-8000-00000000b11d",
          "chain": "governance", "outcome": "allow", "prev_hash": ac.GENESIS, "seq": 1,
          "session_id": "4f1c2a9e-1111-4aaa-8bbb-000000000001", "tool_use_id": None,
          "ts": "2026-12-11T06:34:00.500000Z", "type": "policy_check", "v": 1}
    assert ac.canonical_bytes(r1).decode() == (
        '{"attrs":{"tool_name":"Bash"},"build_id":"c0ffee00-0000-4000-8000-00000000b11d",'
        '"chain":"governance","outcome":"allow","prev_hash":"' + "0" * 64 + '","seq":1,'
        '"session_id":"4f1c2a9e-1111-4aaa-8bbb-000000000001","tool_use_id":null,'
        '"ts":"2026-12-11T06:34:00.500000Z","type":"policy_check","v":1}')
    h1 = ac.row_hash(r1)
    assert h1 == "84d7ed95a6e932eb945a489992a7ad9792c9f7af9774e5b8a79a70aa0ab1d4fd"
    r2 = {"attrs": {"rule": "no writes to .env", "tool_name": "Write"},
          "build_id": "c0ffee00-0000-4000-8000-00000000b11d", "chain": "governance",
          "outcome": "deny", "prev_hash": h1, "seq": 2,
          "session_id": "4f1c2a9e-1111-4aaa-8bbb-000000000001", "tool_use_id": "toolu_02",
          "ts": "2026-12-11T06:34:01.750000Z", "type": "policy_deny", "v": 1}
    h2 = ac.row_hash(r2)
    assert h2 == "462dc107a8d5435f8fb708177057ff59389e9dcf4598d04a36c4d62aa0ce9804"
    assert ac.merkle_root([h1, h2]).hex() == \
        "34cecccf43b3f3da7aec8657402808ed9c6eb32c4b407b6693c8b7b1dfbd6642"


def _rfc6962(leaves):
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaves[0]
    k = 1 << ((n - 1).bit_length() - 1)
    return ac.node_hash(_rfc6962(leaves[:k]), _rfc6962(leaves[k:]))


def test_merkle_accumulator_matches_rfc6962_for_every_size():
    acc = ac.MerkleAccumulator()
    leaves = []
    assert acc.root() == _rfc6962([])
    for i in range(70):
        leaf = ac.leaf_hash(hashlib.sha256(str(i).encode()).digest())
        leaves.append(leaf)
        acc.add(leaf)
        assert acc.root() == _rfc6962(leaves), i + 1


def test_canonical_refuses_floats_and_unsafe_ints():
    with pytest.raises(ac.CanonicalError):
        ac.canonical_bytes({"x": 1.5})
    with pytest.raises(ac.CanonicalError):
        ac.canonical_bytes(2 ** 53)


def test_chain_ts_normalises_to_fixed_width_utc():
    assert ac.chain_ts("2026-12-11T06:34:00+00:00") == "2026-12-11T06:34:00.000000Z"
    assert ac.chain_ts("2026-12-11T08:34:00.5+02:00") == "2026-12-11T06:34:00.500000Z"
    assert ac.chain_ts("2026-12-11T06:34:00Z") == "2026-12-11T06:34:00.000000Z"
    # Forms Python 3.9's fromisoformat refuses and 3.11's accepts: one answer under both.
    assert ac.chain_ts("2026-12-11T06:34:00.1234+00:00") == "2026-12-11T06:34:00.123400Z"
    assert ac.chain_ts("2026-12-11T06:34:00+0000") == "2026-12-11T06:34:00.000000Z"
    assert ac.chain_ts("2026-12-11T06:34:00.1Z") == "2026-12-11T06:34:00.100000Z"
    # Kept as written: no zone, an impossible date, one that leaves year 9999 in UTC.
    for kept in ("2026-12-11T06:34:00", "2026-02-30T00:00:00Z", "t",
                 "9999-12-31T23:30:00-05:00", "0001-01-01T00:30:00+01:00"):
        assert ac.chain_ts(kept) == kept
    assert ac.chain_ts("not a time") == "not a time"


# ---------------------------------------------------------------------------
# Append and verify
# ---------------------------------------------------------------------------
def test_rows_form_a_contiguous_chain(tmp_path):
    bus = _bus(tmp_path)
    _fill(bus, 6)
    c = _conn(tmp_path)
    rows = c.execute("SELECT chain_seq, prev_hash, row_hash, tool_use_id, audit_session_id "
                     "FROM audit_events ORDER BY chain_seq").fetchall()
    assert [r[0] for r in rows] == list(range(1, 7))
    assert rows[0][1] == ac.GENESIS
    for a, b in zip(rows, rows[1:]):
        assert b[1] == a[2]
    assert rows[3][3] == "toolu_03" and rows[3][4] == SID
    res = ac.verify(c)
    assert res["ok"] and res["size"] == 6 and res["head"] == rows[-1][2]


def test_every_column_is_covered_by_the_hash(tmp_path):
    bus = _bus(tmp_path)
    _fill(bus, 3)
    for col, value in (("outcome", "deny"), ("tool_name", "Write"), ("audit_session_id", "x"),
                       ("detail", "{}"), ("timestamp", "2020-01-01T00:00:00+00:00"),
                       ("trust_level", 5), ("tool_use_id", "toolu_zz"), ("build_id", "b")):
        c = _conn(tmp_path)
        c.execute("DROP TRIGGER IF EXISTS audit_events_no_update")
        old = c.execute("SELECT %s FROM audit_events WHERE chain_seq = 2" % col).fetchone()[0]
        c.execute("UPDATE audit_events SET %s = ? WHERE chain_seq = 2" % col, (value,))
        c.commit()
        res = ac.verify(c)
        assert not res["ok"] and res["first_break"]["seq"] == 2, col
        c.execute("UPDATE audit_events SET %s = ? WHERE chain_seq = 2" % col, (old,))
        c.commit()
        assert ac.verify(c)["ok"], col


def test_triggers_refuse_update_delete_and_unchained_insert(tmp_path):
    bus = _bus(tmp_path)
    _fill(bus, 2)
    c = _conn(tmp_path)
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        c.execute("UPDATE audit_events SET outcome = 'deny'")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        c.execute("DELETE FROM audit_events")
    with pytest.raises(sqlite3.DatabaseError, match="hash chain"):
        # What a 0.4.1 writer does: a plain INSERT without chain columns.
        c.execute("INSERT INTO audit_events (event_id, timestamp, audit_session_id, "
                  "event_type, agent_id) VALUES ('x', 't', 's', 'e', 'a')")
    ac.write_checkpoint(c)
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        c.execute("DELETE FROM audit_checkpoints")


def test_tamper_edit_one_row_verify_names_it(tmp_path):
    """The acceptance tamper test: edit one row, verify names exactly that row."""
    bus = _bus(tmp_path)
    ids = _fill(bus, 8)
    c = _conn(tmp_path)
    c.execute("DROP TRIGGER audit_events_no_update")  # an attacker with file access
    c.execute("UPDATE audit_events SET outcome = 'deny' WHERE event_id = ?", (ids[4],))
    c.commit()
    res = ac.verify(c)
    assert not res["ok"]
    fb = res["first_break"]
    assert fb["seq"] == 5 and fb["event_id"] == ids[4] and "edited" in fb["reason"]
    assert any("trigger" in w for w in res["warnings"])
    out = subprocess.run(CLI + ["verify", "--db", str(tmp_path / "audit.db")],
                         capture_output=True, text=True)
    assert out.returncode == 1
    assert "FIRST BROKEN LINK: seq=5" in out.stdout and ids[4] in out.stdout
    js = subprocess.run(CLI + ["verify", "--json", "--db", str(tmp_path / "audit.db")],
                        capture_output=True, text=True)
    assert json.loads(js.stdout)["first_break"]["event_id"] == ids[4]


def test_tamper_edit_with_rehash_is_caught_at_the_next_link(tmp_path):
    bus = _bus(tmp_path)
    _fill(bus, 5)
    c = _conn(tmp_path)
    c.execute("DROP TRIGGER audit_events_no_update")
    row = dict(zip([d[0] for d in c.execute("SELECT * FROM audit_events WHERE chain_seq = 3")
                    .description], c.execute("SELECT * FROM audit_events WHERE chain_seq = 3")
                   .fetchone()))
    row["outcome"] = "deny"
    new = ac.row_hash(ac.record_for(row, 3, row["prev_hash"]))
    c.execute("UPDATE audit_events SET outcome = 'deny', row_hash = ? WHERE chain_seq = 3", (new,))
    c.commit()
    fb = ac.verify(c)["first_break"]
    assert fb["seq"] == 3 and "row 3 or its hash was changed" in fb["reason"]


def test_deleted_row_is_named(tmp_path):
    bus = _bus(tmp_path)
    _fill(bus, 5)
    c = _conn(tmp_path)
    c.execute("DROP TRIGGER audit_events_no_delete")
    c.execute("DELETE FROM audit_events WHERE chain_seq = 3")
    c.commit()
    fb = ac.verify(c)["first_break"]
    assert fb["seq"] == 4 and "3..3 deleted" in fb["reason"]


def test_row_written_around_the_chain_is_reported(tmp_path):
    bus = _bus(tmp_path)
    _fill(bus, 2)
    c = _conn(tmp_path)
    c.execute("DROP TRIGGER audit_events_chained_insert")
    c.execute("INSERT INTO audit_events (event_id, timestamp, audit_session_id, event_type, "
              "agent_id) VALUES ('sneaky', 't', 's', 'e', 'a')")
    c.commit()
    fb = ac.verify(c)["first_break"]
    assert fb["event_id"] == "sneaky" and "around the chain" in fb["reason"]
    # Re-opening the bus restores the trigger but never hashes the stray row, and the
    # restoration itself is remembered.
    _bus(tmp_path)
    res = ac.verify(_conn(tmp_path))
    assert res["first_break"]["event_id"] == "sneaky"
    assert any("restored" in w for w in res["warnings"])


def test_full_rewrite_is_caught_by_a_checkpoint(tmp_path):
    """Rewriting history consistently (every later hash recomputed) passes the link check
    but not a checkpoint taken before the rewrite."""
    bus = _bus(tmp_path)
    _fill(bus, 6)
    c = _conn(tmp_path)
    ac.write_checkpoint(c)
    outside = ac.checkpoints(c)  # the anchor kept elsewhere
    c.execute("DROP TRIGGER audit_events_no_update")
    rows = list(ac._iter_rows(c))
    prev = ac.GENESIS
    for r in rows:
        if r["chain_seq"] == 2:
            r["outcome"] = "deny"
        h = ac.row_hash(ac.record_for(r, r["chain_seq"], prev))
        c.execute("UPDATE audit_events SET outcome = ?, prev_hash = ?, row_hash = ? "
                  "WHERE chain_seq = ?", (r["outcome"], prev, h, r["chain_seq"]))
        prev = h
    c.commit()
    res = ac.verify(c)
    assert not res["ok"] and "history was rewritten" in res["first_break"]["reason"]
    # Even if the attacker also replaces the in-DB checkpoints, the outside copy catches it.
    c.execute("DROP TRIGGER audit_checkpoints_no_delete")
    c.execute("DELETE FROM audit_checkpoints")
    c.commit()
    assert ac.verify(c)["ok"]
    res = ac.verify(c, outside)
    assert not res["ok"] and "history was rewritten" in res["first_break"]["reason"]


def test_truncation_after_a_checkpoint_is_caught(tmp_path):
    bus = _bus(tmp_path)
    _fill(bus, 6)
    c = _conn(tmp_path)
    ac.write_checkpoint(c)
    c.execute("DROP TRIGGER audit_events_no_delete")
    c.execute("DELETE FROM audit_events WHERE chain_seq > 4")
    c.commit()
    res = ac.verify(c)
    assert not res["ok"] and "covers 6 rows but only 4 exist" in res["first_break"]["reason"]


def test_unanchored_rows_are_a_warning(tmp_path):
    bus = _bus(tmp_path)
    _fill(bus, 3)
    c = _conn(tmp_path)
    ac.write_checkpoint(c)
    _fill(bus, 2)
    res = ac.verify(c)
    assert res["ok"] and res["anchored"] == 3 and res["unanchored"] == 2
    assert any("not anchored" in w for w in res["warnings"])


def test_payloads_are_outside_the_chain_and_erasable(tmp_path):
    bus = _bus(tmp_path)
    bus.emit(EventType.PROMPT, _manifest(), outcome="info", payload="hello world")
    c = _conn(tmp_path)
    sha = hashlib.sha256(b"hello world").hexdigest()
    assert c.execute("SELECT payload_sha256 FROM audit_events").fetchone()[0] == sha
    assert c.execute("SELECT content FROM audit_payloads").fetchone()[0] == "hello world"
    c.execute("UPDATE audit_payloads SET content = 'changed'")
    c.commit()
    assert not ac.verify(c)["ok"]
    c.execute("DELETE FROM audit_payloads")  # erasure is allowed
    c.commit()
    res = ac.verify(c)
    assert res["ok"] and res["payloads_missing"] == 1


def _append_many(db, n, tag):
    bus = AuditBus(db_path=Path(db), buffer_path=Path(db).with_suffix(".%s.buf" % tag))
    for i in range(n):
        bus.emit(EventType.TOOL_CALL, _manifest("s-%s" % tag), tool_name="Bash",
                 tool_use_id="toolu_%s_%d" % (tag, i))


def test_concurrent_writers_never_fork_the_chain(tmp_path):
    db = tmp_path / "audit.db"
    _bus(tmp_path)
    ctx = multiprocessing.get_context("spawn")
    procs = [ctx.Process(target=_append_many, args=(str(db), 25, str(k))) for k in range(4)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(120)
        assert p.exitcode == 0
    c = _conn(tmp_path)
    assert c.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] == 100
    res = ac.verify(c)
    assert res["ok"] and res["size"] == 100


def test_buffered_events_are_chained_on_replay(tmp_path):
    bus = _bus(tmp_path)
    _fill(bus, 2)
    ev = bus._build_event(EventType.REFUSAL, _manifest(), outcome="deny", payload="text")
    bus._buffer_event_dict(ev)
    _bus(tmp_path)  # replays the buffer
    c = _conn(tmp_path)
    assert c.execute("SELECT chain_seq FROM audit_events WHERE event_id = ?",
                     (ev["event_id"],)).fetchone()[0] == 3
    assert ac.verify(c)["ok"]


def test_emit_nowait_is_flushed_before_exit(tmp_path):
    code = ("import sys; sys.path.insert(0, %r)\n"
            "from pathlib import Path\n"
            "from governance.lib.audit_bus import AuditBus, EventType\n"
            "b = AuditBus(db_path=Path(%r), buffer_path=Path(%r))\n"
            "for i in range(20): b.emit_nowait(EventType.TOOL_INVOKED, "
            "{'agent_id': 'a', 'audit_session_id': 's'}, tool_name='Read')\n"
            % (str(ROOT), str(tmp_path / "audit.db"), str(tmp_path / "b.json")))
    subprocess.run([sys.executable, "-c", code], check=True, timeout=60)
    assert _conn(tmp_path).execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] == 20


# ---------------------------------------------------------------------------
# Migration
# ---------------------------------------------------------------------------
def _legacy_db(path: Path, n=4) -> list:
    c = sqlite3.connect(str(path))
    c.executescript(SCHEMA_041)
    ids = []
    for i in range(n):
        eid = str(uuid.uuid4())
        ids.append(eid)
        c.execute("INSERT INTO audit_events (event_id, timestamp, audit_session_id, event_type, "
                  "agent_id, trust_level, detail, outcome) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                  (eid, "2026-10-0%dT12:00:00+00:00" % (i + 1), SID, "policy_check", "old",
                   3 if i else 2.5, json.dumps({"i": i}), "allow"))
    c.commit()
    c.close()
    return ids


def _snapshot(db: Path):
    c = sqlite3.connect(str(db))
    try:
        rows = c.execute("SELECT event_id, chain_seq, prev_hash, row_hash FROM audit_events "
                         "ORDER BY id").fetchall()
        meta = c.execute("SELECT key, value FROM audit_chain_meta ORDER BY key").fetchall()
        trig = c.execute("SELECT name FROM sqlite_master WHERE type='trigger' "
                         "ORDER BY name").fetchall()
        cps = c.execute("SELECT COUNT(*) FROM audit_checkpoints").fetchone()
    finally:
        c.close()
    return rows, meta, trig, cps


def test_migration_in_place_is_idempotent(tmp_path):
    db = tmp_path / "audit.db"
    ids = _legacy_db(db)
    c = sqlite3.connect(str(db))
    first = ac.ensure_chain(c)
    assert first["migrated"] and first["legacy_rows"] == 4
    snap = _snapshot(db)
    assert [r[0] for r in snap[0]] == ids and [r[1] for r in snap[0]] == [1, 2, 3, 4]
    for _ in range(3):
        again = ac.ensure_chain(c)
        assert again == {"migrated": False, "complete": True, "legacy_rows": 0}
        assert _snapshot(db) == snap
    # The bus opening it, twice, changes nothing either, and the CLI says so.
    _bus(tmp_path)
    _bus(tmp_path)
    assert _snapshot(db) == snap
    out = subprocess.run(CLI + ["migrate", "--db", str(db)], capture_output=True, text=True)
    assert out.returncode == 0 and "nothing to do" in out.stdout
    assert _snapshot(db) == snap
    res = ac.verify(c)
    assert res["ok"] and res["legacy_rows"] == 4
    assert any("predate the chain" in w for w in res["warnings"])


def _bulk_legacy_db(path: Path, n: int) -> None:
    c = sqlite3.connect(str(path))
    c.executescript(SCHEMA_041)
    c.executemany(
        "INSERT INTO audit_events (event_id, timestamp, audit_session_id, event_type, "
        "agent_id, outcome) VALUES (?, ?, ?, 'policy_check', 'old', 'allow')",
        (("legacy-%06d" % i, "2026-10-01T12:00:00+00:00", SID) for i in range(n)))
    c.commit()
    c.close()


def test_large_migration_resumes_within_a_budget(tmp_path, monkeypatch):
    """A big old DB is hashed in committed batches: a budget-bound open stops early and the
    next one resumes; rows appended meanwhile are hashed after the older ones; nothing is
    lost or reordered, and verify says the migration is unfinished until it is done."""
    monkeypatch.setattr(ac, "MIGRATE_BATCH", 1000)
    db = tmp_path / "audit.db"
    _bulk_legacy_db(db, 3500)
    c = sqlite3.connect(str(db))
    rep = ac.ensure_chain(c, budget_s=0)
    assert rep["migrated"] and not rep["complete"]
    assert (rep["legacy_rows"], rep["pending"]) == (1000, 2500)
    assert ac.migration_state(c)["in_progress"]
    res = ac.verify(c)
    assert not res["ok"] and "in progress: 1000 row(s) hashed, 2500 to go" in \
        res["first_break"]["reason"]
    with pytest.raises(ac.ChainError):
        ac.write_checkpoint(c)
    with ac.write_tx(c):  # an event written while the migration is unfinished
        assert ac.append(c, {"event_id": "new-1", "timestamp": "2026-12-11T00:00:00Z",
                             "audit_session_id": SID, "event_type": "prompt",
                             "agent_id": "a"}, payload="hi") == 1
    rounds = 1
    while not rep["complete"]:
        rep = ac.ensure_chain(c, budget_s=0)
        rounds += 1
    assert rounds == 4 and rep["legacy_rows"] == 3501
    seqs = [r[0] for r in c.execute("SELECT chain_seq FROM audit_events ORDER BY rowid")]
    assert seqs == list(range(1, 3502))
    assert c.execute("SELECT event_id FROM audit_events WHERE chain_seq = 3501"
                     ).fetchone()[0] == "new-1"
    res = ac.verify(c)
    assert res["ok"] and res["size"] == 3501 and not res["triggers_missing"]
    assert ac.ensure_chain(c, budget_s=0) == {"migrated": False, "complete": True,
                                              "legacy_rows": 0}


def test_hook_on_a_large_old_db_still_answers(tmp_path):
    """A 0.4.1 audit.db with many rows: the pre-tool hook spends at most its migrate budget
    hashing, prints its verdict well inside the hook timeout, and says the migration is
    under way; the CLI finishes it."""
    import os
    import time
    data = tmp_path / "data"
    data.mkdir()
    _bulk_legacy_db(data / "audit.db", 120000)
    env = dict(os.environ, CLAUDE_PLUGIN_ROOT=str(ROOT), GOVERNANCE_DATA_DIR=str(data),
               GOVERNANCE_AUDIT_MIGRATE_BUDGET_S="0.5")
    env.pop("GOVERNANCE_AUDIT_DB", None)
    call = {"session_id": SID, "hook_event_name": "PreToolUse", "cwd": str(tmp_path),
            "tool_name": "Bash", "tool_input": {"command": "ls"}, "tool_use_id": "toolu_L"}
    t0 = time.monotonic()
    r = subprocess.run([sys.executable, str(ROOT / "hooks" / "pre_tool_check.py")],
                       input=json.dumps(call), capture_output=True, text=True, env=env,
                       timeout=60)
    elapsed = time.monotonic() - t0
    assert r.returncode == 0 and json.loads(r.stdout) == {}, r.stderr[-2000:]
    assert elapsed < 8, elapsed
    assert "migrating the audit trail to the hash chain" in r.stderr
    c = sqlite3.connect(str(data / "audit.db"))
    st = ac.migration_state(c)
    assert st["in_progress"] and 0 < st["hashed"] < 120000
    out = subprocess.run(CLI + ["migrate", "--db", str(data / "audit.db")],
                         capture_output=True, text=True, timeout=300)
    assert out.returncode == 0, out.stderr
    res = ac.verify(c)
    assert res["ok"], res["first_break"]
    # Every legacy row plus the hook's own rows, on one chain.
    assert res["size"] == c.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] > 120000


def test_removed_chain_metadata_is_not_rehashed(tmp_path):
    """Removing audit_chain_meta must not let the next open re-hash (and so bless) edited
    rows: the open refuses and verify names the cause."""
    db = tmp_path / "audit.db"
    _fill(_bus(tmp_path), 3)
    c = sqlite3.connect(str(db))
    c.execute("DROP TRIGGER audit_events_no_update")
    c.execute("UPDATE audit_events SET agent_id = 'forged' WHERE chain_seq = 2")
    c.execute("DROP TABLE audit_chain_meta")
    c.commit()
    with pytest.raises(ac.ChainError, match="metadata was removed"):
        ac.ensure_chain(c)
    res = ac.verify(c)
    assert not res["ok"] and "metadata was removed" in res["first_break"]["reason"]
    assert c.execute("SELECT agent_id FROM audit_events WHERE chain_seq = 2"
                     ).fetchone()[0] == "forged"  # nothing was re-hashed


def test_table_without_an_id_key_is_chained_by_rowid(tmp_path):
    """CREATE TABLE AS copies the id column but not its primary key (ids can be NULL)."""
    src = tmp_path / "src.db"
    _legacy_db(src, 3)
    db = tmp_path / "audit.db"
    c = sqlite3.connect(str(db))
    c.execute("ATTACH DATABASE ? AS src", (str(src),))
    c.execute("CREATE TABLE audit_events AS SELECT NULL AS id, event_id, timestamp, "
              "audit_session_id, event_type, agent_id, trust_level, detail, outcome "
              "FROM src.audit_events")
    c.commit()
    c.execute("DETACH DATABASE src")
    rep = ac.ensure_chain(c)
    assert rep["complete"] and rep["legacy_rows"] == 3
    assert [r[0] for r in c.execute("SELECT chain_seq FROM audit_events ORDER BY rowid")] \
        == [1, 2, 3]
    assert ac.verify(c)["ok"]


def test_migration_by_cli_then_appends_continue_the_chain(tmp_path):
    db = tmp_path / "audit.db"
    _legacy_db(db, 3)
    out = subprocess.run(CLI + ["migrate", "--db", str(db)], capture_output=True, text=True)
    assert out.returncode == 0 and "3 existing row(s) hashed" in out.stdout
    bus = _bus(tmp_path)
    _fill(bus, 2)
    c = _conn(tmp_path)
    assert [r[0] for r in c.execute("SELECT chain_seq FROM audit_events ORDER BY id")] == \
        [1, 2, 3, 4, 5]
    assert ac.verify(c)["ok"]


def test_legacy_rows_tampered_after_migration_are_detected(tmp_path):
    db = tmp_path / "audit.db"
    ids = _legacy_db(db, 3)
    _bus(tmp_path)
    c = _conn(tmp_path)
    c.execute("DROP TRIGGER audit_events_no_update")
    c.execute("UPDATE audit_events SET agent_id = 'forged' WHERE event_id = ?", (ids[1],))
    c.commit()
    assert ac.verify(c)["first_break"]["event_id"] == ids[1]


def test_unmigrated_db_is_reported_not_verified(tmp_path):
    db = tmp_path / "audit.db"
    _legacy_db(db, 1)
    out = subprocess.run(CLI + ["verify", "--db", str(db)], capture_output=True, text=True)
    assert out.returncode == 1 and "governance-audit migrate" in out.stdout


def test_legacy_merge_into_a_chained_trail(tmp_path):
    """paths._merge_events (the 0.3.0 data-dir migration) appends through the chain."""
    from governance.lib import paths
    live = tmp_path / "live"
    live.mkdir()
    bus = AuditBus(db_path=live / "audit.db", buffer_path=live / "b.json")
    _fill(bus, 2)
    old = tmp_path / "old.db"
    ids = _legacy_db(old, 3)
    added = paths._merge_events(old, live / "audit.db")
    assert added == 3
    c = sqlite3.connect(str(live / "audit.db"))
    assert ac.verify(c)["ok"] and ac.verify(c)["size"] == 5
    assert paths._merge_events(old, live / "audit.db") == 0  # by event_id, as before
    assert {r[0] for r in c.execute("SELECT event_id FROM audit_events")} >= set(ids)


def test_external_ingest_is_chained(tmp_path):
    from datetime import datetime, timezone
    bus = _bus(tmp_path)
    ev = {"event_id": str(uuid.uuid4()), "timestamp": datetime.now(timezone.utc).isoformat(),
          "audit_session_id": SID, "event_type": "economics.cost_event", "agent_id": "econ",
          "outcome": "info", "detail": {"cost_cents": 3}}
    res = bus.ingest_external([ev, ev], source="economics-api", allowed_prefix="economics.")
    assert [r["status"] for r in res] == ["inserted", "duplicate"]
    assert ac.verify(_conn(tmp_path))["ok"]
