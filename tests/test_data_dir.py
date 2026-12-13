"""Governance state lives outside the versioned plugin directory, and old state migrates.

Up to 0.2.0 the audit db, the hook logs and the editable state/*.yaml lived inside the
plugin directory, so every plugin update (a new <plugins>/cache/<m>/<p>/<version>/ dir)
started an empty audit trail. These tests pin the fix (governance/lib/paths.py,
hooks/lib/data-dir.sh):

  * the data dir resolves outside the plugin root, the same way in Python and bash;
  * a hook run from a cache-layout install writes nothing under the plugin root;
  * first-run migration copies every old version's audit events (merged by event_id),
    policy files, manifests and logs, changes nothing in the sources, and runs once;
  * the YAML templates are seeded once and user edits survive an update;
  * hooks.json carries no keys Claude Code reports as unknown;
  * the wrapper's no-Qdrant note prints once per session.
"""
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from governance.lib import audit_chain

ROOT = Path(__file__).resolve().parent.parent
PLUGIN_FILES = ["governance", "hooks", "guards", "state/manifests/unknown.yaml",
                "state/tool-tiers.yaml", "state/host-allowlist.yaml",
                "state/classification-patterns.yaml", "state/security-config.yaml",
                ".claude-plugin"]
MARKER = ".migrated-from-plugin-root.json"


def _install(dst: Path) -> Path:
    """Copy the plugin's shipped files to dst, like Claude Code's cache copy."""
    for rel in PLUGIN_FILES:
        src = ROOT / rel
        out = dst / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            shutil.copytree(src, out, ignore=shutil.ignore_patterns("__pycache__", "tests", "state"))
        else:
            shutil.copy(src, out)
    return dst


def _py(code: str, env: dict, cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                          env=env, cwd=str(cwd), timeout=120)


def _clean_env(home: Path, **extra) -> dict:
    env = {"HOME": str(home), "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    env.update({k: str(v) for k, v in extra.items()})
    return env


def _emit(plugin_root: Path, env: dict, n: int, session: str) -> None:
    """Write n audit events through the real singletons of the plugin at plugin_root."""
    code = (
        "import sys; sys.path.insert(0, %r)\n"
        "from governance.lib.singletons import get_audit_bus\n"
        "from governance.lib.audit_bus import EventType\n"
        "bus = get_audit_bus()\n"
        "m = {'agent_id': 'tester', 'manifest_id': 'm', 'manifest_version': '1',\n"
        "     'manifest_hash': 'h', 'trust_level': 1, 'data_classification': 'public',\n"
        "     'audit_session_id': %r}\n"
        "for i in range(%d):\n"
        "    bus.emit(EventType.TOOL_INVOKED, m, tool_name='Bash')\n"
        "print(bus.db_path)\n" % (str(plugin_root), session, n))
    p = _py(code, env, plugin_root)
    assert p.returncode == 0, p.stderr
    return Path(p.stdout.strip().splitlines()[-1])


def _rows(db: Path) -> int:
    c = sqlite3.connect(str(db))
    try:
        return c.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
    finally:
        c.close()


def _event_ids(db: Path) -> set:
    c = sqlite3.connect(str(db))
    try:
        return {r[0] for r in c.execute("SELECT event_id FROM audit_events")}
    finally:
        c.close()


def _tree_hash(d: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(d.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts:
            h.update(str(p.relative_to(d)).encode())
            h.update(p.read_bytes())
    return h.hexdigest()


def _old_layout(version_dir: Path, rows: int, tiers_note: str, tag: str) -> Path:
    """A pre-0.3.0 install: audit.db and edited YAML inside the plugin directory."""
    _install(version_dir)
    st = version_dir / "state"
    st.mkdir(parents=True, exist_ok=True)
    db = st / "audit.db"
    c = sqlite3.connect(str(db))
    c.execute("PRAGMA journal_mode=WAL")
    from governance.lib.audit_bus import _SCHEMA_SQL  # the schema 0.2.0 shipped
    c.executescript(_SCHEMA_SQL)
    for i in range(rows):
        c.execute("INSERT INTO audit_events (event_id, timestamp, audit_session_id, event_type, "
                  "agent_id, tool_name, outcome) VALUES (?,?,?,?,?,?,?)",
                  ("%s-%03d" % (tag, i), "2026-10-0%dT00:00:00Z" % (1 + i % 9), "s-" + tag,
                   "tool_invoked", "agent", "Bash", "allow"))
    c.commit()
    c.close()  # leaves the WAL checkpointed or not, both must work
    (st / "tool-tiers.yaml").write_text("# edited by the operator in %s\n%s\n" % (tag, tiers_note))
    (st / "manifests").mkdir(exist_ok=True)
    (st / "manifests" / ("agent-%s.yaml" % tag)).write_text("agent_id: agent-%s\n" % tag)
    (st / "session-state.json").write_text(json.dumps({"from": tag}))
    logs = version_dir / "governance" / "state"
    logs.mkdir(parents=True, exist_ok=True)
    (logs / "hook-wrapper.log").write_text("old log line from %s\n" % tag)
    return db


# ---------------------------------------------------------------------------
# Resolution
# ---------------------------------------------------------------------------
CASES = [
    ("explicit", {"GOVERNANCE_DATA_DIR": "/x/explicit"}, "/x/explicit"),
    ("plugin-data", {"CLAUDE_PLUGIN_DATA": "/x/pdata"}, "/x/pdata"),
    ("explicit-beats-plugin-data", {"GOVERNANCE_DATA_DIR": "/x/e", "CLAUDE_PLUGIN_DATA": "/x/p"}, "/x/e"),
]


@pytest.mark.parametrize("name,env,want", CASES, ids=[c[0] for c in CASES])
def test_python_and_bash_agree_on_env_overrides(tmp_path, name, env, want):
    root = _install(tmp_path / "plugin")
    base = _clean_env(tmp_path / "home", **env)
    py = _py("import sys; sys.path.insert(0, %r)\nfrom governance.lib import paths\nprint(paths.data_dir())"
             % str(root), base, tmp_path)
    sh = subprocess.run(["/bin/bash", "-c", '. "$1"; governance_data_dir "$2"', "_",
                         str(root / "hooks/lib/data-dir.sh"), str(root)],
                        capture_output=True, text=True, env=base)
    assert py.returncode == 0 and sh.returncode == 0, (py.stderr, sh.stderr)
    assert py.stdout.strip() == want == sh.stdout.strip()


@pytest.mark.parametrize("market", ["bulletproof", "bulletproof-dev", "my.mkt"])
def test_cache_layout_derives_claude_plugin_data_path(tmp_path, market):
    cfg = tmp_path / "cfg"
    root = _install(cfg / "plugins" / "cache" / market / "governance" / "0.3.0")
    base = _clean_env(tmp_path / "home")
    py = _py("import sys; sys.path.insert(0, %r)\nfrom governance.lib import paths\nprint(paths.data_dir())"
             % str(root), base, tmp_path)
    sh = subprocess.run(["/bin/bash", "-c", '. "$1"; governance_data_dir "$2"', "_",
                         str(root / "hooks/lib/data-dir.sh"), str(root)],
                        capture_output=True, text=True, env=base)
    want = str(cfg / "plugins" / "data" / ("governance-" + market.replace(".", "-")))
    assert py.stdout.strip() == want == sh.stdout.strip(), (py.stderr, sh.stderr)
    assert not want.startswith(str(root))


def test_checkout_falls_back_to_config_dir(tmp_path):
    root = _install(tmp_path / "checkout")
    base = _clean_env(tmp_path / "home", CLAUDE_CONFIG_DIR=tmp_path / "cfg")
    py = _py("import sys; sys.path.insert(0, %r)\nfrom governance.lib import paths\nprint(paths.data_dir())"
             % str(root), base, tmp_path)
    sh = subprocess.run(["/bin/bash", "-c", '. "$1"; governance_data_dir "$2"', "_",
                         str(root / "hooks/lib/data-dir.sh"), str(root)],
                        capture_output=True, text=True, env=base)
    want = str(tmp_path / "cfg" / "governance")
    assert py.stdout.strip() == want == sh.stdout.strip()
    base.pop("CLAUDE_CONFIG_DIR")
    py = _py("import sys; sys.path.insert(0, %r)\nfrom governance.lib import paths\nprint(paths.data_dir())"
             % str(root), base, tmp_path)
    assert py.stdout.strip() == str(tmp_path / "home" / ".claude" / "governance")


def test_plugin_root_override_no_longer_moves_state(tmp_path):
    """GOVERNANCE_PLUGIN_ROOT names the code to import; it must not put state back inside it."""
    root = _install(tmp_path / "plugin")
    env = _clean_env(tmp_path / "home", GOVERNANCE_PLUGIN_ROOT=root, CLAUDE_PLUGIN_DATA=tmp_path / "pd",
                     GOVERNANCE_LEGACY_ROOTS="")
    db = _emit(root, env, 2, "s1")
    assert db == tmp_path / "pd" / "audit.db"
    assert not (root / "state" / "audit.db").exists()


def test_hook_run_from_cache_writes_nothing_under_plugin_root(tmp_path):
    cfg = tmp_path / "cfg"
    root = _install(cfg / "plugins" / "cache" / "mkt" / "governance" / "0.3.0")
    pdata = cfg / "plugins" / "data" / "governance-mkt"
    before = _tree_hash(root)
    env = _clean_env(tmp_path / "home", CLAUDE_PLUGIN_ROOT=root, CLAUDE_PLUGIN_DATA=pdata,
                     GOVERNANCE_PYTHON=sys.executable, CLAUDE_CODE_SESSION_ID="sess-a",
                     CLAUDE_CONFIG_DIR=cfg)
    payload = {"session_id": "sess-a", "hook_event_name": "PreToolUse", "cwd": str(tmp_path),
               "tool_name": "Bash", "tool_input": {"command": "ls"}}
    cfgjson = json.loads((ROOT / "hooks" / "hooks.json").read_text())
    for grp in cfgjson["hooks"]["PreToolUse"]:
        for h in grp["hooks"]:
            cmd = (h["command"].replace("${CLAUDE_PLUGIN_ROOT}", str(root))
                   .replace("${GOVERNANCE_PYTHON:-python3}", sys.executable))
            p = subprocess.run(["/bin/bash", "-c", cmd], input=json.dumps(payload),
                               capture_output=True, text=True, env=env, cwd=str(tmp_path), timeout=60)
            assert p.returncode == 0, p.stderr
    created = [str(p.relative_to(root)) for p in root.rglob("*")
               if "__pycache__" not in p.parts and p.is_file()]
    assert not [c for c in created if c.startswith(("state/audit", "governance/state", "state/session"))]
    assert _tree_hash(root) == before, "a hook wrote into the versioned plugin directory"
    assert (pdata / "logs").is_dir() or (pdata / "audit.db").exists()


# ---------------------------------------------------------------------------
# Migration
# ---------------------------------------------------------------------------
def _cache_with_old_versions(tmp_path):
    cfg = tmp_path / "cfg"
    gov = cfg / "plugins" / "cache" / "mkt" / "governance"
    db1 = _old_layout(gov / "0.1.0", 3, "exempt: [Read]", "v010")
    os.utime(db1, (1_700_000_000, 1_700_000_000))
    db2 = _old_layout(gov / "0.2.0", 5, "exempt: [Read, Glob]", "v020")
    os.utime(db2, (1_800_000_000, 1_800_000_000))
    new = _install(gov / "0.3.0")
    return cfg, gov, new, db1, db2


def _ensure(root: Path, env: dict, cwd: Path) -> dict:
    p = _py("import sys, json; sys.path.insert(0, %r)\nfrom governance.lib import paths\n"
            "d = paths.ensure_data_dir(); print(d)" % str(root), env, cwd)
    assert p.returncode == 0, p.stderr
    d = Path(p.stdout.strip())
    return d, json.loads((d / ".migrated-from-plugin-root.json").read_text())


def test_migration_from_old_layout(tmp_path):
    cfg, gov, new, db1, db2 = _cache_with_old_versions(tmp_path)
    want_ids = _event_ids(db1) | _event_ids(db2)  # read before: a read-write close tidies -wal/-shm
    src_hashes = {v: _tree_hash(gov / v) for v in ("0.1.0", "0.2.0")}
    src_files = {v: sorted(p.name for p in (gov / v / "state").iterdir()) for v in ("0.1.0", "0.2.0")}
    pdata = cfg / "plugins" / "data" / "governance-mkt"
    env = _clean_env(tmp_path / "home", CLAUDE_PLUGIN_DATA=pdata)
    d, marker = _ensure(new, env, tmp_path)
    assert d == pdata
    # Sources first, before anything in this test opens them: never deleted or edited, no
    # -wal/-shm left beside an old db (even a read-only SQLite open of a WAL db creates both);
    # the only addition is the .migrated-to note.
    for v in ("0.1.0", "0.2.0"):
        after = sorted(p.name for p in (gov / v / "state").iterdir())
        assert after == sorted(src_files[v] + [".migrated-to"]), (v, after)
        note = gov / v / "state" / ".migrated-to"
        assert str(d) in note.read_text()
        note.unlink()
        assert _tree_hash(gov / v) == src_hashes[v], "migration modified its source " + v
    run = marker["runs"][0]
    assert not run["errors"], run["errors"]
    assert [s["label"] for s in run["sources"]] == ["governance-0.1.0", "governance-0.2.0"]
    assert run["audit_rows_total"] == 8
    assert _event_ids(d / "audit.db") == want_ids
    # Newest old copy wins for single files; nothing older overwrites it.
    assert "v020" in (d / "tool-tiers.yaml").read_text()
    # session-state.json is archived, never made live: its session id is the old install's.
    assert not (d / "session-state.json").exists()
    assert (d / "manifests" / "agent-v010.yaml").exists() and (d / "manifests" / "agent-v020.yaml").exists()
    assert (d / "manifests" / "unknown.yaml").exists()
    assert "v020" in (d / "logs" / "hook-wrapper.log").read_text()
    # Untouched archives of both sources.
    for v, rows in (("0.1.0", 3), ("0.2.0", 5)):
        arch = d / "migrated" / ("governance-" + v)
        assert _rows(arch / "state" / "audit.db") == rows
        assert (arch / "governance-state" / "hook-wrapper.log").exists()
        assert (arch / "state" / "session-state.json").exists()
    # Templates the old installs did not have are seeded from the new version.
    for name in ("host-allowlist.yaml", "classification-patterns.yaml", "security-config.yaml"):
        assert (d / name).read_bytes() == (new / "state" / name).read_bytes()
    # Mode of the migrated audit trail.
    assert oct((d / "audit.db").stat().st_mode & 0o777) == "0o600"


def test_migration_is_idempotent(tmp_path):
    cfg, gov, new, db1, db2 = _cache_with_old_versions(tmp_path)
    pdata = cfg / "plugins" / "data" / "governance-mkt"
    env = _clean_env(tmp_path / "home", CLAUDE_PLUGIN_DATA=pdata)
    d, m1 = _ensure(new, env, tmp_path)
    _emit(new, env, 4, "after")
    assert _rows(d / "audit.db") == 12
    (d / "tool-tiers.yaml").write_text("# my edit after migration\n")
    for _ in range(3):  # fresh processes, like every hook call
        d2, m2 = _ensure(new, env, tmp_path)
    assert d2 == d and len(m2["runs"]) == 1
    assert _rows(d / "audit.db") == 12
    assert (d / "tool-tiers.yaml").read_text() == "# my edit after migration\n"
    # An explicit re-import of an already migrated source adds nothing.
    for _ in range(2):
        p = _py("import sys; sys.path.insert(0, %r)\nfrom governance.lib import paths\n"
                "sys.exit(paths.main(['--migrate-from', %r]))" % (str(new), str(gov / "0.2.0")), env, tmp_path)
        assert p.returncode == 0, p.stderr
        assert json.loads(p.stdout)["sources"][0]["audit_rows_added"] == 0
    assert _rows(d / "audit.db") == 12


def test_migration_reads_uncheckpointed_wal(tmp_path):
    """Events still in audit.db-wal (an old session that never checkpointed) are kept."""
    cfg = tmp_path / "cfg"
    gov = cfg / "plugins" / "cache" / "mkt" / "governance"
    _install(gov / "0.2.0")
    st = gov / "0.2.0" / "state"
    st.mkdir(exist_ok=True)
    holder = sqlite3.connect(str(st / "audit.db"))
    holder.execute("PRAGMA journal_mode=WAL")
    holder.execute("PRAGMA wal_autocheckpoint=0")
    holder.execute("CREATE TABLE audit_events (id INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE "
                   "NOT NULL, timestamp TEXT NOT NULL, audit_session_id TEXT NOT NULL, event_type TEXT NOT NULL, "
                   "agent_id TEXT NOT NULL)")
    holder.executemany("INSERT INTO audit_events (event_id, timestamp, audit_session_id, event_type, agent_id) "
                       "VALUES (?, 't', 's', 'e', 'a')", [("w%d" % i,) for i in range(7)])
    holder.commit()
    try:
        assert (st / "audit.db-wal").stat().st_size > 0
        new = _install(gov / "0.3.0")
        env = _clean_env(tmp_path / "home", CLAUDE_PLUGIN_DATA=cfg / "plugins" / "data" / "governance-mkt")
        d, marker = _ensure(new, env, tmp_path)
        assert _rows(d / "audit.db") == 7
    finally:
        holder.close()


_FIRST_RUN = r'''
import sys, time
root, go = sys.argv[1], float(sys.argv[2])
sys.path.insert(0, root)
from governance.lib import paths
while time.time() < go:
    time.sleep(0.001)
print(paths.ensure_data_dir())
'''


def test_parallel_first_runs_migrate_once(tmp_path):
    """Claude Code starts every PreToolUse hook of a call in parallel, so the first tool call
    after an update is many processes calling ensure_data_dir() on one fresh data dir at the
    same moment. The migration lock must make exactly one of them migrate."""
    cfg, gov, new, db1, db2 = _cache_with_old_versions(tmp_path)
    want_ids = _event_ids(db1) | _event_ids(db2)
    pdata = cfg / "plugins" / "data" / "governance-mkt"
    env = _clean_env(tmp_path / "home", CLAUDE_PLUGIN_DATA=pdata)
    import time
    go = "%.3f" % (time.time() + 3.0)  # every process imports first, then all start together
    procs = [subprocess.Popen([sys.executable, "-c", _FIRST_RUN, str(new), go], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True, env=env, cwd=str(tmp_path))
             for _ in range(12)]
    outs = [p.communicate(timeout=120) for p in procs]
    results = [(p.returncode, o, e) for p, (o, e) in zip(procs, outs)]
    assert [rc for rc, _, _ in results] == [0] * 12, [err[-500:] for _, _, err in results]
    assert not [err for _, _, err in results if "Traceback" in err]
    assert {out.strip() for _, out, _ in results} == {str(pdata)}
    marker = json.loads((pdata / MARKER).read_text())
    assert len(marker["runs"]) == 1, "%d migration runs for one data dir" % len(marker["runs"])
    assert not marker["runs"][0]["errors"], marker["runs"][0]["errors"]
    assert _rows(pdata / "audit.db") == 8
    assert _event_ids(pdata / "audit.db") == want_ids


_DEAD_WRITER = r'''
import os, sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("PRAGMA journal_mode=WAL")
c.execute("PRAGMA wal_autocheckpoint=0")
c.execute("CREATE TABLE audit_events (id INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE NOT NULL, "
          "timestamp TEXT NOT NULL, audit_session_id TEXT NOT NULL, event_type TEXT NOT NULL, agent_id TEXT NOT NULL)")
c.executemany("INSERT INTO audit_events (event_id, timestamp, audit_session_id, event_type, agent_id) "
              "VALUES (?, 't', 's', 'e', 'a')", [("main-%d" % i,) for i in range(3)])
c.commit()
c.execute("PRAGMA wal_checkpoint(TRUNCATE)")  # these 3 rows are now in audit.db itself
c.executemany("INSERT INTO audit_events (event_id, timestamp, audit_session_id, event_type, agent_id) "
              "VALUES (?, 't', 's', 'e', 'a')", [("walonly-%d" % i,) for i in range(4)])
c.commit()
os._exit(0)  # die holding the db: no close, no checkpoint, -wal and -shm stay behind
'''


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def test_migration_leaves_crash_left_wal_source_byte_identical(tmp_path):
    """A 0.2.0 session that was killed leaves audit.db plus a non-empty -wal and a -shm, with
    no process holding them. Opening that db directly (even only to read) checkpoints the
    -wal into audit.db and deletes -wal/-shm when the connection closes. The migration must
    read it through a private copy: all three files byte-identical, WAL-only rows migrated."""
    cfg = tmp_path / "cfg"
    gov = cfg / "plugins" / "cache" / "mkt" / "governance"
    _install(gov / "0.2.0")
    st = gov / "0.2.0" / "state"
    st.mkdir(exist_ok=True)
    w = subprocess.run([sys.executable, "-c", _DEAD_WRITER, str(st / "audit.db")], capture_output=True,
                       text=True, timeout=60)
    assert w.returncode == 0, w.stderr
    files = [st / n for n in ("audit.db", "audit.db-wal", "audit.db-shm")]
    assert all(f.is_file() for f in files) and files[1].stat().st_size > 0
    before = {f.name: _sha(f) for f in files}
    tree_before = _tree_hash(gov / "0.2.0")
    # The 4 walonly rows exist only in the -wal: a copy of audit.db alone has just the 3 main rows.
    probe = tmp_path / "probe" / "audit.db"
    probe.parent.mkdir()
    shutil.copyfile(files[0], probe)
    assert _event_ids(probe) == {"main-%d" % i for i in range(3)}
    new = _install(gov / "0.3.0")
    pdata = cfg / "plugins" / "data" / "governance-mkt"
    d, marker = _ensure(new, _clean_env(tmp_path / "home", CLAUDE_PLUGIN_DATA=pdata), tmp_path)
    after = {f.name: _sha(f) for f in files if f.exists()}
    assert after == before, "migration changed or removed the legacy audit db files"
    (st / ".migrated-to").unlink()
    assert _tree_hash(gov / "0.2.0") == tree_before
    assert not marker["runs"][0]["errors"], marker["runs"][0]["errors"]
    want = {"main-%d" % i for i in range(3)} | {"walonly-%d" % i for i in range(4)}
    assert _event_ids(d / "audit.db") == want
    assert _event_ids(d / "migrated" / "governance-0.2.0" / "state" / "audit.db") == want


def test_repeat_migrate_from_never_overwrites_an_archive(tmp_path):
    """paths.py: archives never overwrite. A repeat --migrate-from of an unchanged source
    writes nothing new; of a changed source, keeps the first archive and adds audit.1.db."""
    cfg, gov, new, db1, db2 = _cache_with_old_versions(tmp_path)
    pdata = cfg / "plugins" / "data" / "governance-mkt"
    env = _clean_env(tmp_path / "home", CLAUDE_PLUGIN_DATA=pdata)
    d, _ = _ensure(new, env, tmp_path)
    arch = d / "migrated" / "governance-0.2.0" / "state"
    first = _sha(arch / "audit.db")

    def migrate_from():
        p = _py("import sys; sys.path.insert(0, %r)\nfrom governance.lib import paths\n"
                "sys.exit(paths.main(['--migrate-from', %r]))" % (str(new), str(gov / "0.2.0")), env, tmp_path)
        assert p.returncode == 0, p.stderr + p.stdout
        return json.loads(p.stdout)

    migrate_from()
    assert _sha(arch / "audit.db") == first
    assert sorted(p.name for p in arch.glob("audit*.db")) == ["audit.db"]
    # The old install kept running after the first migration: 2 more events in its db.
    c = sqlite3.connect(str(db2))
    c.executemany("INSERT INTO audit_events (event_id, timestamp, audit_session_id, event_type, agent_id, "
                  "tool_name, outcome) VALUES (?, 't', 's', 'tool_invoked', 'agent', 'Bash', 'allow')",
                  [("late-0",), ("late-1",)])
    c.commit()
    c.close()
    report = migrate_from()
    assert report["sources"][0]["audit_rows_added"] == 2
    assert _sha(arch / "audit.db") == first, "the existing archive was overwritten"
    assert _rows(arch / "audit.db") == 5
    assert sorted(p.name for p in arch.glob("audit*.db")) == ["audit.1.db", "audit.db"]
    assert _event_ids(arch / "audit.1.db") == _event_ids(db2)
    assert _rows(d / "audit.db") == 10
    migrate_from()  # the changed content is archived now: nothing new
    assert sorted(p.name for p in arch.glob("audit*.db")) == ["audit.1.db", "audit.db"]


def _migrate_from(root: Path, src: Path, env: dict, cwd: Path, umask: int = None) -> dict:
    """`python -m governance.lib.paths --migrate-from src`, run with the code at root."""
    pre = "import os; os.umask(%d)\n" % umask if umask is not None else ""
    p = _py(pre + "import sys; sys.path.insert(0, %r)\nfrom governance.lib import paths\n"
            "sys.exit(paths.main(['--migrate-from', %r]))" % (str(root), str(src)), env, cwd)
    assert p.returncode == 0, p.stderr + p.stdout
    return json.loads(p.stdout)


def test_repeat_migrate_from_never_overwrites_live_files(tmp_path):
    """--migrate-from is the documented way to import an old install later, "safe to repeat".
    Live policy files, manifests, state and logs the operator has since edited (or that the
    migration itself put there) stay byte-identical, however often it is repeated."""
    cfg, gov, new, db1, db2 = _cache_with_old_versions(tmp_path)
    pdata = cfg / "plugins" / "data" / "governance-mkt"
    env = _clean_env(tmp_path / "home", CLAUDE_PLUGIN_DATA=pdata)
    d, _ = _ensure(new, env, tmp_path)
    live = ["tool-tiers.yaml", "host-allowlist.yaml", "manifests/agent-v020.yaml",
            "manifests/agent-v010.yaml", "logs/hook-wrapper.log"]
    for rel in live:
        assert (d / rel).is_file(), rel
        (d / rel).write_text("live edit of %s after the migration\n" % rel)
    want = {rel: _sha(d / rel) for rel in live}
    for _ in range(2):
        for v in ("0.2.0", "0.1.0"):
            report = _migrate_from(new, gov / v, env, tmp_path)
            assert not report["errors"], report["errors"]
            assert "copied" not in report, report.get("copied")
    assert {rel: _sha(d / rel) for rel in live} == want, "a repeat --migrate-from overwrote a live file"


def _modes(top: Path) -> dict:
    return {str(p.relative_to(top)): oct(p.stat().st_mode & 0o777) for p in [top] + sorted(top.rglob("*"))}


def test_data_dir_and_migrated_archives_are_owner_only(tmp_path):
    """The data dir is 0700, and the migrated/ archives (copies of old audit trails) are owner-only
    on their own: directories 0700, files 0600, under the usual umask 022 and with 0644 sources."""
    cfg, gov, new, db1, db2 = _cache_with_old_versions(tmp_path)
    for p in (gov / "0.2.0" / "state").rglob("*"):
        os.chmod(p, 0o755 if p.is_dir() else 0o644)
    pdata = cfg / "plugins" / "data" / "governance-mkt"
    env = _clean_env(tmp_path / "home", CLAUDE_PLUGIN_DATA=pdata)
    p = _py("import os; os.umask(0o022)\nimport sys; sys.path.insert(0, %r)\n"
            "from governance.lib import paths\nprint(paths.ensure_data_dir())" % str(new), env, tmp_path)
    assert p.returncode == 0, p.stderr
    assert Path(p.stdout.strip()) == pdata
    assert oct(pdata.stat().st_mode & 0o777) == "0o700"
    arch = pdata / "migrated"

    def check():
        modes = _modes(arch)
        assert len(modes) > 10 and (arch / "governance-0.2.0" / "state" / "audit.db").is_file()
        bad = {k: m for k, m in modes.items()
               if m != ("0o700" if (arch / k).is_dir() else "0o600")}
        assert not bad, bad

    check()
    # A repeat run that archives a changed source (audit.1.db) keeps the archive private too.
    c = sqlite3.connect(str(db2))
    c.execute("INSERT INTO audit_events (event_id, timestamp, audit_session_id, event_type, agent_id) "
              "VALUES ('late-0', 't', 's', 'tool_invoked', 'agent')")
    c.commit()
    c.close()
    _migrate_from(new, gov / "0.2.0", env, tmp_path, umask=0o022)
    assert (arch / "governance-0.2.0" / "state" / "audit.1.db").is_file()
    check()
    assert oct(pdata.stat().st_mode & 0o777) == "0o700"


def _row(db: Path, event_id: str) -> tuple:
    c = sqlite3.connect(str(db))
    try:
        return c.execute("SELECT * FROM audit_events WHERE event_id = ?", (event_id,)).fetchone()
    finally:
        c.close()


def test_merge_never_replaces_an_existing_live_row(tmp_path):
    """A legacy row whose event_id is already in the live audit trail is skipped (INSERT OR
    IGNORE): the live row keeps its id and every column."""
    cfg = tmp_path / "cfg"
    root = _install(cfg / "plugins" / "cache" / "mkt" / "governance" / "0.3.0")
    pdata = cfg / "plugins" / "data" / "governance-mkt"
    env = _clean_env(tmp_path / "home", CLAUDE_PLUGIN_DATA=pdata, GOVERNANCE_LEGACY_ROOTS="")
    db = _emit(root, env, 2, "live")
    c = sqlite3.connect(str(db))
    with audit_chain.write_tx(c):  # the live trail is hash-chained: append through it
        audit_chain.append(c, {"event_id": "old-000", "timestamp": "live-ts",
                               "audit_session_id": "live-s", "event_type": "tool_invoked",
                               "agent_id": "live-agent", "tool_name": "Read",
                               "outcome": "live-outcome"})
    c.close()
    live_row = _row(db, "old-000")
    old = tmp_path / "elsewhere" / "governance"
    old_db = _old_layout(old, 3, "exempt: []", "old")
    assert _row(old_db, "old-000")[1:] != live_row[1:]  # same event_id, different content
    report = _migrate_from(root, old, env, tmp_path)
    assert not report["errors"], report["errors"]
    assert report["sources"][0]["audit_rows_added"] == 2
    assert _row(db, "old-000") == live_row, "a legacy row replaced a live row"
    assert _rows(db) == 5
    assert {"old-001", "old-002"} <= _event_ids(db)


def test_symlinked_sibling_version_is_never_a_source(tmp_path):
    """A sibling version dir that is a symlink is skipped, wherever it points: it could name a
    foreign tree. Its events, files and manifests are not imported and it is not touched."""
    cfg = tmp_path / "cfg"
    gov = cfg / "plugins" / "cache" / "mkt" / "governance"
    db2 = _old_layout(gov / "0.2.0", 5, "exempt: [Read, Glob]", "v020")
    foreign = tmp_path / "foreign" / "governance"
    _old_layout(foreign, 4, "exempt: [foreign]", "foreign")
    os.symlink(foreign, gov / "0.1.9")
    foreign_hash = _tree_hash(foreign)
    new = _install(gov / "0.3.0")
    pdata = cfg / "plugins" / "data" / "governance-mkt"
    d, marker = _ensure(new, _clean_env(tmp_path / "home", CLAUDE_PLUGIN_DATA=pdata), tmp_path)
    run = marker["runs"][0]
    assert not run["errors"], run["errors"]
    assert [s["label"] for s in run["sources"]] == ["governance-0.2.0"]
    assert _event_ids(d / "audit.db") == _event_ids(db2)
    assert sorted(p.name for p in (d / "migrated").iterdir()) == ["governance-0.2.0"]
    assert not (d / "manifests" / "agent-foreign.yaml").exists()
    assert "foreign" not in (d / "tool-tiers.yaml").read_text()
    assert not (foreign / "state" / ".migrated-to").exists()
    assert _tree_hash(foreign) == foreign_hash


def test_same_named_sources_get_their_own_archive(tmp_path):
    """Two old installs in directories with the same name (both .../governance) are archived
    under migrated/governance/ and migrated/governance-2/, not mixed in one folder. A repeat
    --migrate-from reuses each source's own label (recorded in the marker); a third
    same-named source gets governance-3. No event is lost and no source is modified."""
    cfg = tmp_path / "cfg"
    root = _install(cfg / "plugins" / "cache" / "mkt" / "governance" / "0.3.0")
    srcs = {}
    for tag, rows in (("one", 3), ("two", 4), ("three", 2)):
        srcs[tag] = tmp_path / tag / "governance"
        _old_layout(srcs[tag], rows, "exempt: [%s]" % tag, tag)
    ids = {tag: _event_ids(s / "state" / "audit.db") for tag, s in srcs.items()}
    hashes = {tag: _tree_hash(s) for tag, s in srcs.items()}
    pdata = cfg / "plugins" / "data" / "governance-mkt"
    env = _clean_env(tmp_path / "home", CLAUDE_PLUGIN_DATA=pdata,
                     GOVERNANCE_LEGACY_ROOTS="%s:%s" % (srcs["one"], srcs["two"]))
    d, marker = _ensure(root, env, tmp_path)
    run = marker["runs"][0]
    assert not run["errors"], run["errors"]
    assert [s["label"] for s in run["sources"]] == ["governance", "governance-2"]
    arch = {tag: d / "migrated" / label for tag, label in
            (("one", "governance"), ("two", "governance-2"), ("three", "governance-3"))}

    def check_archive(tag):
        st = arch[tag] / "state"
        assert ("exempt: [%s]" % tag) in (st / "tool-tiers.yaml").read_text()
        assert sorted(p.name for p in (st / "manifests").glob("agent-*")) == ["agent-%s.yaml" % tag]
        assert sorted(p.name for p in st.glob("audit*.db")) == ["audit.db"]
        assert _event_ids(st / "audit.db") == ids[tag]
        assert "from %s" % tag in (arch[tag] / "governance-state" / "hook-wrapper.log").read_text()

    for tag in ("one", "two"):
        check_archive(tag)
    assert _event_ids(d / "audit.db") == ids["one"] | ids["two"]
    for _ in range(2):  # repeats reuse each source's label from the marker
        for tag, label in (("two", "governance-2"), ("one", "governance")):
            report = _migrate_from(root, srcs[tag], env, tmp_path)
            assert not report["errors"], report["errors"]
            assert [s["label"] for s in report["sources"]] == [label]
            assert report["sources"][0]["audit_rows_added"] == 0
    assert sorted(p.name for p in (d / "migrated").iterdir()) == ["governance", "governance-2"]
    report = _migrate_from(root, srcs["three"], env, tmp_path)
    assert [s["label"] for s in report["sources"]] == ["governance-3"]
    for tag in ("one", "two", "three"):
        check_archive(tag)
    assert _event_ids(d / "audit.db") == ids["one"] | ids["two"] | ids["three"]
    for tag, s in srcs.items():
        (s / "state" / ".migrated-to").unlink()
        assert _tree_hash(s) == hashes[tag], "migration modified its source " + tag


def test_unique_label_claims_within_one_run(tmp_path):
    """Two same-named sources of one run get different labels even before either archive
    folder exists on disk (for example when the first source's archive could not be made)."""
    from governance.lib import paths
    d = tmp_path / "data"
    d.mkdir()
    owners = {}
    a, b = tmp_path / "a" / "governance", tmp_path / "b" / "governance"
    assert paths._unique_label(a, d, owners) == "governance"
    assert paths._unique_label(b, d, owners) == "governance-2"
    assert paths._unique_label(a, d, owners) == "governance"
    assert not (d / "migrated").exists()


def _marker_paths(d: Path) -> list:
    return [s["path"] for run in json.loads((d / MARKER).read_text())["runs"] for s in run["sources"]]


def _own_archive(arch: Path, tag: str) -> bool:
    """arch (migrated/<label>/) holds exactly one source's edit, manifest and one audit db."""
    st = arch / "state"
    return (("exempt: [%s]" % tag) in (st / "tool-tiers.yaml").read_text()
            and sorted(p.name for p in (st / "manifests").glob("agent-*")) == ["agent-%s.yaml" % tag]
            and sorted(p.name for p in st.glob("audit*.db")) == ["audit.db"])


def _two_relative_sources(tmp_path):
    cfg = tmp_path / "cfg"
    root = _install(cfg / "plugins" / "cache" / "mkt" / "governance" / "0.3.0")
    a, b = tmp_path / "rel" / "a" / "governance", tmp_path / "rel" / "b" / "governance"
    _old_layout(a, 2, "exempt: [ra]", "ra")
    _old_layout(b, 3, "exempt: [rb]", "rb")
    pdata = cfg / "plugins" / "data" / "governance-mkt"
    env = _clean_env(tmp_path / "home", CLAUDE_PLUGIN_DATA=pdata, GOVERNANCE_LEGACY_ROOTS="")
    return root, a, b, pdata, env


def test_label_ownership_does_not_depend_on_how_the_path_is_spelled(tmp_path):
    """The marker records each source's resolved path (realpath), so ownership of an archive
    label does not depend on the cwd or on how --migrate-from was spelled: relative, absolute,
    through a symlink, or a symlink with another name. Each distinct source keeps its own label
    and folder; nothing is mixed or lost (VERDICT-4 J1-rel)."""
    root, a, b, pdata, env = _two_relative_sources(tmp_path)
    ids = _event_ids(a / "state" / "audit.db") | _event_ids(b / "state" / "audit.db")
    hashes = {"a": _tree_hash(a), "b": _tree_hash(b)}
    (tmp_path / "links").mkdir()
    os.symlink(a, tmp_path / "links" / "governance")
    os.symlink(a, tmp_path / "links" / "old-gov")
    runs = [  # (what --migrate-from is given, the cwd, the label it must get)
        (Path("governance"), a.parent, "governance"),          # a, relative from rel/a
        (a, tmp_path, "governance"),                            # a, absolute, another cwd
        (Path("governance"), b.parent, "governance-2"),        # b, the same relative spelling from rel/b
        (Path("../b/governance"), a.parent, "governance-2"),   # b, another relative spelling
        (tmp_path / "links" / "governance", tmp_path, "governance"),   # a through a symlink
        (Path("old-gov"), tmp_path / "links", "governance"),   # a through a symlink with another name
        (Path("."), a, "governance"),                           # a as "." from inside it
    ]
    for given, cwd, want in runs:
        report = _migrate_from(root, given, env, cwd)
        assert not report["errors"], report["errors"]
        assert [s["label"] for s in report["sources"]] == [want], (given, cwd, report["sources"])
        assert report["sources"][0]["path"] == os.path.realpath(cwd / given)
    assert sorted(p.name for p in (pdata / "migrated").iterdir()) == ["governance", "governance-2"]
    assert _own_archive(pdata / "migrated" / "governance", "ra")
    assert _own_archive(pdata / "migrated" / "governance-2", "rb")
    assert set(_marker_paths(pdata)) == {os.path.realpath(a), os.path.realpath(b)}
    assert _event_ids(pdata / "audit.db") == ids
    for tag, s in (("a", a), ("b", b)):
        (s / "state" / ".migrated-to").unlink()
        assert _tree_hash(s) == hashes[tag], "migration modified its source " + tag


def test_relative_path_in_a_marker_from_0_3_2_is_never_reused(tmp_path):
    """0.3.0-0.3.2 recorded the path as typed. A relative one cannot be resolved later (its cwd
    is unknown), so its label stays owned by no nameable source: it is never reused, a
    different same-named source is never mixed into it, and nothing crashes or is lost."""
    root, a, b, pdata, env = _two_relative_sources(tmp_path)
    report = _migrate_from(root, a, env, tmp_path)
    assert [s["label"] for s in report["sources"]] == ["governance"]
    marker = json.loads((pdata / MARKER).read_text())
    for run in marker["runs"]:
        for s in run["sources"]:
            s["path"] = "governance"  # what 0.3.2 wrote for `--migrate-from governance` from rel/a
    (pdata / MARKER).write_text(json.dumps(marker))
    arch_a = _tree_hash(pdata / "migrated" / "governance")
    report = _migrate_from(root, Path("governance"), env, b.parent)  # b, same relative spelling
    assert not report["errors"], report["errors"]
    assert [s["label"] for s in report["sources"]] == ["governance-2"]
    report = _migrate_from(root, Path("governance"), env, a.parent)  # a again: a new copy, never a mix
    assert not report["errors"], report["errors"]
    assert [s["label"] for s in report["sources"]] == ["governance-3"]
    assert report["sources"][0]["audit_rows_added"] == 0
    assert _tree_hash(pdata / "migrated" / "governance") == arch_a
    assert _own_archive(pdata / "migrated" / "governance-2", "rb")
    assert _own_archive(pdata / "migrated" / "governance-3", "ra")
    assert _event_ids(pdata / "audit.db") == _event_ids(a / "state" / "audit.db") | _event_ids(b / "state" / "audit.db")


def test_first_recorded_owner_of_a_label_wins(tmp_path):
    """A marker written by 0.3.1 can name two sources under one label (0.3.1 had no per-source
    labels). The first run that recorded the label owns it: the folder holds that source's
    files. The other source gets a label of its own from then on."""
    root, a, b, pdata, env = _two_relative_sources(tmp_path)
    _migrate_from(root, a, env, tmp_path)
    marker = json.loads((pdata / MARKER).read_text())
    marker["runs"].append({"sources": [{"path": str(b), "label": "governance"}], "errors": []})
    (pdata / MARKER).write_text(json.dumps(marker))
    report = _migrate_from(root, b, env, tmp_path)
    assert [s["label"] for s in report["sources"]] == ["governance-2"]
    report = _migrate_from(root, a, env, tmp_path)
    assert [s["label"] for s in report["sources"]] == ["governance"]
    assert _own_archive(pdata / "migrated" / "governance", "ra")
    assert _own_archive(pdata / "migrated" / "governance-2", "rb")


def test_lost_marker_never_reuses_an_archive_folder_on_disk(tmp_path):
    """Without the marker the owner of an existing migrated/<label>/ is unknown, so it is
    never reused: a repeat run writes a new <label>-N copy (a duplicate, never a mix), and the
    old folder is left exactly as it was."""
    root, a, b, pdata, env = _two_relative_sources(tmp_path)
    _migrate_from(root, a, env, tmp_path)
    before = _tree_hash(pdata / "migrated" / "governance")
    (pdata / MARKER).rename(pdata / "marker.lost")
    report = _migrate_from(root, a, env, tmp_path)
    assert not report["errors"], report["errors"]
    assert [s["label"] for s in report["sources"]] == ["governance-2"]
    report = _migrate_from(root, b, env, tmp_path)
    assert [s["label"] for s in report["sources"]] == ["governance-3"]
    assert _tree_hash(pdata / "migrated" / "governance") == before
    assert _own_archive(pdata / "migrated" / "governance-2", "ra")
    assert _own_archive(pdata / "migrated" / "governance-3", "rb")


def test_make_private_never_follows_a_symlink(tmp_path):
    """Making migrated/ owner-only never changes the mode of anything outside it. Migration
    never writes a symlink into migrated/, but one can get there another way (an operator, a
    restore); a chmod through it would change the mode of its target."""
    root, a, b, pdata, env = _two_relative_sources(tmp_path)
    _migrate_from(root, a, env, tmp_path)
    outside_file, outside_dir = tmp_path / "outside.txt", tmp_path / "outside-dir"
    outside_file.write_text("not governance's\n")
    outside_dir.mkdir()
    os.chmod(outside_file, 0o644)
    os.chmod(outside_dir, 0o755)
    arch = pdata / "migrated" / "governance"
    os.symlink(outside_file, arch / "state" / "link-to-file")
    os.symlink(outside_dir, arch / "link-to-dir")
    os.chmod(arch / "state" / "tool-tiers.yaml", 0o644)
    _migrate_from(root, a, env, tmp_path)  # the repeat run makes migrated/ private again
    assert oct(outside_file.stat().st_mode & 0o777) == "0o644"
    assert oct(outside_dir.stat().st_mode & 0o777) == "0o755"
    assert (arch / "state" / "link-to-file").is_symlink() and (arch / "link-to-dir").is_symlink()
    assert oct((arch / "state" / "tool-tiers.yaml").stat().st_mode & 0o777) == "0o600"


def test_symlinked_sibling_pointing_to_another_sibling_is_never_a_source(tmp_path):
    """"Wherever it points" includes a sibling of the same cache: a symlinked version dir that
    names another version dir is skipped too, so that version is archived once, not twice."""
    cfg, gov, new, db1, db2 = _cache_with_old_versions(tmp_path)
    os.symlink(gov / "0.1.0", gov / "0.1.9")
    pdata = cfg / "plugins" / "data" / "governance-mkt"
    d, marker = _ensure(new, _clean_env(tmp_path / "home", CLAUDE_PLUGIN_DATA=pdata), tmp_path)
    run = marker["runs"][0]
    assert not run["errors"], run["errors"]
    assert [s["label"] for s in run["sources"]] == ["governance-0.1.0", "governance-0.2.0"]
    assert sorted(p.name for p in (d / "migrated").iterdir()) == ["governance-0.1.0", "governance-0.2.0"]
    assert _event_ids(d / "audit.db") == _event_ids(db1) | _event_ids(db2)


def test_no_legacy_state_still_writes_marker(tmp_path):
    root = _install(tmp_path / "cfg" / "plugins" / "cache" / "mkt" / "governance" / "0.3.0")
    env = _clean_env(tmp_path / "home", CLAUDE_PLUGIN_DATA=tmp_path / "pd")
    d, marker = _ensure(root, env, tmp_path)
    assert marker["runs"][0]["note"] == "no legacy state found"
    assert not (d / "audit.db").exists()
    assert (d / "tool-tiers.yaml").read_bytes() == (root / "state" / "tool-tiers.yaml").read_bytes()


def test_user_edits_survive_update(tmp_path):
    """Install N, edit the data-dir YAML and write events, install N+1 beside it."""
    cfg = tmp_path / "cfg"
    gov = cfg / "plugins" / "cache" / "mkt" / "governance"
    pdata = cfg / "plugins" / "data" / "governance-mkt"
    v1 = _install(gov / "0.3.0")
    env = _clean_env(tmp_path / "home", CLAUDE_PLUGIN_DATA=pdata)
    _emit(v1, env, 6, "n")
    (pdata / "host-allowlist.yaml").write_text("allowed_hosts: [mine.example.com]\n")
    v2 = _install(gov / "0.3.1")
    (v2 / "state" / "host-allowlist.yaml").write_text("allowed_hosts: [template-changed.example.com]\n")
    (v1 / ".orphaned_at").write_text("1")
    db = _emit(v2, env, 3, "n+1")
    assert db == pdata / "audit.db"
    assert _rows(db) == 9
    assert (pdata / "host-allowlist.yaml").read_text() == "allowed_hosts: [mine.example.com]\n"
    assert not (v1 / "state" / "audit.db").exists() and not (v2 / "state" / "audit.db").exists()
    p = _py("import sys; sys.path.insert(0, %r)\n"
            "import json\n"
            "from governance.lib.security.security_config import load_security_config\n"
            "print(json.dumps(list(load_security_config().host_allowlist)))" % str(v2), env, tmp_path)
    assert p.returncode == 0, p.stderr
    allowlist = json.loads(p.stdout.strip().splitlines()[-1])
    # Exactly the user's edit: mine.example.com is in the loaded list as a whole entry.
    assert allowlist == ["mine.example.com"], allowlist
    assert "template-changed.example.com" not in allowlist, allowlist  # not the new template's


# ---------------------------------------------------------------------------
# hooks.json and the wrapper notes
# ---------------------------------------------------------------------------
def _underscore_keys(obj, path=""):
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k.startswith("_"):
                out.append(path + "/" + k)
            out += _underscore_keys(v, path + "/" + k)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out += _underscore_keys(v, "%s[%d]" % (path, i))
    return out


def test_hooks_json_has_no_unknown_keys():
    cfg = json.loads((ROOT / "hooks" / "hooks.json").read_text())
    assert set(cfg) <= {"description", "hooks"}, set(cfg)
    assert _underscore_keys(cfg) == []
    for grp in cfg["hooks"]["PreToolUse"]:
        assert set(grp) <= {"matcher", "hooks"}
        for h in grp["hooks"]:
            assert set(h) <= {"type", "command", "timeout"}, set(h)


def _run_wrapper(root, home, session, debug=False):
    env = _clean_env(home, CLAUDE_PLUGIN_ROOT=root, CLAUDE_PLUGIN_DATA=home / "pd",
                     GOVERNANCE_PYTHON=sys.executable, GOVERNANCE_SECRETS_HELPER=home / "none.sh",
                     CLAUDE_CODE_SESSION_ID="same-env-every-call")  # the payload's session_id must win
    if debug:
        env["GOVERNANCE_DEBUG"] = "1"
    payload = {"session_id": session, "hook_event_name": "PreToolUse", "cwd": str(home),
               "tool_name": "Bash", "tool_input": {"command": "ls"}}
    p = subprocess.run(["/bin/bash", str(root / "hooks" / "pre_tool_check_wrapper.sh")],
                       input=json.dumps(payload), capture_output=True, text=True, env=env,
                       cwd=str(home), timeout=60)
    assert p.returncode == 0, p.stderr
    return p.stderr.count("hook runs without Qdrant")


def test_no_qdrant_note_once_per_session(tmp_path):
    root = _install(tmp_path / "plugin")
    home = tmp_path / "home"
    home.mkdir()
    assert [_run_wrapper(root, home, "A") for _ in range(3)] == [1, 0, 0]
    assert _run_wrapper(root, home, "B") == 1
    assert [_run_wrapper(root, home, "B", debug=True) for _ in range(2)] == [1, 1]
    log = (home / "pd" / "logs" / "hook-wrapper.log").read_text()
    assert log.count("hook runs without Qdrant") == 4
    assert not (root / "governance" / "state").exists()
    # The wrapper reads stdin to find the session; the Python hook must still get the
    # payload: one policy_check audit event per call, for the Bash tool.
    c = sqlite3.connect(str(home / "pd" / "audit.db"))
    try:
        rows = c.execute("SELECT tool_name, event_type FROM audit_events").fetchall()
    finally:
        c.close()
    # ...and the hook's own decision row for it on the audit chain.
    assert sorted(rows) == [("Bash", "decision")] * 6 + [("Bash", "policy_check")] * 6, rows


@pytest.mark.parametrize("hostile", ['a"b', 'x") SELECT 1 --', '""'])
def test_merge_quotes_hostile_legacy_column_names(tmp_path, hostile):
    """A legacy column name holding a double quote stays one identifier (Code Hardener
    finding, paths.py:387): the row is copied and the name cannot change the statement."""
    from governance.lib import paths

    src, dst = tmp_path / "legacy.db", tmp_path / "live.db"
    c = sqlite3.connect(str(src))
    q = '"%s"' % hostile.replace('"', '""')
    c.execute("CREATE TABLE audit_events (id INTEGER PRIMARY KEY, event_id TEXT UNIQUE, %s TEXT)" % q)
    c.execute("INSERT INTO audit_events (event_id, %s) VALUES ('e-1', 'kept')" % q)
    c.commit()
    c.close()
    sqlite3.connect(str(dst)).close()  # live DB with no audit_events table yet
    assert paths._merge_events(src, dst) == 1
    c = sqlite3.connect(str(dst))
    try:
        assert c.execute("SELECT event_id, %s FROM audit_events" % q).fetchall() == [("e-1", "kept")]
    finally:
        c.close()
