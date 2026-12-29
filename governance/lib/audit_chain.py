"""bp-chain v1 for the governance audit trail: hash chain, checkpoints, verify, export.

Standard library only (sqlite3, json, hashlib, base64), and importable under Python 3.9,
because the audit write path must work on a machine that has nothing but python3.

Format
------
This implements "bp-chain v1" from the Bulletproof per-build audit view design
(bulletproof-compliance docs/design/2026-12-11-per-build-audit-view-design.md, §2). That
format is the compliance evidence ledger's mechanism cut down to what a plugin needs:

* Every row of ``audit_events`` has a chain record: a JSON object with ``v`` (1),
  ``chain`` ("governance"), ``seq`` (1, 2, 3, ... with no gaps, in append order), ``ts``
  (UTC ``YYYY-MM-DDTHH:MM:SS.ffffffZ``), ``build_id``, ``session_id``, ``tool_use_id``,
  ``type``, ``prev_hash`` (the previous row's hash; 64 zeros for seq 1) and ``hash``.
  Governance adds ``kind``, ``outcome``, ``summary`` and ``attrs`` (every other column),
  all inside the hash.
* ``hash = SHA-256(b"bp.chain.v1" || 0x00 || canonical(record without "hash"))``.
* Canonical JSON is RFC 8785 restricted to objects, arrays, strings, booleans, null and
  integers within +-(2**53 - 1); floats are refused. The encoder below is the compliance
  ledger's (bulletproof-compliance src/bpc/core/canonical.py), copied because this
  plugin must stay stdlib-only. tests/test_audit_chain.py runs the design's §2.4 test
  vectors through it.
* The record is never stored as text. It is rebuilt from the row's columns, so editing
  any column (an outcome, a tool name, a session id) changes the hash ``verify``
  recomputes. Free text (prompts, tool input, tool output) is not in the chain: it sits in
  ``audit_payloads`` and the row carries its ``payload_sha256``, so a payload can be
  erased without breaking the chain.
* A checkpoint commits to rows 1..n with the RFC 6962 Merkle root over
  ``SHA-256(0x00 || bytes.fromhex(hash))`` leaves, written as a C2SP checkpoint note body
  ``<origin>/chain/governance\\n<n>\\n<base64 root>\\ntime <ts>\\n`` followed by a blank
  line. Governance writes it unsigned (no ``cryptography`` here); anchoring the root in
  the compliance ledger or signing it elsewhere is what makes it hold against someone who
  can rewrite this file.

Storage rules: appends compute ``seq`` and ``prev_hash`` inside the same
``BEGIN IMMEDIATE`` transaction as the insert, and SQLite triggers refuse UPDATE and
DELETE on ``audit_events`` and any INSERT that bypasses the chain. The triggers stop bugs
and casual edits; anyone who can write the file can drop them, which is why the chain and
the checkpoints, not the triggers, are the evidence.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

DOMAIN = b"bp.chain.v1\x00"
GENESIS = "0" * 64
CHAIN_NAME = "governance"
RECORD_VERSION = 1
CHAIN_VERSION = "1"
MAX_SAFE_INT = 2 ** 53 - 1
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}\Z")
TS_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
_TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z\Z")
# An ISO 8601 time with a zone; a fraction of 1 to 6 digits. Anything else (no zone, more
# digits, other layouts) is kept as written.
_ISO_RE = re.compile(r"(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?"
                     r"([Zz]|[+-]\d{2}:?\d{2})\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")

# The columns audit_events had before the chain, in table order.
BASE_COLUMNS = (
    "event_id", "timestamp", "audit_session_id", "event_type", "agent_id",
    "manifest_id", "manifest_version", "manifest_hash", "trust_level",
    "data_classification", "autonomy_depth_remaining", "tool_name", "task_id",
    "target_agent_id", "context_hash", "detail", "outcome", "human_user_id",
    "responsible_person", "mfa_verified", "mfa_method", "mfa_timestamp",
)
# Columns the chain adds. Order matters only for ALTER TABLE.
CHAIN_COLUMNS = (
    ("chain_seq", "INTEGER"),
    ("build_id", "TEXT"),
    ("tool_use_id", "TEXT"),
    ("payload_sha256", "TEXT"),
    ("prev_hash", "TEXT"),
    ("row_hash", "TEXT"),
)
EVENT_COLUMNS = BASE_COLUMNS + ("build_id", "tool_use_id", "payload_sha256")
# Every column that is not a top-level record field goes into attrs, nulls included,
# so the record always has the same shape for a given row.
ATTR_COLUMNS = (
    "event_id", "timestamp", "agent_id", "manifest_id", "manifest_version",
    "manifest_hash", "trust_level", "data_classification", "autonomy_depth_remaining",
    "tool_name", "task_id", "target_agent_id", "context_hash", "detail",
    "human_user_id", "responsible_person", "mfa_verified", "mfa_method",
    "mfa_timestamp", "payload_sha256",
)
INT_COLUMNS = frozenset({"trust_level", "autonomy_depth_remaining", "mfa_verified"})

# The step event types (see EventType in audit_bus) and the bp-audit "kind" each maps to.
STEP_KINDS = {
    "prompt": "prompt",
    "tool_call": "tool_call",
    "tool_result": "tool_result",
    "decision": "decision",
    "refusal": "refusal",
    "gate_verdict": "verdict",
    "stop": "message",
}
_DECISION_TYPES = frozenset({
    "policy_check", "trust_check", "human_gate", "human_gate_response",
    "agent_escalate", "tool_invoked", "delegation_event",
})

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS audit_chain_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_payloads (
    sha256 TEXT PRIMARY KEY,
    content TEXT NOT NULL,
    bytes INTEGER NOT NULL,
    stored_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_checkpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    size INTEGER NOT NULL,
    root TEXT NOT NULL,
    note TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""

_INDEX_SQL = """
CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_chain_seq ON audit_events(chain_seq);
CREATE INDEX IF NOT EXISTS idx_audit_build ON audit_events(build_id);
CREATE INDEX IF NOT EXISTS idx_audit_tool_use ON audit_events(tool_use_id);
"""

TRIGGERS = {
    "audit_events_no_update":
        "CREATE TRIGGER IF NOT EXISTS audit_events_no_update BEFORE UPDATE ON audit_events "
        "BEGIN SELECT RAISE(ABORT, 'audit_events is append-only (bp-chain v1)'); END",
    "audit_events_no_delete":
        "CREATE TRIGGER IF NOT EXISTS audit_events_no_delete BEFORE DELETE ON audit_events "
        "BEGIN SELECT RAISE(ABORT, 'audit_events is append-only (bp-chain v1)'); END",
    "audit_events_chained_insert":
        "CREATE TRIGGER IF NOT EXISTS audit_events_chained_insert BEFORE INSERT ON audit_events "
        "WHEN NEW.row_hash IS NULL OR NEW.prev_hash IS NULL OR NEW.chain_seq IS NULL "
        "BEGIN SELECT RAISE(ABORT, 'audit_events rows must be appended through the hash "
        "chain (bp-chain v1); upgrade the writer'); END",
    "audit_checkpoints_no_update":
        "CREATE TRIGGER IF NOT EXISTS audit_checkpoints_no_update BEFORE UPDATE ON "
        "audit_checkpoints BEGIN SELECT RAISE(ABORT, 'audit_checkpoints is append-only'); END",
    "audit_checkpoints_no_delete":
        "CREATE TRIGGER IF NOT EXISTS audit_checkpoints_no_delete BEFORE DELETE ON "
        "audit_checkpoints BEGIN SELECT RAISE(ABORT, 'audit_checkpoints is append-only'); END",
    "audit_chain_meta_no_update":
        "CREATE TRIGGER IF NOT EXISTS audit_chain_meta_no_update BEFORE UPDATE ON "
        "audit_chain_meta BEGIN SELECT RAISE(ABORT, 'audit_chain_meta is append-only'); END",
    "audit_chain_meta_no_delete":
        "CREATE TRIGGER IF NOT EXISTS audit_chain_meta_no_delete BEFORE DELETE ON "
        "audit_chain_meta BEGIN SELECT RAISE(ABORT, 'audit_chain_meta is append-only'); END",
}


class ChainError(RuntimeError):
    """The chain cannot be read or appended to."""


class CanonicalError(ValueError):
    """The value cannot be canonically encoded."""


# ---------------------------------------------------------------------------
# Canonical JSON (bulletproof-compliance src/bpc/core/canonical.py)
# ---------------------------------------------------------------------------
def canonical_bytes(value: Any) -> bytes:
    parts: List[str] = []
    try:
        _encode(value, parts)
    except RecursionError as exc:
        raise CanonicalError("value is nested too deeply") from exc
    try:
        return "".join(parts).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CanonicalError("string contains an unpaired surrogate") from exc


def _encode(value: Any, out: List[str]) -> None:
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, int):
        if abs(value) > MAX_SAFE_INT:
            raise CanonicalError("integer %d is outside the IEEE-754 safe range" % value)
        out.append(str(value))
    elif isinstance(value, float):
        raise CanonicalError("floats are not allowed in canonical records")
    elif isinstance(value, str):
        out.append(_encode_str(value))
    elif isinstance(value, (list, tuple)):
        out.append("[")
        for i, item in enumerate(value):
            if i:
                out.append(",")
            _encode(item, out)
        out.append("]")
    elif isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise CanonicalError("object keys must be strings, got %s" % type(key).__name__)
        out.append("{")
        for i, key in enumerate(sorted(value, key=_utf16_sort_key)):
            if i:
                out.append(",")
            out.append(_encode_str(key))
            out.append(":")
            _encode(value[key], out)
        out.append("}")
    else:
        raise CanonicalError("type %s cannot be canonically encoded" % type(value).__name__)


def _encode_str(s: str) -> str:
    try:
        s.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CanonicalError("string contains an unpaired surrogate") from exc
    return json.dumps(s, ensure_ascii=False)


def _utf16_sort_key(key: str) -> bytes:
    return key.encode("utf-16-be", "surrogatepass")


def row_hash(record: Dict[str, Any]) -> str:
    """bp-chain v1 hash of a record (any "hash" key is left out)."""
    body = {k: v for k, v in record.items() if k != "hash"}
    return hashlib.sha256(DOMAIN + canonical_bytes(body)).hexdigest()


# ---------------------------------------------------------------------------
# RFC 6962 Merkle tree hash
# ---------------------------------------------------------------------------
EMPTY_ROOT = hashlib.sha256(b"").digest()


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


class MerkleAccumulator:
    """Adds leaves one at a time and gives the RFC 6962 root of the leaves so far.

    The tree of n leaves is the perfect subtrees for the binary digits of n, largest on
    the left, folded from the right; that equals RFC 6962's split at the largest power of
    two below n. One pass, O(log n) per root, so verify can check every checkpoint
    without rebuilding the tree for each one.
    """

    def __init__(self) -> None:
        self._stack: List[Tuple[int, bytes]] = []  # (height, hash)
        self.size = 0

    def add(self, leaf: bytes) -> None:
        h, height = leaf, 0
        while self._stack and self._stack[-1][0] == height:
            _, left = self._stack.pop()
            h = node_hash(left, h)
            height += 1
        self._stack.append((height, h))
        self.size += 1

    def root(self) -> bytes:
        if not self._stack:
            return EMPTY_ROOT
        r = self._stack[-1][1]
        for _, left in reversed(self._stack[:-1]):
            r = node_hash(left, r)
        return r


def merkle_root(row_hashes: Iterable[str]) -> bytes:
    acc = MerkleAccumulator()
    for h in row_hashes:
        acc.add(leaf_hash(bytes.fromhex(h)))
    return acc.root()


# ---------------------------------------------------------------------------
# Ids, timestamps, values
# ---------------------------------------------------------------------------
def utc_now() -> str:
    return datetime.now(timezone.utc).strftime(TS_FORMAT)


def chain_ts(value: Any) -> Any:
    """The record's ts: the row's timestamp as UTC ``...ffffffZ``. A legacy value that does
    not parse as an ISO time with a zone is kept as it is (the record still hashes it)."""
    if not isinstance(value, str):
        return value
    if _TS_RE.match(value):
        return value
    # Parsed by hand, not datetime.fromisoformat: what that accepts differs between Python
    # 3.9 and 3.11, and the same row must hash the same under either.
    m = _ISO_RE.match(value)
    if not m:
        return value
    y, mo, d, h, mi, sec, frac, zone = m.groups()
    if zone in ("Z", "z"):
        offset = timedelta(0)
    else:
        sign = -1 if zone[0] == "-" else 1
        digits = zone[1:].replace(":", "")
        offset = sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
    try:
        dt = datetime(int(y), int(mo), int(d), int(h), int(mi), int(sec),
                      int((frac or "").ljust(6, "0")), tzinfo=timezone(offset))
        return dt.astimezone(timezone.utc).strftime(TS_FORMAT)
    except (ValueError, OverflowError):  # a bad date, or one that leaves year 1..9999 in UTC
        return value


def valid_id(value: Any) -> Optional[str]:
    """value when it is a usable build/session/tool-use id, else None."""
    if isinstance(value, str) and ID_RE.match(value):
        return value
    return None


def _conductor_run_id(start: Path) -> Optional[str]:
    """governance.audit_session_id from the nearest conductor-state.json, searching from
    start up to the git root (or the filesystem root)."""
    try:
        cur = start.resolve()
    except OSError:
        return None
    for d in [cur] + list(cur.parents):
        f = d / "conductor-state.json"
        try:
            if f.is_file() and f.stat().st_size <= (4 << 20):
                data = json.loads(f.read_text(encoding="utf-8"))
                gov = data.get("governance") if isinstance(data, dict) else None
                rid = gov.get("audit_session_id") if isinstance(gov, dict) else None
                if valid_id(rid):
                    return rid
        except (OSError, ValueError, UnicodeDecodeError):
            pass
        if (d / ".git").exists():
            break
    return None


_BUILD_CACHE: Dict[str, Optional[str]] = {}


def resolve_build_id(session_id: Any = None, cwd: Any = None) -> Optional[str]:
    """The build an audit row belongs to (design §3.1): BP_BUILD_ID, else the conductor
    run id from the nearest conductor-state.json, else the Claude Code session id."""
    env = valid_id(os.environ.get("BP_BUILD_ID", ""))
    if env:
        return env
    start = cwd if isinstance(cwd, str) and cwd else None
    if start is None:
        try:
            start = os.getcwd()
        except OSError:
            start = None
    if start:
        if start not in _BUILD_CACHE:
            _BUILD_CACHE[start] = _conductor_run_id(Path(start))
        if _BUILD_CACHE[start]:
            return _BUILD_CACHE[start]
    sid = valid_id(session_id)
    return sid if sid and sid != "unknown" else None


def _as_int(value: Any) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value if abs(value) <= MAX_SAFE_INT else None
    if isinstance(value, float) and value.is_integer() and abs(value) <= MAX_SAFE_INT:
        return int(value)
    if isinstance(value, str) and re.fullmatch(r"-?\d{1,15}", value.strip()):
        return int(value.strip())
    return None


def normalize_event(event: Dict[str, Any]) -> Dict[str, Any]:
    """The event with every column as exactly the type SQLite will hand back (int or None
    for INTEGER columns, str or None for the rest), so the hash computed before the INSERT
    equals the one verify computes from the stored row."""
    out: Dict[str, Any] = {}
    for col in EVENT_COLUMNS:
        v = event.get(col)
        if col in INT_COLUMNS:
            out[col] = _as_int(v)
        elif v is None or isinstance(v, str):
            out[col] = v
        elif isinstance(v, bool):
            out[col] = "1" if v else "0"
        elif isinstance(v, (int, float)):
            out[col] = repr(v) if isinstance(v, float) else str(v)
        else:
            out[col] = json.dumps(v, sort_keys=True, default=str)
    for col in ("build_id", "tool_use_id"):
        out[col] = valid_id(out[col])
    if out["mfa_verified"] is None:
        out["mfa_verified"] = 0
    if not out.get("human_user_id"):
        out["human_user_id"] = "system"
    return out


def _record_value(v: Any) -> Any:
    """A stored SQLite value as a canonical-JSON value. New rows hold only str, int and
    None; a legacy row may hold a REAL, a BLOB or a huge int, which are carried as tagged
    strings so the same row always gives the same record."""
    if v is None or isinstance(v, str):
        return v
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, int):
        return v if abs(v) <= MAX_SAFE_INT else "int:%d" % v
    if isinstance(v, float):
        return "float:%r" % v
    if isinstance(v, (bytes, bytearray, memoryview)):
        return "base64:" + base64.b64encode(bytes(v)).decode("ascii")
    return "repr:%r" % (v,)


def kind_for(event_type: Any, outcome: Any) -> str:
    """The bp-audit kind of a row (design §4: session, prompt, decision, refusal,
    tool_call, tool_result, verdict, phase, message, event, session_end)."""
    et = event_type if isinstance(event_type, str) else ""
    if et in STEP_KINDS:
        return STEP_KINDS[et]
    oc = (outcome if isinstance(outcome, str) else "").lower()
    if oc in ("deny", "denied", "block", "blocked") or et.endswith("_deny") \
            or "blocked" in et or et == "circuit_break":
        return "refusal"
    return "decision" if et in _DECISION_TYPES else "event"


def record_for(row: Dict[str, Any], seq: int, prev_hash: str) -> Dict[str, Any]:
    """The chain record (without "hash") of a row given as a column -> value mapping."""
    v = {c: _record_value(row.get(c)) for c in EVENT_COLUMNS}
    summary = " ".join(
        p for p in (
            v["event_type"] if isinstance(v["event_type"], str) else None,
            v["tool_name"] if isinstance(v["tool_name"], str) else None,
            ("outcome=%s" % v["outcome"]) if isinstance(v["outcome"], str) else None,
        ) if p)
    return {
        "v": RECORD_VERSION,
        "chain": CHAIN_NAME,
        "seq": seq,
        "ts": chain_ts(v["timestamp"]),
        "build_id": v["build_id"],
        "session_id": v["audit_session_id"],
        "tool_use_id": v["tool_use_id"],
        "type": v["event_type"],
        "kind": kind_for(v["event_type"], v["outcome"]),
        "outcome": v["outcome"],
        "summary": summary,
        "attrs": {c: v[c] for c in ATTR_COLUMNS},
        "prev_hash": prev_hash,
    }


# ---------------------------------------------------------------------------
# Transactions and schema
# ---------------------------------------------------------------------------
@contextlib.contextmanager
def write_tx(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """BEGIN IMMEDIATE ... COMMIT: SQLite's write lock is taken before the chain head is
    read, so two writers can never give two rows the same seq."""
    old = conn.isolation_level
    conn.isolation_level = None
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        conn.execute("COMMIT")
    finally:
        conn.isolation_level = old


def _columns(conn: sqlite3.Connection) -> List[str]:
    return [r[1] for r in conn.execute("PRAGMA table_info(audit_events)")]


def _triggers(conn: sqlite3.Connection) -> set:
    return {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='trigger'")}


def _meta(conn: sqlite3.Connection) -> Dict[str, str]:
    try:
        return {k: v for k, v in conn.execute("SELECT key, value FROM audit_chain_meta")}
    except sqlite3.OperationalError:
        return {}


# The audit write gate's key (audit_bus.load_writer_key), as a SHA-256 of a 256-bit random
# value. The meta table refuses UPDATE and DELETE, so a replaced key adds a numbered row and
# the highest number counts.
_KEY_PIN = "writer_key_sha256."


def writer_key_sha256(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _key_pins(conn: sqlite3.Connection) -> Dict[int, str]:
    """Raises when the table is there and cannot be read: that is not "no pin"."""
    if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                        "AND name='audit_chain_meta'").fetchone():
        return {}
    # SQLite accepts any type, and NULL, as a key here.
    return {int(k[len(_KEY_PIN):]): v for k, v in conn.execute(
                "SELECT key, value FROM audit_chain_meta WHERE key LIKE ?", (_KEY_PIN + "%",))
            if isinstance(k, str) and k.startswith(_KEY_PIN) and k[len(_KEY_PIN):].isdecimal()}


def writer_key_pin(conn: sqlite3.Connection) -> Optional[str]:
    """The pin that counts, or None when no key was ever pinned."""
    pins = _key_pins(conn)
    return str(pins[max(pins)]) if pins else None


def pin_writer_key(conn: sqlite3.Connection, token: str) -> None:
    """Call it inside write_tx, together with the change of the key file."""
    conn.execute("INSERT INTO audit_chain_meta (key, value) VALUES (?, ?)",
                 (_KEY_PIN + str(max(_key_pins(conn), default=0) + 1),
                  writer_key_sha256(token)))


def is_chained(conn: sqlite3.Connection) -> bool:
    return _meta(conn).get("chain_version") == CHAIN_VERSION


# Rows hashed per migration transaction. Each batch commits on its own, so a migration cut
# short (a hook's time budget, a killed process) keeps its progress and the next open resumes.
MIGRATE_BATCH = 5000


def migration_state(conn: sqlite3.Connection) -> Dict[str, Any]:
    """{"chained": bool, "in_progress": bool, "hashed": n, "pending": n}."""
    meta = _meta(conn)
    chained = meta.get("chain_version") == CHAIN_VERSION
    out = {"chained": chained, "in_progress": not chained and "migration_started" in meta,
           "hashed": 0, "pending": 0}
    if "chain_seq" in set(_columns(conn)):
        out["hashed"] = head(conn)[0]
        out["pending"] = conn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE chain_seq IS NULL").fetchone()[0]
    return out


def ensure_chain(conn: sqlite3.Connection, budget_s: Optional[float] = None) -> Dict[str, Any]:
    """Bring an audit DB to bp-chain v1 in place. Idempotent; the caller must not hold a
    transaction. Returns {"migrated", "complete", "legacy_rows", ...}.

    The first run adds the chain columns and tables, then hashes every existing row in
    rowid order from GENESIS, MIGRATE_BATCH rows per committed transaction. These "legacy"
    rows are hashed at migration time, so changes made to them before that cannot be
    detected; the count and time are recorded in audit_chain_meta. When every row is
    hashed the append-only triggers go in.

    budget_s bounds the time spent hashing (hooks pass a small one so a large old DB never
    holds up a verdict). Past it, the call returns with complete=False and the next call
    resumes; rows appended meanwhile are hashed after the older ones, in rowid order.
    budget_s=None runs to the end (``governance-audit migrate``).

    A chained DB is never re-hashed. Rows that carry hashes in a DB with no record of a
    migration mean the chain's metadata was removed: that raises ChainError instead of
    re-hashing (which would bless any edit) and verify reports it.
    """
    report: Dict[str, Any] = {"migrated": False, "complete": True, "legacy_rows": 0}
    have = set(_columns(conn))
    if not have:
        raise ChainError("audit_events table does not exist")
    meta = _meta(conn)
    if meta.get("chain_version") not in (None, CHAIN_VERSION):
        raise ChainError("audit DB uses chain version %r; this governance knows %r"
                         % (meta.get("chain_version"), CHAIN_VERSION))
    if meta.get("chain_version") == CHAIN_VERSION:
        if all(c in have for c, _ in CHAIN_COLUMNS) and set(TRIGGERS) <= _triggers(conn):
            return report
        with write_tx(conn):
            _ensure_structure(conn)
            missing = sorted(set(TRIGGERS) - _triggers(conn))
            if missing:
                # Someone dropped append-only triggers. Put them back, and leave a lasting
                # note so verify reports it even after they are restored.
                now = utc_now()
                conn.execute("INSERT OR IGNORE INTO audit_chain_meta (key, value) VALUES (?, ?)",
                             ("triggers_restored:%s" % now, ",".join(missing)))
                report["triggers_restored"] = missing
            _install_guards(conn)
        return report

    # Not chained yet: start the migration, or resume one cut short.
    deadline = None if budget_s is None else time.monotonic() + max(0.0, budget_s)
    with write_tx(conn):
        _ensure_structure(conn)
        if "migration_started" not in _meta(conn):
            if conn.execute("SELECT 1 FROM audit_events WHERE row_hash IS NOT NULL OR "
                            "prev_hash IS NOT NULL OR chain_seq IS NOT NULL LIMIT 1").fetchone():
                raise ChainError(
                    "audit DB rows carry chain hashes but audit_chain_meta has no record of "
                    "a migration: the chain metadata was removed. Not re-hashing (that would "
                    "hide any edit). Keep this file as evidence and move it aside to start a "
                    "new trail")
            # A copied-in trigger must not stop the backfill.
            for name in TRIGGERS:
                conn.execute("DROP TRIGGER IF EXISTS %s" % name)
            conn.execute("INSERT OR IGNORE INTO audit_chain_meta (key, value) VALUES (?, ?)",
                          ("migration_started", utc_now()))
    report["migrated"] = True
    while True:
        with write_tx(conn):
            n = _backfill_batch(conn, MIGRATE_BATCH)
            if n < MIGRATE_BATCH:  # a short batch reached the end: finish in this one
                size, _ = head(conn)
                left = conn.execute(
                    "SELECT COUNT(*) FROM audit_events WHERE chain_seq IS NULL").fetchone()[0]
                if left:
                    raise ChainError("%d row(s) sit before the chain head without a hash; "
                                     "not finishing the migration" % left)
                now = utc_now()
                conn.executemany(
                    "INSERT OR IGNORE INTO audit_chain_meta (key, value) VALUES (?, ?)",
                    [("chain_version", CHAIN_VERSION), ("migrated_at", now),
                     ("legacy_rows", str(size)),
                     ("origin", "governance-%s" % secrets.token_hex(8))])
                _install_guards(conn)
                report.update(legacy_rows=size, migrated_at=now)
                return report
        if deadline is not None and time.monotonic() >= deadline:
            state = migration_state(conn)
            report.update(complete=False, legacy_rows=state["hashed"],
                          pending=state["pending"])
            return report


def _ensure_structure(conn: sqlite3.Connection) -> None:
    have = set(_columns(conn))
    for col, decl in CHAIN_COLUMNS:
        if col not in have:
            conn.execute("ALTER TABLE audit_events ADD COLUMN %s %s" % (col, decl))
    for stmt in _SCHEMA_SQL.split(";"):
        if stmt.strip():
            conn.execute(stmt)
    for stmt in _INDEX_SQL.split(";"):
        if stmt.strip():
            conn.execute(stmt)


def _install_guards(conn: sqlite3.Connection) -> None:
    for sql in TRIGGERS.values():
        conn.execute(sql)


def _backfill_batch(conn: sqlite3.Connection, limit: int) -> int:
    """Hash the next ``limit`` rows after the chain head, in rowid order. rowid, not id: a
    table copied with CREATE TABLE AS keeps an id column but not its primary key."""
    size, prev = head(conn)
    after = 0
    if size:
        after = conn.execute("SELECT rowid FROM audit_events WHERE chain_seq = ?",
                             (size,)).fetchone()[0]
    cur = conn.execute("SELECT rowid AS _rowid, * FROM audit_events WHERE rowid > ? "
                       "ORDER BY rowid LIMIT ?", (after, limit))
    names = [d[0] for d in cur.description]
    rows = [dict(zip(names, r)) for r in cur.fetchall()]
    for r in rows:
        if r.get("chain_seq") is not None:
            raise ChainError("row %s already has chain position %s past the head"
                             % (r["_rowid"], r["chain_seq"]))
        size += 1
        rid = r.pop("_rowid")
        h = row_hash(record_for(r, size, prev))
        conn.execute("UPDATE audit_events SET chain_seq = ?, prev_hash = ?, row_hash = ? "
                     "WHERE rowid = ?", (size, prev, h, rid))
        prev = h
    return len(rows)


def head(conn: sqlite3.Connection) -> Tuple[int, str]:
    """(size, hash of the last row); (0, GENESIS) for an empty chain."""
    row = conn.execute(
        "SELECT chain_seq, row_hash FROM audit_events WHERE chain_seq IS NOT NULL "
        "ORDER BY chain_seq DESC LIMIT 1").fetchone()
    if row is None:
        return 0, GENESIS
    return int(row[0]), str(row[1])


# ---------------------------------------------------------------------------
# Append
# ---------------------------------------------------------------------------
def append(conn: sqlite3.Connection, event: Dict[str, Any],
           payload: Optional[str] = None) -> int:
    """Append one event; the caller holds write_tx. Returns 1 when inserted, 0 when its
    event_id is already in the chain (the INSERT OR IGNORE semantics callers rely on).

    payload: free text that belongs to the event (a prompt, tool input or output). It is
    stored in audit_payloads and only its SHA-256 enters the chain.
    """
    if not event.get("event_id"):
        raise ChainError("event has no event_id")
    if conn.execute("SELECT 1 FROM audit_events WHERE event_id = ?",
                    (event["event_id"],)).fetchone():
        return 0
    ev = dict(event)
    if payload is not None:
        if not isinstance(payload, str):
            payload = json.dumps(payload, sort_keys=True, default=str)
        # A lone surrogate cannot be stored as UTF-8; it becomes "?" before hashing so
        # the stored text and its hash always agree.
        content = payload.encode("utf-8", "replace").decode("utf-8")
        data = content.encode("utf-8")
        digest = hashlib.sha256(data).hexdigest()
        conn.execute("INSERT OR IGNORE INTO audit_payloads (sha256, content, bytes, stored_at) "
                     "VALUES (?, ?, ?, ?)", (digest, content, len(data), utc_now()))
        ev["payload_sha256"] = digest
    ev = normalize_event(ev)
    meta = _meta(conn)
    if meta.get("chain_version") != CHAIN_VERSION:
        if "migration_started" not in meta:
            raise ChainError("audit DB is not on the hash chain (no chain metadata): not "
                             "appending around it; run governance-audit verify")
        # A migration is still hashing older rows (ensure_chain ran out of its budget).
        # The row goes in now and the backfill hashes it in rowid order, after them.
        cols = list(EVENT_COLUMNS)
        conn.execute("INSERT INTO audit_events (%s) VALUES (%s)"
                     % (", ".join(cols), ", ".join("?" * len(cols))), [ev[c] for c in cols])
        return 1
    size, prev = head(conn)
    seq = size + 1
    h = row_hash(record_for(ev, seq, prev))
    cols = list(EVENT_COLUMNS) + ["chain_seq", "prev_hash", "row_hash"]
    vals = [ev[c] for c in EVENT_COLUMNS] + [seq, prev, h]
    conn.execute("INSERT INTO audit_events (%s) VALUES (%s)"
                 % (", ".join(cols), ", ".join("?" * len(cols))), vals)
    return 1


# ---------------------------------------------------------------------------
# Checkpoints
# ---------------------------------------------------------------------------
def checkpoint_body(origin: str, size: int, root: bytes, ts: str) -> str:
    return "%s/chain/%s\n%d\n%s\ntime %s\n" % (
        origin, CHAIN_NAME, size, base64.b64encode(root).decode("ascii"), ts)


def parse_checkpoint_note(note: Any) -> Dict[str, Any]:
    """{origin, size, root (bytes), time} from a checkpoint note; raises ValueError."""
    if not isinstance(note, str) or "\n\n" not in note:
        raise ValueError("not a checkpoint note")
    body = note[: note.index("\n\n") + 1]
    lines = body[:-1].split("\n")
    if len(lines) < 3:
        raise ValueError("checkpoint needs origin, size and root lines")
    origin, size_s, root_s = lines[0], lines[1], lines[2]
    if not origin.endswith("/chain/%s" % CHAIN_NAME):
        raise ValueError("origin %r is not a %s chain" % (origin, CHAIN_NAME))
    if not size_s.isdigit() or (size_s != "0" and size_s.startswith("0")):
        raise ValueError("invalid size %r" % size_s)
    try:
        root = base64.b64decode(root_s, validate=True)
    except Exception:
        raise ValueError("root is not base64") from None
    if len(root) != 32:
        raise ValueError("root must be 32 bytes")
    ts = None
    for ext in lines[3:]:
        if ext.startswith("time "):
            ts = ext[5:]
    return {"origin": origin, "size": int(size_s), "root": root, "time": ts}


def write_checkpoint(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Checkpoint the whole chain now (caller must not hold a transaction). Returns the
    checkpoint line ``{"kind": "chain", "chain", "size", "note"}``. A checkpoint of the
    same size as the last one is not repeated."""
    with write_tx(conn):
        if not is_chained(conn):
            raise ChainError("the audit trail is still being migrated to the hash chain; "
                             "no checkpoint until it is done (governance-audit migrate)")
        size, _ = head(conn)
        last = conn.execute(
            "SELECT size, note FROM audit_checkpoints ORDER BY id DESC LIMIT 1").fetchone()
        if last is not None and int(last[0]) == size:
            return {"kind": "chain", "chain": CHAIN_NAME, "size": size, "note": last[1]}
        hashes = [r[0] for r in conn.execute(
            "SELECT row_hash FROM audit_events WHERE chain_seq IS NOT NULL "
            "ORDER BY chain_seq")]
        root = merkle_root(hashes)
        origin = _meta(conn).get("origin") or "governance"
        ts = utc_now()
        note = checkpoint_body(origin, size, root, ts) + "\n"
        conn.execute("INSERT INTO audit_checkpoints (size, root, note, created_at) "
                     "VALUES (?, ?, ?, ?)", (size, root.hex(), note, ts))
    return {"kind": "chain", "chain": CHAIN_NAME, "size": size, "note": note}


def last_checkpoint_time(conn: sqlite3.Connection) -> Optional[str]:
    try:
        row = conn.execute(
            "SELECT created_at FROM audit_checkpoints ORDER BY id DESC LIMIT 1").fetchone()
    except sqlite3.OperationalError:
        return None
    return row[0] if row else None


def checkpoints(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    try:
        rows = conn.execute("SELECT size, note FROM audit_checkpoints ORDER BY id").fetchall()
    except sqlite3.OperationalError:
        return []
    return [{"kind": "chain", "chain": CHAIN_NAME, "size": int(s), "note": n} for s, n in rows]


# ---------------------------------------------------------------------------
# Verify
# ---------------------------------------------------------------------------
def _iter_rows(conn: sqlite3.Connection, where: str = "", params: tuple = ()) -> Iterator[dict]:
    cur = conn.execute(
        "SELECT * FROM audit_events %s ORDER BY chain_seq IS NULL, chain_seq, id" % where,
        params)
    names = [d[0] for d in cur.description]
    for r in cur:
        yield dict(zip(names, r))


def verify(conn: sqlite3.Connection,
           extra_checkpoints: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Check the whole chain and every checkpoint. Never writes.

    Returns {"ok", "size", "head", "first_break", "checkpoints", "anchored",
    "unanchored", "legacy_rows", "migrated_at", "triggers_missing", "payloads_missing",
    "payloads_mismatch", "warnings"}. first_break is None or {"seq", "id", "event_id",
    "reason"} for the first link that fails, in chain order.
    """
    result: Dict[str, Any] = {
        "ok": False, "size": 0, "head": GENESIS, "first_break": None, "checkpoints": 0,
        "anchored": 0, "unanchored": 0, "legacy_rows": 0, "migrated_at": None,
        "triggers_missing": [], "payloads_missing": 0, "payloads_mismatch": 0,
        "warnings": [],
    }
    cols = set(_columns(conn))
    if not cols:
        result["first_break"] = {"seq": None, "id": None, "event_id": None,
                                 "reason": "no audit_events table"}
        return result
    meta = _meta(conn)
    if meta.get("chain_version") != CHAIN_VERSION or \
            not all(c in cols for c, _ in CHAIN_COLUMNS):
        if "chain_seq" in cols and "migration_started" in meta:
            st = migration_state(conn)
            reason = ("migration to the hash chain is in progress: %d row(s) hashed, %d to "
                      "go (run: governance-audit migrate)" % (st["hashed"], st["pending"]))
        elif "row_hash" in cols and conn.execute(
                "SELECT 1 FROM audit_events WHERE row_hash IS NOT NULL LIMIT 1").fetchone():
            reason = ("rows carry chain hashes but audit_chain_meta has no record of the "
                      "chain: its metadata was removed")
        else:
            reason = "this audit DB has no hash chain yet (run: governance-audit migrate)"
        result["first_break"] = {"seq": None, "id": None, "event_id": None, "reason": reason}
        return result
    result["legacy_rows"] = int(meta.get("legacy_rows", "0") or 0)
    result["migrated_at"] = meta.get("migrated_at")
    result["triggers_missing"] = sorted(set(TRIGGERS) - _triggers(conn))
    for key in sorted(k for k in meta if k.startswith("triggers_restored:")):
        result["warnings"].append(
            "append-only trigger(s) %s were found missing and restored at %s"
            % (meta[key], key.split(":", 1)[1]))
    if result["triggers_missing"]:
        result["warnings"].append(
            "append-only trigger(s) missing: %s (dropped by someone with write access?)"
            % ", ".join(result["triggers_missing"]))

    acc = MerkleAccumulator()
    roots: Dict[int, bytes] = {0: EMPTY_ROOT}
    db_cps = checkpoints(conn)
    n_db = len(db_cps)
    cps = db_cps + list(extra_checkpoints or [])
    want_sizes = set()
    parsed = []
    for k, line in enumerate(cps, start=1):
        try:
            cp = parse_checkpoint_note(line.get("note") if isinstance(line, dict) else None)
        except ValueError as exc:
            result["first_break"] = {"seq": None, "id": None, "event_id": None,
                                     "reason": "checkpoint %d unreadable: %s" % (k, exc)}
            return result
        parsed.append((k, cp))
        want_sizes.add(cp["size"])

    expected, prev = 1, GENESIS
    payload_check = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='audit_payloads'"
    ).fetchone() is not None
    for r in _iter_rows(conn):
        seq = r.get("chain_seq")
        where = {"seq": seq, "id": r.get("id"), "event_id": r.get("event_id")}
        if seq is None or r.get("row_hash") is None or r.get("prev_hash") is None:
            where["reason"] = ("row id %s (event %s) has no chain hash: it was written "
                               "around the chain" % (r.get("id"), r.get("event_id")))
            result["first_break"] = where
            break
        if seq != expected:
            where["reason"] = ("seq %d follows seq %d: row(s) %s deleted or reordered"
                               % (seq, expected - 1,
                                  ("%d..%d" % (expected, seq - 1)) if seq > expected
                                  else str(seq)))
            result["first_break"] = where
            break
        if r["prev_hash"] != prev:
            where["reason"] = ("row %d's prev_hash does not match row %d's hash: row %d or "
                               "its hash was changed" % (seq, seq - 1, seq - 1))
            where["seq"] = seq - 1 if seq > 1 else seq
            result["first_break"] = where
            break
        try:
            computed = row_hash(record_for(r, seq, prev))
        except Exception as exc:  # noqa: BLE001 - any row that cannot be hashed is the break
            where["reason"] = "row %d cannot be encoded: %s: %s" % (seq, type(exc).__name__, exc)
            result["first_break"] = where
            break
        if not _HEX64.match(str(r["row_hash"])) or computed != r["row_hash"]:
            where["reason"] = ("row %d (event %s) does not match its hash: the row was "
                               "edited" % (seq, r.get("event_id")))
            result["first_break"] = where
            break
        if payload_check and r.get("payload_sha256"):
            p = conn.execute("SELECT content FROM audit_payloads WHERE sha256 = ?",
                             (r["payload_sha256"],)).fetchone()
            if p is None:
                result["payloads_missing"] += 1
            elif hashlib.sha256(p[0].encode("utf-8", "replace")).hexdigest() \
                    != r["payload_sha256"]:
                result["payloads_mismatch"] += 1
        acc.add(leaf_hash(bytes.fromhex(r["row_hash"])))
        if seq in want_sizes:
            roots[seq] = acc.root()
        prev = r["row_hash"]
        expected += 1

    size = expected - 1
    result["size"], result["head"] = size, prev
    if result["first_break"] is not None:
        return result

    best = 0
    last_size = -1
    for k, cp in parsed:
        if cp["size"] > size:
            result["first_break"] = {
                "seq": size + 1, "id": None, "event_id": None,
                "reason": "checkpoint %d covers %d rows but only %d exist: rows after %d "
                          "were removed" % (k, cp["size"], size, size)}
            return result
        if roots.get(cp["size"]) != cp["root"]:
            result["first_break"] = {
                "seq": None, "id": None, "event_id": None,
                "reason": "checkpoint %d: rows 1..%d do not match its Merkle root: history "
                          "was rewritten" % (k, cp["size"])}
            return result
        if k <= n_db and cp["size"] < last_size:
            result["warnings"].append("checkpoint %d is smaller than the one before it" % k)
        if k <= n_db:
            last_size = cp["size"]
        best = max(best, cp["size"])
    result["checkpoints"] = len(parsed)
    result["anchored"] = best
    result["unanchored"] = size - best
    if result["unanchored"]:
        result["warnings"].append("%d row(s) after the last checkpoint are not anchored"
                                  % result["unanchored"])
    if result["payloads_mismatch"]:
        result["first_break"] = {"seq": None, "id": None, "event_id": None,
                                 "reason": "%d payload(s) do not match their hash"
                                           % result["payloads_mismatch"]}
        return result
    if result["payloads_missing"]:
        result["warnings"].append("%d payload(s) erased or missing (the chain is unaffected)"
                                  % result["payloads_missing"])
    if result["legacy_rows"]:
        result["warnings"].append(
            "rows 1..%d predate the chain and were hashed at migration (%s); changes made "
            "to them before then cannot be detected"
            % (result["legacy_rows"], result["migrated_at"]))
    result["ok"] = True
    return result


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------
def chain_records(conn: sqlite3.Connection, match: Optional[Dict[str, str]] = None
                  ) -> Iterator[Tuple[Dict[str, Any], bool, Dict[str, Any]]]:
    """(record with "hash", matches, raw row) for every chained row in seq order.
    match is {column: value} (audit_session_id or build_id)."""
    for r in _iter_rows(conn, "WHERE chain_seq IS NOT NULL"):
        rec = record_for(r, int(r["chain_seq"]), r["prev_hash"])
        rec["hash"] = r["row_hash"]
        hit = bool(match) and all(r.get(k) == v for k, v in match.items())
        yield rec, hit, r


def payload_for(conn: sqlite3.Connection, sha: Optional[str]) -> Optional[str]:
    if not sha:
        return None
    row = conn.execute("SELECT content FROM audit_payloads WHERE sha256 = ?", (sha,)).fetchone()
    return row[0] if row else None


def elided(rec: Dict[str, Any]) -> Dict[str, Any]:
    """A row of another session/build in a scoped export: its link and Merkle leaf only."""
    return {"seq": rec["seq"], "prev_hash": rec["prev_hash"], "hash": rec["hash"],
            "elided": True}


def jsonl_line(obj: Dict[str, Any]) -> str:
    return canonical_bytes(obj).decode("utf-8") + "\n"


def verify_export(lines: Iterable[str]) -> Dict[str, Any]:
    """Offline check of a JSONL export: links, row hashes (elided rows count by link and
    leaf only) and every checkpoint root. Mirrors bp-audit's reader."""
    rows: List[Dict[str, Any]] = []
    cps: List[Dict[str, Any]] = []
    for n, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            return {"ok": False, "reason": "line %d is not JSON" % n}
        if not isinstance(obj, dict):
            return {"ok": False, "reason": "line %d is not an object" % n}
        (cps if obj.get("kind") == "chain" and "seq" not in obj else rows).append(obj)
    prev = GENESIS
    acc = MerkleAccumulator()
    roots = {0: EMPTY_ROOT}
    for i, row in enumerate(rows, start=1):
        h = row.get("hash")
        if row.get("seq") != i:
            return {"ok": False, "reason": "row %d: seq %r (deleted, inserted or reordered)"
                    % (i, row.get("seq"))}
        if row.get("prev_hash") != prev:
            return {"ok": False, "reason": "row %d: prev_hash does not match row %d" % (i, i - 1)}
        if not (isinstance(h, str) and _HEX64.match(h)):
            return {"ok": False, "reason": "row %d: hash is not 64 hex digits" % i}
        if not row.get("elided"):
            try:
                if row_hash(row) != h:
                    return {"ok": False, "reason": "row %d: content does not match its hash" % i}
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "reason": "row %d: %s" % (i, exc)}
        acc.add(leaf_hash(bytes.fromhex(h)))
        roots[i] = acc.root()
        prev = h
    for k, line in enumerate(cps, start=1):
        try:
            cp = parse_checkpoint_note(line.get("note"))
        except ValueError as exc:
            return {"ok": False, "reason": "checkpoint %d: %s" % (k, exc)}
        if cp["size"] > len(rows):
            return {"ok": False, "reason": "checkpoint %d covers %d rows but the export has %d"
                    % (k, cp["size"], len(rows))}
        if roots[cp["size"]] != cp["root"]:
            return {"ok": False, "reason": "checkpoint %d: root does not match rows 1..%d"
                    % (k, cp["size"])}
    return {"ok": True, "rows": len(rows), "head": prev, "checkpoints": len(cps),
            "full_rows": sum(1 for r in rows if not r.get("elided"))}
