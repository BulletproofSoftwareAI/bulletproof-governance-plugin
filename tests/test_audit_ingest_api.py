"""T4: host audit-ingest receiver (REQ-OBS-005/006/014/016, CISO C-3, C-5, L-1, L-3, L-5).

Each test runs the receiver on 127.0.0.1:0 in a thread, against an AuditBus on
tmp_path. Secrets are random 64-hex values generated per test run; nothing
here touches the real state/ dir, the real audit.db or port 8127.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import logging
import os
import plistlib
import re
import secrets
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from collections import namedtuple
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import pytest

from governance.lib import audit_ingest_api as api
from governance.lib.audit_bus import AuditBus, AuditStoreUnavailable

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "run-audit-ingest.sh"
PLIST = REPO / "launchd" / "com.example.governance-audit-ingest.plist"

ECON = secrets.token_hex(32)
RUNTIME = secrets.token_hex(32)
BACKFILL = secrets.token_hex(32)
OTHER = secrets.token_hex(32)


def sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


# Every value that must never reach a log line (API-14, API-22, API-25).
FORBIDDEN = {ECON, RUNTIME, BACKFILL, OTHER, sha(ECON), sha(RUNTIME),
             sha(BACKFILL), sha(OTHER), "a" * 31}
SENT_SIGNATURES: set[str] = set()

BASE_ENV = {
    "AUDIT_INGEST_HMAC_SECRET_ECONOMICS": ECON,
    "AUDIT_INGEST_HMAC_SECRET_RUNTIME_SECURITY": RUNTIME,
    "METRICS_BACKFILL_HMAC_SECRET_SHA256": sha(BACKFILL),
}
SECRET_FOR = {"economics-api": ECON, "runtime-security": RUNTIME}

# Shared vector (architecture-spec section 4, recorded for T2/BF-12).
VECTOR_SECRET = "obs-test-vector-secret"
VECTOR_TS = "1760000000"
VECTOR_BODY = b'{"events":[]}'
VECTOR_HEX = "b829c3e971973928b56a3c4edcfebaa45c1aa9aeb4cedec5a45facae062838c5"


# ---------------------------------------------------------------------------
# Harness
# ---------------------------------------------------------------------------
@pytest.fixture(autouse=True)
def _logs_never_carry_secrets(caplog):
    """API-14: no test secret, digest or sent signature appears in any log."""
    caplog.set_level(logging.DEBUG)
    yield
    text = caplog.text
    for value in FORBIDDEN | SENT_SIGNATURES:
        assert value not in text


class Receiver:
    def __init__(self, tmp_path: Path, env: dict):
        self.bus = AuditBus(db_path=tmp_path / "audit.db",
                            buffer_path=tmp_path / "audit-buffer.json")
        api.set_bus_for_tests(self.bus)
        api.set_state_dir_for_tests(tmp_path)
        api.configure(dict(env))
        self.server = api.make_server("127.0.0.1", 0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        api.set_bus_for_tests(None)
        api.set_state_dir_for_tests(None)

    def row_count(self) -> int:
        conn = sqlite3.connect(self.bus.db_path)
        try:
            return conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
        finally:
            conn.close()

    def event_id_counts(self) -> dict:
        conn = sqlite3.connect(self.bus.db_path)
        try:
            return dict(conn.execute(
                "SELECT event_id, COUNT(*) FROM audit_events GROUP BY event_id"))
        finally:
            conn.close()

    # -- clients ----------------------------------------------------------
    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
        finally:
            conn.close()
        for name in hdrs:
            assert not name.startswith("access-control-"), name  # API-23
        return resp.status, hdrs, data

    def post(self, events=None, key="economics-api", secret=None, body=None,
             ts=None, sig=None):
        if body is None:
            body = json.dumps({"events": events}).encode("utf-8")
        ts = ts if ts is not None else str(int(time.time()))
        if sig is None:
            sig = "sha256=" + api.compute_signature(
                secret or SECRET_FOR.get(key, OTHER), ts, body)
        SENT_SIGNATURES.add(sig.split("=", 1)[-1])
        return self.request("POST", "/v1/audit/events", body=body, headers={
            "Content-Type": "application/json",
            "X-Audit-Key-Id": key,
            "X-Audit-Timestamp": ts,
            "X-Audit-Signature": sig,
        })

    def raw(self, head: bytes, body: bytes = b"", wait=15.0):
        """Send raw bytes; return (status, headers, body, seconds_to_close)."""
        s = socket.create_connection(("127.0.0.1", self.port), timeout=wait)
        start = time.monotonic()
        try:
            s.sendall(head + body)
            chunks = []
            while True:
                try:
                    chunk = s.recv(65536)
                except (ConnectionResetError, socket.timeout):
                    break
                if not chunk:
                    break
                chunks.append(chunk)
        finally:
            s.close()
        elapsed = time.monotonic() - start
        data = b"".join(chunks)
        if not data:
            return None, {}, b"", elapsed
        head_part, _, payload = data.partition(b"\r\n\r\n")
        lines = head_part.decode("latin-1").split("\r\n")
        status = int(lines[0].split()[1])
        hdrs = {}
        for line in lines[1:]:
            k, _, v = line.partition(":")
            hdrs[k.strip().lower()] = v.strip()
        for name in hdrs:
            assert not name.startswith("access-control-"), name
        return status, hdrs, payload, elapsed


@pytest.fixture
def receiver(tmp_path):
    made = []

    def start(env=None):
        r = Receiver(tmp_path / f"r{len(made)}", BASE_ENV if env is None else env)
        made.append(r)
        return r

    (tmp_path / "r0").mkdir()
    for i in range(1, 6):
        (tmp_path / f"r{i}").mkdir()
    yield start
    for r in made:
        r.close()


def wire(event_type="economics.cost_event", age_sec=10, **overrides):
    ev = {
        "event_id": str(uuid.uuid4()),
        "timestamp": (datetime.now(timezone.utc)
                      - timedelta(seconds=age_sec)).isoformat(),
        "audit_session_id": str(uuid.uuid4()),
        "event_type": event_type,
        "agent_id": "claude-tracked",
        "tool_name": None, "task_id": None, "target_agent_id": None,
        "detail": {"model": "claude-sonnet-5", "cost_cents": 1},
        "outcome": "info",
    }
    ev.update(overrides)
    return ev


def err(data: bytes) -> str:
    return json.loads(data)["error"]


def auth_head(r, content_length: str | None, key="economics-api") -> bytes:
    lines = ["POST /v1/audit/events HTTP/1.1", "Host: 127.0.0.1",
             f"X-Audit-Key-Id: {key}",
             f"X-Audit-Timestamp: {int(time.time())}",
             "X-Audit-Signature: sha256=" + "0" * 64]
    if content_length is not None:
        lines.append(f"Content-Length: {content_length}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")


# ---------------------------------------------------------------------------
# API-01 .. API-25
# ---------------------------------------------------------------------------
def test_api01_health_unauthenticated(receiver):
    r = receiver()
    status, hdrs, data = r.request("GET", "/v1/audit/health")
    assert status == 200
    body = json.loads(data)
    assert set(body) == {"status", "service", "version", "keys_configured",
                         "db_ok", "last_ingest_at", "started_at"}
    assert "db_path" not in body
    assert body["status"] == "ok"
    assert body["service"] == "governance-audit-ingest"
    assert body["version"] == "1.0.0"
    assert body["keys_configured"] == ["economics-api", "runtime-security"]
    assert body["db_ok"] is True
    assert body["last_ingest_at"] is None
    assert hdrs.get("server", "").startswith("GovernanceAuditIngest/")
    assert "python" not in hdrs.get("server", "").lower()


def test_api01_health_reports_last_ingest_and_db_failure(receiver, monkeypatch):
    r = receiver()
    assert r.post([wire()])[0] == 200
    body = json.loads(r.request("GET", "/v1/audit/health")[2])
    assert body["last_ingest_at"] is not None

    def boom():
        raise sqlite3.OperationalError("disk I/O error")
    monkeypatch.setattr(r.bus, "_get_connection", boom)
    body = json.loads(r.request("GET", "/v1/audit/health")[2])
    assert body["db_ok"] is False
    assert body["status"] == "degraded"


def test_api02_unset_key_503(receiver):
    env = dict(BASE_ENV)
    del env["AUDIT_INGEST_HMAC_SECRET_ECONOMICS"]
    r = receiver(env)
    status, _, data = r.post([wire()])
    assert status == 503
    assert err(data) == "ingest disabled for this key"
    status, _, _ = r.post([wire("security.runtime_event")],
                          key="runtime-security")
    assert status == 200
    health = json.loads(r.request("GET", "/v1/audit/health")[2])
    assert health["keys_configured"] == ["runtime-security"]
    assert health["status"] == "degraded"


def test_api03_unknown_key_401(receiver, caplog):
    r = receiver()
    status, _, data = r.post([wire()], key="mallory", secret=OTHER)
    assert status == 401
    assert data == b'{"error": "unauthorized"}'
    assert "reason=unknown_key" in caplog.text
    assert "mallory" not in caplog.text


def test_api04_bad_signature_401(receiver, caplog):
    r = receiver()
    status, _, data = r.post([wire()], secret=RUNTIME)
    assert status == 401
    assert err(data) == "unauthorized"
    assert "reason=bad_sig" in caplog.text
    assert r.row_count() == 0


def test_api05_stale_timestamp_401(receiver, caplog):
    r = receiver()
    status, _, data = r.post([wire()], ts=str(int(time.time()) - 301))
    assert status == 401
    assert json.loads(data) == {"error": "unauthorized"}
    assert "reason=stale_ts" in caplog.text
    status, _, _ = r.post([wire()], ts=str(int(time.time()) + 301))
    assert status == 401


def test_api06_missing_content_length_411(receiver):
    r = receiver()
    status, _, data, _ = r.raw(auth_head(r, None))
    assert status == 411
    assert err(data) == "length required"


def test_api07_body_too_large_413(receiver):
    r = receiver()
    status, _, data, _ = r.raw(auth_head(r, "524289"))
    assert status == 413
    assert r.row_count() == 0


def test_api08_non_json_400(receiver):
    r = receiver()
    for body in (b"not json", b'{"events": [NaN]}', b"\xff\xfe",
                 b"[" * 100000):
        status, _, data = r.post(body=body)
        assert status == 400, body[:10]
        assert err(data) == "invalid json"


def test_api09_envelope_422(receiver):
    r = receiver()
    too_many = [wire() for _ in range(201)]
    for payload in ({"events": []}, {"events": too_many},
                    {"events": "x"}, {"events": {"a": 1}}, {}, ["events"]):
        status, _, data = r.post(body=json.dumps(payload).encode())
        assert status == 422, payload if not isinstance(payload, dict) else list(payload)
        assert err(data) == "invalid envelope"
    assert r.row_count() == 0
    status, _, data = r.post([wire() for _ in range(200)])
    assert status == 200
    assert json.loads(data)["inserted"] == 200


def test_api10_mixed_results(receiver):
    r = receiver()
    first = wire()
    assert r.post([first])[0] == 200
    new = wire()
    stale = wire(age_sec=604900)
    status, _, data = r.post([first, new, stale])
    assert status == 200
    body = json.loads(data)
    assert body["accepted"] == 3
    assert body["inserted"] == 1
    assert body["duplicates"] == 1
    assert body["rejected"] == 1
    assert body["results"] == [
        {"index": 0, "event_id": first["event_id"], "status": "duplicate"},
        {"index": 1, "event_id": new["event_id"], "status": "inserted"},
        {"index": 2, "event_id": stale["event_id"], "status": "rejected",
         "reason": "stale_event"},
    ]
    assert r.row_count() == 2
    conn = sqlite3.connect(r.bus.db_path)
    src = conn.execute(
        "SELECT json_extract(detail, '$._ingest.source'), human_user_id "
        "FROM audit_events WHERE event_id = ?", (new["event_id"],)).fetchone()
    conn.close()
    assert src == ("economics-api", "system")


def test_api11_namespace_enforced(receiver):
    r = receiver()
    status, _, data = r.post([wire("security.threat_detected")])
    assert status == 200
    res = json.loads(data)["results"][0]
    assert res["status"] == "rejected"
    assert "economics-api" in res["reason"]
    status, _, data = r.post([wire("economics.cost_event")],
                             key="runtime-security")
    assert json.loads(data)["results"][0]["status"] == "rejected"
    assert r.row_count() == 0


def test_api12_store_unavailable_503(receiver, monkeypatch):
    r = receiver()

    def unavailable(*a, **k):
        raise AuditStoreUnavailable("database is locked")
    monkeypatch.setattr(r.bus, "ingest_external", unavailable)
    status, hdrs, data = r.post([wire()])
    assert status == 503
    assert hdrs["retry-after"] == "5"
    assert err(data) == "audit store unavailable"
    assert not r.bus.buffer_path.exists()


def test_m1_surrogate_field_rejected_over_http(receiver):
    """A JSON "\\ud800" escape decodes to a lone surrogate; it is rejected per
    event and the rest of the batch still inserts (200, never a dropped socket)."""
    r = receiver()
    good, bad = wire(), wire(agent_id="\ud800")
    body = json.dumps({"events": [good, bad]}).encode("ascii")
    assert b'"\\ud800"' in body  # json.dumps sends the surrogate as an escape
    status, _, data = r.post(body=body)
    assert status == 200
    results = json.loads(data)["results"]
    assert [x["status"] for x in results] == ["inserted", "rejected"]
    assert results[1]["reason"] == "invalid_field: agent_id"
    assert r.row_count() == 1


def test_m1_unexpected_error_returns_json_500(receiver, monkeypatch, caplog):
    r = receiver()

    def boom(*a, **k):
        raise KeyError("payload-marker-must-not-be-logged")
    monkeypatch.setattr(r.bus, "ingest_external", boom)
    status, hdrs, data = r.post([wire()])
    assert status == 500
    assert hdrs["content-type"] == "application/json"
    assert err(data) == "internal error"
    assert "KeyError" in caplog.text
    assert "payload-marker-must-not-be-logged" not in caplog.text
    # The receiver keeps serving after the failure.
    monkeypatch.undo()
    assert r.post([wire()])[0] == 200


def test_api13_non_loopback_refused(monkeypatch):
    monkeypatch.delenv("GOVERNANCE_AUDIT_INGEST_ALLOW_NONLOOPBACK", raising=False)
    monkeypatch.setenv("GOVERNANCE_AUDIT_INGEST_HOST", "0.0.0.0")
    with pytest.raises(SystemExit) as ei:
        api._bind_host()
    assert ei.value.code == 2
    for host in ("192.168.1.10", "example.com"):
        monkeypatch.setenv("GOVERNANCE_AUDIT_INGEST_HOST", host)
        with pytest.raises(SystemExit):
            api._bind_host()
    for host in ("127.0.0.1", "::1", "localhost"):
        monkeypatch.setenv("GOVERNANCE_AUDIT_INGEST_HOST", host)
        assert api._bind_host() == host
    monkeypatch.delenv("GOVERNANCE_AUDIT_INGEST_HOST")
    assert api._bind_host() == "127.0.0.1"
    monkeypatch.setenv("GOVERNANCE_AUDIT_INGEST_HOST", "0.0.0.0")
    monkeypatch.setenv("GOVERNANCE_AUDIT_INGEST_ALLOW_NONLOOPBACK", "1")
    assert api._bind_host() == "0.0.0.0"


def test_api14_logs_carry_no_secret_or_signature(receiver, caplog):
    r = receiver()
    r.post([wire()])
    r.post([wire()], secret=RUNTIME)
    r.post([wire()], ts=str(int(time.time()) - 1000))
    r.post(body=b"nope")
    r.request("GET", "/v1/audit/health")
    assert SENT_SIGNATURES
    assert "status=200" in caplog.text and "reason=bad_sig" in caplog.text
    # The autouse fixture asserts the absence of every secret, digest and
    # signature after this (and every other) test.


def test_api15_shared_vector():
    assert api.compute_signature(VECTOR_SECRET, VECTOR_TS, VECTOR_BODY) == VECTOR_HEX
    now = int(VECTOR_TS)
    assert api._verify(VECTOR_BODY, VECTOR_TS, "sha256=" + VECTOR_HEX,
                       VECTOR_SECRET, now) == (True, "ok")
    assert api._verify(VECTOR_BODY, VECTOR_TS, VECTOR_HEX,
                       VECTOR_SECRET, now) == (True, "ok")
    assert api._verify(VECTOR_BODY, VECTOR_TS, "sha256=" + VECTOR_HEX,
                       VECTOR_SECRET, now + 301) == (False, "stale_ts")
    assert api._verify(VECTOR_BODY + b" ", VECTOR_TS, VECTOR_HEX,
                       VECTOR_SECRET, now) == (False, "bad_sig")
    assert api._verify(VECTOR_BODY, "176000000", VECTOR_HEX,
                       VECTOR_SECRET, now)[0] is False
    # Unicode digits must not pass the ^\d{10}$ check.
    assert api._verify(VECTOR_BODY, "١" * 10, VECTOR_HEX,
                       VECTOR_SECRET, now)[0] is False


def test_api16_concurrent_overlapping_posts(receiver):
    r = receiver()
    pool = [wire() for _ in range(30)]
    results = []

    def worker(i):
        # 10 threads exceed MAX_INFLIGHT=8, so a producer-style retry on
        # 503 busy is part of the contract being exercised here.
        batch = pool[i * 2:i * 2 + 12]
        for _ in range(50):
            status, hdrs, data = r.post(batch)
            if status == 503 and err(data) == "busy":
                time.sleep(0.05)
                continue
            break
        results.append(status)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results == [200] * 10
    counts = r.event_id_counts()
    expected = {e["event_id"] for e in pool[:30]}
    assert set(counts) == expected
    assert set(counts.values()) == {1}


def test_api17_request_bucket(receiver, monkeypatch):
    monkeypatch.setattr(api, "_clock", lambda: 1000.0)
    r = receiver()
    statuses = [r.post([wire()]) for _ in range(21)]
    assert [s[0] for s in statuses[:20]] == [200] * 20
    status, hdrs, data = statuses[20]
    assert status == 429
    assert err(data) == "rate_limited"
    assert re.fullmatch(r"[0-9]+", hdrs["retry-after"])
    assert int(hdrs["retry-after"]) >= 1
    assert r.post([wire("security.runtime_event")],
                  key="runtime-security")[0] == 200

    fresh = receiver()
    for _ in range(50):
        assert fresh.post([wire()], sig="sha256=" + "0" * 64)[0] == 401
    assert [fresh.post([wire()])[0] for _ in range(20)] == [200] * 20


def test_api17_event_bucket(receiver, monkeypatch):
    monkeypatch.setattr(api, "_clock", lambda: 1000.0)
    env = dict(BASE_ENV, GOVERNANCE_AUDIT_INGEST_EVENTS_PER_MIN="250")
    r = receiver(env)
    assert r.post([wire() for _ in range(200)])[0] == 200
    status, hdrs, data = r.post([wire() for _ in range(51)])
    assert status == 429
    assert int(hdrs["retry-after"]) >= 1
    assert r.row_count() == 200


def test_api18_concurrency_cap(receiver, monkeypatch):
    r = receiver()
    # Real ingest work is serialized by the write lock; replace it so all
    # eight slow requests are in flight at once and only the semaphore limits.
    monkeypatch.setattr(api, "_WRITE_LOCK", threading.Semaphore(100))

    def slow(events, *a, **k):
        time.sleep(2)
        return []
    monkeypatch.setattr(r.bus, "ingest_external", slow)
    barrier = threading.Barrier(9)
    out = []

    def worker():
        barrier.wait()
        out.append(r.post([wire()]))

    threads = [threading.Thread(target=worker) for _ in range(9)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    busy = [o for o in out if o[0] == 503]
    assert len(busy) == 1
    assert err(busy[0][2]) == "busy"
    assert busy[0][1]["retry-after"] == "1"
    assert sorted(o[0] for o in out) == [200] * 8 + [503]


def test_api19_stalled_body_closed(receiver):
    r = receiver()
    status, _, _, elapsed = r.raw(auth_head(r, "100"), b"0123456789", wait=20)
    assert status is None  # closed without a response
    assert elapsed < 12
    assert r.row_count() == 0


def test_api20_content_length_format(receiver):
    r = receiver()
    for bad in ("-1", "abc", "12345678", "1e3", "12 ", "+5"):
        status, _, data, _ = r.raw(auth_head(r, bad))
        assert status == 400, bad
        assert err(data) == "invalid content-length"
    assert r.raw(auth_head(r, None))[0] == 411
    dup = auth_head(r, "5").replace(b"\r\n\r\n", b"\r\nContent-Length: 5\r\n\r\n")
    assert r.raw(dup, b"hello")[0] == 400


def test_api21_disk_floor(receiver, monkeypatch):
    r = receiver()
    usage = namedtuple("usage", "total used free")
    monkeypatch.setattr(api.shutil, "disk_usage",
                        lambda p: usage(10 ** 12, 10 ** 12 - 1024, 1024))
    status, hdrs, data = r.post([wire()])
    assert status == 503
    assert hdrs["retry-after"] == "60"
    assert err(data) == "low_disk"
    assert r.row_count() == 0


def _assert_key_state(r, usable, caplog, reasons):
    health = json.loads(r.request("GET", "/v1/audit/health")[2])
    assert health["keys_configured"] == usable
    assert health["status"] == "degraded"
    for key_id in ("economics-api", "runtime-security"):
        events = [wire("economics.cost_event" if key_id == "economics-api"
                       else "security.runtime_event")]
        status = r.post(events, key=key_id)[0]
        assert status == (200 if key_id in usable else 503), key_id
    for key_id, reason in reasons.items():
        assert f"ingest key {key_id} unusable: {reason}" in caplog.text


def test_api22a_short_secret(receiver, caplog):
    env = dict(BASE_ENV, AUDIT_INGEST_HMAC_SECRET_ECONOMICS="a" * 31)
    r = receiver(env)
    _assert_key_state(r, ["runtime-security"], caplog,
                      {"economics-api": "too_short"})


def test_api22b_duplicate_secrets(receiver, caplog):
    env = dict(BASE_ENV, AUDIT_INGEST_HMAC_SECRET_RUNTIME_SECURITY=ECON)
    r = receiver(env)
    _assert_key_state(r, [], caplog, {
        "economics-api": "duplicate_of_other_key",
        "runtime-security": "duplicate_of_other_key"})


def test_api22c_equals_backfill(receiver, caplog):
    env = dict(BASE_ENV, METRICS_BACKFILL_HMAC_SECRET_SHA256=sha(RUNTIME))
    r = receiver(env)
    _assert_key_state(r, ["economics-api"], caplog,
                      {"runtime-security": "equals_backfill_secret"})


@pytest.mark.parametrize("digest", [None, "xyz", sha(BACKFILL).upper()])
def test_api22d_backfill_digest_missing(receiver, caplog, digest):
    env = dict(BASE_ENV)
    if digest is None:
        del env["METRICS_BACKFILL_HMAC_SECRET_SHA256"]
    else:
        env["METRICS_BACKFILL_HMAC_SECRET_SHA256"] = digest
    r = receiver(env)
    _assert_key_state(r, [], caplog, {
        "economics-api": "backfill_digest_missing",
        "runtime-security": "backfill_digest_missing"})
    assert r.post([wire()], key="mallory")[0] == 503


def test_api23_options_405(receiver):
    r = receiver()
    for path in ("/v1/audit/events", "/v1/audit/health"):
        status, _, _ = r.request("OPTIONS", path)
        assert status == 405
    assert r.request("GET", "/v1/audit/events")[0] == 405
    assert r.request("POST", "/v1/audit/health", body=b"{}")[0] == 405
    assert r.request("DELETE", "/v1/audit/events")[0] == 405
    assert r.request("GET", "/nope")[0] == 404
    assert r.request("POST", "/v1/audit/events/x", body=b"{}")[0] == 404


def test_api24_non_ascii_signature(receiver, caplog):
    r = receiver()
    body = json.dumps({"events": [wire()]}).encode()
    head = (b"POST /v1/audit/events HTTP/1.1\r\nHost: x\r\n"
            b"X-Audit-Key-Id: economics-api\r\n"
            + f"X-Audit-Timestamp: {int(time.time())}\r\n".encode()
            + b"X-Audit-Signature: sha256=\xff" + b"a" * 63 + b"\r\n"
            + f"Content-Length: {len(body)}\r\n\r\n".encode())
    status, _, data, _ = r.raw(head, body)
    assert status == 401
    assert err(data) == "unauthorized"
    assert not [rec for rec in caplog.records if rec.levelno >= logging.ERROR]
    assert "Traceback" not in caplog.text
    assert api._verify(b"x", "1760000000", "sha256=é" * 3, "s",
                       1760000000) == (False, "bad_sig")
    assert api._verify(b"x", None, None, "s", 1760000000)[0] is False


def test_api25_plaintext_backfill_never_read(caplog):
    env = {
        "AUDIT_INGEST_HMAC_SECRET_ECONOMICS": ECON,
        "AUDIT_INGEST_HMAC_SECRET_RUNTIME_SECURITY": RUNTIME,
        "METRICS_BACKFILL_HMAC_SECRET": ECON,
        "METRICS_BACKFILL_HMAC_SECRET_SHA256": sha(OTHER),
    }
    with mock.patch.dict(os.environ, env, clear=True):
        usable, unusable = api._load_keys(os.environ)
        assert "METRICS_BACKFILL_HMAC_SECRET" not in os.environ
        assert os.environ["METRICS_BACKFILL_HMAC_SECRET_SHA256"] == sha(OTHER)
    assert set(usable) == {"economics-api", "runtime-security"}
    assert unusable == {}
    assert ("METRICS_BACKFILL_HMAC_SECRET present in receiver environment; "
            "ignored and removed") in caplog.text

    source = (REPO / "governance" / "lib" / "audit_ingest_api.py").read_text()
    name = r"""["']METRICS_BACKFILL_HMAC_SECRET["']"""
    assert not re.search(r"environ\.get\(\s*" + name, source)
    assert not re.search(r"environ\[\s*" + name + r"\s*\]", source)
    assert not re.search(r"getenv\(\s*" + name, source)


def test_load_keys_reasons_unit():
    usable, unusable = api._load_keys({
        "METRICS_BACKFILL_HMAC_SECRET_SHA256": sha(BACKFILL)})
    assert usable == {}
    assert unusable == {"economics-api": "unset", "runtime-security": "unset"}
    usable, unusable = api._load_keys(dict(BASE_ENV))
    assert usable == {"economics-api": ECON, "runtime-security": RUNTIME}


def test_token_bucket_unit():
    b = api.TokenBucket(capacity=2, refill_per_sec=1)
    assert b.take(1, 0.0) == 0.0
    assert b.take(1, 0.0) == 0.0
    assert b.take(1, 0.0) == pytest.approx(1.0)
    assert b.take(1, 0.5) == pytest.approx(0.5)
    assert b.take(1, 1.0) == 0.0
    assert b.take(1, 100.0) == 0.0  # capped at capacity
    assert b.take(1, 100.0) == 0.0
    assert b.take(1, 100.0) > 0


def test_invalid_limit_env_falls_back(receiver, caplog):
    env = dict(BASE_ENV, GOVERNANCE_AUDIT_INGEST_MAX_INFLIGHT="zero",
               GOVERNANCE_AUDIT_INGEST_RPS="-1")
    r = receiver(env)
    assert api._LIMITS["max_inflight"] == 8
    assert api._LIMITS["rps"] == 10.0
    assert "invalid GOVERNANCE_AUDIT_INGEST_MAX_INFLIGHT" in caplog.text
    assert r.post([wire()])[0] == 200


def test_service_token_passed_when_present(receiver, tmp_path):
    token = secrets.token_hex(32)
    state = tmp_path / "r0"
    (state / "audit.token").write_text(token)
    os.chmod(state / "audit.token", 0o600)
    r = Receiver.__new__(Receiver)
    r.bus = AuditBus(db_path=state / "audit.db",
                     buffer_path=state / "audit-buffer.json",
                     service_token=token, enforce_token=True)
    api.set_bus_for_tests(r.bus)
    api.set_state_dir_for_tests(state)
    api.configure(dict(BASE_ENV))
    assert api._SERVICE_TOKEN == token
    r.server = api.make_server("127.0.0.1", 0)
    r.port = r.server.server_address[1]
    r.thread = threading.Thread(target=r.server.serve_forever, daemon=True)
    r.thread.start()
    try:
        assert r.post([wire()])[0] == 200
        assert r.row_count() == 1
    finally:
        r.close()
    FORBIDDEN.add(token)


def test_run_bind_failure_exits_1(tmp_path, monkeypatch):
    holder = socket.socket()
    holder.bind(("127.0.0.1", 0))
    holder.listen(1)
    port = holder.getsockname()[1]
    monkeypatch.setenv("GOVERNANCE_PLUGIN_ROOT", str(tmp_path))
    monkeypatch.setattr(api, "_LOG_PATH", tmp_path / "ingest.log")
    for k in list(os.environ):
        if k.startswith(("AUDIT_INGEST_", "METRICS_BACKFILL_")):
            monkeypatch.delenv(k)
    bus = AuditBus(db_path=tmp_path / "state" / "audit.db",
                   buffer_path=tmp_path / "state" / "audit-buffer.json")
    api.set_bus_for_tests(bus)
    try:
        with pytest.raises(SystemExit) as ei:
            api.run(host="127.0.0.1", port=port)
        assert ei.value.code == 1
    finally:
        holder.close()
        api.set_bus_for_tests(None)
        for h in list(logging.getLogger("governance").handlers):
            if getattr(h, "baseFilename", "") == str(tmp_path / "ingest.log"):
                logging.getLogger("governance").removeHandler(h)
                h.close()
    assert "bind failed" in (tmp_path / "ingest.log").read_text()


# ---------------------------------------------------------------------------
# RI-01 and file checks (launcher + plist)
# ---------------------------------------------------------------------------
def _run_launcher(env_file: Path, expect: str):
    env = {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": str(env_file.parent),
        "METRICS_BACKFILL_HMAC_SECRET": "leak-test",
        "AUDIT_INGEST_DRY_RUN": "1",
        "AUDIT_INGEST_ENV_FILE": str(env_file),
        "AUDIT_INGEST_EXPECT_BACKFILL_SHA256": expect,
    }
    return subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True,
                          text=True, timeout=30)


def test_ri01_launcher_dry_run(tmp_path):
    env_file = tmp_path / "test.env"
    env_file.write_text(
        "# test values only\n"
        "OTHER_KEY=unrelated\n"
        f"AUDIT_INGEST_HMAC_SECRET_ECONOMICS={ECON}\n"
        f"AUDIT_INGEST_HMAC_SECRET_RUNTIME_SECURITY={RUNTIME}\n"
        f"METRICS_BACKFILL_HMAC_SECRET={BACKFILL}\n")
    proc = _run_launcher(env_file, sha(BACKFILL))
    assert proc.returncode == 0, proc.stderr
    out = proc.stdout + proc.stderr
    lines = proc.stdout.splitlines()
    assert "present: AUDIT_INGEST_HMAC_SECRET_ECONOMICS" in lines
    assert "present: AUDIT_INGEST_HMAC_SECRET_RUNTIME_SECURITY" in lines
    assert "present: METRICS_BACKFILL_HMAC_SECRET_SHA256" in lines
    assert "plaintext-backfill-in-env: no" in lines
    assert "backfill-digest-match: yes" in lines
    for value in (ECON, RUNTIME, BACKFILL, sha(BACKFILL), "leak-test"):
        assert value not in out

    env_file.write_text(
        f"AUDIT_INGEST_HMAC_SECRET_ECONOMICS={ECON}\n"
        f"AUDIT_INGEST_HMAC_SECRET_RUNTIME_SECURITY={RUNTIME}\n")
    proc = _run_launcher(env_file, sha(BACKFILL))
    assert proc.returncode == 0, proc.stderr
    lines = proc.stdout.splitlines()
    assert "missing: METRICS_BACKFILL_HMAC_SECRET_SHA256" in lines
    assert "plaintext-backfill-in-env: no" in lines
    assert "backfill-digest-match: no" in lines


def test_ri01_launcher_missing_env_file_degrades(tmp_path):
    proc = _run_launcher(tmp_path / "absent.env", sha(BACKFILL))
    assert proc.returncode == 0
    assert "missing: AUDIT_INGEST_HMAC_SECRET_ECONOMICS" in proc.stdout
    assert "WARNING: env file not readable" in proc.stderr


def test_launcher_syntax_and_plist_lint():
    assert subprocess.run(["bash", "-n", str(SCRIPT)]).returncode == 0
    assert os.access(SCRIPT, os.X_OK)
    # The plist must parse on every platform; plutil exists only on macOS, where launchd
    # reads the file, so its lint runs there on top.
    with open(PLIST, "rb") as fh:
        assert isinstance(plistlib.load(fh), dict)
    if sys.platform == "darwin":
        proc = subprocess.run(["plutil", "-lint", str(PLIST)],
                              capture_output=True, text=True)
        assert proc.returncode == 0
        assert proc.stdout.strip().endswith("OK")
    text = SCRIPT.read_text()
    assert "if env | grep -q '^METRICS_BACKFILL_HMAC_SECRET='; then" in text
    assert "grep -c" not in text
