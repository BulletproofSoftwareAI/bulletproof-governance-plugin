"""T3: AuditBus external ingest (REQ-OBS-005/006/015/019, CISO C-4, C-8).

Every test uses a tmp_path database. Nothing here touches the real state/ dir.
"""

import json
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from governance.lib import audit_bus as ab
from governance.lib.audit_bus import (
    AuditBus,
    AuditStoreUnavailable,
    EventType,
    ExternalEventInvalid,
    build_external_event,
)

NOW = datetime(2026, 10, 7, 17, 0, 0, tzinfo=timezone.utc)
RECEIVED_AT = NOW.isoformat()

ORIGINAL_28 = {
    "TOOL_INVOKED": "tool_invoked",
    "DELEGATION_EVENT": "delegation_event",
    "CONTEXT_PRESSURE": "context_pressure",
    "MEMORY_WRITE": "memory_write",
    "MEMORY_READ": "memory_read",
    "POLICY_CHECK": "policy_check",
    "POLICY_DENY": "policy_deny",
    "HUMAN_GATE": "human_gate",
    "HUMAN_GATE_RESPONSE": "human_gate_response",
    "AGENT_ESCALATE": "agent_escalate",
    "MANIFEST_LOADED": "manifest_loaded",
    "MANIFEST_DERIVED": "manifest_derived",
    "TRUST_CHECK": "trust_check",
    "TRUST_DENY": "trust_deny",
    "CIRCUIT_BREAK": "circuit_break",
    "BUFFER_REPLAY": "buffer_replay",
    "SECURITY_BEHAVIORAL_ANOMALY": "security.behavioral_anomaly",
    "SECURITY_IDENTITY_TRANSITION": "security.identity_transition",
    "SECURITY_MEMORY_INTEGRITY": "security.memory_integrity",
    "SECURITY_QUARANTINE_ACTION": "security.quarantine_action",
    "SECURITY_THREAT_DETECTED": "security.threat_detected",
    "SECURITY_GUARDIAN_ACTION": "security.guardian_action",
    "SECURITY_COORDINATION_ALERT": "security.coordination_alert",
    "SECURITY_INJECTION_BLOCKED": "security.injection_blocked",
    "SECURITY_EXFILTRATION_ALERT": "security.exfiltration_alert",
    "SECURITY_ESCALATION_BLOCKED": "security.escalation_blocked",
    "SECURITY_TOOL_ABUSE": "security.tool_abuse",
    "SECURITY_IDENTITY_ROTATION": "security.identity_rotation",
}

NEW_9 = {
    "ECONOMICS_COST_EVENT": "economics.cost_event",
    "ECONOMICS_BUDGET_WARNING": "economics.budget_warning",
    "ECONOMICS_BUDGET_BREACH": "economics.budget_breach",
    "ECONOMICS_BUDGET_ENFORCEMENT": "economics.budget_enforcement",
    "ECONOMICS_ANOMALY_DETECTED": "economics.anomaly_detected",
    "ECONOMICS_MODEL_ROUTED": "economics.model_routed",
    "ECONOMICS_CACHE_SAVINGS": "economics.cache_savings",
    "ECONOMICS_CHARGEBACK_GENERATED": "economics.chargeback_generated",
    "SECURITY_RUNTIME_EVENT": "security.runtime_event",
}

# The session steps the audit chain records (prompt to stop).
STEP_7 = {
    "PROMPT": "prompt", "TOOL_CALL": "tool_call", "TOOL_RESULT": "tool_result",
    "DECISION": "decision", "REFUSAL": "refusal", "GATE_VERDICT": "gate_verdict",
    "STOP": "stop",
}

NULL_FORCED = (
    "manifest_id", "manifest_version", "manifest_hash", "trust_level",
    "data_classification", "autonomy_depth_remaining", "context_hash",
    "responsible_person", "mfa_method", "mfa_timestamp",
)


@pytest.fixture
def bus(tmp_path):
    return AuditBus(db_path=tmp_path / "audit.db",
                    buffer_path=tmp_path / "audit-buffer.json")


@pytest.fixture(autouse=True)
def _default_age(monkeypatch):
    monkeypatch.delenv("GOVERNANCE_AUDIT_INGEST_MAX_AGE_SEC", raising=False)


def wire(**overrides):
    ev = {
        "event_id": str(uuid.uuid4()),
        "timestamp": (NOW - timedelta(seconds=30)).isoformat(),
        "audit_session_id": str(uuid.uuid4()),
        "event_type": "economics.cost_event",
        "agent_id": "claude-tracked",
        "tool_name": None,
        "task_id": None,
        "target_agent_id": None,
        "detail": {"model": "claude-sonnet-5", "cost_cents": 1},
        "outcome": "info",
    }
    ev.update(overrides)
    return ev


def rows(bus):
    conn = sqlite3.connect(bus.db_path)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM audit_events ORDER BY id")]
    finally:
        conn.close()


def ingest(bus, events, source="economics-api", prefix="economics."):
    """ingest_external with `now` pinned via build_external_event's clock."""
    return bus.ingest_external(events, source, prefix)


@pytest.fixture
def pinned_now(monkeypatch):
    monkeypatch.setattr(ab, "_utcnow", lambda: NOW)
    return NOW


# AB-01
def test_ab01_enum_additions_and_originals_unchanged():
    for name, value in ORIGINAL_28.items():
        assert EventType[name].value == value
    for name, value in {**NEW_9, **STEP_7}.items():
        assert EventType[name].value == value
        assert value in ab.DETAIL_SCHEMAS
    assert len(EventType) == 44
    assert ab.DETAIL_SCHEMAS["economics.budget_breach"][-2:] == [
        "downgraded_from", "downgraded_to"]
    assert ab.DETAIL_SCHEMAS["security.runtime_event"] == [
        "rs_event_type", "severity", "source_service", "payload"]


# AB-02 (+ C-8 extension)
def test_ab02_row_fields_forced_and_ingest_attribution(bus, pinned_now):
    ev = wire()
    res = ingest(bus, [ev])
    assert res == [{"index": 0, "event_id": ev["event_id"],
                    "status": "inserted"}]
    (row,) = rows(bus)
    assert row["event_id"] == ev["event_id"]
    assert row["timestamp"] == datetime.fromisoformat(ev["timestamp"]).isoformat()
    assert row["human_user_id"] == "system"
    assert row["mfa_verified"] == 0
    for col in NULL_FORCED:
        assert row[col] is None, col
    detail = json.loads(row["detail"])
    assert detail["model"] == "claude-sonnet-5"
    assert detail["_ingest"] == {"source": "economics-api",
                                 "received_at": NOW.isoformat()}


def test_ab02_producer_ingest_is_replaced(bus, pinned_now):
    ev = wire(detail={"x": 1, "_ingest": {
        "source": "runtime-security",
        "received_at": "2000-01-01T00:00:00+00:00"}})
    assert ingest(bus, [ev])[0]["status"] == "inserted"
    detail = json.loads(rows(bus)[0]["detail"])
    assert detail["_ingest"] == {"source": "economics-api",
                                 "received_at": NOW.isoformat()}
    assert detail["x"] == 1


def test_ab02_timestamp_normalised_to_utc(pinned_now):
    out = build_external_event(
        wire(timestamp="2026-10-07T18:59:00+02:00"), "economics-api",
        "economics.", RECEIVED_AT, now=NOW)
    assert out["timestamp"] == "2026-10-07T16:59:00+00:00"
    assert len(out) == 22


# AB-03
def test_ab03_duplicate(bus, pinned_now):
    ev = wire()
    assert ingest(bus, [ev])[0]["status"] == "inserted"
    assert ingest(bus, [ev])[0]["status"] == "duplicate"
    assert len(rows(bus)) == 1


# AB-04
def test_ab04_unknown_type_and_wrong_namespace(bus, pinned_now):
    res = ingest(bus, [wire(event_type="economics.not_a_type"),
                       wire(event_type="security.threat_detected")])
    assert res[0]["status"] == "rejected"
    assert res[0]["reason"] == "unknown_event_type"
    assert res[1]["status"] == "rejected"
    assert res[1]["reason"] == (
        "event_type security.threat_detected not allowed for source "
        "economics-api")
    assert rows(bus) == []


def test_ab04_runtime_security_namespace(bus, pinned_now):
    res = bus.ingest_external(
        [wire(event_type="security.runtime_event"),
         wire(event_type="economics.cost_event")],
        "runtime-security", "security.")
    assert [r["status"] for r in res] == ["inserted", "rejected"]


# AB-05
def test_ab05_store_unavailable_never_buffers(bus, pinned_now, monkeypatch):
    def boom():
        raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(bus, "_get_connection", boom)
    with pytest.raises(AuditStoreUnavailable):
        ingest(bus, [wire()])
    assert not bus.buffer_path.exists()


# AB-06
def test_ab06_insert_event_returns_rowcount(bus, pinned_now):
    event = build_external_event(wire(), "economics-api", "economics.",
                                 RECEIVED_AT, now=NOW)
    conn = bus._get_connection()
    try:
        with conn:
            assert bus._insert_event(conn, event) == 1
        with conn:
            assert bus._insert_event(conn, event) == 0
    finally:
        conn.close()


# AB-07
def _detail_of_size(n):
    base = {"pad": ""}
    overhead = len(json.dumps(base, separators=(",", ":")).encode("utf-8"))
    base["pad"] = "a" * (n - overhead)
    assert len(json.dumps(base, separators=(",", ":")).encode("utf-8")) == n
    return base


def test_ab07_detail_size_and_future(pinned_now):
    with pytest.raises(ExternalEventInvalid, match="^detail_too_large$"):
        build_external_event(wire(detail=_detail_of_size(16385)),
                             "economics-api", "economics.", RECEIVED_AT, now=NOW)
    build_external_event(wire(detail=_detail_of_size(16384)),
                         "economics-api", "economics.", RECEIVED_AT, now=NOW)
    with pytest.raises(ExternalEventInvalid, match="^future_timestamp$"):
        build_external_event(
            wire(timestamp=(NOW + timedelta(seconds=301)).isoformat()),
            "economics-api", "economics.", RECEIVED_AT, now=NOW)
    build_external_event(
        wire(timestamp=(NOW + timedelta(seconds=299)).isoformat()),
        "economics-api", "economics.", RECEIVED_AT, now=NOW)


# AB-08 (C-4)
def test_ab08_default_age_bound(bus, pinned_now):
    old = wire(timestamp=(NOW - timedelta(seconds=604801)).isoformat())
    ok = wire(timestamp=(NOW - timedelta(seconds=604799)).isoformat())
    res = ingest(bus, [old, ok])
    assert res[0]["status"] == "rejected"
    assert res[0]["reason"] == "stale_event"
    assert res[1]["status"] == "inserted"
    assert [r["event_id"] for r in rows(bus)] == [ok["event_id"]]


# AB-09 (C-4)
def test_ab09_env_age_bound(bus, pinned_now, monkeypatch):
    monkeypatch.setenv("GOVERNANCE_AUDIT_INGEST_MAX_AGE_SEC", "3600")
    res = ingest(bus, [
        wire(timestamp=(NOW - timedelta(seconds=3601)).isoformat()),
        wire(timestamp=(NOW - timedelta(seconds=3599)).isoformat())])
    assert [r["status"] for r in res] == ["rejected", "inserted"]
    assert res[0]["reason"] == "stale_event"


def test_ab09_invalid_env_falls_back(monkeypatch, caplog):
    monkeypatch.setattr(ab, "_MAX_AGE_WARNED", False)
    for bad in ("abc", "0", "-5", ""):
        monkeypatch.setenv("GOVERNANCE_AUDIT_INGEST_MAX_AGE_SEC", bad)
        assert ab._ingest_max_age_sec() == 604800
    msgs = [r.getMessage() for r in caplog.records
            if "GOVERNANCE_AUDIT_INGEST_MAX_AGE_SEC" in r.getMessage()]
    assert msgs == ["invalid GOVERNANCE_AUDIT_INGEST_MAX_AGE_SEC, using 604800"]
    with pytest.raises(ExternalEventInvalid, match="^stale_event$"):
        build_external_event(
            wire(timestamp=(NOW - timedelta(seconds=604801)).isoformat()),
            "economics-api", "economics.", RECEIVED_AT, now=NOW)


# AB-10 (C-8)
def test_ab10_unknown_top_level_fields(bus, pinned_now):
    bad = [wire(human_user_id="alice"), wire(mfa_verified=1),
           wire(manifest_id="m1")]
    good = wire()
    res = ingest(bus, bad + [good])
    for i, key in enumerate(("human_user_id", "mfa_verified", "manifest_id")):
        assert res[i]["status"] == "rejected"
        assert res[i]["reason"] == f"unknown_field: {key}"
    assert res[3]["status"] == "inserted"
    assert [r["event_id"] for r in rows(bus)] == [good["event_id"]]


def test_ab10_multiple_unknown_fields_sorted(pinned_now):
    with pytest.raises(ExternalEventInvalid) as ei:
        build_external_event(wire(zeta=1, alpha=2), "economics-api",
                             "economics.", RECEIVED_AT, now=NOW)
    assert str(ei.value) == "unknown_field: alpha,zeta"


# Validation details per E-2
@pytest.mark.parametrize("overrides,reason", [
    ({"event_id": "not-a-uuid"}, "invalid_event_id"),
    ({"event_id": "{%s}" % uuid.uuid4()}, "invalid_event_id"),
    ({"event_id": None}, "invalid_event_id"),
    ({"timestamp": "2026-10-07T17:00:00"}, "invalid_timestamp"),
    ({"timestamp": "yesterday"}, "invalid_timestamp"),
    ({"timestamp": 1760000000}, "invalid_timestamp"),
    ({"event_type": None}, "unknown_event_type"),
    ({"audit_session_id": "x" * 129}, "field_too_long: audit_session_id"),
    ({"agent_id": "x" * 257}, "field_too_long: agent_id"),
    ({"tool_name": "x" * 129}, "field_too_long: tool_name"),
    ({"task_id": "x" * 129}, "field_too_long: task_id"),
    ({"target_agent_id": "x" * 257}, "field_too_long: target_agent_id"),
    ({"agent_id": ""}, "invalid_field: agent_id"),
    ({"audit_session_id": None}, "invalid_field: audit_session_id"),
    ({"tool_name": 5}, "invalid_field: tool_name"),
    ({"outcome": "escalate"}, "invalid_outcome"),
    ({"detail": ["a"]}, "invalid_detail"),
    ({"detail": "text"}, "invalid_detail"),
])
def test_e2_field_rules(overrides, reason):
    with pytest.raises(ExternalEventInvalid) as ei:
        build_external_event(wire(**overrides), "economics-api", "economics.",
                             RECEIVED_AT, now=NOW)
    assert str(ei.value) == reason


def test_e2_boundaries_accepted():
    out = build_external_event(
        wire(audit_session_id="s" * 128, agent_id="a" * 256,
             tool_name="t" * 128, task_id="k" * 128,
             target_agent_id="g" * 256, detail=None, outcome="deny",
             timestamp="2026-10-07T16:59:00Z"),
        "economics-api", "economics.", RECEIVED_AT, now=NOW)
    assert json.loads(out["detail"]) == {
        "_ingest": {"source": "economics-api", "received_at": RECEIVED_AT}}
    assert out["timestamp"] == "2026-10-07T16:59:00+00:00"


def test_non_dict_event_rejected_in_batch(bus, pinned_now):
    res = ingest(bus, ["nope", wire()])
    assert res[0] == {"index": 0, "event_id": None, "status": "rejected",
                      "reason": "invalid_event"}
    assert res[1]["status"] == "inserted"


def test_service_token_enforced(tmp_path, pinned_now):
    from governance.lib.audit_bus import AuditAccessDenied
    bus = AuditBus(db_path=tmp_path / "a.db", buffer_path=tmp_path / "b.json",
                   service_token="t" * 64, enforce_token=True)
    with pytest.raises(AuditAccessDenied):
        bus.ingest_external([wire()], "economics-api", "economics.")
    res = bus.ingest_external([wire()], "economics-api", "economics.",
                              service_token="t" * 64)
    assert res[0]["status"] == "inserted"


# Adversarial review M1: a string that cannot be encoded as UTF-8 (lone surrogate,
# reachable through a JSON "\ud800" escape) is rejected per event, never raised.
@pytest.mark.parametrize("overrides,reason", [
    ({"agent_id": "\ud800"}, "invalid_field: agent_id"),
    ({"audit_session_id": "s\udfff"}, "invalid_field: audit_session_id"),
    ({"tool_name": "\ud800"}, "invalid_field: tool_name"),
    ({"task_id": "\ud800"}, "invalid_field: task_id"),
    ({"target_agent_id": "\ud800"}, "invalid_field: target_agent_id"),
    ({"detail": {"k": "\ud800"}}, "invalid_field: detail"),
    ({"detail": {"\ud800": 1}}, "invalid_field: detail"),
    ({"detail": {"a": [{"b": ["ok", "\udc00"]}]}}, "invalid_field: detail"),
])
def test_m1_non_utf8_string_rejected(overrides, reason):
    with pytest.raises(ExternalEventInvalid) as ei:
        build_external_event(wire(**overrides), "economics-api", "economics.",
                             RECEIVED_AT, now=NOW)
    assert str(ei.value) == reason


def test_m1_surrogate_event_rejected_rest_of_batch_inserts(bus, pinned_now):
    good1, bad, good2 = wire(), wire(agent_id="\ud800"), wire()
    res = ingest(bus, [good1, bad, good2])
    assert [r["status"] for r in res] == ["inserted", "rejected", "inserted"]
    assert res[1] == {"index": 1, "event_id": bad["event_id"],
                      "status": "rejected", "reason": "invalid_field: agent_id"}
    assert {r["event_id"] for r in rows(bus)} == {good1["event_id"],
                                                  good2["event_id"]}
