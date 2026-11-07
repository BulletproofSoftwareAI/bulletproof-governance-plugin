"""Regression tests for the two repo-only security fixes the 0.2.0 port preserves.

00c35ed  dashboard_api: POST /api/security/token minted an operator JWT for any
         anonymous caller; manifest.load_static_manifest followed "../" and
         absolute agent ids out of the manifests directory.
16716f8  audit_bus: the fallback buffer wrote credentials in clear text to a
         world-readable file.

The live line of this plugin never had either fix, so a future port from it would
silently drop them. Each test below fails on the unfixed code.
"""
import json
import os
import stat

import pytest

SECRET = "example-bootstrap-secret-0123456789"


# ---------------------------------------------------------------------------
# 00c35ed (a): anonymous token issuance
# ---------------------------------------------------------------------------
@pytest.fixture
def dashboard(monkeypatch):
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient

    from governance.lib.security import dashboard_api

    monkeypatch.setattr(dashboard_api, "JWT_SECRET", SECRET)
    return TestClient(dashboard_api.create_app())


def test_token_refused_without_credentials(dashboard):
    r = dashboard.post("/api/security/token", json={"subject": "attacker"})
    assert r.status_code == 401
    assert "token" not in r.json()


def test_token_refused_with_wrong_secret(dashboard):
    for headers in (
        {"Authorization": "Bearer wrong-secret"},
        {"X-Security-Secret": "wrong-secret"},
        {"Authorization": "Basic " + SECRET},  # right value, wrong scheme
    ):
        r = dashboard.post("/api/security/token", json={"subject": "x"}, headers=headers)
        assert r.status_code == 401, headers


def test_token_issued_with_correct_secret(dashboard):
    """Positive control: the refusal above is the check, not a broken endpoint."""
    for headers in ({"Authorization": "Bearer " + SECRET}, {"X-Security-Secret": SECRET}):
        r = dashboard.post("/api/security/token", json={"subject": "operator"}, headers=headers)
        assert r.status_code == 200, r.text
        assert r.json()["token"]


def test_token_rejects_empty_subject(dashboard):
    r = dashboard.post(
        "/api/security/token", json={"subject": "  "}, headers={"X-Security-Secret": SECRET}
    )
    assert r.status_code == 400


def test_token_refused_when_secret_unset(monkeypatch):
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient

    from governance.lib.security import dashboard_api

    monkeypatch.setattr(dashboard_api, "JWT_SECRET", "")
    client = TestClient(dashboard_api.create_app())
    r = client.post("/api/security/token", json={}, headers={"X-Security-Secret": ""})
    assert r.status_code == 500
    assert "token" not in r.json()


# ---------------------------------------------------------------------------
# 00c35ed (b): manifest path traversal
# ---------------------------------------------------------------------------
@pytest.fixture
def manifests(tmp_path, monkeypatch):
    mdir = tmp_path / "manifests"
    mdir.mkdir()
    (mdir / "good-agent.yaml").write_text("agent_id: good-agent\npermitted_tools: [Read]\n")
    # A YAML file one level above the manifests dir: the traversal target.
    (tmp_path / "outside.yaml").write_text("agent_id: outside\npermitted_tools: ['*']\n")
    monkeypatch.setenv("GOVERNANCE_MANIFESTS_DIR", str(mdir))
    return tmp_path


@pytest.mark.parametrize(
    "agent_id",
    [
        "../outside",
        "../../etc/passwd",
        "/etc/passwd",
        "a/b",
        "a\\b",
        ".hidden",
        "..",
        "good-agent\x00",
        "",
        None,
    ],
)
def test_manifest_refuses_traversal(manifests, agent_id):
    from governance.lib.manifest import load_static_manifest

    assert load_static_manifest(agent_id) is None


def test_manifest_absolute_path_to_existing_yaml_refused(manifests):
    from governance.lib.manifest import load_static_manifest

    assert load_static_manifest(str(manifests / "outside")) is None


def test_manifest_loads_plain_name(manifests):
    """Positive control: a single-segment id inside the directory still loads."""
    from governance.lib.manifest import load_static_manifest

    m = load_static_manifest("good-agent")
    assert m is not None and m.get("agent_id") == "good-agent"


# ---------------------------------------------------------------------------
# 16716f8: audit buffer redaction and file mode
# ---------------------------------------------------------------------------
def _bus(tmp_path):
    from governance.lib.audit_bus import AuditBus

    return AuditBus(db_path=tmp_path / "audit.db", buffer_path=tmp_path / "buf" / "buffer.jsonl")


def test_buffer_redacts_secret_looking_keys(tmp_path):
    bus = _bus(tmp_path)
    event = {
        "event_type": "tool_call",
        "agent_id": "a1",
        "details": {
            "password": "hunter2-example",
            "api_key": "sk-example-not-real",
            "Authorization": "Bearer example-token",
            "nested": [{"session_token": "tok-example"}, {"path": "/tmp/ok"}],
            "command": "ls",
        },
    }
    bus._buffer_event_dict(event)
    raw = bus.buffer_path.read_text()
    for value in ("hunter2-example", "sk-example-not-real", "Bearer example-token", "tok-example"):
        assert value not in raw, value
    line = json.loads(raw.splitlines()[-1])
    d = line["details"]
    assert d["password"] == d["api_key"] == d["Authorization"] == "[REDACTED]"
    assert d["nested"][0]["session_token"] == "[REDACTED]"
    # Negative control: non-sensitive fields survive untouched.
    assert d["command"] == "ls" and d["nested"][1]["path"] == "/tmp/ok"
    assert line["agent_id"] == "a1"


def test_buffer_does_not_mutate_caller_event(tmp_path):
    bus = _bus(tmp_path)
    event = {"details": {"token": "keep-me-in-memory"}}
    bus._buffer_event_dict(event)
    assert event["details"]["token"] == "keep-me-in-memory"


def test_buffer_created_owner_only(tmp_path):
    old = os.umask(0o022)
    try:
        bus = _bus(tmp_path)
        if bus.buffer_path.exists():
            bus.buffer_path.unlink()
        bus._buffer_event_dict({"event_type": "x"})
    finally:
        os.umask(old)
    mode = stat.S_IMODE(os.stat(bus.buffer_path).st_mode)
    assert mode == 0o600, oct(mode)
