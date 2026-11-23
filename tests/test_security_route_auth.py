"""Auth-rejection tests for every authenticated route of the security dashboard API and
the HITL API (Code Hardener scan of 7a1abef, keploy KEPLOY-004 rows; triage in lane 5's
governance/review/ch-triage/sec-keploy.md).

Each route must answer 401 when the credential is missing, malformed, signed with
another key, expired, or issued by someone else; a valid credential must get past the
check (positive control, so a 401 is the auth check and not a broken route). PUT
guardian/config must also refuse (403) a valid token that lacks the required scope.
"""
from __future__ import annotations

import http.client
import json
import threading
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

SECRET = "example-dashboard-secret-0123456789abcdef"
OTHER = "another-signing-secret-0123456789abcdef"

# Every route that takes Depends(get_current_user), with a body for the write routes.
JWT_ROUTES = [
    ("GET", "/api/security/sessions", None),
    ("GET", "/api/security/sessions/s-1", None),
    ("GET", "/api/security/threats", None),
    ("GET", "/api/security/quarantine", None),
    ("POST", "/api/security/quarantine/q-1", {"action": "reject", "reason": "test"}),
    ("GET", "/api/security/guardian/actions", None),
    ("GET", "/api/security/guardian/config", None),
    ("PUT", "/api/security/guardian/config", {"autonomy_level": "ADVISORY"}),
    ("GET", "/api/security/scores/agent-1", None),
    ("GET", "/api/security/identities", None),
    ("GET", "/api/security/forensic/s-1", None),
    ("POST", "/api/security/compliance/soc2", {}),
    ("POST", "/api/security/compliance/doi", {}),
]


def _jwt(secret=SECRET, issuer=None, exp_delta=timedelta(hours=1), scope=None):
    jwt = pytest.importorskip("jwt")
    from governance.lib.security import dashboard_api

    now = datetime.now(timezone.utc)
    payload = {
        "sub": "operator",
        "iss": issuer or dashboard_api.JWT_ISSUER,
        "iat": now,
        "exp": now + exp_delta,
        "scope": scope or ["security_dashboard"],
    }
    return jwt.encode(payload, secret, algorithm=dashboard_api.JWT_ALGORITHM)


@pytest.fixture
def api(monkeypatch):
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient

    from governance.lib.security import dashboard_api

    monkeypatch.setattr(dashboard_api, "JWT_SECRET", SECRET)
    cfg = SimpleNamespace(guardian=SimpleNamespace(
        autonomy_level="SEMI_AUTONOMOUS", webhook_url="", max_notification_delay_seconds=60,
        required_scope="security_admin"))
    app = dashboard_api.create_app(config=cfg)
    # No qdrant or audit bus: a route that gets past auth may answer 200 or 5xx, never 401/403.
    return TestClient(app, raise_server_exceptions=False), cfg


def _call(client, method, path, body, headers):
    return client.request(method, path, json=body, headers=headers)


BAD_CREDENTIALS = {
    "missing": lambda: {},
    "not a bearer scheme": lambda: {"Authorization": "Basic " + SECRET},
    "malformed token": lambda: {"Authorization": "Bearer not-a-jwt"},
    "signed with another key": lambda: {"Authorization": "Bearer " + _jwt(secret=OTHER)},
    "expired": lambda: {"Authorization": "Bearer " + _jwt(exp_delta=timedelta(seconds=-60))},
    "wrong issuer": lambda: {"Authorization": "Bearer " + _jwt(issuer="someone-else")},
}


@pytest.mark.parametrize("method,path,body", JWT_ROUTES, ids=[m + " " + p for m, p, _ in JWT_ROUTES])
@pytest.mark.parametrize("case", sorted(BAD_CREDENTIALS))
def test_jwt_route_rejects_bad_credentials(api, method, path, body, case):
    client, _ = api
    r = _call(client, method, path, body, BAD_CREDENTIALS[case]())
    assert r.status_code == 401, (case, r.status_code, r.text)


@pytest.mark.parametrize("method,path,body", JWT_ROUTES, ids=[m + " " + p for m, p, _ in JWT_ROUTES])
def test_jwt_route_accepts_valid_token(api, method, path, body):
    """Positive control: a valid token is not refused by the auth check."""
    client, _ = api
    scope = ["security_dashboard", "security_admin"]
    r = _call(client, method, path, body, {"Authorization": "Bearer " + _jwt(scope=scope)})
    assert r.status_code not in (401, 403), (r.status_code, r.text)


def test_jwt_routes_refuse_every_token_when_secret_unset(api, monkeypatch):
    from governance.lib.security import dashboard_api

    client, _ = api
    token = _jwt()
    monkeypatch.setattr(dashboard_api, "JWT_SECRET", "")
    for method, path, body in JWT_ROUTES:
        r = _call(client, method, path, body, {"Authorization": "Bearer " + token})
        assert r.status_code == 401, (method, path, r.status_code)


def test_jwt_route_list_covers_every_authenticated_route(api):
    """A new route that takes get_current_user must be added to JWT_ROUTES."""
    from governance.lib.security import dashboard_api

    client, _ = api
    authed = set()
    for route in client.app.routes:
        dependant = getattr(route, "dependant", None)
        if dependant and any(d.call is dashboard_api.get_current_user for d in dependant.dependencies):
            for m in route.methods:
                authed.add((m, route.path))
    listed = {(m, p) for m, p, _ in JWT_ROUTES}
    templated = {(m, p.replace("s-1", "{session_id}").replace("q-1", "{entry_id}")
                  .replace("agent-1", "{agent_id}")) for m, p in listed}
    assert authed == templated


def test_guardian_config_put_needs_admin_scope(api):
    client, cfg = api
    r = client.put("/api/security/guardian/config", json={"autonomy_level": "ADVISORY"},
                   headers={"Authorization": "Bearer " + _jwt(scope=["security_dashboard"])})
    assert r.status_code == 403, r.text
    assert cfg.guardian.autonomy_level == "SEMI_AUTONOMOUS"

    r = client.put("/api/security/guardian/config", json={"autonomy_level": "ADVISORY"},
                   headers={"Authorization": "Bearer " + _jwt(scope=["security_admin"])})
    assert r.status_code == 200, r.text
    assert cfg.guardian.autonomy_level == "ADVISORY"


def test_health_is_open_and_reports_healthy(api):
    client, _ = api
    r = client.get("/api/security/health")
    assert r.status_code == 200
    assert r.json()["status"] == "healthy"


# ---------------------------------------------------------------------------
# HITL API (stdlib http.server): every path is behind the bearer check.
# ---------------------------------------------------------------------------
HITL_TOKEN = "example-hitl-token-0123456789"
HITL_PATHS = ["/hitl/health", "/hitl/gates", "/hitl/pending", "/hitl/no-such-path"]


@pytest.fixture
def hitl(monkeypatch, tmp_path):
    from governance.lib import hitl_api

    monkeypatch.setenv("GOVERNANCE_HITL_TOKEN", HITL_TOKEN)
    monkeypatch.setattr(hitl_api, "_audit_db_path", lambda: tmp_path / "missing-audit.db")
    server = hitl_api.ThreadingHTTPServer(("127.0.0.1", 0), hitl_api.HitlHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=5)


def _hitl_get(port, path, headers):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("GET", path, headers=headers)
        r = conn.getresponse()
        return r.status, json.loads(r.read() or b"null")
    finally:
        conn.close()


@pytest.mark.parametrize("path", HITL_PATHS)
@pytest.mark.parametrize("headers", [
    {},
    {"Authorization": "Bearer wrong-token"},
    {"Authorization": HITL_TOKEN},
    {"Authorization": "Basic " + HITL_TOKEN},
], ids=["missing", "wrong token", "no scheme", "basic scheme"])
def test_hitl_rejects_bad_credentials(hitl, path, headers):
    status, body = _hitl_get(hitl, path, headers)
    assert status == 401, (status, body)
    assert body == {"error": "unauthorized"}


def test_hitl_rejects_everything_when_token_unset(hitl, monkeypatch):
    monkeypatch.delenv("GOVERNANCE_HITL_TOKEN")
    for path in HITL_PATHS:
        status, _ = _hitl_get(hitl, path, {"Authorization": "Bearer " + HITL_TOKEN})
        assert status == 401, path


def test_hitl_accepts_valid_token(hitl):
    """Positive control: the right bearer token gets past the check."""
    status, body = _hitl_get(hitl, "/hitl/health", {"Authorization": "Bearer " + HITL_TOKEN})
    assert status == 200, body
    assert body["status"] in ("ok", "unavailable")
    status, _ = _hitl_get(hitl, "/hitl/no-such-path", {"Authorization": "Bearer " + HITL_TOKEN})
    assert status == 404
