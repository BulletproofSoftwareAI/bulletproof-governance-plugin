"""Auth-rejection tests for every authenticated route of the security dashboard API and
the HITL API (Code Hardener scan of 7a1abef, keploy KEPLOY-004 rows; triage in lane 5's
governance/review/ch-triage/sec-keploy.md).

Each route must answer 401 when the credential is missing, empty, malformed, unsigned,
signed with another or an empty key, expired, or issued by someone else; a valid
credential must reach the handler (positive control: the exact status and detail the
handler gives with no backend attached, so a 401 is the auth check and not a broken
route). PUT guardian/config, POST quarantine/{id} (promote or reject) and the two POST
compliance report routes must also refuse (403) a valid token that lacks the required
scope, or whose scope is not a list. Every
route of the app is either authenticated and listed here, or on an explicit open
allowlist.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import importlib
import json
import os
import threading
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

SECRET = "example-dashboard-secret-0123456789abcdef"
OTHER = "another-signing-secret-0123456789abcdef"


def _need(module: str):
    """CI installs requirements-dev.txt, so a missing API dependency there is a failure,
    not a skip: a skipped file would show green while proving nothing."""
    if os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS"):
        return importlib.import_module(module)
    return pytest.importorskip(module)


# Every route that depends on get_current_user: (method, path, body, expected status and
# body with a valid admin token and no qdrant or audit bus attached).
JWT_ROUTES = [
    ("GET", "/api/security/sessions", None, 200, []),
    ("GET", "/api/security/sessions/s-1", None, 404, {"detail": "Session not found"}),
    ("GET", "/api/security/threats", None, 200, []),
    ("GET", "/api/security/quarantine", None, 200, []),
    ("POST", "/api/security/quarantine/q-1", {"action": "reject", "reason": "test"},
     500, {"detail": "Qdrant not available"}),
    ("GET", "/api/security/guardian/actions", None, 200, []),
    ("GET", "/api/security/guardian/config", None, 200,
     {"autonomy_level": "SEMI_AUTONOMOUS", "webhook_url": "", "max_notification_delay_seconds": 60,
      "required_scope": "security_admin"}),
    ("PUT", "/api/security/guardian/config", {"autonomy_level": "ADVISORY"},
     200, {"status": "ok", "autonomy_level": "ADVISORY"}),
    ("GET", "/api/security/scores/agent-1", None, 200, {"css": [], "tue": []}),
    ("GET", "/api/security/identities", None, 200, []),
    ("GET", "/api/security/forensic/s-1", None, 500, {"detail": "Backend not available"}),
    ("POST", "/api/security/compliance/soc2", {}, 500, {"detail": "Audit bus not available"}),
    ("POST", "/api/security/compliance/doi", {}, 500, {"detail": "Audit bus not available"}),
]
ROUTE_IDS = [r[0] + " " + r[1] for r in JWT_ROUTES]
# Routes that are deliberately reachable without a dashboard JWT.
OPEN_ROUTES = {("GET", "/api/security/health"), ("POST", "/api/security/token")}
# FastAPI's built-in schema and docs pages (plain Starlette routes, not APIRoutes).
FRAMEWORK_ROUTES = {("Route", "/openapi.json"), ("Route", "/docs"), ("Route", "/docs/oauth2-redirect"),
                    ("Route", "/redoc")}
PATH_PARAMS = {"s-1": "{session_id}", "q-1": "{entry_id}", "agent-1": "{agent_id}"}


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _claims(issuer=None, exp_delta=timedelta(hours=1), scope=None) -> dict:
    from governance.lib.security import dashboard_api

    now = int(datetime.now(timezone.utc).timestamp())
    return {"sub": "operator", "iss": issuer or dashboard_api.JWT_ISSUER, "iat": now,
            "exp": now + int(exp_delta.total_seconds()), "scope": scope or ["security_dashboard"]}


def _jwt(secret=SECRET, issuer=None, exp_delta=timedelta(hours=1), scope=None):
    jwt = _need("jwt")
    from governance.lib.security import dashboard_api

    return jwt.encode(_claims(issuer, exp_delta, scope), secret, algorithm=dashboard_api.JWT_ALGORITHM)


def _forged(key: bytes, alg="HS256") -> str:
    """A token built by hand: PyJWT refuses to sign with an empty key or with alg none."""
    head = _b64(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    body = _b64(json.dumps(_claims(scope=["security_dashboard", "security_admin"])).encode())
    if alg == "none":
        return head + "." + body + "."
    sig = hmac.new(key, (head + "." + body).encode(), hashlib.sha256).digest()
    return head + "." + body + "." + _b64(sig)


def _guardian_cfg():
    return SimpleNamespace(guardian=SimpleNamespace(
        autonomy_level="SEMI_AUTONOMOUS", webhook_url="", max_notification_delay_seconds=60,
        required_scope="security_admin"))


@pytest.fixture
def api(monkeypatch):
    _need("fastapi")
    _need("httpx")
    from fastapi.testclient import TestClient

    from governance.lib.security import dashboard_api

    monkeypatch.setattr(dashboard_api, "JWT_SECRET", SECRET)
    cfg = _guardian_cfg()
    app = dashboard_api.create_app(config=cfg)
    return TestClient(app, raise_server_exceptions=False), cfg


def _call(client, method, path, body, headers):
    return client.request(method, path, json=body, headers=headers)


BAD_CREDENTIALS = {
    "missing": lambda: {},
    "empty bearer": lambda: {"Authorization": "Bearer "},
    "not a bearer scheme": lambda: {"Authorization": "Basic " + SECRET},
    "malformed token": lambda: {"Authorization": "Bearer not-a-jwt"},
    "alg none": lambda: {"Authorization": "Bearer " + _forged(b"", alg="none")},
    "signed with an empty key": lambda: {"Authorization": "Bearer " + _forged(b"")},
    "signed with another key": lambda: {"Authorization": "Bearer " + _jwt(secret=OTHER)},
    "expired": lambda: {"Authorization": "Bearer " + _jwt(exp_delta=timedelta(seconds=-60))},
    "wrong issuer": lambda: {"Authorization": "Bearer " + _jwt(issuer="someone-else")},
    "no exp (never expires)": lambda: {"Authorization": "Bearer " + _jwt_without_exp()},
}


def _jwt_without_exp():
    """Signed with the right secret and issuer, admin scope, but no exp claim."""
    jwt = _need("jwt")
    from governance.lib.security import dashboard_api

    claims = _claims(scope=["security_dashboard", "security_admin"])
    del claims["exp"]
    return jwt.encode(claims, SECRET, algorithm=dashboard_api.JWT_ALGORITHM)


@pytest.mark.parametrize("action", ["promote", "reject"])
def test_quarantine_review_needs_admin_scope(api, action):
    client, _ = api
    path = "/api/security/quarantine/q-1"
    r = client.post(path, json={"action": action, "reason": "t"},
                    headers={"Authorization": "Bearer " + _jwt(scope=["security_dashboard"])})
    assert r.status_code == 403, r.text
    # Positive control: the admin scope passes the check (no qdrant is attached here).
    r = client.post(path, json={"action": action, "reason": "t"},
                    headers={"Authorization": "Bearer " + _jwt(scope=["security_admin"])})
    assert r.status_code == 500 and r.json() == {"detail": "Qdrant not available"}, r.text


ADMIN_ROUTES = [
    ("POST", "/api/security/quarantine/q-1", {"action": "promote", "reason": "t"}),
    ("PUT", "/api/security/guardian/config", {"autonomy_level": 1}),
    ("POST", "/api/security/compliance/soc2", {"period_start": "", "period_end": ""}),
    ("POST", "/api/security/compliance/doi", {"period_start": "", "period_end": ""}),
]
ADMIN_IDS = ["quarantine", "guardian-config", "soc2", "doi"]


@pytest.mark.parametrize("scope", ["xsecurity_adminx", "security_admin", 7, {"security_admin": 1}],
                         ids=["substring", "bare-string", "number", "dict"])
@pytest.mark.parametrize("method,path,body", ADMIN_ROUTES, ids=ADMIN_IDS)
def test_scope_must_be_a_list(api, method, path, body, scope):
    """A scope that is not a list is refused (403), never a substring match or a 500."""
    client, _ = api
    r = _call(client, method, path, body, {"Authorization": "Bearer " + _jwt(scope=scope)})
    assert r.status_code == 403, r.text


@pytest.mark.parametrize("path", ["/api/security/compliance/soc2", "/api/security/compliance/doi"],
                         ids=["soc2", "doi"])
def test_compliance_reports_need_admin_scope(api, path):
    """A report writes an audit event, so it needs the admin scope, checked before the body."""
    client, _ = api
    dash = {"Authorization": "Bearer " + _jwt(scope=["security_dashboard"])}
    r = client.post(path, json={"period_start": "", "period_end": ""}, headers=dash)
    assert r.status_code == 403, r.text
    r = client.post(path, content=b"{", headers=dict(dash, **{"Content-Type": "application/json"}))
    assert r.status_code == 403, r.text
    # Positive control: the admin scope passes the check (no audit bus is attached here).
    r = client.post(path, json={"period_start": "", "period_end": ""},
                    headers={"Authorization": "Bearer " + _jwt(scope=["security_admin"])})
    assert r.status_code == 500 and r.json() == {"detail": "Audit bus not available"}, r.text


@pytest.mark.parametrize("method,path,body", ADMIN_ROUTES, ids=ADMIN_IDS)
def test_admin_routes_use_the_configured_scope(monkeypatch, method, path, body):
    """The scope comes from guardian.required_scope, not a hard-coded security_admin."""
    _need("fastapi")
    _need("httpx")
    from fastapi.testclient import TestClient

    from governance.lib.security import dashboard_api

    monkeypatch.setattr(dashboard_api, "JWT_SECRET", SECRET)
    cfg = _guardian_cfg()
    cfg.guardian.required_scope = "ops_admin"
    client = TestClient(dashboard_api.create_app(config=cfg), raise_server_exceptions=False)
    r = _call(client, method, path, body, {"Authorization": "Bearer " + _jwt(scope=["security_admin"])})
    assert r.status_code == 403 and "ops_admin" in r.text, r.text
    r = _call(client, method, path, body, {"Authorization": "Bearer " + _jwt(scope=["ops_admin"])})
    assert r.status_code != 403, r.text


@pytest.mark.parametrize("path", ["/api/security/compliance/soc2", "/api/security/compliance/doi"],
                         ids=["soc2", "doi"])
def test_compliance_without_config_requires_security_admin(monkeypatch, path):
    _need("fastapi")
    _need("httpx")
    from fastapi.testclient import TestClient

    from governance.lib.security import dashboard_api

    monkeypatch.setattr(dashboard_api, "JWT_SECRET", SECRET)
    client = TestClient(dashboard_api.create_app(config=None), raise_server_exceptions=False)
    body = {"period_start": "", "period_end": ""}
    r = _call(client, "POST", path, body, {"Authorization": "Bearer " + _jwt(scope=["security_dashboard"])})
    assert r.status_code == 403, r.text
    r = _call(client, "POST", path, body, {"Authorization": "Bearer " + _jwt(scope=["security_admin"])})
    assert r.status_code == 500 and r.json() == {"detail": "Audit bus not available"}, r.text


def test_quarantine_scope_checked_before_body(api):
    """A non-admin token with a body that is not JSON gets 403, not a parse error."""
    client, _ = api
    r = client.post("/api/security/quarantine/q-1", content=b"{",
                    headers={"Authorization": "Bearer " + _jwt(scope=["security_dashboard"]),
                             "Content-Type": "application/json"})
    assert r.status_code == 403, r.text


def test_quarantine_without_config_requires_security_admin(monkeypatch):
    """With no config loaded the quarantine route still requires security_admin."""
    _need("fastapi")
    _need("httpx")
    from fastapi.testclient import TestClient

    from governance.lib.security import dashboard_api

    monkeypatch.setattr(dashboard_api, "JWT_SECRET", SECRET)
    client = TestClient(dashboard_api.create_app(config=None), raise_server_exceptions=False)
    path, body = "/api/security/quarantine/q-1", {"action": "promote", "reason": "t"}
    r = _call(client, "POST", path, body,
              {"Authorization": "Bearer " + _jwt(scope=["security_dashboard"])})
    assert r.status_code == 403, r.text
    r = _call(client, "POST", path, body,
              {"Authorization": "Bearer " + _jwt(scope=["security_admin"])})
    assert r.status_code == 500 and r.json() == {"detail": "Qdrant not available"}, r.text


@pytest.mark.parametrize("method,path,body,status,expect", JWT_ROUTES, ids=ROUTE_IDS)
@pytest.mark.parametrize("case", sorted(BAD_CREDENTIALS))
def test_jwt_route_rejects_bad_credentials(api, method, path, body, status, expect, case):
    client, _ = api
    r = _call(client, method, path, body, BAD_CREDENTIALS[case]())
    assert r.status_code == 401, (case, r.status_code, r.text)


@pytest.mark.parametrize("method,path,body,status,expect", JWT_ROUTES, ids=ROUTE_IDS)
def test_jwt_route_accepts_valid_token(api, method, path, body, status, expect):
    """Positive control: a valid token reaches the handler, which gives its own answer."""
    client, _ = api
    scope = ["security_dashboard", "security_admin"]
    r = _call(client, method, path, body, {"Authorization": "Bearer " + _jwt(scope=scope)})
    assert r.status_code == status, (r.status_code, r.text)
    if expect is not None:
        assert r.json() == expect


def test_jwt_routes_refuse_every_token_when_secret_unset(api, monkeypatch):
    """With no signing secret configured, no token is accepted: neither one signed with
    the old secret nor one forged with the empty key the unset secret would imply."""
    from governance.lib.security import dashboard_api

    client, _ = api
    tokens = {"old secret": _jwt(), "empty key": _forged(b"")}
    monkeypatch.setattr(dashboard_api, "JWT_SECRET", "")
    for name, token in tokens.items():
        for method, path, body, _, _ in JWT_ROUTES:
            r = _call(client, method, path, body, {"Authorization": "Bearer " + token})
            assert r.status_code == 401, (name, method, path, r.status_code)


def _depends_on(dependant, target) -> bool:
    return any(d.call is target or _depends_on(d, target) for d in dependant.dependencies)


def test_every_route_is_authenticated_and_listed_or_explicitly_open(api):
    """A new route must either depend on get_current_user (at any depth) and be listed in
    JWT_ROUTES, or be added to OPEN_ROUTES on purpose."""
    from fastapi.routing import APIRoute

    from governance.lib.security import dashboard_api

    client, _ = api
    authed, unauthed, other = set(), set(), set()
    for route in client.app.routes:
        if not isinstance(route, APIRoute):
            # Only FastAPI's own schema and docs pages may sit outside the APIRoute set: a
            # mount, a plain Starlette route or a websocket would bypass Depends entirely.
            other.add((type(route).__name__, getattr(route, "path", repr(route))))
            continue
        for m in route.methods:
            (authed if _depends_on(route.dependant, dashboard_api.get_current_user) else unauthed).add(
                (m, route.path))
    listed = set()
    for m, p, *_ in JWT_ROUTES:
        for concrete, template in PATH_PARAMS.items():
            p = p.replace(concrete, template)
        listed.add((m, p))
    assert authed == listed
    assert unauthed == OPEN_ROUTES
    assert other <= FRAMEWORK_ROUTES, other - FRAMEWORK_ROUTES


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
    {"Authorization": "Bearer "},
    {"Authorization": "Bearer wrong-token"},
    {"Authorization": HITL_TOKEN},
    {"Authorization": "Basic " + HITL_TOKEN},
], ids=["missing", "empty bearer", "wrong token", "no scheme", "basic scheme"])
def test_hitl_rejects_bad_credentials(hitl, path, headers):
    status, body = _hitl_get(hitl, path, headers)
    assert status == 401, (status, body)
    assert body == {"error": "unauthorized"}


@pytest.mark.parametrize("presented", [HITL_TOKEN, ""], ids=["old token", "empty bearer"])
def test_hitl_rejects_everything_when_token_unset(hitl, monkeypatch, presented):
    monkeypatch.delenv("GOVERNANCE_HITL_TOKEN")
    for path in HITL_PATHS:
        status, _ = _hitl_get(hitl, path, {"Authorization": "Bearer " + presented})
        assert status == 401, path


@pytest.mark.parametrize("path,status", [
    ("/hitl/health", 200), ("/hitl/gates", 503), ("/hitl/pending", 503), ("/hitl/no-such-path", 404),
])
def test_hitl_accepts_valid_token(hitl, path, status):
    """Positive control: the right bearer token reaches the handler. With no audit DB,
    health reports unavailable and the two list routes answer 503."""
    got, body = _hitl_get(hitl, path, {"Authorization": "Bearer " + HITL_TOKEN})
    assert got == status, (got, body)
    if path == "/hitl/health":
        assert body["status"] == "unavailable"
