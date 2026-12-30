"""P3-01 browser authentication: cookie credential, CSRF, revocation and org isolation.

Synthetic keys, organizations and sessions only. The tenancy store is an isolated
temporary SQLite file; no product data is read or written.
"""
import uuid

import pytest
from fastapi.testclient import TestClient

from config import settings
from aegis import secrets
from aegis.tenancy import store as tenancy_store
from aegis.web import auth, browser_auth, server
from aegis.web.driver import REGISTRY

KEY_A = "browser-key-aaaaaaaa1111"
KEY_B = "browser-key-bbbbbbbb2222"
COOKIE = "aegis_session"


@pytest.fixture
def tenancy(tmp_path):
    db = tenancy_store.TenancyStore(db_path=tmp_path / "tenancy.db")
    old = getattr(tenancy_store, "_STORE", None)
    tenancy_store._STORE = db
    yield db
    tenancy_store._STORE = old


@pytest.fixture(autouse=True)
def isolated_auth(monkeypatch):
    """Enforcement on with two synthetic keys; secrets store left unconfigured."""
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "API_KEYS", [KEY_A, KEY_B])
    monkeypatch.setattr(settings, "BROWSER_SESSION_SECRET", "")
    old_current, old_configured = secrets._current, secrets._configured
    secrets._current, secrets._configured = None, False
    browser_auth._REVOKED.clear()
    yield
    secrets._current, secrets._configured = old_current, old_configured
    browser_auth._REVOKED.clear()


@pytest.fixture
def orgs(tenancy):
    org_a = tenancy.create_organization("Browser Org A")
    org_b = tenancy.create_organization("Browser Org B")
    tenancy.create_membership(org_a["org_id"], auth.fingerprint(KEY_A), role="admin")
    tenancy.create_membership(org_b["org_id"], auth.fingerprint(KEY_B), role="member")
    return {"a": org_a["org_id"], "b": org_b["org_id"]}


def _client():
    return TestClient(server.app)


def _login(client, key):
    response = client.post("/api/auth/session", json={"api_key": key})
    assert response.status_code == 200, response.text
    return response.json()


def _cookie_token(client):
    return client.cookies.get(COOKIE)


def test_login_issues_httponly_cookie_and_csrf_without_echoing_key(orgs):
    client = _client()
    response = client.post("/api/auth/session", json={"api_key": KEY_A})
    assert response.status_code == 200, response.text
    body = response.json()

    assert body["authenticated"] is True and body["enforced"] is True
    assert body["identity"] == auth.fingerprint(KEY_A)
    assert body["csrf"]
    assert KEY_A not in response.text
    assert "api_key" not in response.text

    set_cookie = response.headers["set-cookie"]
    assert set_cookie.startswith(f"{COOKIE}=")
    assert "HttpOnly" in set_cookie
    assert "SameSite=Lax" in set_cookie
    assert "Path=/" in set_cookie
    assert "Max-Age=" in set_cookie

    # The cookie alone authenticates, and the status route resolves org context.
    status = client.get("/api/auth/session")
    assert status.status_code == 200
    payload = status.json()
    assert payload["authenticated"] is True
    assert payload["auth_source"] == "cookie"
    assert payload["org_id"] == orgs["a"]
    assert payload["role"] == "admin"
    assert payload["csrf"] == body["csrf"]
    assert KEY_A not in status.text


def test_invalid_key_rejected_and_login_unavailable_without_enforcement(orgs, monkeypatch):
    client = _client()
    assert client.post("/api/auth/session", json={"api_key": "wrong"}).status_code == 401
    assert client.post("/api/auth/session", json={"api_key": ""}).status_code == 401

    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", False)
    response = client.post("/api/auth/session", json={"api_key": KEY_A})
    assert response.status_code == 409
    assert COOKIE not in response.headers.get("set-cookie", "")


def test_cookie_unsafe_methods_require_csrf(orgs):
    client = _client()
    body = _login(client, KEY_A)

    # A cookie-authenticated GET is allowed.
    assert client.get("/api/context").status_code == 200

    # Unsafe method without the CSRF token is denied and has no effect.
    denied = client.post("/api/context/prefs", json={"format": "json"})
    assert denied.status_code == 403
    assert "CSRF" in denied.json()["detail"]

    # Wrong token is denied too.
    wrong = client.post("/api/context/prefs", json={"format": "json"},
                        headers={"X-AEGIS-CSRF": "not-the-token"})
    assert wrong.status_code == 403

    # Matching token is accepted.
    allowed = client.post("/api/context/prefs", json={"format": "json"},
                          headers={"X-AEGIS-CSRF": body["csrf"]})
    assert allowed.status_code == 200, allowed.text
    assert allowed.json()["ok"] is True


def test_header_key_clients_are_unaffected_by_csrf(orgs):
    client = _client()
    response = client.post("/api/context/prefs", json={"format": "json"},
                           headers={"X-AEGIS-Key": KEY_A})
    assert response.status_code == 200, response.text
    # No cookie was issued for a header-authenticated request.
    assert client.cookies.get(COOKIE) is None


def test_logout_revokes_token_and_clears_cookie(orgs):
    client = _client()
    body = _login(client, KEY_A)
    token = _cookie_token(client)
    assert token

    # Logout itself is a cookie-authenticated unsafe method: CSRF is required.
    assert client.delete("/api/auth/session").status_code == 403

    response = client.delete("/api/auth/session", headers={"X-AEGIS-CSRF": body["csrf"]})
    assert response.status_code == 200, response.text
    assert response.json()["authenticated"] is False
    assert "Max-Age=0" in response.headers["set-cookie"]

    # Replaying the revoked token on a fresh client no longer authenticates.
    replay = _client()
    replay.cookies.set(COOKIE, token)
    assert replay.get("/api/auth/session").json()["authenticated"] is False
    assert replay.get("/api/context").status_code == 401


def test_expired_cookie_is_rejected(orgs, monkeypatch):
    client = _client()
    _login(client, KEY_A)
    token = _cookie_token(client)

    monkeypatch.setattr(browser_auth, "_now", lambda: 2 ** 31)
    replay = _client()
    replay.cookies.set(COOKIE, token)
    assert replay.get("/api/auth/session").json()["authenticated"] is False
    assert replay.get("/api/context").status_code == 401


def test_cross_org_cookie_isolation(orgs):
    sid_a, _ = REGISTRY.create("http://browser-org-a.test",
                               owner=auth.fingerprint(KEY_A), org_id=orgs["a"])

    client = _client()
    _login(client, KEY_A)
    listed = client.get("/api/sessions")
    assert listed.status_code == 200
    assert sid_a in [s["sid"] for s in listed.json()]

    # Re-login as the other organization on the same browser.
    _login(client, KEY_B)
    status = client.get("/api/auth/session").json()
    assert status["org_id"] == orgs["b"]
    assert status["role"] == "member"

    other = client.get("/api/sessions")
    assert other.status_code == 200
    assert sid_a not in [s["sid"] for s in other.json()]
    assert client.get(f"/api/sessions/{sid_a}/events").status_code == 404


def test_cookie_is_accepted_for_sse_scope(orgs, monkeypatch):
    """The SSE endpoint is protected by the same gate; a cookie credential passes it."""
    client = _client()
    body = _login(client, KEY_A)
    token = _cookie_token(client)

    import aegis.tenancy.context as tenancy_context
    monkeypatch.setattr(tenancy_context, "resolve_org_context",
                        lambda request: {"identity": auth.fingerprint(KEY_A),
                                         "org_id": orgs["a"], "membership_id": "m1",
                                         "role": "admin", "anonymous": False})

    captured = {}

    async def inner(scope, receive, send):
        captured["identity"] = scope["state"]["identity"]
        captured["source"] = scope["state"]["auth_source"]
        captured["org"] = scope["state"].get("org_id")

    async def run(scope):
        await auth.AuthMiddleware(inner)(scope, None, None)

    import asyncio
    scope = {
        "type": "http", "method": "GET",
        "path": "/api/sessions/s1/events/stream",
        "query_string": b"", "headers": [(b"cookie", f"{COOKIE}={token}".encode())],
        "state": {},
    }
    asyncio.run(run(scope))
    assert captured["identity"] == body["identity"]
    assert captured["source"] == "cookie"
    assert captured["org"] == orgs["a"]


def test_cookie_authenticated_sse_denied_without_credential(orgs):
    """Sanity: the SSE path is not accidentally exempt."""
    client = _client()
    assert client.get("/api/sessions/missing/events/stream").status_code == 401


def test_static_assets_never_store_secrets():
    root = server.STATIC / "js"
    api_js = (root / "api.js").read_text(encoding="utf-8")
    assert "credentials: 'same-origin'" in api_js
    assert "X-AEGIS-CSRF" in api_js

    for name in ("api.js", "auth.js", "main.js", "transport.js"):
        text = (root / name).read_text(encoding="utf-8")
        assert "X-AEGIS-Key" not in text, name
        for line in text.splitlines():
            if "localStorage.setItem" in line or "sessionStorage.setItem" in line:
                lowered = line.lower()
                # The only permitted browser persistence is the conversation id / UI
                # preference; credentials, CSRF tokens and API keys are never stored.
                for forbidden in ("api_key", "csrf", "secret", "bearer"):
                    assert forbidden not in lowered, (name, line)
        # The API key is only ever sent in the login request body.
        assert "Authorization" not in text or name == "api.js", name
