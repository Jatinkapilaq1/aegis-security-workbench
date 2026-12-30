"""WP-06 session revocation boundary and key-rotation invalidation tests.

F1-07: a browser cookie carries a key-set rotation fingerprint so rotation invalidates
outstanding sessions even with an explicit BROWSER_SESSION_SECRET. BASE-008: the
supported revocation boundary is single-worker (production refuses WORKERS>1 at launch);
no cross-host revocation claim is made.
All identities, memberships and sessions are synthetic/temporary; no real tenancy
contents or product databases are opened.
"""
import pytest
from fastapi.testclient import TestClient

from config import settings
from aegis import secrets
from aegis.web import auth, browser_auth, server

KEY_A = "rev-key-aaaaaaaa1111"
KEY_B = "rev-key-bbbbbbbb2222"
COOKIE = "aegis_session"


@pytest.fixture(autouse=True)
def _isolated(monkeypatch):
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "API_KEYS", [KEY_A])
    monkeypatch.setattr(settings, "BROWSER_SESSION_SECRET", "")
    monkeypatch.setattr(settings, "AEGIS_ENV", "development")
    old_current, old_configured = secrets._current, secrets._configured
    secrets._current, secrets._configured = None, False
    browser_auth._REVOKED.clear()
    yield
    secrets._current, secrets._configured = old_current, old_configured
    browser_auth._REVOKED.clear()


def _issue(key=KEY_A):
    issued = browser_auth.issue(key)
    assert issued is not None
    return issued


# ---- logout / revocation boundary ----
def test_logout_revokes_only_the_presented_token():
    first = _issue()
    second = _issue()
    assert browser_auth.verify(first["token"]) is not None
    assert browser_auth.revoke(first["token"]) is True
    assert browser_auth.verify(first["token"]) is None
    # A different token from the same identity is unaffected by the revocation.
    assert browser_auth.verify(second["token"]) is not None
    assert browser_auth.revoke(first["token"]) is False  # idempotent: already revoked


def test_revocation_is_in_process_and_single_worker_boundary_is_explicit():
    """The module documents the boundary; production refuses multi-worker at launch."""
    import inspect
    src = inspect.getsource(browser_auth)
    assert "_REVOKED" in src
    assert "single-worker" in src.lower()
    assert "cross-host" in src.lower()

    import web
    launch_src = inspect.getsource(web.main)
    assert "WORKERS > 1" in launch_src
    assert "production" in launch_src


# ---- rotation binding (F1-07) ----
def test_rotation_version_changes_with_key_set(monkeypatch):
    before = browser_auth._rotation_version()
    monkeypatch.setattr(settings, "API_KEYS", [KEY_A, KEY_B])
    after = browser_auth._rotation_version()
    assert before != after
    assert len(before) == 16 and len(after) == 16


def test_rotation_invalidates_cookie_with_explicit_signing_secret(monkeypatch):
    """Even with a fixed secret the signature is stable; only the rotation check denies."""
    monkeypatch.setattr(settings, "BROWSER_SESSION_SECRET", "fixed-rotation-secret")
    monkeypatch.setattr(settings, "API_KEYS", [KEY_A])
    issued = _issue(KEY_A)
    token = issued["token"]
    assert browser_auth.verify(token) is not None

    # Rotate the key set. The signing secret is unchanged, so signature still matches.
    monkeypatch.setattr(settings, "API_KEYS", [KEY_B])
    assert browser_auth.verify(token) is None

    # A freshly issued token after rotation is valid again.
    fresh = browser_auth.issue(KEY_B)
    assert fresh is not None
    assert browser_auth.verify(fresh["token"]) is not None


def test_rotation_invalidates_cookie_derived_secret(monkeypatch):
    monkeypatch.setattr(settings, "BROWSER_SESSION_SECRET", "")
    monkeypatch.setattr(settings, "API_KEYS", [KEY_A])
    issued = _issue(KEY_A)
    assert browser_auth.verify(issued["token"]) is not None
    monkeypatch.setattr(settings, "API_KEYS", [KEY_B])
    assert browser_auth.verify(issued["token"]) is None


def test_token_without_rotation_fingerprint_is_rejected(monkeypatch):
    """Legacy v1 tokens lacking 'rot' must not bypass the new rotation gate."""
    issued = _issue()
    unsigned, sig = issued["token"].rsplit(".", 1)
    import json
    payload = json.loads(browser_auth._b64d(unsigned.split(".")[1]).decode("utf-8"))
    payload.pop("rot", None)
    encoded = browser_auth._b64e(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    legacy = f"v1.{encoded}.{sig}"
    assert browser_auth.verify(legacy) is None


# ---- launch boundary ----
def test_production_refuses_multiple_workers(monkeypatch):
    import sys
    import web

    monkeypatch.setattr(settings, "AEGIS_ENV", "production")
    monkeypatch.setattr(settings, "WORKERS", 2)
    monkeypatch.setattr(sys, "argv", ["web.py"])
    called = []
    monkeypatch.setattr(web.uvicorn, "run", lambda *a, **k: called.append((a, k)))
    with pytest.raises(SystemExit) as exc:
        web.main()
    assert "single-worker" in str(exc.value)
    assert called == []


def test_development_allows_multiple_workers(monkeypatch):
    import sys
    import web

    monkeypatch.setattr(settings, "AEGIS_ENV", "development")
    monkeypatch.setattr(settings, "WORKERS", 2)
    monkeypatch.setattr(sys, "argv", ["web.py"])
    captured = {}
    monkeypatch.setattr(web.uvicorn, "run",
                        lambda *a, **k: captured.update(k))
    web.main()
    assert captured.get("workers") == 2


# ---- preserved login / CSRF / logout flow ----
def test_login_csrf_logout_flow_preserved(monkeypatch, tenancy_memberships):
    tenancy_memberships.seed(KEY_A)
    with TestClient(server.app) as client:
        login = client.post("/api/auth/session", json={"api_key": KEY_A})
        assert login.status_code == 200, login.text
        csrf = login.json()["csrf"]
        assert client.get("/api/context").status_code == 200
        assert client.post("/api/context/prefs",
                           json={"format": "json"}).status_code == 403
        allowed = client.post("/api/context/prefs", json={"format": "json"},
                              headers={"X-AEGIS-CSRF": csrf})
        assert allowed.status_code == 200, allowed.text
        logout = client.delete("/api/auth/session", headers={"X-AEGIS-CSRF": csrf})
        assert logout.status_code == 200
        assert client.get("/api/context").status_code == 401
