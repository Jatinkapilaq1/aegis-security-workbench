"""WP-04 route-exemption parity and 401 challenge tests.

F1-03 required exact auth exemptions: only the documented public health/metrics,
login, and enrolled-agent HMAC paths may bypass AuthMiddleware. F1-10 requires a
WWW-Authenticate challenge on every 401 response, including handler-level denials.
These tests use hermetic settings and do not touch tenancy contents.
"""
import pytest
from fastapi.testclient import TestClient

from config import settings
from aegis.web import auth as auth_mod
from aegis.web.server import app

EXPECTED_EXEMPT_API_PATHS = {
    "/api/health",
    "/api/health/dependencies",
    "/api/metrics",
    "/api/metrics/client",
    "/api/local-agent/jobs",
    "/api/local-agent/results",
    "/api/auth/session",
}


@pytest.fixture(autouse=True)
def _offline_defaults(monkeypatch):
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", False)
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", False)
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", False)
    monkeypatch.setattr(settings, "API_KEYS", [])


def test_exempt_api_paths_are_exact_and_complete():
    assert set(auth_mod._EXEMPT_EXACT) == EXPECTED_EXEMPT_API_PATHS
    assert not hasattr(auth_mod, "EXEMPT_PREFIXES")


def test_future_health_metrics_subpaths_are_protected():
    for path in ("/api/health/admin", "/api/healthz", "/api/metrics/admin",
                 "/api/metrics/client/export", "/api/health/dependencies/export"):
        assert auth_mod.is_protected(path), path


def test_documented_exempt_paths_are_not_protected():
    for path in EXPECTED_EXEMPT_API_PATHS:
        assert not auth_mod.is_protected(path), path


def test_middleware_401_has_www_authenticate(monkeypatch):
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "API_KEYS", ["key-for-challenge"])
    with TestClient(app) as client:
        response = client.get("/api/sessions")
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == auth_mod.UNAUTHORIZED_HEADERS["WWW-Authenticate"]


def test_login_401_has_www_authenticate(monkeypatch):
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "API_KEYS", ["key-for-challenge"])
    with TestClient(app) as client:
        response = client.post("/api/auth/session", json={"api_key": "bad-key"})
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == auth_mod.UNAUTHORIZED_HEADERS["WWW-Authenticate"]


@pytest.mark.parametrize("path", ["/api/local-agent/jobs", "/api/local-agent/results"])
def test_agent_hmac_401_has_www_authenticate(path):
    with TestClient(app) as client:
        if path.endswith("/results"):
            response = client.post(path, json={})
        else:
            response = client.get(path)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == auth_mod.UNAUTHORIZED_HEADERS["WWW-Authenticate"]
