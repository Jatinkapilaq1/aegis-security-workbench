"""Real HTTP report-download route checks (safe, non-tenancy surface).

The excluded legacy `test_report_path_security.py` calls the route with `request=None`,
which no longer matches the handler's required Request parameter. Rather than leave that
security-sensitive path unexplained, these regressions drive the actual FastAPI route
through TestClient with synthetic identities. Auth middleware is replaced by a minimal
ASGI stub that only records identity/org in scope state, so no tenancy module, product
tenancy database, campaign path, or .pytest_tmp fixture is started.

Covers: path containment, owner/org denial, RBAC denial, and the shared report rate
budget (identity-keyed) on a successful byte-serving response.
"""
import pathlib

import pytest
from fastapi.testclient import TestClient

from config import settings
from aegis.security import ratelimit as rate_mod
from aegis.security import rbac as rbac_mod
from aegis.web import auth as auth_mod
from aegis.web import server

IDENTITY = "report-http-owner"
OTHER = "report-http-other"
ORG = "report-http-org"


class _Session:
    def __init__(self, sid, owner, org_id, report):
        self.sid = sid
        self.owner = owner
        self.org_id = org_id
        self.report = str(report)
        self.data = {}


class _Registry:
    def __init__(self, **sessions):
        self.sessions = sessions


@pytest.fixture
def http_reports(tmp_path, monkeypatch):
    reports = tmp_path / "reports"
    reports.mkdir()
    paths = dict(settings.PATHS)
    paths["reports"] = reports
    monkeypatch.setattr(settings, "PATHS", paths)
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "RBAC_ENFORCEMENT", True)
    monkeypatch.setattr(rbac_mod.secrets_store, "roles",
                        lambda: {IDENTITY: "operator", OTHER: "operator"})

    # Real routing and real route handlers; only authn/tenancy resolution is stubbed.
    async def _auth_stub(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        scope.setdefault("state", {})
        scope["state"].update({"identity": IDENTITY, "auth_source": "header",
                               "org_id": ORG})
        await self.app(scope, receive, send)

    monkeypatch.setattr(auth_mod.AuthMiddleware, "__call__", _auth_stub)
    rate_mod.limiter.reset_for_tests()
    try:
        yield reports
    finally:
        rate_mod.limiter.reset_for_tests()


def test_http_report_download_rejects_path_traversal(http_reports, monkeypatch):
    sibling = http_reports.parent / "reports-backup"
    sibling.mkdir()
    (sibling / "secret.pdf").write_bytes(b"private sibling data")
    monkeypatch.setattr(server, "REGISTRY", _Registry())

    with TestClient(server.app) as client:
        response = client.get("/api/reports/%2e%2e%2freports-backup%2fsecret.pdf")

    # httpx normalizes the encoded path before routing, so the route may reject it
    # before the handler runs. Either way the sibling payload must never be served.
    assert response.status_code == 404
    assert b"private sibling data" not in response.content


def test_http_report_download_denies_foreign_owner(http_reports, monkeypatch):
    report = http_reports / "owned.pdf"
    report.write_bytes(b"owned report")
    monkeypatch.setattr(server, "REGISTRY", _Registry(
        owned=_Session("owned", OTHER, ORG, report)))

    with TestClient(server.app) as client:
        response = client.get("/api/reports/owned.pdf")

    assert response.status_code == 404
    assert response.json()["detail"] == "Report not found"


def test_http_report_download_requires_report_permission(http_reports, monkeypatch):
    report = http_reports / "owned.pdf"
    report.write_bytes(b"owned report")
    monkeypatch.setattr(server, "REGISTRY", _Registry(
        owned=_Session("owned", IDENTITY, ORG, report)))
    monkeypatch.setattr(rbac_mod.secrets_store, "roles", lambda: {IDENTITY: "viewer"})

    with TestClient(server.app) as client:
        response = client.get("/api/reports/owned.pdf")

    assert response.status_code == 403
    assert "report" in response.json()["detail"].lower()


def test_http_report_download_consumes_identity_report_budget(http_reports, monkeypatch):
    report = http_reports / "owned.pdf"
    report.write_bytes(b"owned report bytes")
    monkeypatch.setattr(server, "REGISTRY", _Registry(
        owned=_Session("owned", IDENTITY, ORG, report)))
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "RL_REPORT_RATE", "1/60")
    rate_mod.limiter.reset_for_tests()  # re-read the monkeypatched budget

    with TestClient(server.app) as client:
        first = client.get("/api/reports/owned.pdf")
        second = client.get("/api/reports/owned.pdf")

    assert first.status_code == 200
    assert first.content == b"owned report bytes"
    assert second.status_code == 429
    assert "Retry-After" in second.headers
    assert "report" in str(second.json()).lower()
