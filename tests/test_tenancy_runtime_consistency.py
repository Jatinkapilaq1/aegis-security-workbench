"""Request-time tenancy/RBAC role consistency enforcement.

All keys, identities and stores are synthetic/temporary. The product tenancy DB
and accepted evidence are never opened. Runtime enforcement is enabled explicitly
so the development regression floor stays byte-identical.
"""
import json

import pytest
from fastapi import Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from starlette.routing import Route

from aegis import secrets as secrets_store
from aegis.observability import audit
from aegis.tenancy import runtime as runtime_mod
from aegis.web import auth as auth_mod
from aegis.web import server
from config import settings


KEY = "runtime-consistency-synthetic-key-1234567890"
FP = auth_mod.fingerprint(KEY)
PROBE_PATH = "/api/_tenancy_runtime_consistency_probe"


def _headers(key=KEY, **extra):
    headers = {"Authorization": f"Bearer {key}"}
    headers.update(extra)
    return headers


def _snapshot(roles):
    return secrets_store.Snapshot(api_keys=(KEY,), roles=roles)


@pytest.fixture(autouse=True)
def audit_root(tmp_path, monkeypatch):
    """Isolated audit ledger/anchor so denials never touch product evidence."""
    root = tmp_path / "audit_data"
    (root / "audit").mkdir(parents=True)
    monkeypatch.setattr(settings, "DATA_DIR", root)
    monkeypatch.setattr(settings, "AUDIT_ANCHOR_PATH", str(tmp_path / "audit_anchor.json"))
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "RBAC_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "TENANCY_RUNTIME_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", False)
    monkeypatch.setattr(secrets_store, "_configured", True)
    audit.reset_cache()
    yield root
    audit.reset_cache()


@pytest.fixture
def probe():
    """Temporary protected route recording whether the handler was reached."""
    executed = {"called": False}

    def _handler(request: Request):
        executed["called"] = True
        return JSONResponse({
            "identity": auth_mod.current_identity(request),
            "org_id": getattr(request.state, "org_id", None),
            "role": getattr(request.state, "org_role", None),
        })

    server.app.router.routes.insert(
        0, Route(PROBE_PATH, _handler, methods=["GET"]))
    try:
        yield executed
    finally:
        server.app.router.routes = [
            route for route in server.app.router.routes
            if getattr(route, "path", None) != PROBE_PATH
        ]


def _denial_events(audit_root):
    return [event for event in audit.entries(path=audit_root / "audit" / "audit.jsonl")
            if event.get("event") == "tenancy.runtime_role_denied"]


def test_legacy_member_and_viewer_are_consistent(monkeypatch, tenancy_memberships, probe):
    tenancy_memberships.seed(KEY, role="member")
    monkeypatch.setattr(secrets_store, "_current", _snapshot({FP: "viewer"}))

    response = TestClient(server.app).get(PROBE_PATH, headers=_headers())

    assert response.status_code == 200
    assert response.json()["identity"] == FP
    assert response.json()["org_id"] == tenancy_memberships.org["org_id"]
    assert response.json()["role"] == "member"  # legacy spelling preserved
    assert probe["called"] is True


def test_role_mismatch_denies_before_handler_and_audits_fingerprint_only(
        monkeypatch, tenancy_memberships, probe, audit_root):
    tenancy_memberships.seed(KEY, role="admin")
    monkeypatch.setattr(secrets_store, "_current", _snapshot({FP: "viewer"}))

    response = TestClient(server.app).get(PROBE_PATH, headers=_headers())

    assert response.status_code == 403
    assert response.json() == {"detail": "Forbidden"}
    assert KEY not in response.text
    assert probe["called"] is False

    ledger = audit_root / "audit" / "audit.jsonl"
    assert audit.verify_chain(path=ledger) is True
    assert audit.verify_against_anchor(
        ledger, anchor=settings.AUDIT_ANCHOR_PATH)["ok"] is True

    denials = _denial_events(audit_root)
    assert len(denials) == 1
    denial = denials[0]
    assert denial["actor"] == FP
    assert denial["outcome"] == "denied"
    assert denial["fields"]["reason"] == "role_mismatch"
    assert denial["fields"]["tenancy_role"] == "admin"
    assert denial["fields"]["rbac_role"] == "viewer"
    assert KEY not in json.dumps(denials)


@pytest.mark.parametrize("secrets_roles,reason", [
    ({}, "missing_secrets_role"),
    ({FP: "superadmin"}, "invalid_secrets_role"),
])
def test_missing_or_invalid_secrets_role_fails_closed(
        monkeypatch, tenancy_memberships, probe, audit_root, secrets_roles, reason):
    tenancy_memberships.seed(KEY, role="viewer")
    monkeypatch.setattr(secrets_store, "_current", _snapshot(secrets_roles))

    response = TestClient(server.app).get(PROBE_PATH, headers=_headers())

    assert response.status_code == 403
    assert probe["called"] is False
    assert _denial_events(audit_root)[0]["fields"]["reason"] == reason


def test_disabled_membership_still_denies_before_handler(
        monkeypatch, tenancy_memberships, probe):
    tenancy_memberships.seed(KEY, role="member", status="disabled")
    monkeypatch.setattr(secrets_store, "_current", _snapshot({FP: "viewer"}))

    response = TestClient(server.app).get(PROBE_PATH, headers=_headers())

    assert response.status_code == 403
    assert probe["called"] is False


def test_ambiguous_memberships_still_deny_before_handler(
        monkeypatch, tenancy_memberships, probe):
    tenancy_memberships.seed(KEY, role="member")
    second_org = tenancy_memberships.store.create_organization("Ambiguous Org 2")
    tenancy_memberships.store.create_membership(second_org["org_id"], FP, role="member")
    monkeypatch.setattr(secrets_store, "_current", _snapshot({FP: "viewer"}))

    response = TestClient(server.app).get(PROBE_PATH, headers=_headers())

    assert response.status_code == 403
    assert probe["called"] is False


def test_client_supplied_org_and_role_cannot_override_server_context(
        monkeypatch, tenancy_memberships, probe):
    tenancy_memberships.seed(KEY, role="viewer")
    monkeypatch.setattr(secrets_store, "_current", _snapshot({FP: "viewer"}))

    response = TestClient(server.app).get(
        PROBE_PATH,
        headers=_headers(**{"X-Org-ID": "client-org", "X-Org-Role": "admin"}),
        params={"org_id": "client-org-2", "role": "admin"},
    )

    assert response.status_code == 200
    assert response.json()["org_id"] == tenancy_memberships.org["org_id"]
    assert response.json()["role"] == "viewer"
    assert probe["called"] is True


def test_unauthenticated_request_is_401_before_consistency_check(
        monkeypatch, tenancy_memberships, probe):
    tenancy_memberships.seed(KEY, role="viewer")
    monkeypatch.setattr(secrets_store, "_current", _snapshot({FP: "viewer"}))

    response = TestClient(server.app).get(PROBE_PATH)

    assert response.status_code == 401
    assert response.headers.get("www-authenticate") == 'Bearer realm="aegis"'
    assert probe["called"] is False


def test_runtime_enforcement_defaults_on_in_production(monkeypatch):
    monkeypatch.setattr(settings, "TENANCY_RUNTIME_ENFORCEMENT", None)
    monkeypatch.setattr(settings, "AEGIS_ENV", "production")
    assert runtime_mod.enabled() is True

    monkeypatch.setattr(settings, "AEGIS_ENV", "development")
    assert runtime_mod.enabled() is False
