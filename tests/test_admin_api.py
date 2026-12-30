"""In-product tenancy administration API (organization-scoped, audited).

All identities, keys and stores are synthetic/temporary. The product tenancy DB is
never opened: the global tenancy store is an isolated pytest store, and the admin
API reuses that exact store path.
"""
import json

import pytest
from fastapi.testclient import TestClient

from aegis import secrets as secrets_store
from aegis.tenancy.service import TenancyLifecycle
from aegis.tenancy.store import get_store
from aegis.web import auth as auth_mod
from aegis.web.server import app
from config import settings


KEY_A = "admin-api-synthetic-key-a-1234567890"
KEY_B = "admin-api-synthetic-key-b-1234567890"
KEY_VIEWER = "admin-api-synthetic-viewer-1234567890"
FP_A = auth_mod.fingerprint(KEY_A)
FP_B = auth_mod.fingerprint(KEY_B)
FP_VIEWER = auth_mod.fingerprint(KEY_VIEWER)
FP_NEW = "1" * 16


def _headers(key):
    return {"Authorization": f"Bearer {key}"}


def _snapshot(roles):
    return secrets_store.Snapshot(
        api_keys=(KEY_A, KEY_B, KEY_VIEWER),
        roles=roles,
    )


@pytest.fixture(autouse=True)
def _setup(monkeypatch, tenancy_memberships):
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "RBAC_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "TARGET_ENFORCEMENT", False)
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", False)

    # Org A: admin + viewer. Org B: separate admin.
    tenancy_memberships.seed(KEY_A, role="admin")
    tenancy_memberships.seed(KEY_VIEWER, role="viewer")
    org_b = tenancy_memberships.store.create_organization("Admin API Org B")
    tenancy_memberships.store.create_membership(org_b["org_id"], FP_B, role="admin")

    monkeypatch.setattr(secrets_store, "_configured", True)
    monkeypatch.setattr(secrets_store, "_current", _snapshot({
        FP_A: "admin",
        FP_B: "admin",
        FP_VIEWER: "viewer",
        FP_NEW: "operator",
    }))


def test_admin_member_lifecycle_and_org_scoped_role_check(tenancy_memberships):
    org_id = tenancy_memberships.org["org_id"]
    with TestClient(app) as client:
        listed = client.get("/api/admin/organizations", headers=_headers(KEY_A))
        assert listed.status_code == 200
        assert [org["org_id"] for org in listed.json()["organizations"]] == [org_id]

        created = client.post(
            "/api/admin/members", headers=_headers(KEY_A),
            json={"fingerprint": FP_NEW, "role": "viewer"},
        )
        assert created.status_code == 201
        membership = created.json()
        assert membership["org_id"] == org_id
        assert membership["identity_fingerprint"] == FP_NEW
        assert membership["role"] == "viewer"

        # Duplicate active membership is refused with a conflict, not silently moved.
        duplicate = client.post(
            "/api/admin/members", headers=_headers(KEY_A),
            json={"fingerprint": FP_NEW, "role": "viewer"},
        )
        assert duplicate.status_code == 409

        changed = client.patch(
            f"/api/admin/members/{membership['membership_id']}",
            headers=_headers(KEY_A), json={"role": "operator"},
        )
        assert changed.status_code == 200
        assert changed.json()["role"] == "operator"

        checked = client.get("/api/admin/role-check", headers=_headers(KEY_A))
        assert checked.status_code == 200
        assert checked.json()["ok"] is True
        assert checked.json()["active_membership_count"] == 3

        disabled = client.post(
            f"/api/admin/members/{membership['membership_id']}/disable",
            headers=_headers(KEY_A),
        )
        assert disabled.status_code == 200
        assert disabled.json()["status"] == "disabled"

        members = client.get("/api/admin/members", headers=_headers(KEY_A))
        assert members.status_code == 200
        assert all(m["org_id"] == org_id for m in members.json()["members"])


def test_non_admin_and_cross_org_access_are_denied(tenancy_memberships):
    viewer_membership = tenancy_memberships.store.get_memberships_for_identity(
        FP_VIEWER)[0]

    with TestClient(app) as client:
        assert client.get("/api/admin/organizations").status_code == 401

        denied = client.get(
            "/api/admin/organizations", headers=_headers(KEY_VIEWER))
        assert denied.status_code == 403

        # Org B's admin can only see Org B.
        org_b_members = client.get(
            "/api/admin/members", headers=_headers(KEY_B))
        assert org_b_members.status_code == 200
        assert {m["org_id"] for m in org_b_members.json()["members"]} == {
            tenancy_memberships.store.get_memberships_for_identity(FP_B)[0]["org_id"]}

        # Cross-org membership id is indistinguishable from a missing id (404).
        cross = client.patch(
            f"/api/admin/members/{viewer_membership['membership_id']}",
            headers=_headers(KEY_B), json={"role": "admin"},
        )
        assert cross.status_code == 404

        cross_org = client.post(
            f"/api/admin/organizations/{tenancy_memberships.org['org_id']}/disable",
            headers=_headers(KEY_B),
        )
        assert cross_org.status_code == 404

        bad_fp = client.post(
            "/api/admin/members", headers=_headers(KEY_A),
            json={"fingerprint": "not-a-fingerprint", "role": "viewer"},
        )
        assert bad_fp.status_code == 400

        bad_role = client.patch(
            f"/api/admin/members/{viewer_membership['membership_id']}",
            headers=_headers(KEY_A), json={"role": "superuser"},
        )
        assert bad_role.status_code == 400


def test_role_check_is_org_scoped_and_audit_is_fingerprint_only(
        monkeypatch, tenancy_memberships):
    from aegis.observability import audit

    monkeypatch.setattr(secrets_store, "_current", _snapshot({
        FP_A: "admin",
        FP_B: "admin",
        FP_VIEWER: "admin",  # deliberately inconsistent in Org A only
        FP_NEW: "operator",
    }))

    with TestClient(app) as client:
        problem = client.get("/api/admin/role-check", headers=_headers(KEY_A))
        assert problem.status_code == 200
        report = problem.json()
        assert report["ok"] is False
        assert {p["reason"] for p in report["problems"]} == {"role_mismatch"}
        assert all(p["fingerprint"] == FP_VIEWER for p in report["problems"])

        clean = client.get("/api/admin/role-check", headers=_headers(KEY_B))
        assert clean.status_code == 200
        assert clean.json()["ok"] is True

    lifecycle = TenancyLifecycle(get_store().db_path)
    events = lifecycle.audit_events()
    assert any(event["event"] == "tenancy.role_check"
               and event["actor"] == FP_A for event in events)
    assert audit.verify_chain(path=lifecycle.audit_ledger) is True
    status = audit.verify_against_anchor(
        lifecycle.audit_ledger, anchor=lifecycle._anchor_path())
    assert status["ok"] is True
    assert KEY_A not in json.dumps(events)
    assert KEY_B not in json.dumps(events)
