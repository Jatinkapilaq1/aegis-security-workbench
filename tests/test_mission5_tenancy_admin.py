"""Mission 5: in-product tenant administration and onboarding regression tests.

Every store, ledger, identity and key is synthetic/temporary. The product tenancy DB is
never opened; the API reuses the isolated tenancy fixture store and its own audit ledger.
"""
import json
import re
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from aegis import secrets as secrets_store
from aegis.observability import audit
from aegis.tenancy.service import TenancyLifecycle
from aegis.tenancy.store import SCHEMA_VERSION, TenancyStore, get_store
from aegis.web import auth as auth_mod
from aegis.web.server import app
from config import settings


KEY_ADMIN = "mission5-synthetic-admin-key-1234567890"
KEY_VIEWER = "mission5-synthetic-viewer-key-1234567890"
KEY_ONBOARD = "mission5-synthetic-onboard-key-1234567890"
FP_ADMIN = auth_mod.fingerprint(KEY_ADMIN)
FP_VIEWER = auth_mod.fingerprint(KEY_VIEWER)
FP_ONBOARD = auth_mod.fingerprint(KEY_ONBOARD)
FP_NEW = "a" * 16


def _headers(key):
    return {"Authorization": f"Bearer {key}"}


def _snapshot(roles):
    return secrets_store.Snapshot(
        api_keys=(KEY_ADMIN, KEY_VIEWER, KEY_ONBOARD),
        roles=roles,
    )


@pytest.fixture(autouse=True)
def _setup(monkeypatch, tenancy_memberships):
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "RBAC_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "TARGET_ENFORCEMENT", False)
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", False)
    tenancy_memberships.seed(KEY_ADMIN, role="admin")
    tenancy_memberships.seed(KEY_VIEWER, role="viewer")
    monkeypatch.setattr(secrets_store, "_configured", True)
    monkeypatch.setattr(secrets_store, "_current", _snapshot({
        FP_ADMIN: "admin",
        FP_VIEWER: "viewer",
        FP_ONBOARD: "admin",
        FP_NEW: "operator",
    }))


def test_tenant_lifecycle_members_and_audit(tmp_path, tenancy_memberships):
    lifecycle = TenancyLifecycle(get_store().db_path)
    with TestClient(app) as client:
        created = client.post(
            "/api/admin/tenants", headers=_headers(KEY_ADMIN),
            json={"display_name": "Mission 5 Tenant"})
        assert created.status_code == 201
        tenant = created.json()
        assert tenant["org_id"] == tenancy_memberships.org["org_id"]
        assert tenant["status"] == "active"
        assert tenant["tenant_id"]

        duplicate = client.post(
            "/api/admin/tenants", headers=_headers(KEY_ADMIN),
            json={"display_name": "Mission 5 Tenant"})
        assert duplicate.status_code == 409

        scoped = client.post(
            "/api/admin/members", headers=_headers(KEY_ADMIN),
            json={"fingerprint": FP_NEW, "role": "operator",
                  "tenant_id": tenant["tenant_id"]})
        assert scoped.status_code == 201
        membership = scoped.json()
        assert membership["tenant_id"] == tenant["tenant_id"]

        tenant_members = client.get(
            f"/api/admin/tenants/{tenant['tenant_id']}/members",
            headers=_headers(KEY_ADMIN))
        assert tenant_members.status_code == 200
        assert [m["membership_id"] for m in tenant_members.json()["members"]] == [
            membership["membership_id"]]

        disabled = client.post(
            f"/api/admin/tenants/{tenant['tenant_id']}/disable",
            headers=_headers(KEY_ADMIN))
        assert disabled.status_code == 200
        assert disabled.json()["status"] == "disabled"

        # A disabled tenant cannot accept new scoped memberships.
        refused = client.post(
            "/api/admin/members", headers=_headers(KEY_ADMIN),
            json={"fingerprint": "b" * 16, "role": "viewer",
                  "tenant_id": tenant["tenant_id"]})
        assert refused.status_code == 409

        activated = client.post(
            f"/api/admin/tenants/{tenant['tenant_id']}/activate",
            headers=_headers(KEY_ADMIN))
        assert activated.status_code == 200
        assert activated.json()["status"] == "active"

        cleared = client.post(
            f"/api/admin/members/{membership['membership_id']}/tenant",
            headers=_headers(KEY_ADMIN), json={"tenant_id": None})
        assert cleared.status_code == 200
        assert cleared.json()["tenant_id"] is None

    events = lifecycle.audit_events()
    for event_name in ("tenancy.tenant_create", "tenancy.tenant_disable",
                       "tenancy.tenant_activate", "tenancy.member_tenant_assign"):
        assert any(e["event"] == event_name and e["actor"] == FP_ADMIN for e in events)
    payload = json.dumps(events)
    assert KEY_ADMIN not in payload and KEY_VIEWER not in payload
    assert audit.verify_chain(path=lifecycle.audit_ledger) is True
    assert audit.verify_against_anchor(
        lifecycle.audit_ledger, anchor=lifecycle._anchor_path())["ok"] is True


def test_escalation_self_change_disabled_and_cross_tenant_are_denied(
        monkeypatch, tenancy_memberships):
    with TestClient(app) as client:
        # Admin assignment requires an explicit RBAC admin role for the fingerprint.
        escalation = client.post(
            "/api/admin/members", headers=_headers(KEY_ADMIN),
            json={"fingerprint": FP_NEW, "role": "admin"})
        assert escalation.status_code == 403
        assert "explicit RBAC admin role" in escalation.json()["detail"]

        created = client.post(
            "/api/admin/members", headers=_headers(KEY_ADMIN),
            json={"fingerprint": FP_NEW, "role": "viewer"})
        assert created.status_code == 201
        membership = created.json()

        disabled = client.post(
            f"/api/admin/members/{membership['membership_id']}/disable",
            headers=_headers(KEY_ADMIN))
        assert disabled.status_code == 200
        changed_disabled = client.patch(
            f"/api/admin/members/{membership['membership_id']}",
            headers=_headers(KEY_ADMIN), json={"role": "operator"})
        assert changed_disabled.status_code == 403

        reactivated = client.post(
            f"/api/admin/members/{membership['membership_id']}/reactivate",
            headers=_headers(KEY_ADMIN))
        assert reactivated.status_code == 200
        changed = client.patch(
            f"/api/admin/members/{membership['membership_id']}",
            headers=_headers(KEY_ADMIN), json={"role": "operator"})
        assert changed.status_code == 200
        assert changed.json()["role"] == "operator"

        own_membership = tenancy_memberships.store.get_memberships_for_identity(FP_ADMIN)[0]
        self_change = client.patch(
            f"/api/admin/members/{own_membership['membership_id']}",
            headers=_headers(KEY_ADMIN), json={"role": "viewer"})
        assert self_change.status_code == 403
        self_disable = client.post(
            f"/api/admin/members/{own_membership['membership_id']}/disable",
            headers=_headers(KEY_ADMIN))
        assert self_disable.status_code == 403

        # Another organization's tenant id is indistinguishable from a missing id.
        other_org = tenancy_memberships.store.create_organization("Other Org")
        other_tenant = tenancy_memberships.store.create_tenant(
            other_org["org_id"], "Other Tenant")
        cross = client.post(
            f"/api/admin/tenants/{other_tenant['tenant_id']}/disable",
            headers=_headers(KEY_ADMIN))
        assert cross.status_code == 404

        # A viewer cannot invoke any mutation, and the denial is attributable.
        denied = client.post(
            "/api/admin/tenants", headers=_headers(KEY_VIEWER),
            json={"display_name": "Should Not Exist"})
        assert denied.status_code == 403

    lifecycle = TenancyLifecycle(get_store().db_path)
    reasons = {e.get("fields", {}).get("reason") for e in lifecycle.audit_events()
               if e["event"] == "tenancy.admin_denied"}
    assert {"admin_escalation_denied", "disabled_membership_change_denied",
            "self_membership_change_denied", "admin_guard_denied"} <= reasons
    guarded = [e for e in lifecycle.audit_events()
               if e["event"] == "tenancy.admin_denied"
               and e.get("fields", {}).get("reason") == "admin_guard_denied"]
    assert guarded and all(e.get("org_id") == tenancy_memberships.org["org_id"]
                           for e in guarded)
    assert all(e["actor"] in {FP_ADMIN, FP_VIEWER}
               for e in lifecycle.audit_events() if e["event"] == "tenancy.admin_denied")


def test_onboarding_creates_real_org_tenant_admin_and_validates_access(
        monkeypatch, tenancy_memberships):
    with TestClient(app) as client:
        result = client.post(
            "/api/admin/organizations", headers=_headers(KEY_ADMIN),
            json={"display_name": "Onboarded Org",
                  "tenant_display_name": "Onboarded Tenant",
                  "admin_fingerprint": FP_ONBOARD})
        assert result.status_code == 201
        body = result.json()
        assert body["status"] == "provisioned"
        onboarding = body["onboarding"]
        assert onboarding["membership"]["role"] == "admin"
        assert onboarding["membership"]["identity_fingerprint"] == FP_ONBOARD
        assert onboarding["tenant"]["org_id"] == onboarding["organization"]["org_id"]

        # The caller's own view remains scoped to their original organization.
        own = client.get("/api/admin/organizations", headers=_headers(KEY_ADMIN))
        assert [o["org_id"] for o in own.json()["organizations"]] == [
            tenancy_memberships.org["org_id"]]

        # The newly provisioned admin can authenticate with real backend authority.
        onboarded = client.get(
            "/api/admin/overview", headers=_headers(KEY_ONBOARD))
        assert onboarded.status_code == 200
        assert [o["org_id"] for o in onboarded.json()["organization"]] == [
            onboarding["organization"]["org_id"]]
        assert onboarded.json()["onboarding_guidance"]["fingerprint_only"] is True

        validation = client.get(
            "/api/admin/onboarding/validate", headers=_headers(KEY_ONBOARD))
        assert validation.status_code == 200
        assert validation.json()["ok"] is True
        assert validation.json()["active_membership_count"] == 1

    lifecycle = TenancyLifecycle(get_store().db_path)
    assert any(e["event"] == "tenancy.onboarding_create"
               and e["subject"] == FP_ONBOARD for e in lifecycle.audit_events())


def test_audit_integrity_failure_blocks_mutation_before_write(tmp_path):
    db_path = tmp_path / "tenancy.db"
    lifecycle = TenancyLifecycle(db_path=db_path)
    org = lifecycle.create_organization("Fail Closed Org")
    lifecycle.audit_ledger.parent.mkdir(parents=True, exist_ok=True)
    with lifecycle.audit_ledger.open("a", encoding="utf-8") as handle:
        handle.write("{corrupt json\n")
    with pytest.raises(ValueError, match="audit ledger failed anchor verification"):
        lifecycle.create_tenant(org["org_id"], "Must Not Be Created")
    store = TenancyStore(db_path=db_path)
    assert store.list_tenants(org_id=org["org_id"]) == []


def test_v1_store_is_migrated_and_survives_reopen(tmp_path):
    db_path = tmp_path / "legacy_tenancy.db"
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE organizations (
          org_id TEXT PRIMARY KEY, display_name TEXT NOT NULL,
          status TEXT NOT NULL, created_at REAL NOT NULL);
        CREATE TABLE memberships (
          membership_id TEXT PRIMARY KEY, org_id TEXT NOT NULL,
          identity_fingerprint TEXT NOT NULL, role TEXT NOT NULL,
          status TEXT NOT NULL, created_at REAL NOT NULL, updated_at REAL NOT NULL);
        CREATE TABLE preferences (
          scope TEXT NOT NULL, org_id TEXT NOT NULL, identity_fingerprint TEXT NOT NULL,
          data TEXT NOT NULL, updated_at REAL NOT NULL,
          PRIMARY KEY(scope, org_id, identity_fingerprint));
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
        INSERT INTO meta(key,value) VALUES('schema_version','1');
        INSERT INTO organizations VALUES('legacy-org','Legacy Org','active',1);
        INSERT INTO memberships VALUES('legacy-m','legacy-org','deadbeefdeadbeef',
          'member','active',1,1);
        """
    )
    conn.commit()
    conn.close()

    store = TenancyStore(db_path=db_path)
    assert SCHEMA_VERSION == 2
    assert store.list_memberships(org_id="legacy-org")[0]["tenant_id"] is None
    tenant = store.create_tenant("legacy-org", "Migrated Tenant")
    reopened = TenancyStore(db_path=db_path)
    assert [t["tenant_id"] for t in reopened.list_tenants(org_id="legacy-org")] == [
        tenant["tenant_id"]]
    conn = sqlite3.connect(str(db_path))
    version = conn.execute(
        "SELECT value FROM meta WHERE key='schema_version'").fetchone()[0]
    conn.close()
    assert version == "2"


def test_frontend_and_api_contract_for_tenant_admin():
    static = Path(__file__).resolve().parent.parent / "aegis" / "web" / "static"
    html = (static / "workspace.html").read_text(encoding="utf-8")
    main = (static / "js" / "main.js").read_text(encoding="utf-8")
    api = (static / "js" / "api.js").read_text(encoding="utf-8")
    panel = (static / "js" / "tenants.js").read_text(encoding="utf-8")
    css = (static / "css" / "workspace.css").read_text(encoding="utf-8")

    assert 'data-view="tenants"' in html
    assert 'id="view-tenants"' in html
    assert 'id="view-tenants-panel"' in html
    assert "from './tenants.js'" in main
    assert "new TenantAdminPanel" in main
    assert "'tenants'" in main and "orgViewEnabled" in main
    assert "adminOverview" in api and "adminCreateOrganization" in api
    assert "adminCreateTenant" in api and "adminTenantStatus" in api
    assert "adminChangeMemberRole" in api and "adminAssignMemberTenant" in api
    assert "adminValidateOnboarding" in api and "adminAudit" in api
    assert "fingerprint --key-env VAR" in panel
    assert "never an API key" in panel
    assert "localStorage" not in panel and "sessionStorage" not in panel
    assert re.search(r"this\.busy = false;\s*await this\.refresh\(\);", panel)
    assert "aria-busy" in panel
    assert ".tenant-access-card" in css
