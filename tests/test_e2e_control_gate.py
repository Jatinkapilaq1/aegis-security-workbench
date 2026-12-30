"""WP-02: E2E control channel hard gate (BASE-012 / F1-01).

The `/api/sessions/{sid}/_debug_emit` development-only control channel:
  * is refused with 404 in production EVEN WHEN AEGIS_E2E_CONTROL is enabled;
  * works for an admin in development when the flag is on;
  * is 404 when the flag is off;
  * preserves the pre-existing ownership (404) and RBAC (403) boundaries.

All identities, memberships and sessions are synthetic and stored in a temporary
SQLite file under pytest's tmp_path; no product data or tenancy contents are touched.
"""
import uuid

import pytest
from fastapi.testclient import TestClient

from config import settings
from aegis import secrets as secrets_store
from aegis.tenancy import store as tenancy_store
from aegis.web import auth as auth_mod
from aegis.web.server import app

KEY_ADMIN_A = "e2e-gate-admin-a"
KEY_ADMIN_B = "e2e-gate-admin-b"
KEY_VIEWER_A = "e2e-gate-viewer-a"
ID_ADMIN_A = auth_mod.fingerprint(KEY_ADMIN_A)
ID_ADMIN_B = auth_mod.fingerprint(KEY_ADMIN_B)
ID_VIEWER_A = auth_mod.fingerprint(KEY_VIEWER_A)
ROLES = {ID_ADMIN_A: "admin", ID_ADMIN_B: "admin", ID_VIEWER_A: "viewer"}

PAYLOAD = {"kind": "findings", "payload": [{"name": "synthetic"}]}


def _auth(key):
    return {"Authorization": f"Bearer {key}"}


class EmitSession:
    """Minimal owned session stub that records emit_data calls."""

    def __init__(self, sid, owner, org_id, target):
        self.sid = sid
        self.owner = owner
        self.org_id = org_id
        self.target = target
        self.data = {}
        self.emitted = []

    def emit_data(self, kind, payload):
        self.emitted.append((kind, payload))

    def snapshot(self, since=0):
        return {"state": "running", "events": []}


class EmitRegistry:
    """Hermetic registry that records (owner, org) and returns owned stubs."""

    def __init__(self):
        self.sessions = {}

    def create(self, target, owner="anonymous", org_id=None):
        sid = "e2e-" + uuid.uuid4().hex
        self.sessions[sid] = EmitSession(sid, owner, org_id, target)
        return sid, False

    def get(self, sid):
        return self.sessions.get(sid)

    def list(self):
        return []

    def lookup(self, host):
        return None

    def persist(self, sid):
        return sid in self.sessions


@pytest.fixture
def world(monkeypatch, tmp_path):
    store = tenancy_store.TenancyStore(db_path=tmp_path / "tenancy.db")
    old_store = getattr(tenancy_store, "_STORE", None)
    tenancy_store._STORE = store
    org_a = store.create_organization("Gate Org A", status="active")
    org_b = store.create_organization("Gate Org B", status="active")
    store.create_membership(org_a["org_id"], ID_ADMIN_A, role="admin", status="active")
    store.create_membership(org_b["org_id"], ID_ADMIN_B, role="admin", status="active")
    store.create_membership(org_a["org_id"], ID_VIEWER_A, role="member", status="active")

    monkeypatch.setattr(settings, "AEGIS_ENV", "development")
    monkeypatch.setattr(settings, "E2E_CONTROL", True)
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "RBAC_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "FEATURE_INVESTIGATE", True)
    monkeypatch.setattr(settings, "API_KEYS",
                        [KEY_ADMIN_A, KEY_ADMIN_B, KEY_VIEWER_A])

    old_current, old_configured = secrets_store._current, secrets_store._configured
    secrets_store._configured = True
    secrets_store._current = secrets_store.Snapshot(
        api_keys=(KEY_ADMIN_A, KEY_ADMIN_B, KEY_VIEWER_A), roles=dict(ROLES))

    reg = EmitRegistry()
    monkeypatch.setattr("aegis.web.server.REGISTRY", reg)
    try:
        yield {"org_a": org_a, "org_b": org_b, "registry": reg}
    finally:
        tenancy_store._STORE = old_store
        secrets_store._current, secrets_store._configured = old_current, old_configured


def _session(world, owner, org_key="a"):
    org = world["org_" + org_key]
    sid, _ = world["registry"].create("http://api-e2e-gate.test",
                                      owner=owner, org_id=org["org_id"])
    return sid


# ---- WP-02 production hard gate ----
def test_production_refuses_e2e_channel_even_when_flag_on(world, monkeypatch):
    """Production returns 404 for the control channel regardless of the flag.

    TestClient is used WITHOUT a context manager so the lifespan posture validation
    (which also refuses this configuration) does not pre-empt the endpoint guard this
    test targets. Valid admin auth is supplied; the production gate still wins.
    """
    monkeypatch.setattr(settings, "AEGIS_ENV", "production")
    monkeypatch.setattr(settings, "E2E_CONTROL", True)
    sid = _session(world, ID_ADMIN_A)
    client = TestClient(app)  # no `with`: do not run lifespan startup validation
    r = client.post(f"/api/sessions/{sid}/_debug_emit",
                    json=PAYLOAD, headers=_auth(KEY_ADMIN_A))
    assert r.status_code == 404, r.text
    assert world["registry"].get(sid).emitted == []  # no side effect


def test_production_startup_validation_also_refuses_flag_on(world, monkeypatch):
    """Belt and braces: the deployment profile refuses E2E_CONTROL=on in production."""
    from aegis.security.deployment import validate_deployment
    monkeypatch.setattr(settings, "AEGIS_ENV", "production")
    monkeypatch.setattr(settings, "E2E_CONTROL", True)
    assert "e2e_control_on" in [rule for rule, _ in validate_deployment()]


# ---- development control channel still works for admin ----
def test_development_admin_can_use_e2e_channel_when_flag_on(world):
    sid = _session(world, ID_ADMIN_A)
    with TestClient(app) as client:
        r = client.post(f"/api/sessions/{sid}/_debug_emit",
                        json=PAYLOAD, headers=_auth(KEY_ADMIN_A))
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True
    assert world["registry"].get(sid).emitted == [("findings", PAYLOAD["payload"])]


def test_development_flag_off_returns_404(world, monkeypatch):
    monkeypatch.setattr(settings, "E2E_CONTROL", False)
    sid = _session(world, ID_ADMIN_A)
    with TestClient(app) as client:
        r = client.post(f"/api/sessions/{sid}/_debug_emit",
                        json=PAYLOAD, headers=_auth(KEY_ADMIN_A))
    assert r.status_code == 404
    assert world["registry"].get(sid).emitted == []


# ---- ownership and RBAC boundaries unchanged ----
def test_ownership_denial_unchanged(world):
    """A foreign owner/org gets the same 404 even with the flag on in development."""
    sid = _session(world, ID_ADMIN_A, org_key="a")
    with TestClient(app) as client:
        r = client.post(f"/api/sessions/{sid}/_debug_emit",
                        json=PAYLOAD, headers=_auth(KEY_ADMIN_B))
    assert r.status_code == 404  # owner/org denial, not a 200/403 oracle
    assert world["registry"].get(sid).emitted == []


def test_admin_permission_required(world):
    """A same-org viewer is denied by RBAC (403), not by the E2E gate."""
    sid = _session(world, ID_VIEWER_A, org_key="a")
    with TestClient(app) as client:
        r = client.post(f"/api/sessions/{sid}/_debug_emit",
                        json=PAYLOAD, headers=_auth(KEY_VIEWER_A))
    assert r.status_code == 403
    assert world["registry"].get(sid).emitted == []


def test_unknown_session_is_404_even_with_flag_on(world):
    with TestClient(app) as client:
        r = client.post("/api/sessions/does-not-exist/_debug_emit",
                        json=PAYLOAD, headers=_auth(KEY_ADMIN_A))
    assert r.status_code == 404
