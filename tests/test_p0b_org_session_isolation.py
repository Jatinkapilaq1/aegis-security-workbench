"""P0-B organization-owned session isolation.

These tests use isolated temporary tenancy databases and the conftest temp product
store. They never read the local runtime tenancy database. They prove both the allowed
path and the denied path for organization-scoped session access.
"""
import pytest
from fastapi.testclient import TestClient

from config import settings
from aegis.tenancy import store as tenancy_store
from aegis.web import auth as auth_mod
from aegis.web import driver
from aegis.web import server


KEY_A = "p0b-key-a"
KEY_B = "p0b-key-b"
ID_A = auth_mod.fingerprint(KEY_A)
ID_B = auth_mod.fingerprint(KEY_B)


def _auth(key):
    return {"Authorization": f"Bearer {key}"}


@pytest.fixture
def two_orgs(monkeypatch, tmp_path):
    """Two active organizations, one active membership per identity."""
    store = tenancy_store.TenancyStore(db_path=tmp_path / "tenancy.db")
    old_store = getattr(tenancy_store, "_STORE", None)
    tenancy_store._STORE = store
    org_a = store.create_organization("P0B Org A", status="active")
    org_b = store.create_organization("P0B Org B", status="active")
    store.create_membership(org_a["org_id"], ID_A, role="operator", status="active")
    store.create_membership(org_b["org_id"], ID_B, role="operator", status="active")
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "API_KEYS", [KEY_A, KEY_B])
    try:
        yield org_a, org_b
    finally:
        tenancy_store._STORE = old_store


@pytest.fixture
def registry(monkeypatch):
    """Fresh real registry with the scan thread neutralized (no network work)."""
    reg = driver.Registry()
    reg.sessions = {}
    monkeypatch.setattr(server, "REGISTRY", reg)
    monkeypatch.setattr(driver.Session, "start",
                        lambda self, on_finish=None: None)
    return reg


@pytest.fixture
def client():
    with TestClient(server.app) as c:
        yield c


# ---- registry primitives -------------------------------------------------
def test_session_persists_org_and_legacy_payload_stays_unknown():
    session = driver.Session("s-org", "http://example.test", restored=True,
                             owner=ID_A, org_id="org-a")
    assert session.to_dict()["org_id"] == "org-a"
    restored = driver.Session.from_dict(session.to_dict())
    assert restored.org_id == "org-a"

    legacy = session.to_dict()
    legacy.pop("org_id")
    restored_legacy = driver.Session.from_dict(legacy)
    assert restored_legacy.org_id is None
    assert auth_mod.effective_org(restored_legacy) is None


def test_reuse_key_includes_org(monkeypatch):
    monkeypatch.setattr(settings, "API_KEYS", [])
    reg = driver.Registry()
    reg.sessions = {}
    sid_a, reused_a = reg.create("http://same.test", owner=ID_A, org_id="org-a")
    reg.sessions[sid_a].state = "running"
    siD_a2, reused_a2 = reg.create("http://same.test", owner=ID_A, org_id="org-a")
    assert reused_a is False
    assert reused_a2 is True
    assert siD_a2 == sid_a

    sid_b, reused_b = reg.create("http://same.test", owner=ID_A, org_id="org-b")
    assert reused_b is False
    assert sid_b != sid_a
    assert reg.sessions[sid_a].org_id == "org-a"
    assert reg.sessions[sid_b].org_id == "org-b"


def test_list_dedup_keeps_orgs_distinct(monkeypatch):
    monkeypatch.setattr(settings, "API_KEYS", [])
    reg = driver.Registry()
    reg.sessions = {}
    sid_a, _ = reg.create("http://same.test", owner=ID_A, org_id="org-a")
    sid_b, _ = reg.create("http://same.test", owner=ID_A, org_id="org-b")
    reg.sessions[sid_a].state = "running"
    reg.sessions[sid_b].state = "running"
    entries = reg.list()
    assert sorted(e["sid"] for e in entries) == sorted([sid_a, sid_b])
    assert sorted(e["org_id"] for e in entries) == ["org-a", "org-b"]


def test_lookup_can_be_org_scoped(monkeypatch):
    monkeypatch.setattr(settings, "API_KEYS", [])
    reg = driver.Registry()
    reg.sessions = {}
    sid_a, _ = reg.create("http://lookup.test", owner=ID_A, org_id="org-a")
    sid_b, _ = reg.create("http://lookup.test", owner=ID_B, org_id="org-b")
    assert reg.lookup("lookup.test", org_id="org-a").sid == sid_a
    assert reg.lookup("lookup.test", org_id="org-b").sid == sid_b
    assert reg.lookup("lookup.test", org_id="org-c") is None


# ---- API boundary: allowed and denied paths ------------------------------
def test_cross_org_session_access_is_404_no_oracle(client, registry, two_orgs):
    org_a, org_b = two_orgs
    r_a = client.post("/api/sessions", json={"target": "http://shared.example/"},
                      headers=_auth(KEY_A))
    r_b = client.post("/api/sessions", json={"target": "http://shared.example/"},
                      headers=_auth(KEY_B))
    assert r_a.status_code == r_b.status_code == 200
    sid_a, sid_b = r_a.json()["sid"], r_b.json()["sid"]
    assert sid_a != sid_b
    assert r_a.json()["reused"] is False
    assert r_b.json()["reused"] is False
    assert registry.sessions[sid_a].org_id == org_a["org_id"]
    assert registry.sessions[sid_b].org_id == org_b["org_id"]

    # Denied cross-org paths use the same 404 body as an unknown sid.
    denied = client.get(f"/api/sessions/{sid_b}/events", headers=_auth(KEY_A))
    unknown = client.get("/api/sessions/does-not-exist/events", headers=_auth(KEY_A))
    assert denied.status_code == unknown.status_code == 404
    assert denied.json() == unknown.json() == {"detail": "Session not found"}
    assert client.get(f"/api/sessions/{sid_a}/events",
                      headers=_auth(KEY_B)).status_code == 404

    # Allowed owner+org path.
    assert client.get(f"/api/sessions/{sid_a}/events",
                      headers=_auth(KEY_A)).status_code == 200

    # List and lookup are org+owner scoped.
    assert [e["sid"] for e in client.get("/api/sessions",
                                         headers=_auth(KEY_A)).json()] == [sid_a]
    assert [e["sid"] for e in client.get("/api/sessions",
                                         headers=_auth(KEY_B)).json()] == [sid_b]
    assert client.get("/api/lookup?url=http://shared.example/",
                      headers=_auth(KEY_A)).json()["sid"] == sid_a
    assert client.get("/api/lookup?url=http://shared.example/",
                      headers=_auth(KEY_B)).json()["sid"] == sid_b


def test_same_org_reuses_and_client_org_spoof_is_ignored(client, registry, two_orgs):
    org_a, _ = two_orgs
    spoof_body = {"target": "http://reuse.example/", "org_id": "attacker-org"}
    r1 = client.post("/api/sessions", json=spoof_body, headers=_auth(KEY_A))
    r2 = client.post("/api/sessions", json=spoof_body, headers=_auth(KEY_A))
    assert r1.status_code == r2.status_code == 200
    assert r2.json()["reused"] is True
    assert r2.json()["sid"] == r1.json()["sid"]
    assert registry.sessions[r1.json()["sid"]].org_id == org_a["org_id"]

    # A client-supplied org header never becomes session ownership.
    r3 = client.post("/api/sessions", json={"target": "http://header.example/"},
                     headers={**_auth(KEY_A), "X-AEGIS-Org": "attacker-org"})
    assert r3.status_code == 200
    assert registry.sessions[r3.json()["sid"]].org_id == org_a["org_id"]


def test_ambiguous_membership_fails_closed(client, registry, two_orgs):
    org_a, org_b = two_orgs
    # A second active membership makes org resolution ambiguous; the middleware must
    # refuse before any session route can run. Client-supplied org selection is ignored.
    tenancy_store.get_store().create_membership(
        org_b["org_id"], ID_A, role="operator", status="active")
    r = client.get("/api/sessions", headers=_auth(KEY_A))
    assert r.status_code == 403
    assert registry.sessions == {}
    r = client.post("/api/sessions", json={"target": "http://ambiguous.example/"},
                    headers={**_auth(KEY_A), "X-AEGIS-Org": org_b["org_id"]})
    assert r.status_code == 403
    assert registry.sessions == {}


def test_legacy_unknown_org_session_is_inaccessible(client, registry, two_orgs):
    org_a, _ = two_orgs
    legacy = driver.Session("legacy-unknown-org", "http://legacy.example/",
                            restored=True, owner=ID_A, org_id=None)
    legacy.state = "done"
    registry.sessions[legacy.sid] = legacy

    r = client.get(f"/api/sessions/{legacy.sid}/events", headers=_auth(KEY_A))
    assert r.status_code == 404
    assert r.json() == {"detail": "Session not found"}
    assert client.get("/api/sessions", headers=_auth(KEY_A)).json() == []
    assert client.get("/api/lookup?url=http://legacy.example/",
                      headers=_auth(KEY_A)).json()["matched"] is False

    # A newly created session in the caller's org is still reachable.
    fresh = client.post("/api/sessions", json={"target": "http://fresh.example/"},
                        headers=_auth(KEY_A)).json()
    assert registry.sessions[fresh["sid"]].org_id == org_a["org_id"]
    assert client.get(f"/api/sessions/{fresh['sid']}/events",
                      headers=_auth(KEY_A)).status_code == 200
