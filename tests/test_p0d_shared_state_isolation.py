"""P0-D shared-state isolation.

Tenant preferences, in-memory router state, registries and metrics must never carry
one organization's state into another. All tenancy data here is synthetic and lives in
a temporary SQLite file under pytest's tmp_path.
"""
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from config import settings
from aegis.commands import IntentRouter
from aegis.context import ContextResolver
from aegis.tenancy import store as tenancy_store
from aegis.web import auth as auth_mod
from aegis.web import driver
from aegis.web import server

KEY_ADMIN_A = "p0d-key-admin-a"
KEY_A = "p0d-key-a"
KEY_B = "p0d-key-b"
KEY_ADMIN_B = "p0d-key-admin-b"
ID_ADMIN_A = auth_mod.fingerprint(KEY_ADMIN_A)
ID_A = auth_mod.fingerprint(KEY_A)
ID_B = auth_mod.fingerprint(KEY_B)
ID_ADMIN_B = auth_mod.fingerprint(KEY_ADMIN_B)


def _auth(key):
    return {"Authorization": f"Bearer {key}"}


@pytest.fixture
def two_orgs(monkeypatch, tmp_path):
    store = tenancy_store.TenancyStore(db_path=tmp_path / "tenancy.db")
    old_store = getattr(tenancy_store, "_STORE", None)
    tenancy_store._STORE = store
    org_a = store.create_organization("P0D Org A", status="active")
    org_b = store.create_organization("P0D Org B", status="active")
    store.create_membership(org_a["org_id"], ID_ADMIN_A, role="admin", status="active")
    store.create_membership(org_a["org_id"], ID_A, role="operator", status="active")
    store.create_membership(org_a["org_id"], ID_B, role="operator", status="active")
    store.create_membership(org_b["org_id"], ID_ADMIN_B, role="admin", status="active")

    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "API_KEYS",
                        [KEY_ADMIN_A, KEY_A, KEY_B, KEY_ADMIN_B])
    try:
        yield store, org_a, org_b
    finally:
        tenancy_store._STORE = old_store


@pytest.fixture
def registry(monkeypatch):
    reg = driver.Registry()
    reg.sessions = {}
    monkeypatch.setattr(server, "REGISTRY", reg)
    monkeypatch.setattr(server._resolver, "_registry", reg)
    monkeypatch.setattr(server._worker, "_registry", reg)
    monkeypatch.setattr(server._router, "registry", reg)
    monkeypatch.setattr(server._router.services, "registry", reg)
    monkeypatch.setattr(driver.Session, "start", lambda self, on_finish=None: None)
    return reg


@pytest.fixture
def client():
    with TestClient(server.app) as c:
        yield c


def test_store_preferences_are_layered_and_org_scoped(tmp_path):
    store = tenancy_store.TenancyStore(db_path=tmp_path / "direct.db")
    org_a = store.create_organization("Direct A")["org_id"]
    org_b = store.create_organization("Direct B")["org_id"]
    store.create_membership(org_a, ID_A, role="operator")
    store.create_membership(org_b, ID_A, role="operator")

    store.set_preferences("org", org_a, {"format": "docx"}, ID_A)
    store.set_preferences("user", org_a, {"format": "excel"}, ID_A)
    store.set_pins(org_a, ID_A, {"asset": "http://a.example"})

    assert store.effective_preferences(org_a, ID_A)["format"] == "excel"
    assert store.effective_preferences(org_a, ID_B)["format"] == "docx"
    assert store.get_pins(org_a, ID_A)["asset"] == "http://a.example"
    assert store.get_preferences("user", org_b, ID_A) == {}
    assert store.get_preferences("org", org_b) == {}

    with pytest.raises(ValueError):
        store.set_preferences("user", org_b, {"format": "docx"}, ID_B)  # no membership


def test_api_user_prefs_do_not_leak_and_org_defaults_are_admin_only(
        client, two_orgs, registry):
    _, org_a, org_b = two_orgs

    # Non-admin cannot set organization defaults, even with spoofed ownership fields.
    denied = client.post(
        "/api/context/prefs",
        headers=_auth(KEY_A),
        json={"format": "excel", "scope": "org",
              "org_id": org_b["org_id"], "owner": ID_ADMIN_B},
    )
    assert denied.status_code == 403

    # Org admin sets a default for its own server-resolved organization only.
    r = client.post("/api/context/prefs", headers=_auth(KEY_ADMIN_A),
                    json={"format": "docx", "scope": "org"})
    assert r.status_code == 200
    assert r.json()["defaults"]["format"] == "docx"

    # A user override is self-only and does not change another identity's effective prefs.
    r = client.post("/api/context/prefs", headers=_auth(KEY_A),
                    json={"format": "excel", "scope": "user"})
    assert r.status_code == 200
    assert r.json()["defaults"]["format"] == "excel"

    ctx_a = client.get("/api/context", headers=_auth(KEY_A)).json()
    ctx_b = client.get("/api/context", headers=_auth(KEY_B)).json()
    ctx_b_admin = client.get("/api/context", headers=_auth(KEY_ADMIN_B)).json()
    assert ctx_a["defaults"]["format"] == "excel"
    assert ctx_b["defaults"]["format"] == "docx"
    assert ctx_b_admin["defaults"]["format"] == "pdf"  # org B built-in floor
    assert "org_id" not in ctx_a["defaults"]
    assert "owner" not in ctx_a["defaults"]

    # A client cannot choose another scope or organization through the request body.
    assert client.post("/api/context/prefs", headers=_auth(KEY_A),
                       json={"scope": "tenant-global"}).status_code == 400
    spoof = client.get("/api/context", headers={**_auth(KEY_B),
                                                "X-AEGIS-Org": org_a["org_id"]}).json()
    assert spoof["defaults"]["format"] == "docx"


def test_conversation_threads_and_pending_state_are_tenant_scoped(two_orgs):
    _, org_a, org_b = two_orgs
    router = IntentRouter(resolver=None, registry_=None, worker=None)

    key_a = router._scope_key(ID_A, org_a["org_id"], True)
    key_b = router._scope_key(ID_B, org_b["org_id"], True)
    assert key_a != key_b
    assert router._thread_key("shared", key_a) != router._thread_key("shared", key_b)
    assert router._thread_key("shared") == "shared"
    assert router._pending_key("sid", "explain") == "sid:explain"

    thread_a = router._get_thread("shared", owner=ID_A, org_id=org_a["org_id"],
                                  enforce_org=True)
    thread_b = router._get_thread("shared", owner=ID_B, org_id=org_b["org_id"],
                                  enforce_org=True)
    assert thread_a is not thread_b
    assert len(router._threads) == 2

    # Anonymous mode remains a single process-local key, byte-identical to before P0-D.
    anon_a = router._get_thread("anon-shared")
    anon_b = router._get_thread("anon-shared")
    assert anon_a is anon_b


def test_concurrent_registry_creation_keeps_org_boundaries(registry, two_orgs):
    _, org_a, org_b = two_orgs
    users = [(ID_A, org_a["org_id"]), (ID_B, org_b["org_id"])]

    def create(i):
        owner, org_id = users[i % 2]
        return owner, org_id, registry.create(
            f"http://concurrent-{i}.example", owner=owner, org_id=org_id)[0]

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(create, range(40)))

    assert len(results) == 40
    for owner, org_id, sid in results:
        session = registry.get(sid)
        assert session.owner == owner
        assert session.org_id == org_id
    assert {s.org_id for s in registry.sessions.values()} == {
        org_a["org_id"], org_b["org_id"]}


def test_concurrent_requests_do_not_switch_org_preferences(client, two_orgs):
    _, org_a, org_b = two_orgs
    assert client.post("/api/context/prefs", headers=_auth(KEY_ADMIN_A),
                       json={"format": "docx", "scope": "org"}).status_code == 200
    assert client.post("/api/context/prefs", headers=_auth(KEY_ADMIN_B),
                       json={"format": "pdf", "scope": "org"}).status_code == 200

    cases = [(KEY_A, "docx"), (KEY_B, "docx"), (KEY_ADMIN_B, "pdf")]

    def read(case):
        key, expected = case
        data = client.get("/api/context", headers=_auth(key)).json()
        return key, expected, data["defaults"]["format"], data["context"]["org_id"]

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(read, cases * 4))

    org_a_id = org_a["org_id"]
    org_b_id = org_b["org_id"]
    for key, expected, actual, org_id in results:
        assert actual == expected, (key, expected, actual)
        assert org_id == (org_b_id if key == KEY_ADMIN_B else org_a_id)


def test_public_metrics_remain_aggregate_only(client):
    r = client.post("/api/metrics/client",
                    json={"session_id": "p0d-victim", "fallback": 1})
    assert r.status_code == 200
    data = client.get("/api/metrics").json()
    assert "fallback_by_session" not in data
    assert "p0d-victim" not in str(data)
