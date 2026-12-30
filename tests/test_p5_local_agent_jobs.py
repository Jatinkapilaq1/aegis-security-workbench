"""Local Agent job transport/history (P5): pull, history scoping, revocation.

Synthetic organizations, agents and sessions only; the runtime tenancy database is never
opened. The server target policy is stubbed deterministically (no live DNS).
"""
import time

import pytest
from fastapi.testclient import TestClient

from config import settings
from aegis.local_agent import AgentStore, JobEnvelope
from aegis.local_agent import runner as runner_mod
from aegis.local_agent.protocol import new_nonce
from aegis.tenancy import store as tenancy_store
from aegis.web import auth as auth_mod
from aegis.web import driver
from aegis.web import server

KEY_ADMIN_A = "p5j-key-admin-a"
KEY_A = "p5j-key-a"
KEY_A2 = "p5j-key-a2"
KEY_ADMIN_B = "p5j-key-admin-b"
ID_ADMIN_A = auth_mod.fingerprint(KEY_ADMIN_A)
ID_A = auth_mod.fingerprint(KEY_A)
ID_A2 = auth_mod.fingerprint(KEY_A2)
ID_ADMIN_B = auth_mod.fingerprint(KEY_ADMIN_B)


def _auth(key):
    return {"Authorization": f"Bearer {key}"}


def _agent_auth(agent_id, credential):
    return {"X-AEGIS-Agent-Id": agent_id, "X-AEGIS-Agent-Key": credential}


def _allow_target(target, *, enforced=None, resolver=None):
    return {
        "allowed": True, "verdict": "allow", "enforced": True, "reason": "",
        "host_normalized": "example.com", "port": 80, "resolved_ips": ["93.184.216.34"],
        "policy_version": "1", "checked_at": "2026-11-17T00:00:00.000Z",
    }


@pytest.fixture
def two_orgs(monkeypatch, tmp_path):
    store = tenancy_store.TenancyStore(db_path=tmp_path / "tenancy.db")
    old_store = getattr(tenancy_store, "_STORE", None)
    tenancy_store._STORE = store
    org_a = store.create_organization("Jobs Org A", status="active")
    org_b = store.create_organization("Jobs Org B", status="active")
    store.create_membership(org_a["org_id"], ID_ADMIN_A, role="admin", status="active")
    store.create_membership(org_a["org_id"], ID_A, role="operator", status="active")
    store.create_membership(org_a["org_id"], ID_A2, role="operator", status="active")
    store.create_membership(org_b["org_id"], ID_ADMIN_B, role="admin", status="active")

    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "API_KEYS", [KEY_ADMIN_A, KEY_A, KEY_A2, KEY_ADMIN_B])
    monkeypatch.setattr(settings, "FEATURE_AGENTS", True)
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
def agent_store(monkeypatch, tmp_path):
    store = AgentStore(db_path=tmp_path / "local_agents.db")
    monkeypatch.setattr(server, "AGENT_STORE", store)
    return store


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(server.target_auth, "validate_target", _allow_target)
    with TestClient(server.app) as c:
        yield c


def _enroll(client, key):
    r = client.post("/api/agents/register", headers=_auth(key),
                    json={"label": "Jobs Agent", "allowed_capabilities": ["net_probe"]})
    assert r.status_code == 200, r.text
    return r.json()


def _session(client, key, target="http://example.com"):
    r = client.post("/api/sessions", headers=_auth(key), json={"target": target})
    assert r.status_code == 200, r.text
    return r.json()["sid"]


def _dispatch(client, key, agent_id, sid):
    r = client.post(f"/api/agents/{agent_id}/jobs", headers=_auth(key),
                    json={"session_id": sid, "capability": "net_probe",
                          "target": "http://example.com"})
    assert r.status_code == 200, r.text
    return r.json()["job"]


def test_agent_job_pull_requires_enrolled_credential(client, two_orgs, registry,
                                                     agent_store):
    enrolled = _enroll(client, KEY_ADMIN_A)
    sid = _session(client, KEY_A)
    job = _dispatch(client, KEY_A, enrolled["agent_id"], sid)

    assert client.get("/api/local-agent/jobs").status_code == 401
    assert client.get("/api/local-agent/jobs", headers=_agent_auth(
        enrolled["agent_id"], "wrong")).status_code == 401
    assert client.get("/api/local-agent/jobs", headers=_agent_auth(
        "agt_unknown", enrolled["credential"])).status_code == 401

    pulled = client.get("/api/local-agent/jobs",
                        headers=_agent_auth(enrolled["agent_id"],
                                            enrolled["credential"]))
    assert pulled.status_code == 200, pulled.text
    body = pulled.json()
    assert body["count"] == 1
    envelope = JobEnvelope.from_dict(body["jobs"][0])
    envelope.verify(enrolled["credential"], expected_agent_id=enrolled["agent_id"],
                    expected_org_id=enrolled["org_id"])
    assert envelope.job_id == job["job_id"]
    # The envelope never carries shell commands or a credential.
    assert "command" not in body["jobs"][0]
    assert enrolled["credential"] not in pulled.text


def test_expired_jobs_are_not_offered(client, two_orgs, registry, agent_store):
    enrolled = _enroll(client, KEY_ADMIN_A)
    sid = _session(client, KEY_A)
    secret = agent_store.get(enrolled["agent_id"], include_secret=True)["secret"]
    now = time.time()
    expired = JobEnvelope(
        job_id="job_expired", agent_id=enrolled["agent_id"],
        org_id=enrolled["org_id"], session_id=sid, owner=ID_A,
        capability="net_probe", target="http://example.com",
        allowed_actions=["net_probe"], issued_at=now - 600,
        expires_at=now - 300, nonce=new_nonce()).sign(secret)
    agent_store.save_job(expired.to_dict())

    body = client.get("/api/local-agent/jobs", headers=_agent_auth(
        enrolled["agent_id"], enrolled["credential"])).json()
    assert body["count"] == 0


def test_agent_job_history_is_org_and_owner_scoped(client, two_orgs, registry,
                                                   agent_store):
    a = _enroll(client, KEY_ADMIN_A)
    b = _enroll(client, KEY_ADMIN_B)
    sid = _session(client, KEY_A)
    job = _dispatch(client, KEY_A, a["agent_id"], sid)

    admin = client.get(f"/api/agents/{a['agent_id']}/jobs", headers=_auth(KEY_ADMIN_A))
    assert admin.status_code == 200, admin.text
    assert [j["job_id"] for j in admin.json()["jobs"]] == [job["job_id"]]
    assert admin.json()["jobs"][0]["session_id"] == sid

    owner = client.get(f"/api/agents/{a['agent_id']}/jobs", headers=_auth(KEY_A))
    assert owner.status_code == 200
    assert [j["job_id"] for j in owner.json()["jobs"]] == [job["job_id"]]

    # A different operator in the same organization sees no job they did not dispatch.
    other = client.get(f"/api/agents/{a['agent_id']}/jobs", headers=_auth(KEY_A2))
    assert other.status_code == 200
    assert other.json()["jobs"] == []

    # Cross-organization agent ids reveal no existence.
    cross = client.get(f"/api/agents/{a['agent_id']}/jobs", headers=_auth(KEY_ADMIN_B))
    assert cross.status_code == 404
    assert client.get(f"/api/agents/{b['agent_id']}/jobs",
                      headers=_auth(KEY_ADMIN_A)).status_code == 404


def test_revocation_blocks_job_pull(client, two_orgs, registry, agent_store):
    enrolled = _enroll(client, KEY_ADMIN_A)
    sid = _session(client, KEY_A)
    _dispatch(client, KEY_A, enrolled["agent_id"], sid)
    assert client.post(f"/api/agents/{enrolled['agent_id']}/revoke",
                       headers=_auth(KEY_ADMIN_A)).status_code == 200
    assert client.get("/api/local-agent/jobs", headers=_agent_auth(
        enrolled["agent_id"], enrolled["credential"])).status_code == 401


def test_secret_storage_status_is_reported_without_secret_material(
        client, two_orgs, agent_store):
    _enroll(client, KEY_ADMIN_A)
    listed = client.get("/api/agents", headers=_auth(KEY_ADMIN_A)).json()
    status = listed["secret_storage"]
    assert "backend" in status and "protected" in status
    assert status["agents_total"] == 1
    assert "credential" not in listed["agents"][0]
    assert "secret" not in listed["agents"][0]


def test_runner_polls_and_submits_without_leaking_the_credential(monkeypatch):
    posted = {}

    monkeypatch.setattr(runner_mod, "_get", lambda url, headers: {
        "agent_id": "agt_test", "count": 1, "jobs": [{
            "job_id": "job_1", "agent_id": "agt_test", "org_id": "org-a",
            "session_id": "sid", "owner": "op", "capability": "net_probe",
            "target": "http://example.com", "allowed_actions": ["net_probe"],
            "issued_at": time.time(), "expires_at": time.time() + 60,
            "nonce": "n1", "schema": "aegis.local_agent.v1", "signature": "sig",
        }]})

    def fake_post(url, headers, payload):
        posted["url"] = url
        posted["payload"] = payload
        posted["headers"] = headers
        return {"ok": True, "job_id": payload["job_id"], "status": payload["status"]}

    monkeypatch.setattr(runner_mod, "_post", fake_post)

    class FakeWorker:
        org_id = "org-a"

        def run(self, job):
            return {"job_id": job["job_id"], "status": "completed",
                    "signature": "signed"}

    summary = runner_mod.poll_once("http://server", "agt_test", "top-secret",
                                   worker=FakeWorker())
    assert summary["pulled"] == 1
    assert summary["results"][0]["status"] == "completed"
    assert posted["url"].endswith("/api/local-agent/results")
    assert posted["payload"]["job_id"] == "job_1"
    assert "top-secret" not in str(summary)
