"""P5 Local Agent API security and isolation.

Synthetic organizations, agents and sessions only. The tenancy database is a temporary
SQLite file under pytest's tmp_path; the runtime ``data/tenancy.db`` is never opened.
"""
import time

import pytest
from fastapi.testclient import TestClient

from config import settings
from aegis.local_agent import AgentStore
from aegis.local_agent.protocol import ResultEnvelope, new_nonce
from aegis.tenancy import store as tenancy_store
from aegis.intel import evidence as evidence_mod
from aegis.observability import audit as audit_mod
from aegis.web import auth as auth_mod
from aegis.web import driver
from aegis.web import server

KEY_ADMIN_A = "p5-key-admin-a"
KEY_A = "p5-key-a"
KEY_ADMIN_B = "p5-key-admin-b"
ID_ADMIN_A = auth_mod.fingerprint(KEY_ADMIN_A)
ID_A = auth_mod.fingerprint(KEY_A)
ID_ADMIN_B = auth_mod.fingerprint(KEY_ADMIN_B)


def _auth(key):
    return {"Authorization": f"Bearer {key}"}


def _agent_auth(agent_id, credential):
    return {"X-AEGIS-Agent-Id": agent_id, "X-AEGIS-Agent-Key": credential}


def _allow_target(target, *, enforced=None, resolver=None):
    """Deterministic target decision for API-level tests (no live DNS)."""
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
    org_a = store.create_organization("P5 Org A", status="active")
    org_b = store.create_organization("P5 Org B", status="active")
    store.create_membership(org_a["org_id"], ID_ADMIN_A, role="admin", status="active")
    store.create_membership(org_a["org_id"], ID_A, role="operator", status="active")
    store.create_membership(org_b["org_id"], ID_ADMIN_B, role="admin", status="active")

    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "API_KEYS", [KEY_ADMIN_A, KEY_A, KEY_ADMIN_B])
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


def _enroll(client, key, capabilities=("net_probe",)):
    r = client.post("/api/agents/register", headers=_auth(key),
                    json={"label": "Test Agent",
                          "allowed_capabilities": list(capabilities)})
    assert r.status_code == 200, r.text
    return r.json()


def _session(client, key, target="http://example.com"):
    r = client.post("/api/sessions", headers=_auth(key), json={"target": target})
    assert r.status_code == 200, r.text
    return r.json()["sid"]


def _dispatch(client, key, agent_id, sid, target="http://example.com"):
    return client.post(f"/api/agents/{agent_id}/jobs", headers=_auth(key),
                       json={"session_id": sid, "capability": "net_probe",
                             "target": target})


def _result(job, secret, *, observations=None, nonce=None, status="completed"):
    return ResultEnvelope(
        job_id=job["job_id"], agent_id=job["agent_id"], org_id=job["org_id"],
        session_id=job["session_id"], capability=job["capability"], status=status,
        observations=observations if observations is not None else [{
            "kind": "tcp_connect", "value": "connected",
            "observed_at": "2026-11-17T00:00:00.000Z",
        }],
        completed_at=time.time(), nonce=nonce or new_nonce(),
    ).sign(secret).to_dict()


def test_agent_registration_is_org_and_admin_scoped(client, two_orgs, agent_store):
    _, org_a, _ = two_orgs

    # Organization membership alone is not administrative control.
    denied = client.post("/api/agents/register", headers=_auth(KEY_A),
                         json={"label": "Operator Agent", "allowed_capabilities": ["net_probe"]})
    assert denied.status_code == 403

    # Client-supplied org/owner/secret fields are ignored; only the server resolves org.
    enrolled = client.post(
        "/api/agents/register", headers=_auth(KEY_ADMIN_A),
        json={"label": "A Agent", "allowed_capabilities": ["net_probe"],
              "org_id": "spoofed-org", "owner": "spoofed-owner", "secret": "chosen"})
    assert enrolled.status_code == 200
    body = enrolled.json()
    assert body["org_id"] == org_a["org_id"]
    assert body["credential"] != "chosen"
    assert body["credential_once"] is True
    assert "secret" not in body

    # Unsupported capabilities cannot be enrolled.
    bad = client.post("/api/agents/register", headers=_auth(KEY_ADMIN_A),
                      json={"label": "Shell Agent", "allowed_capabilities": ["shell"]})
    assert bad.status_code == 400

    # Listing is organization-scoped and never exposes the credential.
    listed = client.get("/api/agents", headers=_auth(KEY_ADMIN_A))
    assert listed.status_code == 200
    assert [a["agent_id"] for a in listed.json()["agents"]] == [body["agent_id"]]
    assert "secret" not in listed.json()["agents"][0]

    # Cross-organization revoke is a no-oracle 404 and does not revoke the agent.
    cross = client.post(f"/api/agents/{body['agent_id']}/revoke",
                        headers=_auth(KEY_ADMIN_B))
    assert cross.status_code == 404
    assert agent_store.get(body["agent_id"], org_id=org_a["org_id"])["status"] == "active"


def test_list_and_revoke_are_org_scoped(client, two_orgs, agent_store):
    _, org_a, org_b = two_orgs
    a = _enroll(client, KEY_ADMIN_A)
    b = _enroll(client, KEY_ADMIN_B)

    assert {x["agent_id"] for x in client.get(
        "/api/agents", headers=_auth(KEY_ADMIN_A)).json()["agents"]} == {a["agent_id"]}
    assert {x["agent_id"] for x in client.get(
        "/api/agents", headers=_auth(KEY_ADMIN_B)).json()["agents"]} == {b["agent_id"]}

    revoked = client.post(f"/api/agents/{a['agent_id']}/revoke",
                          headers=_auth(KEY_ADMIN_A))
    assert revoked.status_code == 200
    assert agent_store.get(a["agent_id"], org_id=org_a["org_id"])["status"] == "revoked"
    assert agent_store.get(b["agent_id"], org_id=org_b["org_id"])["status"] == "active"


def test_cross_org_agent_cannot_dispatch_or_read_jobs(client, two_orgs, registry,
                                                       agent_store):
    _, _, _ = two_orgs
    a = _enroll(client, KEY_ADMIN_A)
    b = _enroll(client, KEY_ADMIN_B)
    sid_a = _session(client, KEY_A)

    # Operator A cannot use organization B's agent, even with a valid own session.
    assert _dispatch(client, KEY_A, b["agent_id"], sid_a).status_code == 404
    # Organization B's admin cannot dispatch against organization A's session.
    assert _dispatch(client, KEY_ADMIN_B, a["agent_id"], sid_a).status_code == 404
    # Cross-org session job read is a no-oracle 404.
    assert client.get(f"/api/sessions/{sid_a}/agent-jobs",
                      headers=_auth(KEY_ADMIN_B)).status_code == 404

    ok = _dispatch(client, KEY_A, a["agent_id"], sid_a)
    assert ok.status_code == 200
    assert client.get(f"/api/sessions/{sid_a}/agent-jobs",
                      headers=_auth(KEY_A)).json()["jobs"][0]["status"] == "dispatched"
    # A different operator in the same org still cannot read another owner's session.
    assert client.get(f"/api/sessions/{sid_a}/agent-jobs",
                      headers=_auth(KEY_ADMIN_A)).status_code == 404


def test_agent_result_requires_valid_signature_and_rejects_replay(
        client, two_orgs, registry, agent_store):
    _, org_a, _ = two_orgs
    enrolled = _enroll(client, KEY_ADMIN_A)
    sid = _session(client, KEY_A)
    dispatched = _dispatch(client, KEY_A, enrolled["agent_id"], sid)
    assert dispatched.status_code == 200
    job = dispatched.json()["job"]
    assert job["org_id"] == org_a["org_id"]
    assert job["session_id"] == sid
    assert job["signature"]

    # Missing/wrong enrolled credential is denied before parsing.
    assert client.post("/api/local-agent/results", json={}).status_code == 401
    assert client.post("/api/local-agent/results",
                       headers=_agent_auth(enrolled["agent_id"], "wrong"),
                       json=_result(job, enrolled["credential"])).status_code == 401

    # Valid signature is accepted; agent-declared findings/severity are not.
    claimed = _result(job, enrolled["credential"], observations=[{
        "kind": "tcp_connect", "value": "connected", "severity": "critical"}])
    assert client.post("/api/local-agent/results",
                       headers=_agent_auth(enrolled["agent_id"], enrolled["credential"]),
                       json=claimed).status_code == 400

    forged = _result(job, "not-the-secret")
    assert client.post("/api/local-agent/results",
                       headers=_agent_auth(enrolled["agent_id"], enrolled["credential"]),
                       json=forged).status_code == 403

    accepted = _result(job, enrolled["credential"])
    r = client.post("/api/local-agent/results",
                    headers=_agent_auth(enrolled["agent_id"], enrolled["credential"]),
                    json=accepted)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "completed"

    # The same signed result cannot be replayed.
    replay = client.post("/api/local-agent/results",
                         headers=_agent_auth(enrolled["agent_id"], enrolled["credential"]),
                         json=accepted)
    assert replay.status_code == 409

    jobs = client.get(f"/api/sessions/{sid}/agent-jobs",
                      headers=_auth(KEY_A)).json()["jobs"]
    assert jobs[0]["status"] == "completed"
    assert jobs[0]["observations"][0]["kind"] == "tcp_connect"
    assert "severity" not in jobs[0]["observations"][0]


def test_agent_result_creates_backend_owned_external_evidence(
        client, two_orgs, registry, agent_store):
    _, org_a, _ = two_orgs
    enrolled = _enroll(client, KEY_ADMIN_A)
    sid = _session(client, KEY_A)
    job = _dispatch(client, KEY_A, enrolled["agent_id"], sid).json()["job"]
    accepted = _result(job, enrolled["credential"], observations=[{
        "kind": "tcp_connect", "value": "connected",
        "observed_at": "2026-11-17T00:00:00.000Z"}])
    r = client.post("/api/local-agent/results",
                    headers=_agent_auth(enrolled["agent_id"], enrolled["credential"]),
                    json=accepted)
    assert r.status_code == 200, r.text

    session = registry.get(sid)
    records = session.data["evidence"]["evidence"]
    assert len(records) == 1
    rec = records[0]
    # Backend owns every semantic field; the agent supplies only the raw observation.
    assert rec["external"] is True
    assert rec["finding_ref"] is None
    assert rec["verification_state"] == "unverified"
    assert rec["actor"] == ID_A
    assert rec["org_id"] == org_a["org_id"]
    assert rec["source"] == f"local_agent:{enrolled['agent_id']}"
    assert "tcp_connect" in rec["raw"]
    assert evidence_mod.verify_record(rec) is True

    # Re-derivation from findings preserves the external record verbatim.
    idx = evidence_mod.evidence_for_session(session)
    assert [x["id"] for x in idx["evidence"]] == [rec["id"]]
    assert idx["evidence"][0]["external"] is True

    # The acceptance is durable and the ledger chain is intact.
    events = [e for e in audit_mod.entries() if e["event"] == "agent.result.accepted"]
    assert events and events[-1]["fields"]["evidence_records"] == 1
    assert events[-1]["org_id"] == org_a["org_id"]
    assert audit_mod.verify_chain() is True


def test_revocation_blocks_dispatch_and_result_intake(client, two_orgs, registry,
                                                      agent_store):
    _, _, _ = two_orgs
    enrolled = _enroll(client, KEY_ADMIN_A)
    sid = _session(client, KEY_A)
    job = _dispatch(client, KEY_A, enrolled["agent_id"], sid).json()["job"]

    assert client.post(f"/api/agents/{enrolled['agent_id']}/revoke",
                       headers=_auth(KEY_ADMIN_A)).status_code == 200

    assert _dispatch(client, KEY_A, enrolled["agent_id"], sid).status_code == 403
    blocked = client.post(
        "/api/local-agent/results",
        headers=_agent_auth(enrolled["agent_id"], enrolled["credential"]),
        json=_result(job, enrolled["credential"]))
    assert blocked.status_code == 401
