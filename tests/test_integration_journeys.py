"""PART VI §16: the six integrated product journeys.

Each test drives the real backend surfaces end to end (HTTP API + handler pipeline +
evidence/report/audit stores). Only the external edges are stubbed deterministically:

- DNS/target authorization is replaced with a fixed allow decision (no live network).
- The verification engine is replaced with a synthetic re-scan (no external binary).
- The LLM is never called; evidence-only explanations are deterministic.

All organizations, identities, agents, sessions, artifacts and reports are synthetic.
The tenancy/agent stores are temporary SQLite files; the runtime ``data/tenancy.db`` is
never opened and the real product stores are never written.
"""
import json
import time

import pytest
from fastapi.testclient import TestClient

from config import settings
from aegis import execution
from aegis import secrets as secrets_store
from aegis.artifacts import REGISTRY as artifact_registry
from aegis.commands import resolve_bound_evidence_request
from aegis.commands.handlers import (Services, handle_explain, handle_fix,
                                     handle_verify)
from aegis.context import Context
from aegis.conversation import TurnWorker
from aegis.intel import enrichment
from aegis.intel import evidence as evidence_mod
from aegis.intel import scanner as scanner_mod
from aegis.local_agent import AgentStore
from aegis.local_agent.protocol import ResultEnvelope, new_nonce
from aegis.observability import audit as audit_mod
from aegis.reasoning import risk as risk_mod
from aegis.tenancy import store as tenancy_store
from aegis.web import auth as auth_mod
from aegis.web import driver
from aegis.web import server

KEY_ADMIN_A = "journey-key-admin-a"
KEY_OP_A = "journey-key-op-a"
KEY_VIEWER_A = "journey-key-viewer-a"
KEY_ADMIN_B = "journey-key-admin-b"
KEY_OP_B = "journey-key-op-b"

ID_ADMIN_A = auth_mod.fingerprint(KEY_ADMIN_A)
ID_OP_A = auth_mod.fingerprint(KEY_OP_A)
ID_VIEWER_A = auth_mod.fingerprint(KEY_VIEWER_A)
ID_ADMIN_B = auth_mod.fingerprint(KEY_ADMIN_B)
ID_OP_B = auth_mod.fingerprint(KEY_OP_B)

ROLES = {
    ID_ADMIN_A: "admin",
    ID_OP_A: "operator",
    ID_VIEWER_A: "viewer",
    ID_ADMIN_B: "admin",
    ID_OP_B: "operator",
}


def _auth(key):
    return {"Authorization": f"Bearer {key}"}


def _agent_auth(agent_id, credential):
    return {"X-AEGIS-Agent-Id": agent_id, "X-AEGIS-Agent-Key": credential}


def _allow_target(target, *, enforced=None, resolver=None):
    """Deterministic target decision (no live DNS, no real authorization service)."""
    return {
        "allowed": True, "verdict": "allow", "enforced": True, "reason": "",
        "host_normalized": "example.com", "port": 80, "resolved_ips": ["93.184.216.34"],
        "policy_version": "1", "checked_at": "2026-11-17T00:00:00.000Z",
    }


@pytest.fixture
def world(monkeypatch, tmp_path):
    """Two isolated organizations with RBAC roles and full pillar features enabled."""
    store = tenancy_store.TenancyStore(db_path=tmp_path / "tenancy.db")
    old_store = getattr(tenancy_store, "_STORE", None)
    tenancy_store._STORE = store
    org_a = store.create_organization("Journey Org A", status="active")
    org_b = store.create_organization("Journey Org B", status="active")
    store.create_membership(org_a["org_id"], ID_ADMIN_A, role="admin", status="active")
    store.create_membership(org_a["org_id"], ID_OP_A, role="operator", status="active")
    store.create_membership(org_a["org_id"], ID_VIEWER_A, role="member", status="active")
    store.create_membership(org_b["org_id"], ID_ADMIN_B, role="admin", status="active")
    store.create_membership(org_b["org_id"], ID_OP_B, role="operator", status="active")

    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "RBAC_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "TARGET_ENFORCEMENT", False)
    monkeypatch.setattr(settings, "ALLOWED_TARGETS", [])
    monkeypatch.setattr(settings, "ALLOWED_PORTS", (80, 443))
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", False)
    monkeypatch.setattr(settings, "EXECUTION_ISOLATION_ENFORCEMENT", False)
    monkeypatch.setattr(settings, "FEATURE_AGENTS", True)
    monkeypatch.setattr(settings, "FEATURE_REMEDIATE", True)
    monkeypatch.setattr(settings, "FEATURE_INVESTIGATE", True)
    monkeypatch.setattr(settings, "FEATURE_SSE", True)
    monkeypatch.setattr(settings, "API_KEYS",
                        [KEY_ADMIN_A, KEY_OP_A, KEY_VIEWER_A, KEY_ADMIN_B, KEY_OP_B])
    monkeypatch.setattr(secrets_store, "_configured", True)
    monkeypatch.setattr(secrets_store, "_current", secrets_store.Snapshot(
        api_keys=(KEY_ADMIN_A, KEY_OP_A, KEY_VIEWER_A, KEY_ADMIN_B, KEY_OP_B),
        roles=dict(ROLES),
    ))
    audit_mod.reset_cache()
    try:
        yield {"store": store, "org_a": org_a, "org_b": org_b}
    finally:
        tenancy_store._STORE = old_store


@pytest.fixture
def registry(world, monkeypatch):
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
def agent_store(world, monkeypatch, tmp_path):
    store = AgentStore(db_path=tmp_path / "local_agents.db")
    monkeypatch.setattr(server, "AGENT_STORE", store)
    return store


@pytest.fixture
def client(world, monkeypatch):
    monkeypatch.setattr(server.target_auth, "validate_target", _allow_target)
    with TestClient(server.app) as c:
        yield c


@pytest.fixture
def services(registry):
    # Use the product artifact registry so artifacts are visible through the API; its
    # root is the pytest-isolated temp store.
    return Services(registry=registry, artifacts=artifact_registry,
                    worker=TurnWorker())


# ---------------------------------------------------------------------------
# Shared synthetic data / helpers
# ---------------------------------------------------------------------------

def _findings(cve="CVE-2026-1111"):
    return [
        {"template_id": "tid-sqli", "name": "SQL Injection", "severity": "high",
         "matched_at": "/login?id=1", "source": "Nuclei",
         "info": f"nginx error-based injection confirmed {cve}",
         "evidence": f"verbatim response body showing SQL error ({cve})"},
        {"template_id": "tid-xss", "name": "Reflected XSS", "severity": "medium",
         "matched_at": "/search?q=1", "source": "Nuclei",
         "info": "reflected payload returned unescaped",
         "evidence": "verbatim response body containing the reflected payload"},
    ]


def _feed_context():
    return {
        "products": [{"product": "nginx", "version": "1.2"}],
        "kev": {
            "source": "CISA-KEV", "fresh": True, "stale": False,
            "fetched_at_utc": "2026-11-17T00:00:00+00:00",
            "items": [{"id": "CVE-2026-1111", "vendor": "Acme", "product": "nginx",
                       "name": "Known exploited nginx flaw"}],
        },
        "nvd": {
            "nvd_nginx_1.2": {
                "source": "NVD", "fresh": True, "stale": False,
                "fetched_at_utc": "2026-11-17T00:00:00+00:00",
                "items": [{"id": "CVE-2026-1111",
                           "description": "nginx request smuggling"}],
            },
        },
    }


def _session(client, key, target):
    r = client.post("/api/sessions", headers=_auth(key), json={"target": target})
    assert r.status_code == 200, r.text
    return r.json()["sid"]


def _ctx(session, author="aegis"):
    return Context(session=session, session_id=session.sid, author=author,
                   asset=session.target,
                   owner=auth_mod.effective_owner(session),
                   org_id=auth_mod.effective_org(session))


def _complete(session):
    session.state = "done"
    session.execution.state = execution.DONE


def _verify_engine(tmp_path, monkeypatch, remaining=()):
    monkeypatch.setitem(settings.PATHS, "nuclei", str(tmp_path / "nuclei.exe"))
    (tmp_path / "nuclei.exe").touch()
    monkeypatch.setattr(scanner_mod, "run_nuclei",
                        lambda target, timeout=300: list(remaining))


def _enroll(client, key, capabilities=("net_probe",)):
    r = client.post("/api/agents/register", headers=_auth(key),
                    json={"label": "Journey Agent",
                          "allowed_capabilities": list(capabilities)})
    assert r.status_code == 200, r.text
    return r.json()


def _dispatch(client, key, agent_id, sid, target="http://example.com"):
    return client.post(f"/api/agents/{agent_id}/jobs", headers=_auth(key),
                       json={"session_id": sid, "capability": "net_probe",
                             "target": target})


def _result(job, secret, *, observations=None, nonce=None):
    return ResultEnvelope(
        job_id=job["job_id"], agent_id=job["agent_id"], org_id=job["org_id"],
        session_id=job["session_id"], capability=job["capability"], status="completed",
        observations=observations if observations is not None else [{
            "kind": "tcp_connect", "value": "connected",
            "observed_at": "2026-11-17T00:00:00.000Z",
        }],
        completed_at=time.time(), nonce=nonce or new_nonce(),
    ).sign(secret).to_dict()


# ---------------------------------------------------------------------------
# Journey A - Assessment to verified evidence
# ---------------------------------------------------------------------------

def test_journey_a_assessment_to_verified_evidence(world, client, registry, services,
                                                   tmp_path, monkeypatch):
    _verify_engine(tmp_path, monkeypatch)

    sid = _session(client, KEY_OP_A, "http://journey-a.test")
    session = registry.get(sid)
    assert session is not None
    assert session.org_id == world["org_a"]["org_id"]
    assert session.owner == ID_OP_A

    session.emit_data("findings", _findings())
    records = session.data["evidence"]["evidence"]
    assert len(records) == 2
    # Real execution has not run yet: every record starts unverified and intact.
    assert all(r["verification_state"] == "unverified" for r in records)
    assert all(evidence_mod.verify_record(r) for r in records)

    handle_fix({}, _ctx(session, author=ID_OP_A), services)
    handle_fix({}, _ctx(session, author=ID_OP_A), services)
    assert all(it["status"] == "fixed"
               for it in session.data["remediation"]["items"])
    handle_verify({}, _ctx(session, author=ID_OP_A), services)

    records = session.data["evidence"]["evidence"]
    assert records and all(r["verification_state"] == "verified" for r in records)
    for rec in records:
        assert rec["verification"]["actor"] == ID_OP_A
        assert rec["custody"][-1]["event"] == "verification"
        assert evidence_mod.verify_record(rec) is True

    _complete(session)
    report = client.post(f"/api/sessions/{sid}/report?fmt=pdf",
                         headers=_auth(KEY_OP_A))
    assert report.status_code == 200, report.text
    body = report.json()
    assert body["evidence_refs"] == [r["id"] for r in records]
    assert body["case_refs"] == [f"case:{sid}:finding:{i}" for i in range(2)]
    assert body["artifact"]["id"] == session.data["report"]["artifact"]
    manifest = artifact_registry.manifest(body["artifact"]["id"])
    assert f"evidence:{records[0]['id']}" in manifest["references"]

    # Sentinel explanation is grounded only in stored machine evidence.
    explain = handle_explain({"evidence_only": True},
                             _ctx(session, author=ID_OP_A), services)
    assert explain["type"] == "conversation"
    assert explain["handler_text"]
    assert any(g["ref"].startswith("evid:") for g in explain["grounding"])

    events = [e["event"] for e in audit_mod.entries() if e.get("subject") in (sid, None)]
    assert "session.created" in events
    assert "report.generated" in events
    assert audit_mod.verify_chain() is True


# ---------------------------------------------------------------------------
# Journey B - Intelligence to assessment
# ---------------------------------------------------------------------------

def test_journey_b_intelligence_to_assessment(world, client, registry):
    feed = _feed_context()
    findings = _findings()

    indicators = enrichment.resolve_indicators(feed)
    assert [i["indicator"] for i in indicators] == ["CVE-2026-1111"]
    indicator = indicators[0]
    assert set(indicator["sources"]) == {"CISA-KEV", "NVD"}
    assert indicator["known_exploited"] is True
    assert indicator["freshness"] == "confirmed-source"
    assert indicator["confidence"] > 0.5
    assert indicator["never_a_finding"] is True

    enriched = enrichment.enrich_findings(findings, feed)
    # The findings list is returned unchanged: intelligence is context, not a finding.
    assert enriched["findings"] == findings
    assert enriched["summary"]["never_a_finding"] is True
    relationships = {(c["finding_ref"], c["relationship"])
                     for c in enriched["correlations"]}
    assert ("finding:0", "cve-in-finding") in relationships
    assert ("finding:0", "product-match") in relationships
    assert all(c["never_a_finding"] is True for c in enriched["correlations"])

    # Authorized assessment: only an authenticated, org-bound session may hold the data.
    sid = _session(client, KEY_OP_A, "http://journey-b.test")
    session = registry.get(sid)
    session.emit_data("findings", findings)
    assert len(session.data["findings"]) == len(findings)
    assert session.data["evidence"]["evidence"]

    interpretation = risk_mod.assess(session.data["findings"])
    assert interpretation["score"] > 0
    assert interpretation["severity_breakdown"]["high"] == 1
    assert interpretation["severity_breakdown"]["medium"] == 1

    _complete(session)
    report = client.post(f"/api/sessions/{sid}/report?fmt=pdf",
                         headers=_auth(KEY_OP_A))
    assert report.status_code == 200, report.text
    body = report.json()
    assert len(body["evidence_refs"]) == 2
    assert body["case_refs"]
    assert audit_mod.verify_chain() is True


# ---------------------------------------------------------------------------
# Journey C - Local Agent
# ---------------------------------------------------------------------------

def test_journey_c_local_agent(world, client, registry, agent_store):
    sid = _session(client, KEY_OP_A, "http://journey-c.test")
    session = registry.get(sid)
    enrolled = _enroll(client, KEY_ADMIN_A)

    # Organization ownership: another organization can neither use nor inspect it.
    assert _dispatch(client, KEY_OP_B, enrolled["agent_id"], sid).status_code == 404
    assert client.get(f"/api/sessions/{sid}/agent-jobs",
                      headers=_auth(KEY_ADMIN_B)).status_code == 404

    job = _dispatch(client, KEY_OP_A, enrolled["agent_id"], sid).json()["job"]

    # Identity verification: a bad credential is denied before any state change.
    forged = _result(job, enrolled["credential"])
    forged["signature"] = "00" * 32
    denied = client.post("/api/local-agent/results",
                         headers=_agent_auth(enrolled["agent_id"],
                                             enrolled["credential"]),
                         json=forged)
    assert denied.status_code == 403
    assert client.post("/api/local-agent/results",
                       headers=_agent_auth(enrolled["agent_id"], "wrong-credential"),
                       json=forged).status_code == 401

    # Policy validation: an agent may not assert finding/severity/verification claims.
    claimed = _result(job, enrolled["credential"], observations=[{
        "kind": "tcp_connect", "value": "connected",
        "observed_at": "2026-11-17T00:00:00.000Z", "severity": "critical"}])
    assert client.post("/api/local-agent/results",
                       headers=_agent_auth(enrolled["agent_id"],
                                           enrolled["credential"]),
                       json=claimed).status_code == 400

    accepted = _result(job, enrolled["credential"])
    ok = client.post("/api/local-agent/results",
                     headers=_agent_auth(enrolled["agent_id"],
                                         enrolled["credential"]),
                     json=accepted)
    assert ok.status_code == 200, ok.text
    # Replay of the same signed result is rejected.
    replay = client.post("/api/local-agent/results",
                         headers=_agent_auth(enrolled["agent_id"],
                                             enrolled["credential"]),
                         json=accepted)
    assert replay.status_code == 409

    # Backend-owned evidence: the observation is external, attributed and unverified.
    records = [r for r in session.data["evidence"]["evidence"] if r.get("external")]
    assert len(records) == 1
    rec = records[0]
    assert rec["finding_ref"] is None
    assert rec["verification_state"] == "unverified"
    assert rec["actor"] == ID_OP_A
    assert rec["org_id"] == world["org_a"]["org_id"]
    assert rec["source"] == f"local_agent:{enrolled['agent_id']}"
    assert evidence_mod.verify_record(rec) is True

    # Workspace visibility through the owning session only.
    evidence_view = client.get(f"/api/sessions/{sid}/evidence", headers=_auth(KEY_OP_A))
    assert evidence_view.status_code == 200
    assert any(r["id"] == rec["id"]
               for r in evidence_view.json()["evidence"])
    jobs = client.get(f"/api/sessions/{sid}/agent-jobs", headers=_auth(KEY_OP_A))
    assert jobs.status_code == 200
    assert jobs.json()["jobs"][0]["status"] == "completed"

    accepted_events = [e for e in audit_mod.entries()
                       if e["event"] == "agent.result.accepted"]
    assert accepted_events and accepted_events[-1]["fields"]["evidence_records"] == 1
    assert accepted_events[-1]["org_id"] == world["org_a"]["org_id"]
    assert audit_mod.verify_chain() is True


# ---------------------------------------------------------------------------
# Journey D - AI-assisted operations
# ---------------------------------------------------------------------------

def test_journey_d_ai_assisted_operations(world, client, registry, services,
                                          tmp_path, monkeypatch):
    _verify_engine(tmp_path, monkeypatch)

    # Organization/RBAC check: a viewer may not create an assessment.
    denied = client.post("/api/sessions", headers=_auth(KEY_VIEWER_A),
                         json={"target": "http://journey-d.test"})
    assert denied.status_code == 403

    sid = _session(client, KEY_OP_A, "http://journey-d.test")
    session = registry.get(sid)
    session.emit_data("findings", _findings())

    # Deterministic reasoning gate: an evidence question resolves to the evidence-only
    # explanation path (no LLM, no execution authority).
    resolved = resolve_bound_evidence_request("show me the evidence")
    assert resolved == ("explain", {"evidence_only": True})

    # Approved action -> real execution (stubbed engine) -> actual result.
    handle_fix({}, _ctx(session, author=ID_OP_A), services)
    handle_fix({}, _ctx(session, author=ID_OP_A), services)
    handle_verify({}, _ctx(session, author=ID_OP_A), services)
    assert all(r["verification_state"] == "verified"
               for r in session.data["evidence"]["evidence"])

    # Evidence-backed explanation references the stored records.
    intent, slots = resolved
    assert intent == "explain"
    explain = handle_explain(slots, _ctx(session, author=ID_OP_A), services)
    assert any(g["ref"].startswith("evid:") for g in explain["grounding"])
    assert "machine-evidence record" in explain["handler_text"]

    _complete(session)
    report = client.post(f"/api/sessions/{sid}/report?fmt=pdf",
                         headers=_auth(KEY_OP_A))
    assert report.status_code == 200, report.text

    events = [e["event"] for e in audit_mod.entries()]
    assert "session.created" in events
    assert "report.generated" in events
    assert audit_mod.verify_chain() is True


# ---------------------------------------------------------------------------
# Journey E - Organization isolation
# ---------------------------------------------------------------------------

def test_journey_e_organization_isolation(world, client, registry, services,
                                          agent_store):
    sid_a = _session(client, KEY_OP_A, "http://journey-ea.test")
    sid_b = _session(client, KEY_OP_B, "http://journey-eb.test")
    sa, sb = registry.get(sid_a), registry.get(sid_b)
    assert sa.org_id == world["org_a"]["org_id"]
    assert sb.org_id == world["org_b"]["org_id"]

    sa.emit_data("findings", _findings())
    sb.emit_data("findings", _findings())
    handle_fix({}, _ctx(sa, author=ID_OP_A), services)
    handle_fix({}, _ctx(sb, author=ID_OP_B), services)

    # --- sessions / evidence / events -------------------------------------
    assert client.get(f"/api/sessions/{sid_a}/evidence",
                      headers=_auth(KEY_OP_B)).status_code == 404
    assert client.get(f"/api/sessions/{sid_a}/events",
                      headers=_auth(KEY_OP_B)).status_code == 404
    assert client.get(f"/api/sessions/{sid_a}/events/stream",
                      headers=_auth(KEY_OP_B)).status_code == 404
    assert client.get(f"/api/sessions/{sid_a}/evidence",
                      headers=_auth(KEY_OP_A)).status_code == 200

    # --- artifacts ---------------------------------------------------------
    artifact_a = artifact_registry.manifests(sids=[sid_a])[0]["id"]
    assert client.get(f"/api/artifacts/{artifact_a}",
                      headers=_auth(KEY_OP_B)).status_code == 404
    assert client.get(f"/api/artifacts?sid={sid_a}",
                      headers=_auth(KEY_OP_B)).status_code == 404
    listed_b = client.get("/api/artifacts", headers=_auth(KEY_OP_B)).json()
    assert artifact_a not in {m["id"] for m in listed_b}

    # --- agent identity and tasks -----------------------------------------
    agent_a = _enroll(client, KEY_ADMIN_A)
    agent_b = _enroll(client, KEY_ADMIN_B)
    listed_agents = client.get("/api/agents", headers=_auth(KEY_ADMIN_B)).json()["agents"]
    assert {a["agent_id"] for a in listed_agents} == {agent_b["agent_id"]}
    assert _dispatch(client, KEY_OP_B, agent_a["agent_id"], sid_b).status_code == 404
    assert _dispatch(client, KEY_OP_B, agent_b["agent_id"], sid_a).status_code == 404
    job = _dispatch(client, KEY_OP_A, agent_a["agent_id"], sid_a).json()["job"]
    accepted = _result(job, agent_a["credential"])
    assert client.post("/api/local-agent/results",
                       headers=_agent_auth(agent_a["agent_id"],
                                           agent_a["credential"]),
                       json=accepted).status_code == 200
    assert any(r.get("external") for r in sa.data["evidence"]["evidence"])
    assert not any(r.get("external") for r in sb.data["evidence"]["evidence"])

    # --- preferences / caches ---------------------------------------------
    assert client.post("/api/context/prefs", headers=_auth(KEY_OP_A),
                       json={"format": "docx"}).status_code == 200
    assert client.get("/api/context",
                      headers=_auth(KEY_OP_A)).json()["defaults"]["format"] == "docx"
    assert client.get("/api/context",
                      headers=_auth(KEY_OP_B)).json()["defaults"]["format"] == "pdf"
    assert client.post("/api/context/prefs", headers=_auth(KEY_ADMIN_A),
                       json={"depth": "deep", "scope": "org"}).status_code == 200
    assert client.get("/api/context",
                      headers=_auth(KEY_OP_A)).json()["defaults"]["depth"] == "deep"
    assert client.get("/api/context",
                      headers=_auth(KEY_OP_B)).json()["defaults"]["depth"] == "normal"
    # A non-admin cannot write organization defaults.
    assert client.post("/api/context/prefs", headers=_auth(KEY_OP_A),
                       json={"depth": "shallow", "scope": "org"}).status_code == 403

    # --- reports -----------------------------------------------------------
    _complete(sa)
    _complete(sb)
    body_a = client.post(f"/api/sessions/{sid_a}/report?fmt=pdf",
                         headers=_auth(KEY_OP_A)).json()
    body_b = client.post(f"/api/sessions/{sid_b}/report?fmt=pdf",
                         headers=_auth(KEY_OP_B)).json()
    names_a = {r["name"] for r in client.get("/api/reports",
                                             headers=_auth(KEY_OP_A)).json()}
    assert body_a["name"] in names_a
    assert body_b["name"] not in names_a
    assert client.get(f"/api/reports/{body_a['name']}",
                      headers=_auth(KEY_OP_B)).status_code == 404
    assert client.get(f"/api/reports/{body_a['name']}",
                      headers=_auth(KEY_OP_A)).status_code == 200

    # --- metrics stay aggregate-only --------------------------------------
    metrics = client.get("/api/metrics")
    assert metrics.status_code == 200
    assert sid_a not in json.dumps(metrics.json())
    assert sid_b not in json.dumps(metrics.json())
    assert client.post("/api/metrics/client",
                       json={"session_id": sid_a, "fallback": 1}).status_code == 200
    assert sid_a not in json.dumps(client.get("/api/metrics").json())

    assert audit_mod.verify_chain() is True


# ---------------------------------------------------------------------------
# Journey F - Persistence and recovery
# ---------------------------------------------------------------------------

def test_journey_f_persistence_and_recovery(world, client, registry, services,
                                            tmp_path, monkeypatch):
    _verify_engine(tmp_path, monkeypatch)

    sid = _session(client, KEY_OP_A, "http://journey-f.test")
    session = registry.get(sid)
    session.emit_data("findings", _findings())
    handle_fix({}, _ctx(session, author=ID_OP_A), services)
    handle_fix({}, _ctx(session, author=ID_OP_A), services)
    handle_verify({}, _ctx(session, author=ID_OP_A), services)
    _complete(session)

    report = client.post(f"/api/sessions/{sid}/report?fmt=pdf",
                         headers=_auth(KEY_OP_A))
    assert report.status_code == 200, report.text
    report_name = report.json()["name"]
    record_ids = [r["id"] for r in session.data["evidence"]["evidence"]]

    assert registry.persist(sid) is True

    # In-process restart: a brand-new Registry reloads everything from the store.
    fresh = driver.Registry()
    monkeypatch.setattr(server, "REGISTRY", fresh)
    monkeypatch.setattr(server._resolver, "_registry", fresh)
    monkeypatch.setattr(server._worker, "_registry", fresh)
    monkeypatch.setattr(server._router, "registry", fresh)
    monkeypatch.setattr(server._router.services, "registry", fresh)

    reloaded = fresh.get(sid)
    assert reloaded is not None
    assert reloaded.org_id == world["org_a"]["org_id"]
    assert reloaded.owner == ID_OP_A
    assert [r["id"] for r in reloaded.data["evidence"]["evidence"]] == record_ids
    assert all(evidence_mod.verify_record(r)
               for r in reloaded.data["evidence"]["evidence"])
    assert all(r["verification_state"] == "verified"
               for r in reloaded.data["evidence"]["evidence"])

    # The recovered session is retrievable through the API by its owner...
    evidence_view = client.get(f"/api/sessions/{sid}/evidence", headers=_auth(KEY_OP_A))
    assert evidence_view.status_code == 200
    assert [r["id"] for r in evidence_view.json()["evidence"]] == record_ids
    assert client.get(f"/api/reports/{report_name}",
                      headers=_auth(KEY_OP_A)).status_code == 200

    # ...and every organization/permission boundary still holds after recovery.
    assert client.get(f"/api/sessions/{sid}/evidence",
                      headers=_auth(KEY_OP_B)).status_code == 404
    assert client.get(f"/api/sessions/{sid}/evidence",
                      headers=_auth(KEY_VIEWER_A)).status_code == 404
    assert client.get(f"/api/reports/{report_name}",
                      headers=_auth(KEY_OP_B)).status_code == 404
    assert client.get(f"/api/reports/{report_name}",
                      headers=_auth(KEY_VIEWER_A)).status_code == 404

    assert audit_mod.verify_chain() is True
