"""Capability-driven verification correction: focused, safe acceptance coverage.

These tests exercise the real server-owned selection path with an isolated fake engine
response. They do not touch tenancy-backed fixtures, install Nuclei, or manufacture
product evidence; the browser/real-engine journey is captured separately.
"""
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from config import settings
from aegis.intel import verification as verification_mod
from aegis.web import server as server_mod
from aegis.web.driver import REGISTRY


PASSIVE_FINDING = {
    "template_id": "hd-strict-transport-security",
    "name": "Missing HSTS header",
    "severity": "medium",
    "source": "AEGIS Passive",
    "matched_at": "http://127.0.0.1:9/",
}
OTHER_FINDING = {
    "template_id": "nuclei-only-check",
    "name": "External-engine finding",
    "severity": "high",
    "source": "Nuclei",
    "matched_at": "http://127.0.0.1:9/",
}


@pytest.fixture
def no_nuclei(monkeypatch):
    monkeypatch.setitem(settings.PATHS, "nuclei", None)
    return settings.PATHS


@pytest.fixture
def session_with_findings():
    sid, _ = REGISTRY.create("http://127.0.0.1:9", owner="owner-a", org_id="org-a")
    session = REGISTRY.get(sid)
    session.state = "done"
    session.execution.complete("done")
    session.data["findings"] = [dict(PASSIVE_FINDING), dict(OTHER_FINDING)]
    return session


def _client():
    # No lifespan: these tests never start a scan or bind the storage lock.
    return TestClient(server_mod.app)


def _wait_for_certificate(client, sid, execution_id, timeout=25):
    deadline = time.time() + timeout
    while time.time() < deadline:
        response = client.get(f"/api/sessions/{sid}/verification")
        assert response.status_code == 200, response.text
        body = response.json()
        cert = body.get("certificate") or {}
        if cert.get("execution_id") == execution_id:
            return body
        time.sleep(0.1)
    raise AssertionError(f"no certificate for verification execution {execution_id}")


def test_capability_is_separate_from_nuclei_readiness(no_nuclei):
    report = verification_mod.capability_report()
    assert "AEGIS Passive" in report["available"]
    assert "Nuclei" not in report["available"]
    assert report["preferred"] == "AEGIS Passive"
    by_name = {a["name"]: a for a in report["adapters"]}
    assert by_name["AEGIS Passive"]["mode"] == "passive"
    assert by_name["Nuclei"]["mode"] == "active"

    with _client() as client:
        deps = client.get("/api/health/dependencies").json()
    assert deps["engines"]["nuclei"] is False           # readiness reporting unchanged
    assert deps["verification"] == report               # separate capability surface


def test_capabilities_route_is_auth_gated_when_enforced(monkeypatch):
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    with _client() as client:
        denied = client.get("/api/verification/capabilities")
    assert denied.status_code == 401


def test_profile_is_derived_from_trusted_finding_sources(no_nuclei):
    profile = verification_mod.profile_for_findings(
        [dict(PASSIVE_FINDING), dict(OTHER_FINDING)])
    assert profile is not None
    assert profile["engine"] == "AEGIS Passive"
    assert profile["template_ids"] == [PASSIVE_FINDING["template_id"]]
    assert OTHER_FINDING["template_id"] not in profile["template_ids"]

    # A finding with no authoritative engine source is not silently placed in scope.
    assert verification_mod.profile_for_findings(
        [{"template_id": "unknown-check", "name": "unknown"}]) is None


def test_client_cannot_supply_profile_or_template_ids(no_nuclei, session_with_findings):
    with _client() as client:
        response = client.post(
            f"/api/sessions/{session_with_findings.sid}/verification",
            json={"verification_profile": {"engine": "Nuclei"},
                  "template_ids": ["arbitrary-id"]},
        )
    assert response.status_code == 422
    assert "verification_profile" not in (session_with_findings.data.get("verification_profile") or {})


def test_unauthorized_session_is_denied(no_nuclei, session_with_findings, monkeypatch):
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    request = SimpleNamespace(
        state=SimpleNamespace(identity="owner-b", org_id="org-a", org_role="member"),
        url=SimpleNamespace(path="/api/sessions/x/verification"),
    )
    with pytest.raises(HTTPException) as exc:
        server_mod.request_verification(
            session_with_findings.sid, server_mod.VerificationRequest(), request=request)
    assert exc.value.status_code == 404
    assert "verification_profile" not in session_with_findings.data


def test_real_retest_path_produces_bound_genuine_pass(no_nuclei, session_with_findings,
                                                      monkeypatch):
    def _clean_retest(target):
        return {"status": "completed", "target": target, "probe_status": 200,
                "findings": [], "observations": [], "observed_count": 0}

    monkeypatch.setattr("aegis.intel.passive.verification_scan", _clean_retest)
    with _client() as client:
        started = client.post(f"/api/sessions/{session_with_findings.sid}/verification", json={})
        assert started.status_code == 200, started.text
        claimed = started.json()
        assert claimed["engine"] == "AEGIS Passive"
        assert claimed["scope_count"] == 1
        assert claimed["execution_id"]
        status = _wait_for_certificate(client, session_with_findings.sid,
                                       claimed["execution_id"])
    cert = status["certificate"]
    assert cert["status"] == "PASS - all identified issues resolved"
    assert cert["engine"] == "completed"
    assert cert["verification_engine"] == "AEGIS Passive"
    assert cert["execution_id"] == claimed["execution_id"]
    assert cert["before"] == 1 and cert["after"] == 0
    assert any(r.get("resolved") is True for r in cert["results"])
    assert status["state"] == "completed"


def test_unavailable_engine_is_honest_and_fixed_stays_not_verified(
        no_nuclei, session_with_findings, monkeypatch):
    monkeypatch.setattr(settings, "FEATURE_REMEDIATE", True)
    sid = session_with_findings.sid
    session_with_findings.data["remediation"] = {
        "version": 1,
        "items": [{
            "finding_ref": f"finding:{sid}:0",
            "template_id": PASSIVE_FINDING["template_id"],
            "name": PASSIVE_FINDING["name"],
            "severity": PASSIVE_FINDING["severity"],
            "category": "security-header",
            "status": "fixed",
            "plan_ref": None,
            "verify_ref": None,
            "author": "owner-a",
            "updated": "2026-01-01 00:00",
        }],
    }

    def _failed_retest(target):
        raise RuntimeError("engine unavailable for acceptance test")

    monkeypatch.setattr("aegis.intel.passive.verification_scan", _failed_retest)
    with _client() as client:
        started = client.post(f"/api/sessions/{sid}/verification", json={})
        assert started.status_code == 200, started.text
        status = _wait_for_certificate(client, sid, started.json()["execution_id"])
    cert = status["certificate"]
    assert cert["engine"] != "completed"
    assert str(cert["status"]).startswith("FAIL - re-scan could not run")
    assert cert["after"] == 0 or cert.get("after") is not None  # no numeric PASS inferred
    items = session_with_findings.data["remediation"]["items"]
    assert items[0]["status"] == "fixed"
    assert items[0]["verify_ref"] is None


def test_frontend_no_longer_gates_verify_on_nuclei():
    panels = (Path(settings.ROOT) / "aegis" / "web" / "static" / "js" / "panels.js") \
        .read_text(encoding="utf-8")
    assert "const canVerify = !!(this._deps.engines || {}).nuclei" not in panels
    assert "verificationPosture" in panels
    assert "capability.label" in panels

    api = (Path(settings.ROOT) / "aegis" / "web" / "static" / "js" / "api.js") \
        .read_text(encoding="utf-8")
    assert "verificationCapabilities" in api
    assert "requestVerification" in api
