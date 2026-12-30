"""Focused acceptance tests for safe release gaps found in adversarial review.

Each test exercises real product code paths under the permitted development posture.
No tenancy module, protected store, external target, or dependency install is used.
"""
import uuid

import pytest
from fastapi.testclient import TestClient

from config import settings
from aegis import execution, secrets as secrets_store
from aegis.artifacts import REGISTRY as artifact_registry
from aegis.artifacts import content_hash as artifact_content_hash
from aegis.reporting import session_state
from aegis.security import deployment as deployment_mod
from aegis.security import ratelimit as rate_mod
from aegis.security.ratelimit import AbuseDenied, Limiter
from aegis.web import server as server_mod
from aegis.web.driver import REGISTRY


@pytest.fixture(autouse=True)
def _isolate_report_rate():
    was = settings.RL_REPORT_RATE
    settings.RL_REPORT_RATE = "1000/60"
    rate_mod.limiter.reset_for_tests()
    yield
    settings.RL_REPORT_RATE = was
    rate_mod.limiter.reset_for_tests()


def _token(prefix):
    return f"{prefix}{uuid.uuid4().hex[:10].upper()}"


def _ready_session():
    token = _token("GAP")
    sid, _ = REGISTRY.create(f"http://{token}.test", owner="anonymous")
    session = REGISTRY.get(sid)
    session.state = "done"
    session.execution.state = execution.DONE
    session.data.update({
        "findings": [{
            "template_id": f"hd-{token.lower()}",
            "name": f"Finding{token}", "severity": "low",
            "source": "AEGIS Passive", "evidence": "fixture evidence",
        }],
        "attack": {},
        "risk": {"score": 1, "level": "low"},
    })
    return sid, session


def _report_fetch(client, sid, fmt="pdf"):
    response = client.post(f"/api/sessions/{sid}/report?fmt={fmt}")
    assert response.status_code == 200, response.text
    body = response.json()
    return client.get(body["download_url"]), body


def test_report_downloads_and_report_artifacts_require_report_permission(monkeypatch):
    monkeypatch.setattr(settings, "RBAC_ENFORCEMENT", True)
    monkeypatch.setattr(secrets_store, "roles", lambda: {"anonymous": "operator"})
    sid, _ = _ready_session()

    with TestClient(server_mod.app) as client:
        download, body = _report_fetch(client, sid)
        assert download.status_code == 200
        aid = body["artifact"]["id"]

        monkeypatch.setattr(secrets_store, "roles", lambda: {"anonymous": "viewer"})
        denied_download = client.get(body["download_url"])
        denied_artifact = client.get(f"/api/artifacts/{aid}")
        denied_list = client.get("/api/reports")

    assert denied_download.status_code == 403
    assert denied_artifact.status_code == 403
    assert denied_list.status_code == 403


def test_identity_and_session_rate_keys_ignore_source_rotation(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "RL_REPORT_RATE", "1/60")
    monkeypatch.setattr(settings, "RL_TURN_RATE", "1/60")
    limiter = Limiter()

    assert limiter.check_rate("report", "fp", "source-a", keyed_by="identity") is None
    with pytest.raises(AbuseDenied):
        limiter.check_rate("report", "fp", "source-b", keyed_by="identity")

    assert limiter.check_rate("turn", "fp", "source-a", resource="sid-a",
                              keyed_by="session") is None
    with pytest.raises(AbuseDenied):
        limiter.check_rate("turn", "fp", "source-b", resource="sid-a",
                           keyed_by="session")
    assert limiter.check_rate("turn", "fp", "source-a", resource="sid-b",
                              keyed_by="session") is None


def test_failed_verification_certificate_is_not_reported_completed():
    sid, session = _ready_session()
    session.data["verification_execution_id"] = "verify-fail"
    session.data["certificate"] = {
        "execution_id": "verify-fail",
        "engine": "unavailable",
        "status": "FAIL - re-scan could not run",
        "verified": False,
        "completed": False,
    }

    status = server_mod._verification_status(session)
    assert status["state"] == "failed", status


def test_verification_handoff_failure_rolls_back_queued_state(monkeypatch):
    sid, session = _ready_session()
    session.execution.complete("done")

    def _explode(*args, **kwargs):
        raise RuntimeError("router handoff failed")

    monkeypatch.setattr(server_mod._router, "route_resolved", _explode)
    with TestClient(server_mod.app, raise_server_exceptions=False) as client:
        response = client.post(f"/api/sessions/{sid}/verification")

    assert response.status_code == 500
    assert "verification_profile" not in session.data
    assert "verification_execution_id" not in session.data
    assert "verification_execution" not in session.data


def test_artifact_ref_resolution_is_session_scoped():
    sid_a, _ = _ready_session()
    sid_b, _ = _ready_session()
    artifact = artifact_registry.create(
        sid_a, "verification_certificate", payload={"text": "session A only"})

    assert artifact_registry.resolve_ref(sid_a, f"artifact:{artifact['id']}") is not None
    assert artifact_registry.resolve_ref(sid_b, f"artifact:{artifact['id']}") is None


def test_corrupt_artifact_payload_is_rejected_cleanly():
    sid, _ = _ready_session()
    payload = {"text": "valid"}
    artifact = artifact_registry.create(
        sid, "verification_certificate", payload=payload,
        content_hash=artifact_content_hash(payload))
    path = artifact_registry.serve_path(artifact["id"])
    assert path is not None
    path.write_text("{not json", encoding="utf-8")

    with TestClient(server_mod.app) as client:
        response = client.get(f"/api/artifacts/{artifact['id']}")
    assert response.status_code in (404, 409)
    assert response.json()["detail"]


def test_deployment_banner_uses_authoritative_key_source(monkeypatch):
    monkeypatch.setattr(settings, "AEGIS_ENV", "production")
    monkeypatch.setattr(settings, "API_KEYS", [])
    monkeypatch.setattr(secrets_store, "api_keys", lambda: ["k1", "k2"])

    banner = deployment_mod.deployment_banner()
    assert "2 keys" in banner["auth"], banner


def test_check_diagnostics_use_effective_enforcement_flags(monkeypatch):
    import web as web_mod

    monkeypatch.setattr(settings, "AEGIS_ENV", "production")
    monkeypatch.setattr(settings, "AUTH", False)
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "RATE_LIMIT", False)
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "BIND_HOST", "127.0.0.1")
    monkeypatch.setattr(settings, "WORKERS", 1)
    monkeypatch.setattr(settings, "API_KEYS", [])
    monkeypatch.setattr(secrets_store, "api_keys", lambda: ["k1"])

    warnings = web_mod._check_deployment()
    assert not any("rate limiting is off" in w for w in warnings), warnings
    assert not any("no API keys" in w for w in warnings), warnings
