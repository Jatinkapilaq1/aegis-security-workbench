"""Final Ascent remediation and hardening regression suite.

Hermetic tests using synthetic fixtures and offline stubs only. Covers:
- S7-E02: report SHA-256 provenance + tamper-rejection (HTTP 409)
- S7-A02: audit failure on denial path does not override HTTP 401/403 with 500
- S7-A03 / F-C3-04: RBAC read-permission parity across workspace endpoints
- F-C6-01: /api/artifacts/{aid}/meta ownership + integrity contract
- F-C5-02: authorize_tool_action wired into conversational routing & delegation
- S7-E07 / F-C5-04: LLM pre-egress secret scrubbing
- S7-B04: standin_provider uses pinned_request without redirects
- S7-B05: DeepScanner refuses unpinned fallback in production
- S7-B09: provider subprocess argv & cwd validation in orchestration
- S7-E06: empty DVWA defaults & fail-closed DeepScanner.login
- S7-O12: /api/ready readiness probe (200 vs 503)
- S7-O15: deterministic release ZIP reproducibility in tools.build_release
- Sentinel /api/alerts & /api/alerts/{alert_id}/ack lifecycle
"""
import hashlib
import os
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from config import settings
from aegis import secrets as secrets_store
from aegis.fabric import orchestration as orch_mod
from aegis.fabric import standin_provider
from aegis.intel import deepscan
from aegis.observability import alert as alert_mod
from aegis.observability import audit as audit_mod
from aegis.reasoning import llm as llm_mod
from aegis.reporting import report as report_mod
from aegis.security import execution as exec_mod
from aegis.security import rbac as rbac_mod
from aegis.web import server
from aegis.web.driver import REGISTRY
from tools import build_release

KEY_ADMIN = "fa-admin-key-1234567890"
KEY_VIEWER = "fa-viewer-key-1234567890"
KEY_OTHER = "fa-other-key-1234567890"
FP_ADMIN = hashlib.sha256(KEY_ADMIN.encode()).hexdigest()[:16]
FP_VIEWER = hashlib.sha256(KEY_VIEWER.encode()).hexdigest()[:16]
FP_OTHER = hashlib.sha256(KEY_OTHER.encode()).hexdigest()[:16]


def _seed_auth(monkeypatch, tenancy_memberships):
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "RBAC_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "TARGET_ENFORCEMENT", False)
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", False)
    monkeypatch.setattr(secrets_store, "_configured", True)
    monkeypatch.setattr(
        secrets_store,
        "_current",
        secrets_store.Snapshot(
            api_keys=(KEY_ADMIN, KEY_VIEWER, KEY_OTHER),
            roles={FP_ADMIN: "admin", FP_VIEWER: "viewer", FP_OTHER: "admin"},
        ),
    )
    tenancy_memberships.seed(KEY_ADMIN, KEY_VIEWER)
    other_org = tenancy_memberships.store.create_organization("Other Org", status="active")
    tenancy_memberships.store.create_membership(
        other_org["org_id"], FP_OTHER, role="member", status="active"
    )
    return tenancy_memberships.org["org_id"], other_org["org_id"]


def _hdr(key):
    return {"Authorization": f"Bearer {key}"}


# ---------------------------------------------------------------------------
# Route matrix required negative tests + Sentinel / Readiness / Artifact Meta
# ---------------------------------------------------------------------------

def test_readiness_endpoint_reports_storage_and_anchor(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "DATA_DIR", tmp_path)
    monkeypatch.setattr(
        audit_mod, "verify_against_anchor",
        lambda *a, **kw: {"ok": True, "reason": "ok", "anchor_trust": "none"},
    )
    monkeypatch.setattr(os, "access", lambda path, mode: True)
    with TestClient(server.app) as client:
        ok_resp = client.get("/api/ready")
    assert ok_resp.status_code == 200
    body = ok_resp.json()
    assert body["ready"] is True
    assert body["checks"] == {"storage_writable": True, "audit_anchor_ok": True}

    monkeypatch.setattr(
        audit_mod, "verify_against_anchor",
        lambda *a, **kw: {"ok": False, "reason": "chain_invalid", "anchor_trust": "none"},
    )
    with TestClient(server.app) as client:
        deg_resp = client.get("/api/ready")
    assert deg_resp.status_code == 503
    assert deg_resp.json()["ready"] is False


def test_artifact_meta_contract_and_ownership(monkeypatch, tmp_path, tenancy_memberships):
    org_id, _ = _seed_auth(monkeypatch, tenancy_memberships)
    artifacts_dir = tmp_path / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    sample_json = artifacts_dir / "sample_remedy.json"
    sample_json.write_text('{"plan": "verify-tls", "ok": true}', encoding="utf-8")

    sid, _ = REGISTRY.create(
        "http://example.test",
        owner=FP_ADMIN,
        org_id=org_id,
    )
    aid = "art-fa-1"
    rec = {
        "id": aid,
        "sid": sid,
        "type": "remediation",
        "name": "sample_remedy.json",
    }
    monkeypatch.setattr(server.artifact_registry, "get", lambda x: rec if x == aid else None)
    monkeypatch.setattr(server.artifact_registry, "payload_integrity", lambda x: "valid")
    monkeypatch.setattr(
        server.artifact_registry,
        "manifest",
        lambda x: {"id": aid, "sid": sid, "type": "remediation", "integrity": "valid"},
    )
    monkeypatch.setattr(server.artifact_registry, "serve_path", lambda x: str(sample_json))

    with TestClient(server.app) as client:
        # Unauthenticated -> 401
        r_unauth = client.get(f"/api/artifacts/{aid}/meta")
        assert r_unauth.status_code == 401

        # Cross-org caller -> 404 (ownership barrier)
        r_other = client.get(f"/api/artifacts/{aid}/meta", headers=_hdr(KEY_OTHER))
        assert r_other.status_code == 404

        # Same-org authorized reader -> 200 with structured JSON payload
        r_ok = client.get(f"/api/artifacts/{aid}/meta", headers=_hdr(KEY_ADMIN))
        assert r_ok.status_code == 200
        data = r_ok.json()
        assert data["is_json"] is True
        assert data["integrity"] == "valid"
        assert data["payload"]["plan"] == "verify-tls"

        # Integrity mismatch -> 409 fail-closed
        monkeypatch.setattr(server.artifact_registry, "payload_integrity", lambda x: "invalid")
        r_bad = client.get(f"/api/artifacts/{aid}/meta", headers=_hdr(KEY_ADMIN))
        assert r_bad.status_code == 409


def test_alerts_endpoints_require_auth_and_ack(monkeypatch, tmp_path, tenancy_memberships):
    _seed_auth(monkeypatch, tenancy_memberships)
    monkeypatch.setattr(settings, "DATA_DIR", tmp_path)

    router = alert_mod.AlertRouter()
    monkeypatch.setattr(server, "obs_alert", router)
    monkeypatch.setattr(server, "audit_mod", audit_mod)
    sample_entry = {
        "alert_id": "alt-test001",
        "ts": "2026-12-29T00:00:00.000Z",
        "alert": "engine.failed",
        "severity": "high",
        "status": "open",
        "dedup_key": "engine.failed|s1|httpx",
        "count": 1,
        "window_s": 60.0,
        "session_id": "s1",
        "request_id": "req-1",
        "fields": {"dependency": "httpx"},
    }
    router._recent.append(sample_entry)

    with TestClient(server.app) as client:
        assert client.get("/api/alerts").status_code == 401
        assert client.post("/api/alerts/alt-test001/ack").status_code == 401

        # Viewer can read alerts but cannot ack (requires scan)
        r_list = client.get("/api/alerts", headers=_hdr(KEY_VIEWER))
        assert r_list.status_code == 200
        assert r_list.json()["alerts"][0]["alert_id"] == "alt-test001"

        r_viewer_ack = client.post("/api/alerts/alt-test001/ack", headers=_hdr(KEY_VIEWER))
        assert r_viewer_ack.status_code == 403

        # Admin can ack; alert persists in JSONL
        r_admin_ack = client.post("/api/alerts/alt-test001/ack", headers=_hdr(KEY_ADMIN))
        assert r_admin_ack.status_code == 200
        assert r_admin_ack.json()["alert"]["status"] == "acknowledged"
        assert (tmp_path / "alerts.jsonl").is_file()

        # Unknown alert id -> 404
        r_missing = client.post("/api/alerts/alt-missing/ack", headers=_hdr(KEY_ADMIN))
        assert r_missing.status_code == 404


# ---------------------------------------------------------------------------
# S7-E02: report digest & download tamper verification
# ---------------------------------------------------------------------------

def test_s7_e02_report_download_rejects_tampered_file(monkeypatch, tmp_path, tenancy_memberships):
    org_id, _ = _seed_auth(monkeypatch, tenancy_memberships)
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setitem(settings.PATHS, "reports", reports_dir)

    report_path = reports_dir / "AEGIS_audit_fa_test.md"
    report_path.write_text("# AEGIS Audit\nVerified content\n", encoding="utf-8")
    expected_sha = report_mod.file_sha256(report_path)

    sid, _ = REGISTRY.create("http://example.test", owner=FP_ADMIN, org_id=org_id)
    s = REGISTRY.get(sid)
    s.report = report_path.name
    s.data["report"] = {"name": report_path.name, "sha256": expected_sha}

    with TestClient(server.app) as client:
        ok = client.get(f"/api/reports/{report_path.name}", headers=_hdr(KEY_ADMIN))
        assert ok.status_code == 200

        # Tamper file bytes on disk after registration
        report_path.write_text("# AEGIS Audit\nTampered!\n", encoding="utf-8")
        tampered = client.get(f"/api/reports/{report_path.name}", headers=_hdr(KEY_ADMIN))
        assert tampered.status_code == 409


# ---------------------------------------------------------------------------
# S7-A02: audit append failure on denial does not hide 401/403
# ---------------------------------------------------------------------------

def test_s7_a02_denial_audit_failure_preserves_401(monkeypatch, tenancy_memberships):
    _seed_auth(monkeypatch, tenancy_memberships)
    from aegis.web import auth as auth_mod

    def broken_audit(*args, **kwargs):
        raise RuntimeError("disk full")

    monkeypatch.setattr(auth_mod.audit_mod, "append", broken_audit)
    with TestClient(server.app) as client:
        r = client.get("/api/sessions", headers={"Authorization": "Bearer wrong-key"})
    assert r.status_code == 401


# ---------------------------------------------------------------------------
# S7-A03 / F-C3-04: read RBAC parity
# ---------------------------------------------------------------------------

def test_s7_a03_read_endpoints_enforce_read_permission(monkeypatch, tenancy_memberships):
    org_id, _ = _seed_auth(monkeypatch, tenancy_memberships)
    sid, _ = REGISTRY.create("http://example.test", owner=FP_ADMIN, org_id=org_id)
    s = REGISTRY.get(sid)
    monkeypatch.setattr(settings, "FEATURE_AGENTS", True)
    monkeypatch.setattr(settings, "FEATURE_INVESTIGATE", True)
    monkeypatch.setattr(settings, "FEATURE_CASES", True)
    monkeypatch.setattr(settings, "FEATURE_ENGAGEMENT", True)

    def deny_read(request, action):
        if action == "read":
            from fastapi import HTTPException
            raise HTTPException(status_code=403, detail="read denied")
        return "viewer"

    monkeypatch.setattr(rbac_mod, "require_permission", deny_read)
    with TestClient(server.app) as client:
        for ep in (
            "/api/sessions",
            "/api/lookup?target=http://example.test",
            f"/api/context?sid={s.sid}",
            f"/api/artifacts?sid={s.sid}",
            "/api/participants",
            f"/api/sessions/{s.sid}/evidence",
            f"/api/sessions/{s.sid}/graph",
            f"/api/sessions/{s.sid}/cases",
            f"/api/sessions/{s.sid}/engagement",
            "/api/alerts",
        ):
            r = client.get(ep, headers=_hdr(KEY_ADMIN))
            assert r.status_code == 403, f"expected 403 for {ep}, got {r.status_code}"


# ---------------------------------------------------------------------------
# F-C5-02: authorize_tool_action in conversational/delegation routes
# ---------------------------------------------------------------------------

def test_f_c5_02_conversational_and_delegate_invoke_tool_auth(monkeypatch, tenancy_memberships):
    from fastapi import HTTPException

    _seed_auth(monkeypatch, tenancy_memberships)
    monkeypatch.setattr(settings, "FEATURE_AGENTS", True)
    calls = []

    def deny_tool(action, **kwargs):
        calls.append((action, kwargs))
        return SimpleNamespace(allowed=False, code="TOOL_DENIED", reason="blocked")

    monkeypatch.setattr(server, "authorize_tool_action", deny_tool)
    fake_req = SimpleNamespace(state=SimpleNamespace(identity=FP_ADMIN, org_id="org-1"), headers={})
    with pytest.raises(HTTPException) as exc_info:
        server._authorize_conversational_action(
            fake_req,
            "scan",
            {"target": "http://example.test"},
            SimpleNamespace(asset="http://example.test", session=None),
        )
    assert exc_info.value.status_code == 403
    assert "TOOL_DENIED" in exc_info.value.detail
    assert calls and calls[0][0] == "scan"


# ---------------------------------------------------------------------------
# S7-E07 / F-C5-04: LLM outbound secret scrubbing
# ---------------------------------------------------------------------------

def test_s7_e07_llm_scrubs_secrets_before_egress(monkeypatch):
    monkeypatch.setattr(settings, "LLM_PROVIDER", "openai")
    monkeypatch.setattr(llm_mod.secrets_store, "llm_key", lambda: "sk-live-secret-999999")
    monkeypatch.setattr(llm_mod.secrets_store, "api_keys", lambda: ("api-secret-xyz123",))
    monkeypatch.setattr(llm_mod, "authorize_network", lambda url: None)

    sent_payloads = []

    class FakeResp:
        status_code = 200
        def raise_for_status(self):
            return None
        def json(self):
            return {"choices": [{"message": {"content": "clean answer"}}]}

    class FakeSession:
        def __init__(self):
            self.trust_env = True
            self.proxies = {}
        def post(self, url, json=None, headers=None, timeout=None):
            sent_payloads.append(json)
            return FakeResp()
        def close(self):
            pass

    monkeypatch.setattr(llm_mod.requests, "Session", FakeSession)
    client = llm_mod.LLM()
    reply = client.chat("sys sk-live-secret-999999", "user api-secret-xyz123 sk-ant-1234567890abcdef")
    assert reply == "clean answer"
    dumped = str(sent_payloads[0])
    assert "sk-live-secret-999999" not in dumped
    assert "api-secret-xyz123" not in dumped
    assert "sk-ant-1234567890abcdef" not in dumped


# ---------------------------------------------------------------------------
# S7-B04, S7-B05, S7-B09, S7-E06, S7-O15
# ---------------------------------------------------------------------------

def test_s7_b04_standin_provider_uses_pinned_request(monkeypatch):
    monkeypatch.setattr(standin_provider, "authorize_network", lambda url, context=None: None)
    recorded = []

    def fake_pinned(method, url, **kwargs):
        recorded.append((method, url, kwargs))
        return SimpleNamespace(
            status_code=200,
            headers={"server": "nginx", "content-type": "text/html"},
            content=b"<title>Synthetic</title>",
        )

    monkeypatch.setattr(standin_provider, "pinned_request", fake_pinned)
    rec = standin_provider._probe("http://example.test", 5)
    assert rec["status_code"] == 200
    assert rec["title"] == "Synthetic"
    assert recorded[0][2]["allow_redirects"] is False
    assert recorded[0][2]["follow_redirects"] is False
    assert recorded[0][2]["enforced"] is True


def test_s7_b05_and_s7_e06_deepscan_production_fail_closed_and_empty_creds(monkeypatch):
    assert settings.DVWA_USER == ""
    assert settings.DVWA_PASS == ""

    monkeypatch.setattr(settings, "AEGIS_ENV", "production")
    monkeypatch.setattr(settings, "EXECUTION_ISOLATION_ENFORCEMENT", False)
    monkeypatch.setattr(settings, "DEEPSCAN_UNPINNED_DEV_FALLBACK", True)
    monkeypatch.setattr(deepscan, "validate_execution_config", lambda: True)
    monkeypatch.setattr(
        deepscan, "resolve_and_pin",
        lambda url: (_ for _ in ()).throw(RuntimeError("pinning blocked")),
    )
    with pytest.raises(exec_mod.ExecutionIsolationError):
        deepscan.DeepScanner("http://example.test")

    # Dev opt-in fallback allowed when AEGIS_ENV != production, but login fails closed on empty creds
    monkeypatch.setattr(settings, "AEGIS_ENV", "development")
    with pytest.warns(RuntimeWarning):
        ds = deepscan.DeepScanner("http://example.test", username="", password="")
    assert ds.unpinned_fallback is True
    assert ds.login() is False


def test_s7_b09_orchestration_rejects_invalid_engine_argv(monkeypatch, tmp_path):
    fake_exe = tmp_path / "httpx.exe"
    fake_exe.write_text("stub", encoding="utf-8")

    rc, out, started, interacted, state = orch_mod.run_provider_exe(
        str(fake_exe),
        (str(fake_exe), "-list", "targets.txt", "|", "whoami"),
        timeout_s=5.0,
        max_output_bytes=1024,
        cancel_token=None,
        supervisor=None,
    )
    assert rc == -1
    assert started is False
    assert state == "FAILED"


def test_s7_o15_build_release_zip_is_deterministic(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "b.txt").write_text("beta\n", encoding="utf-8")
    (src / "a.txt").write_text("alpha\n", encoding="utf-8")

    z1 = tmp_path / "AEGIS-v0.2.6-windows.zip"
    z2 = tmp_path / "sub" / "AEGIS-v0.2.6-windows.zip"
    build_release.create_archive(src, z1)
    build_release.create_archive(src, z2)
    assert hashlib.sha256(z1.read_bytes()).hexdigest() == hashlib.sha256(z2.read_bytes()).hexdigest()
