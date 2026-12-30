"""S6 regression coverage for application-level authorization/integrity fixes.

All tests are hermetic: no server startup, protected data, real engine, or
network activity. They verify the central web action guard and the converged
report trust boundary introduced after the S5 integration review.

Finding IDs map to S6_SECURITY_FINDINGS_REGISTER.json.
"""
from __future__ import annotations

import pytest
from starlette.exceptions import HTTPException

from aegis import secrets as secrets_mod
from aegis.commands import IntentRouter
from aegis.commands import handlers as handlers_mod
from aegis.web import action_context
from aegis.web import auth as auth_mod
from aegis.web import server
from config import settings


class _State:
    def __init__(self, identity="operator-1", org="org-1"):
        self.identity = identity
        self.org_role = "operator"
        self.org_id = org
        self.roles = {"operator"}


class _Request:
    def __init__(self, identity="operator-1", org="org-1"):
        self.state = _State(identity, org)
        self.url = type("URL", (), {"path": "/api/intent"})()


class _Ctx:
    def __init__(self, session=None, asset=None):
        self.session = session
        self.asset = asset
        self.owner = "operator-1"
        self.org_id = "org-1"
        self.author = "aegis"
        self.defaults = {}


class _Session:
    sid = "sid-s6"
    target = "http://127.0.0.1:8080"
    state = "done"
    report = None

    def __init__(self):
        self.data = {"findings": [], "evidence": {"evidence": []}}
        self.execution = type("Exec", (), {"state": "done"})()


class _Slot:
    def __init__(self, log):
        self.log = log
        self.released = False

    def release(self):
        self.released = True
        self.log.append("slot.release")


@pytest.fixture
def policy_env(monkeypatch):
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "RBAC_ENFORCEMENT", True)
    monkeypatch.setattr(auth_mod, "current_identity", lambda request: request.state.identity)
    monkeypatch.setattr(server, "_current_org", lambda request: request.state.org_id)
    monkeypatch.setattr(server, "_require_org", lambda request: request.state.org_id)
    monkeypatch.setattr(server, "_owns", lambda request, session: True)
    monkeypatch.setattr(secrets_mod, "roles", lambda: {"operator-1": "operator"})
    calls = []

    def require_permission(request, permission):
        calls.append(("rbac", permission))
        allowed = {"scan", "read"}  # deliberately no report permission
        if permission not in allowed:
            raise HTTPException(status_code=403,
                                detail=f"Forbidden: requires '{permission}' permission")

    monkeypatch.setattr(server.rbac_mod, "require_permission", require_permission)

    class Limiter:
        def __init__(self):
            self.rate_calls = []
            self.slot = None

        def check_rate(self, *args, **kwargs):
            self.rate_calls.append((args, kwargs))
            return True

        def scan_slot(self, identity, source):
            slot = _Slot(calls)
            self.slot = slot
            return slot

    limiter = Limiter()
    monkeypatch.setattr(server.rate_mod, "limiter", limiter, raising=False)

    def validate(target):
        return {"enforced": True, "allowed": True, "host_normalized": "127.0.0.1",
                "port": 8080, "verdict": "allowed", "reason": "allowed"}

    monkeypatch.setattr(server.target_auth, "validate_target", validate)
    audit = []
    monkeypatch.setattr(server.audit_mod, "append", lambda *a, **kw: audit.append((a, kw)))
    return {"calls": calls, "limiter": limiter, "audit": audit}


def _router_with_handler(monkeypatch, name, recorder):
    router = IntentRouter(worker=object())
    monkeypatch.setitem(handlers_mod.HANDLERS, name, recorder)
    return router


def test_s6_01_report_intent_cannot_bypass_report_rbac(policy_env, monkeypatch):
    """F-002: scan permission must not authorize a report action."""
    called = []
    router = _router_with_handler(
        monkeypatch, "report", lambda slots, ctx, services: called.append("report"))
    request = _Request()
    with action_context.bound_request(request):
        with pytest.raises(HTTPException) as exc:
            router._dispatch("report", {}, _Ctx(_Session()))
    assert exc.value.status_code == 403
    assert not called
    assert ("rbac", "report") in policy_env["calls"]


def test_s6_02_report_intent_consumes_report_rate(policy_env, monkeypatch):
    """F-002: conversational report must consume the same report budget."""
    monkeypatch.setattr(server.rbac_mod, "require_permission", lambda request, permission: None)
    called = []
    router = _router_with_handler(
        monkeypatch, "report", lambda slots, ctx, services: called.append("report"))
    with action_context.bound_request(_Request()):
        router._dispatch("report", {}, _Ctx(_Session()))
    assert called == ["report"]
    assert policy_env["limiter"].rate_calls
    assert policy_env["limiter"].rate_calls[0][0][0] == "report"


def test_s6_03_scan_intent_has_slot_rate_and_audit_parity(policy_env, monkeypatch):
    """F-001: conversational scan gets scan slot, scan rate, and session audit."""
    observed = {}

    def fake_scan(slots, ctx, services):
        observed["slot"] = getattr(ctx, "_s6_scan_slot", None)
        observed["target"] = getattr(ctx, "_s6_scan_target", None)
        return {"type": "action", "result": {"ok": True}}

    router = _router_with_handler(monkeypatch, "scan", fake_scan)
    with action_context.bound_request(_Request()):
        router._dispatch("scan", {"target": "http://127.0.0.1:8080"}, _Ctx())
    assert observed["slot"] is policy_env["limiter"].slot
    assert observed["target"] == "http://127.0.0.1:8080"
    assert any(call[0][0] == "session.denied" for call in policy_env["audit"]) is False
    assert policy_env["limiter"].rate_calls
    assert policy_env["limiter"].rate_calls[0][0][0] == "scan"


def test_s6_04_scan_rate_denial_releases_slot_and_audits(policy_env, monkeypatch):
    """F-001: a denied scan must not leak a slot or silently skip audit."""
    def deny(*args, **kwargs):
        raise HTTPException(status_code=429, detail="rate limited")

    monkeypatch.setattr(policy_env["limiter"], "check_rate", deny)
    called = []
    router = _router_with_handler(
        monkeypatch, "scan", lambda slots, ctx, services: called.append("scan"))
    with action_context.bound_request(_Request()):
        with pytest.raises(HTTPException) as exc:
            router._dispatch("scan", {"target": "http://127.0.0.1:8080"}, _Ctx())
    assert exc.value.status_code == 429
    assert called == []
    assert policy_env["limiter"].slot.released
    assert any(call[0][0] == "session.denied" for call in policy_env["audit"])


def test_s6_05_no_bound_request_preserves_cli_contract(policy_env, monkeypatch):
    called = []
    router = _router_with_handler(
        monkeypatch, "report", lambda slots, ctx, services: called.append("report"))
    router._dispatch("report", {}, _Ctx(_Session()))
    assert called == ["report"]
    assert policy_env["limiter"].rate_calls == []


def test_s6_06_bound_request_is_context_local():
    marker = object()
    assert action_context.current_request() is None
    with action_context.bound_request(marker):
        assert action_context.current_request() is marker
    assert action_context.current_request() is None


def test_s6_07_report_handler_applies_trust_boundary(monkeypatch, tmp_path):
    """F-003: conversational reports must not promote untrusted findings."""
    session = _Session()
    session.data["findings"] = [
        {"name": "trusted", "severity": "high", "matched_at": "http://127.0.0.1:8080/a"},
        {"name": "untrusted", "severity": "info", "matched_at": "http://127.0.0.1:8080/b"},
    ]
    seen = {}

    def fake_trusted(raw, sid, evidence_index, certificate=None, latest_observation_at=None):
        seen["raw_count"] = len(raw)
        return [f for f in raw if f["name"] == "trusted"]

    monkeypatch.setattr(handlers_mod.evidence_mod, "trusted_findings", fake_trusted)

    def fake_build(target, fingerprint, findings, *args, **kwargs):
        seen["built_names"] = [f["name"] for f in findings]
        p = tmp_path / "report.pdf"
        p.write_bytes(b"%PDF-1.4 synthetic")
        return p

    monkeypatch.setattr(handlers_mod.report_mod, "build", fake_build)
    monkeypatch.setattr(handlers_mod.report_mod, "quarantine_unregistered", lambda p: str(p))
    services = handlers_mod.Services(registry=None, artifacts=None)
    result = handlers_mod.handle_report({}, _Ctx(session), services)
    assert result["type"] == "action"
    assert result["result"].get("ok", True) is not False
    assert result["result"]["name"] == "report.pdf"
    assert seen["raw_count"] == 2
    assert seen["built_names"] == ["trusted"]
    meta = session.data["report"]
    assert meta["source"] == "conversational"
    assert "references" in meta
