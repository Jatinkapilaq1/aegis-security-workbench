"""Local Agent protocol/worker security tests.

Synthetic signed envelopes only; no network connection is made (target resolution and
pinning are stubbed for the narrow worker tests).
"""
import time
from types import SimpleNamespace

import pytest

from aegis.local_agent.protocol import (
    BindingError,
    ExpiredEnvelope,
    JobEnvelope,
    ReplayDetected,
    ResultEnvelope,
    SignatureError,
    new_nonce,
    new_secret,
)
from aegis.local_agent import worker as worker_mod
from aegis.local_agent.worker import AgentDenied, LocalAgentWorker


def _job(secret, *, capability="net_probe", org_id="org-a", agent_id="agt_a",
         target="http://example.com", now=None):
    now = time.time() if now is None else now
    return JobEnvelope(
        job_id="job_1", agent_id=agent_id, org_id=org_id, session_id="sid_1",
        owner="owner-a", capability=capability, target=target,
        allowed_actions=[capability], issued_at=now, expires_at=now + 60,
        nonce=new_nonce(),
    ).sign(secret)


@pytest.fixture
def pinned(monkeypatch):
    pinned_target = SimpleNamespace(resolved_ip="93.184.216.34", port=80,
                                    scheme="http")
    monkeypatch.setattr(worker_mod.target_auth, "validate_target",
                        lambda target, enforced=None, resolver=None: {
                            "allowed": True, "verdict": "allow", "reason": "",
                            "host_normalized": "example.com", "port": 80,
                            "resolved_ips": ["93.184.216.34"]})
    monkeypatch.setattr(worker_mod, "resolve_and_pin",
                        lambda target, enforced=None, resolver=None: pinned_target)
    return pinned_target


def test_job_and_result_signatures_bind_agent_and_org(pinned):
    secret = new_secret()
    job = _job(secret)
    payload = job.to_dict()
    # A signed job verifies only for its own secret/agent/org.
    JobEnvelope.from_dict(payload).verify(secret, expected_agent_id="agt_a",
                                          expected_org_id="org-a")
    with pytest.raises(SignatureError):
        JobEnvelope.from_dict(payload).verify(new_secret())
    with pytest.raises(BindingError):
        JobEnvelope.from_dict(payload).verify(secret, expected_agent_id="agt_b")
    with pytest.raises(BindingError):
        JobEnvelope.from_dict(payload).verify(secret, expected_org_id="org-b")

    tampered = dict(payload)
    tampered["target"] = "http://evil.example"
    with pytest.raises(SignatureError):
        JobEnvelope.from_dict(tampered).verify(secret)

    result = ResultEnvelope(
        job_id=job.job_id, agent_id=job.agent_id, org_id=job.org_id,
        session_id=job.session_id, capability=job.capability, status="completed",
        observations=[{"kind": "tcp_connect", "value": "connected"}],
        completed_at=time.time(), nonce=new_nonce(),
    ).sign(secret)
    result.verify(secret, expected_agent_id="agt_a", expected_org_id="org-a")
    with pytest.raises(SignatureError):
        result.verify(new_secret())


def test_expired_job_is_rejected(pinned):
    secret = new_secret()
    job = _job(secret, now=time.time() - 600)
    payload = job.to_dict()
    payload["issued_at"] = time.time() - 600
    payload["expires_at"] = time.time() - 300
    # Re-sign the corrected timestamps so only expiry, not tampering, is exercised.
    expired = JobEnvelope.from_dict(payload).sign(secret)
    with pytest.raises(ExpiredEnvelope):
        expired.verify(secret)


def test_worker_executes_only_narrow_capability_and_sanitizes_claims(pinned):
    secret = new_secret()
    worker = LocalAgentWorker("agt_a", secret, "org-a")
    job = _job(secret)
    result = worker.run(job.to_dict(), executor=lambda job, pinned: [{
        "kind": "tcp_connect", "value": "connected",
        "severity": "critical", "verified": True, "command": "rm -rf /",
    }])
    observation = result["observations"][0]
    assert observation["kind"] == "tcp_connect"
    assert "severity" not in observation
    assert "verified" not in observation
    assert "command" not in observation
    assert result["agent_id"] == "agt_a"
    assert result["org_id"] == "org-a"

    # The job nonce cannot be replayed to the same worker.
    with pytest.raises(AgentDenied):
        worker.run(job.to_dict(), executor=lambda job, pinned: [])


def test_worker_rejects_shell_unknown_capability_and_denied_target(pinned, monkeypatch):
    secret = new_secret()
    worker = LocalAgentWorker("agt_a", secret, "org-a")
    with pytest.raises(AgentDenied):
        worker.run(_job(secret, capability="shell").to_dict())

    monkeypatch.setattr(worker_mod.target_auth, "validate_target",
                        lambda target, enforced=None, resolver=None: {
                            "allowed": False, "verdict": "deny",
                            "reason": "blocked", "host_normalized": "x",
                            "port": 80, "resolved_ips": []})
    with pytest.raises(AgentDenied):
        worker.run(_job(secret).to_dict())
