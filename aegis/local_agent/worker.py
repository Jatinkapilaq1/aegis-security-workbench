"""Agent-side authorization boundary and narrow executor.

A Local Agent never receives a command string. It accepts only a signed job naming a
registered capability and an authorized target, re-validates target policy and DNS
pinning locally, and emits a signed observation result. Findings, verification status,
and policy meaning are assigned by the backend, never by the agent result payload.
"""
import socket
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Set

from aegis.local_agent.protocol import (
    BindingError,
    ExpiredEnvelope,
    JobEnvelope,
    ProtocolError,
    ReplayDetected,
    ResultEnvelope,
    SignatureError,
    new_nonce,
)
from aegis.security import targets as target_auth
from aegis.security.execution import TargetDenied, resolve_and_pin


class AgentDenied(Exception):
    """Agent-side fail-closed denial with a safe reason."""


# Only capabilities with a real, narrow executor may be dispatched to an agent.
# Adding a capability here is a reviewed code change, not a client-supplied value.
ALLOWED_CAPABILITIES = frozenset({"net_probe"})
TARGET_CHANGING_CAPABILITIES = frozenset({"verify", "fix", "remediate"})

_OBSERVATION_KEYS = frozenset({
    "kind", "value", "observed_at", "target", "pinned_ip", "port",
    "policy_version", "scheme", "detail",
})


def _iso_now() -> str:
    return datetime.now(tz=timezone.utc).isoformat(timespec="milliseconds") \
        .replace("+00:00", "Z")


def _sanitize_observations(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out = []
    for item in items or []:
        if not isinstance(item, dict):
            continue
        clean = {k: item[k] for k in _OBSERVATION_KEYS if k in item}
        if not clean.get("kind") or clean.get("value") is None:
            continue
        clean.setdefault("observed_at", _iso_now())
        clean["detail"] = str(clean.get("detail") or "")[:200]
        out.append(clean)
    return out


def _default_tcp_probe(job: JobEnvelope, pinned) -> List[Dict[str, Any]]:
    """Perform one real, narrow TCP observation against the pinned address.

    No vulnerability claim is made. The result records only whether the connection
    succeeded and the transport error class when it did not.
    """
    observation = {
        "kind": "tcp_connect",
        "target": job.target,
        "pinned_ip": pinned.resolved_ip,
        "port": pinned.port,
        "scheme": pinned.scheme,
        "policy_version": target_auth.POLICY_VERSION,
        "observed_at": _iso_now(),
    }
    try:
        with socket.create_connection((pinned.resolved_ip, pinned.port), timeout=2):
            observation["value"] = "connected"
    except OSError as exc:
        observation["value"] = "not_connected"
        observation["detail"] = type(exc).__name__
    return [observation]


class LocalAgentWorker:
    def __init__(self, agent_id: str, secret: str, org_id: str):
        if not agent_id or not secret or not org_id:
            raise ValueError("agent_id, secret and org_id are required")
        self.agent_id = agent_id
        self.secret = secret
        self.org_id = org_id
        self._seen_nonces: Set[str] = set()

    def run(self, job_payload: Dict[str, Any], *, now: Optional[float] = None,
            executor: Optional[Callable[[JobEnvelope, Any], List[Dict[str, Any]]]] = None
            ) -> Dict[str, Any]:
        try:
            job = JobEnvelope.from_dict(job_payload)
            job.verify(self.secret, now=now, seen_nonces=self._seen_nonces,
                       expected_agent_id=self.agent_id,
                       expected_org_id=self.org_id)
        except (SignatureError, ExpiredEnvelope, ReplayDetected, BindingError,
                ProtocolError) as exc:
            raise AgentDenied(str(exc)) from exc

        if job.capability not in ALLOWED_CAPABILITIES:
            raise AgentDenied("capability is not registered for local execution")
        if job.capability not in job.allowed_actions:
            raise AgentDenied("capability is not authorized by the signed job")
        if job.capability in TARGET_CHANGING_CAPABILITIES and not job.consent_ref:
            raise AgentDenied("target-changing capability requires recorded consent")

        decision = target_auth.validate_target(job.target, enforced=True)
        if decision["verdict"] != "allow":
            raise AgentDenied(f"target denied: {decision['reason']}")
        try:
            pinned = resolve_and_pin(job.target, enforced=True)
        except (TargetDenied, ValueError) as exc:
            raise AgentDenied("target could not be pinned to an authorized address") from exc

        # Consume the nonce only after every authorization gate has passed.
        job.consume(self._seen_nonces)

        status = "completed"
        observations: List[Dict[str, Any]] = []
        try:
            fn = executor or _default_tcp_probe
            observations = _sanitize_observations(fn(job, pinned))
            if not observations:
                status = "failed"
                observations = [{"kind": "execution_error", "value": "no_observation",
                                 "observed_at": _iso_now(),
                                 "detail": "executor produced no observation"}]
        except Exception as exc:  # no raw exception text leaves the agent
            status = "failed"
            observations = [{"kind": "execution_error", "value": "execution_failed",
                             "observed_at": _iso_now(), "detail": type(exc).__name__}]

        result = ResultEnvelope(
            job_id=job.job_id, agent_id=job.agent_id, org_id=job.org_id,
            session_id=job.session_id, capability=job.capability, status=status,
            observations=observations, completed_at=time.time(), nonce=new_nonce(),
        ).sign(self.secret)
        return result.to_dict()
