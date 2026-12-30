"""Minimum secure Local Agent operational architecture.

This package provides an enrollment-bound agent identity, signed job/result envelopes,
a narrow worker authorization boundary, and a backend-owned result sink. It deliberately
does not create a second execution engine: one signed job maps to one existing
assessment session and its evidence/audit surfaces.
"""
from aegis.local_agent.protocol import (
    JobEnvelope,
    ResultEnvelope,
    ProtocolError,
    SignatureError,
    ExpiredEnvelope,
    ReplayDetected,
    BindingError,
)
from aegis.local_agent.store import AgentStore
from aegis.local_agent.worker import LocalAgentWorker, AgentDenied

__all__ = [
    "JobEnvelope",
    "ResultEnvelope",
    "ProtocolError",
    "SignatureError",
    "ExpiredEnvelope",
    "ReplayDetected",
    "BindingError",
    "AgentStore",
    "LocalAgentWorker",
    "AgentDenied",
]
