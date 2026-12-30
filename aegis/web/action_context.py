"""Shared authorization context for HTTP-originated conversational actions.

Intent handlers were originally written for trusted CLI callers. Web routes bind
the active ``Request`` here so the IntentRouter can re-check the same
authorization, rate, and audit boundaries that the direct API routes enforce,
regardless of which route or intent classifier selected the action.

When no request is bound, helper behavior is unchanged (CLI/tests retain the
existing contract). A registered web policy is authoritative for actions whose
intent is in ``GUARDED_ACTIONS``.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Callable, Optional

_current_request: ContextVar[object] = ContextVar("aegis_web_action_request", default=None)
_policy: ContextVar[Optional[Callable]] = ContextVar("aegis_web_action_policy", default=None)

# Actions with a dedicated guarded API path must not be reachable through a
# conversational route without the same boundary checks.
GUARDED_ACTIONS = frozenset({"scan", "report"})


class WebActionDenied(Exception):
    """Raised when a bound web request fails an action-level control."""


def current_request():
    return _current_request.get()


def current_policy():
    return _policy.get()


def register_policy(policy: Callable) -> None:
    """Register the process-wide web action policy (called by web/server.py)."""
    _policy.set(policy)


@contextmanager
def bound_request(request, policy: Optional[Callable] = None):
    """Bind a request (and optionally a policy override) for this context only."""
    request_token = _current_request.set(request)
    policy_token = _policy.set(policy if policy is not None else _policy.get())
    try:
        yield request
    finally:
        _policy.reset(policy_token)
        _current_request.reset(request_token)


def authorize_web_action(action: str, slots=None, context=None) -> None:
    """Enforce the registered web policy before a guarded handler executes."""
    if action not in GUARDED_ACTIONS:
        return
    request = current_request()
    if request is None:
        return
    policy = current_policy()
    if policy is None:
        # Fail closed: a web-originated guarded action cannot be trusted when a
        # request is bound but no policy was installed.
        raise WebActionDenied("web action authorization policy is unavailable")
    policy(request, action, slots or {}, context)
