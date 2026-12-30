"""Request-time tenancy/RBAC role consistency enforcement.

This closes the gap between startup preflight and live authorization: a secrets
snapshot can be hot-reloaded, or a membership role can be changed, after the
process booted. Protected requests compare the server-resolved tenancy role for
the authenticated identity with the current secrets-file role map and fail
closed before any handler runs.

Only fingerprints and role names are handled here. Raw API keys are never read,
logged, audited, or returned.
"""
from __future__ import annotations

from typing import Any, Dict, Mapping, Optional

from config import settings
from aegis import secrets as secrets_store
from aegis.tenancy.roles import check_role_consistency


_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
ANONYMOUS = "anonymous"


def enabled() -> bool:
    """Runtime enforcement is on in production, with explicit dev opt-in.

    ``AEGIS_TENANCY_RUNTIME_ENFORCEMENT`` is declared in ``config.settings`` and
    defaults to production. The ``getattr`` fallback keeps this module importable
    in older test shims without changing the production default.
    """
    flag = getattr(settings, "TENANCY_RUNTIME_ENFORCEMENT", None)
    if flag is None:
        return str(getattr(settings, "AEGIS_ENV", "development")).lower() == "production"
    return bool(flag)


def check_request_role(identity: Any, tenancy_role: Any, *,
                       membership_id: Optional[str] = None,
                       org_id: Optional[str] = None,
                       roles: Optional[Mapping[str, str]] = None) -> Optional[Dict[str, Any]]:
    """Return the first consistency problem for one authenticated identity.

    ``None`` means the request may continue. Legacy tenancy role ``member`` and
    secrets role ``viewer`` are considered consistent by
    :func:`aegis.tenancy.roles.check_role_consistency`.
    """
    if not enabled():
        return None
    identity = str(identity or "").strip()
    if not identity or identity.lower() == ANONYMOUS:
        # AuthMiddleware only calls this for a verified non-anonymous identity.
        # Defensive fail-safe: never fabricate a consistency decision for anonymous.
        return None

    membership = {
        "identity_fingerprint": identity,
        "role": tenancy_role,
        "membership_id": membership_id,
        "org_id": org_id,
    }
    role_map = dict(roles if roles is not None else (secrets_store.roles() or {}))
    problems = check_role_consistency([membership], role_map)
    return problems[0] if problems else None


def record_denial(problem: Mapping[str, Any], *, path: str,
                  identity: Any, org_id: Optional[str] = None) -> None:
    """Append a fingerprint-only audit record for a runtime consistency denial."""
    from aegis.observability import audit

    fields = {
        "reason": str(problem.get("reason") or "role_inconsistent"),
        "path": str(path or ""),
        "membership_id": problem.get("membership_id"),
        "tenancy_role": problem.get("tenancy_role"),
        "rbac_role": problem.get("rbac_role"),
        "role": problem.get("role"),
    }
    audit.append(
        "tenancy.runtime_role_denied",
        actor=str(identity or ""),
        org_id=org_id or problem.get("org_id"),
        subject=str(identity or ""),
        outcome="denied",
        fields=fields,
    )
