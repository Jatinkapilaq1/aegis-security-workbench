"""Canonical tenancy/RBAC role vocabulary and consistency checks.

The runtime RBAC role names live in :mod:`aegis.security.rbac`. This module makes
that vocabulary the single authority for tenancy provisioning too, while keeping
compatibility with the historical ``member`` value that older tests and seeded
stores already contain.

No raw keys are handled here: inputs are fingerprints and role strings only.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional

from aegis.security.rbac import ROLES as _RBAC_ROLES


# Canonical order: least to most privilege. Imported from the runtime RBAC module
# so a role accepted by provisioning is always a role the request path understands.
ROLES: tuple[str, ...] = tuple(_RBAC_ROLES)
DEFAULT_ROLE = "viewer"

# Historical alias retained so existing isolated stores and fixtures remain valid.
# It is treated as ``viewer`` for every authorization/consistency decision.
ROLE_ALIASES: Dict[str, str] = {"member": DEFAULT_ROLE}

VALID_ROLE_INPUTS = frozenset(ROLES) | frozenset(ROLE_ALIASES)
VALID_STATUSES = frozenset({"active", "disabled"})


def canonical_role(value: Any) -> str:
    """Return the canonical role for a provisioning or legacy value.

    ``member`` is accepted for backward compatibility and resolves to ``viewer``.
    Unknown or empty values are rejected; fail closed rather than silently
    escalating an operator typo.
    """
    if not isinstance(value, str):
        raise ValueError("role must be a string")
    role = value.strip().lower()
    if role in ROLE_ALIASES:
        return ROLE_ALIASES[role]
    if role not in ROLES:
        raise ValueError(f"role must be one of {', '.join(VALID_ROLE_INPUTS_SORTED)}")
    return role


def is_valid_role(value: Any) -> bool:
    try:
        canonical_role(value)
        return True
    except ValueError:
        return False


def validate_role(value: Any) -> str:
    """Validate an input while preserving the original stored spelling.

    The store keeps legacy ``member`` values byte-compatible for old fixtures;
    authorization decisions use :func:`canonical_role` instead.
    """
    if not isinstance(value, str):
        raise ValueError("role must be a string")
    role = value.strip().lower()
    if role not in VALID_ROLE_INPUTS:
        raise ValueError(f"role must be one of {', '.join(VALID_ROLE_INPUTS_SORTED)}")
    return role


def validate_status(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("status must be a string")
    status = value.strip().lower()
    if status not in VALID_STATUSES:
        raise ValueError("status must be active or disabled")
    return status


def read_roles_from_secrets_file(path: Path) -> Dict[str, str]:
    """Load only the fingerprint -> role map from a secrets file.

    The full secrets file also contains raw API keys. This helper deliberately
    returns only the role map so callers never need to print or persist keys.
    """
    target = Path(path)
    try:
        payload = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"could not read secrets file: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("secrets file must contain a JSON object")
    raw_roles = payload.get("roles", {})
    if not isinstance(raw_roles, dict):
        raise ValueError("secrets file 'roles' must be a JSON object")
    roles: Dict[str, str] = {}
    for fingerprint, role in raw_roles.items():
        if not isinstance(fingerprint, str) or not fingerprint.strip():
            continue
        roles[fingerprint.strip()] = canonical_role(role)
    return roles


def check_role_consistency(
    active_memberships: Iterable[Mapping[str, Any]],
    secrets_roles: Mapping[str, str],
) -> List[Dict[str, Any]]:
    """Compare active tenancy memberships with the secrets-file role map.

    Returns one record per problem. A clean result is an empty list. Legacy
    ``member`` and canonical ``viewer`` are considered consistent.
    """
    problems: List[Dict[str, Any]] = []
    for membership in active_memberships:
        fingerprint = str(membership.get("identity_fingerprint") or "").strip()
        if not fingerprint:
            problems.append({
                "reason": "missing_membership_fingerprint",
                "membership_id": membership.get("membership_id"),
                "org_id": membership.get("org_id"),
            })
            continue
        try:
            tenancy_role = canonical_role(membership.get("role"))
        except ValueError:
            problems.append({
                "reason": "invalid_membership_role",
                "fingerprint": fingerprint,
                "membership_id": membership.get("membership_id"),
                "org_id": membership.get("org_id"),
                "role": membership.get("role"),
            })
            continue
        declared = secrets_roles.get(fingerprint)
        if declared is None:
            problems.append({
                "reason": "missing_secrets_role",
                "fingerprint": fingerprint,
                "membership_id": membership.get("membership_id"),
                "org_id": membership.get("org_id"),
                "tenancy_role": tenancy_role,
            })
            continue
        try:
            rbac_role = canonical_role(declared)
        except ValueError:
            problems.append({
                "reason": "invalid_secrets_role",
                "fingerprint": fingerprint,
                "membership_id": membership.get("membership_id"),
                "org_id": membership.get("org_id"),
                "role": declared,
            })
            continue
        if tenancy_role != rbac_role:
            problems.append({
                "reason": "role_mismatch",
                "fingerprint": fingerprint,
                "membership_id": membership.get("membership_id"),
                "org_id": membership.get("org_id"),
                "tenancy_role": tenancy_role,
                "rbac_role": rbac_role,
            })
    return problems


VALID_ROLE_INPUTS_SORTED = tuple(sorted(VALID_ROLE_INPUTS))
