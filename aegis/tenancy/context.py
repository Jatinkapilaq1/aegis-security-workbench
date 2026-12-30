"""Request-scoped tenancy context resolution.

Authentication establishes identity; membership resolution establishes org context.
No request-supplied org/role claims trusted. Fails closed on ambiguity/disabled.
"""
from typing import Any, Dict, Optional

from config import settings
from aegis.web import auth as auth_mod
from aegis.tenancy.store import get_store
from aegis.tenancy import (
    AmbiguousMembership,
    DisabledMembership,
    DisabledOrganization,
    MembershipNotFound,
)


def resolve_org_context(request) -> Dict[str, Any]:
    """Resolve org context for request. Returns dict with identity, org_id, membership_id, role.
    In anonymous/dev mode when enforcement off, returns anonymous context.
    """
    identity = auth_mod.current_identity(request)
    if identity == auth_mod.ANONYMOUS and not getattr(settings, "AUTH_ENFORCEMENT", False):
        return {"identity": identity, "org_id": None, "membership_id": None, "role": None, "anonymous": True}
    
    store = get_store()
    memberships = store.get_memberships_for_identity(identity)
    
    # Filter to active memberships in active orgs
    active = []
    for m in memberships:
        if m.get("status") != "active":
            continue
        if m.get("org_status") != "active":
            continue
        active.append(m)
    
    if not active:
        raise MembershipNotFound(f"No active membership for identity {identity}")
    if len(active) > 1:
        raise AmbiguousMembership(f"Ambiguous membership for identity {identity} ({len(active)} active memberships)")
    
    m = active[0]
    return {
        "identity": identity,
        "org_id": m["org_id"],
        "membership_id": m["membership_id"],
        "role": m["role"],
        "org_name": m.get("org_name"),
        "anonymous": False,
    }


def current_org(request) -> Optional[str]:
    try:
        ctx = resolve_org_context(request)
        return ctx.get("org_id")
    except Exception:
        if not getattr(settings, "AUTH_ENFORCEMENT", False) and auth_mod.current_identity(request) == auth_mod.ANONYMOUS:
            return None
        raise


def current_membership(request) -> Optional[str]:
    try:
        ctx = resolve_org_context(request)
        return ctx.get("membership_id")
    except Exception:
        if not getattr(settings, "AUTH_ENFORCEMENT", False) and auth_mod.current_identity(request) == auth_mod.ANONYMOUS:
            return None
        raise


def current_org_role(request) -> Optional[str]:
    try:
        ctx = resolve_org_context(request)
        return ctx.get("role")
    except Exception:
        if not getattr(settings, "AUTH_ENFORCEMENT", False) and auth_mod.current_identity(request) == auth_mod.ANONYMOUS:
            return None
        raise
