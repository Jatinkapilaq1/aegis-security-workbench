"""Authenticated, organization-scoped tenancy administration API.

This module contains the in-product lifecycle surface for an already bootstrapped
organization. It deliberately reuses the product's existing authentication,
RBAC, tenancy-context middleware, canonical role authority and anchored audit
ledger; it does not create a parallel role authority.

Bootstrap note
--------------
Creating the *first* organization and its first admin membership remains an
operator bootstrap step (`tools/tenancy_admin.py`). That is intentional: under
enforcement a caller with no membership is rejected before any `/api/*` handler
runs, so an HTTP bootstrap endpoint would require weakening the middleware gate.
Every subsequent org/tenant/member lifecycle operation is available here.

Install from `aegis.web.server` with::

    admin_api.install(app, _require_org_admin)

The dependency is injected rather than imported, avoiding a circular import and
keeping one authority for the RBAC-admin + tenancy-org-admin boundary.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import HTTPException, Request
from pydantic import BaseModel
from starlette.exceptions import HTTPException as StarletteHTTPException

from aegis import secrets as secrets_store
from aegis.tenancy.roles import canonical_role, validate_role
from aegis.tenancy.service import TenancyLifecycle
from aegis.tenancy.store import get_store
from aegis.web import auth as auth_mod


_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{16}$")


class MemberCreate(BaseModel):
    """Body for adding a membership. Accepts only a fingerprint, never a key."""

    fingerprint: str
    role: str = "viewer"
    tenant_id: Optional[str] = None


class RoleUpdate(BaseModel):
    """Body for changing a membership role."""

    role: str


class TenantCreate(BaseModel):
    """Body for provisioning one tenant inside the caller's organization."""

    display_name: str


class TenantAssign(BaseModel):
    """Body for setting or clearing a membership's tenant scope."""

    tenant_id: Optional[str] = None


class OrganizationCreate(BaseModel):
    """Repeatable in-product onboarding of another organization.

    The administrator identity must already exist in the RBAC secrets role map.
    No raw key is accepted or returned.
    """

    display_name: str
    tenant_display_name: str
    admin_fingerprint: str


def _fingerprint(value: Any) -> str:
    fp = str(value or "").strip().lower()
    if not _FINGERPRINT_RE.fullmatch(fp):
        raise HTTPException(
            status_code=400,
            detail="fingerprint must be the 16-hex-character identity fingerprint",
        )
    return fp


def _role(value: Any) -> str:
    try:
        return validate_role(value)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _display_name(value: Any, label: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise HTTPException(status_code=400, detail=f"{label} must not be empty")
    return text


def _raise_lifecycle_error(exc: Exception) -> None:
    """Map lifecycle failures to stable HTTP errors without echoing secrets."""
    text = str(exc)
    if "already has an active membership" in text or "already exists" in text.lower():
        status_code = 409
    elif "not found" in text.lower():
        status_code = 404
    elif "disabled" in text.lower():
        status_code = 409
    else:
        status_code = 400
    raise HTTPException(status_code=status_code, detail=text) from exc


def install(app, require_org_admin) -> None:
    """Register the admin API routes on ``app`` using the supplied auth guard."""

    def _audit_denial(lifecycle: TenancyLifecycle, request: Request, reason: str,
                      *, status_code: int = 403, detail: Optional[str] = None,
                      org_id: Optional[str] = None, subject: Optional[str] = None,
                      fields: Optional[Dict[str, Any]] = None) -> None:
        try:
            lifecycle.audit_denial(
                org_id=org_id, subject=subject, reason=reason,
                path=request.url.path, fields=fields)
        except Exception as exc:
            # A denial that cannot be recorded is a fail-closed condition. Never
            # return a success or a detailed backend error to the caller.
            raise HTTPException(
                status_code=500, detail="Internal Server Error") from exc
        raise HTTPException(
            status_code=status_code,
            detail=detail or "Forbidden: administrative operation denied")

    def _context(request: Request):
        actor = auth_mod.current_identity(request)
        lifecycle = TenancyLifecycle(
            Path(get_store().db_path), actor=actor)
        try:
            org_id = require_org_admin(request)
        except (HTTPException, StarletteHTTPException) as exc:
            # The guard may deny before this function has resolved `org_id`. Recover the
            # server-resolved organization from request state so the denial is still
            # attributable and visible in that organization's audit history. Client
            # org claims are never consulted.
            try:
                guard_org = auth_mod.normalize_org_id(
                    getattr(request.state, "org_id", None))
            except Exception:
                guard_org = None
            _audit_denial(lifecycle, request, "admin_guard_denied",
                          org_id=guard_org,
                          status_code=exc.status_code, detail=str(exc.detail),
                          subject=actor if actor != auth_mod.ANONYMOUS else None)
            raise
        if not org_id or actor == auth_mod.ANONYMOUS:
            _audit_denial(lifecycle, request, "no_server_org_context",
                          subject=None if actor == auth_mod.ANONYMOUS else actor)

        # Re-resolve authority from the canonical store rather than trusting only
        # middleware state. An ambiguous, disabled or inconsistent membership never
        # reaches a mutation.
        memberships = [m for m in lifecycle.store.get_memberships_for_identity(actor)
                       if m.get("org_id") == org_id
                       and m.get("status") == "active"
                       and m.get("org_status") == "active"]
        if len(memberships) != 1:
            _audit_denial(lifecycle, request, "ambiguous_or_inactive_admin_membership",
                          org_id=org_id, subject=actor,
                          fields={"active_membership_count": len(memberships)})
        try:
            store_role = canonical_role(memberships[0].get("role"))
            state_role = canonical_role(getattr(request.state, "org_role", None))
        except (ValueError, TypeError):
            _audit_denial(lifecycle, request, "invalid_authorization_state",
                          org_id=org_id, subject=actor)
        if store_role != "admin" or state_role != "admin":
            _audit_denial(lifecycle, request, "admin_role_required",
                          org_id=org_id, subject=actor,
                          fields={"tenancy_role": store_role,
                                  "request_role": state_role})
        declared = secrets_store.roles().get(actor)
        try:
            declared_role = canonical_role(declared) if declared is not None else None
        except ValueError:
            declared_role = None
        if declared_role != "admin":
            _audit_denial(lifecycle, request, "rbac_admin_role_required",
                          org_id=org_id, subject=actor)
        return org_id, lifecycle, actor

    def _tenant_in_org(lifecycle: TenancyLifecycle, tenant_id: str,
                       org_id: str) -> Dict[str, Any]:
        tenant = lifecycle.store.get_tenant(str(tenant_id or "").strip())
        if tenant is None or tenant.get("org_id") != org_id:
            # Same 404 for unknown and out-of-org ids: no cross-tenant existence oracle.
            raise HTTPException(status_code=404, detail="Tenant not found")
        return tenant

    def _membership_in_org(lifecycle: TenancyLifecycle, membership_id: str,
                           org_id: str) -> Dict[str, Any]:
        membership = lifecycle.store.get_membership(str(membership_id or "").strip())
        if membership is None or membership.get("org_id") != org_id:
            # Same 404 for unknown and out-of-org ids: no cross-tenant existence oracle.
            raise HTTPException(status_code=404, detail="Membership not found")
        return membership

    def _assert_not_self(lifecycle: TenancyLifecycle, request: Request,
                         membership: Dict[str, Any], actor: str,
                         org_id: str, action: str) -> None:
        if membership.get("identity_fingerprint") == actor:
            _audit_denial(lifecycle, request, "self_membership_change_denied",
                          org_id=org_id, subject=actor,
                          detail=f"Forbidden: cannot {action} the caller's own membership")

    def _assert_assignable(lifecycle: TenancyLifecycle, request: Request,
                           *, org_id: str, actor: str, fingerprint: str,
                           role: str) -> str:
        canonical = canonical_role(role)
        if canonical == "admin":
            declared = secrets_store.roles().get(fingerprint)
            try:
                declared_role = canonical_role(declared) if declared is not None else None
            except ValueError:
                declared_role = None
            if declared_role != "admin":
                _audit_denial(lifecycle, request, "admin_escalation_denied",
                              org_id=org_id, subject=fingerprint,
                              detail=("Forbidden: configure an explicit RBAC admin role "
                                      "for this fingerprint before assigning tenancy admin"))
        if fingerprint == actor and canonical != "admin":
            _audit_denial(lifecycle, request, "self_downgrade_denied",
                          org_id=org_id, subject=actor,
                          detail="Forbidden: cannot downgrade the caller's own admin role")
        return canonical

    @app.get("/api/admin/organizations")
    def admin_list_organizations(request: Request):
        org_id, lifecycle, _actor = _context(request)
        rows = [row for row in lifecycle.store.list_organizations()
                if row.get("org_id") == org_id]
        return {"organizations": rows}

    @app.post("/api/admin/organizations", status_code=201)
    def admin_create_organization(request: Request, payload: OrganizationCreate):
        org_id, lifecycle, actor = _context(request)
        display_name = _display_name(payload.display_name, "display_name")
        tenant_name = _display_name(payload.tenant_display_name, "tenant_display_name")
        fp = _fingerprint(payload.admin_fingerprint)
        if fp == actor:
            _audit_denial(lifecycle, request, "ambiguous_onboarding_admin",
                          org_id=org_id, subject=fp,
                          detail="Forbidden: onboarding a second organization for the "
                                 "caller would create an ambiguous active membership")
        _assert_assignable(lifecycle, request, org_id=org_id, actor=actor,
                           fingerprint=fp, role="admin")
        try:
            onboarding = lifecycle.onboard_organization(display_name, fp, tenant_name)
        except ValueError as exc:
            _raise_lifecycle_error(exc)
        return {
            "onboarding": onboarding,
            "status": "provisioned",
            "next_steps": [
                "Grant the matching admin role to the fingerprint in the RBAC secrets file.",
                "Sign in as that identity and run access validation before use.",
            ],
        }

    @app.get("/api/admin/overview")
    def admin_overview(request: Request, tenant_id: Optional[str] = None):
        org_id, lifecycle, _actor = _context(request)
        if tenant_id:
            _tenant_in_org(lifecycle, tenant_id, org_id)
        role_report = lifecycle.check_role_consistency(
            dict(secrets_store.roles() or {}), org_id=org_id)
        return {
            "organization": [row for row in lifecycle.store.list_organizations()
                             if row.get("org_id") == org_id],
            "tenants": lifecycle.list_tenants(org_id),
            "members": lifecycle.store.list_memberships(
                org_id=org_id, tenant_id=tenant_id),
            "role_check": {"ok": role_report["ok"],
                           "active_membership_count": role_report["active_membership_count"],
                           "problems": role_report["problems"]},
            "audit": list(reversed(lifecycle.audit_events()))[:100],
            "onboarding_guidance": {
                "fingerprint_only": True,
                "secure_fingerprint_command": (
                    "python tools/tenancy_admin.py fingerprint --key-env VAR"),
                "note": "Never paste an API key into the workspace; only the 16-hex "
                        "fingerprint is accepted.",
            },
        }

    @app.get("/api/admin/tenants")
    def admin_list_tenants(request: Request):
        org_id, lifecycle, _actor = _context(request)
        return {"tenants": lifecycle.list_tenants(org_id)}

    @app.post("/api/admin/tenants", status_code=201)
    def admin_create_tenant(request: Request, payload: TenantCreate):
        org_id, lifecycle, _actor = _context(request)
        display_name = _display_name(payload.display_name, "display_name")
        try:
            return lifecycle.create_tenant(org_id, display_name)
        except ValueError as exc:
            _raise_lifecycle_error(exc)

    @app.post("/api/admin/tenants/{tenant_id}/disable")
    def admin_disable_tenant(request: Request, tenant_id: str):
        org_id, lifecycle, _actor = _context(request)
        _tenant_in_org(lifecycle, tenant_id, org_id)
        try:
            return lifecycle.set_tenant_status(tenant_id, "disabled")
        except ValueError as exc:
            _raise_lifecycle_error(exc)

    @app.post("/api/admin/tenants/{tenant_id}/activate")
    def admin_activate_tenant(request: Request, tenant_id: str):
        org_id, lifecycle, _actor = _context(request)
        _tenant_in_org(lifecycle, tenant_id, org_id)
        try:
            return lifecycle.set_tenant_status(tenant_id, "active")
        except ValueError as exc:
            _raise_lifecycle_error(exc)

    @app.get("/api/admin/tenants/{tenant_id}/members")
    def admin_tenant_members(request: Request, tenant_id: str):
        org_id, lifecycle, _actor = _context(request)
        _tenant_in_org(lifecycle, tenant_id, org_id)
        return {"members": lifecycle.tenant_members(org_id, tenant_id)}

    @app.get("/api/admin/members")
    def admin_list_members(request: Request, tenant_id: Optional[str] = None):
        org_id, lifecycle, _actor = _context(request)
        if tenant_id:
            _tenant_in_org(lifecycle, tenant_id, org_id)
        return {"members": lifecycle.store.list_memberships(
            org_id=org_id, tenant_id=tenant_id)}

    @app.post("/api/admin/members", status_code=201)
    def admin_add_member(request: Request, payload: MemberCreate):
        org_id, lifecycle, actor = _context(request)
        fp = _fingerprint(payload.fingerprint)
        role = _role(payload.role)
        _assert_assignable(lifecycle, request, org_id=org_id, actor=actor,
                           fingerprint=fp, role=role)
        tenant_id: Optional[str] = None
        if payload.tenant_id:
            tenant_id = _tenant_in_org(lifecycle, payload.tenant_id, org_id)["tenant_id"]
        try:
            return lifecycle.create_membership(org_id, fp, role=role,
                                               tenant_id=tenant_id)
        except ValueError as exc:
            _raise_lifecycle_error(exc)

    @app.patch("/api/admin/members/{membership_id}")
    def admin_change_member_role(request: Request, membership_id: str,
                                 payload: RoleUpdate):
        org_id, lifecycle, actor = _context(request)
        membership = _membership_in_org(lifecycle, membership_id, org_id)
        _assert_not_self(lifecycle, request, membership, actor, org_id,
                         "change the role of")
        if membership.get("status") != "active":
            _audit_denial(lifecycle, request, "disabled_membership_change_denied",
                          org_id=org_id,
                          subject=membership.get("identity_fingerprint"),
                          detail="Forbidden: reactivate the membership before changing it")
        role = _role(payload.role)
        _assert_assignable(lifecycle, request, org_id=org_id, actor=actor,
                           fingerprint=membership["identity_fingerprint"], role=role)
        try:
            return lifecycle.update_membership_role(membership_id, role)
        except ValueError as exc:
            _raise_lifecycle_error(exc)

    @app.post("/api/admin/members/{membership_id}/disable")
    def admin_disable_member(request: Request, membership_id: str):
        org_id, lifecycle, actor = _context(request)
        membership = _membership_in_org(lifecycle, membership_id, org_id)
        _assert_not_self(lifecycle, request, membership, actor, org_id, "disable")
        try:
            return lifecycle.disable_membership(membership_id)
        except ValueError as exc:
            _raise_lifecycle_error(exc)

    @app.post("/api/admin/members/{membership_id}/reactivate")
    def admin_reactivate_member(request: Request, membership_id: str):
        org_id, lifecycle, actor = _context(request)
        membership = _membership_in_org(lifecycle, membership_id, org_id)
        _assert_not_self(lifecycle, request, membership, actor, org_id, "reactivate")
        try:
            return lifecycle.enable_membership(membership_id)
        except ValueError as exc:
            _raise_lifecycle_error(exc)

    @app.post("/api/admin/members/{membership_id}/tenant")
    def admin_assign_member_tenant(request: Request, membership_id: str,
                                   payload: TenantAssign):
        org_id, lifecycle, actor = _context(request)
        membership = _membership_in_org(lifecycle, membership_id, org_id)
        _assert_not_self(lifecycle, request, membership, actor, org_id,
                         "reassign the tenant of")
        tenant_id: Optional[str] = None
        if payload.tenant_id:
            tenant_id = _tenant_in_org(lifecycle, payload.tenant_id, org_id)["tenant_id"]
        try:
            return lifecycle.assign_membership_tenant(membership_id, tenant_id)
        except ValueError as exc:
            _raise_lifecycle_error(exc)

    @app.post("/api/admin/organizations/{org_id}/disable")
    def admin_disable_organization(request: Request, org_id: str):
        caller_org, lifecycle, _actor = _context(request)
        if str(org_id or "").strip() != caller_org:
            _audit_denial(lifecycle, request, "cross_org_disable_denied",
                          org_id=caller_org, subject=org_id,
                          status_code=404, detail="Organization not found")
        try:
            return lifecycle.disable_organization(caller_org)
        except ValueError as exc:
            _raise_lifecycle_error(exc)

    @app.get("/api/admin/role-check")
    def admin_role_check(request: Request):
        org_id, lifecycle, _actor = _context(request)
        report = lifecycle.check_role_consistency(
            dict(secrets_store.roles() or {}), org_id=org_id)
        return {"ok": report["ok"],
                "active_membership_count": report["active_membership_count"],
                "problems": report["problems"]}

    @app.get("/api/admin/onboarding/validate")
    def admin_validate_onboarding(request: Request):
        org_id, lifecycle, _actor = _context(request)
        return lifecycle.validate_onboarding(org_id)

    @app.get("/api/admin/audit")
    def admin_audit(request: Request, limit: int = 100):
        org_id, lifecycle, _actor = _context(request)
        limit = max(1, min(int(limit), 500))
        events = [event for event in lifecycle.audit_events()
                  if event.get("org_id") == org_id]
        return {"events": list(reversed(events))[:limit]}
