"""Audited tenancy lifecycle service.

This is the product-side lifecycle seam that the operator CLI now uses. Every
mutation goes through ``TenancyStore`` methods (never direct SQL) and appends a
security-relevant event to the same anchored audit ledger format used by the
application. The ledger path is derived from the tenancy DB's parent directory,
so an isolated ``--db`` automatically gets an isolated ledger and anchor.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional

from aegis.tenancy.roles import (
    canonical_role,
    check_role_consistency,
    validate_role,
)
from aegis.tenancy.store import TenancyStore


# Mirrors aegis.observability.audit._ANCHOR_OK_REASONS without importing a private name.
_ANCHOR_OK_REASONS = frozenset({"no_anchor", "anchor_behind"})


class TenancyLifecycle:
    """Canonical, audited lifecycle operations over one tenancy store."""

    def __init__(self, db_path: Path, actor: Optional[str] = None,
                 audit_ledger: Optional[Path] = None,
                 audit_anchor: Optional[Path] = None):
        self.db_path = Path(db_path)
        self.store = TenancyStore(db_path=self.db_path)
        self.actor = str(actor or os.getenv("AEGIS_TENANCY_ACTOR") or "operator-cli")
        self.audit_ledger = Path(audit_ledger) if audit_ledger else (
            self.db_path.parent / "audit" / "audit.jsonl")
        self.audit_anchor = Path(audit_anchor) if audit_anchor else None

    # ---- audit seam -------------------------------------------------------
    def _anchor_path(self) -> Path:
        from aegis.observability import audit
        if self.audit_anchor is not None:
            return self.audit_anchor
        return Path(audit.anchor_path_for(self.db_path.parent))

    def _audit_gate(self, event: str, *, org_id: Optional[str] = None,
                    subject: Optional[str] = None) -> None:
        """Verify the ledger before a mutation is allowed to start.

        An administrative change must not be committed when its audit trail cannot be
        trusted. The final append still happens after the store write, but this gate
        makes integrity failure a fail-closed preconditions failure rather than a
        successful operation with no attributable record.
        """
        from aegis.observability import audit

        status = audit.verify_against_anchor(self.audit_ledger, anchor=self._anchor_path())
        if not status["ok"] and status["reason"] not in _ANCHOR_OK_REASONS:
            raise ValueError("tenancy audit ledger failed anchor verification: "
                             + str(status["reason"]))

    def audit_denial(self, *, org_id: Optional[str], subject: Optional[str],
                     reason: str, path: str, fields: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Append an attributable administrative denial event (fingerprints only)."""
        self._audit_gate("tenancy.admin_denied", org_id=org_id, subject=subject)
        payload = dict(fields or {})
        payload.update({"reason": reason, "path": path})
        return self._audit("tenancy.admin_denied", org_id=org_id, subject=subject,
                           outcome="denied", fields=payload)

    def _audit(self, event: str, *, org_id: Optional[str] = None,
               subject: Optional[str] = None, outcome: str = "allowed",
               fields: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        from aegis.observability import audit

        anchor = self._anchor_path()
        status = audit.verify_against_anchor(self.audit_ledger, anchor=anchor)
        if not status["ok"] and status["reason"] not in _ANCHOR_OK_REASONS:
            raise ValueError("tenancy audit ledger failed anchor verification: "
                             + str(status["reason"]))
        record = audit.append(
            event, actor=self.actor, org_id=org_id, subject=subject,
            outcome=outcome, fields=fields or {}, path=self.audit_ledger)
        audit.write_anchor(record["hash"], record["seq"],
                           ledger=self.audit_ledger, path=anchor)
        return record

    # ---- organizations ----------------------------------------------------
    def create_organization(self, display_name: str) -> Dict[str, Any]:
        self._audit_gate("tenancy.org_create", subject=None)
        org = self.store.create_organization(display_name)
        self._audit("tenancy.org_create", org_id=org["org_id"],
                    subject=org["org_id"],
                    fields={"display_name": org["display_name"],
                            "status": org["status"]})
        return org

    def disable_organization(self, org_id: str) -> Dict[str, Any]:
        self._audit_gate("tenancy.org_disable", org_id=org_id, subject=org_id)
        org = self.store.disable_organization(org_id)
        self._audit("tenancy.org_disable", org_id=org_id, subject=org_id,
                    fields={"status": org["status"]})
        return org

    # ---- tenants ----------------------------------------------------------
    def create_tenant(self, org_id: str, display_name: str) -> Dict[str, Any]:
        self._audit_gate("tenancy.tenant_create", org_id=org_id)
        tenant = self.store.create_tenant(org_id, display_name)
        self._audit("tenancy.tenant_create", org_id=org_id,
                    subject=tenant["tenant_id"],
                    fields={"display_name": tenant["display_name"],
                            "status": tenant["status"]})
        return tenant

    def set_tenant_status(self, tenant_id: str, status: str) -> Dict[str, Any]:
        """Activate or disable one tenant through the canonical store seam."""
        event = "tenancy.tenant_activate" if status == "active" else "tenancy.tenant_disable"
        tenant = self.store.get_tenant(tenant_id)
        org_id = tenant["org_id"] if tenant else None
        self._audit_gate(event, org_id=org_id, subject=tenant_id)
        updated = (self.store.activate_tenant(tenant_id) if status == "active"
                   else self.store.disable_tenant(tenant_id))
        self._audit(event, org_id=updated["org_id"], subject=tenant_id,
                    fields={"status": updated["status"]})
        return updated

    def list_tenants(self, org_id: Optional[str] = None) -> List[Dict[str, Any]]:
        return self.store.list_tenants(org_id=org_id)

    def tenant_members(self, org_id: str, tenant_id: str) -> List[Dict[str, Any]]:
        return self.store.list_memberships(org_id=org_id, tenant_id=tenant_id)

    def onboard_organization(self, display_name: str, admin_fingerprint: str,
                             tenant_display_name: str) -> Dict[str, Any]:
        """Create an org, its first tenant and one explicit administrator identity.

        This is an in-product operation for an already authenticated administrator. It
        never generates or accepts a raw key, never self-assigns the caller, and records
        the whole workflow under the caller's fingerprint.
        """
        admin_fingerprint = str(admin_fingerprint or "").strip().lower()
        if not admin_fingerprint:
            raise ValueError("admin_fingerprint must not be empty")
        admin_role = canonical_role("admin")
        self._audit_gate("tenancy.onboarding_create", subject=admin_fingerprint)
        org = self.store.create_organization(display_name)
        tenant = self.store.create_tenant(org["org_id"], tenant_display_name)
        membership = self.store.create_membership(
            org["org_id"], admin_fingerprint, role=admin_role,
            tenant_id=tenant["tenant_id"])
        self._audit("tenancy.onboarding_create", org_id=org["org_id"],
                    subject=admin_fingerprint,
                    fields={"organization": org["org_id"],
                            "tenant": tenant["tenant_id"],
                            "membership": membership["membership_id"],
                            "role": admin_role,
                            "status": membership["status"]})
        return {"organization": org, "tenant": tenant,
                "membership": membership}

    # ---- memberships ------------------------------------------------------
    def active_membership(self, fingerprint: str) -> Optional[Dict[str, Any]]:
        found = [m for m in self.store.get_memberships_for_identity(fingerprint)
                 if m.get("status") == "active" and m.get("org_status") == "active"]
        return found[0] if found else None

    def create_membership(self, org_id: str, fingerprint: str,
                          role: str, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        role = validate_role(role)
        existing = self.active_membership(fingerprint)
        if existing:
            raise ValueError(
                "identity already has an active membership "
                f"({existing['membership_id']}@{existing['org_id']})")
        self._audit_gate("tenancy.member_add", org_id=org_id, subject=fingerprint)
        membership = self.store.create_membership(
            org_id, fingerprint, role=role, tenant_id=tenant_id)
        self._audit("tenancy.member_add", org_id=org_id,
                    subject=fingerprint,
                    fields={"membership_id": membership["membership_id"],
                            "role": canonical_role(role),
                            "tenant_id": tenant_id,
                            "status": membership["status"]})
        return membership

    def disable_membership(self, membership_id: str) -> Dict[str, Any]:
        membership = self.store.get_membership(membership_id)
        if membership is None:
            raise ValueError("membership not found")
        self._audit_gate("tenancy.member_disable",
                         org_id=membership["org_id"],
                         subject=membership["identity_fingerprint"])
        updated = self.store.disable_membership(membership_id)
        self._audit("tenancy.member_disable", org_id=updated["org_id"],
                    subject=updated["identity_fingerprint"],
                    fields={"membership_id": membership_id,
                            "status": updated["status"]})
        return updated

    def enable_membership(self, membership_id: str) -> Dict[str, Any]:
        membership = self.store.get_membership(membership_id)
        if membership is None:
            raise ValueError("membership not found")
        self._audit_gate("tenancy.member_reactivate",
                         org_id=membership["org_id"],
                         subject=membership["identity_fingerprint"])
        updated = self.store.enable_membership(membership_id)
        self._audit("tenancy.member_reactivate", org_id=updated["org_id"],
                    subject=updated["identity_fingerprint"],
                    fields={"membership_id": membership_id,
                            "status": updated["status"]})
        return updated

    def update_membership_role(self, membership_id: str, role: str) -> Dict[str, Any]:
        role = validate_role(role)
        membership = self.store.get_membership(membership_id)
        if membership is None:
            raise ValueError("membership not found")
        self._audit_gate("tenancy.member_role_change",
                         org_id=membership["org_id"],
                         subject=membership["identity_fingerprint"])
        updated = self.store.update_membership_role(membership_id, role)
        self._audit("tenancy.member_role_change", org_id=updated["org_id"],
                    subject=updated["identity_fingerprint"],
                    fields={"membership_id": membership_id,
                            "role": canonical_role(role)})
        return updated

    def assign_membership_tenant(self, membership_id: str,
                                 tenant_id: Optional[str]) -> Dict[str, Any]:
        membership = self.store.get_membership(membership_id)
        if membership is None:
            raise ValueError("membership not found")
        self._audit_gate("tenancy.member_tenant_assign",
                         org_id=membership["org_id"],
                         subject=membership["identity_fingerprint"])
        updated = self.store.assign_membership_tenant(membership_id, tenant_id)
        self._audit("tenancy.member_tenant_assign", org_id=updated["org_id"],
                    subject=updated["identity_fingerprint"],
                    fields={"membership_id": membership_id,
                            "tenant_id": updated["tenant_id"]})
        return updated

    def validate_onboarding(self, org_id: str) -> Dict[str, Any]:
        """Report whether tenancy roles and the current secrets snapshot agree."""
        from aegis import secrets as secrets_store
        report = self.check_role_consistency(dict(secrets_store.roles() or {}), org_id=org_id)
        return {"ok": report["ok"],
                "active_membership_count": report["active_membership_count"],
                "problems": report["problems"],
                "audited": True}

    # ---- consistency ------------------------------------------------------
    def check_role_consistency(self, secrets_roles: Mapping[str, str],
                               org_id: Optional[str] = None) -> Dict[str, Any]:
        self._audit_gate("tenancy.role_check", org_id=org_id)
        active = self.store.active_memberships()
        if org_id:
            active = [m for m in active if m.get("org_id") == org_id]
        problems = check_role_consistency(active, secrets_roles)
        self._audit("tenancy.role_check", org_id=org_id,
                    outcome="allowed" if not problems else "denied",
                    fields={"active_memberships": len(active),
                            "problems": len(problems),
                            "reasons": sorted({p["reason"] for p in problems})})
        return {
            "ok": not problems,
            "active_membership_count": len(active),
            "problems": problems,
        }

    def audit_events(self) -> List[Dict[str, Any]]:
        """Read the lifecycle ledger for this exact tenancy store."""
        from aegis.observability import audit
        if not self.audit_ledger.exists():
            return []
        return [entry for entry in audit.entries(path=self.audit_ledger)
                if str(entry.get("event", "")).startswith("tenancy.")]
