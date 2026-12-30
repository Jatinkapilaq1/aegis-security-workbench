"""Read-only tenancy deployment preflight and restore validation.

Checks are explicit-path only: callers pass a data root (or snapshot root), so
tests and isolated labs never touch the product tenancy DB. The production
enforcement helper is a no-op outside production, matching the existing
deployment guard's Apple Rule.

No raw API key is read or returned here. Only fingerprints and role names appear
in problem messages.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from config import settings
from aegis import secrets as secrets_store
from aegis.tenancy.roles import canonical_role, check_role_consistency
from aegis.tenancy.store import SCHEMA_VERSION


Problem = Tuple[str, str]

_REQUIRED_TABLES = frozenset({
    "organizations", "tenants", "memberships", "preferences", "meta",
})


class TenancyPreflightError(Exception):
    """Production tenancy preflight refusal. Messages name rules, never values."""


def tenancy_db_path(data_root=None) -> Path:
    root = Path(data_root) if data_root is not None else Path(settings.DATA_DIR)
    return root / "tenancy.db"


def _connect_readonly(db: Path):
    # mode=ro guarantees preflight can never create or mutate a tenancy DB.
    uri = Path(db).resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    return conn


def validate_tenancy(data_root=None, *, secrets_roles=None) -> List[Problem]:
    """Return ``(rule, message)`` problems for one explicit data root.

    Validates DB presence/schema, an active bootstrap org, one unambiguous active
    admin identity, and agreement between tenancy memberships and the current
    secrets-file RBAC role map. Callers may pass an explicitly loaded, read-only
    `secrets_roles` map; otherwise the live secrets store is used. An empty result
    means the tenancy posture is safe.
    """
    problems: List[Problem] = []
    db = tenancy_db_path(data_root)
    if not db.is_file():
        return [("tenancy_db_missing",
                 "tenancy database is missing; bootstrap an organization with "
                 "tools/tenancy_admin.py before starting production")]

    try:
        conn = _connect_readonly(db)
    except sqlite3.Error as exc:
        return [("tenancy_db_unreadable",
                 f"tenancy database could not be opened read-only ({exc})")]

    try:
        tables = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        missing = sorted(_REQUIRED_TABLES - tables)
        if missing:
            problems.append((
                "tenancy_schema_missing_tables",
                "tenancy schema is missing required tables: " + ", ".join(missing)))
            return problems

        version_row = conn.execute(
            "SELECT value FROM meta WHERE key='schema_version'").fetchone()
        version = str(version_row[0]) if version_row else ""
        if version != str(SCHEMA_VERSION):
            problems.append((
                "tenancy_schema_version",
                f"tenancy schema version is {version or 'unset'}; expected "
                f"{SCHEMA_VERSION}"))

        active_orgs = int(conn.execute(
            "SELECT COUNT(*) FROM organizations WHERE status='active'").fetchone()[0])
        if active_orgs < 1:
            problems.append((
                "tenancy_no_active_org",
                "no active organization exists; bootstrap is incomplete"))

        rows = conn.execute(
            "SELECT m.membership_id, m.org_id, m.identity_fingerprint, m.role, "
            "m.status, o.status AS org_status "
            "FROM memberships m JOIN organizations o ON o.org_id = m.org_id "
            "WHERE m.status='active' AND o.status='active' "
            "ORDER BY m.created_at").fetchall()
        active: List[Dict[str, Any]] = [dict(row) for row in rows]

        admin_fingerprints = set()
        for row in active:
            try:
                role = canonical_role(row.get("role"))
            except ValueError:
                problems.append((
                    "tenancy_invalid_role",
                    f"membership {row.get('membership_id')} has an unknown role"))
                continue
            if role == "admin":
                admin_fingerprints.add(str(row.get("identity_fingerprint") or ""))
        if not admin_fingerprints:
            problems.append((
                "tenancy_no_active_admin",
                "no active membership has the tenancy admin role"))

        ambiguous = conn.execute(
            "SELECT identity_fingerprint, COUNT(*) AS n FROM memberships "
            "WHERE status='active' GROUP BY identity_fingerprint HAVING n > 1").fetchall()
        if ambiguous:
            problems.append((
                "tenancy_ambiguous_active_membership",
                f"{len(ambiguous)} identities have multiple active memberships"))
    finally:
        conn.close()

    roles_map = (dict(secrets_roles) if secrets_roles is not None
                 else dict(secrets_store.roles() or {}))
    secrets_admin = False
    for fingerprint in admin_fingerprints:
        declared = roles_map.get(fingerprint)
        if declared is None:
            continue
        try:
            if canonical_role(declared) == "admin":
                secrets_admin = True
                break
        except ValueError:
            continue
    if admin_fingerprints and not secrets_admin:
        problems.append((
            "tenancy_secrets_admin_missing",
            "no tenancy admin fingerprint has an explicit admin role in the "
            "current secrets file"))

    if roles_map:
        for problem in check_role_consistency(active, roles_map):
            reason = str(problem.get("reason") or "role_inconsistent")
            fingerprint = str(problem.get("fingerprint") or
                              problem.get("membership_id") or "unknown")
            problems.append((f"tenancy_{reason}",
                             f"role consistency failed for {fingerprint} ({reason})"))

    return problems


def validate_and_enforce(data_root=None, *, secrets_roles=None) -> List[Problem]:
    """Fail closed in production; no-op in development (Apple Rule)."""
    if getattr(settings, "AEGIS_ENV", "development") != "production":
        return []
    problems = validate_tenancy(data_root, secrets_roles=secrets_roles)
    if problems:
        rules = [rule for rule, _ in problems]
        raise TenancyPreflightError(
            f"production tenancy preflight refused ({len(problems)} rules): "
            + "; ".join(rules))
    return problems
