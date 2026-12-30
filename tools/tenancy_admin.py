"""Operator CLI: provision AEGIS organizations and memberships.

Why this exists
---------------
Under ``AEGIS_AUTH=true`` (or ``AEGIS_ENV=production``) every protected request
resolves an organization membership from the authenticated identity. A fresh install
has no organizations, so *every* authenticated request fails closed with "no active
membership". Before this CLI there was no supported way to create the first
organization without writing Python by hand.

Scope and safety
----------------
* All mutations go through :class:`aegis.tenancy.service.TenancyLifecycle`, which
  uses product ``TenancyStore`` methods and appends anchored audit events. The CLI
  performs no direct SQL writes.
* Role names come from the canonical tenancy/RBAC vocabulary. The historical
  ``member`` spelling is accepted as ``viewer`` for backward compatibility.
* Never accepts an API key on the command line (that would leak into shell history
  and process listings). Supply ``--key-env VAR`` and export the key in the
  environment, or pass a precomputed ``--fingerprint``.
* Prints fingerprints, never secrets. The RBAC role lives in the secrets file
  (``AEGIS_SECRETS_FILE``); this CLI prints the fingerprint to use there.
* One active membership per identity is enforced by the request resolver, so adding
  a second organization for the same identity is refused unless the existing
  membership is disabled first.

Usage
-----
    python tools/tenancy_admin.py upgrade
    python tools/tenancy_admin.py org-create --name "Acme Security"
    python tools/tenancy_admin.py tenant-create --org-id <id> --name "Acme Test Tenant"
    python tools/tenancy_admin.py member-add --org-id <id> --key-env AEGIS_API_KEY --role admin
    python tools/tenancy_admin.py member-role --membership-id <id> --role operator
    python tools/tenancy_admin.py show --org-id <id>
    python tools/tenancy_admin.py member-disable --membership-id <id>
    python tools/tenancy_admin.py org-disable --org-id <id>
    python tools/tenancy_admin.py role-check --secrets-file <AEGIS_SECRETS_FILE>
    python tools/tenancy_admin.py fingerprint --key-env AEGIS_API_KEY

Every command accepts ``--db PATH`` (default: ``<AEGIS_DATA_DIR>/tenancy.db``) and
an optional ``--actor`` audit actor (default: ``$AEGIS_TENANCY_ACTOR`` or
``operator-cli``).
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

# Allow `python tools/tenancy_admin.py ...` from the repository root: sys.path[0] is the
# tools directory, not the repository, so the product packages would not import.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from aegis.tenancy import roles as tenancy_roles  # noqa: E402
from aegis.tenancy.store import SCHEMA_VERSION, TenancyStore  # noqa: E402

ROLE_CHOICES = tenancy_roles.ROLES


def _default_db() -> Path:
    from config import settings
    return Path(getattr(settings, "DATA_DIR", Path("data"))) / "tenancy.db"


def _lifecycle(args) -> Any:
    from aegis.tenancy.service import TenancyLifecycle
    return TenancyLifecycle(args.db, actor=getattr(args, "actor", None))


def _fingerprint(key: str) -> str:
    from aegis.web.auth import fingerprint
    return fingerprint(key)


def _key_from_env(name: Optional[str]) -> str:
    if not name:
        raise SystemExit("error: --key-env is required (export the key in that variable)")
    value = os.environ.get(name, "")
    if not value.strip():
        raise SystemExit(f"error: environment variable {name} is empty or unset")
    return value.strip()


def _resolve_fingerprint(args) -> str:
    if getattr(args, "fingerprint", None):
        return str(args.fingerprint).strip()
    return _fingerprint(_key_from_env(getattr(args, "key_env", None)))


def _readonly_rows(db: Path, sql: str, params: tuple = ()) -> List[Dict[str, Any]]:
    """Read-only helper for listing. Does not create the database or write audit."""
    if not Path(db).exists():
        return []
    uri = Path(db).resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]
    finally:
        conn.close()


def _fail(exc: Exception) -> None:
    raise SystemExit(f"error: {exc}")


def cmd_fingerprint(args) -> int:
    print(_resolve_fingerprint(args))
    return 0


def cmd_org_create(args) -> int:
    name = str(args.name or "").strip()
    if not name:
        raise SystemExit("error: --name must not be empty")
    try:
        org = _lifecycle(args).create_organization(name)
    except Exception as exc:
        _fail(exc)
    print(json.dumps(org, indent=2))
    print(f"\norganization created: {org['org_id']}", file=sys.stderr)
    print("next: add a membership with `member-add --org-id "
          f"{org['org_id']} --key-env VAR --role admin`", file=sys.stderr)
    return 0


def cmd_upgrade(args) -> int:
    """Idempotently create/upgrade the canonical tenancy schema for an explicit DB."""
    TenancyStore(db_path=args.db)
    print(json.dumps({"status": "ok", "schema_version": SCHEMA_VERSION,
                      "db": str(args.db)}, indent=2))
    return 0


def cmd_tenant_create(args) -> int:
    name = str(args.name or "").strip()
    if not name:
        raise SystemExit("error: --name must not be empty")
    try:
        tenant = _lifecycle(args).create_tenant(args.org_id, name)
    except Exception as exc:
        _fail(exc)
    print(json.dumps(tenant, indent=2))
    print(f"\ntenant created: {tenant['tenant_id']}", file=sys.stderr)
    return 0


def cmd_tenant_status(args) -> int:
    try:
        tenant = _lifecycle(args).set_tenant_status(
            args.tenant_id, "active" if args.activate else "disabled")
    except Exception as exc:
        _fail(exc)
    print(f"tenant {tenant['status']}: {tenant['tenant_id']}")
    return 0


def cmd_member_add(args) -> int:
    try:
        role = tenancy_roles.validate_role(str(args.role or "").strip())
    except ValueError as exc:
        raise SystemExit(f"error: {exc}")
    identity = _resolve_fingerprint(args)
    if not identity:
        raise SystemExit("error: could not resolve an identity fingerprint")
    try:
        membership = _lifecycle(args).create_membership(
            args.org_id, identity, role=role,
            tenant_id=getattr(args, "tenant_id", None))
    except Exception as exc:
        _fail(exc)
    print(json.dumps(membership, indent=2))
    print("\nnext: grant the matching RBAC role in the secrets file "
          f"(AEGIS_SECRETS_FILE): \"roles\": {{\"{identity}\": \"{tenancy_roles.canonical_role(role)}\"}}",
          file=sys.stderr)
    return 0


def cmd_member_role(args) -> int:
    try:
        role = tenancy_roles.validate_role(str(args.role or "").strip())
    except ValueError as exc:
        raise SystemExit(f"error: {exc}")
    try:
        membership = _lifecycle(args).update_membership_role(args.membership_id, role)
    except Exception as exc:
        _fail(exc)
    print(json.dumps(membership, indent=2))
    print("\nremember to update the matching RBAC role in the secrets file "
          f"(AEGIS_SECRETS_FILE): \"roles\": {{\"{membership['identity_fingerprint']}\": "
          f"\"{tenancy_roles.canonical_role(role)}\"}}", file=sys.stderr)
    return 0


def cmd_show(args) -> int:
    orgs = _readonly_rows(
        args.db,
        "SELECT org_id, display_name, status, created_at FROM organizations ORDER BY created_at",
    )
    if args.org_id:
        orgs = [o for o in orgs if o["org_id"] == args.org_id]
    if not orgs:
        print("no organizations")

    for org in orgs:
        tenants = _readonly_rows(
            args.db,
            "SELECT tenant_id, display_name, status, created_at "
            "FROM tenants WHERE org_id = ? ORDER BY created_at",
            (org["org_id"],),
        )
        members = _readonly_rows(
            args.db,
            "SELECT membership_id, identity_fingerprint, role, status, tenant_id, created_at "
            "FROM memberships WHERE org_id = ? ORDER BY created_at",
            (org["org_id"],),
        )
        org["tenants"] = tenants
        org["memberships"] = members
    print(json.dumps(orgs, indent=2))
    return 0


def cmd_member_disable(args) -> int:
    try:
        membership = _lifecycle(args).disable_membership(args.membership_id)
    except Exception as exc:
        _fail(exc)
    print(f"membership disabled: {membership['membership_id']}")
    return 0


def cmd_org_disable(args) -> int:
    try:
        org = _lifecycle(args).disable_organization(args.org_id)
    except Exception as exc:
        _fail(exc)
    print(f"organization disabled: {org['org_id']}")
    return 0


def cmd_role_check(args) -> int:
    try:
        roles = tenancy_roles.read_roles_from_secrets_file(args.secrets_file)
    except Exception as exc:
        _fail(exc)
    try:
        report = _lifecycle(args).check_role_consistency(roles)
    except Exception as exc:
        _fail(exc)
    report["secrets_file"] = str(args.secrets_file)
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tenancy_admin",
        description="Provision AEGIS organizations and memberships (operator CLI).",
    )
    parser.add_argument("--db", type=Path, default=_default_db(),
                        help="tenancy database path (default: <AEGIS_DATA_DIR>/tenancy.db)")
    parser.add_argument("--actor", default=None,
                        help="audit actor fingerprint (default: $AEGIS_TENANCY_ACTOR or operator-cli)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("upgrade", help="create or upgrade the tenancy schema for --db")
    p.set_defaults(func=cmd_upgrade)

    p = sub.add_parser("org-create", help="create an organization")
    p.add_argument("--name", required=True, help="display name")
    p.set_defaults(func=cmd_org_create)

    p = sub.add_parser("tenant-create", help="create a tenant in an organization")
    p.add_argument("--org-id", required=True)
    p.add_argument("--name", required=True, help="display name")
    p.set_defaults(func=cmd_tenant_create)

    p = sub.add_parser("tenant-disable", help="disable a tenant")
    p.add_argument("--tenant-id", required=True)
    p.set_defaults(func=cmd_tenant_status, activate=False)

    p = sub.add_parser("tenant-activate", help="reactivate a tenant")
    p.add_argument("--tenant-id", required=True)
    p.set_defaults(func=cmd_tenant_status, activate=True)

    p = sub.add_parser("member-add", help="add a membership for an identity")
    p.add_argument("--org-id", required=True)
    p.add_argument("--key-env", help="environment variable holding the API key")
    p.add_argument("--fingerprint", help="precomputed identity fingerprint")
    p.add_argument("--role", default="viewer", choices=ROLE_CHOICES)
    p.add_argument("--tenant-id", help="optional tenant scope inside the organization")
    p.set_defaults(func=cmd_member_add)

    p = sub.add_parser("member-role", help="change an existing membership role")
    p.add_argument("--membership-id", required=True)
    p.add_argument("--role", required=True, choices=ROLE_CHOICES)
    p.set_defaults(func=cmd_member_role)

    p = sub.add_parser("show", help="list organizations and memberships")
    p.add_argument("--org-id", help="restrict to one organization")
    p.set_defaults(func=cmd_show)

    p = sub.add_parser("member-disable", help="disable a membership")
    p.add_argument("--membership-id", required=True)
    p.set_defaults(func=cmd_member_disable)

    p = sub.add_parser("org-disable", help="disable an organization")
    p.add_argument("--org-id", required=True)
    p.set_defaults(func=cmd_org_disable)

    p = sub.add_parser("role-check", help="verify membership and secrets-file roles agree")
    p.add_argument("--secrets-file", type=Path, required=True,
                   help="AEGIS secrets JSON file (only the role map is read)")
    p.set_defaults(func=cmd_role_check)

    p = sub.add_parser("fingerprint", help="print the identity fingerprint for a key")
    p.add_argument("--key-env", help="environment variable holding the API key")
    p.add_argument("--fingerprint", help="echo a precomputed fingerprint")
    p.set_defaults(func=cmd_fingerprint)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":  # pragma: no cover - CLI entry point
    raise SystemExit(main())
