"""AEGIS tenancy foundation (persistent organizations and memberships).

Server-controlled; no public signup. Identity is resolved from authenticated
API keys only. Raw keys are never stored.
"""


class TenancyError(Exception):
    pass


class OrganizationNotFound(TenancyError):
    pass


class MembershipNotFound(TenancyError):
    pass


class AmbiguousMembership(TenancyError):
    pass


class DisabledOrganization(TenancyError):
    pass


class DisabledMembership(TenancyError):
    pass


from aegis.tenancy.store import TenancyStore, get_store
from aegis.tenancy.context import current_org, current_membership, current_org_role

__all__ = [
    "TenancyError",
    "OrganizationNotFound",
    "MembershipNotFound",
    "AmbiguousMembership",
    "DisabledOrganization",
    "DisabledMembership",
    "TenancyStore",
    "get_store",
    "current_org",
    "current_membership",
    "current_org_role",
]

