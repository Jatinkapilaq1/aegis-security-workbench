"""Capability Fabric provider layer (02D).

Slice 02D provider boundary implements the provider_contract_v1.md
(provider_contract §1-§12) surface:

- PROVIDER READINESS vs EXECUTION ELIGIBILITY are never mixed (P0-07):
  readiness is provider/environment truth; eligibility is a per-request,
  per-operation decision (FX-005). A missing target credential means
  MISSING_TARGET_CREDENTIAL, never UNAVAILABLE.
- Provider-integrity substitution is provider-type aware (FRZ4-P1-05):
  every provider_type has a specific identity control verified before
  eligibility (FX-006).
- Version gate: unsupported versions are blocked before invocation
  (FX-032); UNKNOWN_VERSION never inherits certification.
- Resource-budget enforcement is declared per dimension as
  ENFORCED / BEST_EFFORT / UNSUPPORTED and respected (FX-033).
- A health probe may never contact an assessment target before target
  authorization (FX-034).
- Release licensing gate: `bundling_allowed` is a boolean and
  `bundling_approval_state` is a separate workflow enum, never conflated
  (FRZ4-P1-03); license-incompatible bundling is blocked (FX-021).

Conventions (repo-wide): frozen dataclasses, vocabularies as frozenset/tuple
constants, pure functions, no enum.Enum, fail-closed by default.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


# ---------------------------------------------------------------------------
# 1. Provider identity and kind (provider_contract §2)
# ---------------------------------------------------------------------------

PROVIDER_KIND_TOOL = "TOOL"
PROVIDER_KIND_SERVICE = "SERVICE"
PROVIDER_KIND_MODEL = "MODEL"
PROVIDER_KIND_HUMAN_REVIEW = "HUMAN_REVIEW"

PROVIDER_KINDS = frozenset({
    PROVIDER_KIND_TOOL,
    PROVIDER_KIND_SERVICE,
    PROVIDER_KIND_MODEL,
    PROVIDER_KIND_HUMAN_REVIEW,
})

PROVIDER_TYPE_SUBPROCESS = "SUBPROCESS"
PROVIDER_TYPE_NATIVE = "NATIVE"
PROVIDER_TYPE_HTTP_API = "HTTP_API"
PROVIDER_TYPE_LOCAL_SERVICE = "LOCAL_SERVICE"
PROVIDER_TYPE_REMOTE_SERVICE = "REMOTE_SERVICE"
PROVIDER_TYPE_COMMERCIAL_CONNECTOR = "COMMERCIAL_CONNECTOR"
PROVIDER_TYPE_STATIC_DATASET = "STATIC_DATASET"
PROVIDER_TYPE_HUMAN_REVIEW = "HUMAN_REVIEW"

PROVIDER_TYPES = frozenset({
    PROVIDER_TYPE_SUBPROCESS,
    PROVIDER_TYPE_NATIVE,
    PROVIDER_TYPE_HTTP_API,
    PROVIDER_TYPE_LOCAL_SERVICE,
    PROVIDER_TYPE_REMOTE_SERVICE,
    PROVIDER_TYPE_COMMERCIAL_CONNECTOR,
    PROVIDER_TYPE_STATIC_DATASET,
    PROVIDER_TYPE_HUMAN_REVIEW,
})


@dataclass(frozen=True)
class ProviderIdentity:
    """Frozen provider identity (provider_contract §2)."""

    provider_id: str
    provider_kind: str
    provider_type: str
    supported_operations: frozenset[str] = frozenset()
    capability_bindings: tuple[Any, ...] = ()
    license_posture: Optional["LicensePosture"] = None


# ---------------------------------------------------------------------------
# 2. Readiness vs eligibility split (FX-005, P0-07)
# ---------------------------------------------------------------------------

# Readiness states (provider_contract §3) — provider/environment truth.
READINESS_REGISTERED = "REGISTERED"
READINESS_PRESENT = "PRESENT"
READINESS_VERSION_RESOLVED = "VERSION_RESOLVED"
READINESS_READY = "READY"
READINESS_DEGRADED = "DEGRADED"
READINESS_UNAVAILABLE = "UNAVAILABLE"
READINESS_INCOMPATIBLE = "INCOMPATIBLE"
READINESS_CONFIG_REQUIRED = "CONFIG_REQUIRED"
READINESS_PROVIDER_AUTH_REQUIRED = "PROVIDER_AUTH_REQUIRED"

PROVIDER_READINESS_STATES = frozenset({
    READINESS_REGISTERED,
    READINESS_PRESENT,
    READINESS_VERSION_RESOLVED,
    READINESS_READY,
    READINESS_DEGRADED,
    READINESS_UNAVAILABLE,
    READINESS_INCOMPATIBLE,
    READINESS_CONFIG_REQUIRED,
    READINESS_PROVIDER_AUTH_REQUIRED,
})

# Eligibility states (provider_contract §4) — request/operation/policy truth.
ELIGIBILITY_ELIGIBLE = "ELIGIBLE"
ELIGIBILITY_DENIED_BY_SCOPE = "DENIED_BY_SCOPE"
ELIGIBILITY_DENIED_BY_AUTHORIZATION = "DENIED_BY_AUTHORIZATION"
ELIGIBILITY_MISSING_TARGET_CREDENTIAL = "MISSING_TARGET_CREDENTIAL"
ELIGIBILITY_POLICY_BLOCKED = "POLICY_BLOCKED"
ELIGIBILITY_BUDGET_BLOCKED = "BUDGET_BLOCKED"
ELIGIBILITY_INCOMPATIBLE_WITH_OPERATION = "INCOMPATIBLE_WITH_OPERATION"

EXECUTION_ELIGIBILITY_STATES = frozenset({
    ELIGIBILITY_ELIGIBLE,
    ELIGIBILITY_DENIED_BY_SCOPE,
    ELIGIBILITY_DENIED_BY_AUTHORIZATION,
    ELIGIBILITY_MISSING_TARGET_CREDENTIAL,
    ELIGIBILITY_POLICY_BLOCKED,
    ELIGIBILITY_BUDGET_BLOCKED,
    ELIGIBILITY_INCOMPATIBLE_WITH_OPERATION,
})


def readiness_is_usable(readiness: str) -> bool:
    """True only when the readiness state permits invocation attempts."""
    return readiness in frozenset({READINESS_READY, READINESS_DEGRADED})


def eligibility_status(*, readiness: str,
                       scope_ok: bool, authorized: bool,
                       target_credential_ok: bool,
                       policy_ok: bool, budget_ok: bool,
                       operation_compatible: bool) -> str:
    """Evaluate per-request eligibility (FX-005).

    Readiness and eligibility are NEVER mixed: a provider that is
    readiness-UNAVAILABLE is not ELIGIBLE, but a missing target credential
    or a missing authorization is reported as the specific eligibility
    reason, never as UNAVAILABLE.
    """
    if not readiness_is_usable(readiness) or readiness == READINESS_UNAVAILABLE:
        return ELIGIBILITY_DENIED_BY_AUTHORIZATION
    if not operation_compatible:
        return ELIGIBILITY_INCOMPATIBLE_WITH_OPERATION
    if not scope_ok:
        return ELIGIBILITY_DENIED_BY_SCOPE
    if not authorized:
        return ELIGIBILITY_DENIED_BY_AUTHORIZATION
    if not target_credential_ok:
        return ELIGIBILITY_MISSING_TARGET_CREDENTIAL
    if not policy_ok:
        return ELIGIBILITY_POLICY_BLOCKED
    if not budget_ok:
        return ELIGIBILITY_BUDGET_BLOCKED
    return ELIGIBILITY_ELIGIBLE


# ---------------------------------------------------------------------------
# 3. Provider-integrity by type (FX-006, FRZ4-P1-05)
# ---------------------------------------------------------------------------

INTEGRITY_VERIFIED = "VERIFIED"
INTEGRITY_MISMATCH = "MISMATCH"
INTEGRITY_UNSET = "UNSET"
INTEGRITY_UNKNOWN = "UNKNOWN"

_PROVIDER_INTEGRITY_STATES = frozenset({
    INTEGRITY_VERIFIED, INTEGRITY_MISMATCH, INTEGRITY_UNSET, INTEGRITY_UNKNOWN,
})


@dataclass(frozen=True)
class ProviderIntegrityCheck:
    """Type-aware integrity subject (provider_contract §6, FRZ4-P1-05)."""

    provider_type: str
    resolved_path: Optional[str] = None
    trusted_roots: tuple[str, ...] = ()
    executable_digest: Optional[str] = None
    service_endpoint: Optional[str] = None
    transport_identity: Optional[str] = None
    provider_identity: Optional[str] = None
    dataset_source: Optional[str] = None
    dataset_version: Optional[str] = None
    dataset_digest: Optional[str] = None
    reviewer_ref: Optional[str] = None
    assignment_ref: Optional[str] = None
    bundle_required_digest: bool = False

    def verify(self) -> str:
        """Verify the type-specific integrity binding (FX-006).

        Returns VERIFIED on success or a deterministic mismatch state.
        Fail-closed: an empty/untrusted binding is a mismatch.
        """
        if self.provider_type == PROVIDER_TYPE_SUBPROCESS or self.provider_type == PROVIDER_TYPE_NATIVE:
            return self._verify_resolved_executable()
        if self.provider_type == PROVIDER_TYPE_LOCAL_SERVICE:
            return self._verify_local_service()
        if self.provider_type in frozenset({
            PROVIDER_TYPE_REMOTE_SERVICE, PROVIDER_TYPE_HTTP_API,
            PROVIDER_TYPE_COMMERCIAL_CONNECTOR,
        }):
            return self._verify_remote_service()
        if self.provider_type == PROVIDER_TYPE_STATIC_DATASET:
            return self._verify_static_dataset()
        if self.provider_type == PROVIDER_TYPE_HUMAN_REVIEW:
            return self._verify_human_review()
        return INTEGRITY_UNKNOWN

    def _verify_resolved_executable(self) -> str:
        if not self.resolved_path or not self.trusted_roots:
            return INTEGRITY_MISMATCH
        import os
        path = os.path.normcase(os.path.abspath(os.path.normpath(self.resolved_path)))
        for root in self.trusted_roots:
            root_norm = os.path.normcase(os.path.abspath(os.path.normpath(root)))
            if path == root_norm or path.startswith(root_norm + os.sep):
                break
        else:
            return INTEGRITY_MISMATCH
        if self.bundle_required_digest and not self.executable_digest:
            return INTEGRITY_MISMATCH
        return INTEGRITY_VERIFIED

    def _verify_local_service(self) -> str:
        if not self.service_endpoint or not self.provider_identity:
            return INTEGRITY_MISMATCH
        return INTEGRITY_VERIFIED

    def _verify_remote_service(self) -> str:
        if not self.service_endpoint:
            return INTEGRITY_MISMATCH
        if not self.transport_identity or not self.provider_identity:
            return INTEGRITY_MISMATCH
        return INTEGRITY_VERIFIED

    def _verify_static_dataset(self) -> str:
        if not self.dataset_source or not self.dataset_version:
            return INTEGRITY_MISMATCH
        if not self.dataset_digest:
            return INTEGRITY_MISMATCH
        return INTEGRITY_VERIFIED

    def _verify_human_review(self) -> str:
        if not self.reviewer_ref or not self.assignment_ref:
            return INTEGRITY_MISMATCH
        if self.resolved_path:
            return INTEGRITY_MISMATCH
        return INTEGRITY_VERIFIED


# ---------------------------------------------------------------------------
# 4. Version gate (FX-032, provider_contract §5)
# ---------------------------------------------------------------------------

VERSION_SUPPORTED = "SUPPORTED"
VERSION_SUPPORTED_WITH_WARNINGS = "SUPPORTED_WITH_WARNINGS"
VERSION_UNKNOWN = "UNKNOWN_VERSION"
VERSION_INCOMPATIBLE = "INCOMPATIBLE"

PROVIDER_VERSION_CLASSES = frozenset({
    VERSION_SUPPORTED,
    VERSION_SUPPORTED_WITH_WARNINGS,
    VERSION_UNKNOWN,
    VERSION_INCOMPATIBLE,
})


def classify_provider_version(resolved_version: str,
                              known_versions: frozenset[str],
                              unsupported_versions: frozenset[str]) -> str:
    """Classify a resolved provider version against known + unsupported sets.

    UNKNOWN_VERSION never inherits certification and is blocked before run.
    """
    if resolved_version in unsupported_versions:
        return VERSION_INCOMPATIBLE
    if resolved_version not in known_versions:
        return VERSION_UNKNOWN
    return VERSION_SUPPORTED


def version_allows_invocation(version_class: str) -> bool:
    """A provider version may be invoked only when class is supported."""
    return version_class in frozenset({VERSION_SUPPORTED, VERSION_SUPPORTED_WITH_WARNINGS})


# ---------------------------------------------------------------------------
# 5. Resource-budget enforcement (FX-033, provider_contract §9)
# ---------------------------------------------------------------------------

ENFORCEMENT_ENFORCED = "ENFORCED"
ENFORCEMENT_BEST_EFFORT = "BEST_EFFORT"
ENFORCEMENT_UNSUPPORTED = "UNSUPPORTED"

RESOURCE_DIMENSIONS = frozenset({
    "cpu", "memory", "process_tree", "wall_clock", "request_count",
    "bandwidth", "disk",
})

_ENFORCEMENT_STATES = frozenset({
    ENFORCEMENT_ENFORCED, ENFORCEMENT_BEST_EFFORT, ENFORCEMENT_UNSUPPORTED,
})


@dataclass(frozen=True)
class ResourceEnforcement:
    """Declared per-dimension enforcement capability (provider_contract §9)."""

    per_dimension: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        unknown_dims = set(self.per_dimension) - RESOURCE_DIMENSIONS
        if unknown_dims:
            raise ValueError(f"unknown resource dimension(s): {sorted(unknown_dims)}")
        bad = {d: v for d, v in self.per_dimension.items() if v not in _ENFORCEMENT_STATES}
        if bad:
            raise ValueError(f"invalid enforcement declaration(s): {bad}")

    def enforcement_for(self, dimension: str) -> str:
        return self.per_dimension.get(dimension, ENFORCEMENT_UNSUPPORTED)

    def enforces(self, dimension: str) -> bool:
        return self.enforcement_for(dimension) == ENFORCEMENT_ENFORCED

    def unsupported_for(self, dimension: str) -> bool:
        return self.enforcement_for(dimension) == ENFORCEMENT_UNSUPPORTED


# ---------------------------------------------------------------------------
# 6. Health-probe safety (FX-034, provider_contract §7)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class HealthProbe:
    """Idempotent readiness probe declaration (provider_contract §7)."""

    egress: str = "NONE"
    credential_need: str = "NONE"
    side_effects: str = "NONE"
    cache_ttl_seconds: Optional[int] = None
    timeout_seconds: Optional[int] = None
    contacts_target: bool = False


class ProbeTargetContactError(Exception):
    """Raised when a health probe would contact an unauthorized target."""


def assert_probe_safe(probe: HealthProbe, *,
                      target_authorized: bool) -> None:
    """A health probe may never contact the target before authorization.

    FX-034 / F-35: availability is derived from probes that never reach the
    assessment target merely to decide readiness.
    """
    if probe.contacts_target and not target_authorized:
        raise ProbeTargetContactError(
            "health probe would contact target before target authorization"
        )


# ---------------------------------------------------------------------------
# 7. Release licensing gate (FX-021, provider_contract §8, FRZ4-P1-03)
# ---------------------------------------------------------------------------

DISTRIBUTION_AEGIS_BUNDLED = "AEGIS_BUNDLED"
DISTRIBUTION_USER_INSTALLED = "USER_INSTALLED"
DISTRIBUTION_OPTIONAL_DOWNLOAD = "OPTIONAL_DOWNLOAD"
DISTRIBUTION_SYSTEM_PACKAGE = "SYSTEM_PACKAGE"
DISTRIBUTION_DOCKER_EXTERNAL = "DOCKER_EXTERNAL"
DISTRIBUTION_REMOTE_API = "REMOTE_API"
DISTRIBUTION_COMMERCIAL_CONNECTOR = "COMMERCIAL_CONNECTOR"
DISTRIBUTION_CONNECTOR_ONLY = "CONNECTOR_ONLY"
DISTRIBUTION_LAB_ONLY = "LAB_ONLY"

DISTRIBUTION_MODES = frozenset({
    DISTRIBUTION_AEGIS_BUNDLED,
    DISTRIBUTION_USER_INSTALLED,
    DISTRIBUTION_OPTIONAL_DOWNLOAD,
    DISTRIBUTION_SYSTEM_PACKAGE,
    DISTRIBUTION_DOCKER_EXTERNAL,
    DISTRIBUTION_REMOTE_API,
    DISTRIBUTION_COMMERCIAL_CONNECTOR,
    DISTRIBUTION_CONNECTOR_ONLY,
    DISTRIBUTION_LAB_ONLY,
})

APPROVAL_NOT_REVIEWED = "NOT_REVIEWED"
APPROVAL_ENGINEERING_APPROVED = "ENGINEERING_APPROVED"
APPROVAL_LEGAL_REVIEW_REQUIRED = "LEGAL_REVIEW_REQUIRED"
APPROVAL_APPROVED = "APPROVED"
APPROVAL_REJECTED = "REJECTED"

BUNDLING_APPROVAL_STATES = frozenset({
    APPROVAL_NOT_REVIEWED,
    APPROVAL_ENGINEERING_APPROVED,
    APPROVAL_LEGAL_REVIEW_REQUIRED,
    APPROVAL_APPROVED,
    APPROVAL_REJECTED,
})


@dataclass(frozen=True)
class LicensePosture:
    """Per-provider license posture (provider_contract §8).

    `bundling_allowed` is a boolean and `bundling_approval_state` is a
    separate workflow enum; they are never conflated (FRZ4-P1-03).
    """

    distribution_mode: str
    bundling_allowed: bool
    bundling_approval_state: str
    license_id: Optional[str] = None
    legal_notes_ref: Optional[str] = None

    def __post_init__(self) -> None:
        if self.distribution_mode not in DISTRIBUTION_MODES:
            raise ValueError(f"invalid distribution_mode: {self.distribution_mode!r}")
        if self.bundling_approval_state not in BUNDLING_APPROVAL_STATES:
            raise ValueError(
                f"invalid bundling_approval_state: {self.bundling_approval_state!r}"
            )
        if not isinstance(self.bundling_allowed, bool):
            raise ValueError("bundling_allowed must be a boolean")


def bundling_gate_passes(posture: LicensePosture) -> bool:
    """A release gate: bundling requires explicit approval (FX-021).

    Engineering review alone does NOT imply commercial redistribution
    approval. `bundling_allowed=true` requires `APPROVED`.
    """
    if not posture.bundling_allowed:
        return True
    return posture.bundling_approval_state == APPROVAL_APPROVED


# ---------------------------------------------------------------------------
# 8. Provider record (declaration view)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ProviderRecord:
    """Declared provider (provider_contract §2/§6/§8)."""

    identity: ProviderIdentity
    readiness: str = READINESS_REGISTERED
    integrity_state: str = INTEGRITY_UNSET
    integrity_check: Optional[ProviderIntegrityCheck] = None
    version_class: str = VERSION_UNKNOWN
    license: Optional[LicensePosture] = None
    resource_enforcement: Optional[ResourceEnforcement] = None
    health_probe: Optional[HealthProbe] = None