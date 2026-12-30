"""Capability Fabric resolution + policy composition (02C).

Slice 02C implements the resolution boundary of the frozen Gate 02A catalog:

- question → candidate enumeration, refs-only, NO execution and NO
  authorization promotion (capability_contract §5);
- the FILTER-then-RANK provider selection with the frozen 7-step ranking
  tuple (provider_contract §4.1, FX-048);
- the caller-intent vs server-authority admission boundary
  (execution_model §4, FX-017 / FX-045);
- scope pinning + redirect revalidation (FX-014);
- authorization/consent snapshot freshness (FX-015 / FX-016);
- each resolution boundary is fail-closed: unknown capability/operation is
  a loud deterministic error (FX-003 / FX-004) and the resolver never
  selects an operation with a different Action Profile (FX-030);
- the blocked-execution cause taxonomy: policy-disable /= unsupported /=
  unavailable, never conflated (FX-053).

Conventions (repo-wide): frozen dataclasses, vocabularies as frozenset/tuple
constants, pure functions, no enum.Enum, fail-closed by default.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Mapping, Optional

from aegis.fabric.registry import ActionProfile, CapabilityContract, Operation
from aegis.fabric.types import (
    CLASS_COVERAGE_FACT,
    CLASS_POLICY_FACT,
    KIND_COULD_NOT_TEST,
    KIND_DENIED,
    KIND_PROVIDER_UNAVAILABLE,
    KIND_UNSUPPORTED,
    MODE_AUTHORITATIVE_FABRIC,
    MODE_AUTHORITATIVE_LEGACY,
    MODE_SHADOW_IMPORT,
    MODE_SHADOW_PLAN,
    STATE_DENIED,
    STATE_UNAVAILABLE,
    STATE_UNSUPPORTED,
)


# ---------------------------------------------------------------------------
# 1. Deterministic resolution reasons (stable, never reworded)
# ---------------------------------------------------------------------------

REASON_UNKNOWN_CAPABILITY = "UNKNOWN_CAPABILITY"
REASON_UNKNOWN_OPERATION = "UNKNOWN_OPERATION"
REASON_ACTION_PROFILE_MISMATCH = "ACTION_PROFILE_MISMATCH"
REASON_AMBIGUOUS_ACTION_PROFILE = "AMBIGUOUS_ACTION_PROFILE"
REASON_AUTHORITY_INJECTION = "AUTHORITY_INJECTION_RESOLVED_SNAPSHOT"
REASON_EFFECTIVE_POLICY_INJECTION = "EFFECTIVE_POLICY_INJECTION"
REASON_PROVIDER_BINDING_INJECTION = "PROVIDER_BINDING_INJECTION"
REASON_EXECUTION_REF_INJECTION = "EXECUTION_REF_INJECTION"
REASON_EXECUTION_ATTEMPT_ID_INJECTION = "EXECUTION_ATTEMPT_ID_INJECTION"
REASON_OPERATOR_IDENTITY_FORGERY = "OPERATOR_IDENTITY_FORGERY"
REASON_EXECUTION_MODE_INJECTION = "EXECUTION_MODE_INJECTION"
REASON_CLIENT_REF_HIJACK = "CLIENT_REF_HIJACK"
REASON_EXPIRED_AUTHORIZATION = "EXPIRED_AUTHORIZATION"
REASON_CONSENT_STALE = "CONSENT_STALE"
REASON_CONSENT_MISMATCH = "CONSENT_MISMATCH"
REASON_REDIRECT_OUT_OF_SCOPE = "REDIRECT_OUT_OF_SCOPE"
REASON_DNS_REBIND = "DNS_PIN_REVALIDATION_FAILED"
REASON_NO_ELIGIBLE_PROVIDER = "NO_ELIGIBLE_PROVIDER"
REASON_INCONSISTENT_BLOCK_INPUT = "INCONSISTENT_BLOCK_INPUT"


class ResolutionError(Exception):
    """Deterministic resolution/policy failure carrying a stable reason code."""

    def __init__(self, reason: str, message: Optional[str] = None) -> None:
        self.reason = reason
        self.message = message or reason
        super().__init__(f"{reason}: {self.message}")


# ---------------------------------------------------------------------------
# 2. Capability / operation resolution (FX-003, FX-004)
# ---------------------------------------------------------------------------

def resolve_capability(registry, capability_id: str) -> CapabilityContract:
    """Resolve a capability contract; loud deterministic error when unknown.

    FX-003 forbids a silent empty result for an unknown capability: this
    raises instead of returning an empty candidate list.
    """
    contract = registry.get(capability_id)
    if contract is None:
        raise ResolutionError(
            REASON_UNKNOWN_CAPABILITY,
            f"no capability registered for {capability_id!r}",
        )
    return contract


def resolve_operation(contract: CapabilityContract, operation_id: str) -> Operation:
    """Resolve an operation declared under a known capability (FX-004).

    A known capability with an unknown operation is a deterministic error,
    never an implicit empty op.
    """
    for op in contract.operations:
        if op.operation_id == operation_id:
            return op
    raise ResolutionError(
        REASON_UNKNOWN_OPERATION,
        f"{operation_id!r} is not declared under {contract.capability_id!r}",
    )


def operation_ids(contract: CapabilityContract) -> frozenset[str]:
    """Return the per-capability operation map (FX-004)."""
    return frozenset(op.operation_id for op in contract.operations)


# ---------------------------------------------------------------------------
# 3. Action Profile boundary (FX-030)
# ---------------------------------------------------------------------------

def operation_action_profile_matches(op: Operation,
                                     expected_profile: ActionProfile) -> bool:
    """True only when the operation's Action Profile equals the expected one."""
    return op.action_profile == expected_profile


def require_operation_action_profile(op: Operation,
                                     expected_profile: ActionProfile) -> None:
    """Refuse to pick an operation with a different Action Profile (FX-030)."""
    if not operation_action_profile_matches(op, expected_profile):
        raise ResolutionError(
            REASON_ACTION_PROFILE_MISMATCH,
            f"{op.operation_id!r} Action Profile differs from the expected profile",
        )


def resolve_operation_by_profile(contract: CapabilityContract,
                                 expected_profile: ActionProfile) -> Operation:
    """Return the single operation matching the expected Action Profile.

    The resolver never silently chooses among operations with different
    profiles: zero matches is a profile mismatch, more than one match is an
    ambiguous profile. Both are deterministic refusals (FX-030).
    """
    matches = [
        op for op in contract.operations
        if operation_action_profile_matches(op, expected_profile)
    ]
    if not matches:
        raise ResolutionError(
            REASON_ACTION_PROFILE_MISMATCH,
            f"no operation under {contract.capability_id!r} matches the expected profile",
        )
    if len(matches) > 1:
        raise ResolutionError(
            REASON_AMBIGUOUS_ACTION_PROFILE,
            f"multiple operations under {contract.capability_id!r} share the profile",
        )
    return matches[0]


# ---------------------------------------------------------------------------
# 4. Provider selection — FILTER then RANK (FX-048, provider_contract §4.1)
# ---------------------------------------------------------------------------

ELIGIBILITY_ELIGIBLE = "ELIGIBLE"
ELIGIBILITY_DENIED_BY_SCOPE = "DENIED_BY_SCOPE"
ELIGIBILITY_DENIED_BY_AUTHORIZATION = "DENIED_BY_AUTHORIZATION"
ELIGIBILITY_MISSING_TARGET_CREDENTIAL = "MISSING_TARGET_CREDENTIAL"
ELIGIBILITY_POLICY_BLOCKED = "POLICY_BLOCKED"
ELIGIBILITY_BUDGET_BLOCKED = "BUDGET_BLOCKED"
ELIGIBILITY_INCOMPATIBLE_WITH_OPERATION = "INCOMPATIBLE_WITH_OPERATION"

ELIGIBILITY_STATUSES = frozenset({
    ELIGIBILITY_ELIGIBLE,
    ELIGIBILITY_DENIED_BY_SCOPE,
    ELIGIBILITY_DENIED_BY_AUTHORIZATION,
    ELIGIBILITY_MISSING_TARGET_CREDENTIAL,
    ELIGIBILITY_POLICY_BLOCKED,
    ELIGIBILITY_BUDGET_BLOCKED,
    ELIGIBILITY_INCOMPATIBLE_WITH_OPERATION,
})

READINESS_READY = "READY"
READINESS_DEGRADED = "DEGRADED"
READINESS_UNAVAILABLE = "UNAVAILABLE"
READINESS_INCOMPATIBLE = "INCOMPATIBLE"
READINESS_REGISTERED = "REGISTERED"
READINESS_PRESENT = "PRESENT"
READINESS_VERSION_RESOLVED = "VERSION_RESOLVED"
READINESS_CONFIG_REQUIRED = "CONFIG_REQUIRED"
READINESS_PROVIDER_AUTH_REQUIRED = "PROVIDER_AUTH_REQUIRED"

_TRAFFIC_READINESS = frozenset({
    READINESS_READY,
    READINESS_DEGRADED,
})

_CERTIFICATION_KEY = {
    "CERT": 4,
    "VAL": 3,
    "INT": 2,
    "EXP": 1,
}


def _certification_rank(status: str) -> int:
    """Certification priority: CERT > VAL > INT > EXP > unbound (0)."""
    return _CERTIFICATION_KEY.get(status, 0)


@dataclass(frozen=True)
class ProviderCandidate:
    """A provider candidate carrying all FILTER/RANK inputs (FX-048)."""

    provider_id: str
    adapter_id: str
    certification_status: str = "UNBOUND"
    maturity: int = 0
    readiness: str = READINESS_READY
    readiness_quality: int = 0
    configured_preference: int = 0
    cost_locality: int = 0
    eligibility: str = ELIGIBILITY_ELIGIBLE
    semantic_compatible: bool = True
    version_compatible: bool = True
    integrity_verified: bool = True
    scope_fit: bool = True
    authorized: bool = True
    credential_available: bool = True
    resource_fit: bool = True

    def passes_hard_filters(self, accept_degraded: bool) -> bool:
        """True only when every hard filter passes AND readiness permits.

        A DEGRADED provider participates ONLY when the operation explicitly
        accepts degraded readiness; otherwise it is filtered out before
        ranking (never ranked, provider_contract §4.1).
        """
        if self.eligibility != ELIGIBILITY_ELIGIBLE:
            return False
        if not (self.semantic_compatible and self.version_compatible
                and self.integrity_verified and self.scope_fit
                and self.authorized and self.credential_available
                and self.resource_fit):
            return False
        if self.readiness == READINESS_DEGRADED and not accept_degraded:
            return False
        return self.readiness in _TRAFFIC_READINESS


def _rank_key(candidate: ProviderCandidate) -> tuple:
    """Frozen 7-step ranking key (provider_contract §4.1, FRZ6-P1-01).

    1 certification (higher), 2 maturity (higher), 3 readiness quality
    (higher), 4 configured preference (higher), 5 cost/locality policy
    (lower is cheaper/locally preferred), 6 provider_id ascending,
    7 adapter_id ascending.
    """
    return (
        -_certification_rank(candidate.certification_status),
        -candidate.maturity,
        -candidate.readiness_quality,
        -candidate.configured_preference,
        candidate.cost_locality,
        candidate.provider_id,
        candidate.adapter_id,
    )


@dataclass(frozen=True)
class ProviderSelection:
    """Deterministic selection result with a full ranked trace (FX-048)."""

    chosen: Optional[ProviderCandidate]
    ranked: tuple[ProviderCandidate, ...] = ()
    eligible_count: int = 0

    @property
    def selected(self) -> ProviderCandidate:
        if self.chosen is None:
            raise ResolutionError(
                REASON_NO_ELIGIBLE_PROVIDER,
                "no eligible provider passed the hard filters",
            )
        return self.chosen


def select_provider(candidates,
                    *, accept_degraded: bool = False,
                    shuffle: Optional[int] = None) -> ProviderSelection:
    """Select a provider deterministically among eligible candidates.

    Identical eligible inputs always produce identical selection regardless
    of filesystem / dict / hash / discovery ordering: the ranked list is a
    stable full-key sort, so a tie-stable input order never influences it
    (FX-048 proves the FULL ordering, not only the tail).
    """
    eligible = [
        c for c in candidates if c.passes_hard_filters(accept_degraded)
    ]
    eligible.sort(key=_rank_key)
    ranked = tuple(eligible)
    return ProviderSelection(
        chosen=ranked[0] if ranked else None,
        ranked=ranked,
        eligible_count=len(ranked),
    )


# ---------------------------------------------------------------------------
# 5. Caller intent vs server authority (FX-017, FX-045)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ExecutionIntent:
    """The external inbound object — refs only, NO server authority (FX-045)."""

    capability_id: str
    operation_id: str
    target_refs: tuple[str, ...]
    client_request_ref: Optional[str] = None
    requested_scope_ref: Optional[str] = None
    operator_ref: Optional[str] = None
    credential_refs: tuple[str, ...] = ()
    requested_budget: Optional[dict] = None
    requested_autonomy: Optional[str] = None


_INBOUND_ALLOWED_FIELDS = frozenset({
    "client_request_ref",
    "capability_id",
    "operation_id",
    "target_refs",
    "requested_scope_ref",
    "operator_ref",
    "credential_refs",
    "requested_budget",
    "requested_autonomy",
})

_AUTHORITY_FIELD_REASONS: dict[str, str] = {
    "execution_ref": REASON_EXECUTION_REF_INJECTION,
    "execution_attempt_id": REASON_EXECUTION_ATTEMPT_ID_INJECTION,
    "resolved_authorization_snapshot": REASON_AUTHORITY_INJECTION,
    "resolved_authorization_snapshot_ref": REASON_AUTHORITY_INJECTION,
    "resolved_scope_snapshot": REASON_AUTHORITY_INJECTION,
    "resolved_scope_snapshot_ref": REASON_AUTHORITY_INJECTION,
    "effective_policy": REASON_EFFECTIVE_POLICY_INJECTION,
    "effective_autonomy": REASON_EFFECTIVE_POLICY_INJECTION,
    "effective_budget": REASON_EFFECTIVE_POLICY_INJECTION,
    "effective_operator": REASON_OPERATOR_IDENTITY_FORGERY,
    "operator_identity": REASON_OPERATOR_IDENTITY_FORGERY,
    "execution_mode": REASON_EXECUTION_MODE_INJECTION,
    "provider_id": REASON_PROVIDER_BINDING_INJECTION,
    "adapter_id": REASON_PROVIDER_BINDING_INJECTION,
    "provider_version": REASON_PROVIDER_BINDING_INJECTION,
    "adapter_version": REASON_PROVIDER_BINDING_INJECTION,
    "provider_binding": REASON_PROVIDER_BINDING_INJECTION,
    "authorized_execution_context": REASON_AUTHORITY_INJECTION,
    "resolved_target_pinned_state": REASON_AUTHORITY_INJECTION,
    "execution_environment": REASON_AUTHORITY_INJECTION,
    "effective_execution_context": REASON_AUTHORITY_INJECTION,
}

FORBIDDEN_AUTHORITY_FIELDS = frozenset(_AUTHORITY_FIELD_REASONS)


def check_inbound_rejects_authority(raw: Mapping) -> None:
    """Reject any caller-supplied authority/identity field (FX-017, FX-045).

    Raises a ResolutionError with the field-specific stable reason. The
    external ExecutionIntent carries NO execution_ref at all and no resolved
    snapshots / effective policy / provider binding / operator identity.
    """
    for key, reason in _AUTHORITY_FIELD_REASONS.items():
        if key in raw:
            raise ResolutionError(reason, f"inbound field {key!r} is server-only")


def parse_execution_intent(raw: Mapping) -> ExecutionIntent:
    """Validate an external inbound object into an ExecutionIntent.

    Fail-closed: any server-authority field is rejected before parsing;
    required intent fields must be present.
    """
    check_inbound_rejects_authority(raw)
    unknown = set(raw) - _INBOUND_ALLOWED_FIELDS
    if unknown:
        raise ResolutionError(
            REASON_AUTHORITY_INJECTION,
            f"unknown inbound field(s): {sorted(unknown)}",
        )
    capability_id = raw.get("capability_id")
    operation_id = raw.get("operation_id")
    target_refs = raw.get("target_refs")
    if not capability_id:
        raise ResolutionError(
            REASON_UNKNOWN_CAPABILITY, "capability_id is required"
        )
    if not operation_id:
        raise ResolutionError(
            REASON_UNKNOWN_OPERATION, "operation_id is required"
        )
    if not target_refs:
        raise ResolutionError(
            REASON_AUTHORITY_INJECTION, "target_refs must be non-empty"
        )
    return ExecutionIntent(
        capability_id=capability_id,
        operation_id=operation_id,
        target_refs=tuple(target_refs),
        client_request_ref=raw.get("client_request_ref"),
        requested_scope_ref=raw.get("requested_scope_ref"),
        operator_ref=raw.get("operator_ref"),
        credential_refs=tuple(raw.get("credential_refs") or ()),
        requested_budget=raw.get("requested_budget"),
        requested_autonomy=raw.get("requested_autonomy"),
    )


def effective_operator_identity(authenticated_principal: str,
                                operator_hint: Optional[str] = None) -> str:
    """Derive the authoritative operator identity from the principal.

    operator_ref is a hint only and NEVER authoritative attribution
    (FX-045f). The hint can never override the authenticated principal.
    """
    asserted = operator_hint
    if asserted is not None and asserted != authenticated_principal:
        raise ResolutionError(
            REASON_OPERATOR_IDENTITY_FORGERY,
            f"operator hint {asserted!r} conflicts with principal "
            f"{authenticated_principal!r}",
        )
    return authenticated_principal


class ClientRefBinding:
    """Server-side binding of untrusted idempotency refs (FX-045e).

    A client_request_ref is validated server-side and bound to the
    server-assigned execution identity. A foreign/conflicting ref that would
    claim another execution's identity is rejected as a hijack.
    """

    def __init__(self) -> None:
        self._bindings: dict[str, str] = {}

    def bind(self, client_request_ref: str, execution_ref: str) -> str:
        existing = self._bindings.get(client_request_ref)
        if existing is None:
            self._bindings[client_request_ref] = execution_ref
            return execution_ref
        if existing != execution_ref:
            raise ResolutionError(
                REASON_CLIENT_REF_HIJACK,
                f"client_request_ref {client_request_ref!r} is already bound "
                f"to {existing!r}, not {execution_ref!r}",
            )
        return existing

    def execution_ref_for(self, client_request_ref: str) -> Optional[str]:
        return self._bindings.get(client_request_ref)


# ---------------------------------------------------------------------------
# 6. Authorization + consent snapshot freshness (FX-015, FX-016)
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    return datetime.now(tz=timezone.utc)


@dataclass(frozen=True)
class AuthorizationSnapshot:
    """Server-resolved authorization snapshot frozen per attempt (P0-01)."""

    snapshot_ref: str
    issued_at_utc: datetime
    valid_until_utc: datetime
    principal: str
    scope_ref: str
    policy_version: str

    def is_current(self, now_utc: Optional[datetime] = None) -> bool:
        now = now_utc if now_utc is not None else utc_now()
        if now < self.issued_at_utc or now > self.valid_until_utc:
            return False
        return True

    def require_current(self, now_utc: Optional[datetime] = None) -> None:
        """Deny before execution when the snapshot is stale/expired (FX-015)."""
        if not self.is_current(now_utc):
            raise ResolutionError(
                REASON_EXPIRED_AUTHORIZATION,
                f"authorization snapshot {self.snapshot_ref!r} is stale or expired",
            )


@dataclass(frozen=True)
class OperatorConsentSnapshot:
    """Frozen operator consent for one execution identity."""

    consent_ref: str
    execution_ref: str
    operation_id: str
    operator: str
    granted_at_utc: datetime
    valid_until_utc: datetime

    def require_current_for_execution(self, execution_ref: str,
                                      now_utc: Optional[datetime] = None) -> None:
        """Reject re-execution with stale or mismatched consent (FX-016)."""
        now = now_utc if now_utc is not None else utc_now()
        if self.execution_ref != execution_ref:
            raise ResolutionError(
                REASON_CONSENT_MISMATCH,
                f"consent {self.consent_ref!r} is bound to {self.execution_ref!r}, "
                f"not {execution_ref!r}",
            )
        if now < self.granted_at_utc or now > self.valid_until_utc:
            raise ResolutionError(
                REASON_CONSENT_STALE,
                f"operator consent {self.consent_ref!r} is stale or expired",
            )


# ---------------------------------------------------------------------------
# 7. Scope pinning + redirect revalidation (FX-014)
# ---------------------------------------------------------------------------

Resolver = Callable[[str], tuple[str, ...]]


@dataclass(frozen=True)
class PinnedTarget:
    """DNS-pinned network state for an authorized target (FX-014)."""

    hostname: str
    pinned_addresses: frozenset[str]
    authorized_hosts: frozenset[str]

    def revalidate_redirect(self, redirect_hostname: str,
                            resolver: Resolver) -> str:
        """Revalidate a redirect destination fail-closed (FX-014).

        A redirect host that is not in the authorized scope, or whose
        re-resolved addresses are outside the pinned set, raises a
        deterministic scope-escape error. Never silently follows.
        """
        if redirect_hostname not in self.authorized_hosts:
            raise ResolutionError(
                REASON_REDIRECT_OUT_OF_SCOPE,
                f"redirect to {redirect_hostname!r} is outside the authorized scope",
            )
        resolved = frozenset(resolver(redirect_hostname))
        if not resolved:
            raise ResolutionError(
                REASON_DNS_REBIND,
                f"redirect host {redirect_hostname!r} did not resolve",
            )
        allowed = resolved & self.pinned_addresses
        if not allowed:
            raise ResolutionError(
                REASON_DNS_REBIND,
                f"redirect host {redirect_hostname!r} resolved outside the "
                f"pinned addresses (DNS rebinding blocked)",
            )
        return next(iter(sorted(allowed)))


# ---------------------------------------------------------------------------
# 8. Blocked-execution cause taxonomy (FX-053): policy-disable /=
#    unsupported /= unavailable, never conflated
# ---------------------------------------------------------------------------

BLOCK_FABRIC_DISABLED_BY_CEILING = "POLICY_BLOCKED_FABRIC_DISABLED_BY_CEILING"
BLOCK_SEMANTICALLY_UNSUPPORTED = "SEMANTICALLY_UNSUPPORTED"
BLOCK_PROVIDER_UNAVAILABLE = "PROVIDER_READINESS_UNAVAILABLE"
BLOCK_LEGACY_SOURCE_UNAVAILABLE = "LEGACY_SOURCE_UNAVAILABLE"


@dataclass(frozen=True)
class BlockClassification:
    """Structured outcome of a non-executed/blocked request (FX-053)."""

    eligibility: str
    terminal_state: str
    record_class: str
    record_kind: str
    cause: str
    reason: Optional[str] = None


def classify_blocked_execution(cause: str) -> BlockClassification:
    """Map a single frozen cause to its exact outcome (FX-053).

    The three causes are never conflated: a policy-disable NEVER emits
    PROVIDER_UNAVAILABLE or UNSUPPORTED; unsupported stays UNSUPPORTED;
    genuine source/providers unavailability stays UNAVAILABLE with its
    cause-specific COVERAGE_FACT.
    """
    if cause == BLOCK_FABRIC_DISABLED_BY_CEILING:
        return BlockClassification(
            eligibility=ELIGIBILITY_POLICY_BLOCKED,
            terminal_state=STATE_DENIED,
            record_class=CLASS_POLICY_FACT,
            record_kind=KIND_DENIED,
            cause=cause,
            reason="FABRIC_DISABLED_BY_CEILING",
        )
    if cause == BLOCK_SEMANTICALLY_UNSUPPORTED:
        return BlockClassification(
            eligibility=ELIGIBILITY_INCOMPATIBLE_WITH_OPERATION,
            terminal_state=STATE_UNSUPPORTED,
            record_class=CLASS_COVERAGE_FACT,
            record_kind=KIND_UNSUPPORTED,
            cause=cause,
            reason=None,
        )
    if cause == BLOCK_PROVIDER_UNAVAILABLE:
        return BlockClassification(
            eligibility=ELIGIBILITY_DENIED_BY_AUTHORIZATION,
            terminal_state=STATE_UNAVAILABLE,
            record_class=CLASS_COVERAGE_FACT,
            record_kind=KIND_PROVIDER_UNAVAILABLE,
            cause=cause,
            reason=None,
        )
    if cause == BLOCK_LEGACY_SOURCE_UNAVAILABLE:
        return BlockClassification(
            eligibility=ELIGIBILITY_POLICY_BLOCKED,
            terminal_state=STATE_UNAVAILABLE,
            record_class=CLASS_COVERAGE_FACT,
            record_kind=KIND_COULD_NOT_TEST,
            cause=cause,
            reason="LEGACY_SOURCE_UNAVAILABLE",
        )
    raise ResolutionError(
        REASON_INCONSISTENT_BLOCK_INPUT,
        f"unknown block cause {cause!r}",
    )


def classify_fabric_block(*, fabric_implemented: bool,
                          semantically_supported: bool,
                          policy_blocked: bool,
                          required_source: str,
                          ) -> BlockClassification:
    """Classify a blocked request from its true conditions (FX-053).

    Fail-closed on contradictory inputs: policy_blocked requires the Fabric
    implementation to exist AND the operation to be semantically supported
    (otherwise the caller is mislabeling the cause).
    """
    if policy_blocked:
        if not fabric_implemented:
            raise ResolutionError(
                REASON_INCONSISTENT_BLOCK_INPUT,
                "policy_blocked requires fabric_implemented=True",
            )
        if not semantically_supported:
            raise ResolutionError(
                REASON_INCONSISTENT_BLOCK_INPUT,
                "policy_blocked requires semantically_supported=True",
            )
        return classify_blocked_execution(BLOCK_FABRIC_DISABLED_BY_CEILING)
    if not semantically_supported:
        return classify_blocked_execution(BLOCK_SEMANTICALLY_UNSUPPORTED)
    if required_source == "LEGACY_SOURCE":
        return classify_blocked_execution(BLOCK_LEGACY_SOURCE_UNAVAILABLE)
    return classify_blocked_execution(BLOCK_PROVIDER_UNAVAILABLE)


# ---------------------------------------------------------------------------
# 9. Effective execution mode truth table (doc13 §2, proposal §24)
# ---------------------------------------------------------------------------

CEILING_OFF = "OFF"
CEILING_SHADOW_PLAN = "SHADOW_PLAN"
CEILING_SHADOW_IMPORT = "SHADOW_IMPORT"
CEILING_ON = "ON"
CEILINGS = frozenset({CEILING_OFF, CEILING_SHADOW_PLAN, CEILING_SHADOW_IMPORT, CEILING_ON})

OWNERSHIP_LEGACY = "LEGACY"
OWNERSHIP_SHADOW = "SHADOW"
OWNERSHIP_FABRIC = "FABRIC"
OWNERSHIPS = frozenset({OWNERSHIP_LEGACY, OWNERSHIP_SHADOW, OWNERSHIP_FABRIC})

MODE_INVALID_SHADOW_ON = "INVALID_SHADOW_ON"


def effective_execution_mode(ceiling: str, ownership: str) -> str:
    """Resolve the next-request execution mode (doc13 §2, FX-053).

    Cells: OFF×* → LEGACY; SHADOW_PLAN/IMPORT → LEGACY only for LEGACY
    ownership, otherwise the shadow mode; ON×LEGACY → LEGACY, ON×SHADOW is
    invalid, ON×FABRIC → FABRIC.
    """
    if ceiling not in CEILINGS or ownership not in OWNERSHIPS:
        raise ResolutionError(
            REASON_INCONSISTENT_BLOCK_INPUT,
            f"unknown ceiling/ownership pair {ceiling!r}/{ownership!r}",
        )
    if ceiling == CEILING_OFF:
        return MODE_AUTHORITATIVE_LEGACY
    if ceiling == CEILING_SHADOW_PLAN:
        if ownership == OWNERSHIP_LEGACY:
            return MODE_AUTHORITATIVE_LEGACY
        return MODE_SHADOW_PLAN
    if ceiling == CEILING_SHADOW_IMPORT:
        if ownership == OWNERSHIP_LEGACY:
            return MODE_AUTHORITATIVE_LEGACY
        return MODE_SHADOW_IMPORT
    if ceiling == CEILING_ON:
        if ownership == OWNERSHIP_FABRIC:
            return MODE_AUTHORITATIVE_FABRIC
        if ownership == OWNERSHIP_SHADOW:
            return MODE_INVALID_SHADOW_ON
        return MODE_AUTHORITATIVE_LEGACY
    raise ResolutionError(
        REASON_INCONSISTENT_BLOCK_INPUT,
        f"unreachable ceiling {ceiling!r}",
    )