"""Core type vocabulary for the Capability Fabric (02B).

This module defines the frozen vocabularies, legal-transition set, terminal-extent
legality, review-kind resolution, attempt identity, and cancel-case classifier
that the execution model (spec §7/§8/§9) requires. Every function in this module
is pure: it never mutates or writes to the store; it fails closed on invalid
input.

Convention note (repo-wide): the codebase models enumerated vocabularies as
frozenset/tuple constants with pure functions, not as enum.Enum classes.
This module follows that convention exactly.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional
import hashlib

# ---------------------------------------------------------------------------
# 1. Execution states (EM §7, §8.1)
# ---------------------------------------------------------------------------

STATE_QUEUED = "QUEUED"
STATE_POLICY_CHECKING = "POLICY_CHECKING"
STATE_READY = "READY"
STATE_STARTING = "STARTING"
STATE_RUNNING = "RUNNING"
STATE_PAUSED = "PAUSED"
STATE_WAITING_FOR_OPERATOR = "WAITING_FOR_OPERATOR"
STATE_WAITING_FOR_CREDENTIAL = "WAITING_FOR_CREDENTIAL"
STATE_WAITING_FOR_HUMAN_REVIEW = "WAITING_FOR_HUMAN_REVIEW"
STATE_RESUMED = "RESUMED"
STATE_COMPLETED = "COMPLETED"
STATE_FAILED = "FAILED"
STATE_TIMED_OUT = "TIMED_OUT"
STATE_INTERRUPTED = "INTERRUPTED"
STATE_DENIED = "DENIED"
STATE_UNAVAILABLE = "UNAVAILABLE"
STATE_UNSUPPORTED = "UNSUPPORTED"

NON_TERMINAL_STATES = frozenset({
    STATE_QUEUED,
    STATE_POLICY_CHECKING,
    STATE_READY,
    STATE_STARTING,
    STATE_RUNNING,
})

SUSPENDED_STATES = frozenset({
    STATE_PAUSED,
    STATE_WAITING_FOR_OPERATOR,
    STATE_WAITING_FOR_CREDENTIAL,
    STATE_WAITING_FOR_HUMAN_REVIEW,
})

RESUMPTION_STATES = frozenset({STATE_RESUMED})

TERMINAL_STATES = frozenset({
    STATE_COMPLETED,
    STATE_FAILED,
    STATE_TIMED_OUT,
    STATE_INTERRUPTED,
    STATE_DENIED,
    STATE_UNAVAILABLE,
    STATE_UNSUPPORTED,
})

ALL_STATES = NON_TERMINAL_STATES | SUSPENDED_STATES | RESUMPTION_STATES | TERMINAL_STATES

_TRANSIENT_STATES = RESUMPTION_STATES  # RESUMED is a transient marker, never a source for anything else


def is_terminal(state: str) -> bool:
    return state in TERMINAL_STATES


def is_suspended(state: str) -> bool:
    return state in SUSPENDED_STATES


def is_active(state: str) -> bool:
    return state in NON_TERMINAL_STATES


# ---------------------------------------------------------------------------
# 2. Legal transitions (EM §8.1 — exactly the listed rows)
# ---------------------------------------------------------------------------

# fmt: off
LEGAL_TRANSITIONS: frozenset[tuple[str, str]] = frozenset({
    # ── normal admission ──
    (STATE_QUEUED,          STATE_POLICY_CHECKING),
    (STATE_POLICY_CHECKING, STATE_READY),
    (STATE_READY,           STATE_STARTING),
    (STATE_STARTING,        STATE_RUNNING),
    # ── running → suspended / terminal ──
    (STATE_RUNNING,         STATE_PAUSED),
    (STATE_RUNNING,         STATE_WAITING_FOR_OPERATOR),
    (STATE_RUNNING,         STATE_WAITING_FOR_CREDENTIAL),
    (STATE_RUNNING,         STATE_WAITING_FOR_HUMAN_REVIEW),
    (STATE_RUNNING,         STATE_COMPLETED),
    (STATE_RUNNING,         STATE_FAILED),
    (STATE_RUNNING,         STATE_TIMED_OUT),
    (STATE_RUNNING,         STATE_INTERRUPTED),
    # ── resume ──
    (STATE_PAUSED,                    STATE_RESUMED),
    (STATE_WAITING_FOR_OPERATOR,      STATE_RESUMED),
    (STATE_WAITING_FOR_CREDENTIAL,    STATE_RESUMED),
    (STATE_WAITING_FOR_HUMAN_REVIEW,  STATE_RESUMED),
    (STATE_RESUMED,                   STATE_RUNNING),
    # ── suspended → terminal ──
    (STATE_PAUSED,                    STATE_INTERRUPTED),
    (STATE_PAUSED,                    STATE_DENIED),
    (STATE_WAITING_FOR_OPERATOR,      STATE_INTERRUPTED),
    (STATE_WAITING_FOR_OPERATOR,      STATE_DENIED),
    (STATE_WAITING_FOR_CREDENTIAL,    STATE_INTERRUPTED),
    (STATE_WAITING_FOR_CREDENTIAL,    STATE_DENIED),
    (STATE_WAITING_FOR_HUMAN_REVIEW,  STATE_INTERRUPTED),
    (STATE_WAITING_FOR_HUMAN_REVIEW,  STATE_DENIED),
    # ── pre-provider terminals (before RUNNING) ──
    (STATE_QUEUED,          STATE_INTERRUPTED),
    (STATE_POLICY_CHECKING, STATE_INTERRUPTED),
    (STATE_POLICY_CHECKING, STATE_DENIED),
    (STATE_POLICY_CHECKING, STATE_UNSUPPORTED),
    (STATE_POLICY_CHECKING, STATE_UNAVAILABLE),
    (STATE_READY,           STATE_INTERRUPTED),
    (STATE_READY,           STATE_DENIED),
    # ── starting failures ──
    (STATE_STARTING,        STATE_FAILED),
    (STATE_STARTING,        STATE_TIMED_OUT),
    (STATE_STARTING,        STATE_INTERRUPTED),
})
# fmt: on


def is_legal_transition(from_state: str, to_state: str) -> bool:
    """Return True only if the transition is listed in EM §8.1.
    Unknown states are treated as fail-closed (False)."""
    if from_state not in ALL_STATES or to_state not in ALL_STATES:
        return False
    return (from_state, to_state) in LEGAL_TRANSITIONS


# ---------------------------------------------------------------------------
# 3. Completion extents (EM §8.3)
# ---------------------------------------------------------------------------

EXTENT_FULL    = "FULL"
EXTENT_PARTIAL = "PARTIAL"
EXTENT_NONE    = "NONE"

COMPLETION_EXTENTS = frozenset({EXTENT_FULL, EXTENT_PARTIAL, EXTENT_NONE})


# ---------------------------------------------------------------------------
# 4. Terminal + extent legality (EM §8.3)
# ---------------------------------------------------------------------------

_TERMINAL_ALLOWED_EXTENTS: dict[str, frozenset[str]] = {
    STATE_COMPLETED:    frozenset({EXTENT_FULL}),
    STATE_FAILED:       frozenset({EXTENT_NONE, EXTENT_PARTIAL}),
    STATE_TIMED_OUT:    frozenset({EXTENT_NONE, EXTENT_PARTIAL}),
    STATE_INTERRUPTED:  frozenset({EXTENT_NONE, EXTENT_PARTIAL}),
    STATE_DENIED:       frozenset({EXTENT_NONE, EXTENT_PARTIAL}),
    STATE_UNAVAILABLE:  frozenset({EXTENT_NONE}),
    STATE_UNSUPPORTED:  frozenset({EXTENT_NONE}),
}


def is_legal_terminal_extent(terminal: str, extent: str) -> bool:
    """Return True only if (terminal, extent) is a legal pair per EM §8.3.

    Fail-closed: unknown terminal or extent yields False.
    """
    if terminal not in _TERMINAL_ALLOWED_EXTENTS or extent not in COMPLETION_EXTENTS:
        return False
    return extent in _TERMINAL_ALLOWED_EXTENTS[terminal]


# ---------------------------------------------------------------------------
# 5. Record classes and kinds (normalized_observation §2)
# ---------------------------------------------------------------------------

CLASS_TARGET_OBSERVATION = "TARGET_OBSERVATION"
CLASS_COVERAGE_FACT     = "COVERAGE_FACT"
CLASS_POLICY_FACT       = "POLICY_FACT"
CLASS_REVIEW_FACT       = "REVIEW_FACT"

RECORD_CLASSES = frozenset({
    CLASS_TARGET_OBSERVATION,
    CLASS_COVERAGE_FACT,
    CLASS_POLICY_FACT,
    CLASS_REVIEW_FACT,
})

KIND_POSITIVE    = "POSITIVE"
KIND_NEGATIVE    = "NEGATIVE"
KIND_INCONCLUSIVE = "INCONCLUSIVE"
KIND_NOT_APPLICABLE = "NOT_APPLICABLE"
KIND_PARTIAL_OBSERVATION = "PARTIAL_OBSERVATION"

KIND_UNTESTED     = "UNTESTED"
KIND_COULD_NOT_TEST = "COULD_NOT_TEST"
KIND_PROVIDER_UNAVAILABLE = "PROVIDER_UNAVAILABLE"
KIND_UNSUPPORTED  = "UNSUPPORTED"
KIND_CANCELLED    = "CANCELLED"

KIND_DENIED  = "DENIED"
KIND_RELEVANT_OUT_OF_SCOPE = "RELEVANT_OUT_OF_SCOPE"
KIND_EXPANDED_AUTHORIZATION_REQUIRED = "EXPANDED_AUTHORIZATION_REQUIRED"

KIND_HUMAN_REVIEW_REQUIRED    = "HUMAN_REVIEW_REQUIRED"
KIND_HUMAN_REVIEW_ATTESTATION = "HUMAN_REVIEW_ATTESTATION"

TARGET_OBSERVATION_KINDS = frozenset({
    KIND_POSITIVE, KIND_NEGATIVE, KIND_INCONCLUSIVE,
    KIND_NOT_APPLICABLE, KIND_PARTIAL_OBSERVATION,
})

COVERAGE_FACT_KINDS = frozenset({
    KIND_UNTESTED, KIND_COULD_NOT_TEST, KIND_PROVIDER_UNAVAILABLE,
    KIND_UNSUPPORTED, KIND_CANCELLED,
})

POLICY_FACT_KINDS = frozenset({
    KIND_DENIED, KIND_RELEVANT_OUT_OF_SCOPE,
    KIND_EXPANDED_AUTHORIZATION_REQUIRED,
})

REVIEW_FACT_KINDS = frozenset({
    KIND_HUMAN_REVIEW_REQUIRED, KIND_HUMAN_REVIEW_ATTESTATION,
})

_KIND_TO_CLASS: dict[str, str] = {}
for _k in TARGET_OBSERVATION_KINDS: _KIND_TO_CLASS[_k] = CLASS_TARGET_OBSERVATION
for _k in COVERAGE_FACT_KINDS:      _KIND_TO_CLASS[_k] = CLASS_COVERAGE_FACT
for _k in POLICY_FACT_KINDS:        _KIND_TO_CLASS[_k] = CLASS_POLICY_FACT
for _k in REVIEW_FACT_KINDS:        _KIND_TO_CLASS[_k] = CLASS_REVIEW_FACT
ALL_RECORD_KINDS = frozenset(_KIND_TO_CLASS)


def record_kind_class(kind: str) -> str:
    """Return the record class for a given kind. Fail-closed: unknown kind → KeyError."""
    return _KIND_TO_CLASS[kind]


def terminal_commit_records(terminal: str, *, provider_started: bool,
                            provider_interacted_with_target: bool,
                            suspended_refusal: bool = False) -> tuple[tuple[str, str], ...]:
    """Return the primary (record_class, record_kind) committed at terminalization.

    P0-03: completion_extent=NONE does NOT mean zero records.
    - DENIED → POLICY_FACT: DENIED
    - UNSUPPORTED → COVERAGE_FACT: UNSUPPORTED
    - UNAVAILABLE → COVERAGE_FACT: PROVIDER_UNAVAILABLE
    - INTERRUPTED (pre-provider) → COVERAGE_FACT: CANCELLED
    - INTERRUPTED (post-provider) → PARTIAL_OBSERVATION and/or COVERAGE_FACT
      (observation-level normalization is out of 02B scope; we return the canonical
       partial pair)
    - COMPLETED/FAILED/TIMED_OUT → observation-level normalization in 02E
    """
    if terminal == STATE_DENIED:
        return ((CLASS_POLICY_FACT, KIND_DENIED),)
    if terminal == STATE_UNSUPPORTED:
        return ((CLASS_COVERAGE_FACT, KIND_UNSUPPORTED),)
    if terminal == STATE_UNAVAILABLE:
        return ((CLASS_COVERAGE_FACT, KIND_PROVIDER_UNAVAILABLE),)
    if terminal == STATE_INTERRUPTED:
        if not provider_started and not suspended_refusal:
            return ((CLASS_COVERAGE_FACT, KIND_CANCELLED),)
        return (
            (CLASS_TARGET_OBSERVATION, KIND_PARTIAL_OBSERVATION),
            (CLASS_COVERAGE_FACT, KIND_COULD_NOT_TEST),
        )
    if terminal in (STATE_COMPLETED, STATE_FAILED, STATE_TIMED_OUT):
        return (
            (CLASS_TARGET_OBSERVATION, KIND_PARTIAL_OBSERVATION),
            (CLASS_COVERAGE_FACT, KIND_COULD_NOT_TEST),
        )
    return ()


# ---------------------------------------------------------------------------
# 6. Execution modes (normalized_observation §3, FRZ-P0-02)
# ---------------------------------------------------------------------------

MODE_AUTHORITATIVE_LEGACY   = "AUTHORITATIVE_LEGACY"
MODE_AUTHORITATIVE_FABRIC   = "AUTHORITATIVE_FABRIC"
MODE_SHADOW_PLAN            = "SHADOW_PLAN"
MODE_SHADOW_IMPORT          = "SHADOW_IMPORT"
MODE_DUAL_RUN_DIAGNOSTIC    = "DUAL_RUN_DIAGNOSTIC"

EXECUTION_MODES = frozenset({
    MODE_AUTHORITATIVE_LEGACY,
    MODE_AUTHORITATIVE_FABRIC,
    MODE_SHADOW_PLAN,
    MODE_SHADOW_IMPORT,
    MODE_DUAL_RUN_DIAGNOSTIC,
})


# ---------------------------------------------------------------------------
# 7. Review-kind vocabulary resolution (FX-039, doc11 §4, evt §6)
# ---------------------------------------------------------------------------

_REVIEW_KIND_ALIASES: dict[str, str] = {
    "EXPERT_REVIEW_REQUIRED":    KIND_HUMAN_REVIEW_REQUIRED,
    "HUMAN_REVIEW_REQUIRED":     KIND_HUMAN_REVIEW_REQUIRED,
    "HUMAN_REVIEW_ATTESTATION":  KIND_HUMAN_REVIEW_ATTESTATION,
}


def resolve_review_kind(kind: str) -> str:
    """Resolve legacy/alias review kinds to their canonical form (FX-039).

    EXPERT_REVIEW_REQUIRED → HUMAN_REVIEW_REQUIRED.
    Unknown input is raised as a deterministic ValueError.
    """
    canonical = _REVIEW_KIND_ALIASES.get(kind)
    if canonical is None:
        raise ValueError(f"unrecognised review kind: {kind!r}")
    return canonical


# ---------------------------------------------------------------------------
# 8. Attempt identity + AttemptResolutionSnapshot (P0-01, FX-049)
# ---------------------------------------------------------------------------

def new_attempt_id(execution_ref: str, attempt_ordinal: int, server_nonce: str,
                   creator_identity: str, created_at_utc: datetime) -> str:
    """Deterministic server-generated opaque attempt identity (P0-01).

    Identity basis = execution_ref + attempt ordinal + server nonce +
    creator identity + creation timestamp. The result is a lowercase hex
    digest prefixed with ``fabric-attempt:``.
    """
    basis = (
        f"{execution_ref}|{attempt_ordinal}|{server_nonce}"
        f"|{creator_identity}|{created_at_utc.isoformat()}"
    )
    digest = hashlib.sha256(basis.encode("utf-8")).hexdigest()
    return f"fabric-attempt:{digest}"


@dataclass(frozen=True)
class AttemptResolutionSnapshot:
    """Immutable resolution snapshot for a single attempt (P0-01, FX-049).

    Fields are appended as they resolve; once committed, the snapshot is
    immutable. A pre-provider terminal (DENIED / UNSUPPORTED / INTERRUPTED
    before start) legitimately carries null provider/adapter identity.
    """
    execution_attempt_id: str
    resolved_authorization_snapshot_ref: Optional[str] = None
    resolved_scope_snapshot_ref: Optional[str] = None
    provider_id: Optional[str] = None
    adapter_id: Optional[str] = None
    provider_version: Optional[str] = None
    adapter_version: Optional[str] = None
    effective_parameters: Optional[dict] = None
    effective_budget: Optional[dict] = None
    execution_environment: Optional[dict] = None
    resolved_target_pinned_state: Optional[dict] = None
    resolved_at_utc: Optional[datetime] = None

    def is_pre_provider(self) -> bool:
        """True when no provider has been selected or resolved yet."""
        return self.provider_id is None and self.adapter_id is None


def validate_pre_provider_snapshot(snapshot: AttemptResolutionSnapshot) -> None:
    """Validate the no-fabricated-provider rule (FX-049).

    A DENIED pre-provider attempt MUST have a valid execution_attempt_id
    AND null provider_id / adapter_id. Raises ValueError on violation.
    """
    if not snapshot.execution_attempt_id:
        raise ValueError("execution_attempt_id is required but missing")
    if not snapshot.is_pre_provider():
        raise ValueError(
            f"pre-provider snapshot must not contain a fabricated provider "
            f"(provider_id={snapshot.provider_id!r}, adapter_id={snapshot.adapter_id!r})"
        )


# ---------------------------------------------------------------------------
# 9. Cancel semantics (FX-050, FX-054, EM §8.1/§8.2)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CancelOutcome:
    """Structured result of a cancel decision (FX-050, FX-054)."""
    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    records: tuple[tuple[str, str], ...]
    cancel_case: Optional[str] = None


def pre_provider_cancel_outcome(pre_state: str) -> CancelOutcome:
    """Return the canonical outcome for a pre-provider cancel (FX-050).

    Legal from QUEUED / POLICY_CHECKING / READY (nothing launched).
    Result: INTERRUPTED + NONE, false/false, COVERAGE_FACT: CANCELLED.
    Cancellation is NEVER recorded as DENIED.
    """
    if pre_state not in frozenset({STATE_QUEUED, STATE_POLICY_CHECKING, STATE_READY}):
        raise ValueError(
            f"pre_provider_cancel_outcome is only defined for "
            f"QUEUED/POLICY_CHECKING/READY, got {pre_state!r}"
        )
    return CancelOutcome(
        terminal_state=STATE_INTERRUPTED,
        completion_extent=EXTENT_NONE,
        provider_started=False,
        provider_interacted_with_target=False,
        records=((CLASS_COVERAGE_FACT, KIND_CANCELLED),),
    )


class StartingCancelCase:
    """STARTING-cancel case classifier (FX-054, EM §8.2)."""
    A = "CASE_A"   # nothing started: no launch/start before cancel
    B = "CASE_B"   # launch initiated, no target interaction
    C = "CASE_C"   # target interaction / requested work occurred

    _VALUES = frozenset({A, B, C})

    @classmethod
    def classify(cls, provider_started: bool,
                 provider_interacted_with_target: bool) -> str:
        """Classify a STARTING cancel based on captured factual fields.

        provider_started and provider_interacted_with_target are FACTUAL;
        they are never inferred from the state name.
        """
        if not provider_started:
            return cls.A
        if not provider_interacted_with_target:
            return cls.B
        return cls.C

    @classmethod
    def validate_case(cls, case: str) -> None:
        if case not in cls._VALUES:
            raise ValueError(f"invalid starting cancel case: {case!r}")


def starting_cancel_outcome(case: str, *, provider_started: bool,
                            provider_interacted_with_target: bool,
                            completion_extent: str = EXTENT_NONE) -> CancelOutcome:
    """Return the canonical outcome for a STARTING-phase cancel (FX-054).

    The three cases are fully defined by EM §8.2 CASE A/B/C. The factual
    flags are carried through; completion_extent is determined by the caller
    based on what was actually requested work done.
    """
    StartingCancelCase.validate_case(case)

    if case == StartingCancelCase.A:
        return CancelOutcome(
            terminal_state=STATE_INTERRUPTED,
            completion_extent=EXTENT_NONE,
            provider_started=False,
            provider_interacted_with_target=False,
            records=((CLASS_COVERAGE_FACT, KIND_CANCELLED),),
            cancel_case=case,
        )

    if case == StartingCancelCase.B:
        return CancelOutcome(
            terminal_state=STATE_INTERRUPTED,
            completion_extent=completion_extent,
            provider_started=True,
            provider_interacted_with_target=False,
            records=((CLASS_COVERAGE_FACT, KIND_CANCELLED),),
            cancel_case=case,
        )

    # CASE_C: target interaction occurred; normalize retained material
    return CancelOutcome(
        terminal_state=STATE_INTERRUPTED,
        completion_extent=EXTENT_PARTIAL if completion_extent == EXTENT_PARTIAL else completion_extent,
        provider_started=True,
        provider_interacted_with_target=True,
        records=(
            (CLASS_TARGET_OBSERVATION, KIND_PARTIAL_OBSERVATION),
            (CLASS_COVERAGE_FACT, KIND_COULD_NOT_TEST),
        ),
        cancel_case=case,
    )
