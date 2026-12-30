"""Phase 15 P15-01 - honest, read-only multi-domain security pack composition.

A *pack* declares which capabilities a single operator-facing question spans,
across domains. This module composes packs and reports, honestly, what was and
was not actually covered.

Read-only by construction
-------------------------
``assess_pack`` consumes per-capability results that are **already terminal** and
derives a pack-level statement about them. It executes nothing, dispatches
nothing, and grants nothing:

* it imports no provider, gate, orchestration, authorization, grant, scope or
  consent primitive - only ``dataclasses``/``typing`` plus the frozen
  ``registry``/``types`` vocabularies;
* it accepts no authorization input, so it cannot widen any authorization
  envelope: composition is not a grant;
* it never mutates a session, a record store, or a target.

Why this is the first slice
---------------------------
A pack that could execute or authorize would have to be justified against a
reproducible defect. No such defect exists, so the first slice refuses both
powers entirely and gets the honest-accounting core right first.

The honesty rules
-----------------
1. Weakest-ceiling extent (AC-07): pack ``FULL`` requires **every** declared
   member ``COMPLETED`` + ``FULL``. Any non-contributing member forces ``NONE``.
2. No false coverage (AC-08/AC-09): ``UNAVAILABLE``, ``UNSUPPORTED`` and
   ``DENIED`` members, members with zero extent, and members with **no result at
   all** never contribute coverage - whatever extent they claim for themselves.
3. Per-capability distinguishability (AC-10/AC-11): every member keeps its own
   identity, terminal state, extent and verbatim ``record_refs``. Nothing is
   flattened into a pack-level success boolean or a merged record set.
4. Fail closed (AC-13): unknown terminal states, non-terminal states and unknown
   extent values raise rather than default.

Convention: frozen dataclasses (repo idiom), no enum.Enum, pure functions.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional

# ``registry.py`` owns the multi-domain vocabulary and is frozen for P15-01
# (AC-16), so the vocabulary is read here, never re-declared and never widened.
from .registry import _DOMAINS as REGISTRY_DOMAINS

# P15-02 reads records strictly. ``put`` is never called (AC-32).
from .records import CrossSessionError
from .types import (
    EXTENT_FULL,
    EXTENT_NONE,
    EXTENT_PARTIAL,
    STATE_COMPLETED,
    STATE_DENIED,
    STATE_FAILED,
    STATE_INTERRUPTED,
    STATE_TIMED_OUT,
    STATE_UNAVAILABLE,
    STATE_UNSUPPORTED,
    terminal_commit_records,
)


# ---------------------------------------------------------------------------
# Vocabularies
# ---------------------------------------------------------------------------

PACK_COMPOSITION_VERSION = "1.0"

#: A pack is by definition multi-capability (AC-04).
MIN_PACK_MEMBERS = 2

#: Only genuinely terminal states may be assessed (AC-13). A still-running
#: member is an error, never a partial credit.
KNOWN_TERMINAL_STATES = frozenset({
    STATE_COMPLETED,
    STATE_FAILED,
    STATE_TIMED_OUT,
    STATE_INTERRUPTED,
    STATE_DENIED,
    STATE_UNAVAILABLE,
    STATE_UNSUPPORTED,
})

KNOWN_EXTENTS = frozenset({EXTENT_NONE, EXTENT_PARTIAL, EXTENT_FULL})

#: Terminals that can never contribute successful coverage, whatever extent the
#: result claims for itself (AC-08).
NON_CONTRIBUTING_TERMINALS = frozenset({
    STATE_DENIED,
    STATE_UNAVAILABLE,
    STATE_UNSUPPORTED,
})

REASON_MISSING_RESULT = "MISSING_RESULT"
REASON_ZERO_EXTENT = "ZERO_EXTENT"
REASON_UNMAPPED_TERMINAL = "UNMAPPED_TERMINAL"

# --- P15-02 verification verdicts -----------------------------------------
# A member that did not resolve through the trusted runtime path is not a
# completed capability run. It is structurally valid and evidentially empty.

REASON_UNVERIFIED = "UNVERIFIED"
REASON_UNRESOLVED_EXECUTION_REF = "UNRESOLVED_EXECUTION_REF"
REASON_CAPABILITY_MISMATCH = "CAPABILITY_MISMATCH"
REASON_ATTEMPT_UNBOUND = "ATTEMPT_UNBOUND"
REASON_EXTENT_NOT_SERVER_FORCED = "EXTENT_NOT_SERVER_FORCED"
REASON_RECORD_UNRESOLVED = "RECORD_UNRESOLVED"
REASON_RECORD_ATTEMPT_MISMATCH = "RECORD_ATTEMPT_MISMATCH"
REASON_SESSION_MISMATCH = "SESSION_MISMATCH"
REASON_NO_RECORD_EVIDENCE = "NO_RECORD_EVIDENCE"


class PackValidationError(Exception):
    """Raised on deterministic pack-specification validation failure.

    Carries a deterministic, sorted reason tuple (AC-01, AC-18, AC-19).
    """

    def __init__(self, reasons: list[str]):
        self.reasons = tuple(reasons)
        super().__init__(f"pack validation failed ({len(self.reasons)} reasons)")


# ---------------------------------------------------------------------------
# Pack specification
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PackSpec:
    """A declared, cross-domain composition of capabilities.

    A spec is a *declaration only*. It grants nothing and executes nothing.
    """

    pack_id: str
    pack_name: str
    member_capability_ids: tuple[str, ...]


def validate_pack_spec(spec: PackSpec, *, registry: Any) -> list[str]:
    """Deterministic, sorted validation of a PackSpec against a live registry.

    Multi-domain-ness is **derived** from member contracts via
    ``CapabilityContract.domain`` (AC-02); a pack author can never hand-assert
    which domain a capability belongs to.

    The domain check is defence in depth: ``CapabilityRegistry.register()``
    already rejects an out-of-vocabulary domain, so a contract carrying one can
    only reach us through a registry that does not validate.

    Returns a list of human-readable reasons. Empty = valid.
    """
    reasons: list[str] = []

    if not spec.pack_id or not isinstance(spec.pack_id, str):
        reasons.append(f"pack_id invalid: {spec.pack_id!r}")
    if not spec.pack_name or not isinstance(spec.pack_name, str):
        reasons.append(f"pack_name invalid: {spec.pack_name!r}")

    members = tuple(spec.member_capability_ids)
    if len(members) < MIN_PACK_MEMBERS:
        reasons.append(
            f"members must declare >={MIN_PACK_MEMBERS} capabilities "
            f"(a pack is multi-capability by definition); got {len(members)}"
        )

    for capability_id in sorted({m for m in members if members.count(m) > 1}):
        reasons.append(f"duplicate member: {capability_id}")

    for capability_id in sorted(set(members)):
        contract = registry.get(capability_id)
        if contract is None:
            reasons.append(f"unknown capability: {capability_id}")
            continue
        domain = getattr(contract, "domain", None)
        if domain not in REGISTRY_DOMAINS:
            reasons.append(f"domain invalid for {capability_id}: {domain!r}")

    return sorted(reasons)


# ---------------------------------------------------------------------------
# Per-member outcome (evidence and execution outcome, kept distinct)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MemberOutcome:
    """One already-terminal per-capability result.

    ``domain`` is deliberately **absent**: it is derived from the member's
    capability contract at assessment time (AC-02), so a caller cannot attach a
    capability to a domain of its own choosing.

    ``verified``/``resolution_reason`` carry the P15-02 provenance verdict.
    ``verified=False`` is the default, because P15-01 outcomes are supplied and
    therefore unproven by construction; only ``resolve_pack_outcomes`` may set it
    True, and only from the trusted runtime path.
    """

    capability_id: str
    terminal_state: str
    completion_extent: str
    provider_started: bool = False
    provider_interacted_with_target: bool = False
    record_refs: tuple[str, ...] = ()
    finding_count: int = 0
    engine_status: str = ""
    engine_key: str = ""
    execution_ref: str = ""
    execution_attempt_id: str = ""
    verified: bool = False
    resolution_reason: Optional[str] = None

    @classmethod
    def from_result(cls, result: Any) -> "MemberOutcome":
        """Adapt a ``CapabilityRunResult``-shaped object.

        Duck-typed on purpose: importing ``capability_app`` would drag every
        capability engine into this module and break the read-only import
        boundary that AC-06 is proved by.
        """
        return cls(
            capability_id=str(result.capability_id),
            terminal_state=str(result.terminal_state),
            completion_extent=str(result.completion_extent),
            provider_started=bool(result.provider_started),
            provider_interacted_with_target=bool(
                result.provider_interacted_with_target
            ),
            record_refs=tuple(result.record_refs),
            finding_count=int(result.finding_count),
            engine_status=str(getattr(result, "engine_status", "")),
            engine_key=str(getattr(result, "engine_key", "")),
            # A *claimed* execution/attempt reference. It is captured, never
            # trusted: only resolve_pack_outcomes can set verified=True.
            execution_ref=str(getattr(result, "execution_ref", "")),
            execution_attempt_id=str(getattr(result, "execution_attempt_id", "")),
        )

    @classmethod
    def from_mapping(cls, entry: Mapping[str, Any]) -> "MemberOutcome":
        """Adapt the ``CapabilityRunResult.session_data_entry()`` dict shape."""
        finished = entry.get("finished_event_payload") or {}
        return cls(
            capability_id=str(entry["capability_id"]),
            terminal_state=str(entry["terminal_state"]),
            completion_extent=str(entry["completion_extent"]),
            provider_started=bool(entry.get("provider_started", False)),
            provider_interacted_with_target=bool(
                entry.get("provider_interacted_with_target", False)
            ),
            record_refs=tuple(entry.get("record_refs") or ()),
            finding_count=int(entry.get("finding_count", 0)),
            engine_status=str(entry.get("engine_status", "")),
            engine_key=str(entry.get("engine_key", "")),
            execution_attempt_id=str(finished.get("execution_attempt_id", "")),
        )


def _terminal_reason(outcome: MemberOutcome) -> str:
    """Machine-readable non-contribution reason, mapped through P0-03.

    Reuses the frozen ``terminal_commit_records`` rule so a pack cannot drift
    from the record taxonomy: ``DENIED`` -> ``POLICY_FACT:DENIED``,
    ``UNAVAILABLE`` -> ``COVERAGE_FACT:PROVIDER_UNAVAILABLE``,
    ``UNSUPPORTED`` -> ``COVERAGE_FACT:UNSUPPORTED``.
    """
    pairs = terminal_commit_records(
        outcome.terminal_state,
        provider_started=outcome.provider_started,
        provider_interacted_with_target=outcome.provider_interacted_with_target,
    )
    if not pairs:
        return f"{REASON_UNMAPPED_TERMINAL}:{outcome.terminal_state}"
    record_class, record_kind = pairs[0]
    return f"{record_class}:{record_kind}"


# ---------------------------------------------------------------------------
# Assessment
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PackMember:
    """One member's contribution, with its evidence and outcome intact."""

    capability_id: str
    domain: str
    terminal_state: Optional[str]
    completion_extent: Optional[str]
    contributes: bool
    non_contributing_reason: Optional[str]
    provider_started: bool
    provider_interacted_with_target: bool
    record_refs: tuple[str, ...]
    finding_count: int
    engine_status: str
    engine_key: str
    execution_ref: str = ""
    execution_attempt_id: str = ""
    verified: bool = False
    resolution_reason: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "capability_id": self.capability_id,
            "domain": self.domain,
            "terminal_state": self.terminal_state,
            "completion_extent": self.completion_extent,
            "contributes": self.contributes,
            "non_contributing_reason": self.non_contributing_reason,
            "provider_started": self.provider_started,
            "provider_interacted_with_target": self.provider_interacted_with_target,
            "record_refs": list(self.record_refs),
            "finding_count": self.finding_count,
            "engine_status": self.engine_status,
            "engine_key": self.engine_key,
            "execution_ref": self.execution_ref,
            "execution_attempt_id": self.execution_attempt_id,
            "verified": self.verified,
            "resolution_reason": self.resolution_reason,
        }


@dataclass(frozen=True)
class PackAssessment:
    """Honest pack-level statement over per-member outcomes.

    There is deliberately **no pack-level finding count**: a flattened count is
    exactly the conflation AC-10 forbids. Per-member ``finding_count`` is the
    only place a number of findings appears.
    """

    pack_id: str
    pack_name: str
    composition_version: str
    members: tuple[PackMember, ...]
    domains: tuple[str, ...]
    member_count: int
    contributing_count: int
    pack_extent: str
    covers_declared_members: bool
    non_contributing: tuple[tuple[str, str], ...]
    record_ref_union: tuple[str, ...]


def _validate_outcome(outcome: MemberOutcome) -> None:
    """Fail closed on values this slice cannot honestly interpret (AC-13)."""
    if outcome.terminal_state not in KNOWN_TERMINAL_STATES:
        raise ValueError(
            f"non-terminal or unknown terminal_state for "
            f"{outcome.capability_id!r}: {outcome.terminal_state!r}; "
            f"a pack may only be assessed over terminal results"
        )
    if outcome.completion_extent not in KNOWN_EXTENTS:
        raise ValueError(
            f"unknown completion_extent for {outcome.capability_id!r}: "
            f"{outcome.completion_extent!r}"
        )


def _assess_member(
    capability_id: str,
    domain: str,
    outcome: Optional[MemberOutcome],
    *,
    require_verified: bool = False,
    unresolved_reason: Optional[str] = None,
) -> PackMember:
    if outcome is None:
        # Absence is never read as success (AC-09).
        return PackMember(
            capability_id=capability_id,
            domain=domain,
            terminal_state=None,
            completion_extent=None,
            contributes=False,
            non_contributing_reason=unresolved_reason or REASON_MISSING_RESULT,
            provider_started=False,
            provider_interacted_with_target=False,
            record_refs=(),
            finding_count=0,
            engine_status="",
            engine_key="",
            execution_ref="",
            execution_attempt_id="",
            verified=False,
            resolution_reason=None,
        )

    if require_verified and not outcome.verified:
        # P15-02 AC-29/AC-31: structural validity is not proof of completed
        # work. An outcome that never resolved through the trusted runtime path
        # earns zero credit, whatever terminal_state and extent it claims.
        contributes, reason = False, (
            outcome.resolution_reason or REASON_UNVERIFIED
        )
    elif outcome.terminal_state != STATE_COMPLETED:
        # Covers DENIED / UNAVAILABLE / UNSUPPORTED (NON_CONTRIBUTING_TERMINALS)
        # plus FAILED / TIMED_OUT / INTERRUPTED: none of these can contribute
        # successful coverage, whatever extent the result claims for itself
        # (AC-08). The reason is mapped through the frozen P0-03 rule.
        contributes, reason = False, _terminal_reason(outcome)
    elif outcome.completion_extent == EXTENT_NONE:
        contributes, reason = False, REASON_ZERO_EXTENT
    else:
        contributes, reason = True, None

    return PackMember(
        capability_id=capability_id,
        domain=domain,
        terminal_state=outcome.terminal_state,
        completion_extent=outcome.completion_extent,
        contributes=contributes,
        non_contributing_reason=reason,
        provider_started=outcome.provider_started,
        provider_interacted_with_target=outcome.provider_interacted_with_target,
        record_refs=outcome.record_refs,
        finding_count=outcome.finding_count,
        engine_status=outcome.engine_status,
        engine_key=outcome.engine_key,
        execution_ref=outcome.execution_ref,
        execution_attempt_id=outcome.execution_attempt_id,
        verified=outcome.verified,
        resolution_reason=outcome.resolution_reason,
    )


def assess_pack(
    spec: PackSpec,
    outcomes: Iterable[MemberOutcome],
    *,
    registry: Any,
    require_verified: bool = False,
    resolution_reasons: Optional[Mapping[str, str]] = None,
) -> PackAssessment:
    """Derive an honest pack-level statement from per-member outcomes.

    Pure: no execution, no dispatch, no authorization, no store mutation. Input
    order does not affect the result (AC-12); members are reported in the order
    the pack declares them.

    With ``require_verified=False`` (the default) this is exactly P15-01:
    aggregation over supplied outcomes. With ``require_verified=True`` a member
    that did not resolve through the trusted runtime path earns zero credit
    (P15-02 AC-29/AC-31).

    Raises ``PackValidationError`` for an invalid spec, a duplicate outcome, or
    an outcome for a capability the pack did not declare. Raises ``ValueError``
    for a non-terminal or unknown terminal state, or an unknown extent (AC-13).
    Raises ``CrossSessionError`` if a resolved record belongs to another session.
    """
    reasons = validate_pack_spec(spec, registry=registry)
    if reasons:
        raise PackValidationError(reasons)

    by_capability: dict[str, MemberOutcome] = {}
    for outcome in outcomes:
        if outcome.capability_id in by_capability:
            # Ambiguous evidence: two results for one capability in one pack.
            # Fail closed rather than pick a winner (AC-18).
            reasons.append(f"duplicate outcome for capability: {outcome.capability_id}")
            continue
        _validate_outcome(outcome)
        by_capability[outcome.capability_id] = outcome

    declared = set(spec.member_capability_ids)
    for capability_id in sorted(set(by_capability) - declared):
        # Silently dropping evidence would make the assessment unfaithful (AC-19).
        reasons.append(f"undeclared outcome for capability: {capability_id}")

    if reasons:
        raise PackValidationError(sorted(reasons))

    members: list[PackMember] = []
    unresolved_reasons = dict(resolution_reasons or {})
    for capability_id in spec.member_capability_ids:
        contract = registry.get(capability_id)
        members.append(
            _assess_member(
                capability_id,
                getattr(contract, "domain", None),
                by_capability.get(capability_id),
                require_verified=require_verified,
                # An unresolved member reports *why* it earned no credit, not a
                # generic "missing".
                unresolved_reason=unresolved_reasons.get(capability_id),
            )
        )

    contributing = tuple(m for m in members if m.contributes)

    # Weakest-ceiling extent (AC-07). FULL requires every declared member
    # COMPLETED + FULL; one non-contributing member collapses the pack to NONE.
    if len(contributing) < len(members):
        pack_extent = EXTENT_NONE
    elif any(m.completion_extent == EXTENT_PARTIAL for m in contributing):
        pack_extent = EXTENT_PARTIAL
    else:
        pack_extent = EXTENT_FULL

    return PackAssessment(
        pack_id=spec.pack_id,
        pack_name=spec.pack_name,
        composition_version=PACK_COMPOSITION_VERSION,
        members=tuple(members),
        domains=tuple(sorted({m.domain for m in members if m.domain is not None})),
        member_count=len(members),
        contributing_count=len(contributing),
        pack_extent=pack_extent,
        covers_declared_members=len(contributing) == len(members),
        non_contributing=tuple(
            (m.capability_id, m.non_contributing_reason)
            for m in members
            if not m.contributes
        ),
        # Derived union only. It never replaces per-member attribution (AC-11).
        record_ref_union=tuple(sorted({
            ref for m in members for ref in m.record_refs
        })),
    )


class PackBindingError(Exception):
    """Raised when the trusted runtime path cannot be used as given (AC-28).

    Distinct from ``PackValidationError`` (a bad pack declaration) and from
    ``CrossSessionError`` (a record from the wrong session): this means the
    store handed to the resolver does not belong to the session being assessed.
    """


@dataclass(frozen=True)
class ResolvedMember:
    """The P15-02 verdict for one declared member.

    ``outcome`` is ``None`` exactly when the member could not be resolved
    through the trusted runtime path, in which case ``reason`` says why.
    """

    outcome: Optional[MemberOutcome]
    reason: Optional[str]
    verified: bool


def _unresolved(reason: str) -> ResolvedMember:
    return ResolvedMember(outcome=None, reason=reason, verified=False)


def _server_forced_extent(terminal_state: str, claimed_extent: str) -> str:
    """Re-derive extent the way ``capability_app.py:2372-2374`` forces it.

    Mirrors the conduit exactly, so a bag entry that disagrees with the rule the
    runtime itself applies is caught rather than trusted.
    """
    return claimed_extent if terminal_state == STATE_COMPLETED else EXTENT_NONE


def resolve_pack_outcomes(
    spec: PackSpec,
    *,
    session_ref: str,
    execution_refs: Mapping[str, str],
    capability_runs: Mapping[str, Any],
    record_store: Any,
) -> dict[str, ResolvedMember]:
    """Resolve each declared member through the trusted runtime path (P15-02).

    Caller states only **which execution** it believes covers each member. Every
    fact in the resulting outcome - terminal state, extent, record refs, attempt -
    is read from the session's ``capability_runs`` bag and that session's record
    store. There is deliberately no parameter through which a caller can state a
    terminal state or an extent (AC-20).

    Verification chain, all of it required:

    * the ``execution_ref`` is present in this session's bag (AC-21);
    * the bag entry's ``capability_id`` is the declared member's (AC-22);
    * the entry carries a non-empty ``execution_attempt_id`` (AC-23);
    * the claimed extent equals the server-forced extent (AC-24);
    * every ``record_ref`` resolves in this session's store (AC-25), and each
      resolved record belongs to this session (AC-26) and to this execution and
      attempt (AC-27).

    ``record_store.session_ref`` must equal ``session_ref`` (AC-28). A record from
    another session raises ``CrossSessionError`` rather than being downgraded.

    Read-only: ``record_store.get`` is the only store method called (AC-32).
    """
    if getattr(record_store, "session_ref", None) != session_ref:
        raise PackBindingError(
            f"record store session {getattr(record_store, 'session_ref', None)!r} "
            f"!= pack session {session_ref!r}"
        )

    resolution: dict[str, ResolvedMember] = {}
    for capability_id in spec.member_capability_ids:
        execution_ref = execution_refs.get(capability_id)
        if not execution_ref:
            # Never run: nothing claims this member was executed.
            resolution[capability_id] = _unresolved(REASON_MISSING_RESULT)
            continue

        entry = capability_runs.get(execution_ref)
        if entry is None:
            resolution[capability_id] = _unresolved(REASON_UNRESOLVED_EXECUTION_REF)
            continue

        if str(entry.get("capability_id")) != capability_id:
            # Anti-alias control: one capability's work is never credited to
            # another, even when the execution really happened.
            resolution[capability_id] = _unresolved(REASON_CAPABILITY_MISMATCH)
            continue

        terminal_state = str(entry["terminal_state"])
        claimed_extent = str(entry["completion_extent"])
        if terminal_state not in KNOWN_TERMINAL_STATES:
            raise ValueError(
                f"trusted bag carries a non-terminal or unknown terminal_state "
                f"for {capability_id!r}: {terminal_state!r}"
            )
        if claimed_extent not in KNOWN_EXTENTS:
            raise ValueError(
                f"trusted bag carries an unknown completion_extent for "
                f"{capability_id!r}: {claimed_extent!r}"
            )
        if _server_forced_extent(terminal_state, claimed_extent) != claimed_extent:
            resolution[capability_id] = _unresolved(REASON_EXTENT_NOT_SERVER_FORCED)
            continue

        finished = entry.get("finished_event_payload") or {}
        attempt_id = str(finished.get("execution_attempt_id") or "")
        if not attempt_id:
            resolution[capability_id] = _unresolved(REASON_ATTEMPT_UNBOUND)
            continue

        record_refs = tuple(entry.get("record_refs") or ())
        unresolved: Optional[str] = None
        if terminal_state == STATE_COMPLETED and claimed_extent != EXTENT_NONE \
                and not record_refs:
            # A member claiming completed coverage with no evidence at all is
            # not evidence. Every COMPLETED app-path run in
            # tests/test_fabric_phase_03_c_app_path.py commits >=1 record.
            unresolved = REASON_NO_RECORD_EVIDENCE

        for ref in record_refs:
            if unresolved is not None:
                break
            record = record_store.get(ref)
            if record is None:
                unresolved = REASON_RECORD_UNRESOLVED
                break
            if record.session_ref != session_ref:
                raise CrossSessionError(
                    f"pack member {capability_id!r} cites record {ref!r} from "
                    f"session {record.session_ref!r}, not {session_ref!r}"
                )
            if (record.execution_ref != execution_ref
                    or record.execution_attempt_id != attempt_id):
                unresolved = REASON_RECORD_ATTEMPT_MISMATCH
                break

        if unresolved is not None:
            resolution[capability_id] = _unresolved(unresolved)
            continue

        resolution[capability_id] = ResolvedMember(
            outcome=MemberOutcome(
                capability_id=capability_id,
                terminal_state=terminal_state,
                completion_extent=claimed_extent,
                provider_started=bool(entry.get("provider_started", False)),
                provider_interacted_with_target=bool(
                    entry.get("provider_interacted_with_target", False)
                ),
                record_refs=record_refs,
                finding_count=int(entry.get("finding_count", 0)),
                engine_status=str(entry.get("engine_status", "")),
                engine_key=str(entry.get("engine_key", "")),
                execution_ref=execution_ref,
                execution_attempt_id=attempt_id,
                verified=True,
                resolution_reason=None,
            ),
            reason=None,
            verified=True,
        )

    return resolution


def outcomes_and_reasons(
    resolution: Mapping[str, ResolvedMember],
) -> tuple[dict[str, MemberOutcome], dict[str, str]]:
    """Split a resolution into ``(outcomes, reasons)`` for :func:`assess_pack`.

    Unresolved members contribute no outcome and carry their precise reason, so
    the pack reports *why* a member earned no credit rather than a generic
    "missing".
    """
    outcomes = {
        capability_id: r.outcome
        for capability_id, r in resolution.items()
        if r.outcome is not None
    }
    reasons = {
        capability_id: r.reason
        for capability_id, r in resolution.items()
        if r.reason is not None
    }
    return outcomes, reasons


def security_pack_int_record(assessment: PackAssessment) -> dict[str, Any]:
    """JSON-safe observability projection of a pack assessment.

    Plain ``json.dumps``-able with no custom encoder (AC-15), and read-time
    distinguishable via ``composition_version``. Not a security finding and not a
    durable record: durable pack records are deferred to P15-02.
    """
    return {
        "pack_id": assessment.pack_id,
        "pack_name": assessment.pack_name,
        "composition_version": assessment.composition_version,
        "domains": list(assessment.domains),
        "member_count": assessment.member_count,
        "contributing_count": assessment.contributing_count,
        "pack_extent": assessment.pack_extent,
        "covers_declared_members": assessment.covers_declared_members,
        "non_contributing": [
            {"capability_id": capability_id, "reason": reason}
            for capability_id, reason in assessment.non_contributing
        ],
        "record_ref_union": list(assessment.record_ref_union),
        "members": [m.to_dict() for m in assessment.members],
    }
