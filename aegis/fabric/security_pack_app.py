"""Phase 15 P15-03 - the pack application integration boundary.

Where P15-02 verified provenance against a bag and a store the **caller supplied**,
this module obtains both from the authenticated session itself and enforces verified
assessment. It is the only supported way for the application to make a pack claim.

Three properties are structural, not conventions:

1. **No bag/store pair is accepted.** ``assess_pack_for_session`` has no
   ``capability_runs`` and no ``record_store`` parameter (AC-36). It loads the bag
   from the session's own filtered snapshot (AC-37) and builds the store at the
   session's own path (AC-38).
2. **Verified assessment is not optional.** ``require_verified=True`` is hardcoded.
   The permissive default exists only so P15-01's pure aggregation semantics stay
   intact, and it is unreachable from here (AC-39).
3. **Execution refs are derived, never supplied** (AC-40). The entry point has no
   ``execution_refs`` parameter; which execution covers a member is read out of the
   session's own bag.

Separation of modes
-------------------
Pure aggregation lives in :mod:`aegis.fabric.security_pack` and knows nothing about
sessions or the web. This module imports it and adds no aggregation semantics of its
own (AC-46). If you find yourself reaching for ``assess_pack`` with
``require_verified=False`` from application code, that is the bug this module exists
to prevent.

Scope honesty
-------------
This module performs **no** authorization. Ownership enforcement belongs to the web
layer that resolved the session via ``_session_or_404``; this module relies on that
having already happened and does not duplicate or widen it (AC-47).

Selection is explicit (P15-04)
------------------------------
The conduit used to derive ``execution_ref = f"exec:{sid}"``, a session-scoped value,
and the bag was keyed by it. Every capability run in a session therefore overwrote the
previous one, so a member the bag did not carry was ``MISSING_RESULT`` and a
multi-member pack could never honestly be ``FULL``.

The root fix was made in the conduit, against the frozen execution model: ``execution_ref``
is now derived from the requested operation's discrimination domain (so two different
capabilities in one session are two different executions), while repeated attempts of the
same request keep one identity. Per-attempt outcomes land under the additive
``capability_attempts`` key.

So this module now reduces attempt history to one entry per execution identity before
resolving members, selecting the attempt with the highest ``attempt_ordinal`` rather than
whichever entry happened to be read last. Two conditions still fail closed, because
"unknown" is the honest answer when the evidence does not identify one execution:

* two *distinct* execution identities claiming one member -> ``AMBIGUOUS_MEMBERSHIP``;
* one execution whose attempts carry no ``attempt_ordinal`` -> ``UNORDERED_ATTEMPTS``.

This module still does not paper over missing evidence: it will not synthesise membership
or an outcome from any other source, because an outcome nobody can point to is not
evidence.

Convention: frozen dataclasses (repo idiom), pure-ish functions, no enum.Enum.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Optional

from .security_pack import (
    PackAssessment,
    PackSpec,
    assess_pack,
    outcomes_and_reasons,
    resolve_pack_outcomes,
)
from .security_pack_record import (
    build_pack_assessment_record,
    durable_claim_available,
)

# The exact path builder the conduit *writes* durable records through. Re-deriving
# this locally would risk the pack reading a different store than the capability run
# populated, which would turn every member into RECORD_UNRESOLVED for no honest
# reason. Importing it is deliberate: correctness beats import weight here, and the
# alternative - duplicating the path logic - is exactly the drift AC-38 forbids.
from .capability_app import _session_store_path


#: Data-bag key the conduit emits capability runs under, keyed by execution_ref.
CAPABILITY_RUNS_KEY = "capability_runs"

#: Data-bag key the conduit emits per-attempt outcomes under, keyed by
#: execution_attempt_id (P15-04). Preferred over ``capability_runs`` for selection
#: because it keeps every attempt of one execution readable.
CAPABILITY_ATTEMPTS_KEY = "capability_attempts"

#: Raised as a per-member reason (never as an exception) when the bag holds more
#: than one execution for a declared member and the honest answer is "unknown".
REASON_AMBIGUOUS_MEMBERSHIP = "AMBIGUOUS_MEMBERSHIP"

#: Raised when one execution has several attempts and no attempt carries an
#: ``attempt_ordinal``, so no attempt can be selected on the record and none may
#: be picked by position.
REASON_UNORDERED_ATTEMPTS = "UNORDERED_ATTEMPTS"


class PackSessionError(Exception):
    """Raised when the supplied session cannot own the identity being assessed.

    Distinct from ``CrossSessionError`` (a record from the wrong session) and from
    ``PackBindingError`` (a store that does not belong to the session): this means
    the session object itself is not the session being assessed.
    """


def _session_capability_runs(session: Any) -> Mapping[str, Any]:
    """Read the bag through the session's own filtered snapshot (AC-37).

    ``Session.snapshot()`` is what the HTTP layer serves, and it excludes
    ``findings_raw``, ``proof`` and ``visuals``. Going through it means the pack sees
    exactly what a client would see, and cannot reach an unfiltered field by reading
    ``session.data`` directly.
    """
    data = session.snapshot(0).get("data") or {}
    return data.get(CAPABILITY_RUNS_KEY) or {}


def _session_capability_attempts(session: Any) -> Mapping[str, Any]:
    """Read the per-attempt outcome history through the same filtered snapshot."""
    data = session.snapshot(0).get("data") or {}
    return data.get(CAPABILITY_ATTEMPTS_KEY) or {}


def _select_attempts(
    attempts: Mapping[str, Any],
) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    """Reduce per-attempt entries to one entry per ``execution_ref``.

    Repeated attempts of one capability share one ``execution_ref`` by definition
    (frozen execution model §3.1: same semantic request -> SAME execution_ref ->
    NEW attempt), so they are one execution with several attempts - not an
    ambiguity. Selection is explicit: the attempt with the highest
    ``attempt_ordinal``, which the conduit assigns monotonically per
    ``execution_ref``.

    Returns ``(selected, unordered)``. If any attempt of an execution carries no
    ordinal, that execution is reported in ``unordered`` instead of being resolved
    by position, because dict order is not evidence of recency.
    """
    by_execution: dict[str, list[Mapping[str, Any]]] = {}
    for attempt_id, entry in attempts.items():
        entry = entry or {}
        execution_ref = str(entry.get("execution_ref", "") or "")
        if not execution_ref:
            continue
        by_execution.setdefault(execution_ref, []).append(entry)

    selected: dict[str, dict[str, Any]] = {}
    unordered: dict[str, str] = {}
    for execution_ref, entries in by_execution.items():
        capability_id = str(entries[0].get("capability_id", ""))
        ordinals = [e.get("attempt_ordinal") for e in entries]
        if any(not isinstance(o, int) or isinstance(o, bool) for o in ordinals):
            if capability_id:
                unordered[capability_id] = REASON_UNORDERED_ATTEMPTS
            continue
        if len(set(ordinals)) != len(ordinals):
            # Distinct attempts sharing an ordinal means the sequence forked - which
            # is what a process-local counter does after a restart if its durable
            # floor is not recovered. Two attempts cannot both be "the latest", so
            # this fails closed rather than tie-breaking on read order.
            if capability_id:
                unordered[capability_id] = REASON_UNORDERED_ATTEMPTS
            continue
        best = max(entries, key=lambda e: e["attempt_ordinal"])
        selected[execution_ref] = {
            "execution_attempt_id": best.get("execution_attempt_id"),
            "attempt_ordinal": best["attempt_ordinal"],
            **{k: v for k, v in best.items()
               if k not in ("execution_ref", "execution_attempt_id",
                            "attempt_ordinal")},
        }
    return selected, unordered


def _derive_execution_refs(
    spec: PackSpec,
    capability_runs: Mapping[str, Any],
) -> tuple[dict[str, str], dict[str, str]]:
    """Work out which execution covers each declared member, from the bag (AC-40).

    Returns ``(refs, ambiguous)``. A member with no execution is simply absent from
    ``refs`` and is reported as ``MISSING_RESULT`` downstream. A member with more
    than one *distinct execution identity* is recorded in ``ambiguous`` rather than
    resolved to one of them: picking silently would let a stale re-run masquerade as
    the current one (AC-41). Repeated attempts inside a single execution identity are
    not ambiguity and are resolved by :func:`_select_attempts` before this runs.
    """
    by_capability: dict[str, list[str]] = {}
    for execution_ref, entry in capability_runs.items():
        capability_id = str((entry or {}).get("capability_id", ""))
        by_capability.setdefault(capability_id, []).append(execution_ref)

    refs: dict[str, str] = {}
    ambiguous: dict[str, str] = {}
    for capability_id in spec.member_capability_ids:
        candidates = sorted(by_capability.get(capability_id, ()))
        if len(candidates) == 1:
            refs[capability_id] = candidates[0]
        elif len(candidates) > 1:
            ambiguous[capability_id] = REASON_AMBIGUOUS_MEMBERSHIP
    return refs, ambiguous


def _ambiguous_capabilities(attempts: Mapping[str, Any]) -> set[str]:
    """Capabilities whose attempts span more than one execution identity.

    Retained from the attempt history even after :func:`_select_attempts` drops the
    unorderable ones, so an unorderable execution still fails closed for its member
    instead of silently vanishing.
    """
    executions: dict[str, set[str]] = {}
    for entry in attempts.values():
        entry = entry or {}
        capability_id = str(entry.get("capability_id", ""))
        execution_ref = str(entry.get("execution_ref", "") or "")
        if capability_id and execution_ref:
            executions.setdefault(capability_id, set()).add(execution_ref)
    return {c for c, refs in executions.items() if len(refs) > 1}


def assess_pack_for_session(
    spec: PackSpec,
    *,
    session_ref: str,
    session: Any,
    registry: Any,
) -> PackAssessment:
    """Assess a pack against a live session, loading its own evidence.

    The caller supplies a session that has already been resolved through the
    ownership-enforcing path. Everything else - the run bag, the durable record
    store, which execution covers which member - is loaded here from the session
    itself, so a caller cannot substitute a bag, a store, or a member-to-execution
    mapping.

    Assessment is always verified: a member that did not resolve through the trusted
    runtime path earns zero credit (AC-39).

    Raises ``PackSessionError`` if the session does not own ``session_ref``
    (AC-42), ``CrossSessionError`` if a resolved record belongs to another session
    (AC-45), and the P15-01/P15-02 validation errors unchanged.
    """
    sid = getattr(session, "sid", None)
    if sid is not None and session_ref != f"session:{sid}":
        # Assessing session A against session B's bag would launder one session's
        # work into another's pack claim (AC-42).
        raise PackSessionError(
            f"session {sid!r} cannot own pack identity {session_ref!r}"
        )

    # Attempt history is the primary source (P15-04): it retains every attempt's
    # terminal outcome. A session bag written before this slice carries only
    # ``capability_runs``, so that stays as a fallback rather than a rewrite.
    attempts = _session_capability_attempts(session)
    if attempts:
        capability_runs, unordered = _select_attempts(attempts)
    else:
        # A session bag written before this slice carries only ``capability_runs``;
        # it stays a fallback rather than becoming a rewrite.
        capability_runs, unordered = dict(_session_capability_runs(session)), {}

    refs, ambiguous = _derive_execution_refs(spec, capability_runs)
    for capability_id in _ambiguous_capabilities(attempts):
        ambiguous[capability_id] = REASON_AMBIGUOUS_MEMBERSHIP

    # Trusted loader: the same path builder the conduit writes through (AC-38).
    store = _open_session_store(session_ref)

    resolution = resolve_pack_outcomes(
        spec,
        session_ref=session_ref,
        execution_refs=refs,
        capability_runs=capability_runs,
        record_store=store,
    )
    outcomes, reasons = outcomes_and_reasons(resolution)
    reasons.update(ambiguous)
    reasons.update(unordered)

    return assess_pack(
        spec,
        outcomes.values(),
        registry=registry,
        require_verified=True,  # hardcoded, AC-39
        resolution_reasons=reasons,
    )


def _open_session_store(session_ref: str) -> Any:
    """Open the session's own durable record store (AC-38).

    Reads through the session's own filesystem path, so it loads from disk exactly
    like the Phase-03 application path does rather than from an in-memory copy.
    """
    from .records import RecordStore

    return RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )


def pack_claim_record(assessment: PackAssessment) -> dict[str, Any]:
    """Client-safe projection of a session-scoped pack claim.

    Identical in shape to :func:`aegis.fabric.security_pack.security_pack_int_record`,
    which it delegates to. Named separately so application code reads as an
    application claim, and so a reader can tell at the call site whether a
    statement came from the pure module or from the session boundary.
    """
    from .security_pack import security_pack_int_record

    record = security_pack_int_record(assessment)
    record["claim_source"] = "SESSION"
    record["verified_members"] = sum(1 for m in assessment.members if m.verified)
    return record


#: Write status when the assessment carries no evidence-bearing claim, so nothing
#: durable is written. Distinct from ``WRITTEN`` / ``IDEMPOTENT_NOOP``: there is
#: deliberately no record to speak of.
NO_DURABLE_CLAIM = "NO_DURABLE_CLAIM"


@dataclass(frozen=True)
class PackRecordOutcome:
    """Result of persisting a verified pack assessment as a durable record.

    ``observation_id`` is the content-derived record id when a claim was written and
    ``None`` when there was nothing evidence-bearing to write; ``write_status`` is
    the store's verdict (``WRITTEN`` / ``IDEMPOTENT_NOOP``) or ``NO_DURABLE_CLAIM``.
    """

    assessment: PackAssessment
    observation_id: Optional[str]
    write_status: str


def record_pack_assessment(
    spec: PackSpec,
    *,
    session_ref: str,
    session: Any,
    registry: Any,
) -> PackRecordOutcome:
    """Persist a verified pack assessment as a durable record (P15-05).

    Assesses through the trusted entry point (`assess_pack_for_session`, always
    verified), then writes the derived record into the session's **own** record store
    - the exact path the conduit writes through (AC-62). There is no store or path
    parameter; a caller cannot redirect the write.

    Honesty: an assessment with no contributing verified member, or no record
    evidence, writes nothing and reports `NO_DURABLE_CLAIM` (AC-61). A replay of the
    same assessment is an `IDEMPOTENT_NOOP`; a different payload under the same id
    raises `IntegrityConflictError` and never overwrites (AC-64).

    Performs no authorization or ownership decision (the web layer resolved the
    session via `_session_or_404`), grants nothing, and contacts no target (AC-67).
    The only store method called is `put`.
    """
    assessment = assess_pack_for_session(
        spec, session_ref=session_ref, session=session, registry=registry,
    )
    if not durable_claim_available(assessment):
        return PackRecordOutcome(assessment, None, NO_DURABLE_CLAIM)

    record = build_pack_assessment_record(assessment, session_ref=session_ref)
    store = _open_session_store(session_ref)
    write_status = store.put(record)
    return PackRecordOutcome(assessment, record.observation_id, write_status)
