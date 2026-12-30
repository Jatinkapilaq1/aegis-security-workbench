"""Application boundary for the compliance view (P17-01).

``aegis.fabric.truth_ledger`` is pure. It answers a narrow question: given a
record store and the runtime's record of what each finished attempt committed,
is that record genuine evidence that a specific framework-qualified control was
tested? It deliberately does not know — and cannot know — whether the objects it
was handed are the ones the runtime actually owns. Handing it a consistent store
and a consistent attempt history is enough to earn ``TESTED``, which is exactly
the right guarantee for a consistency checker and exactly the wrong guarantee for
a trust boundary.

This module closes that gap by deriving both objects from the session itself.

The pattern is the one ``security_pack_app.assess_pack_for_session`` already
established (P15-02 AC-38/AC-42), reused rather than reinvented:

- the caller supplies a **session**, not a store, not a door, not record
  objects — so there is no argument through which a forged pair can arrive;
- the record store is opened from the session's own durable path by
  ``_open_session_store``, exactly as the conduit writes through it;
- the attempt history is read through ``session.snapshot()``, the same filtered
  snapshot the HTTP layer serves, so the view sees what a client would see;
- each record's surface authority is read off its own committed
  ``truth_authority_ceiling``, so a caller cannot label its evidence; and
- the session's own ``sid`` must own the ``session_ref`` being assessed, or the
  call raises.

What this does and does not establish is stated in
``docs/fabric_phase_17_compliance_intelligence_status.md`` §6.9. The short
version: it establishes that a caller cannot substitute the evidence, and it does
not establish that the session object itself was not forged. That is the session
and transport layer's boundary, the same one P15-02 §6.5 declined to cross.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Optional, Sequence

from .capability_app import _session_store_path
from .compliance_export import (
    EXPORT_AUTHORITY_VERIFIED,
    ComplianceAuditPack,
    build_audit_pack,
)
from .records import RecordStore
from .truth_ledger import (
    SESSION_ATTEMPT_HISTORY_KEY,
    TESTED_CONTROL_PAYLOAD_KEY,
    ComplianceViewResult,
    attempt_commits_from_session_history,
    compliance_view,
    record_surface_authority,
)


class ComplianceSessionError(Exception):
    """Raised when the supplied session cannot own the identity being assessed.

    Distinct from ``CrossSessionError`` (a record from the wrong session): this
    means the session object itself is not the session being assessed, so
    assessing one session's posture against another's identity would launder work
    across the boundary.
    """


def _session_attempt_history(session: Any) -> Mapping[str, Any]:
    """Read the session's durable per-attempt history.

    Through ``session.snapshot()`` rather than ``session.data`` for the same
    reason ``security_pack_app._session_capability_attempts`` does: the snapshot
    is what the HTTP layer serves, so the compliance view cannot reach a field a
    client could not see, and the bag it reads is the bag that survives a restart.
    """
    snapshot = session.snapshot(0) or {}
    data = snapshot.get("data") or {}
    return data.get(SESSION_ATTEMPT_HISTORY_KEY) or {}


def _open_session_store(session_ref: str) -> RecordStore:
    """Open the session's own durable record store.

    Same path builder the conduit writes through, so this loads from disk exactly
    as the Phase-03 application path does rather than trusting an in-memory copy
    a caller may have assembled.
    """
    return RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )


def _session_surface_authorities(store: RecordStore) -> dict[str, str]:
    """Derive each committed record's surface authority from the store.

    Also derived, never supplied. ``surface_authorities`` decides which
    ``status`` a row carries (the weakest-source rule), so accepting it from a
    caller would have let a caller label its own evidence "observed" — the same
    class of defect §6.9 closed for the store and the door. Reading each record's
    own ``truth_authority_ceiling`` keeps the weakest-source rule computed from
    committed state.
    """
    return {
        record.observation_id: record_surface_authority(record)
        for record in store.records()
    }


def compliance_view_for_session(
    control_map: Mapping[str, Sequence[str]],
    *,
    session_ref: str,
    session: Any,
    framework_of_control: Mapping[str, str] = {},
    control_inventory: Mapping[str, Sequence[str]] = {},
    testing_claims: Mapping[str, Sequence[str]] = {},
) -> ComplianceViewResult:
    """Compute the compliance view from the session's own evidence.

    Every evidence-shaping input is DERIVED here and accepted nowhere as an
    argument. There is deliberately no ``record_store``, ``door``,
    ``finished_attempts``, ``attempt_commits``, ``surface_authorities`` or records
    parameter: a caller cannot offer a forged evidence pair because there is
    nowhere to offer it, and cannot label its own records ``observed`` because
    authority is read off each record's committed ceiling.

    What remains a parameter is what is genuinely the caller's to state: which
    control is being asked about, and which framework each control belongs to.
    That is the question, not the answer — ``control_map`` names a control and the
    record ids mapped to it, and it cannot make any of those records relevant to a
    control they do not declare.

    Everything else — how a control is labelled, what ``TESTED`` requires, which
    label reasons exist — is the pure module's decision and is unchanged by this
    wrapper.

    Raises ``ComplianceSessionError`` if the session does not own ``session_ref``.
    """
    sid = getattr(session, "sid", None)
    if sid is not None and session_ref != f"session:{sid}":
        raise ComplianceSessionError(
            f"session {sid!r} cannot own compliance identity {session_ref!r}"
        )

    store = _open_session_store(session_ref)
    attempt_commits = attempt_commits_from_session_history(
        _session_attempt_history(session)
    )

    return compliance_view(
        control_map,
        _session_surface_authorities(store),
        framework_of_control=framework_of_control,
        control_inventory=control_inventory,
        testing_claims=testing_claims,
        record_store=store,
        attempt_commits=attempt_commits,
    )


def audit_pack_for_session(
    control_map: Mapping[str, Sequence[str]],
    *,
    session_ref: str,
    session: Any,
    framework_of_control: Mapping[str, str] = {},
    control_inventory: Mapping[str, Sequence[str]] = {},
    testing_claims: Mapping[str, Sequence[str]] = {},
) -> ComplianceAuditPack:
    """Build an audit pack from the session's own evidence, verified against it.

    This is the only entry point an application should reach for. It opens the
    session's own store, derives the view through the same boundary
    ``compliance_view_for_session`` uses, and hands that store to the export so every
    row's status is re-derived from committed records rather than taken on the view's
    word.

    The store cannot be omitted and there is no flag to turn verification off: the
    store is opened from the session here rather than accepted as an argument, so a
    caller has nowhere to pass nothing. If the session's store cannot be opened the
    call raises rather than falling back to an unverified export - a degraded pack
    that says "OBSERVED" is worse than a refusal, because it looks like the
    verified one.
    """
    store = _open_session_store(session_ref)
    view = compliance_view(
        control_map,
        _session_surface_authorities(store),
        framework_of_control=framework_of_control,
        control_inventory=control_inventory,
        testing_claims=testing_claims,
        record_store=store,
        attempt_commits=attempt_commits_from_session_history(
            _session_attempt_history(session)
        ),
    )
    pack = build_audit_pack(view, record_store=store)
    if pack.authority_verification != EXPORT_AUTHORITY_VERIFIED:
        # Unreachable given a store is always supplied above; asserted rather than
        # assumed so a future refactor cannot quietly route the application path
        # through an unverified export.
        raise ComplianceSessionError(
            "audit pack was not verified against the session's committed records"
        )
    return pack


# ---------------------------------------------------------------------------
# P17-04: the engagement's framework scope (SQ-COM-006) and its derived inputs
# ---------------------------------------------------------------------------

#: Session bag key holding the durable answer to "which regulatory frameworks are
#: in scope per engagement?" The ``session.data`` slice (contract §12) is where
#: ``remediation`` and ``plan`` already keep their durable state, so the engagement
#: question has one store and no second writer.
SCOPE_KEY = "compliance_scope"
SCOPE_VERSION = 1


@dataclass(frozen=True)
class ScopeInputs:
    """Everything the view needs, derived from the scope record and the session.

    The three mapping arguments are what ``compliance_view`` takes; they are built
    here rather than accepted anywhere, which is what makes "no test-only control
    maps" a property of the signature instead of a property of a test's discipline.
    ``excluded`` names the record-declared controls left out so the reply can say
    the drop out loud (§11.4) rather than swallowing it.
    """

    control_map: Mapping[str, Sequence[str]]
    framework_of_control: Mapping[str, str]
    control_inventory: Mapping[str, Sequence[str]]
    excluded: tuple[str, ...] = ()
    evidenced: tuple[str, ...] = ()


def engagement_scope_for_session(session: Any) -> Optional[dict[str, Any]]:
    """Read the session's durable engagement framework scope.

    Through ``session.snapshot(0)`` rather than ``session.data`` for the same
    reason the rest of this module reads the attempt history: the snapshot is what
    the HTTP layer serves, so the scope the application acts on is the scope a
    client could see and the bag that survives a restart.

    Returns ``None`` when no scope has been recorded - a caller cannot supply one,
    because there is no parameter to supply it through.
    """
    data = (session.snapshot(0) or {}).get("data") or {}
    scope = data.get(SCOPE_KEY)
    if not isinstance(scope, Mapping):
        return None
    raw_controls = scope.get("controls")
    controls: dict[str, list[str]] = {}
    if isinstance(raw_controls, Mapping):
        for framework, control_ids in raw_controls.items():
            if isinstance(control_ids, str) or not isinstance(control_ids, Sequence):
                continue
            controls[str(framework)] = [
                str(cid) for cid in control_ids if str(cid).strip()
            ]
    return {
        "version": int(scope.get("version") or SCOPE_VERSION),
        "frameworks": [str(f) for f in (scope.get("frameworks") or ())
                       if str(f).strip()],
        "controls": controls,
        "updated_at": scope.get("updated_at"),
        "author": scope.get("author"),
    }


def engagement_scope_inputs(session: Any) -> ScopeInputs:
    """Derive the view's inputs from the scope record and the session's own evidence.

    Three derivations, none of them an argument:

    - ``control_inventory`` is the scope record restricted to the frameworks the
      engagement put in scope. It is the ONLY source of gap rows (AC-09), so this
      is also where an in-scope framework with no declared controls stops - no
      framework catalogue is invented to fill it.
    - ``control_map`` is the session's own committed records that declare an
      in-scope control: records in the store, referenced by an attempt the
      attempt history says finished, carrying
      ``TESTED_CONTROL_PAYLOAD_KEY``. The same derivation
      ``tools/demo_compliance_export.py:126-141`` uses, with the attempt history
      normalised fail-closed by the production helper.
    - ``framework_of_control`` is the inventory's own single-owner attribution, so
      a control declared under two in-scope frameworks is never guessed onto one.

    Evidence never widens scope: a record declaring a control the engagement did
    not put in scope is excluded and counted in ``excluded``.
    """
    scope = engagement_scope_for_session(session) or {}
    frameworks = list(scope.get("frameworks") or [])
    declared = scope.get("controls") or {}

    inventory: dict[str, list[str]] = {}
    owners: dict[str, list[str]] = {}
    for framework in frameworks:
        control_ids = list(dict.fromkeys(declared.get(framework) or []))
        inventory[framework] = control_ids
        for control_id in control_ids:
            owners.setdefault(control_id, []).append(framework)

    session_ref = f"session:{getattr(session, 'sid', '')}"
    store = _open_session_store(session_ref)
    commits = attempt_commits_from_session_history(_session_attempt_history(session))
    committed = {ref for commit in commits.values() for ref in commit.record_refs}

    control_map: dict[str, list[str]] = {}
    framework_of_control: dict[str, str] = {}
    excluded: list[str] = []
    for record in store.records():
        payload = record.semantic_payload
        key = payload.get(TESTED_CONTROL_PAYLOAD_KEY) if isinstance(payload, dict) else None
        if not key or record.observation_id not in committed:
            continue
        framework, sep, control_id = str(key).partition(":")
        if not sep:
            excluded.append(f"{key} (unqualified control key)")
            continue
        declared_under = owners.get(control_id) or []
        if framework not in declared_under:
            excluded.append(f"{key} (outside the recorded engagement scope)")
            continue
        if len(declared_under) > 1:
            excluded.append(
                f"{key} (control id declared under more than one in-scope framework)"
            )
            continue
        bucket = control_map.setdefault(control_id, [])
        if record.observation_id not in bucket:
            bucket.append(record.observation_id)
        framework_of_control[control_id] = framework

    return ScopeInputs(
        control_map=control_map,
        framework_of_control=framework_of_control,
        control_inventory=inventory,
        excluded=tuple(sorted(excluded)),
        evidenced=tuple(sorted(control_map)),
    )