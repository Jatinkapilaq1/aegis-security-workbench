"""P18-02: CAP-AS-SCOPE-GUARD provenance stays resolvable under a CAP-GOV-SCOPE execution.

P18-01 gave the frozen ``CAP-GOV-SCOPE`` id to the existing scope-ledger engine, so an
``OP-GOV-SCOPE-LEDGER`` run is attributed to ``CAP-GOV-SCOPE`` while the records it writes
keep their engine-stamped ``CAP-AS-SCOPE-GUARD`` provenance. This is the one integration
consequence §7.3 of the Phase-18 status doc calls out: that separation must remain
resolvable through the security-pack boundary **without weakening a capability-identity
check**.

The existing app-path suite proves the *same-capability* case only (its member equals the
record capability, ``CAP-AS-SCOPE-GUARD``); it does not cover a member whose records carry a
different capability id, so this targeted proof is added.

Two properties, both through the real conduit:

* a ``CAP-GOV-SCOPE`` member resolves as verified over ``CAP-AS-SCOPE-GUARD``-stamped
  records (record provenance is bound by session + execution + attempt, never by
  ``record.capability_id``); and
* the *same* execution cited for a ``CAP-AS-SCOPE-GUARD`` member is refused with
  ``REASON_CAPABILITY_MISMATCH`` (the anti-alias identity check is not weakened).
"""

from __future__ import annotations

import uuid

import pytest

from aegis.fabric import capability_app as capp
from aegis.fabric import pack_capability_catalog as catalog_mod
from aegis.fabric import scope_ledger as sl
from aegis.fabric.capability_app import _session_store_path
from aegis.fabric.records import RecordStore
from aegis.fabric.security_pack import (
    REASON_CAPABILITY_MISMATCH,
    PackSpec,
    resolve_pack_outcomes,
)
from aegis.fabric.security_pack_app import assess_pack_for_session
from aegis.web.driver import REGISTRY

from tests.test_fabric_phase_17_control_relevance import _run_capability  # noqa: E402
from tests.test_p17_05_conduit_compliance_view import Live  # noqa: E402

GOV = sl.GOVERNANCE_SCOPE_CAPABILITY_ID   # CAP-GOV-SCOPE
GUARD = sl.CAPABILITY_ID                  # CAP-AS-SCOPE-GUARD
OTHER = "CAP-API-SURFACE"                 # a second member (a pack needs >= 2)


@pytest.fixture
def live(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path))
    sid, _reused = REGISTRY.create(f"http://p1802-{uuid.uuid4().hex}.test")
    session = REGISTRY.get(sid)
    session.attach_ui()
    try:
        yield Live(session=session, registry=REGISTRY)
    finally:
        REGISTRY.sessions.pop(sid, None)
        capp._ATTEMPT_ORDINALS.clear()


def _governance_run(live):
    return _run_capability(
        live, sl.GOVERNANCE_SCOPE_OPERATION_ID, live.session.target,
        in_scope_roots=(live.session.target,),
    )


def _session_ref(live) -> str:
    return f"session:{live.session.sid}"


def _store(live) -> RecordStore:
    ref = _session_ref(live)
    return RecordStore(session_ref=ref, store_path=_session_store_path(ref))


def _member(assessment, capability_id):
    return next(m for m in assessment.members if m.capability_id == capability_id)


def test_a_governance_scope_execution_is_attributed_to_cap_gov_scope_with_guard_records(live):
    result = _governance_run(live)
    assert result.terminal_state == "COMPLETED"
    assert result.capability_id == GOV
    assert result.record_refs

    records = [_store(live).get(ref) for ref in result.record_refs]
    assert all(record is not None for record in records)
    assert {record.capability_id for record in records} == {GUARD}
    assert {record.operation_id for record in records} == {sl.OPERATION_ID}


def test_a_cap_gov_scope_member_resolves_through_the_app_boundary(live):
    result = _governance_run(live)
    spec = PackSpec("P18-02-A", "governance scope", (GOV, OTHER))

    assessment = assess_pack_for_session(
        spec,
        session_ref=_session_ref(live),
        session=live.session,
        registry=catalog_mod.build_pack_capability_registry(),
    )

    member = _member(assessment, GOV)
    assert member.verified is True
    assert member.contributes is True
    assert member.resolution_reason is None
    assert member.execution_ref == result.execution_ref
    assert member.execution_attempt_id == result.execution_attempt_id
    assert set(member.record_refs) == set(result.record_refs)

    # The member resolved even though the records it resolved on carry the engine's
    # own identity, not the member's.
    resolved = _store(live).get(member.record_refs[0])
    assert resolved.capability_id == GUARD != member.capability_id


def test_the_records_resolve_by_binding_not_by_record_capability(live):
    """The resolver must not consult ``record.capability_id`` for credit."""
    result = _governance_run(live)
    session_ref = _session_ref(live)
    bag = {result.execution_ref: result.session_data_entry()}

    spec = PackSpec("P18-02-B", "binding", (GOV, OTHER))
    resolution = resolve_pack_outcomes(
        spec,
        session_ref=session_ref,
        execution_refs={GOV: result.execution_ref},
        capability_runs=bag,
        record_store=_store(live),
    )

    member = resolution[GOV]
    assert member.verified is True
    assert member.outcome is not None
    assert set(member.outcome.record_refs) == set(result.record_refs)


def test_the_same_execution_cannot_be_aliased_to_the_engine_capability(live):
    result = _governance_run(live)
    session_ref = _session_ref(live)
    bag = {result.execution_ref: result.session_data_entry()}

    # The bag entry is attributed CAP-GOV-SCOPE; declaring the execution for a
    # CAP-AS-SCOPE-GUARD member is exactly the alias that must be refused.
    spec = PackSpec("P18-02-C", "aliased", (GUARD, OTHER))
    resolution = resolve_pack_outcomes(
        spec,
        session_ref=session_ref,
        execution_refs={GUARD: result.execution_ref},
        capability_runs=bag,
        record_store=_store(live),
    )

    member = resolution[GUARD]
    assert member.verified is False
    assert member.outcome is None
    assert member.reason == REASON_CAPABILITY_MISMATCH


def test_the_two_identities_are_distinct_registrations(live):
    registry = catalog_mod.build_pack_capability_registry()
    gov = registry.get(GOV)
    guard = registry.get(GUARD)
    assert gov is not None and guard is not None
    assert gov.capability_id != guard.capability_id
    assert gov.operations[0].operation_id == sl.GOVERNANCE_SCOPE_OPERATION_ID
    assert guard.operations[0].operation_id == sl.OPERATION_ID
    # §5/§7 decision restated as a guard: the scope identities stay distinct.
    # (P18-03 later mints CAP-CTX-TWIN, but bound ONLY to the OBS-005 advisory —
    # it does not credit the scope questions.)
    assert gov.capability_id == "CAP-GOV-SCOPE"
    assert guard.capability_id == "CAP-AS-SCOPE-GUARD"
    ctx_twin = registry.get("CAP-CTX-TWIN")
    assert ctx_twin is not None
    assert ctx_twin.answers_sq == ("SQ-OBS-005",)
