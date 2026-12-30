"""P18-01: registering CAP-GOV-SCOPE over the existing scope-ledger implementation.

Proves the bounded slice recorded in
``docs/fabric_phase_18_out_of_scope_dependency_status.md`` §5:

- the registry accepts a ``CAP-GOV-SCOPE`` contract alongside ``CAP-AS-SCOPE-GUARD``;
- its ``answers_sq`` is limited to the questions demonstrated by an existing proving
  test (OBS-001..004, OBS-008) and does **not** credit the missing ones (OBS-005/006/007);
- ``OP-GOV-SCOPE-LEDGER`` is dispatched to the same ``_run_scope_ledger`` engine, so
  the behaviour is reused and ``CAP-AS-SCOPE-GUARD`` keeps its binding;
- ``CAP-CTX-TWIN`` was not registered by P18-01: its assigned questions were not
  demonstrated at that point. (P18-03 later registers it, bound ONLY to the OBS-005
  advisory; see ``tests/test_p18_03_ctx_twin_advisory.py``.)
"""

from __future__ import annotations

import uuid

import pytest

from aegis.fabric import capability_app as capp
from aegis.fabric import pack_capability_catalog as catalog_mod
from aegis.fabric import scope_ledger as sl
from aegis.fabric.records import EvidenceStore, RecordStore
from aegis.fabric.registry import validate_capability
from aegis.web.driver import REGISTRY

from tests.test_fabric_phase_17_control_relevance import _run_capability  # noqa: E402
from tests.test_p17_05_conduit_compliance_view import Live  # noqa: E402

PROVEN = ("SQ-OBS-001", "SQ-OBS-002", "SQ-OBS-003", "SQ-OBS-004",
          "SQ-OBS-008")
MISSING = ("SQ-OBS-005", "SQ-OBS-006", "SQ-OBS-007")


@pytest.fixture
def live(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path))
    sid, _reused = REGISTRY.create(f"http://p1801-{uuid.uuid4().hex}.test")
    session = REGISTRY.get(sid)
    session.attach_ui()
    try:
        yield Live(session=session, registry=REGISTRY)
    finally:
        REGISTRY.sessions.pop(sid, None)
        capp._ATTEMPT_ORDINALS.clear()


# ---------------------------------------------------------------------------
# The registry accepts the identity
# ---------------------------------------------------------------------------


def test_the_registry_accepts_the_cap_gov_scope_identity():
    contract = sl.governance_scope_capability_contract()
    assert validate_capability(contract) == []
    assert contract.capability_id == "CAP-GOV-SCOPE"
    assert contract.answers_sq == PROVEN
    op_ids = [op.operation_id for op in contract.operations]
    assert op_ids[0] == sl.GOVERNANCE_SCOPE_OPERATION_ID
    # P18-04 adds a second operation (the blocked-attempt alert), P18-05 a third (the
    # conditional CDN-classification projection), and P18-06 a fourth (the boundary-event
    # classifier) on the SAME engine key; operations[0] keeps the identity that P18-01
    # established.
    assert op_ids == [
        sl.GOVERNANCE_SCOPE_OPERATION_ID,
        sl.SCOPE_ALERT_OPERATION_ID,
        sl.CDN_CLASSIFICATION_OPERATION_ID,
        sl.BOUNDARY_EVENT_OPERATION_ID,
    ]

    registry = catalog_mod.build_pack_capability_registry()
    assert registry.get("CAP-GOV-SCOPE") == contract
    assert registry.validate_all() == []
    assert len(registry.all_ids()) == 15

    round_tripped = type(contract).from_dict(contract.to_dict())
    assert round_tripped == contract


def test_answers_are_limited_to_demonstrated_behavior():
    answers = set(sl.governance_scope_capability_contract().answers_sq)
    assert answers == set(PROVEN)
    assert answers.isdisjoint(MISSING)


def test_missing_behavior_is_recorded_not_credited():
    registry = catalog_mod.build_pack_capability_registry()
    # P18-03 registers CAP-CTX-TWIN, but bound ONLY to the single question whose
    # advisory behaviour it delivers and proves (OBS-005) — not to the questions
    # still missing.
    ctx_twin = registry.get("CAP-CTX-TWIN")
    assert ctx_twin is not None
    assert ctx_twin.answers_sq == ("SQ-OBS-005",)
    # OBS-006 remains missing and uncredited by ANY registered capability (a blocked
    # attempt is not a breach); OBS-007 is credited to CAP-GOV-SCOPE by P18-05.
    for capability_id in registry.all_ids():
        assert "SQ-OBS-006" not in set(registry.get(capability_id).answers_sq)
        assert "SQ-OBS-007" not in set(registry.get(capability_id).answers_sq)
    # The missing questions are absent from CAP-GOV-SCOPE's registered answers.
    assert set(MISSING).isdisjoint(registry.get("CAP-GOV-SCOPE").answers_sq)
    assert "SQ-OBS-008" in registry.get("CAP-GOV-SCOPE").answers_sq
    assert "SQ-OBS-008" in registry.get("CAP-GOV-SCOPE").answers_sq


# ---------------------------------------------------------------------------
# Dispatch: OP-GOV-SCOPE-LEDGER reuses the existing engine
# ---------------------------------------------------------------------------


def test_the_declared_operation_is_runnable_and_preserves_boundaries():
    contract = sl.governance_scope_capability_contract()
    guard = sl.scope_guard_capability_contract()
    op = contract.operations[0]
    assert op.operation_id in capp.ENGINE_KEYS
    assert op.egress_policy == "NEITHER"
    assert op.action_profile == guard.operations[0].action_profile
    assert op.action_profile.interaction_mode == "OBSERVE"
    assert op.action_profile.target_mutation == "NONE"


def test_existing_scope_guard_identity_is_preserved():
    assert capp.ENGINE_KEYS[sl.OPERATION_ID] == "as_scope_guard"
    assert capp._CAPABILITY_BY_OP[sl.OPERATION_ID] == "CAP-AS-SCOPE-GUARD"
    assert capp._PROVIDER_BY_OP[sl.OPERATION_ID] == sl.PROVIDER_ID

    assert capp.ENGINE_KEYS[sl.GOVERNANCE_SCOPE_OPERATION_ID] == "as_scope_guard"
    assert capp._CAPABILITY_BY_OP[sl.GOVERNANCE_SCOPE_OPERATION_ID] == "CAP-GOV-SCOPE"
    assert capp._PROVIDER_BY_OP[sl.GOVERNANCE_SCOPE_OPERATION_ID] == sl.PROVIDER_ID


def test_op_gov_scope_ledger_reuses_the_same_engine():
    assert (
        capp.ENGINE_KEYS[sl.GOVERNANCE_SCOPE_OPERATION_ID]
        == capp.ENGINE_KEYS[sl.OPERATION_ID]
    )


def test_the_engine_still_stamps_its_own_capability():
    """Reuse does not relabel evidence: records keep CAP-AS-SCOPE-GUARD provenance."""
    outcome = sl.generate_scope_ledger(
        discovered_items=(
            sl.DiscoveredItem(item_id="1", item_type="HOST", target_ref="evil.test"),
        ),
        in_scope_roots=("example.com",),
        session_ref="session:p18-01",
        execution_ref="exec:p18-01",
        execution_attempt_id="at:p18-01",
        record_store=RecordStore(session_ref="session:p18-01"),
        evidence_store=EvidenceStore(),
    )
    assert outcome.terminal_state == "COMPLETED"
    assert all(r.capability_id == "CAP-AS-SCOPE-GUARD" for r in outcome.records)


def test_running_op_gov_scope_ledger_is_attributed_to_cap_gov_scope(live):
    result = _run_capability(
        live, sl.GOVERNANCE_SCOPE_OPERATION_ID, live.session.target,
        in_scope_roots=(live.session.target,),
    )
    assert result.terminal_state == "COMPLETED"
    assert result.capability_id == "CAP-GOV-SCOPE"
    assert result.operation_id == sl.GOVERNANCE_SCOPE_OPERATION_ID


def test_no_declared_operation_answers_to_two_capability_ids():
    registry = catalog_mod.build_pack_capability_registry()
    for capability_id in sorted(registry.all_ids()):
        contract = registry.get(capability_id)
        for operation in contract.operations:
            if operation.operation_id not in capp._CAPABILITY_BY_OP:
                continue
            assert contract.capability_id == capp._CAPABILITY_BY_OP[operation.operation_id]
