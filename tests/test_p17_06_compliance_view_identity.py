"""P17-06: registering CAP-COM-VIEW over the existing truth-ledger implementation.

Proves the identity resolution recorded in
``docs/fabric_phase_17_compliance_intelligence_status.md`` §12.11/§12.12: the
nine frozen ``SQ-COM-*`` records name ``CAP-COM-VIEW``, and the registry can give
that identity to the existing implementation without editing frozen sources and
without duplicating the engine.

- the registry accepts a ``CAP-COM-VIEW`` contract alongside ``CAP-TRUTH-STATE``;
- the nine ``SQ-COM-*`` questions (and only those nine) resolve to ``CAP-COM-VIEW``;
- ``OP-COM-VIEW`` is dispatched to the same ``_run_truth_ledger`` bridge, so it
  produces the same truth-backed compliance view while being attributed to
  ``CAP-COM-VIEW``;
- existing behavior is preserved: ``OP-TRUTH-LEDGER`` still resolves to
  ``CAP-TRUTH-STATE`` and is untouched.
"""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest
import yaml

from aegis.artifacts import ArtifactRegistry
from aegis.fabric import capability_app as capp
from aegis.fabric import pack_capability_catalog as catalog_mod
from aegis.fabric import truth_ledger as tl
from aegis.fabric.registry import validate_capability
from aegis.web.driver import REGISTRY

from tests.test_fabric_phase_17_control_relevance import (  # noqa: E402
    _run_capability,
    _run_real_cert_inventory,
)
from tests.test_p17_05_conduit_compliance_view import Live, _record_scope  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
RECORDS = REPO / "docs" / "specs" / "security_question_records_v1.yaml"

COM = (
    "SQ-COM-001", "SQ-COM-002", "SQ-COM-003", "SQ-COM-004", "SQ-COM-005",
    "SQ-COM-006", "SQ-COM-007", "SQ-COM-009", "SQ-COM-010",
)


@pytest.fixture
def live(tmp_path, monkeypatch):
    """A session held by this process's driver registry, with its UI attached."""
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path))
    sid, _reused = REGISTRY.create(f"http://p1706-{uuid.uuid4().hex}.test")
    session = REGISTRY.get(sid)
    session.attach_ui()
    try:
        yield Live(session=session, registry=REGISTRY)
    finally:
        REGISTRY.sessions.pop(sid, None)
        capp._ATTEMPT_ORDINALS.clear()


# ---------------------------------------------------------------------------
# The registry supports the required identity
# ---------------------------------------------------------------------------


def test_the_registry_accepts_the_cap_com_view_identity():
    """A CAP-COM-VIEW contract validates, registers and round-trips."""
    contract = tl.compliance_view_capability_contract()
    assert validate_capability(contract) == []
    assert contract.capability_id == "CAP-COM-VIEW"
    assert contract.answers_sq == COM
    assert [op.operation_id for op in contract.operations] == [tl.COMPLIANCE_VIEW_OPERATION_ID]

    registry = catalog_mod.build_pack_capability_registry()
    assert registry.get("CAP-COM-VIEW") == contract
    assert registry.validate_all() == []
    assert len(registry.all_ids()) == 15

    round_tripped = type(contract).from_dict(contract.to_dict())
    assert round_tripped == contract


def test_the_declared_operation_is_runnable_and_keeps_the_evidence_boundaries():
    """CAP-COM-VIEW's operation is runnable, read-only, and egress-free.

    The identity must not become a way to loosen the evidence boundary: the
    CAP-COM-VIEW operation carries the truth-ledger operation's profile
    (OBSERVE, no target mutation, zero egress), and every operation it declares
    is one ``run_capability`` will actually run.
    """
    contract = tl.compliance_view_capability_contract()
    ledger = tl.truth_ledger_capability_contract()

    assert len(contract.operations) == 1
    op = contract.operations[0]
    assert op.operation_id == tl.COMPLIANCE_VIEW_OPERATION_ID
    assert op.action_profile == ledger.operations[0].action_profile
    assert op.egress_policy == "NEITHER"
    assert op.action_profile.interaction_mode == "OBSERVE"
    assert op.action_profile.target_mutation == "NONE"
    assert op.operation_id in capp.ENGINE_KEYS

    for declared in contract.operations:
        assert declared.operation_id in capp.ENGINE_KEYS


def test_the_nine_frozen_records_resolve_to_cap_com_view():
    """The source (forward index) and the registry (reverse index) now agree."""
    questions = yaml.safe_load(RECORDS.read_text(encoding="utf-8"))["questions"]

    named_cap_com_view = {
        qid for qid, rec in questions.items()
        if qid.startswith("SQ-COM-") and rec.get("capability_ids") == ["CAP-COM-VIEW"]
    }
    assert named_cap_com_view == set(COM)
    # SQ-COM-008 answers CAP-GOV-SCOPE, not the view.
    assert "SQ-COM-008" not in named_cap_com_view

    view = catalog_mod.build_pack_capability_registry().get("CAP-COM-VIEW")
    for qid in COM:
        assert qid in view.answers_sq


def test_no_declared_operation_answers_to_two_capability_ids():
    """The one-operation-one-capability invariant survives the new registration."""
    registry = catalog_mod.build_pack_capability_registry()
    for capability_id in sorted(registry.all_ids()):
        contract = registry.get(capability_id)
        for operation in contract.operations:
            if operation.operation_id not in capp._CAPABILITY_BY_OP:
                continue
            assert contract.capability_id == capp._CAPABILITY_BY_OP[operation.operation_id]


# ---------------------------------------------------------------------------
# Dispatch: OP-COM-VIEW reuses the existing engine, CAP-COM-VIEW owns it
# ---------------------------------------------------------------------------


def test_existing_truth_ledger_identity_is_preserved():
    """The existing operation keeps its capability, engine, and provider."""
    assert capp.ENGINE_KEYS[tl.OPERATION_ID] == "truth_ledger"
    assert capp._CAPABILITY_BY_OP[tl.OPERATION_ID] == "CAP-TRUTH-STATE"
    assert capp._PROVIDER_BY_OP[tl.OPERATION_ID] == tl.PROVIDER_ID

    assert capp.ENGINE_KEYS[tl.COMPLIANCE_VIEW_OPERATION_ID] == "truth_ledger"
    assert capp._CAPABILITY_BY_OP[tl.COMPLIANCE_VIEW_OPERATION_ID] == "CAP-COM-VIEW"
    assert capp._PROVIDER_BY_OP[tl.COMPLIANCE_VIEW_OPERATION_ID] == tl.PROVIDER_ID


def test_running_op_com_view_uses_the_existing_engine(live, tmp_path):
    """One committed record, one recorded scope, one OP-COM-VIEW run."""
    _run_real_cert_inventory(live)

    artifacts = ArtifactRegistry(root=tmp_path / "artifacts")
    _record_scope(
        live, artifacts, "iso27001 A.8.24 A.8.28",
        {"iso27001": ["A.8.24", "A.8.28"]},
    )

    result = _run_capability(
        live, tl.COMPLIANCE_VIEW_OPERATION_ID, live.session.target,
        in_scope_roots=(live.session.target,),
    )
    assert result.terminal_state == "COMPLETED"
    assert result.capability_id == "CAP-COM-VIEW"
    assert result.operation_id == tl.COMPLIANCE_VIEW_OPERATION_ID

    view = result.compliance_view
    assert view is not None
    assert view["kind"] == "COMPLIANCE_VIEW_NOT_ATTESTATION"
    assert view["is_attestation"] is False
    assert view["frameworks"] == ["iso27001"]
    assert view["row_count"] == 2
    assert view["gap_control_ids"] == ["A.8.28"]