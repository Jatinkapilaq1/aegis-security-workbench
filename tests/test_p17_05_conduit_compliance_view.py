"""P17-05: the conduit's compliance view and its capability contract (doc 12).

Proves the checklist in ``docs/fabric_phase_17_compliance_intelligence_status.md``
§12, in its own order:

- §12.1/§12.6 the checklist exists and the registration budget holds;
- §12.2 the conduit derives the view's inputs from THIS session through
  ``compliance_app.engagement_scope_inputs`` and the session's attempt history,
  with no parameter on ``run_capability`` and no second derivation;
- §12.3 the projection is additive: one field, one key, no new event, no
  ranking-shaped key;
- §12.5 one registration, declared under the capability id the conduit already
  dispatches to.

Harness note: the session is created in the process's own ``driver.REGISTRY`` -
the object ``_live_session_epoch`` (and §12.2) resolves through - rather than a
private ``Registry()``. A private registry would let the bridge's lookup fail
while the test's evidence succeeded, which is the substitution §12.2 rejects.
"""

from __future__ import annotations

import dataclasses
import inspect
import json
import time
import uuid
from pathlib import Path

import pytest

from aegis.artifacts import ArtifactRegistry
from aegis.capabilities import CAPABILITIES
from aegis.commands import registry as cmd_registry
from aegis.fabric import capability_app as capp
from aegis.fabric import compliance_app as scope_app
from aegis.fabric import pack_capability_catalog as catalog_mod
from aegis.fabric import truth_ledger as tl
from aegis.fabric.compliance_export import _RANKING_KEY_FRAGMENTS
from aegis.fabric.registry import validate_capability
from aegis.web.driver import REGISTRY

REPO = Path(__file__).resolve().parent.parent
DOC = REPO / "docs" / "fabric_phase_17_compliance_intelligence_status.md"

from tests.test_fabric_phase_17_control_relevance import (  # noqa: E402
    _run_capability,
    _run_real_cert_inventory,
)
from tests.test_p17_04_engagement_scope import _router  # noqa: E402


@dataclasses.dataclass(frozen=True)
class Live:
    session: object
    registry: object


@pytest.fixture
def live(tmp_path, monkeypatch):
    """A session held by this process's driver registry, with its UI attached."""
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path))
    sid, _reused = REGISTRY.create(f"http://p1705-{uuid.uuid4().hex}.test")
    session = REGISTRY.get(sid)
    session.attach_ui()
    try:
        yield Live(session=session, registry=REGISTRY)
    finally:
        REGISTRY.sessions.pop(sid, None)
        capp._ATTEMPT_ORDINALS.clear()


def _record_scope(live, artifacts, spec, controls):
    """Record an engagement scope through the routed turn, and wait for it.

    The record is what §12.2 derives from, so the test waits for the record
    itself rather than for a chat event: the answer, not the narration of it.
    """
    router = _router(live.registry, artifacts)
    response = router.route(
        f"/compliance scope {spec}",
        session_id=live.session.sid,
        author="aegis",
    )
    assert response["ok"] is True and response["queued"] is True
    deadline = time.time() + 8.0
    while time.time() < deadline:
        record = scope_app.engagement_scope_for_session(live.session) or {}
        if record.get("controls") == controls:
            return record
        time.sleep(0.02)
    raise AssertionError(
        f"the routed scope turn never wrote {controls!r}; last record: "
        f"{scope_app.engagement_scope_for_session(live.session)!r}"
    )


def _walk_keys(node, found):
    if isinstance(node, dict):
        for key, value in node.items():
            found.append(str(key))
            _walk_keys(value, found)
    elif isinstance(node, (list, tuple)):
        for value in node:
            _walk_keys(value, found)


def _bare_result(**overrides):
    base = dict(
        operation_id="OP-NO-VIEW",
        capability_id="CAP-NO-VIEW",
        provider_id="PROV-NO-VIEW",
        engine_key="no_view",
        execution_ref="exec:no-view",
        execution_attempt_id="attempt:no-view",
        mode=capp.MODE_AUTHORITATIVE_FABRIC,
        terminal_state="COMPLETED",
        completion_extent="FULL",
        provider_started=False,
        provider_interacted_with_target=False,
        record_count=0,
        record_refs=(),
        event_count=1,
        engine_status="completed",
    )
    base.update(overrides)
    return capp.CapabilityRunResult(**base)


# ---------------------------------------------------------------------------
# 12.1 / 12.6: the checklist exists, and registration stayed inside its budget
# ---------------------------------------------------------------------------


def test_the_p17_05_checklist_was_recorded_before_the_code():
    text = DOC.read_text(encoding="utf-8")
    assert "## 12. P17-05 first bounded checklist" in text
    for heading in (
        "### 12.1 What exists, re-measured",
        "### 12.2 The conduit: reuse the session-owned derivation, add no parameter",
        "### 12.3 The projection: an additive field, no new event, no ranking key",
        "### 12.4 Exactly what the contract still requires",
        "### 12.5 Identity: one registration, and the atlas name",
        "### 12.6 Registration budget",
        "### 12.7 Explicitly out of scope for P17-05",
        "### 12.8 How this checklist will be proved",
    ):
        assert heading in text, heading
    assert "Written **before** any code change" in text
    assert "`CapabilityRunResult` gains one field with a default" in text
    assert "**Decision recorded before code: one contract, declared under `CAP-TRUTH-STATE`.**" in text
    assert "one entry in `pack_capability_catalog._contract_constructors()`" in text
    assert "11 → 12" in text


def test_the_p17_05_registration_budget_holds():
    """§12.6: one constructor and one catalog entry, nothing else was added."""
    assert cmd_registry.validate_registry()

    # No new intent, and no new required slot.
    names = cmd_registry.intent_names()
    assert "compliance" in names
    assert not names & {"scope", "export", "audit_pack", "engagement", "audit",
                        "truth_ledger", "truth_state"}
    assert cmd_registry.get_intent("compliance")["requires"] == []
    assert CAPABILITIES["compliance"] == {
        "provider": "compliance", "mode": "map", "target_changing": False,
    }

    # Dispatch was already there (§12.1): no ENGINE_KEYS / capability map change
    # for P17-05. (P17-06 later adds exactly one entry - OP-COM-VIEW - to give the
    # CAP-COM-VIEW identity its own runnable operation; P18-01 adds
    # OP-GOV-SCOPE-LEDGER, P18-03 adds OP-CTX-TWIN-ADVISORY, and P18-04 adds
    # OP-GOV-SCOPE-BLOCKED-ATTEMPT-ALERT, each one more; see
    # tests/test_p17_06_compliance_view_identity.py. The P17-05 identity is
    # unchanged: see the two assertions below.)
    assert len(capp.ENGINE_KEYS) == 28
    assert capp.ENGINE_KEYS[tl.OPERATION_ID] == "truth_ledger"
    assert capp._CAPABILITY_BY_OP[tl.OPERATION_ID] == tl.CAPABILITY_ID
    server_src = (REPO / "aegis" / "web" / "server.py").read_text(encoding="utf-8")
    assert "compliance_scope" not in server_src
    assert "compliance_audit_pack" not in server_src

    # The session key never reaches the conduit: the scope is read through the
    # session-owned derivation, not by name.
    conduit_src = (REPO / "aegis" / "fabric" / "capability_app.py").read_text(
        encoding="utf-8")
    assert "compliance_scope" not in conduit_src
    assert conduit_src.count("engagement_scope_inputs(") == 1
    assert conduit_src.count("def _run_truth_ledger") == 1

    # §12.2: no caller can state the evidence-shaping inputs.
    params = set(inspect.signature(capp.run_capability).parameters)
    assert not params & {"control_map", "control_inventory", "framework_of_control",
                         "attempt_commits", "testing_claims", "records", "session"}

    # Exactly one constructor added by P17-05; P17-06 (CAP-COM-VIEW), P18-01
    # (CAP-GOV-SCOPE) and P18-03 (CAP-CTX-TWIN) each add one more.
    assert len(catalog_mod._contract_constructors()) == 15


# ---------------------------------------------------------------------------
# 12.2: the conduit, through a real session with genuine evidence
# ---------------------------------------------------------------------------


def test_the_conduit_projects_this_sessions_scope_and_evidence(live, tmp_path):
    """The headline: one committed record, one recorded scope, one run, no inputs.

    The test supplies a target and a scope request - nothing else. No control
    map, no store, no attempt history and no record is passed to the run, and
    none is written into the session bag by hand.
    """
    _run_real_cert_inventory(live)

    artifacts = ArtifactRegistry(root=tmp_path / "artifacts")
    _record_scope(
        live, artifacts, "iso27001 A.8.24 A.8.28",
        {"iso27001": ["A.8.24", "A.8.28"]},
    )

    result = _run_capability(
        live, tl.OPERATION_ID, live.session.target,
        in_scope_roots=(live.session.target,),
    )
    assert result.terminal_state == "COMPLETED"

    view = result.compliance_view
    assert view is not None
    assert set(view) == {
        "kind", "is_attestation", "frameworks", "row_count", "gap_control_ids",
        "rows",
    }
    assert view["kind"] == "COMPLIANCE_VIEW_NOT_ATTESTATION"
    assert view["is_attestation"] is False
    assert view["frameworks"] == ["iso27001"]
    assert view["row_count"] == 2
    assert view["gap_control_ids"] == ["A.8.28"]

    rows = {row["control_id"]: row for row in view["rows"]}
    assert set(rows) == {"A.8.24", "A.8.28"}
    for row in view["rows"]:
        assert set(row) == {"framework", "control_id", "status", "tested_label"}
        assert row["framework"] == "iso27001"

    evidenced = rows["A.8.24"]
    assert evidenced["tested_label"] == "TESTED"
    assert evidenced["status"] != "EVIDENCE_GAP_NOT_TESTED"

    gap = rows["A.8.28"]
    assert gap["tested_label"] != "TESTED"
    assert gap["status"] == "EVIDENCE_GAP_NOT_TESTED"

    # §12.3: it travels in the session data bag through session_data_entry(),
    # and the finished event is untouched.
    entry = result.session_data_entry()
    assert entry["compliance_view"] == view
    assert "compliance_view" not in result.finished_event_payload
    assert "compliance_view" not in json.dumps(result.finished_event_payload)

    data = live.session.snapshot(0)["data"]
    assert data["capability_runs"][result.execution_ref]["compliance_view"] == view
    attempt = data["capability_attempts"][result.execution_attempt_id]
    assert attempt["compliance_view"] == view
    assert attempt["execution_ref"] == result.execution_ref

    # The payload is a compliance surface: no ranking-shaped key, anywhere.
    keys = []
    _walk_keys(view, keys)
    assert [k for k in keys
            if any(fragment in k.lower() for fragment in _RANKING_KEY_FRAGMENTS)] == []


def test_scope_without_evidence_projects_gaps_and_never_a_score(live, tmp_path):
    """§12.8: a recorded scope with no evidence at all is two explicit gaps."""
    artifacts = ArtifactRegistry(root=tmp_path / "artifacts")
    _record_scope(
        live, artifacts, "iso27001 A.8.24 A.8.28",
        {"iso27001": ["A.8.24", "A.8.28"]},
    )

    result = _run_capability(
        live, tl.OPERATION_ID, live.session.target,
        in_scope_roots=(live.session.target,),
    )
    view = result.compliance_view
    assert view is not None
    assert view["row_count"] == 2
    assert view["gap_control_ids"] == ["A.8.24", "A.8.28"]
    assert view["is_attestation"] is False
    assert view["kind"] == "COMPLIANCE_VIEW_NOT_ATTESTATION"
    for row in view["rows"]:
        assert row["status"] == "EVIDENCE_GAP_NOT_TESTED"
        assert row["tested_label"] != "TESTED"

    keys = []
    _walk_keys(view, keys)
    assert [k for k in keys
            if any(fragment in k.lower() for fragment in _RANKING_KEY_FRAGMENTS)] == []


def test_evidence_never_widens_the_projected_scope(live, tmp_path):
    """A committed record naming an out-of-scope control leaves the rows alone."""
    _run_real_cert_inventory(live)

    artifacts = ArtifactRegistry(root=tmp_path / "artifacts")
    _record_scope(live, artifacts, "iso27001 A.8.28", {"iso27001": ["A.8.28"]})

    inputs = scope_app.engagement_scope_inputs(live.session)
    assert inputs.control_map == {}
    assert inputs.evidenced == ()
    assert inputs.excluded
    assert any(item.startswith("iso27001:A.8.24") for item in inputs.excluded)

    result = _run_capability(
        live, tl.OPERATION_ID, live.session.target,
        in_scope_roots=(live.session.target,),
    )
    view = result.compliance_view
    assert view is not None
    assert view["row_count"] == 1
    assert [row["control_id"] for row in view["rows"]] == ["A.8.28"]
    assert view["gap_control_ids"] == ["A.8.28"]
    assert "A.8.24" not in {row["control_id"] for row in view["rows"]}


def test_no_live_session_for_the_ref_projects_zero_rows(live, tmp_path):
    """§12.2's fail-closed branch, asserted rather than assumed.

    The scope record is in the session bag and the session is attached to the
    UI, so everything a reader could reach is still there - but this process no
    longer holds the session, so the bridge has nothing to derive a scope from
    and reports zero rows instead of guessing one.
    """
    artifacts = ArtifactRegistry(root=tmp_path / "artifacts")
    _record_scope(
        live, artifacts, "iso27001 A.8.24 A.8.28",
        {"iso27001": ["A.8.24", "A.8.28"]},
    )
    assert REGISTRY.get(live.session.sid) is live.session

    REGISTRY.sessions.pop(live.session.sid, None)
    assert REGISTRY.get(live.session.sid) is None

    result = _run_capability(
        live, tl.OPERATION_ID, live.session.target,
        in_scope_roots=(live.session.target,),
    )
    assert result.terminal_state == "COMPLETED"

    view = result.compliance_view
    assert view is not None
    assert view["row_count"] == 0
    assert view["rows"] == []
    assert view["gap_control_ids"] == []
    assert view["frameworks"] == []
    assert view["is_attestation"] is False

    # The projection still reached the bag - the run is degraded in what it can
    # say, not broken.
    entry = result.session_data_entry()
    assert entry["compliance_view"]["row_count"] == 0


# ---------------------------------------------------------------------------
# 12.3: the projection is additive, and the event is not
# ---------------------------------------------------------------------------


def test_the_projection_is_omitted_for_an_operation_that_produced_no_view():
    """§12.3: the other 21 operations keep the exact shape they had."""
    bare = _bare_result()
    assert bare.compliance_view is None
    entry = bare.session_data_entry()
    assert "compliance_view" not in entry
    assert set(entry) == {
        "mode", "operation_id", "capability_id", "provider_id", "engine_key",
        "terminal_state", "completion_extent", "provider_started",
        "provider_interacted_with_target", "record_count", "record_refs",
        "event_count", "engine_status", "status_message", "finding_count",
        "clean", "report_shape", "provider_version", "finished_event_payload",
    }

    with_view = _bare_result(compliance_view={"row_count": 0})
    assert with_view.session_data_entry()["compliance_view"] == {"row_count": 0}


# ---------------------------------------------------------------------------
# 12.4 / 12.5: the contract
# ---------------------------------------------------------------------------


def test_the_contract_validates_registers_and_round_trips():
    contract = tl.truth_ledger_capability_contract()
    assert validate_capability(contract) == []

    assert contract.capability_id == "CAP-TRUTH-STATE"
    assert contract.capability_name == tl.CAPABILITY_NAME
    assert contract.domain == "GEN"
    assert contract.answers_sq == (
        "SQ-COM-001", "SQ-COM-002", "SQ-COM-003", "SQ-COM-004", "SQ-COM-005",
        "SQ-COM-006", "SQ-COM-007", "SQ-COM-009", "SQ-COM-010",
    )
    assert "SQ-COM-008" not in contract.answers_sq

    # One operation: the one the conduit dispatches, and only that one.
    assert [op.operation_id for op in contract.operations] == [tl.OPERATION_ID]
    op = contract.operations[0]
    assert op.input_contract == (
        "SESSION_SOURCE_OBSERVATIONS", "ENGAGEMENT_SCOPE_RECORD",
    )
    profile = op.action_profile
    assert (
        profile.interaction_mode,
        profile.target_mutation,
        profile.side_effect_risk,
        profile.authorization_requirement,
        profile.autonomy_mode,
        profile.credential_requirement,
        profile.execution_privilege,
        profile.environment_sensitivity,
    ) == ("OBSERVE", "NONE", "LOW", "A0", "NONE", "NONE", "PROCESS", "ISOLATED")
    assert op.resource_intensity == "LOW"
    assert op.egress_policy == "NEITHER"
    assert op.data_sensitivity == "MED"
    assert op.verification_op_class == "REOBSERVE"

    registry = catalog_mod.build_pack_capability_registry()
    assert registry.get(tl.CAPABILITY_ID) is not None
    assert registry.get(tl.CAPABILITY_ID) == contract
    # §12.5 left CAP-COM-VIEW registered nowhere; P17-06 registers it as its own
    # identity over this same implementation. That does not change this contract:
    # OP-TRUTH-LEDGER still resolves to CAP-TRUTH-STATE (asserted above).
    assert registry.get("CAP-COM-VIEW") is not None
    assert registry.validate_all() == []

    round_tripped = type(contract).from_dict(
        json.loads(json.dumps(contract.to_dict(), sort_keys=True))
    )
    assert round_tripped == contract


def test_no_operation_answers_to_two_capability_ids():
    """§12.5's identity test: one registration, and no quiet growth.

    P17-06 adds CAP-COM-VIEW with its own OP-COM-VIEW, P18-01 adds CAP-GOV-SCOPE
    and P18-03 adds CAP-CTX-TWIN, so every declared operation still resolves to
    exactly one capability; only the counts grow, which is what this test is here
    to notice.
    """
    registry = catalog_mod.build_pack_capability_registry()
    assert len(catalog_mod._contract_constructors()) == 15
    assert len(registry.all_ids()) == 15

    for capability_id in sorted(registry.all_ids()):
        contract = registry.get(capability_id)
        for operation in contract.operations:
            if operation.operation_id not in capp._CAPABILITY_BY_OP:
                continue
            assert contract.capability_id == capp._CAPABILITY_BY_OP[operation.operation_id], (
                f"{contract.capability_id} and "
                f"{capp._CAPABILITY_BY_OP[operation.operation_id]} both claim "
                f"{operation.operation_id}"
            )


def test_the_contract_advertises_only_operations_the_conduit_will_run():
    """§12.6: no runnable id is declared that ``run_capability`` refuses."""
    contract = tl.truth_ledger_capability_contract()
    for operation in contract.operations:
        assert operation.operation_id in capp.ENGINE_KEYS
    # §12.6's "not added": the two application-boundary behaviors stay
    # behaviors, not operations.
    assert not (set(capp.ENGINE_KEYS) & {"export_audit_pack", "disclose_limits"})
