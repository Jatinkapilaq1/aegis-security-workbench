"""P14-01/P14-02/P14-03 tests for the Phase-14 BUSINESS-LOGIC SECURITY ENGINE.

Verifies the bounded acceptance checklists recorded in
``docs/fabric_phase_14_business_logic_security_engine_status.md`` (P14-01
AC-01..AC-13; P14-02 AC-14..AC-22; P14-03 AC-23..AC-31): conduit identity +
derived-artifact provenance (never finding, never rank/correlate), fail-closed
behavior, suspected-vs-demonstrated classification discipline, TRUTH-6 absence
semantics, inference-never-authorizes, P6-02 authorization REUSE, unknown
references refused, observational operations never authorized, the doc-07 §5
subject-only certification subject, and the tested-code revision reading the
canonical tracked-path tuple.

P14-02 (assessment evolution + identity discipline): a STABLE weakness identity
still allows LATER EVIDENCE to change an assessment from suspected to
demonstrated through a DISTINCT assessment record; the earlier assessment and
its evidence are PRESERVED byte-identical; ``IntegrityConflictError`` is RESERVED
for incompatible payloads claiming the SAME assessment identity; and current
authorization changes NEVER rewrite historical assessments (the
``authorization_posture`` container freezes at first derivation).

P14-03 (evidence provenance binding): a ``demonstrated`` classification is
grounded ONLY in the EXISTING runtime investigation record plane — a COMPLETED
test whose ``result_ref`` RESOLVES to a positive result, adjudicated by the
canonical ``aegis.intel.investigation.completed_positive_tests`` helper. A
caller-ASSERTED observation dict claiming ``completed``/``positive`` can NEVER
promote a weakness and never suppresses honest absence
(investigation_contract_v1 §3.1 capture boundary, §3.2 runtime transition).
"""

from __future__ import annotations

import json
import types

from dataclasses import dataclass, field
from dataclasses import replace as dataclass_replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Mapping, Optional

import pytest

from aegis.fabric import business_logic_security as bl
from aegis.fabric import capability_app as app
from aegis.fabric import resolve
from aegis.intel import investigation as _inv
from aegis.conversation import plan as plan_mod
from aegis.reasoning import freshness as _freshness
from aegis.fabric.investigation_engine import (
    AUTHZ_CONSENT,
    AUTHZ_CONSENT_CURRENT,
    AUTHZ_SNAPSHOT_CURRENT,
)
from aegis.fabric.records import (
    BUSINESS_LOGIC_DERIVATION_RULE_ID,
    IntegrityConflictError,
    RecordStore,
    canonical_payload_digest,
    is_business_logic_derived,
    is_fabric_decision_record,
    render_as_security_finding,
    source_finding,
)
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE

STANDARD_RULES = {
    "op:order.submit": {"state_changing": True},
    "op:order.status": {"state_changing": False},
    "op:order.approve": {"state_changing": True},
}
WEAKNESS_CLASSES = ["duplicate-workflow", "exhaustion", "authz-boundary"]


def completed_positive_test(
    *, sid: str = "s1", seq: int = 2, result_seq: int = 3,
    operation: str = "op:order.submit",
) -> tuple[dict, dict]:
    """Exactly the runtime ``complete_test`` shape (P14-03 grounded evidence).

    A test grounds a demonstration ONLY when it is ``completed`` AND its
    ``result_ref`` RESOLVES to a ``positive`` result in the runtime
    investigation record plane (investigation_contract_v1 §3.1/§3.2).
    """
    test = _inv.test_record(
        sid, seq, status="planned", operation=operation,
        engine_or_tool="order_replay",
    )
    result = _inv.result_record(
        sid, result_seq, test_ref=test["record_id"], outcome="positive",
        source="engine-derived", summary="duplicate order accepted",
    )
    test["status"] = "completed"
    test["result_ref"] = result["record_id"]
    test["transitions"].append(
        {"to": "completed", "ts": datetime.now(timezone.utc).timestamp(),
         "reason": "test completed", "by": "engine-derived"}
    )
    return test, result


def completed_absent_test(
    *, sid: str = "s3", seq: int = 1, result_seq: int = 2,
    operation: str = "op:order.submit",
) -> tuple[dict, dict]:
    """Completed test whose result is ``tested_not_observed`` (honest absence)."""
    test = _inv.test_record(
        sid, seq, status="planned", operation=operation,
        engine_or_tool="order_replay",
    )
    result = _inv.result_record(
        sid, result_seq, test_ref=test["record_id"],
        outcome="tested_not_observed", negative_state="TESTED_NOT_OBSERVED",
        source="engine-derived",
    )
    test["status"] = "completed"
    test["result_ref"] = result["record_id"]
    return test, result


def bl_context(**overrides):
    context = {
        "standard_rules": STANDARD_RULES,
        "weakness_classes": WEAKNESS_CLASSES,
        "approved_operations": ["op:order.submit"],
        "weaknesses": [
            {
                "weakness_id": "BL-1",
                "weakness_class": "duplicate-workflow",
                "referenced_operation": "op:order.submit",
                "basis": "declared",
            },
            {
                "weakness_id": "BL-2",
                "weakness_class": "authz-boundary",
                "referenced_operation": "op:order.submit",
                "basis": "inferred",
            },
            {
                "weakness_id": "BL-3",
                "weakness_class": "exhaustion",
                "referenced_operation": "op:order.submit",
                "basis": "demonstrated",
            },
            {
                "weakness_id": "BL-4",
                "weakness_class": "authz-boundary",
                "referenced_operation": "op:order.status",
                "basis": "declared",
            },
        ],
    }
    context.update(overrides)
    return context


# P14-05: the declared ``approved_operations`` list is NO LONGER a consent source.
# Unit tests supply the RESOLVED consent explicitly -- the mapping the application
# bridge builds from ``data.plan.steps[]`` -- so a fixture test exercises the same
# engine input the real application path produces. The former fixture intent was
# "op:order.submit is consented", which binds to BL-1/BL-2/BL-3 (all referencing
# that operation) and NOT to BL-4 (``op:order.status``).
CONSENT_FOR_ORDER_SUBMIT = {
    "BL-1": "explicit_step_consent",
    "BL-2": "explicit_step_consent",
    "BL-3": "explicit_step_consent",
}


# P14-04: an EXPLICIT, trusted evidence plane. The record plane is NEVER part of
# the declared context: unit tests pass it as an explicit argument so a test can
# never accidentally prove promotion from a caller-declared record dict.
# Application-boundary tests (AC-33/34/35) do NOT use this fixture -- they go
# through the real ``capability_app._load_session_investigation`` session loader.
@dataclass(frozen=True)
class EvidencePlane:
    records: tuple = ()
    bindings: Mapping = field(default_factory=dict)


_GROUND_TEST, _GROUND_RESULT = completed_positive_test()
GROUNDED_PLANE = EvidencePlane(
    records=(_GROUND_TEST, _GROUND_RESULT),
    bindings={_GROUND_TEST["record_id"]: "BL-3"},
)


def fresh_store(tmp_path: Path, session_ref="session:phase14:test") -> RecordStore:
    store = RecordStore(
        session_ref=session_ref,
        store_path=tmp_path / "records.json",
    )
    return store


def full_authorization(now_utc=None):
    now_utc = now_utc or datetime.now(timezone.utc)
    auth = resolve.AuthorizationSnapshot(
        snapshot_ref="fxs015:p14",
        issued_at_utc=now_utc - timedelta(minutes=1),
        valid_until_utc=now_utc + timedelta(minutes=5),
        principal="alice",
        scope_ref="scope:pay",
        policy_version="pay-v1",
    )
    consent = resolve.OperatorConsentSnapshot(
        consent_ref="fxs016:p14",
        execution_ref="exec:phase14:test",
        operation_id="op:order.submit",
        operator="alice",
        granted_at_utc=now_utc - timedelta(minutes=1),
        valid_until_utc=now_utc + timedelta(minutes=5),
    )
    return auth, consent


def run_engine(
    tmp_path, context, *,
    session_ref="session:phase14:test",
    execution_ref="exec:phase14:test",
    execution_attempt_id="at:phase14:test",
    plane=GROUNDED_PLANE,
    now_utc=None,
    **auth_kwargs,
):
    """Run the engine with an EXPLICIT evidence origin (P14-04).

    The record plane is ALWAYS the explicit ``plane`` argument. This helper
    NEVER reads ``investigation_records``/``evidence_bindings`` out of
    ``context``: a helper that silently forwarded caller-context records into
    the trusted parameter would exercise the very boundary it claims to test.
    Pass ``plane=EvidencePlane()`` for an empty plane.
    """
    store = fresh_store(tmp_path, session_ref)
    outcome = bl.run_business_logic_security_engine(
        context,
        session_ref,
        execution_ref,
        execution_attempt_id,
        store,
        investigation_records=plane.records,
        evidence_bindings=dict(plane.bindings),
        now_utc=now_utc,
        **auth_kwargs,
    )
    return outcome, store


def decisions_by_id(store: RecordStore):
    return {
        record.semantic_payload["weakness_id"]: record.semantic_payload
        for record in store.records()
        if record.derivation_rule_id == BUSINESS_LOGIC_DERIVATION_RULE_ID
    }


def posture(payload):
    """The frozen authorization_posture container (P14-02)."""
    return payload["authorization_posture"]


def assessments_by_id(store: RecordStore):
    """ALL durable assessments per weakness, ordered by assessment epoch."""
    grouped: dict[str, list] = {}
    for record in store.records():
        if record.derivation_rule_id != BUSINESS_LOGIC_DERIVATION_RULE_ID:
            continue
        payload = record.semantic_payload
        grouped.setdefault(payload["weakness_id"], []).append(payload)
    for payloads in grouped.values():
        payloads.sort(key=lambda p: p["assessment_epoch"])
    return grouped


def assessment_epochs(store: RecordStore, weakness_id: str):
    return [p["assessment_epoch"] for p in assessments_by_id(store)[weakness_id]]


def assessment_record(store: RecordStore, weakness_id: str, epoch: str):
    for record in store.records():
        if record.derivation_rule_id != BUSINESS_LOGIC_DERIVATION_RULE_ID:
            continue
        payload = record.semantic_payload
        if payload["weakness_id"] == weakness_id and payload["assessment_epoch"] == epoch:
            return record
    return None


# ---------------------------------------------------------------------------
# AC-01 conduit identity
# ---------------------------------------------------------------------------


def test_p14_01_conduit_identity_registered():
    assert bl.OPERATION_ID == "OP-EXV-BUSLOGIC"
    assert bl.CAPABILITY_ID == "CAP-EXV-BUSLOGIC"
    assert bl.PROVIDER_ID == "PROV-EXV-BUSLOGIC"
    assert bl.PROVIDER_VERSION == "1.0.0"
    assert app.ENGINE_KEYS[bl.OPERATION_ID] == "business_logic_security"
    assert app._CAPABILITY_BY_OP[bl.OPERATION_ID] == bl.CAPABILITY_ID
    assert app._PROVIDER_BY_OP[bl.OPERATION_ID] == bl.PROVIDER_ID


def test_p14_01_engine_key_fail_closed_for_unknown_operation():
    with pytest.raises(ValueError):
        app.run_capability("OP-EXV-NOT-REGISTERED", "https://t.test")


# ---------------------------------------------------------------------------
# AC-02 canonical provenance (never a finding, never rank/correlate)
# ---------------------------------------------------------------------------


def test_p14_02_persisted_records_are_derived_and_never_findings(tmp_path):
    outcome, store = run_engine(tmp_path, bl_context())
    assert outcome.record_count == 4
    by_id = decisions_by_id(store)
    assert set(by_id) == {"BL-1", "BL-2", "BL-3", "BL-4"}
    for record in store.records():
        assert record.derivation_rule_id == BUSINESS_LOGIC_DERIVATION_RULE_ID
        assert record.truth_authority_ceiling == "derived"
        assert record.semantic_payload["execution_authorization"] == "none"
        assert is_business_logic_derived(record)
        assert is_fabric_decision_record(record)
        assert not render_as_security_finding(record)
        assert not source_finding(record)
        assert record.semantic_payload["would_execute_here"] is False
    p3 = by_id["BL-3"]
    assert p3["evidence_qualifies"] is True
    assert p3["classification"] == bl.WEAKNESS_DEMONSTRATED


def test_p14_02_input_refs_bind_record_to_declaration_and_evidence():
    from aegis.fabric.records import ObservationRecord

    store = fresh_store(Path(__import__("tempfile").mkdtemp()))
    record = bl.build_business_logic_classification_record(
        session_ref="session:phase14:test",
        execution_ref="exec:phase14:test",
        execution_attempt_id="at:phase14:test",
        provider_id=bl.PROVIDER_ID,
        adapter_id=bl.ADAPTER_ID,
        provider_version=bl.PROVIDER_VERSION,
        adapter_version="1.0.0",
        normalizer_schema_version="1.0.0",
        weakness={"weakness_id": "BL-3", "weakness_class": "exhaustion",
                  "referenced_operation": "op:order.submit", "basis": "demonstrated"},
        decision=bl.BusinessLogicWeaknessDecision(
            weakness_id="BL-3",
            weakness_class="exhaustion",
            referenced_operation="op:order.submit",
            state_changing=True,
            basis=bl.BASIS_DEMONSTRATED,
            inferred_path=False,
            classification=bl.WEAKNESS_DEMONSTRATED,
            evidence_qualifies=True,
            evidence_refs=("obs:a", "obs:b"),
            absence=bl.ABSENCE_NOT_APPLICABLE,
            promotion_attempt=False,
            refusal_reason=None,
            never_upgrades_evidence=False,
            execution_authorized=True,
            effective_execution_authorized=True,
            chain_would_authorize=True,
            authorization_failures=(),
        ),
    )
    assert isinstance(record, ObservationRecord)
    assert record.input_refs == ("BL-3", "obs:a", "obs:b")
    assert record.evidence_refs == ("obs:a", "obs:b")


# ---------------------------------------------------------------------------
# AC-03 fail closed
# ---------------------------------------------------------------------------


def test_p14_03_fail_closed_empty_context(tmp_path):
    outcome, store = run_engine(tmp_path, None)
    assert outcome.terminal_state == "COMPLETED"
    assert outcome.completion_extent == EXTENT_NONE
    assert outcome.record_count == 0
    assert outcome.record_refs == ()
    assert outcome.provider_started is False
    assert outcome.provider_interacted_with_target is False
    assert len(list(store.records())) == 0


def test_p14_03_fail_closed_context_without_rules(tmp_path):
    outcome, _store = run_engine(tmp_path, {"weaknesses": []})
    assert outcome.completion_extent == EXTENT_NONE
    assert outcome.record_count == 0


# ---------------------------------------------------------------------------
# AC-04 classification discipline
# ---------------------------------------------------------------------------


def test_p14_04_declared_without_evidence_stays_suspected(tmp_path):
    outcome, store = run_engine(tmp_path, bl_context())
    by_id = decisions_by_id(store)
    assert by_id["BL-1"]["classification"] == bl.WEAKNESS_SUSPECTED
    assert by_id["BL-1"]["evidence_qualifies"] is False
    assert by_id["BL-4"]["classification"] == bl.WEAKNESS_SUSPECTED
    assert outcome.classified_suspected == 3
    assert outcome.classified_demonstrated == 1


def test_p14_04_completed_positive_test_demonstrates(tmp_path):
    outcome, store = run_engine(tmp_path, bl_context())
    by_id = decisions_by_id(store)
    assert by_id["BL-3"]["classification"] == bl.WEAKNESS_DEMONSTRATED
    assert by_id["BL-3"]["evidence_qualifies"] is True
    # P14-03: the evidence ref is the RUNTIME TEST RECORD id, not a caller dict.
    expected_test, _result = completed_positive_test()
    assert by_id["BL-3"]["evidence_refs"] == [expected_test["record_id"]]
    assert by_id["BL-3"]["never_upgrades_evidence"] is False
    assert outcome.classified_demonstrated == 1


def test_p14_04_demonstrated_claim_without_qualifying_evidence_falls_back(tmp_path):
    context = bl_context()
    # A PLANNED test carrying a positive result is NOT grounded: completion
    # requires the runtime transition (investigation_contract_v1 §3.2, §25).
    planned = _inv.test_record(
        "s2", 1, status="planned", operation="op:order.submit",
        engine_or_tool="order_replay",
    )
    positive = _inv.result_record(
        "s2", 2, test_ref=planned["record_id"], outcome="positive",
        source="engine-derived",
    )
    planned["result_ref"] = positive["record_id"]
    _outcome, store = run_engine(
        tmp_path, context,
        plane=EvidencePlane([planned, positive], {}),
    )
    by_id = decisions_by_id(store)
    assert by_id["BL-3"]["classification"] == bl.WEAKNESS_SUSPECTED
    assert by_id["BL-3"]["promotion_attempt"] is True
    assert by_id["BL-3"]["never_upgrades_evidence"] is True
    assert bl.REFUSAL_NO_QUALIFYING_EVIDENCE in by_id["BL-3"]["refusal_reason"]


# ---------------------------------------------------------------------------
# AC-05 promotion refusal / inference never upgrades
# ---------------------------------------------------------------------------


def test_p14_05_inferred_attack_path_stays_suspected_and_never_authorizes(tmp_path):
    auth, consent = full_authorization()
    _outcome, store = run_engine(
        tmp_path,
        bl_context(),
        authorization=auth,
        consent_snapshot=consent,
        current_operator="alice",
        in_scope=True,
        current_policy_version="pay-v1",
        validated_step_consent=CONSENT_FOR_ORDER_SUBMIT,
    )
    by_id = decisions_by_id(store)
    assert by_id["BL-2"]["classification"] == bl.WEAKNESS_SUSPECTED
    assert by_id["BL-2"]["promotion_attempt"] is True
    assert by_id["BL-2"]["never_upgrades_evidence"] is True
    assert by_id["BL-2"]["inferred_path"] is True
    assert bl.REFUSAL_INFERRED_PATH in by_id["BL-2"]["refusal_reason"]
    # AC-09: a full chain would pass, but an inferred path NEVER yields the
    # effective flag — even the informational posture stays False.
    assert posture(by_id["BL-2"])["chain_would_authorize"] is True
    assert posture(by_id["BL-2"])["effective_execution_authorized"] is False


# ---------------------------------------------------------------------------
# AC-06 absence semantics (TRUTH-6)
# ---------------------------------------------------------------------------


def test_p14_06_absence_is_honest(tmp_path):
    context = bl_context()
    # P14-03: honest absence comes from a REAL resolved tested_not_observed
    # result record, not from a caller dict flag.
    absent_test, absent_result = completed_absent_test(operation="op:order.status")
    _outcome, store = run_engine(
        tmp_path, context,
        plane=EvidencePlane(
            [absent_test, absent_result],
            {absent_test["record_id"]: "BL-4"},
        ),
    )
    by_id = decisions_by_id(store)
    assert by_id["BL-1"]["absence"] == bl.ABSENCE_UNTESTED
    assert by_id["BL-4"]["absence"] == bl.ABSENCE_TESTED_NOT_OBSERVED
    assert by_id["BL-3"]["absence"] == bl.ABSENCE_UNTESTED


# ---------------------------------------------------------------------------
# AC-07 / AC-11 never executes, zero launch, zero egress
# ---------------------------------------------------------------------------


def test_p14_07_engine_never_executes(tmp_path):
    outcome, store = run_engine(tmp_path, bl_context())
    assert outcome.provider_started is False
    assert outcome.provider_interacted_with_target is False
    assert outcome.execution_would_happen_here == 0
    for record in store.records():
        assert record.semantic_payload["would_execute_here"] is False


# ---------------------------------------------------------------------------
# AC-08 authorization REUSE (P6-02): consent alone is never effective
# ---------------------------------------------------------------------------


def test_p14_08_approved_consent_alone_is_not_effective(tmp_path):
    _outcome, store = run_engine(
        tmp_path,
        bl_context(),
        # Validated step consent is present, but NO authorization snapshots.
        validated_step_consent=CONSENT_FOR_ORDER_SUBMIT,
    )
    by_id = decisions_by_id(store)
    assert posture(by_id["BL-1"])["execution_authorized"] is True
    assert posture(by_id["BL-1"])["effective_execution_authorized"] is False
    assert posture(by_id["BL-1"])["chain_would_authorize"] is False
    failures = set(posture(by_id["BL-1"])["authorization_failures"])
    assert AUTHZ_CONSENT not in failures
    assert AUTHZ_SNAPSHOT_CURRENT in failures
    assert AUTHZ_CONSENT_CURRENT in failures


def test_p14_08_full_chain_is_informational_only(tmp_path, now_utc=None):
    now_utc = now_utc or datetime.now(timezone.utc)
    auth, consent = full_authorization(now_utc)
    outcome, store = run_engine(
        tmp_path,
        bl_context(),
        authorization=auth,
        consent_snapshot=consent,
        current_operator="alice",
        in_scope=True,
        current_policy_version="pay-v1",
        validated_step_consent=CONSENT_FOR_ORDER_SUBMIT,
    )
    by_id = decisions_by_id(store)
    assert posture(by_id["BL-1"])["effective_execution_authorized"] is True
    assert posture(by_id["BL-1"])["chain_would_authorize"] is True
    assert posture(by_id["BL-1"])["authorization_failures"] == []
    # Even a fully effective authorization is a CLASSIFICATION flag: nothing runs.
    assert outcome.execution_would_happen_here == 0
    assert outcome.provider_started is False


def test_p14_08_use_reuses_existing_chain_no_parallel_grant(tmp_path):
    auth, consent = full_authorization()
    context = bl_context()
    _outcome, store = run_engine(
        tmp_path,
        context,
        authorization=auth,
        consent_snapshot=consent,
        current_operator="alice",
        in_scope=True,
        current_policy_version="pay-v1",
        # P14-05: the only consented step is bound to a DIFFERENT operation, so it
        # is not the consent-bearing step for BL-1.
        validated_step_consent={"BL-9": "explicit_step_consent"},
    )
    by_id = decisions_by_id(store)
    # op:order.submit consent NOT approved -> authorization fails closed on the
    # validated-consent prerequisite itself.
    assert AUTHZ_CONSENT in posture(by_id["BL-1"])["authorization_failures"]
    assert posture(by_id["BL-1"])["effective_execution_authorized"] is False


# ---------------------------------------------------------------------------
# AC-09 no invented mappings; state-changing derives only from the model
# ---------------------------------------------------------------------------


def test_p14_09_unknown_operation_and_class_are_refused_never_guessed(tmp_path):
    context = bl_context()
    context["weaknesses"] = [
        {
            "weakness_id": "BL-9",
            "weakness_class": "exhaustion",
            "referenced_operation": "op:unknown.op",
            "basis": "declared",
        },
        {
            "weakness_id": "BL-10",
            "weakness_class": "not-a-class",
            "referenced_operation": "op:order.submit",
            "basis": "declared",
        },
    ]
    _outcome, store = run_engine(tmp_path, context)
    by_id = decisions_by_id(store)
    assert by_id["BL-9"]["classification"] == bl.WEAKNESS_SUSPECTED
    assert by_id["BL-9"]["state_changing"] is False
    assert posture(by_id["BL-9"])["effective_execution_authorized"] is False
    assert bl.REFUSAL_UNKNOWN_OPERATION in by_id["BL-9"]["refusal_reason"]
    assert by_id["BL-10"]["classification"] == bl.WEAKNESS_SUSPECTED
    assert bl.REFUSAL_UNKNOWN_CLASS in by_id["BL-10"]["refusal_reason"]


# ---------------------------------------------------------------------------
# AC-10 persistence / replay  (P14-02: reconcile, not raw put)
# ---------------------------------------------------------------------------


def test_p14_10_exact_replay_is_idempotent(tmp_path):
    store = fresh_store(tmp_path)
    context = bl_context()
    kw = dict(
        context=context,
        session_ref="session:phase14:test",
        execution_ref="exec:phase14:test",
        execution_attempt_id="at:phase14:test",
    )
    first = bl.run_business_logic_security_engine(
        kw["context"], kw["session_ref"], kw["execution_ref"],
        kw["execution_attempt_id"], store,
    )
    assert first.record_count == 4
    assert first.assessment_reconciles == 0
    first_digests = {
        record.observation_id: canonical_payload_digest(record)
        for record in store.records()
    }
    second = bl.run_business_logic_security_engine(
        kw["context"], kw["session_ref"], kw["execution_ref"],
        kw["execution_attempt_id"], store,
    )
    assert second.record_count == 0
    assert second.assessment_reconciles == 4
    assert len(list(store.records())) == 4
    replay_digests = {
        record.observation_id: canonical_payload_digest(record)
        for record in store.records()
    }
    assert replay_digests == first_digests


# ---------------------------------------------------------------------------
# P14-02 AC-14..AC-22 — assessment evolution + identity discipline
# ---------------------------------------------------------------------------


def test_p14_14_stable_weakness_identity_yields_same_assessment_id(tmp_path):
    store = fresh_store(tmp_path)
    kw = dict(
        session_ref="session:phase14:test",
        execution_ref="exec:phase14:test",
        execution_attempt_id="at:phase14:test",
    )
    first = bl.run_business_logic_security_engine(
        bl_context(), record_store=store, **kw)
    assert first.record_count == 4
    first_ids = {r.semantic_payload["weakness_id"]: r.observation_id
                 for r in store.records()
                 if r.derivation_rule_id == BUSINESS_LOGIC_DERIVATION_RULE_ID}
    # The SAME assessment (same epistemic inputs) re-derives the SAME durable id.
    second = bl.run_business_logic_security_engine(
        bl_context(), record_store=store, **kw)
    assert second.record_count == 0
    second_ids = {r.semantic_payload["weakness_id"]: r.observation_id
                  for r in store.records()
                  if r.derivation_rule_id == BUSINESS_LOGIC_DERIVATION_RULE_ID}
    assert second_ids == first_ids
    # The durable key is stable per WEAKNESS and content-bearing per ASSESSMENT.
    for r in store.records():
        if r.derivation_rule_id == BUSINESS_LOGIC_DERIVATION_RULE_ID:
            p = r.semantic_payload
            assert p["assessment_epoch"] and isinstance(p["assessment_epoch"], str)


def test_p14_15_later_evidence_changes_assessment_to_demonstrated_via_new_record(tmp_path):
    store = fresh_store(tmp_path)
    kw = dict(
        session_ref="session:phase14:test",
        execution_ref="exec:phase14:test",
        execution_attempt_id="at:phase14:test",
    )
    # Pass 1: BL-3 declared demonstrated but with NO qualifying evidence -> suspected.
    first_ctx = bl_context()
    first_plane = EvidencePlane()
    bl.run_business_logic_security_engine(
        first_ctx, record_store=store,
        investigation_records=first_plane.records,
        evidence_bindings=dict(first_plane.bindings), **kw,
    )
    suspected = decisions_by_id(store)["BL-3"]
    assert suspected["classification"] == bl.WEAKNESS_SUSPECTED
    assert suspected["promotion_attempt"] is True
    suspected_epoch = suspected["assessment_epoch"]
    suspected_digest = canonical_payload_digest(assessment_record(
        store, "BL-3", suspected_epoch))

    # Pass 2 (SAME weakness identity, LATER evidence): BL-3 gains a completed
    # positive test -> demonstrated via a DISTINCT assessment record; the earlier
    # suspected assessment + its evidence are PRESERVED byte-identical.
    second_ctx = bl_context()
    second = bl.run_business_logic_security_engine(
        second_ctx, record_store=store,
        investigation_records=GROUNDED_PLANE.records,
        evidence_bindings=dict(GROUNDED_PLANE.bindings), **kw)
    assert second.record_count == 1  # exactly ONE new assessment (BL-3 evolved)
    all_records = [r for r in store.records()
                   if r.derivation_rule_id == BUSINESS_LOGIC_DERIVATION_RULE_ID]
    assert len(all_records) == 5  # 4 originals + 1 evolved BL-3 (append-only)

    ground_test, _ground_result = completed_positive_test()
    # Select the EVOLVED assessment explicitly (append-only records are not
    # ordered by insertion, and both BL-3 records share an observed_at).
    bl3_records = [
        r.semantic_payload
        for r in store.records()
        if r.derivation_rule_id == BUSINESS_LOGIC_DERIVATION_RULE_ID
        and r.semantic_payload["weakness_id"] == "BL-3"
    ]
    assert len(bl3_records) == 2  # append-only: the earlier one is preserved
    evolved = next(
        p for p in bl3_records
        if p["classification"] == bl.WEAKNESS_DEMONSTRATED
    )
    assert evolved["evidence_qualifies"] is True
    assert evolved["evidence_refs"] == [ground_test["record_id"]]
    # The earlier suspected assessment and its record are preserved byte-identical.
    assert canonical_payload_digest(assessment_record(
        store, "BL-3", suspected_epoch)) == suspected_digest
    preserved = assessment_record(store, "BL-3", suspected_epoch)
    assert preserved.semantic_payload["classification"] == bl.WEAKNESS_SUSPECTED
    assert preserved.semantic_payload["evidence_refs"] == []
    assert preserved.semantic_payload["assessment_epoch"] != evolved["assessment_epoch"]
    assert preserved.observation_id != assessment_record(
        store, "BL-3", evolved["assessment_epoch"]).observation_id


def test_p14_17_19_authorization_change_never_rewrites_historical_assessment(tmp_path):
    store = fresh_store(tmp_path)
    kw = dict(
        session_ref="session:phase14:test",
        execution_ref="exec:phase14:test",
        execution_attempt_id="at:phase14:test",
    )
    auth, consent = full_authorization()
    # Pass 1: a full authorization chain (BL-1 -> effective True) freezes posture.
    bl.run_business_logic_security_engine(
        bl_context(), record_store=store, authorization=auth, consent_snapshot=consent,
        current_operator="alice", in_scope=True, current_policy_version="pay-v1",
        validated_step_consent=CONSENT_FOR_ORDER_SUBMIT, **kw,
    )
    before = assessment_record(store, "BL-1",
                              decisions_by_id(store)["BL-1"]["assessment_epoch"])
    before_digest = canonical_payload_digest(before)
    before_posture = dict(before.semantic_payload["authorization_posture"])
    assert before_posture["effective_execution_authorized"] is True

    # Pass 2 (SAME execution, DIFFERENT authorization): consent is revoked for
    # op:order.submit -> posture changes, but the historical assessment is NOT
    # rewritten; it reconciles (0 written) and the frozen posture is preserved.
    second = bl.run_business_logic_security_engine(
        bl_context(), record_store=store, current_operator="alice", in_scope=True,
        current_policy_version="pay-v1", validated_step_consent={}, **kw,
    )
    assert second.record_count == 0            # NOT rewritten
    assert second.assessment_reconciles == 4    # reconciled (epistemic-equivalent)
    after = assessment_record(store, "BL-1",
                             decisions_by_id(store)["BL-1"]["assessment_epoch"])
    assert canonical_payload_digest(after) == before_digest  # byte-identical
    assert after.semantic_payload["authorization_posture"] == before_posture


def test_p14_18_integrity_conflict_reserved_for_incompatible_same_identity(tmp_path):
    store = fresh_store(tmp_path)
    kw = dict(
        session_ref="session:phase14:test",
        execution_ref="exec:phase14:test",
        execution_attempt_id="at:phase14:test",
    )
    bl.run_business_logic_security_engine(bl_context(), record_store=store, **kw)
    original = decisions_by_id(store)["BL-3"]
    epoch = original["assessment_epoch"]
    # Forge a record claiming the SAME assessment identity but with an
    # incompatible epistemic payload (a DIFFERENT classification under the SAME
    # epoch) -> IntegrityConflictError is reserved for exactly this case.
    record = assessment_record(store, "BL-3", epoch)
    forged_payload = dict(record.semantic_payload)
    forged_payload["classification"] = "forged-classification"
    forged = dataclass_replace(record, semantic_payload=forged_payload)
    with pytest.raises(IntegrityConflictError):
        store.put(forged)


# ---------------------------------------------------------------------------
# P14-02 AC-20/AC-21 — never-execute + provenance preserved on every assessment
# ---------------------------------------------------------------------------


def test_p14_20_21_every_assessment_never_executes_and_stays_derived(tmp_path):
    store = fresh_store(tmp_path)
    kw = dict(
        session_ref="session:phase14:test",
        execution_ref="exec:phase14:test",
        execution_attempt_id="at:phase14:test",
    )
    first_ctx = bl_context()
    bl.run_business_logic_security_engine(
        first_ctx, record_store=store, investigation_records=(), **kw
    )
    bl.run_business_logic_security_engine(
        bl_context(), record_store=store,
        investigation_records=GROUNDED_PLANE.records,
        evidence_bindings=dict(GROUNDED_PLANE.bindings), **kw,
    )
    for record in store.records():
        if record.derivation_rule_id != BUSINESS_LOGIC_DERIVATION_RULE_ID:
            continue
        p = record.semantic_payload
        assert p["execution_authorization"] == "none"
        assert p["would_execute_here"] is False
        # The frozen posture is a capture-time snapshot, explicitly NOT a grant.
        assert posture(p)["frozen_at_first_derivation"] is True
        assert posture(p)["current_execution_permission"] is False
        # P14-03/P14-04: provenance is recorded on every assessment record.
        assert p["evidence_grounding"] == bl.EVIDENCE_SOURCE_DIRECT_RECORD_PLANE
        assert is_business_logic_derived(record)
        assert is_fabric_decision_record(record)
        assert not render_as_security_finding(record)
        assert not source_finding(record)


def test_p14_19_frozen_posture_never_serves_as_current_execution_permission(tmp_path):
    """A preserved posture snapshot can NEVER be replayed as permission.

    Run 1 freezes an effective=True posture. Run 2 (revoked consent) must
    reconcile the historical record (0 written) while the LIVE decision
    recomputes effective=False from current state — the frozen value is never
    used as permission."""
    store = fresh_store(tmp_path)
    kw = dict(
        session_ref="session:phase14:test",
        execution_ref="exec:phase14:test",
        execution_attempt_id="at:phase14:test",
    )
    auth, consent = full_authorization()
    bl.run_business_logic_security_engine(
        bl_context(), record_store=store, authorization=auth,
        consent_snapshot=consent, current_operator="alice", in_scope=True,
        current_policy_version="pay-v1",
        validated_step_consent=CONSENT_FOR_ORDER_SUBMIT, **kw,
    )
    frozen = assessment_record(
        store, "BL-1", decisions_by_id(store)["BL-1"]["assessment_epoch"])
    assert posture(frozen.semantic_payload)["effective_execution_authorized"] is True

    # Revoke the validated step consent -> live chain fails closed.
    second = bl.run_business_logic_security_engine(
        bl_context(), record_store=store, current_operator="alice", in_scope=True,
        current_policy_version="pay-v1", validated_step_consent={}, **kw,
    )
    # 0 written: the historical assessment (frozen effective=True) is preserved.
    assert second.record_count == 0
    assert posture(decisions_by_id(store)["BL-1"])["effective_execution_authorized"] is True
    # The LIVE decision for the SAME weakness, recomputed now, is NOT authorized.
    decisions, summary = bl.classify_business_logic_weaknesses(
        standard_rules=STANDARD_RULES,
        weakness_classes=WEAKNESS_CLASSES,
        weaknesses=bl_context()["weaknesses"],
        investigation_records=GROUNDED_PLANE.records,
        validated_step_consent={},
        authorization=auth,
        consent_snapshot=consent,
        execution_ref="exec:phase14:test",
        current_operator="alice",
        in_scope=True,
        current_policy_version="pay-v1",
    )
    live = {d.weakness_id: d for d in decisions}["BL-1"]
    assert live.effective_execution_authorized is False
    # The frozen snapshot carries the explicit not-a-grant marker.
    assert posture(frozen.semantic_payload)["current_execution_permission"] is False


# ---------------------------------------------------------------------------
# AC-11 observational operations are never authorized
# ---------------------------------------------------------------------------


def test_p14_11_observational_operation_never_authorized(tmp_path):
    _outcome, store = run_engine(tmp_path, bl_context())
    by_id = decisions_by_id(store)
    assert by_id["BL-4"]["state_changing"] is False
    assert posture(by_id["BL-4"])["execution_authorized"] is False
    assert posture(by_id["BL-4"])["effective_execution_authorized"] is False
    assert posture(by_id["BL-4"])["chain_would_authorize"] is False
    assert "observational" in by_id["BL-4"]["note"]


# ---------------------------------------------------------------------------
# AC-12 certification subject (doc 07 §5 subject-only pipeline)
# ---------------------------------------------------------------------------


def test_p14_12_certification_subject_present_and_subject_only():
    subject = bl.business_logic_certification_subject()
    assert subject["capability_id"] == bl.CAPABILITY_ID
    assert subject["provider_id"] == bl.PROVIDER_ID
    assert subject["operations"] == [bl.OPERATION_ID]
    assert subject["authority_envelope"] == "hypothesis"
    conditions = "\n".join(subject["conditions"])
    assert "effective_execution_authorization" in conditions
    assert "never launches" in conditions
    assert subject["exclusions"]
    # Subject-only pipeline: this module certifies nothing (no issue function,
    # no durable certification registry).
    assert not hasattr(bl, "issue_business_logic_certification")


# ---------------------------------------------------------------------------
# AC-13 tested-code revision reads the canonical tracked-path tuple
# ---------------------------------------------------------------------------


def test_p14_13_revision_manifests_canonical_tracked_paths():
    for rel in bl._PHASE_14_REVISION_TRACKED_PATHS:
        assert (Path(__file__).resolve().parents[1] / rel).exists(), rel


def test_p14_13_current_revision_reflects_implementation_commit():
    rev = bl.current_revision()
    assert isinstance(rev, str)
    assert rev == "" or len(rev) == 12
    if rev:
        # The revision is the last commit touching the phase-14 implementation,
        # which is the code commit itself (the tracker-only commit does not
        # touch any tracked path).
        import subprocess
        proc = subprocess.run(
            ["git", "log", "-1", "--format=%H", "--",
             *bl._PHASE_14_REVISION_TRACKED_PATHS],
            cwd=str(Path(__file__).resolve().parents[1]),
            capture_output=True, text=True, timeout=5,
        )
        assert proc.returncode == 0
        assert rev == proc.stdout.strip()[:12]


# ---------------------------------------------------------------------------
# Runner-level: summary counts + fail-closed status message
# ---------------------------------------------------------------------------


def test_p14_runner_summary_counts(tmp_path):
    outcome, _store = run_engine(
        tmp_path, bl_context(), validated_step_consent=CONSENT_FOR_ORDER_SUBMIT,
    )
    assert outcome.weakness_count == 4
    assert outcome.completion_extent == EXTENT_FULL
    assert outcome.classified_suspected == 3
    assert outcome.classified_demonstrated == 1
    assert outcome.state_changing_count == 3
    assert outcome.state_changing_suspected == 2
    assert outcome.state_changing_inferred == 1
    assert outcome.promotions_refused == 1
    assert outcome.consent_authorized_weaknesses == 3
    assert outcome.effective_execution_authorized_weaknesses == 0
    assert outcome.clean is True


# ---------------------------------------------------------------------------
# P14-03 AC-23..AC-31 — evidence provenance binding to the runtime plane
# ---------------------------------------------------------------------------


def test_p14_23_demonstration_requires_resolved_completed_test_and_result(tmp_path):
    """AC-23: a demonstration is grounded by a COMPLETED test whose result_ref
    RESOLVES to a positive result in the runtime investigation record plane."""
    test, result = completed_positive_test()
    outcome, store = run_engine(
        tmp_path, bl_context(),
        plane=EvidencePlane([test, result], {test["record_id"]: "BL-3"}),
    )
    by_id = decisions_by_id(store)
    assert by_id["BL-3"]["classification"] == bl.WEAKNESS_DEMONSTRATED
    assert by_id["BL-3"]["evidence_refs"] == [test["record_id"]]
    assert outcome.classified_demonstrated == 1

    # A completed test whose result_ref does NOT resolve grounds nothing.
    dangling = _inv.test_record(
        "s8", 1, status="planned", operation="op:order.submit",
        engine_or_tool="order_replay",
    )
    dangling["status"] = "completed"
    dangling["result_ref"] = "inv:s8:result:404"  # no such result record
    _outcome2, store2 = run_engine(
        tmp_path / "b", bl_context(),
        plane=EvidencePlane([dangling], {dangling["record_id"]: "BL-3"}),
    )
    assert decisions_by_id(store2)["BL-3"]["classification"] == bl.WEAKNESS_SUSPECTED


def test_p14_24_caller_asserted_dict_can_never_promote(tmp_path):
    """AC-24: an observation dict claiming completed/positive with NO backing
    runtime transition NEVER promotes a weakness (the reproduced forgery)."""
    context = bl_context()
    context["observations"] = [
        {
            "observation_id": "obs:i-made-this-up",
            "weakness_id": "BL-3",
            "test_status": "completed",
            "result": "positive",
        },
    ]
    outcome, store = run_engine(tmp_path, context, plane=EvidencePlane())
    by_id = decisions_by_id(store)
    assert by_id["BL-3"]["classification"] == bl.WEAKNESS_SUSPECTED
    assert by_id["BL-3"]["evidence_qualifies"] is False
    assert by_id["BL-3"]["evidence_refs"] == []
    assert by_id["BL-3"]["promotion_attempt"] is True
    assert by_id["BL-3"]["never_upgrades_evidence"] is True
    # The refusal is SPECIFIC: the asserted evidence is ungrounded.
    assert by_id["BL-3"]["refusal_reason"] == bl.REFUSAL_UNGROUNDED_ASSERTION
    # The claim is still recorded for audit.
    assert by_id["BL-3"]["asserted_evidence_refs"] == ["obs:i-made-this-up"]
    assert outcome.ungrounded_assertions_refused == 1
    assert outcome.classified_demonstrated == 0


def test_p14_25_ungrounded_claim_does_not_suppress_honest_absence(tmp_path):
    """AC-25: an ungrounded promotion candidate NEVER collapses absence to n/a."""
    context = bl_context()
    context["observations"] = [
        {"observation_id": "obs:forged", "weakness_id": "BL-3",
         "test_status": "completed", "result": "positive"},
    ]
    _outcome, store = run_engine(tmp_path, context, plane=EvidencePlane())
    by_id = decisions_by_id(store)
    assert by_id["BL-3"]["absence"] == bl.ABSENCE_UNTESTED
    assert by_id["BL-3"]["absence"] != bl.ABSENCE_NOT_APPLICABLE
    # A genuinely demonstrated weakness still collapses to n/a.
    ground_test, ground_result = completed_positive_test()
    _outcome2, store2 = run_engine(tmp_path / "b", bl_context())
    assert decisions_by_id(store2)["BL-3"]["absence"] == bl.ABSENCE_NOT_APPLICABLE


def test_p14_26_planned_test_never_grounds_a_demonstration(tmp_path):
    """AC-26: a test that never went through the runtime transition grounds
    nothing, even with a positive result wired to it (§25)."""
    planned = _inv.test_record(
        "s9", 1, status="planned", operation="op:order.submit",
        engine_or_tool="order_replay",
    )
    positive = _inv.result_record(
        "s9", 2, test_ref=planned["record_id"], outcome="positive",
        source="engine-derived",
    )
    planned["result_ref"] = positive["record_id"]  # forged wiring, still planned
    context = bl_context()
    _outcome, store = run_engine(
        tmp_path, context,
        plane=EvidencePlane([planned, positive], {planned["record_id"]: "BL-3"}),
    )
    by_id = decisions_by_id(store)
    assert by_id["BL-3"]["classification"] == bl.WEAKNESS_SUSPECTED
    assert by_id["BL-3"]["evidence_refs"] == []
    assert by_id["BL-3"]["absence"] == bl.ABSENCE_UNTESTED


def test_p14_27_absence_derives_from_a_resolved_result_record(tmp_path):
    """AC-27: tested_not_observed comes from a REAL resolved result record
    (TRUTH-6), never from a caller dict flag."""
    test, result = completed_absent_test(operation="op:order.status")
    context = bl_context()
    _outcome, store = run_engine(
        tmp_path, context,
        plane=EvidencePlane([test, result], {test["record_id"]: "BL-4"}),
    )
    assert decisions_by_id(store)["BL-4"]["absence"] == bl.ABSENCE_TESTED_NOT_OBSERVED

    # A caller dict flag alone never manufactures honest absence.
    ungrounded = bl_context()
    ungrounded["observations"] = [
        {"observation_id": "obs:fake-absent", "weakness_id": "BL-4",
         "test_status": "completed", "tested_not_observed": True},
    ]
    _outcome2, store2 = run_engine(tmp_path / "b", ungrounded)
    assert decisions_by_id(store2)["BL-4"]["absence"] == bl.ABSENCE_UNTESTED


def test_p14_28_demonstration_evidence_resolves_to_a_test_record(tmp_path):
    """AC-28: every evidence ref on a demonstrated record is a real test record
    id that resolves in the investigation plane."""
    test, result = completed_positive_test()
    grounded = EvidencePlane([test, result], {test["record_id"]: "BL-3"})
    _outcome, store = run_engine(tmp_path, bl_context(), plane=grounded)
    by_id = decisions_by_id(store)
    assert by_id["BL-3"]["evidence_grounding"] == bl.EVIDENCE_SOURCE_DIRECT_RECORD_PLANE
    refs = by_id["BL-3"]["evidence_refs"]
    assert refs == [test["record_id"]]
    plane_ids = {r["record_id"] for r in grounded.records}
    for ref in refs:
        assert ref in plane_ids
    # A binding to a test that is NOT in the plane grounds nothing.
    _outcome2, store2 = run_engine(
        tmp_path / "b", bl_context(),
        plane=EvidencePlane((), {"inv:sX:test:99": "BL-3"}),
    )
    assert decisions_by_id(store2)["BL-3"]["classification"] == bl.WEAKNESS_SUSPECTED


def test_p14_29_grounded_evidence_change_still_derives_a_new_epoch(tmp_path):
    """AC-29: P14-02 epoch/reconcile behavior is preserved when the grounded
    evidence set changes; identical grounded evidence reconciles."""
    store = fresh_store(tmp_path)
    kw = dict(session_ref="session:phase14:test",
              execution_ref="exec:phase14:test",
              execution_attempt_id="at:phase14:test")
    # Pass 1: no grounded evidence.
    c1 = bl_context()
    bl.run_business_logic_security_engine(c1, record_store=store, **kw)
    first = decisions_by_id(store)["BL-3"]
    assert first["classification"] == bl.WEAKNESS_SUSPECTED

    # Pass 2: identical context reconciles with 0 writes.
    same = bl.run_business_logic_security_engine(
        bl_context(),
        record_store=store, investigation_records=(), evidence_bindings={}, **kw)
    assert same.record_count == 0
    assert same.assessment_reconciles == 4

    # Pass 3: a GROUNDED test appears -> a distinct epoch, exactly one new record.
    test, result = completed_positive_test()
    later = bl.run_business_logic_security_engine(
        bl_context(),
        record_store=store,
        investigation_records=(test, result),
        evidence_bindings={test["record_id"]: "BL-3"}, **kw)
    assert later.record_count == 1
    bl3 = [r.semantic_payload for r in store.records()
           if r.derivation_rule_id == BUSINESS_LOGIC_DERIVATION_RULE_ID
           and r.semantic_payload["weakness_id"] == "BL-3"]
    assert {p["classification"] for p in bl3} == {
        bl.WEAKNESS_SUSPECTED, bl.WEAKNESS_DEMONSTRATED}
    assert len({p["assessment_epoch"] for p in bl3}) == 2


def test_p14_30_grounded_demonstration_never_executes_and_stays_derived(tmp_path):
    """AC-30: a GROUNDED demonstration still never executes and stays a derived
    record (never a finding, never ranking source)."""
    test, result = completed_positive_test()
    outcome, store = run_engine(
        tmp_path, bl_context(),
        plane=EvidencePlane([test, result], {test["record_id"]: "BL-3"}),
    )
    assert outcome.provider_started is False
    assert outcome.provider_interacted_with_target is False
    assert outcome.execution_would_happen_here == 0
    for record in store.records():
        if record.derivation_rule_id != BUSINESS_LOGIC_DERIVATION_RULE_ID:
            continue
        p = record.semantic_payload
        assert p["execution_authorization"] == "none"
        assert p["would_execute_here"] is False
        assert is_business_logic_derived(record)
        assert is_fabric_decision_record(record)
        assert not render_as_security_finding(record)
        assert not source_finding(record)


def test_p14_31_certification_subject_records_provenance_and_stays_subject_only():
    """AC-31: the subject states the provenance boundary and certifies nothing."""
    subject = bl.business_logic_certification_subject()
    conditions = "\n".join(subject["conditions"])
    assert "EXPLICIT record plane" in conditions
    assert "§3.1" in conditions
    # P14-04: the subject states ORIGIN, not shape, and session binding.
    assert "session-bound investigation index" in conditions
    assert "FOREIGN-session record" in conditions
    exclusions = "\n".join(subject["exclusions"])
    assert "synthesizes an evidence record" in exclusions
    # Subject-only: no issue function, no durable certification registry.
    assert not hasattr(bl, "issue_business_logic_certification")
    assert subject["authority_envelope"] == "hypothesis"


def test_p14_03_canonical_truth_plane_is_reused_not_reimplemented():
    """The engine delegates promotion to the canonical investigation helper."""
    import inspect
    source = inspect.getsource(bl)
    assert "_investigation.completed_positive_tests(" in source
    # The engine never fabricates an investigation record.
    for forbidden in ("_inv.add(", "_inv.complete_test(", "_inv.test_record("):
        assert forbidden not in source


def test_p14_blank_declarations_are_skipped_not_fabricated(tmp_path):
    context = bl_context()
    context["weaknesses"] = [{"weakness_id": "  "}, {"basis": "declared"}, 5, None]
    _outcome, store = run_engine(tmp_path, context)
    assert _outcome.weakness_count == 0
    assert len(list(store.records())) == 0
# ---------------------------------------------------------------------------
# P14-04: application-boundary tests through the REAL session loader.
#
# These do NOT use the EvidencePlane fixture and do NOT monkeypatch
# ``_load_session_investigation``. They write real session bags and let the
# genuine loader read them, so they prove ORIGIN and SESSION BINDING rather
# than record shape (the P14-03 failure mode: a runtime-shaped dict that merely
# ``completed_positive_tests`` accepts).
# ---------------------------------------------------------------------------


def _live_envelope(**overrides) -> dict:
    """A plan freshness envelope over the tracked snapshot kinds (P14-07).

    A real ``compose_plan`` always records the versions it read, and the session
    records those versions durably beside the plan. A hand-built bag that wants
    to be CURRENT must therefore carry both halves, or it is not a current plan
    and consent resolution fails closed — which is the point."""
    snapshot = {"findings": 1, "evidence": 1, "attack": 1, "attack_graph": 1}
    snapshot.update(overrides)
    return {"derived_at": 0.0, "snapshot": snapshot}


def _stamp_consent_scope(plan, epoch) -> None:
    """P14-08: record on each approved step the scope a real ``decide_step`` captures.

    A real approval records the definition it authorizes (§2.3 item 4) and the
    session instance it was given in (§2.3 item 3). A hand-built bag that omits
    both is not an approval that can be validated, so it credits nothing — the
    fail-closed behaviour, not a fixture convenience.

    The digest is stamped from the step AS IT NOW IS, which makes a fixture
    self-consistent. That is deliberate and it is also why the digest is never
    the only evidence: the real-path tests in this file mutate a definition after
    approval and require the claim to fail, which a self-consistent fixture
    cannot show.
    """
    from aegis.conversation import plan as plan_mod
    for step in (plan or {}).get("steps") or ():
        consent = step.get("consent") if isinstance(step, dict) else None
        if not isinstance(consent, dict) or consent.get("decision") != "approved":
            continue
        # P14-10, §2.3 item 1 LITERAL: the exact `data["plan"].version` at the
        # moment of approval. A real `decide_step` records it, and now that
        # `_update_plan` bumps that counter only on a definition mutation, the
        # field is usable as written - so the fixture records it too. A bag that
        # omits it is not an approval that can be validated and credits nothing.
        consent.setdefault("plan_version", (plan or {}).get("version"))
        consent.setdefault("definition_digest", plan_mod.step_definition_digest(step))
        # P14-09/P14-10: the plan-wide definition identity is RETAINED alongside
        # the literal version. It is not redundant with it - a redefinition that
        # arrives in place without passing through `_update_plan` leaves the
        # counter untouched, while this digest is recomputed from current content
        # and still catches it.
        consent.setdefault(
            "plan_definition_digest", plan_mod.plan_definition_digest(plan))
        if epoch is not None:
            consent.setdefault("session_epoch", epoch)


def _write_session_bag(
    sessions_dir: Path, sid: str, *,
    records: Optional[Mapping] = None,
    bindings: Optional[Mapping] = None,
    business_logic: Optional[Mapping] = None,
    plan: Optional[Mapping] = None,
    authorization: Optional[Mapping] = None,
    snapshots: Optional[Mapping] = None,
    live: bool = True,
) -> str:
    """Write a real session bag and return its session ref.

    ``plan`` carries the CR4 ``data.plan`` consent state (P14-05) and
    ``authorization`` the existing ``data.authorization`` mechanism inputs
    (P6-02). Both are OPTIONAL so a test can prove they are what decides
    consent by omitting them.

    P14-07: the bag also records the session's own freshness versions under
    ``freshness.SNAPSHOT_KEY``. By default they are the plan's own envelope
    versions — i.e. "this plan was composed from the ground truth this session
    currently has" — so a fixture expresses currency structurally instead of
    silently relying on a missing record. Pass ``snapshots`` to express a data
    change that has moved past the envelope.

    P14-08: by default the bag is written by THIS process and the session is
    registered as live in the live registry, because that is what a bag written
    during a session actually is — and §2.3 item 3 is a condition on the live
    session instance, not on the file. The consent scope a real ``decide_step``
    would have captured is stamped on the approved steps. Pass ``live=False`` for
    the pre-restart case: a bag with no live session in this process.
    """
    from aegis.reasoning import freshness as _freshness
    from config import settings
    sessions_dir.mkdir(parents=True, exist_ok=True)
    ctx = dict(business_logic if business_logic is not None else bl_context())
    data: dict = {
        "business_logic": ctx,
        "investigations": {
            "records": dict(records or {}),
            "business_logic_bindings": dict(bindings or {}),
        },
    }
    if plan is not None:
        data["plan"] = dict(plan)
    if authorization is not None:
        data["authorization"] = dict(authorization)
    if snapshots is not None:
        data[_freshness.SNAPSHOT_KEY] = dict(snapshots)
    elif plan is not None:
        envelope = plan.get("envelope")
        snapshot = envelope.get("snapshot") if isinstance(envelope, Mapping) else None
        if isinstance(snapshot, Mapping):
            data[_freshness.SNAPSHOT_KEY] = dict(snapshot)
    epoch = None
    if live:
        from aegis.web.driver import REGISTRY, Session
        existing = REGISTRY.get(sid)
        if existing is None:
            existing = Session(sid, f"http://{sid}.test")
            REGISTRY.sessions[sid] = existing
        epoch = existing.epoch
    _stamp_consent_scope(data.get("plan"), epoch)
    bag = {
        "session_id": sid,
        "data": data,
    }
    (sessions_dir / f"{sid}.json").write_text(
        json.dumps(bag), encoding="utf-8",
    )
    return f"session:{sid}"


def _app_authorization(operation: str = "op:order.submit") -> dict:
    """``data.authorization`` inputs for the app path, bound to its exec ref."""
    auth, consent = full_authorization()
    return {
        "authorization_snapshot": {
            "snapshot_ref": auth.snapshot_ref,
            "issued_at_utc": auth.issued_at_utc.isoformat(),
            "valid_until_utc": auth.valid_until_utc.isoformat(),
            "principal": auth.principal,
            "scope_ref": auth.scope_ref,
            "policy_version": auth.policy_version,
        },
        "consent_snapshot": {
            "consent_ref": consent.consent_ref,
            "execution_ref": "exec:phase14:app",
            "operation_id": operation,
            "operator": consent.operator,
            "granted_at_utc": consent.granted_at_utc.isoformat(),
            "valid_until_utc": consent.valid_until_utc.isoformat(),
        },
        "principal": auth.principal,
        "in_scope": True,
        "policy_version": auth.policy_version,
        "revoked_snapshot_refs": [],
    }


def _consented_step(
    *, step_id: str, intent: str, weakness_ref: Optional[str] = None,
    by: str = "user", target_changing: bool = True, state: str = "running",
    in_slots: bool = True,
) -> dict:
    """One CR4 plan step carrying validated step-scoped consent.

    ``weakness_ref`` is the step's EXPLICIT reference to the business-logic
    weakness it covers. ``in_slots`` places it in ``slots`` instead of on the
    step; both forms are accepted.
    """
    step: dict = {
        "index": 0,
        "step_id": step_id,
        "intent": intent,
        "capability": intent,
        "target_changing": target_changing,
        "slots": {},
        "state": state,
        "consent": {"decision": "approved", "by": by},
    }
    if weakness_ref is not None:
        if in_slots:
            step["slots"]["business_logic_weakness_ref"] = weakness_ref
        else:
            step["business_logic_weakness_ref"] = weakness_ref
    return step



def _app_store(tmp_path: Path, sid: str):
    from aegis.fabric.records import RecordStore
    return RecordStore(
        session_ref=f"session:{sid}",
        store_path=tmp_path / f"{sid}-records.json",
    )


def _session_owned_pair(sid: str, *, operation: str = "op:order.submit"):
    """A genuine runtime completion whose record ids belong to ``sid``."""
    test, result = completed_positive_test(sid=sid, operation=operation)
    return test, result


def _run_app_path(
    tmp_path: Path, monkeypatch, sessions_dir: Path, sid: str, session_ref: str,
):
    from aegis.fabric import capability_app as capp
    outcome, store, _evidence = capp._run_business_logic_security_engine(
        target="https://t.test",
        session_ref=session_ref,
        execution_ref="exec:phase14:app",
        execution_attempt_id="at:phase14:app",
    )
    return outcome, store


def _patch_sessions(monkeypatch, sessions_dir: Path):
  from config import settings
  sessions_dir.mkdir(parents=True, exist_ok=True)
  monkeypatch.setitem(settings.PATHS, "sessions", sessions_dir)
  return settings


def test_p14_35_session_owned_evidence_demonstrates_through_app_path(
    tmp_path, monkeypatch,
):
    """AC-35: a completion the SESSION ITSELF owns demonstrates the intended
    weakness through the real application path (the previously impossible case)."""
    sessions_dir = tmp_path / "sessions"
    sid = "phase14-own"
    test, result = _session_owned_pair(sid)
    _patch_sessions(monkeypatch, sessions_dir)
    session_ref = _write_session_bag(
        sessions_dir, sid,
        records={test["record_id"]: test, result["record_id"]: result},
        bindings={test["record_id"]: "BL-3"},
    )
    outcome, store = _run_app_path(
        tmp_path, monkeypatch, sessions_dir, sid, session_ref,
    )
    by_id = decisions_by_id(store)
    assert by_id["BL-3"]["classification"] == bl.WEAKNESS_DEMONSTRATED
    assert by_id["BL-3"]["evidence_refs"] == [test["record_id"]]
    assert outcome.classified_demonstrated == 1
    # AC-36: the provenance names the authorized store and its session.
    assert by_id["BL-3"]["evidence_grounding"] == (
        bl.EVIDENCE_SOURCE_AUTHORIZED_SESSION_STORE
    )
    assert by_id["BL-3"]["evidence_source_session"] == sid


def test_p14_33_caller_injected_records_are_ignored_through_app_path(
    tmp_path, monkeypatch,
):
    """AC-33: shape-matching records injected into the DECLARED context are
    ignored -- they do not appear in the authorized index, so they cannot ground."""
    sessions_dir = tmp_path / "sessions"
    sid = "phase14-inject"
    forged_test, forged_result = _session_owned_pair(sid)
    _patch_sessions(monkeypatch, sessions_dir)
    # The caller injects a runtime-SHAPED pair into the declared business logic
    # context, binding it to BL-3. The authorized investigation index is EMPTY.
    session_ref = _write_session_bag(
        sessions_dir, sid,
        records={},
        business_logic=dict(
            bl_context(),
            investigation_records=[forged_test, forged_result],
            evidence_bindings={forged_test["record_id"]: "BL-3"},
        ),
    )
    outcome, store = _run_app_path(
        tmp_path, monkeypatch, sessions_dir, sid, session_ref,
    )
    by_id = decisions_by_id(store)
    assert by_id["BL-3"]["classification"] == bl.WEAKNESS_SUSPECTED
    assert by_id["BL-3"]["evidence_refs"] == []
    assert outcome.classified_demonstrated == 0


def test_p14_33b_context_record_plane_key_is_not_read_at_all(
    tmp_path, monkeypatch,
):
    """AC-32/AC-33: the engine source never reads a record plane from context,
    so no caller-supplied context key can become a record plane."""
    import inspect
    source = inspect.getsource(bl.run_business_logic_security_engine)
    assert 'get("investigation_records")' not in source
    assert 'get("investigation")' not in source


def test_p14_34_foreign_session_records_cannot_be_borrowed(
    tmp_path, monkeypatch,
):
    """AC-34: a record owned by ANOTHER session is not this session's evidence,
    even when it is shape-perfect and bound to this session's weakness."""
    sessions_dir = tmp_path / "sessions"
    sid = "phase14-mine"
    other_sid = "phase14-theirs"
    foreign_test, foreign_result = _session_owned_pair(other_sid)
    # Bind the FOREIGN test to THIS session's BL-3 inside THIS session's bag.
    _patch_sessions(monkeypatch, sessions_dir)
    session_ref = _write_session_bag(
        sessions_dir, sid,
        records={
            foreign_test["record_id"]: foreign_test,
            foreign_result["record_id"]: foreign_result,
        },
        bindings={foreign_test["record_id"]: "BL-3"},
    )
    _outcome, store = _run_app_path(
        tmp_path, monkeypatch, sessions_dir, sid, session_ref,
    )
    by_id = decisions_by_id(store)
    assert by_id["BL-3"]["classification"] == bl.WEAKNESS_SUSPECTED
    assert by_id["BL-3"]["evidence_refs"] == []
    assert by_id["BL-3"]["absence"] == bl.ABSENCE_UNTESTED


def test_p14_34b_foreign_session_binding_without_foreign_record_is_inert(
    tmp_path, monkeypatch,
):
    """AC-34: a foreign record id in the binding map resolves to nothing."""
    sessions_dir = tmp_path / "sessions"
    sid = "phase14-mine2"
    own_test, own_result = _session_owned_pair(sid)
    foreign_test, _foreign_result = _session_owned_pair("phase14-theirs2")
    _patch_sessions(monkeypatch, sessions_dir)
    session_ref = _write_session_bag(
        sessions_dir, sid,
        records={own_test["record_id"]: own_test, own_result["record_id"]: own_result},
        bindings={foreign_test["record_id"]: "BL-3"},
    )
    _outcome, store = _run_app_path(
        tmp_path, monkeypatch, sessions_dir, sid, session_ref,
    )
    by_id = decisions_by_id(store)
    # BL-3 is NOT demonstrated: only the foreign binding was declared.
    assert by_id["BL-3"]["classification"] == bl.WEAKNESS_SUSPECTED
    assert by_id["BL-3"]["evidence_refs"] == []


def test_p14_34c_loader_excludes_foreign_records_directly(
    tmp_path, monkeypatch,
):
    """AC-34 at the loader itself: ``_load_session_investigation`` is
    session-bound, so a foreign record never leaves the loader."""
    sessions_dir = tmp_path / "sessions"
    sid = "phase14-mine3"
    own_test, own_result = _session_owned_pair(sid)
    foreign_test, foreign_result = _session_owned_pair("phase14-theirs3")
    _patch_sessions(monkeypatch, sessions_dir)
    _write_session_bag(
        sessions_dir, sid,
        records={
            own_test["record_id"]: own_test,
            own_result["record_id"]: own_result,
            foreign_test["record_id"]: foreign_test,
            foreign_result["record_id"]: foreign_result,
        },
    )
    from aegis.fabric import capability_app as capp
    loaded = capp._load_session_investigation(f"session:{sid}")
    ids = {r["record_id"] for r in loaded}
    assert own_test["record_id"] in ids
    assert foreign_test["record_id"] not in ids


def test_p14_34d_unfamiliar_key_scheme_is_not_treated_as_foreign(
    tmp_path, monkeypatch,
):
    """AC-34 (non-destructive): only ids that CLEARLY belong to another session
    are rejected; an unfamiliar key scheme is judged by the record's own
    ``session_id`` stamp, so legitimate records are never silently dropped."""
    sessions_dir = tmp_path / "sessions"
    sid = "phase14-keys"
    own_test, own_result = _session_owned_pair(sid)
    # Re-key this session's OWN records under a non-canonical key.
    odd_key_test = dict(own_test)
    odd_key_result = dict(own_result)
    _patch_sessions(monkeypatch, sessions_dir)
    _write_session_bag(
        sessions_dir, sid,
        records={
            "weird-key-1": odd_key_test,
            "weird-key-2": odd_key_result,
        },
        bindings={own_test["record_id"]: "BL-3"},
    )
    from aegis.fabric import capability_app as capp
    loaded = capp._load_session_investigation(f"session:{sid}")
    assert {r["record_id"] for r in loaded} == {
        own_test["record_id"], own_result["record_id"],
    }


def test_p14_38_absent_or_unreadable_store_yields_no_evidence(
    tmp_path, monkeypatch,
):
    """AC-38: an absent/unreadable session store yields NO evidence (never
    fabricated), and the run stays local (no network, no launch)."""
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir(parents=True, exist_ok=True)
    _patch_sessions(monkeypatch, sessions_dir)
    # 1) No session file at all -> no context, nothing classified.
    outcome, store, _e = None, None, None
    from aegis.fabric import capability_app as capp
    outcome, store, _e = capp._run_business_logic_security_engine(
        target="https://t.test",
        session_ref="session:does-not-exist",
        execution_ref="exec:phase14:app",
        execution_attempt_id="at:phase14:app",
    )
    assert tuple(store.records()) == ()
    assert outcome.provider_started is False
    assert outcome.provider_interacted_with_target is False
    # 2) Corrupt store file -> still no evidence, still fail-closed.
    (sessions_dir / "corrupt.json").write_text("{not json", encoding="utf-8")
    outcome2, store2, _e2 = capp._run_business_logic_security_engine(
        target="https://t.test",
        session_ref="session:corrupt",
        execution_ref="exec:phase14:app",
        execution_attempt_id="at:phase14:app",
    )
    assert tuple(store2.records()) == ()
    assert outcome2.record_count == 0


def test_p14_37_app_path_invariants_are_preserved(tmp_path, monkeypatch):
    """AC-37: the app path still never executes, stays derived, and never
    fabricates evidence or serves a frozen posture as current permission."""
    sessions_dir = tmp_path / "sessions"
    sid = "phase14-inv"
    test, result = _session_owned_pair(sid)
    _patch_sessions(monkeypatch, sessions_dir)
    session_ref = _write_session_bag(
        sessions_dir, sid,
        records={test["record_id"]: test, result["record_id"]: result},
        bindings={test["record_id"]: "BL-3"},
    )
    outcome, store = _run_app_path(
        tmp_path, monkeypatch, sessions_dir, sid, session_ref,
    )
    assert outcome.provider_started is False
    assert outcome.provider_interacted_with_target is False
    assert outcome.execution_would_happen_here == 0
    for record in store.records():
        if record.derivation_rule_id != BUSINESS_LOGIC_DERIVATION_RULE_ID:
            continue
        payload = record.semantic_payload
        assert payload["execution_authorization"] == "none"
        assert payload["would_execute_here"] is False
        assert posture(payload)["frozen_at_first_derivation"] is True
        assert posture(payload)["current_execution_permission"] is False
        assert is_business_logic_derived(record)
        assert is_fabric_decision_record(record)
        assert not render_as_security_finding(record)


# ---------------------------------------------------------------------------
# P14-05 AUTHZ_CONSENT -- the consent prerequisite resolves from the VALIDATED
# step-scoped mechanism, never from a caller-declared operation list.
# ---------------------------------------------------------------------------


def _authorized_app_run(tmp_path, monkeypatch, sid, *, ctx=None, plan=None,
                        authorize=True):
    """Run the app path for a DEMONSTRATED weakness with a full authorization
    chain, varying only consent. Every non-consent prerequisite is valid, so
    consent is the ONLY variable under test."""
    test, result = _session_owned_pair(sid)
    sessions_dir = tmp_path / "sessions"
    _patch_sessions(monkeypatch, sessions_dir)
    session_ref = _write_session_bag(
        sessions_dir, sid,
        records={test["record_id"]: test, result["record_id"]: result},
        bindings={test["record_id"]: "BL-3"},
        business_logic=ctx,
        plan=plan,
        authorization=_app_authorization() if authorize else None,
    )
    outcome, store = _run_app_path(
        tmp_path, monkeypatch, sessions_dir, sid, session_ref,
    )
    return outcome, store, decisions_by_id(store)


def test_p14_40_caller_approved_operations_cannot_satisfy_consent(
    tmp_path, monkeypatch,
):
    """AC-40: through the REAL application path, a caller-written
    ``data.business_logic.approved_operations`` list can NO LONGER satisfy
    AUTHORIZATION_VALIDATED_STEP_CONSENT. The declared list is ignored: with a
    fully valid chain on every other prerequisite and no validated step consent
    anywhere, the chain must fail closed."""
    ctx = bl_context()
    ctx["approved_operations"] = ["op:order.submit"]  # caller asserts consent
    outcome, _store, by_id = _authorized_app_run(
        tmp_path, monkeypatch, "phase14-assert", ctx=ctx, plan=None,
    )
    d = by_id["BL-3"]
    p = posture(d)
    assert p["authorization_failures"] == [AUTHZ_CONSENT]
    assert p["chain_would_authorize"] is False
    assert p["effective_execution_authorized"] is False
    assert posture(d)["validated_step_consent_source"] is None
    # The fix corrects the AUTHORIZATION CLAIM only; the engine still never
    # executes anything (severity is a claim correction, not execution safety).
    assert d["execution_authorization"] == "none"
    assert d["would_execute_here"] is False
    assert outcome.execution_would_happen_here == 0


def test_p14_41_validated_step_consent_satisfies_the_prerequisite_only(
    tmp_path, monkeypatch,
):
    """AC-41: validated step-scoped consent bound to the EXACT step can satisfy
    the consent prerequisite, and then the REMAINING checks are what decide --
    they still pass independently, so the chain would authorize."""
    plan = {
        "plan_id": "plan:p14",
        "version": 1,
        # A real plan always carries a live status; a plan with no status
        # is not treated as current (P14-06 fail-closed).
        "status": "running",
        # P14-07: and a real envelope, matching the bag's recorded
        # versions, so the fixture is CURRENT rather than merely live.
        "envelope": _live_envelope(),
        "steps": [_consented_step(
            step_id="0:op:order.submit", intent="op:order.submit",
            weakness_ref="BL-3",
        )],
    }
    outcome, store, by_id = _authorized_app_run(
        tmp_path, monkeypatch, "phase14-valid", plan=plan,
    )
    d = by_id["BL-3"]
    p = posture(d)
    assert p["chain_would_authorize"] is True
    assert p["authorization_failures"] == []
    assert posture(d)["validated_step_consent_source"] == "explicit_step_consent"
    # The other prerequisites pass INDEPENDENTLY, so the chain reports effective
    # authorization -- which remains a CLASSIFICATION flag: nothing runs.
    assert p["effective_execution_authorized"] is True
    assert d["execution_authorization"] == "none"
    assert d["would_execute_here"] is False
    assert outcome.execution_would_happen_here == 0


def test_p14_42_plan_approval_alone_never_satisfies_step_consent(
    tmp_path, monkeypatch,
):
    """AC-42: plan-level approval is not step approval (planning_contract_v1
    §2.1). A plan whose steps carry no consent must not credit a weakness."""
    plan = {
        "plan_id": "plan:p14",
        "version": 1,
        # A real plan always carries a live status; a plan with no status
        # is not treated as current (P14-06 fail-closed).
        "status": "running",
        # P14-07: and a real envelope, matching the bag's recorded
        # versions, so the fixture is CURRENT rather than merely live.
        "envelope": _live_envelope(),
        "approved_at": 1.0,
        "decision": {"decision": "approved", "by": "user"},
        "steps": [{
            "index": 0,
            "step_id": "0:op:order.submit",
            "intent": "op:order.submit",
            "target_changing": True,
            "slots": {"business_logic_weakness_ref": "BL-3"},
            "state": "pending",
            "consent": None,
        }],
    }
    _outcome, _store, by_id = _authorized_app_run(
        tmp_path, monkeypatch, "phase14-planonly", plan=plan,
    )
    d = by_id["BL-3"]
    assert posture(d)["authorization_failures"] == [AUTHZ_CONSENT]
    assert posture(d)["chain_would_authorize"] is False


def test_p14_43_operation_equality_alone_credits_nothing(
    tmp_path, monkeypatch,
):
    """AC-43: an unrelated step that merely SHARES the operation is not the
    consent-bearing step for this weakness. Operation-name equality must not
    satisfy the prerequisite."""
    plan = {
        "plan_id": "plan:p14",
        "version": 1,
        # A real plan always carries a live status; a plan with no status
        # is not treated as current (P14-06 fail-closed).
        "status": "running",
        # P14-07: and a real envelope, matching the bag's recorded
        # versions, so the fixture is CURRENT rather than merely live.
        "envelope": _live_envelope(),
        # Same operation, no explicit weakness reference.
        "steps": [_consented_step(
            step_id="0:op:order.submit", intent="op:order.submit",
            weakness_ref=None,
        )],
    }
    _outcome, _store, by_id = _authorized_app_run(
        tmp_path, monkeypatch, "phase14-sameop", plan=plan,
    )
    d = by_id["BL-3"]
    assert posture(d)["authorization_failures"] == [AUTHZ_CONSENT]
    assert posture(d)["chain_would_authorize"] is False
    assert posture(d)["validated_step_consent_source"] is None


def test_p14_43b_only_the_exact_referenced_step_of_a_shared_operation_credits(
    tmp_path, monkeypatch,
):
    """AC-43: when SEVERAL steps share the operation, only the step that
    explicitly references THIS weakness credits it."""
    plan = {
        "plan_id": "plan:p14",
        "version": 1,
        # A real plan always carries a live status; a plan with no status
        # is not treated as current (P14-06 fail-closed).
        "status": "running",
        # P14-07: and a real envelope, matching the bag's recorded
        # versions, so the fixture is CURRENT rather than merely live.
        "envelope": _live_envelope(),
        "steps": [
            # An unrelated approved step sharing the same operation.
            _consented_step(
                step_id="0:op:order.submit", intent="op:order.submit",
                weakness_ref=None,
            ),
            # The exact consent-bearing step for BL-3.
            _consented_step(
                step_id="1:op:order.submit", intent="op:order.submit",
                weakness_ref="BL-3",
            ),
        ],
    }
    _outcome, _store, by_id = _authorized_app_run(
        tmp_path, monkeypatch, "phase14-multi", plan=plan,
    )
    d = by_id["BL-3"]
    p = posture(d)
    assert p["chain_would_authorize"] is True
    assert p["authorization_failures"] == []
    assert posture(d)["validated_step_consent_source"] == "explicit_step_consent"


def test_p14_43c_step_referencing_another_weakness_does_not_credit(
    tmp_path, monkeypatch,
):
    """AC-43: consent for a DIFFERENT weakness is not consent for this one."""
    plan = {
        "plan_id": "plan:p14",
        "version": 1,
        # A real plan always carries a live status; a plan with no status
        # is not treated as current (P14-06 fail-closed).
        "status": "running",
        # P14-07: and a real envelope, matching the bag's recorded
        # versions, so the fixture is CURRENT rather than merely live.
        "envelope": _live_envelope(),
        "steps": [_consented_step(
            step_id="0:op:order.submit", intent="op:order.submit",
            weakness_ref="BL-1",
        )],
    }
    _outcome, _store, by_id = _authorized_app_run(
        tmp_path, monkeypatch, "phase14-other", plan=plan,
    )
    assert posture(by_id["BL-3"])["chain_would_authorize"] is False


def test_p14_43d_step_intent_must_match_the_weakness_operation(
    tmp_path, monkeypatch,
):
    """AC-43: an explicit reference whose step intent does not match the
    weakness's referenced operation is inconsistent and credits nothing."""
    plan = {
        "plan_id": "plan:p14",
        "version": 1,
        # A real plan always carries a live status; a plan with no status
        # is not treated as current (P14-06 fail-closed).
        "status": "running",
        # P14-07: and a real envelope, matching the bag's recorded
        # versions, so the fixture is CURRENT rather than merely live.
        "envelope": _live_envelope(),
        "steps": [_consented_step(
            step_id="0:op:order.approve", intent="op:order.approve",
            weakness_ref="BL-3",
        )],
    }
    _outcome, _store, by_id = _authorized_app_run(
        tmp_path, monkeypatch, "phase14-mismatch", plan=plan,
    )
    assert posture(by_id["BL-3"])["chain_would_authorize"] is False


def test_p14_44_step_reference_is_accepted_on_the_step_itself(
    tmp_path, monkeypatch,
):
    """AC-44: the explicit reference is honoured whether it sits on the step or
    in its ``slots``."""
    plan = {
        "plan_id": "plan:p14",
        "version": 1,
        # A real plan always carries a live status; a plan with no status
        # is not treated as current (P14-06 fail-closed).
        "status": "running",
        # P14-07: and a real envelope, matching the bag's recorded
        # versions, so the fixture is CURRENT rather than merely live.
        "envelope": _live_envelope(),
        "steps": [_consented_step(
            step_id="0:op:order.submit", intent="op:order.submit",
            weakness_ref="BL-3", in_slots=False,
        )],
    }
    _outcome, _store, by_id = _authorized_app_run(
        tmp_path, monkeypatch, "phase14-top", plan=plan,
    )
    assert posture(by_id["BL-3"])["chain_would_authorize"] is True


def test_p14_45_autopilot_covers_only_non_target_changing_steps(
    tmp_path, monkeypatch,
):
    """AC-45/AC-46: autopilot consent credits ONLY a non-target-changing step
    (planning_contract_v1 §3.2). A target-changing step under autopilot credits
    nothing, even when it explicitly references the weakness."""
    plan_tc = {
        "plan_id": "plan:p14",
        "version": 1,
        # A real plan always carries a live status; a plan with no status
        # is not treated as current (P14-06 fail-closed).
        "status": "running",
        # P14-07: and a real envelope, matching the bag's recorded
        # versions, so the fixture is CURRENT rather than merely live.
        "envelope": _live_envelope(),
        "steps": [_consented_step(
            step_id="0:op:order.submit", intent="op:order.submit",
            weakness_ref="BL-3", by="autopilot", target_changing=True,
            state="running",
        )],
    }
    _outcome, _store, by_id = _authorized_app_run(
        tmp_path, monkeypatch, "phase14-ap-tc", plan=plan_tc,
    )
    d = by_id["BL-3"]
    assert posture(d)["chain_would_authorize"] is False
    assert posture(d)["validated_step_consent_source"] is None

    plan_safe = {
        "plan_id": "plan:p14",
        "version": 1,
        # A real plan always carries a live status; a plan with no status
        # is not treated as current (P14-06 fail-closed).
        "status": "running",
        # P14-07: and a real envelope, matching the bag's recorded
        # versions, so the fixture is CURRENT rather than merely live.
        "envelope": _live_envelope(),
        "steps": [_consented_step(
            step_id="0:op:order.submit", intent="op:order.submit",
            weakness_ref="BL-3", by="autopilot", target_changing=False,
            state="running",
        )],
    }
    _outcome, _store, by_id = _authorized_app_run(
        tmp_path, monkeypatch, "phase14-ap-safe", plan=plan_safe,
    )
    assert posture(by_id["BL-3"])["chain_would_authorize"] is True
    assert posture(by_id["BL-3"])["validated_step_consent_source"] == (
        "autopilot_non_target_changing"
    )


def test_p14_46_missing_or_unreadable_plan_yields_no_consent(
    tmp_path, monkeypatch,
):
    """AC-46: absent or malformed plan state credits nothing (fail closed)."""
    for label, plan in (
        ("no-plan", None),
        ("no-steps", {"plan_id": "plan:p14", "version": 1, "steps": []}),
        ("junk-steps", {"plan_id": "plan:p14", "steps": ["nope", 7]}),
    ):
        outcome, _store, by_id = _authorized_app_run(
            tmp_path, monkeypatch, f"phase14-{label}", plan=plan,
        )
        assert posture(by_id["BL-3"])["chain_would_authorize"] is False, label
        assert posture(by_id["BL-3"])["validated_step_consent_source"] is None, label


def test_p14_47_consent_resolution_does_not_serve_as_execution_permission(
    tmp_path, monkeypatch,
):
    """AC-47: consent is reported as a resolved SOURCE, and no consent state --
    present, absent, or changed -- can make anything execute or serve as a
    current execution permission."""
    plan = {
        "plan_id": "plan:p14",
        "version": 1,
        # A real plan always carries a live status; a plan with no status
        # is not treated as current (P14-06 fail-closed).
        "status": "running",
        # P14-07: and a real envelope, matching the bag's recorded
        # versions, so the fixture is CURRENT rather than merely live.
        "envelope": _live_envelope(),
        "steps": [_consented_step(
            step_id="0:op:order.submit", intent="op:order.submit",
            weakness_ref="BL-3",
        )],
    }
    outcome, store, by_id = _authorized_app_run(
        tmp_path, monkeypatch, "phase14-noperm", plan=plan,
    )
    d = by_id["BL-3"]
    p = posture(d)
    assert p["chain_would_authorize"] is True
    assert p["current_execution_permission"] is False
    assert posture(d)["frozen_at_first_derivation"] is True
    assert outcome.provider_started is False
    assert outcome.provider_interacted_with_target is False
    assert outcome.execution_would_happen_here == 0
    for record in store.records():
        if record.derivation_rule_id != BUSINESS_LOGIC_DERIVATION_RULE_ID:
            continue
        payload = record.semantic_payload
        assert payload["execution_authorization"] == "none"
        assert payload["would_execute_here"] is False


def test_p14_48_consent_never_rewrites_historical_assessment_identity(
    tmp_path, monkeypatch,
):
    """AC-48: consent is NOT an assessment-epoch input. Resolving consent must not
    change a stable weakness's assessment identity, and the FIRST derivation's
    frozen posture must not be rewritten by a later consented run."""
    sessions_dir = tmp_path / "sessions"
    sid = "phase14-epoch"
    test, result = _session_owned_pair(sid)
    _patch_sessions(monkeypatch, sessions_dir)
    session_ref = _write_session_bag(
        sessions_dir, sid,
        records={test["record_id"]: test, result["record_id"]: result},
        bindings={test["record_id"]: "BL-3"},
        # A full authorization chain, but NO plan -> no validated step consent.
        authorization=_app_authorization(),
    )
    _outcome, store = _run_app_path(
        tmp_path, monkeypatch, sessions_dir, sid, session_ref,
    )
    first = decisions_by_id(store)["BL-3"]
    epoch = first["assessment_epoch"]
    first_record = assessment_record(store, "BL-3", epoch)
    first_id = first_record.observation_id
    assert posture(first)["chain_would_authorize"] is False
    assert len(assessment_epochs(store, "BL-3")) == 1

    # Now add validated step consent and re-run the SAME session.
    plan = {
        "plan_id": "plan:p14",
        "version": 1,
        # A real plan always carries a live status; a plan with no status
        # is not treated as current (P14-06 fail-closed).
        "status": "running",
        # P14-07: and a real envelope, matching the bag's recorded
        # versions, so the fixture is CURRENT rather than merely live.
        "envelope": _live_envelope(),
        "steps": [_consented_step(
            step_id="0:op:order.submit", intent="op:order.submit",
            weakness_ref="BL-3",
        )],
    }
    bag_path = sessions_dir / f"{sid}.json"
    bag = json.loads(bag_path.read_text(encoding="utf-8"))
    bag["data"]["plan"] = plan
    # P14-07: a session that has such a plan also has the versions it was
    # composed from. Writing the plan without them is not a plan in flight, it is
    # a claim with no recorded basis, and it resolves to nothing.
    bag["data"][_freshness.SNAPSHOT_KEY] = dict(plan["envelope"]["snapshot"])
    # P14-08: the same is true of the approval's own captured scope, and of the
    # session instance it belongs to. This bag is written by THIS process, so the
    # session is live here and the approved step carries the scope a real
    # `decide_step` would have recorded.
    from aegis.web.driver import REGISTRY, Session
    if REGISTRY.get(sid) is None:
        REGISTRY.sessions[sid] = Session(sid, f"http://{sid}.test")
    _stamp_consent_scope(bag["data"]["plan"], REGISTRY.get(sid).epoch)
    bag_path.write_text(json.dumps(bag), encoding="utf-8")

    _outcome2, store = _run_app_path(
        tmp_path, monkeypatch, sessions_dir, sid, session_ref,
    )
    # Resolving consent RECONCILES: it is not an assessment input, so it writes
    # NO new record and the FIRST frozen assessment is preserved byte-identical.
    assert _outcome2.record_count == 0
    assert _outcome2.assessment_reconciles >= 1
    assert assessment_epochs(store, "BL-3") == [epoch]
    preserved = assessment_record(store, "BL-3", epoch)
    assert preserved.observation_id == first_id
    pp = posture(preserved.semantic_payload)
    assert pp["chain_would_authorize"] is False
    assert pp["frozen_at_first_derivation"] is True
    assert pp["current_execution_permission"] is False
    assert pp["validated_step_consent_source"] is None
    # The LIVE adjudication from current state DOES see the resolved consent --
    # it is reported, never frozen into history and never used as permission.
    from aegis.fabric import capability_app as _capp
    live_consent = _capp._load_session_validated_step_consent(
        session_ref,
        bl_context()["weaknesses"],
    )
    assert live_consent == {"BL-3": "explicit_step_consent"}


def test_p14_49_engine_source_has_no_operation_list_consent_derivation():
    """AC-49: the engine source no longer derives consent from a declared
    operation list anywhere."""
    source = Path(bl.__file__).read_text(encoding="utf-8")
    assert "operation in approved" not in source
    assert "consent_approved=consent_view" in source  # still chain-driven
    assert 'get("approved_operations")' not in source


def test_p14_50_app_bridge_does_not_forward_declared_approved_operations():
    """AC-50: the application bridge never forwards the declared
    ``approved_operations`` list as a consent source."""
    source = Path(app.__file__).read_text(encoding="utf-8")
    assert 'bl_ctx.get("approved_operations")' not in source
    assert "_load_session_validated_step_consent" in source



# ---------------------------------------------------------------------------
# P14-06 CONSENT EXPIRY -- a stale/superseded plan invalidates step consent.
# The reproduction drives the REAL plan update + consent path
# (compose_plan -> decide_plan -> decide_step -> emit_data -> mark_stale) and
# then reads the persisted session bag through the GENUINE loaders.
# ---------------------------------------------------------------------------


_PLAN_WEAKNESS = {"weakness_id": "W1", "referenced_operation": "scan"}


@pytest.fixture
def plan_services(tmp_path):
    from aegis.artifacts import ArtifactRegistry
    from aegis.commands.handlers import Services
    from aegis.conversation import TurnWorker
    from aegis.web.driver import REGISTRY
    return Services(
        registry=REGISTRY,
        artifacts=ArtifactRegistry(root=tmp_path / "plan-artifacts"),
        worker=TurnWorker(),
    )


@pytest.fixture(autouse=True)
def _freshness_on():
    """Plan staleness derives from the CR3 freshness envelope, whose snapshot
    versions bump on emit_data only when FEATURE_INVESTIGATE is on."""
    from config import settings as _settings
    was = _settings.FEATURE_INVESTIGATE
    _settings.FEATURE_INVESTIGATE = True
    yield
    _settings.FEATURE_INVESTIGATE = was


def _granted_then_session(services, sid_prefix="p14consent", stale_now=False,
                          on_granted=None, target_changing=True):
    """Run the REAL plan path up to an explicitly approved step.

    Returns ``(session, plan)`` where the plan's step carries a genuine
    ``decide_step`` approval and the session bag is persisted to disk.

    ``stale_now`` drives the REAL supersession trigger (data emitted past the
    plan envelope -> ``mark_stale``) in the SAME critical section as the grant.
    That is deliberate, not a shortcut: the auto-executing runner thread would
    otherwise be free to complete the plan first, and the reproduction must not
    depend on thread timing. ``session.cond`` is a reentrant condition, so the
    nested acquisition inside the real ``decide_step``/``mark_stale`` is safe,
    and the runner is blocked from advancing the plan until the envelope is
    already marked stale.

    ``on_granted`` is called inside that same critical section, for a caller
    that must observe the plan while it is still live (the runner would
    otherwise be free to complete it before the observation is made).

    ``target_changing=False`` grants a step the auto-executor will NOT run, so
    the plan stays "running" and its approval stays live for as long as the
    caller needs. A caller about re-granting or re-reading consent after the
    fact should use it, rather than depending on the runner not getting there
    first.
    """
    import time as _time
    import uuid
    from aegis.conversation import plan as plan_mod
    from aegis.web.driver import REGISTRY, persist
    from tests.test_planning import finding, set_steps, wait_for

    new_sid, _ = REGISTRY.create(f"http://{sid_prefix}-{uuid.uuid4().hex}.test")
    session = REGISTRY.get(new_sid)
    # P14-07: findings arrive the way a real session's do - through emit_data,
    # which is what records the snapshot versions. Composing the plan over a
    # versioned store is what lets its envelope mean anything; assigning
    # `data["findings"]` directly would leave the plan composed against versions
    # that do not exist.
    session.emit_data("findings", [finding()])
    session.data["attack"] = {"steps": [{"title": "entry"}]}
    plan_mod.compose_plan(session, "plan", services)
    set_steps(session, [("scan", target_changing, {
        "target": session.target,
        "business_logic_weakness_ref": "W1",
    })])
    approved = plan_mod.decide_plan(
        session, session.data["plan"]["plan_id"], "approve", services=services,
    )
    assert approved["ok"] is True
    assert wait_for(lambda: session.data["plan"]["status"] == "running")
    with session.cond:
        granted = plan_mod.decide_step(
            session, session.data["plan"]["plan_id"], 0, "approved",
        )
        assert granted["ok"] is True
        if on_granted is not None:
            on_granted(session)
        if stale_now:
            session.emit_data("findings", [finding(name="New injection")])
            plan_mod.mark_stale(session, plan_mod.current_plan(session))
    persist(session)
    _time.sleep(0.05)
    return session, plan_mod.current_plan(session)


def test_p14_52_stale_plan_credits_no_consent_through_real_path(
    tmp_path, monkeypatch, plan_services,
):
    """AC-52: through the REAL plan update and consent path, an approval granted
    while the envelope was current must NOT satisfy consent once the plan goes
    stale -- with the step id, intent, operation, and consent record left
    byte-identical, so plan staleness is the ONLY thing that changed.

    The lifecycle is driven in two halves so the claim is proven on a plan that
    genuinely resolved consent first: a live run, then the identical real path
    re-run with the supersession trigger fired in the grant's critical section.
    """
    from aegis.conversation import plan as plan_mod

    # (1) A live run: the same consent DOES resolve.
    live_dir = tmp_path / "live-sessions"
    _patch_sessions(monkeypatch, live_dir)
    live_session, live_plan = _granted_then_session(plan_services, "p14live")
    live_ref = f"session:{live_session.sid}"
    assert live_plan["status"] == "running"
    assert app._load_session_validated_step_consent(
        live_ref, [_PLAN_WEAKNESS]) == {"W1": "explicit_step_consent"}

    # (2) The real update: data moves past the plan envelope -> the plan goes
    #     stale, AFTER the approval was genuinely granted.
    sessions_dir = tmp_path / "sessions"
    _patch_sessions(monkeypatch, sessions_dir)
    session, plan = _granted_then_session(
        plan_services, "p14stale", stale_now=True)
    session_ref = f"session:{session.sid}"
    before_step = dict(plan["steps"][0])
    before_consent = dict(before_step["consent"])

    after = plan_mod.current_plan(session)
    # The stored approval survives BYTE-IDENTICAL -- this is not producer-side
    # clearing; the defect is entirely at USE time.
    assert after["steps"][0]["consent"] == before_consent
    assert after["steps"][0]["step_id"] == before_step["step_id"]
    assert after["steps"][0]["intent"] == before_step["intent"]
    assert after["steps"][0]["target_changing"] == before_step["target_changing"]
    assert after["status"] == "stale"
    assert after["steps"][0]["state"] == "aborted"
    assert plan_mod.is_stale(after, session) is True

    # The loader still sees the stored approval ...
    assert len(app._consented_plan_steps(session_ref)) == 1
    # ... but consent resolution credits NOTHING, and fails closed.
    assert app._load_session_validated_step_consent(
        session_ref, [_PLAN_WEAKNESS]) == {}


def test_p14_52b_superseded_plan_credits_no_consent(
    tmp_path, monkeypatch, plan_services,
):
    """AC-52: a SUPERSEDED plan invalidates step consent too (planning_contract_v1
    section 2.3 item 2: "any supersession invalidates all step approvals")."""
    from aegis.conversation import plan as plan_mod
    from aegis.web.driver import persist

    sessions_dir = tmp_path / "sessions"
    _patch_sessions(monkeypatch, sessions_dir)
    session, plan = _granted_then_session(plan_services, "p14supersede")
    session_ref = f"session:{session.sid}"
    assert app._load_session_validated_step_consent(
        session_ref, [_PLAN_WEAKNESS]) == {"W1": "explicit_step_consent"}

    live = plan_mod.current_plan(session)
    plan_mod._supersede(session, live, superseded_by="newer-plan")
    persist(session)

    assert plan_mod.current_plan(session)["status"] == "stale"
    assert app._load_session_validated_step_consent(
        session_ref, [_PLAN_WEAKNESS]) == {}


def test_p14_53_live_plan_still_resolves_consent(tmp_path, monkeypatch, plan_services):
    """AC-53: the legitimate path is unchanged -- an un-staled plan with the same
    consent still resolves it, so the fix cannot fail consent forever."""
    sessions_dir = tmp_path / "sessions"
    _patch_sessions(monkeypatch, sessions_dir)
    session, _plan = _granted_then_session(plan_services, "p14live")
    session_ref = f"session:{session.sid}"
    assert app._load_session_validated_step_consent(
        session_ref, [_PLAN_WEAKNESS]) == {"W1": "explicit_step_consent"}


def test_p14_55_unknown_or_terminal_plan_status_credits_nothing(
    tmp_path, monkeypatch,
):
    """AC-55: fail closed. A missing plan, or one whose status is terminal or
    unrecognised, credits nothing -- an unknown state is never treated as
    current."""
    sessions_dir = tmp_path / "sessions"
    _patch_sessions(monkeypatch, sessions_dir)
    step = _consented_step(
        step_id="0:op:order.submit", intent="op:order.submit",
        weakness_ref="BL-3",
    )
    cases = {
        "no-status": {"plan_id": "plan:x", "version": 1, "steps": [step]},
        "none-status": {"plan_id": "plan:x", "version": 1, "status": None,
                        "steps": [step]},
        "unknown": {"plan_id": "plan:x", "version": 1, "status": "wat",
                    "steps": [step]},
        "completed": {"plan_id": "plan:x", "version": 1, "status": "completed",
                      "steps": [step]},
        "aborted": {"plan_id": "plan:x", "version": 1, "status": "aborted",
                    "steps": [step]},
        "rejected": {"plan_id": "plan:x", "version": 1, "status": "rejected",
                     "steps": [step]},
    }
    for label, plan in cases.items():
        session_ref = _write_session_bag(
            sessions_dir, f"phase14-06-{label}", business_logic=bl_context(),
            plan=plan,
        )
        assert app._load_session_validated_step_consent(
            session_ref, bl_context()["weaknesses"]) == {}, label
    # A plan that is not a mapping at all also credits nothing.
    ref = _write_session_bag(
        sessions_dir, "phase14-06-junk", business_logic=bl_context(),
    )
    assert app._load_session_validated_step_consent(
        ref, bl_context()["weaknesses"]) == {}


def test_p14_54_uses_existing_loaders_and_invents_no_version_field():
    """AC-54, with the P14-10 amendment: resolution reuses the EXISTING loaders
    and the consent's version is the contract's OWN field, not an invention.

    The original criterion asserted `plan_version` appears nowhere, on the
    reading that §2.3 item 1's version half could not be checked and so must not
    be faked with a private schema. That reading was correct about not faking it,
    and it became the wrong prohibition once the contract's own
    `data["plan"].version` became usable: `decide_step` records that exact field
    (P14-10), so `plan_version` here is the contract's field carried under a
    consent-local name - no new plan field, no invented counter.

    What the criterion still forbids, and still asserts, is the thing that
    mattered: no SECOND version source and no parallel consent schema. The
    resolution reads the plan's own version, and the plan module remains the only
    writer of it.
    """
    source = Path(app.__file__).read_text(encoding="utf-8")
    # The gate is one condition on state the plan module already records.
    assert "_LIVE_PLAN_STATUSES" in source
    assert '"stale"' in source or "stale" in source
    # The consent's version is read from the plan - the contract's own field.
    assert 'consent.get("plan_version")' in source
    assert 'plan.get("version")' in source
    # Still no invented version of our own: no private counter, no parallel
    # consent-version schema.
    assert "consent_version" not in source
    assert '"consent_version"' not in source
    plan_source = Path(plan_mod.__file__).read_text(encoding="utf-8")
    # Exactly one writer of `plan["version"]`, and it is the plan module's
    # mutation-scoped bump - no second definition of what version means.
    assert plan_source.count('plan["version"] =') == 1


def test_p14_56_stale_plan_fails_live_claim_and_preserves_history(
    tmp_path, monkeypatch,
):
    """AC-56: historical posture is preserved while the LIVE claim fails closed
    until fresh approval. A first derivation with a live plan freezes an
    effective posture; re-running with the plan gone reconciles (0 writes) and
    leaves the historical record byte-identical."""
    sessions_dir = tmp_path / "sessions"
    sid = "phase14-06-hist"
    test, result = _session_owned_pair(sid)
    _patch_sessions(monkeypatch, sessions_dir)
    live_plan = {
        "plan_id": "plan:p14",
        "version": 1,
        "status": "running",
        "envelope": _live_envelope(),
        "steps": [_consented_step(
            step_id="0:op:order.submit", intent="op:order.submit",
            weakness_ref="BL-3",
        )],
    }
    session_ref = _write_session_bag(
        sessions_dir, sid,
        records={test["record_id"]: test, result["record_id"]: result},
        bindings={test["record_id"]: "BL-3"},
        plan=live_plan,
        authorization=_app_authorization(),
    )
    outcome, store = _run_app_path(
        tmp_path, monkeypatch, sessions_dir, sid, session_ref,
    )
    first = decisions_by_id(store)["BL-3"]
    epoch = first["assessment_epoch"]
    assert posture(first)["chain_would_authorize"] is True
    assert outcome.record_count == 4
    record = assessment_record(store, "BL-3", epoch)
    digest = canonical_payload_digest(record)

    # The plan goes stale: the LIVE claim must fail closed ...
    bag_path = sessions_dir / f"{sid}.json"
    bag = json.loads(bag_path.read_text(encoding="utf-8"))
    bag["data"]["plan"]["status"] = "stale"
    bag_path.write_text(json.dumps(bag), encoding="utf-8")

    outcome2, store = _run_app_path(
        tmp_path, monkeypatch, sessions_dir, sid, session_ref,
    )
    # ... the historical assessment is preserved byte-identical (reconcile) ...
    assert outcome2.record_count == 0
    assert canonical_payload_digest(
        assessment_record(store, "BL-3", epoch)) == digest
    assert assessment_epochs(store, "BL-3") == [epoch]
    # ... and the LIVE adjudication from current state fails closed.
    assert app._load_session_validated_step_consent(
        session_ref, bl_context()["weaknesses"]) == {}
    decisions, _summary = bl.classify_business_logic_weaknesses(
        standard_rules=bl_context()["standard_rules"],
        weakness_classes=bl_context()["weakness_classes"],
        weaknesses=bl_context()["weaknesses"],
        investigation_records=(test, result),
        evidence_bindings={test["record_id"]: "BL-3"},
        validated_step_consent=app._load_session_validated_step_consent(
            session_ref, bl_context()["weaknesses"]),
        authorization=resolve.AuthorizationSnapshot(
            snapshot_ref="fxs015:p14", issued_at_utc=datetime.now(timezone.utc),
            valid_until_utc=datetime.now(timezone.utc) + timedelta(minutes=5),
            principal="alice", scope_ref="scope:pay", policy_version="pay-v1",
        ),
        consent_snapshot=resolve.OperatorConsentSnapshot(
            consent_ref="fxs016:p14", execution_ref="exec:phase14:app",
            operation_id="op:order.submit", operator="alice",
            granted_at_utc=datetime.now(timezone.utc),
            valid_until_utc=datetime.now(timezone.utc) + timedelta(minutes=5),
        ),
        current_operator="alice", in_scope=True,
        current_policy_version="pay-v1",
    )
    live = {d.weakness_id: d for d in decisions}["BL-3"]
    assert live.chain_would_authorize is False
    assert live.effective_execution_authorized is False
    assert AUTHZ_CONSENT in live.authorization_failures
    # AC-58: the severity is unchanged -- nothing executes here either.
    assert live.would_execute_here is False


def test_p14_57_stale_crediting_is_falsifiable_by_construction():
    """AC-57: the reproduction is falsifiable -- the gate is a single, explicit
    condition on the plan status, so removing it restores the defect."""
    source = Path(app.__file__).read_text(encoding="utf-8")
    assert "_LIVE_PLAN_STATUSES = frozenset(" in source
    assert '"stale"' not in source.split(
        "_LIVE_PLAN_STATUSES = frozenset(")[1].split(")")[0], (
        "'stale' must not be in the live allowlist, or the reproduction "
        "would be unfalsifiable"
    )

# ---------------------------------------------------------------------------
# POST-P14-06 CANONICAL RECONCILIATION
# Question: does every SUPPORTED semantic plan change necessarily mark the old
# plan stale and require fresh approval? If so, the P14-06 staleness gate is the
# enforcement mechanism for the contract's version-scoping intent and
# exact-version binding is not load-bearing. Answer: YES for the supported
# surface (guarded in tests/test_planning.py), and the residual gap it exposes is
# a DIFFERENT one that version binding would not have closed either.
# ---------------------------------------------------------------------------


def test_p14_recon_supported_plan_change_ends_old_claim_authority(
    tmp_path, monkeypatch, plan_services,
):
    """The invariant, observed through the AUTHORIZATION CLAIM rather than the
    plan record: every supported semantic change route takes the claim's consent
    away, so the gate is a real enforcement mechanism and not a special case."""
    from aegis.conversation import plan as plan_mod
    from aegis.web.driver import persist

    sessions_dir = tmp_path / "sessions"
    _patch_sessions(monkeypatch, sessions_dir)
    seen = {}

    def _observe(session):
        # Inside the critical section, so the plan is provably still live here.
        from aegis.web.driver import persist
        persist(session)
        seen["live"] = app._load_session_validated_step_consent(
            f"session:{session.sid}", [_PLAN_WEAKNESS])

    session, plan = _granted_then_session(
        plan_services, "p14recon", on_granted=_observe)
    session_ref = f"session:{session.sid}"
    assert seen["live"] == {"W1": "explicit_step_consent"}
    # R1: a new proposal supersedes the live plan -> the claim loses its consent.
    plan_mod.compose_plan(session, "a different goal", plan_services)
    from aegis.web.driver import persist
    persist(session)
    assert app._load_session_validated_step_consent(
        session_ref, [_PLAN_WEAKNESS]) == {}

    # R2: restart re-proposes -> still nothing credited, and every step re-approves.
    fresh = plan_mod.restart_plan(session, plan_services)
    persist(session)
    assert app._load_session_validated_step_consent(
        session_ref, [_PLAN_WEAKNESS]) == {}
    assert all(st["consent"] is None and st["state"] == "pending"
               for st in fresh["steps"])


def test_p14_recon_envelope_window_fails_closed_before_any_plan_boundary(
    tmp_path, monkeypatch, plan_services,
):
    """AC-60/AC-66: the reconciliation's open gap, now CLOSED and proved as such.

    The post-P14-06 reconciliation recorded this window as an open defect: the
    freshness envelope makes the plan stale BY DEFINITION immediately after a
    data move, but ``plan["status"]`` is only rewritten when a boundary runs
    (``decide_step`` / ``decide_plan`` / the runner loop). P14-06 read that
    status, so inside the window the claim still credited an approval whose
    ground truth had already moved.

    The same test is now the closure proof, and it keeps the observations that
    made the fix necessary:

    * ``is_stale`` is True while ``status`` is STILL ``"running"`` -- the label
      lags the truth, which is exactly the state P14-07 must not trust;
    * ``version`` is UNCHANGED by a data move, so exact-version binding would
      not have closed this window either. The mechanism that closes it is
      re-deriving staleness, not comparing a version.

    What changed is one assertion: the claim now fails closed inside the window,
    with no new write and no dependency on a later event. The boundary is still
    exercised afterwards, so the previously-documented fix-up is still covered.
    """
    from aegis.conversation import plan as plan_mod
    from aegis.web.driver import REGISTRY, persist, session_path
    from tests.test_planning import finding, set_steps, wait_for
    import uuid

    sessions_dir = tmp_path / "sessions"
    _patch_sessions(monkeypatch, sessions_dir)
    new_sid, _ = REGISTRY.create(f"http://p14window-{uuid.uuid4().hex}.test")
    session = REGISTRY.get(new_sid)
    session.emit_data("findings", [finding()])
    session.data["attack"] = {"steps": [{"title": "entry"}]}
    plan_mod.compose_plan(session, "plan", plan_services)
    set_steps(session, [("scan", True, {
        "target": session.target, "business_logic_weakness_ref": "W1"})])
    assert plan_mod.decide_plan(
        session, session.data["plan"]["plan_id"], "approve",
        services=plan_services)["ok"] is True
    assert wait_for(lambda: session.data["plan"]["status"] == "running")
    session_ref = f"session:{new_sid}"
    # Nothing is credited while the step is still AWAITING consent - the window
    # under test opens only once the approval exists.
    assert app._load_session_validated_step_consent(
        session_ref, [_PLAN_WEAKNESS]) == {}

    # Grant, then move the data -- both inside the session's critical section so
    # the auto-running runner cannot advance the plan underneath the observation.
    with session.cond:
        assert plan_mod.decide_step(
            session, session.data["plan"]["plan_id"], 0, "approved")["ok"] is True
        plan = plan_mod.current_plan(session)
        version_before = plan["version"]
        session.emit_data("findings", [finding(name="New injection")])
        persist(session)
    live = plan_mod.current_plan(session)

    # The label still lags the truth, and the write counter never moved, so no
    # version-based check could have seen this.
    assert plan_mod.is_stale(live, session) is True
    assert live["status"] == "running"
    assert live["version"] == version_before
    # P14-07: the claim no longer credits the superseded approval inside the
    # window. The approval is still there, and the plan is still labelled live;
    # the resolver re-derived the ground truth and found it moved.
    assert app._load_session_validated_step_consent(
        session_ref, [_PLAN_WEAKNESS]) == {}
    # The approval itself was NOT deleted by resolving consent - this is a claim
    # decision, not a rewrite of the plan or its step.
    assert len(app._consented_plan_steps(session_ref)) == 1
    assert session_path(new_sid).exists()

    # The boundary is still reachable and still behaves as P14-06 established.
    res = plan_mod.decide_step(session, live["plan_id"], 0, "approved")
    assert res["ok"] is False
    persist(session)
    assert plan_mod.current_plan(session)["status"] == "stale"
    assert app._load_session_validated_step_consent(
        session_ref, [_PLAN_WEAKNESS]) == {}


# ---------------------------------------------------------------------------
# P14-07 IMMEDIATE INVALIDATION OF A SUPERSEDED ENVELOPE
#
# The lazy-staleness window: after a data move, `is_stale` is True immediately
# but `plan["status"]` still reads "running" until a plan boundary rewrites it.
# The consent resolver now re-derives staleness from the bag's recorded
# freshness state instead of trusting that lagging label.
#
# These tests drive the resolver through the REAL application loaders against
# REAL persisted session bags. The hand-built bags below express currency
# structurally (envelope versions == recorded versions) so that a "current plan"
# in a fixture means what it means in a session.
# ---------------------------------------------------------------------------


def _p14_07_bag(tmp_path, monkeypatch, *, plan_envelope, snapshots,
                sid="p14-07"):
    """A persisted bag with a live, approved plan and a chosen freshness state.

    Returns ``(session_ref, bag_path, plan)``. The path is returned rather than
    re-derived from the ref, so a test that deliberately corrupts the bag
    corrupts the bag the resolver actually reads."""
    sessions_dir = tmp_path / "sessions"
    _patch_sessions(monkeypatch, sessions_dir)
    plan = {
        "plan_id": "plan:p14",
        "version": 1,
        "status": "running",
        "envelope": plan_envelope,
        "steps": [_consented_step(
            step_id="0:op:order.submit", intent="op:order.submit",
            weakness_ref="BL-3",
        )],
    }
    session_ref = _write_session_bag(
        sessions_dir, sid, plan=plan, snapshots=snapshots,
    )
    return session_ref, sessions_dir / f"{sid}.json", plan


def _rewrite_bag(bag_path: Path, mutate) -> dict:
    """Apply ``mutate`` to the persisted bag and return the written bag."""
    bag = json.loads(bag_path.read_text(encoding="utf-8"))
    mutate(bag)
    bag_path.write_text(json.dumps(bag), encoding="utf-8")
    return bag


def test_p14_07_unchanged_ground_truth_still_credits_consent(tmp_path, monkeypatch):
    """AC-61: a data change that did NOT touch the tracked kinds leaves the
    plan's envelope exactly as current as it was, so consent still credits.

    The fix must invalidate on a real move, not on the mere existence of a
    freshness record, or it would refuse valid work."""
    session_ref, _dirs, _plan = _p14_07_bag(
        tmp_path, monkeypatch,
        plan_envelope=_live_envelope(),
        snapshots=_live_envelope()["snapshot"],
    )
    assert app._load_session_validated_step_consent(
        session_ref, bl_context()["weaknesses"],
    ) == {"BL-3": "explicit_step_consent"}


def test_p14_07_moved_ground_truth_credits_nothing(tmp_path, monkeypatch):
    """AC-61: when a tracked kind has moved past the envelope, the claim fails
    closed IMMEDIATELY - before any boundary, and without the plan's status
    having been rewritten."""
    session_ref, _dirs, _plan = _p14_07_bag(
        tmp_path, monkeypatch,
        plan_envelope=_live_envelope(findings=1),
        snapshots=_live_envelope(findings=2)["snapshot"],
    )
    assert app._load_session_validated_step_consent(
        session_ref, bl_context()["weaknesses"],
    ) == {}
    # The plan is still labelled live; the label is simply not what decides.
    assert app._load_session_plan(session_ref)["status"] == "running"


def test_p14_07_untracked_kind_moving_is_not_staleness(tmp_path, monkeypatch):
    """AC-61/AC-62: freshness is scoped to the kinds the ENVELOPE recorded. The
    canonical rule iterates the envelope's own keys, so a version for a kind the
    envelope never read cannot supersede it - and cannot be used to fabricate a
    false 'current' either, because a missing kind reads as equal, not stale."""
    session_ref, _path, _plan = _p14_07_bag(
        tmp_path, monkeypatch,
        plan_envelope={"derived_at": 0.0, "snapshot": {"findings": 1}},
        snapshots={"findings": 1, "evidence": 99, "attack_graph": 42},
    )
    # `evidence`/`attack_graph` moved, but this envelope never recorded them, so
    # the envelope is still current with respect to what it actually read.
    assert app._load_session_validated_step_consent(
        session_ref, bl_context()["weaknesses"],
    ) == {"BL-3": "explicit_step_consent"}


def test_p14_07_missing_freshness_record_credits_nothing(tmp_path, monkeypatch):
    """AC-63: a bag that records NO freshness state at all has no basis for the
    claim. "Not recorded" must not be read as "nothing has moved"."""
    session_ref, bag_path, _plan = _p14_07_bag(
        tmp_path, monkeypatch,
        plan_envelope=_live_envelope(),
        snapshots=None,
    )
    _rewrite_bag(bag_path, lambda bag: bag["data"].pop(_freshness.SNAPSHOT_KEY, None))
    assert app._load_session_validated_step_consent(
        session_ref, bl_context()["weaknesses"],
    ) == {}


def test_p14_07_plan_without_envelope_credits_nothing(tmp_path, monkeypatch):
    """AC-63: the canonical ``is_stale`` is fail-OPEN on a plan with no
    envelope - it reads an empty snapshot, finds nothing superseded, and returns
    False. The resolver therefore requires the envelope EXPLICITLY, so a plan
    that never recorded one cannot be treated as current."""
    session_ref, bag_path, _plan = _p14_07_bag(
        tmp_path, monkeypatch,
        plan_envelope=_live_envelope(),
        snapshots=_live_envelope()["snapshot"],
    )
    bag = _rewrite_bag(bag_path, lambda b: b["data"]["plan"].pop("envelope"))
    # The canonical rule, called directly, says "not stale"...
    from aegis.conversation import plan as plan_mod
    assert plan_mod.is_stale(
        bag["data"]["plan"],
        types.SimpleNamespace(
            data={_freshness.SNAPSHOT_KEY: dict(_live_envelope()["snapshot"])}),
    ) is False
    # ...and the resolver still refuses, which is the point of the extra check.
    assert app._load_session_validated_step_consent(
        session_ref, bl_context()["weaknesses"],
    ) == {}


@pytest.mark.parametrize("envelope", [
    None,
    {},
    {"derived_at": 0.0},
    {"snapshot": {}},
    {"snapshot": None},
    {"snapshot": "1"},
])
def test_p14_07_malformed_envelope_credits_nothing(tmp_path, monkeypatch, envelope):
    """AC-63: every malformed envelope shape fails closed. A half-present
    freshness record is not a weaker form of evidence; it is no evidence."""
    session_ref, bag_path, _plan = _p14_07_bag(
        tmp_path, monkeypatch,
        plan_envelope=_live_envelope(),
        snapshots=_live_envelope()["snapshot"],
    )
    _rewrite_bag(bag_path, lambda b: b["data"]["plan"].__setitem__("envelope", envelope))
    assert app._load_session_validated_step_consent(
        session_ref, bl_context()["weaknesses"],
    ) == {}


def test_p14_07_resolution_writes_nothing(tmp_path, monkeypatch):
    """AC-62/AC-64: the check is read-only. Resolving consent twice must leave
    the bag byte-identical - this fix adds no label, no status rewrite, and no
    event on any path it touches."""
    session_ref, bag_path, _plan = _p14_07_bag(
        tmp_path, monkeypatch,
        plan_envelope=_live_envelope(findings=1),
        snapshots=_live_envelope(findings=2)["snapshot"],
    )
    before = bag_path.read_bytes()
    weaknesses = bl_context()["weaknesses"]
    assert app._load_session_validated_step_consent(session_ref, weaknesses) == {}
    assert app._load_session_validated_step_consent(session_ref, weaknesses) == {}
    assert bag_path.read_bytes() == before


def test_p14_07_check_survives_an_unreadable_bag(tmp_path, monkeypatch):
    """AC-63: a bag that cannot be parsed is not evidence of currency."""
    sessions_dir = tmp_path / "sessions"
    _patch_sessions(monkeypatch, sessions_dir)
    sessions_dir.mkdir(parents=True, exist_ok=True)
    (sessions_dir / "corrupt.json").write_text("{not json", encoding="utf-8")
    assert app._load_session_validated_step_consent(
        "session:corrupt", bl_context()["weaknesses"],
    ) == {}
    assert app._load_session_validated_step_consent(
        "session:absent", bl_context()["weaknesses"],
    ) == {}


def test_p14_07_uses_the_canonical_rule_rather_than_restating_it():
    """AC-62: the resolver must not re-implement staleness. It hands the
    canonical ``is_stale`` a probe carrying the recorded versions, so this
    check cannot drift from the plan module's own notion of staleness."""
    source = Path(app.__file__).read_text(encoding="utf-8")
    assert "plan_module.is_stale(" in source
    assert "freshness.SNAPSHOT_KEY" in source
    # No local comparison of envelope versions against recorded versions.
    for forbidden in (
        '["findings"] >', "snapshot[", "get(\"findings\") >",
    ):
        assert forbidden not in source


def test_p14_07_fails_closed_claim_leaves_frozen_history_byte_identical(
    tmp_path, monkeypatch,
):
    """AC-64: the live claim failing closed is a CLAIM change, not a history
    rewrite. A record that froze an effective posture on its first derivation
    keeps that record byte-identical when the current plan has moved, and the
    re-run reconciles (0 writes, no new assessment epoch) rather than
    re-deriving anything."""
    sessions_dir = tmp_path / "sessions"
    sid = "p14-07-history"
    test, result = _session_owned_pair(sid)
    _patch_sessions(monkeypatch, sessions_dir)
    _plan_with_approved_step = {
        "plan_id": "plan:p14",
        "version": 1,
        "status": "running",
        "envelope": _live_envelope(),
        "steps": [_consented_step(
            step_id="0:op:order.submit", intent="op:order.submit",
            weakness_ref="BL-3",
        )],
    }
    session_ref = _write_session_bag(
        sessions_dir, sid,
        records={test["record_id"]: test, result["record_id"]: result},
        bindings={test["record_id"]: "BL-3"},
        plan=_plan_with_approved_step,
        authorization=_app_authorization(),
    )
    _outcome, store = _run_app_path(tmp_path, monkeypatch, sessions_dir, sid, session_ref)
    first = decisions_by_id(store)["BL-3"]
    epoch = first["assessment_epoch"]
    frozen = assessment_record(store, "BL-3", epoch)
    original = dataclass_replace(frozen)

    # Now the ground truth moves past the plan's envelope: the live claim must
    # credit nothing ...
    _rewrite_bag(
        sessions_dir / f"{sid}.json",
        lambda bag: bag["data"].__setitem__(
            _freshness.SNAPSHOT_KEY, dict(_live_envelope(findings=2)["snapshot"])),
    )
    assert app._load_session_validated_step_consent(
        session_ref, bl_context()["weaknesses"],
    ) == {}

    # ... while the stored history is untouched: same epoch, same record, same
    # frozen posture. The correction is visible only in the LIVE claim.
    _outcome2, store2 = _run_app_path(
        tmp_path, monkeypatch, sessions_dir, sid, session_ref)
    assert _outcome2.record_count == 0
    assert assessment_epochs(store2, "BL-3") == [epoch]
    replayed = assessment_record(store2, "BL-3", epoch)
    assert replayed.observation_id == frozen.observation_id
    assert replayed.semantic_payload == original.semantic_payload
    pp = posture(replayed.semantic_payload)
    assert pp["frozen_at_first_derivation"] is True
    assert pp["current_execution_permission"] is False
    # The live claim reports the absence; the frozen record still reports the
    # consent it was derived under. Both are true, and neither overwrites the
    # other.
    assert pp["validated_step_consent_source"] == "explicit_step_consent"


def test_p14_07_removing_the_re_derivation_fails_the_criteria(tmp_path, monkeypatch):
    """AC-66 (falsification half): the new gate must be what makes AC-60/62/63
    pass. With the re-derivation removed - i.e. the P14-06 behaviour - the same
    bags must credit again, so these criteria are not passing for some
    unrelated reason (a fixture that never had consent, a status that happens to
    be terminal, a loader that never ran)."""
    sessions_dir = tmp_path / "sessions"
    _patch_sessions(monkeypatch, sessions_dir)
    # P14-06 behaviour exactly: the live-status allowlist, nothing else.
    monkeypatch.setattr(app, "_plan_envelope_is_current", lambda *a, **k: True)

    def bag_with(sid, envelope, snapshots):
        plan = {
            "plan_id": "plan:p14", "version": 1, "status": "running",
            "envelope": envelope,
            "steps": [_consented_step(
                step_id="0:op:order.submit", intent="op:order.submit",
                weakness_ref="BL-3")],
        }
        return _write_session_bag(
            sessions_dir, sid, plan=plan, snapshots=snapshots)

    def bag_path(sid):
        return sessions_dir / f"{sid}.json"

    weaknesses = bl_context()["weaknesses"]
    # AC-62: unchanged data credits under the old behaviour too ...
    unchanged = bag_with("unchanged", _live_envelope(),
                         _live_envelope()["snapshot"])
    assert app._load_session_validated_step_consent(unchanged, weaknesses) == {
        "BL-3": "explicit_step_consent"}
    # ... and AC-60/AC-63: the moved, envelope-less and unrecorded bags ALL
    # credit again once the gate is gone. That is the whole defect, and it is
    # why AC-60 and AC-63 could not have passed before this slice.
    moved = bag_with("moved", _live_envelope(findings=1),
                     _live_envelope(findings=2)["snapshot"])
    assert app._load_session_validated_step_consent(moved, weaknesses) == {
        "BL-3": "explicit_step_consent"}
    no_envelope = bag_with("no-envelope", _live_envelope(),
                           _live_envelope()["snapshot"])
    _rewrite_bag(bag_path("no-envelope"),
                 lambda bag: bag["data"]["plan"].pop("envelope"))
    assert app._load_session_validated_step_consent(no_envelope, weaknesses) == {
        "BL-3": "explicit_step_consent"}
    unrecorded = bag_with("unrecorded", _live_envelope(),
                          _live_envelope()["snapshot"])
    _rewrite_bag(bag_path("unrecorded"),
                 lambda bag: bag["data"].pop(_freshness.SNAPSHOT_KEY, None))
    assert app._load_session_validated_step_consent(unrecorded, weaknesses) == {
        "BL-3": "explicit_step_consent"}


# ---------------------------------------------------------------------------
# C2 CHARACTERIZATION - a pre-restart bag still credits current consent
# ---------------------------------------------------------------------------


def test_c2_a_pre_restart_bag_no_longer_credits_current_consent(
    tmp_path, monkeypatch,
):
    """AC-72: the C-2 characterization INVERTED into this slice's closure proof.

    The characterization asserted the open gap: a bag persisted by one process
    and read by another, with no live session, still satisfied the claim. That
    gap is now closed, and the same shape - a bag with a perfectly valid plan, a
    current envelope, and a real approval - credits nothing.

    What §2.3 item 3 requires is that the approval "did not survive a restart"
    (§10: restart = history + re-consent). The resolver re-derives that against
    the LIVE session's epoch, which is generated per `Session` construction and
    therefore differs for a session rebuilt from disk. A bag whose session is not
    live in this process has, by definition, not carried its approval into this
    process.

    The bag here is byte-for-byte the same shape as the characterization's, and
    it is still a real approval - only the live instance is gone. That the shape
    is otherwise valid is asserted explicitly, so this cannot pass merely because
    something else in the bag is broken.
    """
    sessions_dir = tmp_path / "sessions"
    _patch_sessions(monkeypatch, sessions_dir)
    plan = {
        "plan_id": "plan:p14",
        "version": 1,
        "status": "running",
        "envelope": _live_envelope(),
        "steps": [_consented_step(
            step_id="0:op:order.submit", intent="op:order.submit",
            weakness_ref="BL-3",
        )],
    }
    session_ref = _write_session_bag(
        sessions_dir, "p14-c2", plan=plan, live=False,
        snapshots=_live_envelope()["snapshot"],
    )
    from aegis.web.driver import REGISTRY
    assert REGISTRY.get("p14-c2") is None      # no live session in this process

    # The bag is otherwise entirely valid: a real approval, a live status, and an
    # envelope matching the recorded freshness state. Only the live instance is
    # missing, and that is enough.
    bag = json.loads((sessions_dir / "p14-c2.json").read_text(encoding="utf-8"))
    step = bag["data"]["plan"]["steps"][0]
    assert step["consent"]["decision"] == "approved"
    assert step["consent"]["definition_digest"]      # scope WAS captured...
    assert not step["consent"].get("session_epoch")  # ...by a previous process
    assert bag["data"]["plan"]["status"] == "running"
    assert bag["data"][_freshness.SNAPSHOT_KEY] == bag["data"]["plan"]["envelope"]["snapshot"]

    # And the live claim declines it.
    assert app._load_session_validated_step_consent(
        session_ref, bl_context()["weaknesses"],
    ) == {}


def test_p14_08_a_live_session_whose_epoch_matches_still_credits(
    tmp_path, monkeypatch,
):
    """AC-73: the restart condition is not satisfied by refusing everything.

    The bag is written by this process and its session is live here, so the
    recorded epoch matches and the approval remains in scope. Without this, the
    fail-closed path would be indistinguishable from a working one."""
    sessions_dir = tmp_path / "sessions"
    _patch_sessions(monkeypatch, sessions_dir)
    plan = {
        "plan_id": "plan:p14",
        "version": 1,
        "status": "running",
        "envelope": _live_envelope(),
        "steps": [_consented_step(
            step_id="0:op:order.submit", intent="op:order.submit",
            weakness_ref="BL-3",
        )],
    }
    session_ref = _write_session_bag(
        sessions_dir, "p14-08-live", plan=plan, live=True,
        snapshots=_live_envelope()["snapshot"],
    )
    from aegis.web.driver import REGISTRY
    live = REGISTRY.get("p14-08-live")
    assert live is not None
    bag = json.loads(
        (sessions_dir / "p14-08-live.json").read_text(encoding="utf-8"))
    recorded = bag["data"]["plan"]["steps"][0]["consent"]["session_epoch"]
    assert recorded == live.epoch
    assert app._load_session_validated_step_consent(
        session_ref, bl_context()["weaknesses"],
    ) == {"BL-3": "explicit_step_consent"}


# ---------------------------------------------------------------------------
# P14-08 THE REMAINING §2.3 CONDITIONS
# ---------------------------------------------------------------------------


def test_p14_09_unestablished_item_1_blocks_effective_authorization(
    tmp_path, monkeypatch,
):
    """AC-79/AC-80 - THE EXPLICIT CHECK the P14-08 report was missing.

    The question: does an unestablished §2.3 item 1 still permit
    `effective_execution_authorized=True`?

    **Answer, measured: yes, it did.** P14-08's AC-74 only asserted that a bag
    whose consent was ALREADY refused yields a non-authorized record, which is
    true no matter what the engine does with a resolved consent. It never asked
    what happened when consent resolved while a condition was still
    unestablished - and the answer was `effective=True`. The fail-closed
    requirement was therefore NOT satisfied, and the earlier evidence for it was
    tautological in the direction that mattered.

    The test is a before/after on the SAME bag shape, so it cannot pass
    vacuously. Half one: all four conditions established, and `True` is
    legitimately reachable - which is the contract's own position, not something
    to be blocked. Half two: the single field carrying item 1 removed, nothing
    else changed, and the claim must NOT be authorized.

    One field apart is the whole point: it isolates item 1 from items 2, 3 and 4,
    which are still satisfied by the other fixture bag.
    """
    sessions_dir = tmp_path / "sessions"
    _patch_sessions(monkeypatch, sessions_dir)
    weaknesses = bl_context()["weaknesses"]

    def build(sid, drop_item_1=False):
        test, result = _session_owned_pair(sid)
        plan = {
            "plan_id": "plan:p14", "version": 1, "status": "running",
            "envelope": _live_envelope(),
            "steps": [_consented_step(
                step_id="0:op:order.submit", intent="op:order.submit",
                weakness_ref="BL-3")],
        }
        ref = _write_session_bag(
            sessions_dir, sid,
            records={test["record_id"]: test, result["record_id"]: result},
            bindings={test["record_id"]: "BL-3"},
            plan=plan, authorization=_app_authorization(), live=True,
        )
        if drop_item_1:
            # P14-10: item 1's LITERAL field is `plan_version` - the exact
            # `data["plan"].version` the contract names. Dropping it is what makes
            # item 1 unestablished, and the plan's own version stays untouched, so
            # nothing else in the bag shifts.
            _rewrite_bag(
                sessions_dir / f"{sid}.json",
                lambda b: b["data"]["plan"]["steps"][0]["consent"].pop(
                    "plan_version"),
            )
        return ref

    # --- half one: all four conditions established.
    complete = build("p14-09-complete")
    assert app._load_session_validated_step_consent(complete, weaknesses) == {
        "BL-3": "explicit_step_consent"}
    _o1, store1 = _run_app_path(
        tmp_path, monkeypatch, sessions_dir, "p14-09-complete", complete)
    assert posture(decisions_by_id(store1)["BL-3"])[
        "effective_execution_authorized"] is True

    # --- half two: ONLY item 1's identifier removed.
    partial = build("p14-09-no-item1", drop_item_1=True)
    bag = json.loads((sessions_dir / "p14-09-no-item1.json").read_text(encoding="utf-8"))
    consent = bag["data"]["plan"]["steps"][0]["consent"]
    # Items 3 and 4 are still established - this isolates item 1.
    assert consent["definition_digest"]
    assert consent["session_epoch"]
    assert consent["plan_definition_digest"]
    assert "plan_version" not in consent
    # The plan still carries a version; it is the APPROVAL that failed to name
    # it. That distinction is the point of item 1 - an approval with no basis for
    # the claim credits nothing even though the field exists on the plan.
    assert bag["data"]["plan"]["version"] == 1
    assert app._load_session_validated_step_consent(partial, weaknesses) == {}
    _o2, store2 = _run_app_path(
        tmp_path, monkeypatch, sessions_dir, "p14-09-no-item1", partial)
    pp = posture(decisions_by_id(store2)["BL-3"])
    assert pp["effective_execution_authorized"] is not True
    assert pp["current_execution_permission"] is False
    # And the refusal is visible as the unmet prerequisite, not swallowed.
    assert "AUTHORIZATION_VALIDATED_STEP_CONSENT" in pp["authorization_failures"]


def test_p14_09_plan_wide_item_1_invalidates_every_step_approval(
    tmp_path, monkeypatch,
):
    """AC-81: item 1 is PLAN-WIDE, so a mutation anywhere re-opens consent
    everywhere - the contract's rule, not a per-step nicety.

    §2.3's versioning rule says "a step approved under version N is in scope only
    while the plan is still version N", and the version is a property of the
    plan. A per-step digest alone would let step 0's approval survive a mutation
    to step 1, which is exactly the drift the contract's device prevents.

    P14-10 proves this through the contract's OWN field rather than through a
    digest standing in for it: the mutation bumps `data["plan"].version`, and every
    step's recorded `plan_version` - including step 0's, whose own definition never
    changed - stops matching. The plan-wide digest is asserted alongside as the
    retained second gate for mutations that bypass the counter entirely.
    """
    from aegis.conversation import plan as plan_mod
    sessions_dir = tmp_path / "sessions"
    _patch_sessions(monkeypatch, sessions_dir)
    weaknesses = bl_context()["weaknesses"]
    plan = {
        "plan_id": "plan:p14", "version": 1, "status": "running",
        "envelope": _live_envelope(),
        "steps": [
            _consented_step(step_id="0:op:order.submit",
                            intent="op:order.submit", weakness_ref="BL-3"),
            _consented_step(step_id="1:op:order.submit",
                            intent="op:order.submit", weakness_ref="BL-1"),
        ],
    }
    ref = _write_session_bag(
        sessions_dir, "p14-09-planwide", plan=plan, live=True,
        snapshots=_live_envelope()["snapshot"],
    )
    assert app._load_session_validated_step_consent(ref, weaknesses) == {
        "BL-3": "explicit_step_consent", "BL-1": "explicit_step_consent"}

    # Mutate step 1 only - a slot change, one of §2.3's enumerated mutations - and
    # move the version the way `_update_plan` does. Step 0 is untouched, so its OWN
    # definition digest still matches; its approval must still be re-opened, because
    # item 1 binds the whole plan's version.
    def _mutate_step_1(bag):
        bag["data"]["plan"]["steps"][1]["slots"]["target"] = \
            "http://attacker.example"
        bag["data"]["plan"]["version"] += 1

    _rewrite_bag(sessions_dir / "p14-09-planwide.json", _mutate_step_1)
    bag = json.loads((sessions_dir / "p14-09-planwide.json").read_text(encoding="utf-8"))
    steps = bag["data"]["plan"]["steps"]
    assert steps[0]["consent"]["definition_digest"] == \
        plan_mod.step_definition_digest(steps[0])      # step 0 unchanged...
    assert steps[0]["consent"]["plan_definition_digest"] != \
        plan_mod.plan_definition_digest(bag["data"]["plan"])   # ...plan changed
    # ...and the contract's own field moved, which is what invalidates step 0's
    # approval even though its own definition is intact.
    assert steps[0]["consent"]["plan_version"] == 1
    assert bag["data"]["plan"]["version"] == 2
    assert app._load_session_validated_step_consent(ref, weaknesses) == {}

    # Falsification for the plan-wide claim: if only the MUTATED step were
    # re-opened, step 0 would still credit. It does not, so the invalidation is
    # genuinely plan-wide and not an artefact of the mutated step failing its own
    # digest check.
    only_step_1 = app._load_session_validated_step_consent(ref, weaknesses)
    assert only_step_1 == {}
    assert "BL-3" not in only_step_1


def test_p14_09_execution_progress_leaves_both_digests_intact(
    tmp_path, monkeypatch, plan_services,
):
    """AC-82, after P14-10: NOTHING the approval is bound to may move when the
    approved step runs.

    This originally asserted that the version moved while neither digest did -
    proving the digests were insensitive to progress. P14-10 removed that
    asymmetry: the counter is mutation-scoped, so it no longer moves on progress
    either, and §2.3 item 1 binds the literal field. The criterion is now
    stronger and simpler: after the step completes, the version the approval
    named, the per-step digest, the plan-wide digest, and the recorded consent
    fields are all unchanged. Any one of them moving would mean a running step
    could invalidate the approval that permitted it."""
    from aegis.conversation import plan as plan_mod
    from tests.test_planning import wait_for
    session, plan = _granted_then_session(plan_services, "p14-09-progress")
    before_step = plan["steps"][0]["consent"]["definition_digest"]
    before_plan = plan["steps"][0]["consent"]["plan_definition_digest"]
    v_before = plan["version"]

    assert wait_for(lambda: plan_mod.current_plan(session)["steps"][0]["state"]
                    in ("completed", "aborted", "failed"))
    after = plan_mod.current_plan(session)
    # The counter held: running a step is not a §2.3 mutation.
    assert after["version"] == v_before
    assert plan_mod.step_definition_digest(after["steps"][0]) == before_step
    assert plan_mod.plan_definition_digest(after) == before_plan
    # The recorded values are what the approval carries, unchanged - including
    # §2.3 item 1's literal field, which still names the current version.
    assert after["steps"][0]["consent"]["definition_digest"] == before_step
    assert after["steps"][0]["consent"]["plan_definition_digest"] == before_plan
    assert after["steps"][0]["consent"]["plan_version"] == after["version"]


def test_p14_09_unchanged_definition_keeps_approval_changed_and_restarted_do_not(
    tmp_path, monkeypatch, plan_services,
):
    """AC-83: the three behaviours the user asked to see verified, on the real
    path and side by side, so "unchanged retains" cannot be satisfied by a gate
    that simply refuses everything.

      * unchanged definition  -> valid approval retained
      * changed definition    -> fresh approval required
      * restarted session     -> fresh approval required
    """
    from aegis.conversation import plan as plan_mod
    from aegis.web.driver import REGISTRY, persist
    observed: dict = {}
    weaknesses = [_PLAN_WEAKNESS]

    def on_granted(s):
        """All four checks run inside the grant's critical section.

        The auto-executor completes a plan on its own - for a target-changing
        step AND for a non-target-changing one under autopilot - so outside this
        section the plan's status would move under the assertions and a refusal
        could be explained by a completed plan instead of the condition under
        test. `session.cond` is reentrant, so `decide_step` below is safe here.
        """
        from aegis.web.driver import REGISTRY, Session, persist, session_path
        session_ref = f"session:{s.sid}"
        observed["ref"] = session_ref
        # The resolver reads the bag, and the helper persists only AFTER this
        # callback returns, so the approval has to be on disk before anything
        # below can observe it.
        persist(s)

        # (1) UNCHANGED: the approval as granted, definition untouched, live
        # session, all four conditions established.
        observed["unchanged"] = app._load_session_validated_step_consent(
            session_ref, weaknesses)

        # (2) RESTARTED: the bag is untouched, but the session instance is gone.
        # This is what a later process sees when it restores a bag.
        live_epoch = REGISTRY.get(s.sid).epoch
        REGISTRY.sessions.pop(s.sid, None)
        observed["no_live_session"] = app._load_session_validated_step_consent(
            session_ref, weaknesses)
        # Restore it exactly the way `Registry._load` does - `Session.from_dict`
        # on the bag that is already on disk. Same bag, same recorded epoch, new
        # instance identity, which is precisely why the epoch is not persisted.
        bag = json.loads(
            session_path(s.sid).read_text(encoding="utf-8"))
        restored = Session.from_dict(bag)
        REGISTRY.sessions[s.sid] = restored
        observed["restored_epoch_differs"] = restored.epoch != live_epoch
        observed["restored"] = app._load_session_validated_step_consent(
            session_ref, weaknesses)

        # (3) FRESH APPROVAL: re-consenting in the RESTORED session - the object
        # the restored process would hold - produces a new approval bound to the
        # new epoch, and it is valid. This is what makes (2) a re-consent
        # requirement rather than a permanent refusal.
        with restored.cond:
            regranted = plan_mod.decide_step(
                restored,
                plan_mod.current_plan(restored)["plan_id"], 0, "approved")
        observed["regrant_ok"] = regranted["ok"]
        persist(restored)
        observed["regranted"] = app._load_session_validated_step_consent(
            session_ref, weaknesses)

        # (4) CHANGED: redefine the step on a live session with a valid approval.
        step = plan_mod.current_plan(restored)["steps"][0]
        step["slots"] = dict(step.get("slots") or {})
        step["slots"]["target"] = "http://attacker.example"
        persist(restored)
        observed["changed"] = app._load_session_validated_step_consent(
            session_ref, weaknesses)

    _session, _plan = _granted_then_session(
        plan_services, "p14-09-trio", on_granted=on_granted)
    session_ref = observed["ref"]

    assert observed["unchanged"] == {"W1": "explicit_step_consent"}
    assert observed["no_live_session"] == {}
    assert observed["restored_epoch_differs"] is True
    assert observed["restored"] == {}
    assert observed["regrant_ok"] is True
    assert observed["regranted"] == {"W1": "explicit_step_consent"}
    assert observed["changed"] == {}
    # The last check above is made on the persisted bag, so it cannot have been
    # an in-memory artefact. It is deliberately NOT repeated after this helper
    # returns: the helper ends by persisting the ORIGINAL session object, whose
    # data never saw the redefinition (that was applied to the restored
    # instance), so a post-return check would assert against a bag that the
    # helper had just rewritten - testing the helper, not the gate. The durable
    # restart refusal is covered separately, on a bag with no live session.


def test_p14_08_execution_progress_does_not_invalidate_unchanged_consent(
    tmp_path, monkeypatch, plan_services,
):
    """AC-70 - the criterion that separates a correct implementation from a
    plausible one.

    A step that RUNS to completion used to move `data["plan"].version` several
    times, because `_update_plan` incremented on every write. That made §2.3
    item 1 unusable: an approval bound to the contract's own field would be
    invalidated by the step it permitted - refusing correct work.

    P14-10 fixed the COUNTER rather than the contract. `_update_plan` now bumps
    only on a definition mutation, which is exactly the contract's enumeration
    (§2.3 and §14 T3), so the version an approval names is still the version after
    its step runs. This test therefore now asserts the STRONGER property that was
    previously impossible: the step executes, the counter does NOT move, and the
    consent bound to the literal field still resolves.

    It also covers §2.3 item 4 in the positive direction - an UNCHANGED definition
    keeps the approval in scope - and §2.3 item 1 in the positive direction - the
    recorded `plan_version` still equals the plan's.

    Two halves, because they are different claims. The first is about the real
    path: execution leaves both the counter and the captured digests untouched.
    The second is about the resolver: a bag whose version differs from the
    approval's recorded one is REFUSED, because under the contract's rule a
    differing version means a mutation happened and the approval is out of scope.
    That half is what a digest-only binding could not express.

    (The executing plan is also stale by P14-07, because the runner emits new
    findings; that is a separate condition, already covered, and is why the
    version-sensitivity half is shown with the envelope held current rather than
    by waiting for the runner.)"""
    from aegis.conversation import plan as plan_mod
    from aegis.web.driver import persist
    from tests.test_planning import wait_for
    session, plan = _granted_then_session(plan_services, "p14-08-progress")
    session_ref = f"session:{session.sid}"
    v_before = plan["version"]
    digest_at_approval = plan["steps"][0]["consent"]["definition_digest"]

    assert wait_for(lambda: plan_mod.current_plan(session)["steps"][0]["state"]
                    in ("completed", "aborted", "failed"))
    after = plan_mod.current_plan(session)
    # The counter HELD, because running a step is not one of the §2.3 mutations.
    # This is what makes the literal field usable for item 1.
    assert after["version"] == v_before
    # The definition the approval was bound to is untouched, even though
    # `state` and `consent` both changed and both are deliberately excluded.
    assert after["steps"][0]["state"] != "running"
    assert plan_mod.step_definition_digest(after["steps"][0]) == digest_at_approval
    # And the approval's literal §2.3 item 1 field still matches the plan.
    assert after["steps"][0]["consent"]["plan_version"] == after["version"]

    # The resolver DOES consult the counter, and that is now correct: under the
    # contract's rule a differing version means a mutation happened, so the
    # approval is out of scope. Same approval, same definition, same current
    # envelope, different version -> REFUSED.
    import copy
    from aegis.reasoning import freshness as _freshness
    from aegis.web.driver import session_path

    # The two bags are the SAME bag file - same sid, so the live session still
    # matches - differing only in the plan version.
    def write(plan_copy):
        data = {
            "business_logic": dict(bl_context()),
            "investigations": {"records": {}, "business_logic_bindings": {}},
            "plan": plan_copy,
            _freshness.SNAPSHOT_KEY: dict(plan_copy["envelope"]["snapshot"]),
        }
        session_path(session.sid).write_text(
            json.dumps({"session_id": session.sid, "data": data}), encoding="utf-8")
        return f"session:{session.sid}"

    current = copy.deepcopy(after)
    current["envelope"] = {"snapshot": dict(_live_envelope()["snapshot"])}
    current["status"] = "running"
    base = write(current)
    assert app._load_session_validated_step_consent(
        base, [_PLAN_WEAKNESS]) == {"W1": "explicit_step_consent"}
    progressed = copy.deepcopy(current)
    progressed["version"] = current["version"] + 25
    later = write(progressed)
    assert app._load_session_validated_step_consent(later, [_PLAN_WEAKNESS]) == {}

    # Falsification: it is the VERSION and not something incidental about the
    # second bag that refuses it. Restamp the approval to name the new version -
    # exactly what a re-approval after the mutation would record - and it
    # credits again. The digests are unchanged in all three bags, so a
    # digest-only binding would have refused both, and a counter-insensitive
    # binding would have credited the second.
    restamped = copy.deepcopy(progressed)
    restamped["steps"][0]["consent"]["plan_version"] = progressed["version"]
    reapproved = write(restamped)
    assert app._load_session_validated_step_consent(
        reapproved, [_PLAN_WEAKNESS]) == {"W1": "explicit_step_consent"}


@pytest.mark.parametrize("mutate,label", [
    (lambda s: s.__setitem__("intent", "exfiltrate"), "intent"),
    (lambda s: s["slots"].__setitem__("target", "http://attacker.example"), "slots"),
    (lambda s: s.__setitem__("target_changing", False), "target_changing"),
    (lambda s: s.__setitem__("step_id", "0:something.else"), "step_id"),
    (lambda s: s.__setitem__("index", 7), "index"),
])
def test_p14_08_a_changed_definition_credits_nothing(
    tmp_path, monkeypatch, plan_services, mutate, label,
):
    """AC-69: §2.3 item 4 - the step's definition is UNCHANGED since approval.
    Each field the contract names is mutated in place after a REAL approval, and
    the live claim must credit nothing in every case.

    This is the real path, so the recorded digest is the one the plan module
    captured at approval - not a fixture's opinion of itself. The plan is not
    marked stale by an in-place edit, which is exactly why a digest is needed.

    Each case asserts the SCOPE GATE fails specifically, so the credit failure is
    attributable. For the `intent` case another check would also have caught it
    (P14-05 requires the intent to match the weakness's referenced operation);
    for `slots`, `target_changing`, `step_id` and `index` the digest is the only
    thing that can, which is what the falsification test relies on."""
    from aegis.conversation import plan as plan_mod
    from aegis.web.driver import persist
    session, _plan = _granted_then_session(plan_services, "p14-08-redef")
    session_ref = f"session:{session.sid}"
    assert app._load_session_validated_step_consent(
        session_ref, [_PLAN_WEAKNESS]) == {"W1": "explicit_step_consent"}

    # Redefine the step in place on the LIVE session and persist it, so the bag
    # the resolver reads really is the redefined one. A redefinition is not a
    # data change, so nothing else about the claim moves.
    with session.cond:
        step = plan_mod.current_plan(session)["steps"][0]
        step["slots"] = dict(step.get("slots") or {})
        mutate(step)
        persist(session)
    # In-place redefinition does NOT mark the plan stale and does NOT clear the
    # approval: the stored consent is byte-identical, and nothing else notices.
    assert step["consent"]["decision"] == "approved"
    assert plan_mod.is_stale(plan_mod.current_plan(session), session) is False
    assert app._plan_envelope_is_current(plan_mod.current_plan(session), session_ref) is True
    # The digest is the only thing that catches it.
    assert step["consent"]["definition_digest"] != plan_mod.step_definition_digest(step)
    assert app._consent_scope_is_established(step, session_ref) is False
    assert app._consented_plan_steps(session_ref) != ()
    assert app._load_session_validated_step_consent(
        session_ref, [_PLAN_WEAKNESS]) == {}


@pytest.mark.parametrize("digest", [
    None, "", "sha256:not-a-real-digest", 0, [], {}, True,
])
def test_p14_08_missing_or_malformed_definition_digest_credits_nothing(
    tmp_path, monkeypatch, digest,
):
    """AC-71: an approval whose scope was never captured is not an approval that
    can be validated. Every absent or malformed shape fails closed rather than
    falling back to comparing definitions directly, which would be a weaker claim
    wearing the same name."""
    sessions_dir = tmp_path / "sessions"
    _patch_sessions(monkeypatch, sessions_dir)
    plan = {
        "plan_id": "plan:p14", "version": 1, "status": "running",
        "envelope": _live_envelope(),
        "steps": [_consented_step(
            step_id="0:op:order.submit", intent="op:order.submit",
            weakness_ref="BL-3")],
    }
    session_ref = _write_session_bag(
        sessions_dir, "p14-08-digest", plan=plan, live=True,
        snapshots=_live_envelope()["snapshot"],
    )
    if digest is None:
        _rewrite_bag(
            sessions_dir / "p14-08-digest.json",
            lambda b: b["data"]["plan"]["steps"][0]["consent"].pop(
                "definition_digest"),
        )
    else:
        _rewrite_bag(
            sessions_dir / "p14-08-digest.json",
            lambda b: b["data"]["plan"]["steps"][0]["consent"].__setitem__(
                "definition_digest", digest),
        )
    assert app._load_session_validated_step_consent(
        session_ref, bl_context()["weaknesses"],
    ) == {}


def test_p14_08_unestablished_conditions_surface_as_authorization_failures(
    tmp_path, monkeypatch,
):
    """AC-74: incomplete validation must not produce
    `effective_execution_authorized=True`; the unestablished condition must be
    visible as a refusal, not silently assumed.

    The record must still report the consent PREREQUISITE as unmet
    (`AUTHORIZATION_VALIDATED_STEP_CONSENT` in `authorization_failures`) while
    the consent-shaped bag looks otherwise complete, and the record must never
    claim execution permission."""
    sessions_dir = tmp_path / "sessions"
    sid = "p14-08-incomplete"
    test, result = _session_owned_pair(sid)
    _patch_sessions(monkeypatch, sessions_dir)
    plan = {
        "plan_id": "plan:p14", "version": 1, "status": "running",
        "envelope": _live_envelope(),
        "steps": [_consented_step(
            step_id="0:op:order.submit", intent="op:order.submit",
            weakness_ref="BL-3")],
    }
    # live=True so only the missing EPOCH is wrong: the pre-restart shape.
    session_ref = _write_session_bag(
        sessions_dir, sid,
        records={test["record_id"]: test, result["record_id"]: result},
        bindings={test["record_id"]: "BL-3"},
        plan=plan, authorization=_app_authorization(), live=False,
    )
    _outcome, store = _run_app_path(tmp_path, monkeypatch, sessions_dir, sid, session_ref)
    rec = decisions_by_id(store)["BL-3"]
    pp = posture(rec)
    assert pp["effective_execution_authorized"] is not True
    assert pp["current_execution_permission"] is False
    assert "AUTHORIZATION_VALIDATED_STEP_CONSENT" in pp["authorization_failures"]


def test_p14_08_new_conditions_leave_frozen_history_byte_identical(
    tmp_path, monkeypatch,
):
    """AC-75: both new conditions are claim-side only. A record whose first
    derivation froze an effective posture keeps it byte-identical when the
    conditions stop being established, and the re-run reconciles with 0 writes."""
    sessions_dir = tmp_path / "sessions"
    sid = "p14-08-history"
    test, result = _session_owned_pair(sid)
    _patch_sessions(monkeypatch, sessions_dir)
    plan = {
        "plan_id": "plan:p14", "version": 1, "status": "running",
        "envelope": _live_envelope(),
        "steps": [_consented_step(
            step_id="0:op:order.submit", intent="op:order.submit",
            weakness_ref="BL-3")],
    }
    session_ref = _write_session_bag(
        sessions_dir, sid,
        records={test["record_id"]: test, result["record_id"]: result},
        bindings={test["record_id"]: "BL-3"},
        plan=plan, authorization=_app_authorization(), live=True,
    )
    _outcome, store = _run_app_path(tmp_path, monkeypatch, sessions_dir, sid, session_ref)
    first = decisions_by_id(store)["BL-3"]
    epoch = first["assessment_epoch"]
    frozen = assessment_record(store, "BL-3", epoch)
    original = dataclass_replace(frozen)
    assert posture(first)["effective_execution_authorized"] is True

    # The session instance goes away: the approval no longer has a live scope.
    from aegis.web.driver import REGISTRY
    REGISTRY.sessions.pop(sid, None)
    assert app._load_session_validated_step_consent(
        session_ref, bl_context()["weaknesses"],
    ) == {}

    _outcome2, store2 = _run_app_path(
        tmp_path, monkeypatch, sessions_dir, sid, session_ref)
    assert _outcome2.record_count == 0
    assert assessment_epochs(store2, "BL-3") == [epoch]
    replayed = assessment_record(store2, "BL-3", epoch)
    assert replayed.observation_id == frozen.observation_id
    assert replayed.semantic_payload == original.semantic_payload
    pp = posture(replayed.semantic_payload)
    assert pp["frozen_at_first_derivation"] is True
    assert pp["current_execution_permission"] is False
    assert pp["validated_step_consent_source"] == "explicit_step_consent"


def test_p14_08_removing_either_gate_fails_its_criteria(tmp_path, monkeypatch):
    """AC-77/AC-84: falsification. Each gate is restored to P14-07 behaviour in
    turn, and the same bags must credit again. This rules out the criteria
    passing for an unrelated reason - a fixture that never had consent, a
    terminal plan status, or a loader that never ran."""
    from aegis.conversation import plan as plan_mod
    sessions_dir = tmp_path / "sessions"
    _patch_sessions(monkeypatch, sessions_dir)
    weaknesses = bl_context()["weaknesses"]

    def bag_with(sid, live=True, corrupt=None):
        plan = {
            "plan_id": "plan:p14", "version": 1, "status": "running",
            "envelope": _live_envelope(),
            "steps": [_consented_step(
                step_id="0:op:order.submit", intent="op:order.submit",
                weakness_ref="BL-3")],
        }
        return _write_session_bag(
            sessions_dir, sid, plan=plan, live=live,
            snapshots=_live_envelope()["snapshot"],
        )

    # --- gate 1: the definition digest. A non-reference slot is mutated, because
    # that is a change the digest is the ONLY check for: the ref still resolves
    # and the intent still matches (P14-05). So if stubbing the gate makes the
    # claim credit again, the digest was doing the work.
    digest_off = bag_with("digest-off")
    _rewrite_bag(
        sessions_dir / "digest-off.json",
        lambda b: b["data"]["plan"]["steps"][0]["slots"].__setitem__(
            "target", "http://attacker.example"),
    )
    assert app._load_session_validated_step_consent(digest_off, weaknesses) == {}
    monkeypatch.setattr(app, "_consent_scope_is_established", lambda *a: True)
    assert app._load_session_validated_step_consent(
        digest_off, weaknesses) == {"BL-3": "explicit_step_consent"}

    # --- gate 2: the restart/epoch condition
    monkeypatch.undo()
    _patch_sessions(monkeypatch, sessions_dir)
    epoch_off = bag_with("epoch-off", live=False)
    assert app._load_session_validated_step_consent(epoch_off, weaknesses) == {}
    monkeypatch.setattr(app, "_consent_scope_is_established", lambda *a: True)
    assert app._load_session_validated_step_consent(
        epoch_off, weaknesses) == {"BL-3": "explicit_step_consent"}

    # --- gate 3 (P14-09): the plan-wide half of §2.3 item 1. A mutation to step 1
    # re-opens step 0's approval, and only the plan-wide digest explains it - the
    # per-step digest for step 0 still matches. Removing the gate restores credit
    # for a plan whose step definitions have changed.
    monkeypatch.undo()
    _patch_sessions(monkeypatch, sessions_dir)
    plan = {
        "plan_id": "plan:p14", "version": 1, "status": "running",
        "envelope": _live_envelope(),
        "steps": [
            _consented_step(step_id="0:op:order.submit",
                            intent="op:order.submit", weakness_ref="BL-3"),
            _consented_step(step_id="1:op:order.submit",
                            intent="op:order.submit", weakness_ref="BL-1"),
        ],
    }
    planwide = _write_session_bag(
        sessions_dir, "planwide", plan=plan, live=True,
        snapshots=_live_envelope()["snapshot"],
    )
    assert app._load_session_validated_step_consent(planwide, weaknesses) == {
        "BL-3": "explicit_step_consent", "BL-1": "explicit_step_consent"}
    _rewrite_bag(
        sessions_dir / "planwide.json",
        lambda b: b["data"]["plan"]["steps"][1]["slots"].__setitem__(
            "target", "http://attacker.example"),
    )
    bag = json.loads((sessions_dir / "planwide.json").read_text(encoding="utf-8"))
    steps = bag["data"]["plan"]["steps"]
    # Step 0's OWN definition is untouched, so only item 1's plan-wide half can
    # be responsible for the refusal below.
    assert steps[0]["consent"]["definition_digest"] == \
        plan_mod.step_definition_digest(steps[0])
    assert app._load_session_validated_step_consent(planwide, weaknesses) == {}
    monkeypatch.setattr(app, "_consent_scope_is_established", lambda *a: True)
    assert app._load_session_validated_step_consent(planwide, weaknesses) == {
        "BL-3": "explicit_step_consent", "BL-1": "explicit_step_consent"}

# ---------------------------------------------------------------------------
# P14-10 - FALSIFICATION OF THE LITERAL ITEM 1 GATE
# ---------------------------------------------------------------------------


"""P14-10 - falsification of the literal §2.3 item 1 gate.

Every gate needs a test that fails when the gate is removed. `decide_step` now
records `plan_version`, so the item-1 check in
`capability_app._consent_scope_is_established` is a removable line - and a
removable line that no test exercises is not a gate, it is a comment.
"""


def test_p14_10_removing_the_literal_version_gate_fails(
    monkeypatch, tmp_path, plan_services,
):
    """AC-88. With the item-1 version comparison stubbed out, the criteria that
    depend on it must fail.

    Which criteria: an approval that names a stale version must be refused, and a
    bag whose approval never captured the version at all must be refused. Both
    are established before the stub, so neither passes vacuously.
    """
    from aegis.fabric import capability_app as app
    from aegis.web.driver import persist
    from tests.test_planning import _W, _approved_session

    s = _approved_session(plan_services)
    session_ref = f"session:{s.sid}"

    # Established first: the approval is in scope and the version matches.
    assert plan_mod.current_plan(s)["steps"][0]["consent"]["plan_version"] == \
        plan_mod.current_plan(s)["version"]
    assert app._load_session_validated_step_consent(session_ref, _W) == {
        "W1": "explicit_step_consent"}

    # A mutation moves the version, so the recorded one is now stale.
    referenced = plan_mod.current_plan(s)
    with s.cond:
        referenced["steps"][0]["slots"]["target"] = "http://attacker.example"
    plan_mod._update_plan(s, referenced)
    persist(s)
    assert plan_mod.current_plan(s)["version"] != \
        plan_mod.current_plan(s)["steps"][0]["consent"]["plan_version"]
    # The retained digests ALSO catch this, so to isolate the literal gate, restamp
    # the digests to match the mutated plan and leave ONLY `plan_version` stale.
    plan = plan_mod.current_plan(s)
    plan["steps"][0]["consent"]["definition_digest"] = \
        plan_mod.step_definition_digest(plan["steps"][0])
    plan["steps"][0]["consent"]["plan_definition_digest"] = \
        plan_mod.plan_definition_digest(plan)
    persist(s)
    assert app._load_session_validated_step_consent(session_ref, _W) == {}

    # Now remove the gate.
    original = app._consent_scope_is_established

    def without_item_1(step, session_ref_):
        consent = step.get("consent")
        if not isinstance(consent, dict):
            return False
        saved = consent.get("plan_version")
        loaded_plan = app._load_session_plan(session_ref_) or {}
        consent["plan_version"] = loaded_plan.get("version")
        try:
            return original(step, session_ref_)
        finally:
            if saved is None:
                consent.pop("plan_version", None)
            else:
                consent["plan_version"] = saved

    monkeypatch.setattr(app, "_consent_scope_is_established", without_item_1)

    # The stale-version bag now credits - which is precisely the failure the gate
    # exists to prevent, so the gate is load-bearing rather than decorative.
    assert app._load_session_validated_step_consent(session_ref, _W) == {
        "W1": "explicit_step_consent"}

    monkeypatch.setattr(app, "_consent_scope_is_established", original)
    assert app._load_session_validated_step_consent(session_ref, _W) == {}
