"""Focused tests for the CAP-TRUTH-STATE truth-ledger slice (Phase 05 slice 3).

Covers the dependency-ready checklist items: TRUTH-6 tested absence vs untested,
bounded-negative decision persistence (REQ-CAP-044 / §6), TRUTH-9 out-of-scope
reach, TRUTH-3/4 + XDOM-011 relevance-hypothesis namespace, TRUTH-7 compliance
as view, and the TRUTH-5/11 controlled-confirmation evidence contract (with a
WAVE-3 executor dependency recorded as pending — no execution here).
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from aegis.fabric.records import (
    KIND_NEGATIVE,
    KIND_POSITIVE,
    KIND_UNTESTED,
    MODE_AUTHORITATIVE_FABRIC,
    ObservationRecord,
    RecordStore,
    derive_observation_id,
    is_negative_decision_derived,
    is_relevance_hypothesis,
    render_as_security_finding,
    source_finding,
)
from aegis.fabric.types import record_kind_class
from aegis.fabric import truth_ledger

CAP = "CAP-WEB-XSS"
OP = "OP-CONFIRM-NONE"
PROV = "PROV-TEST"
ADP = "ADP-TEST"


def make_record(
    *,
    ceiling: str = "observed",
    kind: str = KIND_POSITIVE,
    key: str = "",
    session_ref: str = "s1",
    operation_id: str = OP,
    evidence_refs: tuple = ("ev-1",),
    payload: dict | None = None,
    negative_meaning: str | None = None,
    execution_ref: str = "e1",
) -> ObservationRecord:
    return ObservationRecord(
        observation_id=derive_observation_id(
            session_ref=session_ref, execution_ref=execution_ref,
            execution_attempt_id="a1",
            record_class=record_kind_class(kind), record_kind=kind,
            producer_id=PROV, producer_version="1.0.0",
            local_record_key=f"rec:{ceiling}:{kind}:{key}",
        ),
        record_class=record_kind_class(kind),
        record_kind=kind,
        observed_at_utc=datetime(2026, 1, 1, tzinfo=timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=CAP,
        operation_id=operation_id,
        execution_ref=execution_ref,
        execution_attempt_id="a1",
        session_ref=session_ref,
        provider_id=PROV,
        adapter_id=ADP,
        provider_version="1.0.0",
        adapter_version="1.0.0",
        normalizer_schema_version="1.0.0",
        target_refs=("target-1",),
        evidence_refs=evidence_refs,
        truth_authority_ceiling=ceiling,
        negative_meaning=negative_meaning,
        limitations=("condition:http-get-only",),
        semantic_payload=(payload or {}),
    )


def bounded_negative(
    *, key: str = "safe", session_ref: str = "s1", execution_ref: str = "e1",
) -> ObservationRecord:
    return make_record(
        ceiling="observed", kind=KIND_NEGATIVE, key=key,
        session_ref=session_ref, execution_ref=execution_ref,
        negative_meaning="EXPLOITABILITY_NOT_DEMONSTRATED_UNDER_TESTED_CONDITIONS",
        payload={"negative_meaning": "EXPLOITABILITY_NOT_DEMONSTRATED_UNDER_TESTED_CONDITIONS"},
    )


def rstore(session_ref: str = "s1") -> RecordStore:
    import tempfile
    from pathlib import Path
    return RecordStore(
        session_ref=session_ref,
        store_path=Path(tempfile.mkdtemp()) / "store.json",
    )


# ---------------------------------------------------------------------------
# 1. TRUTH-6 absence: tested_not_observed vs untested, never safety
# ---------------------------------------------------------------------------

def test_absence_bounded_negative_is_tested_not_observed():
    rec = bounded_negative()
    d = truth_ledger.classify_absence(rec)
    assert d.state == truth_ledger.ABSENCE_TESTED_NOT_OBSERVED
    assert d.tested_condition == "EXPLOITABILITY_NOT_DEMONSTRATED_UNDER_TESTED_CONDITIONS"
    assert d.never_safety is True


def test_absence_invalid_or_unbounded_negative_is_untested():
    rec = make_record(kind=KIND_NEGATIVE, key="unb", negative_meaning="SAFE", payload={})
    d = truth_ledger.classify_absence(rec)
    assert d.state == truth_ledger.ABSENCE_UNTESTED
    assert d.tested_condition is None


def test_absence_kind_untested_is_untested_not_safety():
    rec = make_record(kind=KIND_UNTESTED, key="u")
    d = truth_ledger.classify_absence(rec)
    assert d.state == truth_ledger.ABSENCE_UNTESTED


def test_absence_never_reports_safety():
    for rec in (bounded_negative(), make_record(kind=KIND_UNTESTED, key="x")):
        d = truth_ledger.classify_absence(rec)
        assert d.never_safety is True
        assert "safe" not in d.state


# ---------------------------------------------------------------------------
# 2. Bounded-negative decision persistence (REQ-CAP-044 / §6)
# ---------------------------------------------------------------------------

def test_bounded_negative_record_persists_source_evidence_and_limits():
    source = bounded_negative()
    rec = truth_ledger.build_bounded_negative_record(
        session_ref="s1", execution_ref="e1", execution_attempt_id="a1",
        capability_id=CAP, operation_id=OP, provider_id=PROV, adapter_id=ADP,
        provider_version="1.0.0", adapter_version="1.0.0",
        normalizer_schema_version="1.0.0",
        subject_record_id=source.observation_id,
        target_refs=("target-1",), evidence_refs=("ev-1",),
        tested_condition="EXPLOITABILITY_NOT_DEMONSTRATED_UNDER_TESTED_CONDITIONS",
        limits=("condition:http-get-only",),
    )
    assert rec.derivation_rule_id == "EXV-NEGATIVE-MEANING-1.0"
    assert rec.negative_meaning == "EXPLOITABILITY_NOT_DEMONSTRATED_UNDER_TESTED_CONDITIONS"
    assert rec.evidence_refs == ("ev-1",)          # source evidence carried
    assert rec.input_refs == (source.observation_id,)
    assert rec.semantic_payload["limits"] == ("condition:http-get-only",)  # tested-condition limits
    assert rec.semantic_payload["never_safety"] is True

    store = rstore()
    store.put(source)
    assert store.put(rec) == "WRITTEN"
    assert store.put(rec) == "IDEMPOTENT_NOOP"    # replay never grows the store
    assert store.record_count() == 2
    assert is_negative_decision_derived(rec)
    assert not render_as_security_finding(rec)
    assert not source_finding(rec)


def test_negative_decision_excluded_from_correlation():
    from aegis.fabric.correlation import correlate_findings

    source = make_record(
        kind=KIND_NEGATIVE, key="src",
        payload={"host": "target-1", "parameter": "q",
                 "negative_meaning": "EXPLOITABILITY_NOT_DEMONSTRATED_UNDER_TESTED_CONDITIONS"},
        negative_meaning="EXPLOITABILITY_NOT_DEMONSTRATED_UNDER_TESTED_CONDITIONS",
    )
    decision = truth_ledger.build_bounded_negative_record(
        session_ref="s1", execution_ref="e1", execution_attempt_id="a1",
        capability_id=CAP, operation_id=OP, provider_id=PROV, adapter_id=ADP,
        provider_version="1.0.0", adapter_version="1.0.0",
        normalizer_schema_version="1.0.0",
        subject_record_id=source.observation_id,
        target_refs=("target-1",), evidence_refs=("ev-1",),
        tested_condition="EXPLOITABILITY_NOT_DEMONSTRATED_UNDER_TESTED_CONDITIONS",
    )
    outcome = correlate_findings(
        findings=(source, decision),
        session_ref="s1", execution_ref="e1", execution_attempt_id="a1",
        record_store=None,
    )
    assert outcome.excluded.get("negative_decision") == 1
    assert source.observation_id in outcome.standalone_refs


# ---------------------------------------------------------------------------
# 3. TRUTH-9 out-of-scope reach
# ---------------------------------------------------------------------------

def test_out_of_scope_reference_keeps_authority_but_never_executes():
    rec = make_record(ceiling="observed", key="oos", payload={"out_of_scope_reference": True})
    d = truth_ledger.classify_scope_reach(rec)
    assert d.label == truth_ledger.SCOPE_LABEL_OUT_OF_SCOPE_REFERENCE
    assert d.observation_authority == "observed"      # preserved, never upgraded
    assert d.dependency_security_state == "NOT_TESTED"  # TRUTH-9
    assert d.execution_authorized is False             # never grants execution


def test_out_of_scope_reference_never_upgrades_observation_authority():
    rec = make_record(ceiling="hypothesis", key="h-os", payload={"out_of_scope_reference": True})
    d = truth_ledger.classify_scope_reach(rec)
    assert d.observation_authority == "hypothesis"


def test_in_scope_record_stays_in_scope_and_authorized():
    rec = make_record(ceiling="observed", key="ins")
    d = truth_ledger.classify_scope_reach(rec, authorized_roots=("target-1",))
    assert d.label == truth_ledger.SCOPE_LABEL_IN_SCOPE
    assert d.execution_authorized is True


def test_target_outside_authorized_roots_is_out_of_scope_and_denied():
    rec = make_record(ceiling="observed", key="ext")
    d = truth_ledger.classify_scope_reach(rec, authorized_roots=("example.com",))
    assert d.label == truth_ledger.SCOPE_LABEL_OUT_OF_SCOPE_REFERENCE
    assert d.execution_authorized is False


# ---------------------------------------------------------------------------
# 4. XDOM-011 relevance-hypothesis namespace
# ---------------------------------------------------------------------------

def test_relevance_hypothesis_namespace_never_a_finding():
    rec = make_record(payload={"hypothesis_namespace": "CTI"})
    hyp = truth_ledger.classify_relevance_hypothesis(rec)
    assert hyp is not None
    assert hyp.namespace == "CTI"
    assert hyp.authority == "hypothesis"
    assert hyp.auto_promoted is False

    assert is_relevance_hypothesis(rec) is True
    assert not render_as_security_finding(rec)
    assert not source_finding(rec)          # never auto-promoted to findings/rank input


def test_relevance_hypothesis_unknown_namespace_ignored():
    rec = make_record(payload={"hypothesis_namespace": "SOCIAL"})
    assert truth_ledger.classify_relevance_hypothesis(rec) is None
    assert is_relevance_hypothesis(rec) is False


def test_relevance_hypothesis_excluded_from_correlation():
    from aegis.fabric.correlation import correlate_findings

    source = make_record(
        key="src",
        payload={"host": "target-1", "parameter": "q", "hypothesis_namespace": "AI"},
    )
    confirmed = make_record(
        key="obs", payload={"host": "target-1", "parameter": "q"},
    )
    outcome = correlate_findings(
        findings=(confirmed, source),
        session_ref="s1", execution_ref="e1", execution_attempt_id="a1",
        record_store=None,
    )
    assert outcome.excluded.get("relevance_hypothesis") == 1
    assert confirmed.observation_id in outcome.standalone_refs


# ---------------------------------------------------------------------------
# 5. TRUTH-7 compliance as view
# ---------------------------------------------------------------------------

def test_compliance_view_weakest_authority_never_promoted():
    authorities = {"a": "observed", "b": "derived"}
    result = truth_ledger.compliance_view(
        {"CC-1": ["a", "b"]}, authorities,
    )
    assert result.rows[0].status == truth_ledger.COMPLIANCE_STATUS_DERIVED
    assert result.rows[0].manufactured is False
    assert not result.gaps


def test_compliance_view_observed_only():
    result = truth_ledger.compliance_view({"CC-1": ["a"]}, {"a": "observed"})
    assert result.rows[0].status == truth_ledger.COMPLIANCE_STATUS_OBSERVED


def test_compliance_view_gap_is_explicit_never_fabricated():
    result = truth_ledger.compliance_view({"CC-9": ["missing"]}, {})
    assert result.rows[0].status == truth_ledger.COMPLIANCE_STATUS_EVIDENCE_GAP
    assert result.rows[0].manufactured is False
    assert result.gaps == ("CC-9",)


def test_compliance_view_hypothesis_backed_stays_hypothesis():
    result = truth_ledger.compliance_view({"CC-1": ["hyp"]}, {"hyp": "hypothesis"})
    assert result.rows[0].status == truth_ledger.COMPLIANCE_STATUS_HYPOTHESIS


# ---------------------------------------------------------------------------
# 6. Controlled-confirmation evidence contract (TRUTH-5/11, WAVE-3 pending)
# ---------------------------------------------------------------------------

def test_confirm_evidence_successful_attempt_is_observed():
    rec = make_record(
        key="conf", operation_id="OP-WEB-CONFIRM-RENDER",
        payload={"record_type": "CONFIRM_RESULT"},
        evidence_refs=("ev-1",),
    )
    d = truth_ledger.classify_confirm_evidence(rec)
    assert d is not None
    assert d.classified_authority == "observed"    # TRUTH-5
    assert d.gate == "A3"
    assert d.executed_here is False
    assert d.integration_status == truth_ledger.LIVE_INTEGRATION_STATUS_PENDING


def test_confirm_evidence_human_review_never_auto_observes():
    rec = make_record(
        key="conf-h", operation_id="OP-WEB-CONFIRM-RENDER",
        payload={"record_type": "CONFIRM_RESULT", "provider_kind": "HUMAN_REVIEW"},
    )
    d = truth_ledger.classify_confirm_evidence(rec)
    assert d.classified_authority == "derived"     # TRUTH-11


def test_confirm_evidence_requires_result_marker_and_registry_op():
    non_result = make_record(key="r", operation_id="OP-WEB-CONFIRM-RENDER", payload={})
    assert truth_ledger.classify_confirm_evidence(non_result) is None
    unknown_op = make_record(
        key="u", operation_id="OP-XSS-PROBE",
        payload={"record_type": "CONFIRM_RESULT"},
    )
    assert truth_ledger.classify_confirm_evidence(unknown_op) is None


def test_confirm_evidence_links_candidate_via_input_refs():
    source = make_record(key="cand")
    rec = make_record(
        key="conf", operation_id="OP-WEB-CONFIRM-RENDER",
        payload={"record_type": "CONFIRM_RESULT"}, evidence_refs=("ev-1",),
    )
    rec = ObservationRecord(
        **{**dict(rec.__dict__), "input_refs": (source.observation_id,)}
    )
    d = truth_ledger.classify_confirm_evidence(rec)
    assert d.candidate_input_ref == source.observation_id


def test_confirm_evidence_live_executor_bound_flag():
    rec = make_record(
        key="conf", operation_id="OP-WEB-CONFIRM-INJECTION",
        payload={"record_type": "CONFIRM_RESULT"},
    )
    d = truth_ledger.classify_confirm_evidence(
        rec, live_executor_bound=True,
    )
    assert d.integration_status == truth_ledger.LIVE_INTEGRATION_STATUS_ACTIVE
    assert d.executed_here is False


# ---------------------------------------------------------------------------
# 7. Ledger runner (persists decisions only; sources immutable)
# ---------------------------------------------------------------------------

def test_run_truth_ledger_persists_only_negative_decisions(tmp_path):
    store = RecordStore(session_ref="s1", store_path=tmp_path / "ledger.json")
    bounded = bounded_negative()
    untested = make_record(kind=KIND_UNTESTED, key="u")
    cti = make_record(payload={"hypothesis_namespace": "CTI"}, key="cti")
    oos = make_record(payload={"out_of_scope_reference": True}, key="oos")
    confirm = make_record(
        key="ok", operation_id="OP-WEB-CONFIRM-RENDER",
        payload={"record_type": "CONFIRM_RESULT"},
    )
    for rec in (bounded, untested, cti, oos, confirm):
        store.put(rec)

    outcome = truth_ledger.run_truth_ledger(
        (bounded, untested, cti, oos, confirm),
        session_ref="s1", execution_ref="e1", execution_attempt_id="a1",
        record_store=store,
        authorized_roots=("target-1",),
    )
    assert outcome.terminal_state == "COMPLETED"
    assert outcome.tested_not_observed_count == 1
    assert outcome.untested_count == 4
    assert outcome.out_of_scope_count == 1
    assert outcome.execution_denied_count == 0   # never granted by construction
    assert outcome.hypothesis_count == 1
    assert outcome.confirm_classified == 1
    assert outcome.confirm_integration_status == truth_ledger.LIVE_INTEGRATION_STATUS_PENDING
    assert outcome.negative_decision_count == 1
    assert outcome.record_count == 1

    # Sources untouched; only the bounded-negative decision record is new.
    assert store.record_count() == 6
    decisions = [
        r for r in store.records()
        if r.derivation_rule_id == "EXV-NEGATIVE-MEANING-1.0"
    ]
    assert len(decisions) == 1
    assert decisions[0].input_refs == (bounded.observation_id,)
    assert decisions[0].evidence_refs == bounded.evidence_refs
    # Original source ceilings unchanged.
    by_id = {r.observation_id: r for r in store.records()}
    assert by_id[bounded.observation_id].truth_authority_ceiling == "observed"

    # Idempotent replay never grows the store.
    outcome2 = truth_ledger.run_truth_ledger(
        (bounded, untested, cti, oos, confirm),
        session_ref="s1", execution_ref="e1", execution_attempt_id="a1",
        record_store=store,
        authorized_roots=("target-1",),
    )
    assert outcome2.record_count == 0
    assert store.record_count() == 6


# ---------------------------------------------------------------------------
# 8. Application-path wiring (conduit registration + run)
# ---------------------------------------------------------------------------

def test_truth_ledger_registered_in_engine_keys():
    import aegis.fabric.capability_app as app
    assert truth_ledger.OPERATION_ID in app.ENGINE_KEYS
    assert truth_ledger.OPERATION_ID in app._CAPABILITY_BY_OP
    assert truth_ledger.OPERATION_ID in app._PROVIDER_BY_OP
    assert app.ENGINE_KEYS[truth_ledger.OPERATION_ID] == "truth_ledger"


def test_run_capability_truth_ledger_through_app_path(tmp_path, monkeypatch):
    import aegis.fabric.capability_app as app

    def fake_store_path(session_ref: str):
        return tmp_path / "fabric" / f"{session_ref.replace(':', '_')}.json"

    monkeypatch.setattr(app, "_session_store_path", fake_store_path)
    monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
        "session:tl-test", "exec:tl-test", "at:tl-test", 1,))

    store_path = app._session_store_path("session:tl-test")
    store = RecordStore(session_ref="session:tl-test", store_path=store_path)
    source = bounded_negative(
        key="neg", session_ref="session:tl-test", execution_ref="exec:tl-test",
    )
    store.put(source)
    store.put(make_record(
        kind=KIND_UNTESTED, key="u", session_ref="session:tl-test",
    ))

    result = app.run_capability(truth_ledger.OPERATION_ID, "target-1")
    assert result.terminal_state == "COMPLETED"
    assert result.operation_id == "OP-TRUTH-LEDGER"
    assert result.provider_id == "PROV-EXV-TRUTHLEDGER"
    assert result.record_count == 1  # only the bounded-negative decision record

    reloaded = RecordStore(session_ref="session:tl-test", store_path=store_path)
    recs = reloaded.records()
    sources = [r for r in recs if r.derivation_rule_id != "EXV-NEGATIVE-MEANING-1.0"]
    decision = [r for r in recs if r.derivation_rule_id == "EXV-NEGATIVE-MEANING-1.0"]
    assert len(sources) == 2
    assert len(decision) == 1
    assert decision[0].input_refs == (source.observation_id,)
    assert decision[0].evidence_refs == source.evidence_refs
    assert all(
        s.truth_authority_ceiling == "observed" for s in sources
    )  # sources immutable
    assert is_negative_decision_derived(decision[0])
    assert not source_finding(decision[0])