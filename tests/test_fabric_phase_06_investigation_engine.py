"""Focused tests for the CAP-EXV-STATE investigation engine (Phase 06, P6-01).

Covers the planned P6-01 checklist items: hypothesis discipline (CR3 §2 golden
invariant, TRUTH-3/4, XDOM-011) — hypothesis stays hypothesis until a completed
positive test + resolving evidence; the planning-never-executes consent invariant
(planning_contract_v1 §2/§2.3) — execution authority derives ONLY from the
existing validated step-scoped consent mechanism, never from a plan record, a
plan-level notice, or a caller boolean; dishonest absence (TRUTH-6); immutable
sources with only derived exv-investigation-discipline decision records
persisting (replay idempotent, read-time distinguishable, excluded from
findings/ranking/correlation); and the app path (no provider launched, no target
request — planning classifies, never executes).
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from aegis.fabric.records import (
    MODE_AUTHORITATIVE_FABRIC,
    INVESTIGATION_DISCIPLINE_DERIVATION_RULE_ID,
    RecordStore,
    is_investigation_decision_derived,
    is_fabric_decision_record,
    render_as_security_finding,
    source_finding,
)
from aegis.fabric import correlation
from aegis.fabric import investigation_engine
from aegis.intel import investigation as _inv


# ---------------------------------------------------------------------------
# Intel record builders (shape produced by aegis.intel.investigation factories)
# ---------------------------------------------------------------------------


def hypothesis(
    *,
    sid: str = "s1", seq: int = 1, status: str = "open",
    test_refs: tuple = (), supporting_refs: tuple = (),
    statement: str = "candidate XSS flow",
) -> dict:
    return _inv.hypothesis_record(
        sid, seq, statement=statement, status=status,
        test_refs=list(test_refs), supporting_refs=list(supporting_refs),
    )


def planned_test(sid: str = "s1", seq: int = 2) -> dict:
    return _inv.test_record(
        sid, seq, status="planned", operation="OP-WEB-XSS-REFLECTION",
        engine_or_tool="web_reflection",
    )


def completed_positive_test(
    *, sid: str = "s1", seq: int = 2, result_seq: int = 3,
) -> tuple[dict, dict]:
    """Shape exactly what the runtime complete_test path produces."""
    t = _inv.test_record(
        sid, seq, status="planned", operation="OP-WEB-XSS-REFLECTION",
        engine_or_tool="web_reflection",
    )
    r = _inv.result_record(sid, result_seq, test_ref=t["record_id"], outcome="positive")
    t["status"] = "completed"
    t["result_ref"] = r["record_id"]
    t["transitions"].append(
        {"to": "completed", "ts": datetime.now(timezone.utc).timestamp(),
         "reason": "test completed", "by": "engine-derived"}
    )
    return t, r


def completed_negative_test(
    *, sid: str = "s1", seq: int = 4, result_seq: int = 5,
) -> tuple[dict, dict]:
    """Completed test whose result is tested_not_observed (honest absence)."""
    t = _inv.test_record(
        sid, seq, status="planned", operation="OP-WEB-XSS-REFLECTION",
        engine_or_tool="web_reflection",
    )
    r = _inv.result_record(
        sid, result_seq, test_ref=t["record_id"], outcome="tested_not_observed",
        negative_state="TESTED_NOT_OBSERVED",
    )
    t["status"] = "completed"
    t["result_ref"] = r["record_id"]
    return t, r


def rstore(session_ref: str = "session:s1") -> RecordStore:
    import tempfile
    from pathlib import Path
    return RecordStore(
        session_ref=session_ref,
        store_path=Path(tempfile.mkdtemp()) / "store.json",
    )


def run_engine(
    records: tuple[dict, ...],
    *,
    session_ref: str = "session:s1",
    plan_steps: tuple = (),
    store: RecordStore | None = None,
) -> tuple[investigation_engine.InvestigationEngineOutcome, RecordStore]:
    store = store or rstore(session_ref)
    outcome = investigation_engine.run_investigation_engine(
        investigation_records=records,
        session_ref=session_ref,
        execution_ref="exec:test",
        execution_attempt_id="at:test",
        record_store=store,
        plan_steps=plan_steps,
    )
    return outcome, store


def clear(a):
    return [x for x in a if not is_investigation_decision_derived(x)]


# ---------------------------------------------------------------------------
# A. Hypothesis discipline (CR3 §2, TRUTH-3/4, XDOM-011)
# ---------------------------------------------------------------------------


def test_open_hypothesis_stays_hypothesis():
    h = hypothesis()
    d = investigation_engine.adjudicate_hypothesis((h,), h)
    assert d.classified_authority == "hypothesis"
    assert d.needs_evidence is True
    assert d.promotion_attempt is False
    assert d.refusal_reason is None


def test_hypothesis_never_renders_as_finding():
    h = hypothesis()
    outcome, store = run_engine((h,))
    decisions = [
        r for r in store.records()
        if is_investigation_decision_derived(r)
    ]
    assert len(decisions) == 1
    assert all(not render_as_security_finding(r) for r in decisions)
    assert all(not source_finding(r) for r in decisions)


def test_supported_hypothesis_without_evidence_is_refused():
    h = hypothesis(status="supported")
    decision = investigation_engine.adjudicate_hypothesis((h,), h)
    assert decision.classified_authority == "hypothesis"
    assert decision.promotion_attempt is True
    assert decision.refusal_reason is not None
    outcome, store = run_engine((h,))
    assert outcome.promotions_refused == 1
    assert outcome.kept_hypothesis == 1
    assert outcome.promoted_to_derived == 0
    decision_record = store.records()[0]
    assert decision_record.derivation_rule_id == INVESTIGATION_DISCIPLINE_DERIVATION_RULE_ID


def test_hypothesis_promoted_only_with_completed_positive_test():
    t, r = completed_positive_test()
    h = hypothesis(status="supported", test_refs=(t["record_id"],))
    records = (h, t, r)
    decision = investigation_engine.adjudicate_hypothesis(records, h)
    assert decision.classified_authority == "derived"
    assert decision.needs_evidence is False
    assert decision.refusal_reason is None
    outcome, store = run_engine(records)
    assert outcome.kept_hypothesis == 0
    assert outcome.promoted_to_derived == 1


def test_tested_not_observed_never_promotes():
    t, r = completed_negative_test()
    h = hypothesis(status="supported", test_refs=(t["record_id"],))
    decision = investigation_engine.adjudicate_hypothesis((h, t, r), h)
    assert decision.classified_authority == "hypothesis"
    assert decision.needs_evidence is True
    assert decision.refusal_reason is not None
    assert decision.classified_authority != "derived"  # absence is not a promotion (TRUTH-6)


def test_test_cannot_count_as_completed_without_runtime_result():
    t = planned_test()
    t["status"] = "completed"          # a status claim without a result_ref
    t["result_ref"] = None
    h = hypothesis(status="supported", test_refs=(t["record_id"],))
    decision = investigation_engine.adjudicate_hypothesis((h, t), h)
    assert decision.classified_authority == "hypothesis"
    assert decision.refusal_reason is not None
    assert decision.needs_evidence is True


# ---------------------------------------------------------------------------
# B. Planning never executes (planning_contract_v1 §2 / §2.3)
# ---------------------------------------------------------------------------


def test_planned_test_never_authorized_by_plan_record():
    # A plan approved with autopilot is NOT step consent (planning_contract §2).
    t = planned_test()
    plan = {"status": "approved", "autopilot": True, "steps": [
        {"step_id": "0:scan", "intent": "OP-WEB-XSS-REFLECTION",
         "target_changing": True,
         "state": "pending", "consent": None},
    ]}
    d = investigation_engine.adjudicate_test(
        (t,), t, plan_steps=plan["steps"],
    )
    assert d.execution_authorized is False
    assert d.would_execute_here is False
    assert d.consent_source == "none"
    outcome, store = run_engine((t,), plan_steps=plan["steps"])
    assert outcome.execution_authorized_steps == 0
    assert outcome.plan_notice_only_steps == 1
    assert outcome.execution_would_happen_here == 0
    assert outcome.provider_interacted_with_target is False


def test_explicit_step_consent_authorizes_exactly_that_step():
    t = planned_test()
    t["status"] = "authorized"
    plan = {"status": "running", "autopilot": False, "steps": [
        {"step_id": "0:scan", "intent": "OP-WEB-XSS-REFLECTION",
         "target_changing": True,
         "state": "running",
         "consent": {"decision": "approved", "by": "user", "ts": 1.0}},
        {"step_id": "1:report", "intent": "report", "target_changing": False,
         "state": "pending", "consent": None},
    ]}
    # test's operation matches the consented scan step
    d = investigation_engine.adjudicate_test(
        (t,), t, plan_steps=plan["steps"],
    )
    assert d.execution_authorized is True
    assert d.consent_source == "explicit_step_consent"
    assert d.refusal_reason is None
    # the unrelated pending step stays unauthorized
    d2 = investigation_engine.adjudicate_test(
        (t,), {**t, "status": "planned"},
        plan_steps=plan["steps"],
    )
    assert d2.execution_authorized is False


def test_step_id_bound_matches_test_record_id():
    t = planned_test()
    t["status"] = "started"
    plan = {"status": "running", "steps": [
        {"step_id": t["record_id"], "intent": "OP-WEB-XSS-REFLECTION",
         "target_changing": True, "state": "running",
         "consent": {"decision": "approved", "by": "user", "ts": 1.0}},
    ]}
    d = investigation_engine.adjudicate_test(
        (t,), t, plan_steps=plan["steps"],
    )
    assert d.execution_authorized is True


def test_autopilot_never_covers_target_changing_step():
    t = planned_test()
    t["status"] = "authorized"
    plan = {"status": "running", "autopilot": True, "steps": [
        {"step_id": "0:scan", "intent": "OP-WEB-XSS-REFLECTION",
         "target_changing": True,
         "state": "running",
         "consent": {"decision": "approved", "by": "autopilot", "ts": 1.0}},
    ]}
    d = investigation_engine.adjudicate_test(
        (t,), t, plan_steps=plan["steps"],
    )
    assert d.execution_authorized is False
    assert d.refusal_reason is not None


def test_autopilot_covers_non_target_changing_step():
    t = planned_test()
    t["status"] = "started"
    plan = {"status": "running", "autopilot": True, "steps": [
        {"step_id": "0:status", "intent": "status", "target_changing": False,
         "state": "running",
         "consent": {"decision": "approved", "by": "autopilot", "ts": 1.0}},
    ]}
    # operation mismatches the /status step; force the relation by step_id
    plan["steps"][0]["step_id"] = t["record_id"]
    d = investigation_engine.adjudicate_test(
        (t,), t, plan_steps=plan["steps"],
    )
    assert d.execution_authorized is True
    assert d.consent_source == "autopilot_non_target_changing"


def test_authorized_claim_without_consent_refused():
    # A test that claims 'authorized'/'started' with NO validated step consent
    # is refused at the authority boundary — a planning record establishes nothing.
    t = planned_test()
    t["status"] = "authorized"
    d = investigation_engine.adjudicate_test((t,), t, plan_steps=())
    assert d.execution_authorized is False
    assert d.refusal_reason is not None
    outcome, store = run_engine((t,))
    assert outcome.promotions_refused == 1
    decision = [r for r in store.records() if is_investigation_decision_derived(r)][0]
    assert decision.semantic_payload["execution_authorized"] is False


def test_no_caller_boolean_can_authorize():
    # The engine API exposes NO boolean seat for authorization: execution
    # authority exists only via plan step consent, so a plain 'authorized' test
    # with no plan is refused.
    import inspect
    params = inspect.signature(investigation_engine.run_investigation_engine).parameters
    for name in ("authorize", "authorized", "consent", "execution_authorized"):
        assert name not in params
    t = planned_test()
    t["status"] = "started"
    d = investigation_engine.adjudicate_test((t,), t, plan_steps=())
    assert d.execution_authorized is False


def test_planning_never_executes_no_target_request():
    t = planned_test()
    outcome, store = run_engine((t,))
    assert outcome.provider_started is True      # classifier "ran"
    assert outcome.provider_interacted_with_target is False
    assert outcome.execution_would_happen_here == 0
    assert outcome.terminal_state == "COMPLETED"
    # no probe records were written — only discipline decisions
    assert all(is_investigation_decision_derived(r) for r in store.records())


# ---------------------------------------------------------------------------
# C. Immutable sources + durable, distinguishable, replayable decisions
# ---------------------------------------------------------------------------


def test_replay_is_idempotent_and_never_mutates_sources():
    t, r = completed_positive_test()
    h = hypothesis(status="supported", test_refs=(t["record_id"],))
    records = (h, t, r)
    store = rstore()
    outcome1, _ = run_engine(records, store=store)
    assert outcome1.record_count == 2  # hypothesis + test decisions written
    snapshot = list(store.records())
    outcome2, _ = run_engine(records, store=store)
    assert outcome2.record_count == 0  # replay is a store no-op
    assert list(store.records()) == snapshot
    assert clear(snapshot) == []  # no source was created by the engine


def test_decisions_distinguishable_and_excluded():
    t, r = completed_positive_test()
    h = hypothesis(status="open")
    records = (h, t, r)
    outcome, store = run_engine(records)
    decisions = [rec for rec in store.records() if is_investigation_decision_derived(rec)]
    assert len(decisions) == 2
    assert all(is_fabric_decision_record(rec) for rec in decisions)
    assert all(not render_as_security_finding(rec) for rec in decisions)
    assert all(rec.derivation_rule_id == INVESTIGATION_DISCIPLINE_DERIVATION_RULE_ID for rec in decisions)
    assert all(rec.input_refs for rec in decisions)
    excluded = correlation._correlation_eligible(decisions[0], session_ref="session:s1")
    assert excluded[0] is False
    assert excluded[1] == "investigation_decision"


def test_empty_session_is_clean_none():
    outcome, store = run_engine(())
    assert outcome.terminal_state == "COMPLETED"
    assert outcome.completion_extent == "NONE"
    assert outcome.provider_started is False
    assert outcome.record_count == 0
    assert store.record_count() == 0


# ---------------------------------------------------------------------------
# D. App path (conduit) — planning launches no provider, makes no target request
# ---------------------------------------------------------------------------


def test_registration_present():
    import aegis.fabric.capability_app as app
    op = investigation_engine.OPERATION_ID
    assert op in app.ENGINE_KEYS
    assert app.ENGINE_KEYS[op] == "investigation_engine"
    assert op in app._CAPABILITY_BY_OP
    assert app._CAPABILITY_BY_OP[op] == "CAP-EXV-STATE"
    assert op in app._PROVIDER_BY_OP
    assert app._PROVIDER_BY_OP[op] == "PROV-EXV-INVESTIGATION"


def test_run_capability_investigation_through_app_path(tmp_path, monkeypatch):
    import aegis.fabric.capability_app as app

    t, r = completed_positive_test(sid="s1")
    h = hypothesis(status="supported", test_refs=(t["record_id"],))
    records = (h, t, r)

    def fake_store_path(session_ref: str):
        return tmp_path / "fabric" / f"{session_ref.replace(':', '_')}.json"

    monkeypatch.setattr(app, "_session_store_path", fake_store_path)
    monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
        "session:s1", "exec:inetest", "at:inetest", 1,))
    monkeypatch.setattr(app, "_load_session_investigation", lambda sref: tuple(records))
    monkeypatch.setattr(app, "_load_session_plan", lambda sref: None)

    # Pre-seed the fabric store with a probe source observation to prove sources
    # stay immutable and only discipline decisions are added.
    store = RecordStore(session_ref="session:s1",
                        store_path=app._session_store_path("session:s1"))
    source = _probe_record("session:s1", "exec:inetest")
    store.put(source)

    result = app.run_capability(investigation_engine.OPERATION_ID, "target-1")
    assert result.terminal_state == "COMPLETED"
    assert result.operation_id == "OP-EXV-INVESTIGATE"
    assert result.provider_id == "PROV-EXV-INVESTIGATION"
    assert result.engine_key == "investigation_engine"
    assert result.provider_interacted_with_target is False
    assert result.record_count == 2  # only newly-written discipline decisions

    reloaded = RecordStore(session_ref="session:s1",
                           store_path=app._session_store_path("session:s1"))
    recs = reloaded.records()
    sources = clear(recs)
    decisions = [r for r in recs if is_investigation_decision_derived(r)]
    assert len(sources) == 1
    assert sources[0].observation_id == source.observation_id  # immutable
    assert len(decisions) == 2
    assert all(d.operation_id == "OP-EXV-INVESTIGATE" for d in decisions)
    assert all(d.semantic_payload["execution_authorized"] is False for d in decisions)


def test_run_capability_no_provider_launch_even_when_step_consented(tmp_path, monkeypatch):
    import aegis.fabric.capability_app as app

    # A test with VALIDATED step consent adjudicates as execution-authorized for
    # the ledger, but the engine still must not launch a provider or touch the
    # target: classification is not execution.
    t = _inv.test_record(
        "s1", 9, status="authorized", operation="OP-WEB-XSS-REFLECTION",
        engine_or_tool="browser",
    )
    plan = {"status": "running", "autopilot": False, "steps": [
        {"step_id": t["record_id"], "intent": "OP-WEB-XSS-REFLECTION",
         "target_changing": True, "state": "running",
         "consent": {"decision": "approved", "by": "user", "ts": 1.0}},
    ]}

    def fake_store_path(session_ref: str):
        return tmp_path / "fabric2" / f"{session_ref.replace(':', '_')}.json"

    monkeypatch.setattr(app, "_session_store_path", fake_store_path)
    monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
        "session:s1", "exec:inetest2", "at:inetest2", 1,))
    monkeypatch.setattr(app, "_load_session_investigation", lambda sref: (t,))
    monkeypatch.setattr(app, "_load_session_plan", lambda sref: plan)

    result = app.run_capability(investigation_engine.OPERATION_ID, "target-1")
    assert result.terminal_state == "COMPLETED"
    assert result.record_count == 1
    assert result.provider_interacted_with_target is False

    store = RecordStore(session_ref="session:s1",
                        store_path=app._session_store_path("session:s1"))
    decision = [r for r in store.records()
                if is_investigation_decision_derived(r)][0]
    assert decision.semantic_payload["execution_authorized"] is True
    assert decision.semantic_payload["consent_source"] == "explicit_step_consent"
    assert decision.semantic_payload["would_execute_here"] is False
    assert all(not render_as_security_finding(r) for r in store.records())


def _probe_record(session_ref: str, execution_ref: str):
    from aegis.fabric.records import (
        KIND_POSITIVE,
        ObservationRecord,
        derive_observation_id,
    )
    return ObservationRecord(
        observation_id=derive_observation_id(
            session_ref=session_ref, execution_ref=execution_ref,
            execution_attempt_id="at:probe",
            record_class="TARGET_OBSERVATION", record_kind=KIND_POSITIVE,
            producer_id="PROV-TEST", producer_version="1.0.0",
            local_record_key="rec:observed:positive:probe",
        ),
        record_class="TARGET_OBSERVATION",
        record_kind=KIND_POSITIVE,
        observed_at_utc=datetime(2026, 1, 1, tzinfo=timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id="CAP-TEST",
        operation_id="OP-TEST-PROBE",
        execution_ref=execution_ref,
        execution_attempt_id="at:probe",
        session_ref=session_ref,
        provider_id="PROV-TEST",
        adapter_id="ADP-TEST",
        provider_version="1.0.0",
        adapter_version="1.0.0",
        normalizer_schema_version="1.0.0",
        target_refs=("target-1",),
        evidence_refs=("ev-1",),
        truth_authority_ceiling="observed",
        semantic_payload={},
    )