"""Focused tests for the CAP-EXV-PROOF execution-proof ledger engine (Phase 07).

Covers the Phase-07 slice checklist: executed-truth adjudication (proof_contract_v1
§5, §7-§8); a plan record or an approved consent can NEVER become proof of
execution (``plan_or_consent_cannot_become_proof``); provenance closure REUSED
from the OR-2B1 intel ledger bound to the ORIGINATING session (proof -> test ->
result -> evidence, honest ``tested_not_observed`` discharge, effective
visibility / client view kept); immutable sources with only durable derived
EXV-PROOF-LEDGER-1.0 records persisting (replay idempotent, read-time
distinguishable, excluded from findings/ranking/correlation); and the app path
(no provider launched, no target request — classification never executes).
"""

from __future__ import annotations

import tempfile
import types
from datetime import datetime, timezone
from pathlib import Path

import pytest

from aegis.fabric.records import (
    MODE_AUTHORITATIVE_FABRIC,
    PROOF_ADJUDICATION_DERIVATION_RULE_ID,
    KIND_POSITIVE,
    ObservationRecord,
    RecordStore,
    derive_observation_id,
    is_fabric_decision_record,
    is_proof_adjudication_derived,
    render_as_security_finding,
    source_finding,
)
from aegis.fabric import correlation
from aegis.fabric import proof_engine
from aegis.intel import investigation as _inv
from aegis.intel import proof as _pf
from aegis.intel import proof_examples as examples


# ---------------------------------------------------------------------------
# Fixtures: a REAL executed-proof session built via intel factories (hermetic —
# seed_investigation creates evidence -> question -> hypothesis -> completed test
# -> result; executed captures are added through the intel capture adapters).
# ---------------------------------------------------------------------------


def executed_session(
    *, sid: str = "s1", outcome: str = "positive",
) -> tuple[types.SimpleNamespace, str, str, str]:
    """Build the OR-2A spine + one executed HTTP exchange proof (GROUNDED)."""
    sess, tid, rid, evid = examples.seed_investigation(sid, outcome=outcome)
    rec = _pf.http_exchange_record(
        sid, 0, method="GET", url="http://127.0.0.1/rst", status=200,
        executed=True, execution_class="executed", source="engine-derived",
        client_visibility="CLIENT_SAFE",
        test_ref=tid, result_ref=rid, evidence_refs=evid,
        engine_or_tool="proof fixture",
    )
    pid = _pf.add(sess, rec)
    return sess, tid, rid, pid


def append_template_record(sess, *, sid: str = "s1", source: str = "deterministic") -> str:
    """Add a NON-executed template proof (never execution truth)."""
    rec = _pf.http_exchange_record(
        sid, 20, method="GET", url="http://127.0.0.1/template", status=200,
        executed=False, execution_class="template", source=source,
        client_visibility="CLIENT_SAFE",
        engine_or_tool="fixture",
    )
    return _pf.add(sess, rec)


def rstore(session_ref: str = "session:s1") -> RecordStore:
    return RecordStore(
        session_ref=session_ref,
        store_path=Path(tempfile.mkdtemp()) / "store.json",
    )


def run_engine(
    session,
    *,
    session_ref: str = "session:s1",
    plan_steps: tuple = (),
    store: RecordStore | None = None,
) -> tuple[proof_engine.ProofEngineOutcome, RecordStore]:
    store = store or rstore(session_ref)
    outcome = proof_engine.run_proof_engine(
        session=session,
        session_ref=session_ref,
        execution_ref="exec:proof",
        execution_attempt_id="at:proof",
        record_store=store,
        approved_plan_steps=plan_steps,
    )
    return outcome, store


def clear(a):
    return [x for x in a if not is_proof_adjudication_derived(x)]


# ---------------------------------------------------------------------------
# A. Executed truth comes ONLY from actually-executed intel captures
# ---------------------------------------------------------------------------


def test_executed_capture_adjudicates_executed_truth():
    sess, tid, rid, pid = executed_session()
    decision = proof_engine.adjudicate_proof_record(sess, _pf.resolve(sess, pid))
    assert decision.executed is True
    assert decision.execution_class == "executed"
    assert decision.executed_truth is True
    assert decision.provenance_closure == proof_engine.CLOSURE_GROUNDED
    assert decision.client_viewable is True
    assert decision.proof_does_not_imply_exploit_success is True


def test_template_record_is_never_executed_truth():
    sess, _, _, pid = executed_session()
    tpid = append_template_record(sess)
    decision = proof_engine.adjudicate_proof_record(sess, _pf.resolve(sess, tpid))
    assert decision.executed_truth is False
    assert decision.provenance_closure == proof_engine.CLOSURE_NOT_APPLICABLE
    assert decision.client_viewable is False
    executed = proof_engine.adjudicate_proof_record(sess, _pf.resolve(sess, pid))
    assert executed.executed_truth is True


def test_ai_proposed_record_cannot_claim_execution():
    # The intel capture gate rejects an ai-proposed record that claims executed.
    sess = examples.stub("s1")
    rec = _pf.http_exchange_record(
        "s1", 21, method="GET", url="http://127.0.0.1/x", status=200,
        executed=True, execution_class="executed", source="ai-proposed",
        client_visibility="CLIENT_SAFE",
    )
    with pytest.raises(ValueError):
        _pf.add(sess, rec)
    # A non-executed ai-proposed record is allowed but is never truth.
    sess, _, _, _ = executed_session()
    aaid = append_template_record(sess, source="ai-proposed")
    decision = proof_engine.adjudicate_proof_record(sess, _pf.resolve(sess, aaid))
    assert decision.executed_truth is False
    assert decision.provenance_closure == proof_engine.CLOSURE_NOT_APPLICABLE
    assert decision.note.startswith("non-executed capture")


def test_caller_fields_cannot_force_executed_truth():
    # executed=False is impossible with execution_class='executed' (gate); the
    # gate also rejects executed=True with a non-executed execution_class.
    sess = examples.stub("s1")
    rec = _pf.http_exchange_record(
        "s1", 22, method="GET", url="http://127.0.0.1/y", status=200,
        executed=False, execution_class="executed", source="deterministic",
        client_visibility="CLIENT_SAFE",
    )
    with pytest.raises(ValueError):
        _pf.add(sess, rec)


# ---------------------------------------------------------------------------
# B. A plan record / approved consent NEVER becomes proof of execution
# ---------------------------------------------------------------------------


def test_approved_consent_is_counted_never_executed():
    sess, _, _, _ = executed_session()
    plan_steps = (
        {"step_id": "0:scan", "intent": "OP-WEB-XSS-REFLECTION",
         "target_changing": True, "state": "running",
         "consent": {"decision": "approved", "by": "user", "ts": 1.0}},
        {"step_id": "1:report", "intent": "report", "target_changing": False,
         "state": "pending", "consent": None},
    )
    outcome, store = run_engine(sess, plan_steps=plan_steps)
    assert outcome.consent_approved_but_unexecuted == 1
    assert outcome.plan_or_consent_cannot_become_proof == 1
    assert outcome.execution_would_happen_here == 0
    assert outcome.provider_interacted_with_target is False
    # the executed capture is still counted as executed truth (not double-counted)
    assert outcome.executed_truth_records == 1
    assert all(d.semantic_payload["plan_or_consent_cannot_become_proof"] is True
               for d in store.records()
               if is_proof_adjudication_derived(d))


def test_consent_only_with_no_ledger_writes_no_proof():
    sess = examples.stub("s1")  # NO proof ledger context
    outcome, store = run_engine(sess, plan_steps=(
        {"step_id": "0:scan", "consent": {"decision": "approved"}},
    ))
    assert outcome.proof_records_in_ledger == 0
    assert outcome.executed_truth_records == 0
    assert outcome.consent_approved_but_unexecuted == 1
    assert outcome.record_count == 0
    assert store.record_count() == 0  # consent alone writes NO proof records


def test_engine_api_has_no_authorization_boolean_seat():
    import inspect
    params = inspect.signature(proof_engine.run_proof_engine).parameters
    for name in ("authorize", "authorized", "executed_override", "force"):
        assert name not in params
    sess, _, _, pid = executed_session()
    rec = _pf.resolve(sess, pid)
    rec2 = dict(rec)
    rec2["executed"] = True  # already true; template/recommended stays template
    decision = proof_engine.adjudicate_proof_record(sess, rec2)
    assert decision.executed_truth is True  # unchanged executed capture


# ---------------------------------------------------------------------------
# C. Provenance closure preserved from the originating session
# ---------------------------------------------------------------------------


def test_negative_discharge_closure():
    # Honest tested_not_observed result grounds an executed proof with no evidence.
    sess, tid, rid, pid = examples.seed_investigation(
        "s1", outcome="tested_not_observed",
    )
    rec = _pf.http_exchange_record(
        "s1", 0, method="GET", url="http://127.0.0.1/neg", status=204,
        executed=True, execution_class="executed", source="engine-derived",
        client_visibility="CLIENT_SAFE", test_ref=tid, result_ref=rid,
        engine_or_tool="proof fixture",
    )
    pid = _pf.add(sess, rec)
    decision = proof_engine.adjudicate_proof_record(sess, _pf.resolve(sess, pid))
    assert decision.executed_truth is True
    assert decision.provenance_closure == proof_engine.CLOSURE_NEGATIVE_DISCHARGE
    assert decision.client_viewable is True


def test_executed_without_closure_is_not_client_viewable():
    # An executed capture whose test/result/evidence do NOT resolve in-session is
    # UNGROUNDED and fails closed for the client.
    sess = examples.stub("s1")
    rec = _pf.http_exchange_record(
        "s1", 0, method="GET", url="http://127.0.0.1/raw", status=200,
        executed=True, execution_class="executed", source="engine-derived",
        client_visibility="CLIENT_SAFE", engine_or_tool="fixture",
        evidence_refs=[],
    )
    pid = _pf.add(sess, rec)
    decision = proof_engine.adjudicate_proof_record(sess, _pf.resolve(sess, pid))
    assert decision.executed_truth is True
    assert decision.provenance_closure == proof_engine.CLOSURE_UNGROUNDED
    assert decision.client_viewable is False


# ---------------------------------------------------------------------------
# D. Immutable sources + durable, distinguishable, replayable adjudications
# ---------------------------------------------------------------------------


def test_replay_is_idempotent_and_never_mutates_sources():
    sess, tid, rid, pid = executed_session()
    store = rstore()
    outcome1, _ = run_engine(sess, store=store)
    assert outcome1.record_count == 1
    snapshot = list(store.records())
    outcome2, _ = run_engine(sess, store=store)
    assert outcome2.record_count == 0  # replay is a store no-op
    assert list(store.records()) == snapshot
    assert clear(snapshot) == []  # no source was created by the engine


def test_adjudications_distinguishable_and_excluded():
    sess, tid, rid, pid = executed_session()
    append_template_record(sess)
    outcome, store = run_engine(sess)
    assert outcome.record_count == 2  # executed + non-executed each get a decision
    decisions = [r for r in store.records() if is_proof_adjudication_derived(r)]
    assert len(decisions) == 2
    assert all(is_fabric_decision_record(r) for r in decisions)
    assert all(not render_as_security_finding(r) for r in decisions)
    assert all(not source_finding(r) for r in decisions)
    assert all(r.derivation_rule_id == PROOF_ADJUDICATION_DERIVATION_RULE_ID
               for r in decisions)
    assert all(r.input_refs for r in decisions)
    excluded = correlation._correlation_eligible(decisions[0], session_ref="session:s1")
    assert excluded[0] is False
    assert excluded[1] == "proof_adjudication"


def test_evidence_refs_preserved_on_projection():
    sess, tid, rid, _pid = executed_session()
    evid = (sess.data["evidence"] or {}).get("evidence") or []
    expected = [e["id"] for e in evid]
    outcome, store = run_engine(sess)
    decision = [r for r in store.records() if is_proof_adjudication_derived(r)][0]
    assert set(decision.evidence_refs) >= set(expected)
    assert decision.semantic_payload["subject_proof_id"]
    assert decision.semantic_payload["executed_truth"] is True


def test_empty_session_is_clean_none():
    sess = examples.stub("s1")
    outcome, store = run_engine(sess)
    assert outcome.terminal_state == "COMPLETED"
    assert outcome.completion_extent == "NONE"
    assert outcome.provider_started is False
    assert outcome.record_count == 0
    assert store.record_count() == 0


def test_none_session_fails_closed():
    outcome, store = run_engine(None, plan_steps=(
        {"step_id": "0:scan", "consent": {"decision": "approved"}},
    ))
    assert outcome.terminal_state == "COMPLETED"
    assert outcome.proof_records_in_ledger == 0
    assert outcome.record_count == 0
    assert outcome.consent_approved_but_unexecuted == 1
    assert outcome.clean is True


# ---------------------------------------------------------------------------
# E. App path (conduit) — no provider launched, no target request
# ---------------------------------------------------------------------------


def test_registration_present():
    import aegis.fabric.capability_app as app
    op = proof_engine.OPERATION_ID
    assert op in app.ENGINE_KEYS
    assert app.ENGINE_KEYS[op] == "proof_engine"
    assert op in app._CAPABILITY_BY_OP
    assert app._CAPABILITY_BY_OP[op] == "CAP-EXV-PROOF"
    assert op in app._PROVIDER_BY_OP
    assert app._PROVIDER_BY_OP[op] == "PROV-EXV-PROOF"


def test_run_capability_through_app_path(tmp_path, monkeypatch):
    import aegis.fabric.capability_app as app

    sess, tid, rid, pid = executed_session(sid="s1")
    append_template_record(sess, sid="s1")

    def fake_store_path(session_ref: str):
        return tmp_path / "fabric" / f"{session_ref.replace(':', '_')}.json"

    monkeypatch.setattr(app, "_session_store_path", fake_store_path)
    monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
        "session:s1", "exec:proof", "at:proof", 1,))
    monkeypatch.setattr(app, "_load_session_proof_context", lambda sref: sess)
    monkeypatch.setattr(app, "_consented_plan_steps", lambda sref: (
        {"step_id": "0:scan", "intent": "OP-WEB-XSS-REFLECTION",
         "target_changing": True, "state": "running",
         "consent": {"decision": "approved", "by": "user", "ts": 1.0}},
    ))

    result = app.run_capability(proof_engine.OPERATION_ID, "target-1")
    assert result.terminal_state == "COMPLETED"
    assert result.operation_id == "OP-EXV-PROOF"
    assert result.provider_id == "PROV-EXV-PROOF"
    assert result.engine_key == "proof_engine"
    assert result.provider_interacted_with_target is False
    assert result.record_count == 2  # only the executed + non-executed decisions

    reloaded = RecordStore(session_ref="session:s1",
                           store_path=app._session_store_path("session:s1"))
    recs = reloaded.records()
    decisions = [r for r in recs if is_proof_adjudication_derived(r)]
    assert len(decisions) == 2
    assert all(d.operation_id == "OP-EXV-PROOF" for d in decisions)
    assert all(d.semantic_payload["would_execute_here"] is False
               for d in decisions)
    # the template decision is NOT executed truth; the executed one IS
    by_truth = {d.semantic_payload["executed_truth"] for d in decisions}
    assert by_truth == {False, True}


def test_run_capability_returns_no_provider_with_consent_only(tmp_path, monkeypatch):
    import aegis.fabric.capability_app as app

    sess = examples.stub("s1")  # no ledger, consent only

    def fake_store_path(session_ref: str):
        return tmp_path / "fabric2" / f"{session_ref.replace(':', '_')}.json"

    monkeypatch.setattr(app, "_session_store_path", fake_store_path)
    monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
        "session:s1", "exec:proof2", "at:proof2", 1,))
    monkeypatch.setattr(app, "_load_session_proof_context", lambda sref: sess)
    monkeypatch.setattr(app, "_consented_plan_steps", lambda sref: (
        {"step_id": "0:scan", "intent": "OP-WEB-XSS-REFLECTION",
         "target_changing": True, "state": "running",
         "consent": {"decision": "approved", "by": "user", "ts": 1.0}},
    ))

    result = app.run_capability(proof_engine.OPERATION_ID, "target-1")
    assert result.terminal_state == "COMPLETED"
    assert result.record_count == 0
    assert result.provider_interacted_with_target is False
    assert result.finding_count == 0


def _probe_record(session_ref: str, execution_ref: str):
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


def test_app_path_preserves_immutable_sources(tmp_path, monkeypatch):
    import aegis.fabric.capability_app as app

    sess, tid, rid, pid = executed_session(sid="s1")

    def fake_store_path(session_ref: str):
        return tmp_path / "fabric3" / f"{session_ref.replace(':', '_')}.json"

    monkeypatch.setattr(app, "_session_store_path", fake_store_path)
    monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
        "session:s1", "exec:proof3", "at:proof3", 1,))
    monkeypatch.setattr(app, "_load_session_proof_context", lambda sref: sess)
    monkeypatch.setattr(app, "_consented_plan_steps", lambda sref: ())

    store = RecordStore(session_ref="session:s1",
                        store_path=app._session_store_path("session:s1"))
    source = _probe_record("session:s1", "exec:proof3")
    store.put(source)

    result = app.run_capability(proof_engine.OPERATION_ID, "target-1")
    assert result.record_count == 1

    reloaded = RecordStore(session_ref="session:s1",
                           store_path=app._session_store_path("session:s1"))
    recs = reloaded.records()
    sources = clear(recs)
    decisions = [r for r in recs if is_proof_adjudication_derived(r)]
    assert len(sources) == 1
    assert sources[0].observation_id == source.observation_id  # immutable
    assert len(decisions) == 1
    assert all(not render_as_security_finding(r) for r in recs)


# ---------------------------------------------------------------------------
# F. Authorization-independence regression: later expiry/revocation does not
#    mutate historical proof adjudication and replay remains idempotent.
# ---------------------------------------------------------------------------

def test_authorization_expiry_does_not_mutate_historical_adjudication():
    """Proof adjudication derives from captured execution truth + provenance closure
    bound to the originating session. It MUST NOT consult current authorization.
    Simulating authorization expiry/revocation in the session after capture must
    leave the adjudication payload unchanged and replay idempotent (no new records)."""
    sess, tid, rid, pid = executed_session()

    # First run: baseline adjudication
    store = rstore()
    outcome1, _ = run_engine(sess, store=store)
    assert outcome1.record_count >= 1
    decisions1 = [r for r in store.records() if is_proof_adjudication_derived(r)]
    assert len(decisions1) == outcome1.record_count
    payloads1 = tuple(d.semantic_payload for d in decisions1)

    # Simulate authorization expiry/revocation in the session data
    # (session.data.authorization is the per-attempt snapshot surface; mutating it
    # after the fact must NOT change historical proof adjudication)
    if "authorization" in sess.data:
        sess.data["authorization"] = {"revoked": True, "ts": 999999.0}
    else:
        sess.data["authorization"] = {"revoked": True, "ts": 999999.0}

    # Second run: replay with "expired" authorization
    outcome2, _ = run_engine(sess, store=store)
    assert outcome2.record_count == 0  # replay is a store no-op
    assert list(store.records()) == list(store.records())  # no new records

    decisions2 = [r for r in store.records() if is_proof_adjudication_derived(r)]
    assert len(decisions2) == len(decisions1)
    payloads2 = tuple(d.semantic_payload for d in decisions2)

    # Every payload field must be identical — authorization never entered the decision
    assert payloads2 == payloads1

    # Specifically: no authorization verdict field exists in the semantic payload
    for d in decisions1:
        assert "authorization" not in d.semantic_payload
        assert "effective_authorization" not in d.semantic_payload
        assert "consent" not in d.semantic_payload


def test_adjudication_payload_excludes_authorization_verdict():
    """The EXV-PROOF-LEDGER-1.0 semantic payload must not contain any field that
    would vary with current authorization state (replay determinism)."""
    sess, tid, rid, pid = executed_session()
    store = rstore()
    outcome, _ = run_engine(sess, store=store)
    decisions = [r for r in store.records() if is_proof_adjudication_derived(r)]

    for d in decisions:
        p = d.semantic_payload
        # Core adjudication fields only (no authorization, consent, or policy verdicts)
        expected_keys = {
            "record_type",
            "subject_proof_id",
            "proof_type",
            "executed",
            "execution_class",
            "source",
            "executed_truth",
            "provenance_closure",
            "effective_visibility",
            "client_viewable",
            "plan_or_consent_cannot_become_proof",
            "proof_does_not_imply_exploit_success",
            "would_execute_here",
            "note",
        }
        assert set(p.keys()) == expected_keys, f"unexpected keys: {set(p.keys()) - expected_keys}"