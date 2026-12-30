"""Focused tests for the CAP-EXV-NBT next-best-test recommendation engine (Phase 10).

P10-01 verifies that OP-EXV-NBT turns the session's CR3 deterministic attack graph
(aegis/reasoning/graph.py, investigation_contract_v1 §4) into bounded, ordered,
hypothesis-tier next-test recommendations: an isolated hypothesis step (zero incoming
evidence edges, §4.4.3/§4.4.4) IS the testable evidence gap. Recommendations never upgrade
a tier, never select an operation/action-profile, and never escalate into resolution or
execution (capability_contract_v1 §5 / capability_execution_model_v1 §2: "the Fabric is
NOT Next-Best-Test"). Everything below is a hermetic fabric-plane adversary check: the
engine is never expected to act like a decision-<->execution bridge; it never launches a
provider, never probes a target, and never runs anything.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import textwrap
import types
from pathlib import Path

import pytest

from config import settings as _cfg

from aegis.fabric import capability_app as app
from aegis.fabric import correlation
from aegis.fabric import next_best_test_engine as nbt
from aegis.fabric.records import (
    NEXT_BEST_TEST_DERIVATION_RULE_ID,
    RecordStore,
    is_fabric_decision_record,
    is_next_best_test_derived,
    render_as_security_finding,
    source_finding,
)
from aegis.fabric.types import EXTENT_NONE


# ---------------------------------------------------------------------------
# Fixtures: real CR3-shaped sessions (findings + evidence + attack artifact).
# ---------------------------------------------------------------------------


def _finding(name, severity="high", matched_at="https://t.test/u",
             evidence_text=None, source="Nuclei"):
    return {"template_id": "x", "name": name, "severity": severity, "info": "desc",
            "matched_at": matched_at, "tags": [], "source": source,
            "exploited": False, "evidence": evidence_text}


def _step(title, **kw):
    return {"title": title, "action": kw.get("action", "attacker acts"),
            "tool": "t", "example": kw.get("example", "curl x"),
            "why": kw.get("why", "because"),
            "impact": kw.get("impact", "data gained"), "fix": "fix"}


def _attack(steps):
    return {"steps": steps, "narrative": "n", "summary": "s", "fix_order": []}


def _evidence_records(sid, refs):
    return {"evidence": [{"id": f"evid:{sid}:ev:{i}", "finding_ref": r}
                         for i, r in enumerate(refs)], "capped": False}


def attack_session(
    *,
    sid: str = "nbt1",
    findings=None,
    steps=None,
    entry: str | None = "https://t.test",
) -> types.SimpleNamespace:
    """A plain CR3 session view: findings + attack artifact + evidence index."""
    findings = findings or [_finding("SQL Injection", evidence_text="sqli payload")]
    evidence = _evidence_records(sid, [f"finding:{sid}:{i}" for i in range(len(findings))])
    return types.SimpleNamespace(sid=sid, data={
        "findings": findings, "attack": _attack(steps or []), "evidence": evidence,
    })


def rstore(session_ref: str) -> RecordStore:
    return RecordStore(
        session_ref=session_ref,
        store_path=Path(tempfile.mkdtemp()) / "store.json",
    )


def run_engine(session, *, session_ref: str = "session:nbt1",
               store: RecordStore | None = None, entry: str | None = "https://t.test",
               max_recommendations: int = nbt.DEFAULT_MAX_RECOMMENDATIONS):
    store = store or rstore(session_ref)
    outcome = nbt.run_next_best_test_engine(
        session=session, session_ref=session_ref, execution_ref="exec:nbt",
        execution_attempt_id="at:nbt", record_store=store, entry=entry,
        max_recommendations=max_recommendations,
    )
    return outcome, store


# ---------------------------------------------------------------------------
# A. Candidate detection: only isolated hypothesis steps are recommended
# ---------------------------------------------------------------------------


def test_evidence_gap_steps_become_recommendations():
    sess = attack_session(
        findings=[_finding("SQL Injection", evidence_text="sqli payload")],
        steps=[_step("Exploit SQL Injection"), _step("Escalate privileges")],
    )
    outcome, store = run_engine(sess)
    assert outcome.hypothesis_steps == 2
    assert outcome.verified_steps == 1          # "Exploit SQL Injection" evidence-matched
    assert outcome.evidence_gap_steps == 1      # "Escalate privileges" isolated
    assert outcome.recommendation_count == 1
    recs = [r for r in store.records() if is_next_best_test_derived(r)]
    assert len(recs) == 1
    p = recs[0].semantic_payload
    assert p["element_type"] == "step"
    assert "Escalate privileges" in p["note"]
    assert p["step_index"] == 1
    assert p["evidence_gap"] is True
    assert p["matched_by_evidence"] is False
    assert p["priority"] == 1
    assert recs[0].derivation_rule_id == NEXT_BEST_TEST_DERIVATION_RULE_ID


def test_chain_and_impact_hypotheses_never_recommended():
    """Chain/impact hypotheses are unverifiable by derivation (§4) -> only step
    nodes are ever candidates, regardless of how many hypotheses the graph has."""
    sess = attack_session(
        findings=[_finding("XSS", evidence_text="reflected xss")],
        steps=[_step("Escalate privileges"), _step("Pivot to internal host")],
    )
    outcome, store = run_engine(sess)
    assert outcome.evidence_gap_steps == 2
    assert outcome.recommendation_count == 2
    for r in store.records():
        assert r.semantic_payload["element_kind"] == "node"
        assert r.semantic_payload["element_type"] == "step"


def test_no_gaps_when_every_step_is_evidence_matched():
    sess = attack_session(
        findings=[_finding("SQL Injection", evidence_text="sqli payload")],
        steps=[_step("Exploit SQL Injection")],
    )
    outcome, store = run_engine(sess)
    assert outcome.hypothesis_steps == 1
    assert outcome.verified_steps == 1
    assert outcome.evidence_gap_steps == 0
    assert outcome.recommendation_count == 0
    assert outcome.provider_started is False
    assert "0 isolated" in (outcome.status_message or "")   # honest non-empty counts
    assert "recommendations never select" in (outcome.status_message or "")


def test_empty_graph_recommends_nothing_honestly():
    sess = attack_session(findings=[], steps=[])
    outcome, store = run_engine(sess)
    assert outcome.hypothesis_steps == 0
    assert outcome.evidence_gap_steps == 0
    assert outcome.recommendation_count == 0
    assert len([r for r in store.records() if is_next_best_test_derived(r)]) == 0


# ---------------------------------------------------------------------------
# B. Deterministic priority: attack-path order, capped
# ---------------------------------------------------------------------------


def test_deterministic_priority_is_attack_path_order():
    sess = attack_session(
        findings=[_finding("XSS", evidence_text="reflected xss")],
        steps=[_step("Step One"), _step("Step Two"), _step("Step Three")],
    )
    outcome, store = run_engine(sess)
    assert outcome.evidence_gap_steps == 3
    assert outcome.recommendation_count == 3
    decision = []
    for r in store.records():
        p = r.semantic_payload
        decision.append((p["priority"], p["step_index"], p["note"]))
    decision.sort()
    assert [d[1] for d in decision] == [0, 1, 2]         # plan order: earliest first
    assert [d[0] for d in decision] == [1, 2, 3]         # 1-based priorities
    assert all("recommendation is hypothesis-tier" in d[2] for d in decision)


def test_recommendation_cap_is_bounded():
    sess = attack_session(
        findings=[_finding("XSS", evidence_text="reflected xss")],
        steps=[_step(f"Step {i}") for i in range(8)],
    )
    outcome, _ = run_engine(sess)
    assert outcome.evidence_gap_steps == 8
    assert outcome.recommendation_count == nbt.DEFAULT_MAX_RECOMMENDATIONS
    capped, _ = run_engine(sess, max_recommendations=3)
    assert capped.recommendation_count == 3
    none, _ = run_engine(sess, max_recommendations=0)
    assert none.recommendation_count == 0


# ---------------------------------------------------------------------------
# C. Never upgrades, never selects, never executes, never a finding
# ---------------------------------------------------------------------------


def test_recommendations_are_hypothesis_tier_and_never_execute():
    sess = attack_session(
        findings=[_finding("XSS", evidence_text="reflected xss")],
        steps=[_step("Escalate privileges")],
    )
    outcome, store = run_engine(sess)
    assert outcome.would_execute_here == 0
    assert outcome.execution_selections_made == 0
    assert outcome.provider_interacted_with_target is False
    for r in store.records():
        assert r.semantic_payload["tier"] == nbt.RECOMMENDATION_TIER == "hypothesis"
        assert r.semantic_payload["never_upgrades_evidence"] is True
        assert r.semantic_payload["execution_selection"] is False
        assert r.semantic_payload["would_execute_here"] is False
        assert r.semantic_payload["possible_attack_path"] is True
        assert r.truth_authority_ceiling == "hypothesis"
        assert "selected_operation" not in r.semantic_payload
        assert "selected_capability" not in r.semantic_payload
        assert "action_profile" not in r.semantic_payload


def test_recommendations_never_render_as_findings_and_never_correlate():
    sess = attack_session(
        findings=[_finding("XSS", evidence_text="reflected xss")],
        steps=[_step("Escalate privileges"), _step("Pivot")],
    )
    _, store = run_engine(sess)
    for r in store.records():
        assert is_next_best_test_derived(r)
        assert is_fabric_decision_record(r)
        assert render_as_security_finding(r) is False
        assert not source_finding(r)
        eligible, reason = correlation._correlation_eligible(
            r, session_ref="session:nbt1")
        assert eligible is False
        assert reason == "next_best_test"


# ---------------------------------------------------------------------------
# D. Replay idempotence + fail closed
# ---------------------------------------------------------------------------


def test_replay_idempotent_no_duplicate_recommendations():
    sess = attack_session(
        findings=[_finding("XSS", evidence_text="reflected xss")],
        steps=[_step("Escalate privileges"), _step("Pivot")],
    )
    store = rstore("session:nbtidem")
    first, _ = run_engine(sess, session_ref="session:nbtidem", store=store)
    assert first.recommendation_count >= 1
    payloads_a = [
        json.dumps(r.semantic_payload, sort_keys=True)
        for r in store.records() if is_next_best_test_derived(r)
    ]
    second, _ = run_engine(sess, session_ref="session:nbtidem", store=store)
    assert second.recommendation_count == 0          # nothing duplicated
    payloads_b = [
        json.dumps(r.semantic_payload, sort_keys=True)
        for r in store.records() if is_next_best_test_derived(r)
    ]
    assert payloads_b == payloads_a


def test_none_session_fails_closed():
    outcome, _ = run_engine(None)
    assert outcome.terminal_state == "COMPLETED"
    assert outcome.completion_extent == EXTENT_NONE
    assert outcome.record_count == 0
    assert outcome.recommendation_count == 0
    assert outcome.would_execute_here == 0
    assert outcome.execution_selections_made == 0
    assert outcome.clean is True
    assert "fails closed" in (outcome.status_message or "")


# ---------------------------------------------------------------------------
# E. Conduit (application path)
# ---------------------------------------------------------------------------


def test_run_capability_through_app_path(tmp_path, monkeypatch):
    import aegis.fabric.next_best_test_engine as nbt_mod

    def fake_store_path(session_ref: str):
        return tmp_path / "fabric" / f"{session_ref.replace(':', '_')}.json"

    sess = attack_session(
        sid="nbtphase10",
        findings=[_finding("XSS", evidence_text="reflected xss")],
        steps=[_step("Escalate privileges"), _step("Pivot")],
    )
    monkeypatch.setattr(app, "_session_store_path", fake_store_path)
    monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
        "session:nbtphase10", "exec:nbtphase10", "at:nbtphase10", 1,))
    monkeypatch.setattr(app, "_load_session_next_best_context",
                        lambda sref: types.SimpleNamespace(
                            sid=sess.sid, data=sess.data,
                        ))
    result = app.run_capability(nbt.OPERATION_ID, "https://t.test")
    assert result.operation_id == "OP-EXV-NBT"
    assert result.capability_id == "CAP-EXV-NBT"
    assert result.provider_id == "PROV-EXV-NBT"
    assert result.engine_key == "next_best_test"
    assert result.terminal_state == "COMPLETED"
    assert result.provider_interacted_with_target is False
    assert result.finding_count == 0
    assert result.clean is True
    assert result.record_count >= 1


def test_conduit_rejects_unregistered_op():
    with pytest.raises(ValueError):
        app.run_capability("OP-EXV-NOT-REAL", "https://t.test")


# ---------------------------------------------------------------------------
# F. Session-bag loader + true cross-interpreter restart (contract §6 analog)
# ---------------------------------------------------------------------------


def _write_next_best_session_bag(sid: str, sess) -> Path:
    data = {k: sess.data.get(k) for k in ("findings", "attack", "evidence")
            if sess.data.get(k) is not None}
    bag = {"sid": sess.sid, "data": data}
    path = _cfg.PATHS["sessions"] / f"{sid}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(bag), encoding="utf-8")
    return path


def test_app_path_real_session_bag_loader_fresh_process_recovery(tmp_path, monkeypatch):
    sid = "p103rec"
    sess = attack_session(
        sid=sid,
        findings=[_finding("XSS", evidence_text="reflected xss")],
        steps=[_step("Escalate privileges"), _step("Pivot to internal host")],
    )
    bag_path = _write_next_best_session_bag(sid, sess)

    def fake_store_path(session_ref: str):
        return tmp_path / "fabric" / f"{session_ref.replace(':', '_')}.json"

    try:
        view = app._load_session_next_best_context(f"session:{sid}")
        assert view is not None
        assert view.sid == sid
        assert len(view.data["findings"]) == 1
        outcome_real, _ = run_engine(
            view, session_ref=f"session:{sid}",
            store=RecordStore(session_ref=f"session:{sid}",
                              store_path=fake_store_path(f"session:{sid}")),
        )
        assert outcome_real.recommendation_count >= 1

        monkeypatch.setattr(app, "_session_store_path", fake_store_path)
        monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
            f"session:{sid}", "exec:p103a", "at:p103a", 1,))

        result = app.run_capability(nbt.OPERATION_ID, "https://t.test")
        assert result.terminal_state == "COMPLETED"
        assert result.record_count >= 1
        reloaded = RecordStore(
            session_ref=f"session:{sid}",
            store_path=fake_store_path(f"session:{sid}"))
        decisions = [r for r in reloaded.records()
                     if is_next_best_test_derived(r)]
        assert len(decisions) >= 1
        assert all(d.semantic_payload["tier"] == "hypothesis" for d in decisions)

        _ = app.run_capability(nbt.OPERATION_ID, "https://t.test")
        still = RecordStore(
            session_ref=f"session:{sid}",
            store_path=fake_store_path(f"session:{sid}"))
        decisions2 = [r for r in still.records()
                      if is_next_best_test_derived(r)]
        assert len(decisions2) == len(decisions)
        assert sorted(json.dumps(d.semantic_payload, sort_keys=True)
                      for d in decisions2) == \
            sorted(json.dumps(d.semantic_payload, sort_keys=True)
                   for d in decisions)
    finally:
        bag_path.unlink(missing_ok=True)


def test_two_process_restart_fabric_adjudication_idempotent(tmp_path):
    """A separate interpreter (PROC_B) reloads the same session bag + record store
    as PROC_A, re-runs OP-EXV-NBT, and must duplicate NOTHING while the derived
    payloads stay byte-identical (contract §6 true two-process restart applied to
    the next-best-test recommendation plane)."""
    sid = "p103proc"
    sess = attack_session(
        sid=sid,
        findings=[_finding("XSS", evidence_text="reflected xss")],
        steps=[_step("Escalate privileges"), _step("Pivot")],
    )
    bag_path = _write_next_best_session_bag(sid, sess)
    store_path = tmp_path / "fabric" / "restart.json"
    store = RecordStore(session_ref=f"session:{sid}", store_path=store_path)
    try:
        oa, _ = run_engine(sess, session_ref=f"session:{sid}", store=store)
        assert oa.recommendation_count >= 1
        payloads_a = [
            json.dumps(d.semantic_payload, sort_keys=True)
            for d in store.records() if is_next_best_test_derived(d)
        ]
        assert len(payloads_a) >= 1

        code = textwrap.dedent("""
            import json
            import types
            from pathlib import Path

            from config import settings as _cfg
            from aegis.fabric import next_best_test_engine
            from aegis.fabric.records import RecordStore

            sid = "p103proc"
            store = RecordStore(session_ref="session:" + sid,
                                store_path=Path(r"%s"))
            bag = json.loads((_cfg.PATHS["sessions"] / (sid + ".json"))
                             .read_text(encoding="utf-8"))
            view = types.SimpleNamespace(sid=sid, data=bag["data"])
            out = next_best_test_engine.run_next_best_test_engine(
                session=view, session_ref="session:" + sid,
                execution_ref="exec:nbt", execution_attempt_id="at:nbt",
                record_store=store, entry="https://t.test")
            print("PROC_B_RECORD_COUNT=" + str(out.record_count))
        """ % str(store_path))
        res = subprocess.run(
            [sys.executable, "-c", code],
            cwd=os.getcwd(), capture_output=True, text=True, timeout=120,
        )
        assert res.returncode == 0, res.stderr
        assert "PROC_B_RECORD_COUNT=0" in res.stdout, res.stdout + res.stderr

        payloads_b = [
            json.dumps(d.semantic_payload, sort_keys=True)
            for d in store.records() if is_next_best_test_derived(d)
        ]
        assert payloads_b == payloads_a  # byte-identical across interpreters
    finally:
        bag_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# G. Certification subject (subject only, certifies nothing)
# ---------------------------------------------------------------------------


def test_certification_subject_declares_envelope_and_exclusions():
    subject = nbt.next_best_test_certification_subject()
    assert subject["capability_id"] == "CAP-EXV-NBT"
    assert subject["provider_id"] == "PROV-EXV-NBT"
    assert subject["adapter_id"] == "ADP-EXV-NBT"
    assert subject["operations"] == ["OP-EXV-NBT"]
    assert subject["authority_envelope"] == "deterministic-next-best-test-recommendation"
    assert "NOT Next-Best-Test" in " ".join(subject["conditions"])
    assert any("never selects or executes" in e.lower() for e in subject["exclusions"])
    assert any("chain/impact" in e for e in subject["exclusions"])