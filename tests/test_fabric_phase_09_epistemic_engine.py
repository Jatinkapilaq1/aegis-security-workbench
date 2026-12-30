"""Focused tests for the CAP-EXV-GRAPH epistemic attack-graph adjudication (Phase 09).

Covers the Phase-09 slice checklist grounded in the canonical contract
(docs/specs/investigation_contract_v1.md §2/§4, security_question_records_v1
``attack_graph_effect``): the engine EXTENDS the existing CR3 deterministic attack
graph (aegis/reasoning/graph.py) and never re-derives it; every node/edge carries
its provenance tier (observed/derived/hypothesis) surviving end-to-end into the
durable EXV-EPISTEMIC-GRAPH-1.0 records with the element's finding/evidence refs;
observed relationships (probe-backed entry, verified finding, deterministic
evidence match) are distinguished from hypotheses (AI-authored steps, possible
chains, impacts); a possible attack path is NEVER treated as proven exploitation
(hypothesis elements always carry EXPLOITATION_NOT_DEMONSTRATED); an EXPLOITABLE
claim attaches ONLY to a finding node and ONLY via the intel casefile
EXPLOITABILITY closure (confirming test + executed proof closed through the exact
TestRecord -> ResultRecord path) — never via a hypothesis chain or sandbox
inheritance; sources immutable with idempotent replay, adjudication records never
become findings and are excluded from correlation; the conduit path never launches
a provider, never probes a target, and never runs anything.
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
from aegis.fabric import epistemic_engine as ee
from aegis.fabric.records import (
    EPISTEMIC_GRAPH_ADJUDICATION_DERIVATION_RULE_ID,
    RecordStore,
    is_epistemic_graph_derived,
    is_fabric_decision_record,
    render_as_security_finding,
    source_finding,
)
from aegis.intel import proof as pf
from aegis.intel import proof_examples as examples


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
    sid: str = "eg1",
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


def confirmed_exploitable_session(*, sid: str = "egx") -> types.SimpleNamespace:
    """A session where the intel casefile EXPLOITABILITY closure reaches EXPLOITABLE:
    an OR-2A spine (evidence -> question -> hypothesis -> completed positive test ->
    result) PLUS an executed client-safe proof closed through the exact
    TestRecord -> ResultRecord path of the confirming test. The AI-authored attack
    artifact is also present so hypothesis steps coexist with the confirmed finding.
    """
    sess, tid, rid, evid = examples.seed_investigation(sid, outcome="positive")
    sess.data["findings"] = [_finding("SQL Injection", evidence_text="sqli payload")]
    sess.data["evidence"] = _evidence_records(sid, [f"finding:{sid}:0"])
    sess.data["attack"] = _attack([_step("Exploit SQL Injection")])
    rec = pf.http_exchange_record(
        sid, 0, method="GET", url="http://127.0.0.1/", request_headers=[],
        status=200, response_headers=[], response_body=b"ok",
        response_content_type="text/plain", redirect_chain=[], executed=True,
        execution_class="executed", source="engine-derived",
        client_visibility="CLIENT_SAFE", test_ref=tid, result_ref=rid,
        evidence_refs=list(evid),
    )
    pf.add(sess, rec)
    return sess


def rstore(session_ref: str) -> RecordStore:
    return RecordStore(
        session_ref=session_ref,
        store_path=Path(tempfile.mkdtemp()) / "store.json",
    )


def run_engine(session, *, session_ref: str = "session:eg1",
               store: RecordStore | None = None, entry: str | None = "https://t.test"):
    store = store or rstore(session_ref)
    outcome = ee.run_epistemic_engine(
        session=session, session_ref=session_ref, execution_ref="exec:egraph",
        execution_attempt_id="at:egraph", record_store=store, entry=entry,
    )
    return outcome, store


def records_by_type(store, element_type):
    return [r for r in store.records()
            if r.semantic_payload.get("element_type") == element_type]


# ---------------------------------------------------------------------------
# A. Provenance tiers survive end-to-end on every node and edge
# ---------------------------------------------------------------------------


def test_every_element_record_carries_provenance_tier_and_rule():
    sess = attack_session(
        findings=[_finding("SQL Injection", evidence_text="sqli payload"),
                  _finding("XSS", evidence_text="<script>alert(1)</script>")],
        steps=[_step("Exploit SQL Injection"), _step("Escalate privileges")],
    )
    outcome, store = run_engine(sess)
    assert outcome.node_count == 6          # entry + 2 finding + 2 step + impact
    assert outcome.edge_count == 5
    assert outcome.record_count == outcome.node_count + outcome.edge_count
    for r in store.records():
        assert is_epistemic_graph_derived(r)
        assert r.derivation_rule_id == EPISTEMIC_GRAPH_ADJUDICATION_DERIVATION_RULE_ID
        assert r.semantic_payload["tier"] in ("observed", "derived", "hypothesis")
        assert r.semantic_payload["record_type"] == ee.ADJUDICATION_RECORD_TYPE
        p = r.semantic_payload
        assert p["hypothesis_path_not_exploitation"] is True
        assert p["would_execute_here"] is False
        assert r.evidence_refs                                   # closed envelope
        # provenance preserved when present; an unmatched hypothesis element (a step
        # with no evidence match, or a bare chain) carries no source refs by design
        assert (r.input_refs
                or p["element_type"] in ("chain", "step", "impact"))


def test_node_tier_rollup_matches_deterministic_graph():
    sess = attack_session(
        findings=[_finding("SQL Injection", evidence_text="sqli payload")],
        steps=[_step("Exploit SQL Injection"), _step("Escalate privileges")],
    )
    outcome, _store = run_engine(sess)
    assert outcome.node_observed_count == 2    # entry + finding
    assert outcome.node_derived_count == 0
    assert outcome.node_hypothesis_count == 3  # 2 steps + impact
    assert outcome.edge_derived_count == 2     # entry + evidence
    assert outcome.edge_hypothesis_count == 2  # chain + impact


def test_provenance_refs_preserved_on_records():
    sess = attack_session(findings=[_finding("SQL Injection",
                                             evidence_text="sqli payload")])
    _, store = run_engine(sess)
    finding_recs = [r for r in store.records()
                    if r.semantic_payload["element_type"] == "finding"]
    assert len(finding_recs) == 1
    fr = finding_recs[0]
    assert "finding:eg1:0" in fr.target_refs
    assert "evid:eg1:ev:0" in fr.evidence_refs
    assert "finding:eg1:0" in fr.input_refs
    assert "evid:eg1:ev:0" in fr.input_refs


# ---------------------------------------------------------------------------
# B. Observed vs hypothesis distinction (never a possible path = exploitation)
# ---------------------------------------------------------------------------


def test_finding_and_entry_are_observed_not_hypothesis():
    sess = attack_session(
        findings=[_finding("SQL Injection", evidence_text="sqli payload")],
        steps=[_step("Exploit SQL Injection")],
    )
    _, store = run_engine(sess)
    by_kind = {}
    for r in store.records():
        p = r.semantic_payload
        by_kind.setdefault(p["element_type"], []).append(p)
    assert by_kind["entry"][0]["tier"] == "observed"
    assert by_kind["entry"][0]["epistemic_label"] == ee.NODE_ENTRY_OBSERVED
    assert by_kind["finding"][0]["tier"] == "observed"
    assert by_kind["finding"][0]["epistemic_label"] == ee.NODE_FINDING_OBSERVED
    assert by_kind["entry"][0]["exploitation_claim"] == ee.CLAIM_NOT_DEMONSTRATED
    assert by_kind["entry"][0]["possible_attack_path"] is False


def test_step_chain_impact_are_hypothesis_and_never_proven_exploitation():
    sess = attack_session(
        findings=[_finding("SQL Injection", evidence_text="sqli payload")],
        steps=[_step("Exploit SQL Injection"), _step("Escalate privileges")],
    )
    _, store = run_engine(sess)
    for r in store.records():
        p = r.semantic_payload
        if p["element_type"] in ("step", "chain", "impact"):
            assert p["tier"] == "hypothesis"
            assert p["possible_attack_path"] is True
            assert p["exploitation_claim"] == ee.CLAIM_NOT_DEMONSTRATED
            assert p["hypothesis_path_not_exploitation"] is True
        assert p["exploitation_claim"] != ee.CLAIM_CONFIRMED or p["element_type"] == "finding"


def test_evidence_match_is_derived_relationship_and_the_only_finding_step_attachment():
    sess = attack_session(
        findings=[_finding("SQL Injection", evidence_text="sqli payload")],
        steps=[_step("Exploit SQL Injection")],
    )
    outcome, store = run_engine(sess)
    assert outcome.evidence_derived_edges == 1
    ev = [r.semantic_payload for r in store.records()
          if r.semantic_payload["element_type"] == "evidence"]
    assert ev[0]["tier"] == "derived"
    assert ev[0]["epistemic_label"] == ee.EDGE_EVIDENCE_DERIVED
    assert ev[0]["possible_attack_path"] is False
    assert ev[0]["exploitation_claim"] == ee.CLAIM_NOT_DEMONSTRATED


def test_possible_attack_path_count_rolls_only_hypothesis_elements():
    sess = attack_session(
        findings=[_finding("SQL Injection", evidence_text="sqli payload")],
        steps=[_step("Exploit SQL Injection"), _step("Escalate privileges")],
    )
    outcome, _store = run_engine(sess)
    # 2 steps + chain + impact node + impact edge = 5 hypothesis-path elements
    assert outcome.possible_attack_path_elements == 5


# ---------------------------------------------------------------------------
# C. Exploitation claim ONLY via the intel casefile EXPLOITABILITY closure
# ---------------------------------------------------------------------------


def test_finding_never_exploitable_from_a_mere_possible_attack_path():
    """A finding with a matching hypothesis chain but NO confirming test / closed
    executed proof stays EXPLOITATION_NOT_DEMONSTRATED — the possible attack path
    never promotes it (attack_graph_effect: hypothesis never EXPLOITABLE)."""
    sess = attack_session(
        findings=[_finding("SQL Injection", evidence_text="sqli payload")],
        steps=[_step("1 first contact"), _step("2 run exploit"),
               _step("3 exfiltrate data")],
    )
    outcome, store = run_engine(sess)
    assert outcome.exploitable_confirmed_findings == 0
    find = [r.semantic_payload for r in store.records()
            if r.semantic_payload["element_type"] == "finding"][0]
    assert find["exploitation_claim"] == ee.CLAIM_NOT_DEMONSTRATED
    assert find["possible_attack_path"] is False
    steps = [r.semantic_payload for r in store.records()
             if r.semantic_payload["element_type"] == "step"]
    assert all(s["exploitation_claim"] == ee.CLAIM_NOT_DEMONSTRATED for s in steps)


def test_exploitable_claim_only_via_executed_positive_closure():
    """EXPLOITABLE_CONFIRMED attaches to the finding node ONLY when the intel
    casefile closure reaches EXPLOITABLE (confirming test + executed proof closed
    through the exact TestRecord -> ResultRecord path). The coexisting hypothesis
    step stays NOT_DEMONSTRATED (the path itself is never proof)."""
    sess = confirmed_exploitable_session(sid="egx2")
    outcome, store = run_engine(sess, session_ref="session:egx2")
    assert outcome.exploitable_confirmed_findings == 1
    find = [r.semantic_payload for r in store.records()
            if r.semantic_payload["element_type"] == "finding"][0]
    assert find["exploitation_claim"] == ee.CLAIM_CONFIRMED
    assert find["possible_attack_path"] is False
    assert "basis" in find["note"].lower() or "basis" in ee.CLAIM_CONFIRMED.lower()
    step = [r.semantic_payload for r in store.records()
            if r.semantic_payload["element_type"] == "step"][0]
    assert step["exploitation_claim"] == ee.CLAIM_NOT_DEMONSTRATED
    assert step["possible_attack_path"] is True


def test_unclosed_observation_never_exploitable_even_with_proof_elsewhere():
    """A proof bound to a DIFFERENT (non-positive) test can never close this finding
    (provenance closure: the executed proof must close through the exact supporting
    TestRecord -> ResultRecord path)."""
    sess, tid, rid, evid = examples.seed_investigation("egn", outcome="tested_not_observed")
    sess.data["findings"] = [_finding("SQL Injection", evidence_text="sqli payload")]
    sess.data["evidence"] = _evidence_records("egn", ["finding:egn:0"])
    sess.data["attack"] = _attack([_step("Exploit SQL Injection")])
    rec = pf.http_exchange_record(
        "egn", 0, method="GET", url="http://127.0.0.1/", request_headers=[],
        status=200, response_headers=[], response_body=b"ok",
        response_content_type="text/plain", redirect_chain=[], executed=True,
        execution_class="executed", source="engine-derived",
        client_visibility="CLIENT_SAFE", test_ref=tid, result_ref=rid,
        evidence_refs=list(evid),
    )
    pf.add(sess, rec)
    outcome, _store = run_engine(sess, session_ref="session:egn")
    assert outcome.exploitable_confirmed_findings == 0


def test_none_session_fails_closed():
    outcome, store = run_engine(None, entry=None)
    assert outcome.completion_extent == "NONE"
    assert outcome.provider_started is False
    assert outcome.record_count == 0
    assert outcome.node_count == 0
    assert outcome.clean is True


def test_honest_empty_graph_is_a_real_observed_node():
    sess = types.SimpleNamespace(sid="ege", data={
        "findings": [], "attack": _attack([]),
        "evidence": {"evidence": [], "capped": False},
    })
    outcome, store = run_engine(sess, session_ref="session:ege")
    assert outcome.finding_nodes == 0
    empty = [r.semantic_payload for r in store.records()
             if r.semantic_payload["element_type"] == "empty"]
    assert len(empty) == 1
    assert empty[0]["tier"] == "observed"
    assert empty[0]["epistemic_label"] == ee.NODE_EMPTY_OBSERVED
    assert empty[0]["exploitation_claim"] == ee.CLAIM_NOT_DEMONSTRATED


# ---------------------------------------------------------------------------
# D. Immutable sources + idempotent replay + never-a-finding
# ---------------------------------------------------------------------------


def test_replay_is_idempotent():
    sess = attack_session(
        findings=[_finding("SQL Injection", evidence_text="sqli payload")],
        steps=[_step("Exploit SQL Injection")],
    )
    store = rstore("session:egidem")
    first, _ = run_engine(sess, session_ref="session:egidem", store=store)
    n_first = len(store.records())
    second, _ = run_engine(sess, session_ref="session:egidem", store=store)
    assert first.record_count == n_first
    assert second.record_count == 0           # replay writes nothing new
    assert len(store.records()) == n_first


def test_never_a_finding_and_excluded_from_correlation_ranking():
    sess = attack_session(findings=[_finding("SQL Injection",
                                             evidence_text="sqli payload")])
    _, store = run_engine(sess)
    for r in store.records():
        assert is_epistemic_graph_derived(r)
        assert is_fabric_decision_record(r)
        assert render_as_security_finding(r) is False
        assert source_finding(r) is False
        ok, reason = correlation._correlation_eligible(  # noqa: SLF001
            r, session_ref="session:eg1",
        )
        assert ok is False
        assert reason == "epistemic_graph"


# ---------------------------------------------------------------------------
# E. Conduit path (never launches, never interacts with the target)
# ---------------------------------------------------------------------------


def test_conduit_registers_op_and_returns_result(monkeypatch):
    import tempfile as _tf
    with _tf.TemporaryDirectory() as tmp:
        tmp = Path(tmp)

        def store_path(session_ref: str):
            return tmp / "fabric" / f"{session_ref.replace(':', '_')}.json"

        monkeypatch.setattr(app, "_session_store_path", store_path)
        monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
            "session:egphase09", "exec:egphase09", "at:egphase09", 1,))
        session = attack_session(
            sid="egphase09",
            findings=[_finding("SQL Injection", evidence_text="sqli payload")],
            steps=[_step("Exploit SQL Injection"), _step("Pivot across hosts")],
        )
        monkeypatch.setattr(app, "_load_session_epistemic_context",
                            lambda sref: types.SimpleNamespace(
                                sid=session.sid, data=session.data,
                            ))
        result = app.run_capability(ee.OPERATION_ID, "https://t.test")
        assert result.operation_id == "OP-EXV-GRAPH"
        assert result.capability_id == "CAP-EXV-GRAPH"
        assert result.provider_id == "PROV-EXV-GRAPH"
        assert result.engine_key == "epistemic_graph"
        assert result.terminal_state == "COMPLETED"
        assert result.provider_interacted_with_target is False
        assert result.finding_count == 0
        assert result.clean is True
        assert result.record_count >= 1


def test_conduit_rejects_unregistered_op():
    with pytest.raises(ValueError):
        app.run_capability("OP-EXV-NOT-REAL", "https://t.test")


# ---------------------------------------------------------------------------
# G. Session-bag loader + true cross-interpreter restart (contract §6 analog)
# ---------------------------------------------------------------------------


def _write_epistemic_session_bag(sid: str, sess) -> Path:
    """Serialize a session bag exactly as the web layer persists it ({sid}.json →
    data.findings / data.attack / data.evidence / data.investigations /
    data.proof), so a fresh interpreter can reconstruct the view purely from the
    bag — the engine must rebuild the same deterministic graph and adjudicate
    it the same way."""
    data = {k: sess.data.get(k) for k in
            ("findings", "attack", "evidence", "investigations", "proof", "visuals")
            if sess.data.get(k) is not None}
    bag = {"sid": sess.sid, "data": data}
    path = _cfg.PATHS["sessions"] / f"{sid}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(bag), encoding="utf-8")
    return path


def test_app_path_real_session_bag_loader_fresh_process_recovery(tmp_path, monkeypatch):
    """A view reconstructed purely from the session bag on disk (no in-memory
    session object) must rebuild the same deterministic attack graph, adjudicate
    every element, and run through the conduit — with replay idempotence across
    recovery and provenance refs preserved."""
    sid = "p93rec"
    sess = attack_session(
        sid=sid,
        findings=[_finding("SQL Injection", evidence_text="sqli payload")],
        steps=[_step("Exploit SQL Injection"), _step("Pivot across hosts")],
    )
    bag_path = _write_epistemic_session_bag(sid, sess)

    def fake_store_path(session_ref: str):
        return tmp_path / "fabric" / f"{session_ref.replace(':', '_')}.json"

    try:
        view = app._load_session_epistemic_context(f"session:{sid}")
        assert view is not None
        assert view.sid == sid
        assert len(view.data["findings"]) == 1
        outcome_real, store_real = run_engine(view, session_ref=f"session:{sid}")
        assert outcome_real.record_count >= 1

        monkeypatch.setattr(app, "_session_store_path", fake_store_path)
        monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
            f"session:{sid}", "exec:p93a", "at:p93a", 1,))

        result = app.run_capability(ee.OPERATION_ID, "https://t.test")
        assert result.terminal_state == "COMPLETED"
        assert result.record_count >= 1
        reloaded = RecordStore(
            session_ref=f"session:{sid}",
            store_path=fake_store_path(f"session:{sid}"))
        decisions = [r for r in reloaded.records()
                     if is_epistemic_graph_derived(r)]
        assert len(decisions) >= 1
        assert all(d.semantic_payload["tier"] in
                   ("observed", "derived", "hypothesis") for d in decisions)

        _ = app.run_capability(ee.OPERATION_ID, "https://t.test")
        still = RecordStore(
            session_ref=f"session:{sid}",
            store_path=fake_store_path(f"session:{sid}"))
        decisions2 = [r for r in still.records()
                      if is_epistemic_graph_derived(r)]
        assert len(decisions2) == len(decisions)
        assert sorted(json.dumps(d.semantic_payload, sort_keys=True)
                      for d in decisions2) == \
            sorted(json.dumps(d.semantic_payload, sort_keys=True)
                   for d in decisions)
    finally:
        bag_path.unlink(missing_ok=True)


def test_two_process_restart_fabric_adjudication_idempotent(tmp_path):
    """A separate interpreter (PROC_B) reloads the same session bag + record store
    as PROC_A, re-runs OP-EXV-GRAPH, and must duplicate NOTHING while the derived
    payloads stay byte-identical (contract §6 true two-process restart applied to
    the epistemic attack-graph plane)."""
    sid = "p93proc"
    sess = attack_session(
        sid=sid,
        findings=[_finding("SQL Injection", evidence_text="sqli payload")],
        steps=[_step("Exploit SQL Injection"), _step("Escalate privileges")],
    )
    bag_path = _write_epistemic_session_bag(sid, sess)
    store_path = tmp_path / "fabric" / "restart.json"
    store = RecordStore(session_ref=f"session:{sid}", store_path=store_path)
    try:
        oa, _ = run_engine(sess, session_ref=f"session:{sid}", store=store)
        assert oa.record_count >= 1
        payloads_a = tuple(
            d.semantic_payload for d in store.records()
            if is_epistemic_graph_derived(d)
        )
        assert len(payloads_a) >= 1

        code = textwrap.dedent("""
            import json
            import types
            from pathlib import Path

            from config import settings as _cfg
            from aegis.fabric import epistemic_engine
            from aegis.fabric.records import RecordStore

            sid = "p93proc"
            store = RecordStore(session_ref="session:" + sid,
                                store_path=Path(r"%s"))
            bag = json.loads((_cfg.PATHS["sessions"] / (sid + ".json"))
                             .read_text(encoding="utf-8"))
            view = types.SimpleNamespace(sid=sid, data=bag["data"])
            out = epistemic_engine.run_epistemic_engine(
                session=view, session_ref="session:" + sid,
                execution_ref="exec:egraph", execution_attempt_id="at:egraph",
                record_store=store, entry="https://t.test")
            print("PROC_B_RECORD_COUNT=" + str(out.record_count))
        """ % str(store_path))
        res = subprocess.run(
            [sys.executable, "-c", code],
            cwd=os.getcwd(), capture_output=True, text=True, timeout=120,
        )
        assert res.returncode == 0, res.stderr
        assert "PROC_B_RECORD_COUNT=0" in res.stdout, res.stdout + res.stderr

        payloads_b = tuple(
            d.semantic_payload for d in store.records()
            if is_epistemic_graph_derived(d)
        )
        assert payloads_b == payloads_a  # byte-identical across interpreters
    finally:
        bag_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# F. Certification subject (subject only, certifies nothing)
# ---------------------------------------------------------------------------


def test_certification_subject_declares_envelope_and_exclusions():
    subject = ee.epistemic_certification_subject()
    assert subject["capability_id"] == "CAP-EXV-GRAPH"
    assert subject["provider_id"] == "PROV-EXV-GRAPH"
    assert subject["authority_envelope"] == "deterministic-attack-graph"
    assert subject["operations"] == ["OP-EXV-GRAPH"]
    assert any("never" in c for c in subject["conditions"])
    assert any("Recall".lower() in c.lower() or "re-derive" in c for c in subject["exclusions"])