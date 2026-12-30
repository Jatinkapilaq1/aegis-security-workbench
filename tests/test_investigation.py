"""OR-2A §24 conformance: investigative record layer.

Covers record validation, stable IDs, session binding, legacy-session compatibility,
persistence/reload, negative-result semantics, failed-vs-negative distinction, question/
hypothesis lifecycles, pivot causality, surprise evidence requirement, relationship
provenance, client visibility, AI-proposed-vs-observed provenance, feature-gate behavior,
and the no-orphan-intelligence guard. Also verifies the additive `investigation.updated`
event projection and the gated API endpoint.
"""
import types

import pytest

from aegis.intel import investigation as inv
from aegis.intel import investigation_examples as examples
from aegis.web.driver import REGISTRY
from aegis.web.driver import Session as DriverSession
from aegis.web import bus


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _stub(sid="s1", findings=None, evidence_records=None):
    data = {}
    if findings:
        data["findings"] = findings
    if evidence_records is not None:
        data["evidence"] = {"evidence": evidence_records, "capped": False}
    return types.SimpleNamespace(sid=sid, data=data)


def _question(sid="s1", **kw):
    kw.setdefault("question", "Does HTTPS exist for this asset?")
    kw.setdefault("source", "operator-supplied")
    kw.setdefault("client_visibility", "CLIENT_SAFE")
    return inv.question_record(sid, kw.pop("_seq", 0), **kw)


def _test(sid="s1", **kw):
    kw.setdefault("question_ref", None)
    kw.setdefault("operation", "probe")
    kw.setdefault("status", "planned")
    kw.setdefault("source", "deterministic")
    kw.setdefault("client_visibility", "CLIENT_SAFE")
    return inv.test_record(sid, kw.pop("_seq", 1), **kw)


# ---------------------------------------------------------------------------
# validation & stable IDs
# ---------------------------------------------------------------------------
def test_record_validation_required_fields():
    with pytest.raises(ValueError):
        inv.question_record("s1", 0, source="operator-supplied")      # no question
    with pytest.raises(ValueError):
        inv.hypothesis_record("s1", 0, source="ai-proposed")          # no statement
    with pytest.raises(ValueError):
        inv.pivot_record("s1", 0, source="deterministic",
                         client_visibility="INTERNAL")                # no causal ref
    with pytest.raises(ValueError):
        inv.surprise_record("s1", 0, expected_model="x", observed_fact="y",
                            source="engine-derived")                  # no evidence


def test_invalid_source_and_visibility_rejected():
    with pytest.raises(ValueError):
        inv.question_record("s1", 0, question="q", source="llm-magic")
    with pytest.raises(ValueError):
        inv.question_record("s1", 0, question="q", client_visibility="PUBLIC")
    with pytest.raises(ValueError):
        inv.relationship_record("s1", 0, type="not_a_type", source_refs=["x"],
                                source="deterministic")


def test_stable_session_scoped_ids():
    sess = _stub()
    q = _question("s1", _seq=0)
    qid = inv.add(sess, q)
    assert qid == "inv:s1:question:0"
    assert q["record_id"] == qid
    assert q["question_id"] == qid
    t = _test("s1", _seq=1)
    tid = inv.add(sess, t)
    assert tid == "inv:s1:test:1"
    # high-water mark consumed; a different session restarts at 0
    sess2 = _stub("s2")
    q2 = _question("s2", _seq=0)
    assert inv.add(sess2, q2) == "inv:s2:question:0"


def test_session_binding_overrides_sid():
    sess = _stub("bound")
    rec = _question("other", _seq=0)
    rid = inv.add(sess, rec)
    stored = inv.read(sess, rid)
    assert stored["session_id"] == "bound"
    assert stored["record_id"] == "inv:bound:question:0"


# ---------------------------------------------------------------------------
# legacy-session compatibility (OR-2A §13)
# ---------------------------------------------------------------------------
def test_legacy_session_loads_with_empty_records():
    legacy = _stub("legacy", findings=[{"name": "x", "severity": "info"}])
    assert "investigations" not in legacy.data
    assert inv.sorted_record_ids(legacy) == []          # no migration failure
    assert inv.list_by_session(legacy) == []            # no fabricated records
    assert inv.read(legacy, "inv:legacy:question:0") is None


def test_session_round_trip_persistence_reload():
    # A real Session round-trips through persist's to_dict/from_dict - the exact path
    # Registry._load uses on restart (driver.py:233-251,278-288).
    sid, _ = REGISTRY.create("http://persist-inv.test")
    s = REGISTRY.get(sid)
    rid = s.investigation_add(_question(sid, _seq=0))
    q2 = inv.question_record(sid, 1, question="Second question?",
                             source="operator-supplied", client_visibility="CLIENT_SAFE")
    rid2 = s.investigation_add(q2)
    s.investigation_transition(rid, "answered", reason="probe completed")

    payload = s.to_dict()
    reloaded = DriverSession.from_dict(payload)
    assert inv.read(reloaded, rid)["status"] == "answered"
    assert inv.read(reloaded, rid2) is not None
    assert reloaded.investigations_index()["_seq"] == 2
    assert inv.sorted_record_ids(reloaded) == [rid, rid2]


# ---------------------------------------------------------------------------
# negative-result semantics (OR-2A §7/§8/§21)
# ---------------------------------------------------------------------------
def test_negative_states_are_distinct_enums():
    sess = _stub()
    rid = sess  # placeholder unused
    outcomes = set(inv.RESULT_OUTCOMES)
    assert "tested_not_observed" in outcomes
    assert "inconclusive" in outcomes
    assert "could_not_test" in outcomes
    assert "out_of_scope" in outcomes
    for ns in inv.NEGATIVE_STATES:
        assert ns in ("TESTED_NOT_OBSERVED", "NOT_TESTED", "COULD_NOT_TEST",
                      "OUT_OF_SCOPE", "INCONCLUSIVE")


def test_failed_vs_tested_not_observed_are_distinct():
    # A `failed` test (could not run) vs a completed test with an explicit
    # tested-not-observed negative result - never collapsed.
    failed = inv.test_record("s1", 0, operation="probe", status="failed",
                             source="deterministic", client_visibility="CLIENT_SAFE")
    timed_out = inv.test_record("s1", 1, operation="probe", status="failed",
                                source="deterministic", client_visibility="CLIENT_SAFE")
    assert failed["status"] == "failed" and timed_out["status"] == "failed"

    # The negative example completes the test with TESTED_NOT_OBSERVED.
    sess, created = examples.negative_sqli_example()
    test_rec = inv.read(sess, "inv:example:sqli:test:2")
    res = inv.read(sess, "inv:example:sqli:result:3")
    assert test_rec["status"] == "completed"
    assert res["outcome"] == "tested_not_observed"
    assert res["negative_state"] == "TESTED_NOT_OBSERVED"
    # and it is never labeled a failure or a fabricated vulnerability=false
    assert res["outcome"] != "could_not_test"


def test_test_cannot_be_created_completed():
    with pytest.raises(ValueError):
        inv.test_record("s1", 0, operation="probe", status="completed",
                        source="deterministic")


# ---------------------------------------------------------------------------
# lifecycles (OR-2A §4/§5/§6/§14)
# ---------------------------------------------------------------------------
def test_question_lifecycle_transitions():
    sess = _stub()
    rid = inv.add(sess, _question("s1", _seq=0))
    inv.transition(sess, rid, "answered", reason="test completed", by="engine-derived")
    rec = inv.read(sess, rid)
    assert rec["status"] == "answered"
    assert [t["to"] for t in rec["transitions"]] == ["open", "answered"]
    inv.transition(sess, rid, "blocked", reason="out of scope")
    assert inv.read(sess, rid)["status"] == "blocked"


def test_question_invalid_transition_rejected():
    sess = _stub()
    rid = inv.add(sess, _question("s1", _seq=0))
    with pytest.raises(ValueError):
        inv.transition(sess, rid, "disproved")      # not a question status


def test_hypothesis_lifecycle_confirmed_as_finding_does_not_mean_exploitable():
    sess = _stub()
    h = inv.hypothesis_record("s1", 0, question_ref="inv:s1:question:0",
                              statement="candidate SQLi", source="engine-derived",
                              client_visibility="INTERNAL", status="open")
    hid = inv.add(sess, h)
    inv.transition(sess, hid, "confirmed_as_finding", reason="records only",
                   by="engine-derived")
    rec = inv.read(sess, hid)
    assert rec["status"] == "confirmed_as_finding"
    # confirmed_as_finding never auto-enters the findings register - there is no path here
    # that appends to session.data["findings"]; the record store and findings are separate.
    assert "findings" not in [r["record_type"] for r in inv.list_by_session(sess)]


def test_test_lifecycle_via_complete_test():
    sess = _stub()
    tid = inv.add(sess, _test("s1", _seq=1))
    inv.transition(sess, tid, "authorized", reason="user approved", by="operator-supplied")
    result = inv.result_record("s1", 2, test_ref=tid, outcome="positive",
                               source="engine-derived", client_visibility="CLIENT_SAFE")
    completed, rid = inv.complete_test(sess, tid, result_record=result)
    assert inv.read(sess, tid)["status"] == "completed"
    assert inv.read(sess, tid)["result_ref"] == rid
    assert inv.read(sess, rid)["test_ref"] == tid


# ---------------------------------------------------------------------------
# pivot causality (OR-2A §9/§22)
# ---------------------------------------------------------------------------
def test_pivot_requires_causal_refs():
    with pytest.raises(ValueError):
        inv.pivot_record("s1", 0, reason_for_pivot="no cause",
                         new_question_ref="inv:s1:question:1", source="deterministic")


def test_pivot_example_causal_refs():
    sess, created = examples.pivot_example()
    pivots = [r for r in inv.list_by_session(sess, "pivot")]
    assert len(pivots) == 1
    p = pivots[0]
    assert p["trigger_test_ref"] == "inv:example:pivot:test:2"
    assert p["trigger_result_ref"] == "inv:example:pivot:result:3"


# ---------------------------------------------------------------------------
# surprise evidence requirement (OR-2A §10/§23)
# ---------------------------------------------------------------------------
def test_surprise_requires_evidence():
    with pytest.raises(ValueError):
        inv.surprise_record("s1", 0, expected_model="same headers",
                            observed_fact="route differs", source="engine-derived")


def test_surprise_example_is_evidence_backed():
    sess, created = examples.surprise_example()
    sur = inv.read(sess, "inv:example:surprise:surprise:0")
    assert sur["expected_model"] == "all routes share the same security headers"
    assert sur["evidence_refs"] == ["evid:example:surprise:ev:0"]


# ---------------------------------------------------------------------------
# relationship provenance (OR-2A §11)
# ---------------------------------------------------------------------------
def test_relationship_requires_provenance():
    with pytest.raises(ValueError):
        inv.relationship_record("s1", 0, type="amplifies", source_refs=[],
                                tier="derived", source="deterministic")
    with pytest.raises(ValueError):
        inv.relationship_record("s1", 0, type="amplifies", source_refs=["x"],
                                tier="confirmed", source="deterministic")


def test_relationship_chain_step_gating():
    r = inv.relationship_record("s1", 0, type="same_asset", source_refs=["a"],
                                tier="derived", source="deterministic",
                                client_visibility="INTERNAL")
    assert r["chain_step"] is False
    r2 = inv.relationship_record("s1", 1, type="prerequisite_for", source_refs=["a"],
                                 tier="derived", source="deterministic",
                                 client_visibility="INTERNAL")
    assert r2["chain_step"] is True


# ---------------------------------------------------------------------------
# client visibility & no-orphan guard (feature-gate rule)
# ---------------------------------------------------------------------------
def test_grounded_client_safe_preserved():
    sess = _stub(findings=[{"name": "n", "severity": "info"}],
                 evidence_records=[{"id": "evid:s1:ev:0", "finding_ref": "finding:s1:0"}])
    q = inv.question_record("s1", 0, question="q", source="operator-supplied",
                            client_visibility="CLIENT_SAFE",
                            evidence_refs=["evid:s1:ev:0"], finding_refs=["finding:s1:0"])
    assert inv.enforced_visibility(sess, q) == "CLIENT_SAFE"


def test_unresolved_refs_demote_to_internal_no_orphan():
    # A client-safe record whose evidence/finding substrate is unavailable is demoted -
    # it must never surface as grounded client intelligence.
    sess = _stub(findings=[], evidence_records=[])
    q = inv.question_record("s1", 0, question="q", source="operator-supplied",
                            client_visibility="CLIENT_SAFE",
                            evidence_refs=["evid:s1:ev:99"])
    assert inv.enforced_visibility(sess, q) == "INTERNAL"
    # records that were never grounded stay internal even if added
    rid = inv.add(sess, q)
    assert inv.read(sess, rid)["client_visibility"] == "CLIENT_SAFE"  # stored as authored
    assert inv.enforced_visibility(sess, inv.read(sess, rid)) == "INTERNAL"  # but not surfaceable


def test_visibility_enum_values():
    assert inv.VISIBILITY == ("INTERNAL", "CLIENT_SAFE", "CLIENT_REDACTED", "SENSITIVE",
                              "NEVER_REPORT")


# ---------------------------------------------------------------------------
# AI-boundary provenance (OR-2A §16)
# ---------------------------------------------------------------------------
def test_ai_proposed_vs_observed_provenance():
    ai = inv.question_record("s1", 0, question="q", source="ai-proposed",
                             client_visibility="INTERNAL")
    det = inv.hypothesis_record("s1", 1, question_ref=None, statement="s",
                                source="engine-derived", client_visibility="INTERNAL")
    assert ai["source"] == "ai-proposed" and ai["created_by"] == "aegis"
    assert det["source"] == "engine-derived"
    # AI may propose - but no factory upgrades exploitability or creates evidence.
    assert "exploitable" not in ai and "evidence" not in ai


# ---------------------------------------------------------------------------
# feature-gate behavior & examples (OR-2A feature-gate rule / §20-§23)
# ---------------------------------------------------------------------------
def test_records_created_regardless_of_gate():
    # The additive record layer persists whether or not the gate is on (§12); the gate
    # controls projection, not the record store.
    sess = _stub()
    rid = inv.add(sess, _question("s1", _seq=0))
    assert inv.read(sess, rid) is not None


def test_golden_example_flow():
    sess, created = examples.golden_https_hsts_example()
    types_ = sorted({rec["record_type"] for rid in created
                     for rec in [inv.read(sess, rid)]})
    assert "question" in types_ and "hypothesis" in types_
    assert "test" in types_ and "result" in types_ and "relationship" in types_
    # H2 (HTTPS does not exist) disproved; remediation_dependency relationship recorded
    rel = inv.read(sess, "inv:example:https:relationship:5")
    assert rel["type"] == "remediation_dependency"
    assert rel["tier"] == "derived" and rel["confidence"] == "confirmed"


def test_examples_are_hermetic_and_pass_surprise_guard():
    # Each example runs fully and the negative/pivot assertions hold inside the module.
    for fn in (examples.golden_https_hsts_example, examples.negative_sqli_example,
               examples.pivot_example, examples.surprise_example):
        fn()   # raises on internal invariant failure


# ---------------------------------------------------------------------------
# event projection + API endpoint
# ---------------------------------------------------------------------------
def test_investigation_event_projected_as_investigation_updated():
    from aegis.web.driver import REGISTRY as R
    sid, _ = R.create("http://bus-inv.test")
    s = R.get(sid)
    s.investigation_add(_question(sid, _seq=0))
    envs, _ = bus.next(s, 0)
    assert envs[-1]["type"] == "investigation.updated"
    # registration-before-production: emitted type is registered and never reserved
    assert "investigation.updated" in bus.TYPE_BY_KIND.values()
    assert "investigation.updated" not in bus.REGISTERED_NOT_EMITTED
    # granular per-record types are registered-not-emitted (no fabricated producer)
    assert "investigation.question.created" in bus.REGISTERED_NOT_EMITTED


def test_investigations_api_gated_and_returns_records():
    import os
    from fastapi.testclient import TestClient
    from config import settings
    from aegis.web.server import app

    was = settings.FEATURE_INVESTIGATE
    settings.FEATURE_INVESTIGATE = False
    try:
        sid, _ = REGISTRY.create("http://api-inv-2.test")
        with TestClient(app) as client:
            assert client.get(f"/api/sessions/{sid}/investigations").status_code == 404
    finally:
        settings.FEATURE_INVESTIGATE = True

    sid2, _ = REGISTRY.create("http://api-inv-3.test")
    s = REGISTRY.get(sid2)
    q = inv.question_record(sid2, 0, question="Does HTTPS exist?",
                            source="operator-supplied", client_visibility="CLIENT_SAFE")
    s.investigation_add(q)
    if not settings.FEATURE_INVESTIGATE:
        settings.FEATURE_INVESTIGATE = True
    try:
        with TestClient(app) as client:
            r = client.get(f"/api/sessions/{sid2}/investigations")
            assert r.status_code == 200
            body = r.json()
            assert f"inv:{sid2}:question:0" in body["records"]
            assert body["_seq"] == 1
    finally:
        settings.FEATURE_INVESTIGATE = was


# ===========================================================================
# OR-2A Final Hardening Gate
# ===========================================================================
def _with_investigate(value):
    """Context manager toggling the feature-gate default (restored unconditionally)."""
    import contextlib
    from config import settings

    @contextlib.contextmanager
    def _cm():
        was = settings.FEATURE_INVESTIGATE
        settings.FEATURE_INVESTIGATE = value
        try:
            yield
        finally:
            settings.FEATURE_INVESTIGATE = was
    return _cm()


def _completed_positive_test_session(sid="hs1"):
    """Session with a started->completed positive test record and resolvable evidence."""
    sess = _stub(sid, evidence_records=[
        {"id": f"evid:{sid}:ev:0", "finding_ref": None, "raw": "TLS handshake observed"}])
    tid = inv.add(sess, _test(sid, _seq=1))
    inv.transition(sess, tid, "started", reason="engine started", by="engine-derived")
    result = inv.result_record(sid, 2, test_ref=tid, outcome="positive",
                               source="engine-derived", client_visibility="CLIENT_SAFE")
    _, rid = inv.complete_test(sess, tid, result_record=result, by="engine-derived")
    return sess, tid, rid


# ---- §1: positive grounding (never client-safe vacuously; gate-off finding-only) ----
def test_positive_grounding_empty_ref_ai_question_internal():
    with _with_investigate(True):
        sess = _stub()
        q = inv.question_record("s1", 0, question="q", source="ai-proposed",
                                client_visibility="CLIENT_SAFE",
                                evidence_refs=[], finding_refs=[])
        assert inv.effective_visibility(sess, q) == "INTERNAL"


def test_positive_grounding_empty_ref_ai_hypothesis_internal():
    with _with_investigate(True):
        sess = _stub()
        h = inv.hypothesis_record("s1", 0, question_ref=None, statement="s",
                                  source="ai-proposed", client_visibility="CLIENT_SAFE",
                                  evidence_refs=[], finding_refs=[])
        assert inv.effective_visibility(sess, h) == "INTERNAL"


def test_positive_grounding_finding_only_ai_hypothesis_gate_off_internal():
    # With the gate OFF, resolving finding refs alone must NOT make a record client-safe.
    with _with_investigate(False):
        sess = _stub(findings=[{"name": "n", "severity": "info"}])
        h = inv.hypothesis_record("s1", 0, question_ref=None, statement="s",
                                  source="ai-proposed",
                                  client_visibility="CLIENT_SAFE",
                                  finding_refs=["finding:s1:0"], evidence_refs=[])
        assert inv.effective_visibility(sess, h) == "INTERNAL"


def test_positive_grounding_deterministic_evidence_gate_on_client_safe():
    with _with_investigate(True):
        sess = _stub(evidence_records=[{"id": "evid:s1:ev:0", "finding_ref": None}])
        q = inv.question_record("s1", 0, question="q", source="deterministic",
                                client_visibility="CLIENT_SAFE",
                                evidence_refs=["evid:s1:ev:0"])
        assert inv.effective_visibility(sess, q) == "CLIENT_SAFE"


# ---- §4: visibility policy is explicit, not ordinal ----
def test_visibility_disclosure_is_explicit_not_ordinal():
    # INTERNAL sits at index 0 but is the *most* restricting disclosure target. It must
    # never be promoted and never inferred from a privilege ordinal.
    assert inv.VISIBILITY[0] == "INTERNAL"
    assert "INTERNAL" not in inv.DISCLOSURE_RESTRICTED
    assert inv.DISCLOSURE_RESTRICTED == {"CLIENT_SAFE", "CLIENT_REDACTED", "SENSITIVE"}
    assert inv.DISCLOSURE_TO_CLIENT == {"CLIENT_SAFE", "CLIENT_REDACTED"}
    # the unsafe ordinal index was removed
    assert not hasattr(inv, "_VIS_PRIV")
    sess = _stub()
    r = inv.question_record("s1", 0, question="q", source="operator-supplied",
                            client_visibility="INTERNAL")
    # internal is never promoted to a client target even if it happens to be index 0
    assert inv.effective_visibility(sess, r) == "INTERNAL"


# ---- §2: verified relationship / attack-chain gate ----
def test_verified_chain_step_requires_full_grounding():
    sess, tid, rid = _completed_positive_test_session()
    evid = f"evid:{sess.sid}:ev:0"
    good = inv.relationship_record(
        sess.sid, 5, type="verified_chain_step", endpoints=[tid],
        source_refs=[tid, rid], test_ref=tid, tier="observed", source="engine-derived",
        evidence_refs=[evid], client_visibility="CLIENT_SAFE")
    gid = inv.add(sess, good)
    assert inv.read(sess, gid)["chain_step"] is True


def test_verified_chain_step_rejected_when_unresolved_endpoint():
    sess = _stub()
    rel = inv.relationship_record("s1", 0, type="verified_chain_step",
                                  endpoints=["inv:s1:test:99"], source_refs=["src"],
                                  tier="observed", source="engine-derived",
                                  client_visibility="INTERNAL")
    with pytest.raises(ValueError):
        inv.add(sess, rel)


def test_verified_chain_step_rejected_when_hypothesis_tier():
    sess, tid, _ = _completed_positive_test_session()
    rel = inv.relationship_record(
        sess.sid, 5, type="verified_chain_step", endpoints=[tid],
        source_refs=[tid], test_ref=tid, tier="hypothesis", source="engine-derived",
        client_visibility="INTERNAL")
    with pytest.raises(ValueError, match="tier is hypothesis"):
        inv.add(sess, rel)


def test_verified_chain_step_rejected_when_ai_source():
    sess, tid, _ = _completed_positive_test_session()
    rel = inv.relationship_record(
        sess.sid, 5, type="verified_chain_step", endpoints=[tid],
        source_refs=[tid], test_ref=tid, tier="observed", source="ai-proposed",
        client_visibility="INTERNAL")
    with pytest.raises(ValueError, match="ai-proposed"):
        inv.add(sess, rel)


def test_verified_chain_step_rejected_without_completed_positive_test():
    # endpoints resolve (test exists) but the test is not completed -> rejected
    sess = _stub()
    tid = inv.add(sess, _test("s1", _seq=1))
    rel = inv.relationship_record(
        "s1", 0, type="verified_chain_step", endpoints=[tid],
        source_refs=[tid], test_ref=tid, tier="observed", source="engine-derived",
        client_visibility="INTERNAL")
    with pytest.raises(ValueError, match="no completed supporting test"):
        inv.add(sess, rel)


def test_verified_chain_step_rejected_when_evidence_not_resolvable():
    sess, tid, rid = _completed_positive_test_session()
    rel = inv.relationship_record(
        sess.sid, 5, type="verified_chain_step", endpoints=[tid],
        source_refs=[tid, rid], test_ref=tid, tier="observed", source="engine-derived",
        evidence_refs=["evid:%s:ev:99" % sess.sid], client_visibility="INTERNAL")
    with pytest.raises(ValueError, match="evidence refs do not resolve"):
        inv.add(sess, rel)


def test_verified_chain_step_rejected_when_evidence_empty():
    # Frozen requirement: 'evidence provenance is absent' must reject verified_chain_step.
    # An otherwise valid chain with explicit positive test but NO evidence -> rejected.
    sess, tid, _ = _completed_positive_test_session()
    rel = inv.relationship_record(
        sess.sid, 5, type="verified_chain_step", endpoints=[tid],
        source_refs=[tid], test_ref=tid, tier="observed", source="engine-derived",
        evidence_refs=[], client_visibility="INTERNAL")
    with pytest.raises(ValueError, match="requires evidence provenance"):
        inv.add(sess, rel)


def test_provenance_closure_invariant_closed_path():
    # PROVENANCE CLOSURE (patch §3): RelationshipRecord -> explicitly referenced
    # TestRecord -> explicitly referenced ResultRecord -> evidence_refs. Every link must
    # exist, belong to the same session, resolve, and satisfy its lifecycle state.
    sess, tid, rid = _completed_positive_test_session()
    evid = f"evid:{sess.sid}:ev:0"
    # closed path present exactly as described -> accepted
    rel = inv.relationship_record(
        sess.sid, 5, type="verified_chain_step", endpoints=[tid],
        source_refs=[tid, rid], test_ref=tid, tier="observed", source="engine-derived",
        evidence_refs=[evid], client_visibility="INTERNAL")
    cid = inv.add(sess, rel)
    stored = inv.read(sess, cid)
    assert stored["chain_step"] is True
    # the explicitly referenced TestRecord is completed, its ResultRecord resolves to
    # positive, and the relationship evidence resolves (the closed path exists)
    t = inv.read(sess, tid)
    assert t["status"] == "completed" and t["result_ref"] == rid
    r = inv.read(sess, rid)
    assert r["outcome"] == "positive"
    assert inv.resolve(sess, evid)["kind"] == "evidence"


def test_verified_chain_rejected_when_explicit_test_result_not_positive():
    # A completed test whose result is a negative state (tested_not_observed) can never
    # back a verified chain step - positivity is part of the provenance-closure lifecycle.
    sess = _stub("xn", evidence_records=[
        {"id": "evid:xn:ev:0", "finding_ref": None, "raw": "no injection marker"}])
    tid = inv.add(sess, _test("xn", _seq=1))
    inv.transition(sess, tid, "started", reason="engine started", by="engine-derived")
    res = inv.result_record("xn", 2, test_ref=tid, outcome="tested_not_observed",
                            negative_state="TESTED_NOT_OBSERVED",
                            source="engine-derived", client_visibility="CLIENT_SAFE")
    inv.complete_test(sess, tid, result_record=res, by="engine-derived")
    rel = inv.relationship_record(
        "xn", 3, type="verified_chain_step", endpoints=[tid],
        source_refs=[tid], test_ref=tid, tier="observed", source="engine-derived",
        evidence_refs=["evid:xn:ev:0"], client_visibility="INTERNAL")
    with pytest.raises(ValueError, match="no completed supporting test"):
        inv.add(sess, rel)


def test_verified_chain_never_borrows_unrelated_positive_test():
    # Cross-contamination (patch §4): the existence of an unrelated completed positive
    # test (Test A) in the same assessment must have ZERO effect on another verified
    # chain claim (Relationship B) that does not explicitly reference it.
    sid = "xc1"
    sess = _stub(sid, evidence_records=[
        {"id": f"evid:{sid}:ev:0", "finding_ref": None, "raw": "evidence A"},
        {"id": f"evid:{sid}:ev:1", "finding_ref": None, "raw": "evidence B"},
    ])
    # Test A: completed, positive, evidence A
    tid = inv.add(sess, _test(sid, _seq=1))
    inv.transition(sess, tid, "started", reason="engine started", by="engine-derived")
    res_a = inv.result_record(sid, 2, test_ref=tid, outcome="positive",
                              evidence_refs=[f"evid:{sid}:ev:0"],
                              source="engine-derived", client_visibility="CLIENT_SAFE")
    inv.complete_test(sess, tid, result_record=res_a, by="engine-derived")

    # Relationship B: valid endpoints, non-hypothesis, engine-derived, evidence B - but
    # does NOT reference Test A. The unrelated Test A must have zero effect.
    rel_b = inv.relationship_record(
        sid, 3, type="verified_chain_step", endpoints=[tid],
        source_refs=[f"evid:{sid}:ev:1"], tier="observed", source="engine-derived",
        evidence_refs=[f"evid:{sid}:ev:1"], client_visibility="INTERNAL")
    with pytest.raises(ValueError, match="no completed supporting test"):
        inv.add(sess, rel_b)

    # Relationship C: same setup, explicitly references Test A, evidence refs valid ->
    # accepted (provenance path is closed).
    rel_c = inv.relationship_record(
        sid, 4, type="verified_chain_step", endpoints=[tid],
        source_refs=[tid], test_ref=tid, tier="observed", source="engine-derived",
        evidence_refs=[f"evid:{sid}:ev:1"], client_visibility="INTERNAL")
    cid = inv.add(sess, rel_c)
    assert inv.read(sess, cid)["chain_step"] is True

    # Relationship D: references Test A but evidence_refs=[] -> rejected.
    rel_d = inv.relationship_record(
        sid, 5, type="verified_chain_step", endpoints=[tid],
        source_refs=[tid], test_ref=tid, tier="observed", source="engine-derived",
        evidence_refs=[], client_visibility="INTERNAL")
    with pytest.raises(ValueError, match="requires evidence provenance"):
        inv.add(sess, rel_d)


def test_prerequisite_downgraded_to_non_verified_when_unmet():
    # prerequisite_for/enables with chain_step=True but no backing -> downgraded, not
    # rejected, and never silently preserves verified_chain_step semantics.
    sess, tid, _ = _completed_positive_test_session()
    rel = inv.relationship_record(
        sess.sid, 5, type="prerequisite_for", endpoints=[tid],
        source_refs=[tid], test_ref=tid, tier="hypothesis", source="engine-derived",
        chain_step=True, client_visibility="INTERNAL")
    rid = inv.add(sess, rel)
    stored = inv.read(sess, rid)
    assert stored["chain_step"] is False
    assert "chain_step_downgraded" in stored
    assert stored["type"] == "prerequisite_for"          # linkage kept, verification dropped


# ---- §5: test lifecycle authority ----
def test_test_cannot_jump_planned_to_completed_via_transition():
    sess = _stub()
    tid = inv.add(sess, _test("s1", _seq=1))
    with pytest.raises(ValueError, match="complete_test"):
        inv.transition(sess, tid, "completed", by="engine-derived")


def test_complete_test_requires_started_or_authorized():
    sess = _stub()
    tid = inv.add(sess, _test("s1", _seq=1))               # planned
    res = inv.result_record("s1", 2, test_ref=tid, outcome="positive",
                            source="engine-derived", client_visibility="CLIENT_SAFE")
    with pytest.raises(ValueError, match="'started' or 'authorized'"):
        inv.complete_test(sess, tid, result_record=res)
    assert inv.read(sess, tid)["status"] == "planned"      # unchanged


def test_ai_proposed_cannot_attest_test_execution():
    # AI may propose a test, but neither a status assignment nor completion can be
    # attributed to AI attestation of runtime execution.
    sess = _stub()
    t = inv.test_record("s1", 0, operation="probe", status="planned",
                        source="ai-proposed", client_visibility="CLIENT_SAFE")
    tid = inv.add(sess, t)
    with pytest.raises(ValueError, match="complete_test"):
        inv.transition(sess, tid, "completed", by="ai-proposed")
    # even if an execution state were reached, the AI-authored test still needs the
    # runtime engine path; a bare assignment cannot complete it
    inv.transition(sess, tid, "started", by="engine-derived")
    with pytest.raises(ValueError, match="complete_test"):
        inv.transition(sess, tid, "completed", by="ai-proposed")
    assert inv.read(sess, tid)["status"] == "started"


# ---- §6: result orphan rule ----
def test_result_not_client_safe_without_existing_matching_test():
    with _with_investigate(True):
        sess = _stub()
        # valid factory but test_ref does not resolve in the session
        r = inv.result_record("s1", 0, test_ref="inv:s1:test:99", outcome="positive",
                              source="engine-derived", client_visibility="CLIENT_SAFE")
        assert inv.effective_visibility(sess, r) == "INTERNAL"


def test_execution_derived_positive_result_requires_completed_test():
    with _with_investigate(True):
        sess = _stub()
        tid = inv.add(sess, _test("s1", _seq=1))           # planned, not completed
        r = inv.result_record("s1", 2, test_ref=tid, outcome="positive",
                              source="engine-derived", client_visibility="CLIENT_SAFE")
        assert inv.effective_visibility(sess, r) == "INTERNAL"


def test_grounded_result_with_completed_test_is_client_safe():
    with _with_investigate(True):
        sess, tid, rid = _completed_positive_test_session("s1")
        r = inv.result_record("s1", 2, test_ref=tid, outcome="positive",
                              source="engine-derived", client_visibility="CLIENT_SAFE")
        # the completed test is present and the result ref matches
        assert inv.effective_visibility(sess, inv.read(sess, rid)) == "CLIENT_SAFE"

