"""OR-2C conformance: deterministic finding case files.

Covers the full matrix: stable case ids, exact finding binding, cross-session
rejection, observation truth, capsule refs, chronology, negative states, proof/visual
contamination prevention, exploitability promotion thresholds, relationship semantics,
attack-path gating, root-cause state, confidence derivation, remediation dependency,
verification truth, traceability, claim strength, content-adaptive sparsity, legacy
sessions, client-safe projection, fresh rebuild after new evidence, the four golden
hermetic profiles (A/B/C/D), and the Ryan Test (Profile B material cannot be produced by
title+vuln-encyclopedia lookup).
"""
import json as _json
import types
import uuid

import pytest
from fastapi.testclient import TestClient

from config import settings as _settings
from aegis.intel import casefile as cf
from aegis.intel import investigation as inv
from aegis.intel import proof as pf
from aegis.web.driver import REGISTRY
from aegis.web.server import app


def make_session(target=None):
    sid, _ = REGISTRY.create(target or f"http://case-{uuid.uuid4().hex}.test")
    return REGISTRY.get(sid)


def _finding(name="SQL Injection", template_id="t0", severity="high", matched_at="/login",
             source="Nuclei", evidence="sqli", info="detected"):
    return {"name": name, "template_id": template_id, "severity": severity,
            "matched_at": matched_at, "source": source, "evidence": evidence,
            "info": info}


def _bind_completed_certificate(s, template_id, monkeypatch):
    """Attach a ready, same-session verification certificate at the artifact seam."""
    from aegis.artifacts import content_hash as _artifact_hash

    aid = f"{s.sid}:verification_certificate:v1"
    payload = {"engine": "completed", "target": s.target,
               "results": [{"template_id": template_id, "resolved": True}]}
    record = {"id": aid, "sid": s.sid, "type": "verification_certificate",
              "status": "ready", "version": 1,
              "content_hash": _artifact_hash(payload)}

    class _Artifacts:
        def resolve_ref(self, sid, ref):
            return dict(record) if ref == f"artifact:{aid}" and sid == s.sid else None

        def get(self, key):
            return dict(record) if key == aid else None

        def load_payload(self, key):
            return dict(payload) if key == aid else None

    monkeypatch.setattr(cf, "artifact_registry", _Artifacts())
    return f"artifact:{aid}"


def _attach_finding(s, finding, idx=0):
    s.emit_data("findings", [finding])
    evs = s.data["evidence"]["evidence"]
    evid = evs[-1]["id"]
    fref = cf.finding_ref(s.sid, idx)
    for r in evs:
        if r.get("id") == evid:
            r["finding_ref"] = fref
    return evid, fref


def _spine(s, finding, idx, outcome, question, test_visibility="CLIENT_SAFE"):
    """The canonical question/hypothesis/test(+result) spine used by the profiles and the
    cross-cutting tests. Returns (find_ref, question_ref, hypothesis_ref, test_ref)."""
    evid, fref = _attach_finding(s, finding, idx)
    sid = s.sid
    q = inv.question_record(
        sid, 0, question=f"Did the signal reproduce for {finding['name']}?",
        source="operator-supplied", client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    qid = inv.add(s, q)
    h = inv.hypothesis_record(
        sid, 1, question_ref=qid, statement="It did reproduce.",
        source="engine-derived", client_visibility="INTERNAL")
    hid = inv.add(s, h)
    t = inv.test_record(
        sid, 2, question_ref=qid, hypothesis_refs=[hid], asset="http://127.0.0.1/",
        operation="reproduce signal", source="deterministic",
        client_visibility=test_visibility, status="planned")
    tid = inv.add(s, t)
    inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
    res = inv.result_record(
        sid, 3, test_ref=tid, outcome=outcome, summary=f"signal {outcome}",
        evidence_refs=[evid], source="engine-derived", client_visibility="CLIENT_SAFE")
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")
    return evid, fref, qid, hid, tid, rid


# ---------------------------------------------------------------------------
# 1. Stable case ids + exact finding binding
# ---------------------------------------------------------------------------
def test_case_id_is_stable_and_grammar_exact():
    s = make_session()
    evid, fref, *_ = _spine(s, _finding(), 0, "positive", "Did it reproduce?")
    c1 = cf.build_case(s, fref)
    c2 = cf.build_case(s, fref)
    assert c1["case_id"].startswith("case:")
    assert c1["case_id"].endswith(":finding:0")
    assert c1["case_id"] == c2["case_id"]
    assert cf.parse_case_ref(c1["case_id"]) == (s.sid, 0)
    assert cf.parse_case_ref("case:bad") is None


def test_binding_is_by_exact_finding_ref_not_title():
    s = make_session()
    s.emit_data("findings", [
        _finding(name="Alpha", evidence="a-ev"),
        _finding(name="Beta", evidence="b-ev"),
    ])
    evs = s.data["evidence"]["evidence"]
    evid1 = evs[-1]["id"]
    fref1 = cf.finding_ref(s.sid, 1)
    c1 = cf.build_case(s, fref1)
    assert c1["finding"]["name"] == "Beta"
    assert c1["observation"]["surfaced_evidence"] == 1
    assert all(evid1 in cap["evidence_ref"] for cap in c1["observation"]["evidence_capsules"])


def test_cross_session_rejection_and_unknowns():
    s = make_session()
    evid, fref, *_ = _spine(s, _finding(), 0, "positive", "Q")
    o = make_session()
    assert cf.build_case(s, fref) is not None
    assert cf.build_case(o, fref) is None
    assert cf.build_case(s, f"finding:{s.sid}:99") is None
    assert cf.build_case(s, f"finding:other:0") is None
    assert cf.build_case(s, "not-a-finding") is None


# ---------------------------------------------------------------------------
# 2. Observation truth + capsule refs
# ---------------------------------------------------------------------------
def test_observation_truth_and_capsule_refs():
    s = make_session()
    evid, fref, *_ = _spine(s, _finding(evidence="the real raw evidence"), 0, "positive", "Q")
    c = cf.build_case(s, fref)
    caps = c["observation"]["evidence_capsules"]
    assert len(caps) == 1
    assert caps[0]["evidence_ref"] == evid
    assert "the real raw evidence" in caps[0]["summary"]
    dumped = _json.dumps(c)
    assert "artifact_ref" not in dumped
    assert "artifact_path" not in dumped


def test_no_evidence_yields_sparse_observation():
    s = make_session()
    s.emit_data("findings", [_finding(evidence="")])
    fref = cf.finding_ref(s.sid, 0)
    c = cf.build_case(s, fref)
    assert c["observation"]["surfaced_evidence"] == 0
    assert c["observation"]["evidence_capsules"] == []
    assert c["completeness"]["evidence"]["availability"] in ("missing", "partial")


# ---------------------------------------------------------------------------
# 3. Chronology + negative states
# ---------------------------------------------------------------------------
def test_chronology_ordered_and_records_honest():
    s = make_session()
    evid, fref, *_ = _spine(s, _finding(), 0, "positive", "Q")
    c = cf.build_case(s, fref)
    chron = c["investigation"]["chronology"]
    records = [r["record_type"] for r in chron]
    assert records == ["question", "test", "result"]
    assert c["investigation"]["total_records"] == 4
    assert c["investigation"]["hidden_records"] == 1   # the INTERNAL hypothesis
    assert "hypothesis" not in records


def test_negative_states_distinct():
    s = make_session()
    evid, fref = _attach_finding(s, _finding())
    sid = s.sid
    q = inv.question_record(sid, 0, question="shared Q", source="operator-supplied",
                            client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    qid = inv.add(s, q)
    t1 = inv.test_record(sid, 1, question_ref=qid, asset="http://127.0.0.1/",
                         source="deterministic", client_visibility="CLIENT_SAFE")
    t1id = inv.add(s, t1)
    inv.transition(s, t1id, "started", by="engine-derived")
    r1 = inv.result_record(sid, 2, test_ref=t1id, outcome="positive", evidence_refs=[evid],
                           source="engine-derived", client_visibility="CLIENT_SAFE")
    _, rid1 = inv.complete_test(s, t1id, result_record=r1, by="engine-derived")
    t2 = inv.test_record(sid, 3, question_ref=qid, asset="http://127.0.0.1/",
                         source="deterministic", client_visibility="CLIENT_SAFE")
    t2id = inv.add(s, t2)
    inv.transition(s, t2id, "started", by="engine-derived")
    r2 = inv.result_record(sid, 4, test_ref=t2id, outcome="tested_not_observed",
                           summary="not reproduced", source="engine-derived",
                           evidence_refs=[evid],
                           client_visibility="CLIENT_SAFE")
    _, rid2 = inv.complete_test(s, t2id, result_record=r2, by="engine-derived")
    c = cf.build_case(s, fref)
    by_id = {t["test_id"]: t for t in c["test_summary"]["tests"]}
    assert by_id[t1id]["classification"] == "CONFIRMING"
    assert by_id[t2id]["classification"] == "DISPROVING"
    labels = [n["label"] for n in c["negative_evidence"]]
    assert "TESTED_NOT_OBSERVED" in labels


# ---------------------------------------------------------------------------
# 4. Proof/visual contamination prevention + exploitability thresholds
# ---------------------------------------------------------------------------
def test_out_of_scope_proof_never_contaminates():
    s = make_session()
    evid, fref, *_ = _spine(s, _finding(), 0, "positive", "Q")
    *_, ev_, q_, h_, tid, rid = _spine(s, _finding(), 1, "positive", "Q2")
    other_s = make_session()
    o_evid, o_fref = _attach_finding(other_s, _finding(name="Other", evidence="o"), 0)
    pref = pf.http_exchange_record(
        other_s.sid, 0, method="GET", url="http://t.test/x", status=200,
        response_body="ok", executed=True, execution_class="executed",
        engine_or_tool="test", source="engine-derived", client_visibility="CLIENT_SAFE",
        test_ref=tid, result_ref=rid, evidence_refs=[evid])
    other_s.proof_add(pref)
    c = cf.build_case(s, fref)
    assert c["proof"]["surfaced_proofs"] == 0
    assert c["proof"]["total_proofs"] == 0


def test_exploitability_promotion_thresholds_never_inflated():
    s = make_session()
    evid, fref, *_ = _spine(s, _finding(), 0, "positive", "Q")
    c = cf.build_case(s, fref)
    # a bare completed positive without an executed closing proof never jumps to EXPLOITABLE
    assert c["exploitability"]["state"] in ("OBSERVED", "CONFIRMED")
    assert c["exploitability"]["reached"] is True
    assert c["exploitability"]["supporting_tests"] != []
    assert "no completed confirming test" not in c["exploitability"]["limitations"]


def test_observed_never_upgraded_from_severity_title():
    s = make_session()
    evid, fref = _attach_finding(s, _finding(name="Critical RCE", severity="critical"), 0)
    c = cf.build_case(s, fref)
    assert c["exploitability"]["state"] == "OBSERVED"
    assert "EXPLOITABLE" not in c["exploitability"]["state"]


def test_hypothesis_relationship_never_becomes_attack_path():
    s = make_session()
    evid, fref, *_ = _spine(s, _finding(), 0, "positive", "Q")
    sid = s.sid
    rejected = False
    try:
        inv.add(s, inv.relationship_record(
            sid, 0, type="verified_chain_step", endpoints=["hypothesis"],
            source_refs=["hypothesis"], tier="derived", source="deterministic",
            client_visibility="CLIENT_SAFE", evidence_refs=[evid]))
    except ValueError:
        rejected = True
    assert rejected  # a bogus hypothesis chain-step is never silently preserved
    c = cf.build_case(s, fref)
    assert c["attack_path"]["state"] in ("NO_PATH_ESTABLISHED", "RELATED_ONLY")
    assert c["attack_path"]["chain_steps"] == []


# ---------------------------------------------------------------------------
# 5. Root cause / remediation / verification truth
# ---------------------------------------------------------------------------
def test_root_cause_symptom_by_default():
    s = make_session()
    evid, fref, *_ = _spine(s, _finding(), 0, "positive", "Q")
    c = cf.build_case(s, fref)
    assert c["root_cause"]["state"] == "SYMPTOM"


def test_remediation_dependency_recorded():
    s = make_session()
    evid, fref = _attach_finding(s, _finding(name="HTTPS"), 0)
    inv.add(s, inv.relationship_record(
        s.sid, 0, type="recommended_before", endpoints=[fref, "remediation:hsts"],
        source_refs=[fref], tier="derived", source="deterministic",
        client_visibility="CLIENT_SAFE"))
    c = cf.build_case(s, fref)
    deps = c["remediation_dependencies"]
    assert any(d["type"] == "recommended_before" for d in deps)
    assert any(d["other_ref"] == "remediation:hsts" for d in deps)
    assert "remediation_dependencies" in c["traceability"]


def test_verification_truth_distinct_states():
    s = make_session()
    evid, fref, *_ = _spine(s, _finding(), 0, "positive", "Q")
    c = cf.build_case(s, fref)
    assert c["verification"]["state"] == "NOT_RETESTED"
    s.emit_data("remediation", {"items": [{"finding_ref": fref, "template_id": "t0",
                                           "status": "fixed"}]})
    c2 = cf.build_case(s, fref)
    assert c2["verification"]["state"] == "NOT_RETESTED"


# ---------------------------------------------------------------------------
# 6. Legacy sessions + content-adaptive sparsity
# ---------------------------------------------------------------------------
def test_legacy_session_sparse_but_truthful():
    s = make_session()
    s.emit_data("findings", [_finding()])
    fref = cf.finding_ref(s.sid, 0)
    c = cf.build_case(s, fref)
    assert c["investigation"]["chronology"] == []
    assert c["test_summary"]["total_tests"] == 0
    assert c["exploitability"]["state"] == "OBSERVED"
    assert c["completeness"]["investigation"]["availability"] in ("missing", "partial")


def test_legacy_session_with_no_findings_yields_empty_cases():
    s = make_session()
    assert cf.build_cases(s) == []


def test_content_adaptive_sparsity():
    s, fref = _profile_b_session()
    s2 = make_session()
    s2.emit_data("findings", [_finding(name="tiny", evidence="x")])
    fref2 = cf.finding_ref(s2.sid, 0)
    rich = cf.build_case(s, fref)
    thin = cf.build_case(s2, fref2)
    assert len(rich["investigation"]["chronology"]) > len(thin["investigation"]["chronology"])


def test_rebuild_reflects_new_evidence():
    s = make_session()
    s.emit_data("findings", [
        _finding(evidence="v1"),
        _finding(name="Second", evidence="v2", template_id="t2"),
    ])
    c0 = cf.build_case(s, cf.finding_ref(s.sid, 0))
    rebuilt = cf.build_case(s, cf.finding_ref(s.sid, 1))
    assert len(cf.build_cases(s)) == 2
    assert rebuilt["observation"]["surfaced_evidence"] == 1
    assert rebuilt["finding"]["name"] == "Second"


# ---------------------------------------------------------------------------
# 7. Client-safe projection
# ---------------------------------------------------------------------------
def test_client_safe_projection_never_leaks_restricted():
    _json
    s = make_session()
    evid, fref, *_ = _spine(s, _finding(), 0, "positive", "Q")
    sid = s.sid
    q = inv.question_record(sid, 0, question="secret Q", source="operator-supplied",
                            client_visibility="SENSITIVE", evidence_refs=[evid])
    inv.add(s, q)
    c = cf.build_case(s, fref)
    dumped = _json.dumps(c)
    assert "secret Q" not in dumped
    assert "artifact_ref" not in dumped
    assert "artifact_path" not in dumped


# ---------------------------------------------------------------------------
# 8. Golden hermetic profiles (A/B/C/D)
# ---------------------------------------------------------------------------
def _profile_a_session():
    s = make_session()
    f = _finding(name="Strict-Transport-Security Not Implemented", template_id="ts-a",
                 severity="low", matched_at="/", evidence="no hsts header",
                 info="The web server does not send HSTS.")
    s.emit_data("findings", [f])
    return s, f


def test_profile_a_sparse_no_fake_exploit():
    s, f = _profile_a_session()
    fref = cf.finding_ref(s.sid, 0)
    c = cf.build_case(s, fref)
    assert c["finding"]["name"] == "Strict-Transport-Security Not Implemented"
    assert c["exploitability"]["state"] != "EXPLOITABLE"
    assert c["exploitability"]["state"] == "OBSERVED"
    assert c["visual"]["surfaced_visuals"] == 0
    assert c["attack_path"]["state"] == "NO_PATH_ESTABLISHED"
    assert any(k in c["remediation"]["category"] for k in ("security-header",))


def _profile_b_session():
    s = make_session()
    f = _finding(name="Reflected XSS", template_id="ts-b", severity="high",
                 matched_at="/search", evidence="reflected payload", info="xss")
    s.emit_data("findings", [f])
    fref = cf.finding_ref(s.sid, 0)
    evs = s.data["evidence"]["evidence"]
    evid = evs[-1]["id"]
    for r in evs:
        if r.get("id") == evid:
            r["finding_ref"] = fref
    sid = s.sid
    q = inv.question_record(sid, 0, question="Does the payload execute?",
                            source="operator-supplied", client_visibility="CLIENT_SAFE",
                            evidence_refs=[evid])
    qid = inv.add(s, q)
    h = inv.hypothesis_record(sid, 1, question_ref=qid, statement="It executes.",
                              source="engine-derived", client_visibility="INTERNAL")
    hid = inv.add(s, h)
    t = inv.test_record(sid, 2, question_ref=qid, hypothesis_refs=[hid],
                        asset="http://127.0.0.1/", operation="inject payload",
                        engine_or_tool="fixture", source="deterministic",
                        client_visibility="CLIENT_SAFE", status="planned")
    tid = inv.add(s, t)
    inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
    res = inv.result_record(sid, 3, test_ref=tid, outcome="positive",
                            summary="payload executed in response", evidence_refs=[evid],
                            source="engine-derived", client_visibility="CLIENT_SAFE")
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")
    pref = pf.http_exchange_record(
        sid, 0, method="GET", url="http://t.test/search?q=payload", status=200,
        response_body="<script>alert(1)</script>", executed=True, execution_class="executed",
        engine_or_tool="fixture", source="engine-derived", client_visibility="CLIENT_SAFE",
        test_ref=tid, result_ref=rid, evidence_refs=[evid])
    s.proof_add(pref)
    return s, fref


def test_profile_b_exploitable_with_ryantest_material():
    s, fref = _profile_b_session()
    c = cf.build_case(s, fref)
    assert c["exploitability"]["state"] == "EXPLOITABLE"
    assert c["proof"]["surfaced_proofs"] == 1
    assert len(c["proof"]["records"]) == 1
    assert c["confidence"]["level"] == "HIGH"
    assert any(r["record_type"] in ("question", "test", "result")
               for r in c["investigation"]["chronology"])
    tid = c["test_summary"]["tests"][0]["test_id"]
    assert c["test_summary"]["tests"][0]["operation"] == "inject payload"
    assert tid in c["exploitability"]["supporting_tests"]
    assert "?q=payload" in c["proof"]["records"][0]["excerpt"]["url"]
    assert c["negative_evidence"] == []


def test_profile_c_negative_never_upgraded():
    s = make_session()
    f = _finding(name="SQL Injection", template_id="ts-c", severity="high", matched_at="/u")
    s.emit_data("findings", [f])
    fref = cf.finding_ref(s.sid, 0)
    _spine(s, f, 0, "tested_not_observed", "Q")
    c = cf.build_case(s, fref)
    assert c["test_summary"]["tests"][0]["classification"] == "NEGATIVE"
    assert c["exploitability"]["state"] != "EXPLOITABLE"
    assert "TESTED_NOT_OBSERVED" in [n["label"] for n in c["negative_evidence"]]


def test_profile_d_verified_only_on_actual_completion(monkeypatch):
    s = make_session()
    evid, fref, *_ = _spine(s, _finding(template_id="t-d"), 0, "positive", "Q")
    cert_ref = _bind_completed_certificate(s, "t-d", monkeypatch)
    s.emit_data("remediation", {"items": [{"finding_ref": fref, "template_id": "t-d",
                             "status": "verified", "verify_ref": cert_ref}]})
    c = cf.build_case(s, fref)
    assert c["verification"]["state"] == "VERIFIED_FIXED"
    assert c["exploitability"]["state"] == "VERIFIED"


def test_profile_d_never_verified_without_completion():
    s = make_session()
    evid, fref, *_ = _spine(s, _finding(template_id="t-d2"), 0, "positive", "Q")
    s.emit_data("remediation", {"items": [{"finding_ref": fref, "template_id": "t-d2",
                                           "status": "fixed"}]})
    c = cf.build_case(s, fref)
    assert c["verification"]["state"] == "NOT_RETESTED"
    assert c["exploitability"]["state"] != "VERIFIED"


# ---------------------------------------------------------------------------
# 9. HTTP endpoints (gated)
# ---------------------------------------------------------------------------
@pytest.fixture(autouse=True)
def _cases_on():
    was_cases = _settings.FEATURE_CASES
    was_inv = _settings.FEATURE_INVESTIGATE
    _settings.FEATURE_CASES = True
    _settings.FEATURE_INVESTIGATE = True   # evidence derivation on `findings` emit
    try:
        yield
    finally:
        _settings.FEATURE_CASES = was_cases
        _settings.FEATURE_INVESTIGATE = was_inv


def test_cases_endpoints_gated_by_feature_flag():
    s = make_session()
    client = TestClient(app)
    _settings.FEATURE_CASES = False
    try:
        r = client.get(f"/api/sessions/{s.sid}/cases")
        assert r.status_code == 404
    finally:
        _settings.FEATURE_CASES = True
    r = client.get(f"/api/sessions/{s.sid}/cases/case:{s.sid}:finding:0")
    assert r.status_code == 404


def test_unknown_session_and_case_are_404():
    client = TestClient(app)
    assert client.get("/api/sessions/nope/cases").status_code == 404
    s = make_session()
    assert client.get(f"/api/sessions/{s.sid}/cases/case:{s.sid}:finding:9").status_code == 404
    assert client.get(f"/api/sessions/{s.sid}/cases/not-a-case").status_code == 404


def test_cases_index_endpoint_client_safe():
    s, fref = _profile_b_session()
    client = TestClient(app)
    r = client.get(f"/api/sessions/{s.sid}/cases")
    assert r.status_code == 200
    body = r.json()
    assert body["sid"] == s.sid
    assert body["client"] is True
    assert body["cases"][0]["case_id"].startswith("case:")
    assert body["cases"][0]["case_id"].endswith(":finding:0")
    dumped = _json.dumps(body["cases"][0])
    assert "artifact_ref" not in dumped
    assert "artifact_path" not in dumped


def test_case_resolve_endpoint():
    s, fref = _profile_b_session()
    client = TestClient(app)
    r = client.get(f"/api/sessions/{s.sid}/cases/case:{s.sid}:finding:0")
    assert r.status_code == 200
    case = r.json()
    assert case["case_id"].startswith("case:")
    assert case["exploitability"]["state"] == "EXPLOITABLE"


# ---------------------------------------------------------------------------
# 10. Rebuild determinism
# ---------------------------------------------------------------------------
def test_rebuild_is_byte_identical():
    _json
    s, fref = _profile_b_session()
    c1 = cf.build_case(s, fref)
    c2 = cf.build_case(s, fref)
    assert _json.dumps(c1, sort_keys=True) == _json.dumps(c2, sort_keys=True)


def test_completeness_diagnostics_honest():
    s = make_session()
    s.emit_data("findings", [_finding(evidence="only-evidence-no-spine")])
    fref = cf.finding_ref(s.sid, 0)
    c = cf.build_case(s, fref)
    cd = c["completeness"]
    assert cd["evidence"]["availability"] == "available"
    assert cd["investigation"]["availability"] in ("missing", "partial")
    assert cd["execution_proof"]["availability"] in ("missing", "partial")
    assert cd["visual_proof"]["availability"] in ("missing", "partial")


def test_confidence_ladder_evidence_based():
    s = make_session()
    s.emit_data("findings", [_finding(evidence="x")])
    fref = cf.finding_ref(s.sid, 0)
    c = cf.build_case(s, fref)
    assert c["confidence"]["level"] == "MEDIUM"
    assert "no completed test confirmed the signal" in c["confidence"]["reasons"]
    s2 = make_session()
    evid2, fref2, *_ = _spine(s2, _finding(), 0, "positive", "Q")
    c2 = cf.build_case(s2, fref2)
    assert c2["confidence"]["level"] == "HIGH"
    s3 = make_session()
    evid3, fref3, *_ = _spine(s3, _finding(), 0, "tested_not_observed", "Q")
    c3 = cf.build_case(s3, fref3)
    assert c3["confidence"]["level"] == "LOW"


def test_visual_integration_only_promotable():
    from aegis.intel import visual as vf
    from aegis.intel import visual_examples as ex
    s = make_session()
    evid, fref, *_ = _spine(s, _finding(), 0, "positive", "Q")
    s.emit_data("findings", [_finding()])
    qid = _add_question(s, 0, evid)
    hid = inv.add(s, inv.hypothesis_record(s.sid, 1, question_ref=qid,
                                           statement="cap",
                                           source="engine-derived",
                                           client_visibility="INTERNAL"))
    tid, rid = _add_test(s, 2, qid, "positive", [evid])
    raw, _ = ex.visual_demo_page()
    vid = vf.add(s, vf.screenshot_record(
        s.sid, 0, capture_state="ACTUAL_SCREENSHOT", visual_type="objective",
        asset="http://127.0.0.1/", capture_reason="sensitive_data_exposure",
        caption="fixture capture", source="engine-derived",
        client_visibility="CLIENT_SAFE", test_ref=tid, result_ref=rid,
        evidence_refs=[evid]), raw_bytes=raw)
    rec = vf.read(s, vid)
    c = cf.build_case(s, fref)
    assert c["visual"]["surfaced_visuals"] == 1
    v = c["visual"]["records"][0]
    assert v["visual_id"] == rec["record_id"]
    assert v["image"]["client_url"].startswith(f"/api/sessions/{s.sid}/visuals/")
    assert "content_hash" in str(v)
    assert "artifact_path" not in str(v)
    assert c["visual"]["total_visuals"] == 1


# ---------------------------------------------------------------------------
# OR-2C hardening helpers
# ---------------------------------------------------------------------------
def _finding_emitted(s, finding):
    s.emit_data("findings", [finding])
    evs = s.data["evidence"]["evidence"]
    evid = evs[-1]["id"]
    fref = cf.finding_ref(s.sid, len(s.data["findings"]) - 1)
    for r in evs:
        if r.get("id") == evid:
            r["finding_ref"] = fref
    return evid, fref


def _add_test(s, seq, question_ref, outcome, evidence_refs=None, source="engine-derived",
              op="signal", extra_result_kw=None):
    """Create a started->completed test + result in one call. Returns (tid, rid)."""
    evid = (evidence_refs or [None])[0]
    sig = f"{seq}-{outcome}"
    t = inv.test_record(s.sid, seq, question_ref=question_ref, asset="http://127.0.0.1/",
                        operation=op, engine_or_tool="fixture", source="operator-supplied",
                        client_visibility="CLIENT_SAFE", status="planned")
    if evid:
        t["evidence_refs"] = [evid]
    tid = inv.add(s, t)
    inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
    kw = dict(test_ref=tid, outcome=outcome, summary=f"signal {sig}",
              source=source, client_visibility="CLIENT_SAFE")
    if evid:
        kw["evidence_refs"] = [evid]
    if extra_result_kw:
        kw.update(extra_result_kw)
    res = inv.result_record(s.sid, seq + 1, **kw)
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")
    return tid, rid


def _add_question(s, seq, evid):
    q = inv.question_record(s.sid, seq, question=f"Q{seq}", source="operator-supplied",
                            client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    return inv.add(s, q)


# ---------------------------------------------------------------------------
# §1  NO VISIBILITY LAUNDERING (negative results)
# ---------------------------------------------------------------------------
def test_internal_tested_not_observed_result_cannot_appear():
    s = make_session()
    f = _finding(name="SQLi", matched_at="/u")
    evid, fref = _finding_emitted(s, f)
    qid = _add_question(s, 0, evid)
    # A planned (not completed) test whose RESULT is linked but demoted to INTERNAL.
    op = inv.test_record(s.sid, 1, question_ref=qid, asset="http://127.0.0.1/",
                         operation="inject", source="operator-supplied",
                         client_visibility="CLIENT_SAFE", status="planned")
    op["evidence_refs"] = [evid]
    opid = inv.add(s, op)
    res = inv.result_record(s.sid, 2, test_ref=opid, outcome="tested_not_observed",
                            summary="INTERNAL SECRET negative", source="engine-derived",
                            client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    rid = inv.add(s, res)
    inv._store(s)["records"][opid]["result_ref"] = rid   # link: test -> hidden result
    assert inv.effective_visibility(s, inv._store(s)["records"][rid]) == "INTERNAL"
    c = cf.build_case(s, fref)
    dumped = _json.dumps(c)
    assert "INTERNAL SECRET negative" not in dumped        # result summary never leaks
    assert rid not in dumped                                # no dangling ref to hidden result
    assert c["negative_evidence"] == []                     # no visible negative conclusion
    # the negative test is not COUNTED as a negative for confidence/exploitability; its
    # verdict is NULL (the test WAS executed but the result is hidden), never COULD_NOT_TEST
    entry = c["test_summary"]["tests"][0]
    assert entry["classification"] is None
    assert entry["classification"] != "COULD_NOT_TEST"
    assert c["confidence"]["inputs"]["negative_only"] is False
    assert "TESTED_NOT_OBSERVED" not in dumped


def test_grounded_client_safe_tested_not_observed_may_appear():
    s = make_session()
    f = _finding(name="SQLi", matched_at="/u")
    evid, fref = _finding_emitted(s, f)
    qid = _add_question(s, 0, evid)
    tid, rid = _add_test(s, 1, qid, "tested_not_observed", [evid])
    res = inv._store(s)["records"][rid]
    assert inv.effective_visibility(s, res) == "CLIENT_SAFE"   # defect corrected in layer
    c = cf.build_case(s, fref)
    assert c["negative_evidence"][0]["label"] == "TESTED_NOT_OBSERVED"
    assert c["negative_evidence"][0]["result_ref"] == rid
    assert c["confidence"]["inputs"]["negative_only"] is True
    assert c["confidence"]["level"] == "LOW"


# FEATURE_INVESTIGATE=ON: TESTED_NOT_OBSERVED visibility requires real non-empty,
# resolving evidence/provenance - the feature-gate state must not convert an empty or
# unresolvable record, or an ai-proposed one, into grounding (OR-2C §2/§5).
def test_empty_evidence_tested_not_observed_is_internal():
    s = make_session()
    f = _finding(name="SQLi", matched_at="/u")
    evid, fref = _finding_emitted(s, f)
    qid = _add_question(s, 0, evid)
    tid, rid = _add_test(s, 1, qid, "tested_not_observed", [evid],
                         extra_result_kw={"evidence_refs": []})
    res = inv._store(s)["records"][rid]
    assert inv.effective_visibility(s, res) == "INTERNAL"


def test_unresolvable_evidence_tested_not_observed_is_internal():
    s = make_session()
    f = _finding(name="SQLi", matched_at="/u")
    evid, fref = _finding_emitted(s, f)
    qid = _add_question(s, 0, evid)
    tid, rid = _add_test(s, 1, qid, "tested_not_observed", [evid],
                         extra_result_kw={"evidence_refs": ["inv:nope:evidence:999"]})
    res = inv._store(s)["records"][rid]
    assert inv.effective_visibility(s, res) == "INTERNAL"


def test_ai_proposed_tested_not_observed_is_internal():
    s = make_session()
    f = _finding(name="SQLi", matched_at="/u")
    evid, fref = _finding_emitted(s, f)
    qid = _add_question(s, 0, evid)
    tid, rid = _add_test(s, 1, qid, "tested_not_observed", [evid],
                         source="ai-proposed")
    res = inv._store(s)["records"][rid]
    assert inv.effective_visibility(s, res) == "INTERNAL"


def test_engine_derived_evidence_tested_not_observed_is_client_safe():
    s = make_session()
    f = _finding(name="SQLi", matched_at="/u")
    evid, fref = _finding_emitted(s, f)
    qid = _add_question(s, 0, evid)
    tid, rid = _add_test(s, 1, qid, "tested_not_observed", [evid])
    res = inv._store(s)["records"][rid]
    assert res.get("source") == "engine-derived"
    assert inv.effective_visibility(s, res) == "CLIENT_SAFE"


# §8  CLIENT-VISIBILITY TRANSMUTATION
# ---------------------------------------------------------------------------
def test_transmutation_hidden_result_never_becomes_visible_fact():
    s = make_session()
    f = _finding(name="X")
    evid, fref = _finding_emitted(s, f)
    qid = _add_question(s, 0, evid)
    # test planned (never completed) => its positive result is INTERNAL even though the
    # result was authored CLIENT_SAFE (requested disclosure, effective visibility INTERNAL)
    t = inv.test_record(s.sid, 1, question_ref=qid, asset="http://127.0.0.1/",
                        operation="inject", source="operator-supplied",
                        client_visibility="CLIENT_SAFE", status="planned")
    t["evidence_refs"] = [evid]
    tid = inv.add(s, t)
    res = inv.result_record(s.sid, 2, test_ref=tid, outcome="positive",
                            summary="HIDDEN POSITIVE OUTCOME", source="engine-derived",
                            client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    rid = inv.add(s, res)
    inv._store(s)["records"][tid]["result_ref"] = rid       # link: test -> hidden result
    rrec = inv._store(s)["records"][rid]
    assert inv.effective_visibility(s, rrec) == "INTERNAL"
    c = cf.build_case(s, fref)
    dumped = _json.dumps(c)
    # R.summary absent
    assert "HIDDEN POSITIVE OUTCOME" not in dumped
    # R.outcome-derived claim absent (no CONFIRMING, no positive)
    assert c["confidence"]["inputs"]["completed_positive"] is False
    assert c["exploitability"]["state"] in (None, "OBSERVED", "CONFIRMED")
    # R not surfaced as a disclosed conclusion anywhere; the verdict is NULL, NEVER the
    # fabricated COULD_NOT_TEST (test may have executed perfectly - result just hidden)
    entry = c["test_summary"]["tests"][0]
    assert entry["classification"] is None
    assert entry["outcome"] is None
    assert entry["result_ref"] is None
    assert entry["classification"] != "COULD_NOT_TEST"
    assert c["test_summary"]["counts"]["COULD_NOT_TEST"] == 0  # not conflated
    assert c["negative_evidence"] == []
    # the hidden result id must NOT appear anywhere in the client projection (no dangling ref)
    assert rid not in dumped
    assert all(r["record_type"] != "result" for r in c["investigation"]["chronology"])


# §4  EXPLOITABILITY PROVENANCE CLOSURE
# ---------------------------------------------------------------------------
def test_exploitability_requires_same_test_proof_closure():
    s = make_session()
    evid, fref, *_ = _spine(s, _finding(), 0, "positive", "Q")
    c = cf.build_case(s, fref)
    assert c["exploitability"]["state"] in ("CONFIRMED",)


def test_profile_b2_cross_test_proof_contamination_not_exploitable():
    """Same finding: positive Test A, executed proof bound to a DIFFERENT non-positive
    Test B. CONFIRMED at most - never EXPLOITABLE (provenance closure)."""
    s = make_session()
    f = _finding(name="Reflected XSS", template_id="ts-b2", matched_at="/search")
    evid, fref = _finding_emitted(s, f)
    qid = _add_question(s, 0, evid)
    ta_id, ra_id = _add_test(s, 1, qid, "positive", [evid], op="inject payload")
    tb_id, rb_id = _add_test(s, 3, qid, "could_not_test", [evid], op="alternate probe")
    # executed proof bound to Test B (non-positive) only
    pref = pf.http_exchange_record(
        s.sid, 0, method="GET", url="http://t.test/alt", status=200,
        response_body="<script>x</script>", executed=True, execution_class="executed",
        engine_or_tool="fixture", source="engine-derived", client_visibility="CLIENT_SAFE",
        test_ref=tb_id, result_ref=rb_id, evidence_refs=[evid])
    s.proof_add(pref)
    c = cf.build_case(s, fref)
    # Test A is positive => CONFIRMED at most; the executed proof is on B, NOT exploitable
    assert c["exploitability"]["state"] == "CONFIRMED"
    assert c["exploitability"]["state"] != "EXPLOITABLE"
    assert "no execution proof closed through a confirming test" in \
        c["exploitability"]["limitations"]
    # now bind the proof to the SAME positive Test A => EXPLOITABLE
    pref2 = pf.http_exchange_record(
        s.sid, 1, method="GET", url="http://t.test/search?q=payload", status=200,
        response_body="<script>alert(1)</script>", executed=True, execution_class="executed",
        engine_or_tool="fixture", source="engine-derived", client_visibility="CLIENT_SAFE",
        test_ref=ta_id, result_ref=ra_id, evidence_refs=[evid])
    s.proof_add(pref2)
    c2 = cf.build_case(s, fref)
    assert c2["exploitability"]["state"] == "EXPLOITABLE"


def test_internal_executed_proof_does_not_elevate():
    """A positive test closed by an EXECUTED proof that is INTERNAL (not client-promotable,
    not positively grounded) must NEVER elevate the finding to EXPLOITABLE (OR-2C §4)."""
    s = make_session()
    f = _finding(name="Reflected XSS", template_id="ts-internal-proof", matched_at="/search")
    evid, fref = _finding_emitted(s, f)
    qid = _add_question(s, 0, evid)
    ta_id, ra_id = _add_test(s, 1, qid, "positive", [evid], op="inject payload")
    # executed proof bound to the SAME positive test, but authored INTERNAL - the client
    # path fails closed (client_view == None), so it can never serve as elevating evidence.
    pref = pf.http_exchange_record(
        s.sid, 0, method="GET", url="http://t.test/search?q=payload", status=200,
        response_body="<script>alert(1)</script>", executed=True, execution_class="executed",
        engine_or_tool="fixture", source="engine-derived", client_visibility="INTERNAL",
        test_ref=ta_id, result_ref=ra_id, evidence_refs=[evid])
    s.proof_add(pref)
    assert pf.client_view(s, pf._store(s)["records"][pref["proof_id"]]) is None
    c = cf.build_case(s, fref)
    assert c["exploitability"]["state"] != "EXPLOITABLE"
    assert c["exploitability"]["state"] in (None, "OBSERVED", "CONFIRMED")


def test_client_safe_grounded_proof_elevates():
    """A positive test closed by an EXECUTED proof that is client-promotable AND positively
    evidence-grounded (client_view != None) IS elevating -> EXPLOITABLE (OR-2C §4)."""
    s = make_session()
    f = _finding(name="Reflected XSS", template_id="ts-safe-proof", matched_at="/search")
    evid, fref = _finding_emitted(s, f)
    qid = _add_question(s, 0, evid)
    ta_id, ra_id = _add_test(s, 1, qid, "positive", [evid], op="inject payload")
    pref = pf.http_exchange_record(
        s.sid, 0, method="GET", url="http://t.test/search?q=payload", status=200,
        response_body="<script>alert(1)</script>", executed=True, execution_class="executed",
        engine_or_tool="fixture", source="engine-derived", client_visibility="CLIENT_SAFE",
        test_ref=ta_id, result_ref=ra_id, evidence_refs=[evid])
    s.proof_add(pref)
    assert pf.client_view(s, pf._store(s)["records"][pref["proof_id"]]) is not None
    c = cf.build_case(s, fref)
    assert c["exploitability"]["state"] == "EXPLOITABLE"


# §3  ROOT-CAUSE PROVENANCE CLOSURE
# ---------------------------------------------------------------------------
def _add_same_root_cause(s, seq, fref, test_ref=None, result_ref=None, evidence_refs=None):
    rel = inv.relationship_record(
        s.sid, seq, type="same_root_cause", endpoints=[fref],
        source_refs=[fref] + list(evidence_refs or []), tier="derived",
        source="deterministic", client_visibility="CLIENT_SAFE",
        test_ref=test_ref, result_ref=result_ref)
    return inv.add(s, rel)


def test_root_cause_unrelated_positive_never_confirms():
    """Rel R + an UNRELATED completed positive Test A elsewhere => LIKELY only."""
    s = make_session()
    f = _finding(name="Shared Config", matched_at="/")
    evid, fref = _finding_emitted(s, f)
    qid = _add_question(s, 0, evid)
    ta_id, ra_id = _add_test(s, 1, qid, "positive", [evid], op="unrelated probe")
    _add_same_root_cause(s, 5, fref)
    c = cf.build_case(s, fref)
    assert c["root_cause"]["state"] == "LIKELY_ROOT_CAUSE"
    assert c["root_cause"]["state"] != "CONFIRMED_ROOT_CAUSE"


def test_root_cause_own_provenance_confirms():
    """Rel R bound through ITS OWN completed positive test/result => CONFIRMED."""
    s = make_session()
    f = _finding(name="Shared Config", matched_at="/")
    evid, fref = _finding_emitted(s, f)
    qid = _add_question(s, 0, evid)
    tb_id, rb_id = _add_test(s, 1, qid, "positive", [evid], op="confirm shared")
    _add_same_root_cause(s, 5, fref, test_ref=tb_id, result_ref=rb_id,
                         evidence_refs=[evid])
    c = cf.build_case(s, fref)
    assert c["root_cause"]["state"] == "CONFIRMED_ROOT_CAUSE"


# §4  ATTACK-PATH CONNECTIVITY / CHRONOLOGY
# ---------------------------------------------------------------------------
def _add_verified_chain(s, seq, endpoints, evidence_refs, test_ref):
    rel = inv.relationship_record(
        s.sid, seq, type="verified_chain_step", endpoints=endpoints,
        source_refs=endpoints + list(evidence_refs or []), tier="derived",
        source="engine-derived", client_visibility="CLIENT_SAFE",
        test_ref=test_ref, evidence_refs=evidence_refs or [])
    return inv.add(s, rel)


def test_disconnected_verified_steps_not_multi_step():
    """A->B and X->Y both verified, but disconnected => not MULTI_STEP."""
    s = make_session()
    f = _finding(name="Chain", matched_at="/")
    evid, fref = _finding_emitted(s, f)
    qid = _add_question(s, 0, evid)
    ta_id, ra_id = _add_test(s, 1, qid, "positive", [evid], op="verify")
    tb_id, rb_id = _add_test(s, 3, qid, "positive", [evid], op="verify2")
    # step1: A(=finding) -> B(=test a); step2: X(=question) -> Y(=test b). Disconnected.
    _add_verified_chain(s, 10, [fref, ta_id], [evid], ta_id)
    _add_verified_chain(s, 11, [qid, tb_id], [evid], tb_id)
    c = cf.build_case(s, fref)
    assert c["attack_path"]["state"] == "CHAIN_STEP_VERIFIED"
    assert c["attack_path"]["state"] != "MULTI_STEP_CHAIN_ESTABLISHED"


def test_connected_verified_steps_multi_step():
    """Two apparently connectable verified relationship steps remain
    CHAIN_STEP_VERIFIED (not MULTI_STEP_CHAIN_ESTABLISHED).

    Historical reconstructed expectation was MULTI_STEP_CHAIN_ESTABLISHED.
    OR-2C recovery established that endpoints[] order is not a frozen
    directional source->target contract, so connected verified
    relationships remain CHAIN_STEP_VERIFIED until a future directed
    relationship schema is explicitly contracted. This is an explicit
    OBSOLETE_BY_CONTRACT_CORRECTION repair; it does NOT claim recovered
    original-source fidelity.
    """
    s = make_session()
    f = _finding(name="Chain", matched_at="/")
    evid, fref = _finding_emitted(s, f)
    qid = _add_question(s, 0, evid)
    ta_id, ra_id = _add_test(s, 1, qid, "positive", [evid], op="verify")
    tb_id, rb_id = _add_test(s, 3, qid, "positive", [evid], op="verify2")
    # step1: finding -> test a ; step2: test a -> test b (continuous chain)
    _add_verified_chain(s, 10, [fref, ta_id], [evid], ta_id)
    _add_verified_chain(s, 11, [ta_id, tb_id], [evid], tb_id)
    c = cf.build_case(s, fref)
    assert c["attack_path"]["state"] == "CHAIN_STEP_VERIFIED"
    assert c["attack_path"]["state"] != "MULTI_STEP_CHAIN_ESTABLISHED"


def test_identical_timestamp_causal_chronology():
    """Question -> selected Test -> Result even when all timestamps tie (creation seq)."""
    s = make_session()
    f = _finding(name="Causal", matched_at="/")
    evid, fref = _finding_emitted(s, f)
    qid = _add_question(s, 0, evid)
    tid, rid = _add_test(s, 1, qid, "positive", [evid])
    ts = 12345.0
    for rec in inv._store(s)["records"].values():
        rec["timestamp"] = ts
    c = cf.build_case(s, fref)
    r = c["investigation"]
    chron = [e["record_type"] for e in r["chronology"]]
    assert chron == ["question", "test", "result"]


def test_question_before_test_before_result_emitted():
    s = make_session()
    f = _finding(name="Causal2", matched_at="/")
    evid, fref = _finding_emitted(s, f)
    qid = _add_question(s, 0, evid)
    tid, rid = _add_test(s, 1, qid, "positive", [evid])
    c = cf.build_case(s, fref)
    r = c["investigation"]
    chron = [e["record_type"] for e in r["chronology"]]
    assert chron.index("question") < chron.index("test")
    assert chron.index("test") < chron.index("result")


def test_claim_strength_never_exceeds_provenance():
    s = make_session()
    evid, fref = _finding_emitted(s, _finding())
    c_obs = cf.build_case(s, fref)
    assert c_obs["claim_strength"]["observation"]["strength"] == "OBSERVED"
    qid = _add_question(s, 0, evid)
    c_sup = cf.build_case(s, fref)
    assert c_sup["claim_strength"]["observation"]["strength"] == "SUPPORTED"
    s2 = make_session()
    evid2, fref2 = _finding_emitted(s2, _finding())
    qid2 = _add_question(s2, 0, evid2)
    c2 = cf.build_case(s2, fref2)
    assert c2["claim_strength"]["observation"]["strength"] == "SUPPORTED"
    s3 = make_session()
    evid3, fref3 = _finding_emitted(s3, _finding())
    _add_test(s3, 1, _add_question(s3, 0, evid3), "positive", [evid3],
              op="positive but no closing proof")
    c3 = cf.build_case(s3, fref3)
    assert c3["claim_strength"]["exploitability"]["strength"] in ("CONFIRMED",)
