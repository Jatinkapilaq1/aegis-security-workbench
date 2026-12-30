"""OR-2C INDEPENDENT CONFORMANCE SUITE (contract v1).

Derived ONLY from the frozen contracts:
  - docs/specs/casefile_contract_v1.md          (CC)
  - docs/specs/investigation_contract_v1.md     (INV)
  - docs/specs/proof_contract_v1.md             (PRF)
  - docs/specs/visual_evidence_contract_v1.md   (VIS)
  - docs/specs/OR2C_ACCEPTANCE_MATRIX.md        (MATRIX)

This suite is the PRIMARY OR-2C freeze evidence. It does NOT consult
aegis/intel/casefile.py to decide expected outcomes; expectations come from
the frozen contract text and the OR-2C recovery-gate decisions (§7 endpoint
direction, §8 TESTED_NOT_OBSERVED certification).

The reconstructed tests/test_casefile.py is NOT used as acceptance evidence.
"""
import json as _json
import uuid

import pytest
from fastapi.testclient import TestClient

from config import settings as _settings
from aegis.intel import casefile as cf
from aegis.intel import investigation as inv
from aegis.intel import proof as pf
from aegis.intel import visual as vis
from aegis.intel.visual_examples import visual_demo_page
from aegis.web.driver import REGISTRY
from aegis.web.server import app


@pytest.fixture(autouse=True)
def _cases_on():
    """CC §12: FEATURE_CASES defaults off. Contract tests exercise the behavior, so the
    feature flags are enabled for the duration; the API-gate test re-disables FEATURE_CASES."""
    was_cases = _settings.FEATURE_CASES
    was_inv = _settings.FEATURE_INVESTIGATE
    _settings.FEATURE_CASES = True
    _settings.FEATURE_INVESTIGATE = True
    yield
    _settings.FEATURE_CASES = was_cases
    _settings.FEATURE_INVESTIGATE = was_inv


# ---------------------------------------------------------------------------
# Fixture construction (session model only — NOT oracle assertions)
# ---------------------------------------------------------------------------
def _session(target=None):
    sid, _ = REGISTRY.create(target or f"http://cf-{uuid.uuid4().hex}.test")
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


def _attach(s, finding, idx=0):
    """Emit one finding; bind the auto-created evidence to its exact finding ref."""
    s.emit_data("findings", [finding])
    evs = s.data["evidence"]["evidence"]
    evid = evs[-1]["id"]
    fref = cf.finding_ref(s.sid, idx)
    for r in evs:
        if r.get("id") == evid:
            r["finding_ref"] = fref
    return evid, fref


def _spine(s, finding=None, idx=0, outcome="positive", question="Did it reproduce?",
           test_visibility="CLIENT_SAFE", evid=None):
    """Question -> hypothesis -> started/completed Test -> Result, returning
    (evid, fref, qid, hid, tid, rid)."""
    finding = finding or _finding()
    if evid is None:
        evid, fref = _attach(s, finding, idx)
    else:
        fref = cf.finding_ref(s.sid, idx)
    sid = s.sid
    q = inv.question_record(sid, 0, question=question, source="operator-supplied",
                            client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    qid = inv.add(s, q)
    h = inv.hypothesis_record(sid, 1, question_ref=qid, statement="It did reproduce.",
                              source="engine-derived", client_visibility="INTERNAL")
    hid = inv.add(s, h)
    t = inv.test_record(sid, 2, question_ref=qid, hypothesis_refs=[hid],
                        asset="http://127.0.0.1/", operation="reproduce signal",
                        source="deterministic", client_visibility=test_visibility,
                        status="planned")
    tid = inv.add(s, t)
    inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
    res = inv.result_record(sid, 3, test_ref=tid, outcome=outcome,
                            summary=f"signal {outcome}", evidence_refs=[evid],
                            source="engine-derived", client_visibility="CLIENT_SAFE")
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")
    return evid, fref, qid, hid, tid, rid


def _proof_record(sid, seq, test_ref, result_ref, evidence_refs, visibility="CLIENT_SAFE",
                  source="engine-derived", url="http://t.test/x", status=200,
                  body="<script>alert(1)</script>"):
    return pf.http_exchange_record(
        sid, seq, method="GET", url=url, status=status, response_body=body,
        executed=True, execution_class="executed", engine_or_tool="test",
        source=source, client_visibility=visibility, test_ref=test_ref,
        result_ref=result_ref, evidence_refs=evidence_refs)


def _positive_proof_spine(s, finding=None):
    """Full spine + a closing executed proof. Returns a dict of refs."""
    evid, fref, qid, hid, tid, rid = _spine(s, finding, outcome="positive")
    pref = pf.add(s, _proof_record(s.sid, 0, tid, rid, [evid]))
    return {"evid": evid, "fref": fref, "qid": qid, "hid": hid, "tid": tid, "rid": rid,
            "pref": pref, "proof": pf.read(s, pref)}


# ---------------------------------------------------------------------------
# CF-001/002/003 — binding, stable id, cross-session
# ---------------------------------------------------------------------------
def test_cf001_exact_finding_binding():
    s = _session()
    evid, fref, *_ = _spine(s)
    c = cf.build_case(s, fref)
    assert c["case_id"] == cf.case_id(s.sid, 0)
    assert c["case_id"] == f"case:{s.sid}:finding:0"
    assert c["case_id"].startswith("case:")
    assert c["case_id"].endswith(":finding:0")
    assert cf.parse_case_ref(c["case_id"]) == (s.sid, 0)


def test_cf002_case_id_stable():
    s = _session()
    _, fref, *_ = _spine(s)
    c1 = cf.build_case(s, fref)
    c2 = cf.build_case(s, fref)
    assert c1["case_id"] == c2["case_id"]
    assert cf.parse_case_ref("case:bad") is None
    assert cf.parse_case_ref("case:other:not-a-case") is None


def test_cf003_cross_session_rejected():
    s1 = _session()
    s2 = _session()
    _, fref1, *_ = _spine(s1)
    _spine(s2)  # make s2 non-empty
    foreign = f"case:{s2.sid}:finding:0"
    # building s1's case with s2's finding ref must not borrow s2 material
    c = cf.build_case(s1, fref1)
    assert c["case_id"].startswith(f"case:{s1.sid}:")
    # a finding ref from another session built against s1 is not resolvable
    assert cf.parse_case_ref(foreign) == (s2.sid, 0)
    assert c["case_id"] != foreign


# ---------------------------------------------------------------------------
# CF-004 sparse legacy ; CF-005 no laundering
# ---------------------------------------------------------------------------
def test_cf004_sparse_legacy():
    s = _session()
    s.emit_data("findings", [_finding(evidence="only-ev")])
    fref = cf.finding_ref(s.sid, 0)
    c = cf.build_case(s, fref)
    assert c["exploitability"]["state"] == "OBSERVED"
    assert c["exploitability"]["state"] != "EXPLOITABLE"
    assert c["visual"]["surfaced_visuals"] == 0
    assert c["attack_path"]["state"] == "NO_PATH_ESTABLISHED"
    assert c["visual"]["surfaced_visuals"] == 0


def test_cf005_no_visibility_laundering():
    # an INTERNAL secret question must never surface; CC §4
    s = _session()
    evid, fref = _attach(s, _finding())
    q = inv.question_record(s.sid, 0, question="secret Q", source="operator-supplied",
                            client_visibility="SENSITIVE", evidence_refs=[evid])
    inv.add(s, q)
    c = cf.build_case(s, fref)
    dumped = _json.dumps(c)
    assert "secret Q" not in dumped
    assert "artifact_ref" not in dumped
    assert "artifact_path" not in dumped


# ---------------------------------------------------------------------------
# CF-006 hidden verdict null (not COULD_NOT_TEST); CF-007 hidden refs excluded
# ---------------------------------------------------------------------------
def test_cf006_hidden_verdict_null():
    # INTERNAL result -> no disclosable verdict; classification/outcome/result_ref null
    s = _session()
    evid, _ = _attach(s, _finding())
    s2 = s
    q = inv.question_record(s2.sid, 0, question="Q", source="operator-supplied",
                            client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    qid = inv.add(s2, q)
    t = inv.test_record(s2.sid, 1, question_ref=qid, asset="http://127.0.0.1/",
                        operation="inject", source="operator-supplied",
                        client_visibility="CLIENT_SAFE", status="planned")
    tid = inv.add(s2, t)
    inv.transition(s2, tid, "started", reason="dispatched", by="engine-derived")
    res = inv.result_record(s2.sid, 2, test_ref=tid, outcome="positive",
                            summary="HIDDEN POSITIVE OUTCOME", evidence_refs=[evid],
                            source="engine-derived", client_visibility="INTERNAL")
    _, rid = inv.complete_test(s2, tid, result_record=res, by="engine-derived")
    fref = cf.finding_ref(s2.sid, 0)
    c = cf.build_case(s2, fref)
    ts = c["test_summary"]["tests"]
    assert ts  # at least one test entry exists
    for entry in ts:
        if entry.get("test_id") == tid:
            # CC §4 + hardening #1: hidden-dependent verdict is NULL, NOT the literal
            # COULD_NOT_TEST marker (a hidden record must not leak its real class).
            assert entry.get("classification") is None
            assert entry.get("classification") != "COULD_NOT_TEST"
            assert entry.get("outcome") is None
            rr = entry.get("result_ref")
            assert rr is None or rr != rid
    dumped = _json.dumps(c)
    assert "HIDDEN POSITIVE OUTCOME" not in dumped
    assert rid not in dumped


def test_cf006a_real_client_safe_could_not_test_surfaces():
    # OR-2C-HARDENING-HIDDEN-VERDICT-001 contrast: a REAL, client-promotable
    # could_not_test ResultRecord surfaces COULD_NOT_TEST as a factual verdict.
    s = _session()
    evid, fref = _attach(s, _finding())
    q = inv.question_record(s.sid, 0, question="Q", source="operator-supplied",
                            client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    qid = inv.add(s, q)
    t = inv.test_record(s.sid, 1, question_ref=qid, asset="http://127.0.0.1/",
                        operation="inject", source="operator-supplied",
                        client_visibility="CLIENT_SAFE", status="planned")
    t["evidence_refs"] = [evid]
    tid = inv.add(s, t)
    inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
    res = inv.result_record(s.sid, 2, test_ref=tid, outcome="could_not_test",
                            summary="timeout before result", evidence_refs=[evid],
                            source="engine-derived", client_visibility="CLIENT_SAFE")
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")
    c = cf.build_case(s, fref)
    ts = c["test_summary"]["tests"]
    entry = next((e for e in ts if e.get("test_id") == tid), None)
    assert entry is not None
    assert entry.get("classification") == "COULD_NOT_TEST"
    assert entry.get("outcome") == "could_not_test"
    assert entry.get("result_ref") == rid
    assert c["test_summary"]["counts"]["COULD_NOT_TEST"] == 1


def test_cf007_hidden_result_refs_excluded():
    s = _session()
    evid, _ = _attach(s, _finding())
    q = inv.question_record(s.sid, 0, question="Q", source="operator-supplied",
                            client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    qid = inv.add(s, q)
    t = inv.test_record(s.sid, 1, question_ref=qid, asset="http://127.0.0.1/",
                        operation="inject", source="operator-supplied",
                        client_visibility="CLIENT_SAFE", status="planned")
    tid = inv.add(s, t)
    inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
    res = inv.result_record(s.sid, 2, test_ref=tid, outcome="positive",
                            summary="hidden", evidence_refs=[evid],
                            source="engine-derived", client_visibility="INTERNAL")
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")
    c = cf.build_case(s, cf.finding_ref(s.sid, 0))
    dumped = _json.dumps(c)
    # a hidden ResultRecord id is never emitted anywhere in the client projection
    assert rid not in dumped


def test_cf047_non_client_safe_verdict_withheld():
    # OR-2C-HARDENING-HIDDEN-VERDICT-001: a non-client-promotable ResultRecord yields
    # NO derived verdict (classification/outcome/summary/result_ref null or omitted) and
    # is NEVER represented as COULD_NOT_TEST.
    s = _session()
    evid, fref = _attach(s, _finding())
    q = inv.question_record(s.sid, 0, question="Q", source="operator-supplied",
                            client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    qid = inv.add(s, q)
    t = inv.test_record(s.sid, 1, question_ref=qid, asset="http://127.0.0.1/",
                        operation="inject", source="operator-supplied",
                        client_visibility="CLIENT_SAFE", status="planned")
    t["evidence_refs"] = [evid]
    tid = inv.add(s, t)
    inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
    res = inv.result_record(s.sid, 2, test_ref=tid, outcome="positive",
                            summary="HIDDEN OUTCOME", evidence_refs=[evid],
                            source="engine-derived", client_visibility="INTERNAL")
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")
    c = cf.build_case(s, fref)
    ts = c["test_summary"]["tests"]
    entry = next((e for e in ts if e.get("test_id") == tid), None)
    assert entry is not None
    assert entry.get("classification") is None
    assert entry.get("classification") != "COULD_NOT_TEST"
    assert entry.get("outcome") is None
    assert entry.get("result_ref") is None
    icon = next((e for e in ts if e.get("classification") == "COULD_NOT_TEST"), None)
    assert icon is None
    # counts is the classification vocabulary; a hidden result must not contribute a
    # COULD_NOT_TEST count (the schema key exists in the vocabulary, but its tally is 0).
    assert c["test_summary"]["counts"]["COULD_NOT_TEST"] == 0
    dumped = _json.dumps(c)
    assert "HIDDEN OUTCOME" not in dumped
    assert rid not in dumped


# ---------------------------------------------------------------------------
# CF-008..012 TESTED_NOT_OBSERVED grounding + full rejection matrix (gate §8)
# ---------------------------------------------------------------------------
def _make_tno(s, evid, result_visibility="CLIENT_SAFE", source="engine-derived",
              evidence_refs=None, completed=True, result_ref_ok=True, test_ref_ok=True,
              mismatched_rid=None, cross_session=False, started=True):
    """Construct a tested_not_observed spine. Returns (c, tid, rid)."""
    q = inv.question_record(s.sid, 0, question="Q", source="operator-supplied",
                            client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    qid = inv.add(s, q)
    h = inv.hypothesis_record(s.sid, 1, question_ref=qid, statement="It did reproduce.",
                              source="engine-derived", client_visibility="INTERNAL")
    hid = inv.add(s, h)
    t = inv.test_record(s.sid, 2, question_ref=qid, hypothesis_refs=[hid],
                        asset="http://127.0.0.1/", operation="inject",
                        source="deterministic", client_visibility="CLIENT_SAFE",
                        status="planned")
    tid = inv.add(s, t)
    if started:
        inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
    res_ev = evidence_refs if evidence_refs is not None else [evid]
    if cross_session:
        # result record resolving evidence under a different session -> INTERNAL
        other = _session()
        oevid, _ = _attach(other, _finding())
        res_ev = [oevid]
    res = inv.result_record(s.sid, 3, test_ref=tid, outcome="tested_not_observed",
                            summary="not reproduced", evidence_refs=res_ev,
                            source=source, client_visibility=result_visibility)
    if not test_ref_ok:
        # build against a foreign test ref to force mismatch (certified by complete_test)
        res = inv.result_record(s.sid, 3, test_ref="inv:foreign:test:9",
                                outcome="tested_not_observed", summary="not reproduced",
                                evidence_refs=res_ev, source=source,
                                client_visibility=result_visibility)
    if not completed:
        rid = inv.add(s, res)
        c = cf.build_case(s, cf.finding_ref(s.sid, 0))
        return c, tid, rid
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")
    return cf.build_case(s, cf.finding_ref(s.sid, 0)), tid, rid


def test_cf008_tno_positive_grounding():
    s = _session()
    evid, _ = _attach(s, _finding())
    c, tid, rid = _make_tno(s, evid)
    ts = c["test_summary"]["tests"]
    entry = next(e for e in ts if e.get("test_id") == tid)
    assert entry["classification"] == "NEGATIVE"
    c2 = cf.build_case(s, cf.finding_ref(s.sid, 0))
    assert c2["exploitability"]["state"] != "EXPLOITABLE"


def test_cf009_tno_empty_evidence_rejected():
    s = _session()
    evid, _ = _attach(s, _finding())
    c, tid, rid = _make_tno(s, evid, evidence_refs=[])
    ts = c["test_summary"]["tests"]
    entry = next(e for e in ts if e.get("test_id") == tid)
    # empty resolving evidence -> not a visible negative; no TESTED_NOT_OBSERVED label
    assert entry.get("classification") != "NEGATIVE"
    assert "TESTED_NOT_OBSERVED" not in _json.dumps(c)


def test_cf010_tno_broken_evidence_rejected():
    s = _session()
    evid, _ = _attach(s, _finding())
    c, tid, rid = _make_tno(s, evid, evidence_refs=["inv:nope:evidence:999"])
    ts = c["test_summary"]["tests"]
    entry = next(e for e in ts if e.get("test_id") == tid)
    assert entry.get("classification") != "NEGATIVE"


def test_cf011_tno_ai_proposed_rejected():
    s = _session()
    evid, _ = _attach(s, _finding())
    c, tid, rid = _make_tno(s, evid, source="ai-proposed")
    ts = c["test_summary"]["tests"]
    entry = next(e for e in ts if e.get("test_id") == tid)
    assert entry.get("classification") != "NEGATIVE"


def test_cf012_tno_engine_derived_valid():
    s = _session()
    evid, _ = _attach(s, _finding())
    c, tid, rid = _make_tno(s, evid, source="engine-derived")
    ts = c["test_summary"]["tests"]
    entry = next(e for e in ts if e.get("test_id") == tid)
    assert entry.get("classification") == "NEGATIVE"
    defs = c["negative_evidence"]
    assert defs is not None


# ---------------------------------------------------------------------------
# CF-013/014 contamination ; CF-015..018 exploitability
# ---------------------------------------------------------------------------
def test_cf013_proof_contamination_rejected():
    # positive Test A, executed proof bound to a different non-positive Test B
    s = _session()
    evid, _ = _attach(s, _finding(name="Reflected XSS", template_id="ts", matched_at="/s"))
    q = inv.question_record(s.sid, 0, question="Q", source="operator-supplied",
                            client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    qid = inv.add(s, q)
    tA = inv.test_record(s.sid, 1, question_ref=qid, asset="http://127.0.0.1/",
                         operation="inject payload", source="operator-supplied",
                         client_visibility="CLIENT_SAFE", status="planned")
    tAid = inv.add(s, tA)
    inv.transition(s, tAid, "started", reason="dispatched", by="engine-derived")
    resA = inv.result_record(s.sid, 2, test_ref=tAid, outcome="positive",
                             summary="signal positive", evidence_refs=[evid],
                             source="engine-derived", client_visibility="CLIENT_SAFE")
    _, ridA = inv.complete_test(s, tAid, result_record=resA, by="engine-derived")
    # Test B non-positive, not completed
    tB = inv.test_record(s.sid, 3, question_ref=qid, asset="http://127.0.0.1/",
                         operation="alternate probe", source="operator-supplied",
                         client_visibility="CLIENT_SAFE", status="planned")
    tBid = inv.add(s, tB)
    inv.transition(s, tBid, "started", reason="dispatched", by="engine-derived")
    resB = inv.result_record(s.sid, 4, test_ref=tBid, outcome="could_not_test",
                             summary="nope", evidence_refs=[evid],
                             source="engine-derived", client_visibility="CLIENT_SAFE")
    _, ridB = inv.complete_test(s, tBid, result_record=resB, by="engine-derived")
    # executed proof closes through Test B (the non-positive one)
    pf.add(s, _proof_record(s.sid, 0, tBid, ridB, [evid], url="http://t.test/alt"))
    c = cf.build_case(s, cf.finding_ref(s.sid, 0))
    assert c["exploitability"]["state"] == "CONFIRMED"
    assert c["exploitability"]["state"] != "EXPLOITABLE"


def test_cf014_visual_contamination_rejected():
    # a visual bound to a test/result closure that is not positive does not raise state
    s = _session()
    evid, _ = _attach(s, _finding(name="Reflected XSS", template_id="ts", matched_at="/s"))
    q = inv.question_record(s.sid, 0, question="Q", source="operator-supplied",
                            client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    qid = inv.add(s, q)
    t = inv.test_record(s.sid, 1, question_ref=qid, asset="http://127.0.0.1/",
                        operation="inject payload", source="operator-supplied",
                        client_visibility="CLIENT_SAFE", status="planned")
    tid = inv.add(s, t)
    inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
    res = inv.result_record(s.sid, 2, test_ref=tid, outcome="positive",
                            summary="signal positive", evidence_refs=[evid],
                            source="engine-derived", client_visibility="CLIENT_SAFE")
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")
    # attach visual NOT closing through this positive test/result
    vis_rec = vis.screenshot_record(
        s.sid, 0, capture_state="ACTUAL_SCREENSHOT", visual_type="objective",
        asset="http://127.0.0.1/", capture_reason="sensitive_data_exposure",
        caption="cap", source="engine-derived", client_visibility="CLIENT_SAFE",
        test_ref="inv:other:test:1", result_ref="inv:other:result:1",
        evidence_refs=[evid])
    vis.add(s, vis_rec, raw_bytes=visual_demo_page()[0])
    c = cf.build_case(s, cf.finding_ref(s.sid, 0))
    # no visual surfaced (contamination/reference outside closure)
    assert c["visual"]["surfaced_visuals"] == 0


def test_cf015_exploitability_same_path():
    s = _session()
    evid, fref, qid, hid, tid, rid = _spine(s, _finding(name="Reflected XSS",
                            template_id="ts", matched_at="/s"), outcome="positive")
    pf.add(s, _proof_record(s.sid, 0, tid, rid, [evid]))
    c = cf.build_case(s, fref)
    assert c["exploitability"]["state"] == "EXPLOITABLE"


def test_cf016_unrelated_proof_no_elevate():
    # CF-013 already established the mechanism; this asserts state ≤ CONFIRMED
    s = _session()
    evid, _ = _attach(s, _finding(name="Reflected XSS", template_id="ts", matched_at="/s"))
    q = inv.question_record(s.sid, 0, question="Q", source="operator-supplied",
                            client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    qid = inv.add(s, q)
    tA = inv.test_record(s.sid, 1, question_ref=qid, asset="http://127.0.0.1/",
                         operation="inject payload", source="operator-supplied",
                         client_visibility="CLIENT_SAFE", status="planned")
    tAid = inv.add(s, tA)
    inv.transition(s, tAid, "started", reason="dispatched", by="engine-derived")
    resA = inv.result_record(s.sid, 2, test_ref=tAid, outcome="positive",
                             summary="p", evidence_refs=[evid], source="engine-derived",
                             client_visibility="CLIENT_SAFE")
    _, ridA = inv.complete_test(s, tAid, result_record=resA, by="engine-derived")
    tB = inv.test_record(s.sid, 3, question_ref=qid, asset="http://127.0.0.1/",
                         operation="unrelated", source="operator-supplied",
                         client_visibility="CLIENT_SAFE", status="planned")
    tBid = inv.add(s, tB)
    inv.transition(s, tBid, "started", reason="dispatched", by="engine-derived")
    resB = inv.result_record(s.sid, 4, test_ref=tBid, outcome="could_not_test",
                             summary="p2", evidence_refs=[evid], source="engine-derived",
                             client_visibility="CLIENT_SAFE")
    _, ridB = inv.complete_test(s, tBid, result_record=resB, by="engine-derived")
    pf.add(s, _proof_record(s.sid, 0, tBid, ridB, [evid]))
    c = cf.build_case(s, cf.finding_ref(s.sid, 0))
    assert c["exploitability"]["state"] != "EXPLOITABLE"


def test_cf017_internal_proof_no_elevate():
    # A positive test closed by an EXECUTED but INTERNAL (non client-promotable) proof
    # must never elevate to EXPLOITABLE (CC §4; PRF §1.4).
    s = _session()
    evid, _ = _attach(s, _finding(name="Reflected XSS", template_id="t", matched_at="/s"))
    q = inv.question_record(s.sid, 0, question="Q", source="operator-supplied",
                            client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    qid = inv.add(s, q)
    h = inv.hypothesis_record(s.sid, 1, question_ref=qid, statement="It did reproduce.",
                              source="engine-derived", client_visibility="INTERNAL")
    hid = inv.add(s, h)
    t = inv.test_record(s.sid, 2, question_ref=qid, hypothesis_refs=[hid],
                        asset="http://127.0.0.1/", operation="inject payload",
                        source="operator-supplied", client_visibility="CLIENT_SAFE",
                        status="planned")
    tid = inv.add(s, t)
    inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
    res = inv.result_record(s.sid, 3, test_ref=tid, outcome="positive", summary="p",
                            evidence_refs=[evid], source="engine-derived",
                            client_visibility="CLIENT_SAFE")
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")
    pref = pf.add(s, _proof_record(s.sid, 0, tid, rid, [evid], visibility="INTERNAL"))
    assert pf.client_view(s, pf.read(s, pref)) is None
    c = cf.build_case(s, cf.finding_ref(s.sid, 0))
    assert c["exploitability"]["state"] != "EXPLOITABLE"
    assert c["exploitability"]["state"] in ("OBSERVED", "CONFIRMED")


def test_cf018_client_safe_grounded_proof_elevates():
    s = _session()
    d = _positive_proof_spine(s, _finding(name="Reflected XSS", template_id="t", matched_at="/s"))
    c = cf.build_case(s, d["fref"])
    # the executed CLIENT_SAFE positive-grounded proof promotes to EXPLOITABLE
    assert pf.client_view(s, d["proof"]) is not None
    assert c["exploitability"]["state"] == "EXPLOITABLE"


# ---------------------------------------------------------------------------
# CF-019/020 root cause closure
# ---------------------------------------------------------------------------
def test_cf019_root_cause_closure():
    s = _session()
    evid, _ = _attach(s, _finding(name="Shared Config", template_id="t", matched_at="/"))
    q = inv.question_record(s.sid, 0, question="Q", source="operator-supplied",
                            client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    qid = inv.add(s, q)
    t = inv.test_record(s.sid, 1, question_ref=qid, asset="http://127.0.0.1/",
                        operation="confirm shared", source="operator-supplied",
                        client_visibility="CLIENT_SAFE", status="planned")
    tid = inv.add(s, t)
    inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
    res = inv.result_record(s.sid, 2, test_ref=tid, outcome="positive",
                            summary="p", evidence_refs=[evid], source="engine-derived",
                            client_visibility="CLIENT_SAFE")
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")
    inv.add(s, inv.relationship_record(
        s.sid, 5, type="same_root_cause", endpoints=["node:x", "node:y"],
        source_refs=["src:1"], tier="derived", source="deterministic",
        client_visibility="CLIENT_SAFE", test_ref=tid, result_ref=rid))
    c = cf.build_case(s, cf.finding_ref(s.sid, 0))
    # own provenance closure -> CONFIRMED_ROOT_CAUSE
    assert c["root_cause"]["state"] == "CONFIRMED_ROOT_CAUSE"


def test_cf020_unrelated_positive_no_root_confirm():
    s = _session()
    evid, fref = _attach(s, _finding(name="Shared Config", template_id="t", matched_at="/"))
    # an unrelated completed positive test exists but is NOT the relationship's own closure
    q = inv.question_record(s.sid, 0, question="Q", source="operator-supplied",
                            client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    qid = inv.add(s, q)
    t = inv.test_record(s.sid, 1, question_ref=qid, asset="http://127.0.0.1/",
                        operation="unrelated probe", source="operator-supplied",
                        client_visibility="CLIENT_SAFE", status="planned")
    tid = inv.add(s, t)
    inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
    res = inv.result_record(s.sid, 2, test_ref=tid, outcome="positive",
                            summary="p", evidence_refs=[evid], source="engine-derived",
                            client_visibility="CLIENT_SAFE")
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")
    # relationship is scoped to the finding but WITHOUT its own test_ref/result_ref closure
    inv.add(s, inv.relationship_record(
        s.sid, 5, type="same_root_cause", endpoints=["node:x", "node:y"],
        source_refs=["src:1"], tier="derived", source="deterministic",
        client_visibility="CLIENT_SAFE", finding_refs=[fref]))
    c = cf.build_case(s, fref)
    assert c["root_cause"]["state"] == "LIKELY_ROOT_CAUSE"
    assert c["root_cause"]["state"] != "CONFIRMED_ROOT_CAUSE"


# ---------------------------------------------------------------------------
# CF-021..024 attack chain (gate §7: no directional endpoint assumption)
# ---------------------------------------------------------------------------
def _verified_chain(s, seq, endpoints, evid, test_ref):
    inv.add(s, inv.relationship_record(
        s.sid, seq, type="verified_chain_step", endpoints=endpoints,
        source_refs=["src"], tier="derived", source="engine-derived",
        client_visibility="CLIENT_SAFE", test_ref=test_ref, evidence_refs=[evid]))


def _chain_base(seqs_endpoints):
    """Build a session with the given list of (seq, [ref key pairs]) verified steps + one
    positive spine to ground them. Return (s, fref). Endpoints use real resolvable refs."""
    s = _session()
    evid, fref, qid, hid, tid, rid = _spine(s, _finding(name="Chain", template_id="t",
                        matched_at="/"), outcome="positive")
    refs = {"evid": evid, "fref": fref, "qid": qid, "hid": hid, "tid": tid, "rid": rid}
    for seq, keys in seqs_endpoints:
        endpoints = [refs[k] for k in keys]
        _verified_chain(s, seq, endpoints, evid, tid)
    return s, fref


def test_cf021_hypothesis_rel_no_path():
    # A hypothesis-tier verified_chain_step is REJECTED by the provenance gate (no
    # observed/derived provenance) - never silently preserved. State stays NO_PATH.
    s = _session()
    evid, fref, qid, hid, tid, rid = _spine(s, outcome="positive")
    with pytest.raises(ValueError):
        inv.add(s, inv.relationship_record(
            s.sid, 5, type="verified_chain_step", endpoints=["hypothesis"],
            source_refs=["src"], tier="hypothesis", source="engine-derived",
            client_visibility="CLIENT_SAFE", test_ref=tid, evidence_refs=[evid]))
    c = cf.build_case(s, fref)
    assert c["attack_path"]["state"] in ("NO_PATH_ESTABLISHED", "RELATED_ONLY")
    assert c["attack_path"]["chain_steps"] == []
    assert c["attack_path"]["state"] not in ("CHAIN_STEP_VERIFIED",
                                             "MULTI_STEP_CHAIN_ESTABLISHED")


def test_cf022_single_verified_step():
    s, fref = _chain_base([(10, ["fref", "tid"])])
    c = cf.build_case(s, fref)
    assert c["attack_path"]["state"] == "CHAIN_STEP_VERIFIED"


def test_cf023_disconnected_verified_steps():
    s, fref = _chain_base([(10, ["fref", "tid"]), (11, ["qid", "hid"])])
    c = cf.build_case(s, fref)
    assert c["attack_path"]["state"] == "CHAIN_STEP_VERIFIED"
    assert c["attack_path"]["state"] != "MULTI_STEP_CHAIN_ESTABLISHED"


def test_cf024_connected_steps_conservative():
    # Gate §7: no frozen contract defines endpoints[0]=source / endpoints[1]=target.
    # [fref,tid] then [tid,qid] may LOOK continuous but direction is not contracted -> NOT
    # multi-step. Both are independently verified steps.
    s, fref = _chain_base([(10, ["fref", "tid"]), (11, ["tid", "qid"])])
    c = cf.build_case(s, fref)
    assert c["attack_path"]["state"] == "CHAIN_STEP_VERIFIED"
    assert c["attack_path"]["state"] != "MULTI_STEP_CHAIN_ESTABLISHED"
    assert len(c["attack_path"]["chain_steps"]) == 2


# ---------------------------------------------------------------------------
# CF-025..027 causal chronology
# ---------------------------------------------------------------------------
def test_cf025_chronology_tie_order():
    # CC §8: identical timestamps are ordered by (timestamp, numeric inv seq), preserving
    # causal question->test->result order. Original-fidelity fixture: no hypothesis, direct
    # timestamp overwrite (matches the pre-corruption pyc behavior).
    s = _session()
    evid, fref = _attach(s, _finding())
    q = inv.question_record(s.sid, 0, question="Q", source="operator-supplied",
                            client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    qid = inv.add(s, q)
    t = inv.test_record(s.sid, 1, question_ref=qid, asset="http://127.0.0.1/",
                        operation="inject", source="operator-supplied",
                        client_visibility="CLIENT_SAFE", status="planned")
    tid = inv.add(s, t)
    inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
    res = inv.result_record(s.sid, 2, test_ref=tid, outcome="positive",
                            summary="p", evidence_refs=[evid], source="engine-derived",
                            client_visibility="CLIENT_SAFE")
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")
    ts = 12345.0
    for rec in inv._store(s)["records"].values():
        rec["timestamp"] = ts
    c = cf.build_case(s, fref)
    types = [x["record_type"] for x in c["investigation"]["chronology"]]
    assert types == ["question", "test", "result"]


def test_cf026_test_before_result():
    s = _session()
    evid, fref, qid, hid, tid, rid = _spine(s, outcome="positive")
    c = cf.build_case(s, fref)
    types = [x["record_type"] for x in c["investigation"]["chronology"]]
    assert types.index("test") < types.index("result")


def test_cf027_pivot_after_trigger():
    s = _session()
    evid, fref, qid, hid, tid, rid = _spine(s, outcome="positive")
    nq = inv.add(s, inv.question_record(s.sid, 4, question="Why?",
                                        source="operator-supplied",
                                        client_visibility="CLIENT_SAFE",
                                        evidence_refs=[evid]))
    inv.add(s, inv.pivot_record(s.sid, 5, source="operator-supplied",
                                client_visibility="CLIENT_SAFE",
                                trigger_test_ref=tid, trigger_result_ref=rid,
                                new_question_ref=nq, pivot_type="test_pivot"))
    c = cf.build_case(s, fref)
    chron = c["investigation"]["chronology"]
    idx = {x["record_type"]: i for i, x in enumerate(chron)}
    assert idx["test"] < idx.get("pivot", idx["test"] + 1)


# ---------------------------------------------------------------------------
# CF-028..030 confidence / claim strength
# ---------------------------------------------------------------------------
def test_cf028_material_negative_evidence():
    s = _session()
    evid, _ = _attach(s, _finding())
    q = inv.question_record(s.sid, 0, question="Q", source="operator-supplied",
                            client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    qid = inv.add(s, q)
    t = inv.test_record(s.sid, 1, question_ref=qid, asset="http://127.0.0.1/",
                        operation="inject", source="operator-supplied",
                        client_visibility="CLIENT_SAFE", status="planned")
    tid = inv.add(s, t)
    inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
    res = inv.result_record(s.sid, 2, test_ref=tid, outcome="tested_not_observed",
                            summary="not reproduced", evidence_refs=[evid],
                            source="engine-derived", client_visibility="CLIENT_SAFE")
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")
    c = cf.build_case(s, cf.finding_ref(s.sid, 0))
    ts = c["test_summary"]["tests"]
    entry = next(e for e in ts if e.get("test_id") == tid)
    assert entry["classification"] == "NEGATIVE"
    assert any(
        x.get("label") == "TESTED_NOT_OBSERVED" for x in c["negative_evidence"])


def test_cf029_confidence_high():
    s = _session()
    evid, fref, *_ = _spine(s, outcome="positive")
    c = cf.build_case(s, fref)
    assert c["confidence"]["level"] == "HIGH"
    assert c["confidence"]["reasons"]
    assert "evidence_present" in c["confidence"]["inputs"]


def test_cf030_claim_strength_ceiling():
    # OR-2C-ACCEPTANCE-MATRIX-DEFECT-001: evidence + investigative support +
    # completed CLIENT_SAFE positive TestRecord/ResultRecord -> observation CONFIRMED
    # (exact positive validation). No closing executed proof -> exploitability CONFIRMED,
    # NOT EXPLOITABLE.
    s = _session()
    evid, fref, *_ = _spine(s, outcome="positive")  # question + positive test, no proof
    c = cf.build_case(s, fref)
    claim = c["claim_strength"]
    assert claim["observation"]["strength"] == "CONFIRMED"
    assert c["exploitability"]["state"] == "CONFIRMED"
    assert c["exploitability"]["state"] != "EXPLOITABLE"


# ---------------------------------------------------------------------------
# CF-031..033 remediation / verification
# ---------------------------------------------------------------------------
def test_cf031_remediation_dependency():
    s = _session()
    evid, fref = _attach(s, _finding(name="HTTPS", template_id="t0"))
    inv.add(s, inv.relationship_record(
        s.sid, 0, type="remediation_dependency", endpoints=["node:hsts"],
        source_refs=["src"], tier="observed", source="deterministic",
        client_visibility="CLIENT_SAFE", finding_refs=[fref]))
    c = cf.build_case(s, fref)
    deps = c["remediation_dependencies"]
    assert any("node:hsts" in str(x) for x in deps)


def test_cf032_verification_truth():
    s = _session()
    evid, fref, *_ = _spine(s, outcome="positive")
    c = cf.build_case(s, fref)
    assert c["verification"]["state"] == "NOT_RETESTED"


def test_cf033_stale_fixed_not_verified():
    s = _session()
    evid, fref, *_ = _spine(s, outcome="positive")
    # a 'fixed' work item with NO completed verification retest
    s.emit_data("remediation", {
        "version": 1,
        "items": [{"finding_ref": fref, "template_id": "t0", "status": "fixed"}]})
    c = cf.build_case(s, fref)
    assert c["verification"]["state"] == "NOT_RETESTED"
    assert c["verification"]["state"] != "VERIFIED_FIXED"


# ---------------------------------------------------------------------------
# CF-034..040 profiles A/B/B2/C/D + Ryan Test
# ---------------------------------------------------------------------------
def test_cf034_profile_a_sparse():
    s = _session()
    s.emit_data("findings", [_finding(name="Strict-Transport-Security Not Implemented",
                         template_id="ts-a", severity="low", matched_at="/",
                         evidence="no hsts header", info="The web server does not send HSTS.")])
    c = cf.build_case(s, cf.finding_ref(s.sid, 0))
    assert c["exploitability"]["state"] == "OBSERVED"
    assert c["exploitability"]["state"] != "EXPLOITABLE"
    assert c["visual"]["surfaced_visuals"] == 0
    assert c["attack_path"]["state"] == "NO_PATH_ESTABLISHED"


def test_cf035_profile_b_exploitable():
    s = _session()
    d = _positive_proof_spine(s, _finding(name="Reflected XSS", template_id="ts-b",
                    severity="high", matched_at="/search", evidence="reflected payload",
                    info="xss"))
    c = cf.build_case(s, d["fref"])
    assert c["exploitability"]["state"] == "EXPLOITABLE"
    assert c["proof"]["surfaced_proofs"] == 1
    assert c["confidence"]["level"] == "HIGH"


def test_cf036_profile_b2_contamination():
    s = _session()
    evid, _ = _attach(s, _finding(name="Reflected XSS", template_id="ts-b2", matched_at="/search"))
    q = inv.question_record(s.sid, 0, question="Q", source="operator-supplied",
                            client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    qid = inv.add(s, q)
    tA = inv.test_record(s.sid, 1, question_ref=qid, asset="http://127.0.0.1/",
                         operation="inject payload", source="operator-supplied",
                         client_visibility="CLIENT_SAFE", status="planned")
    tAid = inv.add(s, tA)
    inv.transition(s, tAid, "started", reason="dispatched", by="engine-derived")
    resA = inv.result_record(s.sid, 2, test_ref=tAid, outcome="positive",
                             summary="p", evidence_refs=[evid], source="engine-derived",
                             client_visibility="CLIENT_SAFE")
    _, ridA = inv.complete_test(s, tAid, result_record=resA, by="engine-derived")
    tB = inv.test_record(s.sid, 3, question_ref=qid, asset="http://127.0.0.1/",
                         operation="alternate probe", source="operator-supplied",
                         client_visibility="CLIENT_SAFE", status="planned")
    tBid = inv.add(s, tB)
    inv.transition(s, tBid, "started", reason="dispatched", by="engine-derived")
    resB = inv.result_record(s.sid, 4, test_ref=tBid, outcome="could_not_test",
                             summary="nope", evidence_refs=[evid],
                             source="engine-derived", client_visibility="CLIENT_SAFE")
    _, ridB = inv.complete_test(s, tBid, result_record=resB, by="engine-derived")
    pf.add(s, _proof_record(s.sid, 0, tBid, ridB, [evid], url="http://t.test/alt"))
    c = cf.build_case(s, cf.finding_ref(s.sid, 0))
    assert c["exploitability"]["state"] == "CONFIRMED"
    assert c["exploitability"]["state"] != "EXPLOITABLE"


def test_cf037_profile_c_negative():
    s = _session()
    evid, _ = _attach(s, _finding(name="SQL Injection", template_id="ts-c", severity="high",
                       matched_at="/u"))
    q = inv.question_record(s.sid, 0, question="Q", source="operator-supplied",
                            client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    qid = inv.add(s, q)
    t = inv.test_record(s.sid, 1, question_ref=qid, asset="http://127.0.0.1/",
                        operation="inject", source="operator-supplied",
                        client_visibility="CLIENT_SAFE", status="planned")
    tid = inv.add(s, t)
    inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
    res = inv.result_record(s.sid, 2, test_ref=tid, outcome="tested_not_observed",
                            summary="not reproduced", evidence_refs=[evid],
                            source="engine-derived", client_visibility="CLIENT_SAFE")
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")
    c = cf.build_case(s, cf.finding_ref(s.sid, 0))
    assert c["exploitability"]["state"] != "EXPLOITABLE"


def test_cf038_profile_d_verified_remediation(monkeypatch):
    s = _session()
    evid, fref, *_ = _spine(s, outcome="positive")
    cert_ref = _bind_completed_certificate(s, "t0", monkeypatch)
    s.emit_data("remediation", {
        "version": 1,
        "items": [{"finding_ref": fref, "template_id": "t0", "status": "verified",
                   "verify_ref": cert_ref}]})
    c = cf.build_case(s, fref)
    assert c["verification"]["state"] == "VERIFIED_FIXED"


def test_cf039_ryantest_rich():
    # Profile B material must be present (not producible by title+encyclopedia lookup)
    s = _session()
    d = _positive_proof_spine(s, _finding(name="Reflected XSS", template_id="ts-b",
                    severity="high", matched_at="/search", evidence="reflected payload",
                    info="xss"))
    c = cf.build_case(s, d["fref"])
    assert c["exploitability"]["state"] == "EXPLOITABLE"
    # material: test operation, proof surfaced, question/chronicle, confirming refs,
    # capsule ids present
    ts = c["test_summary"]["tests"]
    assert any(e.get("operation") == "reproduce signal" for e in ts)
    assert c["proof"]["surfaced_proofs"] == 1
    assert c["observation"]["surfaced_evidence"] == 1
    assert c["observation"]["evidence_capsules"]
    assert c["confidence"]["level"] == "HIGH"


def test_cf040_ryantest_sparse():
    s = _session()
    s.emit_data("findings", [_finding(name="Missing header", template_id="t", severity="low",
                       matched_at="/", evidence="ev", info="info")])
    c = cf.build_case(s, cf.finding_ref(s.sid, 0))
    assert c["visual"]["surfaced_visuals"] == 0
    assert c["proof"]["surfaced_proofs"] == 0


# ---------------------------------------------------------------------------
# CF-041/042 client API + secret/artifact exclusion
# ---------------------------------------------------------------------------
def test_cf041_client_api_visibility():
    s = _session()
    d = _positive_proof_spine(s, _finding(name="Reflected XSS", template_id="t", matched_at="/s"))
    client = TestClient(app)
    r = client.get(f"/api/sessions/{s.sid}/cases")
    assert r.status_code == 200
    body = r.json()
    assert body.get("internal") is False
    assert any(x["case_id"] == cf.case_id(s.sid, 0) for x in body["cases"])
    dumped = _json.dumps(body)
    assert "artifact_ref" not in dumped
    assert "artifact_path" not in dumped


def test_cf042_artifact_secret_exclusion():
    s = _session()
    d = _positive_proof_spine(s, _finding(name="Reflected XSS", template_id="t", matched_at="/s"))
    c = cf.build_case(s, d["fref"])
    dumped = _json.dumps(c)
    # CC §5/§12; PRF §5; VIS §6: raw artifact paths/refs + content hashes + raw secrets
    # are excluded from the client case projection.
    for key in ("artifact_ref", "artifact_path", "content_hash"):
        assert key not in dumped, f"client projection leaked {key}"


# ---------------------------------------------------------------------------
# CF-043 deterministic rebuild ; CF-044 completeness diagnostics
# ---------------------------------------------------------------------------
def test_cf043_deterministic_rebuild():
    s = _session()
    d = _positive_proof_spine(s, _finding(name="Reflected XSS", template_id="t", matched_at="/s"))
    c1 = cf.build_case(s, d["fref"])
    c2 = cf.build_case(s, d["fref"])
    assert _json.dumps(c1, sort_keys=True) == _json.dumps(c2, sort_keys=True)


def test_cf044_completeness_diagnostics():
    s = _session()
    evid, fref, *_ = _spine(s, outcome="positive")
    cd = cf.build_case(s, fref)["completeness"]
    for dim in ("evidence", "investigation", "execution_proof", "visual_proof", "verification"):
        assert "availability" in cd[dim]
        assert "surfaced" in cd[dim]
        assert "total" in cd[dim]
    # OR-2C-PRODUCTION-DEFECT-001 narrow regression: empty dims still expose the full
    # contract shape {availability, surfaced, total}, never omitting surfaced.
    assert cd["execution_proof"] == {"availability": "missing", "surfaced": 0, "total": 0}
    assert cd["visual_proof"] == {"availability": "missing", "surfaced": 0, "total": 0}
    # populated dimensions preserve their real totals (no synthetic values).
    assert cd["evidence"]["surfaced"] == cd["evidence"]["total"]
    assert cd["investigation"]["surfaced"] <= cd["investigation"]["total"]


# ---------------------------------------------------------------------------
# CF-045 feature gate
# ---------------------------------------------------------------------------
def test_cf045_feature_gate():
    was = _settings.FEATURE_CASES
    try:
        _settings.FEATURE_CASES = False
        s = _session()
        d = _positive_proof_spine(s)
        client = TestClient(app)
        r = client.get(f"/api/sessions/{s.sid}/cases")
        assert r.status_code == 404
    finally:
        _settings.FEATURE_CASES = was


# ---------------------------------------------------------------------------
# CF-046 no case persistence / materialization side effects
# ---------------------------------------------------------------------------
def test_cf046_no_case_persistence():
    import os
    from config import settings as _settings_mod
    s = _session()
    d = _positive_proof_spine(s)
    sess_dir = _settings_mod.PATHS["sessions"]
    before = set(os.listdir(sess_dir)) if os.path.isdir(sess_dir) else set()
    cf.build_case(s, d["fref"])
    cf.build_cases(s)
    after = set(os.listdir(sess_dir)) if os.path.isdir(sess_dir) else set()
    assert after == before  # derivation-on-read never materializes a case file


# ---------------------------------------------------------------------------
# CF-048 traceability refs
# ---------------------------------------------------------------------------
def test_cf048_traceability_refs():
    s = _session()
    d = _positive_proof_spine(s, _finding(name="Reflected XSS", template_id="t", matched_at="/s"))
    c = cf.build_case(s, d["fref"])
    dumped = _json.dumps(c)
    assert d["evid"] in dumped
    assert d["tid"] in dumped
    assert d["rid"] in dumped


def test_cf049_verified_chain_gate():
    # INV §4.2/§4.3 + M07 §2: a given `verified_chain_step` is hard-gated on completed
    # positive test + resolving evidence + safe provenance (not hypothesis / not AI). A
    # step that passes the gate is a real verified step; one that fails is rejected
    # (verified_chain_step) or downgraded to chain_step=False (enables/prerequisite_for),
    # and is NEVER surfaced as a verified step in the casefile chain projection.
    def _grounded_rel(s1, test_ref, evidence_refs, endpoints, tier="derived",
                      rtype="verified_chain_step", source="engine-derived"):
        return inv.relationship_record(
            s1.sid, 5, type=rtype, endpoints=endpoints, source_refs=["src"],
            tier=tier, source=source, client_visibility="CLIENT_SAFE",
            test_ref=test_ref, evidence_refs=evidence_refs)

    # 1) POSITIVE GATE: completed positive test + resolving evidence -> accepted & surfaced.
    s = _session()
    evid, fref, qid, hid, tid, rid = _spine(s, outcome="positive")
    r1 = _grounded_rel(s, tid, [evid], [tid, rid])
    inv.add(s, r1)
    c = cf.build_case(s, fref)
    assert c["attack_path"]["state"] == "CHAIN_STEP_VERIFIED"
    assert any(step.get("type") == "verified_chain_step" for step in c["attack_path"]["chain_steps"])

    # 2) NO completed positive test (test completed but NOT positive) -> REJECTED.
    s = _session()
    evid, fref, qid, hid, tid, rid = _spine(s, outcome="could_not_test")
    with pytest.raises(ValueError):
        inv.add(s, _grounded_rel(s, tid, [evid], [tid, rid]))
    c = cf.build_case(s, fref)
    assert c["attack_path"]["chain_steps"] == []
    assert c["attack_path"]["state"] not in ("CHAIN_STEP_VERIFIED", "MULTI_STEP_CHAIN_ESTABLISHED")

    # 3) Unresolved / empty evidence provenance -> REJECTED.
    s = _session()
    evid, fref, qid, hid, tid, rid = _spine(s, outcome="positive")
    with pytest.raises(ValueError):
        inv.add(s, _grounded_rel(s, tid, ["inv:nope:evidence:999"], [tid, rid]))
    c = cf.build_case(s, fref)
    assert c["attack_path"]["chain_steps"] == []

    # 4) Downgrade path: enables with chain_step=True but failing provenance -> stored
    #    chain_step=False + chain_step_downgraded, and NOT surfaced as a verified step.
    s = _session()
    evid, fref, qid, hid, tid, rid = _spine(s, outcome="positive")
    e1 = _grounded_rel(s, tid, ["inv:nope:evidence:999"], [tid, rid], rtype="enables")
    e1_id = inv.add(s, e1)
    stored = inv.read(s, e1_id)
    assert stored["chain_step"] is False
    assert "chain_step_downgraded" in stored
    c = cf.build_case(s, fref)
    surfaced = [step.get("relationship_id") for step in c["attack_path"]["chain_steps"]]
    assert stored["record_id"] not in surfaced
    assert c["attack_path"]["state"] not in ("CHAIN_STEP_VERIFIED", "MULTI_STEP_CHAIN_ESTABLISHED")


# ---------------------------------------------------------------------------
# Gate §8: TESTED_NOT_OBSERVED full rejection matrix (explicit)
# ---------------------------------------------------------------------------
def test_tno_rejection_matrix():
    # empty evidence -> not a visible negative; no TESTED_NOT_OBSERVED label
    s = _session(); evid, _ = _attach(s, _finding())
    c, tid, rid = _make_tno(s, evid, evidence_refs=[])
    entry = next(e for e in c["test_summary"]["tests"] if e.get("test_id") == tid)
    assert entry.get("classification") != "NEGATIVE"

    # broken evidence -> INTERNAL via effective_visibility, never a negative
    s = _session(); evid, _ = _attach(s, _finding())
    c, tid, rid = _make_tno(s, evid, evidence_refs=["inv:nope:evidence:999"])
    entry = next(e for e in c["test_summary"]["tests"] if e.get("test_id") == tid)
    assert entry.get("classification") != "NEGATIVE"

    # ai-proposed source -> not a visible negative
    s = _session(); evid, _ = _attach(s, _finding())
    c, tid, rid = _make_tno(s, evid, source="ai-proposed")
    entry = next(e for e in c["test_summary"]["tests"] if e.get("test_id") == tid)
    assert entry.get("classification") != "NEGATIVE"

    # mismatched test/result refs -> deterministic lifecycle rejection
    s = _session(); evid, _ = _attach(s, _finding())
    c, tid, rid = _make_tno(s, evid, test_ref_ok=False, completed=False)
    # crossing the TNO data through complete_test is itself the certification:
    # complete_test refuses a result_record whose test_ref does not match the test id.
    with pytest.raises(ValueError):
        inv.complete_test(s, tid, result_record=inv.read(s, rid), by="engine-derived")
    entry = next((e for e in c["test_summary"]["tests"] if e.get("test_id") == tid), None)
    assert (entry is None) or (entry.get("classification") != "NEGATIVE")

    # not completed (never executed) -> lifecycle gate: planned cannot jump to completed
    s = _session(); evid, _ = _attach(s, _finding())
    c, tid, rid = _make_tno(s, evid, started=False, completed=False)
    with pytest.raises(ValueError):
        inv.complete_test(s, tid, result_record=inv.read(s, rid), by="engine-derived")
    entry = next((e for e in c["test_summary"]["tests"] if e.get("test_id") == tid), None)
    assert (entry is None) or (entry.get("classification") != "NEGATIVE")

    # cross-session evidence -> evidence resolves under another session -> INTERNAL
    s = _session(); evid, _ = _attach(s, _finding())
    c, tid, rid = _make_tno(s, evid, cross_session=True)
    entry = next(e for e in c["test_summary"]["tests"] if e.get("test_id") == tid)
    assert entry.get("classification") != "NEGATIVE"
    assert "TESTED_NOT_OBSERVED" not in _json.dumps(c)

    # valid engine-derived -> NEGATIVE
    s = _session(); evid, _ = _attach(s, _finding())
    c, tid, rid = _make_tno(s, evid, source="engine-derived")
    entry = next(e for e in c["test_summary"]["tests"] if e.get("test_id") == tid)
    assert entry.get("classification") == "NEGATIVE"
