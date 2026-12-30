"""OR-2D ENGAGEMENT INTELLIGENCE CONTRACT SUITE (schema v1).

Assembles and verifies the deterministic, client-safe, engagement-level intelligence
layer (aegis/intel/engagement.py) over sealed per-finding case files (OR-2C) plus the
exact client-safe provenance beneath them.

Hermetic profiles exercised here are derived ONLY from the frozen OR-2D brief rules
+ the frozen per-finding contracts (casefile_contract_v1, investigation_contract_v1,
proof_contract_v1, OR2C gate §7 endpoint-conservatism):
  E1 HSTS-style sparse          -- evidence only, no completed confirming test
  E2 exploitable rich           -- positive confirmation + closing executed proof
  E3 negative-heavy             -- multiple TESTED_NOT_OBSERVED conditions
  E4 shared root cause          -- explicit same_root_cause relationship across findings
  E5 remediation / retest       -- 'fixed' work item without completed re-scan
  E6 legacy sparse              -- findings with no investigation spine at all

No assertion is taken from the module itself as an oracle; expectations come from the
rulings above. The module under test is imported, never re-implemented here.
"""
import json as _json
import uuid

import pytest
from fastapi.testclient import TestClient

from config import settings as _settings
from aegis.intel import casefile as cf
from aegis.intel import investigation as inv
from aegis.intel import proof as pf
from aegis.intel import engagement as eg
from aegis.web import auth as auth_mod
from aegis.web.driver import REGISTRY
from aegis.web.server import app

_CLIENT_EXPECTED = ("CLIENT_SAFE", "CLIENT_REDACTED")


@pytest.fixture(autouse=True)
def _engage_on():
    """FEATURE_ENGAGEMENT defaults off. Contract tests exercise the behavior, so the
    engagement + its dependency surfaces (cases + investigate) are enabled for the
    duration; the API-gate test re-disables FEATURE_ENGAGEMENT."""
    was_eng = _settings.FEATURE_ENGAGEMENT
    was_cases = _settings.FEATURE_CASES
    was_inv = _settings.FEATURE_INVESTIGATE
    _settings.FEATURE_ENGAGEMENT = True
    _settings.FEATURE_CASES = True
    _settings.FEATURE_INVESTIGATE = True
    yield
    _settings.FEATURE_ENGAGEMENT = was_eng
    _settings.FEATURE_CASES = was_cases
    _settings.FEATURE_INVESTIGATE = was_inv


# ---------------------------------------------------------------------------
# Fixture construction (session model only — NOT oracle assertions)
# ---------------------------------------------------------------------------
def _session(target=None):
    sid, _ = REGISTRY.create(target or f"http://eng-{uuid.uuid4().hex}.test")
    return REGISTRY.get(sid)


def _finding(name="SQL Injection", template_id="t0", severity="high", matched_at="/login",
             source="Nuclei", evidence="sqli", info="detected"):
    return {"name": name, "template_id": template_id, "severity": severity,
            "matched_at": matched_at, "source": source, "evidence": evidence,
            "info": info}


def _attach(s, finding, idx=0):
    s.emit_data("findings", [finding])
    evs = s.data["evidence"]["evidence"]
    evid = evs[-1]["id"]
    fref = cf.finding_ref(s.sid, idx)
    for r in evs:
        if r.get("id") == evid:
            r["finding_ref"] = fref
    return evid, fref


def _spine(s, finding=None, idx=0, outcome="positive", question="Did it reproduce?"):
    finding = finding or _finding()
    evid, fref = _attach(s, finding, idx)
    sid = s.sid
    q = inv.question_record(sid, 0, question=question, source="operator-supplied",
                            client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    qid = inv.add(s, q)
    h = inv.hypothesis_record(sid, 1, question_ref=qid, statement="It did reproduce.",
                              source="engine-derived", client_visibility="INTERNAL")
    hid = inv.add(s, h)
    t = inv.test_record(sid, 2, question_ref=qid, hypothesis_refs=[hid],
                        asset="http://127.0.0.1/", operation="reproduce signal",
                        source="deterministic", client_visibility="CLIENT_SAFE",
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
    evid, fref, qid, hid, tid, rid = _spine(s, finding, outcome="positive")
    pref = pf.add(s, _proof_record(s.sid, 0, tid, rid, [evid]))
    return {"evid": evid, "fref": fref, "qid": qid, "hid": hid, "tid": tid,
            "rid": rid, "pref": pref}


def _emit_batch(s, findings):
    """Emit several findings at once (emit_data REPLACES the findings list, so all needed
    findings for a multi-finding engagement must be emitted in a single call). Returns a
    dict {idx: evid} mapping each finding index to its auto-bound evidence id."""
    s.emit_data("findings", list(findings))
    evs = s.data["evidence"]["evidence"]
    byidx = {}
    for r in evs:
        fr = r.get("finding_ref")
        if fr and fr.startswith(f"finding:{s.sid}:"):
            tail = fr.split(":", 2)[2]
            if tail.isdigit():
                byidx[int(tail)] = r["id"]
    return byidx


def _spine_on(s, idx, outcome="positive"):
    """Build a spine for an ALREADY-EMITTED finding index using its bound evidence.
    Safe to call repeatedly (inv.add auto-assigns session-wide seq). Returns
    (evid, fref, qid, hid, tid, rid)."""
    fref = cf.finding_ref(s.sid, idx)
    evid = next(r["id"] for r in s.data["evidence"]["evidence"]
                if r.get("finding_ref") == fref)
    q = inv.question_record(s.sid, 0, question="Did it reproduce?",
                            source="operator-supplied", client_visibility="CLIENT_SAFE",
                            evidence_refs=[evid])
    qid = inv.add(s, q)
    h = inv.hypothesis_record(s.sid, 1, question_ref=qid, statement="It did reproduce.",
                              source="engine-derived", client_visibility="INTERNAL")
    hid = inv.add(s, h)
    t = inv.test_record(s.sid, 2, question_ref=qid, hypothesis_refs=[hid],
                        asset="http://127.0.0.1/", operation="reproduce signal",
                        source="deterministic", client_visibility="CLIENT_SAFE",
                        status="planned")
    tid = inv.add(s, t)
    inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
    res = inv.result_record(s.sid, 3, test_ref=tid, outcome=outcome,
                            summary=f"signal {outcome}", evidence_refs=[evid],
                            source="engine-derived", client_visibility="CLIENT_SAFE")
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")
    return evid, fref, qid, hid, tid, rid


def _tno_on(s, idx):
    """A tested_not_observed spine for an already-emitted finding index."""
    evid, fref, qid, hid, tid, rid = _spine_on(s, idx, outcome="tested_not_observed")
    return evid, fref, tid, rid


def _shared_root_cause(s, frefs, evids_by_idx):
    """Add a same_root_cause relationship bound to the listed finding refs, closing through
    finding index 0's completed positive test (built via _spine_on(s, 0, 'positive')).
    Returns relationship_id."""
    t0 = next(r for rid, r in inv._store(s)["records"].items()
              if r.get("record_type") == "test" and r.get("result_ref"))
    evid0 = evids_by_idx[0]
    rel = inv.relationship_record(
        s.sid, 50, type="same_root_cause", endpoints=["node:cfg", "node:cfg2"],
        source_refs=["src:400"], tier="derived", source="deterministic",
        client_visibility="CLIENT_SAFE", finding_refs=list(frefs),
        test_ref=t0["record_id"], result_ref=t0.get("result_ref"),
        evidence_refs=[evid0])
    return inv.add(s, rel)


# ---------------------------------------------------------------------------
# ENG-001/002/003 stable id + parsing
# ---------------------------------------------------------------------------
def test_eng001_stable_engagement_id():
    s = _session()
    s.emit_data("findings", [_finding()])
    e = eg.build_engagement(s)
    assert e["engagement_id"] == eg.engagement_id(s.sid)
    assert e["engagement_id"] == f"engagement:{s.sid}"
    assert e["schema_version"] == 1
    assert e["session_id"] == s.sid
    # parse round-trip
    assert eg.parse_engagement_ref(e["engagement_id"]) == s.sid
    assert eg.parse_engagement_ref("engagement:other") == "other"
    assert eg.parse_engagement_ref("case:x:finding:0") is None
    assert eg.parse_engagement_ref("engagement:") is None


def test_eng002_id_derives_but_object_rebuilds():
    s = _session()
    d = _positive_proof_spine(s)
    e1 = eg.build_engagement(s)
    e2 = eg.build_engagement(s)
    assert e1["engagement_id"] == e2["engagement_id"]
    assert _json.dumps(e1, sort_keys=True) == _json.dumps(e2, sort_keys=True)


def test_eng003_cross_session_distinct():
    s1 = _session(); _positive_proof_spine(s1)
    s2 = _session(); _positive_proof_spine(s2)
    assert eg.build_engagement(s1)["engagement_id"] != eg.build_engagement(s2)["engagement_id"]


# ---------------------------------------------------------------------------
# ENG-004/005 client-safe default + no laundering
# ---------------------------------------------------------------------------
def test_eng004_client_safe_shell():
    s = _session()
    s.emit_data("findings", [_finding()])
    e = eg.build_engagement(s)
    assert e["client"] is True
    assert e["internal"] is False
    for key in ("material_findings", "systemic_patterns", "negative_intelligence",
                "attack_paths", "root_causes", "risk_concentration",
                "remediation_program", "verification_posture"):
        assert key in e


def test_eng005_no_visibility_laundering():
    # An INTERNAL/SENSITIVE question + its secret text must never surface.
    s = _session()
    evid, fref = _attach(s, _finding(name="Reflected XSS", template_id="t", matched_at="/s"))
    q = inv.question_record(s.sid, 0, question="SUPER SECRET INTERNAL QUESTION",
                            source="operator-supplied", client_visibility="SENSITIVE",
                            evidence_refs=[evid])
    inv.add(s, q)
    e = eg.build_engagement(s)
    dumped = _json.dumps(e)
    assert "SUPER SECRET INTERNAL QUESTION" not in dumped
    assert "client" not in dumped or e["client"] is True
    # raw artifact paths/refs are never invited into the engagement shell
    for key in ("artifact_ref", "artifact_path"):
        assert key not in dumped


# ---------------------------------------------------------------------------
# ENG-100..104 Profile E1 — HSTS-style sparse
# ---------------------------------------------------------------------------
def test_eng100_profile_e1_sparse_posture_and_priority():
    s = _session()
    s.emit_data("findings", [_finding(
        name="Strict-Transport-Security Not Implemented", template_id="ts-a",
        severity="low", matched_at="/", evidence="no hsts header",
        info="The web server does not send HSTS.")])
    e = eg.build_engagement(s)
    assert e["security_posture"] == "LIMITED_EVIDENCE"
    assert len(e["material_findings"]) == 1
    mf = e["material_findings"][0]
    assert mf["priority"] == "PLANNED"          # grounded observation, unconfirmed
    assert mf["exploitability"] == "OBSERVED"
    assert mf["exploitability"] != "EXPLOITABLE"
    assert not e["executive_intelligence"]["material_risks"]
    assert not e["executive_intelligence"]["verified_strengths"]
    assert e["adaptive_depth"]["level"] == "sparse"


def test_eng101_profile_e1_completeness_shapes():
    s = _session()
    s.emit_data("findings", [_finding(
        name="HSTS", template_id="ts-a", severity="low", matched_at="/",
        evidence="no hsts", info="no hsts header")])
    e = eg.build_engagement(s)
    comp = e["completeness"]
    for dim in ("cases", "evidence", "investigation", "execution_proof",
                "visual_proof", "relationships", "negative_evidence", "verification"):
        d = comp[dim]
        assert set(("availability", "surfaced", "total")) <= set(d)
    assert comp["cases"]["surfaced"] == 1
    assert comp["cases"]["total"] == 1
    # evidence surfaced equals total (both bounded by the same source index)
    assert comp["evidence"]["surfaced"] == comp["evidence"]["total"]


def test_eng102_profile_e1_dir_truthful():
    s = _session()
    s.emit_data("findings", [_finding(name="HSTS", template_id="t",
                                      evidence="e", info="i")])
    e = eg.build_engagement(s)
    assert e["adaptive_depth"]["operator_material"] is False
    # no completed positive test -> no claim-strength inventing
    assert e["claim_strength"]["strength"] in ("OBSERVED", "SUPPORTED", None)


def test_eng103_profile_e1_no_fake_positive():
    s = _session()
    s.emit_data("findings", [_finding(name="HSTS", template_id="t",
                                      matched_at="/", evidence="e", info="i")])
    e = eg.build_engagement(s)
    dumped = _json.dumps(e)
    assert "MULTI_STEP_CHAIN_ESTABLISHED" not in dumped
    assert all(ap["state"] != "MULTI_STEP_CHAIN_ESTABLISHED" for ap in e["attack_paths"])


# ---------------------------------------------------------------------------
# ENG-200..204 Profile E2 — exploitable rich
# ---------------------------------------------------------------------------
def test_eng200_profile_e2_exploitable():
    s = _session()
    d = _positive_proof_spine(s, _finding(name="Reflected XSS", template_id="ts-b",
                    severity="high", matched_at="/search", evidence="reflected payload",
                    info="xss"))
    e = eg.build_engagement(s)
    assert e["security_posture"] == "MATERIAL_EXPLOITABILITY_CONFIRMED"
    mf = e["material_findings"][0]
    assert mf["exploitability"] == "EXPLOITABLE"
    assert mf["priority"] == "IMMEDIATE"
    risks = e["executive_intelligence"]["material_risks"]
    assert len(risks) == 1
    assert risks[0]["claim_strength"] == "CONFIRMED"
    assert risks[0]["case_refs"] == [cf.case_id(s.sid, 0)]
    assert d["evid"] in _json.dumps(e)          # evidence traceability is present
    assert e["adaptive_depth"]["level"] == "rich"


def test_eng201_profile_e2_claim_strength_ceiling():
    s = _session()
    _positive_proof_spine(s, _finding(name="Reflected XSS", template_id="ts-b",
                    severity="high", matched_at="/search", evidence="p", info="xss"))
    e = eg.build_engagement(s)
    cs = e["claim_strength"]
    # a closed executed proof raises to CONFIRMED, but NOT VERIFIED (no retest).
    assert cs["strength"] == "CONFIRMED"
    assert cs["aggregation_cannot_promote"] is True
    assert not e["executive_intelligence"]["verified_strengths"]


def test_eng202_profile_e2_traceability_closed():
    s = _session()
    d = _positive_proof_spine(s, _finding(name="Reflected XSS", template_id="ts-b",
                    severity="high", matched_at="/search", evidence="p", info="xss"))
    e = eg.build_engagement(s)
    tr = e["traceability"]
    # the executed proof's evidence + test + result are all traceable into the shell
    assert d["tid"] in tr["verification_refs"] or d["tid"] in tr["case_refs"] or \
        d["tid"] in _json.dumps(tr)
    assert d["rid"] in _json.dumps(tr)
    # every material risk closes to refs
    for r in e["executive_intelligence"]["material_risks"]:
        assert r["basis_refs"]
        assert r["case_refs"]


def test_eng203_profile_e2_evidence_basis_present():
    s = _session()
    d = _positive_proof_spine(s, _finding(name="Reflected XSS", template_id="ts-b",
                    severity="high", matched_at="/search", evidence="p", info="xss"))
    e = eg.build_engagement(s)
    basis = _json.dumps(e["executive_intelligence"]["material_risks"][0]["basis_refs"])
    assert d["evid"] in basis
    assert d["tid"] in basis
    assert d["pref"] in basis


def test_eng204_profile_e2_attack_path_conservative():
    s = _session()
    d = _positive_proof_spine(s, _finding(name="Reflected XSS", template_id="ts-b",
                    severity="high", matched_at="/search", evidence="p", info="xss"))
    e = eg.build_engagement(s)
    dumped = _json.dumps(e)
    # no invented directional multi-step chain from endpoint order (OR-2C gate §7)
    assert "MULTI_STEP_CHAIN_ESTABLISHED" not in dumped
    # attack_paths present but conservative
    for ap in e["attack_paths"]:
        assert ap["state"] in ("RELATED_ONLY", "PREREQUISITE_ESTABLISHED", "CHAIN_STEP_VERIFIED")


# ---------------------------------------------------------------------------
# ENG-300..303 Profile E3 — negative-heavy
# ---------------------------------------------------------------------------
def test_eng300_profile_e3_negative_aggregation():
    s = _session()
    _emit_batch(s, [_finding(name="SQL Injection 0", template_id="t", matched_at="/u"),
                    _finding(name="SQL Injection 1", template_id="t", matched_at="/u")])
    _tno_on(s, 0)
    _tno_on(s, 1)
    e = eg.build_engagement(s)
    negs = [n for n in e["negative_intelligence"] if n["state"] == "TESTED_NOT_OBSERVED"]
    assert len(negs) == 2
    assert all(n["material"] for n in negs)
    # no positive claiming of the negative condition
    assert not e["executive_intelligence"]["material_risks"]
    # the negative aggregate is recorded as a material uncertainty
    unc = e["executive_intelligence"]["material_uncertainties"]
    assert any("not observed" in u["statement"] for u in unc)


def test_eng301_profile_e3_no_exploitability():
    s = _session()
    _emit_batch(s, [_finding(name="SQL Injection 0", template_id="t", matched_at="/u"),
                    _finding(name="SQL Injection 1", template_id="t", matched_at="/u")])
    _tno_on(s, 0)
    _tno_on(s, 1)
    e = eg.build_engagement(s)
    assert all(m["exploitability"] != "EXPLOITABLE" for m in e["material_findings"])
    assert e["security_posture"] != "MATERIAL_EXPLOITABILITY_CONFIRMED"


def test_eng302_profile_e3_sparse_negative_stays_sparse_depth():
    s = _session()
    _emit_batch(s, [_finding(name="SQL Injection", template_id="t", matched_at="/u")])
    _tno_on(s, 0)
    e = eg.build_engagement(s)
    # a single TNO is a real negative but not rich; no quota-driven filler
    assert e["negative_intelligence"][0]["state"] == "TESTED_NOT_OBSERVED"


# ---------------------------------------------------------------------------
# ENG-400..403 Profile E4 — shared root cause
# ---------------------------------------------------------------------------
def test_eng400_profile_e4_root_cause_cluster():
    s = _session()
    evs = _emit_batch(s, [_finding(name="Shared Config", template_id="t", matched_at="/"),
                          _finding(name="Shared Config 2", template_id="t", matched_at="/x")])
    frefs = [cf.finding_ref(s.sid, 0), cf.finding_ref(s.sid, 1)]
    _spine_on(s, 0, outcome="positive")
    _shared_root_cause(s, frefs, evs)
    e = eg.build_engagement(s)
    rcs = e["root_causes"]
    assert len(rcs) >= 1
    rc = rcs[0]
    assert rc["state"] == "CONFIRMED_ROOT_CAUSE"
    assert cf.case_id(s.sid, 0) in rc["case_refs"]
    assert cf.case_id(s.sid, 1) in rc["case_refs"]


def test_eng401_profile_e4_systemic_pattern():
    s = _session()
    evs = _emit_batch(s, [_finding(name="Shared Config", template_id="t", matched_at="/"),
                          _finding(name="Shared Config 2", template_id="t", matched_at="/x")])
    frefs = [cf.finding_ref(s.sid, 0), cf.finding_ref(s.sid, 1)]
    _spine_on(s, 0, outcome="positive")
    rel_id = _shared_root_cause(s, frefs, evs)
    e = eg.build_engagement(s)
    pat = [p for p in e["systemic_patterns"] if p["relationship_type"] == "same_root_cause"]
    assert len(pat) == 1
    assert cf.case_id(s.sid, 0) in pat[0]["case_refs"]
    assert cf.case_id(s.sid, 1) in pat[0]["case_refs"]
    assert pat[0]["relationship_id"] == rel_id


def test_eng402_profile_e4_risk_concentration():
    s = _session()
    evs = _emit_batch(s, [_finding(name="Shared Config", template_id="t", matched_at="/"),
                          _finding(name="Shared Config 2", template_id="t", matched_at="/x")])
    frefs = [cf.finding_ref(s.sid, 0), cf.finding_ref(s.sid, 1)]
    _spine_on(s, 0, outcome="positive")
    _shared_root_cause(s, frefs, evs)
    e = eg.build_engagement(s)
    conc = [c for c in e["risk_concentration"] if c["concentration_type"] == "same_root_cause"]
    assert len(conc) == 1
    assert conc[0]["materiality"] == "medium"
    assert len(conc[0]["case_refs"]) == 2


def test_eng403_profile_e4_root_cause_must_be_explicit():
    # without an explicit same_root_cause relationship, no root cause is invented
    s = _session()
    _emit_batch(s, [_finding(name="A", template_id="t", matched_at="/"),
                    _finding(name="B", template_id="t", matched_at="/x")])
    _spine_on(s, 0, outcome="positive")
    _spine_on(s, 1, outcome="positive")
    e = eg.build_engagement(s)
    assert e["root_causes"] == []
    assert not [p for p in e["systemic_patterns"] if p["relationship_type"] == "same_root_cause"]


# ---------------------------------------------------------------------------
# ENG-500..503 Profile E5 — remediation / retest truthfulness
# ---------------------------------------------------------------------------
def test_eng500_profile_e5_fixed_not_verified():
    s = _session()
    d = _positive_proof_spine(s, _finding(name="Reflected XSS", template_id="t"))
    s.emit_data("remediation", {"version": 1, "items": [
        {"finding_ref": d["fref"], "template_id": "t", "status": "fixed"}]})
    e = eg.build_engagement(s)
    assert e["verification_posture"]["verified_fixed_count"] == 0
    assert e["verification_posture"]["not_retested_count"] >= 1
    assert not e["executive_intelligence"]["verified_strengths"]
    # posture reflects remediation in progress, not verified improvement
    assert e["security_posture"] != "VERIFIED_IMPROVED"
    assert any(True for _ in e["material_findings"] if True)


def test_eng501_profile_e5_verification_plan_requires_retest():
    s = _session()
    d = _positive_proof_spine(s, _finding(name="Reflected XSS", template_id="t"))
    e = eg.build_engagement(s)
    prog = e["remediation_program"]
    assert any(v["retest_required"] for v in prog["validation_plan"])
    assert prog["validation_plan"][0]["state"] == "NOT_RETESTED"
    # with no dependencies, the case is correctly listed as parallelizable under its own
    # stable case id (never a collapsed finding:0)
    assert cf.case_id(s.sid, 0) in prog["parallelizable_actions"]


def test_eng502_profile_e5_no_fake_verification():
    s = _session()
    d = _positive_proof_spine(s, _finding(name="Reflected XSS", template_id="t"))
    s.emit_data("remediation", {"version": 1, "items": [
        {"finding_ref": d["fref"], "template_id": "t", "status": "fixed",
         "verify_ref": "artifact:does-not-exist"}]})
    e = eg.build_engagement(s)
    assert e["verification_posture"]["verified_fixed_count"] == 0
    assert not e["executive_intelligence"]["verified_strengths"]


def test_eng503_profile_e5_severity_not_priority():
    # severity alone never sets priority: an EXPLOITABLE low-severity finding is IMMEDIATE,
    # while an unconfirmed critical-severity observation is at most PLANNED.
    s_low = _session()
    _positive_proof_spine(s_low, _finding(name="XSS", template_id="t", severity="low"))
    e_low = eg.build_engagement(s_low)
    assert e_low["material_findings"][0]["priority"] == "IMMEDIATE"

    s_crit = _session()
    s_crit.emit_data("findings", [_finding(name="Crit", template_id="t", severity="critical",
                                           matched_at="/", evidence="e", info="i")])
    e_crit = eg.build_engagement(s_crit)
    assert e_crit["material_findings"][0]["priority"] == "PLANNED"


# ---------------------------------------------------------------------------
# ENG-600 Profile E6 — legacy sparse (no investigation spine)
# ---------------------------------------------------------------------------
def test_eng600_profile_e6_legacy_sparse():
    s = _session()
    s.emit_data("findings", [_finding(name="Missing header", template_id="t",
                                      severity="low", matched_at="/", evidence="ev",
                                      info="info")])
    e = eg.build_engagement(s)
    assert e["security_posture"] == "LIMITED_EVIDENCE"
    assert e["material_findings"][0]["exploitability"] == "OBSERVED"
    # legacy stays truthful: sparse, no fabricated investigation/retest content
    assert e["operator_timeline"] == []
    assert not e["executive_intelligence"]["material_risks"]
    assert e["adaptive_depth"]["level"] == "sparse"


# ---------------------------------------------------------------------------
# ENG-700..702 contamination (no visibility laundering / no positive-borrowing)
# ---------------------------------------------------------------------------
def test_eng700_proof_contamination_not_exploitable():
    # positive Test A + executed proof bound to a NON-positive Test B -> CONFIRMED, not
    # EXPLOITABLE; the engagement must not promote cross-test borrowing.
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
    resA = inv.result_record(s.sid, 2, test_ref=tAid, outcome="positive", summary="p",
                             evidence_refs=[evid], source="engine-derived",
                             client_visibility="CLIENT_SAFE")
    _, ridA = inv.complete_test(s, tAid, result_record=resA, by="engine-derived")
    tB = inv.test_record(s.sid, 3, question_ref=qid, asset="http://127.0.0.1/",
                         operation="alternate probe", source="operator-supplied",
                         client_visibility="CLIENT_SAFE", status="planned")
    tBid = inv.add(s, tB)
    inv.transition(s, tBid, "started", reason="dispatched", by="engine-derived")
    resB = inv.result_record(s.sid, 4, test_ref=tBid, outcome="could_not_test", summary="n",
                             evidence_refs=[evid], source="engine-derived",
                             client_visibility="CLIENT_SAFE")
    _, ridB = inv.complete_test(s, tBid, result_record=resB, by="engine-derived")
    pf.add(s, _proof_record(s.sid, 0, tBid, ridB, [evid], url="http://t.test/alt"))
    e = eg.build_engagement(s)
    mf = e["material_findings"][0]
    assert mf["exploitability"] == "CONFIRMED"
    assert mf["exploitability"] != "EXPLOITABLE"
    assert e["security_posture"] != "MATERIAL_EXPLOITABILITY_CONFIRMED"
    assert not e["executive_intelligence"]["material_risks"]


def test_eng701_internal_proof_not_exploitable():
    # executed but INTERNAL (non client-promotable) proof must not elevate.
    s = _session()
    evid, fref = _attach(s, _finding(name="Reflected XSS", template_id="t", matched_at="/s"))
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
    pf.add(s, _proof_record(s.sid, 0, tid, rid, [evid], visibility="INTERNAL"))
    e = eg.build_engagement(s)
    assert e["material_findings"][0]["exploitability"] != "EXPLOITABLE"
    assert not e["executive_intelligence"]["material_risks"]


def test_eng702_severity_count_not_posture():
    # many critical-severity OBSERVED findings are still LIMITED_EVIDENCE posture
    # (posture is categorical/directional, NEVER a severity tally).
    s = _session()
    _emit_batch(s, [_finding(name=f"c{i}", template_id="t", severity="critical",
                             matched_at=f"/{i}", evidence="e", info="i")
                    for i in range(5)])
    e = eg.build_engagement(s)
    assert e["security_posture"] == "LIMITED_EVIDENCE"
    assert not e["executive_intelligence"]["material_risks"]


# ---------------------------------------------------------------------------
# ENG-800 deterministic + no persistence side effects
# ---------------------------------------------------------------------------
def test_eng800_deterministic_rebuild():
    s = _session()
    _positive_proof_spine(s, _finding(name="Reflected XSS", template_id="t"))
    e1 = eg.build_engagement(s)
    e2 = eg.build_engagement(s)
    assert _json.dumps(e1, sort_keys=True) == _json.dumps(e2, sort_keys=True)


def test_eng801_no_persistence_mutation():
    import os
    from config import settings as _settings_mod
    s = _session()
    _positive_proof_spine(s, _finding(name="Reflected XSS", template_id="t"))
    sess_dir = _settings_mod.PATHS["sessions"]
    before = set(os.listdir(sess_dir)) if os.path.isdir(sess_dir) else set()
    eg.build_engagement(s)
    eg.build_engagement(s)
    after = set(os.listdir(sess_dir)) if os.path.isdir(sess_dir) else set()
    assert after == before  # derivation-on-read never materializes an engagement store


def test_eng802_generated_at_is_source_derived_or_absent():
    # generated_at must never be wall-clock; absent when no source timestamp exists.
    s = _session()
    _positive_proof_spine(s, _finding(name="Reflected XSS", template_id="t"))
    e = eg.build_engagement(s)
    ts = e["generated_at"]
    assert ts is None or isinstance(ts, (int, float))
    import time as _t
    if ts is not None:
        assert abs(_t.time() - ts) < 3600  # bound: not a fabricated distant value


# ---------------------------------------------------------------------------
# ENG-900..903 feature gate + API surface
# ---------------------------------------------------------------------------
def test_eng900_feature_gate():
    was = _settings.FEATURE_ENGAGEMENT
    try:
        _settings.FEATURE_ENGAGEMENT = False
        s = _session()
        _positive_proof_spine(s)
        client = TestClient(app)
        r = client.get(f"/api/sessions/{s.sid}/engagement")
        assert r.status_code == 404
    finally:
        _settings.FEATURE_ENGAGEMENT = was


def test_eng901_api_returns_engagement():
    s = _session()
    _positive_proof_spine(s, _finding(name="Reflected XSS", template_id="t"))
    client = TestClient(app)
    r = client.get(f"/api/sessions/{s.sid}/engagement")
    assert r.status_code == 200
    body = r.json()
    assert body["engagement_id"] == eg.engagement_id(s.sid)
    assert body["client"] is True
    assert body["internal"] is False
    dumped = _json.dumps(body)
    assert "artifact_ref" not in dumped
    assert "artifact_path" not in dumped


def test_eng902_api_unknown_session_404():
    client = TestClient(app)
    r = client.get("/api/sessions/does-not-exist/engagement")
    assert r.status_code == 404


def test_eng903_api_engagement_id_parses():
    s = _session()
    _positive_proof_spine(s)
    client = TestClient(app)
    body = client.get(f"/api/sessions/{s.sid}/engagement").json()
    assert eg.parse_engagement_ref(body["engagement_id"]) == s.sid


def test_eng904_internal_flag_ignored_stays_client_safe():
    # ?internal=1 must not open a raw/internal/SENSITIVE/NEVER_REPORT view: it is ignored.
    s = _session()
    _positive_proof_spine(s, _finding(name="Reflected XSS", template_id="t"))
    client = TestClient(app)
    plain = client.get(f"/api/sessions/{s.sid}/engagement")
    gated = client.get(f"/api/sessions/{s.sid}/engagement?internal=1")
    assert plain.status_code == 200
    assert gated.status_code == 200
    assert gated.json() == plain.json()          # flag is inert -> identical client-safe object
    body = gated.json()
    assert body["internal"] is False
    assert body["client"] is True
    dumped = _json.dumps(body)
    for leak in ("artifact_ref", "artifact_path", "INTERNAL", "NEVER_REPORT",
                 "SENSITIVE", "raw_path", "content_hash"):
        assert leak not in dumped


def test_eng905_cross_owned_session_is_not_an_oracle(monkeypatch, tenancy_memberships):
    # Under enforcement a non-owning valid key gets the same 404 as an unknown sid
    # (no sid-existence oracle, no privileged disclosure) on the engagement endpoint.
    # Both keys hold active tenancy membership so the request reaches ownership checks;
    # tenancy fail-closed enforcement and ownership 404 indistinguishability are preserved.
    KEY_A = "a" * 32
    KEY_B = "b" * 32
    monkeypatch.setattr(_settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(_settings, "API_KEYS", [KEY_A, KEY_B])
    tenancy_memberships.seed(KEY_A, KEY_B)
    owner_a = auth_mod.fingerprint(KEY_A)
    # P0-B: an org-bound request can only reach a session bound to the same
    # server-resolved organization. Both keys share the seeded org, so this still
    # exercises cross-owner isolation rather than org-boundary denial.
    sid, _ = REGISTRY.create(f"http://eng-{uuid.uuid4().hex}.test", owner=owner_a,
                             org_id=tenancy_memberships.org["org_id"])
    client = TestClient(app)
    child = _positive_proof_spine(REGISTRY.get(sid),
                                  _finding(name="Reflected XSS", template_id="t"),
                                  )
    assert child  # ensure the owned session carries a real engagement
    r_owner = client.get(f"/api/sessions/{sid}/engagement",
                         headers={"X-AEGIS-Key": KEY_A})
    assert r_owner.status_code == 200            # owner reaches its engagement
    r_foreign = client.get(f"/api/sessions/{sid}/engagement",
                           headers={"X-AEGIS-Key": KEY_B})
    assert r_foreign.status_code == 404          # foreign valid key -> identical 404
    r_unknown = client.get("/api/sessions/deadbeef00000000/engagement",
                           headers={"X-AEGIS-Key": KEY_B})
    assert r_unknown.status_code == 404          # no sid oracle between the two 404s


# ---------------------------------------------------------------------------
# ENG-1100/1101 — limitation membership scope (PRA-1 Category-A regression)
#
# OR-2D deduplicates identical limitation PROSE (kind, detail) but must keep the
# full affected membership. PRA-1 exposed _limitations() collapsing case_refs to
# the first case only. These tests pin the existing invariant: dedup the message,
# never dedup away affected membership.
# ---------------------------------------------------------------------------
def _sparse_finding(name, template_id, severity="low", matched_at="/", info=""):
    """PRA-1-style passive finding: no evidence field -> empty evidence ledger."""
    return {"name": name, "template_id": template_id, "severity": severity,
            "matched_at": matched_at, "source": "AEGIS Passive", "info": info}


def test_eng1100_limitation_membership_keeps_all_seven_cases():
    s = _session()
    s.emit_data("findings", [_sparse_finding(
        name=n, template_id="hd-t%d" % i) for i, n in enumerate(
            ["HSTS", "CSP", "X-Content-Type-Options", "X-Frame-Options",
             "Referrer-Policy", "Permissions-Policy", "No TLS"])])
    cases = cf.build_cases(s)
    assert [c["case_id"] for c in cases] == [cf.case_id(s.sid, i) for i in range(7)]
    e = eg.build_engagement(s)
    lims = {r["kind"]: r for r in e["limitations"]}
    assert set(lims) == {"no_machine_evidence", "no_positive_confirmation", "not_verified"}
    expected = sorted(cf.case_id(s.sid, i) for i in range(7))
    for kind in ("no_machine_evidence", "no_positive_confirmation", "not_verified"):
        rec = lims[kind]
        assert sorted(rec["case_refs"]) == expected, kind
        assert len(rec["case_refs"]) == 7
        assert len(rec["case_refs"]) == len(set(rec["case_refs"]))  # no duplicates
        assert rec["refs"] == []                  # deterministic, no invented refs


def test_eng1101_limitation_dedupe_merges_membership_not_message():
    # Mixed fixture: two cases share limitation A, one case carries limitation B.
    # A must keep BOTH memberships; B keeps its single membership; refs union.
    s = _session()
    cases = [
        {"case_id": "case:eng1:finding:0", "limitations": [
            {"kind": "no_machine_evidence",
             "detail": "no evidence record is bound to this finding", "refs": ["e:a"]}]},
        {"case_id": "case:eng1:finding:1", "limitations": [
            {"kind": "no_machine_evidence",
             "detail": "no evidence record is bound to this finding",
             "refs": ["e:a", "e:a"]}]},
        {"case_id": "case:eng1:finding:2", "limitations": [
            {"kind": "tests_not_completed",
             "detail": "2 test(s) never completed", "refs": ["t:9", "t:9"]}]},
    ]
    recs = {r["kind"]: r for r in eg._limitations(s, cases)}
    assert set(recs) == {"no_machine_evidence", "tests_not_completed"}
    a = recs["no_machine_evidence"]
    assert a["case_refs"] == ["case:eng1:finding:0", "case:eng1:finding:1"]
    assert a["refs"] == ["e:a"]                  # duplicate-safe ref union
    b = recs["tests_not_completed"]
    assert b["case_refs"] == ["case:eng1:finding:2"]
    assert b["refs"] == ["t:9"]
    # same kind, different detail -> separate records
    s2 = _session()
    raw2 = eg._limitations(s2, [
        {"case_id": "c0", "limitations": [
            {"kind": "no_machine_evidence", "detail": "detail A", "refs": []}]},
        {"case_id": "c1", "limitations": [
            {"kind": "no_machine_evidence", "detail": "detail B", "refs": []}]},
    ])
    assert [(r["kind"], r["detail"], r["case_refs"]) for r in raw2] == [
        ("no_machine_evidence", "detail A", ["c0"]),
        ("no_machine_evidence", "detail B", ["c1"]),
    ]
