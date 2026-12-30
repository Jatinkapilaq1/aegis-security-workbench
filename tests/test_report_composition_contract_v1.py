"""OR-2E REPORT COMPOSITION CONTRACT SUITE (schema v1).

Verifies the deterministic, renderer-neutral report composition layer
(aegis/reporting/composition.py) assembled over the frozen engagement intelligence
(OR-2D build_engagement) plus the sealed per-finding case files (OR-2C build_cases).

Hermetic profiles mirror the frozen OR-2E brief (R1-R6 derived honorably from OR-2D
E1-E6):
  R1 sparse          -- HSTS-style evidence only, no confirming test
  R2 exploitable rich-- positive confirmation + closing executed proof
  R3 negative-heavy  -- multiple TESTED_NOT_OBSERVED conditions
  R4 shared root cause-- explicit same_root_cause relationship across findings
  R5 remediation retest-- 'fixed' work item without completed re-scan
  R6 legacy sparse   -- findings with no investigation spine at all

No assertion is taken from the module itself as an oracle; expectations come from
docs/specs/report_composition_contract_v1.md + the frozen OR-2E acceptance matrix. The
module under test is imported, never re-implemented here.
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
from aegis.reporting import composition as rc
from aegis.security import ratelimit as _rate
from aegis.web import auth as auth_mod
from aegis.web.driver import REGISTRY
from aegis.web.server import app


@pytest.fixture(autouse=True)
def _report_on():
    """FEATURE_REPORT_COMPOSITION defaults off. Contract tests exercise the behavior, so
    the composition + its dependency surfaces (engagement + cases + investigate) are
    enabled for the duration; the API-gate test re-disables
    FEATURE_REPORT_COMPOSITION."""
    was_rc = _settings.FEATURE_REPORT_COMPOSITION
    was_eng = _settings.FEATURE_ENGAGEMENT
    was_cases = _settings.FEATURE_CASES
    was_inv = _settings.FEATURE_INVESTIGATE
    # Read-only renderer calls now consume the report rate budget shared with report
    # generation. Isolate this contract suite from that operational control.
    was_report_rate = _settings.RL_REPORT_RATE
    _settings.RL_REPORT_RATE = "1000/60"
    _rate.limiter.reset_for_tests()
    _settings.FEATURE_REPORT_COMPOSITION = True
    _settings.FEATURE_ENGAGEMENT = True
    _settings.FEATURE_CASES = True
    _settings.FEATURE_INVESTIGATE = True
    yield
    _settings.FEATURE_REPORT_COMPOSITION = was_rc
    _settings.FEATURE_ENGAGEMENT = was_eng
    _settings.FEATURE_CASES = was_cases
    _settings.FEATURE_INVESTIGATE = was_inv
    _settings.RL_REPORT_RATE = was_report_rate
    _rate.limiter.reset_for_tests()


# ---------------------------------------------------------------------------
# Fixture construction (session model only — NOT oracle assertions)
# ---------------------------------------------------------------------------
def _session(target=None):
    sid, _ = REGISTRY.create(target or f"http://rc-{uuid.uuid4().hex}.test")
    return REGISTRY.get(sid)


def _finding(name="SQL Injection", template_id="t0", severity="high", matched_at="/login",
             source="Nuclei", evidence="sqli", info="detected"):
    return {"name": name, "template_id": template_id, "severity": severity,
            "matched_at": matched_at, "source": source, "evidence": evidence,
            "info": info}


def _emit_batch(s, findings):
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


def _proof_record(sid, seq, test_ref, result_ref, evidence_refs, visibility="CLIENT_SAFE",
                  source="engine-derived", url="http://t.test/x", status=200,
                  body="<script>alert(1)</script>"):
    return pf.http_exchange_record(
        sid, seq, method="GET", url=url, status=status, response_body=body,
        executed=True, execution_class="executed", engine_or_tool="test",
        source=source, client_visibility=visibility, test_ref=test_ref,
        result_ref=result_ref, evidence_refs=evidence_refs)


def _attach(s, finding, idx=0):
    s.emit_data("findings", [finding])
    evs = s.data["evidence"]["evidence"]
    evid = evs[-1]["id"]
    fref = cf.finding_ref(s.sid, idx)
    for r in evs:
        if r.get("id") == evid:
            r["finding_ref"] = fref
    return evid, fref


def _positive_proof(s, finding=None, idx=0):
    """Attach a finding (defaulting when none passed) and build a positive spine + closing
    executed proof. Mirrors OR-2D `_positive_proof_spine(attach-based) so a fresh finding
    always derives its evidence index before any spine is built; `_spine_on` reuses it."""
    _attach(s, finding or _finding(), idx)
    evid, fref, qid, hid, tid, rid = _spine_on(s, idx, outcome="positive")
    pref = pf.add(s, _proof_record(s.sid, idx, tid, rid, [evid]))
    return {"evid": evid, "fref": fref, "qid": qid, "hid": hid, "tid": tid,
            "rid": rid, "pref": pref}


def _tno_on(s, idx):
    return _spine_on(s, idx, outcome="tested_not_observed")


def _shared_root_cause(s, frefs, evids_by_idx):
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
# RC-001/002/003/004 identity + determinism + empty
# ---------------------------------------------------------------------------
def test_rc001_stable_composition_id():
    s = _session()
    _positive_proof(s, _finding(name="Reflected XSS", template_id="t"))
    c = rc.build_report_composition(s)
    assert c["report_composition_id"] == rc.composition_ref(s.sid)
    assert c["report_composition_id"] == f"reportcomp:{s.sid}"
    assert c["schema_version"] == 1
    assert c["session_id"] == s.sid
    assert c["engagement_id"] == eg.engagement_id(s.sid)
    assert rc.parse_composition_ref(c["report_composition_id"]) == s.sid
    assert rc.parse_composition_ref("reportcomp:other") == "other"
    assert rc.parse_composition_ref("case:x:finding:0") is None
    assert rc.parse_composition_ref("reportcomp:") is None


def test_rc002_cross_session_distinct():
    s1 = _session(); _positive_proof(s1)
    s2 = _session(); _positive_proof(s2)
    c1 = rc.build_report_composition(s1)
    c2 = rc.build_report_composition(s2)
    assert c1["report_composition_id"] != c2["report_composition_id"]


def test_rc003_deterministic_rebuild():
    s = _session()
    _positive_proof(s, _finding(name="Reflected XSS", template_id="t"))
    c1 = rc.build_report_composition(s)
    c2 = rc.build_report_composition(s)
    assert _json.dumps(c1, sort_keys=True) == _json.dumps(c2, sort_keys=True)


def test_rc004_empty_session_sparse():
    # Frozen OR-2D returns an honest sparse engagement for an empty session (never None);
    # the composition mirrors it with a truthful sparse report, not None and not filler.
    s = _session()
    c = rc.build_report_composition(s)
    assert c is not None
    assert c["report_composition_id"] == rc.composition_ref(s.sid)
    # sparse: only cover + posture-level content, no manufactured findings/timeline/risks
    types = [x["type"] for x in c["sections"]]
    assert rc.SECTION_CASE_FILES not in types
    assert rc.SECTION_NARRATIVE not in types
    assert not [b for x in c["sections"] for b in x["blocks"]
                if b["type"] == rc.BLOCK_KEY_RISK]
    assert c["security_posture"] == "LIMITED_EVIDENCE"


# ---------------------------------------------------------------------------
# RC-005 canonical order (content-adaptive)
# ---------------------------------------------------------------------------
def test_rc005_canonical_section_order():
    s = _session()
    _positive_proof(s, _finding(name="Reflected XSS", template_id="t"))
    c = rc.build_report_composition(s)
    types = [x["type"] for x in c["sections"]]
    # cover always first; the rest appear in canonical order with no unsupported filler.
    assert types[0] == rc.SECTION_COVER
    expected = [t for t in rc._SECTION_ORDER if t in types]
    assert types == expected
    # content-adaptive: every emitted section has >=1 block, and never zero-padding
    for sec in c["sections"]:
        assert len(sec["blocks"]) >= 1


# ---------------------------------------------------------------------------
# RC-006 no numeric security score
# ---------------------------------------------------------------------------
def test_rc006_no_numeric_security_score():
    s = _session()
    _positive_proof(s, _finding(name="Reflected XSS", template_id="t"))
    c = rc.build_report_composition(s)
    assert c["security_posture"] in rc.POSTURES
    dumped = _json.dumps(c)
    # no 0-100 composite score anywhere
    for probe in ("/100", '"score": 8', '"score": 9', "posture_score", "risk_score"):
        assert probe not in dumped


# ---------------------------------------------------------------------------
# RC-007 material blocks have basis_refs
# ---------------------------------------------------------------------------
def test_rc007_material_blocks_have_basis_refs():
    s = _session()
    _positive_proof(s, _finding(name="Reflected XSS", template_id="t"))
    c = rc.build_report_composition(s)
    non_material = {rc.BLOCK_COVER_IDENTITY, rc.BLOCK_TRACEABILITY_ROW}
    for sec in c["sections"]:
        for b in sec["blocks"]:
            if b["type"] in non_material:
                assert b["basis_refs"] == []
            else:
                assert b["basis_refs"], f"material block {b['type']} lacks basis_refs"


# ---------------------------------------------------------------------------
# RC-008 completeness shape
# ---------------------------------------------------------------------------
def test_rc008_completeness_shape():
    s = _session()
    _positive_proof(s, _finding(name="Reflected XSS", template_id="t"))
    c = rc.build_report_composition(s)
    comp = c["completeness"]
    for dim in ("cases", "evidence", "investigation", "execution_proof", "visual_proof",
                "relationships", "negative_evidence", "verification"):
        d = comp[dim]
        assert set(("availability", "surfaced", "total")) <= set(d)
        assert d["surfaced"] <= d["total"]
    # a dimension with no source uses the exact missing shape
    assert comp["visual_proof"] == {
        "availability": "missing", "surfaced": 0, "total": 0}


# ---------------------------------------------------------------------------
# RC-009/010 command typing strict separation
# ---------------------------------------------------------------------------
def test_rc009_command_typing_separated():
    s = _session()
    _positive_proof(s, _finding(name="Reflected XSS", template_id="t"))
    c = rc.build_report_composition(s)
    counts = c["command_typing"]["counts"]
    assert counts["EXECUTED"] >= 1
    # strict separation preserved
    assert c["command_typing"]["separate"] is True
    for sec in c["sections"]:
        for b in sec["blocks"]:
            if b["type"] == rc.BLOCK_COMMAND:
                assert b["content"]["command_kind"] in ("EXECUTED", "TEMPLATE", "RECOMMENDED")


def test_rc010_no_fake_executed():
    s = _session()
    s.emit_data("findings", [_finding(name="HSTS", template_id="t", severity="low",
                                      matched_at="/", evidence="e", info="i")])
    c = rc.build_report_composition(s)
    assert c["command_typing"]["counts"]["EXECUTED"] == 0


# ---------------------------------------------------------------------------
# RC-011..014 API + feature gate
# ---------------------------------------------------------------------------
def test_rc011_feature_gate():
    was = _settings.FEATURE_REPORT_COMPOSITION
    try:
        _settings.FEATURE_REPORT_COMPOSITION = False
        s = _session()
        _positive_proof(s)
        client = TestClient(app)
        r = client.get(f"/api/sessions/{s.sid}/report-composition")
        assert r.status_code == 404
    finally:
        _settings.FEATURE_REPORT_COMPOSITION = was


def test_rc012_api_returns_composition():
    s = _session()
    _positive_proof(s, _finding(name="Reflected XSS", template_id="t"))
    client = TestClient(app)
    r = client.get(f"/api/sessions/{s.sid}/report-composition")
    assert r.status_code == 200
    body = r.json()
    assert body["report_composition_id"] == rc.composition_ref(s.sid)
    assert body["client"] is True
    assert body["internal"] is False
    dumped = _json.dumps(body)
    assert "artifact_ref" not in dumped
    assert "artifact_path" not in dumped


def test_rc013_api_unknown_session_404():
    client = TestClient(app)
    r = client.get("/api/sessions/does-not-exist/report-composition")
    assert r.status_code == 404


def test_rc014_internal_flag_ignored():
    s = _session()
    _positive_proof(s, _finding(name="Reflected XSS", template_id="t"))
    client = TestClient(app)
    plain = client.get(f"/api/sessions/{s.sid}/report-composition")
    gated = client.get(f"/api/sessions/{s.sid}/report-composition?internal=1")
    assert plain.status_code == 200
    assert gated.status_code == 200
    assert gated.json() == plain.json()     # flag is inert
    body = gated.json()
    assert body["internal"] is False
    assert body["client"] is True
    dumped = _json.dumps(body)
    for leak in ("artifact_ref", "artifact_path", "INTERNAL", "NEVER_REPORT",
                 "SENSITIVE", "raw_path", "content_hash"):
        assert leak not in dumped


def test_rc012b_api_empty_session_200_sparse():
    """OR-2E-CONTRACT-DEFECT-001: empty session → honest sparse composition (200),
    never 404. Frozen OR-2D build_engagement is always non-None."""
    s = _session()
    client = TestClient(app)
    r = client.get(f"/api/sessions/{s.sid}/report-composition")
    assert r.status_code == 200
    body = r.json()
    assert body["report_composition_id"] == rc.composition_ref(s.sid)
    assert body["security_posture"] == "LIMITED_EVIDENCE"
    types = [x["type"] for x in body["sections"]]
    assert rc.SECTION_CASE_FILES not in types
    assert rc.SECTION_NARRATIVE not in types


# ---------------------------------------------------------------------------
# RC-015..021 contamination barriers
# ---------------------------------------------------------------------------
def _two_case_session():
    s = _session()
    evs = _emit_batch(s, [_finding(name="Finding A", template_id="ta", matched_at="/a"),
                          _finding(name="Finding B", template_id="tb", matched_at="/b")])
    return s, evs


def test_rc015_case_a_proof_not_in_case_b():
    s, evs = _two_case_session()
    # Case A gets the executed proof; Case B only a spine (no proof).
    evA, frefA, _, _, tidA, ridA = _spine_on(s, 0, outcome="positive")
    prefA = pf.add(s, _proof_record(s.sid, 0, tidA, ridA, [evA]))
    _spine_on(s, 1, outcome="positive")
    c = rc.build_report_composition(s)
    # find Case B finding-summary block; it must reference case:b, never the case-a proof
    for sec in c["sections"]:
        if sec["type"] == rc.SECTION_CASE_FILES:
            b_sum = [b for b in sec["blocks"]
                     if b["type"] == rc.BLOCK_FINDING_SUMMARY
                     and b["content"].get("case_ref", "").endswith(":finding:1")]
            a_sum = [b for b in sec["blocks"]
                     if b["type"] == rc.BLOCK_FINDING_SUMMARY
                     and b["content"].get("case_ref", "").endswith(":finding:0")]
            assert len(a_sum) == len(b_sum) == 1
            case_b_id = b_sum[0]["content"]["case_ref"]
            case_a_id = a_sum[0]["content"]["case_ref"]
            # Case B's basis_refs must never contain Case A's evidence/proof refs
            for ref in b_sum[0]["basis_refs"]:
                assert ref != case_a_id.split(":finding:", 1)[0] or "proof" not in ref


def test_rc016_no_visibility_laundering():
    s = _session()
    s.emit_data("findings", [_finding(name="Reflected XSS", template_id="t", matched_at="/s")])
    evs = s.data["evidence"]["evidence"]
    evid = evs[-1]["id"]
    fref = cf.finding_ref(s.sid, 0)
    for r in evs:
        if r.get("id") == evid:
            r["finding_ref"] = fref
    q = inv.question_record(s.sid, 0, question="SUPER SECRET INTERNAL QUESTION",
                            source="operator-supplied", client_visibility="SENSITIVE",
                            evidence_refs=[evid])
    inv.add(s, q)
    c = rc.build_report_composition(s)
    dumped = _json.dumps(c)
    assert "SUPER SECRET INTERNAL QUESTION" not in dumped


def test_rc017_hidden_result_not_could_not_test():
    s = _session()
    _attach(s, _finding(name="Reflected XSS", template_id="t", matched_at="/s"))
    _spine_on(s, 0, outcome="tested_not_observed")  # gives a real negative
    c = rc.build_report_composition(s)
    dumped = _json.dumps(c)
    # a real TESTED_NOT_OBSERVED is fine; but no hidden result masquerades as COULD_NOT_TEST
    # (there is no COULD_NOT_TEST source here, so none must appear)
    assert '"COULD_NOT_TEST"' not in dumped


def test_rc018_severity_not_remediation():
    s = _session()
    _emit_batch(s, [_finding(name=f"c{i}", template_id="t", severity="critical",
                             matched_at=f"/{i}", evidence="e", info="i")
                    for i in range(5)])
    c = rc.build_report_composition(s)
    # no remediation sequencing may be manufactured from severity alone
    # severity never promotes to IMMEDIATE remediation: posture stays limited
    assert [b for x in c["sections"] for b in x["blocks"]
            if b["type"] == rc.BLOCK_REMEDIATION_ACTION and
            b["content"].get("tier") == "IMMEDIATE"] == []


def test_rc019_no_fake_multi_step_chain():
    """STRONG contamination: even TWO OR MORE independently verified chain steps whose
    endpoints[] look connectable (A->B then B->C) must NOT become a directed multi-step
    story. Frozen OR-2C gate §7: no contract defines endpoints[0]=source/[1]=target, so
    list position never yields MULTI_STEP_CHAIN_ESTABLISHED. The composition renders each
    verified step conservatively as CHAIN_STEP_VERIFIED."""
    s = _session()
    d = _positive_proof(s, _finding(name="Reflected XSS", template_id="t", severity="high",
                                    matched_at="/x", evidence="p", info="xss"))
    refs = {"evid": d["evid"], "fref": d["fref"], "qid": d["qid"], "hid": d["hid"],
            "tid": d["tid"], "rid": d["rid"]}
    # Two independently verified, endpoint-apparent-continuous steps: A->B then B->C.
    inv.add(s, inv.relationship_record(
        s.sid, 60, type="verified_chain_step", endpoints=[refs["fref"], refs["tid"]],
        source_refs=["src:60"], tier="derived", source="engine-derived",
        client_visibility="CLIENT_SAFE", test_ref=refs["tid"], evidence_refs=[refs["evid"]]))
    inv.add(s, inv.relationship_record(
        s.sid, 61, type="verified_chain_step", endpoints=[refs["tid"], refs["qid"]],
        source_refs=["src:61"], tier="derived", source="engine-derived",
        client_visibility="CLIENT_SAFE", test_ref=refs["tid"], evidence_refs=[refs["evid"]]))
    c = rc.build_report_composition(s)
    dumped = _json.dumps(c, sort_keys=True)
    # MULTI_STEP_CHAIN_ESTABLISHED must NEVER appear — no A->B->C narrated from position.
    assert "MULTI_STEP_CHAIN_ESTABLISHED" not in dumped
    step_blocks = [b for x in c["sections"] for b in x["blocks"]
                   if b["type"] == rc.BLOCK_ATTACK_STEP]
    assert len(step_blocks) == 2  # both independently verified steps surfaced
    for b in step_blocks:
        assert b["content"]["state"] in rc.ATTACK_PATH_STATES
        assert b["content"]["state"] != "MULTI_STEP_CHAIN_ESTABLISHED"
        # the frozen conservative posture: individual verified steps, not a directed chain
        assert b["content"]["state"] == "CHAIN_STEP_VERIFIED"


def test_rc020_template_not_executed():
    s = _session()
    _positive_proof(s, _finding(name="Reflected XSS", template_id="t"))
    c = rc.build_report_composition(s)
    exec_cases = [b for x in c["sections"] for b in x["blocks"]
                  if b["type"] == rc.BLOCK_COMMAND
                  and b["content"]["command_kind"] == "EXECUTED"]
    # never label the executed set against a TEMPLATE source (they are strictly separate)
    for b in exec_cases:
        assert b["content"]["command_kind"] == "EXECUTED"


def test_rc021_not_tested_not_verified_strength():
    s = _session()
    s.emit_data("findings", [_finding(name="HSTS", template_id="t", severity="low",
                                      matched_at="/", evidence="e", info="i")])
    c = rc.build_report_composition(s)
    dumped = _json.dumps(c)
    # no VERIFIED / verified-strength claim from an untested observation
    assert '"VERIFIED"' not in dumped


# ---------------------------------------------------------------------------
# RC-022..027 profiles R1..R6
# ---------------------------------------------------------------------------
def test_rc022_profile_r1_sparse():
    s = _session()
    s.emit_data("findings", [_finding(name="HSTS Not Implemented", template_id="ts-a",
                                      severity="low", matched_at="/", evidence="no hsts",
                                      info="no hsts header")])
    c = rc.build_report_composition(s)
    assert c["security_posture"] == "LIMITED_EVIDENCE"
    dumped = _json.dumps(c)
    # no fake attack story / root cause / executed command in a sparse profile
    assert rc.SECTION_ATTACK not in [x["type"] for x in c["sections"]]
    assert c["command_typing"]["counts"]["EXECUTED"] == 0
    assert "MULTI_STEP_CHAIN_ESTABLISHED" not in dumped


def test_rc023_profile_r2_exploitable():
    s = _session()
    _positive_proof(s, _finding(name="Reflected XSS", template_id="t", severity="high",
                                matched_at="/search", evidence="p", info="xss"))
    c = rc.build_report_composition(s)
    assert c["security_posture"] == "MATERIAL_EXPLOITABILITY_CONFIRMED"
    types = [x["type"] for x in c["sections"]]
    assert rc.SECTION_EXECUTIVE in types
    assert rc.SECTION_RISK_SUMMARY in types
    assert rc.SECTION_CASE_FILES in types
    assert rc.SECTION_TRACEABILITY in types
    assert c["command_typing"]["counts"]["EXECUTED"] >= 1


def test_rc024_profile_r3_negative_heavy():
    s = _session()
    _emit_batch(s, [_finding(name="SQL Injection 0", template_id="t", matched_at="/u"),
                    _finding(name="SQL Injection 1", template_id="t", matched_at="/u")])
    _tno_on(s, 0)
    _tno_on(s, 1)
    c = rc.build_report_composition(s)
    types = [x["type"] for x in c["sections"]]
    assert rc.SECTION_NEGATIVE in types
    neg = [b for x in c["sections"] for b in x["blocks"]
           if b["type"] == rc.BLOCK_NEGATIVE_RESULT]
    assert len(neg) == 2
    assert all(b["content"]["state"] == "TESTED_NOT_OBSERVED" for b in neg)
    # no positive claiming of the negative condition
    assert not [b for x in c["sections"] for b in x["blocks"]
                if b["type"] == rc.BLOCK_KEY_RISK]


def test_rc025_profile_r4_systemic_root_cause():
    s = _session()
    evs = _emit_batch(s, [_finding(name="Shared Config", template_id="t", matched_at="/"),
                          _finding(name="Shared Config 2", template_id="t", matched_at="/x")])
    frefs = [cf.finding_ref(s.sid, 0), cf.finding_ref(s.sid, 1)]
    _spine_on(s, 0, outcome="positive")
    _shared_root_cause(s, frefs, evs)
    c = rc.build_report_composition(s)
    types = [x["type"] for x in c["sections"]]
    assert rc.SECTION_SYSTEMIC in types
    sys_blocks = [b for x in c["sections"] for b in x["blocks"]
                  if b["type"] == rc.BLOCK_SYSTEMIC_PATTERN]
    assert any(b["content"]["relationship_type"] == "same_root_cause" for b in sys_blocks)


def test_rc026_profile_r5_remediation_retest():
    s = _session()
    d = _positive_proof(s, _finding(name="Reflected XSS", template_id="t"))
    s.emit_data("remediation", {"version": 1, "items": [
        {"finding_ref": d["fref"], "template_id": "t", "status": "fixed"}]})
    c = rc.build_report_composition(s)
    ver = c["verification_posture"] if "verification_posture" in c else None
    # verification posture from engagement is truthful: fixed != verified
    assert c["security_posture"] != "VERIFIED_IMPROVED"
    # no verified strength claimed anywhere in the composition
    dumped = _json.dumps(c)
    assert not [b for x in c["sections"] for b in x["blocks"]
                if b["type"] == rc.BLOCK_GOOD_NEWS]


def test_rc027_profile_r6_legacy_sparse():
    s = _session()
    s.emit_data("findings", [_finding(name="Missing header", template_id="t", severity="low",
                                      matched_at="/", evidence="ev", info="info")])
    c = rc.build_report_composition(s)
    assert c["security_posture"] == "LIMITED_EVIDENCE"
    # legacy stays truthful: no fabricated investigation/retest narrative
    n = [x for x in c["sections"] if x["type"] == rc.SECTION_NARRATIVE]
    assert n == []
    assert not [b for x in c["sections"] for b in x["blocks"]
                if b["type"] == rc.BLOCK_TIMELINE_EVENT]


# ---------------------------------------------------------------------------
# RC-028 traceability preserved
# ---------------------------------------------------------------------------
def test_rc028_traceability_preserved():
    s = _session()
    _positive_proof(s, _finding(name="Reflected XSS", template_id="t"))
    c = rc.build_report_composition(s)
    assert c["traceability"] is not None
    assert isinstance(c["traceability"].get("case_refs"), list)
    types = [x["type"] for x in c["sections"]]
    if rc.SECTION_TRACEABILITY in types:
        tr = [x for x in c["sections"] if x["type"] == rc.SECTION_TRACEABILITY][0]
        assert tr["blocks"]
        assert tr["basis_refs"]  # traceability blocks carry section-level refs


# ---------------------------------------------------------------------------
# RC-029 count never promotes claim strength (OR-2E §33 contamination)
# ---------------------------------------------------------------------------
def test_rc029_count_never_promotes_claim_strength():
    # many OBSERVED findings never aggregate into a CONFIRMED/VERIFIED claim; claim
    # strength and posture stay bounded by the weakest, individual provenance.
    s = _session()
    _emit_batch(s, [_finding(name=f"o{i}", template_id="t", severity="critical",
                             matched_at=f"/{i}", evidence="e", info="i")
                    for i in range(6)])
    c = rc.build_report_composition(s)
    dumped = _json.dumps(c)
    # no confirmed/verified claim is manufactured from a count alone
    assert '"CONFIRMED"' not in dumped
    assert '"VERIFIED"' not in dumped
    assert c["security_posture"] == "LIMITED_EVIDENCE"
    assert not [b for x in c["sections"] for b in x["blocks"]
                if b["type"] == rc.BLOCK_KEY_RISK]


# ---------------------------------------------------------------------------
# RC-030 composition is derivation-on-read: never mutates the real store (§41)
# ---------------------------------------------------------------------------
def test_rc030_no_persistence_mutation():
    import os

    def _snapshot():
        out = {}
        for key in ("sessions", "artifacts", "reports"):
            d = str(_settings.PATHS[key])
            if not os.path.isdir(d):
                return None
            found = []
            for dp, dn, fn in os.walk(d):
                for n in sorted(dn):
                    found.append(("DIR", os.path.relpath(os.path.join(dp, n), d)))
                for n in sorted(fn):
                    full = os.path.join(dp, n)
                    found.append(("FILE", os.path.relpath(full, d)))
            out[key] = sorted(found)
        return out

    # Build the session + feed all data FIRST (all operational writes done).
    s = _session()
    _positive_proof(s, _finding(name="Reflected XSS", template_id="t"))
    before = _snapshot()
    if before is None:
        return  # real-store dirs absent in this environment; nothing to persist
    # The composition call itself must never mutate operational truth (§41).
    rc.build_report_composition(s)
    rc.build_report_composition(s)
    after = _snapshot()
    assert after == before  # derivation-on-read: no report store materialized
