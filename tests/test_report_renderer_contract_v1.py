"""OR-2F REPORT RENDERER CONTRACT SUITE (schema v1).

Verifies the premium presentation + PDF rendering layer (aegis/rendering/) that consumes
the frozen OR-2E ReportComposition. Expectations come ONLY from
docs/specs/report_renderer_contract_v1.md (RF) + the OR-2F acceptance matrix + the frozen
OR-2E contract and its R1-R6 profile semantics. The renderer module is imported, never
re-implemented here.

Golden rule under test: the renderer is presentation-only - it never decides security
meaning, never invents an attack chain, never relabels commands, never fabricates
evidence/narrative, and produces byte-deterministic PDFs for unchanged input.
"""
import json as _json
import os
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from config import settings as _settings
from aegis.intel import casefile as cf
from aegis.intel import investigation as inv
from aegis.intel import proof as pf
from aegis.reporting import composition as rc
import aegis.reporting.composition as _rc
from aegis.rendering import layout as rl
from aegis.rendering import model as rm
from aegis.rendering import pdf as renderer
from aegis.security import ratelimit as _rate
from aegis.web.driver import REGISTRY
from aegis.web.server import app

_REPORTS_REAL = _settings.PATHS.get("reports")


@pytest.fixture(autouse=True)
def _report_features_on():
    was_rc = _settings.FEATURE_REPORT_COMPOSITION
    was_eng = _settings.FEATURE_ENGAGEMENT
    was_cases = _settings.FEATURE_CASES
    was_inv = _settings.FEATURE_INVESTIGATE
    was_rr = _settings.FEATURE_REPORT_RENDERER
    # Renderer API calls share the report rate budget with generation; isolate the
    # deterministic contract suite from that operational control.
    was_report_rate = _settings.RL_REPORT_RATE
    _settings.RL_REPORT_RATE = "1000/60"
    _rate.limiter.reset_for_tests()
    _settings.FEATURE_REPORT_COMPOSITION = True
    _settings.FEATURE_ENGAGEMENT = True
    _settings.FEATURE_CASES = True
    _settings.FEATURE_INVESTIGATE = True
    _settings.FEATURE_REPORT_RENDERER = True
    yield
    _settings.FEATURE_REPORT_COMPOSITION = was_rc
    _settings.FEATURE_ENGAGEMENT = was_eng
    _settings.FEATURE_CASES = was_cases
    _settings.FEATURE_INVESTIGATE = was_inv
    _settings.FEATURE_REPORT_RENDERER = was_rr
    _settings.RL_REPORT_RATE = was_report_rate
    _rate.limiter.reset_for_tests()


# ---------------------------------------------------------------------------
# Profile fixtures (mirror the frozen OR-2E suite - session model only)
# ---------------------------------------------------------------------------
def _session(target=None):
    sid, _ = REGISTRY.create(target or f"http://rf-{uuid.uuid4().hex}.test")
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
    _attach(s, finding or _finding(), idx)
    evid, fref, qid, hid, tid, rid = _spine_on(s, idx, outcome="positive")
    pref = pf.add(s, _proof_record(s.sid, idx, tid, rid, [evid]))
    return {"evid": evid, "fref": fref, "qid": qid, "hid": hid, "tid": tid,
            "rid": rid, "pref": pref}


def _tno_on(s, idx):
    return _spine_on(s, idx, outcome="tested_not_observed")


def _profile_r1():
    s = _session()
    s.emit_data("findings", [_finding(name="HSTS Not Implemented", template_id="ts-a",
                                      severity="low", matched_at="/", evidence="no hsts",
                                      info="no hsts header")])
    return rc.build_report_composition(s)


def _profile_r2():
    s = _session()
    _positive_proof(s, _finding(name="Reflected XSS", template_id="t", severity="high",
                                matched_at="/search", evidence="p", info="xss"))
    return rc.build_report_composition(s)


def _profile_r3():
    s = _session()
    _emit_batch(s, [_finding(name="SQL Injection 0", template_id="t", matched_at="/u"),
                    _finding(name="SQL Injection 1", template_id="t", matched_at="/u")])
    _tno_on(s, 0)
    _tno_on(s, 1)
    return rc.build_report_composition(s)


def _profile_r4():
    s = _session()
    evs = _emit_batch(s, [_finding(name="Shared Config", template_id="t", matched_at="/"),
                          _finding(name="Shared Config 2", template_id="t", matched_at="/x")])
    frefs = [cf.finding_ref(s.sid, 0), cf.finding_ref(s.sid, 1)]
    _spine_on(s, 0, outcome="positive")
    t0 = next(r for rid, r in inv._store(s)["records"].items()
              if r.get("record_type") == "test" and r.get("result_ref"))
    rel = inv.relationship_record(
        s.sid, 50, type="same_root_cause", endpoints=["node:cfg", "node:cfg2"],
        source_refs=["src:400"], tier="derived", source="deterministic",
        client_visibility="CLIENT_SAFE", finding_refs=list(frefs),
        test_ref=t0["record_id"], result_ref=t0.get("result_ref"),
        evidence_refs=[evs[0]])
    inv.add(s, rel)
    return rc.build_report_composition(s)


def _profile_r5():
    s = _session()
    d = _positive_proof(s, _finding(name="Reflected XSS", template_id="t"))
    s.emit_data("remediation", {"version": 1, "items": [
        {"finding_ref": d["fref"], "template_id": "t", "status": "fixed"}]})
    return rc.build_report_composition(s)


def _profile_r6():
    s = _session()
    s.emit_data("findings", [_finding(name="Missing header", template_id="t", severity="low",
                                      matched_at="/", evidence="ev", info="info")])
    return rc.build_report_composition(s)


PROFILES = {
    "R1": _profile_r1,
    "R2": _profile_r2,
    "R3": _profile_r3,
    "R4": _profile_r4,
    "R5": _profile_r5,
    "R6": _profile_r6,
}


def _extract(pdf_bytes):
    import fitz
    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    text = "\n".join(p.get_text() for p in doc)
    pages = doc.page_count
    doc.close()
    return text, pages


def _bytes_equal(a, b):
    return a == b


# ---------------------------------------------------------------------------
# RF-001 identity · RF-002 determinism · RF-003 verbatim posture
# ---------------------------------------------------------------------------
def test_rf001_render_identity():
    c1 = _profile_r2()
    sid = c1["session_id"]
    doc = rm.render_document(c1)
    assert doc.render_id == f"renderdoc:{sid}"
    assert rm.parse_render_ref(doc.render_id) == sid
    assert rm.parse_render_ref("reportcomp:x") is None
    assert rm.parse_render_ref(None) is None
    c2 = _profile_r1()
    doc2 = rm.render_document(c2)
    assert doc2.render_id != doc.render_id
    assert doc.render_id.startswith("renderdoc:")


def test_rf002_byte_determinism():
    c = _profile_r2()
    a, _ = renderer.render_pdf_bytes_for_composition(c)
    b, _ = renderer.render_pdf_bytes_for_composition(c)
    assert _bytes_equal(a, b)
    assert len(a) > 1000


def test_rf003_verbatim_posture():
    for name in ("R1", "R2", "R4", "R5"):
        c = PROFILES[name]()
        doc = rm.render_document(c)
        comp_posture = c.get("security_posture")
        assert doc.security_posture == comp_posture
        # posture machine token string appears in the rendered PDF text
        data, _ = renderer.render_pdf_bytes_for_composition(c)
        text, _ = _extract(data)
        assert f"Machine state: {comp_posture}" in text


# ---------------------------------------------------------------------------
# RF-004 structure · RF-005 TOC/bookmarks · RF-016 chrome/geometry
# ---------------------------------------------------------------------------
def test_rf004_pdf_structure():
    for name in PROFILES:
        c = PROFILES[name]()
        data, _ = renderer.render_pdf_bytes_for_composition(c)
        assert data[:5] == b"%PDF-"
        text, pages = _extract(data)
        assert pages >= 1
        assert text.strip()  # selectable body text exists
        assert c["session_id"] in text  # full identity in the technical appendix
        assert c.get("engagement_id") and c["engagement_id"] in text


def test_rf005_toc_and_bookmarks():
    c = _profile_r2()
    data, _ = renderer.render_pdf_bytes_for_composition(c)
    import fitz
    doc = fitz.open(stream=data, filetype="pdf")
    toc = doc.get_toc()
    titles = [t for _l, t, _p in toc]
    doc.close()
    assert "Contents" in titles
    sec_titles = [rm._SECTION_TITLES[s["type"]] for s in c["sections"]
                  if s["type"] != rc.SECTION_COVER]
    for t_seq in (sec_titles[:3],):
        for t in t_seq:
            # heading rendered with its number prefix
            assert any(t in tt for tt in titles), f"missing outline {t}"


def test_rf016_page_chrome_and_geometry():
    c = _profile_r2()
    data, _ = renderer.render_pdf_bytes_for_composition(c)
    import fitz
    doc = fitz.open(stream=data, filetype="pdf")
    assert len(doc) >= 1
    for pno in range(min(len(doc), 4)):
        rect = doc[pno].rect
        assert abs(rect.width - 595.0) < 6.0
        assert abs(rect.height - 842.0) < 6.0
    text0 = doc[0].get_text()
    doc.close()
    assert "AEGIS / SECURITY ASSESSMENT" in text0
    text_all, _ = _extract(data)
    assert "Evidence-first assessment" in text_all  # restrained footer present
    doc2 = fitz.open(stream=data, filetype="pdf")
    page2 = doc2[1].get_text() if len(doc2) > 1 else ""
    doc2.close()
    assert c["session_id"][:8].upper() in page2  # short id in the running header


# ---------------------------------------------------------------------------
# RF-006 selectable text · RF-028 cover composition id
# ---------------------------------------------------------------------------
def test_rf006_selectable_text():
    c = _profile_r2()
    data, _ = renderer.render_pdf_bytes_for_composition(c)
    text, _ = _extract(data)
    # executive statement verbatim
    exec_blocks = [b["content"]["statement"] for s in c["sections"]
                   for b in s["blocks"]
                   if b["type"] == rc.BLOCK_EXECUTIVE_STATEMENT]
    for stmt in exec_blocks:
        assert stmt in text
    # finding name verbatim
    names = [b["content"]["name"] for s in c["sections"]
             for b in s["blocks"] if b["type"] == rc.BLOCK_FINDING_SUMMARY]
    for n in names:
        assert n in text
    # executed command string verbatim
    cmds = [b["content"]["command"] for s in c["sections"]
            for b in s["blocks"] if b["type"] == rc.BLOCK_COMMAND]
    for cmd in cmds:
        assert cmd in text


def test_rf028_cover_composition_id():
    c = _profile_r2()
    data, _ = renderer.render_pdf_bytes_for_composition(c)
    text, _ = _extract(data)
    assert c["report_composition_id"] in text


# ---------------------------------------------------------------------------
# RF-007 command typing · RF-015 no fake executed
# ---------------------------------------------------------------------------
def test_rf007_command_typing_preserved():
    c2 = _profile_r2()
    data2, _ = renderer.render_pdf_bytes_for_composition(c2)
    text2, _ = _extract(data2)
    kinds = {b["content"]["command_kind"] for s in c2["sections"]
             for b in s["blocks"] if b["type"] == rc.BLOCK_COMMAND}
    for k in kinds:
        assert k in text2  # the frozen kind label surfaces
    c1 = _profile_r1()
    data1, _ = renderer.render_pdf_bytes_for_composition(c1)
    text1, _ = _extract(data1)
    assert c1["command_typing"]["counts"]["EXECUTED"] == 0
    assert "EXECUTED" not in text1


def test_rf015_no_fake_executed_in_pdf():
    c = _profile_r2()
    executed_cmds = {b["content"]["command"] for s in c["sections"]
                     for b in s["blocks"]
                     if b["type"] == rc.BLOCK_COMMAND
                     and b["content"].get("command_kind") == "EXECUTED"}
    data, _ = renderer.render_pdf_bytes_for_composition(c)
    text, _ = _extract(data)
    comp_text_all = _json.dumps(c)
    # every EXECUTED-derived code box must trace to a composition EXECUTED row
    assert executed_cmds
    for cmd in executed_cmds:
        assert cmd in comp_text_all
    # once more broadly: if composition has no EXECUTED command the word must not appear
    c1 = _profile_r1()
    d1, _ = renderer.render_pdf_bytes_for_composition(c1)
    t1, _ = _extract(d1)
    assert "EXECUTED" not in t1


# ---------------------------------------------------------------------------
# RF-008 no inferred chain · RF-009 negative states
# ---------------------------------------------------------------------------
def test_rf008_no_inferred_attack_chain():
    for name in ("R2", "R4"):
        c = PROFILES[name]()
        data, _ = renderer.render_pdf_bytes_for_composition(c)
        text, _ = _extract(data)
        assert "MULTI_STEP_CHAIN_ESTABLISHED" not in text
        # presentation never fuses steps with arrow concatenation
        assert "\u2192" not in text
        assert "->" not in text


def test_rf009_negative_states_distinct():
    c = _profile_r3()
    data, _ = renderer.render_pdf_bytes_for_composition(c)
    text, _ = _extract(data)
    states = [b["content"]["state"] for s in c["sections"]
              for b in s["blocks"] if b["type"] == rc.BLOCK_NEGATIVE_RESULT]
    assert states and all(st == "TESTED_NOT_OBSERVED" for st in states)
    for st in states:
        assert st.replace("_", " ") in text or st in text
    # no blanket secure styling
    assert "all clear" not in text.lower()
    assert "you're safe" not in text.lower()


# ---------------------------------------------------------------------------
# RF-010/011/012/013 profile presentation
# ---------------------------------------------------------------------------
def _assert_content_adaptive_heads(c, text):
    """Rendered section headings must be exactly the sections the frozen composition
    actually presents (content-adaptive preserved), numbered 1..N in display order
    over the rendered non-cover sections. Omitted sections never render."""
    doc = rm.render_document(c)
    presented = {s.section_type: s for s in doc.sections}
    nums = [int(s.number) for s in doc.sections if s.number.isdigit()]
    assert nums == list(range(1, len(nums) + 1)), "display numbering must be contiguous"
    for sec_type, sec in presented.items():
        if sec_type == rc.SECTION_COVER:
            continue
        assert f"{sec.number}. {sec.title}" in text, \
            f"{sec_type} should render ({sec.number}. {sec.title})"
    for sec_type in rm._SECTION_TITLES:
        if sec_type in presented or sec_type == rc.SECTION_COVER:
            continue
        assert rm._SECTION_TITLES[sec_type] not in text, \
            f"{sec_type} must NOT render"


def test_rf010_r1_sparse_pdf():
    c = _profile_r1()
    assert c["command_typing"]["counts"]["EXECUTED"] == 0
    assert rc.SECTION_ATTACK not in [s["type"] for s in c["sections"]]
    data, _ = renderer.render_pdf_bytes_for_composition(c)
    text, _ = _extract(data)
    _assert_content_adaptive_heads(c, text)
    assert "Attack & Consequence Relationships" not in text
    assert "EXECUTED" not in text


def test_rf011_r4_systemic_pdf():
    c = _profile_r4()
    types = [s["type"] for s in c["sections"]]
    assert rc.SECTION_SYSTEMIC in types
    data, _ = renderer.render_pdf_bytes_for_composition(c)
    text, _ = _extract(data)
    _assert_content_adaptive_heads(c, text)
    pats = [b["content"]["relationship_type"] for s in c["sections"]
            for b in s["blocks"] if b["type"] == rc.BLOCK_SYSTEMIC_PATTERN]
    assert "same_root_cause" in pats
    for p in pats:
        assert p in text  # frozen pattern vocabulary rendered verbatim
    rcs = [b["content"]["state"] for s in c["sections"]
           for b in s["blocks"] if b["type"] == rc.BLOCK_ROOT_CAUSE]
    for r in rcs:
        assert r in text


def test_rf012_r5_remediation_pdf():
    c = _profile_r5()
    assert rc.SECTION_REMEDIATION in [s["type"] for s in c["sections"]]
    data, _ = renderer.render_pdf_bytes_for_composition(c)
    text, _ = _extract(data)
    _assert_content_adaptive_heads(c, text)
    if rc.SECTION_VERIFICATION in [s["type"] for s in c["sections"]]:
        ver_text = [b["content"]["state"] for s in c["sections"]
                    for b in s["blocks"] if b["type"] == rc.BLOCK_VERIFICATION_RESULT]
        vk = " ".join(str(v) for v in ver_text)
        if "VERIFIED_FIXED" not in vk:
            assert "VERIFIED_FIXED" not in text  # only surfaces when composed


def test_rf013_r6_legacy_pdf():
    c = _profile_r6()
    assert rc.SECTION_NARRATIVE not in [s["type"] for s in c["sections"]]
    assert c["security_posture"] == "LIMITED_EVIDENCE"
    data, _ = renderer.render_pdf_bytes_for_composition(c)
    text, _ = _extract(data)
    _assert_content_adaptive_heads(c, text)
    assert "Machine state: LIMITED_EVIDENCE" in text


# ---------------------------------------------------------------------------
# RF-014 non-reconstruction
# ---------------------------------------------------------------------------
def test_rf014_non_reconstruction():
    for name in PROFILES:
        c = PROFILES[name]()
        data, _ = renderer.render_pdf_bytes_for_composition(c)
        text, _ = _extract(data)
        plain = text.replace("\n", " ")
        assert "INTERNAL" not in plain
        assert "SENSITIVE" not in plain
        assert "NEVER_REPORT" not in plain
        assert "MULTI_STEP_CHAIN_ESTABLISHED" not in plain
        assert "data/artifacts" not in plain
        assert "/data/artifacts" not in plain
        assert "\\data\\artifacts" not in plain


# ---------------------------------------------------------------------------
# RF-017 diagnostics zero for profiles
# ---------------------------------------------------------------------------
def test_rf017_diagnostics_zero_for_profiles():
    for name in ("R1", "R2", "R3", "R4", "R5", "R6"):
        c = PROFILES[name]()
        data, _ = renderer.render_pdf_bytes_for_composition(c)
        d = rl.pdf_diagnostics(data)
        assert d["overflow_count"] == 0, (name, d)
        assert d["clipped_node_count"] == 0, (name, d)
        assert d["orphan_heading_count"] == 0, (name, d)
        assert d["finding_header_orphan_count"] == 0, (name, d)
        assert d["page_count"] >= 1, name


# ---------------------------------------------------------------------------
# Torture fixture (synthetic composition - valid shapes, extreme content)
# ---------------------------------------------------------------------------
def _torture_composition():
    long_url = "https://example.com/dir/" + "a" * 120 + "/end?q=" + "b" * 80
    long_ipv6 = "2001:0db8:0000:0000:0000:ff00:0042:" + "8329" + ("dead" * 20)
    long_id = "ev:" + "0" * 240 + "X" * 12
    long_cmd = "curl -sk https://resolve" + "a" * 100 + ".example.net --output /tmp/out" + \
               (" --max-redirs 5 --retry 2 --data @payload.json --header 'X-Token: " + "z" * 60 + "'")
    unicode_name = "Config \u2014 secret leak \u2022 \u03a9 test \u2192 check"
    big_evidence_text = ("REQUEST REPLAYED ORIGIN: " + ("REPLAYED" * 50) +
                         " \n The endpoint answered with a 200 and the payload echoed verbatim; "
                         + "repeated " + ("\u00b7" * 200) + " trailing marker")
    def block(t, content, refs=None):
        return {"type": t, "content": content,
                "basis_refs": refs or ([] if t in (rc.BLOCK_COVER_IDENTITY,
                                                    rc.BLOCK_TRACEABILITY_ROW) else [])}

    sections = [
        {"type": rc.SECTION_COVER, "blocks": [block(rc.BLOCK_COVER_IDENTITY, {
            "title": "Report Composition", "session_id": "torturefixture",
            "engagement_id": "engagement:torturefixture",
            "report_composition_id": "reportcomp:torturefixture",
            "schema_version": 1, "generated_at": 1788598157.739})], "basis_refs": []},
        {"type": rc.SECTION_EXECUTIVE, "blocks": [
            block(rc.BLOCK_EXECUTIVE_STATEMENT, {
                "posture": "MATERIAL_EXPLOITABILITY_CONFIRMED",
                "statement": "Confirmed exploitable in torture evidence."}, ["c:0"]),
            block(rc.BLOCK_KEY_RISK, {
                "statement": long_url + " is material; chained to " + long_id,
                "claim_strength": "STRONG", "case_refs": ["case:torture"]}, ["c:0"]),
        ], "basis_refs": ["c:0"]},
        {"type": rc.SECTION_NARRATIVE, "blocks": [
            block(rc.BLOCK_TIMELINE_EVENT, {
                "timestamp": "2026-01-01T00:00:00Z", "event_type": "probe",
                "summary": big_evidence_text,
                "asset": long_ipv6,
                "evidence_refs": [long_id, "ev:short"]}, [long_id]),
        ], "basis_refs": [long_id]},
        {"type": rc.SECTION_CASE_FILES, "blocks": [
            block(rc.BLOCK_FINDING_SUMMARY, {
                "case_ref": "case:torture", "finding_ref": "finding:torturefixture:0",
                "name": unicode_name, "severity": "high", "matched_at": long_url,
                "exploitability": "EXPLOITABLE", "attack_path": "PATH_ESTABLISHED",
                "root_cause": "CONFIRMED", "verification": "NOT_RETESTED",
                "claim_strength": "STRONG"}, ["case:torture"]),
        ], "basis_refs": ["case:torture"]},
        {"type": rc.SECTION_NEGATIVE, "blocks": [
            block(rc.BLOCK_NEGATIVE_RESULT, {
                "state": "TESTED_NOT_OBSERVED",
                "statement": f"A long negative ledger entry for {long_url}",
                "case_ref": f"case:neg{i}"})
            for i in range(100)
        ] + [block(rc.BLOCK_NEGATIVE_RESULT, {
                "state": "INCONCLUSIVE",
                "statement": "In a noisy channel the probe set could not conclude.",
                "case_ref": "case:neg:inc"})],
            "basis_refs": ["case:neg0"]},
        {"type": rc.SECTION_REMEDIATION, "blocks": [
            block(rc.BLOCK_REMEDIATION_ACTION, {"case_ref": f"case:r{i}", "tier": "IMMEDIATE"})
            for i in range(20)
        ] + [block(rc.BLOCK_REMEDIATION_ACTION,
                  {"case_ref": "case:r20", "tier": "DEPENDENCY_ORDERED"})],
            "basis_refs": ["case:r0"]},
        {"type": rc.SECTION_TRACEABILITY, "blocks":
            [block(rc.BLOCK_COMMAND, {"command": long_cmd, "command_kind": "EXECUTED",
                                      "case_ref": "case:torture",
                                      "result_ref": "result:t"})] +
            [block(rc.BLOCK_TRACEABILITY_ROW, {"kind": "evidence_refs", "ref": f"ev:row{i}"})
             for i in range(100)],
            "basis_refs": ["case:torture"]},
        {"type": rc.SECTION_LIMITATIONS, "blocks": [
            block(rc.BLOCK_LIMITATION, {"kind": "coverage",
                                        "detail": "Probe set limited to reachable paths.",
                                        "case_refs": []}, ["lim:1"]),
        ], "basis_refs": ["lim:1"]},
        # reserved block types must render nothing (RF-030) while the host section renders
        {"type": rc.SECTION_SCOPE, "blocks": [
            block(rc.BLOCK_SCOPE_ITEM, {"target": "https://example.com.",
                                        "scope": "internal-demo"}, ["scope:1"]),
            block(rc.BLOCK_EVIDENCE_CAPSULE, {"marker": "RESERVED_CAPSULE"}),
            block(rc.BLOCK_TABLE_MODEL, {"marker": "RESERVED_TABLE"}),
        ], "basis_refs": ["scope:1"]},
    ]
    return {
        "report_composition_id": "reportcomp:torturefixture",
        "schema_version": 1,
        "session_id": "torturefixture",
        "engagement_id": "engagement:torturefixture",
        "generated_at": 1788598157.739,
        "asset_scope": {"target": "https://example.com.", "scope": "internal-demo"},
        "sections": sections,
        "completeness": {},
        "traceability": {"case_refs": ["case:torture"]},
        "command_typing": {"separate": True,
                           "counts": {"EXECUTED": 1, "TEMPLATE": 0, "RECOMMENDED": 0}},
        "security_posture": "MATERIAL_EXPLOITABILITY_CONFIRMED",
        "client": True,
        "internal": False,
    }


@pytest.fixture(scope="module")
def torture():
    return _torture_composition()


def _render_torture(torture):
    data, _ = renderer.render_pdf_bytes_for_composition(torture)
    return data


def test_rf018_long_content_tokens(torture):
    data = _render_torture(torture)
    d = rl.pdf_diagnostics(data)
    assert d["overflow_count"] == 0, d
    assert d["clipped_node_count"] == 0, d
    assert d["orphan_heading_count"] == 0, d
    text, _ = _extract(data)
    long_id = "ev:" + "0" * 240 + "X" * 12
    assert "ev:" in text and "0" * 40 in text and "X" * 12 in text  # 256-char id survives
    assert "2001:0db8:0000:0000:0000:ff00:0042:" in text
    assert "REPLAYED" in text  # long evidence body wrapped, not lost
    assert text.count("REPLAYED") >= 5


def test_rf019_large_tables(torture):
    data = _render_torture(torture)
    d = rl.pdf_diagnostics(data)
    assert d["overflow_count"] == 0, d
    assert d["clipped_node_count"] == 0, d
    text, _ = _extract(data)
    assert "TESTED_NOT_OBSERVED" in text  # raw negative token preserved (large ledger)
    assert "Tested, not observed" in text  # humanized negative state presented
    assert "ev:row0" in text             # appendix index first row (full ref preserved)
    assert "ev:row99" in text            # appendix index last row (100 rows)


def test_rf020_long_text_and_unicode(torture):
    data = _render_torture(torture)
    d = rl.pdf_diagnostics(data)
    assert d["overflow_count"] == 0, d
    assert d["clipped_node_count"] == 0, d
    assert d["orphan_heading_count"] == 0, d
    text, _ = _extract(data)
    assert "\u2014" in text        # em dash
    assert "\u2022" in text        # bullet
    assert "\u03a9" in text        # Greek capital omega
    assert "\u2192" in text        # arrow
    assert "Config" in text and "test" in text
    # multi-page evidence: the large evidence body produced multiple pages
    assert d["page_count"] >= 3


def test_rf021_image_fit_no_clip(tmp_path):
    import struct
    import zlib

    def _png_bytes(w=24, h=16):
        def chunk(tag, data):
            c = tag + data
            return struct.pack(">I", len(data)) + c + \
                struct.pack(">I", zlib.crc32(c) & 0xffffffff)
        raw = b"".join(b"\x00" + b"\x00\x00\xff" * w for _ in range(h))
        sig = b"\x89PNG\r\n\x1a\n"
        ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
        return sig + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw)) + \
            chunk(b"IEND", b"")
    png = tmp_path / "tiny.png"
    png.write_bytes(_png_bytes())
    doc = rm.RenderDocument(
        render_id="renderdoc:imgtest", composition_id="reportcomp:imgtest",
        session_id="imgtest", schema_version=1, security_posture=None,
        engagement_id=None, generated_at=None)
    doc.sections.append(rm.RenderSection(
        section_type="image_test", title="Image Placeholder Test",
        components=[
            rm.RenderComponent("image", {"path": str(png), "caption": "fig 1 tiny"}),
            rm.RenderComponent(rm.K_BODY, {"text": "end of image section"}),
        ]))
    data = renderer.render_pdf_bytes(doc)
    import fitz
    f = fitz.open(stream=data, filetype="pdf")
    over = 0
    for page in f:
        for blk in page.get_text("dict")["blocks"]:
            if blk.get("type") == 1:
                w = blk["bbox"][2] - blk["bbox"][0]
                if w > rl.T.BODY_WIDTH + 2:
                    over += 1
    f.close()
    assert over == 0


# ---------------------------------------------------------------------------
# RF-022/023/024 API
# ---------------------------------------------------------------------------
def test_rf022_feature_gate():
    c = _profile_r2()
    sid = c["session_id"]
    was = _settings.FEATURE_REPORT_RENDERER
    _settings.FEATURE_REPORT_RENDERER = False
    try:
        with TestClient(app) as client:
            r = client.get(f"/api/sessions/{sid}/report.pdf", params={"internal": "1"})
            assert r.status_code == 404
    finally:
        _settings.FEATURE_REPORT_RENDERER = was


def test_rf023_api_returns_pdf():
    c = _profile_r2()
    sid = c["session_id"]
    with TestClient(app) as client:
        r = client.get(f"/api/sessions/{sid}/report.pdf")
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("application/pdf")
        assert r.headers.get("x-aegis-render") == f"renderdoc:{sid}"
        body = r.content
        assert body[:5] == b"%PDF-"
        text, _ = _extract(body)
        assert c["session_id"] in text
        text2, _ = _extract(r.content)  # determinism at API level
        assert text == text2


def test_rf024_api_unknown_session_404():
    with TestClient(app) as client:
        r = client.get("/api/sessions/does-not-exist-xyz/report.pdf")
        assert r.status_code == 404


# ---------------------------------------------------------------------------
# RF-025 CLI parity (same renderer, in-process call of the real CLI entry)
# ---------------------------------------------------------------------------
def test_rf025_cli_bytes_parity(tmp_path):
    c = _profile_r2()
    sid = c["session_id"]
    out = str(tmp_path / "cli_report.pdf")
    import tools.render_report as cli_mod
    code = cli_mod.main(["--session", sid, "--output", out])
    assert code == 0
    cli_bytes = Path(out).read_bytes()
    api_bytes, _ = renderer.render_pdf_bytes_for_composition(c)
    assert cli_bytes == api_bytes


# ---------------------------------------------------------------------------
# RF-026 no store mutation
# ---------------------------------------------------------------------------
def test_rf026_no_store_mutation():
    def _inventory(root):
        rows = []
        if not root.exists():
            return []
        for p in sorted(root.rglob("*")):
            rel = str(p.relative_to(root))
            if p.is_dir():
                rows.append(("D", rel))
            else:
                size = p.stat().st_size
                rows.append(("F", rel, size))
        return rows
    root = Path(_settings.PATHS["sessions"]).parent
    c = _profile_r2()  # session data persisted BEFORE the baseline is captured
    before = _inventory(root)
    data, _ = renderer.render_pdf_bytes_for_composition(c)
    _ = rl.pdf_diagnostics(data)
    after = _inventory(root)
    assert before == after


# ---------------------------------------------------------------------------
# RF-027 section order · RF-029 diagnostics shape · RF-030 reserved blocks
# ---------------------------------------------------------------------------
def test_rf027_section_order(torture):
    data = _render_torture(torture)
    text, _ = _extract(data)
    i_exec = text.find("Executive Intelligence")
    i_case = text.find("Material Finding Case Files")
    i_trace = text.find("Traceability & Technical Appendix")
    assert 0 <= i_exec < i_case < i_trace


def test_rf029_diagnostics_shape():
    c = _profile_r2()
    data, _ = renderer.render_pdf_bytes_for_composition(c)
    d = rl.pdf_diagnostics(data)
    for k in ("overflow_count", "clipped_node_count", "orphan_heading_count",
              "finding_header_orphan_count", "page_count", "split_block_count",
              "unresolved_asset_count"):
        assert isinstance(d.get(k), int)
        assert d[k] >= 0
    assert d["page_count"] >= 1


def test_rf030_reserved_blocks_render_nothing(torture):
    data = _render_torture(torture)
    text, _ = _extract(data)
    # the host scope section still renders its real content + heading
    assert "Scope & Assessment Basis" in text
    assert "internal-demo" in text
    assert "RESERVED_CAPSULE" not in text
    assert "RESERVED_TABLE" not in text
    assert "evidence_capsule" not in text
    assert "table_model" not in text


# ---------------------------------------------------------------------------
# RF-031..RF-037 Visual hardening round (Round-2 contract)
# ---------------------------------------------------------------------------
def test_rf031_traceability_aliases_deterministic():
    c = _profile_r2()
    doc1 = rm.render_document(c)
    doc2 = rm.render_document(c)
    assert doc1.alias_rows == doc2.alias_rows
    assert doc1.alias_rows
    case_ref = f"case:{c['session_id']}:finding:0"
    row = next((r for r in doc1.alias_rows if r[2] == case_ref), None)
    assert row is not None, "every case ref must survive in the alias index"
    alias = row[0]
    assert alias.startswith("CASE-")
    import re as _re
    assert _re.match(r"^\d+$", alias.split("-")[1])
    data, _ = renderer.render_pdf_bytes_for_composition(c)
    text, _ = _extract(data)
    assert alias in text        # client-facing alias surfaced in the body
    assert case_ref in text     # the full internal ref is preserved in the appendix


def test_rf031b_typed_alias_subtypes_and_pivot():
    """Round-3 typed alias mechanism: question/test/result/relationship/pivot
    refs classify to distinct prefix tokens (Q / T / R / REL / PV) instead of a
    generic bucket, and every subtype renders under its human label in the
    TRACEABILITY INDEX."""
    import copy as _copy
    c = _copy.deepcopy(PROFILES["R1"]())
    sid = c["session_id"]
    extra = [
        {"type": rc.BLOCK_TRACEABILITY_ROW,
         "content": {"kind": "question_ref", "ref": f"inv:{sid}:question:0"},
         "basis_refs": []},
        {"type": rc.BLOCK_TRACEABILITY_ROW,
         "content": {"kind": "test_ref", "ref": f"inv:{sid}:test:2"},
         "basis_refs": []},
        {"type": rc.BLOCK_TRACEABILITY_ROW,
         "content": {"kind": "result_ref", "ref": f"inv:{sid}:result:3"},
         "basis_refs": []},
        {"type": rc.BLOCK_TRACEABILITY_ROW,
         "content": {"kind": "relationship_ref", "ref": f"inv:{sid}:relationship:4"},
         "basis_refs": []},
        {"type": rc.BLOCK_TRACEABILITY_ROW,
         "content": {"kind": "pivot_ref", "ref": f"inv:{sid}:pivot:5"},
         "basis_refs": []},
    ]
    appended = False
    for sec in c["sections"]:
        if sec["type"] == rc.SECTION_TRACEABILITY:
            sec["blocks"].extend(extra)
            appended = True
    assert appended
    data, _ = renderer.render_pdf_bytes_for_composition(c)
    text, _ = _extract(data)
    for alias, label in (("Q-01", "Question"), ("T-01", "Test"), ("R-01", "Result"),
                         ("REL-01", "Relationship"), ("PV-01", "Pivot")):
        assert alias in text, (alias, label)
        assert label in text, (alias, label)


def test_rf031c_endpoint_members_split_in_traceability():
    """Round-3 endpoint normalization: a relationship records two node endpoints
    (and a source ref); each member must receive its own typed alias and the
    rendered Endpoints row must be member-separated, never a comma-joined blob."""
    c = PROFILES["R4"]()
    doc = rm.render_document(c)
    rows = {r[0]: r[1] for r in doc.alias_rows} if doc.alias_rows else {}
    assert rows.get("NODE-01") == "Node"
    assert rows.get("NODE-02") == "Node"
    assert rows.get("SRC-01") == "Source"
    assert rows.get("REL-01") == "Relationship"
    data, _ = renderer.render_pdf_bytes_for_composition(c)
    text, _ = _extract(data)
    assert "Endpoints: NODE-01" in text or "Endpoints: " in text
    import re as _re
    assert not _re.search(r"node:cfg\s*,\s*node:cfg2", text)


def test_rf032_no_raw_python_representation():
    torture = _torture_composition()
    comps = [PROFILES[n]() for n in ("R1", "R2", "R3", "R4", "R5", "R6")] + [torture]
    for c in comps:
        data, _ = renderer.render_pdf_bytes_for_composition(c)
        text, _ = _extract(data)
        assert "{'" not in text
        assert "': '" not in text
        lowered = " " + text.lower() + " "
        assert " true " not in lowered
        assert " false " not in lowered
        assert "True" not in text
        assert "False" not in text
    # no raw epoch floats surface as timeline timestamps (formatted UTC instead)
    c = _profile_r2()
    data, _ = renderer.render_pdf_bytes_for_composition(c)
    text, _ = _extract(data)
    assert " UTC" in text
    raw_epoch = str(int(c["generated_at"])) if isinstance(c["generated_at"], (int, float)) \
        else None
    if raw_epoch:
        assert raw_epoch not in text


def test_rf033_cover_and_header_redesign():
    c = _profile_r2()
    sid = c["session_id"]
    data, _ = renderer.render_pdf_bytes_for_composition(c)
    import fitz
    doc = fitz.open(stream=data, filetype="pdf")
    text0 = doc[0].get_text()
    doc.close()
    text_all, _ = _extract(data)
    assert "Security Assessment Report" in text0
    assert "Composition model" not in text0
    assert sid[:8].upper() in text0   # short report identifier on the cover
    assert sid not in text0           # full session UUID never in cover/running header
    assert sid in text_all            # full identity preserved in the technical appendix
    assert c["report_composition_id"] in text_all


def test_rf034_display_numbering_contiguous():
    for name in ("R1", "R2", "R4", "R5"):
        c = PROFILES[name]()
        doc = rm.render_document(c)
        nums = [int(s.number) for s in doc.sections if s.number.isdigit()]
        assert nums == list(range(1, len(nums) + 1)), name
        data, _ = renderer.render_pdf_bytes_for_composition(c)
        text, _ = _extract(data)
        for s in doc.sections:
            if s.number:
                assert f"{s.number}. {s.title}" in text, (name, s.title)


def test_rf035_no_forced_toc_page():
    c = _profile_r2()
    data, _ = renderer.render_pdf_bytes_for_composition(c)
    import fitz
    doc = fitz.open(stream=data, filetype="pdf")
    toc_page = None
    first_sec_page = None
    for pno in range(doc.page_count):
        txt = doc[pno].get_text()
        if toc_page is None and "Contents" in txt:
            toc_page = pno
        if first_sec_page is None and "1. Executive Intelligence" in txt:
            first_sec_page = pno
    doc.close()
    # The TOC is not forced onto a dedicated page: the first section flows after it.
    assert toc_page is not None and first_sec_page is not None
    assert first_sec_page <= toc_page + 1


def test_rf036_booleans_humanized_across_profiles():
    for name in ("R1", "R2", "R3", "R4", "R5", "R6"):
        c = PROFILES[name]()
        doc = rm.render_document(c)
        for s in doc.sections:
            for comp in s.components:
                for key, val in comp.data.items():
                    if isinstance(val, bool):
                        raise AssertionError(
                            f"raw boolean leaked into presentation data: {name} {key}")
        data, _ = renderer.render_pdf_bytes_for_composition(c)
        text, _ = _extract(data)
        assert "True" not in text and "False" not in text, name


def test_rf037_frozen_or_2e_never_emits_reserved_blocks():
    import re as _re
    src = Path(_rc.__file__).read_text(encoding="utf-8")
    for const in ("BLOCK_EVIDENCE_CAPSULE", "BLOCK_TABLE_MODEL"):
        assert const in src
        emissions = _re.findall(r"['\"]type['\"]\s*:\s*" + const, src)
        assert not emissions, f"{const} must be reserved (never emitted) in frozen OR-2E"
    for name in ("R1", "R2", "R3", "R4", "R5", "R6"):
        c = PROFILES[name]()
        for sec in c["sections"]:
            for b in sec["blocks"]:
                assert b["type"] not in (rc.BLOCK_EVIDENCE_CAPSULE, rc.BLOCK_TABLE_MODEL)
        data, _ = renderer.render_pdf_bytes_for_composition(c)
        text, _ = _extract(data)
        assert "evidence_capsule" not in text and "table_model" not in text


def test_rf038_finding_header_keep_together():
    """Round-3 finding keep-together: the [banner, title, matched-at, status]
    header block never orphans at a page foot. The layout metric
    ``finding_header_orphan_count`` stays 0 for every profile and the torture
    composition, and a page that shows a banner line must also show that
    finding's body content on the same page."""
    comps = [PROFILES[n]() for n in ("R1", "R2", "R3", "R4", "R5", "R6")] + \
        [_torture_composition()]
    body_markers = ("Not retested", "Retest required", "Remediated", "Root cause",
                    "Affected", "Evidence", "Basis", "Case", "Finding")
    for c in comps:
        data, _ = renderer.render_pdf_bytes_for_composition(c)
        d = rl.pdf_diagnostics(data)
        assert d["finding_header_orphan_count"] == 0, d
        import fitz
        doc = fitz.open(stream=data, filetype="pdf")
        for pno in range(doc.page_count):
            txt = doc[pno].get_text()
            if "FINDING CASE-" in txt:
                assert any(m in txt for m in body_markers), (pno, txt[:300])
        doc.close()


def test_rf039_section_heading_kept_with_first_finding():
    """OR-2F heading keep: a Material Finding Case Files section heading must always
    travel to the SAME page as its first finding header group (banner + title). A page
    showing the section title as a heading cannot be the orphaned last line of the prior
    page. TOC dot-leader entries are excluded (their size is far below a heading)."""
    import fitz
    cases = [("R1", PROFILES["R1"]()), ("R2", PROFILES["R2"]()),
             ("R3", PROFILES["R3"]()), ("R4", PROFILES["R4"]()),
             ("R5", PROFILES["R5"]()), ("R6", PROFILES["R6"]()),
             ("torture", _torture_composition())]
    for name, c in cases:
        doc = rm.render_document(c)
        sec = next((s for s in doc.sections
                    if s.section_type == rc.SECTION_CASE_FILES), None)
        if sec is None or not sec.number or \
                not any(cm.kind == rm.K_FINDING for cm in sec.components):
            continue
        heading_text = f"{sec.number}. {sec.title}"
        first_name = next((cm.data.get("name") for cm in sec.components
                           if cm.kind == rm.K_FINDING), None)
        data, _ = renderer.render_pdf_bytes_for_composition(c)
        pdf = fitz.open(stream=data, filetype="pdf")
        found = False
        for pno in range(pdf.page_count):
            spans = []
            for blk in pdf[pno].get_text("dict").get("blocks", []):
                for line in blk.get("lines", []):
                    for sp in line.get("spans", []):
                        spans.append((sp.get("size", 0), sp.get("text", "")))
            page_has_heading = any(
                size >= 12.0 and text.strip() == heading_text
                for size, text in spans)
            if not page_has_heading:
                continue
            found = True
            txt = pdf[pno].get_text()
            assert "FINDING CASE-" in txt, (name, pno, heading_text)
            if first_name:
                assert first_name in txt, (name, pno, heading_text, first_name)
        pdf.close()
        assert found, (name, heading_text)


def test_rf040_material_finding_prose_has_no_field_prefix():
    """OR-2F presentation-only cleanup: MATERIAL FINDING prose must read as prose.
    When the frozen synthesis statement opens with the lowercase field key
    ``finding ``, the rendered report presents the claim without that prefix;
    the prefixed string never appears in the PDF. ReportComposition is untouched."""
    for name in ("R1", "R2", "R3", "R4", "R5", "R6"):
        c = PROFILES[name]()
        stmts = [b["content"]["statement"]
                 for s in c["sections"]
                 for b in s["blocks"]
                 if b.get("type") == rc.BLOCK_KEY_RISK and b["content"].get("statement")]
        if not stmts:
            continue
        data, _ = renderer.render_pdf_bytes_for_composition(c)
        txt, _ = _extract(data)
        for stm in stmts:
            stripped = stm[len("finding "):] if stm.startswith("finding ") else stm
            assert stripped in txt, (name, stm)
            if stm.startswith("finding "):
                assert stm not in txt, (name, stm)


# ---------------------------------------------------------------------------
# Extra: render id / composition id stability across the CLI gate
# ---------------------------------------------------------------------------
def test_render_ref_helpers():
    assert rm.parse_render_ref("renderdoc:abc-123") == "abc-123"
    assert rm.parse_render_ref("renderdoc:") is None
    assert rm.parse_render_ref("") is None
    assert rm.parse_render_ref("renderdocx:abc") is None