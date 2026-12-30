"""OR-2B2 Visual Evidence System: record model, capture truth, materiality gate,
provenance closure, deterministic image pipeline, redaction, and hashing.

Mirrors the structure of the OR-2B1 test suite: focuses on the pure module surface
(records + store + gates); HTTP/event surface is covered by test_visual_api.py and the
true two-process restart by test_visual_restart.py.
"""
import hashlib
import io
import json

import pytest

from aegis.intel import investigation as inv
from aegis.intel import proof as pf
from aegis.intel import visual as vf
from aegis.intel import visual_examples as ex
from aegis.web import bus
from aegis.web.driver import REGISTRY
from PIL import Image


# -----------------------------------------------------------------------------
# helpers
# -----------------------------------------------------------------------------
def make_session(target=None):
    sid, _ = REGISTRY.create(target or "http://visual-test.example")
    return sid


def stem():
    return f"http://visual-{len(REGISTRY.sessions)}.test"


def _spine(s, outcome="positive", with_evidence=True):
    """Engineable session: evidence + completed test spine. Returns (evid, tid, rid)."""
    sid = s.sid
    evid = f"evid:{sid}:ev:0"
    s.data["evidence"] = {"evidence": [{"id": evid, "finding_ref": None,
                                        "raw": "stored page state observed"}],
                          "capped": False}
    q = inv.question_record(sid, 0, question="Does the page show the state?",
                            source="operator-supplied", client_visibility="CLIENT_SAFE",
                            evidence_refs=[evid])
    qid = inv.add(s, q)
    h = inv.hypothesis_record(sid, 1, question_ref=qid, statement="It does.",
                              source="engine-derived", client_visibility="INTERNAL")
    hid = inv.add(s, h)
    t = inv.test_record(sid, 2, question_ref=qid, hypothesis_refs=[hid],
                        asset="http://127.0.0.1/", operation="render visual",
                        source="deterministic", client_visibility="CLIENT_SAFE",
                        status="planned")
    tid = inv.add(s, t)
    inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
    res = inv.result_record(sid, 3, test_ref=tid, outcome=outcome,
                            summary="page state confirmed",
                            evidence_refs=[evid] if with_evidence and outcome == "positive"
                            else [],
                            source="engine-derived", client_visibility="CLIENT_SAFE")
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")
    return evid, tid, rid


def _visual(s, seq=0, capture_state="ACTUAL_SCREENSHOT", source="engine-derived",
            client_visibility="CLIENT_SAFE", capture_reason="sensitive_data_exposure",
            caption="API token field visible on the fixture page",
            test_ref=None, result_ref=None, evidence_refs=None, proof_refs=None,
            regions=None, raw_override=None, **kw):
    raw = raw_override if raw_override is not None else visual_demo_bytes()
    rec = vf.screenshot_record(
        s.sid, seq, capture_state=capture_state, visual_type="objective",
        asset="http://127.0.0.1/", capture_reason=capture_reason, caption=caption,
        test_ref=test_ref, result_ref=result_ref, evidence_refs=list(evidence_refs or []),
        proof_refs=list(proof_refs or []), source=source,
        client_visibility=client_visibility,
        redaction_state={"regions": regions or []},
        context={"browser_url": "http://127.0.0.1/visual-demo",
                 "page_title": "AEGIS Visual Demo",
                 "viewport": {"width": ex.WIDTH, "height": ex.HEIGHT}},
        **kw)
    vid = s.visual_add(rec, raw_bytes=raw)
    return vid


def visual_demo_bytes():
    raw, _ = ex.visual_demo_page()
    return raw


def redaction_demo_bytes():
    raw, geo = ex.redaction_demo_page()
    return raw, geo["token_rect"]


# -----------------------------------------------------------------------------
# IDs + session isolation + legacy stores
# -----------------------------------------------------------------------------
def test_visual_ids_are_monotonic_visual_shot_ids():
    s = REGISTRY.get(make_session())
    _, tid, rid = _spine(s)
    v1 = _visual(s, test_ref=tid, result_ref=rid)
    v2 = _visual(s, test_ref=tid, result_ref=rid)
    assert v1 == f"visual:{s.sid}:shot:0"
    assert v2 == f"visual:{s.sid}:shot:1"
    assert vf.read(s, v1)["visual_id"] == v1
    assert s.visual_index()["_seq"] == 2
    assert vf.sorted_record_ids(s) == [v1, v2]


def test_visual_ids_are_session_scoped_no_cross_bleed():
    a = REGISTRY.get(make_session())
    b = REGISTRY.get(make_session("http://visual-other.test"))
    _spine(a)
    _spine(b)
    va = _visual(a)
    vb_ = _visual(b, caption="other session capture")
    assert va.startswith(f"visual:{a.sid}:")
    assert vb_.startswith(f"visual:{b.sid}:")
    assert va not in vf._store(b)["records"]
    assert vb_ not in vf._store(a)["records"]
    assert vf.read(a, va)["session_id"] == a.sid
    assert vf.read(b, vb_)["session_id"] == b.sid


def test_legacy_session_yields_empty_visual_store():
    s = REGISTRY.get(make_session())
    assert s.visual_index() == {"_seq": 0, "records": {}}
    assert s.visual_records() == []
    assert s.visual_resolve("visual:nope:shot:0") is None


# -----------------------------------------------------------------------------
# capture truth
# -----------------------------------------------------------------------------
def test_actual_screenshot_requires_real_bytes():
    s = REGISTRY.get(make_session())
    _, tid, rid = _spine(s)
    rec = vf.screenshot_record(
        s.sid, 0, capture_state="ACTUAL_SCREENSHOT", asset="http://127.0.0.1/",
        capture_reason="sensitive_data_exposure", caption="demo page",
        test_ref=tid, result_ref=rid, evidence_refs=[f"evid:{s.sid}:ev:0"],
        source="engine-derived", client_visibility="CLIENT_SAFE")
    with pytest.raises(ValueError, match="requires raw image bytes"):
        s.visual_add(rec)


def test_non_actual_states_cannot_carry_bytes_and_are_never_promotable():
    for state in ("SCREENSHOT_REQUEST", "SCREENSHOT_PLACEHOLDER", "REPORT_FIGURE_REFERENCE"):
        s = REGISTRY.get(make_session())
        rec = vf.screenshot_record(
            s.sid, 0, capture_state=state, asset="http://127.0.0.1/",
            capture_reason="sensitive_data_exposure", caption=f"{state} fixture",
            source="engine-derived", client_visibility="CLIENT_SAFE")
        with pytest.raises(ValueError, match="cannot carry image bytes"):
            s.visual_add(rec, raw_bytes=visual_demo_bytes())
        vid = s.visual_add(vf.screenshot_record(
            s.sid, 0, capture_state=state, asset="http://127.0.0.1/",
            capture_reason="sensitive_data_exposure", caption=f"{state} fixture",
            source="engine-derived", client_visibility="CLIENT_SAFE"))
        rec = vf.read(s, vid)
        assert rec["stored"] is False and rec["image"] is None
        assert rec["client_visibility"] == "INTERNAL"
        assert "never client-promotable" in rec["demoted_reason"]
        assert vf.effective_visibility(s, rec) == "INTERNAL"
        assert vf.client_view(s, rec) is None


def test_invalid_capture_state_rejected():
    s = REGISTRY.get(make_session())
    with pytest.raises(ValueError, match="invalid capture_state"):
        vf.screenshot_record(s.sid, 0, capture_state="FAKE_CAPTURE",
                             asset="http://127.0.0.1/", capture_reason="x",
                             caption="x")


# -----------------------------------------------------------------------------
# materiality gate (§9)
# -----------------------------------------------------------------------------
def test_materiality_gate_material_reasons_warrant_capture():
    for reason in vf.MATERIAL_CAPTURE_REASONS:
        warranted, basis = vf.should_capture_visual(reason)
        assert warranted is True, reason
        assert "material" in basis


def test_materiality_gate_non_material_is_suppressed():
    warranted, basis = vf.should_capture_visual("run_of_the_mill_http_500")
    assert warranted is False
    assert "operator override" in basis
    warranted, _ = vf.should_capture_visual("", operator_requested=False)
    assert warranted is False


def test_materiality_gate_operator_override():
    iv = vf.should_capture_visual("board_mandated_verification_shot",
                                  operator_requested=True)
    assert iv == (True, "explicit operator-requested capture (source=operator-supplied)")


def test_non_material_capture_demoted_to_internal_even_with_request():
    s = REGISTRY.get(make_session())
    rec = vf.screenshot_record(
        s.sid, 0, capture_state="ACTUAL_SCREENSHOT", asset="http://127.0.0.1/",
        capture_reason="missing_hsts_header", caption="demo page",
        source="engine-derived", client_visibility="CLIENT_SAFE")
    vid = s.visual_add(rec, raw_bytes=visual_demo_bytes())
    got = vf.read(s, vid)
    assert got["materiality"]["warranted"] is False
    assert got["client_visibility"] == "INTERNAL"
    assert "never client-promotable" in got["demoted_reason"]
    assert vf.effective_visibility(s, got) == "INTERNAL"


def test_operator_override_requires_operator_supplied_source():
    s = REGISTRY.get(make_session())
    rec = vf.screenshot_record(
        s.sid, 0, capture_state="ACTUAL_SCREENSHOT", asset="http://127.0.0.1/",
        capture_reason="board_mandated", caption="demo page",
        source="engine-derived", client_visibility="CLIENT_SAFE",
        operator_override=True)
    with pytest.raises(ValueError, match="operator_override requires"):
        s.visual_add(rec, raw_bytes=visual_demo_bytes())


def test_operator_override_warrants_and_promotes():
    s = REGISTRY.get(make_session())
    evid, tid, rid = _spine(s)
    vid = _visual(s, source="operator-supplied", client_visibility="CLIENT_SAFE",
                  capture_reason="board_mandated", operator_override=True,
                  test_ref=tid, result_ref=rid, evidence_refs=[evid])
    rec = vf.read(s, vid)
    assert rec["materiality"]["warranted"] is True
    assert vf.effective_visibility(s, rec) == "CLIENT_SAFE"


def test_ai_proposed_visuals_are_never_promotable():
    s = REGISTRY.get(make_session())
    _, tid, rid = _spine(s)
    vid = _visual(s, source="ai-proposed", client_visibility="CLIENT_SAFE",
                  capture_reason="sensitive_data_exposure",
                  test_ref=tid, result_ref=rid)
    rec = vf.read(s, vid)
    assert rec["client_visibility"] == "INTERNAL"
    assert "ai-proposed" in rec["demoted_reason"]
    assert vf.effective_visibility(s, rec) == "INTERNAL"


# -----------------------------------------------------------------------------
# provenance closure (§6/§7/§17)
# -----------------------------------------------------------------------------
def test_grounded_visual_is_client_safe():
    s = REGISTRY.get(make_session())
    evid, tid, rid = _spine(s)
    vid = _visual(s, test_ref=tid, result_ref=rid, evidence_refs=[evid])
    rec = vf.read(s, vid)
    assert rec["stored"] is True
    assert vf.visual_grounding_ok(s, rec) is True
    assert vf.effective_visibility(s, rec) == "CLIENT_SAFE"
    view = vf.client_view(s, rec)
    assert view is not None and view["effective_visibility"] == "CLIENT_SAFE"
    assert view["_client"] is True


def test_orphan_visual_without_closure_is_internal():
    s = REGISTRY.get(make_session())
    vid = _visual(s, client_visibility="CLIENT_SAFE",
                  caption="orphan page capture")
    rec = vf.read(s, vid)
    assert vf.effective_visibility(s, rec) == "INTERNAL"
    assert vf.client_view(s, rec) is None


def test_borrowed_result_is_rejected_no_global_search():
    """A visual may never satisfy closure with a ResultRecord from another test - the
    result's test_ref must be THIS visual's test_ref (no-borrowing rule)."""
    a = REGISTRY.get(make_session())
    b = REGISTRY.get(make_session("http://visual-borrow.test"))
    evid_a, tid_a, rid_a = _spine(a)
    _, tid_b, rid_b = _spine(b)
    # visual in session a borrowing session b's result -> must demote
    vid = _visual(a, test_ref=tid_a, result_ref=rid_b,
                  evidence_refs=[evid_a])
    rec = vf.read(a, vid)
    assert vf.visual_grounding_ok(a, rec) is False
    assert vf.effective_visibility(a, rec) == "INTERNAL"


def test_self_referencing_result_record_mismatch_rejected():
    """Same-session mismatch: result_ref exists but its test_ref differs from the
    visual's test_ref -> not grounded."""
    s = REGISTRY.get(make_session())
    evid, tid, rid = _spine(s)
    # produce a second, committed test whose result the visual tries to borrow
    other_t = inv.test_record(s.sid, 10, asset="http://127.0.0.1/", operation="other",
                              source="deterministic", client_visibility="INTERNAL",
                              status="planned")
    other_tid = inv.add(s, other_t)
    inv.transition(s, other_tid, "started", reason="dispatched", by="engine-derived")
    other_res = inv.result_record(s.sid, 11, test_ref=other_tid, outcome="positive",
                                  summary="other", evidence_refs=[evid],
                                  source="engine-derived",
                                  client_visibility="CLIENT_SAFE")
    _, other_rid = inv.complete_test(s, other_tid, result_record=other_res,
                                     by="engine-derived")
    vid = _visual(s, test_ref=tid, result_ref=other_rid, evidence_refs=[evid])
    rec = vf.read(s, vid)
    assert vf.visual_grounding_ok(s, rec) is False


def test_unresolvable_evidence_or_dangling_proof_refs_break_closure():
    s = REGISTRY.get(make_session())
    _, tid, rid = _spine(s)
    # evidence ref that does not exist
    v1 = _visual(s, test_ref=tid, result_ref=rid,
                 evidence_refs=[f"evid:{s.sid}:ev:does-not-exist"])
    assert vf.effective_visibility(s, vf.read(s, v1)) == "INTERNAL"
    # dangling proof_ref
    v2 = _visual(s, test_ref=tid, result_ref=rid,
                 evidence_refs=[f"evid:{s.sid}:ev:0"],
                 proof_refs=[f"proof:{s.sid}:http_exchange:99"])
    assert vf.effective_visibility(s, vf.read(s, v2)) == "INTERNAL"
    # resolving proof_ref keeps closure
    pid = s.proof_add(pf.http_exchange_record(
        s.sid, 0, method="GET", url="http://t.test/x", status=200,
        response_body="ok", executed=True, execution_class="executed",
        engine_or_tool="visual-test", source="engine-derived",
        client_visibility="CLIENT_SAFE", test_ref=tid, result_ref=rid,
        evidence_refs=[f"evid:{s.sid}:ev:0"]))
    v3 = _visual(s, test_ref=tid, result_ref=rid,
                 evidence_refs=[f"evid:{s.sid}:ev:0"], proof_refs=[pid])
    assert vf.effective_visibility(s, vf.read(s, v3)) == "CLIENT_SAFE"


def test_negative_discharge_grounds_after_fix_shot():
    s = REGISTRY.get(make_session())
    s.data["evidence"] = {"evidence": [], "capped": False}
    q = inv.question_record(s.sid, 0, question="Is the issue gone?",
                            source="operator-supplied", client_visibility="INTERNAL",
                            evidence_refs=[])
    qid = inv.add(s, q)
    t = inv.test_record(s.sid, 1, question_ref=qid, asset="http://127.0.0.1/",
                        operation="retest", source="deterministic",
                        client_visibility="INTERNAL", status="planned")
    tid = inv.add(s, t)
    inv.transition(s, tid, "started", reason="retest", by="engine-derived")
    res = inv.result_record(s.sid, 2, test_ref=tid, outcome="tested_not_observed",
                            summary="issue no longer present",
                            evidence_refs=[], source="engine-derived",
                            client_visibility="CLIENT_SAFE")
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")
    vid = _visual(s, test_ref=tid, result_ref=rid, evidence_refs=[],
                  capture_reason="retest_comparison",
                  caption="after-fix retest page capture")
    assert vf.effective_visibility(s, vf.read(s, vid)) == "CLIENT_SAFE"


# -----------------------------------------------------------------------------
# artifact storage + hashing (§6/§7/§8)
# -----------------------------------------------------------------------------
def test_raw_and_derivative_hashes_are_separate_and_lineaged():
    s = REGISTRY.get(make_session())
    _, tid, rid = _spine(s)
    token_rect = redaction_demo_bytes()[1]
    vid = _visual(s, test_ref=tid, result_ref=rid, regions=[token_rect])
    rec = vf.read(s, vid)
    img = rec["image"]
    assert img["content_hash"] == hashlib.sha256(
        vf.visual_store_read(s.sid, vid, "raw")).hexdigest()
    red = img["derivatives"]["redacted"]
    assert red["content_hash"] != img["content_hash"]      # raw != derivative, always
    assert red["parent_content_hash"] == img["content_hash"]
    assert vf.visual_store_verify(s.sid, vid, "raw", img["content_hash"])
    assert vf.visual_store_verify(s.sid, vid, "redacted", red["content_hash"])


def test_redaction_derivative_visually_hides_the_token_region():
    """The redacted derivative must have uniform (black) pixels where the token value
    was, while the raw capture has non-black pixels there (deterministic geometry)."""
    s = REGISTRY.get(make_session())
    _, tid, rid = _spine(s)
    raw, token_rect = redaction_demo_bytes()
    vid = _visual(s, raw_override=raw, regions=[token_rect],
                  test_ref=tid, result_ref=rid)
    raw_img = Image.open(io.BytesIO(vf.visual_store_read(s.sid, vid, "raw"))).convert("RGB")
    red_img = Image.open(io.BytesIO(vf.visual_store_read(s.sid, vid, "redacted")))
    red_img = red_img.convert("RGB")
    r = token_rect
    raw_sample = [raw_img.getpixel((r["x"] + 5, r["y"] + 10))]
    red_pixels = {red_img.getpixel((x, r["y"] + 10))
                  for x in range(r["x"], r["x"] + r["width"], 8)}
    assert raw_sample != [(0, 0, 0)], "raw fixture must actually draw the token"
    assert red_pixels == {(0, 0, 0)}, "redacted derivative must black out the region"


def test_redaction_metadata_is_geometry_only_and_record_stores_no_secret():
    s = REGISTRY.get(make_session())
    _, tid, rid = _spine(s)
    raw, token_rect = redaction_demo_bytes()
    vid = _visual(s, raw_override=raw, regions=[token_rect],
                  test_ref=tid, result_ref=rid)
    rec = vf.read(s, vid)
    red = rec["redaction_state"]
    assert red["redacted"] is True
    assert red["regions_count"] == 1 and red["count"] == 1
    assert red["regions"] == [{"x": token_rect["x"], "y": token_rect["y"],
                               "width": token_rect["width"],
                               "height": token_rect["height"]}]
    ledger_text = json.dumps(s.data["visuals"])
    assert ex.FAKE_VISUAL_SECRET_X91 not in ledger_text
    view = vf.client_view(s, rec)
    assert ex.FAKE_VISUAL_SECRET_X91 not in json.dumps(view)
    assert "artifact_ref" not in json.dumps(view)
    assert "artifact_path" not in json.dumps(view)
    # raw bytes (the only place the secret lives) are on disk, not in session JSON
    assert ex.FAKE_VISUAL_SECRET_X91 not in json.dumps(s.data["visuals"])
    raw_disk = vf.visual_store_read(s.sid, vid, "raw")
    assert raw_disk is not None and len(raw_disk) > 0
    red_disk = vf.visual_store_read(s.sid, vid, "redacted")
    assert raw_disk != red_disk  # the derivative is a real, distinct artifact


def test_client_safe_visual_keeps_client_hashes_and_drops_internals():
    s = REGISTRY.get(make_session())
    evid, tid, rid = _spine(s)
    vid = _visual(s, test_ref=tid, result_ref=rid, evidence_refs=[evid])
    view = vf.client_view(s, vf.read(s, vid))
    assert view["image"]["content_hash"]
    assert "artifact_ref" not in view["image"]
    assert "context" in view and view["context"]["page_title"] == "AEGIS Visual Demo"


def test_crop_and_annotation_lineage():
    s = REGISTRY.get(make_session())
    _, tid, rid = _spine(s)
    vid = _visual(s, test_ref=tid, result_ref=rid,
                  crop_metadata={"box": ex.demo_crop_box(),
                                 "reason": "marker crop"},
                  annotation_metadata={"boxes": ex.demo_annotation_regions(),
                                       "reason": "highlight regions"})
    rec = vf.read(s, vid)
    img = rec["image"]
    assert "cropped" in img["derivatives"] and "annotated" in img["derivatives"]
    for kind in ("cropped", "annotated"):
        d = img["derivatives"][kind]
        assert d["content_hash"] != img["content_hash"]
        assert d["parent_content_hash"] == img["content_hash"]
        assert vf.visual_store_verify(s.sid, vid, kind, d["content_hash"])
    assert rec["crop_metadata"]["box"] == {"x0": 64, "y0": 176,
                                           "x1": 1136, "y1": 540}


# -----------------------------------------------------------------------------
# image validation (§28)
# -----------------------------------------------------------------------------
def test_validate_image_rejects_empty_bytes():
    with pytest.raises(ValueError, match="empty"):
        vf.validate_image(b"")


def test_validate_image_rejects_html_masquerade():
    with pytest.raises(ValueError, match="masquerade"):
        vf.validate_image(b"<html><body>not an image</body></html>")


def test_validate_image_rejects_malformed_bytes():
    with pytest.raises(ValueError):
        vf.validate_image(b"\x89PNG\r\n\x1a\nthis is not a real png data stream")


def test_validate_image_rejects_unsupported_format():
    from PIL import Image as _I
    buf = io.BytesIO()
    _I.new("RGB", (4, 4), (255, 0, 0)).save(buf, format="GIF")
    with pytest.raises(ValueError, match="unsupported"):
        vf.validate_image(buf.getvalue())


def test_validate_image_rejects_oversized_bytes():
    big = b"\x89PNG\r\n\x1a\n" + b"x" * (vf.MAX_VISUAL_BYTES + 1)
    with pytest.raises(ValueError, match="encoded cap"):
        vf.validate_image(big)


def test_validate_image_rejects_oversized_dimensions():
    from PIL import Image as _I
    buf = io.BytesIO()
    _I.new("RGB", (vf.MAX_VISUAL_DIMENSION + 10, 10), (0, 0, 0)).save(buf, format="PNG")
    with pytest.raises(ValueError, match="dimension cap"):
        vf.validate_image(buf.getvalue())


def test_validate_image_accepts_real_png():
    info = vf.validate_image(visual_demo_bytes())
    assert info["mime_type"] == "image/png"
    assert info["width"] == ex.WIDTH and info["height"] == ex.HEIGHT


def test_add_rejects_invalid_bytes_at_capture():
    s = REGISTRY.get(make_session())
    rec = vf.screenshot_record(
        s.sid, 0, capture_state="ACTUAL_SCREENSHOT", asset="http://127.0.0.1/",
        capture_reason="sensitive_data_exposure", caption="bad bytes",
        source="engine-derived", client_visibility="INTERNAL")
    with pytest.raises(ValueError):
        s.visual_add(rec, raw_bytes=b"<html>nope</html>")
    assert s.visual_index()["_seq"] == 0


# -----------------------------------------------------------------------------
# session cap (§29)
# -----------------------------------------------------------------------------
def test_session_visual_cap_enforced():
    s = REGISTRY.get(make_session())
    _, tid, rid = _spine(s)
    for i in range(vf.MAX_VISUALS_PER_SESSION):
        _visual(s, test_ref=tid, result_ref=rid, caption=f"cap capture {i}")
    with pytest.raises(ValueError, match="cap of"):
        _visual(s, test_ref=tid, result_ref=rid, caption="over cap")
    assert s.visual_index()["_seq"] == vf.MAX_VISUALS_PER_SESSION


# -----------------------------------------------------------------------------
# caption truth (§13)
# -----------------------------------------------------------------------------
def test_caption_claim_requires_positive_result():
    s = REGISTRY.get(make_session())
    _, tid, rid = _spine(s, outcome="positive")
    # descriptive caption: fine
    vid = _visual(s, test_ref=tid, result_ref=rid,
                  caption="token visible on the fixture page")
    assert vf.read(s, vid)["caption"]
    # claim caption with a NON-positive result is rejected
    s2 = REGISTRY.get(make_session("http://visual-caption.test"))
    _, tid2, rid2 = _spine(s2, outcome="tested_not_observed", with_evidence=False)
    rec = vf.screenshot_record(
        s2.sid, 0, capture_state="ACTUAL_SCREENSHOT", asset="http://127.0.0.1/",
        capture_reason="retest_comparison", caption="the page is now vulnerable",
        test_ref=tid2, result_ref=rid2, source="engine-derived",
        client_visibility="CLIENT_SAFE",
        redaction_state={"regions": []})
    with pytest.raises(ValueError, match="cannot outrun evidence"):
        s2.visual_add(rec, raw_bytes=visual_demo_bytes())


def test_caption_claim_with_positive_result_is_permitted():
    s = REGISTRY.get(make_session())
    evid, tid, rid = _spine(s, outcome="positive")
    rec = vf.screenshot_record(
        s.sid, 9, capture_state="ACTUAL_SCREENSHOT", asset="http://127.0.0.1/",
        capture_reason="visible_exploit_effect",
        caption="the reflected parameter is vulnerable in this state",
        test_ref=tid, result_ref=rid, evidence_refs=[evid],
        source="engine-derived", client_visibility="CLIENT_SAFE",
        redaction_state={"regions": []})
    vid = s.visual_add(rec, raw_bytes=visual_demo_bytes())
    assert vf.effective_visibility(s, vf.read(s, vid)) == "CLIENT_SAFE"


# -----------------------------------------------------------------------------
# bus event projection (§19) + snapshot exclusion
# -----------------------------------------------------------------------------
def test_bus_reserves_visual_types():
    assert bus.TYPE_BY_KIND["data:visuals"] == "visual.updated"
    assert "visual.updated" not in bus.REGISTERED_NOT_EMITTED
    for name in ("visual.captured", "visual.redaction.applied",
                 "visual.artifact.recorded"):
        assert name in bus.REGISTERED_NOT_EMITTED
        assert name not in bus.TYPE_BY_KIND.values()


def test_visual_updated_event_is_client_safe_projection_only():
    s = REGISTRY.get(make_session())
    evid, tid, rid = _spine(s)
    vid = _visual(s, test_ref=tid, result_ref=rid, evidence_refs=[evid])
    # a non-promotable orphan rides as INTERNAL
    s.visual_add(vf.screenshot_record(
        s.sid, 1, capture_state="SCREENSHOT_REQUEST", asset="http://127.0.0.1/",
        capture_reason="sensitive_data_exposure", caption="request only",
        source="engine-derived", client_visibility="CLIENT_SAFE"))
    envs, _ = bus.next(s)
    updates = [e for e in envs if e.get("type") == "visual.updated"]
    assert len(updates) == 2  # one notification per visual_add, both client-safe
    last = updates[-1]
    payload = last["payload"]
    assert payload["kind"] == "data:visuals"
    assert payload["data_seq"] == 2
    ids = set(payload["data"])
    assert ids == {vid}
    dumped = json.dumps(payload["data"])
    assert ex.FAKE_VISUAL_SECRET_X91 not in dumped
    assert "artifact_ref" not in dumped and "artifact_path" not in dumped
    assert payload["data"][vid]["_client"] is True
    # canonical persistence stays in the session store
    assert s.visual_index()["_seq"] == 2


def test_events_data_bag_excludes_raw_visual_ledger():
    s = REGISTRY.get(make_session())
    evid, tid, rid = _spine(s)
    _visual(s, test_ref=tid, result_ref=rid, evidence_refs=[evid])
    snap = s.snapshot()["data"]
    assert "visuals" not in snap
    assert "visual.updated" in json.dumps([e["type"]
                                           for e in bus.next(s)[0]])