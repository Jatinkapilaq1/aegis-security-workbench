"""OR-2B2 §-storage security proofs: session-scoped, traversal-safe, immutable,
atomic, byte-derived MIME, hash-verified reads, and the hermetic-data-dir guard.
Complements tests/test_visual.py (semantics) and tests/test_visual_api.py (HTTP)."""
import io
import os

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from config import settings as _settings
from aegis.intel import visual as vf
from aegis.intel import visual_examples as ex
from aegis.web.driver import REGISTRY
from aegis.web.server import app


def _spine(s):
    sid = s.sid
    evid = f"evid:{sid}:ev:0"
    s.data["evidence"] = {"evidence": [{"id": evid, "finding_ref": None,
                                        "raw": "observed"}], "capped": False}
    from aegis.intel import investigation as inv
    q = inv.question_record(sid, 0, question="q?", source="operator-supplied",
                            client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    qid = inv.add(s, q)
    h = inv.hypothesis_record(sid, 1, question_ref=qid, statement="s.",
                              source="engine-derived", client_visibility="INTERNAL")
    hid = inv.add(s, h)
    t = inv.test_record(sid, 2, question_ref=qid, hypothesis_refs=[hid],
                        asset="http://127.0.0.1/", operation="render",
                        source="deterministic", client_visibility="CLIENT_SAFE",
                        status="planned")
    tid = inv.add(s, t)
    inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
    res = inv.result_record(sid, 3, test_ref=tid, outcome="positive", summary="ok",
                            evidence_refs=[evid], source="engine-derived",
                            client_visibility="CLIENT_SAFE")
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")
    return evid, tid, rid


def _add(s, raw=None, **kw):
    raw = raw if raw is not None else ex.visual_demo_page()[0]
    evid, tid, rid = _spine(s)
    rec = vf.screenshot_record(
        s.sid, 0, capture_state="ACTUAL_SCREENSHOT", visual_type="objective",
        asset="http://127.0.0.1/", capture_reason="sensitive_data_exposure",
        caption="fixture page capture", source="engine-derived",
        client_visibility="CLIENT_SAFE", test_ref=tid, result_ref=rid,
        evidence_refs=[evid], **kw)
    return s.visual_add(rec, raw_bytes=raw)


def _grounded():
    sid, _ = REGISTRY.create("http://vs.test")
    s = REGISTRY.get(sid)
    return s, _add(s)


# ---------------------------------------------------------------------------
# Hermetic-data-dir guard: nothing the tests touch may be production storage.
# ---------------------------------------------------------------------------
def test_visual_store_bound_under_isolated_data_dir():
    root = vf._store_root()
    assert str(root).startswith(str(_settings.PATHS["artifacts"]))
    assert str(_settings.PATHS["artifacts"]).startswith(os.environ["AEGIS_DATA_DIR"])
    # a probe artifact goes under the temp root, never J:\\AEGIS\\data
    probe = vf._store_root() / "__probe_guard__" / "p.png"
    probe.parent.mkdir(parents=True, exist_ok=True)
    probe.write_bytes(b"probe")
    try:
        assert probe.resolve().is_relative_to(_settings.PATHS["artifacts"])
        assert str(probe).startswith(os.environ["AEGIS_DATA_DIR"])
    finally:
        probe.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# session-scoped path construction + no path traversal
# ---------------------------------------------------------------------------
def test_image_path_is_session_scoped():
    p = vf.image_path("sid-A", "visual:sid-A:shot:7", "raw")
    assert p.name == "shot-7.png"
    assert p.parent.name == "sid-A"
    assert p.parent.parent == vf._store_root()
    assert vf.image_path("sid-A", "visual:sid-A:shot:7", "redacted").name == "shot-7.redacted.png"


def test_image_path_rejects_traversal_in_session_id():
    for bad in ("..", ".", "", "a/b", "a\\b", "a../evil", "../../etc"):
        with pytest.raises(ValueError):
            vf.image_path(bad, "visual:zz:shot:0", "raw")


def test_image_path_rejects_traversal_in_visual_id():
    for bad_vid in ("visual:zz:shot:../../x", "visual:zz:shot:..%2F", "not-a-visual",
                    "visual:zz:shot:abc"):
        with pytest.raises(ValueError):
            vf.image_path("sid-A", bad_vid, "raw")


def test_image_path_rejects_unknown_kind():
    with pytest.raises(ValueError):
        vf.image_path("sid-A", "visual:sid-A:shot:0", "original")


def test_persisted_path_stays_inside_visual_root():
    s, vid = _grounded()
    p = vf.image_path(s.sid, vid, "raw")
    assert str(p.resolve()).startswith(str(vf._store_root()))
    assert p.exists()


# ---------------------------------------------------------------------------
# immutable / non-overwriting artifact semantics
# ---------------------------------------------------------------------------
def test_distinct_seq_means_distinct_immutable_files():
    s, vid1 = _grounded()
    raw1 = vf.visual_store_read(s.sid, vid1, "raw")
    vid2 = _add(s)  # next monotonic seq -> different file, no overwrite
    raw2 = vf.visual_store_read(s.sid, vid2, "raw")
    assert vid2 != vid1
    assert raw1 is not None and raw2 is not None
    assert vf.image_path(s.sid, vid2, "raw") != vf.image_path(s.sid, vid1, "raw")
    # the first artifact is byte-identical after the second add (never overwritten)
    assert vf.visual_store_read(s.sid, vid1, "raw") == raw1
    # and both hashes line up with their own ledgers
    assert vf._sha256(raw1) == vf.read(s, vid1)["image"]["content_hash"]
    assert vf._sha256(raw2) == vf.read(s, vid2)["image"]["content_hash"]


def test_atomic_write_is_complete_and_leaves_no_tmp():
    raw, _ = ex.visual_demo_page()
    vf.visual_store_write("atom", "visual:atom:shot:0", "raw", raw)
    p = vf._store_root() / "atom" / "shot-0.png"
    assert p.exists() and p.read_bytes() == raw
    # the temp file used by the atomic replace is gone; no partial artifacts
    assert not list(p.parent.glob("*.tmp"))
    kind = vf.visual_store_read("atom", "visual:atom:shot:0", "raw")
    assert kind == raw


# ---------------------------------------------------------------------------
# MIME is validated from bytes, never the extension
# ---------------------------------------------------------------------------
def test_mime_detected_from_decoded_bytes_not_extension():
    png, _ = ex.visual_demo_page()
    info = vf.validate_image(png)
    assert info["mime_type"] == "image/png"
    buf = io.BytesIO()
    Image.new("RGB", (4, 4), (200, 30, 10)).save(buf, format="JPEG")
    jinfo = vf.validate_image(buf.getvalue())
    assert jinfo["mime_type"] == "image/jpeg"


# ---------------------------------------------------------------------------
# content hash verified on read (tamper fails closed)
# ---------------------------------------------------------------------------
def test_tampered_raw_artifact_fails_closed_on_verify_and_image_endpoint():
    _settings.FEATURE_VISUAL = True
    try:
        s, vid = _grounded()
        p = vf.image_path(s.sid, vid, "raw")
        original = p.read_bytes()
        rec = vf.read(s, vid)
        assert vf.visual_grounding_ok(s, rec) is True
        # tamper a byte in the stored artifact: hash no longer matches the ledger
        p.write_bytes(original[:10] + (b"\x00" if original[10] != 0 else b"\x01")
                      + original[11:])
        rec2 = vf.read(s, vid)
        assert vf.visual_grounding_ok(s, rec2) is False
        assert vf.client_image_bytes(s, rec2) is None
        with TestClient(app) as client:
            assert client.get(f"/api/sessions/{s.sid}/visuals/{vid}/image") \
                .status_code == 404
    finally:
        _settings.FEATURE_VISUAL = False


# ---------------------------------------------------------------------------
# raw internal artifact path never surfaces in client/event JSON
# ---------------------------------------------------------------------------
def test_internal_artifact_paths_absent_from_client_view():
    s, vid = _grounded()
    view = vf.client_view(s, vf.read(s, vid))
    assert view is not None
    dumped = str(view)
    for banned in ("artifact_ref", "artifact_path", str(vf._store_root()),
                   "shot-0.png"):
        assert banned not in dumped
    assert "visuals" not in str(s.snapshot()["data"])


# ---------------------------------------------------------------------------
# client derivative resolves only through visual policy (belt + suspenders)
# ---------------------------------------------------------------------------
def test_derivative_only_served_for_promotable_policy():
    s, vid = _grounded()
    # CLIENT_SAFE serves the capture; the store has no other path for it
    img = vf.client_image_bytes(s, vf.read(s, vid))
    assert img is not None and img[1] == "image/png"
    # an INTERNAL (unclosed) visual has NO client bytes at all
    sid2, _ = REGISTRY.create("http://vs2.test")
    s2 = REGISTRY.get(sid2)
    rec = vf.screenshot_record(sid2, 0, capture_state="ACTUAL_SCREENSHOT",
                               visual_type="objective", asset="http://127.0.0.1/",
                               capture_reason="sensitive_data_exposure",
                               caption="orphan", source="engine-derived",
                               client_visibility="CLIENT_SAFE")
    vid2 = s2.visual_add(rec, raw_bytes=ex.visual_demo_page()[0])
    assert vf.client_image_bytes(s2, vf.read(s2, vid2)) is None