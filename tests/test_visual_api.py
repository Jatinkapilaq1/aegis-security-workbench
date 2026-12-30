"""OR-2B2 §18/§22/§26 conformance: gated visual API (metadata + client image serving),
event projection, and secret-absence / session-isolation gates."""
import json
import uuid

import pytest
from fastapi.testclient import TestClient

from config import settings as _settings
from aegis.intel import investigation as inv
from aegis.intel import visual as vf
from aegis.intel import visual_examples as ex
from aegis.web import bus
from aegis.web.driver import REGISTRY
from aegis.web.server import app


def make_session(target=None):
    sid, _ = REGISTRY.create(target or f"http://visual-api-{uuid.uuid4().hex}.test")
    return sid


def _spine(s):
    sid = s.sid
    evid = f"evid:{sid}:ev:0"
    s.data["evidence"] = {"evidence": [{"id": evid, "finding_ref": None,
                                        "raw": "page state observed"}],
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
    res = inv.result_record(sid, 3, test_ref=tid, outcome="positive",
                            summary="confirmed", evidence_refs=[evid],
                            source="engine-derived", client_visibility="CLIENT_SAFE")
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")
    return evid, tid, rid


def _add_visual(s, client_visibility=None, redacted=False,
                capture_state="ACTUAL_SCREENSHOT", skip_closure=False):
    if redacted:
        client_visibility = client_visibility or "CLIENT_REDACTED"
        raw, geo = ex.redaction_demo_page()
        regions = [geo["token_rect"]]
    else:
        client_visibility = client_visibility or "CLIENT_SAFE"
        raw, _ = ex.visual_demo_page()
        regions = None
    kw = {}
    if not skip_closure:
        evid, tid, rid = _spine(s)
        kw.update(test_ref=tid, result_ref=rid, evidence_refs=[evid])
    rec = vf.screenshot_record(
        s.sid, 0, capture_state=capture_state, visual_type="objective",
        asset="http://127.0.0.1/", capture_reason="sensitive_data_exposure",
        caption="fixture page capture", source="engine-derived",
        client_visibility=client_visibility,
        redaction_state={"regions": regions or []},
        **kw)
    return s.visual_add(rec, raw_bytes=raw), raw


@pytest.fixture(autouse=True)
def _visual_on():
    was = _settings.FEATURE_VISUAL
    _settings.FEATURE_VISUAL = True
    yield
    _settings.FEATURE_VISUAL = was


def test_visual_endpoints_gated_by_feature_flag():
    _settings.FEATURE_VISUAL = False
    try:
        sid = make_session()
        with TestClient(app) as client:
            assert client.get(f"/api/sessions/{sid}/visuals").status_code == 404
            assert client.get(f"/api/sessions/{sid}/visuals/x").status_code == 404
            assert client.get(f"/api/sessions/{sid}/visuals/x/image") \
                .status_code == 404
    finally:
        _settings.FEATURE_VISUAL = True


def test_unknown_session_is_404():
    with TestClient(app) as client:
        assert client.get("/api/sessions/nope/visuals").status_code == 404
        assert client.get("/api/sessions/nope/visuals/x").status_code == 404
        assert client.get("/api/sessions/nope/visuals/x/image").status_code == 404


def test_visual_index_returns_client_safe_envelope():
    sid = make_session()
    s = REGISTRY.get(sid)
    vid, _ = _add_visual(s)
    _add_visual(s, client_visibility="INTERNAL", skip_closure=True)  # never surfaces
    with TestClient(app) as client:
        body = client.get(f"/api/sessions/{sid}/visuals").json()
        assert body["sid"] == sid
        assert body["client"] is True and body["internal"] is False
        assert body["_seq"] == 2
        assert set(body["records"]) == {vid}
        rec = body["records"][vid]
        assert rec["effective_visibility"] == "CLIENT_SAFE"
        assert rec["_client"] is True
        assert rec["image"]["content_hash"]
        dumped = json.dumps(body)
        assert "artifact_ref" not in dumped and "artifact_path" not in dumped
        # internal=1 is a request for a representation, never authorization: ignored.
        raw = client.get(f"/api/sessions/{sid}/visuals?internal=1")
        assert raw.status_code == 200
        assert raw.json() == body


def test_visual_resolve_honest_404_and_missing():
    sid = make_session()
    s = REGISTRY.get(sid)
    vid, _ = _add_visual(s)
    with TestClient(app) as client:
        r = client.get(f"/api/sessions/{sid}/visuals/{vid}")
        assert r.status_code == 200
        assert r.json()["visual_id"] == vid
        assert client.get(f"/api/sessions/{sid}/visuals/visual:{sid}:shot:99") \
            .status_code == 404
        assert client.get(f"/api/sessions/{sid}/visuals/not-a-visual") \
            .status_code == 404


def test_client_safe_image_serves_the_capture_itself():
    sid = make_session()
    s = REGISTRY.get(sid)
    vid, raw = _add_visual(s)
    with TestClient(app) as client:
        r = client.get(f"/api/sessions/{sid}/visuals/{vid}/image")
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("image/png")
        assert r.headers["cache-control"] == "no-store"
        assert r.content == raw
        # ignored query flag: bytes are decided by policy, not by the request
        r2 = client.get(f"/api/sessions/{sid}/visuals/{vid}/image?internal=1")
        assert r2.content == raw


def test_client_redacted_image_serves_derivative_never_raw():
    sid = make_session()
    s = REGISTRY.get(sid)
    raw, _ = ex.redaction_demo_page()
    vid, _ = _add_visual(s, redacted=True)
    with TestClient(app) as client:
        r = client.get(f"/api/sessions/{sid}/visuals/{vid}/image")
        assert r.status_code == 200
        served = r.content
        # the served bytes are the redacted derivative, NOT the raw capture
        assert served != raw
        assert served == vf.visual_store_read(sid, vid, "redacted")
        assert vf.visual_store_read(sid, vid, "raw") == raw
        rec = vf.read(s, vid)
        assert vf.effective_visibility(s, rec) == "CLIENT_REDACTED"

        # the FAKE_VISUAL_SECRET_X91 marker is still drawn in the raw capture...
        from PIL import Image
        import io
        geo = ex.redaction_demo_page()[1]
        img = Image.open(io.BytesIO(raw)).convert("RGB")
        red = Image.open(io.BytesIO(served)).convert("RGB")
        r_ = geo["token_rect"]
        assert img.getpixel((r_["x"] + 5, r_["y"] + 10)) != (0, 0, 0)
        assert {red.getpixel((x, r_["y"] + 10))
                for x in range(r_["x"], r_["x"] + r_["width"], 8)} == {(0, 0, 0)}


def test_redaction_secret_marker_never_reachable_through_http():
    """Secret-bypass: FAKE_VISUAL_SECRET_X91 lives only in the raw capture bytes on disk.
    It is absent from every client-visible surface (index/resolve/events payloads) and
    from the served redacted image; raw bytes remain only in the visual store."""
    sid = make_session()
    s = REGISTRY.get(sid)
    vid, _ = _add_visual(s, redacted=True)
    marker = ex.FAKE_VISUAL_SECRET_X91

    with TestClient(app) as client:
        for qs in ("", "?internal=1"):
            idx = json.dumps(client.get(f"/api/sessions/{sid}/visuals{qs}").json())
            assert marker not in idx
            res = client.get(f"/api/sessions/{sid}/visuals/{vid}{qs}")
            assert json.dumps(res.json()) and marker not in json.dumps(res.json())
            img = client.get(f"/api/sessions/{sid}/visuals/{vid}/image{qs}")
            assert marker not in img.content.decode("latin-1")
        # event / snapshot surfaces also stay clean
        events_snap = client.get(f"/api/sessions/{sid}/events").json()
        assert marker not in json.dumps(events_snap)
        assert "visuals" not in (events_snap.get("data") or {})
        env = bus.next(s)[0]
        assert marker not in json.dumps([e for e in env if e.get("type")
                                         == "visual.updated"])
    # the raw capture (with the marker drawn) remains ONLY in the visual store
    raw = vf.visual_store_read(sid, vid, "raw")
    assert raw is not None and len(raw) > 0
    assert "visuals" not in json.dumps(s.snapshot()["data"])


def test_cross_session_visual_isolation(monkeypatch, tenancy_memberships):
    """Ownership is authoritative over any query flag: identity B cannot read visual A."""
    from config import settings as _s2
    from aegis.web import auth as auth_mod
    KEY_A, KEY_B = "key-a-visual", "key-b-visual"
    ID_A = auth_mod.fingerprint(KEY_A)
    ID_B = auth_mod.fingerprint(KEY_B)
    monkeypatch.setattr(_s2, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(_s2, "API_KEYS", [KEY_A, KEY_B])
    # Both authenticated identities hold active tenancy membership; ownership isolation preserved.
    tenancy_memberships.seed(KEY_A, KEY_B)

    def _owned(owner):
        # P0-B: sessions must carry the same server-resolved org as the caller, or
        # org-bound ownership checks fail closed. Both keys share the seeded org.
        sid, _ = REGISTRY.create("http://a-visual.test/", owner=owner,
                                 org_id=tenancy_memberships.org["org_id"])
        s = REGISTRY.get(sid)
        vid, _ = _add_visual(s)
        return sid, vid

    sid_a, vid_a = _owned(ID_A)
    sid_b, vid_b = _owned(ID_B)
    with TestClient(app) as client:
        bh = {"Authorization": f"Bearer {KEY_B}"}
        ah = {"Authorization": f"Bearer {KEY_A}"}
        for qs in ("", "?internal=1"):
            assert client.get(f"/api/sessions/{sid_a}/visuals{qs}",
                              headers=bh).status_code == 404
            assert client.get(f"/api/sessions/{sid_a}/visuals/{vid_a}{qs}",
                              headers=bh).status_code == 404
            assert client.get(f"/api/sessions/{sid_a}/visuals/{vid_a}/image{qs}",
                              headers=bh).status_code == 404
        assert client.get(f"/api/sessions/{sid_b}/visuals",
                          headers=bh).status_code == 200
        assert client.get(f"/api/sessions/{sid_b}/visuals/{vid_b}/image",
                          headers=bh).status_code == 200