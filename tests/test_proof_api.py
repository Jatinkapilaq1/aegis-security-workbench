"""OR-2B1 §24 conformance: gated proof API (read/resolve, session-scoped, client view)."""
import json
import time
import uuid

import pytest
from fastapi.testclient import TestClient

from config import settings as _settings
from aegis.intel import investigation as inv
from aegis.intel import proof as pf
from aegis.web.driver import REGISTRY
from aegis.web.server import app


def make_session(target=None):
    sid, _ = REGISTRY.create(target or f"http://api-proof-{uuid.uuid4().hex}.test")
    return sid


def _seed_proof(sid, outcome="positive"):
    """Engineable session: evidence + completed spine + one executed CLIENT_SAFE proof."""
    s = REGISTRY.get(sid)
    evid = f"evid:{sid}:ev:0"
    s.data["evidence"] = {"evidence": [{"id": evid, "finding_ref": None,
                                        "raw": "loopback exchange observed"}],
                          "capped": False}
    q = inv.question_record(sid, 0, question="Did the exchange occur?",
                            source="operator-supplied", client_visibility="CLIENT_SAFE",
                            evidence_refs=[evid])
    qid = inv.add(s, q)
    h = inv.hypothesis_record(sid, 1, question_ref=qid,
                              statement="It did.", source="engine-derived",
                              client_visibility="INTERNAL")
    hid = inv.add(s, h)
    t = inv.test_record(sid, 2, question_ref=qid, hypothesis_refs=[hid],
                        asset="http://127.0.0.1/", operation="exchange",
                        source="deterministic", client_visibility="CLIENT_SAFE",
                        status="planned")
    tid = inv.add(s, t)
    inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
    res = inv.result_record(
        sid, 3, test_ref=tid, outcome=outcome, summary="exchange completed",
        evidence_refs=[evid] if outcome == "positive" else [],
        source="engine-derived", client_visibility="CLIENT_SAFE")
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")

    rec = pf.http_exchange_record(
        sid, 0, method="GET", url=f"http://t.test/u?api_key=secret-key",
        request_headers=[("Authorization", "Bearer secret-token")],
        status=200, response_body="ok-body",
        executed=True, execution_class="executed",
        engine_or_tool="test", source="engine-derived",
        client_visibility="CLIENT_SAFE",
        test_ref=tid, result_ref=rid, evidence_refs=[evid])
    pid = s.proof_add(rec)

    # an explicit non-promotable orphan proof rides along as INTERNAL
    orphan = pf.http_exchange_record(
        sid, 1, method="GET", url=f"http://t.test/orphan",
        status=200, response_body="x", executed=False, execution_class="template",
        source="deterministic", client_visibility="CLIENT_SAFE")
    opid = s.proof_add(orphan)
    return pid, opid


@pytest.fixture(autouse=True)
def _proof_on():
    was = _settings.FEATURE_PROOF
    _settings.FEATURE_PROOF = True
    yield
    _settings.FEATURE_PROOF = was


def test_proof_endpoints_gated_by_feature_flag():
    _settings.FEATURE_PROOF = False
    try:
        sid = make_session()
        with TestClient(app) as client:
            assert client.get(f"/api/sessions/{sid}/proof").status_code == 404
            assert client.get(f"/api/sessions/{sid}/proof/whatever").status_code == 404
    finally:
        _settings.FEATURE_PROOF = True


def test_unknown_session_is_404():
    with TestClient(app) as client:
        assert client.get("/api/sessions/nope/proof").status_code == 404
        assert client.get("/api/sessions/nope/proof/x").status_code == 404


def test_proof_index_returns_ledger_envelope():
    sid = make_session()
    pid, opid = _seed_proof(sid)
    with TestClient(app) as client:
        # DEFAULT call fails closed: only the client-safe projection, never the raw ledger.
        r = client.get(f"/api/sessions/{sid}/proof")
        assert r.status_code == 200
        body = r.json()
        assert body["sid"] == sid
        assert body["client"] is True and body["internal"] is False
        assert body["_seq"] == 2
        assert set(body["records"]) == {pid}  # orphan/INTERNAL never surfaces by default
        rec = body["records"][pid]
        assert rec["executed"] is True
        assert rec["proof"]["request"]["method"] == "GET"
        # redaction happens at capture: secrets never reach the API
        dumped = json.dumps(body)
        assert "secret-key" not in dumped and "secret-token" not in dumped
        # internal=1 is a REQUEST for a representation, never authorization: the raw
        # developer ledger has no HTTP path, so the flag is ignored and the result is
        # byte-identical to the ordinary call (authorization gate).
        raw = client.get(f"/api/sessions/{sid}/proof?internal=1")
        assert raw.status_code == 200
        rawb = raw.json()
        assert rawb["internal"] is False and rawb["client"] is True
        assert rawb == body


def test_proof_resolve_returns_stable_id_and_missing_is_404():
    sid = make_session()
    pid, opid = _seed_proof(sid)
    with TestClient(app) as client:
        r = client.get(f"/api/sessions/{sid}/proof/{pid}")
        assert r.status_code == 200
        assert r.json()["proof_id"] == pid
        # non-promotable records are an honest 404 through the ordinary path...
        assert client.get(f"/api/sessions/{sid}/proof/{opid}").status_code == 404
        # ...and `internal=1` grants NOTHING: no raw HTTP path exists at all, so the
        # flag is ignored and the record stays an honest 404 (secret-bypass closed).
        assert client.get(f"/api/sessions/{sid}/proof/{opid}?internal=1") \
            .status_code == 404
        assert client.get(f"/api/sessions/{sid}/proof/proof:{sid}:http_exchange:99") \
            .status_code == 404
        assert client.get(f"/api/sessions/{sid}/proof/not-a-proof") \
            .status_code == 404


def test_client_view_drops_non_promotable_records():
    sid = make_session()
    pid, opid = _seed_proof(sid)
    with TestClient(app) as client:
        r = client.get(f"/api/sessions/{sid}/proof?client=1")
        assert r.status_code == 200
        body = r.json()
        assert body["client"] is True
        assert pid in body["records"]
        assert opid not in body["records"]  # template/orphan dropped
        view = body["records"][pid]
        assert view["_client"] is True
        assert "artifact_refs" not in view
        # resolving the orphan with client=1 is honest 404
        assert client.get(f"/api/sessions/{sid}/proof/{opid}?client=1") \
            .status_code == 404


def test_visibility_matrix_identical_with_and_without_internal_flag():
    """Every promoter/promotable class: same result with and without ?internal=1, because
    a query parameter never changes authorization. INTERNAL/SENSITIVE/NEVER_REPORT stay
    invisible; CLIENT_SAFE/CLIENT_REDACTED stay fully visible/sanitized."""
    sid = make_session()
    s = REGISTRY.get(sid)
    evid = f"evid:{sid}:ev:0"
    s.data["evidence"] = {"evidence": [{"id": evid, "finding_ref": None,
                                        "raw": "loopback exchange observed"},
                                       {"id": f"evid:{sid}:ev:1", "finding_ref": None,
                                        "raw": "redacted context"}],
                          "capped": False}
    q = inv.question_record(sid, 0, question="boundary?", source="operator-supplied",
                            client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    qid = inv.add(s, q)
    h = inv.hypothesis_record(sid, 1, question_ref=qid, statement="probe",
                              source="engine-derived", client_visibility="INTERNAL")
    hid = inv.add(s, h)
    t = inv.test_record(sid, 2, question_ref=qid, hypothesis_refs=[hid],
                        asset="http://127.0.0.1/", operation="probe",
                        source="deterministic", client_visibility="CLIENT_SAFE",
                        status="planned")
    tid = inv.add(s, t)
    inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
    res = inv.result_record(sid, 3, test_ref=tid, outcome="positive",
                            summary="probe done", evidence_refs=[evid],
                            source="engine-derived", client_visibility="CLIENT_SAFE")
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")

    wanted = {"CLIENT_SAFE", "CLIENT_REDACTED"}
    banned = {"INTERNAL", "SENSITIVE", "NEVER_REPORT"}
    pids = {}
    for seq, vis in enumerate(("CLIENT_SAFE", "CLIENT_REDACTED", "INTERNAL",
                               "SENSITIVE", "NEVER_REPORT")):
        pids[vis] = s.proof_add(pf.http_exchange_record(
            sid, seq, method="GET", url=f"http://t.test/{vis.lower()}",
            status=200, response_body=f"body-{vis}",
            executed=True, execution_class="executed", engine_or_tool="matrix",
            source="engine-derived", client_visibility=vis,
            test_ref=tid, result_ref=rid, evidence_refs=[evid]))

    with TestClient(app) as client:
        for qs in ("", "?internal=1"):
            index = client.get(f"/api/sessions/{sid}/proof{qs}")
            assert index.status_code == 200
            body = index.json()
            assert body["internal"] is False
            assert set(body["records"]) == {pids[v] for v in wanted}
            assert body["records"][pids["CLIENT_SAFE"]]["effective_visibility"] \
                == "CLIENT_SAFE"
            for vis in banned:
                assert pids[vis] not in body["records"]
                # single-record resolve is the same honest 404 with and without the flag
                assert client.get(
                    f"/api/sessions/{sid}/proof/{pids[vis]}{qs}").status_code == 404
        # CLIENT_REDACTED resolves sanitized (not raw)
        rd = client.get(f"/api/sessions/{sid}/proof/{pids['CLIENT_REDACTED']}")
        assert rd.status_code == 200
        assert rd.json()["effective_visibility"] == "CLIENT_REDACTED"


def test_internal_secret_marker_never_reachable_through_http():
    """Secret-bypass: an INTERNAL proof carrying RAW_INTERNAL_SECRET_X91 stays internal.
    internal=1 (index and resolve) yields no marker and no record for an ordinary caller;
    the events snapshot data bag never embeds the raw ledger either."""
    sid = make_session()
    s = REGISTRY.get(sid)
    marker = "RAW_INTERNAL_SECRET_X91"
    rec = pf.http_exchange_record(
        sid, 0, method="GET", url="http://t.test/internal",
        status=200, response_body=f"internal={marker}",
        executed=True, execution_class="executed", engine_or_tool="bypass",
        source="deterministic", client_visibility="INTERNAL")
    pid = s.proof_add(rec)

    with TestClient(app) as client:
        for qs in ("", "?internal=1"):
            index = client.get(f"/api/sessions/{sid}/proof{qs}")
            dumped = json.dumps(index.json())
            assert pid not in dumped and marker not in dumped
            assert client.get(f"/api/sessions/{sid}/proof/{pid}{qs}").status_code == 404
        snap = client.get(f"/api/sessions/{sid}/events").json()
        assert marker not in json.dumps(snap) and "proof" not in (snap.get("data") or {})
    # raw provenance remains ONLY in session storage (authorized developer surface)
    assert marker in json.dumps(s.data["proof"])
    assert pf.read(s, pid)["proof"]["response"]["body"]["content"] == f"internal={marker}"


def test_cross_session_internal_proof_isolation(monkeypatch, tenancy_memberships):
    """session isolation is authoritative over any query flag: identity B cannot use
    internal=1 (or anything) to read raw proof owned by session A."""
    from config import settings as _s2
    from aegis.web import auth as auth_mod
    KEY_A, KEY_B = "key-a-proof", "key-b-proof"
    ID_A = auth_mod.fingerprint(KEY_A)
    ID_B = auth_mod.fingerprint(KEY_B)
    monkeypatch.setattr(_s2, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(_s2, "API_KEYS", [KEY_A, KEY_B])
    # Both authenticated identities hold active tenancy membership; ownership isolation preserved.
    tenancy_memberships.seed(KEY_A, KEY_B)

    def _owned_session(owner, target):
        # P0-B: synthetic sessions must carry the same server-resolved organization as
        # the authenticated owner; legacy unknown-org sessions are intentionally 404.
        sid, _ = REGISTRY.create(target, owner=owner,
                                 org_id=tenancy_memberships.org["org_id"])
        s = REGISTRY.get(sid)
        pcid = s.proof_add(pf.http_exchange_record(
            sid, 0, method="GET", url="http://t.test/cross", status=200,
            response_body="CROSS_SESSION_SECRET_Z42",
            executed=True, execution_class="executed", engine_or_tool="cross",
            source="deterministic", client_visibility="INTERNAL"))
        return sid, pcid

    sid_a, pid_a = _owned_session(ID_A, "http://a-proof.test/")
    sid_b, pid_b = _owned_session(ID_B, "http://b-proof.test/")
    with TestClient(app) as client:
        bh = {"Authorization": f"Bearer {KEY_B}"}
        ah = {"Authorization": f"Bearer {KEY_A}"}
        # B reading A's ledger (any flag) -> 404 ownership denial, never a leak
        for qs in ("", "?internal=1"):
            assert client.get(f"/api/sessions/{sid_a}/proof{qs}",
                              headers=bh).status_code == 404
            assert client.get(f"/api/sessions/{sid_a}/proof/{pid_a}{qs}",
                              headers=bh).status_code == 404
        # A likewise cannot read B's ledger through internal=1
        assert client.get(f"/api/sessions/{sid_b}/proof?internal=1",
                          headers=ah).status_code == 404
        # owners can always reach their own client-safe surface (sanity)
        own = client.get(f"/api/sessions/{sid_b}/proof", headers=bh)
        assert own.status_code == 200
        assert pid_b not in json.dumps(own.json())       # INTERNAL stays invisible
        assert "CROSS_SESSION_SECRET_Z42" not in json.dumps(own.json())
        assert client.get(f"/api/sessions/{sid_b}/proof/{pid_b}?internal=1",
                          headers=bh).status_code == 404