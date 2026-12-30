"""OR-2B1 FINAL ACCEPTANCE GATE (verification only - no feature expansion).

Proof-of-trust tests for the frozen execution-proof ledger:

  1. end-to-end secret non-persistence (session JSON / proof.updated payload /
     client index / client resolve / excerpt projection)
  2. raw/client disclosure boundary (fail-closed default, no raw-by-default)
  3. executed-truth anti-forgery (manual EXECUTED-shaped data, templates)
  4. TESTED_NOT_OBSERVED proof path
  5. COULD_NOT_TEST proof path (structurally distinct from a negative)
  6. output/session caps (objective values + boundary cases)
  7. binary proof regression (no corrupt text, no U+FFFD)
  8. direct-parent excerpt closure (contamination regression)

CSS fake markers are deterministic, never real credentials.
"""
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.request
import uuid
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlencode

import pytest
from fastapi.testclient import TestClient

from config import settings as _settings
from aegis.intel import investigation as inv
from aegis.intel import proof as pf
from aegis.web import bus
from aegis.web.driver import REGISTRY, session_path
from aegis.web.server import app

FAKE_BEARER = "FAKE_BEARER_SECRET_7Q91"
FAKE_COOKIE = "FAKE_COOKIE_SECRET_8R22"
FAKE_API_KEY = "FAKE_API_KEY_SECRET_9S33"
FAKE_PASSWORD = "FAKE_PASSWORD_SECRET_4T44"
ALL_MARKERS = (FAKE_BEARER, FAKE_COOKIE, FAKE_API_KEY, FAKE_PASSWORD)


@pytest.fixture(autouse=True)
def _proof_on():
    was = _settings.FEATURE_PROOF
    _settings.FEATURE_PROOF = True
    yield
    _settings.FEATURE_PROOF = was


def _new_session(target=None):
    sid, _ = REGISTRY.create(target or f"http://acceptance-{uuid.uuid4().hex}.test")
    return sid, REGISTRY.get(sid)


def _spine(sid, s, outcome="positive"):
    """Evidence + question -> hypothesis -> authorized/started -> completed test -> result."""
    evid = f"evid:{sid}:ev:0"
    s.data["evidence"] = {"evidence": [{"id": evid, "finding_ref": None,
                                        "raw": "loopback exchange observed"}],
                          "capped": False}
    qid = inv.add(s, inv.question_record(sid, 0, question="Is the candidate reachable?",
                                         source="operator-supplied",
                                         client_visibility="CLIENT_SAFE",
                                         evidence_refs=[evid]))
    hid = inv.add(s, inv.hypothesis_record(sid, 1, question_ref=qid,
                                           statement="Candidate is vetted locally.",
                                           source="engine-derived",
                                           client_visibility="INTERNAL"))
    t = inv.test_record(sid, 2, question_ref=qid, hypothesis_refs=[hid],
                        asset="http://127.0.0.1/", operation="acceptance probe",
                        source="deterministic", client_visibility="CLIENT_SAFE",
                        status="planned")
    tid = inv.add(s, t)
    inv.transition(s, tid, "authorized", reason="candidate accepted", by="engine-derived")
    inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
    res = inv.result_record(
        sid, 3, test_ref=tid, outcome=outcome, summary="probe completed",
        evidence_refs=[evid] if outcome == "positive" else [],
        source="engine-derived", client_visibility="CLIENT_SAFE")
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")
    return evid, tid, rid


class _Echo(BaseHTTPRequestHandler):
    """Loopback fixture. Echoes request metadata so the redaction layer must scrub it."""
    def log_message(self, *args):
        pass

    def _json(self, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Set-Cookie", f"session={FAKE_COOKIE}; HttpOnly")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _binary(self, payload, ctype="application/octet-stream"):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path.startswith("/binary"):
            self._binary(b"\x00\x01" * 3000 + b"PROOF_BINARY_TAIL")
            return
        self._json({"method": "GET", "path": self.path,
                    "url": f"http://{self.headers.get('Host', 'h')}{self.path}",
                    "headers": dict(self.headers)})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        if self.path.startswith("/pwd"):
            self._json({"ok": True})  # do NOT echo the form back
            return
        self._json({"method": "POST", "path": self.path, "ok": True})


def _server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Echo)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _http_fixture(sid, s, tid, rid, evid):
    """Two executed HTTP proofs carrying all four fake markers."""
    srv = _server()
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        url = base + "/authz?api_key=" + FAKE_API_KEY
        req = urllib.request.Request(url)
        req.add_header("Authorization", "Bearer " + FAKE_BEARER)
        req.add_header("Cookie", f"session={FAKE_COOKIE}; other=1")
        resp = opener.open(req, timeout=10)
        pid0 = s.proof_add(pf.http_exchange_record(
            sid, 0, method="GET", url=url,
            request_headers=[("Authorization", "Bearer " + FAKE_BEARER),
                             ("Cookie", f"session={FAKE_COOKIE}")],
            status=resp.status, response_headers=list(resp.headers.items()),
            response_body=resp.read(),
            response_content_type=resp.headers.get("Content-Type"),
            executed=True, execution_class="executed", engine_or_tool="acceptance fixture",
            source="engine-derived", client_visibility="CLIENT_SAFE",
            test_ref=tid, result_ref=rid, evidence_refs=[evid]))
        resp.close()

        data = urlencode({"password": FAKE_PASSWORD, "user": "demo"}).encode()
        url2 = base + "/pwd"
        req2 = urllib.request.Request(url2, data=data)
        resp2 = opener.open(req2, timeout=10)
        pid1 = s.proof_add(pf.http_exchange_record(
            sid, 1, method="POST", url=url2,
            request_headers=[("Content-Type", "application/x-www-form-urlencoded")],
            request_body=data, status=resp2.status,
            response_headers=list(resp2.headers.items()),
            response_body=resp2.read(),
            response_content_type=resp2.headers.get("Content-Type"),
            executed=True, execution_class="executed", engine_or_tool="acceptance fixture",
            source="engine-derived", client_visibility="CLIENT_SAFE",
            test_ref=tid, result_ref=rid, evidence_refs=[evid]))
        resp2.close()
        return pid0, pid1
    finally:
        srv.shutdown()
        srv.server_close()


def _command_fixture(sid, s, tid, rid, evid):
    """One executed command proof + a direct-parent excerpt carrying all four markers.

    The markers enter the executed process through its ENVIRONMENT (like a real agent's
    auth context): they exist only at runtime, never in the argv/source text, so the
    stored command line can't embed them. Generic body redaction then masks every
    key=value emission (authorization/uuid/api_key/password/secret) before storage."""
    env = dict(os.environ)
    env["M_BEARER"] = FAKE_BEARER
    env["M_COOKIE"] = FAKE_COOKIE
    env["M_API_KEY"] = FAKE_API_KEY
    env["M_PASSWORD"] = FAKE_PASSWORD
    script = (
        "import os, sys\n"
        "print('authorization=' + os.environ['M_BEARER'])\n"
        "print('session=' + os.environ['M_COOKIE'])\n"
        "print('api_key=' + os.environ['M_API_KEY'])\n"
        "print('password=' + os.environ['M_PASSWORD'])\n"
        "print('BIG_TAIL=' + 'y' * 9000)\n"
        "print('secret=' + os.environ['M_PASSWORD'], file=sys.stderr)\n")
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True,
                          text=True, timeout=60, env=env)
    cmd = s.proof_add(pf.command_execution_record(
        sid, 2, executable=sys.executable, argv=[sys.executable, "-c", script],
        mode="test", exit_code=proc.returncode, stdout=proc.stdout, stderr=proc.stderr,
        executed=True, execution_class="executed", engine_or_tool="acceptance fixture",
        source="engine-derived", client_visibility="CLIENT_SAFE",
        test_ref=tid, result_ref=rid, evidence_refs=[evid]))
    xid = s.proof_add(pf.output_excerpt_record(
        sid, 3, source_proof_ref=cmd, stream="stdout",
        content="SAFE_OK\nsession=FAKE_COOKIE_SECRET_8R22\n",
        content_type="text/plain", executed=True, execution_class="executed",
        source="engine-derived", client_visibility="CLIENT_SAFE"))
    return cmd, xid


def _scanned(content):
    return {mk: content.count(mk) for mk in ALL_MARKERS}


def _proof_updated_envelopes(s):
    return [e for e in bus.next(s)[0] if e.get("type") == "proof.updated"]


# =============================================================================
# GATE 1 - end-to-end secret non-persistence
# =============================================================================
def test_e2e_secret_markers_never_persist_nor_reach_client_surfaces():
    sid, s = _new_session()
    evid, tid, rid = _spine(sid, s, outcome="positive")
    h0, h1 = _http_fixture(sid, s, tid, rid, evid)
    cmd, xid = _command_fixture(sid, s, tid, rid, evid)
    REGISTRY.persist(sid)

    # A. persisted isolated session JSON
    raw = session_path(sid).read_text(encoding="utf-8")
    assert _scanned(raw) == {mk: 0 for mk in ALL_MARKERS}
    assert "<REDACTED>" in raw

    # B. proof.updated event payloads (bus envelope data carries client-safe views)
    updates = _proof_updated_envelopes(s)
    assert len(updates) >= 4
    for env in updates:
        assert _scanned(json.dumps(env)) == {mk: 0 for mk in ALL_MARKERS}
        assert "<REDACTED>" in json.dumps(env)
    seen = set()
    for env in updates:
        seen.update(env["payload"].get("data") or {})
        for rec in (env["payload"].get("data") or {}).values():
            assert rec["_client"] is True
    assert {h0, h1, cmd, xid} <= seen and len(seen) == 4

    with TestClient(app) as client:
        # C. GET proof client-safe projection (default = fail closed)
        body = client.get(f"/api/sessions/{sid}/proof").json()
        assert body["client"] is True and body["internal"] is False
        assert set(body["records"]) == {h0, h1, cmd, xid}
        assert _scanned(json.dumps(body)) == {mk: 0 for mk in ALL_MARKERS}
        # D. GET individual proof client-safe projection
        for pid in (h0, h1, cmd, xid):
            single = client.get(f"/api/sessions/{sid}/proof/{pid}")
            assert single.status_code == 200
            assert _scanned(json.dumps(single.json())) == {mk: 0 for mk in ALL_MARKERS}
            assert "<REDACTED>" in json.dumps(single.json())
        # E. output-excerpt client projection
        exc = client.get(f"/api/sessions/{sid}/proof/{xid}").json()
        assert _scanned(json.dumps(exc)) == {mk: 0 for mk in ALL_MARKERS}
        assert "SAFE_OK" in json.dumps(exc)
        assert "<REDACTED>" in json.dumps(exc)


def test_internal_artifact_retains_fixture_data_but_never_reaches_ordinary_paths():
    """Carve-out: an INTERNAL raw artifact may retain fixture data on disk, but it must
    not be embedded in ordinary session/event/client payloads and must not be obtainable
    through the client-safe API path."""
    sid, s = _new_session()
    evid, tid, rid = _spine(sid, s, outcome="positive")
    h0, _h1 = _http_fixture(sid, s, tid, rid, evid)
    REGISTRY.persist(sid)

    # the raw artifact bytes live in the isolated artifact store (operator-internal disk)
    art_dir = _settings.PATHS["artifacts"]
    art_dir.mkdir(parents=True, exist_ok=True)
    sha = "a" * 64
    art_path = art_dir / f"{sha}.bin"
    art_path.write_bytes((FAKE_PASSWORD + "\n" + FAKE_BEARER + "\n").encode("utf-8"))
    art = s.proof_add(pf.proof_artifact_record(
        sid, 4, proof_ref=h0, kind="raw_http_response",
        path=str(art_path), sha256=sha, size=art_path.stat().st_size,
        content_type="application/octet-stream"))
    REGISTRY.persist(sid)

    # ordinary session payload (ledger) is free of the fixture markers...
    raw = session_path(sid).read_text(encoding="utf-8")
    assert _scanned(raw) == {mk: 0 for mk in ALL_MARKERS}
    # ...the events carry only client-safe views...
    for env in _proof_updated_envelopes(s):
        assert art not in json.dumps(env)
        assert _scanned(json.dumps(env)) == {mk: 0 for mk in ALL_MARKERS}
    assert art_path.read_text(encoding="utf-8")  # retained on disk (internal)

    with TestClient(app) as client:
        # ...and the client-safe API path never returns the record or its bytes
        assert client.get(f"/api/sessions/{sid}/proof/{art}").status_code == 404
        assert client.get(f"/api/sessions/{sid}/proof/{art}?client=1").status_code == 404
        assert art not in client.get(f"/api/sessions/{sid}/proof").json()["records"]
        # internal=1 is a request, never authorization: no raw HTTP path exists, so the
        # flag grants nothing and even the record metadata stays an honest 404
        assert client.get(f"/api/sessions/{sid}/proof/{art}?internal=1").status_code == 404
        assert _scanned(json.dumps(client.get(f"/api/sessions/{sid}/proof?internal=1")
                                   .json())) == {mk: 0 for mk in ALL_MARKERS}


# =============================================================================
# GATE 2 - raw / client disclosure boundary (fail closed)
# =============================================================================
def test_client_projection_is_whitelist_and_default_fails_closed():
    sid, s = _new_session()
    evid, tid, rid = _spine(sid, s, outcome="positive")
    wanted = {"CLIENT_SAFE", "CLIENT_REDACTED"}
    banned = {"INTERNAL", "SENSITIVE", "NEVER_REPORT"}
    pids = {}
    for seq, vis in enumerate(("CLIENT_SAFE", "CLIENT_REDACTED", "INTERNAL",
                               "SENSITIVE", "NEVER_REPORT")):
        pids[vis] = s.proof_add(pf.http_exchange_record(
            sid, seq, method="GET", url=f"http://t.test/{vis.lower()}",
            status=200, response_body=f"body-{vis}",
            executed=True, execution_class="executed", engine_or_tool="boundary",
            source="engine-derived", client_visibility=vis,
            test_ref=tid, result_ref=rid, evidence_refs=[evid]))
    REGISTRY.persist(sid)

    with TestClient(app) as client:
        # ordinary default call: only the whitelisted visibilities appear
        body = client.get(f"/api/sessions/{sid}/proof").json()
        assert body["client"] is True and body["internal"] is False
        assert set(body["records"]) == {pids[v] for v in wanted}
        for vis in banned:
            assert pids[vis] not in body["records"]
            # individual resolve of a non-whitelisted record is an honest 404
            assert client.get(f"/api/sessions/{sid}/proof/{pids[vis]}").status_code == 404
        # explicit raw/internal retrieval is NOT an HTTP surface at all: the flag is a
        # request, never authorization, so ?internal=1 is ignored and yields the same
        # client-safe index as the ordinary call (and every banned record stays 404)
        raw = client.get(f"/api/sessions/{sid}/proof?internal=1").json()
        assert raw["internal"] is False and raw == body
        for vis in banned:
            assert client.get(f"/api/sessions/{sid}/proof/{pids[vis]}?internal=1") \
                .status_code == 404
        # CLIENT_SAFE surfaces with its effective visibility; CLIENT_REDACTED too
        assert body["records"][pids["CLIENT_SAFE"]]["effective_visibility"] == "CLIENT_SAFE"
        rd = client.get(f"/api/sessions/{sid}/proof/{pids['CLIENT_REDACTED']}?client=1").json()
        assert rd["effective_visibility"] == "CLIENT_REDACTED"


# =============================================================================
# GATE 3 - executed-truth anti-forgery
# =============================================================================
def test_manual_executed_shaped_record_without_lifecycle_cannot_be_trusted():
    sid, s = _new_session()
    forged = pf.command_execution_record(
        sid, 0, executable="/fake/tool", argv=["/fake/tool", "-x"],
        mode="test", exit_code=0, stdout="FAKE_PASSWORD_SECRET_4T44\n",
        started_at=1000.0, completed_at=1000.5,
        executed=True, execution_class="executed", engine_or_tool="attacker-shaped",
        source="deterministic", client_visibility="CLIENT_SAFE")
    # there is no TestRecord lifecycle anywhere in the session
    assert pf.effective_visibility(s, forged) == "INTERNAL"
    assert pf.client_view(s, forged) is None
    # and a forged executed flag is structurally distinguishable from a template
    tpl = pf.command_execution_record(
        sid, 1, executable="/fake/tool", argv=["/fake/tool"],
        exit_code=0, stdout="looks-identical\n", started_at=1000.0,
        executed=False, execution_class="template", source="deterministic",
        client_visibility="CLIENT_SAFE")
    assert tpl["executed"] is False  # never auto-promoted by command-looking fields


def test_command_class_never_promotes_without_runtime():
    sid, s = _new_session()
    for cls in ("COMMAND_TEMPLATE", "REPRODUCTION_COMMAND", "RECOMMENDED_COMMAND"):
        rec = pf.command_execution_record(
            sid, 0, executable="/bin/fake", argv=["/bin/fake", "cmd"],
            exit_code=0, stdout="zero", stderr="", started_at=1.0, completed_at=2.0,
            executed=False, execution_class=cls.lower(), source="engine-derived",
            client_visibility="CLIENT_SAFE")
        assert rec["executed"] is False
        assert pf.effective_visibility(s, rec) == "INTERNAL"
        assert pf.client_view(s, rec) is None


def test_executed_proof_must_close_through_exact_runtime_lifecycle():
    sid, s = _new_session()
    evid, tid, rid = _spine(sid, s, outcome="positive")
    # the real run: authorized -> started -> proof -> completed result -> evidence
    t = inv.resolve(s, tid)["record"]
    transitions = [tr["to"] for tr in t.get("transitions", [])]
    assert transitions == ["planned", "authorized", "started", "completed"]
    rec = pf.http_exchange_record(
        sid, 0, method="GET", url="http://t.test/u", status=200, response_body="b",
        executed=True, execution_class="executed", engine_or_tool="real run",
        source="engine-derived", client_visibility="CLIENT_SAFE",
        test_ref=tid, result_ref=rid, evidence_refs=[evid])
    pid = s.proof_add(rec)
    assert pf.effective_visibility(s, s.proof_resolve(pid)) == "CLIENT_SAFE"


# =============================================================================
# GATE 4 - TESTED_NOT_OBSERVED proof path
# =============================================================================
def test_tested_not_observed_sql_injection_proof():
    sid, s = _new_session()
    evid = f"evid:{sid}:ev:0"
    s.data["evidence"] = {"evidence": [{"id": evid, "finding_ref": None,
                                        "raw": "candidate SQL injection at /search?q="}],
                          "capped": False}
    qid = inv.add(s, inv.question_record(sid, 0, question="Is /search SQL-injectable?",
                                         source="operator-supplied",
                                         client_visibility="CLIENT_SAFE", evidence_refs=[evid]))
    tid = inv.add(s, inv.test_record(sid, 2, question_ref=qid,
                                     asset="http://127.0.0.1/search",
                                     operation="sql_injection_probe",
                                     source="deterministic",
                                     client_visibility="CLIENT_SAFE", status="planned"))
    inv.transition(s, tid, "authorized", reason="candidate eligible", by="engine-derived")
    inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
    # deterministic tool: executes, scans crafted payloads, finds no signal
    script = ("print('scan: payload 1 -> rows=0')\n"
              "print('scan: payload 2 -> rows=0')\n"
              "print('SQLI_SCAN_NO_SIGNAL')\n")
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True,
                          text=True, timeout=60)
    res = inv.result_record(sid, 3, test_ref=tid, outcome="tested_not_observed",
                            summary="deterministic scan: no SQL-injection signal",
                            evidence_refs=[], source="engine-derived",
                            client_visibility="CLIENT_SAFE")
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")

    rec = pf.command_execution_record(
        sid, 0, executable=sys.executable, argv=[sys.executable, "-c", script],
        mode="test", exit_code=proc.returncode, stdout=proc.stdout, stderr=proc.stderr,
        executed=True, execution_class="executed", engine_or_tool="sql-injection probe",
        source="engine-derived", client_visibility="CLIENT_SAFE",
        test_ref=tid, result_ref=rid, evidence_refs=[])
    pid = s.proof_add(rec)
    xid = s.proof_add(pf.output_excerpt_record(
        sid, 1, source_proof_ref=pid, stream="stdout",
        content="SQLI_SCAN_NO_SIGNAL\n", content_type="text/plain",
        executed=True, execution_class="executed", source="engine-derived",
        client_visibility="CLIENT_SAFE"))

    stored = s.proof_resolve(pid)
    assert inv.resolve(s, tid)["record"]["status"] == "completed"
    assert inv.resolve(s, rid)["record"]["outcome"] == "tested_not_observed"
    assert stored["test_ref"] == tid and stored["result_ref"] == rid
    assert stored["proof"]["exit_code"] == 0
    excerpt = s.proof_resolve(xid)
    assert excerpt["parent_refs"] == [pid]
    assert pf.client_view(s, stored) is not None            # truthful client path
    assert pf.client_view(s, excerpt) is not None
    # execution success is distinct from vulnerability success
    assert "SQLI_SCAN_NO_SIGNAL" in stored["proof"]["stdout"]["content"]


# =============================================================================
# GATE 5 - COULD_NOT_TEST proof path
# =============================================================================
def test_could_not_test_proof_is_not_a_negative_verdict():
    sid, s = _new_session()
    evid = f"evid:{sid}:ev:0"
    # the tooling entrypoint is deterministically unavailable (module does not exist)
    proc = subprocess.run([sys.executable, "aegis_scanner_does_not_exist.py"],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode != 0
    hint = proc.stderr.strip()
    assert hint  # interpreter error text IS the actual unavailable reason
    s.data["evidence"] = {"evidence": [{"id": evid, "finding_ref": None,
                                        "raw": "tooling unavailable: " + hint[:120]}],
                          "capped": False}
    qid = inv.add(s, inv.question_record(sid, 0, question="Is host X vulnerable?",
                                         source="operator-supplied",
                                         client_visibility="CLIENT_SAFE", evidence_refs=[evid]))
    tid = inv.add(s, inv.test_record(sid, 2, question_ref=qid, asset="http://127.0.0.1/",
                                     operation="tooling_gate_probe", source="deterministic",
                                     client_visibility="CLIENT_SAFE", status="planned"))
    inv.transition(s, tid, "authorized", reason="candidate", by="engine-derived")
    inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
    res = inv.result_record(sid, 3, test_ref=tid, outcome="could_not_test",
                            summary="scanner unavailable: " + hint[:100],
                            evidence_refs=[], source="engine-derived",
                            client_visibility="CLIENT_SAFE")
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")

    rec = pf.command_execution_record(
        sid, 0, executable=sys.executable,
        argv=[sys.executable, "aegis_scanner_does_not_exist.py"], mode="test",
        exit_code=proc.returncode, stdout=proc.stdout, stderr=proc.stderr,
        executed=True, execution_class="executed", engine_or_tool="tooling gate",
        source="engine-derived", client_visibility="CLIENT_SAFE",
        test_ref=tid, result_ref=rid, evidence_refs=[evid])
    pid = s.proof_add(rec)
    stored = s.proof_resolve(pid)

    assert inv.resolve(s, rid)["record"]["outcome"] == "could_not_test"
    assert inv.resolve(s, rid)["record"]["outcome"] != "tested_not_observed"
    assert stored["proof"]["exit_code"] != 0
    assert stored["proof"]["timed_out"] is False
    # proof RETAINS the actual reason (interpreter error text) - no verdict fabricated
    assert hint in stored["proof"]["stderr"]["content"]
    # client-safe view says only what is actually known
    view = pf.client_view(s, stored)
    assert view is not None
    assert view["proof"]["exit_code"] != 0
    # structural distinguishability vs the tested_not_observed proof
    assert "SQLI_SCAN_NO_SIGNAL" not in json.dumps(view)  # not a vulnerability verdict


# =============================================================================
# GATE 6 - output / session caps (objective values + boundaries)
# =============================================================================
def test_copy_caps_have_objective_values():
    assert pf.HTTP_BODY_CAP == 4000
    assert pf.STDIO_CAP == 2000
    assert pf.EXCERPT_CAP == 2000
    assert pf.HEADER_VALUE_CAP == 512
    assert pf.REDIRECT_CHAIN_CAP == 16
    assert pf.SESSION_PROOF_RECORD_CAP == 1000


def test_body_boundary_marks_exact_truncation():
    cap = pf.HTTP_BODY_CAP
    for size in (cap - 1, cap, cap + 1, cap * 3 + 7):
        block = pf.body_block("k" * size)
        assert block["original_size"] == size
        assert block["excerpt_size"] == min(size, cap)
        assert block["truncated"] is (size > cap)
        assert len(block["content"]) == min(size, cap)
        assert block["sha256"]


def test_stdio_caps_apply_to_both_streams_with_exact_metadata():
    cap = pf.STDIO_CAP
    sid, s = _new_session()
    pid = s.proof_add(pf.command_execution_record(
        sid, 0, executable="/usr/bin/env", argv=["/usr/bin/env", "echo"],
        mode="test", exit_code=0,
        stdout="o" * (cap + 5), stderr="e," * (cap // 2) + "x",
        executed=True, execution_class="executed", engine_or_tool="cap",
        source="engine-derived", client_visibility="CLIENT_SAFE"))
    out = s.proof_resolve(pid)["proof"]["stdout"]
    err = s.proof_resolve(pid)["proof"]["stderr"]
    assert out["original_size"] == cap + 5
    assert out["excerpt_size"] == cap and out["truncated"] is True
    assert len(out["content"]) == cap
    assert err["original_size"] == cap + 1
    assert err["truncated"] is True and len(err["content"]) == cap


def test_header_value_cap_and_redirect_chain_cap():
    sid, s = _new_session()
    headers = pf.redact_headers_list([("X-Long", "v" * 600)])
    assert len(headers["headers"][0]["value"]) == pf.HEADER_VALUE_CAP
    chain = [{"from": f"http://t/{i}?api_key=secret-{i}", "to": "http://t/ok", "status": 302}
             for i in range(25)]
    pid = s.proof_add(pf.http_exchange_record(
        sid, 0, method="GET", url="http://t/0?api_key=secret-0", status=200,
        redirect_chain=chain, executed=True, execution_class="executed",
        engine_or_tool="chain", source="engine-derived", client_visibility="CLIENT_SAFE"))
    stored = s.proof_resolve(pid)["proof"]["execution"]["redirect_chain"]
    assert len(stored) == pf.REDIRECT_CHAIN_CAP + 1
    assert stored[-1] == {"truncated": True}
    for hop in stored[:-1]:
        assert "secret-" not in json.dumps(hop)


def test_session_proof_cap_is_honored(monkeypatch):
    monkeypatch.setattr(pf, "SESSION_PROOF_RECORD_CAP", 3)
    sid, s = _new_session()
    for seq in range(3):
        s.proof_add(pf.http_exchange_record(sid, seq, method="GET", url="http://t/x",
                                            status=200, executed=True,
                                            execution_class="executed",
                                            engine_or_tool="cap",
                                            source="engine-derived"))
    with pytest.raises(ValueError):
        s.proof_add(pf.http_exchange_record(sid, 3, method="GET", url="http://t/x",
                                            status=200, executed=True,
                                            execution_class="executed",
                                            engine_or_tool="cap",
                                            source="engine-derived"))
    assert s.data["proof"]["_seq"] == 3


# =============================================================================
# GATE 7 - binary proof regression
# =============================================================================
def test_binary_proof_never_decodes_corrupt_text():
    sid, s = _new_session()
    evid, tid, rid = _spine(sid, s, outcome="positive")
    srv = _server()
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        resp = urllib.request.urlopen(base + "/binary", timeout=10)
        raw = resp.read()
        pid = s.proof_add(pf.http_exchange_record(
            sid, 0, method="GET", url=base + "/binary", status=resp.status,
            response_headers=list(resp.headers.items()), response_body=raw,
            response_content_type=resp.headers.get("Content-Type"),
            executed=True, execution_class="executed", engine_or_tool="binary",
            source="engine-derived", client_visibility="CLIENT_SAFE",
            test_ref=tid, result_ref=rid, evidence_refs=[evid]))
        resp.close()
    finally:
        srv.shutdown()
        srv.server_close()
    stored = s.proof_resolve(pid)
    body = stored["proof"]["response"]["body"]
    assert body["binary"] is True
    assert body["encoding"] == "escaped-repr"
    assert "\ufffd" not in body["content"]            # no U+FFFD-filled text
    assert "\x00" not in body["content"]              # no raw NUL in the ledger text
    assert body["original_size"] == len(raw)
    assert body["truncated"] is True
    assert stored["proof"]["response"]["content_type"] == "application/octet-stream"
    # front-window capture: the tail lives beyond HTTP_BODY_CAP (truncation flagged)
    assert body["content"].startswith("b'")
    assert "PROOF_BINARY_TAIL" not in body["content"]      # beyond the front window
    view = pf.client_view(s, stored)
    assert view is not None
    assert "\ufffd" not in json.dumps(view)


# =============================================================================
# GATE 8 - direct-parent excerpt closure (contamination regression)
# =============================================================================
def test_excerpt_cannot_inherit_unrelated_provenance():
    sid, s = _new_session()
    evid, tid, rid = _spine(sid, s, outcome="positive")
    a = s.proof_add(pf.http_exchange_record(
        sid, 0, method="GET", url="http://t.test/a", status=200, response_body="A",
        executed=True, execution_class="executed", engine_or_tool="A",
        source="engine-derived", client_visibility="CLIENT_SAFE",
        test_ref=tid, result_ref=rid, evidence_refs=[evid]))
    # B does NOT reference Proof A - it must NOT inherit A's grounding
    b = s.proof_add(pf.output_excerpt_record(
        sid, 1, source_proof_ref="proof:%s:http_exchange:999" % sid,
        stream="stdout", content="B bytes that mention nothing", content_type="text/plain",
        executed=True, execution_class="executed", source="engine-derived",
        client_visibility="CLIENT_SAFE"))
    b_rec = s.proof_resolve(b)
    assert b_rec["executed"] is False and b_rec["execution_class"] == "template"
    assert pf.effective_visibility(s, b_rec) == "INTERNAL"
    assert pf.client_view(s, b_rec) is None
    # C explicitly references ONLY its direct parent A and inherits exactly A's provenance
    c = s.proof_add(pf.output_excerpt_record(
        sid, 2, source_proof_ref=a, stream="stdout", content="C out of A\n",
        content_type="text/plain", executed=True, execution_class="executed",
        source="engine-derived", client_visibility="CLIENT_SAFE"))
    c_rec = s.proof_resolve(c)
    assert c_rec["evidence_refs"] == [evid]
    assert c_rec["test_ref"] == tid and c_rec["result_ref"] == rid
    assert pf.effective_visibility(s, c_rec) == "CLIENT_SAFE"
    # B remains internal even though a valid parent exists elsewhere (no session-wide hunt)
    assert pf.client_view(s, b_rec) is None