"""OR-2B1 hermetic examples (brief §25-§32).

EXECUTED proof is only provable from an actually-executed capture. Each example therefore
runs a REAL, LOCAL, deterministic fixture:

- A loopback HTTP server on 127.0.0.1 (stdlib http.server, ephemeral port) - requests are
  genuinely dispatched and answered, so `executed=True` is truth. No internet, no target.
- One harmless local command run through a dedicated fixture adapter (`subprocess.run`
  with a fixed argv via the current interpreter - a legitimate interpreter invocation,
  never a generic shell-executor string).

The examples only touch in-memory session stubs (`sid` + `data`); they never write to the
product store. They exist to prove the OR-2B1 ledger as data: sanitized transcripts,
bounded excerpts, executed-truth classes, redaction classes, and PROVENANCE CLOSURE to the
exact TestRecord -> ResultRecord -> evidence that the executed proof backed.
"""
import json
import os
import subprocess
import sys
import threading
import types
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from aegis.intel import investigation as inv
from aegis.intel import proof as pf


def stub(sid):
    return types.SimpleNamespace(sid=sid, data={})


# ---------------------------------------------------------------------------
# Fixture substrate: evidence + a completed test/result spine (so closure resolves)
# ---------------------------------------------------------------------------
def seed_investigation(sid, outcome="positive", evidence_text="loopback exchange observed"):
    """Build the OR-2A spine a client-safe executed proof needs to close provenance:
    evidence -> Question -> Hypothesis -> Test (started->completed, runtime transition)
    -> ResultRecord with the given outcome. Returns (session, tid, rid, [evid_refs])."""
    sess = stub(sid)
    evid = f"evid:{sid}:ev:0"
    sess.data["evidence"] = {"evidence": [{"id": evid, "finding_ref": None,
                                           "raw": evidence_text}], "capped": False}
    q = inv.question_record(sid, 0, question="Does the fixture exchange match the model?",
                            source="operator-supplied", client_visibility="CLIENT_SAFE",
                            evidence_refs=[evid])
    qid = inv.add(sess, q)
    h = inv.hypothesis_record(
        sid, 1, question_ref=qid, statement="The exchange occurred over loopback.",
        source="engine-derived", client_visibility="INTERNAL")
    hid = inv.add(sess, h)
    t = inv.test_record(
        sid, 2, question_ref=qid, hypothesis_refs=[hid],
        asset=f"http://127.0.0.1/", operation="hermetic loopback exchange",
        engine_or_tool="proof fixture", expected_signal="200 over loopback",
        source="deterministic", client_visibility="CLIENT_SAFE", status="planned")
    tid = inv.add(sess, t)
    inv.transition(sess, tid, "started", reason="fixture dispatched the exchange",
                   by="engine-derived")
    result_kw = {"test_ref": tid, "outcome": outcome,
                 "summary": "fixture exchange completed",
                 "source": "engine-derived", "client_visibility": "CLIENT_SAFE"}
    if outcome == "positive":
        result_kw["evidence_refs"] = [evid]
    else:
        result_kw["evidence_refs"] = []
    res = inv.result_record(sid, 3, **result_kw)
    _, rid = inv.complete_test(sess, tid, result_record=res, by="engine-derived")
    return sess, tid, rid, [evid]


# ---------------------------------------------------------------------------
# Loopback HTTP fixture
# ---------------------------------------------------------------------------
class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, payload, status=200, extra_headers=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Demo", "proof-fixture")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/headers-test":
            self._json({"method": "GET", "url": self.path,
                        "headers": dict(self.headers)}, extra_headers={
                            "Set-Cookie": "session=example-session-token; Path=/",
                            "X-Probe-Id": "probe-001"})
        elif path == "/large":
            body = ("AEGIS-EXCERPT-" + ("x" * 4000) + "-").encode("utf-8") * 10
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/binary":
            body = b"\x00\x01\x02proof-binary\x00\xfe"
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/secret-echo":
            self._json({"token": "super-secret-value-xyz", "echoed": True})
        elif path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/headers-test")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        self._json({"received": raw.decode("utf-8", "replace")})


def golden_http_capture_example(sid="example:proof:http"):
    """Dispatch real loopback requests and capture EXECUTED HTTP exchange proofs with
    full redaction + bounded excerpts + a positive-provenance closure."""
    sess, tid, rid, evid = seed_investigation(sid, outcome="positive")

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True

    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    captured = []
    try:
        # 1. headers test: sensitive query + Authorization + response Set-Cookie
        url = base + "/headers-test?api_key=secret-apikey-xyz"
        req = urllib.request.Request(url)
        req.add_header("Authorization", "Bearer secret-token-xyz")
        resp = opener.open(req, timeout=10)
        body = resp.read()
        captured.append({
            "seq": 0, "kind": "http_exchange", "method": "GET", "url": url,
            "request_headers": [("Authorization", "Bearer secret-token-xyz")],
            "status": resp.status,
            "response_headers": list(resp.headers.items()),
            "response_body": body,
            "response_content_type": resp.headers.get("Content-Type"),
            "test_ref": tid, "result_ref": rid, "evidence_refs": evid,
            "engine_or_tool": "AEGIS proof fixture",
            "source": "engine-derived", "client_visibility": "CLIENT_SAFE",
        })

        # 2. secret echo: form body with a secret field + query token
        url2 = base + "/secret-echo?token=super-secret-value-xyz"
        data = b"password=hunter2&user=demo"
        req2 = urllib.request.Request(url2, data=data)
        resp2 = opener.open(req2, timeout=10)
        captured.append({
            "seq": 1, "kind": "http_exchange", "method": "POST", "url": url2,
            "request_headers": [("Content-Type", "application/x-www-form-urlencoded")],
            "request_body": data,
            "status": resp2.status,
            "response_headers": list(resp2.headers.items()),
            "response_body": resp2.read(),
            "response_content_type": resp2.headers.get("Content-Type"),
            "test_ref": tid, "result_ref": rid, "evidence_refs": evid,
            "engine_or_tool": "AEGIS proof fixture",
            "source": "engine-derived", "client_visibility": "CLIENT_SAFE",
        })

        # 3. large text body -> bounded/truncated excerpt
        url3 = base + "/large"
        resp3 = opener.open(urllib.request.Request(url3), timeout=10)
        captured.append({
            "seq": 2, "kind": "http_exchange", "method": "GET", "url": url3,
            "status": resp3.status,
            "response_headers": list(resp3.headers.items()),
            "response_body": resp3.read(),
            "response_content_type": resp3.headers.get("Content-Type"),
            "test_ref": tid, "result_ref": rid, "evidence_refs": evid,
            "engine_or_tool": "AEGIS proof fixture",
            "source": "engine-derived", "client_visibility": "CLIENT_SAFE",
        })

        # 4. binary body -> non-text sample, repr-escaped
        url4 = base + "/binary"
        resp4 = opener.open(urllib.request.Request(url4), timeout=10)
        captured.append({
            "seq": 3, "kind": "http_exchange", "method": "GET", "url": url4,
            "status": resp4.status,
            "response_headers": list(resp4.headers.items()),
            "response_body": resp4.read(),
            "response_content_type": resp4.headers.get("Content-Type"),
            "test_ref": tid, "result_ref": rid, "evidence_refs": evid,
            "engine_or_tool": "AEGIS proof fixture",
            "source": "engine-derived", "client_visibility": "CLIENT_SAFE",
        })

        # 5. redirect chain (manual single hop)
        url5 = base + "/redirect"
        resp5 = opener.open(urllib.request.Request(url5), timeout=10)
        chain = [{"from": url5, "to": base + "/headers-test", "status": 302}]
        captured.append({
            "seq": 4, "kind": "http_exchange", "method": "GET", "url": url5,
            "status": resp5.status,
            "response_headers": list(resp5.headers.items()),
            "response_body": resp5.read(),
            "response_content_type": resp5.headers.get("Content-Type"),
            "redirect_chain": chain,
            "test_ref": tid, "result_ref": rid, "evidence_refs": evid,
            "engine_or_tool": "AEGIS proof fixture",
            "source": "engine-derived", "client_visibility": "CLIENT_SAFE",
        })

        pids = []
        for c in captured:
            rec = pf.http_exchange_record(
                sid, c["seq"], method=c["method"], url=c["url"],
                request_headers=c.get("request_headers"),
                request_body=c.get("request_body"),
                status=c["status"], response_headers=c.get("response_headers"),
                response_body=c.get("response_body"),
                response_content_type=c.get("response_content_type"),
                redirect_chain=c.get("redirect_chain") or [],
                executed=True, execution_class="executed",
                engine_or_tool=c["engine_or_tool"], source=c["source"],
                client_visibility=c["client_visibility"],
                test_ref=c["test_ref"], result_ref=c["result_ref"],
                evidence_refs=c["evidence_refs"])
            pids.append(pf.add(sess, rec))
    finally:
        server.shutdown()
        server.server_close()

    return sess, pids, captured


def golden_command_capture_example(sid="example:proof:cmd"):
    """Run ONE harmless hermetic local command through a dedicated fixture adapter and
    capture the EXECUTED command proof + a bounded stdout excerpt."""
    sess, tid, rid, evid = seed_investigation(sid, outcome="positive")

    script = (
        "import sys\n"
        "print('SAFE_STDOUT_MARKER')\n"
        "print('session=abc123')\n"
        "print('BIG_TAIL=' + 'r' * 9000)\n"
        "print('STDERR_TOKEN secret=shhh-wert', file=sys.stderr)\n"
        "print('FINISHED', file=sys.stderr)\n")
    # Contained, sanitized-env execution (no ambient env inheritance).
    from aegis.intel import engines
    from aegis.security.launch_env import build_engine_env
    env = build_engine_env(parent=os.environ, extra=None, proxy=None)
    proc = engines._run([sys.executable, "-c", script], timeout=60, env=env, cwd=os.getcwd())
    if proc is None:
        raise RuntimeError("proof example command did not execute (containment/env failure)")

    rec = pf.command_execution_record(
        sid, 0, executable=sys.executable,
        argv=[sys.executable, "-c", "<fixture script>"],
        mode="dedicated_fixture_adapter", exit_code=proc.returncode,
        stdout=proc.stdout, stderr=proc.stderr,
        timed_out=False, cancelled=False, interrupted=False,
        executed=True, execution_class="executed",
        engine_or_tool="AEGIS proof fixture", source="engine-derived",
        client_visibility="CLIENT_SAFE",
        test_ref=tid, result_ref=rid, evidence_refs=evid)
    cid = pf.add(sess, rec)

    approx_duration_ms = None
    exc = pf.output_excerpt_record(
        sid, 1, source_proof_ref=cid, stream="stdout",
        content=proc.stdout, content_type="text/plain",
        executed=True, execution_class="executed",
        source="engine-derived", client_visibility="CLIENT_SAFE")
    xid = pf.add(sess, exc)
    return sess, [cid, xid], proc, approx_duration_ms


def negative_http_capture_example(sid="example:proof:negative"):
    """An EXECUTED exchange that confirmed NO vulnerability (tested_not_observed): the
    positive-negative result is the discharge that grounds the absence claim (brief §16)."""
    sess, tid, rid, _evid = seed_investigation(sid, outcome="tested_not_observed")

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True

    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    pids = []
    try:
        url = base + "/headers-test?x=1"
        resp = opener.open(urllib.request.Request(url), timeout=10)
        body = resp.read()
        rec = pf.http_exchange_record(
            sid, 0, method="GET", url=url,
            request_headers=[("Authorization", "Bearer secret-token-xyz")],
            status=resp.status,
            response_headers=list(resp.headers.items()),
            response_body=body,
            response_content_type=resp.headers.get("Content-Type"),
            executed=True, execution_class="executed",
            engine_or_tool="AEGIS proof fixture", source="engine-derived",
            client_visibility="CLIENT_SAFE",
            test_ref=tid, result_ref=rid, evidence_refs=[])
        pids.append(pf.add(sess, rec))
    finally:
        server.shutdown()
        server.server_close()
    return sess, pids


def run_fixture(sid="example:proof"):
    """Run all hermetic examples against one stub session. Returns the session plus a
    summary of created proof ids by example."""
    sess, pids_http, _captured = golden_http_capture_example()
    sess_cmd, pids_cmd, _proc, _ = golden_command_capture_example()
    sess_neg, pids_neg = negative_http_capture_example()
    return {
        "http": (sess, pids_http),
        "command": (sess_cmd, pids_cmd),
        "negative": (sess_neg, pids_neg),
    }
