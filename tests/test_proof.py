"""OR-2B1 §34 conformance: execution-proof ledger.

Covers record validation, stable IDs, session binding, legacy-session compatibility,
redaction-first persistence, bounded excerpts, executed-truth gates, PROVENANCE CLOSURE
(no borrowing across tests/results/evidence), negative-test proof, command/excerpt/artifact
records, the session cap, persistence/reload, the additive `proof.updated` event
projection, and the granular reserved-not-emitted bus types.
"""
import json
import types

import pytest

from aegis.intel import investigation as inv
from aegis.intel import proof as pf
from aegis.intel import proof_examples as examples
from aegis.web.driver import REGISTRY
from aegis.web.driver import Session as DriverSession
from aegis.web import bus


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _stub(sid="s1"):
    return types.SimpleNamespace(sid=sid, data={})


def _evidence(sid, texts):
    return [{"id": f"evid:{sid}:ev:{i}", "finding_ref": None, "raw": t}
            for i, t in enumerate(texts)]


def _stub_with_evidence(sid="s1", texts=None):
    sess = _stub(sid)
    sess.data["evidence"] = {"evidence": _evidence(sid, texts or ["loopback observed"]),
                             "capped": False}
    return sess


def _spine(sess, sid, outcome="positive"):
    """OR-2A completed-test spine with a runtime started->completed transition, so the
    proof closure has exact TestRecord -> ResultRecord -> evidence to close."""
    evid = f"evid:{sid}:ev:0"
    q = inv.question_record(sid, 0, question="Does the fixture exchange match the model?",
                            source="operator-supplied", client_visibility="CLIENT_SAFE",
                            evidence_refs=[evid])
    qid = inv.add(sess, q)
    h = inv.hypothesis_record(sid, 1, question_ref=qid,
                              statement="The exchange occurred over loopback.",
                              source="engine-derived", client_visibility="INTERNAL")
    hid = inv.add(sess, h)
    t = inv.test_record(
        sid, 2, question_ref=qid, hypothesis_refs=[hid], asset="http://127.0.0.1/",
        operation="hermetic exchange", source="deterministic",
        client_visibility="CLIENT_SAFE", status="planned")
    tid = inv.add(sess, t)
    inv.transition(sess, tid, "started", reason="fixture dispatched the exchange",
                   by="engine-derived")
    res = inv.result_record(
        sid, 3, test_ref=tid, outcome=outcome, summary="fixture exchange completed",
        evidence_refs=[evid] if outcome == "positive" else [],
        source="engine-derived", client_visibility="CLIENT_SAFE")
    _, rid = inv.complete_test(sess, tid, result_record=res, by="engine-derived")
    return tid, rid, [evid]


def _http_proof(sid="s1", _seq=0, **kw):
    kw.setdefault("method", "GET")
    kw.setdefault("url", "http://t.test/u?api_key=sk")
    kw.setdefault("status", 200)
    kw.setdefault("executed", True)
    kw.setdefault("execution_class", "executed")
    kw.setdefault("source", "engine-derived")
    kw.setdefault("client_visibility", "CLIENT_SAFE")
    return pf.http_exchange_record(sid, _seq, **kw)


def _cmd_proof(sid="s1", _seq=0, **kw):
    kw.setdefault("executable", "python")
    kw.setdefault("argv", ["python", "-c", "print(1)"])
    kw.setdefault("exit_code", 0)
    kw.setdefault("stdout", "SAFE_STDOUT\nsession=abc\n")
    kw.setdefault("stderr", "")
    kw.setdefault("executed", True)
    kw.setdefault("execution_class", "executed")
    kw.setdefault("source", "engine-derived")
    kw.setdefault("client_visibility", "CLIENT_SAFE")
    return pf.command_execution_record(sid, _seq, **kw)


# ---------------------------------------------------------------------------
# validation, IDs, session binding, legacy compatibility
# ---------------------------------------------------------------------------
def test_record_validation_required_fields():
    with pytest.raises(ValueError):
        pf.http_exchange_record("s1", 0, url="http://t/", status=200)
    with pytest.raises(ValueError):
        pf.http_exchange_record("s1", 0, method="GET", status=200)
    with pytest.raises(ValueError):
        pf.http_exchange_record("s1", 0, method="GET", url="http://t/")
    with pytest.raises(ValueError):
        pf.command_execution_record("s1", 0, argv=["x"], exit_code=0)
    with pytest.raises(ValueError):
        pf.command_execution_record("s1", 0, executable="x", exit_code=0)
    with pytest.raises(ValueError):
        pf.output_excerpt_record("s1", 0, stream="stdout", content="x")
    with pytest.raises(ValueError):
        pf.output_excerpt_record("s1", 0, source_proof_ref="p:1", content="x")
    with pytest.raises(ValueError):
        pf.redaction_record("s1", 0)
    with pytest.raises(ValueError):
        pf.proof_artifact_record("s1", 0)


def test_invalid_source_visibility_and_type_rejected_at_add():
    sess = _stub()
    with pytest.raises(ValueError):
        pf.add(sess, _http_proof("s1", source="llm-magic"))
    with pytest.raises(ValueError):
        pf.add(sess, _http_proof("s1", client_visibility="PUBLIC"))
    bad = _http_proof("s1")
    bad["proof_type"] = "not_a_type"
    with pytest.raises(ValueError):
        pf.add(sess, bad)


def test_stable_session_scoped_ids_and_shared_seq():
    sess = _stub()
    h1 = _http_proof("s1", _seq=0)
    pid = pf.add(sess, h1)
    assert pid == "proof:s1:http_exchange:0"
    assert h1["proof_id"] == pid
    c = _cmd_proof("s1", _seq=1)
    cid = pf.add(sess, c)
    assert cid == "proof:s1:command_execution:1"
    # high-water mark consumed; a different session restarts at 0
    sess2 = _stub("s2")
    assert pf.add(sess2, _http_proof("s2", _seq=0)) == "proof:s2:http_exchange:0"


def test_session_binding_overrides_sid():
    sess = _stub("bound")
    rec = _http_proof("other", _seq=0)
    pid = pf.add(sess, rec)
    stored = pf.read(sess, pid)
    assert stored["session_id"] == "bound"
    assert stored["proof_id"] == "proof:bound:http_exchange:0"


def test_legacy_session_loads_with_empty_ledger():
    legacy = _stub("legacy")
    assert "proof" not in legacy.data
    assert pf.sorted_record_ids(legacy) == []
    assert pf.list_by_session(legacy) == []
    assert pf.read(legacy, "proof:legacy:http_exchange:0") is None
    assert pf.resolve(legacy, "proof:legacy:http_exchange:0") is None


def test_round_trip_persistence_reload():
    sid, _ = REGISTRY.create("http://persist-proof.test")
    s = REGISTRY.get(sid)
    pid = s.proof_add(_http_proof(sid, _seq=0))
    cid = s.proof_add(_cmd_proof(sid, _seq=1))

    payload = s.to_dict()
    reloaded = DriverSession.from_dict(payload)
    assert pf.read(reloaded, pid)["proof_id"] == pid
    assert pf.read(reloaded, cid) is not None
    assert reloaded.proof_index()["_seq"] == 2
    assert pf.sorted_record_ids(reloaded) == sorted([pid, cid])
    # the earned execution truth + linkage survived the round trip
    assert pf.read(reloaded, pid)["executed"] is True


# ---------------------------------------------------------------------------
# redaction-first persistence (brief §12)
# ---------------------------------------------------------------------------
def test_redact_url_query_and_credentials():
    url, redacted, classes, count = pf.redact_url(
        "https://user:pass@t.test/p?api_key=sk-1&id=7&token=abc#access_token=xyz")
    assert "user:" not in url and "pass" not in url
    assert "sk-1" not in url and "abc" not in url and "xyz" not in url
    assert "<REDACTED>" in url
    assert redacted is True
    assert "url_credential" in classes and "sensitive_query_param" in classes


def test_redact_authorization_and_cookies():
    v, red, cls = pf.redact_header_value("Authorization", "Bearer sk-abc123")
    assert "sk-abc123" not in v and v == "Bearer <REDACTED>" and red
    v, red, cls = pf.redact_header_value("Authorization", "Basic dXNlcjpwYXNz")
    assert v == "Basic <REDACTED>" and red
    v, red, cls = pf.redact_cookies("session=xyz; theme=dark")
    assert "xyz" not in v and "session=<REDACTED>; theme=dark" == v and red
    v, red, cls = pf.redact_cookies("theme=dark")
    assert red is False and "theme=dark" == v


def test_redact_json_form_and_generic():
    body, n = pf.redact_json_body('{"token": "abc", "user": "bob"}')
    assert "abc" not in body and n == 1
    body, n = pf.redact_form_body("password=hunter2&user=demo")
    assert "hunter2" not in body and n == 1
    body, n = pf.redact_generic("status session=abc123 done")
    assert "abc123" not in body and n == 1


def test_secret_values_never_persisted():
    sess = _stub_with_evidence("s1")
    tid, rid, evid = _spine(sess, "s1")
    pid = pf.add(sess, _http_proof(
        "s1", method="GET",
        url="http://t.test/u?api_key=super-secret-api-key",
        request_headers=[("Authorization", "Bearer super-secret-token"),
                         ("Cookie", "session=super-secret-session")],
        status=200, test_ref=tid, result_ref=rid, evidence_refs=evid))
    rec = pf.read(sess, pid)
    dumped = json.dumps(rec)
    for secret in ("super-secret-api-key", "super-secret-token", "super-secret-session"):
        assert secret not in dumped
    assert dumped.count("<REDACTED>") >= 3
    state = rec["redaction_state"]
    assert state["redacted"] is True
    assert "authorization_header" in state["classes"]
    assert "sensitive_query_param" in state["classes"]
    assert state["count"] >= 3


def test_redaction_is_deterministic():
    a = pf.redact_generic("left session=one right")
    b = pf.redact_generic("left session=one right")
    assert a == b
    u1 = pf.redact_url("http://t/p?token=1")
    u2 = pf.redact_url("http://t/p?token=1")
    assert u1[0] == u2[0]


# ---------------------------------------------------------------------------
# bounded excerpts (brief §6)
# ---------------------------------------------------------------------------
def test_http_body_excerpt_is_bounded_and_flagged():
    big = ("x" * 12_000) + "sentinel-tail"
    rec = _http_proof("s1", method="POST", url="http://t/u",
                      request_body=big, status=200)
    sess = _stub_with_evidence("s1")
    pid = pf.add(sess, rec)
    req_body = pf.read(sess, pid)["proof"]["request"]["body"]
    assert req_body["truncated"] is True
    assert req_body["original_size"] == len(big)
    assert req_body["excerpt_size"] <= pf.HTTP_BODY_CAP
    assert "sentinel-tail" not in req_body["content"]
    assert req_body["sha256"]


def test_binary_body_is_repr_escaped_and_flagged():
    raw = b"\x00\x01proof-binary\x00\xfe"
    rec = _http_proof("s1", url="http://t/binary", response_body=raw, status=200)
    sess = _stub_with_evidence("s1")
    pid = pf.add(sess, rec)
    resp = pf.read(sess, pid)["proof"]["response"]["body"]
    assert resp["binary"] is True
    assert resp["encoding"] == "escaped-repr"
    assert "proof-binary" in resp["content"]


def test_redirect_chain_sanitized_and_capped():
    chain = [{"from": u, "to": "http://t/ok", "status": 302}
             for u in ("http://t/a?token=one", "http://t/b?api_key=two")]
    rec = _http_proof("s1", url="http://t/a?token=one", status=200, redirect_chain=chain)
    sess = _stub_with_evidence("s1")
    pid = pf.add(sess, rec)
    stored_chain = pf.read(sess, pid)["proof"]["execution"]["redirect_chain"]
    for hop in stored_chain:
        assert "one" not in json.dumps(hop)
        assert "two" not in json.dumps(hop)


def test_content_hash_is_stable_across_rebuilds():
    def build():
        return pf.http_exchange_record("s1", 0, method="GET", url="http://t/u",
                                       status=200,
                                       response_body="fixed response-body",
                                       executed=True)
    s1, s2 = _stub(), _stub()
    a = pf.add(s1, build())
    b = pf.add(s2, build())
    assert a == b == "proof:s1:http_exchange:0"
    assert pf.read(s1, a)["content_hash"] == pf.read(s2, b)["content_hash"]


# ---------------------------------------------------------------------------
# executed truth (brief §5/§8)
# ---------------------------------------------------------------------------
def test_ai_proposed_can_never_claim_execution():
    sess = _stub()
    with pytest.raises(ValueError):
        pf.add(sess, _http_proof("s1", source="ai-proposed", executed=True))
    # ... but may still propose a non-executed template
    pid = pf.add(sess, _http_proof("s1", source="ai-proposed", executed=False,
                                   execution_class="template"))
    assert pf.read(sess, pid)["executed"] is False


def test_executed_flag_and_class_consistency_enforced():
    sess = _stub()
    with pytest.raises(ValueError):
        pf.add(sess, _http_proof("s1", executed=True, execution_class="template"))
    with pytest.raises(ValueError):
        pf.add(sess, _http_proof("s1", executed=False, execution_class="executed"))
    with pytest.raises(ValueError):
        pf.add(sess, _http_proof("s1", execution_class="not-a-class"))


def test_templates_recorded_as_non_executed():
    sess = _stub()
    pid = pf.add(sess, _http_proof("s1", executed=False, execution_class="template",
                                  client_visibility="CLIENT_SAFE"))
    rec = pf.read(sess, pid)
    assert rec["executed"] is False and rec["execution_class"] == "template"
    # templates are reference material, never client-safe executed claims
    assert pf.effective_visibility(sess, rec) == "INTERNAL"
    assert pf.client_view(sess, rec) is None


# ---------------------------------------------------------------------------
# command / excerpt / metadata records
# ---------------------------------------------------------------------------
def test_command_record_fields_and_redaction():
    sess = _stub_with_evidence("s1")
    tid, rid, evid = _spine(sess, "s1")
    rec = _cmd_proof(
        "s1", stdout="session=abc\n" + "LONG_OUTPUT=" + "x" * 9000 + "\n",
        stderr="secret=xyz error\n", env={"HOME": "/tmp", "AEGIS_API_KEY": "k"},
        timed_out=True, cancelled=False, interrupted=False)
    pid = pf.add(sess, rec)
    cmd = pf.read(sess, pid)["proof"]
    assert cmd["exit_code"] == 0
    assert cmd["timed_out"] is True and cmd["cancelled"] is False
    assert cmd["stdout"]["truncated"] is True
    assert cmd["stdout"]["original_size"] == len("session=abc\n" + "LONG_OUTPUT=" + "x" * 9000 + "\n")
    assert cmd["env_summary"]["count"] == 2
    assert cmd["env_summary"]["secrets_protected"] is True
    # deny tokens redacted in stdout/stderr; env values never persist
    assert "session=<REDACTED>" in cmd["stdout"]["content"]
    assert "session=abc" not in json.dumps(cmd)
    assert "xyz" not in json.dumps(cmd)


def test_excerpt_inherits_only_from_direct_parent():
    sess = _stub_with_evidence("s1")
    tid, rid, evid = _spine(sess, "s1")
    cid = pf.add(sess, _cmd_proof("s1", test_ref=tid, result_ref=rid,
                                  evidence_refs=evid))
    xid = pf.add(sess, pf.output_excerpt_record(
        "s1", 1, source_proof_ref=cid, stream="stdout", content="line\n",
        executed=True, execution_class="executed",
        source="engine-derived", client_visibility="CLIENT_SAFE"))
    xrec = pf.read(sess, xid)
    # inherited the parent's exact linkage (no borrowing)
    assert xrec["evidence_refs"] == evid
    assert xrec["test_ref"] == tid and xrec["result_ref"] == rid
    assert xrec["executed"] is True
    assert pf.effective_visibility(sess, xrec) == "CLIENT_SAFE"


def test_excerpt_orphan_can_never_claim_execution():
    sess = _stub()
    xid = pf.add(sess, pf.output_excerpt_record(
        "s1", 0, source_proof_ref="proof:s1:http_exchange:999", stream="stdout",
        content="x", executed=True, execution_class="executed",
        source="engine-derived", client_visibility="CLIENT_SAFE"))
    xrec = pf.read(sess, xid)
    assert xrec["executed"] is False and xrec["execution_class"] == "template"
    assert pf.effective_visibility(sess, xrec) == "INTERNAL"


def test_redaction_and_artifact_records_never_promoted():
    sess = _stub_with_evidence("s1")
    aid = pf.add(sess, pf.redaction_record(
        "s1", 0, target_ref="proof:s1:http_exchange:0", classes=["authorization_header"],
        count=1, redacted_fields=["Authorization"], client_visibility="CLIENT_SAFE"))
    fid = pf.add(sess, pf.proof_artifact_record(
        "s1", 1, proof_ref="proof:s1:http_exchange:0", kind="raw_http_response",
        path="C:/tmp/raw.bin", sha256="abc", size=10,
        client_visibility="CLIENT_SAFE"))
    for rid in (aid, fid):
        rec = pf.read(sess, rid)
        assert rec["client_visibility"] == "INTERNAL"
        assert pf.effective_visibility(sess, rec) == "INTERNAL"
        assert pf.client_view(sess, rec) is None


# ---------------------------------------------------------------------------
# PROVENANCE CLOSURE (brief §14-§17)
# ---------------------------------------------------------------------------
def test_executed_positive_proof_is_client_safe_with_closure():
    sess = _stub_with_evidence("s1")
    tid, rid, evid = _spine(sess, "s1")
    pid = pf.add(sess, _http_proof("s1", test_ref=tid, result_ref=rid,
                                  evidence_refs=evid))
    rec = pf.read(sess, pid)
    assert pf.effective_visibility(sess, rec) == "CLIENT_SAFE"
    view = pf.client_view(sess, rec)
    assert view is not None
    assert view["_client"] is True
    assert view["effective_visibility"] == "CLIENT_SAFE"
    assert "artifact_refs" not in view  # operator-internal paths removed


def test_executed_proof_without_evidence_is_internal():
    sess = _stub_with_evidence("s1")
    tid, rid, evid = _spine(sess, "s1")
    pid = pf.add(sess, _http_proof("s1", test_ref=tid, result_ref=rid, evidence_refs=[]))
    rec = pf.read(sess, pid)
    assert pf.effective_visibility(sess, rec) == "INTERNAL"
    assert pf.client_view(sess, rec) is None


def test_executed_proof_with_unresolvable_evidence_is_internal():
    sess = _stub_with_evidence("s1")
    tid, rid, evid = _spine(sess, "s1")
    pid = pf.add(sess, _http_proof("s1", test_ref=tid, result_ref=rid,
                                   evidence_refs=["evid:s1:ev:42"]))
    assert pf.effective_visibility(sess, pf.read(sess, pid)) == "INTERNAL"


def test_executed_proof_never_borrows_unrelated_result():
    # proof links test A; its result_ref points at a result belonging to test B
    # (the evidence for A resolves, but the result is borrowed) -> INTERNAL.
    sess = _stub_with_evidence("s1")
    tid_a, rid_a, evid_a = _spine(sess, "s1")
    tid_b, rid_b, evid_b = _spine(sess, "s1")  # second spine, independent seqs
    pid = pf.add(sess, _http_proof("s1", test_ref=tid_a, result_ref=rid_b,
                                   evidence_refs=evid_a))
    rec = pf.read(sess, pid)
    assert pf.effective_visibility(sess, rec) == "INTERNAL"
    assert pf.client_view(sess, rec) is None


def test_executed_proof_linking_planned_test_is_internal():
    # no completed result exists for the test -> no closure -> internal.
    sess = _stub_with_evidence("s1")
    evid = "evid:s1:ev:0"
    t = inv.test_record("s1", 0, operation="probe", source="deterministic",
                        client_visibility="CLIENT_SAFE", status="planned")
    tid = inv.add(sess, t)
    pid = pf.add(sess, _http_proof("s1", test_ref=tid, result_ref=None,
                                   evidence_refs=[evid]))
    assert pf.effective_visibility(sess, pf.read(sess, pid)) == "INTERNAL"


def test_negative_test_proof_is_client_safe_via_discharge():
    # A genuinely executed exchange that confirmed NO vulnerability: the honest
    # tested_not_observed ResultRecord IS the discharge (brief §16).
    sess = _stub_with_evidence("s1")
    tid, rid, _evid = _spine(sess, "s1", outcome="tested_not_observed")
    pid = pf.add(sess, _http_proof("s1", test_ref=tid, result_ref=rid, evidence_refs=[]))
    rec = pf.read(sess, pid)
    assert rec["proof"]["response"]["status"] == 200
    assert pf.effective_visibility(sess, rec) == "CLIENT_SAFE"


def test_positive_result_without_evidence_stays_internal():
    sess = _stub_with_evidence("s1")
    tid, rid, _evid = _spine(sess, "s1", outcome="positive")
    pid = pf.add(sess, _http_proof("s1", test_ref=tid, result_ref=rid, evidence_refs=[]))
    assert pf.effective_visibility(sess, pf.read(sess, pid)) == "INTERNAL"


def test_content_hash_identifies_proof_payload():
    def build(text):
        return pf.http_exchange_record("s1", 0, method="GET", url="http://t/u",
                                       status=200, response_body=text, executed=True)
    s1, s2 = _stub(), _stub()
    a = pf.add(s1, build("A"))
    b = pf.add(s2, build("B"))
    assert pf.read(s1, a)["content_hash"] != pf.read(s2, b)["content_hash"]


# ---------------------------------------------------------------------------
# session cap
# ---------------------------------------------------------------------------
def test_session_cap_enforced(monkeypatch):
    monkeypatch.setattr(pf, "SESSION_PROOF_RECORD_CAP", 2)
    sess = _stub()
    pf.add(sess, _http_proof("s1", _seq=0))
    pf.add(sess, _http_proof("s1", _seq=1))
    with pytest.raises(ValueError):
        pf.add(sess, _http_proof("s1", _seq=2))
    assert pf._store(sess)["_seq"] == 2


# ---------------------------------------------------------------------------
# event projection + bus registration
# ---------------------------------------------------------------------------
def test_proof_event_projected_as_proof_updated():
    sid, _ = REGISTRY.create("http://bus-proof.test")
    s = REGISTRY.get(sid)
    before = len(s.events)
    s.proof_add(_http_proof(sid, _seq=0))
    assert any("data:proof" == e["kind"] for e in s.events[before:])
    envs, _ = bus.next(s, before)
    assert any(e["type"] == "proof.updated" for e in envs)


def test_bus_registers_proof_updated_and_reserves_granular():
    assert bus.TYPE_BY_KIND["data:proof"] == "proof.updated"
    assert bus.TYPE_BY_KIND["data:proof"] not in bus.REGISTERED_NOT_EMITTED
    for name in ("proof.http.exchange.recorded", "proof.command.recorded",
                 "proof.excerpt.recorded", "proof.redaction.recorded",
                 "proof.artifact.recorded"):
        assert name in bus.REGISTERED_NOT_EMITTED
        assert name not in bus.TYPE_BY_KIND.values()
    # existing emitted registrations are untouched
    assert bus.TYPE_BY_KIND["data:investigations"] == "investigation.updated"
    assert bus.TYPE_BY_KIND["data:evidence"] == "evidence.updated"


# ---------------------------------------------------------------------------
# hermetic examples (§25-§32)
# ---------------------------------------------------------------------------
def test_http_fixture_creates_executed_redacted_proofs():
    sess, pids, captured = examples.golden_http_capture_example()
    assert len(pids) == 5
    for pid in pids:
        rec = pf.read(sess, pid)
        assert rec["executed"] is True
        assert rec["execution_class"] == "executed"
    first = pf.read(sess, pids[0])
    # Authorization + api_key query param + Set-Cookie are all redacted
    dumped = json.dumps(first)
    assert "secret-token-xyz" not in dumped
    assert "secret-apikey-xyz" not in dumped
    assert "example-session-token" not in dumped
    assert first["redaction_state"]["redacted"] is True
    assert pf.effective_visibility(sess, first) == "CLIENT_SAFE"
    # the large body was bounded
    large = pf.read(sess, pids[2])
    assert large["proof"]["response"]["body"]["truncated"] is True


def test_command_fixture_records_real_execution_and_excerpt():
    sess, pids, proc, _duration = examples.golden_command_capture_example()
    rec = pf.read(sess, pids[0])
    assert rec["proof"]["exit_code"] == proc.returncode
    assert rec["executed"] is True
    assert "session=<REDACTED>" in rec["proof"]["stdout"]["content"]
    excerpt = pf.read(sess, pids[1])
    assert excerpt["evidence_refs"] == rec["evidence_refs"]  # direct-parent inheritance
    assert pf.effective_visibility(sess, excerpt) == "CLIENT_SAFE"


def test_negative_fixture_is_client_safe_without_fabricated_evidence():
    sess, pids = examples.negative_http_capture_example()
    rec = pf.read(sess, pids[0])
    assert rec["evidence_refs"] == []
    assert pf.effective_visibility(sess, rec) == "CLIENT_SAFE"
    assert pf.client_view(sess, rec) is not None