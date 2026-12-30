# tests/test_fabric_phase_03_e_web_reflection.py
#
# Phase 03 slice P3-04 — CAP-WEB-XSS in-house reflection detector (A2,
# observational). Covers identity/contract/cert subject, target normalization,
# fail-closed URL-scope enforcement, canary classification, live loopback
# behavior (raw/encoded/no-params/redirect/unreachable/partial), the app-path
# conduit, and the A-tier guard that no A3/execution claim is ever made.
from __future__ import annotations

import html
import socket
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from config import settings
from aegis.fabric import capability_app
from aegis.fabric import web_reflection as wr
from aegis.fabric.records import (
    CLASS_COVERAGE_FACT,
    KIND_COULD_NOT_TEST,
    KIND_NEGATIVE,
    KIND_POSITIVE,
    EvidenceStore,
    RecordStore,
)


# ---------------------------------------------------------------------------
# Loopback server fixture
# ---------------------------------------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # silence test output
        pass

    def _send(self, status, body=b"", headers=None):
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        parts = urllib.parse.urlsplit(self.path)
        if parts.path == "/redirect":
            self._send(302, headers={"Location": "/search?q=x"})
            return
        query = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
        raw_value = (query.get("q") or [""])[0]
        safe_value = (query.get("safe") or [""])[0]
        body = (f"<div>{raw_value}</div><span>{html.escape(safe_value)}</span>"
                ).encode("utf-8")
        if parts.path == "/error":
            self._send(500, body)
            return
        self._send(200, body, {"Content-Type": "text/html"})


@pytest.fixture()
def http_target(monkeypatch):
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    # S8/S7-B03: reflection now uses the enforced pinned transport. The synthetic
    # loopback origin must be an explicitly authorized target for this fixture;
    # private addresses remain denied everywhere else.
    monkeypatch.setattr(
        settings, "ALLOWED_TARGETS",
        tuple(settings.ALLOWED_TARGETS) + (f"127.0.0.1:{port}",),
    )
    yield f"http://127.0.0.1:{port}"
    server.shutdown()
    server.server_close()


def _closed_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _run(url, *, roots, **kw):
    store = RecordStore(session_ref="session:p3-04")
    evidence = EvidenceStore()
    outcome = wr.detect_reflections(
        url,
        session_ref="session:p3-04",
        execution_ref="exec:p3-04",
        execution_attempt_id="at:p3-04",
        authorized_roots=roots,
        record_store=store,
        evidence_store=evidence,
        **kw,
    )
    return outcome, store, evidence


# ---------------------------------------------------------------------------
# 1. Identity, contract, certification subject
# ---------------------------------------------------------------------------

class TestIdentity:
    def test_ids(self):
        assert wr.CAPABILITY_ID == "CAP-WEB-XSS"
        assert wr.OPERATION_ID == "OP-WEB-XSS-REFLECTION"
        assert wr.PROVIDER_ID == "PROV-WEB-REFLECT"
        assert wr.ADAPTER_ID == "ADP-WEB-REFLECT"
        assert wr.DOMAIN == "NET"

    def test_provider_identity(self):
        ident = wr.provider_identity()
        assert ident.provider_id == wr.PROVIDER_ID
        assert ident.supported_operations == frozenset({wr.OPERATION_ID})
        assert wr.CAPABILITY_ID in ident.capability_bindings

    def test_availability_is_self_contained(self):
        assert wr.web_reflection_availability() == "AVAILABLE"

    def test_contract_is_observational_a2(self):
        contract = wr.web_xss_capability_contract()
        assert contract.capability_id == wr.CAPABILITY_ID
        assert contract.domain == "NET"
        assert contract.answers_sq == ("SQ-WEB-001",)
        op = contract.operations[0]
        assert op.action_profile.interaction_mode == "OBSERVE"
        assert op.action_profile.target_mutation == "NONE"
        assert op.action_profile.authorization_requirement == "A2"
        assert op.action_profile.execution_privilege == "NETWORK_ONLY"
        assert op.egress_policy == "EGRESS"
        assert op.verification_op_class == "REOBSERVE"
        op.to_dict()

    def test_certification_subject_stable_and_unbound(self):
        subject = wr.web_xss_certification_subject()
        again = wr.web_xss_certification_subject()
        assert subject.operation_contract_digest == again.operation_contract_digest
        assert subject.action_profile_digest == again.action_profile_digest
        assert subject.truth_ceiling_digest == again.truth_ceiling_digest
        assert wr.web_xss_int_record("cert:p3-04").status == "UNBOUND"


# ---------------------------------------------------------------------------
# 2. Target normalization + scope
# ---------------------------------------------------------------------------

class TestTargetScope:
    def test_normalize_lowercases_host_and_strips_fragment(self):
        value = wr.normalize_target("HTTP://Example.COM:8080/P?A=B#frag")
        parts = urllib.parse.urlsplit(value)
        assert parts.scheme == "http"
        assert parts.hostname == "example.com"
        assert parts.fragment == ""

    def test_rejects_unsupported_scheme(self):
        with pytest.raises(wr.TargetSanitizationError):
            wr.normalize_target("ftp://example.com/file")

    def test_rejects_missing_host(self):
        with pytest.raises(wr.TargetSanitizationError):
            wr.normalize_target("http:///path")

    def test_requires_authorized_root(self):
        in_scope, matched = wr.authorize_target(
            "http://example.com/a", ("https://example.com",))
        assert in_scope is False

    def test_exact_origin_in_scope(self):
        in_scope, matched = wr.authorize_target(
            "http://127.0.0.1:8080/x?q=1", ("http://127.0.0.1:8080",))
        assert in_scope is True and matched == "http://127.0.0.1:8080"

    def test_subdomain_of_root_host_in_scope(self):
        in_scope, _ = wr.authorize_target(
            "https://api.example.com/v1", ("example.com",))
        assert in_scope is True

    def test_port_mismatch_not_in_scope(self):
        in_scope, _ = wr.authorize_target(
            "http://127.0.0.1:8081/x", ("http://127.0.0.1:8080",))
        assert in_scope is False

    def test_path_prefix_enforced(self):
        in_scope, _ = wr.authorize_target(
            "http://example.com/other", ("http://example.com/app",))
        assert in_scope is False

    def test_sibling_prefix_host_not_in_scope(self):
        in_scope, _ = wr.authorize_target(
            "http://notexample.com/x", ("example.com",))
        assert in_scope is False


# ---------------------------------------------------------------------------
# 3. Canary + classification (pure)
# ---------------------------------------------------------------------------

class TestCanaryClassification:
    def test_canary_is_inert_and_unique(self):
        a, b = wr.make_canary(), wr.make_canary()
        assert a != b
        assert a.startswith(wr.MARKER_PREFIX)
        assert "<script" not in a and "onerror" not in a

    def test_raw_reflection(self):
        canary = wr.make_canary("abc")
        assert wr.classify_reflection(f"<b>{canary}</b>".encode(), canary) == wr.REFLECTION_RAW

    def test_encoded_reflection(self):
        canary = wr.make_canary("abc")
        body = html.escape(canary, quote=True).encode()
        assert wr.classify_reflection(body, canary) == wr.REFLECTION_ENCODED

    def test_no_reflection(self):
        assert wr.classify_reflection(b"<html>nothing</html>",
                                      wr.make_canary("abc")) == wr.REFLECTION_NONE

    def test_empty_body_is_none(self):
        assert wr.classify_reflection(b"", wr.make_canary("abc")) == wr.REFLECTION_NONE

    def test_context_window_around_reflection(self):
        canary = wr.make_canary("abc")
        body = f"prefix {'x' * 400} {canary} suffix {'y' * 400}".encode()
        context = wr.reflection_context(body, canary)
        assert canary in context
        assert len(context) <= wr.MAX_CONTEXT_CHARS


# ---------------------------------------------------------------------------
# 4. Live loopback behavior
# ---------------------------------------------------------------------------

class TestLiveLoopback:
    def test_raw_reflection_is_positive_candidate(self, http_target):
        url = http_target + "/search?" + urllib.parse.urlencode(
            {"q": "hello", "safe": "world"})
        outcome, store, _ = _run(url, roots=(http_target,))
        assert outcome.terminal_state == "COMPLETED"
        assert outcome.raw_reflection_count == 1
        assert outcome.encoded_count == 1
        assert outcome.clean is False
        positives = [r for r in outcome.records if r.record_kind == KIND_POSITIVE]
        assert len(positives) == 1
        record = positives[0]
        assert record.semantic_payload["parameter"] == "q"
        assert record.semantic_payload["reflection"] == wr.REFLECTION_RAW
        assert record.semantic_payload["detection_method"] == wr.DETECTION_METHOD
        assert record.evidence_refs
        assert store.get(record.observation_id) is not None

    def test_encoded_only_is_bounded_negative(self, http_target):
        url = http_target + "/search?" + urllib.parse.urlencode({"safe": "world"})
        outcome, _, _ = _run(url, roots=(http_target,))
        assert outcome.terminal_state == "COMPLETED"
        assert outcome.raw_reflection_count == 0
        assert outcome.encoded_count == 1
        assert outcome.clean is True
        assert outcome.records[0].record_kind == KIND_NEGATIVE
        assert outcome.records[0].negative_meaning

    def test_no_parameters_is_unavailable(self, http_target):
        outcome, _, _ = _run(http_target + "/search", roots=(http_target,))
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.records[0].record_class == CLASS_COVERAGE_FACT
        assert outcome.records[0].record_kind == KIND_COULD_NOT_TEST
        assert outcome.records[0].semantic_payload["reason"] == "no-parameters"

    def test_out_of_scope_is_denied_and_never_requests(self, http_target):
        url = http_target + "/search?q=hello"
        outcome, _, _ = _run(url, roots=("https://example.com",))
        assert outcome.terminal_state == "DENIED"
        assert outcome.provider_started is False
        assert outcome.requests_made == 0
        assert outcome.records[0].semantic_payload["reason"] == "out-of-scope"

    def test_unreachable_target_is_unavailable(self):
        url = f"http://127.0.0.1:{_closed_port()}/search?q=hello"
        outcome, _, _ = _run(url, roots=("127.0.0.1",))
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.records[0].semantic_payload["reason"] == "connection-failed"

    def test_redirect_is_not_followed(self, http_target):
        outcome, _, _ = _run(http_target + "/redirect?q=hello",
                             roots=(http_target,))
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.provider_started is True
        assert outcome.records[0].semantic_payload["reason"] == "redirect-not-followed"

    def test_error_page_reflection_is_still_observed(self, http_target):
        outcome, _, _ = _run(http_target + "/error?q=hello", roots=(http_target,))
        assert outcome.terminal_state == "COMPLETED"
        assert outcome.raw_reflection_count == 1

    def test_parameter_budget_is_bounded(self, http_target):
        url = http_target + "/search?" + urllib.parse.urlencode(
            {"safe": "b", "z": "c", "w": "d", "x": "e"})
        outcome, _, _ = _run(url, roots=(http_target,), max_params=2)
        assert outcome.terminal_state == "COMPLETED"
        assert outcome.completion_extent == "PARTIAL"
        assert outcome.params_tested == 2
        assert outcome.records[0].record_kind == KIND_NEGATIVE
        assert outcome.records[0].semantic_payload["parameters_bounded"] is True
        assert outcome.records[0].semantic_payload["parameters_discovered"] == 4

    def test_invalid_target_is_unavailable(self):
        outcome, _, _ = _run("ftp://example.com/file", roots=("example.com",))
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.records[0].semantic_payload["reason"] == "invalid-target"

    def test_no_a3_claim_in_payloads(self, http_target):
        url = http_target + "/search?q=hello&safe=world"
        outcome, _, _ = _run(url, roots=(http_target,))
        blob = repr([dict(r.semantic_payload) for r in outcome.records])
        for token in ("A3", "CONFIRMED", "CERTIFIED", "EXPLOITABLE"):
            assert token not in blob


# ---------------------------------------------------------------------------
# 5. App-path conduit
# ---------------------------------------------------------------------------

class TestAppConduit:
    def _capture(self, monkeypatch):
        emitted = []
        monkeypatch.setattr(
            capability_app.ui, "emit_data",
            lambda kind, payload: emitted.append((kind, payload)),
        )
        return emitted

    def test_reflection_run_emits_engine_and_capability_entry(
            self, http_target, monkeypatch):
        url = http_target + "/search?q=hello"
        emitted = self._capture(monkeypatch)
        result = capability_app.run_capability(
            wr.OPERATION_ID, url, authorized_roots=(http_target,),
        )
        assert result.operation_id == wr.OPERATION_ID
        assert result.capability_id == wr.CAPABILITY_ID
        assert result.engine_key == "web_xss"
        assert result.terminal_state == "COMPLETED"
        assert result.finding_count == 1
        assert result.clean is False

        engines = [p for k, p in emitted if k == "engines"]
        runs = [p for k, p in emitted if k == "capability_runs"]
        assert engines and engines[-1]["web_xss"] == "completed"
        assert runs and runs[-1][result.execution_ref]["provider_id"] == wr.PROVIDER_ID

    def test_reflection_denied_without_authorized_roots(
            self, http_target, monkeypatch):
        emitted = self._capture(monkeypatch)
        result = capability_app.run_capability(wr.OPERATION_ID,
                                               http_target + "/search?q=x")
        assert result.terminal_state == "DENIED"
        assert result.engine_status == "denied"
        assert result.provider_started is False
        engines = [p for k, p in emitted if k == "engines"]
        assert engines and engines[-1]["web_xss"] == "denied"
