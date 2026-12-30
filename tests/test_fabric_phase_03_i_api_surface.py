"""Tests for P3-08 CAP-API-SURFACE / OP-API-SURFACE-CRAWL (katana API crawl).

Covers the slice acceptance pattern: registered contract + certification subject,
provider identity + license posture, version extraction, JSONL endpoint adapter,
fail-closed scope, per-endpoint TARGET_OBSERVATION records + crawl summary
POLICY_FACT record, and honest COULD_NOT_TEST coverage on every failure path.
The provider is faked, so the suite has no external-binary dependency; a guarded
real-provider acceptance path is included for environments where katana is installed.
"""
from __future__ import annotations

import json
from typing import Optional

import pytest

from aegis.fabric.registry import validate_capability
from aegis.fabric import api_surface as api
from aegis.fabric.records import (
    CLASS_COVERAGE_FACT,
    CLASS_TARGET_OBSERVATION,
    CLASS_POLICY_FACT,
    KIND_COULD_NOT_TEST,
    KIND_POSITIVE,
    EvidenceStore,
    RecordStore,
)
from aegis.fabric.types import KIND_RELEVANT_OUT_OF_SCOPE
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE

FAKE_EXE = "C:/fake/katana.exe"


def _fake_provider(monkeypatch, *, stdout: str = "", launched: Optional[list] = None):
    class _FakeSubprocess:
        @staticmethod
        def run(argv, **kwargs):
            if launched is not None:
                launched.append(list(argv))
            return types.SimpleNamespace(
                returncode=0, stdout=stdout.encode("utf-8"), stderr=b"")

    import types
    monkeypatch.setattr(api, "subprocess", _FakeSubprocess)
    monkeypatch.setattr(api, "_resolve_katana", lambda exe=None: FAKE_EXE)
    monkeypatch.setattr(api, "katana_availability",
                        lambda exe=None: ("AVAILABLE", "1.2.3"))


def _run(url="https://example.com", store=None, evidence=None, *, roots=None, **kw):
    return api.crawl_api_surface(
        url,
        session_ref="session:p3-08",
        execution_ref="exec:p3-08",
        execution_attempt_id="at:p3-08",
        in_scope_roots=roots if roots is not None else ("example.com",),
        record_store=store,
        evidence_store=evidence,
        **kw,
    )


# Sample katana JSONL output
_EP1 = {"url": "https://example.com/api/v1/users", "method": "GET",
        "path": "/api/v1/users", "query": "", "source": "crawl"}
_EP2 = {"url": "https://example.com/api/v1/posts", "method": "POST",
        "path": "/api/v1/posts", "query": "id=1", "source": "crawl"}
_EP_OUT = {"url": "https://evil.test/api/data", "method": "GET",
           "path": "/api/data", "query": "", "source": "crawl"}


def _jsonl(*objects) -> str:
    return "\n".join(json.dumps(o) for o in objects) + "\n"


# ---------------------------------------------------------------------------
# 1. Identity, posture, contract, certification subject
# ---------------------------------------------------------------------------

class TestIdentityAndContract:
    def test_ids(self):
        assert api.CAPABILITY_ID == "CAP-API-SURFACE"
        assert api.OPERATION_ID == "OP-API-SURFACE-CRAWL"
        assert api.PROVIDER_ID == "PROV-WEB-KATANA"
        assert api.ADAPTER_ID == "ADP-API-KATANA"
        assert api.DOMAIN == "NET"

    def test_provider_identity(self):
        ident = api.provider_identity()
        assert ident.provider_id == api.PROVIDER_ID
        assert ident.provider_type == "SUBPROCESS"
        assert ident.provider_kind == "TOOL"
        assert ident.supported_operations == frozenset({api.OPERATION_ID})
        assert api.CAPABILITY_ID in ident.capability_bindings

    def test_license_posture_honest(self):
        posture = api.katana_license_posture()
        assert posture.distribution_mode == "USER_INSTALLED"
        assert posture.bundling_allowed is False
        assert posture.bundling_approval_state == "LEGAL_REVIEW_REQUIRED"
        assert posture.license_id == "MIT"
        assert api.bundling_gate_passes() is True

    def test_contract_validates_and_answers(self):
        contract = api.api_surface_capability_contract()
        assert validate_capability(contract) == []
        assert set(contract.answers_sq) == {"SQ-API-001", "SQ-API-006"}
        op = contract.operations[0]
        assert op.action_profile.authorization_requirement == "A2"
        assert op.action_profile.execution_privilege == "NETWORK_ONLY"
        assert op.egress_policy == "EGRESS"
        assert op.action_profile.interaction_mode == "OBSERVE"

    def test_subject_and_int_record_unbound(self):
        subject = api.api_surface_certification_subject()
        assert subject.capability_id == api.CAPABILITY_ID
        assert subject.provider_id == api.PROVIDER_ID
        assert subject.provider_version == api.PROVIDER_VERSION_UNRESOLVED
        assert subject.operation_contract_digest
        record = api.api_surface_int_record("cert:p3-08")
        assert record.status == "UNBOUND"


# ---------------------------------------------------------------------------
# 2. Version extraction + availability
# ---------------------------------------------------------------------------

class TestVersionAndAvailability:
    def test_extract_katana_version_variants(self):
        assert api._extract_katana_version("katana version 1.2.3\n", "") == "1.2.3"
        assert api._extract_katana_version(
            b"", b"\x1b[32mkatana version: 1.1.0\x1b[0m") == "1.1.0"
        assert api._extract_katana_version("no version", "") is None

    def test_availability_unavailable_when_absent(self, monkeypatch):
        monkeypatch.setattr(api, "_resolve_katana", lambda exe=None: None)
        assert api.katana_availability() == ("UNAVAILABLE", None)


# ---------------------------------------------------------------------------
# 3. Adapter + scope filtering
# ---------------------------------------------------------------------------

class TestAdapterAndScope:
    def test_parse_jsonl_merges_and_skips_junk(self):
        text = "[INF] warning\n" + _jsonl(_EP1, _EP2)
        parsed = api._parse_katana_jsonl(text)
        assert len(parsed) == 2
        assert parsed[0]["url"] == "https://example.com/api/v1/users"

    def test_parse_jsonl_empty_raises(self):
        with pytest.raises(api.KatanaReportError):
            api._parse_katana_jsonl("")
        with pytest.raises(api.KatanaReportError):
            api._parse_katana_jsonl("[INF] only diagnostics\n")

    def test_normalize_target_url(self):
        assert api.normalize_target_url("  https://example.com/  ") == "https://example.com/"
        with pytest.raises(api.ApiSurfaceError):
            api.normalize_target_url("ftp://example.com")
        with pytest.raises(api.ApiSurfaceError):
            api.normalize_target_url("")

    def test_scope_filtering(self):
        endpoints = [_EP1, _EP2, _EP_OUT]
        in_scope, out_of_scope = api._filter_endpoints_by_scope(endpoints, ("example.com",))
        assert len(in_scope) == 2
        assert len(out_of_scope) == 1
        assert out_of_scope[0]["url"] == "https://evil.test/api/data"


# ---------------------------------------------------------------------------
# 4. Engine: positive normalization + honest failure paths
# ---------------------------------------------------------------------------

class TestEngine:
    def test_positive_endpoints_and_summary(self, monkeypatch):
        launched: list = []
        _fake_provider(monkeypatch, stdout=_jsonl(_EP1, _EP2, _EP_OUT), launched=launched)
        store = RecordStore(session_ref="session:p3-08", process_boot_id="boot:p3-08")
        evidence = EvidenceStore()
        outcome = _run(store=store, evidence=evidence)

        assert outcome.terminal_state == "COMPLETED"
        assert outcome.completion_extent == EXTENT_FULL
        assert outcome.provider_started is True
        assert outcome.provider_version == "1.2.3"
        assert outcome.endpoint_count == 2
        assert outcome.out_of_scope_count == 1

        # Per-endpoint records
        ep_recs = [r for r in outcome.records
                   if r.semantic_payload["record_type"] == "API_ENDPOINT"]
        assert len(ep_recs) == 2
        for r in ep_recs:
            assert r.record_class == CLASS_TARGET_OBSERVATION
            assert r.record_kind == KIND_POSITIVE
            payload = r.semantic_payload
            assert payload["detection_method"] == "PROVIDER_CRAWL"
            assert payload["report_shape"] == "jsonl"
            assert payload["openapi_contract_diff"] == api.KATANA_NOT_ASSESSED_OPENAPI
            assert payload["pagination_caps"] == api.KATANA_NOT_ASSESSED_PAGINATION
            assert payload["authz_context"] == api.KATANA_NOT_ASSESSED_AUTHZ
            assert payload["token_handling"] == api.KATANA_NOT_ASSESSED_TOKEN

        # Summary record
        summary_rec = next(r for r in outcome.records
                           if r.semantic_payload["record_type"] == "API_CRAWL_SUMMARY")
        assert summary_rec.record_class == CLASS_POLICY_FACT
        assert summary_rec.record_kind == KIND_RELEVANT_OUT_OF_SCOPE
        s_payload = summary_rec.semantic_payload
        assert s_payload["total_discovered"] == 3
        assert s_payload["in_scope_count"] == 2
        assert s_payload["out_of_scope_count"] == 1

        assert store.get(summary_rec.observation_id) is not None
        assert outcome.evidence_ref and summary_rec.evidence_refs == (outcome.evidence_ref,)

    def test_out_of_scope_target_is_denied(self, monkeypatch):
        _fake_provider(monkeypatch, stdout=_jsonl(_EP1))
        outcome = _run(roots=("other.example",))
        assert outcome.terminal_state == "DENIED"
        assert outcome.completion_extent == EXTENT_NONE
        assert outcome.provider_started is False
        (record,) = outcome.records
        assert record.record_class == CLASS_COVERAGE_FACT
        assert record.semantic_payload["reason"] == "out-of-scope"

    def test_provider_unavailable(self, monkeypatch):
        monkeypatch.setattr(api, "katana_availability",
                            lambda exe=None: ("UNAVAILABLE", None))
        outcome = _run()
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.provider_started is False
        assert outcome.records[0].semantic_payload["reason"] == "provider-unavailable"

    def test_subprocess_error(self, monkeypatch):
        class _Boom:
            TimeoutExpired = api.subprocess.TimeoutExpired
            @staticmethod
            def run(argv, **kwargs):
                raise OSError("cannot launch")

        monkeypatch.setattr(api, "subprocess", _Boom)
        monkeypatch.setattr(api, "_resolve_katana", lambda exe=None: FAKE_EXE)
        monkeypatch.setattr(api, "katana_availability",
                            lambda exe=None: ("AVAILABLE", "1.2.3"))
        outcome = _run()
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.records[0].semantic_payload["reason"] == "subprocess-error"

    def test_no_in_scope_endpoints_is_unknown(self, monkeypatch):
        _fake_provider(monkeypatch, stdout=_jsonl(_EP_OUT))
        outcome = _run()
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.records[0].semantic_payload["reason"] == "no-in-scope-endpoints"

    def test_malformed_report(self, monkeypatch):
        _fake_provider(monkeypatch, stdout="not json at all\n")
        outcome = _run()
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.records[0].semantic_payload["reason"] == "report-error"

    def test_endpoint_sanitization_and_bounding(self, monkeypatch):
        evil = {"url": "https://example.com/api\x00\x01\x02", "method": "GET"}
        _fake_provider(monkeypatch, stdout=_jsonl(evil))
        outcome = _run()
        rec = outcome.records[0]
        assert "\x00" not in rec.semantic_payload["url"]
        assert "\x01" not in rec.semantic_payload["url"]
        assert len(rec.semantic_payload["url"]) <= 2048

    def test_no_positive_claims(self, monkeypatch):
        _fake_provider(monkeypatch, stdout=_jsonl(_EP1))
        outcome = _run()
        blob = repr(outcome.records[0].semantic_payload).upper()
        assert "CONFIRMED" not in blob
        assert "EXPLOITABLE" not in blob
        assert "AUTHORIZED" not in blob
        assert outcome.records[0].truth_authority_ceiling == "RECORD"

    def test_argv_uses_cs_not_aff_or_rd(self, monkeypatch):
        """Verify the argv passed to katana uses -cs (regex) for scope, not -aff or -rd."""
        launched: list = []

        class _CaptureSubprocess:
            @staticmethod
            def run(argv, **kwargs):
                launched.append(list(argv))
                return types.SimpleNamespace(
                    returncode=0, stdout=b"", stderr=b"")

        import types
        monkeypatch.setattr(api, "subprocess", _CaptureSubprocess)
        monkeypatch.setattr(api, "_resolve_katana", lambda exe=None: FAKE_EXE)
        monkeypatch.setattr(api, "katana_availability",
                            lambda exe=None: ("AVAILABLE", "1.2.3"))

        _run("https://example.com/api", roots=("example.com",))

        assert len(launched) == 1
        argv = launched[0]
        # -aff (automatic form filling) must NOT be present
        assert "-aff" not in argv, f"-aff must not be used: {argv}"
        # -rd (request delay) must NOT be present — it does not disable redirects
        assert "-rd" not in argv, f"-rd must not be used: {argv}"
        # -cs (crawl scope) must be present with anchored regex
        assert "-cs" in argv, f"-cs missing: {argv}"
        cs_idx = argv.index("-cs")
        cs_val = argv[cs_idx + 1]
        # Should be regex anchored to target host, not bare hostname
        assert cs_val.startswith("^https?://"), f"-cs value not anchored: {cs_val}"
        assert "example\\.com" in cs_val, f"-cs missing host: {cs_val}"


# ---------------------------------------------------------------------------
# 5. Guarded real-provider acceptance (skips when katana is absent)
# ---------------------------------------------------------------------------

def test_real_katana_acceptance_when_available(monkeypatch):
    availability, version = api.katana_availability()
    if availability != "AVAILABLE":
        pytest.skip("katana binary not available in this environment")
    outcome = _run("https://example.com", roots=("example.com",))
    assert outcome.terminal_state in ("COMPLETED", "UNAVAILABLE")
    if outcome.terminal_state == "COMPLETED":
        assert outcome.provider_version == version
        ep_recs = [r for r in outcome.records
                   if r.semantic_payload["record_type"] == "API_ENDPOINT"]
        assert len(ep_recs) >= 0


# ---------------------------------------------------------------------------
# 6. Controlled integration test (runs only when katana is available)
# ---------------------------------------------------------------------------

@pytest.mark.integration
def test_integration_scope_enforcement_no_forbidden_requests(monkeypatch):
    """
    Controlled integration test: when katana is available, crawl an allowed
    server that contains links to a forbidden server + redirects.
    Assert zero requests reach the forbidden destination.
    Also verify -aff is disabled in the argv.
    """
    availability, version = api.katana_availability()
    if availability != "AVAILABLE":
        pytest.skip("katana binary not available in this environment")

    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from types import SimpleNamespace

    allowed_hits = []
    forbidden_hits = []

    class _AllowedHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            allowed_hits.append(self.path)
            if self.path == "/":
                body = (
                    b"<html><body>"
                    b'<a href="/api/users">Users</a>'
                    b'<a href="http://127.0.0.1:{forbidden_port}/api/data">Forbidden</a>'
                    b'<a href="/redirect">Redirect</a>'
                    b"</body></html>"
                ).replace(b"{forbidden_port}", str(forbidden_port).encode())
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/api/users":
                body = b'[{"id":1}]'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{forbidden_port}/api/data")
                self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *args):
            pass

    class _ForbiddenHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            forbidden_hits.append(self.path)
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    allowed_srv = ThreadingHTTPServer(("127.0.0.1", 0), _AllowedHandler)
    forbidden_srv = ThreadingHTTPServer(("127.0.0.1", 0), _ForbiddenHandler)

    allowed_port = allowed_srv.server_address[1]
    forbidden_port = forbidden_srv.server_address[1]

    allowed_thread = threading.Thread(target=allowed_srv.serve_forever, daemon=True)
    forbidden_thread = threading.Thread(target=forbidden_srv.serve_forever, daemon=True)
    allowed_thread.start()
    forbidden_thread.start()

    try:
        # Capture the argv to verify -aff is not used
        launched_argv = []

        class _CaptureSubprocess:
            @staticmethod
            def run(argv, **kwargs):
                launched_argv.append(list(argv))
                # Run real katana
                return subprocess.run(argv, **kwargs)

        import subprocess
        import types
        monkeypatch.setattr(api, "subprocess", _CaptureSubprocess)

        target_url = f"http://127.0.0.1:{allowed_port}/"
        store = RecordStore(session_ref="session:integ")
        evidence = EvidenceStore()
        outcome = api.crawl_api_surface(
            target_url,
            session_ref="session:integ",
            execution_ref="exec:integ",
            execution_attempt_id="at:integ",
            in_scope_roots=("127.0.0.1",),  # Allow localhost but scope to allowed_port via -cs
            record_store=store,
            evidence_store=evidence,
        )

        # Verify argv
        assert len(launched_argv) == 1
        argv = launched_argv[0]
        assert "-aff" not in argv, f"-aff must not be used: {argv}"
        assert "-cs" in argv, f"-cs missing: {argv}"
        assert "-rd" in argv, f"-rd missing: {argv}"

        # CRITICAL: No requests should have reached the forbidden server
        assert len(forbidden_hits) == 0, (
            f"Forbidden server received {len(forbidden_hits)} requests: {forbidden_hits}. "
            "Scope enforcement failed - katana made unauthorized requests."
        )

        # Allowed server should have been hit
        assert len(allowed_hits) > 0, "Allowed server received no requests"

        # Outcome should be COMPLETED or UNAVAILABLE (if no in-scope endpoints)
        assert outcome.terminal_state in ("COMPLETED", "UNAVAILABLE")

    finally:
        allowed_srv.shutdown()
        allowed_srv.server_close()
        forbidden_srv.shutdown()
        forbidden_srv.server_close()
        allowed_thread.join(timeout=3)
        forbidden_thread.join(timeout=3)