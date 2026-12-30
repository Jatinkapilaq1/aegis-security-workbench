# tests/test_fabric_phase_03_b_sca_secret.py
#
# Phase 03 slice P3-02 — CAP-SCA-SECRET (PROV-SCA-GITLEAKS) engine focus.
#
# Covers: capability/operation/provider/adapter identity, the honest
# (not-yet-bundled) distribution posture, the registered contract and INT-bound
# certification subject, version extraction, fail-closed authorized-scope
# enforcement, the JSON-array/NDJSON report adapter, the adapter secret
# boundary (raw Secret/Match never persisted; evidence sanitized; fail-closed
# guard), honest UNAVAILABLE/DENIED paths under a fake provider (so the suite is
# tool-availability agnostic), and a guarded real-provider acceptance run when a
# verified gitleaks binary is present.
from __future__ import annotations

import hashlib
import json
import subprocess
import types
from pathlib import Path

import pytest

from aegis.fabric import gitleaks_scan as gl
from aegis.fabric.records import (
    CLASS_COVERAGE_FACT,
    CLASS_TARGET_OBSERVATION,
    KIND_COULD_NOT_TEST,
    KIND_NEGATIVE,
    KIND_POSITIVE,
    EvidenceStore,
    RecordStore,
)
from config import settings

SECRET_VALUE = "SK" + "0123456789abcdef" * 2
FAKE_EXE = "/fake/tools/gitleaks"
REPORT_ONE_FINDING = [
    {
        "RuleID": "twilio-api-key",
        "Description": "Twilio API Key",
        "StartLine": 2,
        "EndLine": 2,
        "StartColumn": 12,
        "EndColumn": 60,
        "Match": f"twilio = '{SECRET_VALUE}'",
        "Secret": SECRET_VALUE,
        "File": "{file}",
        "Entropy": 4.0,
        "Tags": ["key", "twilio"],
        "Fingerprint": "root/app.py:twilio-api-key:2",
    }
]


def _store():
    return RecordStore(session_ref="session:p3-02"), EvidenceStore()


def _fake_provider(monkeypatch, stdout, returncode=1, record=None):
    """Drive the engine against a canned provider stream (no real binary)."""

    class _FakeSubprocess:
        @staticmethod
        def run(argv, **kwargs):
            if record is not None:
                record.append(list(argv))
            return types.SimpleNamespace(returncode=returncode, stdout=stdout,
                                         stderr=b"")

    monkeypatch.setattr(gl, "subprocess", _FakeSubprocess)
    monkeypatch.setattr(gl, "resolve_gitleaks", lambda exe=None: FAKE_EXE)
    monkeypatch.setattr(gl, "probe_gitleaks_version", lambda exe: "8.30.1")


def _scan(root, store, evidence, *, roots=None, **kw):
    return gl.scan_authorized_source(
        str(root),
        session_ref="session:p3-02",
        execution_ref="exec:p3-02",
        execution_attempt_id="at:p3-02",
        authorized_roots=roots if roots is not None else (str(root),),
        record_store=store,
        evidence_store=evidence,
        **kw,
    )


# ---------------------------------------------------------------------------
# 1. Identity, distribution posture, registered contract, certification subject
# ---------------------------------------------------------------------------

class TestIdentityAndPosture:
    def test_ids(self):
        assert gl.CAPABILITY_ID == "CAP-SCA-SECRET"
        assert gl.OPERATION_ID == "OP-SCA-SECRET-SCAN"
        assert gl.PROVIDER_ID == "PROV-SCA-GITLEAKS"
        assert gl.ADAPTER_ID == "ADP-SCA-GITLEAKS"
        assert gl.DOMAIN == "GEN"

    def test_provider_identity_binds_operation_and_capability(self):
        ident = gl.provider_identity()
        assert ident.provider_id == gl.PROVIDER_ID
        assert ident.supported_operations == frozenset({gl.OPERATION_ID})
        assert gl.CAPABILITY_ID in ident.capability_bindings

    def test_license_posture_is_honestly_not_bundled(self):
        posture = gl.gitleaks_license_posture()
        assert posture.distribution_mode == "USER_INSTALLED"
        assert posture.bundling_allowed is False
        assert posture.bundling_approval_state == "LEGAL_REVIEW_REQUIRED"
        assert posture.license_id == "MIT"

    def test_bundling_claim_is_not_made(self):
        # bundling_gate_passes() is True only because no BUNDLED claim is made;
        # it does not authorize redistribution.
        assert gl.bundling_gate_passes() is True
        assert gl.gitleaks_license_posture().bundling_allowed is False

    def test_registered_contract(self):
        contract = gl.sca_secret_capability_contract()
        assert contract.capability_id == gl.CAPABILITY_ID
        assert contract.domain in ("GEN",)
        assert set(contract.answers_sq) == {"SQ-SCA-003", "SQ-SCA-004"}
        op = contract.operations[0]
        assert op.operation_id == gl.OPERATION_ID
        assert op.action_profile.interaction_mode == "OBSERVE"
        assert op.action_profile.target_mutation == "NONE"
        op.to_dict()  # contract carries a serializable operation envelope

    def test_certification_subject_is_int_bound_and_unbound(self):
        subject = gl.sca_secret_certification_subject()
        assert subject.capability_id == gl.CAPABILITY_ID
        assert subject.provider_id == gl.PROVIDER_ID
        assert subject.adapter_id == gl.ADAPTER_ID
        assert subject.operation_contract_digest
        assert subject.truth_ceiling_digest
        record = gl.sca_secret_int_record("cert:p3-02")
        assert record.status == "UNBOUND"


# ---------------------------------------------------------------------------
# 2. Version extraction (config.settings)
# ---------------------------------------------------------------------------

class TestVersionExtraction:
    @pytest.mark.parametrize("stdout,expected", [
        ("8.30.1\n", "8.30.1"),
        (b"8.30.1\n", "8.30.1"),
        ("v8.30.1\n", "8.30.1"),
        ("\x1b[32m8.30.1\x1b[0m\n", "8.30.1"),
        ("banner line\n8.30.1\n", "8.30.1"),
        ("not a version\n", None),
        ("", None),
    ])
    def test_extract(self, stdout, expected):
        assert settings.extract_gitleaks_version(stdout, "") == expected

    def test_extract_from_stderr(self):
        assert settings.extract_gitleaks_version("", "8.30.1") == "8.30.1"


# ---------------------------------------------------------------------------
# 3. Authorized scope enforcement (fail-closed)
# ---------------------------------------------------------------------------

class TestScopeEnforcement:
    def test_root_and_child_in_scope(self, tmp_path):
        root = tmp_path / "repo"
        child = root / "src"
        child.mkdir(parents=True)
        assert gl.authorize_scope(str(root), (str(root),))[0] is True
        assert gl.authorize_scope(str(child), (str(root),))[0] is True

    def test_sibling_prefix_not_in_scope(self, tmp_path):
        root = tmp_path / "repo"
        sibling = tmp_path / "repo-evil"
        root.mkdir()
        sibling.mkdir()
        assert gl.authorize_scope(str(sibling), (str(root),))[0] is False

    def test_outside_root_not_in_scope(self, tmp_path):
        inside = tmp_path / "a"
        outside = tmp_path / "b"
        inside.mkdir()
        outside.mkdir()
        assert gl.authorize_scope(str(outside), (str(inside),))[0] is False

    def test_assert_returns_matched_root(self, tmp_path):
        root = tmp_path / "repo"
        root.mkdir()
        assert gl.assert_authorized_scope(str(root), (str(root),))

    def test_assert_raises_for_unauthorized_real_dir(self, tmp_path):
        root = tmp_path / "repo"
        other = tmp_path / "elsewhere"
        root.mkdir()
        other.mkdir()
        with pytest.raises(gl.ScopeEnforcementError):
            gl.assert_authorized_scope(str(other), (str(root),))

    def test_missing_source_root_errors(self, tmp_path):
        with pytest.raises(gl.GitleaksScanError):
            gl.normalize_source_root(str(tmp_path / "does-not-exist"))


# ---------------------------------------------------------------------------
# 4. Report protocol adapter (JSON array + NDJSON; fail-closed)
# ---------------------------------------------------------------------------

class TestReportAdapter:
    def test_json_array_shape(self):
        shape, findings = gl.parse_gitleaks_report(
            json.dumps(REPORT_ONE_FINDING))
        assert shape == gl.REPORT_SHAPE_JSON_ARRAY
        assert len(findings) == 1
        assert findings[0]["RuleID"] == "twilio-api-key"

    def test_empty_array_is_clean(self):
        shape, findings = gl.parse_gitleaks_report("[]")
        assert shape == gl.REPORT_SHAPE_JSON_ARRAY
        assert findings == []

    def test_ndjson_shape(self):
        text = "\n".join(json.dumps(f) for f in REPORT_ONE_FINDING)
        shape, findings = gl.parse_gitleaks_report(text)
        assert shape == gl.REPORT_SHAPE_NDJSON
        assert len(findings) == 1

    def test_empty_report_errors(self):
        with pytest.raises(gl.GitleaksReportError):
            gl.parse_gitleaks_report("   ")

    def test_garbage_errors(self):
        with pytest.raises(gl.GitleaksReportError):
            gl.parse_gitleaks_report("not-json-at-all")

    def test_malformed_array_errors(self):
        with pytest.raises(gl.GitleaksReportError):
            gl.parse_gitleaks_report("[{bad json}]")


# ---------------------------------------------------------------------------
# 5. Adapter secret boundary
# ---------------------------------------------------------------------------

class TestSecretBoundary:
    def test_projection_excludes_secret_and_match(self, tmp_path):
        payload = gl._normalized_finding_payload(
            REPORT_ONE_FINDING[0], root=str(tmp_path), shape="json_array",
            provider_version="8.30.1")
        assert "Secret" not in payload and "Match" not in payload
        assert payload["secret_present"] is True
        assert payload["secret_redacted_by_cli"] is False
        assert payload["secret_length"] == len(SECRET_VALUE)
        assert SECRET_VALUE not in json.dumps(payload, default=str)

    def test_cli_redacted_projection_reports_no_length(self, tmp_path):
        redacted = dict(REPORT_ONE_FINDING[0],
                        Secret=gl.REDACTED_PLACEHOLDER,
                        Match=gl.REDACTED_PLACEHOLDER)
        payload = gl._normalized_finding_payload(
            redacted, root=str(tmp_path), shape="json_array",
            provider_version="8.30.1")
        assert payload["secret_redacted_by_cli"] is True
        assert payload["secret_length"] is None

    def test_collect_secret_values_ignores_placeholders(self):
        assert gl.collect_secret_values(REPORT_ONE_FINDING) == (
            SECRET_VALUE, f"twilio = '{SECRET_VALUE}'")
        assert gl.collect_secret_values(
            [dict(REPORT_ONE_FINDING[0], Secret=gl.REDACTED_PLACEHOLDER,
                  Match=gl.REDACTED_PLACEHOLDER)]) == ()

    def test_guard_fails_closed_on_leak(self):
        gl.assert_no_credential_text("safe payload", (SECRET_VALUE,))
        with pytest.raises(gl.GitleaksScanError):
            gl.assert_no_credential_text(f"leak {SECRET_VALUE}", (SECRET_VALUE,))


# ---------------------------------------------------------------------------
# 6. Fake-provider engine paths (tool-availability agnostic)
# ---------------------------------------------------------------------------

class TestFakeProviderPaths:
    def test_positive_findings_never_persist_secret(self, tmp_path, monkeypatch):
        root = tmp_path / "dirty"
        root.mkdir()
        store, evidence = _store()
        argv_log = []
        stdout = json.dumps(
            [dict(REPORT_ONE_FINDING[0],
                  File=str(root / "app.py"))]).encode()
        _fake_provider(monkeypatch, stdout, returncode=1, record=argv_log)

        outcome = _scan(root, store, evidence)

        assert outcome.terminal_state == "COMPLETED"
        assert outcome.clean is False
        assert outcome.finding_count == 1
        assert outcome.report_shape == "json_array"
        assert outcome.completion_extent == "FULL"

        blob = json.dumps([dict(r.semantic_payload) for r in outcome.records],
                          default=str)
        assert SECRET_VALUE not in blob
        assert "Secret" not in blob and "Match" not in blob

        record = outcome.records[0]
        assert record.record_class == CLASS_TARGET_OBSERVATION
        assert record.record_kind == KIND_POSITIVE
        assert record.semantic_payload["secret_present"] is True
        assert record.semantic_payload["file"] == "app.py"

        captured = evidence.get(outcome.evidence_ref)
        # The evidence source is exactly the secret-stripped stream: the raw
        # stdout (which carried the secret) never reaches the evidence boundary.
        expected_redacted = stdout.replace(
            SECRET_VALUE.encode(), gl.REDACTED_PLACEHOLDER.encode())
        assert captured.source_digest == hashlib.sha256(
            expected_redacted).hexdigest()
        assert captured.source_digest != hashlib.sha256(stdout).hexdigest()
        assert "REDACTION" in captured.transformation_provenance

        argv = argv_log[0]
        assert "--redact=100" in argv
        assert argv[1] == "dir"

    def test_clean_scan_records_bounded_negative(self, tmp_path, monkeypatch):
        root = tmp_path / "clean"
        root.mkdir()
        store, evidence = _store()
        _fake_provider(monkeypatch, b"[]", returncode=0)

        outcome = _scan(root, store, evidence)

        assert outcome.terminal_state == "COMPLETED"
        assert outcome.clean is True
        assert outcome.finding_count == 0
        record = outcome.records[0]
        assert record.record_kind == KIND_NEGATIVE
        assert record.record_class == CLASS_TARGET_OBSERVATION
        assert "not a" in (record.negative_meaning or "")

    def test_ndjson_stream_consumed(self, tmp_path, monkeypatch):
        root = tmp_path / "nd"
        root.mkdir()
        store, evidence = _store()
        line = json.dumps(dict(REPORT_ONE_FINDING[0],
                               File=str(root / "app.py"))).encode()
        _fake_provider(monkeypatch, line + b"\n", returncode=1)

        outcome = _scan(root, store, evidence)
        assert outcome.terminal_state == "COMPLETED"
        assert outcome.report_shape == "ndjson"
        assert outcome.finding_count == 1

    def test_malformed_report_is_unavailable(self, tmp_path, monkeypatch):
        root = tmp_path / "bad"
        root.mkdir()
        store, evidence = _store()
        _fake_provider(monkeypatch, b"this is not json", returncode=1)

        outcome = _scan(root, store, evidence)
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.provider_started is True
        assert outcome.records[0].semantic_payload["reason"] == "report-error"

    def test_nonzero_exit_is_unavailable(self, tmp_path, monkeypatch):
        root = tmp_path / "err"
        root.mkdir()
        store, evidence = _store()
        _fake_provider(monkeypatch, b"[]", returncode=2)

        outcome = _scan(root, store, evidence)
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.records[0].semantic_payload["reason"] == "subprocess-error"

    def test_oversize_report_is_unavailable(self, tmp_path, monkeypatch):
        root = tmp_path / "big"
        root.mkdir()
        store, evidence = _store()
        _fake_provider(monkeypatch, b"[]" + b" " * 100, returncode=0)

        outcome = _scan(root, store, evidence, max_report_bytes=10)
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.records[0].semantic_payload["reason"] == "report-size-exceeded"

    def test_provider_absent_is_unavailable_with_coverage_fact(
            self, tmp_path, monkeypatch):
        root = tmp_path / "noprov"
        root.mkdir()
        store, evidence = _store()
        monkeypatch.setattr(gl, "resolve_gitleaks", lambda exe=None: None)
        monkeypatch.setattr(gl, "gitleaks_scan_availability",
                            lambda exe=None: ("UNAVAILABLE", None))

        outcome = _scan(root, store, evidence)
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.provider_started is False
        record = outcome.records[0]
        assert record.record_class == CLASS_COVERAGE_FACT
        assert record.record_kind == KIND_COULD_NOT_TEST
        assert record.semantic_payload["reason"] == "provider-unavailable"

    def test_out_of_scope_is_denied_and_never_launches(self, tmp_path, monkeypatch):
        root = tmp_path / "target"
        other = tmp_path / "authorized"
        root.mkdir()
        other.mkdir()
        store, evidence = _store()
        launched = []
        _fake_provider(monkeypatch, b"[]", returncode=0, record=launched)

        outcome = _scan(root, store, evidence, roots=(str(other),))
        assert outcome.terminal_state == "DENIED"
        assert outcome.provider_started is False
        assert launched == []
        record = outcome.records[0]
        assert record.record_class == CLASS_COVERAGE_FACT
        assert record.semantic_payload["reason"] == "out-of-scope"


# ---------------------------------------------------------------------------
# 7. Real-provider acceptance (guarded; runs when the verified binary is present)
# ---------------------------------------------------------------------------

def _require_gitleaks():
    availability, version = gl.gitleaks_scan_availability()
    if availability != "AVAILABLE":
        pytest.skip("gitleaks binary not available in this environment")
    return version


class TestRealProviderAcceptance:
    def test_positive_and_clean_fixtures(self, tmp_path):
        version = _require_gitleaks()
        base = tmp_path / "repo"
        dirty = base / "dirty"
        clean = base / "clean"
        dirty.mkdir(parents=True)
        clean.mkdir()
        (dirty / "app.py").write_text(
            f"import os\ntwilio = '{SECRET_VALUE}'\n", encoding="utf-8")
        (clean / "app.py").write_text(
            "import os\ncfg = os.environ.get('API_KEY', '')\n", encoding="utf-8")

        store, evidence = _store()
        dirty_out = _scan(dirty, store, evidence, roots=(str(base),))
        assert dirty_out.terminal_state == "COMPLETED"
        assert dirty_out.finding_count >= 1
        assert dirty_out.provider_version == version
        blob = json.dumps([dict(r.semantic_payload) for r in dirty_out.records],
                          default=str)
        assert SECRET_VALUE not in blob
        if dirty_out.evidence_ref:
            captured = evidence.get(dirty_out.evidence_ref)
            assert captured.source_digest != captured.stored_evidence_digest
            assert "REDACTION" in captured.transformation_provenance

        store2, evidence2 = _store()
        clean_out = _scan(clean, store2, evidence2, roots=(str(base),))
        assert clean_out.terminal_state == "COMPLETED"
        assert clean_out.finding_count == 0
        assert clean_out.clean is True
        assert clean_out.records[0].record_kind == KIND_NEGATIVE

    def test_probe_version_is_reported_consistently(self):
        availability, version = gl.gitleaks_scan_availability()
        if availability != "AVAILABLE":
            pytest.skip("gitleaks binary not available in this environment")
        resolved = gl.resolve_gitleaks()
        assert resolved is not None
        assert gl.probe_gitleaks_version(resolved) == version
        assert version and version[0].isdigit()
