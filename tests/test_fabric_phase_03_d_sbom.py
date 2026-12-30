# tests/test_fabric_phase_03_d_sbom.py
#
# Phase 03 slice P3-03 — CAP-SUP-SBOM (PROV-SCA-OSVSCANNER) engine focus.
#
# Covers: capability/operation/provider/adapter identity, the honest
# (not-yet-bundled, Apache-2.0) distribution posture, the registered contract
# (OBSERVE / EGRESS / A1), the INT-bound certification subject, version
# extraction, fail-closed authorized-scope enforcement, the JSON report adapter,
# normalization into TARGET_OBSERVATION records (+ bounded negative inventory),
# honest UNAVAILABLE/DENIED paths under a fake provider (so the suite is
# tool-availability agnostic), the app-path conduit, and a guarded real-provider
# acceptance run when a verified osv-scanner binary is present.
from __future__ import annotations

import json
import types
from pathlib import Path

import pytest

from aegis.fabric import capability_app
from aegis.fabric import osv_scanner as osv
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

FAKE_EXE = "/fake/tools/osv-scanner"
VULN_ID = "GHSA-0000-1111-2222"


def _store():
    return RecordStore(session_ref="session:p3-03"), EvidenceStore()


def _report(root, packages):
    return {
        "results": [
            {
                "source": {"path": str(Path(root) / "requirements.txt"),
                           "type": "lockfile"},
                "packages": packages,
            }
        ],
        "experimental_config": {"licenses": {"summary": True}},
    }


def _vuln_package(name="requests", version="2.20.0", ecosystem="PyPI",
                  vuln_id=VULN_ID, fixed=True):
    affected = [{
        "package": {"name": name, "ecosystem": ecosystem},
        "ranges": [{
            "type": "ECOSYSTEM",
            "events": [{"introduced": "0"}] + ([{"fixed": "2.31.0"}] if fixed else []),
        }],
    }]
    return {
        "package": {"name": name, "version": version, "ecosystem": ecosystem,
                    "purl": f"pkg:{ecosystem.lower()}/{name}@{version}"},
        "groups": [{"ids": [vuln_id], "aliases": ["CVE-2023-0001"]}],
        "vulnerabilities": [{
            "id": vuln_id,
            "aliases": ["CVE-2023-0001"],
            "summary": "A" * 900,
            "severity": [{"type": "CVSS_V3", "score": "7.5"}],
            "affected": affected,
            "database_specific": {"severity": "HIGH"},
        }],
    }


def _clean_package(name="aegis-probe", version="1.0.0", ecosystem="PyPI"):
    return {
        "package": {"name": name, "version": version, "ecosystem": ecosystem,
                    "purl": f"pkg:{ecosystem.lower()}/{name}@{version}"},
        "groups": [],
        "vulnerabilities": [],
    }


def _fake_provider(monkeypatch, report, returncode=1, launched=None,
                   write=True):
    """Drive the engine against a canned provider report (no real binary)."""

    class _FakeSubprocess:
        @staticmethod
        def run(argv, **kwargs):
            if launched is not None:
                launched.append(list(argv))
            if write:
                path = argv[argv.index("--output-file") + 1]
                payload = (report if isinstance(report, bytes)
                           else json.dumps(report).encode("utf-8"))
                Path(path).write_bytes(payload)
            return types.SimpleNamespace(returncode=returncode, stdout=b"",
                                         stderr=b"")

    monkeypatch.setattr(osv, "subprocess", _FakeSubprocess)
    monkeypatch.setattr(osv, "resolve_osv_scanner", lambda exe=None: FAKE_EXE)
    monkeypatch.setattr(osv, "probe_osv_scanner_version", lambda exe: "2.6.0")


def _scan(root, store, evidence, *, roots=None, **kw):
    return osv.scan_authorized_source(
        str(root),
        session_ref="session:p3-03",
        execution_ref="exec:p3-03",
        execution_attempt_id="at:p3-03",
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
        assert osv.CAPABILITY_ID == "CAP-SUP-SBOM"
        assert osv.OPERATION_ID == "OP-SUP-SBOM-SCAN"
        assert osv.PROVIDER_ID == "PROV-SCA-OSVSCANNER"
        assert osv.ADAPTER_ID == "ADP-SUP-OSVSCANNER"
        assert osv.DOMAIN == "GEN"

    def test_provider_identity_binds_operation_and_capability(self):
        ident = osv.provider_identity()
        assert ident.provider_id == osv.PROVIDER_ID
        assert ident.supported_operations == frozenset({osv.OPERATION_ID})
        assert osv.CAPABILITY_ID in ident.capability_bindings

    def test_license_posture_is_honestly_not_bundled(self):
        posture = osv.osv_scanner_license_posture()
        assert posture.distribution_mode == "USER_INSTALLED"
        assert posture.bundling_allowed is False
        assert posture.bundling_approval_state == "LEGAL_REVIEW_REQUIRED"
        assert posture.license_id == "Apache-2.0"

    def test_bundling_claim_is_not_made(self):
        # bundling_gate_passes() is True only because no BUNDLED claim is made;
        # it does not authorize redistribution.
        assert osv.bundling_gate_passes() is True
        assert osv.osv_scanner_license_posture().bundling_allowed is False

    def test_registered_contract(self):
        contract = osv.sbom_capability_contract()
        assert contract.capability_id == osv.CAPABILITY_ID
        assert contract.domain == "GEN"
        assert set(contract.answers_sq) == {
            "SQ-SUP-001", "SQ-SUP-002", "SQ-SUP-007", "SQ-SUP-010", "SQ-SUP-011",
        }
        op = contract.operations[0]
        assert op.operation_id == osv.OPERATION_ID
        assert op.action_profile.interaction_mode == "OBSERVE"
        assert op.action_profile.target_mutation == "NONE"
        assert op.action_profile.authorization_requirement == "A1"
        assert op.action_profile.execution_privilege == "PROCESS"
        assert op.egress_policy == "EGRESS"
        assert op.verification_op_class == "REOBSERVE"
        op.to_dict()  # serializable operation envelope

    def test_certification_subject_is_stable_and_int_unbound(self):
        subject = osv.sbom_certification_subject()
        again = osv.sbom_certification_subject()
        assert subject.operation_contract_digest == again.operation_contract_digest
        assert subject.action_profile_digest == again.action_profile_digest
        assert subject.truth_ceiling_digest == again.truth_ceiling_digest
        assert subject.provider_id == osv.PROVIDER_ID
        assert subject.adapter_id == osv.ADAPTER_ID
        record = osv.sbom_int_record("cert:p3-03")
        assert record.status == "UNBOUND"


# ---------------------------------------------------------------------------
# 2. Version extraction + availability probing
# ---------------------------------------------------------------------------

class TestVersionExtraction:
    def test_banner_on_stdout(self):
        assert settings.extract_osv_scanner_version(
            "osv-scanner version: 2.6.0\nosv-scalibr version: 0.5.2\n", ""
        ) == "2.6.0"

    def test_banner_on_stderr_and_bytes_and_ansi(self):
        assert settings.extract_osv_scanner_version(
            b"", b"\x1b[32mosv-scanner version: 2.6.0\x1b[0m"
        ) == "2.6.0"

    def test_garbage_is_none(self):
        assert settings.extract_osv_scanner_version("no version here", "") is None
        assert settings.extract_osv_scanner_version("", "") is None

    def test_probe_reads_version_from_subprocess(self, monkeypatch):
        class _Fake:
            @staticmethod
            def run(argv, **kwargs):
                assert argv[1] == "--version"
                return types.SimpleNamespace(
                    returncode=0, stdout=b"osv-scanner version: 2.6.0\n",
                    stderr=b"")

        monkeypatch.setattr(osv, "subprocess", _Fake)
        assert osv.probe_osv_scanner_version("/fake/osv-scanner") == "2.6.0"


# ---------------------------------------------------------------------------
# 3. Fail-closed authorized scope
# ---------------------------------------------------------------------------

class TestScopeEnforcement:
    def test_equal_root_is_in_scope(self, tmp_path):
        in_scope, matched = osv.authorize_scope(str(tmp_path), (str(tmp_path),))
        assert in_scope is True
        assert matched == str(tmp_path.resolve())

    def test_child_of_authorized_root_is_in_scope(self, tmp_path):
        child = tmp_path / "pkg" / "sub"
        child.mkdir(parents=True)
        in_scope, _ = osv.authorize_scope(str(child), (str(tmp_path),))
        assert in_scope is True

    def test_sibling_prefix_is_not_in_scope(self, tmp_path):
        (tmp_path / "abc").mkdir()
        (tmp_path / "abcd").mkdir()
        in_scope, _ = osv.authorize_scope(
            str(tmp_path / "abcd"), (str(tmp_path / "abc"),)
        )
        assert in_scope is False

    def test_unrelated_root_is_not_in_scope(self, tmp_path):
        (tmp_path / "a").mkdir()
        (tmp_path / "b").mkdir()
        in_scope, _ = osv.authorize_scope(
            str(tmp_path / "b"), (str(tmp_path / "a"),)
        )
        assert in_scope is False

    def test_assert_raises_when_out_of_scope(self, tmp_path):
        (tmp_path / "a").mkdir()
        (tmp_path / "b").mkdir()
        with pytest.raises(osv.ScopeEnforcementError):
            osv.assert_authorized_scope(str(tmp_path / "b"), (str(tmp_path / "a"),))

    def test_empty_root_rejected(self):
        with pytest.raises(osv.OsvScanError):
            osv.normalize_source_root("")


# ---------------------------------------------------------------------------
# 4. JSON report adapter (fail-closed)
# ---------------------------------------------------------------------------

class TestReportAdapter:
    def test_valid_envelope(self):
        parsed = osv.parse_osv_report(
            json.dumps(_report("/repo", [_clean_package()]))
        )
        assert isinstance(parsed["results"], list)

    def test_empty_results_allowed(self):
        assert osv.parse_osv_report('{"results": []}')["results"] == []
        assert list(osv.iter_package_entries(osv.parse_osv_report('{}'))) == []

    def test_malformed_json_rejected(self):
        with pytest.raises(osv.OsvReportError):
            osv.parse_osv_report("{not json")

    def test_empty_text_rejected(self):
        with pytest.raises(osv.OsvReportError):
            osv.parse_osv_report("   ")

    def test_non_object_rejected(self):
        with pytest.raises(osv.OsvReportError):
            osv.parse_osv_report("[1, 2, 3]")

    def test_results_not_list_rejected(self):
        with pytest.raises(osv.OsvReportError):
            osv.parse_osv_report('{"results": {"a": 1}}')

    def test_iter_package_entries(self, tmp_path):
        report = _report(tmp_path, [_clean_package(), _vuln_package()])
        entries = list(osv.iter_package_entries(report))
        assert len(entries) == 2
        manifest, entry = entries[1]
        assert manifest.endswith("requirements.txt")
        assert entry["package"]["name"] == "requests"

    def test_fixed_versions_extracted_and_scoped(self):
        report = _report("/repo", [_vuln_package()])
        _, entry = next(iter(osv.iter_package_entries(report)))
        vuln = entry["vulnerabilities"][0]
        fixed = osv._fixed_versions(vuln, osv._package_coordinates(entry))
        assert fixed == ("2.31.0",)

    def test_fixed_versions_empty_when_open_ended(self):
        report = _report("/repo", [_vuln_package(fixed=False)])
        _, entry = next(iter(osv.iter_package_entries(report)))
        vuln = entry["vulnerabilities"][0]
        assert osv._fixed_versions(vuln, osv._package_coordinates(entry)) == ()


# ---------------------------------------------------------------------------
# 5. Normalization against a fake provider
# ---------------------------------------------------------------------------

class TestNormalizationFakeProvider:
    def test_vulnerable_report_is_positive_record(self, tmp_path, monkeypatch):
        store, evidence = _store()
        _fake_provider(monkeypatch, _report(tmp_path, [_vuln_package()]),
                       returncode=1)

        outcome = _scan(tmp_path, store, evidence)
        assert outcome.terminal_state == "COMPLETED"
        assert outcome.completion_extent == "FULL"
        assert outcome.provider_started is True
        assert outcome.package_count == 1
        assert outcome.vulnerability_count == 1
        assert outcome.clean is False
        assert outcome.provider_version == "2.6.0"
        assert outcome.report_shape == "json"

        record = outcome.records[0]
        assert record.record_class == CLASS_TARGET_OBSERVATION
        assert record.record_kind == KIND_POSITIVE
        assert record.polarity == "POSITIVE"
        assert record.provider_id == osv.PROVIDER_ID
        payload = record.semantic_payload
        assert payload["vulnerability_id"] == VULN_ID
        assert payload["package_name"] == "requests"
        assert payload["package_version"] == "2.20.0"
        assert payload["fixed_versions"] == ("2.31.0",)
        assert payload["detection_method"] == "OSV_CATALOG_MATCH"
        assert payload["severity"][0]["type"] == "CVSS_V3"
        assert len(payload["summary"]) == osv.MAX_SUMMARY_CHARS
        assert store.get(record.observation_id) is not None
        assert outcome.evidence_ref is not None

    def test_clean_report_is_bounded_negative_inventory(self, tmp_path,
                                                         monkeypatch):
        store, evidence = _store()
        _fake_provider(monkeypatch, _report(tmp_path, [_clean_package()]),
                       returncode=0)

        outcome = _scan(tmp_path, store, evidence)
        assert outcome.terminal_state == "COMPLETED"
        assert outcome.vulnerability_count == 0
        assert outcome.clean is True
        record = outcome.records[0]
        assert record.record_kind == KIND_NEGATIVE
        assert record.polarity == "NEGATIVE"
        assert record.negative_meaning
        payload = record.semantic_payload
        assert payload["package_count"] == 1
        assert payload["vulnerability_count"] == 0
        assert payload["packages"][0]["name"] == "aegis-probe"

    def test_inventory_is_bounded(self, tmp_path, monkeypatch):
        store, evidence = _store()
        packages = [_clean_package(name=f"pkg{i}") for i in range(20)]
        _fake_provider(monkeypatch, _report(tmp_path, packages), returncode=0)

        outcome = _scan(tmp_path, store, evidence, max_inventory_entries=5)
        payload = outcome.records[0].semantic_payload
        assert payload["package_count"] == 20
        assert payload["inventory_truncated"] is True
        assert len(payload["packages"]) == 5

    def test_vulnerability_without_fixed_version(self, tmp_path, monkeypatch):
        store, evidence = _store()
        _fake_provider(monkeypatch, _report(tmp_path, [_vuln_package(fixed=False)]),
                       returncode=1)

        outcome = _scan(tmp_path, store, evidence)
        assert outcome.records[0].semantic_payload["fixed_versions"] == ()

    def test_no_manifest_exit_128_is_coverage_fact(self, tmp_path, monkeypatch):
        store, evidence = _store()
        _fake_provider(monkeypatch, b"", returncode=128, write=False)

        outcome = _scan(tmp_path, store, evidence)
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.provider_started is True
        record = outcome.records[0]
        assert record.record_class == CLASS_COVERAGE_FACT
        assert record.record_kind == KIND_COULD_NOT_TEST
        assert record.semantic_payload["reason"] == "no-manifest-observed"

    def test_unexpected_exit_code_is_subprocess_error(self, tmp_path, monkeypatch):
        store, evidence = _store()
        _fake_provider(monkeypatch, b"", returncode=137, write=False)

        outcome = _scan(tmp_path, store, evidence)
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.records[0].semantic_payload["reason"] == "subprocess-error"

    def test_malformed_report_is_report_error(self, tmp_path, monkeypatch):
        store, evidence = _store()
        _fake_provider(monkeypatch, b"{not json", returncode=1)

        outcome = _scan(tmp_path, store, evidence)
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.records[0].semantic_payload["reason"] == "report-error"

    def test_oversized_report_is_bounded(self, tmp_path, monkeypatch):
        store, evidence = _store()
        _fake_provider(monkeypatch, _report(tmp_path, [_clean_package()]),
                       returncode=0)

        outcome = _scan(tmp_path, store, evidence, max_report_bytes=10)
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.records[0].semantic_payload["reason"] == "report-size-exceeded"

    def test_provider_absent_is_unavailable_with_coverage_fact(
            self, tmp_path, monkeypatch):
        store, evidence = _store()
        monkeypatch.setattr(osv, "osv_scanner_availability",
                            lambda exe=None: ("UNAVAILABLE", None))

        outcome = _scan(tmp_path, store, evidence)
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.provider_started is False
        record = outcome.records[0]
        assert record.record_class == CLASS_COVERAGE_FACT
        assert record.semantic_payload["reason"] == "provider-unavailable"

    def test_out_of_scope_is_denied_and_never_launches(self, tmp_path,
                                                       monkeypatch):
        (tmp_path / "target").mkdir()
        authorized = tmp_path / "authorized"
        authorized.mkdir()
        store, evidence = _store()
        launched = []
        _fake_provider(monkeypatch, _report(tmp_path, [_vuln_package()]),
                       returncode=1, launched=launched)

        outcome = _scan(tmp_path / "target", store, evidence,
                        roots=(str(authorized),))
        assert outcome.terminal_state == "DENIED"
        assert outcome.provider_started is False
        assert launched == []
        assert outcome.records[0].semantic_payload["reason"] == "out-of-scope"

    def test_scan_argv_is_bounded_and_disables_transitive_resolution(
            self, tmp_path, monkeypatch):
        store, evidence = _store()
        launched = []
        _fake_provider(monkeypatch, _report(tmp_path, [_clean_package()]),
                       returncode=0, launched=launched)

        _scan(tmp_path, store, evidence)
        argv = launched[0]
        assert argv[1:3] == ["scan", "source"]
        assert "--no-resolve" in argv
        assert "--recursive" in argv
        assert "--output-file" in argv
        assert argv[-1] == str(tmp_path.resolve())


# ---------------------------------------------------------------------------
# 6. App-path conduit (session data bag + event envelope)
# ---------------------------------------------------------------------------

class TestAppConduit:
    def _capture(self, monkeypatch):
        emitted = []
        monkeypatch.setattr(
            capability_app.ui, "emit_data",
            lambda kind, payload: emitted.append((kind, payload)),
        )
        return emitted

    def test_sbom_run_emits_engine_and_capability_entry(self, tmp_path,
                                                        monkeypatch):
        _fake_provider(monkeypatch, _report(tmp_path, [_vuln_package()]),
                       returncode=1)
        emitted = self._capture(monkeypatch)
        (tmp_path / "requirements.txt").write_text("requests==2.20.0\n",
                                                   encoding="utf-8")

        result = capability_app.run_capability(
            osv.OPERATION_ID, str(tmp_path), authorized_roots=(str(tmp_path),),
        )
        assert result.operation_id == osv.OPERATION_ID
        assert result.capability_id == osv.CAPABILITY_ID
        assert result.engine_key == "sup_sbom"
        assert result.terminal_state == "COMPLETED"
        assert result.engine_status == "completed"
        assert result.finding_count == 1
        assert result.report_shape == "json"
        assert result.finished_event_payload["capability_id"] == osv.CAPABILITY_ID

        engines = [p for k, p in emitted if k == "engines"]
        runs = [p for k, p in emitted if k == "capability_runs"]
        assert engines and engines[-1]["sup_sbom"] == "completed"
        assert runs and result.execution_ref in runs[-1]
        entry = runs[-1][result.execution_ref]
        assert entry["provider_id"] == osv.PROVIDER_ID
        assert entry["clean"] is False

    def test_sbom_run_denied_without_authorized_roots(self, tmp_path,
                                                      monkeypatch):
        emitted = self._capture(monkeypatch)
        result = capability_app.run_capability(osv.OPERATION_ID, str(tmp_path))
        assert result.terminal_state == "DENIED"
        assert result.engine_status == "denied"
        assert result.provider_started is False
        engines = [p for k, p in emitted if k == "engines"]
        assert engines and engines[-1]["sup_sbom"] == "denied"

    def test_unknown_operation_fails_closed(self):
        with pytest.raises(ValueError):
            capability_app.run_capability("OP-NOT-REGISTERED", ".")


# ---------------------------------------------------------------------------
# 7. Real-provider acceptance (guarded; runs when the verified binary is present)
# ---------------------------------------------------------------------------

def _require_osv_scanner():
    availability, version = osv.osv_scanner_availability()
    if availability != "AVAILABLE":
        pytest.skip("osv-scanner binary not available in this environment")
    return version


class TestRealProviderAcceptance:
    def test_vulnerable_and_clean_fixtures(self, tmp_path):
        version = _require_osv_scanner()
        vuln = tmp_path / "vuln"
        clean = tmp_path / "clean"
        vuln.mkdir()
        clean.mkdir()
        (vuln / "requirements.txt").write_text("requests==2.20.0\n",
                                               encoding="utf-8")
        (clean / "requirements.txt").write_text(
            "aegis-nonexistent-probe-xyz==1.0.0\n", encoding="utf-8")

        store, evidence = _store()
        vuln_out = _scan(vuln, store, evidence, roots=(str(tmp_path),))
        assert vuln_out.terminal_state == "COMPLETED"
        assert vuln_out.vulnerability_count >= 1
        assert vuln_out.provider_version == version
        positives = [r for r in vuln_out.records if r.record_kind == KIND_POSITIVE]
        assert positives
        assert all(r.semantic_payload["detection_method"] == "OSV_CATALOG_MATCH"
                   for r in positives)
        if vuln_out.evidence_ref:
            captured = evidence.get(vuln_out.evidence_ref)
            assert "REDACTION" in captured.transformation_provenance

        store2, evidence2 = _store()
        clean_out = _scan(clean, store2, evidence2, roots=(str(tmp_path),))
        assert clean_out.terminal_state == "COMPLETED"
        assert clean_out.vulnerability_count == 0
        assert clean_out.clean is True
        assert clean_out.records[0].record_kind == KIND_NEGATIVE

    def test_probe_version_is_reported_consistently(self):
        availability, version = osv.osv_scanner_availability()
        if availability != "AVAILABLE":
            pytest.skip("osv-scanner binary not available in this environment")
        resolved = osv.resolve_osv_scanner()
        assert resolved is not None
        assert osv.probe_osv_scanner_version(resolved) == version
        assert version and version[0].isdigit()
