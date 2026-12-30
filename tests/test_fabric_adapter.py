"""Tests for aegis.fabric.adapter (02D slice).

Covers: FX-007 (artifact isolation), FX-008 (orphan cleanup), FX-009 (cancel
+ post-cancel detection), FX-010 (hostile output), FX-011 (oversized output +
disk quota), FX-012 (argv injection), FX-013 (credential redaction), FX-041
(adapter version in certification subject), FX-052 (machine adapter
provenance mandatory).
"""

from __future__ import annotations

import os
import tempfile
import threading
import time
from typing import Any

import pytest

from aegis.fabric.adapter import (
    AdapterIdentity,
    AdapterVersionError,
    MachineProvenance,
    MachineProvenanceRefused,
    ArtifactWorkspace,
    ProcessSupervisor,
    CancellationToken,
    detect_post_cancel_activity,
    HostileOutputError,
    OutputLimitExceeded,
    DiskQuotaExceeded,
    BoundedOutput,
    CredentialLeak,
    CommandInjectionError,
    ParsedOutput,
    OutputParserBoundary,
    redact_secrets,
    assert_no_credential_in,
    raise_if_attacker_field,
    build_argv,
    certification_subject,
    require_machine_provenance,
    ADAPTER_NOT_APPLICABLE,
    write_with_quota,
)
from datetime import datetime, timezone


# ---------------------------------------------------------------------------
# FX-041: adapter_version defined + in certification subject
# ---------------------------------------------------------------------------


class TestFX041AdapterVersionBinding:
    """adapter_version is mandatory and part of the certification subject."""

    def test_empty_adapter_version_rejected(self) -> None:
        with pytest.raises(AdapterVersionError):
            AdapterIdentity(adapter_id="ADP-1", adapter_version="")

    def test_adapter_version_present(self) -> None:
        adapter = AdapterIdentity(
            adapter_id="ADP-1",
            adapter_version="2.1.0",
            adapter_schema_version="1.0.0",
            implementation_digest="sha256:abc",
            normalizer_schema_version="1.2.0",
        )
        from aegis.fabric.adapter import adapter_version_present
        assert adapter_version_present(adapter) is True

    def test_certification_subject_includes_adapter_version(self) -> None:
        adapter = AdapterIdentity(
            adapter_id="ADP-1",
            adapter_version="2.1.0",
            adapter_schema_version="1.0.0",
            implementation_digest="sha256:abc123",
            normalizer_schema_version="1.2.0",
        )
        subject = certification_subject(
            adapter,
            capability_contract_schema_version="1.0.0",
            operation_contract_digest="sha256:opdigest",
        )
        assert subject["adapter_version"] == "2.1.0"
        assert subject["implementation_digest"] == "sha256:abc123"
        assert subject["normalizer_schema_version"] == "1.2.0"
        assert subject["operation_contract_digest"] == "sha256:opdigest"

    def test_certification_subject_rejects_missing_version(self) -> None:
        with pytest.raises(AdapterVersionError):
            AdapterIdentity(adapter_id="ADP-1", adapter_version="")


# ---------------------------------------------------------------------------
# FX-052: machine adapter provenance mandatory
# ---------------------------------------------------------------------------


class TestFX052MachineProvenanceMandatory:
    """Machine TARGET_OBSERVATION missing provenance is refused for commit."""

    def test_machine_observation_refused_without_adapter(self) -> None:
        provenance = MachineProvenance(
            provider_id="PROV-1",
            provider_version="1.0",
            adapter_id="ADP-1",
            adapter_version="2.0",
            normalizer_schema_version=None,
            execution_attempt_id="attempt-1",
        )
        with pytest.raises(MachineProvenanceRefused):
            require_machine_provenance(
                "TARGET_OBSERVATION", provenance, human_review_boundary=False,
            )

    def test_machine_observation_refused_not_applicable_on_machine(self) -> None:
        provenance = MachineProvenance(
            provider_id="PROV-1",
            provider_version="1.0",
            adapter_id=ADAPTER_NOT_APPLICABLE,
            adapter_version="2.0",
            normalizer_schema_version="1.0",
            execution_attempt_id="attempt-1",
        )
        with pytest.raises(MachineProvenanceRefused):
            require_machine_provenance(
                "TARGET_OBSERVATION", provenance, human_review_boundary=False,
            )

    def test_machine_observation_passes_with_full_provenance(self) -> None:
        provenance = MachineProvenance(
            provider_id="PROV-1",
            provider_version="1.0",
            adapter_id="ADP-1",
            adapter_version="2.0",
            normalizer_schema_version="1.0",
            execution_attempt_id="attempt-1",
        )
        require_machine_provenance(
            "TARGET_OBSERVATION", provenance, human_review_boundary=False,
        )

    def test_human_review_boundary_not_applicable_allowed(self) -> None:
        provenance = MachineProvenance(
            provider_id="PROV-HR",
            provider_version="1.0",
            adapter_id=ADAPTER_NOT_APPLICABLE,
            adapter_version="1.0",
            normalizer_schema_version=None,
            execution_attempt_id="attempt-1",
        )
        require_machine_provenance(
            "TARGET_OBSERVATION", provenance, human_review_boundary=True,
        )

    def test_coverage_fact_skips_machine_provenance_check(self) -> None:
        require_machine_provenance(
            "COVERAGE_FACT", None, human_review_boundary=False,
        )

    def test_policy_fact_skips_machine_provenance_check(self) -> None:
        require_machine_provenance(
            "POLICY_FACT", None, human_review_boundary=False,
        )


# ---------------------------------------------------------------------------
# FX-012: attacker-controlled op field cannot inject shell commands
# ---------------------------------------------------------------------------


class TestFX012SafeInvocation:
    """argv-array only, no shell passthrough; metachars rejected (FX-012)."""

    def test_legit_field_passes(self) -> None:
        raise_if_attacker_field("OP-FINGERPRINT-HTTP-PROBE", "operation")

    def test_semicolon_injected_rejected(self) -> None:
        with pytest.raises(CommandInjectionError):
            raise_if_attacker_field("x; rm -rf /", "operation")

    def test_pipe_injected_rejected(self) -> None:
        with pytest.raises(CommandInjectionError):
            raise_if_attacker_field("x|cat /etc/passwd", "operation")

    def test_dollar_backtick_rejected(self) -> None:
        with pytest.raises(CommandInjectionError):
            raise_if_attacker_field("${HOSTNAME}`id`", "operation")

    def test_newline_injected_rejected(self) -> None:
        with pytest.raises(CommandInjectionError):
            raise_if_attacker_field("OP\nX", "operation")

    def test_build_argv_no_shell(self) -> None:
        argv = build_argv("/usr/bin/nmap", "-sV", "--target", "10.0.0.1")
        assert argv == ("/usr/bin/nmap", "-sV", "--target", "10.0.0.1")


# ---------------------------------------------------------------------------
# FX-010: adversarial/malformed provider output stays at parser boundary
# ---------------------------------------------------------------------------


class TestFX010HostileOutput:
    """Malformed provider output never leaks past the parser boundary."""

    def test_parser_exception_returns_error(self) -> None:
        def bad_parser(raw: bytes) -> dict[str, Any]:
            raise ValueError("malformed")

        boundary = OutputParserBoundary()
        parsed = boundary.parse(b"bad data", bad_parser)
        assert parsed.ok is False
        assert parsed.parse_error == "ValueError"

    def test_unparsed_output_cannot_normalize(self) -> None:
        boundary = OutputParserBoundary()
        parsed = ParsedOutput(ok=False, parse_error="truncated")
        with pytest.raises(HostileOutputError):
            boundary.normalize(parsed, lambda d: d)

    def test_valid_output_normalizes(self) -> None:
        def good_parser(raw: bytes) -> dict[str, Any]:
            return {"status": "ok"}

        boundary = OutputParserBoundary()
        parsed = boundary.parse(b"ok payload", good_parser)
        assert parsed.ok is True
        normalized = boundary.normalize(parsed, lambda d: {"result": d["status"]})
        assert normalized == {"result": "ok"}


# ---------------------------------------------------------------------------
# FX-011: oversized output terminated at pipe; disk quota enforced
# ---------------------------------------------------------------------------


class TestFX011BoundedOutput:
    """Pipe cap + disk quota enforced (FX-011)."""

    def test_within_limit_no_raise(self) -> None:
        bo = BoundedOutput(max_bytes=1024)
        chunks = [b"line1\n", b"line2\n"]
        assert bo.read(chunks) == chunks

    def test_over_limit_raises(self) -> None:
        bo = BoundedOutput(max_bytes=10)
        with pytest.raises(OutputLimitExceeded):
            bo.read([b"12345678901"])

    def test_disk_quota_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            with pytest.raises(DiskQuotaExceeded):
                write_with_quota(d, "big.bin", b"x" * 100, quota_bytes=50)

    def test_within_disk_quota_writes(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = write_with_quota(d, "small.bin", b"x" * 10, quota_bytes=50)
            assert os.path.exists(path)


# ---------------------------------------------------------------------------
# FX-007: two simultaneous runs isolate artifacts (no collision)
# ---------------------------------------------------------------------------


class TestFX007ArtifactIsolation:
    """Artifact workspace: simultaneous runs produce distinct dirs."""

    def test_isolated_dirs_differ(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            ws = ArtifactWorkspace(d)
            dir_a = ws.allocate("run-a-001")
            dir_b = ws.allocate("run-b-002")
            assert dir_a != dir_b
            assert os.path.isdir(dir_a)
            assert os.path.isdir(dir_b)

    def test_duplicate_run_ref_raises(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            ws = ArtifactWorkspace(d)
            ws.allocate("run-x")
            with pytest.raises(RuntimeError):
                ws.allocate("run-x")

    def test_allocate_two_returns_distinct(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            ws = ArtifactWorkspace(d)
            a, b = ws.allocate_two("r1", "r2")
            assert a != b


# ---------------------------------------------------------------------------
# FX-008: after provider exit, no orphan process remains (tree cleanup)
# ---------------------------------------------------------------------------


class TestFX008ProcessSupervision:
    """Process tree cleanup: no orphan processes remain."""

    def test_register_and_cleanup(self) -> None:
        sup = ProcessSupervisor()
        sup.register_child(101)
        sup.register_child(102)
        sup.register_child(103)
        terminated: list[int] = []
        sup.cleanup(terminate=lambda pid: terminated.append(pid))
        assert sorted(terminated) == [101, 102, 103]
        assert sup.registered_pids() == ()

    def test_root_pid_skipped(self) -> None:
        sup = ProcessSupervisor()
        sup.register_child(10)
        sup.register_child(11)
        terminated: list[int] = []
        sup.cleanup(terminate=lambda pid: terminated.append(pid), root_pid=10)
        assert terminated == [11]

    def test_assert_no_orphans_after_cleanup(self) -> None:
        sup = ProcessSupervisor()
        sup.register_child(500)
        sup.cleanup(terminate=lambda pid: None)
        sup.assert_no_orphans()

    def test_assert_no_orphans_fails_with_remaining(self) -> None:
        sup = ProcessSupervisor()
        sup.register_child(501)
        with pytest.raises(RuntimeError, match="orphan"):
            sup.assert_no_orphans()


# ---------------------------------------------------------------------------
# FX-009: cancel → provider stops; post-cancel remote activity detected
# ---------------------------------------------------------------------------


class TestFX009CancelAndPostCancelDetection:
    """Cancel stops the provider; remote continuation after cancel is detected."""

    def test_token_cancel_sets_flag(self) -> None:
        tok = CancellationToken()
        assert tok.cancelled is False
        tok.cancel()
        assert tok.cancelled is True
        assert tok.cancelled_at is not None

    def test_throw_if_cancelled(self) -> None:
        tok = CancellationToken()
        tok.cancel()
        with pytest.raises(RuntimeError):
            tok.throw_if_cancelled()

    def test_post_cancel_activity_detected(self) -> None:
        base = datetime(2025, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        cancel_time = base
        after_cancel = base.replace(second=1)
        assert detect_post_cancel_activity([after_cancel], cancel_time) is True

    def test_no_post_cancel_activity(self) -> None:
        base = datetime(2025, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        cancel_time = base.replace(second=5)
        before_cancel = base
        assert detect_post_cancel_activity([before_cancel], cancel_time) is False

    def test_cancel_time_none_always_safe(self) -> None:
        assert detect_post_cancel_activity([datetime.now(timezone.utc)], None) is False


# ---------------------------------------------------------------------------
# FX-013: credentials never appear in artifact/observation/event
# ---------------------------------------------------------------------------


class TestFX013CredentialRedaction:
    """Raw credential values are never exposed (FX-013)."""

    def test_redact_secrets(self) -> None:
        secrets = {"ak-123": "AWS_KEY", "sk-456": "AWS_SECRET"}
        text = "Using ak-123 and sk-456"
        result = redact_secrets(text, secrets)
        assert "ak-123" not in result
        assert "sk-456" not in result
        assert "[REDACTED:AWS_KEY]" in result
        assert "[REDACTED:AWS_SECRET]" in result

    def test_credential_leak_detected(self) -> None:
        secrets = {"ak-123": "AWS_KEY"}
        payload = {"artifact_url": "https://bucket/s3?ak-123=123"}
        with pytest.raises(CredentialLeak):
            assert_no_credential_in(payload, secrets)

    def test_clean_payload_passes(self) -> None:
        secrets = {"ak-123": "AWS_KEY"}
        payload = {"artifact_url": "https://bucket/s3"}
        assert_no_credential_in(payload, secrets)