"""Phase 02 integrated Capability Fabric migration acceptance.

Drives the real ``FabricPipeline`` through the real request path (authz,
scope, ownership, ceiling, provider launch, adapter normalization, evidence,
records, exactly-one finished event) against a deterministic stand-in httpx
provider (``aegis.fabric.standin_provider``) and a threaded local HTTP target.

These tests are the INTEGRATED acceptance evidence for the doc14 FX ladder.
All targets are loopback servers on ephemeral ports; the stand-in never
touches the network beyond the loopback target.
"""
from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from config import settings as _settings
from aegis.fabric import orchestration as orch
from aegis.fabric.adapter import (
    InvocationParityViolation,
    httpx_probe_argv,
    make_httpx_probe_compat_adapter,
)
from aegis.fabric.events import EventRegistry
from aegis.fabric.records import (
    CLASS_COVERAGE_FACT,
    CLASS_POLICY_FACT,
    CLASS_TARGET_OBSERVATION,
    KIND_DENIED,
    KIND_COULD_NOT_TEST,
    KIND_POSITIVE,
    RECORD_COMMITMENT_DURABLE,
    RECORD_COMMITMENT_EPHEMERAL,
    EvidenceStore,
    RecordStore,
    TruthQuarantineViolation,
    assert_truth_eligible,
    truth_quarantine_allows,
)
from aegis.fabric.registry import CapabilityRegistry
from aegis.fabric.resolve import (
    CEILING_OFF,
    CEILING_ON,
    CEILING_SHADOW_IMPORT,
    CEILING_SHADOW_PLAN,
    OWNERSHIP_FABRIC,
    OWNERSHIP_SHADOW,
)
from aegis.fabric.shadow import RawArtifactRef
from aegis.fabric.standin_provider import (
    STANDIN_VERSION,
    make_standin_provider_exe,
)
from aegis.fabric.truth import OwnershipCutover

CAP = orch.CAPABILITY_ID
OP = orch.OPERATION_ID


class _TargetHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<html><head><title>acceptance target</title></head><body>ok</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "acceptance-target")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@dataclass
class _Harness:
    env: orch.FabricEnvironment
    url: str
    port: int


@pytest.fixture()
def target():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        port = srv.server_address[1]
        yield f"http://127.0.0.1:{port}/", port
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.fixture()
def fabric_env(target, tmp_path):
    url, port = target
    was = _settings.ALLOWED_TARGETS
    _settings.ALLOWED_TARGETS = [f"127.0.0.1:{port}"]
    try:
        env = _make_env(str(tmp_path), url)
        yield _Harness(env=env, url=url, port=port)
    finally:
        _settings.ALLOWED_TARGETS = was


def _make_env(workspace: str, url: str) -> orch.FabricEnvironment:
    exe = make_standin_provider_exe(workspace)
    adapter = make_httpx_probe_compat_adapter(
        known_provider_versions=frozenset({STANDIN_VERSION}),
        unsupported_provider_versions=frozenset(),
    )
    env = orch.FabricEnvironment(
        registry=CapabilityRegistry(),
        adapter=adapter,
        ownership=OwnershipCutover(),
        event_registry=EventRegistry(),
        evidence_store=EvidenceStore(),
        httpx_executable=exe,
        provider_version=STANDIN_VERSION,
        known_provider_versions=frozenset({STANDIN_VERSION}),
        unsupported_provider_versions=frozenset(),
        workspace_base=workspace,
        session_ref=f"session:orchestration:{uuid4hex()}",
        boot_id="boot:test:0",
        principal="pytest",
        ceiling=CEILING_ON,
        timeout_s=15.0,
    )
    env.ownership.set_ownership(CAP, OP, OWNERSHIP_FABRIC)
    return env


def uuid4hex() -> str:
    import uuid
    return uuid.uuid4().hex[:16]


def _njson(url, status=200):
    return {
        "input": url,
        "url": url,
        "status_code": status,
        "title": "acceptance target",
        "webserver": "acceptance-target",
        "tech": ["acceptance-target", "html"],
        "content_length": 61,
        "location": None,
        "host": "127.0.0.1",
        "cdn": None,
    }


def _standin_records(url, n=1, mode="AUTHORITATIVE_FABRIC", commitment="DURABLE"):
    return orch.build_observation_records(
        normalized_payloads=[_njson(url) for _ in range(n)],
        target_url=url,
        execution_mode=mode,
        capability_id=CAP,
        operation_id=OP,
        execution_ref="ref:legacy",
        execution_attempt_id="attempt:legacy",
        session_ref="session:legacy",
        process_boot_id="boot:legacy",
        provider_id=orch.PROVIDER_ID,
        provider_version=STANDIN_VERSION,
        adapter_id=orch.ADAPTER_ID,
        adapter_version="1.0.0",
        normalizer_schema_version="1.0.0",
        commitment=(
            RECORD_COMMITMENT_EPHEMERAL if commitment == "EPHEMERAL" else "DURABLE"
        ),
    )


def _legacy_raw(url) -> bytes:
    return (json.dumps(_njson(url)) + "\n").encode("utf-8")


def _legacy_ref(ref: str, raw: bytes) -> RawArtifactRef:
    import hashlib
    return RawArtifactRef(
        artifact_ref=ref,
        source_digest=hashlib.sha256(raw).hexdigest(),
        bytes_len=len(raw),
        from_authoritative_legacy=True,
    )


# ---------------------------------------------------------------------------
# FX-001 / FX-036 / FX-052 / FX-044 - authoritative fabric run end-to-end
# ---------------------------------------------------------------------------


def test_authoritative_fabric_probe_outcome(fabric_env):
    h = fabric_env
    outcome = orch.FabricPipeline(h.env).run(h.url)

    assert outcome.execution_mode == "AUTHORITATIVE_FABRIC"
    assert outcome.terminal_state == "COMPLETED"
    assert outcome.completion_extent == "FULL"
    assert outcome.provider_started is True
    assert outcome.provider_interacted_with_target is True
    assert outcome.record_count == 1
    assert outcome.finished_event_delivered is True
    assert outcome.rollback_decision.auto_run_legacy is False
    assert outcome.rollback_decision.fabric_terminal == "COMPLETED"

    obs = outcome.records[0]
    assert obs.record_class == CLASS_TARGET_OBSERVATION
    assert obs.record_kind == KIND_POSITIVE
    assert obs.execution_mode == "AUTHORITATIVE_FABRIC"
    assert obs.provider_id == orch.PROVIDER_ID
    assert obs.adapter_id == orch.ADAPTER_ID
    assert obs.target_refs == (h.url,)
    assert obs.evidence_refs == (f"evidence:{outcome.execution_attempt_id}",)
    assert obs.semantic_payload["status_code"] == 200
    assert obs.semantic_payload["title"] == "acceptance target"


def test_finished_event_emitted_exactly_once(fabric_env):
    h = fabric_env
    outcome = orch.FabricPipeline(h.env).run(h.url)

    finished = h.env.event_registry.emitted("fabric.execution.finished")
    assert len(finished) == 1
    payload = finished[0]["payload"]
    assert payload["execution_attempt_id"] == outcome.execution_attempt_id
    assert payload["terminal_state"] == "COMPLETED"
    assert payload["completion_extent"] == "FULL"
    assert payload["record_count"] == 1
    assert payload["record_class_counts"]["TARGET_OBSERVATION"] == 1
    rebuilt = orch.build_finished_payload(
        execution_attempt_id=outcome.execution_attempt_id,
        execution_ref=outcome.execution_ref,
        execution_mode=outcome.execution_mode,
        terminal_state=outcome.terminal_state,
        completion_extent=outcome.completion_extent,
        records=tuple((o.observation_id, o.record_class, o.record_kind)
                      for o in outcome.records),
    )
    rebuilt.verify()


def test_evidence_captured_at_boundary(fabric_env):
    h = fabric_env
    outcome = orch.FabricPipeline(h.env).run(h.url)
    evidence = h.env.evidence_store.get(f"evidence:{outcome.execution_attempt_id}")
    assert evidence is not None
    assert evidence.stored_size_bytes > 0
    assert evidence.transformation_provenance == ("REDACTION", "BOUNDED")


def test_durable_records_have_machine_provenance(fabric_env):
    from aegis.fabric.adapter import require_machine_provenance

    h = fabric_env
    outcome = orch.FabricPipeline(h.env).run(h.url)
    for record in outcome.records:
        require_machine_provenance(
            record.record_class,
            orch.MachineProvenance(
                provider_id=record.provider_id,
                provider_version=record.provider_version,
                adapter_id=record.adapter_id,
                adapter_version=record.adapter_version,
                normalizer_schema_version=record.normalizer_schema_version,
                execution_attempt_id=record.execution_attempt_id,
            ),
        )


def test_provider_failure_records_could_not_test_coverage(fabric_env, monkeypatch):
    h = fabric_env

    def _failed_provider(*args, **kwargs):
        return 2, b"", True, False, "FAILED"

    monkeypatch.setattr(orch, "run_provider_exe", _failed_provider)
    outcome = orch.FabricPipeline(h.env).run(h.url)

    assert outcome.terminal_state == "FAILED"
    assert outcome.completion_extent == "NONE"
    assert outcome.provider_started is True
    assert outcome.record_count == 1
    assert outcome.records[0].record_class == CLASS_COVERAGE_FACT
    assert outcome.records[0].record_kind == KIND_COULD_NOT_TEST
    assert len(h.env.event_registry.emitted("fabric.execution.finished")) == 1


@pytest.mark.parametrize(
    ("scenario", "expected_count"),
    [("denied", 1), ("record_only", 2), ("execution", 1)],
)
def test_no_store_is_reported_separately_from_persistence_failure(
        fabric_env, scenario, expected_count):
    """Every runtime-record callsite records explicit no-store provenance."""
    h = fabric_env
    was = _settings.ALLOWED_TARGETS
    if scenario in ("denied", "record_only"):
        _settings.ALLOWED_TARGETS = []
    try:
        enforced = scenario != "record_only"
        outcome = orch.FabricPipeline(h.env).run(h.url, enforced=enforced)
    finally:
        _settings.ALLOWED_TARGETS = was

    assert len(h.env.provenance_not_wired_refs) == expected_count
    assert h.env.provenance_unavailable_refs == []
    assert outcome.finished_event_delivered is True


@pytest.mark.parametrize(
    ("scenario", "expected_count"),
    [("denied", 1), ("record_only", 2), ("execution", 1)],
)
def test_configured_store_failures_are_recorded_at_each_runtime_callsite(
        fabric_env, scenario, expected_count):
    """Denied policy, record-only policy, and execution evidence share failure handling."""
    h = fabric_env

    class FailingStore:
        def put(self, record):
            raise OSError("simulated runtime record write failure")

    h.env.record_store = FailingStore()
    was = _settings.ALLOWED_TARGETS
    if scenario in ("denied", "record_only"):
        _settings.ALLOWED_TARGETS = []
    try:
        enforced = scenario != "record_only"
        outcome = orch.FabricPipeline(h.env).run(h.url, enforced=enforced)
    finally:
        _settings.ALLOWED_TARGETS = was

    assert len(h.env.provenance_unavailable_refs) == expected_count
    assert h.env.provenance_not_wired_refs == []
    assert outcome.finished_event_delivered is True


# ---------------------------------------------------------------------------
# FX-051 - authorization denial is a recorded fact, not a run
# ---------------------------------------------------------------------------


def test_authorization_denial_recorded_and_no_provider(fabric_env):
    h = fabric_env
    was = _settings.ALLOWED_TARGETS
    _settings.ALLOWED_TARGETS = []
    try:
        outcome = orch.FabricPipeline(h.env).run(h.url)
    finally:
        _settings.ALLOWED_TARGETS = was

    assert outcome.terminal_state == "DENIED"
    assert outcome.completion_extent == "NONE"
    assert outcome.denied_by_authorization is True
    assert outcome.policy_fact_reason == "TARGET_DENIED_AUTHORIZATION"
    assert outcome.provider_started is False
    assert outcome.provider_interacted_with_target is False
    assert outcome.record_count == 1
    assert outcome.records[0].record_class == CLASS_POLICY_FACT
    assert outcome.records[0].record_kind == KIND_DENIED
    assert len(h.env.event_registry.emitted("fabric.execution.finished")) == 1


# ---------------------------------------------------------------------------
# ownership/ceiling truth table cells that map to no provider run
# ---------------------------------------------------------------------------


def test_legacy_mode_out_of_scope_fact(fabric_env):
    h = fabric_env
    h.env.ceiling = CEILING_OFF
    outcome = orch.FabricPipeline(h.env).run(h.url)
    assert outcome.execution_mode == "AUTHORITATIVE_LEGACY"
    assert outcome.terminal_state == "COMPLETED"
    assert outcome.completion_extent == "FULL"
    assert outcome.provider_started is False
    assert outcome.record_count == 1
    assert outcome.records[0].record_class == CLASS_POLICY_FACT
    assert outcome.records[0].record_kind == "RELEVANT_OUT_OF_SCOPE"


def test_shadow_plan_comparison_only(fabric_env):
    h = fabric_env
    h.env.ceiling = CEILING_SHADOW_PLAN
    h.env.ownership.set_ownership(CAP, OP, OWNERSHIP_SHADOW)
    outcome = orch.FabricPipeline(h.env).run(h.url)
    assert outcome.execution_mode == "SHADOW_PLAN"
    assert outcome.terminal_state == "COMPLETED"
    assert outcome.completion_extent == "FULL"
    assert outcome.provider_started is False
    assert outcome.records[0].record_kind == "RELEVANT_OUT_OF_SCOPE"


def test_invalid_shadow_on_configuration_denied(fabric_env):
    h = fabric_env
    h.env.ceiling = CEILING_ON
    h.env.ownership.set_ownership(CAP, OP, OWNERSHIP_SHADOW)
    outcome = orch.FabricPipeline(h.env).run(h.url)
    assert outcome.terminal_state == "DENIED"
    assert outcome.fabric_disabled_by_ceiling is True
    assert outcome.denied_by_authorization is False


# ---------------------------------------------------------------------------
# FX-020 / FX-046 - shadow import parity on the SAME legacy bytes
# ---------------------------------------------------------------------------


def test_shadow_import_parity_hold(fabric_env):
    h = fabric_env
    h.env.ceiling = CEILING_SHADOW_IMPORT
    h.env.ownership.set_ownership(CAP, OP, OWNERSHIP_SHADOW)
    artifact_ref = "artifact:legacy:sha"
    raw = _legacy_raw(h.url)
    authoritative = _standin_records(h.url)[0]

    outcome = orch.FabricPipeline(h.env).run(
        h.url,
        legacy_artifact_refs=(_legacy_ref(artifact_ref, raw),),
        legacy_raw_artifacts={artifact_ref: raw},
        legacy_authoritative_records=(authoritative,),
    )

    assert outcome.execution_mode == "SHADOW_IMPORT"
    assert outcome.terminal_state == "COMPLETED"
    assert outcome.completion_extent == "FULL"
    assert outcome.provider_started is False
    assert outcome.shadow_import_parity_hold is True
    assert outcome.parity_violation_message is None
    obs = outcome.records[0]
    assert obs.execution_mode == "SHADOW_IMPORT"
    # committed shadow records are DURABLE audit material (survive restart)
    # and are quarantined from customer truth by MODE, not by commitment.
    assert obs.commitment == RECORD_COMMITMENT_DURABLE
    assert obs.raw_artifact_refs == (artifact_ref,)
    assert obs.semantic_payload["status_code"] == 200
    for rec in outcome.records:
        assert truth_quarantine_allows(rec) is False
        with pytest.raises(TruthQuarantineViolation):
            assert_truth_eligible(rec)

    # FX-040 persistence model: a durable committed shadow record survives a
    # restart (rebase) while staying quarantined from customer truth.
    store = RecordStore(
        session_ref=obs.session_ref,
        process_boot_id=obs.process_boot_id,
    )
    for rec in outcome.records:
        assert store.put(rec) == "WRITTEN"
    restarted = store.rebase_after_restart("boot:shadow:2")
    for rec in outcome.records:
        assert restarted.get(rec.observation_id) is not None
        assert truth_quarantine_allows(restarted.get(rec.observation_id)) is False


def test_shadow_import_no_source_unavailable(fabric_env):
    h = fabric_env
    h.env.ceiling = CEILING_SHADOW_IMPORT
    h.env.ownership.set_ownership(CAP, OP, OWNERSHIP_SHADOW)
    outcome = orch.FabricPipeline(h.env).run(h.url)
    assert outcome.terminal_state == "UNAVAILABLE"
    assert outcome.record_count == 1
    assert outcome.records[0].record_class == CLASS_COVERAGE_FACT
    assert outcome.records[0].record_kind == "COULD_NOT_TEST"


def test_shadow_import_parity_broken_fails_closed(fabric_env):
    h = fabric_env
    h.env.ceiling = CEILING_SHADOW_IMPORT
    h.env.ownership.set_ownership(CAP, OP, OWNERSHIP_SHADOW)
    artifact_ref = "artifact:legacy:sha"
    raw = _legacy_raw(h.url)
    wrong = _standin_records("http://127.0.0.1:1/")[0]

    outcome = orch.FabricPipeline(h.env).run(
        h.url,
        legacy_artifact_refs=(_legacy_ref(artifact_ref, raw),),
        legacy_raw_artifacts={artifact_ref: raw},
        legacy_authoritative_records=(wrong,),
    )

    assert outcome.terminal_state == "FAILED"
    assert outcome.completion_extent == "PARTIAL"
    assert outcome.shadow_import_parity_hold is False
    assert outcome.parity_violation_message is not None
    assert outcome.rollback_decision.auto_run_legacy is False
    assert outcome.event_count == 1


# ---------------------------------------------------------------------------
# FX-042 - execution parity (argv) against the legacy reference
# ---------------------------------------------------------------------------


def test_execution_parity_passes_with_legacy_reference(fabric_env):
    h = fabric_env
    legacy_argv = httpx_probe_argv(h.env.httpx_executable, "<targets>")
    outcome = orch.FabricPipeline(h.env).run(
        h.url,
        legacy_reference_argv=legacy_argv,
    )
    assert outcome.terminal_state in ("COMPLETED", "UNAVAILABLE")


def test_execution_parity_violation_raises(fabric_env):
    h = fabric_env
    with pytest.raises(InvocationParityViolation):
        orch.FabricPipeline(h.env).run(
            h.url,
            legacy_reference_argv=("definitely-not-the-reference",),
        )


# ---------------------------------------------------------------------------
# FX-031 / FX-032 - provider version gate + unavailable provider honesty
# ---------------------------------------------------------------------------


def test_unsupported_provider_version_unavailable(fabric_env):
    h = fabric_env
    h.env.unsupported_provider_versions = frozenset({STANDIN_VERSION})
    h.env.adapter = make_httpx_probe_compat_adapter(
        known_provider_versions=frozenset({STANDIN_VERSION}),
        unsupported_provider_versions=frozenset({STANDIN_VERSION}),
    )
    outcome = orch.FabricPipeline(h.env).run(h.url)
    assert outcome.terminal_state == "UNAVAILABLE"
    assert outcome.provider_started is False
    assert outcome.record_count == 1
    assert outcome.records[0].record_kind == "COULD_NOT_TEST"


def test_missing_provider_executable_unavailable(fabric_env, tmp_path):
    h = fabric_env
    h.env.httpx_executable = str(tmp_path / "does-not-exist.bat")
    outcome = orch.FabricPipeline(h.env).run(h.url)
    assert outcome.terminal_state == "UNAVAILABLE"
    assert outcome.provider_started is False
    assert outcome.record_count == 1
    assert outcome.event_count == 1


# ---------------------------------------------------------------------------
# cancellation honesty (AEGIS-INTEG-12)
# ---------------------------------------------------------------------------


class _AlreadyCancelled:
    cancelled = True


def test_cancel_before_launch_is_interrupted(fabric_env):
    h = fabric_env
    h.env.ceiling = CEILING_ON
    outcome = orch.FabricPipeline(h.env).run(
        h.url,
        cancel_token=_AlreadyCancelled(),
    )
    assert outcome.terminal_state == "INTERRUPTED"
    assert outcome.provider_started is False
    assert outcome.record_count == 1
    assert outcome.records[0].record_kind == "CANCELLED"
    assert len(h.env.event_registry.emitted("fabric.execution.finished")) == 1


# ---------------------------------------------------------------------------
# provider-version cache: keyed on binary identity, not the path alone
# ---------------------------------------------------------------------------

def _write_version_bat(path, version):
    path.write_text(
        f"@echo off\r\necho httpx {version}\r\n", encoding="utf-8")


def test_provider_version_cache_invalidated_when_executable_changes(tmp_path):
    bat = tmp_path / "httpx_test.bat"
    _write_version_bat(bat, "9.9.9")
    assert orch.resolve_provider_version(str(bat)) == "9.9.9"

    # replace the binary at the SAME path -> identity changes -> re-resolve
    _write_version_bat(bat, "8.8.8")
    import os as _os
    t = _os.stat(bat).st_mtime
    _os.utime(bat, (t, t + 1))
    assert orch.resolve_provider_version(str(bat)) == "8.8.8"

    # unchanged identity -> cached, no further subprocess
    def _forbidden(*a, **k):
        raise AssertionError("no subprocess allowed for an unchanged binary")
    real_run = orch.subprocess.run
    orch.subprocess.run = _forbidden
    try:
        assert orch.resolve_provider_version(str(bat)) == "8.8.8"
    finally:
        orch.subprocess.run = real_run


def test_provider_version_cache_reuses_warm_identity_without_launch(tmp_path):
    bat = tmp_path / "httpx_warm.bat"
    _write_version_bat(bat, "1.6.10")
    assert orch.resolve_provider_version(str(bat)) == "1.6.10"

    def _forbidden(*a, **k):
        raise AssertionError("warm cache must not launch the binary (FX-020)")
    real_run = orch.subprocess.run
    orch.subprocess.run = _forbidden
    try:
        assert orch.resolve_provider_version(str(bat)) == "1.6.10"
    finally:
        orch.subprocess.run = real_run


def test_provider_version_resolve_missing_exe_raises(tmp_path):
    with pytest.raises(RuntimeError, match="cannot resolve httpx version"):
        orch.resolve_provider_version(str(tmp_path / "missing.bat"))
