"""Phase 18 prerequisite: production runtime persistence through the real caller.

Reconnects the OBS-006 runtime-boundary persistence by supplying a session
``RecordStore`` to the gate's ``FabricEnvironment`` (``gate._build_env``) and
proves it through the real application entry (``probe_fingerprint``): a denied
attempt's scope decision is persisted to the session store, and a persistence
failure reaches the application result (never silently dropped).

These tests establish the wiring, not phase completion: provider target contact
and OBS-007 remain explicit producer gaps (no producer records
``provider_target_contact``).
"""
from __future__ import annotations

from config import settings


def _setup(monkeypatch, tmp_path):
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    pathed = dict(settings.PATHS)
    pathed["sessions"] = sessions
    monkeypatch.setattr(settings, "PATHS", pathed)
    monkeypatch.setattr(settings, "SCAN_WORKDIR", tmp_path / "scan")
    monkeypatch.setattr(settings, "TARGET_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "ALLOWED_TARGETS", [])
    monkeypatch.setattr(settings, "FABRIC_CEILING", "OFF")
    monkeypatch.setattr(settings, "FABRIC_OWNERSHIP", "LEGACY")
    monkeypatch.setattr("aegis.fabric.gate.get_session_id", lambda: "p18-wiring")
    monkeypatch.setattr(
        "aegis.intel.engines.probe_tech_only", lambda *a, **k: None)
    return sessions


def _session_store_path():
    from aegis.fabric.capability_app import _session_store_path as path_of
    return path_of("session:p18-wiring")


def test_denied_runtime_decision_is_persisted_through_real_caller(
        monkeypatch, tmp_path) -> None:
    """A denied attempt's scope decision lands in the session's durable store."""
    _setup(monkeypatch, tmp_path)
    from aegis.fabric.gate import probe_fingerprint
    from aegis.fabric.records import (
        CLASS_POLICY_FACT,
        KIND_DENIED,
        RecordStore,
    )

    result = probe_fingerprint("http://10.0.0.1/")

    assert result.denied is True
    assert result.record_provenance_unavailable == ()

    store_path = _session_store_path()
    assert store_path.exists()
    store = RecordStore(session_ref="session:p18-wiring", store_path=store_path)
    decisions = [
        r for r in store.records()
        if r.record_class == CLASS_POLICY_FACT and r.record_kind == KIND_DENIED
    ]
    assert len(decisions) == 1
    assert decisions[0].execution_attempt_id == result.execution_attempt_id
    assert decisions[0].semantic_payload["executed"] is False


def test_persistence_failure_reaches_the_application_result(
        monkeypatch, tmp_path) -> None:
    """A failed runtime write is surfaced on the result, not dropped silently."""
    _setup(monkeypatch, tmp_path)
    from aegis.fabric import records as records_mod
    from aegis.fabric.gate import probe_fingerprint

    def _boom(self, record):  # noqa: ANN001 - test double
        raise OSError("simulated disk failure")

    monkeypatch.setattr(records_mod.RecordStore, "put", _boom)

    result = probe_fingerprint("http://10.0.0.1/")

    assert result.denied is True
    assert result.record_provenance_unavailable
    assert result.status_message
    assert "provenance incomplete" in result.status_message.lower()
