"""Persistence provenance survives the session/API boundary honestly."""

import json

from config import settings


def test_no_store_and_failed_store_remain_distinct_after_session_restart(
        monkeypatch, tmp_path):
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    paths = dict(settings.PATHS)
    paths["sessions"] = sessions
    monkeypatch.setattr(settings, "PATHS", paths)
    monkeypatch.setattr(settings, "SCAN_WORKDIR", tmp_path / "scan")
    monkeypatch.setattr(settings, "TARGET_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "ALLOWED_TARGETS", [])
    monkeypatch.setattr(settings, "FABRIC_CEILING", "OFF")
    monkeypatch.setattr(settings, "FABRIC_OWNERSHIP", "LEGACY")
    monkeypatch.setattr(
        "aegis.intel.engines.probe_tech_only", lambda *args, **kwargs: None)

    from aegis.fabric import gate
    from aegis.fabric.records import RecordStore
    from aegis.observability.trace import reset_session_id, set_session_id
    from aegis.web import server
    from aegis.web.driver import Session, persist

    original_build_env = gate._build_env
    store_mode = {"value": "no_store"}

    def _build_with_modeled_store(**kwargs):
        env = original_build_env(**kwargs)
        if store_mode["value"] == "no_store":
            env.record_store_factory = None
        return env

    monkeypatch.setattr(gate, "_build_env", _build_with_modeled_store)
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", False)

    class SessionRegistry:
        session = None

        def get(self, sid):
            return self.session if self.session and self.session.sid == sid else None

    registry = SessionRegistry()
    monkeypatch.setattr(server, "REGISTRY", registry)

    def _run_and_read(mode):
        store_mode["value"] = mode
        sid = f"persist-{mode}"
        session = Session(sid, "http://10.0.0.1/")
        context_token = set_session_id(sid)
        try:
            result = gate.probe_fingerprint("http://10.0.0.1/")
        finally:
            reset_session_id(context_token)
            gate.ui.detach(sid)

        assert persist(session) is True
        session_path = settings.PATHS["sessions"] / f"{sid}.json"
        restored = Session.from_dict(json.loads(session_path.read_text(encoding="utf-8")))
        registry.session = restored
        from fastapi.testclient import TestClient
        with TestClient(server.app) as client:
            response = client.get(f"/api/sessions/{sid}/events")
        assert response.status_code == 200
        data = response.json()["data"]["fabric"][result.execution_ref]

        record_path = settings.PATHS["sessions"] / "fabric" / f"session_{sid}.json"
        reopened = RecordStore(
            session_ref=f"session:{sid}", store_path=record_path)
        assert reopened.records() == ()
        assert not record_path.exists()
        return result, data

    no_store, no_store_data = _run_and_read("no_store")
    assert no_store.denied is True
    assert no_store.record_provenance_unavailable == ()
    assert len(no_store.record_provenance_not_wired) == 1
    assert "in memory only" in no_store.status_message.lower()
    assert no_store_data["record_provenance_unavailable"] == []
    assert len(no_store_data["record_provenance_not_wired"]) == 1
    assert "in memory only" in no_store_data["record_provenance_not_wired_message"]

    def _fail_write(self, record):
        raise OSError("simulated record store failure")

    monkeypatch.setattr(RecordStore, "put", _fail_write)
    failed_store, failed_data = _run_and_read("failed_store")
    assert failed_store.denied is True
    assert len(failed_store.record_provenance_unavailable) == 1
    assert failed_store.record_provenance_not_wired == ()
    assert "provenance incomplete" in failed_store.status_message.lower()
    assert len(failed_data["record_provenance_unavailable"]) == 1
    assert failed_data["record_provenance_not_wired"] == []
    assert failed_data["record_provenance_message"]
