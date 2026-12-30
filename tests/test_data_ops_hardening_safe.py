"""F/G/I hardening regressions (safe, non-tenancy unit surface).

Covers audit-chain robustness and redaction, artifact path containment and atomic
registry saves, scan-workdir cleanup validation, production key validation, bounded
diagnostic state, and SSE shutdown reset. No app lifespan, tenancy module or product
database is used.
"""
import logging
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

from config import settings
from aegis import secrets as secrets_store
from aegis.artifacts import ArtifactRegistry
from aegis.intel import engines
from aegis.observability import alert as alert_mod
from aegis.observability import audit, log as log_mod, redact
from aegis.security import deployment
from aegis.security.execution import ExecutionIsolationError
from aegis.web import bus


# ---- audit integrity --------------------------------------------------------
def test_audit_chain_reports_corrupt_middle_line(tmp_path):
    ledger = tmp_path / "audit.jsonl"
    anchor = tmp_path / "anchor.json"
    first = audit.append("first", path=ledger)
    audit.append("second", path=ledger)
    last = audit.append("third", path=ledger)
    audit.write_anchor(last["hash"], last["seq"], ledger=ledger, path=anchor)

    lines = ledger.read_text(encoding="utf-8").splitlines()
    lines[1] = "{corrupt"
    ledger.write_text("\n".join(lines) + "\n", encoding="utf-8")
    audit.reset_cache()

    assert first["seq"] == 0
    assert audit.verify_chain(ledger) is False
    status = audit.verify_against_anchor(path=ledger, anchor=anchor)
    assert status["reason"] == "chain_invalid"
    assert status["ok"] is False


def test_audit_corrupt_tail_is_reported_instead_of_raising(tmp_path):
    ledger = tmp_path / "audit.jsonl"
    anchor = tmp_path / "anchor.json"
    rec = audit.append("only", path=ledger)
    audit.write_anchor(rec["hash"], rec["seq"], ledger=ledger, path=anchor)
    ledger.write_text("{corrupt\n", encoding="utf-8")
    audit.reset_cache()

    status = audit.verify_against_anchor(path=ledger, anchor=anchor)
    assert status["ok"] is False
    assert status["reason"] == "chain_invalid"


def test_audit_fields_are_redacted_at_the_durable_boundary(tmp_path):
    secret = "audit-leak-check-9f3a"
    redact.redactor.clear_secrets()
    redact.redactor.register_secrets([secret])
    try:
        ledger = tmp_path / "audit.jsonl"
        rec = audit.append("test.redaction", path=ledger,
                           fields={"detail": f"token={secret}"})
        text = ledger.read_text(encoding="utf-8")
        assert secret not in text
        assert secret not in rec["fields"]["detail"]
        assert redact.MASK in rec["fields"]["detail"]
    finally:
        redact.redactor.clear_secrets()


# ---- artifact path containment ---------------------------------------------
def test_artifact_serve_path_rejects_sibling_prefix_sid(tmp_path):
    root = tmp_path / "artifacts"
    root.mkdir()
    reg = ArtifactRegistry(root)
    outside = tmp_path / "artifacts_evil" / "attack_path"
    outside.mkdir(parents=True)
    sentinel = outside / "v1.json"
    sentinel.write_text("{}", encoding="utf-8")
    reg._data["artifacts"]["bad"] = {
        "id": "bad", "sid": "../artifacts_evil", "type": "risk_dashboard",
        "version": 1, "ext": "json", "status": "ready", "pinned": False,
    }
    assert reg.serve_path("bad") is None


def test_artifact_registry_save_does_not_clobber_predictable_temp(tmp_path):
    root = tmp_path / "artifacts"
    root.mkdir()
    reg = ArtifactRegistry(root)
    planted = root / "registry.json.tmp"
    planted.write_text("sentinel", encoding="utf-8")

    reg._save()

    assert planted.read_text(encoding="utf-8") == "sentinel"
    assert (root / "registry.json").is_file()


# ---- scan temp safety -------------------------------------------------------
def test_cleanup_scan_workdir_validates_session_id(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "SCAN_WORKDIR", tmp_path / "scan")
    outside = tmp_path / "outside"
    outside.mkdir()
    sentinel = outside / "keep.txt"
    sentinel.write_text("keep", encoding="utf-8")

    with pytest.raises(ExecutionIsolationError):
        engines.cleanup_scan_workdir("../outside")
    assert sentinel.exists()


def test_probe_raw_cache_is_bounded(monkeypatch):
    old_cap = engines._PROBE_RAW_CACHE_CAP
    old_cache = dict(engines._LAST_PROBE_RAW_BYTES)
    engines._LAST_PROBE_RAW_BYTES.clear()
    monkeypatch.setattr(engines, "_PROBE_RAW_CACHE_CAP", 2)
    try:
        for i in range(4):
            engines.stash_probe_raw_bytes(f"http://target{i}.test", str(i).encode())
        assert len(engines._LAST_PROBE_RAW_BYTES) == 2
        assert engines.last_probe_raw_bytes("http://target0.test") is None
        assert engines.last_probe_raw_bytes("http://target3.test") == b"3"
    finally:
        engines._LAST_PROBE_RAW_BYTES.clear()
        engines._LAST_PROBE_RAW_BYTES.update(old_cache)
        engines._PROBE_RAW_CACHE_CAP = old_cap


# ---- production deployment validation --------------------------------------
@contextmanager
def _production_profile(monkeypatch):
    old_current, old_configured = secrets_store._current, secrets_store._configured
    secrets_store._current, secrets_store._configured = None, False
    monkeypatch.setattr(settings, "AEGIS_ENV", "production")
    monkeypatch.setattr(settings, "WORKERS", 1)
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "RBAC_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "TARGET_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "EXECUTION_ISOLATION_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "E2E_CONTROL", False)
    monkeypatch.setattr(settings, "CORS_ORIGINS", "")
    monkeypatch.setattr(settings, "BIND_HOST", "127.0.0.1")
    yield
    secrets_store._current, secrets_store._configured = old_current, old_configured


def test_production_refuses_authentication_without_keys(monkeypatch):
    with _production_profile(monkeypatch):
        monkeypatch.setattr(settings, "API_KEYS", [])
        rules = [rule for rule, _ in deployment.validate_deployment()]
        assert "auth_no_keys" in rules


def test_production_refuses_any_wildcard_cors_entry(monkeypatch):
    with _production_profile(monkeypatch):
        monkeypatch.setattr(settings, "API_KEYS", ["prod-key"])
        monkeypatch.setattr(settings, "CORS_ORIGINS",
                            "https://example.test, *")
        rules = [rule for rule, _ in deployment.validate_deployment()]
        assert "cors_wildcard" in rules


# ---- bounded operational state ---------------------------------------------
def test_stream_duration_samples_are_bounded(monkeypatch):
    clock = [0.0]

    def fake_time():
        clock[0] += 1.0
        return clock[0]

    monkeypatch.setattr(bus, "time", type("Clock", (), {"time": staticmethod(fake_time)}))
    metrics = bus.Metrics()
    for _ in range(5100):
        metrics.record_stream_end(metrics.record_stream_start("sid"))
    assert len(metrics._stream_times) == 5000


def test_alert_state_is_bounded(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(alert_mod, "time",
                        type("Clock", (), {"time": staticmethod(lambda: clock[0])}))
    router = alert_mod.AlertRouter()
    router._enabled = True
    router._window_s = 60.0
    router._sinks = ()
    fired = []
    monkeypatch.setattr(router, "_fire", lambda *args: fired.append(args))

    for i in range(alert_mod._MAX_STATE + 10):
        router.notify("engine.failed", session_id=f"s-{i}")
    assert len(router._state) == alert_mod._MAX_STATE
    assert len(fired) == 10


def test_shutdown_signal_is_resettable_for_new_lifespan():
    bus.shutdown_signal()
    assert bus.is_shutting_down() is True
    bus.reset_shutdown()
    assert bus.is_shutting_down() is False


# ---- diagnostic sink robustness --------------------------------------------
def test_log_setup_falls_back_to_stderr_on_unusable_path(tmp_path):
    try:
        log_mod.setup(file_path=str(tmp_path))  # directory, not a log file
        assert log_mod._stream is sys.stderr
        assert log_mod._owned_stream is False
    finally:
        log_mod.shutdown()


def test_log_setup_creates_missing_parent_directory(tmp_path):
    target = tmp_path / "nested" / "aegis.log"
    try:
        log_mod.setup(file_path=str(target))
        log_mod.get_logger("aegis.tests.hardening").info("sink.check", "sink check")
        log_mod.sync()
        assert target.parent.is_dir()
        assert target.is_file()
        assert "sink check" in target.read_text(encoding="utf-8")
    finally:
        log_mod.shutdown()


def test_text_formatter_survives_unserializable_fields():
    record = log_mod._Record(
        "aegis.tests.hardening", logging.INFO, "msg", "event",
        {"bad": object()}, "", "")
    line = log_mod._TextFormatter().format(record)
    assert "_unserializable" in line


def test_log_file_rotation_is_bounded(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "LOG_MAX_BYTES", 160)
    monkeypatch.setattr(settings, "LOG_BACKUP_COUNT", 2)
    target = tmp_path / "rotate.log"
    try:
        log_mod.setup(fmt="text", file_path=str(target))
        for index in range(12):
            log_mod.get_logger("aegis.tests.rotate").info(
                "rotate.check", "rotation payload", {"i": index, "pad": "x" * 24})
            log_mod.sync()
        assert target.is_file()
        assert target.stat().st_size <= 160
        assert Path(f"{target}.1").is_file()
        assert Path(f"{target}.2").is_file()
        assert not Path(f"{target}.3").exists()
        assert "rotation payload" in target.read_text(encoding="utf-8")
    finally:
        log_mod.shutdown()


# ---- non-mutating engine version checks ------------------------------------
def test_engine_status_caches_non_mutating_version_probe(monkeypatch, tmp_path):
    executable = tmp_path / "httpx-fake.exe"
    executable.write_text("stub", encoding="utf-8")
    for key, value in (("httpx", str(executable)), ("ffuf", None),
                       ("sqlmap", None), ("nuclei", None)):
        monkeypatch.setitem(settings.PATHS, key, value)
    calls = []

    class _ProbeProc:
        returncode = 0

        def communicate(self, timeout=None):
            return "", "[INF] Current Version: v1.2.3"

    def fake_spawn(cmd, env, cwd):
        calls.append((cmd, env, cwd))
        return _ProbeProc(), None

    monkeypatch.setattr(engines, "_spawn_engine_proc", fake_spawn)
    engines._ENGINE_VERSION_CACHE.clear()
    try:
        status = engines.engine_status(include_path=True)
        assert status["httpx"]["available"] is True
        assert status["httpx"]["verified"] is True
        assert status["httpx"]["version"] == "1.2.3"
        assert status["nuclei"]["available"] is False
        assert len(calls) == 1
        assert calls[0][0] == [str(executable), "-version"]

        engines.engine_status()
        assert len(calls) == 1  # cached; no repeated child process
    finally:
        engines._ENGINE_VERSION_CACHE.clear()
