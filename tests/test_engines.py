"""Engine subprocess regression lock (CR2 release candidate, gate §4 + honesty C6).

Protects the httpx scan-stall fix and the ENGINE_UNAVAILABLE vs ENGINE_COMPLETED
distinction:

- Every engine child is launched through the contained launcher, which passes
  stdin=subprocess.DEVNULL, so a child security engine can never block
  indefinitely on an inherited stdin pipe.
- Containment is fail-closed (Phase 2E W2): a containment failure records
  ``containment_failed`` and starts no child. There is no plain-Popen fallback.
- The httpx probe command stays fully offline (-duc -auth=false -cdn=false, no bare -cdn)
  so the outbound update/CDN check cannot re-stall the scan.
- A missing engine records ENGINE_UNAVAILABLE and never ENGINE_COMPLETED.
- Session engine-status data accumulates (per-engine merge), so engines never clobber
  each other's recorded outcome.
"""
import subprocess
from types import SimpleNamespace

import pytest

from config import settings
from aegis.fabric import process_tree as pt
from aegis import ui
from aegis.intel import engines
from aegis.web.driver import Session


# Explicit constructed env required by the W1 integration contract; env=None
# would inherit the parent environment and is refused at the launch seam.
VALID_ENV = {"PATH": "C:\\Windows\\System32"}


class _FakeProc:
    def __init__(self, stdout="", stderr="", returncode=0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode
        self.pid = 4242

    def communicate(self, timeout=None):
        return self.stdout, self.stderr

    def poll(self):
        return self.returncode

    def kill(self):
        pass


class _FakeGuard:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


def _patch_spawn(monkeypatch, proc=None, guard=None):
    proc = proc or _FakeProc()
    captured = {}

    def fake_spawn(cmd, env, cwd):
        captured["cmd"] = cmd
        captured["env"] = env
        captured["cwd"] = cwd
        return proc, guard

    monkeypatch.setattr(engines, "_spawn_engine_proc", fake_spawn)
    return captured


def _make_tool(monkeypatch, tmp_path, name):
    exe = tmp_path / f"{name}.exe"
    exe.touch()
    monkeypatch.setattr(engines, "_tool", lambda key: exe if key == name else _missing(exe))
    return exe


def _missing(exe):
    return exe.with_name(exe.stem + "_missing.exe")


def test_run_routes_through_contained_spawn(monkeypatch):
    captured = _patch_spawn(monkeypatch, _FakeProc(stdout="ok"))
    proc = engines._run(["engine"], timeout=5, env=VALID_ENV)
    assert proc is not None
    assert proc.returncode == 0
    assert captured["cmd"] == ["engine"]
    assert captured["env"] == VALID_ENV


def test_run_nonzero_exit_is_failure(monkeypatch):
    _patch_spawn(monkeypatch, _FakeProc(stderr="resolver initialization failed",
                                        returncode=2))
    key = engines._last_run_key("engine")
    try:
        assert engines._run(["engine"], timeout=5, env=VALID_ENV) is None
        assert engines._failure_status("engine") == "failed"
    finally:
        engines._LAST_RUN.pop(key, None)


def test_run_containment_failure_records_and_returns_none(monkeypatch):
    def boom(cmd, env, cwd):
        raise engines.EngineContainmentError("job object unavailable")

    monkeypatch.setattr(engines, "_spawn_engine_proc", boom)
    events = []

    def fake_error(kind, message, fields=None, *args, **kwargs):
        events.append((kind, fields))

    monkeypatch.setattr(engines._log, "error", fake_error)
    key = engines._last_run_key("engine")
    try:
        assert engines._run(["engine"], timeout=5, env=VALID_ENV) is None
        assert engines._LAST_RUN[key].get("containment_failed") is True
        assert engines._failure_status("engine") == "containment_failed"
        assert events and events[0][0] == "engine.failed"
        assert set(events[0][1]) == {"engine", "exit_code", "duration_ms", "error"}
    finally:
        engines._LAST_RUN.pop(key, None)


def test_containment_failure_never_falls_back_to_plain_popen(monkeypatch):
    """Fault injection: a failed Job Object assignment must start no child."""
    from aegis.fabric import process_tree as pt

    def fail(*args, **kwargs):
        raise pt.ContainmentFailure("assign", "AssignProcessToJobObject failed")

    monkeypatch.setattr(pt, "create_contained_process", fail)

    def no_popen(*args, **kwargs):
        raise AssertionError("plain Popen fallback was used")

    monkeypatch.setattr(engines.subprocess, "Popen", no_popen)
    key = engines._last_run_key("engine")
    try:
        assert engines._run(["engine"], timeout=5, env=VALID_ENV) is None
        assert engines._failure_status("engine") == "containment_failed"
    finally:
        engines._LAST_RUN.pop(key, None)


def test_contained_spawn_factory_passes_stdin_devnull(monkeypatch):
    from aegis.fabric import process_tree as pt

    captured = {}

    class _Contained:
        def __init__(self, proc):
            self.proc = proc
            self.guard = _FakeGuard()

    def fake_popen(argv, **kwargs):
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        return _FakeProc()

    def fake_create(argv, *, stdout, stderr, popen_factory):
        return _Contained(popen_factory(argv, stdout=stdout, stderr=stderr,
                                       creationflags=0x4))

    monkeypatch.setattr(engines.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(pt, "create_contained_process", fake_create)
    proc, guard = engines._spawn_engine_proc(["engine"], {"PATH": "x"}, None)
    assert proc is not None
    assert isinstance(guard, _FakeGuard)
    assert captured["argv"] == ["engine"]
    assert captured["kwargs"]["stdin"] is subprocess.DEVNULL
    assert captured["kwargs"]["env"] == {"PATH": "x"}
    assert captured["kwargs"]["creationflags"] & 0x4


def test_httpx_probe_command_stays_offline(monkeypatch, tmp_path):
    exe = _make_tool(monkeypatch, tmp_path, "httpx")
    monkeypatch.setattr(settings, "SCAN_WORKDIR", tmp_path)
    captured = {}

    class _Proxy:
        proxy_url = "http://127.0.0.1:45678"

        def __init__(self, pinned):
            captured["pinned"] = pinned

        def env(self):
            return {"HTTP_PROXY": self.proxy_url, "NO_PROXY": ""}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    class _Pinned:
        resolved_ip = "127.0.0.1"

    monkeypatch.setattr(engines.exec_control, "authorize_engine_targets",
                        lambda urls: [_Pinned() for _ in urls])
    monkeypatch.setattr(engines.exec_control, "TargetProxyGuard", _Proxy)

    def fake_run(cmd, timeout, env=None, cwd=None):
        captured["cmd"] = cmd
        return _FakeProc()

    monkeypatch.setattr(engines, "_run", fake_run)
    engines.probe_urls(["http://127.0.0.1:8090/"])
    cmd = captured["cmd"]
    assert "-duc" in cmd
    assert "-auth=false" in cmd
    assert "-cdn=false" in cmd
    assert "-cdn" not in cmd
    assert str(exe) in cmd
    assert cmd[cmd.index("-proxy") + 1] == "http://127.0.0.1:45678"
    assert cmd[cmd.index("-allow") + 1] == "127.0.0.0/8"


def test_httpx_prefilter_keeps_nonloopback_pins_exact():
    pinned = type("Pinned", (), {"resolved_ip": "203.0.113.8"})()
    assert engines._httpx_allow_entries([pinned]) == ["203.0.113.8"]


def test_httpx_nonzero_run_records_failed_not_completed(monkeypatch, tmp_path):
    _make_tool(monkeypatch, tmp_path, "httpx")
    monkeypatch.setattr(settings, "SCAN_WORKDIR", tmp_path)
    monkeypatch.setattr(engines.exec_control, "authorize_engine_targets",
                        lambda urls: [type("Pinned", (), {"resolved_ip": "127.0.0.1"})()
                                      for _ in urls])

    class _Proxy:
        proxy_url = "http://127.0.0.1:45682"

        def __init__(self, pinned):
            pass

        def env(self):
            return {}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr(engines.exec_control, "TargetProxyGuard", _Proxy)
    monkeypatch.setattr(engines, "_run", lambda *a, **k: None)
    recorded = []
    monkeypatch.setattr(engines.ui, "emit_data",
                        lambda kind, payload: recorded.append((kind, payload)))

    assert engines.probe_urls(["http://127.0.0.1:8090/"]) == []
    assert ("engines", {"httpx": "failed"}) in recorded
    assert not any(p.get("httpx") == "completed" for _, p in recorded)


def test_httpx_nonzero_run_records_failed_not_completed(monkeypatch, tmp_path):
    _make_tool(monkeypatch, tmp_path, "httpx")
    monkeypatch.setattr(settings, "SCAN_WORKDIR", tmp_path)
    monkeypatch.setattr(engines.exec_control, "authorize_engine_targets",
                        lambda urls: [type("Pinned", (), {"resolved_ip": "127.0.0.1"})()
                                      for _ in urls])

    class _Proxy:
        proxy_url = "http://127.0.0.1:45682"

        def __init__(self, pinned):
            pass

        def env(self):
            return {}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr(engines.exec_control, "TargetProxyGuard", _Proxy)
    monkeypatch.setattr(engines, "_run", lambda *a, **k: None)
    recorded = []
    monkeypatch.setattr(engines.ui, "emit_data",
                        lambda kind, payload: recorded.append((kind, payload)))

    assert engines.probe_urls(["http://127.0.0.1:8090/"]) == []
    assert ("engines", {"httpx": "failed"}) in recorded
    assert not any(p.get("httpx") == "completed" for _, p in recorded)


def test_ffuf_uses_explicit_target_proxy(monkeypatch, tmp_path):
    exe = _make_tool(monkeypatch, tmp_path, "ffuf")
    wordlists = tmp_path / "wordlists"
    wordlists.mkdir()
    (wordlists / "webcommon.txt").write_text("known\n", encoding="utf-8")
    monkeypatch.setattr(settings, "SCAN_WORKDIR", tmp_path / "scan")
    monkeypatch.setitem(settings.PATHS, "wordlists", wordlists)
    monkeypatch.setattr(engines.exec_control, "authorize_engine_targets",
                        lambda urls: [object() for _ in urls])
    captured = {}

    class _Proxy:
        proxy_url = "http://127.0.0.1:45679"

        def __init__(self, pinned):
            pass

        def env(self):
            return {"HTTP_PROXY": self.proxy_url, "NO_PROXY": ""}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr(engines.exec_control, "TargetProxyGuard", _Proxy)

    def fake_run(cmd, timeout, env=None, cwd=None):
        captured["cmd"] = cmd
        output_file = tmp_path / "scan" / "ffuf_out.json"
        output_file.write_text('{"results":[]}', encoding="utf-8")
        return _FakeProc()

    monkeypatch.setattr(engines, "_run", fake_run)
    assert engines.discover_content("http://127.0.0.1:8090", sid="ffuf-proxy") == []
    cmd = captured["cmd"]
    assert cmd[cmd.index("-x") + 1] == "http://127.0.0.1:45679"


def test_sqlmap_uses_explicit_target_proxy(monkeypatch, tmp_path):
    exe = _make_tool(monkeypatch, tmp_path, "sqlmap")
    monkeypatch.setattr(settings, "SCAN_WORKDIR", tmp_path / "scan")
    monkeypatch.setattr(engines.exec_control, "authorize_engine_targets",
                        lambda urls: [object() for _ in urls])
    captured = {}

    class _Proxy:
        proxy_url = "http://127.0.0.1:45680"

        def __init__(self, pinned):
            pass

        def env(self):
            return {"HTTP_PROXY": self.proxy_url, "NO_PROXY": ""}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr(engines.exec_control, "TargetProxyGuard", _Proxy)

    def fake_run(cmd, timeout, env=None, cwd=None):
        captured["cmd"] = cmd
        return _FakeProc()

    monkeypatch.setattr(engines, "_run", fake_run)
    assert engines.run_sqlmap(["http://127.0.0.1:8090/?id=1"], sid="sqlmap-proxy") == []
    cmd = captured["cmd"]
    assert cmd[cmd.index("--proxy") + 1] == "http://127.0.0.1:45680"


def test_sqlmap_heuristic_output_is_not_a_finding():
    output = ("[INFO] GET parameter 'id' might be vulnerable to XSS\n"
              "[INFO] heuristic test shows that GET parameter 'id' might be injectable")
    assert engines._sqlmap_confirmation_excerpt(output) is None


def test_sqlmap_confirmation_evidence_uses_actual_output_excerpt():
    output = ("[INFO] identified the following injection point(s) with 10 requests:\n"
              "Parameter: id (GET)\n"
              "Type: boolean-based blind\n")
    assert engines._sqlmap_confirmation_excerpt(output) == (
        "[INFO] identified the following injection point(s) with 10 requests:\n"
        "Parameter: id (GET)")


def test_sqlmap_heuristic_output_is_not_a_finding():
    output = ("[INFO] GET parameter 'id' might be vulnerable to XSS\n"
              "[INFO] heuristic test shows that GET parameter 'id' might be injectable")
    assert engines._sqlmap_confirmation_excerpt(output) is None


def test_sqlmap_confirmation_evidence_uses_actual_output_excerpt():
    output = ("[INFO] identified the following injection point(s) with 10 requests:\n"
              "Parameter: id (GET)\n"
              "Type: boolean-based blind\n")
    assert engines._sqlmap_confirmation_excerpt(output) == (
        "[INFO] identified the following injection point(s) with 10 requests:\n"
        "Parameter: id (GET)")


def test_sqlmap_uses_explicit_target_proxy(monkeypatch, tmp_path):
    exe = _make_tool(monkeypatch, tmp_path, "sqlmap")
    monkeypatch.setattr(settings, "SCAN_WORKDIR", tmp_path / "scan")
    monkeypatch.setattr(engines.exec_control, "authorize_engine_targets",
                        lambda urls: [object() for _ in urls])
    captured = {}

    class _Proxy:
        proxy_url = "http://127.0.0.1:45680"

        def __init__(self, pinned):
            pass

        def env(self):
            return {"HTTP_PROXY": self.proxy_url, "NO_PROXY": ""}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr(engines.exec_control, "TargetProxyGuard", _Proxy)

    def fake_run(cmd, timeout, env=None, cwd=None):
        captured["cmd"] = cmd
        return _FakeProc()

    monkeypatch.setattr(engines, "_run", fake_run)
    assert engines.run_sqlmap(["http://127.0.0.1:8090/?id=1"], sid="sqlmap-proxy") == []
    cmd = captured["cmd"]
    assert cmd[cmd.index("--proxy") + 1] == "http://127.0.0.1:45680"


def test_missing_engine_records_unavailable_not_completed(monkeypatch, tmp_path):
    recorded = []
    monkeypatch.setattr(engines.ui, "emit_data",
                        lambda kind, payload: recorded.append((kind, payload)))
    monkeypatch.setattr(engines, "_tool",
                        lambda key: tmp_path / f"{key}.missing.exe")
    monkeypatch.setattr(settings, "SCAN_WORKDIR", tmp_path)

    out = engines.run_nuclei_multi(["http://127.0.0.1:8090/"])
    assert out == []
    assert ("engines", {"Nuclei": "unavailable"}) in recorded
    assert not any(p.get("Nuclei") == "completed" for _, p in recorded)

    out = engines.probe_urls(["http://127.0.0.1:8090/"])
    assert out == []
    assert ("engines", {"httpx": "unavailable"}) in recorded
    assert not any(p.get("httpx") == "completed" for _, p in recorded)


def test_present_engine_records_completed(monkeypatch, tmp_path):
    exe = tmp_path / "nuclei.exe"
    exe.touch()
    monkeypatch.setattr(engines, "_tool", lambda key: exe)
    monkeypatch.setattr(settings, "SCAN_WORKDIR", tmp_path)
    monkeypatch.setitem(settings.PATHS, "templates", tmp_path / "templates")
    monkeypatch.setitem(settings.PATHS, "nuclei_cache", tmp_path / "nuclei_cache")
    monkeypatch.setattr(engines.exec_control, "authorize_engine_targets",
                        lambda urls: [object() for _ in urls])

    class _Proxy:
        proxy_url = "http://127.0.0.1:45681"

        def __init__(self, pinned):
            pass

        def env(self):
            return {"HTTP_PROXY": self.proxy_url, "NO_PROXY": ""}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr(engines.exec_control, "TargetProxyGuard", _Proxy)

    recorded = []
    monkeypatch.setattr(engines.ui, "emit_data",
                        lambda kind, payload: recorded.append((kind, payload)))
    captured = {}

    def fake_run(cmd, timeout, env=None, cwd=None):
        captured["cmd"] = cmd
        return _FakeProc()

    monkeypatch.setattr(engines, "_run", fake_run)

    out = engines.run_nuclei_multi(["http://127.0.0.1:8090/"])
    assert out == []
    assert ("engines", {"Nuclei": "completed"}) in recorded
    assert captured["cmd"][captured["cmd"].index("-proxy") + 1] == _Proxy.proxy_url


def test_session_engine_status_accumulates(monkeypatch):
    session = Session("rc-merge-test", "http://127.0.0.1:8090/")
    session.emit_data("engines", {"httpx": "completed"})
    session.emit_data("engines", {"Nuclei": "unavailable"})
    session.emit_data("engines", {"ffuf": "completed"})
    assert session.data["engines"] == {
        "httpx": "completed",
        "Nuclei": "unavailable",
        "ffuf": "completed",
    }

# ---------------------------------------------------------------------------
# Phase 2E W1 integration: engine env boundary is constructed, not inherited
# ---------------------------------------------------------------------------

def test_run_rejects_missing_env_records_containment_failure(monkeypatch):
    """env=None would inherit the parent process environment; _run must refuse it."""
    called = {"popen": 0}
    monkeypatch.setattr(engines.subprocess, "Popen", lambda *a, **k: called.__setitem__("popen", called["popen"] + 1))
    monkeypatch.setattr(engines, "_clear_run", lambda name: None)
    key = "httpx:w1-none"
    monkeypatch.setattr(engines, "_last_run_key", lambda name: key)
    record = {}
    monkeypatch.setattr(engines, "_LAST_RUN", record)

    out = engines._run(["httpx", "-version"], timeout=5, env=None, cwd=None)

    assert out is None
    assert called["popen"] == 0
    assert record[key]["containment_failed"] is True


def test_spawn_rejects_missing_env_before_any_process(monkeypatch):
    """The spawn seam itself must reject env=None (not only _run)."""
    called = {"popen": 0, "contained": 0}

    def fake_popen(*a, **k):
        called["popen"] += 1
        raise AssertionError("Popen must not be called when env is missing")

    def fake_contained(*a, **k):
        called["contained"] += 1
        raise AssertionError("contained launch must not be attempted when env is missing")

    monkeypatch.setattr(engines.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(pt, "create_contained_process", fake_contained)

    with pytest.raises(engines.EngineContainmentError) as ei:
        engines._spawn_engine_proc(["tool", "--version"], env=None, cwd=None)

    assert "env=None" in str(ei.value)
    assert called["popen"] == 0
    assert called["contained"] == 0


def test_spawn_rejects_ambient_provider_leak_in_env(monkeypatch):
    """A constructed env must not carry provider secrets into an engine child."""
    called = {"popen": 0, "contained": 0}
    monkeypatch.setattr(engines.subprocess, "Popen", lambda *a, **k: called.__setitem__("popen", called["popen"] + 1))
    monkeypatch.setattr(pt, "create_contained_process", lambda *a, **k: called.__setitem__("contained", called["contained"] + 1))

    bad_env = {"PATH": "C:\\Windows\\System32", "OPENAI_API_KEY": "sk-live"}
    with pytest.raises(engines.EngineContainmentError) as ei:
        engines._spawn_engine_proc(["tool", "--version"], env=bad_env, cwd=None)

    assert "invalid child environment" in str(ei.value)
    assert called["popen"] == 0
    assert called["contained"] == 0


def test_spawn_rejects_aegis_secret_leak_in_env(monkeypatch):
    called = {"popen": 0, "contained": 0}
    monkeypatch.setattr(engines.subprocess, "Popen", lambda *a, **k: called.__setitem__("popen", called["popen"] + 1))
    monkeypatch.setattr(pt, "create_contained_process", lambda *a, **k: called.__setitem__("contained", called["contained"] + 1))

    bad_env = {"PATH": "C:\\Windows\\System32", "AEGIS_LLM_API_KEY": "secret"}
    with pytest.raises(engines.EngineContainmentError):
        engines._spawn_engine_proc(["tool", "--version"], env=bad_env, cwd=None)

    assert called["popen"] == 0
    assert called["contained"] == 0


def test_safe_subprocess_env_constructs_validated_engine_env(monkeypatch):
    """The production env builder delegates to the single launch-env constructor."""
    from aegis.security import execution as exec_control
    from aegis.security import launch_env

    monkeypatch.setenv("OPENAI_API_KEY", "sk-ambient")
    monkeypatch.setenv("HTTP_PROXY", "http://ambient-proxy:8080")
    monkeypatch.setenv("PYTHONPATH", "C:\\evil")

    env = exec_control.safe_subprocess_env()

    # Constructed, not ambient.
    assert "OPENAI_API_KEY" not in env
    assert "HTTP_PROXY" not in env
    assert "HTTPS_PROXY" not in env
    assert "PYTHONPATH" not in env
    # OS allowlist keys may be present when they exist in parent.
    assert "PATH" in env
    # The result must satisfy the engine env validator (the same boundary _spawn uses).
    launch_env.validate_engine_env(env)


def test_safe_subprocess_env_proxy_is_explicit_not_ambient(monkeypatch):
    from aegis.security import execution as exec_control
    from aegis.security import launch_env

    monkeypatch.setenv("HTTP_PROXY", "http://ambient-proxy:8080")
    monkeypatch.setenv("HTTPS_PROXY", "http://ambient-proxy:8443")

    env = exec_control.safe_subprocess_env(proxy={
        "HTTP_PROXY": "http://127.0.0.1:9",
        "HTTPS_PROXY": "http://127.0.0.1:9",
        "NO_PROXY": "",
    })

    assert env.get("HTTP_PROXY") == "http://127.0.0.1:9"
    assert env.get("HTTPS_PROXY") == "http://127.0.0.1:9"
    # Ambient values must not win.
    assert env.get("HTTP_PROXY") != "http://ambient-proxy:8080"
    launch_env.validate_engine_env(env)


def test_run_uses_constructed_env_at_spawn_seam(monkeypatch, tmp_path):
    """The actual _run -> _spawn_engine_proc seam passes the constructed env to Popen."""
    from aegis.security import execution as exec_control

    captured = {}

    class FakeGuard:
        def __init__(self):
            self.closed = False
        def close(self):
            self.closed = True

    def fake_create(argv, *, stdout, stderr, popen_factory, **kw):
        guard = FakeGuard()
        proc = popen_factory(argv, stdout=stdout, stderr=stderr, creationflags=0)
        captured["proc_env"] = proc._env
        captured["guard"] = guard
        return SimpleNamespace(proc=proc, guard=guard)

    class FakeProc:
        def __init__(self, argv, *, env=None, **kw):
            self.pid = 4242
            self.returncode = 0
            self._env = env
            self.stdout = ""
            self.stderr = ""
        def communicate(self, timeout=None):
            return ("ok", "")
        def poll(self):
            return 0
        def wait(self, timeout=None):
            return 0
        def kill(self):
            return None
        def terminate(self):
            return None

    monkeypatch.setattr(pt, "create_contained_process", fake_create)
    monkeypatch.setattr(engines, "_clear_run", lambda name: None)
    monkeypatch.setattr(engines, "_LAST_RUN", {})
    monkeypatch.setenv("OPENAI_API_KEY", "sk-ambient")
    monkeypatch.setenv("HTTP_PROXY", "http://ambient-proxy:8080")

    env = exec_control.safe_subprocess_env(proxy={"HTTP_PROXY": "http://127.0.0.1:9"})
    # force subprocess.Popen used by factory to be FakeProc
    monkeypatch.setattr(engines.subprocess, "Popen", FakeProc)

    out = engines._run(["httpx", "-version"], timeout=5, env=env, cwd=str(tmp_path))

    assert out is not None
    assert out.returncode == 0
    assert captured["proc_env"].get("HTTP_PROXY") == "http://127.0.0.1:9"
    assert "OPENAI_API_KEY" not in captured["proc_env"]
    assert "PYTHONPATH" not in captured["proc_env"]
    assert captured["guard"].closed is True


def test_engine_child_env_excludes_home_and_userprofile(monkeypatch, tmp_path):
    """Production seam: HOME/USERPROFILE never reach the engine child."""
    from aegis.security import execution as exec_control

    captured = {}

    class FakeGuard:
        def close(self):
            pass

    class FakeProc:
        def __init__(self, argv, *, env=None, **kw):
            self.pid = 4242
            self.returncode = 0
            self._env = env
            self.stdout = ""
            self.stderr = ""

        def communicate(self, timeout=None):
            return ("ok", "")

        def poll(self):
            return 0

        def wait(self, timeout=None):
            return 0

        def kill(self):
            return None

        def terminate(self):
            return None

    def fake_create(argv, *, stdout, stderr, popen_factory, **kw):
        proc = popen_factory(argv, stdout=stdout, stderr=stderr, creationflags=0)
        captured["proc_env"] = proc._env
        return SimpleNamespace(proc=proc, guard=FakeGuard())

    monkeypatch.setattr(pt, "create_contained_process", fake_create)
    monkeypatch.setattr(engines.subprocess, "Popen", FakeProc)
    monkeypatch.setattr(engines, "_clear_run", lambda name: None)
    monkeypatch.setattr(engines, "_LAST_RUN", {})
    monkeypatch.setenv("HOME", "C:\\Users\\operator")
    monkeypatch.setenv("USERPROFILE", "C:\\Users\\operator")

    env = exec_control.safe_subprocess_env()
    assert "HOME" not in env
    assert "USERPROFILE" not in env

    out = engines._run(["httpx", "-version"], timeout=5, env=env, cwd=str(tmp_path))

    assert out is not None
    assert "HOME" not in captured["proc_env"]
    assert "USERPROFILE" not in captured["proc_env"]