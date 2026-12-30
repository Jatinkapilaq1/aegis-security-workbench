"""Operation Sovereign: verification re-scan uses the contained engine launcher.

All launches in this suite are fakes. No real Nuclei binary, target, server,
network connection, or host-level control is used.
"""
from __future__ import annotations

import ast
import contextlib
import json
import subprocess
import time as time_module
from pathlib import Path
from types import SimpleNamespace

import pytest

from aegis.intel import engines, scanner
from aegis.security import launch_env
from config import settings

URL = "https://93.184.216.34/"
PROXY = {
    "HTTP_PROXY": "http://127.0.0.1:9",
    "HTTPS_PROXY": "http://127.0.0.1:9",
    "ALL_PROXY": "http://127.0.0.1:9",
    "NO_PROXY": "",
    "http_proxy": "http://127.0.0.1:9",
    "https_proxy": "http://127.0.0.1:9",
    "all_proxy": "http://127.0.0.1:9",
    "no_proxy": "",
}


class FakeGuard:
    def __init__(self):
        self.closed = False
        self.terminated = False

    def close(self):
        self.closed = True

    def terminate_all(self):
        self.terminated = True


class FakeProc:
    def __init__(self, stdout="", stderr="", returncode=0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode
        self.pid = 4242
        self.killed = False

    def communicate(self, timeout=None):
        return self.stdout, self.stderr

    def poll(self):
        return self.returncode

    def kill(self):
        self.killed = True

    def terminate(self):
        self.killed = True


@pytest.fixture
def isolated(monkeypatch, tmp_path):
    """Synthetic settings, pinned target, proxy and constructed child env."""
    monkeypatch.setattr(engines, "_LAST_RUN", {})
    exe = tmp_path / "nuclei.exe"
    exe.touch()
    (tmp_path / "templates").mkdir()
    (tmp_path / "cache").mkdir()
    monkeypatch.setitem(settings.PATHS, "nuclei", str(exe))
    monkeypatch.setitem(settings.PATHS, "templates", str(tmp_path / "templates"))
    monkeypatch.setitem(settings.PATHS, "nuclei_cache", str(tmp_path / "cache"))
    monkeypatch.setattr(settings, "SCAN_WORKDIR", tmp_path)

    pinned = SimpleNamespace(resolved_ip="93.184.216.34", hostname="93.184.216.34",
                             port=443, scheme="https", pinned_url=URL)
    monkeypatch.setattr(scanner.exec_control, "authorize_engine_targets",
                        lambda urls: [pinned for _ in urls])
    monkeypatch.setattr(scanner.exec_control, "validate_engine_argv",
                        lambda cmd, name, path=None: list(cmd))

    @contextlib.contextmanager
    def fake_proxy(targets):
        yield dict(PROXY)

    monkeypatch.setattr(scanner.exec_control, "engine_dns_proxy", fake_proxy)

    poisoned_parent = {
        "PATH": "C:\\Windows\\System32",
        "SYSTEMROOT": "C:\\Windows",
        "WINDIR": "C:\\Windows",
        "TEMP": str(tmp_path),
        "TMP": str(tmp_path),
        "HOME": "C:\\Users\\operator",
        "USERPROFILE": "C:\\Users\\operator",
        "OPENAI_API_KEY": "sk-ambient-poison",
        "HTTP_PROXY": "http://ambient.invalid:8080",
    }
    monkeypatch.setattr(
        scanner.exec_control, "safe_subprocess_env",
        lambda extra=None, proxy=None: launch_env.build_engine_env(
            parent=poisoned_parent, extra=extra, proxy=proxy))
    return tmp_path


def _patch_contained_spawn(monkeypatch, proc):
    """Replace only the OS-facing Popen/Job layer; keep _spawn_engine_proc real."""
    captured = {}
    guard = FakeGuard()

    def fake_popen(argv, *, env=None, cwd=None, stdin=None, **kwargs):
        captured.update(argv=list(argv), env=dict(env or {}), cwd=cwd,
                        stdin=stdin, kwargs=kwargs)
        proc._env = dict(env or {})
        return proc

    def fake_create(argv, *, stdout, stderr, popen_factory):
        captured["stdout_pipe"] = stdout
        captured["stderr_pipe"] = stderr
        created = popen_factory(argv, stdout=stdout, stderr=stderr, creationflags=0)
        return SimpleNamespace(proc=created, guard=guard, pid=created.pid,
                               mode="fake-contained", resume_previous_count=0)

    monkeypatch.setattr(engines, "subprocess", SimpleNamespace(
        PIPE=subprocess.PIPE, DEVNULL=subprocess.DEVNULL,
        TimeoutExpired=subprocess.TimeoutExpired,
        CompletedProcess=subprocess.CompletedProcess, Popen=fake_popen))
    # _spawn_engine_proc imports process_tree lazily (`from aegis.fabric import
    # process_tree as pt`), so patch the real module.
    import aegis.fabric.process_tree as process_tree

    monkeypatch.setattr(process_tree, "IS_WINDOWS", True)
    monkeypatch.setattr(process_tree, "create_contained_process", fake_create)
    return captured, guard


def test_scanner_has_no_direct_spawn_primitive():
    source = Path(scanner.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    forbidden = {"run", "Popen", "call", "check_output", "check_call", "system"}
    hits = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            hits += [a.name for a in node.names if a.name == "subprocess"]
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in forbidden:
                hits.append(node.func.attr)
    assert hits == []


def test_run_nuclei_uses_contained_launcher_and_parses_findings(isolated, monkeypatch):
    finding = {
        "template-id": "TEST-001", "matched-at": URL,
        "info": {"name": "Test finding", "description": "synthetic",
                 "severity": "medium", "tags": ["test"]},
        "matcher-name": "body", "type": "http", "host": "93.184.216.34",
        "timestamp": "2026-12-15T00:00:00Z",
    }
    proc = FakeProc(stdout=json.dumps(finding) + "\n", stderr="", returncode=0)
    captured, guard = _patch_contained_spawn(monkeypatch, proc)

    findings = scanner.run_nuclei(URL, tags=["test"], severity=["medium"], timeout=7)

    assert [f["template_id"] for f in findings] == ["TEST-001"]
    assert findings[0]["source"] == "Nuclei"
    assert captured["argv"][0].endswith("nuclei.exe")
    for flag in ("-u", "-jsonl", "-dr", "-lna", "-ni", "-auth=false", "-duc"):
        assert flag in captured["argv"]
    assert "-tags" in captured["argv"] and "test" in captured["argv"]
    assert captured["env"]["NUCLEI_CONFIG_DIR"].endswith("cache")
    assert captured["env"]["HTTP_PROXY"] == PROXY["HTTP_PROXY"]
    assert "HOME" not in captured["env"]
    assert "USERPROFILE" not in captured["env"]
    assert "OPENAI_API_KEY" not in captured["env"]
    assert "PYTHONPATH" not in captured["env"]
    assert Path(captured["cwd"]).is_relative_to(isolated.resolve())
    assert captured["stdin"] is subprocess.DEVNULL
    assert guard.closed is True
    assert guard.terminated is False
    assert engines._failure_status("Nuclei") == "failed"  # no failure recorded
    key = engines._last_run_key("Nuclei")
    assert engines._LAST_RUN[key]["exit_code"] == 0


def test_run_nuclei_empty_output_is_a_successful_empty_finding_set(isolated, monkeypatch):
    proc = FakeProc(stdout="\n  \n", stderr="", returncode=0)
    _patch_contained_spawn(monkeypatch, proc)
    assert scanner.run_nuclei(URL) == []
    assert engines._LAST_RUN[engines._last_run_key("Nuclei")]["exit_code"] == 0


@pytest.mark.parametrize("flag,detail", [
    ("containment_failed", "job object unavailable"),
    ("timed_out", "deadline exceeded"),
    ("canceled", "operator stop"),
    ("failed", "nuclei exited with status 2"),
])
def test_failed_scan_is_never_reported_as_zero_findings(
        isolated, monkeypatch, flag, detail):
    def fake_run(cmd, *, timeout, env, cwd):
        info = {"started": 0.0, "exit_code": None, "error": detail}
        if flag != "failed":
            info[flag] = True
        else:
            info["exit_code"] = 2
        engines._LAST_RUN[engines._last_run_key("Nuclei")] = info
        return None

    monkeypatch.setattr(engines, "_run", fake_run)
    with pytest.raises(scanner.NucleiExecutionError) as exc:
        scanner.run_nuclei(URL)
    assert flag in str(exc.value)
    assert detail in str(exc.value)
    assert engines._failure_status("Nuclei") in (flag, "failed")


def test_invalid_engine_environment_is_rejected_before_any_child(isolated, monkeypatch):
    monkeypatch.setattr(
        scanner.exec_control, "safe_subprocess_env",
        lambda extra=None, proxy=None: {"PATH": "x", "HOME": "C:\\Users\\operator"})
    calls = []

    def forbidden_create(*args, **kwargs):
        calls.append(True)
        raise AssertionError("contained launcher must not be reached with an invalid env")

    import aegis.fabric.process_tree as process_tree

    monkeypatch.setattr(process_tree, "IS_WINDOWS", True)
    monkeypatch.setattr(process_tree, "create_contained_process", forbidden_create)

    with pytest.raises(scanner.NucleiExecutionError, match="containment_failed"):
        scanner.run_nuclei(URL)
    assert calls == []
    assert engines._failure_status("Nuclei") == "containment_failed"


def test_timeout_and_cancellation_terminate_the_contained_tree(isolated, monkeypatch):
    class Canceled:
        def is_canceled(self):
            return True

    scenarios = []
    for kind in ("timed_out", "canceled"):
        with pytest.MonkeyPatch.context() as local:
            proc = FakeProc(stdout="", stderr="", returncode=0)
            _captured, guard = _patch_contained_spawn(local, proc)
            # engines._run uses time.monotonic() for deadline/remaining and
            # time.time() for started timestamps. Keep both deterministic.
            if kind == "timed_out":
                mono = iter([0.0, 2.0])  # deadline=1.0, remaining=-1.0 => timeout
            else:
                mono = iter([0.0, 0.0])  # deadline=1.0, remaining=1.0, then cancel
            local.setattr(engines, "time", SimpleNamespace(
                monotonic=lambda: next(mono), time=lambda: 0.0, sleep=lambda *_: None))
            if kind == "canceled":
                local.setattr(engines, "_current_cancel_event", lambda: Canceled())
            else:
                local.setattr(engines, "_current_cancel_event", lambda: None)
            with pytest.raises(scanner.NucleiExecutionError, match=kind):
                scanner.run_nuclei(URL, timeout=1)
            scenarios.append((kind, guard.terminated, guard.closed,
                              engines._failure_status("Nuclei")))

    assert scenarios == [
        ("timed_out", True, True, "timed_out"),
        ("canceled", True, True, "canceled"),
    ]


def test_nonzero_exit_preserves_detail_and_never_returns_empty(isolated, monkeypatch):
    proc = FakeProc(stdout="", stderr="scanner initialization failed", returncode=2)
    _patch_contained_spawn(monkeypatch, proc)
    with pytest.raises(scanner.NucleiExecutionError) as exc:
        scanner.run_nuclei(URL)
    assert "failed" in str(exc.value)
    assert "scanner initialization failed" in str(exc.value)
    assert engines._LAST_RUN[engines._last_run_key("Nuclei")]["exit_code"] == 2
