"""WP-12 remediation - pre-execution Windows Job Object containment.

The original defect was a launch order of Popen -> best-effort assign, with assignment
failure ignored. This suite proves the corrected order:

    CREATE_SUSPENDED -> verify breakaway locked -> assign -> verify -> resume

and that no provider instruction executes on any failure path. Deterministic failure
cases are mocked; real Windows behaviour uses isolated LOCAL python processes only
(no external targets, no scans). Non-Windows fallback is explicitly verified to carry
no Job Object guarantee.
"""
import subprocess
import sys
import time
from pathlib import Path

import pytest

from aegis.fabric import orchestration as orch
from aegis.fabric import process_tree as pt
from aegis.fabric.adapter import ProcessSupervisor

WINDOWS = sys.platform == "win32"


def _assert_dead(pid, timeout=4):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not pt._pid_alive(pid):
            return
        time.sleep(0.05)
    raise AssertionError(f"pid {pid} still alive")


def _wait_for(path, timeout=12):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if path.exists() and path.read_text(encoding="utf-8").strip():
            return path.read_text(encoding="utf-8").strip()
        time.sleep(0.05)
    raise AssertionError(f"timed out waiting for {path.name}")


def _marker_provider(marker):
    return (
        "import pathlib;"
        f"pathlib.Path({str(marker)!r}).write_text('EXECUTED',encoding='utf-8');"
        "print('provider-ok')\n"
    )


def _script(tmp_path, name, body):
    p = tmp_path / name
    p.write_text(body, encoding="utf-8")
    return str(p)


class _FakeProc:
    def __init__(self, pid=424242):
        self.pid = pid
        self.stdout = object()
        self.killed = False
        self.waited = False

    def kill(self):
        self.killed = True

    def wait(self, timeout=None):
        self.waited = True
        return 0


class _FakeGuard:
    def __init__(self, *, available=True, supported=True, assign_result=True,
                 breakaway_ok=True):
        self.available = available
        self.containment_supported = supported
        self._assign_result = assign_result
        self._breakaway_ok = breakaway_ok
        self.limitation_reason = "stub limitation"
        self.events = []

    def verify_breakaway_locked(self):
        self.events.append("verify")
        return self._breakaway_ok

    def assign(self, pid):
        self.events.append("assign")
        return self._assign_result

    def close(self):
        self.events.append("close")

    def terminate_all(self):
        self.events.append("terminate_all")
        return 0


# ---------------------------------------------------------------------------
# Deterministic mocked failure cases
# ---------------------------------------------------------------------------
def test_create_sequence_suspended_then_assign_then_resume(monkeypatch):
    calls = []
    guard = _FakeGuard()
    proc = _FakeProc()

    def factory(*args, **kwargs):
        calls.append(("popen", kwargs.get("creationflags")))
        return proc

    monkeypatch.setattr(pt, "_new_job_guard", lambda: guard)
    monkeypatch.setattr(pt, "_resume_main_thread", lambda pid: calls.append(("resume", pid)) or 1)

    result = pt.create_contained_process(("exe", "--secret=DO_NOT_ECHO"), popen_factory=factory)

    flags = calls[0][1]
    assert flags & pt.CREATE_SUSPENDED
    assert not flags & pt.CREATE_BREAKAWAY_FROM_JOB
    assert guard.events == ["verify", "assign", "verify"]
    assert calls[1][0] == "resume"
    assert result.mode == "windows-job-suspended"
    assert result.pid == proc.pid
    assert result.resume_previous_count == 1


@pytest.mark.parametrize("stage,mutator", [
    ("job_create", dict(available=False)),
    ("assign", dict(assign_result=False)),
    ("breakaway_flags", dict(breakaway_ok=False)),
    ("platform_limitation", dict(supported=False)),
])
def test_containment_failure_never_resumes_and_closes(monkeypatch, stage, mutator):
    guard = _FakeGuard(**mutator)
    proc = _FakeProc()
    resumed = []

    monkeypatch.setattr(pt, "_new_job_guard", lambda: guard)
    monkeypatch.setattr(pt, "_resume_main_thread", lambda pid: resumed.append(pid) or 1)

    with pytest.raises(pt.ContainmentFailure) as ei:
        pt.create_contained_process(("exe",), popen_factory=lambda *a, **k: proc)

    assert ei.value.stage == stage
    assert resumed == [], "provider must never be resumed after containment failure"
    # Stages before Popen never create a process; there is nothing to kill.
    if stage == "assign":
        assert proc.killed is True
        assert proc.waited is True
    assert "close" in guard.events or "terminate_all" in guard.events


def test_resume_failure_terminates_and_closes(monkeypatch):
    guard = _FakeGuard()
    proc = _FakeProc()
    monkeypatch.setattr(pt, "_new_job_guard", lambda: guard)
    monkeypatch.setattr(pt, "_resume_main_thread", lambda pid: None)

    with pytest.raises(pt.ContainmentFailure) as ei:
        pt.create_contained_process(("exe",), popen_factory=lambda *a, **k: proc)

    assert ei.value.stage == "resume"
    assert proc.killed is True
    assert proc.waited is True
    assert "close" in guard.events


def test_breakaway_creation_flag_is_rejected(monkeypatch):
    called = []
    monkeypatch.setattr(pt, "_new_job_guard", lambda: _FakeGuard())

    with pytest.raises(pt.ContainmentFailure) as ei:
        pt.create_contained_process(
            ("exe",), extra_creationflags=pt.CREATE_BREAKAWAY_FROM_JOB,
            popen_factory=lambda *a, **k: called.append(1),
        )
    assert ei.value.stage == "breakaway_request"
    assert called == []


def test_non_windows_containment_api_fails_closed(monkeypatch):
    monkeypatch.setattr(pt, "IS_WINDOWS", False)
    with pytest.raises(pt.ContainmentFailure) as ei:
        pt.create_contained_process(("exe",))
    assert ei.value.stage == "platform"


def test_diagnostics_never_leak_secret_material(monkeypatch):
    proc = _FakeProc()
    monkeypatch.setattr(pt, "_new_job_guard", lambda: _FakeGuard(assign_result=False))

    with pytest.raises(pt.ContainmentFailure):
        pt.create_contained_process(
            ("exe", "--api-key=SUPERSECRET123", "https://internal.example"),
            popen_factory=lambda *a, **k: proc)

    blob = repr(pt.containment_failure_log())
    assert "SUPERSECRET123" not in blob
    assert "internal.example" not in blob
    assert "assign" in blob


# ---------------------------------------------------------------------------
# Real local Windows process demonstrations
# ---------------------------------------------------------------------------
@pytest.mark.skipif(not WINDOWS, reason="Windows Job Object semantics")
def test_real_assignment_happens_before_any_provider_execution(monkeypatch, tmp_path):
    marker = tmp_path / "executed.marker"
    evidence = {}

    original_assign = pt.JobObjectGuard.assign
    original_resume = pt._resume_main_thread

    def watched_assign(self, pid):
        evidence["executed_at_assign"] = marker.exists()
        evidence["assigned_pid"] = pid
        evidence["order"] = evidence.get("order", []) + ["assign"]
        return original_assign(self, pid)

    def watched_resume(pid):
        evidence["order"] = evidence.get("order", []) + ["resume"]
        return original_resume(pid)

    monkeypatch.setattr(pt.JobObjectGuard, "assign", watched_assign)
    monkeypatch.setattr(pt, "_resume_main_thread", watched_resume)

    contained = pt.create_contained_process(
        (sys.executable, _script(tmp_path, "marker_provider.py", _marker_provider(marker))))
    try:
        _wait_for(marker)
        assert evidence["executed_at_assign"] is False, "provider ran before assignment"
        assert evidence["order"] == ["assign", "resume"]
        assert contained.guard.assigned_pids() == (contained.pid,)
        assert contained.guard.breakaway_locked is True
        assert contained.guard.verify_breakaway_locked() is True
        assert marker.read_text(encoding="utf-8") == "EXECUTED"
        assert contained.proc.wait(timeout=10) == 0
    finally:
        contained.guard.close()


@pytest.mark.skipif(not WINDOWS, reason="Windows Job Object semantics")
def test_real_forced_assignment_failure_never_executes(monkeypatch, tmp_path):
    marker = tmp_path / "must_not_exist.marker"
    captured = {}

    def forced_assign(self, pid):
        captured["pid"] = pid
        return False

    monkeypatch.setattr(pt.JobObjectGuard, "assign", forced_assign)
    rc, raw, started, interacted, terminal = orch.run_provider_exe(
        sys.executable,
        (sys.executable, _script(tmp_path, "provider.py", _marker_provider(marker))),
        timeout_s=10, max_output_bytes=1024, cancel_token=None,
        supervisor=ProcessSupervisor(),
    )

    assert (rc, raw, started, interacted, terminal) == (-1, b"", False, False, "FAILED")
    time.sleep(1.0)
    assert not marker.exists(), "provider executed despite failed assignment"
    assert "pid" in captured
    _assert_dead(captured["pid"])


@pytest.mark.skipif(not WINDOWS, reason="Windows Job Object semantics")
def test_real_forced_job_creation_failure_never_executes(monkeypatch, tmp_path):
    marker = tmp_path / "must_not_exist.marker"
    captured = {}

    class _UnavailableGuard:
        available = False
        containment_supported = False
        limitation_reason = "forced creation failure"

        def verify_breakaway_locked(self):
            return False

        def close(self):
            pass

    original_popen = subprocess.Popen

    def watched_popen(*args, **kwargs):
        proc = original_popen(*args, **kwargs)
        captured["pid"] = proc.pid
        return proc

    monkeypatch.setattr(pt, "_new_job_guard", lambda: _UnavailableGuard())
    monkeypatch.setattr(pt.subprocess, "Popen", watched_popen)

    rc, raw, started, interacted, terminal = orch.run_provider_exe(
        sys.executable,
        (sys.executable, _script(tmp_path, "provider.py", _marker_provider(marker))),
        timeout_s=10, max_output_bytes=1024, cancel_token=None,
        supervisor=ProcessSupervisor(),
    )

    assert (rc, raw, started, interacted, terminal) == (-1, b"", False, False, "FAILED")
    time.sleep(1.0)
    assert not marker.exists(), "provider executed despite failed job creation"
    # Fail-closed at the earliest point: job creation failed BEFORE any Popen call.
    assert captured == {}, "no provider process may exist when job creation fails"


@pytest.mark.skipif(not WINDOWS, reason="Windows Job Object semantics")
def test_real_nested_child_terminated_by_job_only(tmp_path):
    root_marker = tmp_path / "root.pid"
    gc_marker = tmp_path / "gc.pid"
    child = (
        "import pathlib,time;"
        f"pathlib.Path({str(gc_marker)!r}).write_text(str(__import__('os').getpid()));"
        "time.sleep(30)\n"
    )
    body = (
        "import pathlib,subprocess,sys,time;"
        f"p=subprocess.Popen([sys.executable,'-c',{child!r}]);"
        f"pathlib.Path({str(root_marker)!r}).write_text(str(p.pid));"
        "time.sleep(30)\n"
    )
    script = _script(tmp_path, "nested_provider.py", body)

    contained = pt.create_contained_process((sys.executable, script))
    try:
        gc_pid = int(_wait_for(gc_marker))
        root_pid = int(_wait_for(root_marker))
        # No taskkill, no terminate_process_tree: only the Job Object is used.
        assert contained.guard.terminate_all() > 0
        _assert_dead(gc_pid)
        _assert_dead(root_pid)
        assert contained.guard.terminate_all() == 0  # double-termination protection
    finally:
        contained.guard.close()


@pytest.mark.skipif(not WINDOWS, reason="Windows Job Object semantics")
def test_real_kill_on_close_reaps_descendants(tmp_path):
    root_marker = tmp_path / "root.pid"
    gc_marker = tmp_path / "gc.pid"
    child = (
        "import os,pathlib,time;"
        f"pathlib.Path({str(gc_marker)!r}).write_text(str(os.getpid()));"
        "time.sleep(30)\n"
    )
    body = (
        "import os,pathlib,subprocess,sys,time;"
        f"p=subprocess.Popen([sys.executable,'-c',{child!r}]);"
        f"pathlib.Path({str(root_marker)!r}).write_text(str(p.pid));"
        "time.sleep(30)\n"
    )
    script = _script(tmp_path, "koc_provider.py", body)

    contained = pt.create_contained_process((sys.executable, script))
    gc_pid = int(_wait_for(gc_marker))
    root_pid = int(_wait_for(root_marker))
    # Close ONLY the handle: KILL_ON_JOB_CLOSE must reap every descendant.
    contained.guard.close_handle_only()
    _assert_dead(gc_pid)
    _assert_dead(root_pid)


@pytest.mark.skipif(not WINDOWS, reason="Windows Job Object semantics")
def test_real_breakaway_attempt_is_rejected_or_contained(tmp_path):
    """A breakaway request must never produce an uncontained live process.

    Windows may either reject CREATE_BREAKAWAY_FROM_JOB with an OSError or allow the
    CreateProcess call while silently keeping the child inside the breakaway-locked job.
    Both outcomes are acceptable only if no uncontained child survives.
    """
    result = tmp_path / "breakaway.result"
    child = "import time;time.sleep(20)\n"
    body = f"""
import pathlib, subprocess, sys, time
child = {child!r}
result_path = {str(result)!r}
try:
    p = subprocess.Popen([sys.executable, '-c', child], creationflags=0x01000000)
    outcome = 'BREAKAWAY_ALLOWED|' + str(p.pid)
except OSError:
    outcome = 'BREAKAWAY_BLOCKED|'
pathlib.Path(result_path).write_text(outcome, encoding='utf-8')
time.sleep(30)
"""
    script = _script(tmp_path, "breakaway_provider.py", body)

    contained = pt.create_contained_process((sys.executable, script))
    outcome = "NOT_OBSERVED"
    child_pid = ""
    try:
        assert contained.guard.breakaway_locked is True
        assert contained.guard.verify_breakaway_locked() is True
        assert contained.guard.contains(contained.pid) is True

        value = _wait_for(result)
        outcome, child_pid = (value.split("|", 1) + [""])[:2]
        if outcome == "BREAKAWAY_BLOCKED":
            assert child_pid == ""
        elif outcome == "BREAKAWAY_ALLOWED":
            assert child_pid.isdigit(), f"missing child pid in result: {value}"
            # The OS may keep the child in the job even though the creation call succeeded.
            # Containment, not the return code, is the required guarantee.
            assert contained.guard.contains(int(child_pid)) is True, (
                f"breakaway child escaped containment: {value}")
        else:
            raise AssertionError(f"unknown breakaway outcome: {value}")

        # Terminate using ONLY the Job Object: both provider and any breakaway child die.
        assert contained.guard.terminate_all() > 0
        _assert_dead(contained.pid)
        if child_pid.isdigit():
            _assert_dead(int(child_pid))
    finally:
        contained.guard.close()
        if child_pid.isdigit():
            pt.terminate_process_tree(int(child_pid))


@pytest.mark.skipif(not WINDOWS, reason="Windows Job Object semantics")
def test_real_normal_completion_closes_all_handles(tmp_path):
    marker = tmp_path / "executed.marker"
    script = _script(tmp_path, "ok_provider.py", _marker_provider(marker))
    before = len(pt.containment_failure_log())

    class _Counting(ProcessSupervisor):
        def __init__(self):
            super().__init__()
            self.close_calls = 0

        def close(self):
            self.close_calls += 1
            super().close()

    sup = _Counting()
    rc, raw, started, interacted, terminal = orch.run_provider_exe(
        sys.executable, (sys.executable, script), timeout_s=10,
        max_output_bytes=1024, cancel_token=None, supervisor=sup,
    )
    assert terminal is None and rc == 0 and started is True
    assert b"provider-ok" in raw
    assert marker.exists()
    assert sup.close_calls >= 1
    assert len(pt.containment_failure_log()) == before


def test_non_windows_path_fails_closed_without_uncontained_fallback(monkeypatch, tmp_path):
    """S5: a non-Windows/uncontainable path must fail closed, never fall back.

    The previous expectation asserted a plain-Popen fallback, which conflicts
    with the mandated "no uncontained subprocess fallback" boundary. This test
    now locks the fail-closed behavior instead.
    """
    marker = tmp_path / "executed.marker"
    script = _script(tmp_path, "fallback_provider.py", _marker_provider(marker))

    def forbidden(*args, **kwargs):
        raise AssertionError("non-Windows path must not use Job Object containment")

    monkeypatch.setattr(orch, "IS_WINDOWS", False)
    monkeypatch.setattr(orch, "create_contained_process", forbidden)

    rc, raw, started, interacted, terminal = orch.run_provider_exe(
        sys.executable, (sys.executable, script), timeout_s=10,
        max_output_bytes=1024, cancel_token=None, supervisor=ProcessSupervisor(),
    )
    assert rc == -1
    assert started is False
    assert interacted is False
    assert terminal == "FAILED"
    assert not marker.exists()
