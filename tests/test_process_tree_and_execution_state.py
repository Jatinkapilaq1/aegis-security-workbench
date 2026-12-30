"""WP-12: bounded child-process-tree termination and honest execution state.

F1-15: provider subprocesses (and their descendants) are terminated as a whole tree on
timeout/cancel — not only the root PID — so no orphan remains. The Windows Job Object
guard is best-effort and degrades safely where the OS API is unavailable.

BASE-010 (DOC-ONLY): pause/resume/retry remain honest stubs; the only supported control
is cooperative cancel at the next checkpoint with partial results preserved. Restored or
stopped executions are history-only. These invariants are asserted here so the limitation
cannot silently become a false availability claim.
"""
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from aegis.execution import EXECUTIONS, ExecutionController, CANCELED, PENDING
from aegis.fabric import process_tree as pt
from aegis.fabric.adapter import ProcessSupervisor
from aegis.web.driver import Session

_GRANDCHILD = (
    "import os,time,pathlib;"
    "pathlib.Path({pid_file!r}).write_text(str(os.getpid()));"
    "time.sleep(60)\n"
)
_PARENT = (
    "import os,subprocess,sys,time,pathlib;"
    "p=subprocess.Popen([sys.executable,'-c',{child!r}]);"
    "pathlib.Path({pid_file!r}).write_text(str(os.getpid()));"
    "time.sleep(60)\n"
)


def _alive(pid):
    return pt._pid_alive(pid)


def _spawn_tree(tmp_path):
    """Start a parent python that spawns a long-lived grandchild. Return (root, grandchild) PIDs."""
    root_pid_file = tmp_path / "root.pid"
    gc_pid_file = tmp_path / "gc.pid"
    child_code = _GRANDCHILD.format(pid_file=str(gc_pid_file))
    parent_code = _PARENT.format(child=child_code, pid_file=str(root_pid_file))
    proc = subprocess.Popen(
        [sys.executable, "-c", parent_code],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )

    def _wait(path):
        deadline = time.time() + 12
        while time.time() < deadline:
            if path.exists() and path.read_text(encoding="utf-8").strip():
                return int(path.read_text(encoding="utf-8").strip())
            time.sleep(0.05)
        raise AssertionError(f"timed out waiting for {path.name}")

    try:
        grandchild = _wait(gc_pid_file)
        root = _wait(root_pid_file)
        assert _alive(root) and _alive(grandchild), "spawned tree not alive"
        return proc, root, grandchild
    except Exception:
        try:
            pt.terminate_process_tree(proc.pid)
        except Exception:
            pass
        raise


def _assert_dead(pid):
    deadline = time.time() + 4
    while time.time() < deadline:
        if not _alive(pid):
            return
        time.sleep(0.05)
    raise AssertionError(f"pid {pid} still alive after tree termination")


# ---------------------------------------------------------------------------
# F1-15: real process-tree termination leaves no orphan
# ---------------------------------------------------------------------------
@pytest.mark.skipif(sys.platform == "darwin", reason="process-group signal semantics differ on macOS")
def test_terminate_tree_kills_grandchild(tmp_path):
    _proc, root, grandchild = _spawn_tree(tmp_path)
    ok = pt.terminate_process_tree(root)
    assert ok is True
    _assert_dead(root)
    _assert_dead(grandchild), "grandchild orphaned after tree termination"


@pytest.mark.skipif(sys.platform == "darwin", reason="process-group signal semantics differ on macOS")
def test_supervisor_terminate_all_reaps_tree(tmp_path):
    proc, root, grandchild = _spawn_tree(tmp_path)
    sup = ProcessSupervisor()
    sup.register_child(root)
    assert root in sup.registered_pids()
    results = sup.terminate_all()
    assert results[root] is True
    assert sup.registered_pids() == ()
    _assert_dead(grandchild)
    sup.assert_no_orphans()  # no lingering registered or failed PIDs
    sup.close()


def test_terminate_many_maps_each_root(tmp_path):
    proc, root, grandchild = _spawn_tree(tmp_path)
    try:
        results = pt.terminate_many([root])
        assert set(results) == {root}
        assert results[root] is True
        _assert_dead(grandchild)
    finally:
        try:
            pt.terminate_process_tree(proc.pid)
        except Exception:
            pass


def test_root_already_dead_is_not_a_failure():
    # A provider that exited on its own before cleanup is not an orphan leak.
    assert pt.terminate_process_tree(999999, root_already_dead=True) is True


# ---------------------------------------------------------------------------
# F1-15: provider lifecycle (cancel / timeout / normal completion / cleanup)
# ---------------------------------------------------------------------------
_PROVIDER = (
    "import subprocess,sys,time,pathlib;"
    "gc=pathlib.Path({gc!r});"
    "p=subprocess.Popen([sys.executable,'-c',{child!r}]);"
    "gc.write_text(str(p.pid));"
    "time.sleep(60)\n"
)


class _FileBackedCancel:
    """Cancellation becomes active once the provider's grandchild PID file appears."""

    def __init__(self, path):
        self._path = path

    @property
    def cancelled(self):
        return self._path.exists()


class _CountingSupervisor(ProcessSupervisor):
    def __init__(self):
        super().__init__()
        self.terminate_calls = 0
        self.close_calls = 0

    def terminate_all(self):
        self.terminate_calls += 1
        return super().terminate_all()

    def close(self):
        self.close_calls += 1
        super().close()


def _provider_tree(tmp_path):
    gc_pid = tmp_path / "provider_gc.pid"
    child = _GRANDCHILD.format(pid_file=str(gc_pid))
    script = tmp_path / "provider.py"
    script.write_text(_PROVIDER.format(gc=str(gc_pid), child=child), encoding="utf-8")
    return str(script), gc_pid


def _run_provider(script, gc_pid, *, timeout_s, cancel_token, supervisor):
    from aegis.fabric.orchestration import run_provider_exe

    return run_provider_exe(
        sys.executable, (sys.executable, script),
        timeout_s=timeout_s, max_output_bytes=1024,
        cancel_token=cancel_token, supervisor=supervisor,
    )


@pytest.mark.skipif(sys.platform == "darwin", reason="process-group signal semantics differ on macOS")
def test_cancel_terminates_provider_tree_and_closes_handle(tmp_path):
    script, gc_pid = _provider_tree(tmp_path)
    sup = _CountingSupervisor()
    rc, raw, started, interacted, terminal = _run_provider(
        script, gc_pid, timeout_s=15, cancel_token=_FileBackedCancel(gc_pid), supervisor=sup)
    assert started is True
    assert terminal == "INTERRUPTED"
    grandchild = int(gc_pid.read_text(encoding="utf-8"))
    _assert_dead(grandchild)
    assert sup.terminate_calls == 1, "tree must be terminated exactly once (no double kill)"
    assert sup.close_calls >= 1, "Job Object handle must close on every exit path"


@pytest.mark.skipif(sys.platform == "darwin", reason="process-group signal semantics differ on macOS")
def test_timeout_terminates_provider_tree(tmp_path):
    script, gc_pid = _provider_tree(tmp_path)
    sup = _CountingSupervisor()
    rc, raw, started, interacted, terminal = _run_provider(
        script, gc_pid, timeout_s=1, cancel_token=None, supervisor=sup)
    assert terminal == "TIMED_OUT"
    assert gc_pid.exists()
    _assert_dead(int(gc_pid.read_text(encoding="utf-8")))
    assert sup.terminate_calls == 1
    assert sup.close_calls >= 1


def test_normal_completion_closes_handle_without_tree_kill(tmp_path):
    script = tmp_path / "ok_provider.py"
    script.write_text("print('provider-ok')\n", encoding="utf-8")
    sup = _CountingSupervisor()
    rc, raw, started, interacted, terminal = _run_provider(
        str(script), tmp_path / "unused.pid", timeout_s=10, cancel_token=None, supervisor=sup)
    assert terminal is None and rc == 0
    assert b"provider-ok" in raw
    assert sup.terminate_calls == 0, "normal completion must not terminate a live tree"
    assert sup.close_calls >= 1


# ---------------------------------------------------------------------------
# F1-15: Job Object guard is best-effort and fails safe
# ---------------------------------------------------------------------------
def test_job_guard_noop_when_unavailable(monkeypatch):
    monkeypatch.setattr(pt, "IS_WINDOWS", False)
    guard = pt.JobObjectGuard()
    assert guard.available is False
    assert guard.assign(1234) is False
    assert guard.terminate_all() == 0
    guard.close()  # no-op, must not raise


def test_job_guard_context_manager_safe(monkeypatch):
    monkeypatch.setattr(pt, "IS_WINDOWS", False)
    with pt.JobObjectGuard() as guard:
        assert guard.available is False
        guard.assign(4321)
    # __exit__ closed without error


def test_supervisor_close_idempotent(monkeypatch):
    monkeypatch.setattr(pt, "IS_WINDOWS", False)
    sup = ProcessSupervisor()
    sup.close()
    sup.close()  # idempotent
    sup.assert_no_orphans()


def test_supervisor_orphan_failure_recorded(monkeypatch, tmp_path):
    # A termination that cannot confirm the root is dead is surfaced, not hidden.
    from aegis.fabric import adapter as adapter_mod

    monkeypatch.setattr(pt, "IS_WINDOWS", False)
    monkeypatch.setattr(adapter_mod, "terminate_process_tree", lambda pid, **kw: False)
    sup = ProcessSupervisor()
    sup.register_child(424242)
    sup.terminate_all()
    with pytest.raises(RuntimeError, match="orphan"):
        sup.assert_no_orphans()


# ---------------------------------------------------------------------------
# BASE-010: honest execution stubs and cooperative cancel (DOC-ONLY invariant)
# ---------------------------------------------------------------------------
def test_pause_resume_retry_are_honest_stubs():
    ctl = ExecutionController()
    messages = [ctl.pause(), ctl.resume(), ctl.retry(None)]
    for msg in messages:
        assert "isn't wired" in msg or "not available" in msg
    assert "next checkpoint" in messages[0]
    assert "keeping partial results" in messages[0]
    assert "Re-run" in messages[1] or "fresh" in messages[1]


def test_global_executions_stubs_unchanged():
    assert "isn't wired" in EXECUTIONS.pause()
    assert "isn't wired" in EXECUTIONS.resume()
    assert "isn't wired" in EXECUTIONS.retry(None)


def test_interrupt_pause_is_honest():
    from aegis.conversation.interrupt import InterruptManager

    ctl = InterruptManager()
    msg = ctl.pause()
    assert "isn't available" in msg
    assert "checkpoint" in msg
    assert "partial results" in msg


def test_cooperative_cancel_at_checkpoint_preserves_partials():
    s = Session("wp12-cooperative", "http://api-ai-test.test")
    s._append({"kind": "info", "text": "partial finding kept", "ts": time.time()})
    ctx = s.execution
    ctx.start()
    assert ctx.cancel(reason="operator stop") is True
    # The cooperative request is observed at the checkpoint, not instantly everywhere.
    assert ctx.checkpoint("stage-boundary") is True
    ctx.mark_canceled()
    assert ctx.state == CANCELED
    assert ctx.cancel_request_active() is False
    # Partial data survives; a stopped execution is history only.
    assert any(ev.get("text") == "partial finding kept" for ev in s.events)
    assert s.data.get("interrupted") is not True or ctx.is_canceled() is True


def test_restored_execution_is_history_only():
    # A reloaded session carries its execution state as history; it is never 'resumed'.
    s = Session("wp12-history", "http://api-ai-test.test")
    s.execution.start()
    s.execution.cancel(reason="stop")
    s.execution.mark_canceled()
    s.state = "done"
    payload = s.to_dict()
    assert payload.get("state") == "done"
    restored = Session.from_dict(payload) if hasattr(Session, "from_dict") else None
    if restored is not None:
        assert restored.execution.state in (CANCELED, PENDING)
        assert "isn't wired" in EXECUTIONS.resume()  # still cannot resume
