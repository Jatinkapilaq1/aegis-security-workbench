"""Phase 2E W4: process-tree teardown cannot be raced during process creation.

The failure mode this suite rules out is *post-resume assignment*: if a provider
is allowed to run before it is placed in the Job Object, it can spawn children in
the interval between ``CreateProcess`` and ``AssignProcessToJobObject``, and those
children are outside containment. The corrected order is:

    CREATE_SUSPENDED -> assign -> verify -> resume

so nothing can execute — and therefore no child can exist — before assignment.

Proofs (real local Windows processes only; no engine, target, or network):

``test_tree_is_in_job_and_reaped_by_handle_close_only``
    * the tree has not started at assign time and still has not started at resume
      time (a suspended process cannot spawn a child);
    * ``IsProcessInJob`` is true for the root, child and grandchild;
    * closing ONLY the job handle (KILL_ON_JOB_CLOSE) reaps all three;
    * liveness is creation-time aware, so a recycled PID cannot fake a survivor.

``test_forced_assignment_failure_creates_no_process``
    * a forced assignment failure aborts the never-resumed process and nothing
      in the tree ever executes.
"""
import json
import subprocess
import sys
import time

import pytest

from aegis.fabric import process_tree as pt

from . import tree_fixture as tf

pytestmark = pytest.mark.skipif(
    not tf.IS_WINDOWS, reason="Windows Job Object semantics")


def _cleanup_tree(out_dir, identities):
    for pid, ctime in identities.values():
        if tf.process_alive(pid, ctime):
            try:
                pt.terminate_process_tree(pid)
            except Exception:
                pass


def test_tree_is_in_job_and_reaped_by_handle_close_only(tmp_path, monkeypatch):
    out = tmp_path / "tree"
    out.mkdir()
    script = tf.write_tree_script(tmp_path)

    observed = {"events": []}
    original_assign = pt.JobObjectGuard.assign
    original_resume = pt._resume_main_thread

    def watched_assign(self, pid):
        observed["started_at_assign"] = tf.any_tree_member_started(out)
        observed["pid_at_assign"] = pid
        observed["ctime_at_assign"] = tf.process_creation_time(pid)
        observed["events"].append("assign")
        return original_assign(self, pid)

    def watched_resume(pid):
        observed["started_at_resume"] = tf.any_tree_member_started(out)
        observed["events"].append("resume")
        return original_resume(pid)

    monkeypatch.setattr(pt.JobObjectGuard, "assign", watched_assign)
    monkeypatch.setattr(pt, "_resume_main_thread", watched_resume)

    contained = pt.create_contained_process(
        (sys.executable, str(script), str(out), "0"))
    identities: dict[int, tuple[int, int | None]] = {}
    try:
        # The root was suspended for the whole assignment: no code ran, so no
        # member of the tree can exist yet.
        assert observed["events"] == ["assign", "resume"], (
            f"expected assign->resume sequence, got {observed['events']}")
        assert observed["started_at_assign"] is False, (
            "a tree member executed before assigned (post-resume assignment race)")
        assert observed["started_at_resume"] is False, (
            "a tree member executed before resume (suspended process spawned)")
        assert observed["pid_at_assign"] == contained.pid
        assert observed["ctime_at_assign"] is not None
        assert contained.guard.assigned_pids() == (contained.pid,)

        identities = tf.identities(out)

        # Win32 IsProcessInJob is true for every level, not just the root.
        for level, (pid, ctime) in identities.items():
            assert ctime is not None, f"level {level} creation time unreadable"
            assert contained.guard.contains(pid) is True, (
                f"level {level} (pid {pid}) escaped the job")

        # Close ONLY the handle. KILL_ON_JOB_CLOSE must reap every descendant.
        contained.guard.close_handle_only()
        for level, (pid, ctime) in identities.items():
            tf.assert_dead(pid, ctime)
    finally:
        try:
            contained.guard.close()
        except Exception:
            pass
        _cleanup_tree(out, identities)


def test_forced_assignment_failure_creates_no_process(tmp_path, monkeypatch):
    out = tmp_path / "tree"
    out.mkdir()
    script = tf.write_tree_script(tmp_path)
    created = {}

    def forced_assign(self, pid):
        return False

    original_popen = subprocess.Popen

    def watched_popen(*args, **kwargs):
        proc = original_popen(*args, **kwargs)
        created["pid"] = proc.pid
        created["ctime"] = tf.process_creation_time(proc.pid)
        return proc

    monkeypatch.setattr(pt.JobObjectGuard, "assign", forced_assign)
    monkeypatch.setattr(pt.subprocess, "Popen", watched_popen)

    with pytest.raises(pt.ContainmentFailure) as ei:
        pt.create_contained_process((sys.executable, str(script), str(out), "0"))

    assert ei.value.stage == "assign"
    time.sleep(0.5)
    assert tf.any_tree_member_started(out) is False, (
        "a tree member executed after a failed assignment")
    assert created, "the suspended root should have been created before assignment"
    tf.assert_dead(created["pid"], created.get("ctime"))


def test_identity_check_rejects_a_recycled_pid(tmp_path):
    """Negative control: a mismatched creation time is not the same process."""
    script = tf.write_tree_script(tmp_path)
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        pid = proc.pid
        real_ctime = tf.process_creation_time(pid)
        assert real_ctime is not None
        assert tf.process_alive(pid, real_ctime) is True
        # A different creation time models the PID having been recycled.
        assert tf.process_alive(pid, real_ctime + 1) is False
    finally:
        try:
            proc.kill()
            proc.wait(timeout=5)
        except Exception:
            pass
        tf.assert_dead(pid, real_ctime)
    assert script.exists()
