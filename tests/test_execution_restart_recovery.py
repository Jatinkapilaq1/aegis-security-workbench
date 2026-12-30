"""Execution reliability + restart recovery regressions (safe, non-tenancy surface).

Locks the concrete defect fixes of this pass:

1. Terminal executions consume un-honored stop requests (no token leak).
2. Restored RUNNING/PENDING executions resolve to canceled-by-restart, never success.
3. Every Session.start() creates a fresh execution; a live thread refuses a double start.
4. Registry._load repairs crashed runs honestly AND durably (idempotent).
5. Registry._prune is durable (files + workdirs) and the negative-slice edge is safe.
6. Engine outcome records and cancellation polling are RUN-scoped (execution_id), so a
   re-run never reads or clobbers another run's outcome/token; the bare-engine legacy
   seam is preserved.
7. Engine timeout records `timed_out` (not `failed`, never `completed`) and terminates
   the WHOLE process tree — including a grandchild that outlives the root holding the
   output pipes — within a bound.
8. Artifact ready() writes the payload FIRST: a write failure marks `error`, never a
   ready manifest without content; payload writes are atomic.
9. Projection artifacts dedupe on content (envelope.derived_at excluded); real content
   changes still mint a new version.
10. Orphan scan-workdir sweep keeps known sessions and stray files; the server lifespan
    only sweeps when SCAN_WORKDIR is inside the owned DATA_DIR.
11. A restored interrupted run is report-ineligible; a completed run stays eligible.

No tenancy module, no product database, no full-suite discovery. Storage is isolated by
conftest (AEGIS_DATA_DIR) and per-test PATHS/SCAN_WORKDIR monkeypatches.
"""
import json
import os
import shutil
import sys
import threading
import time
import uuid

import pytest

from config import settings
from aegis.artifacts import ArtifactRegistry
from aegis.execution import (ExecutionContext, EXECUTIONS, CancellationToken,
                             RUNNING, PENDING, CANCEL_REQUESTED, CANCELED, DONE)
from aegis.intel import engines
from aegis.observability.trace import (get_execution_id, set_session_id,
                                       reset_session_id, set_execution_id,
                                       reset_execution_id)
from aegis.reporting import eligibility
from aegis.web import driver
from aegis.web.driver import Session, Registry, persist


# ---------------------------------------------------------------------------
# 1. Terminal token discipline
# ---------------------------------------------------------------------------
def test_complete_consumes_unhonored_stop_request():
    ctx = ExecutionContext(session_id="token-discipline")
    ctx.start()
    ctx.cancel(reason="never honored at a checkpoint")
    assert ctx.cancel_request_active() is True
    ctx.complete(DONE)
    assert ctx.state == DONE
    assert ctx.cancel_request_active() is False
    assert ctx.finished_at


# ---------------------------------------------------------------------------
# 2. Honest restore mapping
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("live_state", [RUNNING, PENDING])
def test_from_dict_live_states_resolve_to_canceled_by_restart(live_state):
    ctx = ExecutionContext(session_id="restore-live")
    ctx.state = live_state
    ctx.cancellation_token.cancel()
    restored = ExecutionContext.from_dict(ctx.to_dict(), session_id="restore-live")
    assert restored.state == CANCELED
    assert restored.metadata.get("cancel_reason") == "interrupted by restart"
    assert restored.cancel_request_active() is False
    assert restored.is_canceled() is True


def test_from_dict_preserves_existing_cancel_reason():
    ctx = ExecutionContext(session_id="restore-reason")
    ctx.cancel(reason="operator stop before crash")
    ctx.state = RUNNING  # crashed while the request was pending
    restored = ExecutionContext.from_dict(ctx.to_dict())
    assert restored.state == CANCELED
    assert restored.metadata.get("cancel_reason") == "operator stop before crash"


def test_from_dict_terminal_states_preserved():
    for state in (DONE, CANCELED):
        ctx = ExecutionContext(session_id="restore-terminal")
        ctx.state = state
        restored = ExecutionContext.from_dict(ctx.to_dict())
        assert restored.state == state
    ctx = ExecutionContext(session_id="restore-requested")
    ctx.state = CANCEL_REQUESTED
    restored = ExecutionContext.from_dict(ctx.to_dict())
    assert restored.state == CANCELED
    assert restored.cancel_request_active() is False


# ---------------------------------------------------------------------------
# 3. Fresh execution per run + double-start guard
# ---------------------------------------------------------------------------
def test_start_creates_fresh_execution_per_run(monkeypatch):
    seen = []

    def fake_run():
        seen.append(get_execution_id())

    monkeypatch.setattr(driver.agent, "run", fake_run)
    s = Session("fresh-run", "http://fresh-run.test")
    ctx0 = s.execution
    s.start()
    s.thread.join(5)
    assert not s.thread.is_alive()
    assert s.state == "done"
    ctx1 = s.execution
    assert ctx1 is not ctx0, "a re-run must get a fresh execution context"
    assert ctx1.state == DONE
    assert seen == [ctx1.execution_id], "engine work binds to the exact run"
    # A stale stop request on the finished run must not leak into the next run.
    ctx1.cancel(reason="stale after terminal")
    s.start()
    s.thread.join(5)
    ctx2 = s.execution
    assert ctx2 is not ctx1
    assert ctx2.cancel_request_active() is False
    assert ctx2.state == DONE
    assert seen == [ctx1.execution_id, ctx2.execution_id]


def test_start_refused_while_thread_alive(monkeypatch):
    entered = threading.Event()
    release = threading.Event()

    def fake_run():
        entered.set()
        release.wait(5)

    monkeypatch.setattr(driver.agent, "run", fake_run)
    s = Session("double-start", "http://double-start.test")
    s.start()
    assert entered.wait(5)
    with pytest.raises(RuntimeError):
        s.start()
    release.set()
    s.thread.join(5)
    assert s.state == "done"


# ---------------------------------------------------------------------------
# 4. Restart repair is honest, durable, idempotent (+ report eligibility)
# ---------------------------------------------------------------------------
def test_load_repairs_interrupted_run_and_persists(monkeypatch, tmp_path):
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    paths = dict(settings.PATHS)
    paths["sessions"] = sessions
    monkeypatch.setattr(settings, "PATHS", paths)

    s = Session("crashed-run", "http://crashed-run.test")
    s.state = "running"
    s.execution.start()
    s.data["findings"] = [{"name": "partial", "severity": "low"}]
    assert persist(s) is True

    reg = Registry()
    got = reg.get("crashed-run")
    assert got is not None
    assert got.state == "done"
    assert got.data.get("interrupted") is True
    assert got.execution.state == CANCELED
    assert got.execution.metadata.get("cancel_reason") == "interrupted by restart"
    assert sum(ev.get("kind") == "interrupted" for ev in got.events) == 1
    # partial results survive the repair
    assert got.data.get("findings") == [{"name": "partial", "severity": "low"}]

    # The repair is durable: the on-disk record never claims a live run again.
    raw = json.loads((sessions / "crashed-run.json").read_text(encoding="utf-8"))
    assert raw["state"] == "done"
    assert raw["data"]["interrupted"] is True
    assert raw["execution"]["state"] == CANCELED

    # Idempotent: a second load adds no further interrupted events.
    reg2 = Registry()
    got2 = reg2.get("crashed-run")
    assert sum(ev.get("kind") == "interrupted" for ev in got2.events) == 1

    # A restored interrupted run is NOT reportable ...
    ok, reason = eligibility.can_generate_report(got2)
    assert ok is False
    assert reason

    # ... while a genuinely completed run stays reportable (zero findings allowed).
    done = Session("completed-run", "http://completed-run.test")
    done.state = "done"
    done.execution.complete(DONE)
    assert persist(done) is True
    reg3 = Registry()
    ok, reason = eligibility.can_generate_report(reg3.get("completed-run"))
    assert ok is True, reason


# ---------------------------------------------------------------------------
# 5. Durable pruning + negative-slice edge
# ---------------------------------------------------------------------------
def test_prune_is_durable_and_negative_slice_safe(monkeypatch, tmp_path):
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    scan = tmp_path / "scan"
    scan.mkdir()
    paths = dict(settings.PATHS)
    paths["sessions"] = sessions
    monkeypatch.setattr(settings, "PATHS", paths)
    monkeypatch.setattr(settings, "SCAN_WORKDIR", scan)

    reg = Registry()
    reg.sessions = {}
    now = time.time()
    for i in range(13):
        s = Session(f"prune{i:02d}", f"http://prune{i}.test")
        s.state = "done"
        s.created_at = now - (13 - i)
        assert persist(s) is True
        (scan / s.sid).mkdir()
        (scan / s.sid / "tmp.txt").write_text("x", encoding="utf-8")
        reg.sessions[s.sid] = s
    reg._prune()
    assert len(reg.sessions) == 6
    kept = set(reg.sessions)
    assert kept == {f"prune{i:02d}" for i in range(7, 13)}, "newest finished survive"
    for i in range(13):
        sid = f"prune{i:02d}"
        if sid in kept:
            assert (sessions / f"{sid}.json").exists()
            assert (scan / sid).exists()
        else:
            assert not (sessions / f"{sid}.json").exists(), \
                "pruned session must not resurrect from disk on restart"
            assert not (scan / sid).exists(), "pruned session workdir must go too"

    # Negative-slice edge: >12 sessions but fewer than 6 finished -> drop NOTHING
    # (the old negative slice deleted the newest finished records instead).
    reg2 = Registry()
    reg2.sessions = {}
    for i in range(8):
        s = Session(f"negpend{i}", "http://negpend.test")
        s.state = "pending"
        reg2.sessions[s.sid] = s
    done_sids = []
    for i in range(5):
        s = Session(f"negdone{i}", "http://negdone.test")
        s.state = "done"
        s.created_at = now - (5 - i)
        assert persist(s) is True
        reg2.sessions[s.sid] = s
        done_sids.append(s.sid)
    reg2._prune()
    for sid in done_sids:
        assert sid in reg2.sessions
        assert (sessions / f"{sid}.json").exists()


# ---------------------------------------------------------------------------
# 6. Run-scoped engine outcomes + cancellation tokens
# ---------------------------------------------------------------------------
def test_last_run_and_token_are_run_scoped():
    s = Session("runscope", "http://runscope.test")
    ctx1 = s.execution
    EXECUTIONS.attach(s)
    t_sid = set_session_id(s.sid)
    t_eid = set_execution_id(ctx1.execution_id)
    try:
        key1 = engines._last_run_key("httpx")
        assert key1 == (s.sid, ctx1.execution_id, "httpx")
        engines._LAST_RUN[key1] = {"started": 0.0, "exit_code": 0}
        assert engines._current_cancel_event() is ctx1.cancellation_token
    finally:
        reset_execution_id(t_eid)
        reset_session_id(t_sid)

    # A newer run attaches a newer execution for the SAME session.
    ctx2 = ExecutionContext(session_id=s.sid)
    s.execution = ctx2
    EXECUTIONS.attach(s)
    ctx1.cancel(reason="stale request on the older run")
    t_sid = set_session_id(s.sid)
    t_eid = set_execution_id(ctx2.execution_id)
    try:
        key2 = engines._last_run_key("httpx")
        assert key2 != key1
        # The older run's outcome is untouched and unreadable from the newer run.
        assert engines._LAST_RUN[key1]["exit_code"] == 0
        assert engines._failure_status("httpx") == "failed"
        # The newer run polls its OWN token, not the older run's canceled one.
        assert engines._current_cancel_event() is ctx2.cancellation_token
        assert engines._current_cancel_event().is_canceled() is False
    finally:
        reset_execution_id(t_eid)
        reset_session_id(t_sid)

    # Legacy fallback: session_id only -> the session's latest execution.
    t_sid = set_session_id(s.sid)
    try:
        assert engines._current_cancel_event() is ctx2.cancellation_token
        assert engines._last_run_key("httpx") == (s.sid, ctx2.execution_id, "httpx")
    finally:
        reset_session_id(t_sid)

    # No context at all -> bare engine name (pinned legacy seam).
    assert engines._last_run_key("httpx") == "httpx"
    engines._LAST_RUN.pop(key1, None)
    engines._LAST_RUN.pop(key2, None)


# ---------------------------------------------------------------------------
# 7. Timeout honesty + whole-tree termination (pipe-holding grandchild)
# ---------------------------------------------------------------------------
def _contained_test_env():
    from aegis.security.launch_env import build_engine_env
    # Minimal validated env; no ambient credential inheritance.
    return build_engine_env(parent=os.environ, extra=None, proxy=None)


def _contained_test_cwd():
    return os.getcwd()


def test_legacy_path_timeout_records_timed_out():
    result = engines._run([sys.executable, "-c", "import time; time.sleep(30)"],
                          timeout=0.5, env=_contained_test_env(), cwd=_contained_test_cwd())
    assert result is None
    key = engines._last_run_key("python")
    try:
        assert engines._LAST_RUN.get(key, {}).get("timed_out") is True
        assert engines._failure_status("python") == "timed_out"
    finally:
        engines._LAST_RUN.pop(key, None)


def test_timeout_kills_pipe_holding_grandchild(tmp_path):
    from aegis.fabric import process_tree as pt

    pidfile = tmp_path / "gc.pid"
    grand = tmp_path / "grand.py"
    grand.write_text(
        "import os, time\n"
        f"with open({str(pidfile)!r}, 'w', encoding='utf-8') as f:\n"
        "    f.write(str(os.getpid()))\n"
        "time.sleep(60)\n", encoding="utf-8")
    root = tmp_path / "root.py"
    root.write_text(
        "import subprocess, sys, time\n"
        f"subprocess.Popen([sys.executable, {str(grand)!r}])\n"
        "time.sleep(0.4)\n", encoding="utf-8")

    gpid = None
    try:
        started = time.monotonic()
        result = engines._run([sys.executable, str(root)], timeout=2.0,
                              env=_contained_test_env(), cwd=_contained_test_cwd(),
                              cancel_event=CancellationToken())
        elapsed = time.monotonic() - started
        assert result is None
        key = engines._last_run_key("python")
        assert engines._LAST_RUN.get(key, {}).get("timed_out") is True
        assert engines._failure_status("python") == "timed_out"
        engines._LAST_RUN.pop(key, None)
        # Bounded: deadline + bounded drain, never an indefinite hang.
        assert elapsed < 20, f"timeout path took {elapsed:.1f}s"

        deadline = time.time() + 5
        while time.time() < deadline and not pidfile.exists():
            time.sleep(0.05)
        assert pidfile.exists(), "grandchild never started"
        gpid = int(pidfile.read_text(encoding="utf-8").strip())
        deadline = time.time() + 8
        while time.time() < deadline and pt._pid_alive(gpid):
            time.sleep(0.1)
        assert not pt._pid_alive(gpid), \
            "pipe-holding grandchild orphaned after engine timeout"
    finally:
        if gpid is not None and pt._pid_alive(gpid):
            pt.terminate_process_tree(gpid)


def test_dead_root_descendants_are_reachable():
    """A dead root cannot anchor taskkill /T; snapshot enumeration must still find
    the live grandchild (the root-exited-but-pipes-held defect)."""
    from aegis.fabric import process_tree as pt

    assert pt.terminate_process_tree(999999, root_already_dead=True) is True
    assert pt._descendant_pids(999999) == []


# ---------------------------------------------------------------------------
# 8. Artifact integrity: payload-before-ready, atomic writes
# ---------------------------------------------------------------------------
def test_ready_failure_marks_error_not_ready(tmp_path, monkeypatch):
    reg = ArtifactRegistry(tmp_path / "arts")
    rec = reg.start("s1", "attack_path")

    def boom(_rec, _payload):
        raise OSError("disk full")

    monkeypatch.setattr(reg, "_write_payload", boom)
    with pytest.raises(OSError):
        reg.ready(rec["id"], payload={"x": 1})
    got = reg.get(rec["id"])
    assert got["status"] == "error"
    assert "payload write failed" in got["error"]
    assert reg.load_payload(rec["id"]) is None
    raw = json.loads(reg.registry_path.read_text(encoding="utf-8"))
    assert raw["artifacts"][rec["id"]]["status"] == "error"


def test_payload_write_is_atomic(tmp_path, monkeypatch):
    reg = ArtifactRegistry(tmp_path / "arts")
    rec = reg.create("s1", "attack_path", {"steps": [1]})
    p = reg.serve_path(rec["id"])
    assert p is not None
    assert json.loads(p.read_text(encoding="utf-8")) == {"steps": [1]}
    assert [f.name for f in p.parent.iterdir()] == [p.name]

    real_replace = os.replace

    def fail_replace(src, dst):
        # Only the PAYLOAD replace fails; the registry's own atomic save still works.
        if str(dst).endswith("v2.json"):
            raise OSError("replace refused")
        return real_replace(src, dst)

    monkeypatch.setattr("aegis.artifacts.os.replace", fail_replace)
    rec2 = reg.start("s1", "attack_path")
    with pytest.raises(OSError):
        reg.ready(rec2["id"], payload={"steps": [2]})
    assert reg.get(rec2["id"])["status"] == "error"
    assert not (p.parent / "v2.json").exists(), "torn payload must never land"
    assert [f.name for f in p.parent.iterdir()] == [p.name], "staging file cleaned up"


# ---------------------------------------------------------------------------
# 9. Projection dedupe on content (derived_at excluded)
# ---------------------------------------------------------------------------
def test_projection_dedupe_ignores_derived_at(tmp_path, monkeypatch):
    arts = ArtifactRegistry(tmp_path / "arts")
    monkeypatch.setattr("aegis.artifacts.REGISTRY", arts)
    s = Session("dedupe", "http://dedupe.test")
    payload = {"evidence": [], "capped": False,
               "envelope": {"derived_at": 1000.0, "snapshot": {"findings": 1}}}
    driver._publish_artifacts(s, "evidence", payload)
    latest = arts.latest(s.sid, "evidence_index")
    assert latest["version"] == 1
    assert latest.get("content_hash") == driver._projection_fingerprint(payload)

    # Same content, newer derivation timestamp -> NO duplicate version.
    payload2 = json.loads(json.dumps(payload))
    payload2["envelope"]["derived_at"] = 2000.0
    driver._publish_artifacts(s, "evidence", payload2)
    assert arts.latest(s.sid, "evidence_index")["version"] == 1

    # Real content change (input snapshot moved) -> a new version.
    payload3 = json.loads(json.dumps(payload))
    payload3["envelope"]["snapshot"]["findings"] = 2
    driver._publish_artifacts(s, "evidence", payload3)
    assert arts.latest(s.sid, "evidence_index")["version"] == 2

    # attack_graph projections ride the same seam.
    g = {"nodes": [], "edges": [],
         "envelope": {"derived_at": 1.0, "snapshot": {"findings": 1}}}
    driver._publish_artifacts(s, "attack_graph", g)
    driver._publish_artifacts(s, "attack_graph",
                              {**g, "envelope": {**g["envelope"], "derived_at": 2.0}})
    assert arts.latest(s.sid, "attack_graph")["version"] == 1


def test_projection_fingerprint_canonical():
    a = {"b": 1, "a": [1, 2], "envelope": {"derived_at": 1.0, "snapshot": {}}}
    b = {"a": [1, 2], "b": 1, "envelope": {"derived_at": 999.0, "snapshot": {}}}
    assert driver._projection_fingerprint(a) == driver._projection_fingerprint(b)
    c = {"a": [1, 3], "b": 1, "envelope": {"derived_at": 1.0, "snapshot": {}}}
    assert driver._projection_fingerprint(a) != driver._projection_fingerprint(c)


# ---------------------------------------------------------------------------
# 10. Orphan workdir sweep + lifespan containment guard
# ---------------------------------------------------------------------------
def test_sweep_keeps_known_sessions_and_stray_files(monkeypatch, tmp_path):
    scan = tmp_path / "scan"
    scan.mkdir()
    monkeypatch.setattr(settings, "SCAN_WORKDIR", scan)
    (scan / "keep-sid").mkdir()
    (scan / "keep-sid" / "f.txt").write_text("k", encoding="utf-8")
    (scan / "orphan-sid").mkdir()
    (scan / "orphan-sid" / "f.txt").write_text("o", encoding="utf-8")
    (scan / "stray.txt").write_text("s", encoding="utf-8")

    removed = engines.sweep_orphan_scan_workdirs(["keep-sid"])
    assert removed == ["orphan-sid"]
    assert (scan / "keep-sid" / "f.txt").exists()
    assert not (scan / "orphan-sid").exists()
    assert (scan / "stray.txt").exists(), "stray files are never touched"

    # Missing root is a quiet no-op.
    monkeypatch.setattr(settings, "SCAN_WORKDIR", tmp_path / "absent")
    assert engines.sweep_orphan_scan_workdirs([]) == []


def test_lifespan_sweep_guarded_to_owned_data_dir(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    from aegis.web import server

    # Case 1: SCAN_WORKDIR OUTSIDE the owned DATA_DIR (the test-isolation hazard:
    # DATA_DIR relocated, SCAN_WORKDIR still the real product dir) -> never swept.
    outside = tmp_path / "outside_scan"
    outside.mkdir()
    orphan_out = outside / "orphan-outside"
    orphan_out.mkdir()
    monkeypatch.setattr(settings, "SCAN_WORKDIR", outside)
    with TestClient(server.app):
        pass
    assert orphan_out.exists(), "sweep must never touch a workdir outside DATA_DIR"

    # Case 2: SCAN_WORKDIR INSIDE the owned DATA_DIR -> orphans swept under the
    # storage lock, known sessions and stray files kept.
    inside = settings.DATA_DIR / "scan_tmp_sweep_test"
    inside.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(settings, "SCAN_WORKDIR", inside)
    keep_sid = "sweepkeep" + uuid.uuid4().hex[:12]
    orphan_sid = "sweeporphan" + uuid.uuid4().hex[:12]
    (inside / keep_sid).mkdir()
    (inside / orphan_sid).mkdir()
    stray = inside / "stray.txt"
    stray.write_text("x", encoding="utf-8")
    kept_session = Session(keep_sid, "http://sweep-keep.test")
    server.REGISTRY.sessions[keep_sid] = kept_session
    try:
        with TestClient(server.app):
            pass
        assert (inside / keep_sid).exists(), "known session workdir kept"
        assert not (inside / orphan_sid).exists(), "orphan workdir swept at startup"
        assert stray.exists(), "stray files are never touched"
    finally:
        server.REGISTRY.sessions.pop(keep_sid, None)
        shutil.rmtree(inside, ignore_errors=True)
