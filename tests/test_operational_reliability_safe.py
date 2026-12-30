"""Operational reliability regressions (safe, non-tenancy surface).

Locks the five customer-visible lifecycle defects of this pass:

1. Storage writer lock is released only by its own hold, and restore must never
   drop a lock acquired while the restore is running.
2. A failed thread start cannot leave a live-looking session, and a persisted
   `starting` run is recovered honestly after a crash.
3. A prompt gate wakes on cancellation; an engine cancellation reaps the whole
   process tree, including a pipe-holding grandchild.
4. An open SSE stream revalidates its credential and terminates with
   `stream.unauthorized` after logout/credential revocation.
5. A storage HTTP 503 carries a structured dependency body/detail, which the
   frontend preserves instead of collapsing into a generic backend outage.

No tenancy module, product tenancy database, Campaign paths, or .pytest_tmp is
used. Storage is isolated by conftest (AEGIS_DATA_DIR) and per-test tmp_path.
"""
import asyncio
import json
import os
import pathlib
import socket
import sys
import threading
import time

import pytest
from fastapi.testclient import TestClient

from config import settings
from aegis import storage
from aegis.storage import backup as backup_mod
from aegis.execution import CancellationToken, DONE
from aegis.intel import engines
from aegis.web import bus, driver, server
from aegis.web.driver import REGISTRY, Session, persist

STATIC = pathlib.Path(__file__).resolve().parent.parent / "aegis" / "web" / "static"


# ---------------------------------------------------------------------------
# 1. Storage lock lifetime and ownership
# ---------------------------------------------------------------------------
def test_writer_release_does_not_delete_a_replaced_owner_lock(tmp_path):
    root = tmp_path / "data"
    storage.acquire(root)
    lpath = storage.lock_path(root)
    original = json.loads(lpath.read_text(encoding="utf-8"))
    replacement = {
        "pid": os.getpid(), "host": original["host"], "started_at": time.time(),
        "token": "different-live-owner",
    }
    lpath.write_text(json.dumps(replacement), encoding="utf-8")
    try:
        storage.release(root)
        assert lpath.exists(), "release deleted another owner's live lock"
        assert json.loads(lpath.read_text(encoding="utf-8"))["token"] == \
            "different-live-owner"
    finally:
        storage._held.pop(str(root.resolve()), None)
        lpath.unlink(missing_ok=True)


def test_restore_preserves_a_lock_taken_during_restore(tmp_path, monkeypatch):
    root = tmp_path / "data"
    (root / "sessions").mkdir(parents=True)
    (root / "artifacts").mkdir(parents=True)
    snap = tmp_path / "snapshot"
    (snap / "sessions").mkdir(parents=True)
    (snap / "artifacts").mkdir(parents=True)
    lpath = storage.lock_path(root)

    real_live_owner = backup_mod.live_owner
    owner_checks = {"count": 0}

    def _live_owner_check(root):
        owner_checks["count"] += 1
        # The first check happens before the swap; the second must see the writer
        # acquired during restore and refuse to drop its lock.
        return None if owner_checks["count"] == 1 else real_live_owner(root)

    monkeypatch.setattr(backup_mod, "live_owner", _live_owner_check)

    def _verify_with_concurrent_writer(**_kwargs):
        # A writer acquired after restore's initial live-owner check. Its lock must
        # survive: restore owns the stores, not another process's writer hold.
        lpath.write_text(json.dumps({
            "pid": os.getpid(), "host": socket.gethostname(),
            "started_at": time.time(), "token": "concurrent-writer",
        }), encoding="utf-8")
        return {"ok": True, "reason": "no_anchor"}

    monkeypatch.setattr(backup_mod.audit, "verify_ledger", _verify_with_concurrent_writer)
    try:
        backup_mod.restore(snap, root)
        assert lpath.exists(), "restore deleted a live writer acquired during restore"
        assert json.loads(lpath.read_text(encoding="utf-8"))["token"] == \
            "concurrent-writer"
    finally:
        lpath.unlink(missing_ok=True)


def test_lifespan_releases_lock_when_startup_fails_after_acquire(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    lpath = storage.lock_path(data_dir)
    monkeypatch.setattr(settings, "DATA_DIR", data_dir)

    def _boom(*_args, **_kwargs):
        raise RuntimeError("startup banner failed")

    monkeypatch.setattr(server, "_print_startup_banner", _boom)
    try:
        with pytest.raises(RuntimeError, match="startup banner failed"):
            with TestClient(server.app):
                pass
        assert not lpath.exists(), "failed startup leaked the single-writer lock"
    finally:
        storage._held.pop(str(data_dir.resolve()), None)
        lpath.unlink(missing_ok=True)
        bus.reset_shutdown()


# ---------------------------------------------------------------------------
# 2. Stale live-session state recovery
# ---------------------------------------------------------------------------
def test_failed_thread_start_rolls_back_live_state(monkeypatch):
    s = Session("start-failed", "http://start-failed.test")
    original_execution = s.execution

    def _no_thread(*_args, **_kwargs):
        raise RuntimeError("cannot start thread")

    monkeypatch.setattr(threading.Thread, "start", _no_thread)
    with pytest.raises(RuntimeError, match="cannot start thread"):
        s.start()

    assert s.state == "pending", "failed start left a stale live session state"
    assert s.execution is original_execution
    assert s.thread is None
    assert driver.EXECUTIONS.for_session(s.sid) is None


def test_persisted_starting_session_recovers_as_interrupted(monkeypatch, tmp_path):
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    paths = dict(settings.PATHS)
    paths["sessions"] = sessions
    monkeypatch.setattr(settings, "PATHS", paths)

    s = Session("starting-crash", "http://starting-crash.test")
    s.state = "starting"
    s.execution.start()
    s.data["findings"] = [{"name": "partial", "severity": "low"}]
    assert persist(s) is True

    reg = REGISTRY.__class__()
    got = reg.get("starting-crash")
    assert got is not None
    assert got.state == "done", "stale `starting` state survived restart"
    assert got.data.get("interrupted") is True
    assert got.execution.is_canceled() is True
    assert sum(ev.get("kind") == "interrupted" for ev in got.events) == 1
    raw = json.loads((sessions / "starting-crash.json").read_text(encoding="utf-8"))
    assert raw["state"] == "done"
    assert raw["execution"]["state"] == "canceled"


# ---------------------------------------------------------------------------
# 3. Prompt cancellation and process-tree termination
# ---------------------------------------------------------------------------
def test_prompt_gate_wakes_on_cancellation():
    s = Session("prompt-cancel", "http://prompt-cancel.test")
    s.execution.start()
    result = {}

    def _caller():
        result["answer"] = s.ask("Approve the plan?")

    t = threading.Thread(target=_caller, daemon=True)
    try:
        t.start()
        deadline = time.time() + 3
        while time.time() < deadline and not any(
                ev.get("kind") == "prompt" for ev in s.events):
            time.sleep(0.01)
        s.execution.cancel(reason="stop requested while waiting for consent")
        t.join(timeout=3)
        assert not t.is_alive(), "prompt wait ignored cancellation and stayed blocked"
        assert result.get("answer") == ""
        assert any("stopped waiting" in str(ev.get("text", "")).lower()
                   for ev in s.events)
    finally:
        s.answers.put("late-answer")
        t.join(timeout=2)


def test_cancel_terminates_engine_process_tree(tmp_path):
    from aegis.fabric import process_tree as pt

    pidfile = tmp_path / "grantchild.pid"
    grand = tmp_path / "grandchild.py"
    grand.write_text(
        "import os, time\n"
        f"with open({str(pidfile)!r}, 'w', encoding='utf-8') as f:\n"
        "    f.write(str(os.getpid()))\n"
        "time.sleep(60)\n", encoding="utf-8")
    root = tmp_path / "root.py"
    root.write_text(
        "import subprocess, sys, time\n"
        f"subprocess.Popen([sys.executable, {str(grand)!r}])\n"
        "time.sleep(60)\n", encoding="utf-8")

    gpid = None
    token = CancellationToken()
    key = engines._last_run_key("python")
    try:
        finished = threading.Event()
        outcome = {}

        def _run_engine():
            outcome["result"] = engines._run(
                [sys.executable, str(root)], timeout=60.0, cancel_event=token)
            finished.set()

        t = threading.Thread(target=_run_engine, daemon=True)
        t.start()
        deadline = time.time() + 8
        while time.time() < deadline and not pidfile.exists():
            time.sleep(0.05)
        assert pidfile.exists(), "engine grandchild never started"
        gpid = int(pidfile.read_text(encoding="utf-8").strip())
        token.cancel()
        assert finished.wait(timeout=15), "cancel did not stop the engine run"
        assert outcome["result"] is None
        assert engines._LAST_RUN.get(key, {}).get("canceled") is True
        deadline = time.time() + 8
        while time.time() < deadline and pt._pid_alive(gpid):
            time.sleep(0.1)
        assert not pt._pid_alive(gpid), "cancel left a grandchild orphaned"
    finally:
        engines._LAST_RUN.pop(key, None)
        if gpid is not None and pt._pid_alive(gpid):
            pt.terminate_process_tree(gpid)


# ---------------------------------------------------------------------------
# 4. SSE revocation after logout / credential revocation
# ---------------------------------------------------------------------------
def test_sse_stream_terminates_on_credential_revocation(monkeypatch):
    class _Req:
        scope = {"headers": [(b"cookie", b"aegis_session=revoked-token")]}
        state = type("State", (), {
            "identity": "owner-a", "org_id": "org-a",
            "auth_source": "cookie",
        })()

    s = Session("sse-revoke", "http://sse-revoke.test")
    s.owner = "owner-a"
    s.org_id = "org-a"
    s.state = "running"
    s.emit("info", "before logout")
    revoked = {"value": False}

    def _resolve(_scope):
        if revoked["value"]:
            return None, None
        return "owner-a", "cookie"

    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(server.auth_mod, "resolve_credential", _resolve)
    monkeypatch.setattr(server, "_current_org", lambda _request: "org-a")

    async def _exercise():
        gen = server._sse_gen(s, 0, request=_Req())
        try:
            first = await asyncio.wait_for(gen.__anext__(), timeout=2.0)
            assert "aegis.events.v1" in first
            revoked["value"] = True
            frame = await asyncio.wait_for(gen.__anext__(), timeout=4.0)
            assert "event: stream.unauthorized" in frame
            assert "session revoked" in frame
        finally:
            await gen.aclose()

    asyncio.run(_exercise())


def test_transport_handles_unauthorized_terminal_frame():
    text = (STATIC / "js" / "transport.js").read_text(encoding="utf-8")
    assert "stream.unauthorized" in text
    assert "_onUnauthorized" in text
    assert "this.closed = true" in text  # no auto-reopen, no recover()
    main_text = (STATIC / "js" / "main.js").read_text(encoding="utf-8")
    assert "transport.onUnauthorized = onUnauthorized;" in main_text


# ---------------------------------------------------------------------------
# 5. Honest storage-503 UI behavior
# ---------------------------------------------------------------------------
def test_dependencies_503_body_identifies_storage_failure(monkeypatch):
    monkeypatch.setattr(server.os, "access", lambda *_args: False)
    with TestClient(server.app) as client:
        response = client.get("/api/health/dependencies")
    assert response.status_code == 503
    body = response.json()
    assert body["storage"]["writable"] is False
    detail = str(body.get("detail", ""))
    assert "storage" in detail.lower()
    assert "not writable" in detail.lower() or "cannot" in detail.lower()


def test_api_error_preserves_structured_response_data():
    text = (STATIC / "js" / "api.js").read_text(encoding="utf-8")
    assert "err.data" in text
    assert "payload.detail" in text


def test_refresh_keeps_dependency_state_when_storage_503():
    text = (STATIC / "js" / "main.js").read_text(encoding="utf-8")
    assert "storageFailure" in text
    assert "deps = failure.data" in text
    assert "store.setApp({ deps: deps || null, booted: true, error: null });" in text


def test_dashboard_surfaces_storage_503_detail():
    text = (STATIC / "js" / "dashboard.js").read_text(encoding="utf-8")
    assert "deps.detail" in text
    assert "storageErrorDetail" in text
