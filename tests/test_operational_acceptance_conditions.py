"""Targeted adversarial checks for the conditional acceptance of operational reliability.

A. A stale/expired writer-lock owner must not release a lock acquired by a newer owner,
   including across process termination and a restore race.
B. A revoked SSE stream must not survive automatic frontend recovery, stale request-state
   credentials, or a second transport instance.
C. Cancellation during thread startup / prompt waiting / engine execution must leave no
   falsely running session, and a late answer must not overwrite a terminal outcome.

No tenancy module, product tenancy database, campaign path, or .pytest_tmp is used.
"""
import json
import os
import pathlib
import socket
import subprocess
import sys
import threading
import time

from config import settings
from aegis import storage
from aegis.storage import backup as backup_mod
from aegis.web import driver, server
from aegis.web.driver import Session

STATIC = pathlib.Path(__file__).resolve().parent.parent / "aegis" / "web" / "static"
TRANSPORT = STATIC / "js" / "transport.js"
MAIN = STATIC / "js" / "main.js"


def _isolate_sessions(tmp_path, monkeypatch):
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    paths = dict(settings.PATHS)
    paths["sessions"] = sessions
    monkeypatch.setattr(settings, "PATHS", paths)
    return sessions


# ---------------------------------------------------------------------------
# A. Storage-lock ownership against stale owners and restore races
# ---------------------------------------------------------------------------
def test_stale_token_cannot_release_replacement_lock(tmp_path):
    root = tmp_path / "data"
    lpath = storage.lock_path(root)
    lpath.parent.mkdir(parents=True, exist_ok=True)
    lpath.write_text(json.dumps({
        "pid": 99999999, "host": socket.gethostname(),
        "started_at": 0.0, "token": "expired-owner-token",
    }), encoding="utf-8")

    assert storage.acquire(root) is True
    replacement = json.loads(lpath.read_text(encoding="utf-8"))
    assert replacement["token"] != "expired-owner-token"

    assert storage.release(root, token="expired-owner-token") is False
    assert lpath.exists(), "stale token deleted the newer owner's lock"
    assert json.loads(lpath.read_text(encoding="utf-8"))["token"] == \
        replacement["token"]

    assert storage.release(root, token=replacement["token"]) is True
    assert not lpath.exists()


def test_terminated_process_owner_cannot_release_new_lock(tmp_path):
    root = tmp_path / "data"
    root.mkdir(parents=True)
    code = (
        "import sys, time\n"
        f"sys.path.insert(0, {str(pathlib.Path(__file__).resolve().parent.parent)!r})\n"
        "from aegis import storage\n"
        f"storage.acquire({str(root)!r})\n"
        "time.sleep(10)\n"
    )
    proc = subprocess.Popen([sys.executable, "-c", code])
    try:
        deadline = time.time() + 10
        while time.time() < deadline and storage.live_owner(root) is None:
            time.sleep(0.05)
        stale = storage.live_owner(root)
        assert stale is not None, "writer subprocess never acquired the lock"
        stale_token = stale["token"]

        proc.terminate()
        proc.wait(timeout=10)
        deadline = time.time() + 10
        while time.time() < deadline and storage.live_owner(root) is not None:
            time.sleep(0.05)
        assert storage.live_owner(root) is None, "terminated owner's lock was not stale"

        assert storage.acquire(root) is True
        replacement = json.loads(storage.lock_path(root).read_text(encoding="utf-8"))
        assert replacement["token"] != stale_token
        assert storage.release(root, token=stale_token) is False
        assert storage.lock_path(root).exists(), \
            "dead process token deleted the newer owner's lock"
        storage.release(root, token=replacement["token"])
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=10)
        storage._held.pop(str(root.resolve()), None)
        storage.lock_path(root).unlink(missing_ok=True)


def test_restore_keeps_replacement_lock_after_stale_owner_start(tmp_path, monkeypatch):
    root = tmp_path / "data"
    (root / "sessions").mkdir(parents=True)
    (root / "artifacts").mkdir(parents=True)
    snap = tmp_path / "snapshot"
    (snap / "sessions").mkdir(parents=True)
    (snap / "artifacts").mkdir(parents=True)
    lpath = storage.lock_path(root)
    lpath.write_text(json.dumps({
        "pid": 99999999, "host": socket.gethostname(),
        "started_at": 0.0, "token": "stale-before-restore",
    }), encoding="utf-8")

    def _verify_with_concurrent_owner(**_kwargs):
        lpath.write_text(json.dumps({
            "pid": os.getpid(), "host": socket.gethostname(),
            "started_at": time.time(), "token": "new-owner-during-restore",
        }), encoding="utf-8")
        return {"ok": True, "reason": "no_anchor"}

    monkeypatch.setattr(backup_mod.audit, "verify_ledger", _verify_with_concurrent_owner)
    try:
        backup_mod.restore(snap, root)
        record = json.loads(lpath.read_text(encoding="utf-8"))
        assert record["token"] == "new-owner-during-restore", \
            "restore dropped a live lock acquired after its stale-owner check"
    finally:
        lpath.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# B. SSE revocation cannot be resurrected
# ---------------------------------------------------------------------------
def test_sse_authorization_uses_live_scope_not_cached_request_state(monkeypatch):
    class _State:
        identity = "owner-a"
        org_id = "org-a"
        auth_source = "cookie"

    class _Req:
        scope = {"headers": [(b"cookie", b"aegis_session=valid")]}
        state = _State()

    s = Session("sse-live-scope", "http://sse-live-scope.test")
    s.owner = "owner-a"
    s.org_id = "org-a"

    def _resolve(scope):
        cookies = dict(scope.get("headers", []))
        raw = cookies.get(b"cookie", b"").decode("latin-1")
        return ("owner-a", "cookie") if "valid" in raw else (None, None)

    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(server.auth_mod, "resolve_credential", _resolve)
    monkeypatch.setattr(server, "_current_org", lambda _request: "org-a")

    request = _Req()
    assert server._sse_authorized(request, s) is True

    request.scope["headers"] = [(b"cookie", b"aegis_session=revoked")]
    assert request.state.identity == "owner-a", "test must simulate stale cached state"
    assert server._sse_authorized(request, s) is False, \
        "revoked scope credential was ignored in favour of cached request state"


def test_transport_revocation_blocks_recover_and_second_instance_terminal():
    script = r"""
import { SessionTransport } from "%s";

class FakeES {
  constructor(url) {
    this.url = url;
    this.readyState = 1;
    this.listeners = {};
    this.closeCalls = 0;
    FakeES.instances.push(this);
  }
  addEventListener(kind, cb) {
    (this.listeners[kind] ||= []).push(cb);
  }
  close() {
    this.closeCalls += 1;
    this.readyState = FakeES.CLOSED;
  }
  fire(kind, data) {
    for (const cb of this.listeners[kind] || []) cb({ data });
  }
}
FakeES.instances = [];
FakeES.CLOSED = 2;
FakeES.CONNECTING = 0;
FakeES.OPEN = 1;
globalThis.EventSource = FakeES;

const calls = { unauthorized: 0, errors: [], conn: [] };
const t = new SessionTransport("revoked", () => {},
  (msg) => calls.errors.push(msg),
  (patch) => calls.conn.push(patch));
t.onUnauthorized = () => { calls.unauthorized += 1; };
t.open();
const first = FakeES.instances[0];
first.fire("stream.unauthorized", JSON.stringify({ reason: "session revoked" }));
const revoked = {
  instances: FakeES.instances.length,
  closed: t.closed,
  closeCalls: first.closeCalls,
  esNull: t.es === null,
  retryNull: t._retryId === null,
  unauthorizedCalls: calls.unauthorized,
  errors: calls.errors.slice(),
  conn: calls.conn.slice(),
};
t.recover();
t.open();
first.onerror();
const afterRecovery = {
  instances: FakeES.instances.length, closed: t.closed, esNull: t.es === null,
};

const t2 = new SessionTransport("revoked", () => {},
  (msg) => calls.errors.push(msg), () => {});
t2.onUnauthorized = () => { calls.unauthorized += 1; };
t2.open();
const secondEs = FakeES.instances[FakeES.instances.length - 1];
secondEs.fire("stream.unauthorized", JSON.stringify({ reason: "session revoked" }));
const second = {
  instances: FakeES.instances.length, closed: t2.closed,
  unauthorizedCalls: calls.unauthorized,
};

console.log(JSON.stringify({ revoked, afterRecovery, second }));
""" % TRANSPORT.as_uri()
    result = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)

    revoked = data["revoked"]
    assert revoked["closed"] is True
    assert revoked["esNull"] is True
    assert revoked["closeCalls"] >= 1
    assert revoked["retryNull"] is True
    assert revoked["unauthorizedCalls"] == 1
    assert "Session revoked. Sign in again to continue." in revoked["errors"]
    assert {"connected": False, "reconnecting": False} in revoked["conn"]

    after = data["afterRecovery"]
    assert after["instances"] == revoked["instances"], \
        "recover()/open() reopened a revoked stream"
    assert after["closed"] is True and after["esNull"] is True

    second = data["second"]
    assert second["closed"] is True, "second transport stayed authorized"
    assert second["unauthorizedCalls"] == 2


def test_shell_does_not_rebuild_a_revoked_transport():
    text = MAIN.read_text(encoding="utf-8")
    assert "const onUnauthorized = () => {" in text
    assert "transport.close();" in text
    assert "store.setApp({ error: 'unauthorized' });" in text
    assert "if (sid && (!transport || transport.sid !== sid || modeChanged)) {" in text
    assert "if (st.context.session_id === sid) {" in text
    start = text.index("const onUnauthorized = () => {")
    end = text.index("transport = sseEnabled", start)
    assert "transport = null" not in text[start:end], \
        "shell discarded the closed sentinel and could rebuild a revoked transport"


# ---------------------------------------------------------------------------
# C. Cancellation must always reach a terminal state
# ---------------------------------------------------------------------------
def test_cancel_during_thread_start_leaves_terminal_state(tmp_path, monkeypatch):
    _isolate_sessions(tmp_path, monkeypatch)
    s = Session("cancel-startup", "http://cancel-startup.test")
    original_start = threading.Thread.start

    def _cancel_before_start(thread):
        s.execution.cancel(reason="cancel during thread startup")
        return original_start(thread)

    def _fake_run():
        driver.ui.header("Stage 1 - must abort immediately")

    monkeypatch.setattr(threading.Thread, "start", _cancel_before_start)
    monkeypatch.setattr(driver.agent, "run", _fake_run)
    try:
        s.start()
        s.thread.join(timeout=5)
        assert not s.thread.is_alive(), "canceled startup worker stayed live"
        assert s.state == "done", "canceled startup left a falsely running session"
        assert s.execution.state == "canceled"
        assert s.data.get("interrupted") is True
        assert sum(ev.get("kind") == "interrupted" for ev in s.events) == 1
    finally:
        driver.ui.detach(s.sid)


def test_cancel_during_prompt_ignores_late_answer(tmp_path, monkeypatch):
    _isolate_sessions(tmp_path, monkeypatch)
    s = Session("cancel-prompt-late", "http://cancel-prompt-late.test")
    seen = {}

    def _fake_run():
        seen["answer"] = s.ask("Approve the plan?")
        driver.ui.header("Stage after consent gate")

    monkeypatch.setattr(driver.agent, "run", _fake_run)
    try:
        s.start()
        deadline = time.time() + 3
        while time.time() < deadline and not any(
                ev.get("kind") == "prompt" for ev in s.events):
            time.sleep(0.01)
        assert any(ev.get("kind") == "prompt" for ev in s.events)
        s.execution.cancel(reason="stop while prompt was waiting")
        s.answers.put("late-yes")
        s.thread.join(timeout=5)
        assert not s.thread.is_alive()
        assert seen.get("answer") == "", "late answer beat a live cancellation"
        assert s.state == "done"
        assert s.execution.state == "canceled"
        event_count = len(s.events)
        s.answers.put("even-later-yes")
        time.sleep(0.1)
        assert len(s.events) == event_count, "late answer mutated a terminal session"
        assert s.state == "done"
    finally:
        driver.ui.detach(s.sid)


def test_engine_cancel_outcome_is_not_revived_by_late_observation(tmp_path, monkeypatch):
    from aegis.fabric import process_tree as pt
    from aegis.intel import engines

    pidfile = tmp_path / "engine-child.pid"
    child = tmp_path / "engine-child.py"
    child.write_text(
        "import os, time\n"
        f"with open({str(pidfile)!r}, 'w', encoding='utf-8') as f:\n"
        "    f.write(str(os.getpid()))\n"
        "time.sleep(60)\n", encoding="utf-8")
    token = __import__("aegis.execution", fromlist=["CancellationToken"]).CancellationToken()
    key = engines._last_run_key("python")
    child_pid = None
    try:
        finished = threading.Event()
        outcome = {}

        def _run_engine():
            outcome["result"] = engines._run(
                [sys.executable, str(child)], timeout=60.0, cancel_event=token)
            finished.set()

        thread = threading.Thread(target=_run_engine, daemon=True)
        thread.start()
        deadline = time.time() + 8
        while time.time() < deadline and not pidfile.exists():
            time.sleep(0.05)
        assert pidfile.exists(), "engine child never started"
        child_pid = int(pidfile.read_text(encoding="utf-8").strip())
        token.cancel()
        assert finished.wait(timeout=15), "engine cancellation did not stop the run"
        assert outcome["result"] is None
        assert engines._LAST_RUN.get(key, {}).get("canceled") is True

        # A late observer reading the old pid must not recreate a live outcome.
        deadline = time.time() + 8
        while time.time() < deadline and pt._pid_alive(child_pid):
            time.sleep(0.1)
        assert not pt._pid_alive(child_pid), "engine child survived cancellation"
        assert engines._LAST_RUN.get(key, {}).get("canceled") is True
        assert token.is_canceled() is True
    finally:
        engines._LAST_RUN.pop(key, None)
        if child_pid is not None and pt._pid_alive(child_pid):
            pt.terminate_process_tree(child_pid)
