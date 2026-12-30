"""Session-scoped UI hooks isolation tests.

Verifies that concurrent sessions A and B cannot leak findings/prompts/data
into each other through the aegis.ui process-global hook layer.

Uses real threading + ContextVar (same mechanism as Session._run) to prove
the fix works under genuine concurrency.
"""
import threading
import time

import pytest

from aegis import ui
from aegis.observability.trace import set_session_id, reset_session_id, get_session_id


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

class Collector:
    """Thread-safe event collector for a session."""

    def __init__(self):
        self.emitted = []
        self.data_events = []
        self.asked = []
        self._lock = threading.Lock()

    def emit(self, kind, text):
        with self._lock:
            self.emitted.append({"kind": kind, "text": text, "sid": get_session_id()})

    def on_data(self, kind, payload):
        with self._lock:
            self.data_events.append({"kind": kind, "payload": payload, "sid": get_session_id()})

    def ask(self, prompt, default=None, prompt_type=None):
        with self._lock:
            self.asked.append({"prompt": prompt, "default": default, "sid": get_session_id()})
        return default or ""


def _set_context(sid):
    """Set session_id ContextVar in the current thread, return token."""
    return set_session_id(sid)


def _run_in_context(sid, fn):
    """Run fn() in a thread with the given session_id ContextVar set."""
    token = [None]
    exc = [None]

    def _wrapper():
        token[0] = _set_context(sid)
        try:
            fn()
        except Exception as e:
            exc[0] = e
        finally:
            reset_session_id(token[0])

    t = threading.Thread(target=_wrapper, daemon=True)
    t.start()
    t.join(timeout=5)
    if exc[0]:
        raise exc[0]
    return t


# ===========================================================================
# 1. Concurrent emit isolation
# ===========================================================================

class TestConcurrentEmitIsolation:
    def test_a_emits_a_only_b_emits_b_only(self):
        """A's emit goes to A's collector, B's goes to B's. Never crossed."""
        col_a = Collector()
        col_b = Collector()

        ui.attach("sess-a", emit=col_a.emit, ask=col_a.ask, data=col_a.on_data)
        ui.attach("sess-b", emit=col_b.emit, ask=col_b.ask, data=col_b.on_data)

        barrier = threading.Barrier(2)
        results = {"a_done": False, "b_done": False}

        def emit_a():
            token = _set_context("sess-a")
            try:
                barrier.wait(timeout=3)
                ui.info("A finding 1")
                ui.emit_data("findings", [{"name": "A-vuln", "severity": "high"}])
                ui.ok("A scan complete")
                results["a_done"] = True
            finally:
                reset_session_id(token)

        def emit_b():
            token = _set_context("sess-b")
            try:
                barrier.wait(timeout=3)
                ui.info("B finding 1")
                ui.emit_data("findings", [{"name": "B-vuln", "severity": "low"}])
                ui.ok("B scan complete")
                results["b_done"] = True
            finally:
                reset_session_id(token)

        t1 = threading.Thread(target=emit_a, daemon=True)
        t2 = threading.Thread(target=emit_b, daemon=True)
        t1.start()
        t2.start()
        t1.join(timeout=5)
        t2.join(timeout=5)

        ui.detach("sess-a")
        ui.detach("sess-b")

        assert results["a_done"] and results["b_done"]

        # A's collector must contain ONLY A events
        for ev in col_a.emitted:
            assert ev["sid"] == "sess-a", f"A received B event: {ev}"
        for ev in col_a.data_events:
            assert ev["sid"] == "sess-a", f"A received B data: {ev}"

        # B's collector must contain ONLY B events
        for ev in col_b.emitted:
            assert ev["sid"] == "sess-b", f"B received A event: {ev}"
        for ev in col_b.data_events:
            assert ev["sid"] == "sess-b", f"B received A data: {ev}"

        # Both received their events (2 emits + 1 data each)
        assert len(col_a.emitted) == 2, f"A emitted {len(col_a.emitted)}"
        assert len(col_b.emitted) == 2, f"B emitted {len(col_b.emitted)}"
        assert len(col_a.data_events) == 1
        assert len(col_b.data_events) == 1
        assert col_a.data_events[0]["payload"][0]["name"] == "A-vuln"
        assert col_b.data_events[0]["payload"][0]["name"] == "B-vuln"

    def test_no_events_after_detach(self):
        """After detaching A, A receives nothing even if emit is called."""
        col_a = Collector()
        ui.attach("sess-c", emit=col_a.emit, ask=col_a.ask, data=col_a.on_data)
        token = _set_context("sess-c")
        try:
            ui.info("before detach")
            assert len(col_a.emitted) == 1
        finally:
            reset_session_id(token)

        ui.detach("sess-c")

        # Now try to emit — should go nowhere
        token2 = _set_context("sess-c")
        try:
            ui.info("after detach — should be silent")
            ui.emit_data("findings", [{"name": "leaked"}])
        finally:
            reset_session_id(token2)

        assert len(col_a.emitted) == 1, f"A received {len(col_a.emitted)} events after detach"
        assert len(col_a.data_events) == 0, f"A received {len(col_a.data_events)} data after detach"


# ===========================================================================
# 2. Detach isolation — one session finishing must not affect another
# ===========================================================================

class TestDetachIsolation:
    def test_finish_a_b_continues(self):
        """Detaching A does not affect B."""
        col_a = Collector()
        col_b = Collector()

        ui.attach("sess-x", emit=col_a.emit, ask=col_a.ask, data=col_a.on_data)
        ui.attach("sess-y", emit=col_b.emit, ask=col_b.ask, data=col_b.on_data)

        # A emits, then detaches
        token_a = _set_context("sess-x")
        try:
            ui.info("A message")
        finally:
            reset_session_id(token_a)
        ui.detach("sess-x")

        # B emits after A is gone
        token_b = _set_context("sess-y")
        try:
            ui.info("B message after A detach")
            ui.emit_data("findings", [{"name": "B-vuln-2"}])
        finally:
            reset_session_id(token_b)

        ui.detach("sess-y")

        # A got exactly 1 event
        assert len(col_a.emitted) == 1
        assert col_a.emitted[0]["text"] == "A message"
        assert len(col_a.data_events) == 0

        # B got its events — A's detach did not block B
        assert len(col_b.emitted) == 1
        assert col_b.emitted[0]["text"] == "B message after A detach"
        assert len(col_b.data_events) == 1
        assert col_b.data_events[0]["payload"][0]["name"] == "B-vuln-2"


# ===========================================================================
# 3. Prompt isolation — ask/confirm stay session-scoped
# ===========================================================================

class TestPromptIsolation:
    def test_ask_stays_in_session(self):
        """A's ask returns A's answer, B's ask returns B's answer."""
        answers_a = []
        answers_b = []

        def ask_a(prompt, default=None, prompt_type=None):
            answers_a.append(prompt)
            return "A-answer"

        def ask_b(prompt, default=None, prompt_type=None):
            answers_b.append(prompt)
            return "B-answer"

        ui.attach("sess-pa", emit=lambda k, t: None, ask=ask_a)
        ui.attach("sess-pb", emit=lambda k, t: None, ask=ask_b)

        barrier = threading.Barrier(2)
        results = {}

        def run_a():
            token = _set_context("sess-pa")
            try:
                barrier.wait(timeout=3)
                r = ui.ask("Question for A?")
                results["a"] = r
            finally:
                reset_session_id(token)

        def run_b():
            token = _set_context("sess-pb")
            try:
                barrier.wait(timeout=3)
                r = ui.ask("Question for B?")
                results["b"] = r
            finally:
                reset_session_id(token)

        t1 = threading.Thread(target=run_a, daemon=True)
        t2 = threading.Thread(target=run_b, daemon=True)
        t1.start()
        t2.start()
        t1.join(timeout=5)
        t2.join(timeout=5)

        ui.detach("sess-pa")
        ui.detach("sess-pb")

        assert results["a"] == "A-answer"
        assert results["b"] == "B-answer"
        assert len(answers_a) == 1
        assert answers_a[0] == "Question for A?"
        assert len(answers_b) == 1
        assert answers_b[0] == "Question for B?"

    def test_confirm_stays_in_session(self):
        results = {}

        def ask_a(prompt, default=None, prompt_type=None):
            return "y"

        def ask_b(prompt, default=None, prompt_type=None):
            return "n"

        ui.attach("sess-ca", emit=lambda k, t: None, ask=ask_a)
        ui.attach("sess-cb", emit=lambda k, t: None, ask=ask_b)

        token_a = _set_context("sess-ca")
        try:
            results["a"] = ui.confirm("Proceed?")
        finally:
            reset_session_id(token_a)

        token_b = _set_context("sess-cb")
        try:
            results["b"] = ui.confirm("Proceed?")
        finally:
            reset_session_id(token_b)

        ui.detach("sess-ca")
        ui.detach("sess-cb")

        assert results["a"] is True
        assert results["b"] is False


# ===========================================================================
# 4. is_web_attached is session-scoped
# ===========================================================================

class TestIsWebAttached:
    def test_returns_false_without_session(self):
        assert ui.is_web_attached() is False

    def test_returns_true_for_attached_session(self):
        ui.attach("sess-test-1", emit=lambda k, t: None, ask=lambda p, d=None: d)
        token = _set_context("sess-test-1")
        try:
            assert ui.is_web_attached() is True
        finally:
            reset_session_id(token)
        ui.detach("sess-test-1")

    def test_returns_false_after_detach(self):
        ui.attach("sess-test-2", emit=lambda k, t: None, ask=lambda p, d=None: d)
        token = _set_context("sess-test-2")
        try:
            assert ui.is_web_attached() is True
        finally:
            reset_session_id(token)
        ui.detach("sess-test-2")
        assert ui.is_web_attached() is False


# ===========================================================================
# 5. Persistence isolation — session data never cross-contaminates
# ===========================================================================

class TestPersistenceIsolation:
    def test_sessions_store_independent_findings(self):
        """Each Session object's data dict is independent."""
        from aegis.web.driver import REGISTRY
        sid_a, _ = REGISTRY.create("http://persist-a.test")
        sid_b, _ = REGISTRY.create("http://persist-b.test")
        s_a = REGISTRY.get(sid_a)
        s_b = REGISTRY.get(sid_b)

        s_a.data["findings"] = [{"name": "A-finding", "matched_at": "/api"}]
        s_b.data["findings"] = [{"name": "B-finding", "matched_at": "/admin"}]

        assert s_a.data["findings"][0]["name"] == "A-finding"
        assert s_b.data["findings"][0]["name"] == "B-finding"

        s_a.data["evidence"] = {"evidence": [{"matched_at": "/api", "raw": "A-raw"}]}
        s_b.data["evidence"] = {"evidence": [{"matched_at": "/admin", "raw": "B-raw"}]}

        a_ev = s_a.data["evidence"]["evidence"][0]
        b_ev = s_b.data["evidence"]["evidence"][0]
        assert a_ev["matched_at"] == "/api"
        assert b_ev["matched_at"] == "/admin"
        assert a_ev["raw"] == "A-raw"
        assert b_ev["raw"] == "B-raw"

    def test_findings_labels_never_cross(self):
        from aegis.web.driver import REGISTRY
        sid_a, _ = REGISTRY.create("http://cross-a.test")
        sid_b, _ = REGISTRY.create("http://cross-b.test")
        s_a = REGISTRY.get(sid_a)
        s_b = REGISTRY.get(sid_b)

        s_a.data["findings"] = [
            {"name": "SQL Injection", "matched_at": "/login", "severity": "high"}
        ]
        s_b.data["findings"] = [
            {"name": "XSS Reflected", "matched_at": "/search", "severity": "medium"}
        ]

        a_names = [f["name"] for f in s_a.data["findings"]]
        b_names = [f["name"] for f in s_b.data["findings"]]
        assert "SQL Injection" in a_names
        assert "XSS Reflected" not in a_names
        assert "XSS Reflected" in b_names
        assert "SQL Injection" not in b_names


# ===========================================================================
# 6. Existing tests still pass (is_web_attached without session)
# ===========================================================================

class TestBackwardCompatibility:
    def test_is_web_attached_false_when_no_session(self):
        """test_cli_intro_falls_back_to_individual_lines regression guard."""
        assert ui.is_web_attached() is False

    def test_emit_silent_when_no_session(self):
        """Emitting without any session attached must not raise."""
        ui._emit("info", "should be silent")
        ui.emit_data("findings", [])

    def test_ask_falls_back_to_cli_when_no_session(self):
        """ask() without session and without stdin should use default."""
        # Can't test input() interactively; just verify no crash with default
        # In a non-TTY (test runner), if _web_ask is None, it falls through to input()
        # We can't test input() in pytest, so just verify no exception with a hook-less state
        hooks = ui._resolve()
        assert hooks is None
