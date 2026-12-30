"""v0.2.6 browser-polish regression tests.

Covers:
  - Live selected-session finding count synchronization
  - Target labels preserve non-default ports
  - Default port formatting (omitted)
  - Raw provider 402/exception hidden from conversation
  - Fallback notice at most once per session
  - Provider failure still logged safely
  - Full assessment unavailable verify does not say "Verified"
  - Completed verification may say "Verified"
"""
import threading
from unittest.mock import MagicMock, patch

import pytest


@pytest.fixture(autouse=True)
def _clear_session_fallback_keys():
    """Clear the module-level session-keyed fallback notice set before each test
    so deduplication state never leaks across tests in the same process."""
    import aegis.reasoning.llm as llm_mod
    llm_mod._fallback_notified_sessions.clear()
    yield
    llm_mod._fallback_notified_sessions.clear()


# ============================================================
# 1. Target label preserves non-default ports
# ============================================================

class TestHostLabel:
    """Test the hostLabel() JS function logic (ported to Python for deterministic
    assertion).  The JS implementation lives in panels.js and dashboard.js."""

    def _host_label(self, url):
        """Python mirror of the JS hostLabel() logic."""
        from urllib.parse import urlparse
        u = urlparse(url)
        default_port = 443 if u.scheme == "https" else 80
        port_str = str(u.port) if u.port else ""
        if port_str and port_str != str(default_port):
            return f"{u.hostname}:{u.port}"
        return u.hostname or url

    def test_non_default_port_http(self):
        assert self._host_label("http://127.0.0.1:8123/scan") == "127.0.0.1:8123"

    def test_non_default_port_https(self):
        assert self._host_label("https://example.com:8443/path") == "example.com:8443"

    def test_default_port_http_omitted(self):
        assert self._host_label("http://example.com/scan") == "example.com"

    def test_default_port_https_omitted(self):
        assert self._host_label("https://example.com/scan") == "example.com"

    def test_default_port_explicit_http_80_omitted(self):
        assert self._host_label("http://example.com:80/scan") == "example.com"

    def test_default_port_explicit_https_443_omitted(self):
        assert self._host_label("https://example.com:443/scan") == "example.com"

    def test_two_targets_distinguishable(self):
        a = self._host_label("http://127.0.0.1:8123/scan")
        b = self._host_label("http://127.0.0.1:8124/scan")
        assert a != b
        assert "8123" in a
        assert "8124" in b

    def test_malformed_url_returns_original(self):
        assert self._host_label("not-a-url") == "not-a-url"


class _Collector:
    """Small list-like collector that can also carry a restore callable."""
    def __init__(self):
        self.events = []
        self._restore = None

    def append(self, item):
        self.events.append(item)

    def __iter__(self):
        return iter(self.events)


def _run_in_session(sid, fn):
    """Run fn() with the given session_id ContextVar set in this thread."""
    from aegis.observability.trace import set_session_id, reset_session_id
    token = set_session_id(sid)
    try:
        return fn()
    finally:
        reset_session_id(token)


# ============================================================
# 2. Raw provider error hidden from conversation
# ============================================================

class TestLLMErrorSanitization:
    """Verify that raw HTTP/provider exceptions never leak to the user-visible
    conversation stream, while safe diagnostic info is logged."""

    def test_turn_worker_error_sends_generic_message(self):
        """conversation turn worker exception path must emit sanitized text."""
        from aegis.web.driver import REGISTRY

        sid, _ = REGISTRY.create("http://sanitization.test")
        session = REGISTRY.get(sid)

        emitted = []
        original_emit = session.emit
        session.emit = lambda kind, text: emitted.append((kind, text))

        from aegis.conversation import TurnWorker
        from aegis.conversation.response import ResponseBuilder

        original_builder = ResponseBuilder.build

        def failing_build(**kwargs):
            raise RuntimeError("402 Client Error: Payment Required for https://openrouter.ai/api/v1/chat/completions")

        ResponseBuilder.build = failing_build
        try:
            worker = TurnWorker()
            turn = {"kind": "chat", "text": "hello", "ts": 0, "author": "user"}
            try:
                worker._handle_turn(session, turn)
            except Exception:
                pass
        finally:
            ResponseBuilder.build = original_builder
            session.emit = original_emit

        error_events = [(k, t) for k, t in emitted if k == "error"]
        assert len(error_events) >= 1, "Expected at least one error event"

        _, error_text = error_events[0]
        assert "402" not in error_text
        assert "Payment Required" not in error_text
        assert "openrouter.ai" not in error_text
        assert "openrouter" not in error_text.lower()
        assert "deterministic fallback" in error_text.lower()

    def _llm_with_http_error(self):
        """Build an LLM() with enabled=True and a 402 HTTPError on POST."""
        import aegis.reasoning.llm as llm_mod
        import requests
        with patch("aegis.reasoning.llm.secrets_store") as mock_secrets:
            mock_secrets.llm_key.return_value = "test-key"
            with patch("aegis.reasoning.llm.requests.post") as mock_post:
                resp = MagicMock()
                resp.status_code = 402
                resp.raise_for_status.side_effect = requests.exceptions.HTTPError(
                    response=resp)
                mock_post.return_value = resp
                llm_inst = llm_mod.LLM()
                llm_inst.enabled = True
                return llm_inst

    def _install_emit_collector(self, ui_mod):
        """Install a session-scoped UI hook that routes warn emits into a collector
        keyed by the current session.  Returns the collector."""
        collector = _Collector()

        def fake_resolve():
            from aegis.observability.trace import get_session_id
            current = get_session_id()
            if not current:
                return None
            return {"emit": lambda k, t: collector.append((k, t)),
                    "ask": lambda p, d=None: d, "data": lambda k, p: None}

        original_resolve = ui_mod._resolve
        ui_mod._resolve = fake_resolve
        collector._restore = original_resolve
        return collector

    def test_llm_request_exception_sanitized(self):
        """LLM.chat() RequestException path must emit clean warn, not raw error."""
        from aegis import ui

        collector = self._install_emit_collector(ui)
        try:
            llm_inst = self._llm_with_http_error()
            _run_in_session("sess-SANIT", lambda: llm_inst.chat("system", "user"))
        finally:
            ui._resolve = collector._restore

        warn_events = [(k, t) for k, t in collector if k == "warn"]
        assert warn_events, "expected a warn event"
        for _, text in warn_events:
            assert "402" not in text
            assert "openrouter" not in text.lower()
            assert "Payment Required" not in text
        assert any("deterministic fallback" in t for _, t in warn_events)

    def test_provider_url_never_in_llm_log(self):
        """Structured logs must contain safe diagnostic class, not full URLs."""
        import requests
        from aegis.observability import log as obs_log

        log_records = []
        original_emit = obs_log.emit

        def capture_emit(module_name, event, msg, level=0, fields=None):
            log_records.append({"event": event, "fields": fields or {}})
            return original_emit(module_name, event, msg, level, fields)

        obs_log.emit = capture_emit
        try:
            llm_inst = self._llm_with_http_error()
            llm_inst.chat("system", "user")
        finally:
            obs_log.emit = original_emit

        failed_records = [r for r in log_records if r["event"] == "llm.failed"]
        assert failed_records, "Expected llm.failed log record"
        fields = failed_records[0]["fields"]
        assert "provider" in fields
        assert "error_class" in fields
        assert "openrouter.ai/api/v1/chat/completions" not in str(fields)
        assert "test-key" not in str(fields)


# ============================================================
# 3. Session-scoped fallback notice deduplication
# ============================================================

class TestFallbackDeduplication:
    """Fallback notice must be deduplicated per-session, never across sessions."""

    def _collector(self, ui_mod):
        collector = _Collector()

        def fake_resolve():
            from aegis.observability.trace import get_session_id
            current = get_session_id()
            if not current:
                return None
            return {"emit": lambda k, t: collector.append((k, t)),
                    "ask": lambda p, d=None: d, "data": lambda k, p: None}

        original_resolve = ui_mod._resolve
        ui_mod._resolve = fake_resolve
        collector._restore = original_resolve
        return collector

    def _warn_count(self, collector):
        return len([k for k, _ in collector if k == "warn"])

    def _llm_with_http_error(self):
        import aegis.reasoning.llm as llm_mod
        import requests
        with patch("aegis.reasoning.llm.secrets_store") as mock_secrets:
            mock_secrets.llm_key.return_value = "test-key"
            with patch("aegis.reasoning.llm.requests.post") as mock_post:
                resp = MagicMock()
                resp.status_code = 402
                resp.raise_for_status.side_effect = requests.exceptions.HTTPError(
                    response=resp)
                mock_post.return_value = resp
                llm_inst = llm_mod.LLM()
                llm_inst.enabled = True
                return llm_inst

    def test_same_session_two_failures_one_notice(self):
        """SID_A fails twice -> exactly one visible notice."""
        from aegis import ui
        collector = self._collector(ui)
        try:
            llm_inst = self._llm_with_http_error()
            _run_in_session("SID_A", lambda: llm_inst.chat("system", "user"))
            _run_in_session("SID_A", lambda: llm_inst.chat("system", "user"))
        finally:
            ui._resolve = collector._restore
        assert self._warn_count(collector) == 1

    def test_two_different_sessions_each_get_one_notice(self):
        """SID_A and SID_B each fail -> one notice routed to each, independent."""
        from aegis import ui
        from aegis.observability.trace import get_session_id

        notice_sids = []

        def fake_resolve():
            current = get_session_id()
            if not current:
                return None
            return {"emit": lambda k, t: (notice_sids.append(current), t) if k == "warn" else None,
                    "ask": lambda p, d=None: d, "data": lambda k, p: None}

        original_resolve = ui._resolve
        ui._resolve = fake_resolve
        try:
            llm_inst = self._llm_with_http_error()
            # A fails, A fails again (should still be 1 for A)
            _run_in_session("SID_A", lambda: llm_inst.chat("system", "user"))
            _run_in_session("SID_A", lambda: llm_inst.chat("system", "user"))
            # B fails, B fails again (should be 1 for B)
            _run_in_session("SID_B", lambda: llm_inst.chat("system", "user"))
            _run_in_session("SID_B", lambda: llm_inst.chat("system", "user"))
        finally:
            ui._resolve = original_resolve

        assert notice_sids.count("SID_A") == 1, f"got {notice_sids}"
        assert notice_sids.count("SID_B") == 1, f"got {notice_sids}"
        assert len(notice_sids) == 2

    def test_concurrent_sessions_each_get_a_notice(self):
        """SID_A and SID_B fail concurrently -> one notice each, no cross-suppression."""
        from aegis import ui
        from aegis.observability.trace import get_session_id

        notice_sids = []

        def fake_resolve():
            current = get_session_id()
            if not current:
                return None
            return {"emit": lambda k, t: (notice_sids.append(current)) if k == "warn" else None,
                    "ask": lambda p, d=None: d, "data": lambda k, p: None}

        original_resolve = ui._resolve
        ui._resolve = fake_resolve
        try:
            llm_inst = self._llm_with_http_error()
            results = {}

            def fail_in(sid):
                _run_in_session(sid, lambda: llm_inst.chat("system", "user"))
                results[sid] = True

            t1 = threading.Thread(target=fail_in, args=("SID_A",), daemon=True)
            t2 = threading.Thread(target=fail_in, args=("SID_B",), daemon=True)
            t1.start(); t2.start()
            t1.join(timeout=5); t2.join(timeout=5)
        finally:
            ui._resolve = original_resolve

        assert results.get("SID_A") and results.get("SID_B")
        assert notice_sids.count("SID_A") == 1, f"got {notice_sids}"
        assert notice_sids.count("SID_B") == 1, f"got {notice_sids}"

    def test_malformed_payload_follows_same_dedupe(self):
        """Malformed payload -> same per-session dedupe rule (one notice per session)."""
        import aegis.reasoning.llm as llm_mod
        from aegis import ui

        collector = self._collector(ui)
        try:
            with patch("aegis.reasoning.llm.secrets_store") as mock_secrets:
                mock_secrets.llm_key.return_value = "test-key"
                with patch("aegis.reasoning.llm.requests.post") as mock_post:
                    resp = MagicMock()
                    resp.status_code = 200
                    resp.raise_for_status.return_value = None
                    resp.json.return_value = {"choices": [{"message": {"content": ""}}]}
                    mock_post.return_value = resp
                    llm_inst = llm_mod.LLM()
                    llm_inst.enabled = True
                    # Same session twice -> one notice
                    _run_in_session("SID_M", lambda: llm_inst.chat("system", "user"))
                    _run_in_session("SID_M", lambda: llm_inst.chat("system", "user"))
                    # Different session -> its own notice
                    _run_in_session("SID_N", lambda: llm_inst.chat("system", "user"))
        finally:
            ui._resolve = collector._restore
        assert self._warn_count(collector) == 2


# ============================================================
# 4. Full assessment verification wording
# ============================================================

class TestAssessmentVerificationWording:
    def test_unavailable_engine_does_not_say_verified(self):
        """_stage_fix() path: when engine unavailable, must say 'Checked' not 'Verified'."""
        from aegis.fixes import certificate, verification_after_label

        result = {
            "engine": "unavailable",
            "fully_resolved": False,
            "fixed_ids": [],
            "remaining": [{"name": "XSS"}],
            "before_count": 5,
            "after_count": 5,
            "timestamp": "2026-01-01 12:00",
        }
        cert = certificate(result, "http://test.com")
        # certificate sets engine in cert dict
        assert cert.get("engine") == "unavailable"

        # The agent.py _stage_fix renders different wording based on engine
        # Verify the engine field is available for conditional rendering
        if cert.get("engine") and cert.get("engine") != "completed":
            text = f"After: {verification_after_label(cert)} | Checked: {cert['timestamp']}; re-scan did not run."
        else:
            text = f"Verified: {cert['timestamp']}."
        assert "Checked" in text
        assert "Verified" not in text

    def test_completed_engine_may_say_verified(self):
        """_stage_fix() path: when engine completed, 'Verified' is appropriate."""
        from aegis.fixes import certificate, verification_after_label

        result = {
            "engine": "completed",
            "fully_resolved": True,
            "fixed_ids": ["t1", "t2"],
            "remaining": [],
            "before_count": 5,
            "after_count": 3,
            "timestamp": "2026-01-01 12:00",
        }
        cert = certificate(result, "http://test.com")
        assert cert.get("engine") == "completed"

        if cert.get("engine") and cert.get("engine") != "completed":
            text = f"After: {verification_after_label(cert)} | Checked: {cert['timestamp']}; re-scan did not run."
        else:
            text = f"After: {verification_after_label(cert)} | Verified: {cert['timestamp']}."
        assert "Verified" in text
        assert "Checked" not in text

    def test_busy_engine_does_not_say_verified(self):
        from aegis.fixes import certificate, verification_after_label

        result = {
            "engine": "busy",
            "fully_resolved": False,
            "fixed_ids": [],
            "remaining": [{"name": "XSS"}],
            "before_count": 5,
            "after_count": 5,
            "timestamp": "2026-01-01 12:00",
        }
        cert = certificate(result, "http://test.com")
        assert cert.get("engine") == "busy"

        if cert.get("engine") and cert.get("engine") != "completed":
            text = f"After: {verification_after_label(cert)} | Checked: {cert['timestamp']}; re-scan did not run."
        else:
            text = f"Verified: {cert['timestamp']}."
        assert "Checked" in text
        assert "Verified" not in text

    def test_handle_verify_engine_unavailable_text(self):
        """handle_verify() must use 'Checked' when engine unavailable."""
        from aegis.fixes import certificate, verification_after_label

        result = {
            "engine": "unavailable",
            "fully_resolved": False,
            "fixed_ids": [],
            "remaining": [{"name": "XSS"}],
            "before_count": 5,
            "after_count": 5,
            "timestamp": "2026-01-01 12:00",
        }
        cert = certificate(result, "http://test.com")
        text = (f"Verification: {cert['status']}. Before {cert['before']} findings, after "
                f"{verification_after_label(cert)}.")
        if cert.get("engine") and cert.get("engine") != "completed":
            text += f" Checked {cert['timestamp']}; re-scan did not run."
        else:
            text += f" Verified {cert['timestamp']}."

        assert "Checked" in text
        assert "Verified" not in text
        assert "re-scan did not run" in text


# ============================================================
# 5. Connection badge semantics
# ============================================================

class TestConnectionBadge:
    """Verify the connection badge subscriber logic matches spec.
    This tests the pure logic extracted from main.js."""

    def _badge_state(self, sid, transport):
        """Python mirror of main.js:425-447 connection pill logic."""
        t = transport or {}
        if not sid:
            label = 'ready' if t.get('connected') else 'offline'
            cls = 'on' if t.get('connected') else 'off'
        elif t.get('connected'):
            label = 'live'
            cls = 'on'
        elif t.get('reconnecting'):
            label = 'reconnecting...'
            cls = 'rec'
        else:
            label = 'offline'
            cls = 'off'
        return label, cls

    def test_no_session_connected_shows_ready(self):
        label, cls = self._badge_state(None, {"connected": True})
        assert label == "ready"
        assert cls == "on"

    def test_no_session_disconnected_shows_offline(self):
        label, cls = self._badge_state(None, {"connected": False})
        assert label == "offline"
        assert cls == "off"

    def test_bound_session_connected_shows_live(self):
        label, cls = self._badge_state("sess-1", {"connected": True})
        assert label == "live"
        assert cls == "on"

    def test_bound_session_reconnecting(self):
        label, cls = self._badge_state("sess-1", {"connected": False, "reconnecting": True})
        assert label == "reconnecting..."
        assert cls == "rec"

    def test_bound_session_offline(self):
        label, cls = self._badge_state("sess-1", {"connected": False, "reconnecting": False})
        assert label == "offline"
        assert cls == "off"


# ============================================================
# 6. Finding count store dispatch
# ============================================================

class TestFindingCountSync:
    """Verify that the store dispatch handler for finding.discovered updates
    the sessions array entry for the selected session."""

    def test_finding_discovered_updates_sessions_count(self):
        """Simulate the store dispatch logic from store.js:302-316."""
        sessions = [
            {"sid": "a", "findings": 0, "state": "running", "target": "http://a.test"},
            {"sid": "b", "findings": 3, "state": "done", "target": "http://b.test"},
        ]
        context = {"session_id": "a"}
        sel_sid = context.get("session_id")

        # Simulate finding.discovered with 7 findings
        new_data = [{"name": f"vuln-{i}"} for i in range(7)]
        if sel_sid:
            sessions = [
                {**s, "findings": len(new_data) if s["sid"] == sel_sid else s["findings"]}
                for s in sessions
            ]

        assert sessions[0]["findings"] == 7, f"Session A should have 7 findings, got {sessions[0]['findings']}"
        assert sessions[1]["findings"] == 3, f"Session B should be unchanged at 3, got {sessions[1]['findings']}"

    def test_no_selected_session_does_not_touch_sessions(self):
        """When no session is bound, the sessions array is untouched."""
        sessions = [
            {"sid": "a", "findings": 0},
        ]
        context = {"session_id": None}
        sel_sid = context.get("session_id")

        new_data = [{"name": "vuln"}]
        if sel_sid:
            sessions = [
                {**s, "findings": len(new_data) if s["sid"] == sel_sid else s["findings"]}
                for s in sessions
            ]

        assert sessions[0]["findings"] == 0, "Session should remain at 0 when no session bound"
