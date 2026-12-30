"""CI-1.3 tests: prove resolved bound actions execute actual handlers."""
import time
from unittest.mock import patch

from fastapi.testclient import TestClient

from aegis.commands import HANDLERS, resolve_explicit_bound_action
from aegis.commands.handlers import handle_verify
from aegis.web.server import app
from aegis.web.driver import REGISTRY


def wait_for(predicate, timeout=6.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.03)
    return False


def make_session():
    sid, _ = REGISTRY.create(f"http://ci13-{time.time():.4f}.test")
    return sid


def _has_chat(client, sid):
    events = client.get(f"/api/sessions/{sid}/events").json().get("events", [])
    return any(isinstance(e, dict) and e.get("kind") == "chat" for e in events)


def _get_intent_names(client, sid):
    events = client.get(f"/api/sessions/{sid}/events").json().get("events", [])
    return [e.get("name") for e in events
            if isinstance(e, dict) and e.get("kind") == "intent"]


# ====================================================================
# Handler execution proof tests
# ====================================================================

class TestResolvedVerifyExecutesHandler:
    def test_verify_it_now_calls_handle_verify(self):
        """'Verify it now.' must invoke handle_verify, not generic LLM chat."""
        sid = make_session()
        with TestClient(app) as client:
            called_with = {}
            original = HANDLERS["verify"]

            def spy(slots, context, services):
                called_with["called"] = True
                called_with["session"] = context.session
                return original(slots, context, services)

            with patch.dict(HANDLERS, {"verify": spy}):
                r = client.post("/turn", json={
                    "session_id": sid,
                    "message": "Verify it now.",
                })
                assert r.status_code == 200
                assert r.json()["ok"] is True
                assert wait_for(lambda: _has_chat(client, sid))

            assert called_with.get("called") is True
            assert called_with.get("session") is not None
            intents = _get_intent_names(client, sid)
            assert "verify" in intents

    def test_verify_handler_deterministic_output(self):
        """handle_verify on demo findings (no template_id) must return the
        deterministic limitation message, not generic LLM text."""
        sid = make_session()
        with TestClient(app) as client:
            # Add findings without template_id
            session = REGISTRY.get(sid)
            session.data["findings"] = [
                {"severity": "medium", "name": "Missing CSP",
                 "matched_at": "/"},
            ]

            r = client.post("/turn", json={
                "session_id": sid,
                "message": "Verify it now.",
            })
            assert r.status_code == 200
            assert wait_for(lambda: _has_chat(client, sid))

            events = client.get(f"/api/sessions/{sid}/events").json()["events"]
            chats = [e for e in events if isinstance(e, dict) and e.get("kind") == "chat"]
            assert chats
            text = chats[-1].get("text", "").lower()
            # Must contain the deterministic handler text, not generic LLM
            assert "template" in text or "no template" in text or "cannot attribute" in text, \
                f"Expected deterministic handler text, got: {text[:200]}"


class TestResolvedFixExecutesHandler:
    def test_fix_it_now_calls_handle_fix(self):
        """'Fix it now.' must invoke handle_fix."""
        sid = make_session()
        with TestClient(app) as client:
            called_with = {}
            original = HANDLERS["fix"]

            def spy(slots, context, services):
                called_with["called"] = True
                return original(slots, context, services)

            with patch.dict(HANDLERS, {"fix": spy}):
                r = client.post("/turn", json={
                    "session_id": sid,
                    "message": "Fix it now.",
                })
                assert r.status_code == 200
                assert wait_for(lambda: _has_chat(client, sid))

            assert called_with.get("called") is True
            intents = _get_intent_names(client, sid)
            assert "fix" in intents


class TestResolvedReportExecutesHandler:
    def test_generate_report_calls_handle_report(self):
        """'Generate the PDF report.' must invoke handle_report."""
        sid = make_session()
        with TestClient(app) as client:
            called_with = {}
            original = HANDLERS["report"]

            def spy(slots, context, services):
                called_with["called"] = True
                called_with["slots"] = slots
                return original(slots, context, services)

            with patch.dict(HANDLERS, {"report": spy}):
                r = client.post("/turn", json={
                    "session_id": sid,
                    "message": "Generate the PDF report.",
                })
                assert r.status_code == 200
                assert wait_for(lambda: _has_chat(client, sid))

            assert called_with.get("called") is True
            assert called_with.get("slots", {}).get("format") == "pdf"
            intents = _get_intent_names(client, sid)
            assert "report" in intents


class TestResolvedStopExecutesHandler:
    def test_stop_scan_calls_handle_stop(self):
        """'Stop the scan.' must invoke handle_stop and cancel execution."""
        sid = make_session()
        session = REGISTRY.get(sid)
        with TestClient(app) as client:
            called_with = {}
            original = HANDLERS["stop"]

            def spy(slots, context, services):
                called_with["called"] = True
                return original(slots, context, services)

            with patch.dict(HANDLERS, {"stop": spy}):
                r = client.post("/turn", json={
                    "session_id": sid,
                    "message": "Stop the scan.",
                })
                assert r.status_code == 200

            assert called_with.get("called") is True
            # handle_stop cancels the execution; the worker gets
            # killed before it can emit events, so verify the cancel
            # was issued rather than checking for intent events.
            assert session.execution.cancellation_token.is_canceled()


# ====================================================================
# Discussion must NOT execute handlers
# ====================================================================

class TestDiscussionDoesNotExecuteHandler:
    def test_how_to_verify_does_not_call_handler(self):
        """'How do I verify that?' must NOT invoke handle_verify."""
        sid = make_session()
        with TestClient(app) as client:
            called = {"value": False}
            original = HANDLERS["verify"]

            def spy(slots, context, services):
                called["value"] = True
                return original(slots, context, services)

            with patch.dict(HANDLERS, {"verify": spy}):
                r = client.post("/turn", json={
                    "session_id": sid,
                    "message": "How do I verify that?",
                })
                assert r.status_code == 200
                assert wait_for(lambda: _has_chat(client, sid))

            assert called["value"] is False, \
                "Discussion question triggered verify handler"
            intents = _get_intent_names(client, sid)
            assert "verify" not in intents

    def test_should_verify_does_not_call_handler(self):
        """'Should we verify it now?' must NOT invoke handle_verify."""
        sid = make_session()
        with TestClient(app) as client:
            called = {"value": False}
            original = HANDLERS["verify"]

            def spy(slots, context, services):
                called["value"] = True
                return original(slots, context, services)

            with patch.dict(HANDLERS, {"verify": spy}):
                r = client.post("/turn", json={
                    "session_id": sid,
                    "message": "Should we verify it now?",
                })
                assert r.status_code == 200
                assert wait_for(lambda: _has_chat(client, sid))

            assert called["value"] is False
            intents = _get_intent_names(client, sid)
            assert "verify" not in intents

    def test_how_to_fix_does_not_call_handler(self):
        """'How do I fix it?' must NOT invoke handle_fix."""
        sid = make_session()
        with TestClient(app) as client:
            called = {"value": False}
            original = HANDLERS["fix"]

            def spy(slots, context, services):
                called["value"] = True
                return original(slots, context, services)

            with patch.dict(HANDLERS, {"fix": spy}):
                r = client.post("/turn", json={
                    "session_id": sid,
                    "message": "How do I fix it?",
                })
                assert r.status_code == 200
                assert wait_for(lambda: _has_chat(client, sid))

            assert called["value"] is False
            intents = _get_intent_names(client, sid)
            assert "fix" not in intents
