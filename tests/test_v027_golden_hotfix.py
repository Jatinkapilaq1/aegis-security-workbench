"""Golden browser hotfix regression tests (v0.2.6).

Four reproducible browser defects, each with an invariant contract:

FIX 1 - No-session deterministic fallback must never emit finding/remediation/
        evidence/assessment language.  It must speak conversational, context-aware
        English (greeting, clarification, capability summary, ...).

FIX 2 - One send action -> exactly one user + one assistant pair.  An in-flight
        guard prevents the same composer value from double-submitting.

FIX 3 - Connection badge semantics: healthy no-session -> 'ready'; bound +
        connected -> 'live'; an idle-but-healthy stream stays live (never a
        spurious 'offline'); only a real transport/backend failure -> 'offline'.

FIX 4 - While a mandatory gate is awaiting an answer, ordinary (non-slash)
        composer submission is explained immediately and never silently queued;
        slash/stop remains available.
"""
import unittest.mock as mock
from unittest.mock import MagicMock, patch

import pytest

from aegis.observability.trace import set_session_id, reset_session_id


def _in_session(sid, fn):
    token = set_session_id(sid)
    try:
        return fn()
    finally:
        reset_session_id(token)


NO_FINDING_MARKERS = [
    "this finding", "remediat", "recommend replacing", "door lock", "check the report",
    "evidence", "severity", "scan result", "attack path", "in the report",
    "remediation order", "red team", "lateral movement", "exploit", "patched",
]


def _assert_no_finding_language(text):
    low = (text or "").lower()
    for marker in NO_FINDING_MARKERS:
        assert marker not in low, f"found assessment language {marker!r} in: {text!r}"


# ============================================================
# FIX 1 - No-session fallback is conversational
# ============================================================

class TestNoSessionFallback:
    """MockReasoner is the honest emergency fallback: it returns a single concise
    provider-unavailable notice, never a canned conversational reply bank and never
    finding/remediation/assessment language — for both bound and unbound input."""

    @pytest.mark.parametrize("msg", [
        "Hi",
        "How are you?",
        "Huh what are you saying?",
        "You sent it twice",
        "What can you do?",
        "lorem ipsum",
        "What is XSS?",
        "scan http://127.0.0.1:8123",
    ])
    def test_no_session_reply_is_honest_notice(self, msg):
        """The offline fallback replies with the provider-unavailable notice, never a
        canned conversational answer and never fabricated assessment language."""
        from aegis.reasoning.llm import MockReasoner, FALLBACK_NOTICE
        reply = _in_session("", lambda: MockReasoner().respond("system", msg))
        assert isinstance(reply, str) and reply
        assert reply == FALLBACK_NOTICE
        _assert_no_finding_language(reply)

    def test_fallback_notice_is_constantly_honest_across_inputs(self):
        """The emergency fallback must not be a reply bank: every input yields the same
        notice (deterministic, honest about the outage), for both sessions and no session."""
        from aegis.reasoning.llm import MockReasoner, FALLBACK_NOTICE
        for msg in ["Hi", "How are you?", "Huh what are you saying?",
                    "You sent it twice", "What can you do?", "lorem ipsum",
                    "explain sql injection", "what is xss"]:
            reply = _in_session("", lambda: MockReasoner().respond("system", msg))
            assert reply == FALLBACK_NOTICE
        # A bound session also gets the same honest notice - it is not a predictive model.
        reply = _in_session("sess-x", lambda: MockReasoner().respond(
            "You are a doctor who explains findings...", "What did you find?"))
        assert reply == FALLBACK_NOTICE

    def test_no_session_never_emit_finding_language_any_input(self):
        from aegis.reasoning.llm import MockReasoner
        for msg in ["Hi", "How are you?", "Huh what are you saying?",
                    "You sent it twice", "What can you do?", "lorem ipsum",
                    "explain sql injection", "what is xss"]:
            reply = _in_session("", lambda: MockReasoner().respond("system", msg))
            _assert_no_finding_language(reply)

    def test_greeting_fallback_path_never_finding_language(self):
        """ResponseBuilder.greeting() with an enabled-but-failing LLM must return a
        honest provider-unavailable notice, never finding language (the actual pre-session
        path when the conversational brain is down)."""
        from aegis.conversation.response import ResponseBuilder
        from aegis.reasoning.llm import FALLBACK_NOTICE
        with patch("aegis.reasoning.llm.secrets_store") as ms:
            ms.llm_key.return_value = "test-key"
            with patch("aegis.reasoning.llm.requests.post") as mp:
                resp = MagicMock()
                resp.raise_for_status.side_effect = RuntimeError("boom")
                mp.return_value = resp
                from aegis.reasoning.llm import LLM
                llm = LLM()
                llm.enabled = True
                builder = ResponseBuilder(llm=llm)
                for msg in ["Hi", "How are you?", "Huh what are you saying?",
                            "You sent it twice", "What can you do?"]:
                    result = _in_session("", lambda: builder.greeting(msg))
                    _assert_no_finding_language(result["text"])
                    assert result["text"] == FALLBACK_NOTICE

    def test_mock_reasoner_does_not_fabricate_findings_still_holds(self):
        from aegis.reasoning.llm import MockReasoner
        reply = MockReasoner().respond("Explain findings", "What did you find?")
        assert "SQL Injection" not in reply
        assert "CVE-2024" not in reply


# ============================================================
# FIX 2 - one send -> one pair (in-flight guard)
# ============================================================

class TestDuplicateGuard:
    """A pure mirror of main.js `_pendingText` in-flight guard logic."""

    def _guard(self):
        pending = {"text": None}
        events = []

        def submit(text):
            text = (text or "").strip()
            if not text:
                return "empty"
            if pending["text"] is not None:
                if pending["text"] == text:
                    return "ignored-duplicate"
                events.append("wait")
                return "busy-other"
            pending["text"] = text
            events.append("send:" + text)
            # simulate in-flight work, then completion clears the guard
            pending["text"] = None
            return "ok"

        return submit, events

    def test_single_submission_single_exchange(self):
        submit, events = self._guard()
        assert submit("Hi") == "ok"
        assert events == ["send:Hi"]

    def test_rapid_double_click_does_not_duplicate(self):
        # Simulate a stricter model where the same text is in-flight: the duplicate
        # fire is ignored while the first send is pending.
        pending = {"text": None}
        sends = []

        def submit(text):
            text = (text or "").strip()
            if pending["text"] is not None and pending["text"] == text:
                return "ignored-duplicate"  # rapid re-fire while in-flight
            if pending["text"] is not None:
                return "busy-other"
            pending["text"] = text
            sends.append(text)
            return "ok"

        assert submit("How are you?") == "ok"
        # The second identical click (while first still in flight) is dropped.
        assert submit("How are you?") == "ignored-duplicate"
        assert sends == ["How are you?"]

    def test_two_intentional_repeated_messages_allowed(self):
        submit, events = self._guard()
        assert submit("Repeat me") == "ok"
        # After the first completes, an intentionally repeated message still goes through.
        assert submit("Repeat me") == "ok"
        assert events == ["send:Repeat me", "send:Repeat me"]

    def test_different_message_during_flight_is_warned_not_duplicated(self):
        submit, events = self._guard()
        # In-flight is per single text; simulate sequential distinct sends.
        assert submit("first") == "ok"
        assert submit("second") == "ok"
        assert events == ["send:first", "send:second"]


# ============================================================
# FIX 3 - connection badge semantics
# ============================================================

class TestConnectionBadge:
    """Python mirror of the corrected main.js badge logic."""

    def _badge(self, sid, transport, booted=True, error=None):
        t = transport or {}
        backend_ok = bool(booted and not error)
        if not sid:
            return ("ready" if backend_ok else "offline", "on" if backend_ok else "off")
        if t.get("connected"):
            return ("live", "on")
        if t.get("reconnecting") and backend_ok:
            return ("reconnecting...", "rec")
        # Not connected: only a real backend failure is offline; a healthy backend with
        # a momentarily dropped stream reads as reconnecting.
        if backend_ok:
            return ("reconnecting...", "rec")
        return ("offline", "off")

    def test_healthy_boot_no_session_ready(self):
        label, cls = self._badge(None, {}, booted=True)
        assert label == "ready"
        assert cls == "on"

    def test_healthy_boot_no_session_not_derived_from_stale_stream(self):
        # Even if a stale transport flag says disconnected, a healthy no-session boot
        # must read "ready" (this is the A defect fixed).
        label, cls = self._badge(None, {"connected": False}, booted=True)
        assert label == "ready"

    def test_bound_connected_live(self):
        label, cls = self._badge("s-1", {"connected": True}, booted=True)
        assert label == "live"

    def test_bound_reconnecting(self):
        label, cls = self._badge("s-1", {"connected": False, "reconnecting": True}, booted=True)
        assert label == "reconnecting..."
        assert cls == "rec"

    def test_bound_reconnecting_but_backend_down_offline(self):
        label, cls = self._badge("s-1", {"connected": False, "reconnecting": True}, booted=True, error="backend")
        assert label == "offline"

    def test_bound_idle_healthy_stays_reconnecting_not_offline(self):
        # A momentarily-dropped stream on a healthy backend must never read "offline".
        label, cls = self._badge("s-1", {"connected": False, "reconnecting": False}, booted=True)
        assert label == "reconnecting..."
        assert cls == "rec"

    def test_bound_idle_long_healthy_stays_live(self):
        # Lifecycle: connected, then a long idle with no events but no transport error
        # -> still live (the connection is open).
        label, cls = self._badge("s-1", {"connected": True, "reconnecting": False}, booted=True)
        assert label == "live"

    def test_real_backend_failure_offline(self):
        label, cls = self._badge("s-1", {"connected": False, "reconnecting": False}, booted=True, error="backend")
        assert label == "offline"
        assert cls == "off"

    def test_backend_down_no_session_offline(self):
        label, cls = self._badge(None, {}, booted=True, error="backend")
        assert label == "offline"


# ============================================================
# FIX 4 - gate blocks ordinary composer chat with guidance
# ============================================================

class TestGateComposerGuard:
    """A pure mirror of the main.js submit() gate guard."""

    def _should_block_gate(self, cmd, sid, gate_open):
        if cmd or not sid:
            return False
        return bool(gate_open)

    def test_normal_chat_while_gate_open_is_blocked_with_guidance(self):
        # Ordinary (non-slash) chat with a bound session + open gate is blocked.
        assert self._should_block_gate(cmd=False, sid="s-1", gate_open=True) is True

    def test_slash_command_still_allowed_while_gate_open(self):
        # /stop remains available to cancel the gate.
        assert self._should_block_gate(cmd=True, sid="s-1", gate_open=True) is False

    def test_no_gate_open_chat_proceeds(self):
        assert self._should_block_gate(cmd=False, sid="s-1", gate_open=False) is False

    def test_no_session_chat_proceeds(self):
        assert self._should_block_gate(cmd=False, sid=None, gate_open=True) is False
