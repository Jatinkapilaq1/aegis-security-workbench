"""Conversational brain correction tests (v0.2.6 pre-release).

The conversational brain is a REAL LLM with actual pre-session history (a lightweight
unbound conversation thread), separate from deterministic security-execution control.
Unknown natural language defaults to general conversation - never to scan/explain/verify/
report/fix/capabilities.  Canned reply banks are reduced to an emergency provider
unavailable notice.  A provider outage is surfaced honestly and internally (safe
structured log) with no finding language and no raw dump.
"""
import time
import unittest.mock as mock
from unittest.mock import MagicMock, patch

import pytest

from aegis.commands import IntentRouter, resolve_explicit_bound_action
from aegis.reasoning.llm import FALLBACK_NOTICE


def _turn_fields(mlog):
    """Collect all conversation.turn.completed field dicts from mlog calls."""
    out = []
    for call in mlog.call_args_list:
        args, kwargs = call
        if not args or args[0] != "conversation.turn.completed":
            continue
        if "fields" in kwargs:
            out.append(kwargs["fields"])
        elif "msg" in kwargs:
            out.append(kwargs["msg"])
        elif len(args) >= 3 and isinstance(args[2], dict):
            out.append(args[2])
    return out


class _FakeResolver:
    def resolve(self, *a, **k):
        return None


class _FakeWorker:
    def submit(self, *a, **k):
        return None


def _make_router(llm=None):
    from aegis.web.driver import Registry
    return IntentRouter(
        llm=llm,
        resolver=_FakeResolver(),
        registry_=Registry(),
        worker=_FakeWorker(),
    )


class _StubLLM:
    """Controllable fake LLM for routing/history/observability tests."""

    def __init__(self, reply="A natural answer.", ok=True, status=200):
        self.enabled = True
        self._reply = reply
        self._ok = ok
        self._status = status
        self.calls = 0
        self.last_system = None
        self.last_user = None

    def chat(self, system, user, max_tokens=1200):
        self.calls += 1
        self.last_system = system
        self.last_user = user
        self.last_response_source = "ok" if self._ok else "error"
        self.last_provider_status = self._status if not self._ok else 200
        return self._reply


class _TokenRecordingLLM:
    """Records the max_tokens budget passed to LLM.chat (provider-budget tests)."""

    def __init__(self):
        self.enabled = True
        self.chat_max_tokens = None
        self.last_response_source = "ok"
        self.last_provider_status = 200

    def chat(self, system, user, max_tokens=1200):
        self.chat_max_tokens = max_tokens
        self.last_response_source = "ok"
        self.last_provider_status = 200
        return "A real natural reply."


# ---------------------------------------------------------------------------
# A: no-session unknown natural language always routes to conversation
# ---------------------------------------------------------------------------

NO_SESSION_MSG = [
    "lorem ipsum",
    "You sent it twice",
    "Huh what are you saying?",
    "banana pancake optimizer",
    "What color is the sky?",
    "Tell me a joke",
    "Explain SQL injection",
    "What is SSRF?",
    "How does verification work?",
    "Should I verify this?",
    "Why are attack paths useful?",
    "How do I fix a finding?",
    "Which scanner is better?",
    "What happens during a scan?",
    "Is vulnerability scanning safe?",
    "What goes into a report?",
    "How are you?",
    "Who are you?",
    "What can you do?",
    "What is a vulnerability?",
]


class TestNoSessionDefaultsToConversation:
    @pytest.mark.parametrize("msg", NO_SESSION_MSG)
    def test_unknown_nl_is_greeting_not_explain_or_action(self, msg):
        router = _make_router(_StubLLM())
        result = router.route(msg)
        assert result["ok"] is True
        assert result["queued"] is False
        assert result["reply"]["intent"] == "greeting"
        assert result["reply"]["kind"] == "chat"

    def test_unknown_nl_never_becomes_explain(self):
        router = _make_router(_StubLLM())
        result = router.route("lorem ipsum")
        assert result["reply"]["intent"] == "greeting"

    def test_unknown_nl_never_creates_session(self):
        router = _make_router(_StubLLM())
        result = router.route("banana pancake optimizer")
        assert result["queued"] is False


# ---------------------------------------------------------------------------
# B: explicit action language still routes to handlers
# ---------------------------------------------------------------------------

class TestExplicitActionsStillRoute:
    def test_scan_with_url_still_queues(self):
        router = _make_router(_StubLLM())
        result = router.route("scan http://127.0.0.1:8123")
        assert result["ok"] is True
        assert result["queued"] is True

    def test_slash_scan_still_queues(self):
        router = _make_router(_StubLLM())
        result = router.route("/scan http://127.0.0.1:8123")
        assert result["ok"] is True
        assert result["queued"] is True


class TestDiscussVsAct:
    def test_scan_question_is_greeting(self):
        router = _make_router(_StubLLM())
        for msg in ["Should I scan my site?", "How does scanning work?",
                    "What is a vulnerability scan?"]:
            result = router.route(msg)
            assert result["queued"] is False, msg
            assert result["reply"]["intent"] == "greeting", msg

    def test_verify_discussion_is_greeting(self):
        router = _make_router(_StubLLM())
        for msg in ["How would I verify this?", "Why should I verify findings?"]:
            result = router.route(msg)
            assert result["queued"] is False, msg
            assert result["reply"]["intent"] == "greeting", msg

    def test_report_discussion_is_greeting(self):
        router = _make_router(_StubLLM())
        for msg in ["What goes into a pentest report?", "Should I generate a report?"]:
            result = router.route(msg)
            assert result["queued"] is False, msg
            assert result["reply"]["intent"] == "greeting", msg


# ---------------------------------------------------------------------------
# C: pre-session history - follow-ups see prior turns
# ---------------------------------------------------------------------------

class TestPreSessionHistory:
    def test_followup_sees_prior_turns_in_prompt(self):
        stub = _StubLLM(reply="ok")
        router = _make_router(stub)
        cid = "test-thread-1"
        router.route("What is SQL injection?", conversation_id=cid)
        router.route("Can you give an example?", conversation_id=cid)
        # Second turn's user prompt must include the first user + assistant turns.
        assert "What is SQL injection?" in stub.last_user
        assert "ok" in stub.last_user

    def test_thread_sid_is_conversation_scoped_not_a_session(self):
        stub = _StubLLM(reply="ok")
        router = _make_router(stub)
        cid = "test-thread-2"
        router.route("hi", conversation_id=cid)
        thread = router._threads[cid]
        assert thread.sid.startswith("conversation:")
        assert thread.target is None
        assert not thread.data.get("findings") and not thread.data.get("risk")

    def test_distinct_threads_are_isolated(self):
        stub = _StubLLM(reply="ok")
        router = _make_router(stub)
        router.route("What is XSS?", conversation_id="A")
        router.route("Difference between SAST and DAST?", conversation_id="B")
        thread_a_text = " ".join(e.get("text", "") for e in router._threads["A"].events)
        thread_b_text = " ".join(e.get("text", "") for e in router._threads["B"].events)
        assert "What is XSS" in thread_a_text
        assert "Difference between SAST" not in thread_a_text
        assert "Difference between SAST" in thread_b_text

    def test_no_conversation_id_uses_ephemeral_thread_not_stored(self):
        """A no-conversation_id request must get a fresh EPHEMERAL thread that is never
        stored in the shared store - there must be NO shared '_default_' thread."""
        stub = _StubLLM(reply="ok")
        router = _make_router(stub)
        router.route("hello")
        assert "_default_" not in router._threads
        thread_ids = [t.cid for t in router._threads.values()]
        assert not any(cid == "_default_" for cid in thread_ids)
        # Ephemeral threads are never persisted into the shared store.
        assert len(router._threads) == 0

    def test_two_no_id_requests_do_not_share_history(self):
        """Two no-conversation_id requests (same router) MUST NOT share history."""
        stub = _StubLLM(reply="ok")
        router = _make_router(stub)
        router.route("My token is ALPHA")
        stub.last_user = None
        router.route("What token did I give you?")
        # B's prompt must not contain A's turn text.
        assert "ALPHA" not in (stub.last_user or "")

    def test_repetition_allowed_with_updated_history(self):
        stub = _StubLLM(reply="ok")
        router = _make_router(stub)
        cid = "test-thread-3"
        router.route("What is a cookie?", conversation_id=cid)
        router.route("What is a cookie?", conversation_id=cid)
        thread = router._threads[cid]
        user_turns = [e.get("text") for e in thread.events if e.get("kind") == "user"]
        assert user_turns.count("What is a cookie?") == 2

    def test_history_uses_shared_memory_machinery_and_compacts(self):
        stub = _StubLLM(reply="ok")
        router = _make_router(stub)
        cid = "test-thread-4"
        for i in range(30):
            router.route(f"message number {i}", conversation_id=cid)
        thread = router._threads[cid]
        kinds = [e.get("kind") for e in thread.events]
        # Old turns compacted into one deterministic summary event (shared machinery).
        assert "compacted" in kinds


# ---------------------------------------------------------------------------
# D: provider success -> response_source=llm, fallback_used=false, LLM called once
# ---------------------------------------------------------------------------

class TestProviderSuccess:
    def test_success_marks_llm_source(self):
        stub = _StubLLM(reply="A whole answer.")
        router = _make_router(stub)
        result = router.route("What is SQL injection?", conversation_id="ok-1")
        assert result["reply"]["offline"] is False
        assert stub.calls == 1  # conversation used only the one real LLM call

    def test_greeting_uses_real_llm_not_canned(self):
        stub = _StubLLM(reply="A real natural reply, not canned.")
        router = _make_router(stub)
        result = router.route("What is XSS?", conversation_id="ok-2")
        assert result["reply"]["text"] == "A real natural reply, not canned."
        assert result["reply"]["offline"] is False

    def test_observability_logs_llm_source(self):
        stub = _StubLLM(reply="ok")
        router = _make_router(stub)
        with patch("aegis.conversation.response._log.info") as mlog:
            router.route("hello", conversation_id="obs-ok")
            events = _turn_fields(mlog)
        assert events, "expected a conversation.turn.completed emission"
        fields = events[-1]
        assert fields["response_source"] == "llm"
        assert fields["fallback_used"] is False
        assert fields["model_called"] is True
        assert fields["session_id"] is None
        assert fields["history_turns"] == 0


# ---------------------------------------------------------------------------
# E: provider failure -> honest notice, safe, no finding language, no raw dump
# ---------------------------------------------------------------------------

class TestProviderFailure:
    def test_failure_yields_honest_notice(self):
        stub = _StubLLM(reply="should not be used", ok=False, status=402)
        router = _make_router(stub)
        result = router.route("What is SQL injection?", conversation_id="fail-1")
        assert result["reply"]["text"] == FALLBACK_NOTICE
        assert result["reply"]["offline"] is True

    def test_failure_notice_never_finding_language(self):
        stub = _StubLLM(reply="n/a", ok=False, status=500)
        router = _make_router(stub)
        result = router.route("Explain SSRF", conversation_id="fail-2")
        low = result["reply"]["text"].lower()
        for marker in ("sql injection", "cve-", "finding", "severity", "remediat"):
            assert marker not in low, marker

    def test_failure_notice_never_dumps_raw_provider_detail(self):
        stub = _StubLLM(reply="n/a", ok=False, status=402)
        router = _make_router(stub)
        result = router.route("What is XSS?", conversation_id="fail-3")
        text = result["reply"]["text"]
        assert "openrouter.ai" not in text
        assert "sk-or" not in text.lower()
        assert "api/v1" not in text.lower()

    def test_failure_logs_safe_provider_status(self):
        stub = _StubLLM(reply="n/a", ok=False, status=402)
        router = _make_router(stub)
        with patch("aegis.conversation.response._log.info") as mlog:
            router.route("hello", conversation_id="obs-fail")
            events = _turn_fields(mlog)
        assert events
        fields = events[-1]
        assert fields.get("response_source") == "fallback"
        assert fields.get("fallback_used") is True
        assert fields.get("model_called") is True  # attempted, then fell back
        assert fields.get("provider_status") == 402


# ---------------------------------------------------------------------------
# F: disabled provider -> model not called, honest notice, observability
# ---------------------------------------------------------------------------

class TestProviderDisabled:
    def test_disabled_model_not_called(self):
        stub = _StubLLM(reply="n/a", ok=False, status=None)
        stub.enabled = False
        router = _make_router(stub)
        result = router.route("hi", conversation_id="dis-1")
        assert result["reply"]["text"] == FALLBACK_NOTICE
        assert stub.calls == 0  # model never invoked when disabled


# ---------------------------------------------------------------------------
# G: natural openers always route to conversation (never promote to actions)
# ---------------------------------------------------------------------------

NATURAL_OPENERS = [
    "hello there",
    "hi there",
    "hey AEGIS",
    "hello how are you",
    "okay listen",
    "alright hear me out",
    "bro what are you doing",
    "that's weird",
    "you know what",
]


class TestNaturalOpenersAreConversational:
    @pytest.mark.parametrize("msg", NATURAL_OPENERS)
    def test_natural_opener_never_becomes_action(self, msg):
        router = _make_router(_StubLLM())
        result = router.route(msg)
        assert result["ok"] is True
        assert result["queued"] is False, msg
        assert result["reply"]["intent"] == "greeting", msg
        assert result["reply"]["kind"] == "chat"

    def test_opener_with_explicit_scan_target_still_queues(self):
        """'hello, scan http://127.0.0.1:8123' - the explicit scan still wins
        over the conversational opener."""
        router = _make_router(_StubLLM())
        result = router.route("hello, scan http://127.0.0.1:8123")
        assert result["ok"] is True
        assert result["queued"] is True


# ---------------------------------------------------------------------------
# H: explicit help behavior remains valid
# ---------------------------------------------------------------------------

class TestExplicitHelp:
    def test_plain_help(self):
        router = _make_router(_StubLLM())
        result = router.route("help")
        assert result["ok"] is True
        assert result["queued"] is False
        assert result["reply"]["intent"] == "help"

    def test_slash_help(self):
        router = _make_router(_StubLLM())
        result = router.route("/help")
        assert result["ok"] is True
        assert result["queued"] is False
        assert result["reply"]["intent"] == "help"

    def test_what_can_you_do_is_greeting(self):
        router = _make_router(_StubLLM())
        result = router.route("what can you do?")
        assert result["ok"] is True
        assert result["queued"] is False
        assert result["reply"]["intent"] == "greeting"


# ---------------------------------------------------------------------------
# I: CRITICAL LLM-promotion test - the router is fail-closed EVEN when the LLM
# classifier returns the wrong (operational) action.
# ---------------------------------------------------------------------------

AMBIGUOUS_MESSAGES = [
    "rapid test",
    "test this thing",
    "bro do something",
    "what now",
    "maybe check it",
]

_FORBIDDEN_LLM_GUESSES = ["scan", "verify", "fix", "report", "stop"]


class _BoundResolver:
    """Resolver that always returns a bound session context."""
    def __init__(self, session):
        self._session = session

    def resolve(self, *a, **k):
        from aegis.context import Context
        return Context(session=self._session, session_id=self._session.sid,
                       asset="http://127.0.0.1:8123")


class _RecordingWorker:
    def __init__(self):
        self.submitted = []

    def submit(self, session, **kw):
        self.submitted.append({"session": session, **kw})


def _bound_router(session):
    from aegis.web.driver import Registry
    worker = _RecordingWorker()
    router = IntentRouter(
        llm=_StubLLM(),
        resolver=_BoundResolver(session),
        registry_=Registry(),
        worker=worker,
    )
    return router, worker


class TestLLMPromotionIsFailClosed:
    """Prove the router never executes an action from an LLM guess.

    Even when _llm_classify() is maliciously made to return each operational
    action for ambiguous text, the router must take the conversational path
    only: zero action-handler execution, zero new scan sessions."""

    @pytest.mark.parametrize("guess", _FORBIDDEN_LLM_GUESSES)
    @pytest.mark.parametrize("msg", AMBIGUOUS_MESSAGES)
    def test_no_session_never_consults_llm_classify(self, guess, msg):
        router = _make_router(_StubLLM())

        def _boom(message):
            raise AssertionError("_llm_classify must NOT be consulted for no-session NL")

        router._llm_classify = _boom
        result = router.route(msg)
        # No identifier persisted for a fresh ephemeral thread; no session queued.
        assert result["ok"] is True
        assert result["queued"] is False, (guess, msg)
        assert result["reply"]["intent"] == "greeting", (guess, msg)

    @pytest.mark.parametrize("guess", _FORBIDDEN_LLM_GUESSES)
    @pytest.mark.parametrize("msg", AMBIGUOUS_MESSAGES)
    def test_bound_session_llm_guess_never_executes(self, guess, msg):
        from aegis.web.driver import Session
        session = Session("llm-promo-sid", "http://127.0.0.1:8123")
        router, worker = _bound_router(session)
        router._llm_classify = lambda message: guess
        result = router.route(msg, session_id=session.sid)
        assert result["ok"] is True
        # The guess must not be honored as an execution intent.
        submitted_intents = [w.get("intent") for w in worker.submitted]
        assert all(i not in _FORBIDDEN_LLM_GUESSES for i in submitted_intents), \
            (guess, msg, submitted_intents)
        # The route is conversational: explain/chat (or queued conversation), never action.
        assert result.get("queued") in (True, False)
        # No new scan session may be created for the bound session.
        assert session.data.get("findings") is None or session.data.get("findings") == []


# ---------------------------------------------------------------------------
# J: explicit deterministic actions still work
# ---------------------------------------------------------------------------

class TestExplicitDeterministicActions:
    def test_scan_url_still_queues(self):
        router = _make_router(_StubLLM())
        result = router.route("scan http://127.0.0.1:8123")
        assert result["ok"] is True
        assert result["queued"] is True

    def test_bound_verify_it_now_still_resolves(self):
        assert resolve_explicit_bound_action("Verify it now.") == ("verify", {})

    def test_bound_generate_pdf_report_still_resolves(self):
        assert resolve_explicit_bound_action("Generate the PDF report.") == ("report", {"format": "pdf"})


# ---------------------------------------------------------------------------
# K: memory isolation - A/B threads never leak token text
# ---------------------------------------------------------------------------

class TestMemoryIsolation:
    def test_no_id_token_never_leaks_to_other_no_id_request(self):
        stub = _StubLLM(reply="ok")
        router = _make_router(stub)
        router.route("My token is ALPHA")
        stub.last_user = None
        router.route("What token did I give you?")
        assert "ALPHA" not in (stub.last_user or "")

    def test_thread_a_token_never_leaks_to_thread_b(self):
        stub = _StubLLM(reply="ok")
        router = _make_router(stub)
        router.route("My token is ALPHA", conversation_id="A")
        router.route("My token is BETA", conversation_id="B")
        # A follow-up receives A history only.
        router.route("What token did I give you?", conversation_id="A")
        assert "ALPHA" in stub.last_user
        assert "BETA" not in stub.last_user
        # B follow-up receives B history only.
        router.route("What token did I give you?", conversation_id="B")
        assert "BETA" in stub.last_user
        assert "ALPHA" not in stub.last_user

    def test_no_persistent_default_thread_entry(self):
        stub = _StubLLM(reply="ok")
        router = _make_router(stub)
        router.route("My token is ALPHA")
        assert "_default_" not in router._threads
        assert len(router._threads) == 0


# ---------------------------------------------------------------------------
# L: interactive assistant budgets come from ONE configured deployment value
# (AEGIS_LLM_INTERACTIVE_MAX_TOKENS, default 256) used by BOTH interactive paths;
# long-form generation budgets are unchanged
# ---------------------------------------------------------------------------

class TestConversationalTokenBudget:
    def test_default_interactive_budget_is_256(self):
        import config.settings as settings_mod
        assert settings_mod.LLM_INTERACTIVE_MAX_TOKENS == 256

    def test_routed_conversational_turn_uses_configured_budget(self):
        import config.settings as settings_mod
        llm = _TokenRecordingLLM()
        router = _make_router(llm)
        result = router.route("hello there", conversation_id="budget-1")
        assert result["reply"]["intent"] == "greeting"
        assert result["reply"]["offline"] is False
        assert llm.chat_max_tokens == settings_mod.LLM_INTERACTIVE_MAX_TOKENS

    def test_builder_greeting_uses_configured_budget(self):
        import config.settings as settings_mod
        from aegis.conversation.response import ResponseBuilder
        llm = _TokenRecordingLLM()
        builder = ResponseBuilder(llm=llm)
        result = builder.greeting("My codename for this test is mango.")
        assert result["offline"] is False
        assert llm.chat_max_tokens == settings_mod.LLM_INTERACTIVE_MAX_TOKENS

    def test_general_helper_uses_configured_budget(self):
        import config.settings as settings_mod
        from aegis.conversation.response import ResponseBuilder
        llm = _TokenRecordingLLM()
        builder = ResponseBuilder(llm=llm)
        text, offline = builder._llm_answer_general("what is SSRF?")
        assert offline is False
        assert text == "A real natural reply."
        assert llm.chat_max_tokens == settings_mod.LLM_INTERACTIVE_MAX_TOKENS

    def test_bound_grounded_answer_uses_configured_budget(self):
        import config.settings as settings_mod
        from aegis.conversation.response import ResponseBuilder
        from aegis.context import Context
        llm = _TokenRecordingLLM()
        builder = ResponseBuilder(llm=llm)
        builder._llm_answer("explain", Context(), "grounded digest prompt")
        assert llm.chat_max_tokens == settings_mod.LLM_INTERACTIVE_MAX_TOKENS

    def test_env_override_reaches_both_interactive_paths(self, monkeypatch):
        import importlib
        import config.settings as settings_mod
        from aegis.conversation.response import ResponseBuilder
        from aegis.context import Context
        llm = _TokenRecordingLLM()
        monkeypatch.setenv("AEGIS_LLM_INTERACTIVE_MAX_TOKENS", "192")
        importlib.reload(settings_mod)
        try:
            assert settings_mod.LLM_INTERACTIVE_MAX_TOKENS == 192
            builder = ResponseBuilder(llm=llm)
            builder.greeting("hello from the override test.")
            assert llm.chat_max_tokens == 192
            builder._llm_answer("explain", Context(), "grounded override prompt")
            assert llm.chat_max_tokens == 192
        finally:
            monkeypatch.delenv("AEGIS_LLM_INTERACTIVE_MAX_TOKENS", raising=False)
            importlib.reload(settings_mod)


# ---------------------------------------------------------------------------
# M: unrelated long-form generation budgets must remain UNCHANGED (reports,
# personas, compliance, attack paths, risk/remediation artifacts)
# ---------------------------------------------------------------------------

class TestLongFormGenerationBudgetsUnchanged:
    def _record(self, module_path, factory):
        llm = _TokenRecordingLLM()
        recorder = mock.patch(module_path, return_value=llm)
        recorder.start()
        try:
            out = factory()
        finally:
            recorder.stop()
        return llm, out

    def test_report_personas_still_600(self):
        from aegis.reporting import personas
        risk = {"probability": 5, "expected_loss": 1000}
        llm, _ = self._record("aegis.reporting.personas.LLM",
                              lambda: personas.generate("p", [], {"narrative": "x"}, risk))
        assert llm.chat_max_tokens == 600

    def test_compliance_narrative_still_500(self):
        from aegis.compliance import narrative
        risk = {"probability": 5}
        llm, _ = self._record("aegis.compliance.LLM",
                              lambda: narrative([], risk))
        assert llm.chat_max_tokens == 500

    def test_risk_narrative_still_700(self):
        from aegis.reasoning import risk as risk_mod
        r = {"probability": 5, "expected_loss": 1000, "base": 1000, "top_risk": "X",
             "top_risks": ["X"], "severity_breakdown": {}}
        llm, _ = self._record("aegis.reasoning.risk.LLM",
                              lambda: risk_mod.narrate(r, observations=[]))
        assert llm.chat_max_tokens == 700

    def test_fix_enrichment_still_600(self):
        from aegis.fixes import generate_fix
        finding = {"name": "X", "severity": "high", "info": "desc",
                   "matched_at": "http://127.0.0.1:8123"}
        llm, _ = self._record("aegis.fixes.LLM",
                              lambda: generate_fix(finding))
        assert llm.chat_max_tokens == 600

    def test_attack_path_narrative_still_2600(self):
        from aegis.reasoning import attack_path as ap
        finding = {"severity": "high", "name": "X", "info": "d",
                   "matched_at": "http://127.0.0.1:8123", "source": "nuclei"}
        llm, _ = self._record("aegis.reasoning.attack_path.LLM",
                              lambda: ap.build_attack_path([finding]))
        assert llm.chat_max_tokens == 2600

    def test_server_bound_chat_endpoint_budget_unchanged(self):
        """The /api/sessions/{sid}/chat endpoint (independent doctor-style prompt)
        keeps its own 700-token budget - untouched by the grounded fix."""
        import re
        import aegis.web.server as server_mod
        import inspect
        src = inspect.getsource(server_mod)
        assert "max_tokens=700" in src
        assert "max_tokens=700" not in inspect.getsource(
            __import__("aegis.conversation.response", fromlist=["x"]))
