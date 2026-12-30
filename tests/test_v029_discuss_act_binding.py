"""v0.2.6 final — DISCUSS/ACT fix routing + no implicit latest-session binding.

BUG 1: Advisory "fix" questions ("Which issue should I fix first and why?",
"How should I fix finding #2?") must be GROUNDED CONVERSATION with ZERO fix
execution — the presence of the word "fix" must never authorize a remediation
playbook.  Explicit imperatives ("Fix finding #2.", "Generate the fix for
finding #2.", "Create the remediation artifact.") still route to the fix action.

BUG 2: With persisted sessions present, ordinary conversation with NO explicit
session_id must stay PRE-SESSION (ConversationThread, no assessment context).
Assessment context enters a turn ONLY through an explicit session_id.  Do not
bind the latest persisted assessment for general chat.
"""
import time

import pytest
from fastapi.testclient import TestClient

import aegis.commands.handlers as handlers_mod
from aegis.commands import IntentRouter, classify, resolve_explicit_bound_action
from aegis.context import ContextResolver
from aegis.web.driver import Registry, Session

ADVISORY_FIX_MESSAGES = [
    "Which issue should I fix first and why?",
    "What should I fix first?",
    "Which finding should I prioritize?",
    "How should I fix finding #2?",
    "Should I fix this first?",
    "How do I fix it?",
]

EXPLICIT_FIX_MESSAGES = [
    "Fix finding #2.",
    "Generate the fix for finding #2.",
    "Create the remediation artifact.",
]


class _StubLLM:
    def __init__(self, reply="A natural answer."):
        self.enabled = True
        self._reply = reply
        self.calls = 0
        self.last_system = None
        self.last_user = None

    def chat(self, system, user, max_tokens=1200):
        self.calls += 1
        self.last_system = system
        self.last_user = user
        return self._reply


class _RecordingWorker:
    def __init__(self):
        self.submitted = []

    def submit(self, session, **kw):
        self.submitted.append({"session": session, **kw})


def _make_session(sid, target, findings):
    s = Session(sid, target)
    s.data["findings"] = findings
    return s


def _router(resolver, registry, llm=None, worker=None):
    return IntentRouter(
        llm=llm or _StubLLM(),
        resolver=resolver,
        registry_=registry,
        worker=worker or _RecordingWorker(),
    )


def _bound_router(llm=None):
    reg = Registry()
    reg.sessions = {}
    s = _make_session("bsid-1", "http://127.0.0.1:8123", [
        {"severity": "high", "name": "Missing HSTS header",
         "matched_at": "/", "info": "No Strict-Transport-Security header."},
        {"severity": "medium", "name": "Missing Content-Security-Policy",
         "matched_at": "/", "info": "No CSP header set."},
    ])
    reg.sessions[s.sid] = s
    worker = _RecordingWorker()
    router = _router(ContextResolver(reg), reg, llm=llm, worker=worker)
    return router, worker, s


# ====================================================================
# BUG 1 — DISCUSS matrix: advisory "fix" is grounded conversation, never action
# ====================================================================

class TestAdvisoryFixClassification:

    @pytest.mark.parametrize("msg", ADVISORY_FIX_MESSAGES)
    def test_advisory_fix_never_classifies_to_fix(self, msg):
        name, _ = classify(msg)
        assert name != "fix", msg

    @pytest.mark.parametrize("msg", ADVISORY_FIX_MESSAGES)
    def test_advisory_fix_never_resolves_bound_action(self, msg):
        assert resolve_explicit_bound_action(msg) is None, msg

    @pytest.mark.parametrize("msg", EXPLICIT_FIX_MESSAGES)
    def test_explicit_fix_imperative_classifies_to_fix(self, msg):
        name, _ = classify(msg)
        assert name == "fix", msg

    @pytest.mark.parametrize("msg", EXPLICIT_FIX_MESSAGES)
    def test_explicit_fix_imperative_resolves_bound_action(self, msg):
        assert resolve_explicit_bound_action(msg) == ("fix", {}), msg


class TestBoundAdvisoryFixZeroFixExecution:

    @pytest.mark.parametrize("msg", ADVISORY_FIX_MESSAGES)
    def test_bound_advisory_fix_submits_no_fix_intent(self, msg, monkeypatch):
        """Even when the LLM classifier maliciously guesses "fix", an advisory
        question must degrade to grounded conversation — ZERO fix execution."""
        router, worker, session = _bound_router(_StubLLM(reply="fix"))
        router._llm_classify = lambda message: "fix"
        spy_calls = []
        real_fix = handlers_mod.HANDLERS["fix"]

        def spy(*a, **k):
            spy_calls.append(a)
            return real_fix(*a, **k)

        monkeypatch.setitem(handlers_mod.HANDLERS, "fix", spy)
        result = router.route(msg, session_id=session.sid)
        assert result["ok"] is True
        submitted = [w.get("intent") for w in worker.submitted]
        assert "fix" not in submitted, (msg, submitted)
        assert spy_calls == [], (msg, spy_calls)

    @pytest.mark.parametrize("msg", ADVISORY_FIX_MESSAGES)
    def test_pre_session_advisory_fix_is_conversation(self, msg):
        router, worker, _ = _bound_router(_StubLLM(reply="fix"))
        router._llm_classify = lambda message: "fix"
        result = router.route(msg, conversation_id="adv-1")
        assert result["ok"] is True
        assert result["queued"] is False
        assert result["reply"]["intent"] == "greeting"
        assert worker.submitted == []

    @pytest.mark.parametrize("msg", EXPLICIT_FIX_MESSAGES)
    def test_bound_explicit_fix_routes_to_fix(self, msg):
        router, worker, session = _bound_router(_StubLLM(reply="fix"))
        result = router.route(msg, session_id=session.sid)
        assert result["ok"] is True
        submitted = [w.get("intent") for w in worker.submitted]
        assert "fix" in submitted, (msg, submitted)


class TestTurnEndpointAdvisoryFix:

    def test_api_intent_advisory_fix_is_pre_session_transient(self):
        from aegis.web.server import app
        with TestClient(app) as client:
            r = client.post("/api/intent", json={
                "message": "Which issue should I fix first and why?",
                "conversation_id": "itn-1",
                "session_id": "",
            })
            assert r.status_code == 200
            body = r.json()
            assert body["ok"] is True
            assert body["queued"] is False
            assert body["reply"]["intent"] == "greeting"


# ====================================================================
# BUG 2 — no implicit latest-session binding for ordinary conversation
# ====================================================================

class TestNoImplicitLatestSessionBinding:

    def _registry_abc(self):
        reg = Registry()
        reg.sessions = {}
        reg.sessions["A"] = _make_session("A", "http://a.test", [
            {"severity": "info", "name": "Finding Alpha",
             "matched_at": "/", "info": "alpha-only"}])
        reg.sessions["B"] = _make_session("B", "http://b.test", [
            {"severity": "high", "name": "Cookie Fixation on login",
             "matched_at": "/login", "info": "b-only"}])
        reg.sessions["C"] = _make_session("C", "http://c.test", [
            {"severity": "medium", "name": "Open Redirect on /go",
             "matched_at": "/go", "info": "c-only"}])
        return reg

    def test_conversation_with_sessions_present_stays_pre_session(self):
        reg = self._registry_abc()
        stub = _StubLLM(reply="ok")
        worker = _RecordingWorker()
        router = _router(ContextResolver(reg), reg, llm=stub, worker=worker)
        result = router.route("hello there", conversation_id="A")
        assert result["ok"] is True
        assert result["queued"] is False
        assert result["reply"]["intent"] == "greeting"
        # No session may be bound and no assessment language may reach the LLM.
        assert worker.submitted == []
        assert stub.last_user is not None
        assert "http://b.test" not in stub.last_user
        assert "Cookie Fixation" not in stub.last_user
        assert "Open Redirect" not in stub.last_user

    def test_thread_history_only_no_cross_session_context(self):
        reg = self._registry_abc()
        stub = _StubLLM(reply="ok")
        router = _router(ContextResolver(reg), reg, llm=stub,
                         worker=_RecordingWorker())
        router.route("My codename is zucchini.", conversation_id="A")
        router.route("My codename is quokka.", conversation_id="C")
        stub.last_user = None
        router.route("what did I just tell you?", conversation_id="A")
        assert "zucchini" in (stub.last_user or "")
        assert "quokka" not in (stub.last_user or "")
        # No assessment/finding context either.
        assert "Cookie Fixation" not in (stub.last_user or "")
        assert "http://c.test" not in (stub.last_user or "")

    def test_explicit_session_binding_brings_assessment_context(self):
        reg = self._registry_abc()
        stub = _StubLLM(reply="ok")
        router = _router(ContextResolver(reg), reg, llm=stub,
                         worker=_RecordingWorker())
        plan = router._route_path("What did you find?",
                                  session_id="B")
        assert plan["session"] is not None
        assert plan["session"].sid == "B"
        assert plan["intent"] == "explain"
        # Unresolved no-session path must NOT resolve to any of A/B/C.
        ctx_none = router.resolver.resolve(registry=reg, allow_latest=False)
        assert ctx_none.session is None
        # Explicit B resolves even with allow_latest off (binding is explicit).
        ctx_explicit = router.resolver.resolve(session_id="B", registry=reg,
                                               allow_latest=False)
        assert ctx_explicit.session.sid == "B"

    def test_explicit_binding_still_binds_when_a_latest_session_exists(self):
        reg = self._registry_abc()
        worker = _RecordingWorker()
        router = _router(ContextResolver(reg), reg,
                         worker=worker)
        router.route("Why is the HSTS header missing?",
                     session_id="B")
        assert worker.submitted
        assert worker.submitted[-1]["session"].sid == "B"


class TestResolverExplicitOptOut:

    def test_resolver_default_still_uses_latest(self):
        """Other explicit product features (context/plans) keep the latest
        fallback; only the routing path opts out via allow_latest=False."""
        reg = Registry()
        reg.sessions = {}
        reg.sessions["s1"] = _make_session("s1", "http://x.test", [
            {"severity": "low", "name": "CSP missing", "matched_at": "/",
             "info": "x"}])
        reg.sessions["s2"] = _make_session("s2", "http://y.test", [
            {"severity": "low", "name": "CSP missing", "matched_at": "/",
             "info": "y"}])
        resolver = ContextResolver(reg)
        assert resolver.resolve(registry=reg).session.sid in ("s1", "s2")
        assert resolver.resolve(registry=reg, allow_latest=False).session is None


# ====================================================================
# direct ASSERT that the fix handler produces the remediation artifact
# (guard against a future regression that silently reroutes executions)
# ====================================================================

class TestFixExecutionStillWorksWhenImperative:

    def test_fix_finding_route_submits_fix_handler(self):
        router, worker, session = _bound_router(_StubLLM(reply="fix"))
        result = router.route("Generate the fix for finding #2.",
                              session_id=session.sid)
        assert result["ok"] is True
        assert [w.get("intent") for w in worker.submitted] == ["fix"]