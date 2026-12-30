"""v0.2.7 — DISCUSS != ACT global invariant + /turn vs /api/intent parity.

The invariant: advisory/advice/question language must NEVER execute an
operational handler through ANY path — not /api/intent, not /turn, not
participant delegation.  The ONLY natural-language bridge to execution is
resolve_explicit_bound_action(), which requires DETERMINISTIC ACT evidence
(direct or polite imperative).  classify() may "suggest" a semantic category,
but suggestion is not execution evidence; the gate is the enforcement.

Key disambiguation (per spec): "Can you verify it now?" / "Please verify it
now." are ACTs, while "Should I verify it now?" / "How do I verify that?" /
"Would verifying it help?" are DISCUSS — same principle for scan/stop/report/
fix.  For every pair, /turn and /api/intent must AGREE.
"""
import pytest

from aegis.commands import (IntentRouter, classify,
                            resolve_bound_evidence_request,
                            resolve_explicit_bound_action)
from aegis.context import Context, ContextResolver
from aegis.web.driver import Registry, Session

OPERATIONAL = {"scan", "verify", "fix", "report", "stop",
               "open", "close", "prefs", "plan", "delegate", "monitor"}

DISCUSS_MESSAGES = [
    "Should I verify it now?",
    "How do I verify that?",
    "Would verifying it help?",
    "Should I scan it again?",
    "Would rescanning help?",
    "Should I stop the assessment?",
    "Would stopping help?",
    "Should I generate a report?",
    "Would a report help?",
    "How should I fix finding #2?",
    "Should I fix finding #2?",
]

ACT_MESSAGES = [
    ("Verify it now.", "verify"),
    ("Please verify it now.", "verify"),
    ("Can you verify it now?", "verify"),
    ("Scan http://127.0.0.1:8123", "scan"),
    ("Please scan http://127.0.0.1:8123", "scan"),
    ("Can you scan http://127.0.0.1:8123?", "scan"),
    ("Stop the assessment.", "stop"),
    ("Please stop the assessment.", "stop"),
    ("Can you stop the assessment?", "stop"),
    ("Generate the PDF report.", "report"),
    ("Please generate the PDF report.", "report"),
    ("Can you generate the PDF report?", "report"),
    ("Fix finding #2.", "fix"),
    ("Please fix finding #2.", "fix"),
    ("Can you fix finding #2?", "fix"),
]

TARGET = "http://127.0.0.1:8123"


class _StubLLM:
    def __init__(self, reply="A natural answer."):
        self.enabled = True
        self._reply = reply

    def chat(self, system, user, max_tokens=1200):
        return self._reply


class _RecordingWorker:
    def __init__(self):
        self.submitted = []

    def submit(self, session, **kw):
        self.submitted.append({"session": session, **kw})


class _Services:
    def __init__(self, worker):
        self.worker = worker


def _bound_router():
    reg = Registry()
    reg.sessions = {}
    # State "pending" so handle_scan reuses this session (no real scan starts).
    s = Session("bsid-1", TARGET)
    reg.sessions[s.sid] = s
    worker = _RecordingWorker()
    router = IntentRouter(llm=_StubLLM(), resolver=ContextResolver(reg),
                          registry_=reg, worker=worker)
    return router, worker, s


def _api_intent_submitted(router, worker, msg, sid):
    """The /api/intent dispatch: IntentRouter.route (gate + handler + submit)."""
    before = len(worker.submitted)
    router.route(msg, session_id=sid)
    return [w.get("intent") for w in worker.submitted[before:]]


def _turn_submitted(router, worker, msg, sid):
    """Mirror the /turn endpoint decision path exactly (server.py:698)."""
    before = len(worker.submitted)
    action = resolve_explicit_bound_action(msg)
    if action:
        router.route_resolved(action[0], dict(action[1]), message=msg,
                              session_id=sid)
        return [w.get("intent") for w in worker.submitted[before:]]
    evidence = resolve_bound_evidence_request(msg)
    if evidence:
        router.route_resolved(evidence[0], dict(evidence[1]), message=msg,
                              session_id=sid)
        return [w.get("intent") for w in worker.submitted[before:]]
    # generic grounded turn: no intent is submitted
    return []


# ====================================================================
# resolve_explicit_bound_action — deterministic ACT evidence matrix
# ====================================================================

class TestResolveMatrix:

    @pytest.mark.parametrize("msg", DISCUSS_MESSAGES)
    def test_discuss_never_has_act_evidence(self, msg):
        assert resolve_explicit_bound_action(msg) is None, msg

    @pytest.mark.parametrize("msg,intent", ACT_MESSAGES)
    def test_act_has_deterministic_evidence(self, msg, intent):
        act = resolve_explicit_bound_action(msg)
        assert act is not None, msg
        assert act[0] == intent, (msg, act)

    def test_polite_verify_conserves_imperative(self):
        assert resolve_explicit_bound_action("Could you verify it now?") == (
            "verify", {})

    def test_polite_scan_extracts_url_target(self):
        assert resolve_explicit_bound_action("Can you scan http://127.0.0.1:8123?") == (
            "scan", {"target": "http://127.0.0.1:8123"})

    def test_polite_report_extracts_format(self):
        assert resolve_explicit_bound_action("Please generate the PDF report.") == (
            "report", {"format": "pdf"})

    def test_polite_explain_is_still_discussion(self):
        # "Can you explain X?" is advice/conversation: polite prefix is NOT
        # enough — the rest of the message must be an actual imperative.
        assert resolve_explicit_bound_action("Can you explain HSTS?") is None

    def test_would_you_bare_is_discussion(self):
        assert resolve_explicit_bound_action("Would you verify it now?") is None

    @pytest.mark.parametrize("msg", DISCUSS_MESSAGES)
    def test_classify_suggestion_is_never_act_evidence(self, msg):
        # classify() may legitimately suggest a semantic category ("verify",
        # "report") from keyword presence — that is a SUGGESTION, never
        # execution evidence.  ACT requires resolve_explicit_bound_action.
        name, _ = classify(msg)
        assert resolve_explicit_bound_action(msg) is None, msg
        _ = name  # suggestion is allowed; the gate is the enforcement


# ====================================================================
# PARITY — /turn and /api/intent must AGREE on every pair
# ====================================================================

class TestParityDiscuss:

    @pytest.mark.parametrize("msg", DISCUSS_MESSAGES)
    def test_no_operational_execution_on_either_path(self, msg):
        router, worker, session = _bound_router()

        api_intents = _api_intent_submitted(router, worker, msg, session.sid)
        turn_intents = _turn_submitted(router, worker, msg, session.sid)

        assert OPERATIONAL.isdisjoint(turn_intents), (msg, turn_intents)
        assert OPERATIONAL.isdisjoint(api_intents), (msg, api_intents)

    @pytest.mark.parametrize("msg", DISCUSS_MESSAGES)
    def test_turn_generic_no_intent(self, msg):
        router, worker, session = _bound_router()
        turn_intents = _turn_submitted(router, worker, msg, session.sid)
        assert turn_intents == [], (msg, turn_intents)


class TestParityAct:

    @pytest.mark.parametrize("msg,intent", ACT_MESSAGES)
    def test_both_paths_execute_the_act(self, msg, intent):
        router, worker, session = _bound_router()

        api_intents = _api_intent_submitted(router, worker, msg, session.sid)
        turn_intents = _turn_submitted(router, worker, msg, session.sid)

        assert intent in turn_intents, (msg, turn_intents)
        assert intent in api_intents, (msg, api_intents)

    @pytest.mark.parametrize("msg,intent", ACT_MESSAGES)
    def test_no_other_operational_intent(self, msg, intent):
        router, worker, session = _bound_router()
        api_intents = _api_intent_submitted(router, worker, msg, session.sid)
        turn_intents = _turn_submitted(router, worker, msg, session.sid)
        assert set(turn_intents) <= {intent, "explain"}, (msg, turn_intents)
        assert set(api_intents) <= {intent, "explain"}, (msg, api_intents)


# ====================================================================
# Delegate: a delegated goal may only dispatch via ACT evidence
# ====================================================================

class TestDelegateDiscussAct:

    def _delegate_context(self, session):
        ctx = Context()
        ctx.session = session
        ctx.asset = None
        ctx.author = "aegis"
        ctx.owner = "anonymous"
        return ctx

    def _delegate_slots(self, goal):
        return {"agent": "recon", "goal": goal}

    def _run_delegate(self, goal, monkeypatch):
        import aegis.participants as participants_mod

        router, worker, session = _bound_router()
        rec = {"id": "recon", "role": "specialist", "label": "Recon",
               "capabilities": ["scan", "verify", "fix", "report", "stop"]}
        monkeypatch.setattr(participants_mod, "get_participant",
                            lambda pid: rec)
        import aegis.commands.handlers as handlers_mod
        monkeypatch.setattr(handlers_mod.settings, "FEATURE_AGENTS", True)

        ctx = self._delegate_context(session)
        return handlers_mod.handle_delegate(self._delegate_slots(goal), ctx,
                                            _Services(worker)), worker

    def test_advisory_delegated_goal_never_submits(self, monkeypatch):
        for goal in DISCUSS_MESSAGES:
            result, worker = self._run_delegate(goal, monkeypatch)
            assert worker.submitted == [], (goal, result)
            assert result["type"] == "conversation", goal

    def test_explicit_delegated_goals_submit_action(self, monkeypatch):
        for msg, intent in ACT_MESSAGES:
            result, worker = self._run_delegate(msg, monkeypatch)
            assert worker.submitted, (msg, result)
            assert worker.submitted[-1]["intent"] == intent, (msg, worker.submitted)
            assert worker.submitted[-1]["author"] == "recon"

    def test_participant_capability_denial_still_applies(self, monkeypatch):
        # A deterministic ACT goal for a capability the participant lacks stays
        # denied (capability record is the authorization boundary, P-A5).
        import aegis.participants as participants_mod
        router, worker, session = _bound_router()
        rec = {"id": "recon", "role": "specialist", "label": "Recon",
               "capabilities": ["scan"]}  # no "report"
        monkeypatch.setattr(participants_mod, "get_participant",
                            lambda pid: rec)
        import aegis.commands.handlers as handlers_mod
        monkeypatch.setattr(handlers_mod.settings, "FEATURE_AGENTS", True)
        ctx = self._delegate_context(session)
        result = handlers_mod.handle_delegate(
            self._delegate_slots("Can you generate the report?"), ctx,
            _Services(worker))
        assert worker.submitted == []
        assert result["type"] == "conversation"
        assert "can't run that" in result.get("handler_text", "")