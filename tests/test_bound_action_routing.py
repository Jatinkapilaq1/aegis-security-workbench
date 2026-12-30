"""CI-1.2 bound-session action routing tests.

Tests for resolve_explicit_bound_action() and the /turn endpoint behavior:
- Bound-session discussion/advice questions must NOT trigger action handlers
- Bound-session clear imperative actions MUST route to proper handlers
- Slash commands continue to work as before
"""
import time

from fastapi.testclient import TestClient

from aegis.commands import resolve_explicit_bound_action, classify, IntentRouter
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
    sid, _ = REGISTRY.create(f"http://bound-{time.time():.4f}.test")
    return sid


# ====================================================================
# resolve_explicit_bound_action — unit tests
# ====================================================================

class TestResolveExplicitBoundAction:
    """Verify the resolver returns intent only for clear imperatives."""

    def test_verify_imperative(self):
        assert resolve_explicit_bound_action("Verify it now.") == ("verify", {})

    def test_verify_this_finding(self):
        assert resolve_explicit_bound_action("Verify this finding.") == ("verify", {})

    def test_reverify_it(self):
        assert resolve_explicit_bound_action("Re-verify it.") == ("verify", {})

    def test_fix_imperative(self):
        assert resolve_explicit_bound_action("Fix it now.") == ("fix", {})

    def test_remediate_it(self):
        assert resolve_explicit_bound_action("Remediate it.") == ("fix", {})

    def test_stop_scan(self):
        assert resolve_explicit_bound_action("Stop the scan.") == ("stop", {})

    def test_cancel_scan(self):
        assert resolve_explicit_bound_action("Cancel the assessment.") == ("stop", {})

    def test_generate_report(self):
        assert resolve_explicit_bound_action("Generate the PDF report.") == ("report", {"format": "pdf"})

    def test_create_report(self):
        assert resolve_explicit_bound_action("Create a report.") == ("report", {})

    def test_generate_docx(self):
        assert resolve_explicit_bound_action("Generate a docx report.") == ("report", {"format": "docx"})

    def test_scan_with_url_is_act(self):
        """'Scan http://example.com' IS a clear action — /turn and /api/intent must
        agree on it (v0.2.7 parity)."""
        assert resolve_explicit_bound_action("Scan http://example.com") == (
            "scan", {"target": "http://example.com"})

    def test_scan_with_host_goes_through_classify(self):
        """'Scan example.com' (no scheme) stays classification territory."""
        assert resolve_explicit_bound_action("Scan example.com") is None

    def test_question_returns_none(self):
        assert resolve_explicit_bound_action("How do I verify that?") is None

    def test_should_we_returns_none(self):
        assert resolve_explicit_bound_action("Should we verify it now?") is None

    def test_what_goes_into_returns_none(self):
        assert resolve_explicit_bound_action("What goes into the report?") is None

    def test_how_do_i_fix_returns_none(self):
        assert resolve_explicit_bound_action("How do I fix it?") is None

    def test_how_stopping_works_returns_none(self):
        assert resolve_explicit_bound_action("How does stopping work?") is None

    def test_hi_returns_none(self):
        assert resolve_explicit_bound_action("Hi") is None

    def test_what_did_you_find_returns_none(self):
        assert resolve_explicit_bound_action("What did you find?") is None

    def test_empty_returns_none(self):
        assert resolve_explicit_bound_action("") is None

    def test_none_returns_none(self):
        assert resolve_explicit_bound_action(None) is None

    def test_slash_command_returns_none(self):
        assert resolve_explicit_bound_action("/verify") is None

    def test_why_question_returns_none(self):
        assert resolve_explicit_bound_action("Why is that important?") is None

    def test_compare_returns_none(self):
        assert resolve_explicit_bound_action("Compare it with the second issue.") is None

    def test_explain_returns_none(self):
        assert resolve_explicit_bound_action("Explain SQL injection.") is None


# ====================================================================
# classify vs resolve — disambiguation
# ====================================================================

class TestClassifyVsResolve:
    """Verify that resolve() is a subset of classify() for imperatives,
    and that classify() alone incorrectly matches discussion questions."""

    def test_verify_question_classify_matches_but_resolve_rejects(self):
        classify_intent, _ = classify("How do I verify that?")
        resolve_result = resolve_explicit_bound_action("How do I verify that?")
        # classify matches "verify" due to keyword "verify", but resolve
        # correctly returns None because it's a question
        assert classify_intent == "verify"
        assert resolve_result is None

    def test_fix_question_classify_suppresses_and_resolve_rejects(self):
        classify_intent, _ = classify("How do I fix it?")
        resolve_result = resolve_explicit_bound_action("How do I fix it?")
        # v0.2.6: advisory "fix" questions are discussion (DISCUSS != ACT) — keyword
        # classification must NOT promote them to the fix action, and the resolver
        # rejects them too.
        assert classify_intent is None
        assert resolve_result is None

    def test_stop_question_classify_matches_but_resolve_rejects(self):
        classify_intent, _ = classify("Can you stop a scan?")
        resolve_result = resolve_explicit_bound_action("Can you stop a scan?")
        # "stop" keyword is suppressed for questions in classify too
        assert resolve_result is None

    def test_both_agree_on_clear_imperatives(self):
        for msg in ["Verify it now.", "Fix it now."]:
            ci, _ = classify(msg)
            rr = resolve_explicit_bound_action(msg)
            assert rr is not None, f"resolve returned None for: {msg}"
            assert ci == rr[0], f"classify={ci} != resolve={rr[0]} for: {msg}"

    def test_stop_imperative_resolve_overrides_classify(self):
        """'Stop the scan.' is classified as 'scan' by classify() because 'scan'
        keyword comes first.  But resolve_explicit_bound_action correctly returns
        'stop'.  This is intentional — the resolver is the authority for
        bound-session imperative detection."""
        ci, _ = classify("Stop the scan.")
        rr = resolve_explicit_bound_action("Stop the scan.")
        assert rr is not None
        assert rr[0] == "stop"
        assert ci == "scan"  # classify finds 'scan' first — that's OK


# ====================================================================
# /turn endpoint integration tests
# ====================================================================

class TestTurnEndpointBoundAction:
    """Test /turn endpoint behavior with bound sessions."""

    def test_discussion_question_no_verify_action(self):
        """'How do I verify that?' must NOT produce a verify intent event."""
        sid = make_session()
        with TestClient(app) as client:
            r = client.post("/turn", json={
                "session_id": sid,
                "message": "How do I verify that?",
            })
            assert r.status_code == 200
            assert r.json()["ok"] is True
            assert wait_for(lambda: _has_chat(client, sid))
            events = client.get(f"/api/sessions/{sid}/events").json()["events"]
            intent_events = [e for e in events
                             if isinstance(e, dict) and e.get("kind") == "intent"]
            verify_intents = [e for e in intent_events if e.get("name") == "verify"]
            assert len(verify_intents) == 0, \
                f"Discussion question produced verify intent: {verify_intents}"

    def test_should_we_verify_no_action(self):
        """'Should we verify it now?' must NOT produce a verify intent event."""
        sid = make_session()
        with TestClient(app) as client:
            r = client.post("/turn", json={
                "session_id": sid,
                "message": "Should we verify it now?",
            })
            assert r.status_code == 200
            assert wait_for(lambda: _has_chat(client, sid))
            events = client.get(f"/api/sessions/{sid}/events").json()["events"]
            intent_events = [e for e in events
                             if isinstance(e, dict) and e.get("kind") == "intent"]
            verify_intents = [e for e in intent_events if e.get("name") == "verify"]
            assert len(verify_intents) == 0

    def test_verify_it_now_routes_to_verify(self):
        """'Verify it now.' MUST produce a verify intent event."""
        sid = make_session()
        with TestClient(app) as client:
            r = client.post("/turn", json={
                "session_id": sid,
                "message": "Verify it now.",
            })
            assert r.status_code == 200
            assert r.json()["ok"] is True
            assert wait_for(lambda: _has_chat(client, sid))
            events = client.get(f"/api/sessions/{sid}/events").json()["events"]
            intent_events = [e for e in events
                             if isinstance(e, dict) and e.get("kind") == "intent"]
            verify_intents = [e for e in intent_events if e.get("name") == "verify"]
            assert len(verify_intents) > 0, \
                "Verify it now. did not produce verify intent event"

    def test_stop_the_scan_routes_to_stop(self):
        """'Stop the scan.' MUST invoke handle_stop and cancel execution."""
        sid = make_session()
        with TestClient(app) as client:
            r = client.post("/turn", json={
                "session_id": sid,
                "message": "Stop the scan.",
            })
            assert r.status_code == 200
            # handle_stop cancels execution immediately, killing the
            # worker before it can emit intent/chat events.  Verify
            # the cancel was issued.
            session = REGISTRY.get(sid)
            assert session is not None
            assert session.execution.cancellation_token.is_canceled()

    def test_fix_it_now_routes_to_fix(self):
        """'Fix it now.' MUST produce a fix intent event."""
        sid = make_session()
        with TestClient(app) as client:
            r = client.post("/turn", json={
                "session_id": sid,
                "message": "Fix it now.",
            })
            assert r.status_code == 200
            assert wait_for(lambda: _has_chat(client, sid))
            events = client.get(f"/api/sessions/{sid}/events").json()["events"]
            intent_events = [e for e in events
                             if isinstance(e, dict) and e.get("kind") == "intent"]
            fix_intents = [e for e in intent_events if e.get("name") == "fix"]
            assert len(fix_intents) > 0

    def test_generate_report_routes_to_report(self):
        """'Generate the PDF report.' MUST produce a report intent event."""
        sid = make_session()
        with TestClient(app) as client:
            r = client.post("/turn", json={
                "session_id": sid,
                "message": "Generate the PDF report.",
            })
            assert r.status_code == 200
            assert wait_for(lambda: _has_chat(client, sid))
            events = client.get(f"/api/sessions/{sid}/events").json()["events"]
            intent_events = [e for e in events
                             if isinstance(e, dict) and e.get("kind") == "intent"]
            report_intents = [e for e in intent_events if e.get("name") == "report"]
            assert len(report_intents) > 0

    def test_how_do_i_fix_no_action(self):
        """'How do I fix it?' must NOT produce a fix intent event."""
        sid = make_session()
        with TestClient(app) as client:
            r = client.post("/turn", json={
                "session_id": sid,
                "message": "How do I fix it?",
            })
            assert r.status_code == 200
            assert wait_for(lambda: _has_chat(client, sid))
            events = client.get(f"/api/sessions/{sid}/events").json()["events"]
            intent_events = [e for e in events
                             if isinstance(e, dict) and e.get("kind") == "intent"]
            fix_intents = [e for e in intent_events if e.get("name") == "fix"]
            assert len(fix_intents) == 0

    def test_explicit_intent_is_rejected(self):
        """S8/F-C6-04: clients cannot inject intent into the transcript."""
        sid = make_session()
        with TestClient(app) as client:
            r = client.post("/turn", json={
                "session_id": sid,
                "message": "test",
                "intent": "explain",
            })
            assert r.status_code == 400
            assert "server-derived" in r.json()["detail"]


def _has_chat(client, sid):
    """Check if session has a chat event."""
    events = client.get(f"/api/sessions/{sid}/events").json().get("events", [])
    return any(isinstance(e, dict) and e.get("kind") == "chat" for e in events)
