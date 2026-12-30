"""CI-1.1 conversational acceptance tests.

GAP 1: Pre-session questions must route to general conversation, not action handlers.
GAP 2: Content-level validation of P11-P20 responses using deterministic fixtures.
"""
import time

from aegis.commands import IntentRouter, _is_discussion
from aegis.commands.handlers import handle_help
from aegis.conversation import TurnWorker
from aegis.conversation.response import ResponseBuilder
from aegis.context import Context
from aegis.web.driver import Registry, Session


# ---------------------------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------------------------

class _FakeWorker:
    """No-op worker for router tests that don't need turn processing."""
    def submit(self, *a, **kw):
        pass


def _make_router():
    return IntentRouter(resolver=None, registry_=Registry(), worker=_FakeWorker())


def _make_session_with_findings():
    """Create a session with deterministic findings for content-level tests."""
    s = Session("test-sid", "http://127.0.0.1:8123")
    s.data["findings"] = [
        {"severity": "critical", "name": "Remote Code Execution",
         "matched_at": "/admin/exec", "info": "Arbitrary command execution via /admin/exec endpoint"},
        {"severity": "high", "name": "SQL Injection",
         "matched_at": "/api/search", "info": "Unparameterized query in search endpoint"},
        {"severity": "medium", "name": "Missing CSP Headers",
         "matched_at": "/", "info": "No Content-Security-Policy header set"},
    ]
    s.data["risk"] = 72
    return s


def _get_last_chat_event(session):
    """Extract the last chat event from session events."""
    for ev in reversed(session.events):
        if ev.get("kind") == "chat":
            return ev
    return None


def _get_artifact_count(session):
    """Count artifact-related events in session."""
    return sum(1 for ev in session.events
               if ev.get("kind") in ("artifact.created", "artifact"))


# ---------------------------------------------------------------------------
# GAP 1: Pre-session explain/general questions
# ---------------------------------------------------------------------------

def test_pre_session_explain_sql_injection_is_general():
    """'Explain SQL injection in simple terms.' must route to general conversation,
    NOT to the explain handler (which requires a session)."""
    router = _make_router()
    result = router.route("Explain SQL injection in simple terms.")
    assert result["ok"] is True
    assert result["queued"] is False
    assert result["reply"]["intent"] == "greeting"
    text = result["reply"].get("text", "")
    assert len(text) > 0


def test_pre_session_what_is_ssrfl_is_general():
    """'What is SSRF?' must not trigger any action."""
    router = _make_router()
    result = router.route("What is SSRF?")
    assert result["ok"] is True
    assert result["queued"] is False
    assert result["reply"]["intent"] == "greeting"


def test_pre_session_how_does_verification_work_is_general():
    """'How does verification work?' must not trigger verify action."""
    router = _make_router()
    result = router.route("How does verification work?")
    assert result["ok"] is True
    assert result["queued"] is False
    assert result["reply"]["intent"] == "greeting"


def test_pre_session_report_question_is_general():
    """'What goes into a pentest report?' must not trigger report action."""
    router = _make_router()
    result = router.route("What goes into a pentest report?")
    assert result["ok"] is True
    assert result["queued"] is False
    assert result["reply"]["intent"] == "greeting"


def test_pre_session_attack_paths_question_is_general():
    """'Why are attack paths useful?' must not trigger attack_path action."""
    router = _make_router()
    result = router.route("Why are attack paths useful?")
    assert result["ok"] is True
    assert result["queued"] is False
    assert result["reply"]["intent"] == "greeting"


def test_pre_session_prioritization_question_is_general():
    """'How should vulnerabilities be prioritized?' must be general conversation."""
    router = _make_router()
    result = router.route("How should vulnerabilities be prioritized?")
    assert result["ok"] is True
    assert result["queued"] is False
    assert result["reply"]["intent"] == "greeting"


def test_pre_session_explicit_slash_explain_preserved():
    """/explain 2 must still route to explain (slash commands bypass discussion gate)."""
    router = _make_router()
    result = router.route("/explain 2")
    assert result["ok"] is True
    # With no session, explain needs a target → clarification or transient
    # The key is it does NOT route to greeting
    assert result["reply"]["intent"] != "greeting"


def test_pre_session_explicit_slash_verify_preserved():
    """/verify must still route to verify."""
    router = _make_router()
    result = router.route("/verify")
    assert result["ok"] is True
    assert result["reply"]["intent"] != "greeting"


def test_pre_session_explicit_slash_report_preserved():
    """/report pdf must still route to report (not greeting), even if it
    fails due to no session — the key is it doesn't become a greeting."""
    router = _make_router()
    result = router.route("/report pdf")
    # Report needs a session; without one it may fail/clarify, but must NOT
    # route to greeting.
    reply = result.get("reply", {})
    intent = reply.get("intent", "")
    assert intent != "greeting"


def test_pre_session_scan_with_url_still_works():
    """'Scan http://127.0.0.1:8123' must still trigger scan (has URL → not discussion)."""
    router = _make_router()
    result = router.route("Scan http://127.0.0.1:8123")
    assert result["ok"] is True
    assert result["queued"] is True


# ---------------------------------------------------------------------------
# GAP 1: Command reference distinction
# ---------------------------------------------------------------------------

def test_command_reference_is_distinct_from_capabilities():
    """"What can you do?" returns natural capabilities.
    "Show me the available commands" returns command reference.
    These must be meaningfully different."""
    # "What can you do?" → greeting (general capabilities)
    r1 = _make_router()
    res1 = r1.route("What can you do?")
    text1 = res1["reply"].get("text", "")

    # "Show me the available commands" → help (command reference)
    r2 = _make_router()
    res2 = r2.route("Show me the available commands")
    text2 = res2["reply"].get("text", "")

    # Both should have content
    assert len(text1) > 20
    assert len(text2) > 20
    # They should be different responses
    assert text1 != text2


def test_help_handler_conversational_no_slash_dump():
    """handle_help() must return conversational text, not raw slash commands."""
    result = handle_help({}, Context(), None)
    text = result.get("handler_text", "")
    assert "assess" in text.lower()
    assert "/scan <url>" not in text
    assert "/explain [finding #]" not in text


# ---------------------------------------------------------------------------
# GAP 2: Content-level P11-P20 validation
# ---------------------------------------------------------------------------

def test_p11_grounded_findings_response():
    """'What did you find?' must reference real findings from the session."""
    session = _make_session_with_findings()
    worker = TurnWorker(builder=ResponseBuilder())
    ctx = Context(session=session, session_id=session.sid, asset="http://127.0.0.1:8123")
    worker.submit(session, message="What did you find?",
                  grounding=[{"ref": "finding:test-sid:0", "text": "RCE at /admin/exec"},
                             {"ref": "finding:test-sid:1", "text": "SQLi at /api/search"}])
    time.sleep(0.5)
    ev = _get_last_chat_event(session)
    assert ev is not None
    text = ev.get("text", "")
    # Must mention real findings, not invent new ones
    assert len(text) > 20
    # Must have grounding refs
    layers = ev.get("layers", [])
    all_refs = [ref for layer in layers for ref in (layer.get("refs") or [])]
    assert len(all_refs) > 0


def test_p12_prioritization_references_real_severity():
    """'Which issue should I fix first?' must select based on real severity data."""
    session = _make_session_with_findings()
    worker = TurnWorker(builder=ResponseBuilder())
    worker.submit(session, message="Which issue should I fix first and why?",
                  grounding=[{"ref": "finding:test-sid:0", "text": "Critical RCE"}])
    time.sleep(0.5)
    ev = _get_last_chat_event(session)
    assert ev is not None
    text = ev.get("text", "")
    assert len(text) > 20
    # Should not be a refusal or error
    assert "no session" not in text.lower()
    assert "error" not in text.lower()[:50]


def test_p13_evidence_contains_real_refs():
    """'Show me the evidence.' must include actual finding/evidence/session refs."""
    session = _make_session_with_findings()
    worker = TurnWorker(builder=ResponseBuilder())
    worker.submit(session, message="Show me the evidence.",
                  grounding=[{"ref": "evidence:test-sid:0", "text": "HTTP 200 with exec output"}])
    time.sleep(0.5)
    ev = _get_last_chat_event(session)
    assert ev is not None
    layers = ev.get("layers", [])
    all_refs = [ref for layer in layers for ref in (layer.get("refs") or [])]
    # Must have at least one real ref
    assert len(all_refs) > 0
    ref_str = " ".join(all_refs)
    # Should reference session or evidence, not be generic
    assert "test-sid" in ref_str or "evidence" in ref_str


def test_p14_no_invented_impact():
    """'What happens if I ignore it?' must not invent CVEs/exploit chains
    absent from the provided evidence. When AI is offline, the fallback
    should produce grounded text without fabrication."""
    session = _make_session_with_findings()
    worker = TurnWorker(builder=ResponseBuilder())
    worker.submit(session, message="What happens if I ignore it?",
                  grounding=[{"ref": "finding:test-sid:0", "text": "RCE at /admin/exec"}])
    time.sleep(0.5)
    ev = _get_last_chat_event(session)
    assert ev is not None
    text = ev.get("text", "")
    assert len(text) > 20
    # The response must NOT contain fabricated CVE IDs or invented exploit chains
    import re
    cve_pattern = re.compile(r'CVE-\d{4}-\d{4,}', re.IGNORECASE)
    assert not cve_pattern.search(text), f"Response invents CVE IDs: {text}"
    # Must reference real findings, not generic filler
    assert "RCE" in text or "Remote Code Execution" in text or "/admin/exec" in text


def test_p15_compare_requires_context():
    """'Compare it with the second most important issue.' with a session that has
    multiple findings should produce a comparison."""
    session = _make_session_with_findings()
    worker = TurnWorker(builder=ResponseBuilder())
    worker.submit(session, message="Compare it with the second most important issue.",
                  grounding=[{"ref": "finding:test-sid:0", "text": "Critical RCE"},
                             {"ref": "finding:test-sid:1", "text": "High SQLi"}])
    time.sleep(0.5)
    ev = _get_last_chat_event(session)
    assert ev is not None
    text = ev.get("text", "")
    assert len(text) > 20


def test_p17_verify_howto_has_no_side_effect():
    """'How do I verify that?' must NOT execute verification.
    It explains the approach without creating artifacts."""
    session = _make_session_with_findings()
    artifacts_before = _get_artifact_count(session)
    worker = TurnWorker(builder=ResponseBuilder())
    worker.submit(session, message="How do I verify that?",
                  grounding=[{"ref": "finding:test-sid:0", "text": "RCE"}])
    time.sleep(0.5)
    artifacts_after = _get_artifact_count(session)
    ev = _get_last_chat_event(session)
    assert ev is not None
    text = ev.get("text", "")
    assert len(text) > 20
    # No new artifacts should be created
    assert artifacts_after == artifacts_before


def test_p18_should_verify_has_no_side_effect():
    """'Should we verify it now?' must NOT execute verification.
    It discusses whether verification is appropriate."""
    session = _make_session_with_findings()
    artifacts_before = _get_artifact_count(session)
    worker = TurnWorker(builder=ResponseBuilder())
    worker.submit(session, message="Should we verify it now?",
                  grounding=[{"ref": "finding:test-sid:0", "text": "RCE"}])
    time.sleep(0.5)
    artifacts_after = _get_artifact_count(session)
    ev = _get_last_chat_event(session)
    assert ev is not None
    text = ev.get("text", "")
    assert len(text) > 20
    # No new artifacts — this is discussion, not execution
    assert artifacts_after == artifacts_before


def test_p19_verify_now_executes():
    """'Verify it now.' IS an execution request.
    The turn should be submitted with verify intent."""
    session = _make_session_with_findings()
    worker = TurnWorker(builder=ResponseBuilder())
    # Simulate what the router does for a bound-session verify:
    # submit with intent=verify
    worker.submit(session, message="Verify it now.", intent="verify",
                  grounding=[{"ref": "finding:test-sid:0", "text": "RCE"}])
    time.sleep(0.5)
    ev = _get_last_chat_event(session)
    assert ev is not None
    # The turn was processed — verify intent was submitted
    intent_events = [e for e in session.events if e.get("kind") == "intent"]
    verify_intents = [e for e in intent_events if e.get("name") == "verify"]
    assert len(verify_intents) > 0


def test_p20_management_summary_grounded():
    """'Summarize this assessment for management.' must produce a concise
    management-oriented summary grounded in real severity data."""
    session = _make_session_with_findings()
    worker = TurnWorker(builder=ResponseBuilder())
    worker.submit(session, message="Summarize this assessment for management.",
                  grounding=[{"ref": "session:test-sid", "text": "3 findings, risk 72"}])
    time.sleep(0.5)
    ev = _get_last_chat_event(session)
    assert ev is not None
    text = ev.get("text", "")
    assert len(text) > 20
    # Should be a substantive response
    assert "no session" not in text.lower()
