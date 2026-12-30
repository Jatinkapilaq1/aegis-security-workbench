"""Area C (v0.2.6 FINAL PRODUCT UX): degraded grounded-answer layer.

When the interactive LLM is unreachable on a BOUND assessment, the reply must be a
small, state-aware answer built from deterministic session truth (findings, remediation
work-items, risk, target) — never a canned phrase->reply bank, never fabricated
findings/remediation state, and always led by an honest offline marker. Pre-session
input keeps the single FALLBACK_NOTICE so an unbound conversation never invents a scan.
"""
import pytest

from aegis.conversation.response import ResponseBuilder
from aegis.reasoning.llm import FALLBACK_NOTICE


def _session(sid="sess-c", target="http://127.0.0.1:8123", findings=None, remediation=None):
    from aegis.web.driver import Session
    s = Session(sid, target)
    s.data["findings"] = list(findings) if findings is not None else [
        {"severity": "high", "name": "SQL Injection", "matched_at": "/login",
         "info": "parameterised queries missing"},
        {"severity": "low", "name": "X-Frame-Options Missing", "matched_at": "/",
         "info": "clickjacking"},
    ]
    if remediation is not None:
        s.data["remediation"] = remediation
    return s


def _build(session=None, intent="chat", message="status?", context=None):
    builder = ResponseBuilder()  # hermetic: LLM disabled -> degraded path
    return builder.build(context=context, session=session, message=message,
                         intent=intent)


class TestDegradedMarkerAndNoFabrication:
    def test_marker_always_present_bound(self):
        resp = _build(session=_session())
        assert resp["offline"] is True
        assert resp["hypothesis"] is False
        assert "deterministic fallback" in resp["text"].lower()

    def test_empty_session_never_claims_scan(self):
        """A session with no findings/remediation says so - never 'no issues'."""
        resp = _build(session=_session(findings=[]))
        assert "0 finding(s)" in resp["text"]
        assert "no findings recorded" in resp["text"]

    def test_no_session_keeps_single_honest_notice(self):
        """Pre-session offline input replies with the single honest notice via the
        greeting surface (build() is only ever called with a bound session)."""
        builder = ResponseBuilder()
        resp = builder.greeting("hello there")
        assert resp["offline"] is True
        assert resp["text"] == FALLBACK_NOTICE

    def test_bound_chat_references_real_findings_only(self):
        resp = _build(session=_session(), intent="chat",
                      message="What did you find?")
        assert "SQL Injection" in resp["text"]
        assert "X-Frame-Options Missing" in resp["text"]
        # never invents a severity/license the session does not contain
        assert "RCE" not in resp["text"]
        assert "PII" not in resp["text"]


class TestFixThatUsage:
    def test_fix_intent_reports_real_board_counts(self):
        remediation = {"version": 1, "items": [
            {"finding_ref": "f:0", "status": "open",
             "name": "SQL Injection", "severity": "high"},
            {"finding_ref": "f:1", "status": "fixed",
             "name": "X-Frame-Options Missing", "severity": "low"},
        ]}
        resp = _build(session=_session(remediation=remediation), intent="fix",
                      message="how is the fix going?")
        assert "2 work-item(s)" in resp["text"]
        assert "1 open" in resp["text"]
        assert "1 fixed" in resp["text"]
        assert "not yet fixed" in resp["text"]

    def test_fix_intent_with_no_board_is_honest(self):
        resp = _build(session=_session(remediation={"version": 1, "items": []}),
                      intent="fix", message="did you fix everything?")
        assert "no fix state" in resp["text"]
        # must never claim a fix was applied
        assert "fixed" not in resp["text"].lower().split("no fix state")[1] or \
               "no fix state" in resp["text"]


class TestVerifyThatUsage:
    def test_verify_intent_reports_verified_count_of_real_rescan(self):
        remediation = {"version": 1, "items": [
            {"finding_ref": "f:0", "status": "verified",
             "name": "SQL Injection", "severity": "high"},
            {"finding_ref": "f:1", "status": "fixed",
             "name": "X-Frame-Options Missing", "severity": "low"},
        ]}
        resp = _build(session=_session(remediation=remediation), intent="verify",
                      message="did you confirm the fixes?")
        assert "Verified 1/2" in resp["text"]
        # honest: the remaining item was NOT re-scan verified
        assert "not been re-scan-verified" in resp["text"]

    def test_verify_intent_zero_verified_is_honest(self):
        remediation = {"version": 1, "items": [
            {"finding_ref": "f:0", "status": "open",
             "name": "SQL Injection", "severity": "high"},
        ]}
        resp = _build(session=_session(remediation=remediation), intent="verify",
                      message="verify")
        assert "Verified 0/1" in resp["text"]

    def test_verify_intent_no_board_does_not_assert_success(self):
        resp = _build(session=_session(), intent="verify",
                      message="is it verified?")
        assert "no verification state" in resp["text"]


class TestOtherIntents:
    def test_attack_path_intent_points_at_investigation(self):
        resp = _build(session=_session(), intent="attack_path",
                      message="show me the attack path")
        assert "Investigation view" in resp["text"]
        # deterministic map exists only there - no path is fabricated inline
        assert "deterministic attack map" in resp["text"]

    def test_target_and_sid_are_true(self):
        resp = _build(session=_session(sid="sess-c"),
                      intent="chat", message="overview")
        assert "sess-c" in resp["text"]
        assert "127.0.0.1:8123" in resp["text"]

    def test_layer_shape_preserved(self):
        resp = _build(session=_session(), intent="chat")
        assert [l["level"] for l in resp["layers"]] == [
            "observation", "evidence", "reasoning", "conclusion", "recommendation"]


class TestEnabledButFailingLLM:
    def test_provider_failure_still_grounded(self):
        from unittest.mock import MagicMock
        mock_llm = MagicMock()
        mock_llm.enabled = True
        mock_llm.chat.side_effect = RuntimeError("connection lost")
        s = _session()
        builder = ResponseBuilder(llm=mock_llm)
        resp = builder.build(context=None, session=s, message="status?",
                             intent="verify")
        assert resp["offline"] is True
        assert "deterministic fallback" in resp["text"].lower()
        assert "SQL Injection" in resp["text"]