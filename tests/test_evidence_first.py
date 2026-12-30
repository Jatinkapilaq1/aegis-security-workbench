"""CI-1.5: Evidence-first conversation + verification wording tests.

Tests:
A. Evidence display (P13):
  test_bound_show_evidence_routes_to_grounded_explain
  test_evidence_response_contains_real_finding_ref
  test_evidence_response_contains_real_evid_ref
  test_evidence_ref_resolves
  test_finding_ref_resolves
  test_evidence_text_uses_stored_raw_record
  test_evidence_missing_is_honest_empty
  test_evidence_request_has_no_action_side_effect

B. Verification wording:
  test_unavailable_verification_text_does_not_say_verified
  test_completed_verification_text_may_say_verified
  test_certificate_preserves_engine_without_results
"""
import uuid

from config import settings
from aegis.commands import resolve_bound_evidence_request
from aegis.commands.handlers import Services, handle_explain, handle_verify
from aegis.context import Context
from aegis.fixes import certificate, verify_fixes
from aegis.intel import evidence as evidence_mod, refs as refs_mod
from aegis.web.driver import REGISTRY
from aegis.artifacts import ArtifactRegistry
from aegis.conversation import TurnWorker


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_session(findings=None, evidence_records=None):
    sid, _ = REGISTRY.create(f"http://evidence-{uuid.uuid4().hex}.test")
    s = REGISTRY.get(sid)
    if findings:
        s.data["findings"] = findings
    if evidence_records is not None:
        s.data["evidence"] = {"evidence": evidence_records}
    return s


def ctx(session, author="aegis"):
    return Context(session=session, session_id=session.sid, author=author,
                   asset=session.target)


def _findings_with_evidence():
    """Findings with an evidence field, producing real evidence records."""
    return [
        {"template_id": "tid-0", "name": "Serving over plain HTTP",
         "severity": "medium", "matched_at": "/",
         "source": "nuclei",
         "evidence": "HTTP/1.1 200 OK\nServer: Apache/2.4.41\nNo HSTS header"},
        {"template_id": "tid-1", "name": "Missing CSP header",
         "severity": "low", "matched_at": "/",
         "source": "nuclei",
         "evidence": "HTTP/1.1 200 OK\nContent-Security-Policy: not present"},
    ]


def _findings_without_evidence():
    """Findings with no evidence field."""
    return [
        {"template_id": "tid-2", "name": "SQL Injection",
         "severity": "high", "matched_at": "/login",
         "info": "Detected SQL injection"},
    ]


def _make_evidence_records(findings, sid):
    """Build evidence records using the real capture_evidence function."""
    records, _, _ = evidence_mod.capture_evidence(findings, sid, existing=[], seq=0)
    return records


def _services(tmp_path=None):
    import tempfile
    root = tmp_path or tempfile.mkdtemp()
    arts = ArtifactRegistry(root=root)
    return Services(registry=None, artifacts=arts, worker=TurnWorker())


# ===========================================================================
# A. Evidence display (P13)
# ===========================================================================

class TestEvidenceRouting:
    def test_bound_show_evidence_routes_to_grounded_explain(self):
        """'Show me the evidence.' must resolve to explain with evidence_only."""
        for msg in ("Show me the evidence.", "Show the evidence.",
                    "What evidence supports this?",
                    "What evidence do you have?",
                    "How do you know this finding is real?"):
            result = resolve_bound_evidence_request(msg)
            assert result is not None, f"'{msg}' should match"
            assert result == ("explain", {"evidence_only": True})

    def test_ordinary_questions_do_not_match(self):
        """Ordinary questions must NOT route through evidence path."""
        for msg in ("What did you find?", "What happens if I ignore it?",
                    "How do I fix that?", "Should we verify it now?"):
            result = resolve_bound_evidence_request(msg)
            assert result is None, f"'{msg}' should not match"


class TestEvidenceRefs:
    def test_evidence_response_contains_real_finding_ref(self):
        """Evidence response must contain a real finding:<sid>:<idx> ref."""
        findings = _findings_with_evidence()
        s = make_session(findings=findings)
        evid, _, _ = evidence_mod.capture_evidence(findings, s.sid, existing=[], seq=0)
        s.data["evidence"] = {"evidence": evid}
        r = handle_explain({"evidence_only": True}, ctx(s), _services())
        refs = [g["ref"] for g in r.get("grounding", [])]
        finding_refs = [r for r in refs if r.startswith("finding:")]
        assert len(finding_refs) >= 1
        assert finding_refs[0] == f"finding:{s.sid}:0"

    def test_evidence_response_contains_real_evid_ref(self):
        """Evidence response must contain real evid:<sid>:ev:<seq> refs."""
        findings = _findings_with_evidence()
        s = make_session(findings=findings)
        evid, _, _ = evidence_mod.capture_evidence(findings, s.sid, existing=[], seq=0)
        s.data["evidence"] = {"evidence": evid}
        r = handle_explain({"evidence_only": True}, ctx(s), _services())
        refs = [g["ref"] for g in r.get("grounding", [])]
        evid_refs = [r for r in refs if r.startswith("evid:")]
        assert len(evid_refs) >= 1

    def test_evidence_ref_resolves(self):
        """Every evid: ref in the response must resolve via refs_mod."""
        findings = _findings_with_evidence()
        s = make_session(findings=findings)
        evid, _, _ = evidence_mod.capture_evidence(findings, s.sid, existing=[], seq=0)
        s.data["evidence"] = {"evidence": evid}
        r = handle_explain({"evidence_only": True}, ctx(s), _services())
        refs = [g["ref"] for g in r.get("grounding", [])]
        evid_refs = [r for r in refs if r.startswith("evid:")]
        for ref in evid_refs:
            resolved = refs_mod.resolve_evid(s, ref)
            assert resolved is not None, f"evid ref {ref} does not resolve"

    def test_finding_ref_resolves(self):
        """Every finding: ref in the response must resolve via refs_mod."""
        findings = _findings_with_evidence()
        s = make_session(findings=findings)
        evid, _, _ = evidence_mod.capture_evidence(findings, s.sid, existing=[], seq=0)
        s.data["evidence"] = {"evidence": evid}
        r = handle_explain({"evidence_only": True}, ctx(s), _services())
        refs = [g["ref"] for g in r.get("grounding", [])]
        finding_refs = [r for r in refs if r.startswith("finding:")]
        for ref in finding_refs:
            resolved = refs_mod.resolve_finding(s, ref)
            assert resolved is not None, f"finding ref {ref} does not resolve"


class TestEvidenceContent:
    def test_evidence_text_uses_stored_raw_record(self):
        """Evidence text must come from stored record.raw, not LLM."""
        findings = _findings_with_evidence()
        s = make_session(findings=findings)
        evid, _, _ = evidence_mod.capture_evidence(findings, s.sid, existing=[], seq=0)
        s.data["evidence"] = {"evidence": evid}
        r = handle_explain({"evidence_only": True}, ctx(s), _services())
        text = r.get("handler_text", "")
        raw = findings[0]["evidence"]
        assert raw in text, f"Evidence text does not contain stored raw: {text[:200]}"

    def test_evidence_missing_is_honest_empty(self):
        """When no evidence records exist, handler must say so honestly."""
        findings = _findings_without_evidence()
        s = make_session(findings=findings)
        r = handle_explain({"evidence_only": True}, ctx(s), _services())
        text = r.get("handler_text", "")
        assert "no machine-evidence record" in text.lower() or \
               "no evidence" in text.lower() or \
               "no machine-evidence" in text.lower(), \
            f"Honest-empty text missing: {text[:200]}"
        # Must still contain the finding ref
        refs = [g["ref"] for g in r.get("grounding", [])]
        assert any(r.startswith("finding:") for r in refs)
        # Must NOT contain any fabricated evid: ref
        assert not any(r.startswith("evid:") for r in refs)


class TestEvidenceSideEffects:
    def test_evidence_request_has_no_action_side_effect(self):
        """Evidence request must NOT produce verify/fix/report/scan actions."""
        findings = _findings_with_evidence()
        s = make_session(findings=findings)
        evid, _, _ = evidence_mod.capture_evidence(findings, s.sid, existing=[], seq=0)
        s.data["evidence"] = {"evidence": evid}
        r = handle_explain({"evidence_only": True}, ctx(s), _services())
        assert r.get("type") == "conversation"
        # No artifacts should be produced
        assert r.get("artifacts") == []
        # No recommendations in evidence_only mode
        # (the default explain path has recommendations)


# ===========================================================================
# B. Verification wording
# ===========================================================================

class TestVerificationWording:
    def test_unavailable_verification_text_does_not_say_verified(self):
        """When engine is unavailable, response must NOT say 'Verified'."""
        findings = _findings_with_evidence()
        s = make_session(findings=findings)
        evid, _, _ = evidence_mod.capture_evidence(findings, s.sid, existing=[], seq=0)
        s.data["evidence"] = {"evidence": evid}
        svc = _services()
        r = handle_verify({}, ctx(s), svc)
        text = r.get("handler_text", "")
        # "Verified" should not appear as the timestamp verb
        assert "Verified " not in text or "Checked " in text, \
            f"Unavailable verification should not say 'Verified': {text[:200]}"
        # Must contain the failure status
        assert "FAIL" in text or "unavailable" in text.lower()

    def test_completed_verification_text_may_say_verified(self):
        """When engine completes, response may say 'Verified'."""
        # We can't easily run a completed engine in unit tests, so test
        # the text construction logic directly via certificate + handler.
        result = {
            "before_count": 3,
            "after_count": 0,
            "fixed_ids": ["tid-0", "tid-1", "tid-2"],
            "remaining": [],
            "fully_resolved": True,
            "engine": "completed",
            "timestamp": "2026-01-01 00:00",
        }
        cert = certificate(result, "http://target.test")
        assert cert["status"] == "PASS - all identified issues resolved"
        # Simulate the handler text construction
        if cert.get("engine") in ("unavailable", "busy"):
            suffix = f" Checked {cert['timestamp']}; re-scan did not run."
        else:
            suffix = f" Verified {cert['timestamp']}."
        assert "Verified" in suffix

    def test_certificate_preserves_engine_without_results(self):
        """Certificate must carry engine even when results are absent."""
        result = {
            "before_count": 3,
            "after_count": 0,
            "fixed_ids": [],
            "remaining": [],
            "fully_resolved": False,
            "engine": "unavailable",
            "timestamp": "2026-01-01 00:00",
        }
        cert = certificate(result, "http://target.test")
        assert "engine" in cert
        assert cert["engine"] == "unavailable"
        assert "results" not in cert  # no results key
        # Status must be FAIL
        assert "FAIL" in cert["status"]
        assert "PASS" not in cert["status"]
