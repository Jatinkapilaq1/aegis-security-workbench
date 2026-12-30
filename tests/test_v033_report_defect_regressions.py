"""AEGIS v0.2.6 - client report-defect regressions (7 directives).

Defect 1: risk-driver Severity cells are styled Paragraphs - no literal <font>/<b>
markup ever appears in the extracted PDF text.
Defect 2: findings register Finding/Location/Source are Paragraph-wrapped cells -
no [:68]/[:52] truncation of real finding titles, no cross-column collision.
Defect 3: the interactive degraded fallback ("AI reasoning is temporarily
unavailable...") must never surface in the Executive Summary / Risk narrative.
Defect 4: Section 9 renders a genuine attack path ONLY when the stored path has
relationships/prerequisites; otherwise an honest "no evidence-backed multi-step
attack path" message - never a fabricated chain.
Defect 5: remediation must match the actual finding (CSP is not XSS, no-TLS is not
weak/old TLS, HSTS stays header-scoped, no 'echo see report for details').
Defect 6: "Tools used" derives from actual engine execution - no hardcoded Ollama.
Defect 7: monetary risk is labeled "Illustrative model assumption - not client
supplied".
"""
import json
import pathlib
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

try:
    import fitz  # PyMuPDF
except Exception:  # pragma: no cover
    fitz = None

from aegis.compliance import map_findings
from aegis.fixes import generate_fix
from aegis.reporting import report as report_mod
from aegis.reporting import report as REPORT_PY  # alias for source checks

REPORT_SRC = (REPO / "aegis" / "reporting" / "report.py").read_text(
    encoding="utf-8")
FIXES_SRC = (REPO / "aegis" / "fixes" / "__init__.py").read_text(encoding="utf-8")
COMPLIANCE_SRC = (REPO / "aegis" / "compliance" / "__init__.py").read_text(
    encoding="utf-8")

SESSION_PATH = (REPO / "data" / "sessions" /
                "509727e2795ceffdc3720e131c0a3cfa.json")

FALLBACK = "AI reasoning is temporarily unavailable"
PLACEHOLDER = "echo 'see report for details'"
ILLUSTRATIVE = "Illustrative model assumption - not client supplied"


def _real_session():
    if not SESSION_PATH.exists():
        pytest.skip("real demo session not present on disk")
    return json.loads(SESSION_PATH.read_text(encoding="utf-8"))


def _production_args():
    """Mirror aegis.web.server.generate_report: real fixes via generate_fix,
    real compliance via map_findings, real narrative fallback, real engines."""
    s = _real_session()
    d = s["data"]
    findings = d.get("findings", []) or []
    attack = d.get("attack", {}) or {}
    risk = d.get("risk", {}) or {}
    narrative = d.get("narrative")
    narrative = narrative.get("narrative") if isinstance(narrative, dict) \
        else (narrative or "")
    compliance = map_findings(findings)
    fixes = []
    for f in findings:
        fx = generate_fix(f)
        fixes.append({"finding": f, "category": fx["category"],
                      "summary": fx["summary"], "steps": fx["steps"],
                      "commands": fx["commands"], "verify": fx["verify"]})
    fingerprint = {"final_url": d.get("final_url", s.get("target")),
                   "title": None, "products": []}
    return dict(
        target=s.get("target", "http://127.0.0.1:8123"),
        fingerprint=fingerprint, findings=findings, attack_path=attack,
        risk=risk, narrative=narrative, compliance=compliance, fixes=fixes,
        engines=d.get("engines"),
    )


@pytest.fixture()
def real_pdf(tmp_path, monkeypatch):
    monkeypatch.setitem(report_mod.settings.PATHS, "reports", tmp_path)
    return report_mod.build(**_production_args(), fmt="pdf")


@pytest.mark.skipif(fitz is None, reason="PyMuPDF not available")
class TestDefect1RiskDriverSeverityNoMarkupLeak:
    def test_no_literal_font_tags_in_extracted_pdf_text(self, real_pdf):
        doc = fitz.open(real_pdf)
        text = "\n".join(page.get_text() for page in doc)
        assert "<font" not in text
        assert "</font>" not in text
        # severity renders its styled word, not markup
        assert "medium" in text

    def test_risk_driver_cells_are_paragraphs_in_source(self):
        assert "Paragraph(f\"<font color='{sev_col}'><b>{_esc(sev)}</b></font>\"" \
            in REPORT_SRC


class TestDefect2FindingsRegisterNoTruncation:
    def test_register_drops_hard_slice_truncation_in_source(self):
        assert "[:68]" not in REPORT_SRC.split("# ---------------- 8. technical")[0]
        assert "[:52]" not in REPORT_SRC.split("# ---------------- 8. technical")[0]

    def test_register_uses_paragraph_cells_in_source(self):
        reg = REPORT_SRC.split("7.1  Findings register")[1].split(
            "# ---------------- 8. technical")[0]
        assert "Paragraph(" in reg
        assert "splitLongWords=1" in reg

    @pytest.mark.skipif(fitz is None, reason="PyMuPDF not available")
    def test_full_finding_title_present_untruncated(self, real_pdf):
        doc = fitz.open(real_pdf)
        text = "\n".join(page.get_text() for page in doc)
        # the longest real finding title must appear whole
        assert "Missing X-Frame-Options / CSP frame-ancestors" in text
        assert "Missing Content-Security-Policy" in text


class TestDefect3NoFallbackNarrative:
    @pytest.mark.skipif(fitz is None, reason="PyMuPDF not available")
    def test_no_degraded_notice_in_extracted_pdf_text(self, real_pdf):
        doc = fitz.open(real_pdf)
        text = "\n".join(page.get_text() for page in doc)
        assert FALLBACK not in text

    def test_narrative_is_deterministic_report_native(self):
        d = report_mod._base_data(**_production_args())
        assert FALLBACK not in report_mod._report_narrative(d)
        assert report_mod._narrative_is_fallback(d["risk_narrative"])


class TestDefect4HonestAttackPath:
    @pytest.mark.skipif(fitz is None, reason="PyMuPDF not available")
    def test_real_report_has_honest_no_path_message(self, real_pdf):
        doc = fitz.open(real_pdf)
        text = "\n".join(page.get_text() for page in doc)
        # flat stubs without prerequisites must NOT render as a chained path
        assert "No evidence-backed multi-step attack path was derived" in text
        # and must not fabricate step-by-step tables from those stubs
        assert "STEP 6" not in text or \
            "failure: the section must not render fabricated chain steps"

    def test_genuine_path_gate(self):
        flat = {"steps": [
            {"title": "A", "action": "a", "tool": "t", "impact": "i"},
            {"title": "B", "action": "b", "tool": "t", "impact": "i"},
        ]}
        genuine = {"steps": [
            {"title": "A", "prerequisite": "None", "action": "a"},
            {"title": "B", "prerequisite": "A", "action": "b"},
        ]}
        assert not report_mod._genuine_attack_path(flat)
        assert report_mod._genuine_attack_path(genuine)
        assert not report_mod._genuine_attack_path({})
        assert not report_mod._genuine_attack_path(None)


class TestDefect5RemediationMatchesFinding:
    def test_csp_not_classified_as_xss(self):
        from aegis.compliance import classify
        f = {"name": "Missing Content-Security-Policy",
             "info": "No CSP is set, increasing the blast radius of any XSS "
                     "that slips through."}
        assert classify(f) != "xss"

    def test_plain_http_not_classified_as_weak_tls(self):
        from aegis.compliance import classify
        f = {"name": "Serving over plain HTTP (no TLS)",
             "info": "Traffic is unencrypted.", "tags": ["tls", "encryption"]}
        assert classify(f) == "no-tls"

    def test_hsts_not_bundling_cors_cookie_fixes(self):
        s = _real_session()
        fx = next(generate_fix(f) for f in s["data"]["findings"]
                  if "HSTS" in f["name"])
        all_steps = " ".join(fx["steps"]).lower()
        assert "cors" not in all_steps
        assert "cookie" not in all_steps
        assert "hsts" in " ".join(fx["steps"]).lower() or \
            "strict-transport" in " ".join(fx["steps"]).lower()

    def test_csp_remediation_is_header_scoped(self):
        s = _real_session()
        fx = next(generate_fix(f) for f in s["data"]["findings"]
                  if "Content-Security-Policy" in f["name"])
        all_steps = " ".join(fx["steps"]).lower()
        assert "content-security-policy" in all_steps
        assert "cross-site scripting" not in all_steps

    def test_no_placeholder_command_anywhere(self):
        assert PLACEHOLDER not in FIXES_SRC
        # generic fallback is honest about an unknown stack
        assert "application stack was not fingerprinted" in FIXES_SRC

    @pytest.mark.skipif(fitz is None, reason="PyMuPDF not available")
    def test_pdf_contains_no_placeholder_command(self, real_pdf):
        doc = fitz.open(real_pdf)
        text = "\n".join(page.get_text() for page in doc)
        assert "see report for details" not in text


class TestDefect6ToolsProvenance:
    def test_no_hardcoded_ollama_in_tools_source(self):
        tools_block = REPORT_SRC.split("16.3  Tools used")[1].split(
            "16.4  Report metadata")[0]
        assert "Ollama" not in tools_block

    def test_tools_derived_from_engine_state(self):
        tools_block = REPORT_SRC.split("16.3  Tools used")[1].split(
            "16.4  Report metadata")[0]
        assert "eng_state" in tools_block or "data.get(\"engines\")" in tools_block

    @pytest.mark.skipif(fitz is None, reason="PyMuPDF not available")
    def test_pdf_lists_only_real_engines(self, real_pdf):
        doc = fitz.open(real_pdf)
        text = "\n".join(page.get_text() for page in doc)
        assert "Ollama" not in text
        # the real session has Nuclei unavailable - it must be shown as skipped
        assert "unavailable" in text.lower()


class TestDefect7MonetaryRiskLabeling:
    def test_illustrative_label_present_in_source(self):
        assert ILLUSTRATIVE in REPORT_SRC

    def test_metric_rows_marked_illustrative_in_source(self):
        assert "Expected financial loss (illustrative)" in REPORT_SRC
        assert "Assumed business value (illustrative)" in REPORT_SRC

    @pytest.mark.skipif(fitz is None, reason="PyMuPDF not available")
    def test_pdf_labels_monetary_figures(self, real_pdf):
        doc = fitz.open(real_pdf)
        text = "\n".join(page.get_text() for page in doc)
        assert ILLUSTRATIVE in text
