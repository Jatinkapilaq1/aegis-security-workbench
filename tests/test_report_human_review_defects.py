"""Regressions for the seven human-review PDF reporting defects.

These tests render the legacy booklet PDF through ``report.build`` and assert
either extracted PDF text or the authoritative data derived for that render.
They do not rely on source-string checks.
"""
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

try:
    import fitz  # PyMuPDF
except Exception:  # pragma: no cover
    fitz = None

from aegis.reasoning.risk import assess as assess_risk
from aegis.reporting import report as report_mod


FINDING = {
    "template_id": "dvwa-xss",
    "name": "Reflected Cross-Site Scripting (DVWA XSS module)",
    "severity": "high",
    "info": "User-supplied name parameter is reflected unencoded into the page.",
    "matched_at": (
        "http://127.0.0.1:62572/vulnerabilities/xss_r/?name="
        "%3Cscript%3Ealert%28document.domain%29%3C%2Fscript%3E&user_token="
    ),
    "tags": ["xss", "dvwa"],
    "source": "AEGIS DeepScan",
    "exploited": False,
    "evidence": (
        "HTTP 200; URL=http://127.0.0.1:62572/vulnerabilities/xss_r/?name="
        "%3Cscript%3Ealert%28document.domain%29%3C%2Fscript%3E&user_token=; "
        "body_sha256=d2246047366389bc5d889f42c729498bf3a61f47868bf4cf2ec2d56057b3813c; "
        "matched_indicators=['<script>alert(document.domain)</script>']; "
        "response_excerpt='<html><body><div><script>alert(document.domain)</script>"
        "</div></body></html>'"
    ),
    "verification_status": "unverified",
}

OBSERVATIONS = [
    "Controlled loopback fixture; a script payload was reflected in the HTTP "
    "response. Browser execution was not tested; the observation remains unverified."
]


def _args(**overrides):
    findings = overrides.pop("findings", [dict(FINDING)])
    args = dict(
        target="http://127.0.0.1:62572",
        fingerprint={
            "final_url": "http://127.0.0.1:62572",
            "title": "Controlled local fixture",
            "products": [],
        },
        findings=findings,
        attack_path={"nodes": [], "edges": [], "fix_order": []},
        risk=assess_risk(findings),
        narrative="",
        fmt="pdf",
        compliance=[],
        fixes=[],
        observations=list(OBSERVATIONS),
        engines={"AEGIS DeepScan": "completed"},
        engine_availability={"Nuclei": "unavailable"},
        engine_details={
            "Nuclei": (
                "Unavailable/unsupported for validated deployment in this environment; "
                "no template execution was attempted."
            )
        },
        enrichment={"status": "not-consulted"},
        browser_execution={"status": "not-tested"},
        assessment_scope={"kind": "authorized-loopback-fixture", "customer_system": False},
    )
    args.update(overrides)
    return args


def _render(directory, **overrides):
    previous = report_mod.settings.PATHS["reports"]
    report_mod.settings.PATHS["reports"] = Path(directory)
    try:
        return Path(report_mod.build(**_args(**overrides)))
    finally:
        report_mod.settings.PATHS["reports"] = previous


def _pdf_text(path):
    assert fitz is not None, "PyMuPDF is required for PDF text regressions"
    doc = fitz.open(str(path))
    try:
        assert len(doc) > 0
        return "\n".join(page.get_text() for page in doc)
    finally:
        doc.close()


def _page_text(path, marker):
    assert fitz is not None, "PyMuPDF is required for PDF text regressions"
    doc = fitz.open(str(path))
    try:
        for page in doc:
            text = page.get_text()
            if marker in text:
                return text
    finally:
        doc.close()
    pytest.fail(f"marker not found in rendered PDF: {marker!r}")


def _flat(text):
    return " ".join(text.split())


def _derived(**overrides):
    kwargs = _args(**overrides)
    kwargs.pop("fmt", None)
    return report_mod._with_report_state(report_mod._base_data(**kwargs))


@pytest.fixture(scope="module")
def fixture_pdf(tmp_path_factory):
    return _render(tmp_path_factory.mktemp("human_review_fixture"))


@pytest.fixture(scope="module")
def fixture_text(fixture_pdf):
    return _pdf_text(fixture_pdf)


@pytest.fixture(scope="module")
def mixed_engine_pdf(tmp_path_factory):
    return _render(
        tmp_path_factory.mktemp("human_review_engine_states"),
        engines={
            "httpx": "completed",
            "Nuclei": "unavailable",
            "ffuf": "failed",
            "AEGIS Passive": "skipped",
            "AEGIS SourceScan": "not-applicable",
            "sqlmap": {"status": "completed"},
        },
    )


@pytest.fixture(scope="module")
def zero_pdf(tmp_path_factory):
    return _render(
        tmp_path_factory.mktemp("human_review_zero_findings"),
        findings=[],
        engines={"httpx": "completed"},
        observations=[],
    )


@pytest.fixture(scope="module")
def unverified_cert_pdf(tmp_path_factory):
    return _render(
        tmp_path_factory.mktemp("human_review_verification"),
        certificate={"status": "pending", "engine": "completed", "after": "0"},
    )


@pytest.mark.skipif(fitz is None, reason="PyMuPDF not available")
class TestHumanReviewRenderedPdf:
    def test_one_recorded_finding_cannot_become_zero(self, fixture_text):
        assert "1 unverified observation recorded" in fixture_text
        assert "Nothing to remediate" not in fixture_text
        assert "no findings were recorded" not in fixture_text.lower()

    def test_unverified_xss_is_not_confirmed_exploitation(self, fixture_text):
        assert "Potential Reflected Cross-Site Scripting — Unverified" in fixture_text
        assert "No exploitation, browser execution or session impact was demonstrated" in fixture_text
        assert "Confirmed Cross-Site Scripting" not in fixture_text
        assert "Successful JavaScript execution" not in fixture_text
        assert "session theft" not in fixture_text.lower()

    def test_reflection_does_not_establish_browser_execution(self, fixture_text):
        for note in (
            "Observed: supplied payload content was reflected in the HTTP response.",
            "Not established: executable browser-side context.",
            "Not tested: browser execution and resulting session impact.",
            "Verification required: controlled browser-side testing.",
        ):
            assert note in fixture_text
        assert "response reflection alone does not establish executable browser-side context" in fixture_text

    def test_unavailable_engine_is_not_executed(self, fixture_text):
        assert "Nuclei" in fixture_text
        assert "Unavailable — binary not present; execution not attempted." in fixture_text
        assert "Nuclei was unavailable/unsupported for validated deployment" in fixture_text
        assert "Executed: Nuclei" not in fixture_text

    def test_failed_engine_is_not_completed(self, mixed_engine_pdf):
        text = _pdf_text(mixed_engine_pdf)
        rows = {row["name"]: row for row in _derived(
            engines={
                "httpx": "completed",
                "Nuclei": "unavailable",
                "ffuf": "failed",
                "AEGIS Passive": "skipped",
                "AEGIS SourceScan": "not-applicable",
                "sqlmap": {"status": "completed"},
            }
        )["engine_rows"]}
        assert rows["Content discovery (ffuf)"]["classification"] == "failed"
        assert rows["Content discovery (ffuf)"]["status"] == "Configured — failed"
        assert "Configured — failed" in text
        assert "Executed: Content discovery (ffuf)" not in text

    def test_skipped_engine_is_distinguishable_from_executed(self, mixed_engine_pdf):
        rows = {row["name"]: row for row in _derived(
            engines={
                "httpx": "completed",
                "AEGIS Passive": "skipped",
            }
        )["engine_rows"]}
        assert rows["AEGIS Passive"]["classification"] == "skipped"
        assert rows["AEGIS Passive"]["status"] == "Skipped — not attempted"
        assert "Skipped — not attempted" in _pdf_text(mixed_engine_pdf)

    def test_non_applicable_engine_is_not_a_failure(self, mixed_engine_pdf):
        rows = {row["name"]: row for row in _derived(
            engines={"AEGIS SourceScan": "not-applicable"}
        )["engine_rows"]}
        row = rows["AEGIS SourceScan"]
        assert row["classification"] == "not-applicable"
        assert row["status"] == "Not applicable — skipped"
        assert "failed" not in row["detail"].lower()
        assert "Not applicable — skipped" in _pdf_text(mixed_engine_pdf)

    def test_enrichment_is_not_claimed_consulted(self, fixture_text):
        assert "Not consulted in this assessment." in fixture_text
        assert "NVD and CISA KEV enrichment was not consulted" in fixture_text
        rows = dict(report_mod._enrichment_status_rows({"status": "not-consulted"}))
        assert rows["NVD"] == "Not consulted in this assessment."
        assert rows["CISA KEV"] == "Not consulted in this assessment."

    def test_risk_assumptions_are_illustrative_and_defaulted(self, fixture_text):
        assert "model-derived" in fixture_text
        assert "internal default" in fixture_text
        assert "not customer-supplied" in fixture_text
        assert "non-actuarial" in fixture_text
        assert "not customer-specific predictions" in fixture_text

    def test_browser_execution_limitation_is_present(self, fixture_text):
        assert "Browser execution was not tested" in fixture_text

    def test_zero_findings_report_states_no_findings(self, zero_pdf):
        text = _pdf_text(zero_pdf)
        assert "No findings were recorded" in text
        assert "Nothing to remediate — no findings were recorded." in text

    def test_one_unverified_finding_is_consistent_across_sections(self, fixture_text):
        assert fixture_text.count("1 unverified observation recorded") >= 2
        assert "Unverified observation" in fixture_text
        assert "One unverified security observation was recorded." in fixture_text

    def test_empty_remediation_does_not_claim_no_findings(self, fixture_text):
        assert "Nothing to remediate" not in fixture_text
        assert "No fix has been applied or verified by this report." in " ".join(
            fixture_text.split())

    def test_verification_is_not_successful_without_completed_record(self, unverified_cert_pdf):
        text = _pdf_text(unverified_cert_pdf)
        assert report_mod._verification_completed(
            {"status": "pending", "engine": "completed"}) is False
        assert "Verification not completed" in text
        assert "No fix has been verified" in text
        assert "Completed verification record" not in text

    def test_malformed_runtime_metadata_cannot_fabricate_success(self):
        data = _derived(
            engines={"Nuclei": {"status": "completed"}, "httpx": ["completed"]},
            certificate={"status": {"value": "completed"}},
        )
        assert not [row for row in data["engine_rows"]
                    if row["classification"] == "executed"]
        assert all("Executed — completed" not in row["status"]
                   for row in data["engine_rows"])
        assert report_mod._verification_completed(
            {"status": {"value": "completed"}}) is False

    def test_only_recorded_engines_and_loopback_scope_are_stated(self, fixture_text):
        assert "Only the engines shown in the actual execution record ran" in fixture_text
        assert "authorized loopback fixture" in fixture_text.lower()
        assert "hosting environment and adjacent infrastructure were outside" in fixture_text

    def test_no_invented_attack_path(self, fixture_text):
        assert "No evidence-backed multi-step attack path was derived" in fixture_text

    def test_response_derived_evidence_is_preserved(self, fixture_text):
        assert "response_excerpt" in fixture_text
        assert "d2246047366389bc5d889f42c729498bf3a61f47868bf4cf2ec2d56057b3813c" in fixture_text

    def test_removed_overclaims_are_absent(self, fixture_text):
        for stale in (
            "All engaged engines completed: no coverage gaps were recorded.",
            "No material execution limitations were recorded by AEGIS.",
            "Did not execute: none - all engaged engines completed.",
            "Every finding is attributed to a live engine's output",
        ):
            assert stale not in fixture_text

    def test_executive_summary_metric_cells_do_not_overlap(self, fixture_pdf):
        doc = fitz.open(str(fixture_pdf))
        try:
            page = next(p for p in doc if "Risk assessment summary" in p.get_text())
            words = page.get_text("words")
            label = min((w for w in words if w[4] == "customer-supplied"),
                        key=lambda w: w[1])
            value = next(w for w in words if w[4] == "$1,000,000")
            horizontally_overlapping = label[0] < value[2] and value[0] < label[2]
            same_line = abs(label[1] - value[1]) <= 3.0
            assert not (horizontally_overlapping and same_line), (
                f"metric label {label[:4]} overlaps value {value[:4]}"
            )
        finally:
            doc.close()


@pytest.mark.skipif(fitz is None, reason="PyMuPDF not available")
class TestMinorCorrectionRenderedPdf:
    """Regressions for the five final human-review presentation defects."""

    def test_cover_has_single_count_and_correct_grammar(self, fixture_pdf):
        text = _flat(_page_text(fixture_pdf, "AI Security Audit Report"))
        assert "1 1 unverified observation recorded" not in text
        assert "1 unverified observation recorded; 1 high" in text
        assert "1 remains unverified" in text
        assert "1 remain unverified" not in text

    def test_high_severity_is_provisional_and_not_confirmed(self, fixture_pdf):
        text = _flat(_page_text(fixture_pdf, "Highest-priority findings / observations"))
        assert "provisional engine-assigned severity; not independently confirmed" in text
        assert "not independently confirmed vulnerability severities" in text
        assert "Browser execution and exploitability were not established" in text

    def test_nuclei_state_distinguishes_binary_from_execution(self, fixture_pdf):
        text = _flat(_page_text(fixture_pdf, "Runtime engine coverage"))
        assert "Unavailable — binary not present; execution not attempted." in text
        assert "Unavailable — not configured/not attempted" not in text
        assert "Unavailable — not configured" not in text

    def test_retest_guidance_is_not_repeated(self, fixture_pdf):
        text = _flat(_page_text(fixture_pdf, "Retest strategy:"))
        assert text.count("Retest strategy:") == 1
        assert "No verification re-scan was performed" in text
        assert "Only a completed engine re-scan can certify a fix" in text
        assert "until then, no finding is marked verified fixed" in text

    def test_appendix_metadata_label_is_separated(self, fixture_pdf):
        text = _flat(_page_text(fixture_pdf, "Report metadata & disclaimer"))
        assert "Recorded findings / observations: 1" in text
        assert "Recorded findings / observations1" not in text
